"""`objectstore.httpio` — a read-only `InputFile` over `http(s)://`.

Two things make this worth having beyond "download the file". A `HEAD` gives
the length without a body, and a `Range` request gives an arbitrary slice — so
a Parquet file published over plain HTTP is as lazily readable as one in S3.
And a **presigned S3 URL** is, at the point of use, just an HTTPS URL with a
signature in the query string: this is the backend that reads it, with no
credentials involved.

Servers are allowed to ignore `Range` and answer `200` with the whole body.
That is handled rather than trusted: a `200` where a `206` was expected is
sliced locally, so the caller always gets the bytes it asked for.
"""

from .http import (
    BatchRequest,
    Header,
    HttpClient,
    Response,
    suffix_body,
    suffix_range_header,
)
from .ranges import (
    ByteRange,
    RangeReader,
    assemble_parts,
    is_suffix,
    plan_ranges,
)


@fieldwise_init
struct HttpInputFile(Copyable, Movable, RangeReader):
    var url: String
    var client: HttpClient
    var headers: List[Header]
    """Sent with every request. This is what makes the module reusable for
    GCS (`Authorization: Bearer …`) and Azure (`x-ms-version`) — both reduce
    to an HTTPS URL plus a fixed set of headers."""

    def __init__(out self, var url: String):
        self.url = url^
        self.client = HttpClient()
        self.headers = []

    def __init__(out self, var url: String, var client: HttpClient):
        self.url = url^
        self.client = client^
        self.headers = []

    def _with(self, var extra: List[Header]) -> List[Header]:
        var out = List[Header]()
        for k in range(len(self.headers)):
            out.append(self.headers[k].copy())
        for k in range(len(extra)):
            out.append(extra[k].copy())
        return out^

    def location(self) -> String:
        return self.url

    def exists(self) raises -> Bool:
        var r = self.client.head(self.url, self.headers.copy())
        if r.ok():
            return True
        if r.status == 404 or r.status == 403 or r.status == 410:
            return False
        # A server that refuses HEAD (405) still says something useful about
        # a one-byte GET.
        var g = self.client.get(self.url, self.headers.copy(), 0, 0)
        return g.ok()

    def length(self) raises -> Int:
        var r = self.client.head(self.url, self.headers.copy())
        if not r.ok():
            raise Error(
                "objectstore.httpio: HEAD "
                + self.url
                + ": HTTP "
                + String(r.status)
            )
        var cl = r.header("Content-Length")
        if cl == "":
            raise Error("objectstore.httpio: no Content-Length for " + self.url)
        return Int(cl)

    def read_all(self) raises -> List[UInt8]:
        var r = self.client.get(self.url, self.headers.copy())
        r.raise_for_status("objectstore.httpio: GET " + self.url)
        return r.body.copy()

    def read_range(self, offset: Int, length: Int) raises -> List[UInt8]:
        """`length` bytes from `offset`. A negative `offset` is a suffix range
        (`bytes=-N`), the way HTTP itself spells "the last N bytes"."""
        if length <= 0:
            return List[UInt8]()
        if offset < 0:
            var headers = List[Header]()
            headers.append(suffix_range_header(length))
            var s = self.client.get(self.url, self._with(headers^))
            return suffix_body(s, length, "objectstore.httpio: GET " + self.url)
        var r = self.client.get(
            self.url, self.headers.copy(), offset, offset + length - 1
        )
        r.raise_for_status("objectstore.httpio: GET " + self.url)
        if r.status == 206:
            return r.body.copy()
        # 200: the server ignored the Range and sent everything. Slice it.
        var end = min(offset + length, len(r.body))
        if offset >= end:
            return List[UInt8]()
        var out = List[UInt8](capacity=end - offset)
        out.extend(Span(r.body)[offset:end])
        return out^

    def read_ranges(self, ranges: List[ByteRange]) raises -> List[List[UInt8]]:
        """One request per *group* of nearby ranges rather than one per range.

        Connection reuse made a request cheap; this makes it rare. A Parquet
        row group whose column chunks are laid out consecutively becomes a
        single `Range` request, and the bytes of the columns the scan skipped
        are read and thrown away — which is cheaper than the round trip that
        would have avoided them. The groups, and any suffix ranges, are
        fetched at once.
        """
        var answers = List[Response]()
        return self.fetch_ranges(ranges, List[Header](), answers)

    def fetch_ranges(
        self,
        ranges: List[ByteRange],
        extra: List[Header],
        mut answers: List[Response],
    ) raises -> List[List[UInt8]]:
        """`read_ranges` with `extra` headers on every request. `answers`
        gets the responses (status and headers; their bodies are taken), one
        per request: the coalesced groups, then the suffix ranges. A 412 (a
        failed `If-Match`) is not raised: its ranges come back empty, and
        acting on it is the caller's job."""
        var plan = plan_ranges(ranges)
        var reqs = List[BatchRequest](capacity=len(plan.fetches))
        for ref f in plan.fetches:
            reqs.append(
                BatchRequest.get(
                    self.url,
                    self._with(extra.copy()),
                    f.offset,
                    f.offset + f.length - 1,
                )
            )
        for ref r in ranges:
            if is_suffix(r):
                var hs = extra.copy()
                hs.append(suffix_range_header(r.length))
                reqs.append(BatchRequest.get(self.url, self._with(hs^)))
        var resps = self.client.request_many(reqs)
        var what = "objectstore.httpio: GET " + self.url
        var bufs = List[List[UInt8]](capacity=len(plan.fetches))
        for k in range(len(plan.fetches)):
            if resps[k].status == 412:
                bufs.append(List[UInt8]())
                continue
            resps[k].raise_for_status(what)
            if resps[k].status == 206:
                var body = List[UInt8]()
                swap(body, resps[k].body)
                bufs.append(body^)
                continue
            # 200: the server ignored the Range and sent everything.
            ref f = plan.fetches[k]
            var end = min(f.offset + f.length, len(resps[k].body))
            var piece = List[UInt8]()
            if f.offset < end:
                piece.extend(Span(resps[k].body)[f.offset : end])
            resps[k].body = List[UInt8]()
            bufs.append(piece^)
        var alone = List[List[UInt8]]()
        var at = len(plan.fetches)
        for k in range(len(ranges)):
            if plan.group[k] >= 0:
                continue
            if not is_suffix(ranges[k]):
                alone.append(List[UInt8]())
                continue
            if resps[at].status == 412:
                alone.append(List[UInt8]())
            else:
                alone.append(suffix_body(resps[at], ranges[k].length, what))
            at += 1
        answers = resps^
        return assemble_parts(plan, ranges, bufs^, alone^)


@fieldwise_init
struct HttpOutputFile(Copyable, Movable):
    """A write-only file behind a single `PUT`.

    Only usable where a plain `PUT` to a URL means "store this object" — a
    presigned S3 upload URL, GCS's XML endpoint with a bearer token, an Azure
    blob URL with a SAS token. It is not a general HTTP writer, because HTTP
    itself has no create-versus-overwrite distinction: `create` is implemented
    as "check, then write", which is racy and says so.
    """

    var url: String
    var client: HttpClient
    var headers: List[Header]

    def __init__(out self, var url: String, var headers: List[Header]):
        self.url = url^
        self.client = HttpClient()
        self.headers = headers^

    def location(self) -> String:
        return self.url

    def exists(self) raises -> Bool:
        return HttpInputFile(
            self.url, self.client.copy(), self.headers.copy()
        ).exists()

    def create(self, data: Span[UInt8, _]) raises:
        if self.exists():
            raise Error("objectstore.httpio: " + self.url + " already exists")
        self.overwrite(data)

    def overwrite(self, data: Span[UInt8, _]) raises:
        var r = self.client.put(self.url, data, self.headers.copy())
        r.raise_for_status("objectstore.httpio: PUT " + self.url)


def http_delete(url: String, headers: List[Header], client: HttpClient) raises:
    var r = client.delete(url, headers.copy())
    if not r.ok() and r.status != 404:
        r.raise_for_status("objectstore.httpio: DELETE " + url)
