"""objectstore's transport over evloop (magmalake/evloop.mojo).

evloop is flare's reactor and futures (github.com/ehsanmok/flare, MIT, Ehsan
M. Kermani) taken out of its HTTP server, plus a small HTTP/1.1 client and
TLS over OpenSSL 3 loaded with `dlopen`. Here, every request is an evloop
`HttpCall`, and a batch is one `JoinAll` that keeps `max_parallel` of them in
flight on one thread.

What maps to what:

| objectstore              | here                                                |
|--------------------------|-----------------------------------------------------|
| `SHARED_POOL`            | a free list of `evloop.http.HttpPool`s: a thread    |
|                          | takes one per request or batch and puts it back, so |
|                          | threads never share one, and its keep-alive         |
|                          | connections serve whichever thread takes it next    |
| `new_connection_pool`    | one dedicated `HttpPool`                            |
| `pool_stats`             | requests made, connections opened                   |
| `request_many`           | `JoinAll[Try[Timeout[HttpCall]]]`, `max_parallel`   |
|                          | in flight at once; a failed request is `None`       |
| `timeout_ms`             | `Timeout` around each call: the whole request       |
| `verify_tls=False`       | a pool whose `TlsConnector` skips verification      |
| `follow_redirects`       | followed here, at most 5 hops (evloop never does)   |
| the SigV4 clock          | `clock_gettime(CLOCK_REALTIME)`                     |
| IMDSv2 credentials       | the same three requests the shim makes, cached      |
|                          | until five minutes before they expire               |

Each call runs on a fresh `evloop.Executor` on the calling thread: evloop's
wakers belong to the thread that made the executor, and an executor costs a
few syscalls, small beside a network round trip.

Every request sends no Accept-Encoding and decodes nothing (an object store
serves bytes, and a decoded body would not match its Content-Length or its
Range), and sends no Content-Type unless the caller gives one.
"""

from std.atomic import Atomic
from std.collections import Dict
from std.ffi import _Global, external_call
from std.os import getenv

from evloop import JoinAll, Timeout, Try, block_on
from evloop.http import (
    Header as EHeader,
    HttpCall,
    HttpPool,
    HttpRequest,
    HttpResponse,
)
from evloop.tls import TlsConnector

from objectstore.http import (
    BATCH_POOL,
    BatchRequest,
    Header,
    HttpBackend,
    Response,
    SHARED_POOL,
    install_backend,
)

comptime _MAX_REDIRECTS = 5


struct _Pooled(Movable):
    var pool: HttpPool
    var verify: Bool

    def __init__(out self, verify: Bool) raises:
        self.verify = verify
        if verify:
            self.pool = HttpPool()
        else:
            self.pool = HttpPool(tls=TlsConnector(verify=False))


struct _State(Movable):
    var lock: Int64
    var free: List[_Pooled]
    var private: Dict[Int, Int]
    """pool id -> index into `dedicated`"""
    var dedicated: List[_Pooled]
    var next_pool: Int
    var stats: Dict[Int, Tuple[Int, Int]]
    """pool id (SHARED_POOL, BATCH_POOL or a private one) -> (requests, connects)"""
    var imds_known: Bool
    var imds_endpoint: String
    var imds_blob: String
    var imds_refresh: Int

    def __init__(out self):
        self.lock = 0
        self.free = List[_Pooled]()
        self.private = Dict[Int, Int]()
        self.dedicated = List[_Pooled]()
        self.next_pool = 1
        self.stats = Dict[Int, Tuple[Int, Int]]()
        self.imds_known = False
        self.imds_endpoint = ""
        self.imds_blob = ""
        self.imds_refresh = 0


def _new_state() -> _State:
    return _State()


comptime _STATE = _Global["objectstore_evloop_state", _new_state]


def _lock() raises:
    var st = _STATE.get_or_create_ptr()
    while True:
        var expected = Int64(0)
        if Atomic[Int64].compare_exchange(
            Pointer(to=st[].lock), expected, Int64(1)
        ):
            return


def _unlock() raises:
    var st = _STATE.get_or_create_ptr()
    Atomic[Int64].store(Pointer(to=st[].lock), Int64(0))


def _count(pool: Int, requests: Int, connects: Int) raises:
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    var cur = st.stats.get(pool, Tuple(0, 0))
    st.stats[pool] = Tuple(cur[0] + requests, cur[1] + connects)
    _unlock()


def _checkout(verify: Bool) raises -> _Pooled:
    """A pooled `HttpPool` with this TLS setting, or a new one."""
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    for k in range(len(st.free) - 1, -1, -1):
        if st.free[k].verify == verify:
            var p = st.free.pop(k)
            _unlock()
            return p^
    _unlock()
    return _Pooled(verify)


def _checkin(var p: _Pooled) raises:
    _lock()
    _STATE.get_or_create_ptr()[].free.append(p^)
    _unlock()


def _request_of(
    method: String,
    url: String,
    headers: List[Header],
    var body: List[UInt8],
    range_start: Int,
    range_end: Int,
) raises -> HttpRequest:
    var hs = List[EHeader]()
    for k in range(len(headers)):
        hs.append(EHeader(headers[k].name, headers[k].value))
    if range_start >= 0:
        var r = "bytes=" + String(range_start) + "-"
        if range_end >= 0:
            r += String(range_end)
        hs.append(EHeader("Range", r))
    return HttpRequest(method, url, hs^, body^)


def _convert(var resp: HttpResponse) -> Response:
    var hs = List[Header]()
    for k in range(len(resp.headers)):
        hs.append(Header(resp.headers[k].name, resp.headers[k].value))
    var body = List[UInt8]()
    swap(body, resp.body)
    return Response(resp.status, hs^, body^)


def _send(
    pool: HttpPool, var req: HttpRequest, timeout_ms: Int
) raises -> HttpResponse:
    if timeout_ms > 0:
        return block_on(Timeout[HttpCall](HttpCall(pool, req^), timeout_ms))
    return block_on(HttpCall(pool, req^))


def _resolve_location(base: String, location: String) -> String:
    """`location` made absolute against `base` (absolute, or a path)."""
    if location.startswith("http://") or location.startswith("https://"):
        return location
    var scheme_end = base.find("://").or_else(-1)
    if scheme_end < 0:
        return location
    var path_start = base.find("/", scheme_end + 3).or_else(base.byte_length())
    var origin = String(base[byte=:path_start])
    if location.startswith("/"):
        return origin + location
    var last = base.rfind("/").or_else(path_start)
    if last < path_start:
        return origin + "/" + location
    return String(base[byte = : last + 1]) + location


def _with_redirects(
    pool: HttpPool,
    method: String,
    url: String,
    headers: List[Header],
    body: List[UInt8],
    range_start: Int,
    range_end: Int,
    timeout_ms: Int,
    follow_redirects: Bool,
) raises -> HttpResponse:
    var m = method
    var u = url
    var b = body.copy()
    for _ in range(_MAX_REDIRECTS + 1):
        var resp = _send(
            pool,
            _request_of(m, u, headers, b.copy(), range_start, range_end),
            timeout_ms,
        )
        var s = resp.status
        var redirect = s == 301 or s == 302 or s == 303 or s == 307 or s == 308
        var loc = resp.header("location")
        if not follow_redirects or not redirect or not loc:
            return resp^
        u = _resolve_location(u, loc)
        if s == 303 or ((s == 301 or s == 302) and m == "POST"):
            m = "GET"
            b = List[UInt8]()
    raise Error(
        "objectstore_evloop: more than "
        + String(_MAX_REDIRECTS)
        + " redirects from "
        + url
    )


def _request(
    pool: Int,
    method: String,
    url: String,
    headers: List[Header],
    body_addr: Int,
    body_len: Int,
    range_start: Int,
    range_end: Int,
    timeout_ms: Int,
    follow_redirects: Bool,
    verify_tls: Bool,
) raises -> Response:
    var body = List[UInt8]()
    if body_len > 0:
        var p = Pointer[UInt8, ImmUntrackedOrigin](
            unsafe_from_address=body_addr
        )
        body.extend(
            Span[UInt8, ImmUntrackedOrigin](unsafe_ptr=p, length=body_len)
        )
    if pool != SHARED_POOL:
        _lock()
        ref st = _STATE.get_or_create_ptr()[]
        if pool not in st.private:
            _unlock()
            raise Error("objectstore_evloop: unknown pool " + String(pool))
        # A private pool belongs to one thread at a time (objectstore.http);
        # HttpPool is a shared handle, so this copy is the same pool.
        var hp = st.dedicated[st.private[pool]].pool
        _unlock()
        var before = hp.stats()[0]
        var got: Optional[HttpResponse] = None
        var failure = String()
        try:
            got = _with_redirects(
                hp,
                method,
                url,
                headers,
                body,
                range_start,
                range_end,
                timeout_ms,
                follow_redirects,
            )
        except e:
            failure = String(e)
        _count(pool, 1, hp.stats()[0] - before)
        if not got:
            raise Error(failure)
        return _convert(got.take())
    var c = _checkout(verify_tls)
    var before = c.pool.stats()[0]
    var got: Optional[HttpResponse] = None
    var failure = String()
    try:
        got = _with_redirects(
            c.pool,
            method,
            url,
            headers,
            body,
            range_start,
            range_end,
            timeout_ms,
            follow_redirects,
        )
    except e:
        failure = String(e)
    _count(SHARED_POOL, 1, c.pool.stats()[0] - before)
    _checkin(c^)
    if not got:
        raise Error(failure)
    return _convert(got.take())


def _request_many(
    reqs: List[BatchRequest],
    timeout_ms: Int,
    verify_tls: Bool,
    max_parallel: Int,
) raises -> List[Optional[Response]]:
    """All of them on one thread, `max_parallel` in flight at once."""
    var c = _checkout(verify_tls)
    var before = c.pool.stats()[0]
    var calls = List[Try[Timeout[HttpCall]]](capacity=len(reqs))
    for k in range(len(reqs)):
        ref r = reqs[k]
        calls.append(
            Try[Timeout[HttpCall]](
                Timeout[HttpCall](
                    HttpCall(
                        c.pool,
                        _request_of(
                            r.method,
                            r.url,
                            r.headers,
                            List[UInt8](),
                            r.range_start,
                            r.range_end,
                        ),
                    ),
                    timeout_ms if timeout_ms > 0 else 1 << 40,
                )
            )
        )
    var got = block_on(
        JoinAll[Try[Timeout[HttpCall]]](calls^, limit=max(max_parallel, 1))
    )
    _count(BATCH_POOL, len(reqs), c.pool.stats()[0] - before)
    _checkin(c^)
    var out = List[Optional[Response]](capacity=len(got))
    for k in range(len(got)):
        if got[k]:
            out.append(_convert(got[k].take()))
        else:
            out.append(None)
    return out^


def _pool_new() raises -> Int:
    var p = _Pooled(True)
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    var id = st.next_pool
    st.next_pool += 1
    st.private[id] = len(st.dedicated)
    st.dedicated.append(p^)
    _unlock()
    return id


def _pool_free(pool: Int) raises:
    """Closes the pool's connections. The slot stays allocated (indices into
    `dedicated` must not move)."""
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    if pool in st.private:
        var idx = st.private.pop(pool)
        st.dedicated[idx] = _Pooled(True)  # the old pool's sockets close
    _unlock()


def _stats(pool: Int) raises -> Tuple[Int, Int]:
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    var got = st.stats.get(pool, Tuple(0, 0))
    _unlock()
    return got


def _reset_stats(pool: Int) raises:
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    st.stats[pool] = Tuple(0, 0)
    _unlock()


def _epoch_now() raises -> Int:
    # CLOCK_REALTIME, declared as objectstore's blockcache declares it: Mojo
    # allows one signature per C symbol in a program.
    var ts = SIMD[DType.int64, 2](0)
    _ = external_call["clock_gettime", Int32](Int32(0), Pointer(to=ts))
    return Int(ts[0])


def _version() raises -> String:
    return String(
        "evloop (magmalake/evloop.mojo: flare's reactor, HTTP/1.1, OpenSSL 3"
        " via dlopen)"
    )


def _iso8601_epoch(s: String) -> Int:
    """`2026-11-13T18:04:05Z` -> epoch seconds; 0 when malformed."""
    var b = s.as_bytes()
    if len(b) < 19:
        return 0

    def num(b: Span[UInt8, _], at: Int, n: Int) -> Int:
        var v = 0
        for k in range(at, at + n):
            if b[k] < 48 or b[k] > 57:
                return -1
            v = v * 10 + Int(b[k] - 48)
        return v

    var y = num(b, 0, 4)
    var mo = num(b, 5, 2)
    var d = num(b, 8, 2)
    var hh = num(b, 11, 2)
    var mi = num(b, 14, 2)
    var ss = num(b, 17, 2)
    if y < 0 or mo < 1 or d < 1 or hh < 0 or mi < 0 or ss < 0:
        return 0
    # Days from civil (Howard Hinnant's algorithm).
    var yy = y - 1 if mo <= 2 else y
    var era = yy // 400
    var yoe = yy - era * 400
    var mp = mo + 9 if mo <= 2 else mo - 3
    var doy = (153 * mp + 2) // 5 + d - 1
    var doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    var days = era * 146097 + doe - 719468
    return days * 86400 + hh * 3600 + mi * 60 + ss


def _json_field(doc: String, key: String) -> String:
    """The string value of `"key": "..."` in a flat JSON object (IMDS's
    credential document), or `""`."""
    var at = doc.find('"' + key + '"').or_else(-1)
    if at < 0:
        return String()
    var colon = doc.find(":", at).or_else(-1)
    if colon < 0:
        return String()
    var q1 = doc.find('"', colon).or_else(-1)
    if q1 < 0:
        return String()
    var q2 = doc.find('"', q1 + 1).or_else(-1)
    if q2 < 0:
        return String()
    return String(doc[byte = q1 + 1 : q2])


def _imds(
    pool: HttpPool, method: String, url: String, var headers: List[EHeader]
) raises -> HttpResponse:
    return block_on(
        Timeout[HttpCall](
            HttpCall(pool, HttpRequest(method, url, headers^)), 2000
        )
    )


def _imds_fetch(endpoint: String) raises -> Tuple[String, Int]:
    """IMDSv2: a session token, the role's name, its credentials."""
    var pool = HttpPool()
    var th = List[EHeader]()
    th.append(EHeader("X-aws-ec2-metadata-token-ttl-seconds", "21600"))
    var tok = _imds(pool, "PUT", endpoint + "/latest/api/token", th^)
    if tok.status != 200 or len(tok.body) == 0:
        return Tuple(String(), 0)
    var token_value = tok.text()
    var base = endpoint + "/latest/meta-data/iam/security-credentials/"
    var auth = List[EHeader]()
    auth.append(EHeader("X-aws-ec2-metadata-token", token_value))
    var role = _imds(pool, "GET", base, auth.copy())
    if role.status != 200:
        return Tuple(String(), 0)
    var name = String(role.text().split("\n")[0].strip())
    if name.byte_length() == 0 or name.byte_length() > 256:
        return Tuple(String(), 0)
    var creds = _imds(pool, "GET", base + name, auth^)
    if creds.status != 200:
        return Tuple(String(), 0)
    var doc = creds.text()
    var akid = _json_field(doc, "AccessKeyId")
    var secret = _json_field(doc, "SecretAccessKey")
    var token = _json_field(doc, "Token")
    var expiry = _iso8601_epoch(_json_field(doc, "Expiration"))
    if akid == "" or secret == "" or token == "" or expiry == 0:
        return Tuple(String(), 0)
    return Tuple(
        akid + "\n" + secret + "\n" + token + "\n" + String(expiry), expiry
    )


def _instance_credentials() raises -> String:
    """As the shim's `os_imds_credentials`: cached per process, "none"
    included, until five minutes before expiry or an endpoint change."""
    var disabled = getenv("AWS_EC2_METADATA_DISABLED", "").lower()
    if disabled == "true" or disabled == "1":
        return String()
    var endpoint = getenv(
        "AWS_EC2_METADATA_SERVICE_ENDPOINT", "http://169.254.169.254"
    )
    if endpoint.endswith("/"):
        var trimmed = String(endpoint[byte = 0 : endpoint.byte_length() - 1])
        endpoint = trimmed^
    var now = _epoch_now()
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    var stale = (
        not st.imds_known
        or st.imds_endpoint != endpoint
        or (st.imds_blob != "" and now >= st.imds_refresh)
    )
    if not stale:
        var blob = st.imds_blob
        _unlock()
        return blob^
    _unlock()
    var got = Tuple(String(), 0)
    try:
        got = _imds_fetch(endpoint)
    except:
        pass
    _lock()
    ref st2 = _STATE.get_or_create_ptr()[]
    st2.imds_known = True
    st2.imds_endpoint = endpoint
    st2.imds_blob = got[0]
    st2.imds_refresh = got[1] - 300
    _unlock()
    return got[0]


def install() raises:
    """Routes all of objectstore's HTTP through evloop (see the module
    docstring). Call once, before the first request."""
    install_backend(
        HttpBackend(
            String("evloop"),
            _request,
            _request_many,
            _pool_new,
            _pool_free,
            _stats,
            _reset_stats,
            _epoch_now,
            _instance_credentials,
            _version,
        )
    )
