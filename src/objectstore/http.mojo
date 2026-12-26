"""`objectstore.http` — an HTTP/HTTPS client over evloop.

The transport is [evloop](https://github.com/magmalake/evloop.mojo): flare's
reactor and futures, an HTTP/1.1 client, and TLS through OpenSSL 3, which is
loaded with `dlopen` at the first https request. It is Mojo all the way down
to the socket calls, so there is no C to build. `_transport.mojo` holds it;
this module is the public API, the retries and the headers.

**Certificates.** Chains are checked against OpenSSL's default CA paths: the
environment's bundle (conda's `ca-certificates`), or `SSL_CERT_FILE` and
`SSL_CERT_DIR` when set. The name must match too. `verify_tls=False` turns
both off.

**Proxies.** Not supported: `http_proxy`, `https_proxy` and `all_proxy` are
not used, and a request that fails while one of them applies says so.

**Connection reuse.** A second request to the same host reuses its TCP and
TLS session instead of shaking hands again — the difference between ~2.9 ms
and ~0.2 ms per range read on loopback. A connection idle for 15 s is not
reused. Requests go to a process-wide pool by default; `new_connection_pool`
hands out a private one for a caller that wants its connections kept apart.

**Threads.** Requests can be made from several threads at once: each takes a
set of connections from the shared pool for the length of a request or batch
and puts it back, so a thread that exits leaves its connections to the next
one. A private pool belongs to one thread at a time.

**Batches.** `request_many` sends several requests at once and returns when
all have answered, on one thread. A ranged read of a Parquet file is mostly
waiting for first bytes, so overlapping the waits is most of the speed there
is to have.

**Retries.** Transport failures, 429 and most 5xx are retried with exponential
backoff and jitter, but only for requests that can safely be repeated — see
`RetryPolicy`. A response that is *returned* is never retried behind the
caller's back on a method the server might have already acted on.

**Other transports.** A program can install its own once, before its first
request, with `install_backend`: then requests, batches, pools, their stats,
the clock SigV4 signs with and the instance-role lookup all go through it.
"""

from std.ffi import _Global
from std.time import monotonic, sleep

from evloop.http import Header as EHeader, HttpRequest, HttpResponse

from . import _transport


comptime DEFAULT_MAX_PARALLEL = 16
"""Requests a batch keeps in flight at once, on as many connections. The Rust
Iceberg reader keeps 10 range reads in flight per file; S3 serves each
connection at roughly 100 MB/s, so 16 covers a node's share of bandwidth
without opening sockets by the hundred."""

comptime DEFAULT_TIMEOUT_MS = 30000
"""Total request deadline. Range reads of a Parquet footer are small; a 20 MB
object over a slow link is not, so this is generous rather than tight."""


# ---------------------------------------------------------------------------
# Pluggable transport
# ---------------------------------------------------------------------------

comptime RequestFn = def(
    Int, String, String, List[Header], Int, Int, Int, Int, Int, Bool, Bool
) thin raises -> Response
"""`(pool, method, url, headers, body_addr, body_len, range_start, range_end,
timeout_ms, follow_redirects, verify_tls)`: one request, no retries (the
caller retries). Raises on transport failure only."""
comptime BatchFn = def(List[BatchRequest], Int, Bool, Int) thin raises -> List[
    Optional[Response]
]
"""`(requests, timeout_ms, verify_tls, max_parallel)`: `None` for a request
that failed in transport."""
comptime PoolNewFn = def() thin raises -> Int
comptime PoolFn = def(Int) thin raises -> None
comptime StatsFn = def(Int) thin raises -> Tuple[Int, Int]
comptime EpochFn = def() thin raises -> Int
comptime TextFn = def() thin raises -> String

comptime BATCH_POOL = _transport.BATCHES
"""Passed to a backend's `stats`/`reset_stats` for the batch counters."""


@fieldwise_init
struct HttpBackend(Copyable, Movable):
    """A transport other than the built-in one: see `install_backend`."""

    var name: String
    var request: RequestFn
    var request_many: BatchFn
    var pool_new: PoolNewFn
    var pool_free: PoolFn
    var stats: StatsFn
    """`(requests, connections)` for a pool, or for batches (`BATCH_POOL`)."""
    var reset_stats: PoolFn
    var epoch_now: EpochFn
    """Seconds since the Unix epoch, for SigV4."""
    var instance_credentials: TextFn
    """As `instance_credentials_blob`."""
    var version: TextFn
    """What `backend_version` answers."""


struct _BackendSlot(Movable):
    var backend: Optional[HttpBackend]

    def __init__(out self):
        self.backend = None


def _no_backend() -> _BackendSlot:
    return _BackendSlot()


comptime _BACKEND = _Global["objectstore_http_backend", _no_backend]


def install_backend(var backend: HttpBackend) raises:
    """Routes every request of this process through `backend`.

    Call it once, before the first request and before starting threads:
    the slot is read without a lock.
    """
    _BACKEND.get_or_create_ptr()[].backend = backend^


def _backend() raises -> ref[MutUnsafeUntrackedOrigin] Optional[HttpBackend]:
    # Works around a crash in Mojo 1.3.0.dev2026111805: a program whose first
    # use of `Optional[HttpBackend]` comes before any use of
    # `List[Optional[Response]]` (the return type of `BatchFn`) segfaults the
    # compiler. Naming the list here first keeps every importer building. An
    # empty List allocates nothing.
    _ = List[Optional[Response]]()
    return _BACKEND.get_or_create_ptr()[].backend


def _use_builtin() raises:
    """Undoes `install_backend`."""
    _BACKEND.get_or_create_ptr()[].backend = None


def backend_name() raises -> String:
    """`"evloop"`, or the installed backend's name."""
    ref b = _backend()
    if b:
        return b.value().name
    return String("evloop")


def backend_version() raises -> String:
    """One line on the transport in use, for a program's `version` output."""
    ref b = _backend()
    if b:
        return b.value().version()
    return String("evloop (HTTP/1.1, TLS over OpenSSL 3)")


comptime SHARED_POOL = _transport.SHARED
"""The process-wide connection pool, which is what every `HttpClient` uses
unless it is given one of its own."""


# ---------------------------------------------------------------------------
# Connection pools
# ---------------------------------------------------------------------------


def new_connection_pool() raises -> Int:
    """A private pool: its own connections, shared with no other client.

    Returns an opaque handle to pass as `HttpClient.pool`. **The caller owns
    it** and must call `free_connection_pool`; there is no destructor here
    because `HttpClient` is `Copyable`: every copy names the same pool. Most callers want `SHARED_POOL`.
    """
    ref b = _backend()
    if b:
        return b.value().pool_new()
    return _transport.pool_new()


def free_connection_pool(pool: Int) raises:
    """Closes a pool from `new_connection_pool` and its live connections."""
    if pool == SHARED_POOL:
        return
    ref b = _backend()
    if b:
        b.value().pool_free(pool)
        return
    _transport.pool_free(pool)


def pool_stats(pool: Int = SHARED_POOL) raises -> Tuple[Int, Int]:
    """`(requests, connections)` for a pool since the last `reset_pool_stats`.

    `connections` is how many sockets were opened, so reuse is the observation
    that it stays at 1 while `requests` climbs — which is how the tests prove
    it rather than inferring it from a stopwatch. `SHARED_POOL`'s counts are
    every thread's together.
    """
    ref b = _backend()
    if b:
        return b.value().stats(pool)
    return _transport.pool_stats(pool)


def reset_pool_stats(pool: Int = SHARED_POOL) raises:
    ref b = _backend()
    if b:
        b.value().reset_stats(pool)
        return
    _transport.reset_pool_stats(pool)


def instance_credentials_blob() raises -> String:
    """The EC2 instance role's credentials (IMDSv2), as
    `access-key-id\\nsecret\\ntoken\\nexpiry-epoch`, or `""` when there are none.

    The answer is cached for the process, "none" included, so this is cheap
    to call per request.
    """
    ref b = _backend()
    if b:
        return b.value().instance_credentials()
    return _transport.instance_credentials()


# ---------------------------------------------------------------------------
# Headers
# ---------------------------------------------------------------------------


@fieldwise_init
struct Header(Copyable, Movable, Writable):
    """One `Name: Value` pair. Names are compared case-insensitively."""

    var name: String
    var value: String

    def write_to(self, mut writer: Some[Writer]):
        writer.write(self.name, ": ", self.value)


def _ascii_lower(s: String) -> String:
    var out = List[UInt8]()
    var b = s.as_bytes()
    for k in range(len(b)):
        var c = b[k]
        if c >= 65 and c <= 90:
            c += 32
        out.append(c)
    return String(StringSpan(unsafe_from_utf8=Span(out)))


def _trim(s: String) -> String:
    var b = s.as_bytes()
    var i = 0
    var j = len(b)
    while i < j and (b[i] == 32 or b[i] == 9 or b[i] == 13 or b[i] == 10):
        i += 1
    while j > i and (
        b[j - 1] == 32 or b[j - 1] == 9 or b[j - 1] == 13 or b[j - 1] == 10
    ):
        j -= 1
    if i >= j:
        return String("")
    return String(StringSpan(unsafe_from_utf8=Span(b)[i:j]))


# ---------------------------------------------------------------------------
# Retries
# ---------------------------------------------------------------------------


@fieldwise_init
struct RetryPolicy(Copyable, Movable):
    """When to try again, and how long to wait first.

    Defaults: three retries (four attempts), 100 ms doubling to a 20 s ceiling,
    and **idempotent requests only**. `POST` is retried only when the caller
    has said the server can deduplicate it by supplying an `Idempotency-Key`
    header — which is exactly what an Iceberg REST commit does, and why the
    header is the trigger rather than a flag on the client.
    """

    var max_retries: Int
    """Attempts *after* the first. 0 disables retrying entirely."""
    var base_delay_ms: Int
    var max_delay_ms: Int
    var retry_non_idempotent: Bool
    """Escape hatch for a caller that knows its `POST` is safe to repeat and
    cannot add a header. Off, because guessing wrong duplicates a write."""

    def __init__(out self):
        self.max_retries = 3
        self.base_delay_ms = 100
        self.max_delay_ms = 20000
        self.retry_non_idempotent = False

    @staticmethod
    def none() -> Self:
        """One request, one answer — the 0.1.x behaviour."""
        var p = Self()
        p.max_retries = 0
        return p^


def is_idempotent(method: String, headers: List[Header]) -> Bool:
    """RFC 9110 idempotency, plus the `Idempotency-Key` convention.

    `GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS` and `TRACE` are idempotent by
    definition: repeating one cannot commit a second effect. `POST` and
    `PATCH` are not, so they are only repeatable when the request carries a
    key the server can deduplicate on.
    """
    if method == "POST" or method == "PATCH":
        for k in range(len(headers)):
            if _ascii_lower(headers[k].name) == "idempotency-key":
                return True
        return False
    return True


def retryable_status(status: Int) -> Bool:
    """429 and 5xx, except the two that mean "never, no matter how often".

    501 Not Implemented and 505 HTTP Version Not Supported are permanent facts
    about the server; retrying them is pure latency.
    """
    if status == 429:
        return True
    if status == 501 or status == 505:
        return False
    return status >= 500 and status < 600


comptime S3_RETRYABLE_CODES = 2


def s3_retryable_error(body: Span[UInt8, _]) -> Bool:
    """S3's two "come back later" errors, which arrive with unhelpful statuses.

    `SlowDown` is throttling and `RequestTimeout` means the server gave up
    waiting on the body; AWS returns the latter as a **400**, so status alone
    would call it permanent. Only the first bytes are inspected, and only for
    a response that already failed, so this never touches an object body.
    """
    var n = len(body)
    if n > 1024:
        n = 1024
    var head = String(StringSpan(unsafe_from_utf8=Span(body)[0:n]))
    if "<Code>SlowDown</Code>" in head:
        return True
    return "<Code>RequestTimeout</Code>" in head


def backoff_delay_ms(policy: RetryPolicy, attempt: Int) -> Int:
    """Exponential backoff with jitter: half the window fixed, half random.

    `attempt` counts from 1. Full jitter would sometimes retry instantly and
    hammer a server that is already asking for room; half is the usual
    compromise. The jitter source is the monotonic clock's low bits — there is
    no RNG in reach here, and a retry schedule does not need a good one.
    """
    var window = policy.base_delay_ms
    for _ in range(attempt - 1):
        if window >= policy.max_delay_ms:
            break
        window *= 2
    if window > policy.max_delay_ms:
        window = policy.max_delay_ms
    if window <= 1:
        return window
    var half = window // 2
    var jitter = Int(monotonic()) % (half + 1)
    if jitter < 0:
        jitter = -jitter
    return half + jitter


# ---------------------------------------------------------------------------
# Response
# ---------------------------------------------------------------------------


struct Response(Copyable, Movable):
    """A completed HTTP response: status line, headers, and the whole body."""

    var status: Int
    var headers: List[Header]
    var body: List[UInt8]

    def __init__(
        out self, status: Int, var headers: List[Header], var body: List[UInt8]
    ):
        self.status = status
        self.headers = headers^
        self.body = body^

    def ok(self) -> Bool:
        return self.status >= 200 and self.status < 300

    def header(self, name: String) -> String:
        """The first value for `name` (case-insensitive), or `""`."""
        var want = _ascii_lower(name)
        for k in range(len(self.headers)):
            if _ascii_lower(self.headers[k].name) == want:
                return self.headers[k].value
        return String("")

    def has_header(self, name: String) -> Bool:
        var want = _ascii_lower(name)
        for k in range(len(self.headers)):
            if _ascii_lower(self.headers[k].name) == want:
                return True
        return False

    def text(self) -> String:
        return String(StringSpan(unsafe_from_utf8=Span(self.body)))

    def body_excerpt(self, limit: Int = 256) -> String:
        """The first `limit` bytes of the body, for error messages.

        S3 and Iceberg REST both answer errors with a short XML or JSON
        document; truncating keeps a raised `Error` readable when the body is
        a 20 MB object instead.
        """
        var n = len(self.body)
        if n > limit:
            n = limit
        var s = String(StringSpan(unsafe_from_utf8=Span(self.body)[0:n]))
        if len(self.body) > limit:
            s += "…"
        return s^

    def raise_for_status(self, what: String) raises:
        if not self.ok():
            raise Error(
                what
                + ": HTTP "
                + String(self.status)
                + " "
                + self.body_excerpt()
            )


def suffix_range_header(n: Int) -> Header:
    """`Range: bytes=-n`, RFC 9110's "the last `n` bytes". The transports
    spell only `start-end` and `start-` ranges, so this one is a header."""
    return Header("Range", "bytes=-" + String(n))


def suffix_body(mut r: Response, n: Int, what: String) raises -> List[UInt8]:
    """The last `n` bytes from the answer to a suffix-range `GET`: the body
    of a 206, the tail of a 200 from a server that ignored the `Range`, and
    nothing for a 416, which is how S3 answers it on an empty object. An
    object shorter than `n` comes back whole, as HTTP has it. The body is
    taken out of `r`; its status and headers stay."""
    if r.status == 416:
        return List[UInt8]()
    r.raise_for_status(what)
    if r.status == 206 or len(r.body) <= n:
        var body = List[UInt8]()
        swap(body, r.body)
        return body^
    var out = List[UInt8](capacity=n)
    out.extend(Span(r.body)[len(r.body) - n : len(r.body)])
    return out^


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


def evloop_request(
    method: String,
    url: String,
    headers: List[Header],
    var body: List[UInt8],
    range_start: Int,
    range_end: Int,
) raises -> HttpRequest:
    """The library's request shape as an evloop `HttpRequest`.

    Nothing is added that a store could misread: no Accept-Encoding (a
    decoded body would not match its Content-Length or its Range) and no
    Content-Type the caller didn't give (S3 folds a form POST's body into the
    request it verifies).
    """
    var hs = List[EHeader](capacity=len(headers) + 3)
    var agent = False
    var accept = False
    for k in range(len(headers)):
        var name = headers[k].name
        var value = _trim(headers[k].value)
        if _breaks_line(name) or _breaks_line(value):
            raise Error("header " + repr(name) + " has a line break in it")
        var lower = _ascii_lower(name)
        agent = agent or lower == "user-agent"
        accept = accept or lower == "accept"
        hs.append(EHeader(name, value))
    if not agent:
        hs.append(EHeader("User-Agent", "objectstore.mojo"))
    if not accept:
        hs.append(EHeader("Accept", "*/*"))
    if range_start >= 0:
        var r = "bytes=" + String(range_start) + "-"
        if range_end >= 0:
            r += String(range_end)
        hs.append(EHeader("Range", r))
    return HttpRequest(method, _transport.checked_url(url), hs^, body^)


def _breaks_line(s: String) -> Bool:
    for b in s.as_bytes():
        if b == 13 or b == 10 or b == 0:
            return True
    return False


def from_evloop(var resp: HttpResponse) -> Response:
    var hs = List[Header](capacity=len(resp.headers))
    for k in range(len(resp.headers)):
        hs.append(Header(resp.headers[k].name, resp.headers[k].value))
    var body = List[UInt8]()
    swap(body, resp.body)
    return Response(resp.status, hs^, body^)


@fieldwise_init
struct BatchRequest(Copyable, Movable):
    """One request of a batch: a `GET` or `HEAD`, optionally ranged.

    `expect_len` is the body length to expect when known, else 0: a hint for a
    backend. The built-in one sizes buffers from Content-Length.
    """

    var method: String
    var url: String
    var headers: List[Header]
    var range_start: Int
    var range_end: Int
    var expect_len: Int

    @staticmethod
    def get(
        var url: String,
        var headers: List[Header] = List[Header](),
        range_start: Int = -1,
        range_end: Int = -1,
    ) -> Self:
        var expect = (
            range_end - range_start + 1 if range_start >= 0
            and range_end >= range_start else 0
        )
        return Self("GET", url^, headers^, range_start, range_end, expect)


def _run_batch(
    reqs: List[BatchRequest],
    timeout_ms: Int,
    verify_tls: Bool,
    max_parallel: Int,
) raises -> List[Optional[Response]]:
    """Every request at once; `None` for one that failed in transport."""
    var ereqs = List[HttpRequest](capacity=len(reqs))
    for k in range(len(reqs)):
        ref r = reqs[k]
        ereqs.append(
            evloop_request(
                r.method,
                r.url,
                r.headers,
                List[UInt8](),
                r.range_start,
                r.range_end,
            )
        )
    var got = _transport.request_many(
        ereqs^, timeout_ms, verify_tls, max_parallel
    )
    var out = List[Optional[Response]](capacity=len(got))
    for k in range(len(got)):
        if got[k]:
            out.append(from_evloop(got[k].take()))
        else:
            out.append(None)
    return out^


def batch_stats() raises -> Tuple[Int, Int]:
    """`(requests, connections)` for batches since `reset_batch_stats`: the
    connections stay few while requests climb, because batches reuse them."""
    ref b = _backend()
    if b:
        return b.value().stats(BATCH_POOL)
    return _transport.pool_stats(BATCH_POOL)


def reset_batch_stats() raises:
    ref b = _backend()
    if b:
        b.value().reset_stats(BATCH_POOL)
        return
    _transport.reset_pool_stats(BATCH_POOL)


@fieldwise_init
struct HttpClient(Copyable, Movable):
    """An HTTP client over a persistent, reused connection.

    The client itself holds no socket: `pool` names a set of connections, and
    `SHARED_POOL` — the default — is the process-wide one. Two
    `HttpClient` values therefore share connections, which is what makes an
    Iceberg scan that opens a new `S3Client` per file cheap. With the default
    pool, threads may each make requests at once.

    Redirects are **off** by default: a presigned S3 URL carries its signature
    in the query string and must never be silently re-issued elsewhere.
    """

    var timeout_ms: Int
    var follow_redirects: Bool
    var verify_tls: Bool
    var pool: Int
    """`SHARED_POOL`, or a handle from `new_connection_pool()` that the caller
    is responsible for freeing."""
    var retry: RetryPolicy

    def __init__(out self):
        self.timeout_ms = DEFAULT_TIMEOUT_MS
        self.follow_redirects = False
        self.verify_tls = True
        self.pool = SHARED_POOL
        self.retry = RetryPolicy()

    def request(
        self,
        method: String,
        url: String,
        headers: List[Header] = List[Header](),
        body: Span[UInt8, _] = Span[UInt8, ImmUnsafeUntrackedOrigin](),
        range_start: Int = -1,
        range_end: Int = -1,
    ) raises -> Response:
        """Performs the request, retrying per `self.retry`.

        Raises only on *transport* failure — a 404 or a 500 comes back as a
        `Response` so the caller can decide. A retryable status that survives
        the last attempt is returned too: the caller sees the server's own
        answer rather than an invented error.
        """
        var repeatable = self.retry.retry_non_idempotent or is_idempotent(
            method, headers
        )
        var attempt = 0
        while True:
            try:
                var resp = self._send(
                    method, url, headers, body, range_start, range_end
                )
                if attempt >= self.retry.max_retries or not repeatable:
                    return resp^
                if not (
                    retryable_status(resp.status)
                    or (not resp.ok() and s3_retryable_error(Span(resp.body)))
                ):
                    return resp^
                attempt += 1
                sleep(Float64(backoff_delay_ms(self.retry, attempt)) / 1000.0)
            except e:
                # A transport failure — no response at all, so for an
                # idempotent request there is nothing to be inconsistent
                # about. This is also the case connection reuse makes more
                # likely: a pooled socket the server closed while it was idle.
                if attempt >= self.retry.max_retries or not repeatable:
                    raise e
                attempt += 1
                sleep(Float64(backoff_delay_ms(self.retry, attempt)) / 1000.0)

    def _send(
        self,
        method: String,
        url: String,
        headers: List[Header],
        body: Span[UInt8, _],
        range_start: Int,
        range_end: Int,
    ) raises -> Response:
        """One attempt, on the installed backend or the built-in one."""
        try:
            ref b = _backend()
            if b:
                return b.value().request(
                    self.pool,
                    method,
                    url,
                    headers,
                    Int(body.unsafe_ptr()) if len(body) > 0 else 0,
                    len(body),
                    range_start,
                    range_end,
                    self.timeout_ms,
                    self.follow_redirects,
                    self.verify_tls,
                )
            # `extend` copies a block; `List(span)` goes byte by byte.
            var owned = List[UInt8](capacity=len(body))
            owned.extend(body)
            return from_evloop(
                _transport.request(
                    self.pool,
                    evloop_request(
                        method, url, headers, owned^, range_start, range_end
                    ),
                    self.timeout_ms,
                    self.follow_redirects,
                    self.verify_tls,
                )
            )
        except e:
            raise Error(
                "objectstore.http: "
                + method
                + " "
                + url
                + " failed: "
                + String(e)
            )

    def request_many(
        self,
        reqs: List[BatchRequest],
        max_parallel: Int = DEFAULT_MAX_PARALLEL,
    ) raises -> List[Response]:
        """Every request in `reqs` at once, answers in the same order.

        Like `request`, a status comes back as a `Response` and only a
        transport failure raises. A request that failed in transport or got
        a retryable answer is tried again on its own, under `self.retry`.
        Batches are `GET`s and `HEAD`s, which are always safe to repeat.
        """
        var out = List[Response](capacity=len(reqs))
        if len(reqs) == 0:
            return out^
        if len(reqs) == 1:
            for k in range(len(reqs)):
                ref r = reqs[k]
                out.append(
                    self.request(
                        r.method,
                        r.url,
                        r.headers,
                        Span[UInt8, ImmUnsafeUntrackedOrigin](),
                        r.range_start,
                        r.range_end,
                    )
                )
            return out^
        var got: List[Optional[Response]]
        ref b = _backend()
        if b:
            got = b.value().request_many(
                reqs, self.timeout_ms, self.verify_tls, max_parallel
            )
        else:
            got = _run_batch(
                reqs, self.timeout_ms, self.verify_tls, max_parallel
            )
        for k in range(len(reqs)):
            var again = True
            if got[k]:
                ref resp = got[k].value()
                again = self.retry.max_retries > 0 and (
                    retryable_status(resp.status)
                    or (not resp.ok() and s3_retryable_error(Span(resp.body)))
                )
            if again:
                ref r = reqs[k]
                out.append(
                    self.request(
                        r.method,
                        r.url,
                        r.headers,
                        Span[UInt8, ImmUnsafeUntrackedOrigin](),
                        r.range_start,
                        r.range_end,
                    )
                )
            else:
                out.append(got[k].take())
        return out^

    def get(
        self,
        url: String,
        headers: List[Header] = List[Header](),
        range_start: Int = -1,
        range_end: Int = -1,
    ) raises -> Response:
        return self.request(
            "GET",
            url,
            headers,
            Span[UInt8, ImmUnsafeUntrackedOrigin](),
            range_start,
            range_end,
        )

    def head(
        self, url: String, headers: List[Header] = List[Header]()
    ) raises -> Response:
        return self.request("HEAD", url, headers)

    def put(
        self,
        url: String,
        body: Span[UInt8, _],
        headers: List[Header] = List[Header](),
    ) raises -> Response:
        return self.request("PUT", url, headers, body)

    def post(
        self,
        url: String,
        body: Span[UInt8, _],
        headers: List[Header] = List[Header](),
    ) raises -> Response:
        return self.request("POST", url, headers, body)

    def delete(
        self, url: String, headers: List[Header] = List[Header]()
    ) raises -> Response:
        return self.request("DELETE", url, headers)
