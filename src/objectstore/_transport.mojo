"""The built-in HTTP transport: evloop (magmalake/evloop.mojo) underneath
`objectstore.http` and `objectstore.aio`. Not a public module.

evloop is flare's reactor and futures (github.com/ehsanmok/flare, MIT, Ehsan
M. Kermani) taken out of its HTTP server, plus a small HTTP/1.1 client and
TLS over OpenSSL 3 loaded with `dlopen`. Every request is an evloop
`HttpCall`, and a batch is one `JoinAll` that keeps `max_parallel` of them in
flight on one thread.

This module speaks evloop's request and response types and imports nothing
from the rest of the library, so `http` can import it without a cycle.

| objectstore.http         | here                                                |
|--------------------------|-----------------------------------------------------|
| `SHARED_POOL`            | a free list of evloop `HttpPool`s: a thread takes   |
|                          | one per request or batch and puts it back, so       |
|                          | threads never share one at once, and its keep-alive |
|                          | connections serve whichever thread takes it next    |
| `new_connection_pool`    | an `HttpPool` of its own                            |
| `pool_stats`             | requests made, connections opened, process-wide     |
| `request_many`           | `JoinAll[Try[Timeout[HttpCall]]]`, `max_parallel`   |
|                          | in flight at once; a failed request is `None`       |
| `timeout_ms`             | a deadline for the whole request, redirects included|
| `verify_tls=False`       | a pool whose `TlsConnector` skips verification      |
| `follow_redirects`       | followed here, at most 5 hops (evloop never does)   |

A forked child starts with empty pools (`_lock`): on an inherited connection,
parent and child would read each other's answers.

Each call runs on a fresh `evloop.Executor` on the calling thread: evloop's
wakers belong to the thread that made the executor, and an executor costs a
few syscalls, small beside a network round trip.
"""

from std.atomic import Atomic
from std.collections import Dict
from std.ffi import _Global, external_call
from std.os import getenv
from std.time import monotonic

from evloop import JoinAll, Timeout, Try, block_on
from evloop.http import (
    Header,
    HttpCall,
    HttpPool,
    HttpRequest,
    HttpResponse,
    Url,
)
from evloop.tls import TlsConnector

comptime SHARED = 0
"""The shared pool's number, here and in `objectstore.http`."""
comptime BATCHES = -1
"""The number the batch counters are kept under."""

comptime _MAX_REDIRECTS = 5
comptime _MAX_FREE_POOLS = 64
"""Pools kept for the next request. Each holds idle connections, so past
this many a returned pool is closed instead."""


# ── State ────────────────────────────────────────────────────────────────────


struct PooledHttp(Movable):
    """An evloop `HttpPool` on loan from the free list (`checkout_pool`)."""

    var pool: HttpPool
    var verify: Bool
    var pid: Int
    """The process that made it, the only one that may use its connections."""

    def __init__(out self, verify: Bool) raises:
        self.verify = verify
        self.pid = _getpid()
        self.pool = _new_http_pool(verify)


def _getpid() -> Int:
    return Int(external_call["getpid", Int32]())


def _new_http_pool(verify: Bool) raises -> HttpPool:
    if verify:
        return HttpPool()  # its verifying connector is made at the first https
    return HttpPool(tls=TlsConnector(verify=False))


struct _State(Movable):
    var lock: Int64
    var pid: Int
    """The process the pools' connections belong to."""
    var free: List[PooledHttp]
    var private: Dict[Int, HttpPool]
    """Private pools by id."""
    var private_unverified: Dict[Int, HttpPool]
    """The same ids' connections made with `verify_tls=False`, once used."""
    var next_pool: Int
    var stats: Dict[Int, Tuple[Int, Int]]
    """pool id (SHARED, BATCHES or a private one) -> (requests, connects)"""
    var imds_known: Bool
    var imds_endpoint: String
    var imds_blob: String
    var imds_refresh: Int

    def __init__(out self):
        self.lock = 0
        self.pid = _getpid()
        self.free = List[PooledHttp]()
        self.private = Dict[Int, HttpPool]()
        self.private_unverified = Dict[Int, HttpPool]()
        self.next_pool = 1
        self.stats = Dict[Int, Tuple[Int, Int]]()
        self.imds_known = False
        self.imds_endpoint = ""
        self.imds_blob = ""
        self.imds_refresh = 0

    def drop_inherited(mut self, pid: Int):
        """Empties every pool, in a child just forked. This closes only the
        child's descriptors: evloop sends no TLS goodbye and never calls
        `shutdown`, so the parent's connections carry on."""
        self.pid = pid
        self.free = List[PooledHttp]()
        self.private_unverified = Dict[Int, HttpPool]()
        var ids = List[Int]()
        for id in self.private:
            ids.append(id)
        for id in ids:
            self.private[id] = HttpPool()


def _new_state() -> _State:
    return _State()


comptime _STATE = _Global["objectstore_transport_state", _new_state]


def _lock() raises:
    """Takes the state's lock; the first time in a forked child, also drops
    the connections it inherited."""
    var st = _STATE.get_or_create_ptr()
    while True:
        var expected = Int64(0)
        if Atomic[Int64].compare_exchange(
            Pointer(to=st[].lock), expected, Int64(1)
        ):
            break
    var pid = _getpid()
    if st[].pid != pid:
        st[].drop_inherited(pid)


def _unlock() raises:
    var st = _STATE.get_or_create_ptr()
    Atomic[Int64].store(Pointer(to=st[].lock), Int64(0))


def _count(pool: Int, requests: Int, connects: Int) raises:
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    var cur = st.stats.get(pool, Tuple(0, 0))
    st.stats[pool] = Tuple(cur[0] + requests, cur[1] + connects)
    _unlock()


def checkout_pool(verify: Bool) raises -> PooledHttp:
    """A pooled `HttpPool` with this TLS setting, or a new one. Use it on one thread, then `checkin_pool` it.
    """
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    for k in range(len(st.free) - 1, -1, -1):
        if st.free[k].verify == verify:
            var p = st.free.pop(k)
            _unlock()
            return p^
    _unlock()
    return PooledHttp(verify)


def checkin_pool(var p: PooledHttp) raises:
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    # Lent before a fork and returned in the child: still the parent's.
    if p.pid == st.pid and len(st.free) < _MAX_FREE_POOLS:
        st.free.append(p^)
        _unlock()
        return
    _unlock()
    _ = p^  # closes its connections


def _private_pool(id: Int, verify: Bool) raises -> HttpPool:
    """The private pool `id`: `HttpPool` is a shared handle, so the copy
    returned is the same pool."""
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    if id not in st.private:
        _unlock()
        raise Error("unknown connection pool " + String(id))
    if verify:
        var p = st.private[id]
        _unlock()
        return p^
    var known = st.private_unverified.get(id)
    _unlock()
    if known:
        return known.take()
    var made = _new_http_pool(False)
    _lock()
    _STATE.get_or_create_ptr()[].private_unverified[id] = made
    _unlock()
    return made^


def pool_new() raises -> Int:
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    var id = st.next_pool
    st.next_pool += 1
    st.private[id] = HttpPool()
    _unlock()
    return id


def pool_free(pool: Int) raises:
    """Closes the pool's connections."""
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    if pool in st.private:
        _ = st.private.pop(pool)
        if pool in st.private_unverified:
            _ = st.private_unverified.pop(pool)
        _ = st.stats.pop(pool, Tuple(0, 0))
    _unlock()


def pool_stats(pool: Int) raises -> Tuple[Int, Int]:
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    var got = st.stats.get(pool, Tuple(0, 0))
    _unlock()
    return got


def reset_pool_stats(pool: Int) raises:
    _lock()
    ref st = _STATE.get_or_create_ptr()[]
    st.stats[pool] = Tuple(0, 0)
    _unlock()


# ── Requests ─────────────────────────────────────────────────────────────────


def checked_url(url: String) raises -> String:
    """`url` as evloop takes it: the scheme in lowercase, and without its
    fragment, which is never sent. A space or control character would end the
    request line early, so it is refused."""
    var end = url.byte_length()
    var b = url.as_bytes()
    for k in range(len(b)):
        if b[k] <= 32 or b[k] == 127:
            raise Error("the URL has a space or control character in it")
        if b[k] == 35:  # '#'
            end = k
            break
    var kept = String(url[byte=:end])
    var scheme = kept.find("://").or_else(0)
    return String(kept[byte=:scheme]).lower() + String(kept[byte=scheme:])


def _now_ms() -> Int:
    return Int(monotonic()) // 1_000_000


def _send(
    pool: HttpPool, var req: HttpRequest, timeout_ms: Int
) raises -> HttpResponse:
    if timeout_ms > 0:
        return block_on(Timeout[HttpCall](HttpCall(pool, req^), timeout_ms))
    return block_on(HttpCall(pool, req^))


def _resolve_location(base: String, location: String) -> String:
    """`location` made absolute against `base`, an absolute URL."""
    var loc = String(location.replace(" ", "%20"))
    var scheme = loc.lower()
    if scheme.startswith("http://") or scheme.startswith("https://"):
        return loc^
    var scheme_end = base.find("://").or_else(0)
    if loc.startswith("//"):
        return String(base[byte = : scheme_end + 1]) + loc
    var query = base.find("?").or_else(base.byte_length())
    var path = String(base[byte=:query])
    var path_start = path.find("/", scheme_end + 3).or_else(path.byte_length())
    if loc.startswith("/"):
        return String(path[byte=:path_start]) + loc
    if loc.startswith("?"):
        return path + loc
    # Relative to the directory the path names, dot segments resolved.
    var dirs = List[String]()
    for part in String(path[byte=path_start:]).split("/"):
        dirs.append(String(part))
    if len(dirs) > 0:
        _ = dirs.pop()
    var at = 0
    while True:
        if loc[byte=at:].startswith("../"):
            if len(dirs) > 1:
                _ = dirs.pop()
            at += 3
        elif loc[byte=at:].startswith("./"):
            at += 2
        else:
            break
    var out = String(path[byte=:path_start])
    for k in range(1, len(dirs)):
        out += "/" + dirs[k]
    return out + "/" + String(loc[byte=at:])


def _without(headers: List[Header], names: List[String]) -> List[Header]:
    """`headers` less the ones called any of `names` (lowercase)."""
    var out = List[Header](capacity=len(headers))
    for k in range(len(headers)):
        if headers[k].name.lower() not in names:
            out.append(headers[k])
    return out^


def _with_redirects(
    pool: HttpPool, var req: HttpRequest, timeout_ms: Int
) raises -> HttpResponse:
    """`_send`, following at most `_MAX_REDIRECTS` redirects, all within one
    `timeout_ms`. Credentials go only to the origin they were given for."""
    var first = String(req.url)
    var deadline = _now_ms() + timeout_ms
    for _ in range(_MAX_REDIRECTS + 1):
        var left = 0
        if timeout_ms > 0:
            left = max(deadline - _now_ms(), 1)
        var resp = _send(pool, req.copy(), left)
        var s = resp.status
        var redirect = s == 301 or s == 302 or s == 303 or s == 307 or s == 308
        var loc = resp.header("location")
        if not redirect or not loc:
            return resp^
        var method = req.method
        var headers = req.headers.copy()
        var body = List[UInt8]()
        swap(body, req.body)
        if (s == 303 and method != "HEAD") or (
            (s == 301 or s == 302) and method == "POST"
        ):
            method = "GET"
            body = List[UInt8]()
            headers = _without(headers, ["content-type", "content-length"])
        var next = HttpRequest(
            method,
            checked_url(_resolve_location(String(req.url), loc)),
            List[Header](),
            body^,
        )
        if next.url.pool_key().lower() != req.url.pool_key().lower():
            headers = _without(
                headers,
                ["authorization", "cookie", "x-amz-security-token", "host"],
            )
        next.headers = headers^
        req = next^
    raise Error(
        "more than " + String(_MAX_REDIRECTS) + " redirects from " + first
    )


def _run(
    pool: HttpPool, var req: HttpRequest, timeout_ms: Int, follow: Bool
) raises -> HttpResponse:
    if follow:
        return _with_redirects(pool, req^, timeout_ms)
    return _send(pool, req^, timeout_ms)


def request(
    pool: Int,
    var req: HttpRequest,
    timeout_ms: Int,
    follow_redirects: Bool,
    verify_tls: Bool,
) raises -> HttpResponse:
    """One request, no retries. Raises on transport failure only."""
    var loan = Optional[PooledHttp](None)
    var hp: HttpPool
    if pool == SHARED:
        loan = checkout_pool(verify_tls)
        hp = loan.value().pool
    else:
        hp = _private_pool(pool, verify_tls)
    var before = hp.stats()[0]
    var note = proxy_note(req.url)
    var got: Optional[HttpResponse] = None
    var failure = String()
    try:
        got = _run(hp, req^, timeout_ms, follow_redirects)
    except e:
        failure = String(e)
    _count(pool, 1, hp.stats()[0] - before)
    if loan:
        checkin_pool(loan.take())
    if not got:
        raise Error(failure + note)
    return got.take()


def request_many(
    var reqs: List[HttpRequest],
    timeout_ms: Int,
    verify_tls: Bool,
    max_parallel: Int,
) raises -> List[Optional[HttpResponse]]:
    """All of them on one thread, `max_parallel` in flight at once; `None`
    for one that failed in transport."""
    var n = len(reqs)
    var c = checkout_pool(verify_tls)
    var before = c.pool.stats()[0]
    var calls = List[Try[Timeout[HttpCall]]](capacity=n)
    for k in range(n):
        calls.append(
            Try[Timeout[HttpCall]](
                Timeout[HttpCall](
                    HttpCall(c.pool, reqs[k].copy()),
                    timeout_ms if timeout_ms > 0 else 1 << 40,
                )
            )
        )
    var got = block_on(
        JoinAll[Try[Timeout[HttpCall]]](calls^, limit=max(max_parallel, 1))
    )
    _count(BATCHES, n, c.pool.stats()[0] - before)
    checkin_pool(c^)
    return got^


def proxy_note(url: Url) -> String:
    """What to add to a failed request's error when the environment names a
    proxy for it: this transport always connects directly."""
    var names: List[String] = ["http_proxy", "all_proxy", "ALL_PROXY"]
    if url.is_tls():
        names = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
    var host = url.host.lower()
    for part in getenv("no_proxy", getenv("NO_PROXY", "")).split(","):
        var p = String(part.strip()).lower()
        var skip = String(p.removeprefix("."))
        if p == "*" or (skip and (host == skip or host.endswith("." + skip))):
            return String()
    for name in names:
        if getenv(name, "") != "":
            return (
                " ("
                + name
                + " is set, but objectstore has no proxy support and connected"
                " directly)"
            )
    return String()


# ── The clock ────────────────────────────────────────────────────────────────


def epoch_now() raises -> Int:
    """Seconds since the Unix epoch: `std.time` has only a monotonic clock."""
    # Declared as objectstore's blockcache declares it: Mojo allows one
    # signature per C symbol in a program.
    var ts = SIMD[DType.int64, 2](0)
    _ = external_call["clock_gettime", Int32](Int32(0), Pointer(to=ts))
    return Int(ts[0])


# ── EC2 instance-role credentials (IMDSv2) ───────────────────────────────────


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
    pool: HttpPool, method: String, url: String, var headers: List[Header]
) raises -> HttpResponse:
    return block_on(
        Timeout[HttpCall](
            HttpCall(pool, HttpRequest(method, url, headers^)), 2000
        )
    )


def _imds_fetch(endpoint: String) raises -> Tuple[String, Int]:
    """IMDSv2: a session token, the role's name, its credentials."""
    var pool = HttpPool(connect_timeout_ms=1000)
    var th = List[Header]()
    th.append(Header("X-aws-ec2-metadata-token-ttl-seconds", "21600"))
    var tok = _imds(pool, "PUT", endpoint + "/latest/api/token", th^)
    if tok.status != 200 or len(tok.body) == 0:
        return Tuple(String(), 0)
    var token_value = tok.text()
    var base = endpoint + "/latest/meta-data/iam/security-credentials/"
    var auth = List[Header]()
    auth.append(Header("X-aws-ec2-metadata-token", token_value))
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


def instance_credentials() raises -> String:
    """`access-key-id\\nsecret\\ntoken\\nexpiry-epoch`, or `""` when there are
    none. Cached per process, "none" included, until five minutes before
    expiry or an endpoint change: a machine that isn't on EC2 pays the
    connect timeout once, not once per file."""
    var disabled = getenv("AWS_EC2_METADATA_DISABLED", "").lower()
    if disabled == "true" or disabled == "1":
        return String()
    var endpoint = getenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", "")
    if endpoint == "":
        endpoint = "http://169.254.169.254"
    if endpoint.endswith("/"):
        var trimmed = String(endpoint[byte = 0 : endpoint.byte_length() - 1])
        endpoint = trimmed^
    var now = epoch_now()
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
