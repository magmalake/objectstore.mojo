"""`objectstore.aio`: objectstore's reads as evloop futures.

For callers that are already inside an evloop task, such as iceberg's scan
overlapping the next group's reads with this one's decoding, and for anyone
who wants many reads in flight from one thread without a batch API:

```mojo
from evloop import block_on
from objectstore.aio import ReadRangesMany

var chunks = block_on(ReadRangesMany(resolver, locations, ranges))
```

`ReadRangesMany` is `FileIOResolver.read_ranges_many` as a future: the same
coalescing, the same signed S3 requests, the same answers. Its requests go
over evloop (https://github.com/magmalake/evloop.mojo, flare's reactor and
futures by Ehsan M. Kermani, with an HTTP/1.1 client and TLS over dlopen'd
OpenSSL 3), whatever transport the synchronous API uses, with
`max_parallel` in flight. Each request is retried on its own under the
client's `RetryPolicy`, with the same backoff, while the others carry on.

Files that are not on S3, and every file when the block cache is on, are
read synchronously the first time the future is polled (local files are
fast; HTTP, GCS and Azure reads block the executor's thread meanwhile).

Connections come from a process-wide free list of evloop `HttpPool`s,
shared with the `objectstore.http_evloop` transport: a future takes one when it
is made and puts it back when it is dropped, so threads never share one.
"""

from std.atomic import Atomic
from std.collections import Dict
from std.ffi import _Global

from evloop import JoinAll, Sleep, Timeout
from evloop.future import Context, Future, Poll
from evloop.http import (
    Header as EHeader,
    HttpCall,
    HttpPool,
    HttpRequest,
    HttpResponse,
)
from evloop.tls import TlsConnector

from .fileio import AnyInputFile, FileIOResolver, BACKEND_S3
from .http import (
    DEFAULT_MAX_PARALLEL,
    BatchRequest,
    Header,
    HttpClient,
    Response,
    RetryPolicy,
    backoff_delay_ms,
    retryable_status,
    s3_retryable_error,
)
from .ranges import ByteRange, CoalescedPlan, plan_ranges
from .s3 import S3Client, s3_error_message


# ── Pooled connections ───────────────────────────────────────────────────────


struct PooledHttp(Movable):
    """An evloop `HttpPool` on loan from the free list (`checkout_pool`)."""

    var pool: HttpPool
    var verify: Bool

    def __init__(out self, verify: Bool) raises:
        self.verify = verify
        if verify:
            self.pool = HttpPool()
        else:
            self.pool = HttpPool(tls=TlsConnector(verify=False))


struct _Pools(Movable):
    var lock: Int64
    var free: List[PooledHttp]

    def __init__(out self):
        self.lock = 0
        self.free = List[PooledHttp]()


def _new_pools() -> _Pools:
    return _Pools()


comptime _POOLS = _Global["objectstore_aio_pools", _new_pools]


def _lock() raises:
    var st = _POOLS.get_or_create_ptr()
    while True:
        var expected = Int64(0)
        if Atomic[Int64].compare_exchange(
            Pointer(to=st[].lock), expected, Int64(1)
        ):
            return


def _unlock() raises:
    Atomic[Int64].store(Pointer(to=_POOLS.get_or_create_ptr()[].lock), Int64(0))


def checkout_pool(verify: Bool) raises -> PooledHttp:
    """A pooled `HttpPool` with this TLS setting, or a new one. Use it on one thread, then `checkin_pool` it.
    """
    _lock()
    ref st = _POOLS.get_or_create_ptr()[]
    for k in range(len(st.free) - 1, -1, -1):
        if st.free[k].verify == verify:
            var p = st.free.pop(k)
            _unlock()
            return p^
    _unlock()
    return PooledHttp(verify)


def checkin_pool(var p: PooledHttp) raises:
    _lock()
    _POOLS.get_or_create_ptr()[].free.append(p^)
    _unlock()


# ── Conversions ──────────────────────────────────────────────────────────────


def evloop_request(
    method: String,
    url: String,
    headers: List[Header],
    var body: List[UInt8],
    range_start: Int,
    range_end: Int,
) raises -> HttpRequest:
    """objectstore's request shape as an evloop `HttpRequest`."""
    var hs = List[EHeader]()
    for k in range(len(headers)):
        hs.append(EHeader(headers[k].name, headers[k].value))
    if range_start >= 0:
        var r = "bytes=" + String(range_start) + "-"
        if range_end >= 0:
            r += String(range_end)
        hs.append(EHeader("Range", r))
    return HttpRequest(method, url, hs^, body^)


def from_evloop(var resp: HttpResponse) -> Response:
    var hs = List[Header]()
    for k in range(len(resp.headers)):
        hs.append(Header(resp.headers[k].name, resp.headers[k].value))
    var body = List[UInt8]()
    swap(body, resp.body)
    return Response(resp.status, hs^, body^)


# ── One request, retried ─────────────────────────────────────────────────────


struct RetryingCall(Future):
    """One batch request as `HttpClient.request` makes it: retried under the client's policy, with backoff. Output: `Response`.

    A status comes back as a response; only a transport failure that
    outlives the retries raises.
    """

    comptime Output = Response

    var _pool: HttpPool
    var _req: BatchRequest
    var _timeout_ms: Int
    var _retry: RetryPolicy
    var _attempt: Int
    var _call: Optional[Timeout[HttpCall]]
    var _sleep: Optional[Sleep]
    var _out: Optional[Response]

    def __init__(
        out self,
        pool: HttpPool,
        var req: BatchRequest,
        timeout_ms: Int,
        retry: RetryPolicy,
    ):
        self._pool = pool
        self._req = req^
        self._timeout_ms = timeout_ms if timeout_ms > 0 else 1 << 40
        self._retry = retry.copy()
        self._attempt = 0
        self._call = None
        self._sleep = None
        self._out = None

    def _back_off(mut self):
        self._attempt += 1
        self._sleep = Sleep(backoff_delay_ms(self._retry, self._attempt))

    def poll(mut self, mut cx: Context) raises -> Poll:
        while True:
            if self._sleep:
                var p = self._sleep.value().poll(cx)
                if not p.is_ready():
                    return p
                self._sleep = None
            if not self._call:
                self._call = Timeout[HttpCall](
                    HttpCall(
                        self._pool,
                        evloop_request(
                            self._req.method,
                            self._req.url,
                            self._req.headers,
                            List[UInt8](),
                            self._req.range_start,
                            self._req.range_end,
                        ),
                    ),
                    self._timeout_ms,
                )
            try:
                var p = self._call.value().poll(cx)
                if not p.is_ready():
                    return p
                var resp = from_evloop(self._call.value().take())
                self._call = None
                var again = self._attempt < self._retry.max_retries and (
                    retryable_status(resp.status)
                    or (not resp.ok() and s3_retryable_error(Span(resp.body)))
                )
                if not again:
                    self._out = resp^
                    return Poll.ready()
                self._back_off()
            except e:
                self._call = None  # closes its connection
                if self._attempt >= self._retry.max_retries:
                    raise Error(
                        "objectstore.http: "
                        + self._req.method
                        + " "
                        + self._req.url
                        + " failed: "
                        + String(e)
                    )
                self._back_off()

    def take(mut self) raises -> Response:
        return self._out.take()


# ── A batch ──────────────────────────────────────────────────────────────────


struct RequestMany(Future):
    """`HttpClient.request_many` as a future: every request at once, `max_parallel` in flight, each retried on its own. Output: the answers, in order.
    """

    comptime Output = List[Response]

    var _pooled: Optional[PooledHttp]
    var _all: Optional[JoinAll[RetryingCall]]

    def __init__(
        out self,
        client: HttpClient,
        var reqs: List[BatchRequest],
        max_parallel: Int = DEFAULT_MAX_PARALLEL,
    ) raises:
        var pooled = checkout_pool(client.verify_tls)
        var calls = List[RetryingCall](capacity=len(reqs))
        for k in range(len(reqs)):
            calls.append(
                RetryingCall(
                    pooled.pool, reqs[k].copy(), client.timeout_ms, client.retry
                )
            )
        self._all = JoinAll[RetryingCall](calls^, limit=max(max_parallel, 1))
        self._pooled = pooled^

    def __deinit__(deinit self):
        _ = self._all^  # abort the calls before the pool goes back
        if self._pooled:
            try:
                checkin_pool(self._pooled.take())
            except:
                pass

    def poll(mut self, mut cx: Context) raises -> Poll:
        return self._all.value().poll(cx)

    def take(mut self) raises -> List[Response]:
        return self._all.value().take()


# ── FileIO ───────────────────────────────────────────────────────────────────


struct ReadRangesMany(Future):
    """`FileIOResolver.read_ranges_many` as a future. Output: `ranges[i]` of `locations[i]`, for every `i`, in order.
    """

    comptime Output = List[List[List[UInt8]]]

    var _resolver: FileIOResolver
    var _locations: List[String]
    var _ranges: List[List[ByteRange]]
    var _started: Bool
    var _out: List[List[List[UInt8]]]
    var _inputs: List[AnyInputFile]
    var _plans: List[CoalescedPlan]
    var _on_s3: List[Int]
    var _first: List[Int]
    var _what: List[String]
    var _many: Optional[RequestMany]

    def __init__(
        out self,
        resolver: FileIOResolver,
        var locations: List[String],
        var ranges: List[List[ByteRange]],
    ) raises:
        if len(ranges) != len(locations):
            raise Error(
                "objectstore: read_ranges_many needs one range list per"
                " location"
            )
        self._resolver = resolver.copy()
        self._locations = locations^
        self._ranges = ranges^
        self._started = False
        self._out = List[List[List[UInt8]]]()
        self._inputs = List[AnyInputFile]()
        self._plans = List[CoalescedPlan]()
        self._on_s3 = List[Int]()
        self._first = List[Int]()
        self._what = List[String]()
        self._many = None

    def _start(mut self) raises:
        """Plan as `read_ranges_many` does; non-S3 files are read here."""
        self._started = True
        var reqs = List[BatchRequest]()
        var client = Optional[S3Client](None)
        for k in range(len(self._locations)):
            self._out.append(List[List[UInt8]]())
            var f = self._resolver.new_input(self._locations[k])
            if f.backend != BACKEND_S3 or f._cached():
                self._out[k] = f.read_ranges(self._ranges[k])
                continue
            var plan = plan_ranges(self._ranges[k])
            self._first.append(len(reqs))
            f._s3_requests(
                plan, self._ranges[k], List[Header](), reqs, self._what
            )
            if not client:
                client = f._s3.copy()
            self._on_s3.append(k)
            self._plans.append(plan^)
            self._inputs.append(f^)
        if len(reqs) > 0:
            self._many = RequestMany(client.value().http, reqs^)

    def poll(mut self, mut cx: Context) raises -> Poll:
        if not self._started:
            self._start()
        if not self._many:
            return Poll.ready()
        var p = self._many.value().poll(cx)
        if not p.is_ready():
            return p
        var got = self._many.value().take()
        self._many = None  # its pool goes back now
        for k in range(len(got)):
            # As S3Client.get_many_responses: 412 and 416 are the
            # assembler's to judge.
            if not got[k].ok() and got[k].status != 412 and got[k].status != 416:
                raise Error(
                    "s3: GET "
                    + self._what[k]
                    + ": HTTP "
                    + String(got[k].status)
                    + " "
                    + s3_error_message(got[k])
                )
        for i in range(len(self._on_s3)):
            self._out[self._on_s3[i]] = self._inputs[i]._s3_assemble(
                self._plans[i], self._ranges[self._on_s3[i]], got, self._first[i]
            )
        return Poll.ready()

    def take(mut self) raises -> List[List[List[UInt8]]]:
        var out = List[List[List[UInt8]]]()
        swap(out, self._out)
        return out^
