"""Test suite for objectstore.mojo.

Tests that need a server look for one in the environment and print a `SKIP`
line with the reason when it is absent, rather than failing — `tests/run_tests.sh`
is what puts the servers there. Everything else (crypto, URIs, SigV4, XML,
addressing) runs unconditionally and needs no network at all.
"""

from std.atomic import Atomic
from std.collections import Dict
from std.os import getenv, setenv, unsetenv
from std.os.path import exists as path_exists
from std.ffi import OwnedDLHandle, c_int, c_size_t, external_call
from std.subprocess import run
from std.sys import exit
from std.sys.info import CompilationTarget
from std.testing import TestSuite, assert_equal, assert_raises, assert_true
from std.time import sleep

from sigv4_vectors import sigv4_cases

from evloop import block_on
from objectstore import http_evloop
from objectstore.aio import ReadRangesMany, RequestMany

from objectstore.crypto import (
    Sha256,
    from_hex,
    hmac_sha256,
    sha256,
    sha256_backend,
    sha256_hex,
    sha256_scalar,
    sha256_target_features,
    to_hex,
)
from objectstore.azure import (
    AzureConfig,
    BLOB_API_VERSION,
    parse_azure_uri,
)
from objectstore.blockcache import (
    BlockCache,
    BlockCacheConfig,
    BlockSource,
    OBJECT_CHANGED,
    _floor_budget,
    free_bytes,
    parse_size,
)
from objectstore.fileio import (
    BACKEND_AZURE,
    BACKEND_GCS,
    BACKEND_HTTP,
    BACKEND_LOCAL,
    BACKEND_S3,
    FileIOResolver,
)
from objectstore.gcs import GcsConfig, split_gcs_uri
from objectstore.http import (
    BatchRequest,
    Header,
    HttpBackend,
    HttpClient,
    Response,
    RetryPolicy,
    SHARED_POOL,
    backend_name,
    backend_version,
    backoff_delay_ms,
    batch_stats,
    free_connection_pool,
    install_backend,
    is_idempotent,
    new_connection_pool,
    pool_stats,
    reset_batch_stats,
    reset_pool_stats,
    retryable_status,
    s3_retryable_error,
)
from objectstore.httpio import HttpInputFile
from objectstore.local import (
    LocalInputFile,
    LocalOutputFile,
    local_delete,
    local_list,
)
from objectstore.ranges import (
    ByteRange,
    DEFAULT_COALESCE_GAP,
    plan_ranges,
    read_ranges_coalesced,
)
from objectstore.path import (
    basename,
    join,
    parent,
    parse_uri,
    strip_scheme,
    url_encode,
)
from objectstore.s3 import (
    MIN_PART_SIZE,
    S3Client,
    S3Config,
    S3Credentials,
    instance_credentials,
    parse_list_objects,
    split_s3_uri,
    xml_blocks,
    xml_text,
    xml_unescape,
)
from objectstore.sigv4 import (
    AmzTime,
    canonical_path,
    canonical_query,
    QueryParam,
    sign_request,
)


def _bytes(s: String) -> List[UInt8]:
    var out = List[UInt8]()
    var b = s.as_bytes()
    for k in range(len(b)):
        out.append(b[k])
    return out^


def _repeat(byte: UInt8, n: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for _ in range(n):
        out.append(byte)
    return out^


# ---------------------------------------------------------------------------
# crypto
# ---------------------------------------------------------------------------


def test_sha256_vectors() raises:
    assert_equal(
        sha256_hex(String("abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    assert_equal(
        sha256_hex(String("")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    assert_equal(
        sha256_hex(
            String("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
        ),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    )


def test_sha256_one_million_a() raises:
    """FIPS 180-4's long-message vector, fed in awkward chunk sizes so the
    block-buffering path is exercised rather than the aligned one."""
    var h = Sha256()
    var chunk = _repeat(97, 1000)
    for _ in range(1000):
        h.update(Span(chunk))
    assert_equal(
        to_hex(Span(h.digest())),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    )

    var h2 = Sha256()
    var odd = _repeat(97, 7)
    for _ in range(142857):
        h2.update(Span(odd))
    h2.update(Span(_repeat(97, 1)))
    assert_equal(
        to_hex(Span(h2.digest())),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    )


@always_inline
def _xorshift32(mut state: UInt32) -> UInt32:
    """A deterministic PRNG, so a failure is reproducible from the seed alone.
    """
    var x = state
    x ^= x << UInt32(13)
    x ^= x >> UInt32(17)
    x ^= x << UInt32(5)
    state = x
    return x


def _random_bytes(mut state: UInt32, n: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for _ in range(n):
        out.append(UInt8(Int(_xorshift32(state) & UInt32(0xFF))))
    return out^


@always_inline
def _digests_equal(a: List[UInt8], b: List[UInt8]) -> Bool:
    if len(a) != len(b):
        return False
    for k in range(len(a)):
        if a[k] != b[k]:
            return False
    return True


def test_sha256_hardware_matches_scalar() raises:
    """Cross-check whichever backend this build compiled in against the
    portable one, over 1000 pseudo-random buffers of 0..10 KB.

    The FIPS vectors cover three lengths; a message-schedule bug in the
    hardware path would sail past them and show up only at some particular
    block count, so the randomized sweep is the test that actually guards the
    intrinsics. Mismatches are counted and asserted once — `assert_equal` is
    expensive enough that a thousand of them would dominate the suite.
    """
    print("sha256 backend:", sha256_backend())
    print("sha256 target features:", sha256_target_features())
    var rng = UInt32(0x9E3779B9)
    var buf = _random_bytes(rng, 10240)
    var bad = 0
    var checked = 0
    for trial in range(1000):
        if trial % 100 == 0:
            buf = _random_bytes(rng, 10240)
        var n = Int(_xorshift32(rng) % UInt32(10241))
        var span = Span(buf)[0:n]
        if not _digests_equal(sha256(span), sha256_scalar(span)):
            bad += 1
            print("sha256 != sha256_scalar at length", n)
        checked += 1
    assert_equal(checked, 1000)
    assert_equal(bad, 0)


def test_sha256_streaming_matches_one_shot() raises:
    """The same bytes fed in ragged chunks must hash the same as one call —
    the multi-block fast path only runs on the whole-blocks remainder, so the
    held-over partial block is where a streaming bug would hide."""
    var rng = UInt32(0x12345678)
    var buf = _random_bytes(rng, 5000)
    var bad = 0
    for _ in range(200):
        var n = Int(_xorshift32(rng) % UInt32(5001))
        var h = Sha256()
        var off = 0
        while off < n:
            var take = Int(_xorshift32(rng) % UInt32(200)) + 1
            if off + take > n:
                take = n - off
            h.update(Span(buf)[off : off + take])
            off += take
        if not _digests_equal(h.digest(), sha256(Span(buf)[0:n])):
            bad += 1
            print("streaming != one-shot at length", n)
    assert_equal(bad, 0)


def _libcrypto_path() -> String:
    """libcrypto ships in this environment for TLS. Here it is
    a test-only oracle: `objectstore` hashes for itself."""
    var prefix = getenv("CONDA_PREFIX", "")
    if prefix == "":
        return String("")
    var candidates: List[String] = [
        String("/lib/libcrypto.3.dylib"),
        String("/lib/libcrypto.so.3"),
        String("/lib/libcrypto.dylib"),
        String("/lib/libcrypto.so"),
    ]
    for k in range(len(candidates)):
        var path = prefix + candidates[k]
        if path_exists(path):
            return path^
    return String("")


def test_sha256_matches_openssl() raises:
    """Cross-check against a second, independent implementation: OpenSSL's
    `SHA256()`. libcrypto is already in the environment for TLS; here it is a
    test-only oracle."""
    var path = _libcrypto_path()
    if path == "":
        print("SKIP test_sha256_matches_openssl: no libcrypto in CONDA_PREFIX")
        return
    var lib = OwnedDLHandle(path)
    var f = lib.get_function[Pointer[UInt8, MutUnsafeUntrackedOrigin]]("SHA256")
    var rng = UInt32(0xC0FFEE11)
    var buf = _random_bytes(rng, 10240)
    var out = List[UInt8](length=32, fill=0)
    var bad = 0
    var checked = 0
    for trial in range(1000):
        if trial % 100 == 0:
            buf = _random_bytes(rng, 10240)
        var n = Int(_xorshift32(rng) % UInt32(10241))
        _ = f(buf.unsafe_ptr(), c_size_t(n), out.unsafe_ptr())
        var span = Span(buf)[0:n]
        if not _digests_equal(sha256(span), out):
            bad += 1
            print("sha256 != OpenSSL at length", n)
        if not _digests_equal(sha256_scalar(span), out):
            bad += 1
            print("sha256_scalar != OpenSSL at length", n)
        checked += 1
    assert_equal(checked, 1000)
    assert_equal(bad, 0)
    # Keep `lib` alive past `f`'s last call in the loop above: Mojo destroys a
    # value at its last syntactic use, and `f` was obtained from
    # `lib.get_function`, so without this `lib.__del__` (dlclose) would run
    # before the loop even started — see the FFI-handle-lifetime note in
    # src/objectstore/http.mojo.
    _ = lib^
    _ = buf^
    _ = out^


def test_hmac_sha256_rfc4231() raises:
    assert_equal(
        to_hex(Span(hmac_sha256(Span(_repeat(0x0B, 20)), String("Hi There")))),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    )
    assert_equal(
        to_hex(
            Span(
                hmac_sha256(
                    _bytes(String("Jefe")),
                    String("what do ya want for nothing?"),
                )
            )
        ),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    )
    assert_equal(
        to_hex(
            Span(hmac_sha256(Span(_repeat(0xAA, 20)), Span(_repeat(0xDD, 50))))
        ),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    )
    var key4 = List[UInt8]()
    for i in range(1, 26):
        key4.append(UInt8(i))
    assert_equal(
        to_hex(Span(hmac_sha256(Span(key4), Span(_repeat(0xCD, 50))))),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    )
    # Cases 6 and 7: a key longer than the 64-byte block, which must be
    # hashed down first.
    assert_equal(
        to_hex(
            Span(
                hmac_sha256(
                    Span(_repeat(0xAA, 131)),
                    String(
                        "Test Using Larger Than Block-Size Key - Hash Key First"
                    ),
                )
            )
        ),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    )
    assert_equal(
        to_hex(
            Span(
                hmac_sha256(
                    Span(_repeat(0xAA, 131)),
                    String(
                        "This is a test using a larger than block-size key"
                        " and a larger than block-size data. The key needs"
                        " to be hashed before being used by the HMAC"
                        " algorithm."
                    ),
                )
            )
        ),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    )


def test_hex_roundtrip() raises:
    var data = List[UInt8]()
    for i in range(256):
        data.append(UInt8(i))
    var hex = to_hex(Span(data))
    assert_equal(hex.byte_length(), 512)
    var back = from_hex(hex)
    assert_equal(len(back), 256)
    for i in range(256):
        assert_equal(back[i], UInt8(i))
    with assert_raises():
        _ = from_hex(String("abc"))
    with assert_raises():
        _ = from_hex(String("zz"))


# ---------------------------------------------------------------------------
# path / URI
# ---------------------------------------------------------------------------


def test_parse_uri_s3() raises:
    var u = parse_uri(String("s3://my-bucket/warehouse/db/table/data.parquet"))
    assert_equal(u.scheme, "s3")
    assert_equal(u.bucket, "my-bucket")
    assert_equal(u.key, "warehouse/db/table/data.parquet")
    assert_true(u.is_object_store())
    assert_equal(
        u.canonical(), "s3://my-bucket/warehouse/db/table/data.parquet"
    )

    var bare = parse_uri(String("s3://only-bucket"))
    assert_equal(bare.bucket, "only-bucket")
    assert_equal(bare.key, "")


def test_parse_uri_file_and_bare() raises:
    var u = parse_uri(String("file:///var/warehouse/x.avro"))
    assert_equal(u.scheme, "file")
    assert_equal(u.local_path(), "/var/warehouse/x.avro")
    assert_true(u.is_local())

    # `file://host/path` — the host is not addressable, the path survives.
    assert_equal(
        parse_uri(String("file://localhost/var/x")).local_path(), "/var/x"
    )
    assert_equal(parse_uri(String("/etc/hosts")).local_path(), "/etc/hosts")
    assert_equal(
        parse_uri(String("tests/fixtures/a")).local_path(), "tests/fixtures/a"
    )
    assert_equal(strip_scheme(String("file:///a/b")), "/a/b")
    assert_equal(strip_scheme(String("s3://b/k")), "s3://b/k")


def test_parse_uri_http_query() raises:
    var u = parse_uri(
        String("https://host.example:8443/bucket/key?X-Amz-Signature=abc&z=1")
    )
    assert_equal(u.scheme, "https")
    assert_equal(u.bucket, "host.example:8443")
    assert_equal(u.key, "bucket/key")
    assert_equal(u.query, "X-Amz-Signature=abc&z=1")
    assert_true(not u.is_object_store())


def test_path_algebra() raises:
    assert_equal(join(String("s3://b/a"), String("c")), "s3://b/a/c")
    assert_equal(join(String("s3://b/a/"), String("c")), "s3://b/a/c")
    assert_equal(join(String("s3://b/a"), String("s3://x/y")), "s3://x/y")
    assert_equal(basename(String("s3://b/a/c.parquet")), "c.parquet")
    assert_equal(basename(String("s3://b/a/c?sig=1")), "c")
    assert_equal(parent(String("s3://b/a/c")), "s3://b/a")
    assert_equal(parent(String("s3://b/c")), "s3://b")
    assert_equal(parent(String("s3://b")), "s3://b")
    assert_equal(parent(String("/a/b/c")), "/a/b")
    assert_equal(parent(String("solo")), "")


def test_url_encode() raises:
    assert_equal(url_encode(String("a b")), "a%20b")
    assert_equal(url_encode(String("a/b")), "a%2Fb")
    assert_equal(url_encode(String("a/b"), encode_slash=False), "a/b")
    assert_equal(url_encode(String("-._~")), "-._~")
    assert_equal(url_encode(String("ሴ")), "%E1%88%B4")


# ---------------------------------------------------------------------------
# local filesystem
# ---------------------------------------------------------------------------


def _scratch() raises -> String:
    var d = getenv("OBJECTSTORE_TEST_DIR", "")
    if d == "":
        return String("build/scratch")
    return d^


def test_local_roundtrip() raises:
    var path = _scratch() + "/local-roundtrip.bin"
    var data = List[UInt8]()
    for i in range(5000):
        data.append(UInt8(i % 251))

    var out = LocalOutputFile(path)
    out.overwrite(Span(data))
    var inp = LocalInputFile(path)
    assert_true(inp.exists())
    assert_equal(inp.length(), 5000)
    var got = inp.read_all()
    assert_equal(len(got), 5000)
    for i in range(0, 5000, 137):
        assert_equal(got[i], data[i])

    # `create` refuses to clobber; `overwrite` does not.
    with assert_raises():
        out.create(Span(data))
    out.overwrite(Span(_bytes(String("short"))))
    assert_equal(LocalInputFile(path).length(), 5)

    local_delete(path)
    assert_true(not LocalInputFile(path).exists())
    # Deleting again is not an error.
    local_delete(path)


def test_local_range_reads() raises:
    var path = _scratch() + "/local-range.bin"
    var data = List[UInt8]()
    for i in range(1000):
        data.append(UInt8(i % 256))
    LocalOutputFile(path).overwrite(Span(data))
    var f = LocalInputFile(path)

    var mid = f.read_range(100, 50)
    assert_equal(len(mid), 50)
    assert_equal(mid[0], data[100])
    assert_equal(mid[49], data[149])

    # A negative offset is a suffix read, the way an HTTP suffix range is.
    var tail = f.read_range(-16, 16)
    assert_equal(len(tail), 16)
    assert_equal(tail[15], data[999])

    # A short read at EOF is not an error.
    assert_equal(len(f.read_range(990, 100)), 10)
    assert_equal(len(f.read_range(0, 0)), 0)
    local_delete(path)


def test_local_list() raises:
    var root = _scratch() + "/listing"
    LocalOutputFile(root + "/a.txt").overwrite(Span(_bytes(String("a"))))
    LocalOutputFile(root + "/sub/b.txt").overwrite(Span(_bytes(String("b"))))
    var found = local_list(root)
    assert_equal(len(found), 2)
    var have_a = False
    var have_b = False
    for k in range(len(found)):
        if found[k].endswith("/a.txt"):
            have_a = True
        if found[k].endswith("/sub/b.txt"):
            have_b = True
    assert_true(have_a)
    assert_true(have_b)
    # A prefix that names a file lists that file, matching S3's semantics.
    assert_equal(len(local_list(root + "/a.txt")), 1)
    assert_equal(len(local_list(root + "/nope")), 0)


# ---------------------------------------------------------------------------
# HTTP client
# ---------------------------------------------------------------------------


def _http_base() -> String:
    return getenv("OBJECTSTORE_TEST_HTTP", "")


def test_http_get_and_range() raises:
    var base = _http_base()
    if base == "":
        print("SKIP test_http_get_and_range: OBJECTSTORE_TEST_HTTP unset")
        return
    var c = HttpClient()
    var r = c.get(base + "/files/hello.txt")
    assert_equal(r.status, 200)
    assert_equal(r.text(), "hello objectstore\n")
    assert_equal(r.header("content-type"), "application/octet-stream")
    assert_true(r.ok())

    var ranged = c.get(base + "/files/digits.txt", List[Header](), 10, 19)
    assert_equal(ranged.status, 206)
    assert_equal(len(ranged.body), 10)
    assert_equal(ranged.text(), "0123456789")

    var open_ended = c.get(base + "/files/hello.txt", List[Header](), 6, -1)
    assert_equal(open_ended.status, 206)
    assert_equal(open_ended.text(), "objectstore\n")


def test_http_head_and_errors() raises:
    var base = _http_base()
    if base == "":
        print("SKIP test_http_head_and_errors: OBJECTSTORE_TEST_HTTP unset")
        return
    var c = HttpClient()
    var h = c.head(base + "/files/digits.txt")
    assert_equal(h.status, 200)
    assert_equal(h.header("Content-Length"), "100000")
    assert_equal(len(h.body), 0)

    assert_equal(c.get(base + "/files/missing.txt").status, 404)
    var e500 = c.get(base + "/status/500")
    assert_equal(e500.status, 500)
    assert_true(not e500.ok())
    assert_true("status 500" in e500.body_excerpt())
    with assert_raises():
        e500.raise_for_status("boom")
    assert_equal(c.get(base + "/status/403").status, 403)


def test_http_verbs_and_custom_headers() raises:
    var base = _http_base()
    if base == "":
        print("SKIP test_http_verbs_and_custom_headers: no server")
        return
    var c = HttpClient()
    var hs = List[Header]()
    hs.append(Header("X-Test", "marker"))

    var body = _bytes(String("payload-bytes"))
    var posted = c.post(base + "/echo", Span(body), hs)
    assert_equal(posted.status, 200)
    assert_true("method=POST" in posted.text())
    assert_true("x-test=marker" in posted.text())
    assert_true("body-len=13" in posted.text())

    var put = c.put(base + "/echo", Span(body), hs)
    assert_true("method=PUT" in put.text())
    assert_true("body=payload-bytes" in put.text())

    var deleted = c.delete(base + "/echo")
    assert_true("method=DELETE" in deleted.text())

    # A real PUT/DELETE lifecycle against a file resource.
    var created = c.put(base + "/files/created.txt", Span(body))
    assert_equal(created.status, 201)
    assert_equal(c.get(base + "/files/created.txt").text(), "payload-bytes")
    assert_equal(c.put(base + "/files/created.txt", Span(body)).status, 204)
    assert_equal(c.delete(base + "/files/created.txt").status, 204)
    assert_equal(c.delete(base + "/files/created.txt").status, 404)


def _received_headers(report: String) -> Dict[String, String]:
    """The `name: value` lines of a `/headers/` report, by lowercased name."""
    var out = Dict[String, String]()
    for line in report.split("\n"):
        var l = String(line)
        var colon = l.find(": ").or_else(-1)
        if colon <= 0:
            continue
        out[String(l[byte=0:colon])] = String(l[byte = colon + 2 :])
    return out^


def test_http_body_requests_add_no_content_type() raises:
    """A body must not acquire a Content-Type the caller did not send.

    HTTP libraries like to add `Content-Type:
    application/x-www-form-urlencoded`. Real S3 then parses a POST body as
    form fields and folds them into the canonical query it
    checks SigV4 against: every CompleteMultipartUpload failed with 403
    SignatureDoesNotMatch, while MinIO, which does not do that, passed.
    """
    var base = _http_base()
    if base == "":
        print("SKIP test_http_body_requests_add_no_content_type: no server")
        return
    var c = HttpClient()
    var body = _bytes(String("<Doc>x</Doc>"))
    var none = List[Header]()
    for method in ["POST", "PUT", "PATCH"]:
        var m = String(method)
        var r = c.request(m, base + "/headers/x", none, Span(body))
        assert_equal(r.status, 200)
        assert_true(("method=" + m) in r.text())
        assert_true("body-len=12" in r.text())
        var got = _received_headers(r.text())
        assert_true(
            "content-type" not in got,
            m + " with a body sent an unrequested " + r.text(),
        )
        # An empty body is no different.
        var empty = c.request(
            m,
            base + "/headers/x",
            none,
            Span[UInt8, ImmUnsafeUntrackedOrigin](),
        )
        assert_true("content-type" not in _received_headers(empty.text()))

    # A Content-Type the caller does send arrives once, unchanged.
    var hs = List[Header]()
    hs.append(Header("Content-Type", "application/xml"))
    var r = c.post(base + "/headers/x", Span(body), hs)
    var got = _received_headers(r.text())
    assert_equal(got["content-type"], "application/xml")
    assert_equal(r.text().count("content-type:"), 1)
    # Lowercase spelling is still the caller's header, not a missing one.
    var lower = List[Header]()
    lower.append(Header("content-type", "text/plain"))
    var r2 = c.put(base + "/headers/x", Span(body), lower)
    assert_equal(_received_headers(r2.text())["content-type"], "text/plain")
    assert_equal(r2.text().count("content-type:"), 1)


def test_http_timeout() raises:
    var base = _http_base()
    if base == "":
        print("SKIP test_http_timeout: no server")
        return
    var c = HttpClient()
    c.timeout_ms = 300
    # A transport failure raises; an HTTP error status does not.
    with assert_raises():
        _ = c.get(base + "/slow?ms=3000")


def _once() -> HttpClient:
    """No retries, so a test sees what the transport itself does."""
    var c = HttpClient()
    c.retry = RetryPolicy.none()
    c.timeout_ms = 5000
    return c^


def test_http_redirects() raises:
    var base = _http_base()
    if base == "":
        print("SKIP test_http_redirects: no server")
        return
    var c = _once()
    var hs = List[Header]()
    hs.append(Header("Authorization", "Bearer secret"))
    hs.append(Header("Cookie", "c=1"))
    hs.append(Header("X-Amz-Security-Token", "secret"))
    hs.append(Header("X-Test", "kept"))
    var to = base + "/redirect/302?to="
    assert_equal(c.get(to + "/files/hello.txt").status, 302)  # off by default

    c.follow_redirects = True
    var same = _received_headers(c.get(to + "/headers/x", hs).text())
    assert_equal(same["authorization"], "Bearer secret")
    assert_equal(same["cookie"], "c=1")
    # Relative to the directory of the request's path, which is /redirect/.
    assert_equal(c.get(to + "../files/hello.txt").status, 200)
    assert_equal(c.get(to + "./302?to=/files/hello.txt").status, 200)
    # Another port is another origin: credentials stay behind.
    var other = getenv("OBJECTSTORE_TEST_HTTP6", "")
    if other != "":
        var got = _received_headers(c.get(to + other + "/headers/x", hs).text())
        assert_equal(got["x-test"], "kept")
        for name in ["authorization", "cookie", "x-amz-security-token"]:
            assert_true(String(name) not in got, name)
        assert_equal(got["host"], String(other.removeprefix("http://")))

    var body = _bytes(String("12345"))
    var kept = c.post(base + "/redirect/307?to=/headers/x", Span(body), hs)
    assert_true("method=POST" in kept.text() and "body-len=5" in kept.text())
    var turned = c.post(base + "/redirect/303?to=/headers/x", Span(body), hs)
    assert_true("method=GET" in turned.text() and "body-len=0" in turned.text())
    var head = c.head(base + "/redirect/303?to=/files/hello.txt")
    assert_equal(head.status, 200)
    assert_equal(len(head.body), 0)

    var loop = String("/files/hello.txt")
    for _ in range(6):
        loop = String("/redirect/302?to=", loop)
    with assert_raises(contains="more than 5 redirects"):
        _ = c.get(base + loop)
    # One deadline for the whole chain.
    c.timeout_ms = 300
    with assert_raises(contains="timed out"):
        _ = c.get(to + "/slow?ms=2000")


def test_http_tls_verification() raises:
    """An unknown issuer and a wrong name are both refused, with an error that
    says so; `SSL_CERT_FILE` names the CAs to trust."""
    var base = getenv("OBJECTSTORE_TEST_TLS", "")
    if base == "":
        print("SKIP test_http_tls_verification: no server")
        return
    var c = _once()
    with assert_raises(contains="certificate verify failed: self-signed"):
        _ = c.get(base + "/")
    c.pool = new_connection_pool()
    with assert_raises(contains="certificate verify failed"):
        _ = c.get(base + "/")
    c.verify_tls = False
    assert_equal(c.get(base + "/").status, 200)
    # The unverified connection must not serve a client that verifies.
    c.verify_tls = True
    with assert_raises(contains="certificate verify failed"):
        _ = c.get(base + "/")
    free_connection_pool(c.pool)

    var before = getenv("SSL_CERT_FILE", "")
    _ = setenv("SSL_CERT_FILE", getenv("OBJECTSTORE_TEST_TLS_CA", ""))
    c.pool = new_connection_pool()
    try:
        assert_equal(c.get(base + "/").status, 200)
        with assert_raises(contains="hostname mismatch"):
            _ = c.get(String(base.replace("127.0.0.1", "localhost")) + "/")
    finally:
        free_connection_pool(c.pool)
        if before == "":
            _ = unsetenv("SSL_CERT_FILE")
        else:
            _ = setenv("SSL_CERT_FILE", before)


def test_http_addresses() raises:
    """An IPv6 literal, and a name whose first address may refuse."""
    var base = _http_base()
    if base == "":
        print("SKIP test_http_addresses: no server")
        return
    var c = _once()
    # The server listens on 127.0.0.1 only; localhost is often ::1 first.
    var named = String(base.replace("127.0.0.1", "localhost"))
    assert_equal(c.get(named + "/files/hello.txt").status, 200)
    var v6 = getenv("OBJECTSTORE_TEST_HTTP6", "")
    if v6 == "":
        print("SKIP the IPv6 half of test_http_addresses: no IPv6 loopback")
        return
    assert_equal(c.get(v6 + "/files/hello.txt").text(), "hello objectstore\n")


def test_http_dropped_connections() raises:
    """A pooled connection that died is replaced without the caller noticing;
    an answer cut short is an error, never a short body."""
    var base = getenv("OBJECTSTORE_TEST_WIRE", "")
    if base == "":
        print("SKIP test_http_dropped_connections: no server")
        return
    var c = _once()
    c.pool = new_connection_pool()
    for _ in range(5):
        assert_equal(c.get(base + "/stale").text(), "ok")
    # Closed only once the second request is in: nothing to notice beforehand.
    assert_equal(c.get(base + "/eat").text(), "ok")
    assert_equal(c.get(base + "/eat").text(), "ok")
    with assert_raises(contains="closed before the response was complete"):
        _ = c.get(base + "/short")
    free_connection_pool(c.pool)


def test_http_request_line_and_headers() raises:
    """What a URL or a header may not smuggle into the request."""
    var base = _http_base()
    if base == "":
        print("SKIP test_http_request_line_and_headers: no server")
        return
    var c = _once()
    for bad in ["/files/a b", "/x HTTP/1.1\r\nX-Injected: 1", "/x\ny"]:
        with assert_raises(contains="space or control character"):
            _ = c.get(base + String(bad))
    var hs = List[Header]()
    hs.append(Header("X-Test", "a\r\nX-Injected: 1"))
    with assert_raises(contains="line break"):
        _ = c.get(base + "/headers/x", hs)
    # A token read from a file often ends in a newline: trimmed, not refused.
    var token = List[Header]()
    token.append(Header("X-Test", "abc\n"))
    var got = _received_headers(c.get(base + "/headers/x", token).text())
    assert_equal(got["x-test"], "abc")
    assert_equal(got["user-agent"], "objectstore.mojo")
    assert_equal(got["accept"], "*/*")
    # A fragment is the client's own business.
    assert_equal(c.get(base + "/files/hello.txt#part").status, 200)
    var upper = String(base.replace("http://", "HTTP://"))
    assert_equal(c.get(upper + "/files/hello.txt").status, 200)


def test_http_proxy_is_named_in_errors() raises:
    """No proxy support: a failure says so when a proxy was configured."""
    var c = _once()
    var before = getenv("http_proxy", "")
    var no_before = getenv("no_proxy", "")
    _ = setenv("http_proxy", "http://127.0.0.1:1")
    _ = setenv("no_proxy", "example.org")
    try:
        with assert_raises(contains="http_proxy is set, but objectstore"):
            _ = c.get(String("http://127.0.0.1:9/x"))
        _ = setenv("no_proxy", "example.org, 127.0.0.1")
        try:
            _ = c.get(String("http://127.0.0.1:9/x"))
            raise Error("port 9 answered")
        except e:
            assert_true("Connection refused" in String(e), String(e))
            assert_true("http_proxy" not in String(e), String(e))
    finally:
        _ = setenv("http_proxy", before)
        _ = setenv("no_proxy", no_before)


# A transport of the tests' own, for `install_backend`.
def _fake_request(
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
    return Response(200, List[Header](), _bytes("fake " + method + " " + url))


def _fake_many(
    reqs: List[BatchRequest], timeout_ms: Int, verify: Bool, parallel: Int
) raises -> List[Optional[Response]]:
    var out = List[Optional[Response]]()
    for k in range(len(reqs)):
        out.append(Response(200, List[Header](), _bytes(reqs[k].url)))
    return out^


def _fake_int() raises -> Int:
    return 1440938160


def _fake_pool(pool: Int) raises:
    pass


def _fake_stats(pool: Int) raises -> Tuple[Int, Int]:
    return Tuple(7, 1)


def _fake_text() raises -> String:
    return String("fake 1.0")


def test_http_install_backend() raises:
    """A program's own transport takes over requests, batches, stats and the
    clock; `http_evloop.install()` gives the built-in one back."""
    assert_equal(backend_name(), "evloop")
    http_evloop.install()  # harmless on its own
    assert_equal(backend_name(), "evloop")
    install_backend(
        HttpBackend(
            String("fake"),
            _fake_request,
            _fake_many,
            _fake_int,
            _fake_pool,
            _fake_stats,
            _fake_pool,
            _fake_int,
            _fake_text,
            _fake_text,
        )
    )
    try:
        assert_equal(backend_name(), "fake")
        assert_equal(backend_version(), "fake 1.0")
        var c = HttpClient()
        assert_equal(c.get(String("x://y")).text(), "fake GET x://y")
        var reqs = List[BatchRequest]()
        reqs.append(BatchRequest.get(String("a")))
        reqs.append(BatchRequest.get(String("b")))
        assert_equal(c.request_many(reqs)[1].text(), "b")
        assert_equal(pool_stats()[0], 7)
        assert_equal(AmzTime.now().amz_date, "20150830T123600Z")
    finally:
        http_evloop.install()
    assert_equal(backend_name(), "evloop")


def test_http_input_file() raises:
    var base = _http_base()
    if base == "":
        print("SKIP test_http_input_file: no server")
        return
    var f = HttpInputFile(base + "/files/digits.txt")
    assert_true(f.exists())
    assert_equal(f.length(), 100000)
    assert_equal(len(f.read_all()), 100000)

    var mid = f.read_range(500, 10)
    assert_equal(len(mid), 10)
    assert_equal(String(StringSpan(unsafe_from_utf8=Span(mid))), "0123456789")

    # Suffix range: the last 5 bytes of 100 000 digits.
    var tail = f.read_range(-5, 5)
    assert_equal(len(tail), 5)
    assert_equal(String(StringSpan(unsafe_from_utf8=Span(tail))), "56789")

    assert_true(not HttpInputFile(base + "/files/nope.txt").exists())


def test_http_connection_reuse() raises:
    """Twenty requests, one TCP connection — asserted from both ends.

    The pool's own counter says how many sockets it opened; the test
    server counts the distinct client ports it saw. Timing would only suggest
    reuse, these two prove it.
    """
    var base = _http_base()
    if base == "":
        print("SKIP test_http_connection_reuse: no server")
        return
    var c = HttpClient()
    reset_pool_stats()
    # This one may reuse a connection an earlier test left open, which is
    # itself the behaviour under test; what must not happen is a new socket
    # for each of the twenty that follow.
    assert_equal(c.get(base + "/ports/reset").status, 200)
    for _ in range(20):
        assert_equal(c.get(base + "/files/hello.txt").status, 200)
    var stats = pool_stats()
    assert_equal(stats[0], 21)
    assert_true(stats[1] <= 1)
    assert_true("count=1" in c.get(base + "/ports").text())


def _forked_requests(c: HttpClient, base: String, who: Int) raises -> Int:
    """What each child of `_check_fork` does; an exit status, 0 when right."""
    reset_pool_stats(c.pool)
    for k in range(40):
        var name = String(who) + "-" + String(k)
        var r = c.get(base + "/who/" + name)
        if r.status != 200 or r.text() != name:
            return 2  # someone else's answer
        if k == 0 and pool_stats(c.pool)[1] != 1:
            return 3  # rode the parent's connection
    return 0


def _check_fork(c: HttpClient, base: String) raises:
    """Forks four children off a process with a pooled connection. Each must
    connect for itself and read its own answers, and the parent must keep the
    connection it had."""
    assert_equal(c.get(base + "/who/parent").text(), "parent")
    # A batch not yet started holds a pool from before the fork. The first
    # child drops it, which must not hand that pool to the child's requests.
    var held = Optional[RequestMany](None)
    if c.pool == SHARED_POOL:
        held = RequestMany(c, [BatchRequest.get(base + "/who/held")], 1)
    var pids = List[c_int]()
    for who in range(4):
        var pid = external_call["fork", c_int]()
        if pid == 0:
            var status = 1
            try:
                if who == 0 and held:
                    _ = held.take()
                status = _forked_requests(c, base, who)
            except e:
                print("child", who, "of the fork test:", e)
            external_call["_exit", NoneType](c_int(status))
        assert_true(pid > 0, "fork failed")
        pids.append(pid)
    var bad = String()
    for k in range(len(pids)):
        var status: Array[c_int, 1] = [c_int(-1)]
        _ = external_call["waitpid", c_int](
            pids[k], status.unsafe_ptr(), c_int(0)
        )
        if status[0] != 0:
            bad += " " + String(Int(status[0]) >> 8)
    assert_equal(bad, "", "exit statuses of the children that failed")
    _ = held^  # the parent takes its pool back
    reset_pool_stats(c.pool)
    assert_equal(c.get(base + "/who/parent").text(), "parent")
    assert_equal(pool_stats(c.pool)[1], 0, "the parent had to reconnect")


def test_http_fork() raises:
    """Forked processes never share a connection, over http and https, in the
    shared pool and in private ones (#69)."""
    var bases = [_http_base(), getenv("OBJECTSTORE_TEST_TLS", "")]
    for base in bases:
        if base == "":
            print("SKIP part of test_http_fork: no server")
            continue
        var c = _once()
        c.verify_tls = False
        _check_fork(c, base)
        c.pool = new_connection_pool()
        _check_fork(c, base)
        if base.startswith("http://"):
            c.verify_tls = True
            _check_fork(c, base)
        free_connection_pool(c.pool)


def test_http_offers_only_http1() raises:
    """Against a server that prefers HTTP/2, single requests and batches
    still use HTTP/1.1: HTTP/2 would put a whole batch on one connection.
    The client offers no protocol (no ALPN), which the server reports as None
    and which means HTTP/1.1."""
    var base = getenv("OBJECTSTORE_TEST_TLS", "")
    if base == "":
        print("SKIP test_http_offers_only_http1: no server")
        return
    var want = String("None")
    var c = HttpClient()
    c.verify_tls = False
    assert_equal(c.get(base + "/").text(), want)
    var reqs = List[BatchRequest]()
    for _ in range(4):
        reqs.append(BatchRequest.get(base + "/"))
    var got = c.request_many(reqs, max_parallel=4)
    assert_equal(len(got), 4)
    for k in range(len(got)):
        assert_equal(got[k].text(), want)


def test_http_dedicated_pool() raises:
    """A private pool opens exactly one connection and no more."""
    var base = _http_base()
    if base == "":
        print("SKIP test_http_dedicated_pool: no server")
        return
    var pool = new_connection_pool()
    assert_true(pool != SHARED_POOL)
    var c = HttpClient()
    c.pool = pool
    for _ in range(5):
        assert_equal(c.get(base + "/files/hello.txt").status, 200)
    var stats = pool_stats(pool)
    assert_equal(stats[0], 5)
    assert_equal(stats[1], 1)
    free_connection_pool(pool)


# ---------------------------------------------------------------------------
# Range coalescing
# ---------------------------------------------------------------------------


def _digits(offset: Int, length: Int) -> String:
    """What `www/digits.txt` holds at `[offset, offset+length)`."""
    var out = List[UInt8](capacity=length)
    for i in range(offset, offset + length):
        out.append(UInt8(48 + i % 10))
    return String(StringSpan(unsafe_from_utf8=Span(out)))


def test_plan_ranges() raises:
    var near = List[ByteRange]()
    near.append(ByteRange(0, 100))
    near.append(ByteRange(100, 100))  # adjacent
    near.append(ByteRange(1200, 50))  # 1000 bytes on
    var plan = plan_ranges(near, 1024)
    assert_equal(len(plan.fetches), 1)
    assert_equal(plan.fetches[0].offset, 0)
    assert_equal(plan.fetches[0].length, 1250)
    assert_equal(plan.group_offset[2], 1200)
    assert_equal(plan.requests_saved(3), 2)

    # The same ranges with a gap too small to bridge the hole.
    var split = plan_ranges(near, 512)
    assert_equal(len(split.fetches), 2)
    assert_equal(split.fetches[0].length, 200)
    assert_equal(split.fetches[1].offset, 1200)
    assert_equal(split.group[2], 1)
    assert_equal(split.group_offset[2], 0)

    # Out of order in, original order out — a footer asked for last is
    # answered last even though it is fetched first.
    var jumbled = List[ByteRange]()
    jumbled.append(ByteRange(900, 100))
    jumbled.append(ByteRange(0, 100))
    jumbled.append(ByteRange(400, 100))
    var jp = plan_ranges(jumbled, DEFAULT_COALESCE_GAP)
    assert_equal(len(jp.fetches), 1)
    assert_equal(jp.fetches[0].offset, 0)
    assert_equal(jp.fetches[0].length, 1000)
    assert_equal(jp.group_offset[0], 900)
    assert_equal(jp.group_offset[1], 0)
    assert_equal(jp.group_offset[2], 400)

    # Overlapping ranges are one fetch, not two, and neither is stretched.
    var overlap = List[ByteRange]()
    overlap.append(ByteRange(0, 100))
    overlap.append(ByteRange(50, 20))
    var op = plan_ranges(overlap, 0)
    assert_equal(len(op.fetches), 1)
    assert_equal(op.fetches[0].length, 100)

    # A suffix range has no known position, so it is left on its own.
    var suffix = List[ByteRange]()
    suffix.append(ByteRange(0, 10))
    suffix.append(ByteRange(-5, 5))
    suffix.append(ByteRange(20, 0))
    var sp = plan_ranges(suffix, DEFAULT_COALESCE_GAP)
    assert_equal(len(sp.fetches), 1)
    assert_equal(sp.group[1], -1)
    assert_equal(sp.group[2], -1)

    assert_equal(len(plan_ranges(List[ByteRange]()).fetches), 0)


def test_http_read_ranges_coalesce() raises:
    """Six ranges, one request — and the same bytes as six requests."""
    var base = _http_base()
    if base == "":
        print("SKIP test_http_read_ranges_coalesce: no server")
        return
    var f = HttpInputFile(base + "/files/digits.txt")
    var want = List[ByteRange]()
    want.append(ByteRange(10, 10))
    want.append(ByteRange(37, 13))
    want.append(ByteRange(1000, 8))
    want.append(ByteRange(1008, 8))
    want.append(ByteRange(5000, 20))
    want.append(ByteRange(3, 4))

    reset_pool_stats()
    var got = f.read_ranges(want)
    var stats = pool_stats()
    assert_equal(len(got), 6)
    for k in range(len(want)):
        assert_equal(
            String(StringSpan(unsafe_from_utf8=Span(got[k]))),
            _digits(want[k].offset, want[k].length),
        )
    assert_equal(stats[0], 1)

    # A 64-byte gap splits them into three groups — the three clusters at 3,
    # at 1000 and at 5000 — and the bytes are identical either way.
    reset_pool_stats()
    var split = read_ranges_coalesced(f, want, 64)
    assert_equal(len(split), 6)
    for k in range(len(want)):
        assert_equal(
            String(StringSpan(unsafe_from_utf8=Span(split[k]))),
            _digits(want[k].offset, want[k].length),
        )
    assert_equal(pool_stats()[0], 3)


def test_http_request_many() raises:
    """Twenty ranges at once: each answer in its place, statuses included,
    and the second batch on the first one's connections."""
    var base = _http_base()
    if base == "":
        print("SKIP test_http_request_many: no server")
        return
    var c = HttpClient()
    var reqs = List[BatchRequest]()
    for k in range(20):
        reqs.append(
            BatchRequest.get(
                base + "/files/digits.txt",
                List[Header](),
                k * 4000,
                k * 4000 + 99,
            )
        )
    reqs.append(BatchRequest.get(base + "/status/404"))
    reqs.append(BatchRequest.get(base + "/files/hello.txt"))
    reset_batch_stats()
    var got = c.request_many(reqs, max_parallel=8)
    assert_equal(len(got), 22)
    for k in range(20):
        assert_equal(got[k].status, 206)
        assert_equal(
            String(StringSpan(unsafe_from_utf8=Span(got[k].body))),
            _digits(k * 4000, 100),
        )
    assert_equal(got[20].status, 404)
    assert_equal(got[21].text(), "hello objectstore\n")
    var first = batch_stats()
    assert_equal(first[0], 22)
    # Connections earlier tests opened may be reused: at most 8 new ones.
    assert_true(first[1] <= 8, "at most 8 connections")
    _ = c.request_many(reqs, max_parallel=8)
    var second = batch_stats()
    assert_equal(second[0], 44)
    # The second batch reuses the first one's connections; one or two may
    # have been closed by the server in between.
    assert_true(
        second[1] - first[1] <= 2, "the second batch reused its connections"
    )


def test_http_body_not_the_range_asked() raises:
    """An answer to a ranged GET that is shorter than the range, longer (a
    server that ignored the Range), or chunked and longer, comes back whole
    and unchanged, alone and in a batch."""
    var base = _http_base()
    if base == "":
        print("SKIP test_http_body_not_the_range_asked: no server")
        return
    var c = HttpClient()
    # /status/200 ignores Range and answers 22 bytes.
    var want = String('{"error":"status 200"}')
    var short = c.get(base + "/status/200", List[Header](), 0, 99)
    assert_equal(short.text(), want)
    var long = c.get(base + "/status/200", List[Header](), 0, 3)
    assert_equal(long.text(), want)
    # 3 MiB, chunked: no Content-Length to size the spill from.
    var n = 3 * 1024 * 1024 + 5
    var chunked = c.get(base + "/bigchunked/" + String(n), List[Header](), 0, 9)
    assert_equal(len(chunked.body), n)
    assert_equal(chunked.body[0], UInt8(ord("x")))
    assert_equal(chunked.body[n - 1], UInt8(ord("x")))
    var reqs = List[BatchRequest]()
    reqs.append(BatchRequest.get(base + "/status/200", List[Header](), 0, 99))
    reqs.append(BatchRequest.get(base + "/status/200", List[Header](), 0, 3))
    reqs.append(
        BatchRequest.get(
            base + "/bigchunked/" + String(n), List[Header](), 0, 9
        )
    )
    reqs.append(
        BatchRequest.get(base + "/files/digits.txt", List[Header](), 10, 109)
    )
    var got = c.request_many(reqs)
    assert_equal(got[0].text(), want)
    assert_equal(got[1].text(), want)
    assert_equal(len(got[2].body), n)
    assert_equal(got[2].body[n - 1], UInt8(ord("x")))
    assert_equal(got[3].status, 206)
    assert_equal(got[3].text(), _digits(10, 100))


def test_http_request_many_transport_failure() raises:
    """A request that can't connect raises once its retries are spent, like
    `request`; the batch around it doesn't hide that."""
    var c = HttpClient()
    c.retry = RetryPolicy.none()
    c.timeout_ms = 2000
    var reqs = List[BatchRequest]()
    reqs.append(BatchRequest.get(String("http://127.0.0.1:9/nothing")))
    reqs.append(BatchRequest.get(String("http://127.0.0.1:9/either")))
    with assert_raises(contains="failed"):
        _ = c.request_many(reqs)


def test_resolver_read_ranges() raises:
    """The resolver's `read_ranges` over a local file — the default loop."""
    var dir = getenv("OBJECTSTORE_TEST_DIR", "")
    if dir == "":
        print("SKIP test_resolver_read_ranges: OBJECTSTORE_TEST_DIR unset")
        return
    var path = dir + "/ranges.bin"
    var data = List[UInt8](capacity=4096)
    for i in range(4096):
        data.append(UInt8(i % 256))
    LocalOutputFile(path).overwrite(Span(data))

    var io = FileIOResolver()
    var want = List[ByteRange]()
    want.append(ByteRange(0, 16))
    want.append(ByteRange(2048, 16))
    want.append(ByteRange(4080, 16))
    var got = io.read_ranges(String("file://") + path, want)
    assert_equal(len(got), 3)
    assert_equal(got[0][0], data[0])
    assert_equal(got[1][0], data[2048])
    assert_equal(got[2][15], data[4095])
    local_delete(path)


# ---------------------------------------------------------------------------
# Retries
# ---------------------------------------------------------------------------


def _fast_retries(max_retries: Int) -> RetryPolicy:
    """The default policy with the waiting taken out, so the suite stays fast.

    `backoff_delay_ms` is unit-tested separately; what these tests are about
    is *which* requests are repeated, not how long the pause is.
    """
    var p = RetryPolicy()
    p.max_retries = max_retries
    p.base_delay_ms = 1
    p.max_delay_ms = 4
    return p^


def _attempts(base: String, key: String) raises -> Int:
    var c = HttpClient()
    var r = c.get(base + "/attempts?key=" + key)
    var text = r.text()
    var at = text.find("attempts=").or_else(-1)
    var end = text.find("\n", at).or_else(-1)
    return Int(
        String(StringSpan(unsafe_from_utf8=Span(text.as_bytes())[at + 9 : end]))
    )


def test_retry_classification() raises:
    """Which statuses and bodies are worth trying again — no server needed."""
    assert_true(retryable_status(429))
    assert_true(retryable_status(500))
    assert_true(retryable_status(503))
    assert_true(retryable_status(504))
    # Permanent facts about the server, not weather.
    assert_true(not retryable_status(501))
    assert_true(not retryable_status(505))
    assert_true(not retryable_status(404))
    assert_true(not retryable_status(403))
    assert_true(not retryable_status(200))

    var slow = _bytes(
        String("<Error><Code>SlowDown</Code><Message>x</Message></Error>")
    )
    assert_true(s3_retryable_error(Span(slow)))
    var timeout = _bytes(String("<Error><Code>RequestTimeout</Code></Error>"))
    assert_true(s3_retryable_error(Span(timeout)))
    var denied = _bytes(String("<Error><Code>AccessDenied</Code></Error>"))
    assert_true(not s3_retryable_error(Span(denied)))

    var plain = List[Header]()
    assert_true(is_idempotent(String("GET"), plain))
    assert_true(is_idempotent(String("PUT"), plain))
    assert_true(is_idempotent(String("DELETE"), plain))
    assert_true(not is_idempotent(String("POST"), plain))
    var keyed = List[Header]()
    keyed.append(Header("Idempotency-Key", "abc-123"))
    assert_true(is_idempotent(String("POST"), keyed))
    # iceberg.mojo sets the header with this exact casing; matching is
    # case-insensitive because HTTP is.
    var lower = List[Header]()
    lower.append(Header("idempotency-key", "abc-123"))
    assert_true(is_idempotent(String("POST"), lower))


def test_backoff_delay() raises:
    """Exponential, jittered, and capped."""
    var p = RetryPolicy()
    assert_equal(p.max_retries, 3)
    for attempt in range(1, 5):
        var window = 100 * (1 << (attempt - 1))
        var d = backoff_delay_ms(p, attempt)
        assert_true(d >= window // 2)
        assert_true(d <= window)
    # The ceiling holds however many attempts have gone by.
    assert_true(backoff_delay_ms(p, 20) <= p.max_delay_ms)
    assert_true(backoff_delay_ms(p, 20) >= p.max_delay_ms // 2)
    # A one-millisecond window degenerates instead of jittering to zero.
    var tiny = RetryPolicy()
    tiny.base_delay_ms = 1
    assert_equal(backoff_delay_ms(tiny, 1), 1)
    assert_true(backoff_delay_ms(RetryPolicy.none(), 1) <= 100)


def test_retry_transient_failures() raises:
    """Two 503s then a 200, and the same for a 429."""
    var base = _http_base()
    if base == "":
        print("SKIP test_retry_transient_failures: no server")
        return
    var c = HttpClient()
    c.retry = _fast_retries(3)

    var r = c.get(base + "/flaky/503/2?key=t503")
    assert_equal(r.status, 200)
    assert_true("attempts=3" in r.text())
    assert_equal(_attempts(base, String("t503")), 3)

    var r429 = c.get(base + "/flaky/429/1?key=t429")
    assert_equal(r429.status, 200)
    assert_equal(_attempts(base, String("t429")), 2)

    # 501 is permanent: one attempt, and the caller sees the real status.
    var r501 = c.get(base + "/flaky/501/5?key=t501")
    assert_equal(r501.status, 501)
    assert_equal(_attempts(base, String("t501")), 1)


def test_retry_gives_up() raises:
    """A server that never recovers: the caller gets the server's own answer."""
    var base = _http_base()
    if base == "":
        print("SKIP test_retry_gives_up: no server")
        return
    var c = HttpClient()
    c.retry = _fast_retries(2)
    var r = c.get(base + "/flaky/503/-1?key=always")
    assert_equal(r.status, 503)
    # One try plus two retries — not an invented transport error.
    assert_equal(_attempts(base, String("always")), 3)

    var off = HttpClient()
    off.retry = RetryPolicy.none()
    assert_equal(off.get(base + "/flaky/503/-1?key=off").status, 503)
    assert_equal(_attempts(base, String("off")), 1)

    # A transport failure still raises once the retries are spent.
    var dead = HttpClient()
    dead.retry = _fast_retries(2)
    dead.timeout_ms = 400
    with assert_raises():
        _ = dead.get(String("http://127.0.0.1:9/never-listening"))


def test_retry_only_when_repeatable() raises:
    """A bare POST is never repeated; one with an `Idempotency-Key` is."""
    var base = _http_base()
    if base == "":
        print("SKIP test_retry_only_when_repeatable: no server")
        return
    var c = HttpClient()
    c.retry = _fast_retries(3)
    var body = _bytes(String("commit"))

    var bare = c.post(base + "/flaky/503/2?key=post-bare", Span(body))
    assert_equal(bare.status, 503)
    assert_equal(_attempts(base, String("post-bare")), 1)

    # This is exactly what iceberg.mojo's REST commit sends.
    var hs = List[Header]()
    hs.append(Header("Idempotency-Key", "commit-42"))
    var keyed = c.post(base + "/flaky/503/2?key=post-key", Span(body), hs)
    assert_equal(keyed.status, 200)
    assert_true("idem=commit-42" in keyed.text())
    assert_equal(_attempts(base, String("post-key")), 3)

    # PUT is idempotent by definition, so it needs no header.
    var put = c.put(base + "/flaky/503/2?key=put", Span(body))
    assert_equal(put.status, 200)
    assert_equal(_attempts(base, String("put")), 3)


def test_retry_s3_error_codes() raises:
    """`SlowDown` and `RequestTimeout` arrive as a 400 and are still transient.
    """
    var base = _http_base()
    if base == "":
        print("SKIP test_retry_s3_error_codes: no server")
        return
    var c = HttpClient()
    c.retry = _fast_retries(3)

    var slow = c.get(base + "/flaky/400/2?key=slow&payload=s3slowdown")
    assert_equal(slow.status, 200)
    assert_equal(_attempts(base, String("slow")), 3)

    var to = c.get(base + "/flaky/400/1?key=reqto&payload=s3timeout")
    assert_equal(to.status, 200)
    assert_equal(_attempts(base, String("reqto")), 2)

    # A plain 400 is the caller's fault and is not repeated.
    var bad = c.get(base + "/flaky/400/5?key=plain400")
    assert_equal(bad.status, 400)
    assert_equal(_attempts(base, String("plain400")), 1)


# ---------------------------------------------------------------------------
# SigV4
# ---------------------------------------------------------------------------


def test_sigv4_test_suite() raises:
    """Every usable case of the published `aws-sig-v4-test-suite`."""
    var cases = sigv4_cases()
    assert_true(len(cases) >= 30)
    for i in range(len(cases)):
        ref c = cases[i]
        var when = AmzTime.from_amz_date(c.amz_date)
        var got = sign_request(
            c.method,
            c.path,
            c.params,
            c.headers,
            c.payload_hash,
            c.access_key,
            c.secret_key,
            c.region,
            c.service,
            when,
            c.normalize,
        )
        assert_equal(got.canonical_request, c.canonical)
        assert_equal(got.string_to_sign, c.sts)
        assert_equal(got.signature, c.signature)


def test_sigv4_canonical_pieces() raises:
    # S3 does not normalize: `..` is a legal key segment.
    assert_equal(canonical_path(String("/a/../b"), False), "/a/../b")
    assert_equal(canonical_path(String("/a/../b"), True), "/b")
    assert_equal(canonical_path(String(""), False), "/")
    assert_equal(canonical_path(String("/a b"), False), "/a%20b")

    var params = List[QueryParam]()
    params.append(QueryParam("b", "2"))
    params.append(QueryParam("a", "1"))
    params.append(QueryParam("a", "0"))
    assert_equal(canonical_query(params), "a=0&a=1&b=2")


def test_amz_time_from_epoch() raises:
    # 2015-08-30T12:36:00Z, the test suite's timestamp.
    var t = AmzTime.from_epoch(1440938160)
    assert_equal(t.amz_date, "20150830T123600Z")
    assert_equal(t.date_stamp, "20150830")
    # A leap day, and the epoch itself.
    assert_equal(AmzTime.from_epoch(1709208000).date_stamp, "20240229")
    assert_equal(AmzTime.from_epoch(0).amz_date, "19700101T000000Z")
    assert_equal(AmzTime.now().amz_date.byte_length(), 16)


# ---------------------------------------------------------------------------
# S3 — unit
# ---------------------------------------------------------------------------


def test_s3_addressing() raises:
    var creds = S3Credentials("AK", "SK", "")
    var virt = S3Client(S3Config("", "eu-west-1", False, creds.copy()))
    var a = virt.url_for(String("my-bucket"), String("a/b c.parquet"))
    assert_equal(
        a[0], "https://my-bucket.s3.eu-west-1.amazonaws.com/a/b%20c.parquet"
    )
    assert_equal(a[1], "my-bucket.s3.eu-west-1.amazonaws.com")
    assert_equal(a[2], "/a/b c.parquet")

    var pathy = S3Client(
        S3Config("http://minio.local:9000", "us-east-1", True, creds.copy())
    )
    var b = pathy.url_for(String("my-bucket"), String("k"))
    assert_equal(b[0], "http://minio.local:9000/my-bucket/k")
    assert_equal(b[1], "minio.local:9000")
    assert_equal(b[2], "/my-bucket/k")

    # A default port must be absent from the signed Host, because that is what
    # the client sends; signing it would produce SignatureDoesNotMatch.
    var defport = S3Client(
        S3Config("https://s3.example:443", "us-east-1", True, creds.copy())
    )
    assert_equal(defport.url_for(String("b"), String("k"))[1], "s3.example")


def test_split_s3_uri() raises:
    var p = split_s3_uri(String("s3://bucket/a/b/c"))
    assert_equal(p[0], "bucket")
    assert_equal(p[1], "a/b/c")
    # The Hadoop schemes address the same objects.
    assert_equal(split_s3_uri(String("s3a://bucket/k"))[0], "bucket")
    assert_equal(split_s3_uri(String("s3n://bucket/k"))[1], "k")
    with assert_raises():
        _ = split_s3_uri(String("gs://bucket/k"))


def test_s3_config_from_properties() raises:
    var props = Dict[String, String]()
    props["s3.endpoint"] = "http://minio:9000"
    props["s3.access-key-id"] = "AK"
    props["s3.secret-access-key"] = "SK"
    props["s3.session-token"] = "TOKEN"
    props["client.region"] = "ap-south-1"
    var c = S3Config.from_properties(props)
    assert_equal(c.endpoint, "http://minio:9000")
    assert_equal(c.credentials.access_key_id, "AK")
    assert_equal(c.credentials.session_token, "TOKEN")
    assert_equal(c.region, "ap-south-1")
    # A custom endpoint implies path style unless told otherwise.
    assert_true(c.path_style)
    assert_true(not c.anonymous)

    props["s3.region"] = "us-west-2"
    props["s3.path-style-access"] = "false"
    var c2 = S3Config.from_properties(props)
    assert_equal(c2.region, "us-west-2")
    assert_true(not c2.path_style)
    # Payload signing is on unless asked otherwise.
    assert_true(c2.sign_payload)

    props["s3.multipart.part-size-bytes"] = "16777216"
    props["s3.unsigned-payload"] = "true"
    var c3 = S3Config.from_properties(props)
    assert_equal(c3.multipart_part_size, 16777216)
    assert_equal(c3.multipart_threshold, 16777216)
    assert_true(not c3.sign_payload)


def test_s3_xml_parsing() raises:
    var body = String(
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<ListBucketResult><Name>b</Name><IsTruncated>true</IsTruncated>"
        "<NextContinuationToken>tok/1+2</NextContinuationToken>"
        "<Contents><Key>a/b&amp;c.parquet</Key><Size>1234</Size>"
        "<LastModified>2026-08-29T00:00:00.000Z</LastModified>"
        "<ETag>&quot;abc&quot;</ETag></Contents>"
        "<Contents><Key>a/d.parquet</Key><Size>0</Size></Contents>"
        "<CommonPrefixes><Prefix>a/sub/</Prefix></CommonPrefixes>"
        "</ListBucketResult>"
    )
    var r = parse_list_objects(body)
    assert_equal(len(r.objects), 2)
    assert_equal(r.objects[0].key, "a/b&c.parquet")
    assert_equal(r.objects[0].size, 1234)
    assert_equal(r.objects[0].etag, '"abc"')
    assert_equal(r.objects[1].size, 0)
    assert_equal(len(r.common_prefixes), 1)
    assert_equal(r.common_prefixes[0], "a/sub/")
    assert_true(r.is_truncated)
    assert_equal(r.next_continuation_token, "tok/1+2")

    assert_equal(xml_unescape(String("&lt;a&gt;&amp;&apos;&quot;")), "<a>&'\"")
    assert_equal(
        xml_text(
            String("<Error><Code>NoSuchKey</Code></Error>"), String("Code")
        ),
        "NoSuchKey",
    )


# ---------------------------------------------------------------------------
# FileIOResolver
# ---------------------------------------------------------------------------


def test_resolver_scheme_dispatch() raises:
    var io = FileIOResolver()
    assert_equal(io.backend_for(String("file:///a/b")), BACKEND_LOCAL)
    assert_equal(io.backend_for(String("/a/b")), BACKEND_LOCAL)
    assert_equal(io.backend_for(String("s3://b/k")), BACKEND_S3)
    assert_equal(io.backend_for(String("s3a://b/k")), BACKEND_S3)
    assert_equal(io.backend_for(String("https://h/k")), BACKEND_HTTP)
    assert_equal(io.backend_for(String("gs://b/k")), BACKEND_GCS)
    assert_equal(io.backend_for(String("gcs://b/k")), BACKEND_GCS)
    assert_equal(
        io.backend_for(String("abfss://c@a.dfs.core.windows.net/k")),
        BACKEND_AZURE,
    )
    assert_equal(
        io.backend_for(String("wasbs://c@a.blob.core.windows.net/k")),
        BACKEND_AZURE,
    )
    with assert_raises():
        _ = io.backend_for(String("hdfs://nn/k"))
    with assert_raises():
        _ = io.backend_for(String("ftp://h/k"))


def test_resolver_rebase() raises:
    var io = FileIOResolver()
    io.rebase(String("s3://prod/warehouse"), String("file:///tmp/copy"))
    assert_equal(
        io.resolve(String("s3://prod/warehouse/db/t/m.json")),
        "file:///tmp/copy/db/t/m.json",
    )
    assert_equal(io.resolve(String("s3://other/k")), "s3://other/k")
    assert_equal(
        io.backend_for(String("s3://prod/warehouse/db/t/m.json")),
        BACKEND_LOCAL,
    )


def test_resolver_storage_credentials_longest_prefix() raises:
    var io = FileIOResolver()
    io.set(String("s3.region"), String("us-east-1"))
    io.set(String("s3.access-key-id"), String("TABLE-KEY"))
    io.set(String("s3.secret-access-key"), String("TABLE-SECRET"))

    var broad = Dict[String, String]()
    broad["s3.access-key-id"] = "BROAD"
    broad["s3.secret-access-key"] = "BROAD-SECRET"
    broad["s3.session-token"] = "BROAD-TOKEN"
    io.add_storage_credential(String("s3://bucket/warehouse/"), broad^)

    var narrow = Dict[String, String]()
    narrow["s3.access-key-id"] = "NARROW"
    narrow["s3.secret-access-key"] = "NARROW-SECRET"
    narrow["s3.session-token"] = "NARROW-TOKEN"
    io.add_storage_credential(
        String("s3://bucket/warehouse/db/table/"), narrow^
    )

    # Longest prefix wins, whichever order the entries arrived in.
    var deep = io.s3_config_for(
        String("s3://bucket/warehouse/db/table/data/f.parquet")
    )
    assert_equal(deep.credentials.access_key_id, "NARROW")
    assert_equal(deep.credentials.session_token, "NARROW-TOKEN")

    var shallow = io.s3_config_for(
        String("s3://bucket/warehouse/other/f.parquet")
    )
    assert_equal(shallow.credentials.access_key_id, "BROAD")

    # No matching prefix: the resolver's own properties stand.
    var none = io.s3_config_for(String("s3://elsewhere/f.parquet"))
    assert_equal(none.credentials.access_key_id, "TABLE-KEY")
    assert_equal(none.region, "us-east-1")


def test_resolver_local_io() raises:
    var io = FileIOResolver()
    var loc = String("file://") + _scratch() + "/resolver.bin"
    var data = _bytes(String("resolver round trip"))
    io.write(loc, Span(data))
    assert_true(io.exists(loc))
    assert_equal(io.read_text(loc), "resolver round trip")
    assert_equal(io.new_input(loc).length(), 19)
    var mid = io.read_range(loc, 9, 5)
    assert_equal(String(StringSpan(unsafe_from_utf8=Span(mid))), "round")
    io.delete(loc)
    assert_true(not io.exists(loc))


def test_resolver_http_input() raises:
    var base = _http_base()
    if base == "":
        print("SKIP test_resolver_http_input: no server")
        return
    var io = FileIOResolver()
    var f = io.new_input(base + "/files/hello.txt")
    assert_equal(f.length(), 18)
    assert_equal(len(f.read_range(0, 5)), 5)
    with assert_raises():
        io.delete(base + "/files/hello.txt")


# ---------------------------------------------------------------------------
# GCS and Azure
#
# No live gate exists for either: there is no local emulator in the toolchain
# and neither takes credentials this repo could hold. What is tested is
# everything that is not the network — URL construction, the auth headers, the
# property names a REST catalog vends, and the listing documents — since that
# is where these backends can actually be wrong.
# ---------------------------------------------------------------------------


def test_gcs_urls_and_auth() raises:
    var props = Dict[String, String]()
    props["gcs.oauth2.token"] = "ya29.TOKEN"
    var c = GcsConfig.from_properties(props)
    assert_equal(c.endpoint, "https://storage.googleapis.com")
    assert_equal(
        c.url_for(String("bkt"), String("a/b c.parquet")),
        "https://storage.googleapis.com/bkt/a/b%20c.parquet",
    )
    var h = c.headers()
    assert_equal(len(h), 1)
    assert_equal(h[0].name, "Authorization")
    assert_equal(h[0].value, "Bearer ya29.TOKEN")

    # Iceberg calls the endpoint override `gcs.service.host`.
    props["gcs.service.host"] = "https://gcs.test:8443"
    assert_equal(
        GcsConfig.from_properties(props).url_for(String("b"), String("k")),
        "https://gcs.test:8443/b/k",
    )

    # With no token the requests go out anonymous rather than malformed.
    assert_equal(len(GcsConfig().headers()), 0)

    var parts = split_gcs_uri(String("gs://bucket/a/b"))
    assert_equal(parts[0], "bucket")
    assert_equal(parts[1], "a/b")
    assert_equal(split_gcs_uri(String("gcs://bucket/k"))[0], "bucket")
    with assert_raises():
        _ = split_gcs_uri(String("s3://bucket/k"))


def test_gcs_listing_is_s3_shaped() raises:
    """GCS's XML API answers with S3's `ListBucketResult`, which is the whole
    reason this backend needs no JSON parser."""
    var body = String(
        "<ListBucketResult><Name>b</Name><IsTruncated>false</IsTruncated>"
        "<Contents><Key>db/t/data/f.parquet</Key><Size>4096</Size></Contents>"
        "</ListBucketResult>"
    )
    var r = parse_list_objects(body)
    assert_equal(len(r.objects), 1)
    assert_equal(r.objects[0].key, "db/t/data/f.parquet")
    assert_equal(r.objects[0].size, 4096)
    assert_true(not r.is_truncated)


def test_azure_uri_parsing() raises:
    var a = parse_azure_uri(
        String("abfss://warehouse@acct.dfs.core.windows.net/db/t/m.json")
    )
    assert_equal(a.account, "acct")
    assert_equal(a.container, "warehouse")
    assert_equal(a.path, "db/t/m.json")

    var w = parse_azure_uri(String("wasbs://c@acct.blob.core.windows.net/x/y"))
    assert_equal(w.account, "acct")
    assert_equal(w.container, "c")
    assert_equal(w.path, "x/y")

    # `az://container/path` leaves the account to the configuration.
    var bare = parse_azure_uri(String("az://cont/p/q"))
    assert_equal(bare.account, "")
    assert_equal(bare.container, "cont")
    with assert_raises():
        _ = parse_azure_uri(String("s3://b/k"))


def test_azure_sas_urls_and_headers() raises:
    var props = Dict[String, String]()
    props["adls.sas-token.acct"] = "sv=2021-12-02&sig=SIGNATURE"
    var c = AzureConfig.from_properties(props, String("acct"))
    assert_equal(
        c.url_for(String("cont"), String("a/b c.parquet")),
        (
            "https://acct.blob.core.windows.net/cont/a/b%20c.parquet"
            "?sv=2021-12-02&sig=SIGNATURE"
        ),
    )
    # The SAS query already begins the query string, so a list request has to
    # append with `&`, not `?`.
    assert_true(
        c.list_url(String("cont"), String("db/"), String(""))
        .find("?sv=2021-12-02&sig=SIGNATURE&restype=container&comp=list")
        .or_else(-1)
        > 0
    )
    var h = c.headers()
    assert_equal(len(h), 1)
    assert_equal(h[0].name, "x-ms-version")
    assert_equal(h[0].value, BLOB_API_VERSION)
    # Every Azure PUT must declare the blob type.
    var wh = c.write_headers()
    assert_equal(len(wh), 2)
    assert_equal(wh[1].name, "x-ms-blob-type")
    assert_equal(wh[1].value, "BlockBlob")

    # An account-specific token beats the generic one.
    props["adls.sas-token"] = "sig=GENERIC"
    assert_true(
        AzureConfig.from_properties(props, String("acct"))
        .url_for(String("c"), String("k"))
        .find("SIGNATURE")
        .or_else(-1)
        > 0
    )
    assert_true(
        AzureConfig.from_properties(props, String("other"))
        .url_for(String("c"), String("k"))
        .find("GENERIC")
        .or_else(-1)
        > 0
    )

    var no_account = AzureConfig()
    with assert_raises():
        _ = no_account.base_url()


def test_azure_listing_xml() raises:
    var body = String(
        "<EnumerationResults><Blobs>"
        "<Blob><Name>db/t/a.parquet</Name>"
        "<Properties><Content-Length>128</Content-Length></Properties></Blob>"
        "<Blob><Name>db/t/b.parquet</Name>"
        "<Properties><Content-Length>0</Content-Length></Properties></Blob>"
        "</Blobs><NextMarker /></EnumerationResults>"
    )
    var blobs = xml_blocks(body, String("Blob"))
    assert_equal(len(blobs), 2)
    assert_equal(xml_text(blobs[0], String("Name")), "db/t/a.parquet")
    assert_equal(xml_text(blobs[0], String("Content-Length")), "128")
    # A self-closing `<NextMarker />` must not read as a marker value.
    assert_equal(xml_text(body, String("NextMarker")), "")


# ---------------------------------------------------------------------------
# S3 — end to end
# ---------------------------------------------------------------------------


def _s3_endpoint() -> String:
    return getenv("OBJECTSTORE_TEST_S3", "")


def _s3_bucket() -> String:
    return getenv("OBJECTSTORE_TEST_S3_BUCKET", "objectstore-test")


def _s3_client() raises -> S3Client:
    return S3Client(S3Config.from_env())


def _assert_only_signed_headers(report: String, what: String) raises:
    """Every header the server received is either in the request's signed set
    or one SigV4 lets travel unsigned and the transport always adds."""
    var got = _received_headers(report)
    assert_true("authorization" in got, what + ": unsigned")
    var auth = got["authorization"]
    var at = auth.find("SignedHeaders=").or_else(-1)
    assert_true(at >= 0, what + ": " + auth)
    var tail = String(auth[byte = at + 14 :])
    var comma = tail.find(",").or_else(-1)
    var names = String(tail[byte=0:comma]) if comma >= 0 else tail
    var signed = Dict[String, Bool]()
    for name in names.split(";"):
        signed[String(name)] = True
    for entry in got.items():
        var name = entry.key
        if name in signed:
            continue
        assert_true(
            name == "authorization"
            or name == "content-length"
            or name == "user-agent"
            or name == "accept"
            # Hop-by-hop, so never signed; a transport may send it.
            or name == "connection",
            what + " sent unsigned header '" + name + "': " + report,
        )


def test_s3_sends_only_signed_headers() raises:
    """What the client puts on the wire for each S3 write, checked against what
    was signed — against a local echo server, so it runs without AWS.

    MinIO accepts extra unsigned headers and does not read a POST body as a
    form, so it never noticed a default form Content-Type; real S3 did,
    and rejected every CompleteMultipartUpload. This is the check that would
    have caught it.
    """
    var base = _http_base()
    if base == "":
        print("SKIP test_s3_sends_only_signed_headers: no server")
        return
    var creds = S3Credentials("AKIDEXAMPLE", "secret", "token")
    var c = S3Client(S3Config(base, "us-east-2", True, creds^))
    var bucket = String("headers")
    var body = _bytes(String("<CompleteMultipartUpload/>"))

    # CompleteMultipartUpload itself: a POST with an XML body.
    var etags = List[String]()
    etags.append(String('"etag-1"'))
    c.complete_multipart_upload(bucket, String("k.parquet"), "up-1", etags)
    var last = HttpClient().get(base + "/headers-last").text()
    assert_true("method=POST" in last, last)
    _assert_only_signed_headers(last, "CompleteMultipartUpload")
    # Typed by the client itself, so no transport default can reintroduce
    # the bug.
    var sent = _received_headers(last)
    assert_true("content-type" in sent, "untyped Complete body: " + last)
    assert_equal(sent["content-type"], "application/xml")

    # The generic paths: POST and PUT with a body, with and without a
    # caller Content-Type, and the body-less POST of CreateMultipartUpload.
    var params = List[QueryParam]()
    params.append(QueryParam("uploadId", "up-1"))
    var none = List[Header]()
    var typed = List[Header]()
    typed.append(Header("Content-Type", "application/octet-stream"))
    for method in ["POST", "PUT"]:
        var m = String(method)
        var r = c.request(m, bucket, String("k"), params, Span(body), none)
        _assert_only_signed_headers(r.text(), m + " with body")
        r = c.request(m, bucket, String("k"), params, Span(body), typed)
        _assert_only_signed_headers(r.text(), m + " with typed body")
    var create = List[QueryParam]()
    create.append(QueryParam("uploads", ""))
    var r = c.request(
        "POST",
        bucket,
        String("k"),
        create,
        Span[UInt8, ImmUnsafeUntrackedOrigin](),
        none,
    )
    _assert_only_signed_headers(r.text(), "CreateMultipartUpload")


def test_s3_unsigned_payload() raises:
    """`s3.unsigned-payload=true` signs `UNSIGNED-PAYLOAD` in place of the
    body hash. MinIO verifies signatures, so a successful round trip is proof
    the canonical request is right — and a multipart body exercises the same
    path per part."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_unsigned_payload: no S3 server")
        return
    var props = Dict[String, String]()
    props["s3.unsigned-payload"] = "true"
    var config = S3Config.from_properties(props)
    assert_true(not config.sign_payload)
    var c = S3Client(config^)
    var bucket = _s3_bucket()
    var key = String("unsigned/payload.bin")

    var data = List[UInt8]()
    for i in range(4096):
        data.append(UInt8((i * 7) % 256))
    c.put_object(bucket, key, Span(data), String("application/octet-stream"))
    assert_equal(
        sha256_hex(Span(c.get_object(bucket, key))), sha256_hex(Span(data))
    )
    c.delete_object(bucket, key)
    assert_true(not c.object_exists(bucket, key))


def test_s3_roundtrip() raises:
    if _s3_endpoint() == "":
        print(
            "SKIP test_s3_roundtrip: no S3 server (OBJECTSTORE_TEST_S3 unset;"
            " set MINIO_BINARY or install moto)"
        )
        return
    var c = _s3_client()
    var bucket = _s3_bucket()
    var key = String("round/trip.bin")

    var data = List[UInt8]()
    for i in range(4096):
        data.append(UInt8(i % 256))
    c.put_object(bucket, key, Span(data), String("application/octet-stream"))

    assert_true(c.object_exists(bucket, key))
    assert_equal(c.object_length(bucket, key), 4096)

    var got = c.get_object(bucket, key)
    assert_equal(len(got), 4096)
    for i in range(0, 4096, 97):
        assert_equal(got[i], data[i])

    var ranged = c.get_object(bucket, key, 100, 149)
    assert_equal(len(ranged), 50)
    assert_equal(ranged[0], data[100])
    assert_equal(ranged[49], data[149])

    c.delete_object(bucket, key)
    assert_true(not c.object_exists(bucket, key))
    # Deleting a missing key is not an error.
    c.delete_object(bucket, key)
    with assert_raises():
        _ = c.get_object(bucket, key)


def test_s3_keys_needing_encoding() raises:
    if _s3_endpoint() == "":
        print("SKIP test_s3_keys_needing_encoding: no S3 server")
        return
    var c = _s3_client()
    var bucket = _s3_bucket()
    # Iceberg partition paths look exactly like this.
    var key = String("db/table/data/region=eu west/00000-1-a b.parquet")
    var body = _bytes(String("encoded-key"))
    c.put_object(bucket, key, Span(body))
    assert_equal(
        String(StringSpan(unsafe_from_utf8=Span(c.get_object(bucket, key)))),
        "encoded-key",
    )
    c.delete_object(bucket, key)


def test_s3_listing() raises:
    if _s3_endpoint() == "":
        print("SKIP test_s3_listing: no S3 server")
        return
    var c = _s3_client()
    var bucket = _s3_bucket()
    var body = _bytes(String("x"))
    for i in range(7):
        c.put_object(
            bucket, String("listing/part-") + String(i) + ".txt", Span(body)
        )
    c.put_object(bucket, String("listing/sub/deep.txt"), Span(body))

    var flat = c.list_all(bucket, String("listing/"))
    assert_equal(len(flat.objects), 8)

    # A delimiter turns the flat key space into one level of "directories".
    var grouped = c.list_objects_v2(bucket, String("listing/"), String("/"))
    assert_equal(len(grouped.objects), 7)
    assert_equal(len(grouped.common_prefixes), 1)
    assert_equal(grouped.common_prefixes[0], "listing/sub/")

    # Pagination: max-keys forces more than one page.
    var page = c.list_objects_v2(bucket, String("listing/"), String(""), 3)
    assert_equal(len(page.objects), 3)
    assert_true(page.is_truncated)
    assert_true(page.next_continuation_token != "")
    var page2 = c.list_objects_v2(
        bucket, String("listing/"), String(""), 3, page.next_continuation_token
    )
    assert_equal(len(page2.objects), 3)
    assert_true(page2.objects[0].key != page.objects[0].key)

    for i in range(len(flat.objects)):
        c.delete_object(bucket, flat.objects[i].key)


def test_s3_large_object() raises:
    if _s3_endpoint() == "":
        print("SKIP test_s3_large_object: no S3 server")
        return
    var config = S3Config.from_env()
    # Force the single-`PUT` path: 20 MB is over the multipart threshold now,
    # and S3 takes a single PUT up to 5 GB, so this half still has to work.
    config.multipart_threshold = 0
    var c = S3Client(config^)
    var bucket = _s3_bucket()
    var key = String("large/20mb.bin")
    var n = 20 * 1024 * 1024
    var data = List[UInt8](capacity=n)
    for i in range(n):
        data.append(UInt8(i % 251))

    c.put_object(bucket, key, Span(data))
    assert_equal(c.object_length(bucket, key), n)
    var tail = c.get_object(bucket, key, n - 16, n - 1)
    assert_equal(len(tail), 16)
    assert_equal(tail[15], data[n - 1])
    var whole = c.get_object(bucket, key)
    assert_equal(len(whole), n)
    assert_equal(whole[n - 1], data[n - 1])
    c.delete_object(bucket, key)


def test_s3_multipart_upload() raises:
    """20 MB and 40 MB through `CreateMultipartUpload`/`UploadPart`/`Complete`.

    Verified by hash rather than by length: a part uploaded out of order, or a
    part list assembled wrong, produces an object of exactly the right size and
    entirely the wrong contents.
    """
    if _s3_endpoint() == "":
        print("SKIP test_s3_multipart_upload: no S3 server")
        return
    var c = _s3_client()
    var bucket = _s3_bucket()

    # ── 20 MB with the default 8 MiB parts: three parts, the last short ────
    var n = 20 * 1024 * 1024
    var data = List[UInt8](capacity=n)
    for i in range(n):
        data.append(UInt8((i * 7 + 3) % 251))
    var key = String("multipart/20mb.bin")
    c.put_object(bucket, key, Span(data), String("application/octet-stream"))

    assert_equal(c.object_length(bucket, key), n)
    var digest = sha256_hex(Span(data))
    assert_equal(sha256_hex(Span(c.get_object(bucket, key))), digest)
    # A multipart object's ETag is a digest of the part digests plus `-<parts>`,
    # which is how the server itself says the upload really was multipart.
    var etag = c.head_object(bucket, key).header("ETag")
    assert_true(etag.find("-3").or_else(-1) > 0)
    # Ranges still address the assembled object, not a part.
    var mid = c.get_object(bucket, key, 9 * 1024 * 1024, 9 * 1024 * 1024 + 15)
    assert_equal(len(mid), 16)
    assert_equal(mid[0], data[9 * 1024 * 1024])
    c.delete_object(bucket, key)

    # ── 40 MB in 5 MiB parts: eight of them, the minimum S3 allows ─────────
    var big_n = 40 * 1024 * 1024
    var big = List[UInt8](capacity=big_n)
    for i in range(big_n):
        big.append(UInt8((i * 13 + 101) % 251))
    var big_config = S3Config.from_env()
    big_config.multipart_part_size = 5 * 1024 * 1024
    big_config.multipart_threshold = 5 * 1024 * 1024
    var big_client = S3Client(big_config^)
    var big_key = String("multipart/40mb.bin")
    big_client.put_object(bucket, big_key, Span(big))

    assert_equal(big_client.object_length(bucket, big_key), big_n)
    assert_equal(
        sha256_hex(Span(big_client.get_object(bucket, big_key))),
        sha256_hex(Span(big)),
    )
    assert_true(
        big_client.head_object(bucket, big_key)
        .header("ETag")
        .find("-8")
        .or_else(-1)
        > 0
    )
    big_client.delete_object(bucket, big_key)


def test_s3_multipart_abort() raises:
    """An abandoned upload can be aborted, and is gone once it has been."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_multipart_abort: no S3 server")
        return
    var c = _s3_client()
    var bucket = _s3_bucket()
    var key = String("multipart/aborted.bin")
    var upload_id = c.create_multipart_upload(bucket, key)
    assert_true(upload_id != "")

    var part = List[UInt8](capacity=MIN_PART_SIZE)
    for i in range(MIN_PART_SIZE):
        part.append(UInt8(i % 251))
    var etag = c.upload_part(bucket, key, upload_id, 1, Span(part))
    assert_true(etag != "")

    c.abort_multipart_upload(bucket, key, upload_id)
    # Nothing was ever committed, and the id no longer exists.
    assert_true(not c.object_exists(bucket, key))
    var etags = List[String]()
    etags.append(etag)
    with assert_raises():
        c.complete_multipart_upload(bucket, key, upload_id, etags)


def test_s3_multipart_via_resolver() raises:
    """`FileIOResolver.write` picks up multipart without being told."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_multipart_via_resolver: no S3 server")
        return
    var io = FileIOResolver()
    io.set(String("s3.endpoint"), _s3_endpoint())
    io.set(String("s3.access-key-id"), getenv("AWS_ACCESS_KEY_ID", ""))
    io.set(String("s3.secret-access-key"), getenv("AWS_SECRET_ACCESS_KEY", ""))
    io.set(String("s3.region"), String("us-east-1"))
    # Iceberg's own property name, in Iceberg's own units.
    io.set(String("s3.multipart.part-size-bytes"), String(MIN_PART_SIZE))

    var n = 12 * 1024 * 1024
    var data = List[UInt8](capacity=n)
    for i in range(n):
        data.append(UInt8((i * 31 + 5) % 251))
    var loc = String("s3://") + _s3_bucket() + "/multipart/resolver.bin"
    io.write(loc, Span(data))
    assert_equal(sha256_hex(Span(io.read_all(loc))), sha256_hex(Span(data)))
    io.delete(loc)


def test_s3_read_ranges_coalesce() raises:
    """A Parquet-shaped read against MinIO: many chunks, few requests."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_read_ranges_coalesce: no S3 server")
        return
    var io = FileIOResolver()
    io.set(String("s3.endpoint"), _s3_endpoint())
    io.set(String("s3.access-key-id"), getenv("AWS_ACCESS_KEY_ID", ""))
    io.set(String("s3.secret-access-key"), getenv("AWS_SECRET_ACCESS_KEY", ""))
    io.set(String("s3.region"), String("us-east-1"))

    var n = 256 * 1024
    var data = List[UInt8](capacity=n)
    for i in range(n):
        data.append(UInt8((i * 17 + 7) % 251))
    var loc = String("s3://") + _s3_bucket() + "/ranges/chunks.bin"
    io.write(loc, Span(data))

    # Eight "column chunks", consecutive but for the columns skipped between.
    var want = List[ByteRange]()
    for k in range(8):
        want.append(ByteRange(k * 16 * 1024, 4096))
    # …and the footer, asked for last, as a Parquet reader would.
    want.append(ByteRange(n - 1024, 1024))

    var f = io.new_input(loc)
    reset_pool_stats()
    var got = f.read_ranges(want)
    var requests = pool_stats()[0]
    assert_equal(len(got), 9)
    for k in range(len(want)):
        assert_equal(len(got[k]), want[k].length)
        assert_equal(got[k][0], data[want[k].offset])
        assert_equal(
            got[k][want[k].length - 1],
            data[want[k].offset + want[k].length - 1],
        )
    # All nine spans fall inside one 256 KiB window, so one GET answers
    # them; nine separate `read_range` calls would be nine.
    assert_equal(requests, 1)
    io.delete(loc)


def _minio_io() -> FileIOResolver:
    var io = FileIOResolver()
    io.set(String("s3.endpoint"), _s3_endpoint())
    io.set(String("s3.access-key-id"), getenv("AWS_ACCESS_KEY_ID", ""))
    io.set(String("s3.secret-access-key"), getenv("AWS_SECRET_ACCESS_KEY", ""))
    io.set(String("s3.region"), String("us-east-1"))
    return io^


def test_s3_read_ranges_at_once() raises:
    """Ranges too far apart to coalesce, as a Parquet file's row groups are:
    one signed GET each, all in flight together, bytes as asked."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_read_ranges_at_once: no S3 server")
        return
    var io = _minio_io()
    var n = 8 * 1024 * 1024
    var data = List[UInt8](capacity=n)
    for i in range(n):
        data.append(UInt8((i * 31 + 3) % 253))
    var loc = String("s3://") + _s3_bucket() + "/ranges/row-groups.bin"
    io.write(loc, Span(data))
    var want = List[ByteRange]()
    for k in range(5):
        # 1.5 MiB apart: more than the 1 MiB coalescing gap.
        want.append(ByteRange(k * 1536 * 1024, 200_000))
    want.append(ByteRange(n - 8, 8))
    reset_batch_stats()
    var got = io.new_input(loc).read_ranges(want)
    assert_equal(len(got), 6)
    for k in range(len(want)):
        assert_equal(len(got[k]), want[k].length)
        for j in [0, want[k].length // 2, want[k].length - 1]:
            assert_equal(got[k][j], data[want[k].offset + j])
    assert_equal(batch_stats()[0], 6)
    io.delete(loc)


def test_s3_suffix_reads() raises:
    """ "The last N bytes" of an S3 object, without the cache: one ranged GET
    (`Range: bytes=-N`), no HEAD, and the whole object when N is larger than
    it, as HTTP does. Alone, among other ranges, and across files."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_suffix_reads: no S3 server")
        return
    var io = _minio_io()
    var n = 300_000
    var data = _pattern(n, 11)
    var loc = String("s3://") + _s3_bucket() + "/suffix/obj.bin"
    io.write(loc, Span(data))
    var f = io.new_input(loc)

    reset_pool_stats()
    reset_batch_stats()
    var tail = f.read_range(-8, 8)
    _check_range(tail, data, n - 8, 8)
    assert_equal(pool_stats()[0], 1)
    assert_equal(batch_stats()[0], 0)

    # More than the object holds: all of it.
    var all = f.read_range(-(n + 100), n + 100)
    assert_equal(len(all), n)
    assert_true(all == data)

    # Among other ranges: the suffix goes out in the same batch.
    var want: List[ByteRange] = [
        ByteRange(0, 4),
        ByteRange(-1000, 1000),
        ByteRange(200_000, 50),
    ]
    reset_pool_stats()
    reset_batch_stats()
    var got = f.read_ranges(want)
    assert_equal(len(got), 3)
    _check_range(got[0], data, 0, 4)
    _check_range(got[1], data, n - 1000, 1000)
    _check_range(got[2], data, 200_000, 50)
    assert_equal(batch_stats()[0], 2)
    assert_equal(pool_stats()[0], 0)

    # Several files' footers at once, as a scan asks for them.
    var other = String("s3://") + _s3_bucket() + "/suffix/other.bin"
    var data2 = _pattern(5000, 12)
    io.write(other, Span(data2))
    var tails: List[List[ByteRange]] = [
        [ByteRange(-64, 64)],
        [ByteRange(-6000, 6000), ByteRange(10, 10)],
    ]
    reset_pool_stats()
    reset_batch_stats()
    var many = io.read_ranges_many([loc, other], tails)
    _check_range(many[0][0], data, n - 64, 64)
    assert_true(many[1][0] == data2)
    _check_range(many[1][1], data2, 10, 10)
    assert_equal(batch_stats()[0], 3)
    assert_equal(pool_stats()[0], 0)

    # An empty object has no last bytes.
    var empty = String("s3://") + _s3_bucket() + "/suffix/empty.bin"
    io.write(empty, Span(List[UInt8]()))
    assert_equal(len(io.new_input(empty).read_range(-8, 8)), 0)
    for ref l in [loc, other, empty]:
        io.delete(l)


def test_suffix_reads_other_backends() raises:
    """The same suffix reads through the plain HTTP, GCS and Azure backends,
    all pointed at the local test server, and a local file: one request each
    and no HEAD."""
    var base = _http_base()
    if base == "":
        print("SKIP test_suffix_reads_other_backends: no server")
        return
    var io = FileIOResolver()
    io.set(String("gcs.endpoint"), base)
    io.set(String("azure.endpoint"), base)
    for loc in [
        base + "/files/digits.txt",
        String("gs://files/digits.txt"),
        String("az://files/digits.txt"),
    ]:
        var f = io.new_input(loc)
        reset_pool_stats()
        reset_batch_stats()
        var tail = f.read_range(-7, 7)
        assert_equal(String(StringSpan(unsafe_from_utf8=Span(tail))), "3456789")
        assert_equal(pool_stats()[0], 1, loc)
        var all = f.read_range(-200_000, 200_000)
        assert_equal(len(all), 100_000, loc)
        var got = f.read_ranges([ByteRange(5, 3), ByteRange(-4, 4)])
        assert_equal(String(StringSpan(unsafe_from_utf8=Span(got[0]))), "567")
        assert_equal(String(StringSpan(unsafe_from_utf8=Span(got[1]))), "6789")
    var www = getenv("OBJECTSTORE_TEST_WWW", "")
    if www != "":
        var lf = io.new_input(String("file://") + www + "/digits.txt")
        var lt = lf.read_range(-7, 7)
        assert_equal(String(StringSpan(unsafe_from_utf8=Span(lt))), "3456789")
        assert_equal(len(lf.read_range(-200_000, 200_000)), 100_000)


def test_s3_read_all_many() raises:
    """Twelve small objects in one batch, in the order asked, and a missing
    one named in the error."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_read_all_many: no S3 server")
        return
    var io = _minio_io()
    var locs = List[String]()
    for k in range(12):
        var loc = String("s3://") + _s3_bucket() + "/many/m-" + String(k)
        io.write(loc, String("manifest ", k).as_bytes())
        locs.append(loc)
    reset_batch_stats()
    var got = io.read_all_many(locs)
    assert_equal(len(got), 12)
    for k in range(12):
        assert_equal(
            String(StringSpan(unsafe_from_utf8=Span(got[k]))),
            String("manifest ", k),
        )
    assert_equal(batch_stats()[0], 12)
    var bad = locs.copy()
    bad.append(String("s3://") + _s3_bucket() + "/many/missing")
    with assert_raises(contains="many/missing"):
        _ = io.read_all_many(bad)
    for ref loc in locs:
        io.delete(loc)


def test_s3_read_ranges_many() raises:
    """Three files' footers and chunks in one batch, each answered from its
    own file, and a local file alongside."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_read_ranges_many: no S3 server")
        return
    var io = _minio_io()
    var locs = List[String]()
    var datas = List[List[UInt8]]()
    var ranges = List[List[ByteRange]]()
    for f in range(3):
        var n = 3 * 1024 * 1024
        var data = List[UInt8](capacity=n)
        for i in range(n):
            data.append(UInt8((i * 7 + f * 13) % 251))
        var loc = String("s3://") + _s3_bucket() + "/many-ranges/f" + String(f)
        io.write(loc, Span(data))
        locs.append(loc)
        var want: List[ByteRange] = [
            ByteRange(100 + f, 5000),
            ByteRange(2 * 1024 * 1024, 70_000),
            ByteRange(n - 512 * 1024, 512 * 1024),
        ]
        ranges.append(want^)
        datas.append(data^)
    reset_batch_stats()
    var got = io.read_ranges_many(locs, ranges)
    assert_equal(len(got), 3)
    for f in range(3):
        assert_equal(len(got[f]), 3)
        for k in range(3):
            ref r = ranges[f][k]
            assert_equal(len(got[f][k]), r.length)
            for j in [0, r.length - 1]:
                assert_equal(got[f][k][j], datas[f][r.offset + j])
    # The first range of each file stands alone; the other two are
    # under 1 MiB apart and coalesce: two requests a file, one batch.
    assert_equal(batch_stats()[0], 6)
    for ref loc in locs:
        io.delete(loc)


def test_s3_read_ranges_many_async() raises:
    """`objectstore.aio.ReadRangesMany` gives what read_ranges_many gives: three
    files on S3, a suffix range, and a local file alongside."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_read_ranges_many_async: no S3 server")
        return
    var io = _minio_io()
    var locs = List[String]()
    var ranges = List[List[ByteRange]]()
    var n = 2 * 1024 * 1024
    for f in range(3):
        var data = List[UInt8](capacity=n)
        for i in range(n):
            data.append(UInt8((i * 11 + f * 17) % 251))
        var loc = String("s3://") + _s3_bucket() + "/async-ranges/f" + String(f)
        io.write(loc, Span(data))
        locs.append(loc)
        var want: List[ByteRange] = [
            ByteRange(7 + f, 4000),
            ByteRange(1024 * 1024, 90_000),
            ByteRange(-1000, 1000),
        ]
        ranges.append(want^)
    var local = _scratch() + "/async-local.bin"
    var ldata = List[UInt8](length=50_000, fill=UInt8(42))
    io.write(local, Span(ldata))
    locs.append(local)
    var lr: List[ByteRange] = [ByteRange(10, 100)]
    ranges.append(lr^)
    var sync = io.read_ranges_many(locs, ranges)
    var got = block_on(ReadRangesMany(io, locs.copy(), ranges.copy()))
    assert_equal(len(got), 4)
    for f in range(4):
        assert_equal(len(got[f]), len(sync[f]))
        for k in range(len(sync[f])):
            assert_true(
                got[f][k] == sync[f][k],
                "file " + String(f) + " range " + String(k),
            )
    for ref loc in locs:
        io.delete(loc)


def test_s3_read_ranges_many_async_missing_object() raises:
    if _s3_endpoint() == "":
        print(
            "SKIP test_s3_read_ranges_many_async_missing_object: no S3 server"
        )
        return
    var io = _minio_io()
    var locs = List[String]()
    locs.append(String("s3://") + _s3_bucket() + "/async-ranges/nope")
    var ranges = List[List[ByteRange]]()
    var r: List[ByteRange] = [ByteRange(0, 10)]
    ranges.append(r^)
    with assert_raises(contains="HTTP 404"):
        _ = block_on(ReadRangesMany(io, locs^, ranges^))


def test_request_many_async_retries_each_request() raises:
    """RequestMany retries a request on its own while the others carry on,
    and hands back a permanent status rather than raising."""
    var base = _http_base()
    if base == "":
        print("SKIP test_request_many_async_retries_each_request: no server")
        return
    var c = HttpClient()
    c.retry = _fast_retries(3)
    var reqs = List[BatchRequest]()
    reqs.append(BatchRequest.get(base + "/flaky/503/2?key=am1"))
    reqs.append(BatchRequest.get(base + "/files/hello.txt"))
    reqs.append(BatchRequest.get(base + "/flaky/501/5?key=am2"))
    reqs.append(
        BatchRequest.get(base + "/files/hello.txt", range_start=0, range_end=4)
    )
    var got = block_on(RequestMany(c, reqs^, 2))
    assert_equal(got[0].status, 200)
    assert_equal(_attempts(base, String("am1")), 3)
    assert_equal(got[1].text(), "hello objectstore\n")
    assert_equal(got[2].status, 501)
    assert_equal(_attempts(base, String("am2")), 1)
    assert_equal(got[3].text(), "hello")


def test_s3_virtual_host_addressing() raises:
    var vhost = getenv("OBJECTSTORE_TEST_S3_VHOST", "")
    if vhost == "":
        print(
            "SKIP test_s3_virtual_host_addressing: needs MinIO with"
            " MINIO_DOMAIN and *.localhost resolution"
        )
        return
    var config = S3Config.from_env()
    config.endpoint = vhost
    config.path_style = False
    var c = S3Client(config^)
    var bucket = _s3_bucket()
    var key = String("vhost/object.txt")
    var body = _bytes(String("virtual host addressing"))
    c.put_object(bucket, key, Span(body))
    assert_equal(
        String(StringSpan(unsafe_from_utf8=Span(c.get_object(bucket, key)))),
        "virtual host addressing",
    )
    c.delete_object(bucket, key)


def test_s3_presigned_url() raises:
    if _s3_endpoint() == "":
        print("SKIP test_s3_presigned_url: no S3 server")
        return
    var c = _s3_client()
    var bucket = _s3_bucket()
    var key = String("presigned/data.txt")
    var body = _bytes(String("presigned payload"))
    c.put_object(bucket, key, Span(body))

    var url = c.presign_get(bucket, key, 900)
    assert_true(url.find("X-Amz-Signature=").or_else(-1) > 0)
    assert_true(url.find("X-Amz-Credential=").or_else(-1) > 0)

    # The whole point: a client with no credentials at all can read it.
    var anon = HttpInputFile(url)
    assert_equal(
        String(StringSpan(unsafe_from_utf8=Span(anon.read_all()))),
        "presigned payload",
    )
    var ranged = anon.read_range(0, 9)
    assert_equal(String(StringSpan(unsafe_from_utf8=Span(ranged))), "presigned")
    c.delete_object(bucket, key)


def test_s3_via_resolver() raises:
    if _s3_endpoint() == "":
        print("SKIP test_s3_via_resolver: no S3 server")
        return
    var io = FileIOResolver()
    io.set(String("s3.endpoint"), _s3_endpoint())
    io.set(String("s3.access-key-id"), getenv("AWS_ACCESS_KEY_ID", ""))
    io.set(String("s3.secret-access-key"), getenv("AWS_SECRET_ACCESS_KEY", ""))
    io.set(String("s3.region"), String("us-east-1"))

    var loc = String("s3://") + _s3_bucket() + "/resolver/via.txt"
    var data = _bytes(String("resolver over s3"))
    io.write(loc, Span(data))
    assert_true(io.exists(loc))
    assert_equal(io.read_text(loc), "resolver over s3")
    assert_equal(
        String(StringSpan(unsafe_from_utf8=Span(io.read_range(loc, 9, 4)))),
        "over",
    )
    var listed = io.list(String("s3://") + _s3_bucket() + "/resolver/")
    assert_equal(len(listed), 1)
    assert_equal(listed[0], loc)
    io.delete(loc)
    assert_true(not io.exists(loc))


def test_s3_bad_credentials() raises:
    if _s3_endpoint() == "":
        print("SKIP test_s3_bad_credentials: no S3 server")
        return
    if getenv("OBJECTSTORE_TEST_S3_KIND", "") != "minio":
        print("SKIP test_s3_bad_credentials: only MinIO verifies signatures")
        return
    var config = S3Config.from_env()
    config.credentials = S3Credentials("wrong", "alsowrong", "")
    config.anonymous = False
    var c = S3Client(config^)
    with assert_raises():
        _ = c.get_object(_s3_bucket(), String("anything"))


# ---------------------------------------------------------------------------
# EC2 instance-role credentials, against tests/imds_server.py
# ---------------------------------------------------------------------------

comptime _ROLE_ENV: List[StaticString] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_ENDPOINT_URL",
    "AWS_ENDPOINT_URL_S3",
    "AWS_EC2_METADATA_DISABLED",
    "AWS_EC2_METADATA_SERVICE_ENDPOINT",
]


def _set_env(name: StaticString, value: String):
    if value == "":
        _ = unsetenv(name)
    else:
        _ = setenv(name, value)


def test_from_env_falls_back_to_the_instance_role() raises:
    """No keys and no endpoint: the IMDSv2 role's credentials; keys in the
    environment, a custom endpoint or AWS_EC2_METADATA_DISABLED win."""
    var imds = getenv("OBJECTSTORE_TEST_IMDS", "")
    if imds == "":
        print("SKIP test_from_env_falls_back_to_the_instance_role: no mock")
        return
    var saved = List[String]()
    for name in materialize[_ROLE_ENV]():
        saved.append(getenv(name, ""))
        _ = unsetenv(name)
    _ = setenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", imds)
    try:
        var role = S3Config.from_env()
        assert_equal(role.credentials.access_key_id, "ASIAMOCKIMDSKEY")
        assert_equal(role.credentials.secret_access_key, "mock/imds/secret")
        assert_equal(role.credentials.session_token, "mock-imds-session-token")
        assert_true(not role.anonymous)
        # Cached: the same answer again.
        var again = instance_credentials()
        assert_true(Bool(again))
        assert_equal(again.value().access_key_id, "ASIAMOCKIMDSKEY")

        _ = setenv("AWS_ACCESS_KEY_ID", "env-key")
        _ = setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
        assert_equal(S3Config.from_env().credentials.access_key_id, "env-key")
        _ = unsetenv("AWS_ACCESS_KEY_ID")
        _ = unsetenv("AWS_SECRET_ACCESS_KEY")

        _ = setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:1")
        assert_true(S3Config.from_env().anonymous)
        _ = unsetenv("AWS_ENDPOINT_URL")

        _ = setenv("AWS_EC2_METADATA_DISABLED", "true")
        assert_true(S3Config.from_env().anonymous)
        assert_true(not instance_credentials())
    finally:
        var i = 0
        for name in materialize[_ROLE_ENV]():
            _set_env(name, saved[i])
            i += 1


# ---------------------------------------------------------------------------
# Block cache
# ---------------------------------------------------------------------------


struct _SourceLog(Movable):
    """What a `_CountingSource` was asked for. Written under `lock`, since
    the threaded test shares one."""

    var lock: Int64
    var calls: Int
    var ranges: Int
    var bytes: Int

    def __init__(out self):
        self.lock = 0
        self.calls = 0
        self.ranges = 0
        self.bytes = 0


@fieldwise_init
struct _CountingSource(BlockSource, Copyable, Movable):
    """An in-memory object that counts the requests the cache sends it."""

    var data: List[UInt8]
    var log_addr: Int

    def read_ranges(self, ranges: List[ByteRange]) raises -> List[List[UInt8]]:
        var log = Pointer[_SourceLog, MutUnsafeUntrackedOrigin](
            unsafe_from_address=self.log_addr
        )
        var lock = Pointer[Int64, MutUnsafeUntrackedOrigin](to=log[].lock)
        while True:
            var expected = Int64(0)
            if Atomic[Int64].compare_exchange(lock, expected, Int64(1)):
                break
        log[].calls += 1
        log[].ranges += len(ranges)
        Atomic[Int64].store(lock, Int64(0))
        var out = List[List[UInt8]]()
        for ref r in ranges:
            var end = min(r.offset + r.length, len(self.data))
            var piece = List[UInt8]()
            if r.offset < end:
                piece.extend(Span(self.data)[r.offset : end])
            out.append(piece^)
        return out^


def _pattern(n: Int, seed: Int) -> List[UInt8]:
    var out = List[UInt8](capacity=n)
    for i in range(n):
        out.append(UInt8((i * 131 + seed * 7 + i // 977) % 251))
    return out^


def _cache_dir(name: String) raises -> String:
    var d = _scratch() + "/block-cache-" + name
    if path_exists(d):
        for loc in local_list(d):
            local_delete(parse_uri(loc).local_path())
    return d^


def _block_files(dir: String) raises -> Int:
    """How many block files `dir` holds (not counting `.procs/` and
    `.sync.lock`, which say who has it open)."""
    var n = 0
    for loc in local_list(dir):
        if loc.endswith(".blk"):
            n += 1
    return n


def _check_range(
    got: List[UInt8], data: List[UInt8], offset: Int, length: Int
) raises:
    var end = min(offset + length, len(data))
    assert_equal(len(got), max(0, end - offset))
    for i in range(len(got)):
        if got[i] != data[offset + i]:
            assert_equal(Int(got[i]), Int(data[offset + i]))


def test_block_cache_config() raises:
    assert_equal(parse_size("1048576"), 1048576)
    assert_equal(parse_size("64K"), 64 * 1024)
    assert_equal(parse_size("10 GiB"), 10 * 1024 * 1024 * 1024)
    assert_equal(parse_size("2mb"), 2 * 1024 * 1024)
    with assert_raises(contains="bad size"):
        _ = parse_size("12 parsecs")
    var props = Dict[String, String]()
    assert_true(not BlockCacheConfig.from_properties(props))
    props["block-cache.directory"] = "/var/cache/objectstore"
    var cfg = BlockCacheConfig.from_properties(props).value().copy()
    assert_equal(cfg.max_bytes, 1024 * 1024 * 1024)
    assert_equal(cfg.block_size, 1024 * 1024)
    props["block-cache.max-bytes"] = "20G"
    props["block-cache.block-size"] = "256K"
    props["block-cache.immutable-suffixes"] = ".parquet, .avro"
    cfg = BlockCacheConfig.from_properties(props).value().copy()
    assert_equal(cfg.max_bytes, 20 * 1024 * 1024 * 1024)
    assert_equal(cfg.block_size, 256 * 1024)
    assert_true(cfg.is_immutable("s3://b/t/data/00000-0.parquet"))
    assert_true(cfg.is_immutable("s3://b/t/metadata/snap-1.avro"))
    assert_true(not cfg.is_immutable("s3://b/t/metadata/version-hint.text"))
    assert_equal(cfg.min_free_bytes, 0)
    assert_equal(cfg.version_max_age_ms, 0)
    props["block-cache.min-free-bytes"] = "5G"
    props["block-cache.version-max-age-ms"] = "250"
    cfg = BlockCacheConfig.from_properties(props).value().copy()
    assert_equal(cfg.min_free_bytes, 5 * 1024 * 1024 * 1024)
    assert_equal(cfg.version_max_age_ms, 250)
    props["block-cache.version-max-age-ms"] = "-1"
    with assert_raises(contains="must not be negative"):
        _ = BlockCacheConfig.from_properties(props)
    # The cache is off by default: a resolver without the property has none.
    assert_true(not FileIOResolver().block_cache())


def test_block_cache_hits_and_misses() raises:
    """A second read of the same ranges is served from disk; adjacent missing
    blocks go out as one range, and all of them in one call."""
    var cfg = BlockCacheConfig(_cache_dir("hits"))
    cfg.block_size = 1024
    var cache = BlockCache.open(cfg)
    cache.reset_stats()
    var data = _pattern(10_000, 1)
    var log = _SourceLog()
    var src = _CountingSource(data.copy(), Int(Pointer(to=log)))
    var want = List[ByteRange]()
    want.append(ByteRange(100, 2500))  # blocks 0..2
    want.append(ByteRange(6000, 100))  # block 5
    want.append(ByteRange(9500, 1000))  # block 9, short, past the end
    var got = cache.read_ranges(src, "mem://a", "v1", len(data), want)
    assert_equal(log.calls, 1)
    assert_equal(log.ranges, 3)
    _check_range(got[0], data, 100, 2500)
    _check_range(got[1], data, 6000, 100)
    _check_range(got[2], data, 9500, 1000)
    var st = cache.stats()
    assert_equal(st.misses, 5)
    assert_equal(st.hits, 0)
    assert_equal(st.blocks, 5)

    # Same ranges again: no source call at all.
    var again = cache.read_ranges(src, "mem://a", "v1", len(data), want)
    assert_equal(log.calls, 1)
    for k in range(3):
        assert_equal(again[k], got[k])
    assert_equal(cache.stats().hits, 5)

    # Blocks 2..6: 2 and 5 are on disk; 3-4 is one range and 6 another.
    var mid = List[ByteRange]()
    mid.append(ByteRange(2048, 5 * 1024))
    var m = cache.read_ranges(src, "mem://a", "v1", len(data), mid)
    assert_equal(log.calls, 2)
    assert_equal(log.ranges, 5)
    _check_range(m[0], data, 2048, 5 * 1024)

    # A suffix range, the way a Parquet footer is read, with the length
    # known: served from block 9, already on disk.
    var foot = List[ByteRange]()
    foot.append(ByteRange(-300, 300))
    var f = cache.read_ranges(src, "mem://a", "v1", len(data), foot)
    assert_equal(log.calls, 2)
    _check_range(f[0], data, len(data) - 300, 300)

    # Length unknown (an immutable file): the short last block on disk says
    # where the object ends, so nothing past it is asked for.
    var tail = List[ByteRange]()
    tail.append(ByteRange(9300, 4000))
    var t = cache.read_ranges(src, "mem://a", "v1", -1, tail)
    assert_equal(log.calls, 2)
    _check_range(t[0], data, 9300, 4000)


def test_block_cache_new_version_is_not_stale() raises:
    """A changed object (another ETag) never gets the old blocks."""
    var cfg = BlockCacheConfig(_cache_dir("version"))
    cfg.block_size = 512
    var cache = BlockCache.open(cfg)
    var old = _pattern(3000, 2)
    var new = _pattern(3000, 3)
    var log = _SourceLog()
    var want = List[ByteRange]()
    want.append(ByteRange(0, 3000))
    var a = cache.read_ranges(
        _CountingSource(old.copy(), Int(Pointer(to=log))),
        "mem://v",
        "etag:1",
        3000,
        want,
    )
    var b = cache.read_ranges(
        _CountingSource(new.copy(), Int(Pointer(to=log))),
        "mem://v",
        "etag:2",
        3000,
        want,
    )
    assert_equal(log.calls, 2)
    assert_true(a[0] == old)
    assert_true(b[0] == new)


def test_block_cache_stays_under_budget() raises:
    var cfg = BlockCacheConfig(_cache_dir("budget"))
    cfg.block_size = 1000
    # Room for four blocks and their 40-byte headers.
    cfg.max_bytes = 4 * 1040
    var cache = BlockCache.open(cfg)
    cache.reset_stats()
    var data = _pattern(20_000, 4)
    var log = _SourceLog()
    var src = _CountingSource(data.copy(), Int(Pointer(to=log)))
    for k in range(20):
        var want = List[ByteRange]()
        want.append(ByteRange(k * 1000, 1000))
        var got = cache.read_ranges(src, "mem://b", "v", len(data), want)
        _check_range(got[0], data, k * 1000, 1000)
        assert_true(cache.stats().bytes <= cfg.max_bytes)
    var st = cache.stats()
    assert_equal(st.blocks, 4)
    assert_equal(st.evictions, 16)
    # Least recently used goes first: touch block 16, then add one more, and
    # 17 (not 16) is the one evicted.
    var w16 = List[ByteRange]()
    w16.append(ByteRange(16_000, 10))
    _ = cache.read_ranges(src, "mem://b", "v", len(data), w16)
    var calls = log.calls
    var w0 = List[ByteRange]()
    w0.append(ByteRange(0, 10))
    _ = cache.read_ranges(src, "mem://b", "v", len(data), w0)
    _ = cache.read_ranges(src, "mem://b", "v", len(data), w16)
    assert_equal(log.calls, calls + 1)
    var w17 = List[ByteRange]()
    w17.append(ByteRange(17_000, 10))
    _ = cache.read_ranges(src, "mem://b", "v", len(data), w17)
    assert_equal(log.calls, calls + 2)
    # The files on disk are the index.
    assert_equal(_block_files(cfg.directory), 4)


def test_block_cache_survives_restart() raises:
    """A new index over the same directory finds the blocks already there,
    and drops one whose bytes were damaged."""
    var cfg = BlockCacheConfig(_cache_dir("restart"))
    cfg.block_size = 1024
    var data = _pattern(8192, 5)
    var log = _SourceLog()
    var src = _CountingSource(data.copy(), Int(Pointer(to=log)))
    var want = List[ByteRange]()
    want.append(ByteRange(0, 8192))
    var first = BlockCache.open_detached(cfg)
    _ = first.read_ranges(src, "mem://r", "v", len(data), want)
    assert_equal(log.calls, 1)

    var second = BlockCache.open_detached(cfg)
    assert_equal(second.stats().blocks, 8)
    var got = second.read_ranges(src, "mem://r", "v", len(data), want)
    assert_equal(log.calls, 1)
    assert_true(got[0] == data)
    assert_equal(second.stats().hits, 8)

    # Flip one payload byte of block 3 and leave a torn temporary file.
    var path = cfg.directory + "/" + second.block_name("mem://r", "v", 3)
    var raw = LocalInputFile(path).read_all()
    raw[100] = raw[100] ^ 0xFF
    LocalOutputFile(path).overwrite(Span(raw))
    LocalOutputFile(path + ".tmp.1.1").overwrite(Span(raw))

    var third = BlockCache.open_detached(cfg)
    assert_true(not path_exists(path + ".tmp.1.1"))
    var again = third.read_ranges(src, "mem://r", "v", len(data), want)
    assert_true(again[0] == data)
    var st = third.stats()
    assert_equal(st.corrupt, 1)
    assert_equal(st.hits, 7)
    assert_equal(st.misses, 1)
    assert_equal(log.calls, 2)
    assert_equal(log.ranges, 2)


@fieldwise_init
struct _ThreadCtx(Movable):
    var cache_addr: Int
    var data: List[UInt8]
    var log_addr: Int
    var seed: Int
    var failures: Int


comptime _OpaquePtr = Pointer[UInt8, MutUnsafeUntrackedOrigin]


def _reader_thread(arg: _OpaquePtr) -> _OpaquePtr:
    var ctx = Pointer[_ThreadCtx, MutUnsafeUntrackedOrigin](
        unsafe_from_address=Int(arg)
    )
    try:
        var cache = BlockCache(unsafe_state_address=ctx[].cache_addr)
        var src = _CountingSource(ctx[].data.copy(), ctx[].log_addr)
        var state = UInt32(ctx[].seed * 2654435761 + 1)
        for _ in range(200):
            var off = Int(_xorshift32(state) % 60_000)
            var n = Int(_xorshift32(state) % 5000) + 1
            var want = List[ByteRange]()
            want.append(ByteRange(off, n))
            var got = cache.read_ranges(
                src, "mem://t", "v", len(ctx[].data), want
            )
            var end = min(off + n, len(ctx[].data))
            if len(got[0]) != end - off:
                ctx[].failures += 1
                continue
            for i in range(len(got[0])):
                if got[0][i] != ctx[].data[off + i]:
                    ctx[].failures += 1
                    break
    except:
        ctx[].failures += 1000
    return arg


def test_block_cache_threads() raises:
    """Eight threads reading overlapping ranges through one small cache, so
    lookups, inserts and evictions race: every byte must still be right and
    the budget held."""
    var cfg = BlockCacheConfig(_cache_dir("threads"))
    cfg.block_size = 1024
    cfg.max_bytes = 24 * 1064
    var cache = BlockCache.open(cfg)
    var data = _pattern(64_000, 6)
    var log = _SourceLog()
    var ctxs = List[_ThreadCtx]()
    for t in range(8):
        ctxs.append(
            _ThreadCtx(
                cache_addr=cache._addr,
                data=data.copy(),
                log_addr=Int(Pointer(to=log)),
                seed=t + 1,
                failures=0,
            )
        )
    var tids = List[UInt64]()
    for t in range(8):
        var tid = UInt64(0)
        var rc = external_call[
            "pthread_create",
            c_int,
            Pointer[UInt64, MutUnsafeUntrackedOrigin],
            Int,
            def(_OpaquePtr) thin -> _OpaquePtr,
            _OpaquePtr,
        ](
            Pointer[UInt64, MutUnsafeUntrackedOrigin](
                unsafe_from_address=Int(Pointer(to=tid))
            ),
            0,
            _reader_thread,
            _OpaquePtr(unsafe_from_address=Int(Pointer(to=ctxs[t]))),
        )
        assert_equal(Int(rc), 0)
        tids.append(tid)
    for t in range(8):
        _ = external_call["pthread_join", c_int, UInt64, Int](tids[t], 0)
    for t in range(8):
        assert_equal(ctxs[t].failures, 0)
    var st = cache.stats()
    assert_true(st.bytes <= cfg.max_bytes)
    assert_true(st.hits > 0)
    assert_true(st.evictions > 0)


struct _HttpThreadCtx(Movable):
    var url: String
    var rounds: Int
    var per_batch: Int
    var seed: Int
    var failures: Int

    def __init__(out self, url: String, rounds: Int, per_batch: Int, seed: Int):
        self.url = url
        self.rounds = rounds
        self.per_batch = per_batch
        self.seed = seed
        self.failures = 0


def _http_thread(arg: _OpaquePtr) -> _OpaquePtr:
    """`rounds` of one blocking GET, then a batch, every byte checked."""
    var ctx = Pointer[_HttpThreadCtx, MutUnsafeUntrackedOrigin](
        unsafe_from_address=Int(arg)
    )
    try:
        var c = HttpClient()
        for r in range(ctx[].rounds):
            var at = (ctx[].seed * 131 + r * 17) % 900
            var one = c.get(ctx[].url, List[Header](), at, at + 99)
            if one.text() != _digits(at, 100):
                ctx[].failures += 1
            var reqs = List[BatchRequest]()
            for k in range(ctx[].per_batch):
                var lo = at + k * 1000
                reqs.append(
                    BatchRequest.get(ctx[].url, List[Header](), lo, lo + 99)
                )
            var got = c.request_many(reqs, max_parallel=ctx[].per_batch)
            for k in range(len(got)):
                if got[k].text() != _digits(at + k * 1000, 100):
                    ctx[].failures += 1
    except:
        ctx[].failures += 1000
    return arg


def _run_http_threads(mut ctxs: List[_HttpThreadCtx]) raises:
    """One thread per context, all at once, joined."""
    var tids = List[UInt64]()
    for t in range(len(ctxs)):
        var tid = UInt64(0)
        var rc = external_call[
            "pthread_create",
            c_int,
            Pointer[UInt64, MutUnsafeUntrackedOrigin],
            Int,
            def(_OpaquePtr) thin -> _OpaquePtr,
            _OpaquePtr,
        ](
            Pointer[UInt64, MutUnsafeUntrackedOrigin](
                unsafe_from_address=Int(Pointer(to=tid))
            ),
            0,
            _http_thread,
            _OpaquePtr(unsafe_from_address=Int(Pointer(to=ctxs[t]))),
        )
        assert_equal(Int(rc), 0)
        tids.append(tid)
    for t in range(len(tids)):
        _ = external_call["pthread_join", c_int, UInt64, Int](tids[t], 0)
    for t in range(len(ctxs)):
        assert_equal(ctxs[t].failures, 0)


def test_http_connections_outlive_their_thread() raises:
    """Ten threads one after another, as an overlapped scan starts one per
    group of files: each takes over the last one's connections, for single
    requests and for batches, instead of opening its own."""
    var base = _http_base()
    if base == "":
        print("SKIP test_http_connections_outlive_their_thread: no server")
        return
    reset_batch_stats()
    reset_pool_stats()
    for t in range(10):
        var ctxs = List[_HttpThreadCtx]()
        ctxs.append(_HttpThreadCtx(base + "/files/digits.txt", 1, 4, t))
        _run_http_threads(ctxs)
    # One thread's worth, and a little slack for a connection the server
    # closed in between. Without the hand-over: 40 and 10.
    var opened = batch_stats()[1]
    assert_true(opened <= 8, "batches opened " + String(opened))
    var singles = pool_stats()[1]
    assert_true(singles <= 3, "single requests opened " + String(singles))


def test_http_threads_come_and_go() raises:
    """Many threads at once, over and over, so handles
    change hands while others are in use: every byte must be right."""
    var base = _http_base()
    if base == "":
        print("SKIP test_http_threads_come_and_go: no server")
        return
    for wave in range(6):
        var ctxs = List[_HttpThreadCtx]()
        for t in range(24):
            ctxs.append(
                _HttpThreadCtx(
                    base + "/files/digits.txt", 1 + t % 3, 3, wave * 24 + t
                )
            )
        _run_http_threads(ctxs)


def _minio_cached_io(dir: String) -> FileIOResolver:
    var io = _minio_io()
    io.set(String("block-cache.directory"), dir)
    io.set(String("block-cache.block-size"), String("256K"))
    io.set(String("block-cache.immutable-suffixes"), String(".parquet"))
    return io^


def test_s3_block_cache() raises:
    """Against MinIO: results identical with the cache on and off, a second
    read of the same ranges sends no GET, and an overwritten object is read
    anew."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_block_cache: no S3 server")
        return
    var plain = _minio_io()
    var io = _minio_cached_io(_cache_dir("s3"))
    var cache = io.block_cache().value().copy()
    cache.reset_stats()
    var n = 3 * 1024 * 1024 + 12345
    var data = _pattern(n, 7)
    var loc = String("s3://") + _s3_bucket() + "/block-cache/obj.bin"
    var pq = String("s3://") + _s3_bucket() + "/block-cache/data.parquet"
    plain.write(loc, Span(data))
    plain.write(pq, Span(data))
    var want = List[ByteRange]()
    want.append(ByteRange(0, 4))
    want.append(ByteRange(300_000, 900_000))
    want.append(ByteRange(2_500_000, 1000))
    want.append(ByteRange(-8, 8))

    # The suffix range is checked against the data, not against an uncached
    # read: that one is compared without it.
    var first3 = List[ByteRange]()
    for k in range(3):
        first3.append(want[k].copy())
    var off = plain.new_input(loc).read_ranges(first3)
    var on = io.new_input(loc).read_ranges(want)
    assert_equal(len(on), 4)
    for k in range(3):
        assert_true(on[k] == off[k])
    _check_range(on[3], data, n - 8, 8)
    off.append(on[3].copy())
    assert_true(cache.stats().misses > 0)

    # Second read: a HEAD for the ETag and no GET.
    reset_pool_stats()
    reset_batch_stats()
    var hits = cache.stats().hits
    var again = io.new_input(loc).read_ranges(want)
    for k in range(len(on)):
        assert_true(again[k] == off[k])
    assert_true(cache.stats().hits > hits)
    assert_equal(pool_stats()[0], 1)
    assert_equal(batch_stats()[0], 0)

    # An immutable file is not even HEADed the second time.
    _ = io.new_input(pq).read_ranges(want)
    reset_pool_stats()
    reset_batch_stats()
    var p2 = io.new_input(pq).read_ranges(want)
    for k in range(len(p2)):
        assert_true(p2[k] == off[k])
    assert_equal(pool_stats()[0], 0)
    assert_equal(batch_stats()[0], 0)
    assert_true(io.read_all(pq) == data)

    # Overwritten: a new ETag, so new bytes.
    var data2 = _pattern(n, 8)
    plain.write(loc, Span(data2))
    var fresh = io.new_input(loc).read_range(300_000, 1000)
    _check_range(fresh, data2, 300_000, 1000)
    assert_true(io.read_all(loc) == data2)
    assert_true(cache.stats().bytes <= cache.max_bytes())
    plain.delete(loc)
    plain.delete(pq)


def test_resolver_block_cache_skips_local_and_version_hint() raises:
    """Local files and `version-hint.text` are read directly."""
    var dir = _scratch()
    var io = FileIOResolver()
    io.set(String("block-cache.directory"), _cache_dir("local"))
    var path = dir + "/bc-local.txt"
    io.write(String("file://") + path, String("abc").as_bytes())
    var f = io.new_input(String("file://") + path)
    assert_true(not f._cached())
    assert_equal(io.read_text(String("file://") + path), "abc")
    var h = io.new_input("https://example.invalid/t/metadata/version-hint.text")
    assert_true(not h._cache)
    var d = io.new_input("https://example.invalid/t/data/x.parquet")
    assert_true(Bool(d._cache))


def _requests() raises -> Int:
    """Requests sent since the counters were reset, single and batched."""
    return pool_stats()[0] + batch_stats()[0]


def _reset_requests() raises:
    reset_pool_stats()
    reset_batch_stats()


def test_block_cache_has_blocks() raises:
    """Which blocks of an object are on disk, whatever their version, is
    known without the version, also after a restart; block files named the
    old way are deleted when the directory is opened."""
    var cfg = BlockCacheConfig(_cache_dir("has-blocks"))
    cfg.block_size = 1024
    var cache = BlockCache.open_detached(cfg)
    var data = _pattern(10_000, 9)
    var log = _SourceLog()
    var src = _CountingSource(data.copy(), Int(Pointer(to=log)))
    _ = cache.read_ranges(src, "mem://h", "v1", len(data), [ByteRange(0, 3000)])
    assert_true(cache.has_blocks("mem://h", [ByteRange(2500, 10)]))
    assert_true(not cache.has_blocks("mem://h", [ByteRange(5000, 10)]))
    assert_true(not cache.has_blocks("mem://other", [ByteRange(0, 10)]))
    # A suffix range of unknown length could be anywhere.
    assert_true(cache.has_blocks("mem://h", [ByteRange(-10, 10)]))
    assert_true(not cache.has_blocks("mem://h", [ByteRange(-10, 10)], 10_000))
    # Another version of the same blocks still counts.
    _ = cache.read_ranges(src, "mem://h", "v2", len(data), [ByteRange(0, 10)])
    # An unknown version stores nothing unless the source vouches for one;
    # a plain BlockSource does not.
    var blocks = cache.stats().blocks
    var got = cache.read_ranges(src, "mem://h", "", -1, [ByteRange(6000, 100)])
    _check_range(got[0], data, 6000, 100)
    assert_equal(cache.stats().blocks, blocks)

    # A file named the way the cache did before the object hash led it.
    var old = (
        cfg.directory + "/ab/" + "01234567890123456789012345678901234567-3.blk"
    )
    LocalOutputFile(old).overwrite(Span(_pattern(100, 1)))
    var after = BlockCache.open_detached(cfg)
    assert_true(not path_exists(old))
    assert_equal(after.stats().blocks, blocks)
    assert_true(after.has_blocks("mem://h", [ByteRange(2500, 10)]))
    assert_true(not after.has_blocks("mem://h", [ByteRange(5000, 10)]))
    var name = after.block_name("mem://h", "v1", 2)
    assert_true(
        name.startswith(cache.block_name("mem://h", "v9", 7)[byte=0:33])
    )
    # `src` points at `log`: keep it alive until the last read.
    _ = log.calls


def test_block_cache_shared_directory() raises:
    """Two indexes over one directory, as two processes would have (each
    `open_detached` registers like a process of its own): a block one
    stores is a hit for the other at once, a block one evicts is a plain
    miss for the other, the directory as a whole keeps to the budget, and a
    temporary file is deleted only once its writer has gone."""
    var cfg = BlockCacheConfig(_cache_dir("shared"))
    cfg.block_size = 1024
    # 32 blocks with their headers; the sync interval is then one block.
    cfg.max_bytes = 32 * 1064
    var a = BlockCache.open_detached(cfg)
    var b = BlockCache.open_detached(cfg)
    var data = _pattern(40 * 1024, 11)
    var log = _SourceLog()
    var src = _CountingSource(data.copy(), Int(Pointer(to=log)))

    # Stored by a, read by b: no fetch, and b's has_blocks knows.
    _ = a.read_ranges(src, "mem://s", "v", len(data), [ByteRange(0, 4096)])
    assert_equal(log.calls, 1)
    assert_true(b.has_blocks("mem://s", [ByteRange(1000, 10)]))
    assert_true(not b.has_blocks("mem://s", [ByteRange(8000, 10)]))
    var got = b.read_ranges(
        src, "mem://s", "v", len(data), [ByteRange(0, 4096)]
    )
    assert_equal(log.calls, 1)
    _check_range(got[0], data, 0, 4096)
    assert_equal(b.stats().hits, 4)

    # Deleted behind b's back (as a's eviction would): a miss, not corrupt.
    a.clear()
    got = b.read_ranges(src, "mem://s", "v", len(data), [ByteRange(0, 4096)])
    _check_range(got[0], data, 0, 4096)
    assert_equal(log.calls, 2)
    assert_equal(b.stats().corrupt, 0)

    # Both fill the directory with blocks of their own: each alone would
    # keep 32, together they keep about 32, not 64.
    for k in range(40):
        var r: List[ByteRange] = [ByteRange(k * 1024, 1024)]
        if k % 2 == 0:
            _ = a.read_ranges(src, "mem://fill", "v", len(data), r)
        else:
            _ = b.read_ranges(src, "mem://fill", "v", len(data), r)
    var on_disk = _block_files(cfg.directory)
    assert_true(on_disk <= 32 + 2, String(on_disk, " blocks on disk"))
    assert_true(on_disk >= 24, String(on_disk, " blocks on disk"))

    # A temporary file of a writer that is alive (b's) stays; one of a
    # writer that has gone (no lock under .procs/) is deleted on open.
    var live = String(cfg.directory, "/ab/x.blk.tmp.", b._state()[].me, ".1")
    var dead = String(cfg.directory, "/ab/x.blk.tmp.999999999-1-1.1")
    LocalOutputFile(live).overwrite(Span(_pattern(10, 1)))
    LocalOutputFile(dead).overwrite(Span(_pattern(10, 1)))
    _ = BlockCache.open_detached(cfg)
    assert_true(path_exists(live))
    assert_true(not path_exists(dead))
    local_delete(live)
    _ = log.calls


def test_free_bytes_matches_statvfs() raises:
    """`free_bytes` reads `struct statvfs` at offsets chosen per platform; a
    wrong layout reads some other field. Python's `os.statvfs` is the
    reference, within 1% or 64 MiB, since other processes write too."""
    var dir = _scratch()
    var mine = free_bytes(dir)
    var out = run(
        "python -c 'import os, sys; s = os.statvfs(sys.argv[1]);"
        " print(s.f_bavail * s.f_frsize)' "
        + dir
    )
    var theirs = Int(String(out.strip()))
    var tolerance = max(64 * 1024 * 1024, theirs // 100)
    assert_true(theirs > 0, "python says " + out)
    assert_true(
        abs(mine - theirs) <= tolerance,
        String("free_bytes ", mine, " but os.statvfs ", theirs),
    )


def test_block_cache_free_space_floor() raises:
    """Below the floor nothing is stored, and blocks are evicted until the
    filesystem would have the floor free again."""
    assert_equal(_floor_budget(100, 50, 0), 100)
    assert_equal(_floor_budget(100, 500, 400), 100)
    assert_equal(_floor_budget(100, 350, 400), 50)
    assert_equal(_floor_budget(100, 10, 400), 0)

    var B = 1024 * 1024
    var cfg = BlockCacheConfig(_cache_dir("floor"))
    cfg.block_size = B
    var data = _pattern(8 * B, 10)
    var log = _SourceLog()
    var src = _CountingSource(data.copy(), Int(Pointer(to=log)))
    var all: List[ByteRange] = [ByteRange(0, 8 * B)]
    var cache = BlockCache.open(cfg)
    _ = cache.read_ranges(src, "mem://f", "v", len(data), all)
    assert_equal(cache.stats().blocks, 8)

    # 3.5 blocks short of the floor: four blocks go (one either way for
    # what other processes write meanwhile).
    cfg.min_free_bytes = free_bytes(cfg.directory) + 7 * B // 2
    cache = BlockCache.open(cfg)
    var left = cache.stats().blocks
    assert_true(left >= 3 and left <= 5, String(left, " blocks left"))

    # Far below it: everything goes, and a read stores nothing.
    cfg.min_free_bytes = free_bytes(cfg.directory) + 1024 * 1024 * B
    cache = BlockCache.open(cfg)
    assert_equal(cache.stats().blocks, 0)
    var calls = log.calls
    var got = cache.read_ranges(src, "mem://f", "v", len(data), all)
    assert_true(got[0] == data)
    assert_equal(cache.stats().blocks, 0)
    _ = cache.read_ranges(src, "mem://f", "v", len(data), all)
    assert_equal(log.calls, calls + 2)

    # Off again: stored as before.
    cfg.min_free_bytes = 0
    cache = BlockCache.open(cfg)
    _ = cache.read_ranges(src, "mem://f", "v", len(data), all)
    assert_equal(cache.stats().blocks, 8)
    cache.clear()
    _ = log.calls


def test_s3_block_cache_overwrite_race() raises:
    """The object is overwritten after the HEAD that gave the cache its
    ETag: the GETs carry `If-Match`, MinIO answers 412, and nothing is
    stored under the old ETag."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_block_cache_overwrite_race: no S3 server")
        return
    var plain = _minio_io()
    var io = _minio_cached_io(_cache_dir("s3-race"))
    var cache = io.block_cache().value().copy()
    var n = 1024 * 1024 + 1000
    var data1 = _pattern(n, 21)
    var data2 = _pattern(n, 22)
    var loc = String("s3://") + _s3_bucket() + "/block-cache/race.bin"
    plain.write(loc, Span(data1))
    var f = io.new_input(loc)
    var raw = f._uncached()
    var v1 = f._head_version()[0]
    assert_true(v1.startswith("etag:"), v1)
    plain.write(loc, Span(data2))

    var seen = String("")
    _reset_requests()
    with assert_raises(contains=OBJECT_CHANGED):
        _ = raw.read_versioned([ByteRange(0, 1000)], v1, seen)
    assert_equal(_requests(), 1)
    var blocks = cache.stats().blocks
    with assert_raises(contains=OBJECT_CHANGED):
        _ = cache.read_ranges(raw, loc, v1, n, [ByteRange(0, 600_000)])
    assert_equal(cache.stats().blocks, blocks)
    assert_true(not cache.has_blocks(loc, [ByteRange(0, 600_000)]))

    # The current version reads and is stored.
    var v2 = f._head_version()[0]
    assert_true(v2 != v1)
    var got = raw.read_versioned([ByteRange(0, 1000)], v2, seen)
    assert_equal(seen, v2)
    _check_range(got[0], data2, 0, 1000)
    plain.delete(loc)


def test_s3_block_cache_version_from_get() raises:
    """With nothing cached for a read's blocks, the GET's ETag keys them and
    no HEAD is sent; a later read HEADs, hits, and sees overwrites."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_block_cache_version_from_get: no S3 server")
        return
    var plain = _minio_io()
    var io = _minio_cached_io(_cache_dir("s3-get-first"))
    var cache = io.block_cache().value().copy()
    cache.reset_stats()
    var n = 3 * 1024 * 1024 + 12345
    var data1 = _pattern(n, 31)
    var loc = String("s3://") + _s3_bucket() + "/block-cache/get-first.bin"
    plain.write(loc, Span(data1))
    var want: List[ByteRange] = [ByteRange(0, 1000), ByteRange(600_000, 1000)]

    # Cold: one GET (both runs coalesce), no HEAD.
    _reset_requests()
    var a = io.new_input(loc).read_ranges(want)
    _check_range(a[0], data1, 0, 1000)
    _check_range(a[1], data1, 600_000, 1000)
    assert_equal(_requests(), 1)
    assert_equal(cache.stats().blocks, 2)

    # Warm: a HEAD, whose ETag finds the blocks the GET stored.
    _reset_requests()
    var misses = cache.stats().misses
    var b = io.new_input(loc).read_ranges(want)
    assert_true(b[0] == a[0] and b[1] == a[1])
    assert_equal(_requests(), 1)
    assert_equal(cache.stats().misses, misses)

    # Overwritten: the HEAD sees it and the GET fetches it.
    var data2 = _pattern(n, 32)
    plain.write(loc, Span(data2))
    _reset_requests()
    var c = io.new_input(loc).read_ranges(want)
    _check_range(c[0], data2, 0, 1000)
    _check_range(c[1], data2, 600_000, 1000)
    assert_equal(_requests(), 2)

    # Overwritten again, then blocks never read before: their GET alone
    # says which version they are, and the old blocks are not used.
    var data3 = _pattern(n, 33)
    plain.write(loc, Span(data3))
    _reset_requests()
    var d = io.new_input(loc).read_range(2_500_000, 1000)
    _check_range(d, data3, 2_500_000, 1000)
    assert_equal(_requests(), 1)
    var e = io.new_input(loc).read_ranges(want)
    _check_range(e[0], data3, 0, 1000)
    _check_range(e[1], data3, 600_000, 1000)
    assert_true(io.read_all(loc) == data3)

    # Past the end, with nothing cached: the GET's 416 falls back to a HEAD,
    # and the read is empty, as it is with the length known.
    var past = io.new_input(loc).read_range(n + 600_000, 100)
    assert_equal(len(past), 0)
    plain.delete(loc)


def test_s3_block_cache_version_max_age() raises:
    """`block-cache.version-max-age-ms`: within the window a cached read
    sends nothing; blocks on disk are served as of the version learned, and
    blocks fetched are checked against it, so an overwrite in the window is
    seen as soon as a read needs the store. After the window, a HEAD."""
    if _s3_endpoint() == "":
        print("SKIP test_s3_block_cache_version_max_age: no S3 server")
        return
    var plain = _minio_io()
    var io = _minio_cached_io(_cache_dir("s3-max-age"))
    io.set(String("block-cache.version-max-age-ms"), String("600000"))
    var cache = io.block_cache().value().copy()
    var n = 2 * 1024 * 1024
    var data1 = _pattern(n, 41)
    var loc = String("s3://") + _s3_bucket() + "/block-cache/max-age.bin"
    plain.write(loc, Span(data1))
    var r1: List[ByteRange] = [ByteRange(10, 1000)]
    var r2: List[ByteRange] = [ByteRange(1_800_000, 1000)]

    _reset_requests()
    _check_range(io.new_input(loc).read_ranges(r1)[0], data1, 10, 1000)
    assert_equal(_requests(), 1)
    _reset_requests()
    _check_range(io.new_input(loc).read_ranges(r1)[0], data1, 10, 1000)
    assert_equal(_requests(), 0)

    var data2 = _pattern(n, 42)
    plain.write(loc, Span(data2))
    # On disk and in the window: the version learned, no request.
    _reset_requests()
    _check_range(io.new_input(loc).read_ranges(r1)[0], data1, 10, 1000)
    assert_equal(_requests(), 0)
    # Not on disk: the GET's If-Match fails (412), a HEAD learns the new
    # ETag, and the GET is sent again. Nothing went in under the old one.
    _reset_requests()
    var blocks = cache.stats().blocks
    _check_range(io.new_input(loc).read_ranges(r2)[0], data2, 1_800_000, 1000)
    assert_equal(_requests(), 3)
    assert_equal(cache.stats().blocks, blocks + 1)
    # The new version is the one learned now.
    _reset_requests()
    _check_range(io.new_input(loc).read_ranges(r1)[0], data2, 10, 1000)
    assert_equal(_requests(), 1)
    _reset_requests()
    _check_range(io.new_input(loc).read_ranges(r1)[0], data2, 10, 1000)
    assert_equal(_requests(), 0)

    # A short window: past it, the HEAD is back.
    var short = _minio_cached_io(_cache_dir("s3-max-age-short"))
    short.set(String("block-cache.version-max-age-ms"), String("200"))
    _ = short.new_input(loc).read_ranges(r1)
    _reset_requests()
    _ = short.new_input(loc).read_ranges(r1)
    assert_equal(_requests(), 0)
    sleep(0.4)
    _reset_requests()
    _check_range(short.new_input(loc).read_ranges(r1)[0], data2, 10, 1000)
    assert_equal(_requests(), 1)
    plain.delete(loc)


def test_http_block_cache_versions() raises:
    """Over plain HTTP, against the test server: a strong ETag sent back as
    `If-Match` (412 when it fails), a server that ignores `If-Match` (the
    ETag on the answer is compared), and one with only Last-Modified (the
    date is compared). Each time the file changes after its version was
    learned, the read must return the new bytes, with a HEAD and one GET
    after the GET that found the change."""
    var base = _http_base()
    var www = getenv("OBJECTSTORE_TEST_WWW", "")
    if base == "" or www == "":
        print("SKIP test_http_block_cache_versions: no server")
        return
    var k = 0
    for route in ["/etag/", "/etag-ignore/", "/lm/"]:
        k += 1
        var name = String("cache-versions-", k, ".bin")
        var path = www + "/" + name
        var url = base + String(route) + name
        if String(route) == "/etag-ignore/":
            url = base + "/etag/" + name + "?ignore-if-match=1"
        var io = FileIOResolver()
        io.set(String("block-cache.directory"), _cache_dir("http-" + name))
        io.set(String("block-cache.block-size"), String("1K"))
        io.set(String("block-cache.version-max-age-ms"), String("600000"))
        var data1 = _pattern(5000, 50 + k)
        LocalOutputFile(path).overwrite(Span(data1))

        _reset_requests()
        var a = io.new_input(url).read_range(0, 1500)
        _check_range(a, data1, 0, 1500)
        assert_equal(_requests(), 1, url)
        assert_equal(io.block_cache().value().stats().blocks, 2, url)
        _reset_requests()
        _ = io.new_input(url).read_range(0, 1500)
        assert_equal(_requests(), 0, url)

        if String(route) == "/lm/":
            # Last-Modified counts whole seconds.
            sleep(1.1)
        var data2 = _pattern(5000, 60 + k)
        LocalOutputFile(path).overwrite(Span(data2))
        _reset_requests()
        var b = io.new_input(url).read_range(3000, 1500)
        _check_range(b, data2, 3000, 1500)
        assert_equal(_requests(), 3, url)
        var c = io.new_input(url).read_range(0, 1500)
        _check_range(c, data2, 0, 1500)
        local_delete(path)


comptime _WORKER_OBJECTS = 8
comptime _WORKER_BLOCK = 4096
comptime _WORKER_OBJECT_BYTES = 24 * _WORKER_BLOCK + 1000


def _cache_worker(dir: String) raises -> Int:
    """One process of `tests/block_cache_procs.py`: random reads of eight
    in-memory objects through the block cache in `dir`, each checked byte for
    byte. Every process derives the same objects from their names, so a block
    one of them stored is the right block for all. Prints one line of
    counters and returns the number of wrong reads.

    `OBJECTSTORE_CACHE_WORKER_SEED`, `_READS` (0: read every object once,
    whole) and `_MAX_BYTES` set it up."""
    var seed = Int(getenv("OBJECTSTORE_CACHE_WORKER_SEED", "1"))
    var reads = Int(getenv("OBJECTSTORE_CACHE_WORKER_READS", "2000"))
    var cfg = BlockCacheConfig(dir)
    cfg.block_size = _WORKER_BLOCK
    cfg.max_bytes = Int(getenv("OBJECTSTORE_CACHE_WORKER_MAX_BYTES", "262144"))
    var cache = BlockCache.open(cfg)
    var log = _SourceLog()
    var objects = List[List[UInt8]]()
    for k in range(_WORKER_OBJECTS):
        objects.append(_pattern(_WORKER_OBJECT_BYTES, 100 + k))
    var wrong = 0
    var state = UInt32(seed * 2654435761 + 7)
    var n = reads if reads > 0 else _WORKER_OBJECTS
    for i in range(n):
        var k = i if reads == 0 else Int(_xorshift32(state) % 8)
        var off = 0
        var length = _WORKER_OBJECT_BYTES
        if reads > 0:
            off = Int(_xorshift32(state) % UInt32(_WORKER_OBJECT_BYTES))
            length = Int(_xorshift32(state) % UInt32(3 * _WORKER_BLOCK)) + 1
        var src = _CountingSource(objects[k].copy(), Int(Pointer(to=log)))
        var got = cache.read_ranges(
            src,
            String("mem://worker/", k),
            "v1",
            _WORKER_OBJECT_BYTES,
            [ByteRange(off, length)],
        )
        var end = min(off + length, _WORKER_OBJECT_BYTES)
        var ok = len(got[0]) == end - off
        if ok:
            for j in range(len(got[0])):
                if got[0][j] != objects[k][off + j]:
                    ok = False
                    break
        if not ok:
            wrong += 1
            print("WRONG object", k, "offset", off, "length", length)
    var st = cache.stats()
    print(
        "worker seed=",
        seed,
        " hits=",
        st.hits,
        " misses=",
        st.misses,
        " evictions=",
        st.evictions,
        " corrupt=",
        st.corrupt,
        " wrong=",
        wrong,
        sep="",
    )
    _ = log.calls
    return wrong


comptime _MEMORY_OBJECT_BYTES = 16 * 1024 * 1024
comptime _MEMORY_ROUNDS = 8
comptime _MEMORY_BOUND = 64 * 1024 * 1024
"""How far the peak resident size may grow over `_MEMORY_ROUNDS` rounds of
reads after the first. Each round reads the object four ways, 64 MiB in all:
on macOS, before objectstore#46 was fixed, three of them left their body
resident and the peak grew by about 400 MiB."""


def _peak_rss_bytes() -> Int:
    """The process's peak resident size, from getrusage."""
    var usage = List[Int64](length=32, fill=0)
    _ = external_call["getrusage", c_int](c_int(0), usage.unsafe_ptr())
    # ru_maxrss follows two struct timevals: bytes on macOS, KiB on Linux.
    comptime if CompilationTarget.is_macos():
        return Int(usage[4])
    else:
        return Int(usage[4]) * 1024


def _read_four_ways(io: FileIOResolver, loc: String, n: Int) raises:
    """One ranged GET, the same through `read_ranges_many`, a whole-object
    GET and a two-range batch, each result checked and dropped."""
    var a = io.read_range(loc, 0, n)
    assert_equal(len(a), n)
    assert_equal(a[n - 1], UInt8((n - 1) % 251))
    var locs: List[String] = [loc]
    var rs = List[List[ByteRange]]()
    rs.append([ByteRange(0, n)])
    var b = io.read_ranges_many(locs, rs)
    assert_equal(len(b[0][0]), n)
    var c = io.read_all(loc)
    assert_equal(len(c), n)
    assert_equal(c[n // 2], UInt8((n // 2) % 251))
    var half = n // 2
    var d = io.read_ranges(
        loc, [ByteRange(0, half - 2 * 1024 * 1024), ByteRange(half, half)]
    )
    assert_equal(len(d[1]), half)


def read_memory_check() raises -> Bool:
    """`OBJECTSTORE_READ_MEMORY=1`: the bounded-memory check of reads over
    S3 (objectstore#46), instead of the suite. It runs in a process of its
    own because a peak can't be taken back. Reads a 16 MiB object four ways,
    once to settle, then `_MEMORY_ROUNDS` times more, dropping every result,
    and raises if the peak resident size grew by `_MEMORY_BOUND` or more.
    Returns False, having done nothing, without the variable."""
    if getenv("OBJECTSTORE_READ_MEMORY", "") != "1":
        return False
    if _s3_endpoint() == "":
        print("SKIP read memory check: no S3 server")
        return True
    var io = _minio_io()
    var n = _MEMORY_OBJECT_BYTES
    var data = List[UInt8](capacity=n)
    for i in range(n):
        data.append(UInt8(i % 251))
    var loc = String("s3://") + _s3_bucket() + "/memory/object.bin"
    io.write(loc, Span(data))
    data = List[UInt8]()
    _read_four_ways(io, loc, n)
    var before = _peak_rss_bytes()
    for _ in range(_MEMORY_ROUNDS):
        _read_four_ways(io, loc, n)
    var grown = _peak_rss_bytes() - before
    io.delete(loc)
    print(
        "read memory check: peak resident size grew",
        grown // (1024 * 1024),
        "MiB over",
        _MEMORY_ROUNDS,
        "rounds (bound",
        _MEMORY_BOUND // (1024 * 1024),
        "MiB)",
    )
    if grown >= _MEMORY_BOUND:
        raise Error(
            "read memory check: peak resident size grew by "
            + String(grown // (1024 * 1024))
            + " MiB, bound "
            + String(_MEMORY_BOUND // (1024 * 1024))
            + " MiB"
        )
    return True


def main() raises:
    var worker = getenv("OBJECTSTORE_CACHE_WORKER", "")
    if worker != "":
        # A process of the shared-directory test, not the test suite.
        if _cache_worker(worker) > 0:
            exit(1)
        return
    if read_memory_check():
        return
    if getenv("OBJECTSTORE_TLS_ONLY", "") == "1":
        test_http_offers_only_http1()
        return
    TestSuite.discover_tests[__functions_in_module()]().run()
