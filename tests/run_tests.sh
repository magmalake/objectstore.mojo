#!/usr/bin/env bash
#
# Builds the test binary, brings up the servers the tests need, runs them, and
# tears everything down.
#
# Three servers:
#   * tests/imds_server.py — an IMDSv2 mock for the EC2 instance-role tests.
#   * tests/http_server.py — the HTTP client tests (all verbs, ranges, error
#     statuses, timeouts). Always available; python is a workspace dependency.
#   * an S3 server for the s3.mojo tests. MinIO is strongly preferred because
#     it actually *verifies* SigV4 signatures, which is the whole point of
#     testing against it; moto does not, so it only proves the request shapes.
#     Found in this order: $MINIO_BINARY, build/minio, `minio` on PATH,
#     then `moto_server`. If none is there the S3 tests skip with a message.
#     The third one is the normal case now: `minio-server` is a workspace
#     dependency, so the binary is in the environment. It used to be curled
#     from dl.min.io in CI, which now answers 410 for everything — the
#     open-source server is archived and the files are gone.
#
# Nothing here is secret: MinIO's well-known test credentials are the only
# ones used, and they only ever reach a server on 127.0.0.1.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/objectstore-test.XXXXXX")"
PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" 2>/dev/null
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p build

echo "== building tests"
mojo build tests/objectstore_test.mojo -I src -I tests -o build/objectstore-test || exit 1

# ── HTTP server ────────────────────────────────────────────────────────────
mkdir -p "$WORK/www"
printf 'hello objectstore\n' > "$WORK/www/hello.txt"
python -c "
import sys
sys.stdout.write(''.join(chr(48 + i % 10) for i in range(100000)))
" > "$WORK/www/digits.txt"

python tests/http_server.py "$WORK/www" > "$WORK/http.url" &
PIDS+=($!)
for _ in $(seq 1 100); do
    [ -s "$WORK/http.url" ] && break
    sleep 0.1
done
export OBJECTSTORE_TEST_HTTP="$(cat "$WORK/http.url")"
export OBJECTSTORE_TEST_WWW="$WORK/www"
export OBJECTSTORE_TEST_DIR="$WORK/scratch"
mkdir -p "$OBJECTSTORE_TEST_DIR"
echo "== http server at $OBJECTSTORE_TEST_HTTP"

# ── instance metadata ──────────────────────────────────────────────────────
# Nothing here runs on EC2, so the instance-role lookup is off for every test
# but the one that turns it back on against this mock.
export AWS_EC2_METADATA_DISABLED=true
python tests/imds_server.py > "$WORK/imds.url" &
PIDS+=($!)
for _ in $(seq 1 100); do
    [ -s "$WORK/imds.url" ] && break
    sleep 0.1
done
export OBJECTSTORE_TEST_IMDS="$(cat "$WORK/imds.url")"
echo "== instance metadata mock at $OBJECTSTORE_TEST_IMDS"

# ── S3 server ──────────────────────────────────────────────────────────────
S3_PORT=$(python -c "
import socket
s = socket.socket()
s.bind(('127.0.0.1', 0))
print(s.getsockname()[1])
s.close()
")

MINIO="${MINIO_BINARY:-}"
[ -z "$MINIO" ] && [ -x "build/minio" ] && MINIO="$ROOT/build/minio"
[ -z "$MINIO" ] && command -v minio >/dev/null 2>&1 && MINIO="$(command -v minio)"

if [ -n "$MINIO" ]; then
    echo "== starting minio ($MINIO) on :$S3_PORT"
    mkdir -p "$WORK/minio-data"
    MINIO_ROOT_USER=minioadmin MINIO_ROOT_PASSWORD=minioadmin \
        MINIO_DOMAIN=localhost \
        "$MINIO" server "$WORK/minio-data" --address ":$S3_PORT" \
        > "$WORK/minio.log" 2>&1 &
    PIDS+=($!)
    export AWS_ACCESS_KEY_ID=minioadmin
    export AWS_SECRET_ACCESS_KEY=minioadmin
    export OBJECTSTORE_TEST_S3_KIND=minio
elif python -c "import moto" 2>/dev/null; then
    echo "== starting moto_server on :$S3_PORT (signatures are NOT verified)"
    python -m moto.server -p "$S3_PORT" -H 127.0.0.1 > "$WORK/moto.log" 2>&1 &
    PIDS+=($!)
    export AWS_ACCESS_KEY_ID=testing
    export AWS_SECRET_ACCESS_KEY=testing
    export OBJECTSTORE_TEST_S3_KIND=moto
else
    echo "== no S3 server available (set MINIO_BINARY, put one at build/minio,"
    echo "   or install moto) — the S3 end-to-end tests will skip"
    export OBJECTSTORE_TEST_S3_KIND=none
fi

if [ "$OBJECTSTORE_TEST_S3_KIND" != "none" ]; then
    export AWS_REGION=us-east-1
    export AWS_ENDPOINT_URL_S3="http://127.0.0.1:$S3_PORT"
    export OBJECTSTORE_TEST_S3="http://127.0.0.1:$S3_PORT"
    export OBJECTSTORE_TEST_S3_BUCKET=objectstore-test
    # Wait for it to answer, then create the bucket with a plain PUT — this
    # is the one place the tests use an outside client, and using curl keeps
    # bucket creation from depending on the code under test.
    ready=0
    for _ in $(seq 1 150); do
        if curl -s -o /dev/null "http://127.0.0.1:$S3_PORT/minio/health/live" \
            || curl -s -o /dev/null "http://127.0.0.1:$S3_PORT/"; then
            ready=1
            break
        fi
        sleep 0.2
    done
    if [ "$ready" != "1" ]; then
        echo "== S3 server never became ready; skipping those tests"
        export OBJECTSTORE_TEST_S3_KIND=none
        unset OBJECTSTORE_TEST_S3
    else
        python tests/make_bucket.py "http://127.0.0.1:$S3_PORT" \
            "$OBJECTSTORE_TEST_S3_BUCKET" "$AWS_ACCESS_KEY_ID" \
            "$AWS_SECRET_ACCESS_KEY" || {
                echo "== bucket creation failed; skipping S3 tests"
                export OBJECTSTORE_TEST_S3_KIND=none
                unset OBJECTSTORE_TEST_S3
            }
    fi
fi

# Virtual-host addressing needs `<bucket>.localhost` to resolve. It does on
# macOS and on systemd-resolved Linux, but that is not something to assume.
if [ "${OBJECTSTORE_TEST_S3_KIND}" = "minio" ] && python -c "
import socket, sys
try:
    socket.getaddrinfo('$OBJECTSTORE_TEST_S3_BUCKET.localhost', 80)
except Exception:
    sys.exit(1)
" 2>/dev/null; then
    export OBJECTSTORE_TEST_S3_VHOST="http://localhost:$S3_PORT"
    echo "== virtual-host addressing enabled via *.localhost"
fi

echo "== running tests"
./build/objectstore-test
STATUS=$?

# Reads over S3 must not keep freed bodies resident (objectstore#46): the
# same binary, in a process of its own, because a peak can't be taken back.
echo "== read memory check"
OBJECTSTORE_READ_MEMORY=1 ./build/objectstore-test || STATUS=1

# Processes, not threads, sharing one block cache directory, some killed with
# SIGKILL midway: the same binary in worker mode, over in-memory objects (the
# cache does not depend on the backend, so this runs once).
echo "== several processes sharing one block cache directory"
python tests/block_cache_procs.py ./build/objectstore-test "$WORK/procs" || STATUS=1

# The same suite over the pure-Mojo requests backend (objectstore#24), when
# its sources are checked out: tools/fetch_requests.sh puts them in .deps/.
DEPS="${OBJECTSTORE_REQUESTS_DEPS:-}"
if [ -n "$DEPS" ]; then
    # Its main is generated: each `def test_*` of objectstore_test imported
    # by name, not found with __functions_in_module(), which is incomplete
    # in an imported module (tests/requests_backend_test.mojo). The count
    # that ran is checked against the tests found here.
    echo "== building tests on the requests backend ($DEPS)"
    gen=build/requests-backend
    mkdir -p "$gen"
    tests=$(sed -n 's/^def \(test_[A-Za-z0-9_]*\)(.*/\1/p' tests/objectstore_test.mojo)
    want=$(echo "$tests" | grep -c .)
    {
        echo '"""Generated by tests/run_tests.sh: objectstore_test on the requests backend."""'
        echo
        echo 'from std.testing import TestSuite'
        echo 'from requests_backend_test import before_tests'
        echo 'from objectstore_test import read_memory_check'
        for t in $tests; do echo "from objectstore_test import $t"; done
        echo
        echo
        echo 'def main() raises:'
        echo '    before_tests()'
        echo '    if read_memory_check():'
        echo '        return'
        printf '    TestSuite.discover_tests[('
        for t in $tests; do printf '%s, ' "$t"; done
        echo ')]().run()'
    } > "$gen/main.mojo"
    mojo build "$gen/main.mojo" -I src -I tests \
        -I "$DEPS/requests" -I "$DEPS/tls" -I "$DEPS/tcp" -I "$DEPS/url" \
        -I "$DEPS/json" -o build/requests-backend-test || exit 1
    echo "== running tests on the requests backend"
    ./build/requests-backend-test > "$WORK/requests.log" 2>&1
    rc=$?
    cat "$WORK/requests.log"
    ran=$(sed -n 's/.* \([0-9][0-9]*\) tests run:.*/\1/p' "$WORK/requests.log" | tail -1)
    if [ "$rc" != 0 ]; then
        STATUS=1
    elif [ "${ran:-0}" != "$want" ]; then
        echo "== objectstore_test has $want tests and the requests backend ran ${ran:-0}" >&2
        STATUS=1
    fi
    echo "== read memory check on the requests backend"
    OBJECTSTORE_READ_MEMORY=1 ./build/requests-backend-test || STATUS=1
    # Behaviour still missing upstream, each a test that fails today
    # (tests/requests_gaps_test.mojo). Reported, never fatal: the run's
    # status is the suite's. A gap that passes has been fixed upstream.
    echo "== known upstream gaps (expected to fail until fixed upstream)"
    if mojo build tests/requests_gaps_test.mojo -I src -I tests \
        -I "$DEPS/requests" -I "$DEPS/tls" -I "$DEPS/tcp" -I "$DEPS/url" \
        -I "$DEPS/json" -o build/requests-gaps-test; then
        if ./build/requests-gaps-test; then
            echo "== every known gap now passes: move them into objectstore_test"
        else
            echo "== known gaps still open (see tests/requests_gaps_test.mojo)"
        fi
    else
        echo "== the gaps test did not build"
    fi
fi

# The same suite over the evloop backend, when its sources are checked out:
# tools/fetch_evloop.sh puts them in .deps/evloop. evloop is flare's reactor
# and futures with an HTTP/1.1 client and TLS over dlopen'd OpenSSL; a
# batch's requests are in flight together on one thread.
EVDEPS="${OBJECTSTORE_EVLOOP_DEPS:-}"
if [ -n "$EVDEPS" ]; then
    echo "== building tests on the evloop backend ($EVDEPS)"
    gen=build/evloop-backend
    mkdir -p "$gen"
    tests=$(sed -n 's/^def \(test_[A-Za-z0-9_]*\)(.*/\1/p' tests/objectstore_test.mojo)
    want=$(echo "$tests" | grep -c .)
    {
        echo '"""Generated by tests/run_tests.sh: objectstore_test on the evloop backend."""'
        echo
        echo 'from std.testing import TestSuite'
        echo 'from evloop_backend_test import before_tests'
        echo 'from objectstore_test import read_memory_check'
        for t in $tests; do echo "from objectstore_test import $t"; done
        echo
        echo
        echo 'def main() raises:'
        echo '    before_tests()'
        echo '    if read_memory_check():'
        echo '        return'
        printf '    TestSuite.discover_tests[('
        for t in $tests; do printf '%s, ' "$t"; done
        echo ')]().run()'
    } > "$gen/main.mojo"
    mojo build "$gen/main.mojo" -I src -I tests -I "$EVDEPS/evloop/src" \
        -o build/evloop-backend-test || exit 1
    echo "== running tests on the evloop backend"
    ./build/evloop-backend-test > "$WORK/evloop.log" 2>&1
    rc=$?
    cat "$WORK/evloop.log"
    ran=$(sed -n 's/.* \([0-9][0-9]*\) tests run:.*/\1/p' "$WORK/evloop.log" | tail -1)
    if [ "$rc" != 0 ]; then
        STATUS=1
    elif [ "${ran:-0}" != "$want" ]; then
        echo "== objectstore_test has $want tests and the evloop backend ran ${ran:-0}" >&2
        STATUS=1
    fi
    echo "== read memory check on the evloop backend"
    OBJECTSTORE_READ_MEMORY=1 ./build/evloop-backend-test || STATUS=1
fi
exit $STATUS
