#!/usr/bin/env bash
#
# Builds the test binary, brings up the servers the tests need, runs them, and
# tears everything down.
#
# The servers:
#   * tests/imds_server.py — an IMDSv2 mock for the EC2 instance-role tests.
#   * tests/http_server.py — the HTTP client tests (all verbs, ranges, error
#     statuses, timeouts). Always available; python is a workspace dependency.
#   * tests/wire_server.py and tests/tls_alpn_server.py — dropped connections,
#     cut-off answers and HTTPS.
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

# The same on ::1, where there is IPv6: also another origin, for redirects.
if python -c "import socket; socket.create_server(('::1', 0), family=socket.AF_INET6)" 2>/dev/null; then
    python tests/http_server.py "$WORK/www" --ipv6 > "$WORK/http6.url" &
    PIDS+=($!)
    for _ in $(seq 1 100); do
        [ -s "$WORK/http6.url" ] && break
        sleep 0.1
    done
    export OBJECTSTORE_TEST_HTTP6="$(cat "$WORK/http6.url")"
    echo "== ipv6 http server at $OBJECTSTORE_TEST_HTTP6"
else
    echo "== no IPv6 loopback — the IPv6 test will skip"
fi

# A server that drops connections and cuts answers short.
python tests/wire_server.py > "$WORK/wire.url" &
PIDS+=($!)
for _ in $(seq 1 100); do
    [ -s "$WORK/wire.url" ] && break
    sleep 0.1
done
export OBJECTSTORE_TEST_WIRE="$(cat "$WORK/wire.url")"
echo "== misbehaving server at $OBJECTSTORE_TEST_WIRE"

# HTTPS that prefers HTTP/2, with a throwaway self-signed certificate.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=127.0.0.1 \
    -addext subjectAltName=IP:127.0.0.1 \
    -keyout "$WORK/tls.key" -out "$WORK/tls.crt" 2>/dev/null || exit 1
python tests/tls_alpn_server.py "$WORK/tls.crt" "$WORK/tls.key" > "$WORK/tls.url" &
PIDS+=($!)
for _ in $(seq 1 100); do
    [ -s "$WORK/tls.url" ] && break
    sleep 0.1
done
export OBJECTSTORE_TEST_TLS="$(cat "$WORK/tls.url")"
export OBJECTSTORE_TEST_TLS_CA="$WORK/tls.crt"
echo "== https server at $OBJECTSTORE_TEST_TLS"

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

# From a plain shell, outside pixi: OpenSSL is found through the binary's rpath.
echo "== https without CONDA_PREFIX"
env -u CONDA_PREFIX OBJECTSTORE_TLS_ONLY=1 ./build/objectstore-test || STATUS=1

# Reads over S3 must not keep freed bodies resident (objectstore#46): the
# same binary, in a process of its own, because a peak can't be taken back.
echo "== read memory check"
OBJECTSTORE_READ_MEMORY=1 ./build/objectstore-test || STATUS=1

# Processes, not threads, sharing one block cache directory, some killed with
# SIGKILL midway: the same binary in worker mode, over in-memory objects (the
# cache does not depend on the backend, so this runs once).
echo "== several processes sharing one block cache directory"
python tests/block_cache_procs.py ./build/objectstore-test "$WORK/procs" || STATUS=1

# The same with each process in a PID namespace of its own, as in containers
# that mount one cache directory (Linux only).
echo "== several PID namespaces sharing one block cache directory"
python tests/block_cache_procs.py ./build/objectstore-test "$WORK/procs-ns" \
    --pid-namespaces || STATUS=1

exit $STATUS
