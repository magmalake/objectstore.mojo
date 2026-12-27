#!/usr/bin/env python3
"""A throwaway HTTP server for the client tests.

`python -m http.server` only speaks GET and HEAD, and the point of these tests
is the whole verb surface plus ranges, error statuses and timeouts. This is
the smallest thing that exercises all of it. It listens on an ephemeral port
and prints the URL on stdout so the test runner can capture it.

Routes:
  /files/<name>   GET/HEAD (Range aware), PUT (201/204), DELETE (204/404)
  /etag/<name>    GET/HEAD of the same files with a strong ETag (from size and
                  mtime), honouring If-Match with 412; ?ignore-if-match=1
                  sends the ETag but ignores If-Match
  /lm/<name>      GET/HEAD of the same files with Last-Modified and no ETag
  /echo           any method; body reports method, a chosen header, body length
  /headers/...    any method; body is the method, then every request header
                  exactly as received ("name: value", lowercased names, in
                  arrival order) — what the transport added, not just what the
                  caller asked for. The last such request is kept, and
                  GET /headers-last answers it again.
  /who/<name>     answers <name>
  /status/<code>  answers with that status and a short body
  /slow?ms=N      sleeps N milliseconds first (timeout tests)
  /noclen         a chunked response, so Content-Length is absent
  /bigchunked/<n> n bytes of 'x', chunked in 1 MiB chunks (no Content-Length)
  /redirect/<code>?to=URL  answers with that status and URL as the Location
  /attempts/reset forgets the /flaky/ counts
  /ports          "count=N": distinct client ports seen since the last reset,
                  which is how the connection-reuse test observes that N
                  requests rode one TCP connection
  /ports/reset    forgets them, then counts its own
  /flaky/<code>/<n>?key=k  fails with <code> the first n times a key is used,
                  then answers 200 — the retry tests' server
"""
import email.utils
import os
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = sys.argv[1] if len(sys.argv) > 1 else "."

# Distinct client ports seen, i.e. distinct TCP connections. A keep-alive
# client that reuses its connection shows up here as exactly one.
SEEN_PORTS = set()
# Per-key attempt counters for /flaky.
ATTEMPTS = {}
STATE_LOCK = threading.Lock()
# The last /headers/ request's report, for GET /headers-last.
LAST_HEADERS = [b""]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    # ── helpers ────────────────────────────────────────────────────────────
    def _path_and_query(self):
        path, _, query = self.path.partition("?")
        params = {}
        for part in query.split("&"):
            if "=" in part:
                k, v = part.split("=", 1)
                params[k] = v
        return path, params

    def _send(self, code, body=b"", ctype="application/octet-stream", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _file_for(self, path):
        name = path.split("/", 2)[2] if path.count("/") >= 2 else ""
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name or ""):
            return None
        return os.path.join(ROOT, name)

    # ── verbs ──────────────────────────────────────────────────────────────
    def _serve(self):
        path, params = self._path_and_query()
        with STATE_LOCK:
            if path == "/ports/reset":
                SEEN_PORTS.clear()
            SEEN_PORTS.add(self.client_address[1])
            n_ports = len(SEEN_PORTS)

        if path == "/ports/reset":
            return self._send(200, b"reset", "text/plain")

        if path == "/ports":
            return self._send(
                200, ("count=%d\n" % n_ports).encode("ascii"), "text/plain"
            )

        if path.startswith("/flaky/"):
            # /flaky/<code>/<n>: the first <n> requests for a key answer
            # <code>, the rest answer 200. `n=-1` never succeeds.
            parts = path.split("/")
            code = int(parts[2])
            fails = int(parts[3]) if len(parts) > 3 else 1
            key = params.get("key", "default")
            body = b""
            if int(self.headers.get("Content-Length") or 0):
                body = self.rfile.read(int(self.headers["Content-Length"]))
            with STATE_LOCK:
                seen = ATTEMPTS.get(key, 0) + 1
                ATTEMPTS[key] = seen
            if fails < 0 or seen <= fails:
                extra = {"Retry-After": "0"} if code == 429 else None
                payload = params.get("payload", "")
                if payload in ("s3slowdown", "s3timeout"):
                    s3code = "SlowDown" if payload == "s3slowdown" else "RequestTimeout"
                    return self._send(
                        code,
                        ('<?xml version="1.0"?><Error><Code>%s</Code>'
                         "<Message>try again</Message></Error>" % s3code
                         ).encode("ascii"),
                        "application/xml",
                        extra,
                    )
                return self._send(
                    code, b"transient failure %d" % seen,
                    "text/plain", extra,
                )
            return self._send(
                200,
                ("attempts=%d\nmethod=%s\nidem=%s\nbody-len=%d\n" % (
                    seen, self.command,
                    self.headers.get("Idempotency-Key", ""), len(body),
                )).encode("ascii"),
                "text/plain",
            )

        if path == "/attempts/reset":
            # For a suite run more than once against one server: each run
            # starts from zero.
            with STATE_LOCK:
                ATTEMPTS.clear()
            return self._send(200, b"reset\n", "text/plain")

        if path == "/attempts":
            with STATE_LOCK:
                seen = ATTEMPTS.get(params.get("key", "default"), 0)
            return self._send(
                200, ("attempts=%d\n" % seen).encode("ascii"), "text/plain"
            )

        if path.startswith("/slow"):
            time.sleep(int(params.get("ms", "1000")) / 1000.0)
            return self._send(200, b"slow")

        if path.startswith("/who/"):
            return self._send(200, path[len("/who/"):].encode("ascii"), "text/plain")

        if path.startswith("/status/"):
            code = int(path.rsplit("/", 1)[1])
            return self._send(code, b'{"error":"status %d"}' % code, "application/json")

        if path.startswith("/redirect/"):
            n = int(self.headers.get("Content-Length") or 0)
            if n:
                self.rfile.read(n)
            to = self.path.partition("?to=")[2]
            return self._send(
                int(path.rsplit("/", 1)[1]), b"moved", "text/plain", {"Location": to}
            )

        if path == "/noclen":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(b"5\r\nchunk\r\n0\r\n\r\n")
            return

        if path.startswith("/bigchunked/"):
            n = int(path.rsplit("/", 1)[1])
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            if self.command != "HEAD":
                block = b"x" * (1 << 20)
                while n > 0:
                    k = min(n, len(block))
                    self.wfile.write(b"%x\r\n" % k + block[:k] + b"\r\n")
                    n -= k
                self.wfile.write(b"0\r\n\r\n")
            return

        if path == "/headers-last":
            with STATE_LOCK:
                out = LAST_HEADERS[0]
            return self._send(200, out, "text/plain")

        if path.startswith("/headers/"):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            lines = ["method=%s" % self.command, "body-len=%d" % len(body)]
            for name, value in self.headers.items():
                lines.append("%s: %s" % (name.lower(), value))
            out = ("\n".join(lines) + "\n").encode("utf-8")
            with STATE_LOCK:
                LAST_HEADERS[0] = out
            return self._send(200, out, "text/plain")

        if path == "/echo":
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            out = "method=%s\nx-test=%s\nbody-len=%d\nbody=%s\n" % (
                self.command,
                self.headers.get("X-Test", ""),
                len(body),
                body.decode("utf-8", "replace"),
            )
            return self._send(200, out.encode("utf-8"), "text/plain")

        if (path.startswith("/etag/") or path.startswith("/lm/")) and (
            self.command in ("GET", "HEAD")
        ):
            target = self._file_for(path)
            if target is None or not os.path.exists(target):
                return self._send(404, b"not found")
            st = os.stat(target)
            if path.startswith("/etag/"):
                tag = '"%x-%x"' % (st.st_mtime_ns, st.st_size)
                extra = {"ETag": tag}
                want = self.headers.get("If-Match")
                if want is not None and params.get("ignore-if-match") != "1":
                    if want.strip() != "*" and tag not in [
                        w.strip() for w in want.split(",")
                    ]:
                        return self._send(412, b"precondition failed")
            else:
                extra = {
                    "Last-Modified": email.utils.formatdate(
                        st.st_mtime, usegmt=True
                    )
                }
            with open(target, "rb") as fh:
                data = fh.read()
            total = len(data)
            rng = self.headers.get("Range")
            if rng and rng.startswith("bytes="):
                spec = rng[len("bytes="):]
                if spec.startswith("-"):
                    start = max(0, total - int(spec[1:]))
                    end = total - 1
                else:
                    lo, _, hi = spec.partition("-")
                    start = int(lo)
                    end = min(int(hi), total - 1) if hi else total - 1
                if start >= total and total > 0:
                    return self._send(416, b"range not satisfiable", extra=extra)
                extra["Content-Range"] = "bytes %d-%d/%d" % (start, end, total)
                return self._send(206, data[start:end + 1], extra=extra)
            return self._send(200, data, extra=extra)

        if path.startswith("/files/"):
            target = self._file_for(path)
            if target is None:
                return self._send(400, b"bad name")

            if self.command in ("GET", "HEAD"):
                if not os.path.exists(target):
                    return self._send(404, b"not found")
                total = os.path.getsize(target)
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    # Seek rather than read-then-slice: the benchmark issues
                    # hundreds of range requests against a 100 MB file, and a
                    # server that read it whole each time would be measuring
                    # itself.
                    spec = rng[len("bytes="):]
                    if spec.startswith("-"):
                        n = min(int(spec[1:]), total)
                        start = total - n
                        end = total - 1
                    else:
                        lo, _, hi = spec.partition("-")
                        start = int(lo)
                        end = min(int(hi), total - 1) if hi else total - 1
                    with open(target, "rb") as fh:
                        fh.seek(start)
                        chunk = fh.read(end - start + 1)
                    return self._send(206, chunk, extra={
                        "Content-Range": "bytes %d-%d/%d" % (start, end, total),
                        "Accept-Ranges": "bytes",
                    })
                data = open(target, "rb").read()
                return self._send(200, data, extra={"Accept-Ranges": "bytes"})

            if self.command == "PUT":
                n = int(self.headers.get("Content-Length") or 0)
                existed = os.path.exists(target)
                with open(target, "wb") as f:
                    f.write(self.rfile.read(n) if n else b"")
                return self._send(204 if existed else 201, b"")

            if self.command == "DELETE":
                if not os.path.exists(target):
                    return self._send(404, b"not found")
                os.remove(target)
                return self._send(204, b"")

        return self._send(404, b"no route")

    do_GET = do_HEAD = do_PUT = do_POST = do_PATCH = do_DELETE = _serve


class Server(ThreadingHTTPServer):
    # socketserver listens with a backlog of 5. A batch opens up to 8 (or 16)
    # connections at once, and when more arrive than the accept queue holds,
    # macOS refuses some of them or resets them right after the handshake.
    # The client retries those requests, so every response still arrives, but
    # a reset connection was opened and counted, and its replacement is
    # counted too: test_http_request_many then saw 9 or 10 connections from a
    # batch that never had more than 8 open at once. A queue that holds a
    # whole burst keeps every connection a request was sent on.
    request_queue_size = 128


def main():
    if len(sys.argv) > 2 and sys.argv[2] == "--ipv6":
        Server.address_family = socket.AF_INET6
        server = Server(("::1", 0), Handler)
        print("http://[::1]:%d" % server.server_address[1], flush=True)
    else:
        server = Server(("127.0.0.1", 0), Handler)
        print("http://127.0.0.1:%d" % server.server_address[1], flush=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


main()
