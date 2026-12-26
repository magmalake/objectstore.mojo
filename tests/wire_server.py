#!/usr/bin/env python3
"""A server that misbehaves on the wire, for the transport tests.

`wire_server.py` listens on an ephemeral port and prints its URL. It reads
one request, then by path:
  /stale      answers 200 "ok" as if the connection stayed open, then closes
              it: the client's pooled connection is dead when it next looks
  /eat        answers 200 "ok" on a connection's first request; on a second
              one, reads it and closes without a byte of answer
  /short      promises 100 bytes, sends 10 and closes
  /reject     answers 403 as soon as the headers are in, without reading the
              body, and closes
  /count      how many connections were accepted so far
"""
import socket
import threading

accepted = 0


def answer(status, body, length=None):
    n = len(body) if length is None else length
    return b"HTTP/1.1 %s\r\nContent-Length: %d\r\n\r\n%s" % (status, n, body)


def serve(conn):
    buf = b""
    served = 0
    with conn:
        while True:
            while b"\r\n\r\n" not in buf:
                got = conn.recv(65536)
                if not got:
                    return
                buf += got
            head, _, buf = buf.partition(b"\r\n\r\n")
            path = head.split(b" ")[1]
            if path == b"/reject":
                conn.sendall(answer(b"403 Forbidden", b"<Code>AccessDenied</Code>"))
                conn.shutdown(socket.SHUT_WR)
                return
            if path == b"/short":
                conn.sendall(answer(b"200 OK", b"0123456789", 100))
                return
            if path == b"/eat" and served > 0:
                return
            if path == b"/count":
                conn.sendall(answer(b"200 OK", b"%d" % accepted))
            else:
                conn.sendall(answer(b"200 OK", b"ok"))
            if path == b"/stale":
                return
            served += 1


listener = socket.create_server(("127.0.0.1", 0), backlog=128)
print("http://127.0.0.1:%d" % listener.getsockname()[1], flush=True)
while True:
    c, _ = listener.accept()
    accepted += 1
    threading.Thread(target=serve, args=(c,), daemon=True).start()
