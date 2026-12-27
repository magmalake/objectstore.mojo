#!/usr/bin/env python3
"""An HTTPS server that prefers HTTP/2, for one test.

`tls_alpn_server.py CERT KEY` listens on an ephemeral port, prints its URL,
and answers every request with the protocol TLS negotiated (ALPN), in
HTTP/1.1. A client that offers h2 gets h2 chosen, then an answer that isn't
HTTP/2, and fails; one that offers only http/1.1 reads "http/1.1".
/who/<name> answers <name> instead, for the test that forks.
"""
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = str(self.connection.selected_alpn_protocol()).encode()
        if self.path.startswith("/who/"):
            body = self.path[len("/who/"):].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
ctx.set_alpn_protocols(["h2", "http/1.1"])
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
print("https://127.0.0.1:%d" % server.server_address[1], flush=True)
server.serve_forever()
