"""`objectstore_evloop`: objectstore's HTTP over evloop, with no C shim.

[evloop](https://github.com/magmalake/evloop.mojo) is
[flare](https://github.com/ehsanmok/flare)'s reactor and poll-based futures
(by Ehsan M. Kermani, MIT) taken out of its HTTP server, plus an HTTP/1.1
client and TLS over OpenSSL 3 loaded with `dlopen`. A batch's range reads are
all in flight on one thread, `max_parallel` at a time.

libcurl stays objectstore's default; a program opts in with one call before
its first request:

```mojo
import objectstore_evloop

def main() raises:
    objectstore_evloop.install()
    ...  # every objectstore request now goes through evloop
```

It needs evloop's sources on the include path (`tools/fetch_evloop.sh`
checks out the pinned revision) and `openssl` 3 in the environment, and is
not part of the objectstore conda package yet. See `backend.mojo` for what
maps to what.
"""

from .backend import install
