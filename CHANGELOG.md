# Changelog

## Unreleased

## 0.8.3 - 2026-12-31

### Changed

- Pins evloop-mojo 0.3.0, which takes TLS from the
  [`tls`](https://github.com/magmalake/tls.mojo) package. Large downloads over
  https are faster. A program built with `-I ../evloop.mojo/src` needs
  `-I ../tls.mojo/src` too.

### Fixed

- A server that closes an https connection while a request is being sent is an
  error on Linux too. It raised `SIGPIPE`, which ended a program that doesn't
  ignore it.

## 0.8.2 - 2026-12-26

### Changed

- Calls C through the [`libc`](https://github.com/magmalake/libc.mojo) package. A program that declares the same C functions itself has to use `libc` too: Mojo accepts one signature per function.
- Pins evloop-mojo 0.2.0.

## 0.8.1 - 2026-12-26

### Fixed

- A process forked after a request no longer shares its parent's connections:
  parent and children could read each other's responses (#69).

## 0.8.0 - 2026-12-26

### Breaking

- libcurl and the C shim are gone; the evloop transport is the only built-in
  one. Removed: the `objectstore-shim` package, `curl_version`, `shim_abi`,
  `header_blob` and `parse_headers`.
- Proxies are no longer supported: `http_proxy`, `https_proxy`, `all_proxy` and
  `no_proxy` have no effect. A request that fails while one applies says so.
- URLs with `user:password@` are refused.
- `pool_stats()` counts every thread's requests, not only the caller's.

### Changed

- `http_evloop.install()` is no longer needed and does nothing unless
  `install_backend` was called before it. `backend_name()` answers `evloop`.
- `backend_version()` replaces `curl_version()`.
- `SSL_CERT_FILE` and `SSL_CERT_DIR` are honoured.
- Pins evloop-mojo 0.1.3.

### Fixed

- On evloop: redirects to another origin drop `Authorization`, `Cookie` and
  `X-Amz-Security-Token`, `timeout_ms` covers the whole redirect chain, and
  private pools respect `verify_tls=False`.

## 0.7.3 - 2026-12-25

### Changed

- Pins evloop-mojo 0.1.2.

## 0.7.2 - 2026-12-24

### Changed

- Builds without compiler warnings: two doc strings reworded.

## 0.7.1 - 2026-12-21

### Changed

- Builds with pixi-build-mojo 0.3, pinned to `0.3.*`. The package stays a
  precompiled `.mojoc` (`pkg.format = "precompiled"`); 0.3 would otherwise
  ship the sources as a noarch package and reject `pkg.extra-args`.
- Pins evloop-mojo 0.1.1.

## 0.7.0 - 2026-12-21

- objectstore depends on [evloop](https://github.com/magmalake/evloop.mojo):
  [flare](https://github.com/ehsanmok/flare)'s reactor and poll-based futures
  (by Ehsan M. Kermani) outside its HTTP server, with an HTTP/1.1 client and
  TLS over OpenSSL 3 loaded with `dlopen`.
- `objectstore.aio`: reads as evloop futures. `ReadRangesMany` is
  `read_ranges_many` as a future (the same coalescing, signing and answers),
  and `RequestMany` is `request_many`, each request retried on its own while
  the rest carry on. For callers inside an evloop task, such as a scan that
  overlaps reading with decoding.
- `objectstore.http_evloop`: an HTTP transport over evloop, with no C shim.
  `http_evloop.install()` opts in; libcurl stays the default. A batch keeps
  `max_parallel` requests in flight on one thread. `pixi run test-evloop`
  runs the whole suite on it.

## 0.6.2 - 2026-12-20

- Connections outlive the thread that opened them: an exiting thread's are
  parked, at most 16 threads' worth, and the next new thread takes them over.
  An Iceberg scan that fetches each group of files on a new thread used to
  open a connection for nearly every file.
- Requests use HTTP/1.1 only. Over HTTP/2 curl sent a whole batch down one
  open connection, which made batched reads from a store that offers HTTP/2
  about half as fast.
- Removed the `objectstore_requests` prototype, the transport over the
  pure-Mojo `requests` package (objectstore#24). It was never in the conda
  package; libcurl is still the default and `install_backend` still takes
  another transport.

## 0.6.1 - 2026-12-19

## 0.6.0 - 2026-12-07

- A local-disk block cache for remote reads, off by default: set
  `block-cache.directory` (see the README).
- Block cache: fetched blocks are checked against their version
  (`If-Match`, and the answer's ETag or Last-Modified), so an object
  overwritten between the `HEAD` and the `GET`s is never cached under its old
  ETag.
- Block cache: no `HEAD` when none of a read's blocks is cached.
- Block cache: `block-cache.version-max-age-ms` and
  `block-cache.min-free-bytes`, both off by default.
- Block cache: several processes can share one directory, with hits across
  them and one byte budget for the whole directory (see the README).

### Fixed

- An uncached S3 suffix read (negative offset) returned the whole object;
  it now sends `Range: bytes=-N`.
- Reads over libcurl no longer keep freed response bodies resident on macOS
  (objectstore#46); a range is received once into its own buffer (shim ABI 6).

## 0.4.2 - 2026-11-04

The shim is objectstore-shim 0.2.1, so a project that mixes packages pinning
0.4.1 and 0.4.2 sees two versions of it, not two records of one.

- Multipart uploads complete on real AWS S3. `CompleteMultipartUpload` was
  answered `403 SignatureDoesNotMatch` every time, after create and every
  part had succeeded. The shim sends bodies as `CURLOPT_POSTFIELDS`, and curl
  then adds `Content-Type: application/x-www-form-urlencoded` to any request
  that doesn't set one. S3 parses a form-encoded POST body as query
  parameters and puts them in the canonical request it checks the signature
  against, so the XML part list became a query parameter the client never
  signed. MinIO doesn't do this, which is why CI passed. Two fixes: the shim
  no longer sends a Content-Type the caller didn't give (POST, PUT, PATCH,
  with or without a body), and `complete_multipart_upload` sends
  `Content-Type: application/xml` itself, signed, so it also works with an
  older installed shim.
- Objects written without a content type no longer get
  `application/x-www-form-urlencoded` as their stored Content-Type, which the
  same curl default did to every `put_object` and `CreateMultipartUpload`
  (and to Azure/GCS PUTs through `HttpOutputFile`). S3 now stores its own
  default, `binary/octet-stream`.
- Tests: the local HTTP test server has a `/headers/` route that echoes every
  request header as received, and new tests assert that body requests carry
  no unrequested Content-Type and that every header an S3 write puts on the
  wire was signed (or is one SigV4 lets travel unsigned).

## 0.4.1 - 2026-11-03

- The shim is found without `CONDA_PREFIX`: after `$CONDA_PREFIX/lib`,
  objectstore looks next to the executable, in its `../lib`, and on the
  binary's rpath (the environment `mojo build` ran in), so a binary built
  with `pixi run mojo build` runs from a plain shell. The search lives in
  `src/objectstore/_dlopen.mojo`, shared with the other magmalake tins that
  load a library.
- The shim is opened once per process and never closed, as in zstd, instead
  of a `dlopen`/`dlclose` per call. A shim that can't be found is an Error
  naming the library and every place searched and saying to set
  `CONDA_PREFIX`.
- The fallback to `build/libobjectstoremojo.so` relative to the working
  directory is gone: it named a file only objectstore.mojo's own checkout
  had, and loading a library from the working directory isn't safe.
