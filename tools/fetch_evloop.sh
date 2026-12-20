#!/usr/bin/env bash
# Checks out magmalake/evloop.mojo at the pinned revision into .deps/evloop,
# for the objectstore_evloop backend. evloop is flare's reactor and futures
# (github.com/ehsanmok/flare, MIT, Ehsan M. Kermani) outside its HTTP server,
# with an HTTP/1.1 client and TLS over dlopen'd OpenSSL 3.
#
#   bash tools/fetch_evloop.sh [dir]     # default: .deps
#   OBJECTSTORE_EVLOOP_DEPS=.deps pixi run test
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${1:-$ROOT/.deps}"
REV=528ddbf5dc54c7c7e6359b56929def92106d8f21
URL=https://github.com/magmalake/evloop.mojo.git
mkdir -p "$DEST"
dir="$DEST/evloop"
if [ ! -d "$dir/.git" ]; then
    git clone -q "$URL" "$dir"
fi
git -C "$dir" remote set-url origin "$URL"
git -C "$dir" fetch -q origin
git -C "$dir" checkout -q --detach "$REV"
echo "evloop $(git -C "$dir" rev-parse --short HEAD) (pinned $REV)"
