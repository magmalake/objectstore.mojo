"""The block cache's cost in one process, with an in-memory source, so only
the cache is measured: a warm read (every block on disk) and a cold one
(every block fetched, stored, and past the budget, evicted).

    mojo build bench/bench_blockcache.mojo -I src -o build/blockcache-bench
    OBJECTSTORE_BENCH_DIR=/some/local/dir ./build/blockcache-bench

Each number is the best of five rounds.
"""

from std.os import getenv
from std.os.path import exists as path_exists
from std.time import monotonic

from objectstore.blockcache import BlockCache, BlockCacheConfig, BlockSource
from objectstore.local import local_delete, local_list
from objectstore.path import parse_uri
from objectstore.ranges import ByteRange


@fieldwise_init
struct _MemSource(BlockSource, Copyable, Movable):
    var data: List[UInt8]

    def read_ranges(self, ranges: List[ByteRange]) raises -> List[List[UInt8]]:
        var out = List[List[UInt8]]()
        for ref r in ranges:
            var end = min(r.offset + r.length, len(self.data))
            var piece = List[UInt8]()
            if r.offset < end:
                piece.extend(Span(self.data)[r.offset : end])
            out.append(piece^)
        return out^


def _empty(dir: String) raises:
    if not path_exists(dir):
        return
    for loc in local_list(dir):
        local_delete(parse_uri(loc).local_path())


def _warm(dir: String, block: Int, reads: Int, want: Int) raises -> Float64:
    """Microseconds per read of `want` bytes at a random offset of an object
    whose blocks are all on disk."""
    var cfg = BlockCacheConfig(dir)
    cfg.block_size = block
    cfg.max_bytes = 1024 * 1024 * 1024
    var cache = BlockCache.open(cfg)
    var n = 16 * block
    var data = List[UInt8](capacity=n)
    for i in range(n):
        data.append(UInt8(i % 251))
    var src = _MemSource(data^)
    var obj = String("mem://bench/warm-", block)
    _ = cache.read_ranges(src, obj, "v", n, [ByteRange(0, n)])
    var best = Float64(1.0e30)
    var state = 12345
    for _ in range(5):
        var t0 = monotonic()
        for _ in range(reads):
            state = (state * 1103515245 + 12345) % 2147483648
            var off = state % (n - want)
            var got = cache.read_ranges(
                src, obj, "v", n, [ByteRange(off, want)]
            )
            if len(got[0]) != want:
                raise Error("short read")
        var us = Float64(monotonic() - t0) / 1000.0 / Float64(reads)
        best = min(best, us)
    return best


def _cold(dir: String, block: Int, objects: Int) raises -> Float64:
    """Microseconds per block when every block is fetched and stored, with a
    budget of a quarter of what is written, so blocks are evicted too."""
    var cfg = BlockCacheConfig(dir)
    cfg.block_size = block
    var n = 8 * block
    cfg.max_bytes = objects * n // 4
    var cache = BlockCache.open(cfg)
    var data = List[UInt8](capacity=n)
    for i in range(n):
        data.append(UInt8(i % 249))
    var src = _MemSource(data^)
    var best = Float64(1.0e30)
    for round in range(5):
        var t0 = monotonic()
        for k in range(objects):
            var got = cache.read_ranges(
                src,
                String("mem://bench/cold-", block, "-", round, "-", k),
                "v",
                n,
                [ByteRange(0, n)],
            )
            if len(got[0]) != n:
                raise Error("short read")
        var us = Float64(monotonic() - t0) / 1000.0 / Float64(objects * 8)
        best = min(best, us)
    return best


def main() raises:
    var base = getenv("OBJECTSTORE_BENCH_DIR", "build") + "/blockcache-bench"
    for block in [4096, 64 * 1024, 1024 * 1024]:
        var dir = String(base, "-", block)
        _empty(dir + "-warm")
        _empty(dir + "-cold")
        var reads = 20_000 if block < 1024 * 1024 else 2000
        var want = min(block // 2, 16 * 1024)
        var warm = _warm(dir + "-warm", block, reads, want)
        var cold = _cold(
            dir + "-cold", block, 64 if block < 1024 * 1024 else 16
        )
        print(
            "block",
            block,
            " warm read of",
            want,
            "bytes:",
            warm,
            "us   cold, per block stored:",
            cold,
            "us",
        )
        _empty(dir + "-warm")
        _empty(dir + "-cold")
