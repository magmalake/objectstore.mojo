"""`objectstore.blockcache` — a local-disk cache of fixed-size blocks of
remote objects.

Every ranged read of a Parquet footer, page index or column chunk otherwise
goes back to the object store, also when the same bytes were read a second
ago. With the cache on, a read is cut into fixed-size blocks (1 MiB by
default); a block that is already on local disk is served from there, and the
missing ones are fetched, served and stored. Adjacent missing blocks are
fetched as one range, and every range a read needs goes to the backend in one
`read_ranges` call, so S3 sends them at once.

A block is keyed by the object's URL, its version (the ETag, or the
Last-Modified date when there is no ETag) and the block number. An object
that changes gets a new version and so new keys: its old blocks are never
served again, and age out under the byte budget.

On disk, a block is one file, `<directory>/<2 hex>/<38 hex>-<block>.blk`,
holding an 8-byte magic, the SHA-256 of the payload, and the payload. The
index is rebuilt from the directory when a process first opens it, so the
cache survives a restart; a block whose checksum fails on read is deleted and
fetched again. Files are written to a temporary name and renamed into place,
so a reader never sees half a block.

The index lives in memory, one per directory per process, shared by every
`BlockCache` value and every thread: a lookup, an insert and an eviction each
take a short spin lock, and no I/O but deleting an evicted file happens under
it. Eviction is least-recently-used by the in-memory clock; blocks found on
disk at start-up enter it in the order they were written. Several processes
sharing one directory are not coordinated yet: each enforces the budget only
over the blocks it knows about.

Off unless `block-cache.directory` is set; see `BlockCacheConfig`.
"""

from std.atomic import Atomic
from std.collections import Dict
from std.ffi import _Global, external_call
from std.memory import OwnedPointer
from std.os import listdir, makedirs, remove, stat
from std.os.path import exists as path_exists, getsize, isdir

from .crypto import sha256, to_hex
from .ranges import ByteRange


comptime DEFAULT_BLOCK_SIZE = 1024 * 1024
"""1 MiB: large enough that a Parquet column chunk is a handful of blocks,
small enough that a footer read does not pull in much more than the footer."""

comptime DEFAULT_MAX_BYTES = 1024 * 1024 * 1024
"""1 GiB, when `block-cache.directory` is set and `block-cache.max-bytes` is
not."""

comptime _MAGIC = "OSBLK001"
comptime _HEADER = 8 + 32
"""Magic, then the payload's SHA-256."""

comptime PROP_DIRECTORY = "block-cache.directory"
comptime PROP_MAX_BYTES = "block-cache.max-bytes"
comptime PROP_BLOCK_SIZE = "block-cache.block-size"
comptime PROP_IMMUTABLE_SUFFIXES = "block-cache.immutable-suffixes"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def parse_size(text: String) raises -> Int:
    """`1048576`, `512K`, `64M`, `10G` or `1T` (binary multiples, `KiB`/`k`/
    `KB` spellings too) as a number of bytes."""
    var s = String(text.strip())
    var b = s.as_bytes()
    var end = len(b)
    while end > 0:
        var c = Int(b[end - 1])
        if not (
            (c >= ord("A") and c <= ord("Z"))
            or (c >= ord("a") and c <= ord("z"))
        ):
            break
        end -= 1
    var digits = String(StringSpan(unsafe_from_utf8=Span(b)[0:end]))
    var unit = String(StringSpan(unsafe_from_utf8=Span(b)[end : len(b)]))
    unit = unit.lower()
    if unit.endswith("ib"):
        var u = String(unit.removesuffix("ib"))
        unit = u^
    elif unit.endswith("b"):
        var u = String(unit.removesuffix("b"))
        unit = u^
    var mult = 1
    if unit == "k":
        mult = 1024
    elif unit == "m":
        mult = 1024 * 1024
    elif unit == "g":
        mult = 1024 * 1024 * 1024
    elif unit == "t":
        mult = 1024 * 1024 * 1024 * 1024
    elif unit != "":
        raise Error("objectstore.blockcache: bad size '" + text + "'")
    if digits == "":
        raise Error("objectstore.blockcache: bad size '" + text + "'")
    return Int(digits) * mult


@fieldwise_init
struct BlockCacheConfig(Copyable, Movable, Writable):
    """Where the cache lives, how big it may get, and how big a block is.

    From `FileIO` properties (`from_properties`):

    | property                         | meaning                              |
    |----------------------------------|--------------------------------------|
    | `block-cache.directory`          | turns the cache on; a local disk     |
    | `block-cache.max-bytes`          | byte budget, default 1 GiB           |
    | `block-cache.block-size`         | default 1 MiB                        |
    | `block-cache.immutable-suffixes` | comma-separated, e.g. `.parquet`     |

    A location ending in one of the immutable suffixes is cached without
    asking the store for its ETag first: right for Iceberg data files, which
    are never rewritten in place, and wrong for anything that is.
    """

    var directory: String
    var max_bytes: Int
    var block_size: Int
    var immutable_suffixes: List[String]

    def __init__(out self, var directory: String):
        self.directory = directory^
        self.max_bytes = DEFAULT_MAX_BYTES
        self.block_size = DEFAULT_BLOCK_SIZE
        self.immutable_suffixes = []

    @staticmethod
    def from_properties(
        props: Dict[String, String],
    ) raises -> Optional[BlockCacheConfig]:
        """The configuration the properties ask for, or `None` when
        `block-cache.directory` is unset or empty (the cache is off)."""
        var dir = props.get(String(PROP_DIRECTORY), String(""))
        if dir == "":
            return None
        var cfg = BlockCacheConfig(dir^)
        var mb = props.get(String(PROP_MAX_BYTES), String(""))
        if mb != "":
            cfg.max_bytes = parse_size(mb)
        var bs = props.get(String(PROP_BLOCK_SIZE), String(""))
        if bs != "":
            cfg.block_size = parse_size(bs)
            if cfg.block_size <= 0:
                raise Error(
                    "objectstore.blockcache: block-size must be positive"
                )
        var suf = props.get(String(PROP_IMMUTABLE_SUFFIXES), String(""))
        for part in suf.split(","):
            var p = String(part.strip())
            if p != "":
                cfg.immutable_suffixes.append(p^)
        return cfg^

    def is_immutable(self, location: String) -> Bool:
        for ref s in self.immutable_suffixes:
            if location.endswith(s):
                return True
        return False


@fieldwise_init
struct BlockCacheStats(Copyable, Movable, Writable):
    """Counts since the directory was opened in this process (or since
    `reset_stats`), and the cache's current size."""

    var hits: Int
    """Blocks served from disk."""
    var misses: Int
    """Blocks fetched from the backend (a corrupt block counts as a miss)."""
    var evictions: Int
    """Blocks deleted to stay under the budget."""
    var corrupt: Int
    """Blocks dropped because their checksum or header was wrong."""
    var blocks: Int
    var bytes: Int
    """On-disk bytes of the blocks in the index, headers included."""


# ---------------------------------------------------------------------------
# Shared state: one per directory per process
# ---------------------------------------------------------------------------


@fieldwise_init
struct _Entry(Copyable, Movable):
    var size: Int
    var tick: Int


struct _State(Movable):
    var lock: Int64
    var directory: String
    var block_size: Int
    var max_bytes: Int
    var index: Dict[String, _Entry]
    """Block file name (relative to `directory`) -> size and last use."""
    var lengths: Dict[String, Int]
    """Object lengths seen, by `object + "\n" + version`: what lets an
    immutable file, which is not `HEAD`ed, answer a suffix read from disk."""
    var used: Int
    var tick: Int
    var serial: Int
    """For temporary file names: unique within the process."""
    var hits: Int
    var misses: Int
    var evictions: Int
    var corrupt: Int

    def __init__(out self, var directory: String, block_size: Int):
        self.lock = 0
        self.directory = directory^
        self.block_size = block_size
        self.max_bytes = DEFAULT_MAX_BYTES
        self.index = Dict[String, _Entry]()
        self.lengths = Dict[String, Int]()
        self.used = 0
        self.tick = 0
        self.serial = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.corrupt = 0


struct _Registry(Movable):
    var lock: Int64
    var directories: List[String]
    var states: List[OwnedPointer[_State]]
    """Never freed: they live as long as the process, as the files they index
    do. A `_State` never moves, so its address can be handed out while the
    list grows."""

    def __init__(out self):
        self.lock = 0
        self.directories = []
        self.states = []


def _new_registry() -> _Registry:
    return _Registry()


comptime _REGISTRY = _Global["objectstore_block_caches", _new_registry]


def _spin_lock(p: Pointer[Int64, MutUntrackedOrigin]):
    while True:
        var expected = Int64(0)
        if Atomic[Int64].compare_exchange(p, expected, Int64(1)):
            return


def _spin_unlock(p: Pointer[Int64, MutUntrackedOrigin]):
    Atomic[Int64].store(p, Int64(0))


def _state_at(address: Int) -> Pointer[_State, MutUntrackedOrigin]:
    return Pointer[_State, MutUntrackedOrigin](unsafe_from_address=address)


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


def _cstr(s: String) -> List[UInt8]:
    var out = List[UInt8](capacity=s.byte_length() + 1)
    out.extend(s.as_bytes())
    out.append(0)
    return out^


def _rename(src: String, dst: String) raises:
    var a = _cstr(src)
    var b = _cstr(dst)
    var rc = external_call["rename", Int32](a.unsafe_ptr(), b.unsafe_ptr())
    _ = a^
    _ = b^
    if rc != 0:
        raise Error("objectstore.blockcache: cannot rename " + src)


def _getpid() -> Int:
    return Int(external_call["getpid", Int32]())


def _remove_quietly(path: String):
    try:
        remove(path)
    except:
        pass


def _is_hex2(name: String) -> Bool:
    var b = name.as_bytes()
    if len(b) != 2:
        return False
    for k in range(2):
        var c = Int(b[k])
        if not (
            (c >= ord("0") and c <= ord("9"))
            or (c >= ord("a") and c <= ord("f"))
        ):
            return False
    return True


def _mtime_ns(path: String) -> Int:
    try:
        var st = stat(path)
        return st.st_mtimespec.tv_sec * 1_000_000_000 + st.st_mtimespec.tv_nsec
    except:
        return 0


def _scan(mut st: _State) raises:
    """Rebuilds the index from the directory: every `*.blk` file in a
    two-hex-digit subdirectory, in the order the files were written. Left-over
    temporary files from a process that died mid-write are deleted."""
    if not path_exists(st.directory):
        makedirs(st.directory, exist_ok=True)
        return
    var newest = 0
    for sub in listdir(st.directory):
        var name = String(sub)
        if not _is_hex2(name):
            continue
        var subdir = st.directory + "/" + name
        if not isdir(subdir):
            continue
        for f in listdir(subdir):
            var file = String(f)
            var path = subdir + "/" + file
            if file.find(".tmp.").or_else(-1) >= 0:
                _remove_quietly(path)
                continue
            if not file.endswith(".blk"):
                continue
            var size = Int(getsize(path))
            var t = _mtime_ns(path)
            if t > newest:
                newest = t
            st.index[name + "/" + file] = _Entry(size, t)
            st.used += size
    st.tick = newest + 1


def _evict_locked(mut st: _State):
    """Least recently used first, until the cache is under its budget. Runs
    with the lock held; deleting a file is the only I/O."""
    while st.used > st.max_bytes and len(st.index) > 0:
        var victim = String("")
        var oldest = -1
        for e in st.index.items():
            if oldest < 0 or e.value.tick < oldest:
                oldest = e.value.tick
                victim = e.key
        try:
            var gone = st.index.pop(victim)
            st.used -= gone.size
        except:
            return
        st.evictions += 1
        _remove_quietly(st.directory + "/" + victim)


def _read_block(path: String) -> Optional[List[UInt8]]:
    """The payload of a block file, or `None` when it is missing, short, or
    its checksum does not match."""
    try:
        var raw: List[UInt8]
        with open(path, "r") as f:
            raw = f.read_bytes()
        if len(raw) < _HEADER:
            return None
        var magic = _MAGIC.as_bytes()
        for k in range(8):
            if raw[k] != magic[k]:
                return None
        var payload = List[UInt8](capacity=len(raw) - _HEADER)
        payload.extend(Span(raw)[_HEADER : len(raw)])
        var digest = sha256(Span(payload))
        for k in range(32):
            if raw[8 + k] != digest[k]:
                return None
        return payload^
    except:
        return None


# ---------------------------------------------------------------------------
# The cache
# ---------------------------------------------------------------------------


trait BlockSource(Copyable, Movable):
    """What the cache fetches missing blocks from: several ranges of one
    object, in the order asked, each possibly short at the end of the object.
    `AnyInputFile` is one."""

    def read_ranges(self, ranges: List[ByteRange]) raises -> List[List[UInt8]]:
        ...


struct BlockCache(Copyable, Movable):
    """A handle on the cache in one directory. Cheap to copy; every copy, and
    every `BlockCache.open` of the same directory in this process, shares one
    index and one set of counters."""

    var _addr: Int

    def __init__(out self, *, unsafe_state_address: Int):
        self._addr = unsafe_state_address

    @staticmethod
    def open(config: BlockCacheConfig) raises -> BlockCache:
        """The cache in `config.directory`, creating the directory or
        rebuilding the index from it on first use in this process.

        The budget is the latest one asked for. The block size must match the
        one the directory was opened with in this process.
        """
        if config.block_size <= 0:
            raise Error("objectstore.blockcache: block size must be positive")
        var dir = String(config.directory)
        while dir.byte_length() > 1 and dir.endswith("/"):
            var d = String(dir.removesuffix("/"))
            dir = d^
        var reg = _REGISTRY.get_or_create_ptr()
        var lock = Pointer[Int64, MutUntrackedOrigin](to=reg[].lock)
        _spin_lock(lock)
        var addr = 0
        for k in range(len(reg[].directories)):
            if reg[].directories[k] == dir:
                addr = Int(Pointer(to=reg[].states[k][]))
                break
        if addr == 0:
            var st = _State(dir.copy(), config.block_size)
            try:
                _scan(st)
            except e:
                _spin_unlock(lock)
                raise e^
            var owned = OwnedPointer(st^)
            addr = Int(Pointer(to=owned[]))
            reg[].directories.append(dir)
            reg[].states.append(owned^)
        _spin_unlock(lock)
        var cache = BlockCache(unsafe_state_address=addr)
        var st = cache._state()
        if st[].block_size != config.block_size:
            raise Error(
                "objectstore.blockcache: "
                + dir
                + " is already open with block size "
                + String(st[].block_size)
            )
        cache._lock()
        st[].max_bytes = config.max_bytes
        _evict_locked(st[])
        cache._unlock()
        return cache^

    @staticmethod
    def open_detached(config: BlockCacheConfig) raises -> BlockCache:
        """The cache in `config.directory` with an index of its own, rebuilt
        from the directory as a new process would see it, and shared with no
        other `open`. For tests of restart recovery; two indexes over one
        directory do not know about each other's blocks."""
        if config.block_size <= 0:
            raise Error("objectstore.blockcache: block size must be positive")
        var st = _State(config.directory.copy(), config.block_size)
        st.max_bytes = config.max_bytes
        _scan(st)
        var owned = OwnedPointer(st^)
        var addr = Int(Pointer(to=owned[]))
        var reg = _REGISTRY.get_or_create_ptr()
        var lock = Pointer[Int64, MutUntrackedOrigin](to=reg[].lock)
        _spin_lock(lock)
        # Registered under a name no directory has, so it is kept alive but
        # never found by `open`.
        reg[].directories.append(String(""))
        reg[].states.append(owned^)
        _spin_unlock(lock)
        var cache = BlockCache(unsafe_state_address=addr)
        cache._lock()
        _evict_locked(cache._state()[])
        cache._unlock()
        return cache^

    def _state(self) -> Pointer[_State, MutUntrackedOrigin]:
        return _state_at(self._addr)

    def _lock(self):
        _spin_lock(Pointer[Int64, MutUntrackedOrigin](to=self._state()[].lock))

    def _unlock(self):
        _spin_unlock(
            Pointer[Int64, MutUntrackedOrigin](to=self._state()[].lock)
        )

    # ── introspection ──────────────────────────────────────────────────────
    def directory(self) -> String:
        return self._state()[].directory

    def block_size(self) -> Int:
        return self._state()[].block_size

    def max_bytes(self) -> Int:
        return self._state()[].max_bytes

    def stats(self) -> BlockCacheStats:
        self._lock()
        ref st = self._state()[]
        var out = BlockCacheStats(
            st.hits, st.misses, st.evictions, st.corrupt, len(st.index), st.used
        )
        self._unlock()
        return out^

    def reset_stats(self):
        """Zeroes the hit, miss, eviction and corrupt counters."""
        self._lock()
        ref st = self._state()[]
        st.hits = 0
        st.misses = 0
        st.evictions = 0
        st.corrupt = 0
        self._unlock()

    def clear(self):
        """Deletes every block this process knows about."""
        self._lock()
        ref st = self._state()[]
        for e in st.index.items():
            _remove_quietly(st.directory + "/" + e.key)
        st.index = Dict[String, _Entry]()
        st.used = 0
        self._unlock()

    # ── blocks ─────────────────────────────────────────────────────────────
    def block_name(self, object: String, version: String, block: Int) -> String:
        """The block's file name relative to the directory. The block size is
        part of the key, so a directory reopened with another block size never
        mistakes old blocks for new ones."""
        var h = to_hex(
            Span(
                sha256(
                    String(
                        object, "\n", version, "\n", self._state()[].block_size
                    ).as_bytes()
                )
            )
        )
        var b = h.as_bytes()
        return String(
            StringSpan(unsafe_from_utf8=Span(b)[0:2]),
            "/",
            StringSpan(unsafe_from_utf8=Span(b)[2:40]),
            "-",
            block,
            ".blk",
        )

    def known_length(self, object: String, version: String) -> Int:
        """The object's length if this process has seen it (from a caller
        that knew it, or from the object's short last block), else -1."""
        self._lock()
        var n = self._state()[].lengths.get(String(object, "\n", version), -1)
        self._unlock()
        return n

    def _remember_length(self, object: String, version: String, length: Int):
        self._lock()
        self._state()[].lengths[String(object, "\n", version)] = length
        self._unlock()

    def _get(self, name: String) -> Optional[List[UInt8]]:
        """A block's payload, counting a hit, or `None`, counting nothing (a
        miss is counted when the block is fetched)."""
        self._lock()
        ref st = self._state()[]
        var known = name in st.index
        if known:
            st.tick += 1
            try:
                st.index[name].tick = st.tick
            except:
                pass
        var path = st.directory + "/" + name
        self._unlock()
        if not known:
            return None
        var got = _read_block(path)
        self._lock()
        if got:
            st.hits += 1
        else:
            # Missing (deleted under us) or corrupt: forget it either way.
            if path_exists(path):
                st.corrupt += 1
                _remove_quietly(path)
            try:
                var gone = st.index.pop(name)
                st.used -= gone.size
            except:
                pass
        self._unlock()
        return got^

    def _put(self, name: String, payload: Span[UInt8, _]):
        """Stores a block. Failing to store is not an error for the read that
        fetched it, so this does not raise: the block is simply not cached."""
        var st = self._state()
        var path = st[].directory + "/" + name
        self._lock()
        st[].serial += 1
        var serial = st[].serial
        self._unlock()
        var tmp = String(path, ".tmp.", _getpid(), ".", serial)
        try:
            var subdir = (
                st[].directory
                + "/"
                + String(StringSpan(unsafe_from_utf8=name.as_bytes()[0:2]))
            )
            if not path_exists(subdir):
                makedirs(subdir, exist_ok=True)
            var digest = sha256(payload)
            with open(tmp, "w") as f:
                f.write_bytes(_MAGIC.as_bytes())
                f.write_bytes(Span(digest))
                f.write_bytes(payload)
            _rename(tmp, path)
        except:
            _remove_quietly(tmp)
            return
        var size = _HEADER + len(payload)
        self._lock()
        st[].tick += 1
        try:
            if name in st[].index:
                st[].used -= st[].index[name].size
            st[].index[name] = _Entry(size, st[].tick)
            st[].used += size
        except:
            pass
        _evict_locked(st[])
        self._unlock()

    # ── reads ──────────────────────────────────────────────────────────────
    def read_ranges[
        S: BlockSource
    ](
        self,
        source: S,
        object: String,
        version: String,
        length: Int,
        ranges: List[ByteRange],
    ) raises -> List[List[UInt8]]:
        """`ranges` of `object` at `version`, from disk where the blocks are
        there and from `source` where they are not.

        `length` is the object's size, or -1 when it is not known; it must be
        known for a suffix range (a negative offset). Every missing block is
        fetched in one `source.read_ranges` call, one range per run of
        adjacent missing blocks. A range past the end of the object comes back
        short, as from the backend.
        """
        var B = self._state()[].block_size
        if length >= 0:
            self._remember_length(object, version, length)
        # Ranges normalised to [start, end), suffix ranges resolved.
        var starts = List[Int](capacity=len(ranges))
        var ends = List[Int](capacity=len(ranges))
        var lo = -1
        var hi = -1
        for ref r in ranges:
            var start = r.offset
            if start < 0:
                if length < 0:
                    raise Error(
                        "objectstore.blockcache: a suffix range needs the"
                        " object's length"
                    )
                start = max(0, length + start)
            var end = start + max(0, r.length)
            if length >= 0:
                end = min(end, length)
            if end < start:
                end = start
            starts.append(start)
            ends.append(end)
            if end > start:
                var b0 = start // B
                var b1 = (end - 1) // B
                if lo < 0 or b0 < lo:
                    lo = b0
                if b1 > hi:
                    hi = b1
        var blocks = Dict[Int, List[UInt8]]()
        if lo >= 0:
            # Which blocks are wanted at all.
            var wanted = List[Bool](length=hi - lo + 1, fill=False)
            for k in range(len(starts)):
                if ends[k] > starts[k]:
                    for b in range(starts[k] // B, (ends[k] - 1) // B + 1):
                        wanted[b - lo] = True
            # Hits, and where the object is known to end.
            var eof_block = hi + 1
            var missing = List[Int]()
            for b in range(lo, hi + 1):
                if not wanted[b - lo] or b >= eof_block:
                    continue
                var got = self._get(self.block_name(object, version, b))
                if got:
                    var payload = got.take()
                    if len(payload) < B:
                        # A short block is the object's last one.
                        eof_block = b + 1
                        if length < 0:
                            self._remember_length(
                                object, version, b * B + len(payload)
                            )
                    blocks[b] = payload^
                else:
                    missing.append(b)
            # Runs of adjacent missing blocks, one range each.
            var runs = List[ByteRange]()
            var run_first = List[Int]()
            var i = 0
            while i < len(missing) and missing[i] < eof_block:
                var j = i
                while (
                    j + 1 < len(missing)
                    and missing[j + 1] == missing[j] + 1
                    and missing[j + 1] < eof_block
                ):
                    j += 1
                var off = missing[i] * B
                var n = (missing[j] - missing[i] + 1) * B
                if length >= 0:
                    n = min(n, length - off)
                runs.append(ByteRange(off, n))
                run_first.append(missing[i])
                i = j + 1
            if len(runs) > 0:
                var bufs = source.read_ranges(runs)
                self._lock()
                ref st = self._state()[]
                for k in range(len(runs)):
                    st.misses += (runs[k].length + B - 1) // B
                self._unlock()
                for k in range(len(runs)):
                    ref buf = bufs[k]
                    var nblocks = (runs[k].length + B - 1) // B
                    for m in range(nblocks):
                        var b = run_first[k] + m
                        var at = m * B
                        if at >= len(buf):
                            break
                        var stop = min(at + B, len(buf))
                        var payload = List[UInt8](capacity=stop - at)
                        payload.extend(Span(buf)[at:stop])
                        # A full block, or the object's last one: anything
                        # else is a short answer and is not kept.
                        var whole = len(payload) == B
                        var last = (
                            b * B + len(payload) == length
                        ) if length >= 0 else (
                            len(payload) < B and stop == len(buf)
                        )
                        if last and length < 0:
                            self._remember_length(
                                object, version, b * B + len(payload)
                            )
                        if whole or last:
                            self._put(
                                self.block_name(object, version, b),
                                Span(payload),
                            )
                        blocks[b] = payload^
        var out = List[List[UInt8]](capacity=len(ranges))
        for k in range(len(starts)):
            var piece = List[UInt8](capacity=ends[k] - starts[k])
            var pos = starts[k]
            while pos < ends[k]:
                var b = pos // B
                if b not in blocks:
                    break
                ref blk = blocks[b]
                var at = pos - b * B
                if at >= len(blk):
                    break
                var stop = min(len(blk), ends[k] - b * B)
                piece.extend(Span(blk)[at:stop])
                pos = b * B + stop
                if stop < B:
                    break
            out.append(piece^)
        return out^
