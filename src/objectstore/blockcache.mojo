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
served again, and age out under the byte budget. Fetched blocks are stored
only when the source vouches that they are of the version they are keyed by
(`BlockSource.read_versioned`).

On disk, a block is one file,
`<directory>/<2 hex>/<30 hex>-<32 hex>-<block>.blk` (object hash, then the
hash of object, version and block size),
holding an 8-byte magic, the SHA-256 of the payload, and the payload. The
index is rebuilt from the directory when a process first opens it, so the
cache survives a restart; a block whose checksum fails on read is deleted and
fetched again. Files are written to a temporary name and renamed into place,
so a reader never sees half a block.

The index lives in memory, one per directory per process, shared by every
`BlockCache` value and every thread: a lookup, an insert and an eviction each
take a short spin lock, and no I/O but deleting an evicted file (and, with a
free-space floor, one `statvfs`) happens under it. Eviction is
least-recently-used; blocks found on disk enter at their mtime, which a hit
sets (at most once a second per block), so the order survives a restart and
is seen by other processes.

Several processes may share one directory on a local filesystem:

- Temporary names carry the writer's identity, so writers never collide, and
  a temporary file is deleted only once its writer has died.
- A block missing from a process's index is looked for on disk, so what one
  process stores is a hit for the others at once; one another process
  evicted is a miss.
- Each process holds an exclusive `flock` on `<directory>/.procs/<id>` while
  it lives (the kernel drops it however the process dies). Every
  `_sync_every` bytes it stores (1/32 of the budget), a process that is not
  alone lists the directory under an exclusive `flock` on
  `<directory>/.sync.lock`, takes in what the others stored and deleted,
  and evicts the directory as a whole down to the budget and the floor. A
  process that is alone skips that, at the cost of one `stat`.
- So the block files total at most the budget plus, for each process that
  stored blocks since the last such look (alive, or killed since), 1/32 of
  the budget and one block. No count is kept anywhere but in the directory
  itself, so a process killed at any point leaves nothing to repair.

Off unless `block-cache.directory` is set; see `BlockCacheConfig`.
"""

from std.atomic import Atomic
from std.collections import Dict
from std.ffi import _Global, external_call
from std.memory import OwnedPointer
from std.os import listdir, makedirs, remove, stat
from std.os.path import exists as path_exists
from std.sys.info import CompilationTarget
from std.time import monotonic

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
comptime PROP_MIN_FREE_BYTES = "block-cache.min-free-bytes"
comptime PROP_VERSION_MAX_AGE_MS = "block-cache.version-max-age-ms"

comptime _GET_FIRST_MAX_BLOCKS = 4096
"""A read of more blocks than this asks for the version with a `HEAD` even
when none of them is cached (see `BlockCache.has_blocks`)."""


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
    | `block-cache.min-free-bytes`     | free-space floor, default 0 (off)    |
    | `block-cache.version-max-age-ms` | reuse a version seen this recently   |
    |                                  | without a `HEAD`; default 0 (off)    |

    A location ending in one of the immutable suffixes is cached without
    asking the store for its ETag first: right for Iceberg data files, which
    are never rewritten in place, and wrong for anything that is.

    With `min_free_bytes` set, nothing is stored while the filesystem holding
    the directory has less free space than that, and blocks are evicted
    until it would have that much again (as far as the cache's own blocks
    allow).

    With `version_max_age_ms` set, a read within that many milliseconds of
    the moment this process last learned the object's version (from a `HEAD`
    or a `GET`) uses that version without a `HEAD`. Blocks already on disk
    are then served as of that version even if the object has changed since:
    that is the trade. Bytes that have to be fetched are still checked
    against it, so a read never mixes two versions.
    """

    var directory: String
    var max_bytes: Int
    var block_size: Int
    var immutable_suffixes: List[String]
    var min_free_bytes: Int
    var version_max_age_ms: Int

    def __init__(out self, var directory: String):
        self.directory = directory^
        self.max_bytes = DEFAULT_MAX_BYTES
        self.block_size = DEFAULT_BLOCK_SIZE
        self.immutable_suffixes = []
        self.min_free_bytes = 0
        self.version_max_age_ms = 0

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
        var floor = props.get(String(PROP_MIN_FREE_BYTES), String(""))
        if floor != "":
            cfg.min_free_bytes = parse_size(floor)
        var age = props.get(String(PROP_VERSION_MAX_AGE_MS), String(""))
        if age != "":
            cfg.version_max_age_ms = Int(String(age.strip()))
            if cfg.version_max_age_ms < 0:
                raise Error(
                    "objectstore.blockcache: version-max-age-ms must not be"
                    " negative"
                )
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
    """Last use: nanoseconds since the epoch, made unique within the process
    (see `_next_tick`), so it compares with file mtimes."""
    var touched: Int
    """When the file's mtime was last set to a use (by this process), or the
    mtime it was found with."""


@fieldwise_init
struct _Seen(Copyable, Movable):
    """An object's version as this process last learned it, and when."""

    var version: String
    var length: Int
    var at_ns: Int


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
    var object_blocks: Dict[String, Int]
    """How many versions of each block of each object are on disk, by
    `<object key>#<block>` (see `_object_block_key`): what says, without
    knowing an object's version, that none of a read's blocks is cached."""
    var versions: Dict[String, _Seen]
    """By object: the version this process last learned."""
    var min_free: Int
    var max_age_ns: Int
    var used: Int
    var tick: Int
    var serial: Int
    """For temporary file names: unique within the process."""
    var hits: Int
    var misses: Int
    var evictions: Int
    var corrupt: Int
    var me: String
    """This index's name under `<directory>/.procs/`, `<pid>-<ns>-<k>`: the
    file it holds an exclusive `flock` on while the process lives, and the
    owner part of its temporary file names."""
    var me_fd: Int32
    """The descriptor holding that lock, or -1."""
    var unsynced: Int
    """Bytes stored since the directory was last listed (`_sync_every`)."""
    var syncing: Bool
    var alone: Bool
    """No other index had the directory open at the last check, and none
    had died since the one before: the index is then the directory."""
    var peers_at: Int
    """When `alone` was last checked."""
    var procs_mtime: Int
    """The mtime of `.procs/` when it was last listed, or -1."""

    def __init__(out self, var directory: String, block_size: Int):
        self.lock = 0
        self.directory = directory^
        self.block_size = block_size
        self.max_bytes = DEFAULT_MAX_BYTES
        self.index = Dict[String, _Entry]()
        self.lengths = Dict[String, Int]()
        self.object_blocks = Dict[String, Int]()
        self.versions = Dict[String, _Seen]()
        self.min_free = 0
        self.max_age_ns = 0
        self.used = 0
        self.tick = 0
        self.serial = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.corrupt = 0
        self.me = String("")
        self.me_fd = -1
        self.unsynced = 0
        self.syncing = False
        self.alone = False
        self.peers_at = 0
        self.procs_mtime = -1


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


def _spin_lock(p: Pointer[Int64, MutUnsafeUntrackedOrigin]):
    while True:
        var expected = Int64(0)
        if Atomic[Int64].compare_exchange(p, expected, Int64(1)):
            return


def _spin_unlock(p: Pointer[Int64, MutUnsafeUntrackedOrigin]):
    Atomic[Int64].store(p, Int64(0))


def _state_at(address: Int) -> Pointer[_State, MutUnsafeUntrackedOrigin]:
    return Pointer[_State, MutUnsafeUntrackedOrigin](
        unsafe_from_address=address
    )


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


def _object_block_key(name: String) -> String:
    """`<2 hex>/<30 hex>#<block>` for a block file named
    `<2 hex>/<30 hex>-<32 hex>-<block>.blk`: the object and block number
    without the version, or `""` for a name of another shape (a block file
    from before the object hash led the name)."""
    var b = name.as_bytes()
    if len(b) < 3 + 30 + 1 + 32 + 1 + 1 + 4 or not name.endswith(".blk"):
        return String("")
    if (
        Int(b[2]) != ord("/")
        or Int(b[33]) != ord("-")
        or Int(b[66]) != ord("-")
    ):
        return String("")
    for k in range(67, len(b) - 4):
        if Int(b[k]) < ord("0") or Int(b[k]) > ord("9"):
            return String("")
    return String(
        StringSpan(unsafe_from_utf8=Span(b)[0:33]),
        "#",
        StringSpan(unsafe_from_utf8=Span(b)[67 : len(b) - 4]),
    )


def _now_ns() -> Int:
    """Wall-clock nanoseconds since the epoch (`CLOCK_REALTIME`, 0 on macOS
    and Linux), the clock file mtimes are on."""
    var ts = SIMD[DType.int64, 2](0)
    _ = external_call["clock_gettime", Int32](Int32(0), Pointer(to=ts))
    return Int(ts[0]) * 1_000_000_000 + Int(ts[1])


def _next_tick(mut st: _State) -> Int:
    """Now, or one more than the last tick if the clock has not moved: ticks
    stay unique and increasing within the process."""
    st.tick = max(st.tick + 1, _now_ns())
    return st.tick


def _index_add(mut st: _State, name: String, size: Int, mtime: Int = -1):
    """Puts a block in the index, or refreshes it: at the current tick, or,
    for a file found on disk, at its mtime."""
    var tick = mtime if mtime >= 0 else _next_tick(st)
    if mtime > st.tick:
        st.tick = mtime
    if name in st.index:
        try:
            st.used -= st.index[name].size
        except:
            pass
    else:
        var key = _object_block_key(name)
        st.object_blocks[key] = st.object_blocks.get(key, 0) + 1
    st.index[name] = _Entry(size, tick, tick)
    st.used += size


def _index_pop(mut st: _State, name: String) -> Bool:
    """Drops a block from the index; False if it was not there."""
    try:
        var gone = st.index.pop(name)
        st.used -= gone.size
    except:
        return False
    var key = _object_block_key(name)
    var n = st.object_blocks.get(key, 0) - 1
    if n > 0:
        st.object_blocks[key] = n
    else:
        try:
            _ = st.object_blocks.pop(key)
        except:
            pass
    return True


# ── Several processes ──────────────────────────────────────────────────────
#
# Each index (one per directory per process) holds an exclusive `flock` on
# `<directory>/.procs/<me>` for as long as the process lives; the kernel drops
# it when the process dies, however it dies. Taking a shared lock on another
# index's file therefore says whether that process is still there. Listing the
# directory and evicting from it happen under an exclusive `flock` on
# `<directory>/.sync.lock`, so two processes never evict for the same overflow.

comptime _PROCS = ".procs"
comptime _SYNC_LOCK = ".sync.lock"
comptime _O_RDWR = Int32(2)
comptime _LOCK_SH = Int32(1)
comptime _LOCK_EX = Int32(2)
comptime _LOCK_NB = Int32(4)
comptime _TOUCH_EVERY_NS = 1_000_000_000
"""A hit sets the block file's mtime, which is how other processes see the
use, at most once a second per block and process."""
comptime _MTIME_SETTLED_NS = 100_000_000
"""100 ms, coarser than the timestamps of any local filesystem."""
comptime _PEERS_EVERY_NS = 1_000_000_000
"""How stale a lone process's belief that it is alone may get before it
looks in `.procs/` again (see `BlockCache._shared`)."""


def _fd_open(path: String) -> Int32:
    """`openat(AT_FDCWD, path, O_RDWR)`, -1 if it fails. Not `open`, which
    the standard library already declares with another signature, and never
    with `O_CREAT`: both are variadic, and a mode would not be passed right.
    """
    var c = _cstr(path)
    var cwd: Int32
    comptime if CompilationTarget.is_macos():
        cwd = -2
    else:
        cwd = -100
    var fd = external_call["openat", Int32](cwd, c.unsafe_ptr(), _O_RDWR)
    _ = c^
    return fd


def _fd_close(fd: Int32):
    if fd >= 0:
        _ = external_call["close", Int32](fd)


def _flock(fd: Int32, op: Int32) -> Bool:
    return external_call["flock", Int32](fd, op) == 0


def _create_empty(path: String) -> Bool:
    try:
        if not path_exists(path):
            var f = open(path, "a")
            f^.close()
        return True
    except:
        return False


def _touch(path: String):
    """Sets the file's mtime to now; nothing if it has gone."""
    var c = _cstr(path)
    _ = external_call["utimes", Int32](c.unsafe_ptr(), Int(0))
    _ = c^


def _held(path: String) -> Bool:
    """Whether the process that registered `path` (under `.procs/`) is alive:
    its exclusive lock is still held. A file whose lock can be taken, or that
    is not there, belongs to a process that has gone; it is deleted."""
    var fd = _fd_open(path)
    if fd < 0:
        return False
    if not _flock(fd, _LOCK_SH | _LOCK_NB):
        _fd_close(fd)
        return True
    _remove_quietly(path)
    _fd_close(fd)
    return False


def _register(mut st: _State, address: Int):
    """Creates `.procs/<me>` and takes the exclusive lock on it that tells
    other processes this index is there. A failure leaves `me_fd` at -1:
    others then cannot see this process, which costs sharing, not
    correctness."""
    st.me = String(_getpid(), "-", _now_ns(), "-", address)
    var dir = st.directory + "/" + _PROCS
    var path = dir + "/" + st.me
    try:
        makedirs(dir, exist_ok=True)
    except:
        return
    for _ in range(3):
        if not _create_empty(path):
            return
        var fd = _fd_open(path)
        if fd < 0:
            continue
        if not _flock(fd, _LOCK_EX | _LOCK_NB):
            _fd_close(fd)
            continue
        # Another process may have taken it for a dead one's between the
        # create and the lock, and deleted it: then start again.
        if path_exists(path):
            st.me_fd = fd
            return
        _fd_close(fd)


def _peers(st: _State) -> Tuple[Int, Bool]:
    """How many other indexes have the directory open, and whether one that
    had has died (its file is deleted here)."""
    var dir = st.directory + "/" + _PROCS
    var alive = 0
    var dead = False
    try:
        for f in listdir(dir):
            var name = String(f)
            if name == st.me:
                continue
            if _held(dir + "/" + name):
                alive += 1
            else:
                dead = True
    except:
        pass
    return (alive, dead)


def _procs_mtime(st: _State) -> Int:
    """The mtime of `.procs/`, which moves whenever a process registers or a
    dead one's file is deleted; -1 if it cannot be read."""
    try:
        var s = stat(st.directory + "/" + _PROCS)
        return s.st_mtimespec.tv_sec * 1_000_000_000 + s.st_mtimespec.tv_nsec
    except:
        return -1


def _tmp_owner(file: String) -> String:
    """The `<me>` of whoever writes `<block>.blk.tmp.<me>.<serial>`, or `""`
    when the name has no owner part."""
    var at = file.find(".tmp.").or_else(-1)
    if at < 0:
        return String("")
    var rest = String(file[byte = at + 5 :])
    var dot = rest.find(".").or_else(-1)
    if dot <= 0:
        return String("")
    return String(rest[byte=0:dot])


@fieldwise_init
struct _OnDisk(Copyable, Movable):
    var name: String
    var size: Int
    var mtime: Int


def _list_blocks(st: _State) raises -> List[_OnDisk]:
    """Every `*.blk` file in a two-hex-digit subdirectory, with its size and
    mtime. Deletes on the way the temporary files of processes that have
    died (or whose name says no owner), and block files named the way 0.5.x
    before the object hash led the name did, which nothing would ever look up
    again. A file that vanishes while it is looked at (another process
    evicted it) is skipped."""
    var out = List[_OnDisk]()
    if not path_exists(st.directory):
        makedirs(st.directory, exist_ok=True)
        return out^
    var owners = Dict[String, Bool]()
    for sub in listdir(st.directory):
        var name = String(sub)
        if not _is_hex2(name):
            continue
        var subdir = st.directory + "/" + name
        var files: List[String]
        try:
            files = listdir(subdir)
        except:
            continue
        for f in files:
            var file = String(f)
            var path = subdir + "/" + file
            if file.find(".tmp.").or_else(-1) >= 0:
                var owner = _tmp_owner(file)
                if owner == st.me:
                    continue
                if owner != "" and owner not in owners:
                    owners[owner] = _held(
                        st.directory + "/" + _PROCS + "/" + owner
                    )
                if owner == "" or not owners.get(owner, False):
                    _remove_quietly(path)
                continue
            if not file.endswith(".blk"):
                continue
            var rel = name + "/" + file
            if _object_block_key(rel) == "":
                _remove_quietly(path)
                continue
            try:
                var s = stat(path)
                out.append(
                    _OnDisk(
                        rel^,
                        Int(s.st_size),
                        s.st_mtimespec.tv_sec * 1_000_000_000
                        + s.st_mtimespec.tv_nsec,
                    )
                )
            except:
                pass
    return out^


def _merge(mut st: _State, listing: List[_OnDisk], started: Int):
    """Makes the index what the directory holds: blocks other processes
    stored are added at their mtime, blocks deleted under it are dropped
    (unless used or stored since the listing `started`), and a later mtime
    (another process's use) moves a block up."""
    var on_disk = Dict[String, Int]()
    for k in range(len(listing)):
        on_disk[listing[k].name] = k
    var gone = List[String]()
    for e in st.index.items():
        if e.key not in on_disk and e.value.tick < started:
            gone.append(e.key)
    for ref g in gone:
        _ = _index_pop(st, g)
    for ref d in listing:
        if d.name in st.index:
            try:
                ref e = st.index[d.name]
                if d.mtime > e.tick:
                    e.tick = d.mtime
                if d.mtime > e.touched:
                    e.touched = d.mtime
                if d.size != e.size:
                    st.used += d.size - e.size
                    e.size = d.size
            except:
                pass
        else:
            _index_add(st, d.name, d.size, d.mtime)


def _sync_every(st: _State) -> Int:
    """Bytes a process stores between two looks at the directory as a
    whole (`BlockCache._sync`): 1/32 of the budget, at least four blocks."""
    return max(st.max_bytes // 32, 4 * (_HEADER + st.block_size))


def _lock_dir(directory: String) -> Int32:
    """Waits for, and takes, the exclusive lock on `.sync.lock`; the
    descriptor (closing it releases the lock), or -1 if there is none to
    take, in which case the caller goes ahead unlocked."""
    var path = directory + "/" + _SYNC_LOCK
    if not _create_empty(path):
        return -1
    var fd = _fd_open(path)
    if fd >= 0 and not _flock(fd, _LOCK_EX):
        _fd_close(fd)
        return -1
    return fd


def _scan(mut st: _State, address: Int) raises:
    """Registers the index and builds it from the directory, in the order
    the blocks were last used (to the second), then evicts down to the
    budget and the floor, all under the directory's lock."""
    if not path_exists(st.directory):
        makedirs(st.directory, exist_ok=True)
    _register(st, address)
    var fd = _lock_dir(st.directory)
    try:
        var listing = _list_blocks(st)
        _merge(st, listing, 0)
        _evict_locked(st)
        _ = _apply_floor_locked(st)
    except e:
        _fd_close(fd)
        raise e^
    _fd_close(fd)
    st.procs_mtime = _procs_mtime(st)
    var peers = _peers(st)
    st.alone = peers[0] == 0
    st.peers_at = _now_ns()


def _evict_to(mut st: _State, budget: Int):
    """Least recently used first, until the cache is under `budget`. Runs
    with the lock held; deleting a file is the only I/O."""
    while st.used > budget and len(st.index) > 0:
        var victim = String("")
        var oldest = -1
        for e in st.index.items():
            if oldest < 0 or e.value.tick < oldest:
                oldest = e.value.tick
                victim = e.key
        if not _index_pop(st, victim):
            return
        st.evictions += 1
        _remove_quietly(st.directory + "/" + victim)


def _evict_locked(mut st: _State):
    _evict_to(st, st.max_bytes)


def _u64_at(buf: List[UInt8], at: Int) -> Int:
    var v = 0
    for k in range(8):
        v |= Int(buf[at + k]) << (8 * k)
    return v


def _u32_at(buf: List[UInt8], at: Int) -> Int:
    var v = 0
    for k in range(4):
        v |= Int(buf[at + k]) << (8 * k)
    return v


def free_bytes(path: String) raises -> Int:
    """Bytes free to an unprivileged user on the filesystem holding `path`
    (`statvfs`'s `f_bavail * f_frsize`, what `df` and Python's `os.statvfs`
    report).

    The `struct statvfs` layout is the platform's, so only the two fields
    needed are read, at their offsets there. On macOS (any arch) `f_bsize`
    and `f_frsize` are `unsigned long` and the block counts 32-bit
    (`fsblkcnt_t` is `unsigned int`; libc scales `f_frsize` so they fit):
    `f_frsize` at 8, `f_bavail` at 24. On 64-bit Linux (glibc, x86-64 and
    aarch64 alike) every field up to `f_namemax` is 64-bit: `f_frsize` at 8,
    `f_bavail` at 32. Both are little-endian.
    """
    var buf = List[UInt8](length=512, fill=0)
    var c = _cstr(path)
    var rc = external_call["statvfs", Int32](c.unsafe_ptr(), buf.unsafe_ptr())
    _ = c^
    if rc != 0:
        raise Error("objectstore.blockcache: statvfs failed for " + path)
    var frsize: Int
    var avail: Int
    comptime if CompilationTarget.is_macos():
        frsize = _u64_at(buf, 8)
        avail = _u32_at(buf, 24)
    elif CompilationTarget.is_linux():
        frsize = _u64_at(buf, 8)
        avail = _u64_at(buf, 32)
    else:
        raise Error(
            "objectstore.blockcache: free_bytes knows statvfs on macOS and"
            " Linux only"
        )
    return frsize * avail


def _floor_budget(used: Int, free: Int, floor: Int) -> Int:
    """What the cache may hold so that the filesystem has `floor` bytes free
    again: all of `used` when `free` is at or above the floor, else `used`
    less the shortfall, and never below 0."""
    if floor <= 0 or free >= floor:
        return used
    return max(0, used - (floor - free))


def _apply_floor_locked(mut st: _State, incoming: Int = 0) -> Bool:
    """Evicts down to what the free-space floor allows. True when storing
    `incoming` more bytes would leave less free than the floor (or free space
    cannot be read), so nothing should be stored."""
    if st.min_free <= 0:
        return False
    var free: Int
    try:
        free = free_bytes(st.directory)
    except:
        return True
    if free < st.min_free:
        _evict_to(st, _floor_budget(st.used, free, st.min_free))
    return free - incoming < st.min_free


def _read_block(path: String, mut missing: Bool) -> Optional[List[UInt8]]:
    """The payload of a block file, or `None` when it is missing (`missing`
    is then set), short, or its checksum does not match. An open file stays
    readable when another process deletes or replaces it, so the bytes read
    are of one file, whole or (cut short by a crash) caught by the
    checksum."""
    missing = False
    var raw: List[UInt8]
    try:
        with open(path, "r") as f:
            raw = f.read_bytes()
    except:
        missing = not path_exists(path)
        return None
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


# ---------------------------------------------------------------------------
# The cache
# ---------------------------------------------------------------------------


comptime OBJECT_CHANGED = "objectstore.blockcache: the object changed"
"""What a `BlockSource` raises when the object is no longer the version it
was asked to read: nothing it fetched is stored, and the caller may learn the
new version and read again."""


trait BlockSource(Copyable, Movable):
    """What the cache fetches missing blocks from: several ranges of one
    object, in the order asked, each possibly short at the end of the object.
    `AnyInputFile` is one."""

    def read_ranges(self, ranges: List[ByteRange]) raises -> List[List[UInt8]]:
        ...

    def read_versioned(
        self, ranges: List[ByteRange], version: String, mut seen: String
    ) raises -> List[List[UInt8]]:
        """`read_ranges` of the object at `version`. Sets `seen` to the
        version the bytes are known to be of: `version` when they are, the
        object's version when `version` is `""` (unknown) and the answers
        say, and `""` when that cannot be told, in which case the cache
        stores none of them. Raises `OBJECT_CHANGED` when the object is
        known not to be at `version` any more.

        The default trusts the caller: the bytes are of `version`."""
        seen = version
        return self.read_ranges(ranges)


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
        var lock = Pointer[Int64, MutUnsafeUntrackedOrigin](to=reg[].lock)
        _spin_lock(lock)
        var addr = 0
        for k in range(len(reg[].directories)):
            if reg[].directories[k] == dir:
                addr = Int(Pointer(to=reg[].states[k][]))
                break
        if addr == 0:
            var owned = OwnedPointer(_State(dir.copy(), config.block_size))
            addr = Int(Pointer(to=owned[]))
            owned[].max_bytes = config.max_bytes
            owned[].min_free = config.min_free_bytes
            try:
                _scan(owned[], addr)
            except e:
                _spin_unlock(lock)
                raise e^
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
        cache._configure(config)
        return cache^

    @staticmethod
    def open_detached(config: BlockCacheConfig) raises -> BlockCache:
        """The cache in `config.directory` with an index of its own, rebuilt
        from the directory as a new process would see it, and shared with no
        other `open`. For tests of restart recovery and of several processes
        sharing the directory: it registers under `.procs/` as a process of
        its own would."""
        if config.block_size <= 0:
            raise Error("objectstore.blockcache: block size must be positive")
        var owned = OwnedPointer(
            _State(config.directory.copy(), config.block_size)
        )
        var addr = Int(Pointer(to=owned[]))
        owned[].max_bytes = config.max_bytes
        owned[].min_free = config.min_free_bytes
        _scan(owned[], addr)
        var reg = _REGISTRY.get_or_create_ptr()
        var lock = Pointer[Int64, MutUnsafeUntrackedOrigin](to=reg[].lock)
        _spin_lock(lock)
        # Registered under a name no directory has, so it is kept alive but
        # never found by `open`.
        reg[].directories.append(String(""))
        reg[].states.append(owned^)
        _spin_unlock(lock)
        var cache = BlockCache(unsafe_state_address=addr)
        cache._configure(config)
        return cache^

    def _state(self) -> Pointer[_State, MutUnsafeUntrackedOrigin]:
        return _state_at(self._addr)

    def _configure(self, config: BlockCacheConfig):
        """Takes the budget, the floor and the version age from `config`, and
        evicts down to what the first two allow."""
        self._lock()
        ref st = self._state()[]
        st.max_bytes = config.max_bytes
        st.min_free = config.min_free_bytes
        st.max_age_ns = config.version_max_age_ms * 1_000_000
        _evict_locked(st)
        _ = _apply_floor_locked(st)
        self._unlock()

    def _lock(self):
        _spin_lock(
            Pointer[Int64, MutUnsafeUntrackedOrigin](to=self._state()[].lock)
        )

    def _unlock(self):
        _spin_unlock(
            Pointer[Int64, MutUnsafeUntrackedOrigin](to=self._state()[].lock)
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
        st.object_blocks = Dict[String, Int]()
        st.used = 0
        self._unlock()

    # ── blocks ─────────────────────────────────────────────────────────────
    def block_name(self, object: String, version: String, block: Int) -> String:
        """The block's file name relative to the directory:
        `<2 hex>/<30 hex>-<32 hex>-<block>.blk`, the object's hash, then the
        hash of object, version and block size. The block size is part of the
        key, so a directory reopened with another block size never mistakes
        old blocks for new ones; the object's hash leading the name is what
        lets `has_blocks` answer without knowing the version."""
        var o = to_hex(Span(sha256(object.as_bytes())))
        var v = to_hex(
            Span(
                sha256(
                    String(
                        object, "\n", version, "\n", self._state()[].block_size
                    ).as_bytes()
                )
            )
        )
        var ob = o.as_bytes()
        var vb = v.as_bytes()
        return String(
            StringSpan(unsafe_from_utf8=Span(ob)[0:2]),
            "/",
            StringSpan(unsafe_from_utf8=Span(ob)[2:32]),
            "-",
            StringSpan(unsafe_from_utf8=Span(vb)[0:32]),
            "-",
            block,
            ".blk",
        )

    def has_blocks(
        self, object: String, ranges: List[ByteRange], length: Int = -1
    ) -> Bool:
        """Whether any block the ranges touch is on disk, for any version of
        the object. Also true when that cannot be told cheaply: a suffix
        range of unknown length, or more than 4096 blocks."""
        var B = self._state()[].block_size
        var blocks = List[Int]()
        for ref r in ranges:
            if r.length <= 0:
                continue
            var start = r.offset
            if start < 0:
                if length < 0:
                    return True
                start = max(0, length + start)
            var end = start + r.length
            if length >= 0:
                end = min(end, length)
            if end <= start:
                continue
            if (
                len(blocks) + (end - 1) // B - start // B
                >= _GET_FIRST_MAX_BLOCKS
            ):
                return True
            for b in range(start // B, (end - 1) // B + 1):
                blocks.append(b)
        if len(blocks) == 0:
            return False
        var head = _object_block_key(self.block_name(object, "", 0))
        var prefix = String(head.split("#")[0])
        self._lock()
        ref st = self._state()[]
        var found = False
        for b in blocks:
            if String(prefix, "#", b) in st.object_blocks:
                found = True
                break
        var dir = st.directory
        self._unlock()
        if found or not self._shared():
            return found
        # Not in the index: another process may have stored some, so list
        # the object's subdirectory (before a fetch anyway).
        var pb = prefix.as_bytes()
        var sub = String(StringSpan(unsafe_from_utf8=Span(pb)[0:2]))
        var want = Dict[String, Bool]()
        for b in blocks:
            want[String(prefix, "#", b)] = True
        try:
            for f in listdir(dir + "/" + sub):
                if _object_block_key(sub + "/" + String(f)) in want:
                    return True
        except:
            pass
        return False

    # ── versions ───────────────────────────────────────────────────────────
    def note_version(self, object: String, version: String, length: Int):
        """Records that `object` is at `version` (and `length`, or -1) as of
        now. `fresh_version` hands it back within `version-max-age-ms`."""
        if version == "":
            return
        var now = Int(monotonic())
        self._lock()
        self._state()[].versions[object] = _Seen(version, length, now)
        self._unlock()
        if length >= 0:
            self._remember_length(object, version, length)

    def fresh_version(self, object: String) -> Optional[Tuple[String, Int]]:
        """`(version, length)` if this process learned the object's version
        within the last `version-max-age-ms` (never when that is 0, the
        default), else `None`."""
        var now = Int(monotonic())
        self._lock()
        ref st = self._state()[]
        var out = Optional[Tuple[String, Int]](None)
        if st.max_age_ns > 0 and object in st.versions:
            try:
                ref seen = st.versions[object]
                if now - seen.at_ns <= st.max_age_ns:
                    out = (seen.version.copy(), seen.length)
            except:
                pass
        self._unlock()
        return out^

    def forget_version(self, object: String):
        self._lock()
        try:
            _ = self._state()[].versions.pop(object)
        except:
            pass
        self._unlock()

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
        var touch = False
        if known:
            var now = _next_tick(st)
            try:
                ref e = st.index[name]
                e.tick = now
                if now - e.touched >= _TOUCH_EVERY_NS:
                    e.touched = now
                    touch = True
            except:
                pass
        var path = st.directory + "/" + name
        self._unlock()
        # Not in the index: another process may have stored it, so look on
        # disk (one failed `open` when it has not, before a fetch anyway).
        if not known and not self._shared():
            return None
        var missing = False
        var got = _read_block(path, missing)
        self._lock()
        if got:
            st.hits += 1
            if not known:
                _index_add(st, name, _HEADER + len(got.value()))
        else:
            # Missing (another process evicted it) is a miss; a file that is
            # there but fails its checks is corrupt and goes.
            if not missing:
                st.corrupt += 1
                _remove_quietly(path)
            _ = _index_pop(st, name)
        self._unlock()
        if touch and got:
            _touch(path)
        return got^

    def _put(self, name: String, payload: Span[UInt8, _]):
        """Stores a block. Failing to store is not an error for the read that
        fetched it, so this does not raise: the block is simply not cached.
        Below the free-space floor, it is not stored either."""
        var st = self._state()
        var path = st[].directory + "/" + name
        var size = _HEADER + len(payload)
        self._lock()
        st[].serial += 1
        var serial = st[].serial
        var full = _apply_floor_locked(st[], size)
        self._unlock()
        if full:
            return
        var tmp = String(path, ".tmp.", st[].me, ".", serial)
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
        self._lock()
        _index_add(st[], name, size)
        st[].unsynced += size
        _evict_locked(st[])
        var sync = st[].unsynced >= _sync_every(st[]) and not st[].syncing
        if sync:
            st[].syncing = True
            st[].unsynced = 0
        self._unlock()
        if sync:
            self._sync()

    def _sync(self):
        """Every `_sync_every` bytes stored: when other processes have the
        directory open (or one that had has died), lists it under the
        directory lock, makes the index what is on disk, and evicts the
        directory as a whole down to the budget and the floor. Alone, the
        index already is the directory, and this costs one `stat` of
        `.procs/` (see `_peers`)."""
        var st = self._state()
        self._lock()
        var was_alone = st[].alone
        self._unlock()
        var peers = self._peers()
        var full = peers[0] > 0 or peers[1] or not was_alone
        if full:
            var fd = _lock_dir(st[].directory)
            var started = _now_ns()
            try:
                var listing = _list_blocks(st[])
                self._lock()
                _merge(st[], listing, started)
                _evict_locked(st[])
                _ = _apply_floor_locked(st[])
                self._unlock()
            except:
                pass
            _fd_close(fd)
        self._lock()
        st[].alone = peers[0] == 0
        st[].syncing = False
        self._unlock()

    def _peers(self) -> Tuple[Int, Bool]:
        """`_peers`: how many other processes have the directory open, and
        whether one that had has died. Without listing `.procs/` when the
        index was alone at the last look and the directory's mtime has not
        moved since: one `stat`. That mtime has to be older than the look by
        `_MTIME_SETTLED_NS`, so that a filesystem's coarse timestamps cannot
        hide a registration made just after it."""
        var st = self._state()
        self._lock()
        var recorded = st[].procs_mtime
        var settled = (
            st[].alone
            and recorded >= 0
            and st[].peers_at - recorded >= _MTIME_SETTLED_NS
        )
        self._unlock()
        var m = _procs_mtime(st[])
        if settled and m == recorded:
            self._lock()
            st[].peers_at = _now_ns()
            self._unlock()
            return (0, False)
        var peers = _peers(st[])
        self._lock()
        st[].procs_mtime = m
        st[].peers_at = _now_ns()
        self._unlock()
        return peers

    def _shared(self) -> Bool:
        """Whether another process may have stored blocks this index does
        not know about: some other process has the directory open, or had
        since the index last matched it. Checked at most once a second while
        the index is alone, so a lone process does not look on disk for
        blocks it knows are not there."""
        var st = self._state()
        self._lock()
        var alone = st[].alone
        var fresh = _now_ns() - st[].peers_at < _PEERS_EVERY_NS
        self._unlock()
        if not alone:
            return True
        if fresh:
            return False
        var peers = self._peers()
        self._lock()
        if peers[0] > 0 or peers[1]:
            st[].alone = False
        alone = st[].alone
        self._unlock()
        return not alone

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
        fetched in one `source.read_versioned` call, one range per run of
        adjacent missing blocks. A range past the end of the object comes back
        short, as from the backend.

        An empty `version` means it is not known yet: nothing is looked up
        on disk, every block is fetched, and they are stored under the
        version the source reports for them (not at all if it cannot say).
        That is for a read none of whose blocks is cached (`has_blocks`),
        which then needs no `HEAD`.

        Fetched blocks are stored only when the source confirms they are of
        the version they are stored under. When it raises `OBJECT_CHANGED`
        instead, nothing fetched is stored and the error propagates.
        """
        var B = self._state()[].block_size
        if length >= 0 and version != "":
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
                if version == "":
                    missing.append(b)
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
                var seen = String("")
                var bufs = source.read_versioned(runs, version, seen)
                # The version the fetched blocks are stored under, or "" to
                # store none: the source must vouch for it.
                var store_as = seen if (
                    version == "" or seen == version
                ) else String("")
                self._lock()
                ref st = self._state()[]
                for k in range(len(runs)):
                    st.misses += (runs[k].length + B - 1) // B
                self._unlock()
                if store_as != "":
                    self.note_version(object, store_as, length)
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
                        if store_as == "":
                            pass
                        elif whole or last:
                            if last and length < 0:
                                self._remember_length(
                                    object, store_as, b * B + len(payload)
                                )
                            self._put(
                                self.block_name(object, store_as, b),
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
