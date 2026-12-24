"""Several processes sharing one block cache directory, with random SIGKILLs.

    python tests/block_cache_procs.py <objectstore-test binary> <scratch dir> \
        [--pid-namespaces]

Each process is the test binary in worker mode (`OBJECTSTORE_CACHE_WORKER`,
see `_cache_worker` in tests/objectstore_test.mojo): random reads of eight
in-memory objects through the cache, every byte checked. The cache does not
depend on where blocks come from, so no server is involved.

With `--pid-namespaces` each worker runs in a PID namespace of its own, as in
a container: every one of them is PID 1 and none can see another. That needs
Linux and either unprivileged user namespaces or `sudo` without a password;
where there is neither, the run is skipped, except in CI ($CI), where that is
a failure.

Checks:
  * no process, killed or not, ever read a wrong byte;
  * the directory stays within the bound the cache states (README, "Several
    processes"), sampled while the processes run and measured at the end;
  * after everything has exited or been killed, a fresh process deletes the
    temporary files the killed ones left, brings the directory under the
    budget, and gets hits from the blocks the others stored.

Exits non-zero on any failure. Every process it starts is stopped by PID.
"""

import os
import random
import shutil
import signal
import subprocess
import sys
import time

PROCS = 6
READS = 3000
MAX_BYTES = 256 * 1024
BLOCK_FILE = 4096 + 40  # block size plus the 40-byte header
# Mirrors `_sync_every` in src/objectstore/blockcache.mojo: a process
# re-lists the directory after writing this many bytes since it last did.
SYNC_EVERY = max(MAX_BYTES // 32, 4 * BLOCK_FILE)
SECONDS = 12.0


def namespace_command():
    """The command prefix that runs a program as PID 1 of a new PID namespace
    under this user's own ids, or None where that is not allowed."""
    if not sys.platform.startswith("linux"):
        return None
    ids = [f"--reuid={os.getuid()}", f"--regid={os.getgid()}"]
    for prefix in (
        ["unshare", "--user", "--map-current-user", "--pid", "--fork",
         "--mount-proc", "--kill-child"],
        ["sudo", "-n", "unshare", "--pid", "--fork", "--mount-proc",
         "--kill-child", "setpriv", *ids, "--clear-groups"],
    ):
        try:
            out = subprocess.run(
                [*prefix, "sh", "-c", "echo $$"],
                capture_output=True, text=True, timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if out.returncode == 0 and out.stdout.strip() == "1":
            return prefix
    return None


def worker_in_namespace(p, binary):
    """This namespace's PID of the worker that `p` (sudo, unshare, ...)
    started, once it runs `binary`; None if `p` ended first."""
    binary = os.path.realpath(binary)
    while p.poll() is None:
        todo = [p.pid]
        while todo:
            pid = todo.pop()
            try:
                with open(f"/proc/{pid}/task/{pid}/children") as f:
                    todo += [int(c) for c in f.read().split()]
                if os.readlink(f"/proc/{pid}/exe") != binary:
                    continue
                with open(f"/proc/{pid}/status") as f:
                    for line in f:
                        if line.startswith("NSpid:"):
                            assert line.split()[-1] == "1", line
                            return pid
            except OSError:
                pass  # gone, or not ours to look at (sudo)
        time.sleep(0.005)
    return None


def kill(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass  # in a namespace: ended, and already reaped by its parent


def usage(d):
    blk = tmp = 0
    nblk = ntmp = 0
    for root, _, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            try:
                n = os.path.getsize(p)
            except FileNotFoundError:
                continue  # evicted while we looked
            if ".tmp." in f:
                tmp += n
                ntmp += 1
            elif f.endswith(".blk"):
                blk += n
                nblk += 1
    return blk, nblk, tmp, ntmp


def main():
    binary, scratch = sys.argv[1], sys.argv[2]
    prefix = []
    if "--pid-namespaces" in sys.argv[3:]:
        prefix = namespace_command()
        if prefix is None:
            print("SKIP: cannot make PID namespaces here")
            sys.exit(1 if os.environ.get("CI") and
                     sys.platform.startswith("linux") else 0)
        print("each worker is PID 1 of its own namespace:", " ".join(prefix))
    d = os.path.join(scratch, "block-cache-procs")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(scratch, exist_ok=True)
    rng = random.Random(int(os.environ.get("BLOCK_CACHE_PROCS_SEED", "42")))
    logs = os.path.join(scratch, "block-cache-procs-logs")
    shutil.rmtree(logs, ignore_errors=True)
    os.makedirs(logs)

    live = {}  # the worker's pid -> (Popen, log path, seed)
    done = []  # (seed, returncode, killed, log path)
    seeds = iter(range(1, 10_000))

    def start(reads=READS):
        seed = next(seeds)
        log = os.path.join(logs, f"worker-{seed}.log")
        env = dict(
            OBJECTSTORE_CACHE_WORKER=d,
            OBJECTSTORE_CACHE_WORKER_SEED=str(seed),
            OBJECTSTORE_CACHE_WORKER_READS=str(reads),
            OBJECTSTORE_CACHE_WORKER_MAX_BYTES=str(MAX_BYTES),
        )
        cmd = [binary]
        if prefix:
            # On the command line, because sudo clears the environment.
            cmd = [*prefix, "env", *(f"{k}={v}" for k, v in env.items()),
                   binary]
        with open(log, "w") as out:
            p = subprocess.Popen(
                cmd, env={**os.environ, **env}, stdout=out, stderr=out
            )
        pid = p.pid
        if prefix:
            # The process to kill is the worker, not the wrapper around it.
            pid = worker_in_namespace(p, binary) or p.pid
        live[pid] = (p, log, seed)
        return pid, p

    failures = []
    kills = 0
    peak = (0, 0)
    registered = 0
    try:
        for _ in range(PROCS):
            start()
        t0 = time.monotonic()
        while live and time.monotonic() - t0 < 600:
            time.sleep(rng.uniform(0.05, 0.25))
            for pid, (p, log, seed) in list(live.items()):
                if p.poll() is not None:
                    done.append((seed, p.returncode, False, log))
                    del live[pid]
            blk, nblk, tmp, ntmp = usage(d)
            if blk + tmp > peak[0]:
                peak = (blk + tmp, nblk)
            if prefix and os.path.isdir(os.path.join(d, ".procs")):
                # `<pid>-<ns>-<k>`: the pid is what the worker calls itself.
                names = os.listdir(os.path.join(d, ".procs"))
                registered = max(registered, len(names))
                wrong = [n for n in names if not n.startswith("1-")]
                if wrong and not failures:
                    failures.append(f"workers not PID 1: {wrong}")
            if time.monotonic() - t0 < SECONDS and live and rng.random() < 0.5:
                pid = rng.choice(list(live))
                p, log, seed = live.pop(pid)
                kill(pid)
                p.wait()
                kills += 1
                done.append((seed, p.returncode, True, log))
                start()
    finally:
        for pid, (p, _, _) in list(live.items()):
            kill(pid)
            p.wait()

    hits = misses = 0
    for seed, rc, killed, log in done:
        text = open(log).read()
        if "WRONG" in text:
            failures.append(f"worker {seed} read wrong bytes:\n{text}")
        if not killed:
            if rc != 0:
                failures.append(f"worker {seed} exited {rc}:\n{text}")
            for part in text.split():
                if part.startswith("hits="):
                    hits += int(part[5:])
                if part.startswith("misses="):
                    misses += int(part[7:])

    blk, nblk, tmp, ntmp = usage(d)
    # Every process that wrote since the last sync (the live ones and the
    # ones killed since) holds at most SYNC_EVERY plus the block it is
    # writing outside the budget.
    bound = MAX_BYTES + 2 * PROCS * (SYNC_EVERY + BLOCK_FILE)
    print(
        f"{len(done)} workers, {kills} killed; finished ones: {hits} hits, "
        f"{misses} misses"
    )
    print(
        f"peak {peak[0]} bytes in {peak[1]} blocks (budget {MAX_BYTES}, "
        f"bound {bound}); at the end {blk} in {nblk} blocks, "
        f"{ntmp} temporary files"
    )
    if prefix and registered < 2:
        failures.append(f"at most {registered} workers were registered at once")
    if peak[0] > bound:
        failures.append(f"peak {peak[0]} over the bound {bound}")

    # A fresh process: cleans up after the killed ones, and gets hits.
    pid, p = start(reads=0)
    p.wait()
    _, log, seed = live.pop(pid)
    text = open(log).read()
    print("fresh process:", text.strip())
    if p.returncode != 0 or "WRONG" in text:
        failures.append(f"fresh process failed ({p.returncode}):\n{text}")
    fresh_hits = 0
    for part in text.split():
        if part.startswith("hits="):
            fresh_hits = int(part[5:])
    if fresh_hits == 0:
        failures.append("the fresh process got no hits")
    blk, nblk, tmp, ntmp = usage(d)
    print(f"after it: {blk} bytes in {nblk} blocks, {ntmp} temporary files")
    if ntmp:
        failures.append(f"{ntmp} temporary files left after a fresh open")
    if blk > MAX_BYTES + BLOCK_FILE:
        failures.append(f"{blk} bytes after a fresh open, budget {MAX_BYTES}")

    if failures:
        for f in failures:
            print("FAIL:", f)
        sys.exit(1)
    shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(logs, ignore_errors=True)
    print("OK")


if __name__ == "__main__":
    main()
