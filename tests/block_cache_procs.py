"""Several processes sharing one block cache directory, with random SIGKILLs.

    python tests/block_cache_procs.py <objectstore-test binary> <scratch dir>

Each process is the test binary in worker mode (`OBJECTSTORE_CACHE_WORKER`,
see `_cache_worker` in tests/objectstore_test.mojo): random reads of eight
in-memory objects through the cache, every byte checked. The cache does not
depend on where blocks come from, so no server is involved.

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
    d = os.path.join(scratch, "block-cache-procs")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(scratch, exist_ok=True)
    rng = random.Random(int(os.environ.get("BLOCK_CACHE_PROCS_SEED", "42")))
    logs = os.path.join(scratch, "block-cache-procs-logs")
    shutil.rmtree(logs, ignore_errors=True)
    os.makedirs(logs)

    live = {}  # pid -> (Popen, log path)
    done = []  # (seed, returncode, killed, log path)
    seeds = iter(range(1, 10_000))

    def start(reads=READS):
        seed = next(seeds)
        log = os.path.join(logs, f"worker-{seed}.log")
        env = dict(os.environ)
        env.update(
            OBJECTSTORE_CACHE_WORKER=d,
            OBJECTSTORE_CACHE_WORKER_SEED=str(seed),
            OBJECTSTORE_CACHE_WORKER_READS=str(reads),
            OBJECTSTORE_CACHE_WORKER_MAX_BYTES=str(MAX_BYTES),
        )
        with open(log, "w") as out:
            p = subprocess.Popen([binary], env=env, stdout=out, stderr=out)
        live[p.pid] = (p, log, seed)
        return p

    failures = []
    kills = 0
    peak = (0, 0)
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
            if time.monotonic() - t0 < SECONDS and live and rng.random() < 0.5:
                pid = rng.choice(list(live))
                p, log, seed = live.pop(pid)
                os.kill(pid, signal.SIGKILL)
                p.wait()
                kills += 1
                done.append((seed, p.returncode, True, log))
                start()
    finally:
        for pid, (p, _, _) in list(live.items()):
            os.kill(pid, signal.SIGKILL)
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
    if peak[0] > bound:
        failures.append(f"peak {peak[0]} over the bound {bound}")

    # A fresh process: cleans up after the killed ones, and gets hits.
    p = start(reads=0)
    p.wait()
    _, log, seed = live.pop(p.pid)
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
