#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run cached Orb and Gloas integration tests using loopback and public fixtures only."""
import argparse
from collections import deque
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

TESTS = Path(__file__).resolve().parents[1] / "tests"
CPUS = os.cpu_count() or 1
NATIVE = {"archive_req": "archive-req-test", "range_sync": "range-sync-test"}


def suites(args):
    beacon = args.build / "beacon"
    validator = args.build / "orb-validator"
    for exe in (beacon, validator, args.build / "beacon-rest", args.build / "inclusion",
                args.build / "ptc-prepare", args.build / "izar-pool-test", args.execution,
                args.build / "ptc-pool-test", args.build / "range-sync",
                *(args.build / exe for exe in NATIVE.values())):
        if not exe.is_file() or not os.access(exe, os.X_OK):
            raise ValueError(f"missing executable {exe}")
    for folder in (args.cache, args.devnet, args.snapshot, args.ptc, args.next):
        if not folder.is_dir():
            raise ValueError(f"missing fixture directory {folder}")

    jobs = str(args.threads)
    cache = ["--cache", args.cache, "--jobs", jobs]
    engine = [beacon, args.execution, *cache]
    snapshot = [validator, args.snapshot / "config.yaml", args.snapshot]
    # Start the slowest replays first. Each execution test launches an
    # isolated eth-cpp with a disposable database and a loopback port.
    tasks = [
        ("range_engine", [beacon, args.build / "range-sync", args.execution, *cache]),
        ("orbit_follow", engine),
        ("orbit_engine", [*engine, "--offline"]),
        ("network", [beacon, args.devnet]),
        ("archive_store", [beacon, args.devnet, "--cache", args.cache]),
        ("orbit_pending", engine),
        ("range_sync", [args.devnet, args.cache]),
        ("archive_req", [args.devnet, args.cache]),
        ("izar_pool", [args.build / "izar-pool-test", "--cache", args.cache]),
        ("orb_next", [validator, args.next]),
        ("orb_probe", snapshot),
        ("orb_attester", snapshot),
        ("orb_ptc", [validator, args.ptc]),
        ("bogota_engine", [beacon, *cache]),
        ("rest", [args.build, args.devnet, args.snapshot, "--orb-next", args.next,
                  "--orb-ptc", args.ptc, "--replay-fork"]),
        ("inclusion", [args.build / "inclusion", "--cache", args.cache]),
        ("ptc_prepare", [args.build / "ptc-prepare", "--cache", args.cache]),
        ("ptc_pool", [args.build / "ptc-pool-test", "--cache", args.cache]),
    ]
    if args.only:
        missing = set(args.only).difference(name for name, _ in tasks)
        if missing:
            raise ValueError("unknown suites " + ", ".join(sorted(missing)))
        tasks = [(name, argv) for name, argv in tasks if name in args.only]
    return deque(tasks)


def stop(process):
    # The suite owns its process group, including any temporary Engine.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def run(args):
    queue = suites(args)
    total = len(queue)
    args.logs.mkdir(parents=True, exist_ok=True)
    logs = Path(tempfile.mkdtemp(prefix="run-", dir=args.logs))
    print(f"{total} offline suites, {args.jobs} concurrent, {args.threads} jobs per replay")
    print(f"Logs  {logs}", flush=True)
    start = time.monotonic()
    failures = 0
    active = {}
    with tempfile.TemporaryDirectory(prefix="orb-tests-") as tmp:
        try:
            while queue or active:
                while queue and len(active) < args.jobs:
                    name, argv = queue.popleft()
                    work = Path(tmp) / name
                    work.mkdir()
                    env = dict(os.environ, TMPDIR=str(work), ORB_TEST_JOBS=str(args.threads),
                               NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
                    # Keep asserts enabled even when the caller exports PYTHONOPTIMIZE.
                    if name in NATIVE:
                        cmd = [args.build / NATIVE[name], *argv]
                    else:
                        cmd = [sys.executable, "-E", "-B", "-u", TESTS / (name + ".py"), *argv]
                    with (logs / (name + ".log")).open("wb") as log:
                        proc = subprocess.Popen(cmd, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                                stdout=log, stderr=subprocess.STDOUT,
                                                start_new_session=True)
                    active[name] = (proc, time.monotonic())

                for name, (proc, began) in list(active.items()):
                    elapsed = time.monotonic() - began
                    code = proc.poll()
                    if code is None and elapsed < args.timeout:
                        continue
                    if code is None:
                        stop(proc)
                        result = "TIMEOUT"
                    else:
                        result = "PASS" if code == 0 else f"FAIL {code}"
                    if code != 0:
                        failures += 1
                        log_path = logs / (name + ".log")
                        with log_path.open("a", encoding="utf-8") as log:
                            print(f"\n{name}  {result} after {elapsed:.2f}s", file=log)
                        result += f"  {log_path}"
                    print(f"{name:16} {elapsed:7.2f}s  {result}", flush=True)
                    del active[name]
                if active and (not queue or len(active) == args.jobs):
                    time.sleep(0.025)
        finally:
            for proc, _ in active.values():
                if proc.poll() is None:
                    stop(proc)
    print(f"{total - failures}/{total} passed in {time.monotonic() - start:.2f}s")
    return int(failures > 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--build", type=Path, default=Path("build"), help="C++ executable directory")
    parser.add_argument("--cache", type=Path, required=True, help="cached Orb 1–192 inputs and EL genesis")
    parser.add_argument("--execution", type=Path, required=True, help="Orbit-capable eth-cpp binary")
    parser.add_argument("--snapshot", type=Path, required=True, help="public orb_snapshot.py directory")
    parser.add_argument("--ptc", type=Path, required=True, help="saved PTC responses and state")
    parser.add_argument("--next", type=Path, required=True, help="saved next-epoch responses and state")
    parser.add_argument("--devnet", type=Path, required=True, help="Fulu to Gloas 39-slot capture")
    parser.add_argument("--only", nargs="+", metavar="SUITE", help="run only named suites")
    parser.add_argument("-j", "--jobs", type=int, default=min(4, max(1, CPUS // 3)),
                        help="maximum simultaneous suites (1–18)")
    parser.add_argument("--threads", type=int, help="nested replay and fixture jobs (1–32)")
    parser.add_argument("--timeout", type=int, default=900, help="seconds per suite (default 900)")
    parser.add_argument("--logs", type=Path, help="log parent directory (default BUILD/orb-tests)")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 18 or args.timeout < 1:
        parser.error("use 1–18 jobs and a positive timeout")
    if args.threads is None:
        args.threads = min(6, max(1, CPUS // args.jobs))
    if not 1 <= args.threads <= 32:
        parser.error("use 1–32 threads")
    args.logs = args.logs or args.build / "orb-tests"
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.resolve())
    try:
        return run(args)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
