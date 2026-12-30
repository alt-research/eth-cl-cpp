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

# Always execute the cache rules from source. Even -B reads old timestamp-based
# bytecode after an edit that preserves file length and modification time.
with tempfile.TemporaryDirectory(prefix="orb-cache-import-") as prefix:
    previous_prefix = sys.pycache_prefix
    try:
        sys.pycache_prefix = prefix
        from orb_cache import (COLUMN_FILES, COLUMN_VECTORS, FULU_COLUMNS, column_inputs, missed_inputs,
                               selected as run_selected)
    finally:
        sys.pycache_prefix = previous_prefix

TESTS = Path(__file__).resolve().parents[1] / "tests"
CPUS = os.cpu_count() or 1
BLOB_SUITES = ("build_blob", "get_blobs", "availability_engine")
DRIVERS = {"head_engine": "range_engine", "resume_engine": "range_engine",
           "column_subset": "build_columns", "watch_retry": "orbit_follow"}
NATIVE = {"backfill": "backfill-test", "archive_req": "archive-req-test", "range_sync": "range-sync-test",
          "light_req": "light-req-test", "attestation_data": "attestation-data-test",
          "prune": "prune-test"}


def suites(args):
    beacon = args.build / "beacon"
    validator = args.build / "orb-validator"
    jobs = str(args.threads)
    cache = ["--cache", args.cache, "--jobs", jobs]
    engine = [beacon, args.execution, *cache]
    snapshot = [validator, args.snapshot and args.snapshot / "config.yaml", args.snapshot]
    # Start the slowest replays first. Each execution test launches an
    # isolated eth-cpp with a disposable database and a loopback port.
    bridge = ["--libp2p", args.libp2p] if args.libp2p else []
    peer = ["--native-libp2p", args.native_libp2p] if args.native_libp2p else bridge
    transport = peer or ["--separate"]
    tasks = [
        ("range_engine", [beacon, args.build / "range-sync", args.execution, *cache, *transport]),
        ("head_engine", [beacon, args.build / "range-sync", args.execution, *cache, *transport,
                         "--by-head"]),
        ("resume_engine", [beacon, args.build / "range-sync", args.execution, *cache, *transport,
                           "--resume-130"]),
        ("orbit_follow", engine),
        ("watch_retry", [*engine, "--watch-retry"]),
        ("orb_missed_anchor", [args.build, "--cache", args.cache]),
        ("izar_proposal", [args.build / "izar-proposal-test", "--cache", args.cache]),
        ("orbit_engine", [*engine, "--offline"]),
        ("network", [beacon, args.devnet]),
        ("archive_store", [beacon, args.devnet, "--cache", args.cache]),
        ("orbit_pending", engine),
        ("range_sync", [args.devnet, args.cache]),
        ("archive_req", [args.devnet, args.cache]),
        ("backfill", [args.devnet, args.cache]),
        ("backfill_cli", [args.build, args.devnet, args.cache]),
        ("backfill_peer", [args.build, args.devnet, args.cache, *peer]),
        ("attestation_data", [args.cache]),
        ("attestation_engine", [args.build / "attestation-data-test", args.execution, *cache]),
        ("prune", [args.cache]),
        ("branch_replay", [args.build / "beacon-forks", "--execution", args.execution, *cache]),
        ("branch_gossip", [args.build / "beacon-forks", "--execution", args.execution, "--jobs", jobs, *cache]),
        ("branch_devnet", [args.build / "beacon-forks", beacon, args.devnet]),
        ("rest_rewards", [args.build, args.devnet, "--orb", args.cache]),
        ("rest_events", [args.build, "--devnet", args.devnet]),
        ("rest_engine", [args.build, "--devnet", args.devnet, "--cache", args.cache]),
        ("rest_block_rewards", [args.build, args.devnet, "--orb", args.cache]),
        ("izar_pool", [args.build / "izar-pool-test", "--cache", args.cache]),
        ("izar_envelope", [args.build / "izar-envelope-test", args.build / "izar-envelope",
                           "--cache", args.cache]),
        ("proposal_cli", [args.build / "izar-proposal", beacon, "--cache", args.cache]),
        ("self_build", [args.build / "self-build-test", "--cache", args.cache, "--devnet", args.devnet]),
        ("orb_next", [validator, args.next]),
        ("orb_schedule", [validator, args.snapshot, args.next, args.ptc]),
        ("orb_probe", snapshot),
        ("orb_probe_empty", [validator, beacon, *cache]),
        ("orb_attester", snapshot),
        ("orb_ptc", [validator, args.ptc]),
        ("bogota_engine", [beacon, *cache]),
        ("rest", [args.build, args.devnet, args.snapshot, "--orb-next", args.next,
                  "--orb-ptc", args.ptc, "--replay-fork", "--archive-orb", args.cache,
                  "--light", args.build / "light", "--light-checkpoint"]),
        ("inclusion", [args.build / "inclusion", "--beacon", beacon, "--rest", args.build / "beacon-rest",
                       "--cache", args.cache]),
        ("ptc_prepare", [args.build / "ptc-prepare", "--cache", args.cache]),
        ("ptc_pool", [args.build / "ptc-pool-test", "--cache", args.cache]),
    ]
    if args.vectors:
        for name, argv in tasks:
            if name in ("izar_proposal", "ptc_pool"):
                argv.extend(["--vectors", args.vectors])
    selected = set(args.only or ())
    minimal = args.vectors and args.vectors / "minimal"
    if args.vectors or "branch_column_gossip" in selected:
        public = []
        if args.missed and (args.missed / "state-8416.ssz").is_file():
            public = ["--orb-fixture", args.missed, "--orb-config", args.cache and args.cache / "cl/config.yaml"]
        tasks.insert(0, ("branch_column_gossip", [
            args.build / "beacon-forks", "--vectors", args.vectors, "--setup", args.setup,
            "--jobs", str(min(4, args.threads)), *public]))
    for index, name in enumerate(FULU_COLUMNS, 1):
        if args.vectors or name in selected:
            cmd = [args.build, "--vectors", args.vectors, "--setup", args.setup]
            if name == "follow_fulu_columns":
                cmd.extend(["--jobs", str(min(4, args.threads))])
            if name == "range_fulu_columns" and args.native_libp2p:
                cmd.extend(peer)
            if name == "branch_fork_columns":
                cmd.extend(["--devnet", args.devnet])
            if name == "follow_peers":
                cmd.extend(["--cache", args.cache])
            tasks.insert(index, (name, cmd))
    if args.vectors or "branch_blob_gossip" in selected:
        tasks.append(("branch_blob_gossip", [
            args.build / "beacon-forks", "--vectors", args.vectors, "--setup", args.setup,
            "--jobs", str(min(2, args.threads))]))
    for name in ("branch_payload_gossip", "branch_aggregate_gossip", "branch_slashing_gossip",
                 "branch_operations_gossip", "branch_bids_gossip"):
        if args.vectors or name in selected:
            tasks.append((name, [args.build / "beacon-forks", "--vectors", args.vectors]))
    if args.vectors or "light_req" in selected:
        tasks.append(("light_req", [minimal, args.devnet]))
    if args.vectors or "range_light" in selected:
        tasks.append(("range_light", [args.build, args.devnet, minimal, *peer,
                                      *(["--cache", args.cache] if args.cache else [])]))
    for name in COLUMN_VECTORS:
        if args.vectors or name in selected:
            binary = args.build / (name.replace("_", "-") + "-test")
            argv = [binary, "--vectors", args.vectors, "--setup", args.setup]
            if name in ("build_columns", "recover_columns", "column_subset"):
                argv.extend(["--threads", jobs])
            tasks.insert(1, (name, argv))
    columns = ["--cache", args.cache, "--columns", args.columns, "--setup", args.setup]
    if args.columns or "column_sync" in selected:
        tasks.insert(2, ("column_sync", [args.build / "column-sync", *columns]))
    extended = args.columns and (args.columns / "parent-envelope.ssz").exists()
    if extended or "orbit_availability" in selected:
        tasks.insert(3, ("orbit_availability", [beacon, *columns]))
    if extended or "range_columns" in selected:
        tasks.insert(4, ("range_columns", [beacon, args.build / "range-sync", *columns, *peer]))
    if extended or "rest_blobs" in selected:
        tasks.insert(5, ("rest_blobs", [args.build, *columns]))
    if (extended and args.vectors) or "rest_follow_data" in selected:
        tasks.insert(6, ("rest_follow_data", [args.build, *columns, "--vectors", args.vectors]))
    if args.selection or "range_column_selection" in selected:
        tasks.append(("range_column_selection", [
            "--beacon", beacon, "--client", args.build / "range-sync",
            "--config", args.cache and args.cache / "cl/config.yaml",
            "--fixture", args.selection, "--setup", args.setup]))
    if args.deposit or "deposit_check" in selected:
        tasks.append(("deposit_check", [args.build / "deposit-check", "--capture", args.deposit,
                                        "--config", args.cache and args.cache / "cl/config.yaml"]))
    if args.siblings or "orbit_siblings" in selected:
        tasks.append(("orbit_siblings", [beacon, "--cache", args.siblings, "--jobs", jobs]))
    anchor = args.siblings and args.siblings / "blocks/8096.ssz"
    if (anchor and anchor.is_file()) or "branch_siblings" in selected:
        tasks.append(("branch_siblings", [args.build / "beacon-forks", "--cache", args.siblings,
                                          "--anchor-block", anchor]))
    if args.missed or "branch_missed" in selected:
        tasks.append(("branch_missed", [args.build / "beacon-forks", beacon,
                                        "--config", args.cache and args.cache / "cl/config.yaml",
                                        "--fixture", args.missed, "--setup", args.setup]))
    if args.missed or "orb_probe_history" in selected:
        tasks.append(("orb_probe_history", [validator, beacon, "--config", args.cache and args.cache / "cl/config.yaml",
                                            "--fixture", args.missed]))
    if args.hegota or "branch_hegota" in selected:
        tasks.append(("branch_hegota", [args.build / "beacon-forks", beacon, args.hegota]))
    if args.bogota or "build_payload" in selected:
        tasks.append(("build_payload", [beacon, args.build / "build-payload",
                                        args.execution, *cache, "--proposal", args.build / "izar-proposal"]))
    for name in BLOB_SUITES:
        if args.blob_fixture or name in selected:
            binary = args.build / (name.replace("_", "-") + "-test")
            tasks.append((name, [binary, args.execution, "--fixture", args.blob_fixture,
                                 "--setup", args.setup]))
    if args.only:
        missing = set(args.only).difference(name for name, _ in tasks)
        if missing:
            raise ValueError("unknown suites " + ", ".join(sorted(missing)))
        tasks = [(name, argv) for name, argv in tasks if name in args.only]
    prepared = []
    for name, argv in tasks:
        if None in argv:
            raise ValueError(f"{name} is missing a required fixture or executable argument")
        for flag in ("cache", "devnet", "snapshot", "ptc", "next", "vectors",
                     "columns", "selection", "siblings", "deposit", "missed", "hegota"):
            path = getattr(args, flag)
            if path in argv and not path.is_dir():
                raise ValueError(f"{name} needs --{flag} directory {path}")
        if name in ("light_req", "range_light") and not minimal.is_dir():
            raise ValueError(f"{name} needs directory {minimal}")
        if name in COLUMN_FILES:
            for path in column_inputs(args, name):
                if not path.is_file():
                    raise ValueError(f"{name} needs file {path}")
        if name in ("branch_missed", "orb_probe_history") or (name == "branch_column_gossip" and args.missed in argv):
            files = [args.cache / "cl/config.yaml", *missed_inputs(args.missed, name)]
            if name == "branch_missed":
                files.append(args.setup)
            for path in files:
                if not path.is_file():
                    raise ValueError(f"{name} needs file {path}")
        if name in NATIVE:
            bins = [args.build / NATIVE[name]]
        elif name == "deposit_check":
            bins = [beacon, argv[0]]
        elif name == "inclusion":
            bins = [argv[0], beacon, args.build / "beacon-rest"]
        elif name in ("backfill_cli", "backfill_peer"):
            bins = [beacon, args.build / "backfill"]
            if name == "backfill_peer":
                bins.append(args.build / "range-sync")
                if args.libp2p:
                    bins.append(args.libp2p)
        elif name in ("range_light", "orb_missed_anchor"):
            bins = [beacon, args.build / "range-sync"]
            if name == "range_light":
                bins.append(args.build / "light")
                if args.libp2p:
                    bins.append(args.libp2p)
        elif name in ("proposal_cli", "izar_envelope", "branch_devnet", "branch_missed", "branch_hegota",
                      "orb_probe_history", "orb_probe_empty"):
            bins = argv[:2]
        elif name == "build_payload":
            bins = [*argv[:2], args.build / "izar-proposal"]
        elif (name in COLUMN_VECTORS or name in COLUMN_FILES or name in FULU_COLUMNS or
              name in ("branch_column_gossip", "branch_blob_gossip")):
            if name in FULU_COLUMNS:
                bins = [args.build / exe for exe in FULU_COLUMNS[name]]
            elif name in ("rest_blobs", "rest_follow_data"):
                bins = [beacon, args.build / "beacon-rest"]
            elif name == "range_column_selection":
                bins = [beacon, args.build / "range-sync"]
            else:
                bins = [argv[0]]
            if not args.setup.is_file():
                raise ValueError(f"{name} needs file {args.setup}")
        elif name in BLOB_SUITES:
            bins = [argv[0]]
            for path in (args.blob_fixture, args.setup):
                if not path.is_file():
                    raise ValueError(f"{name} needs file {path}")
        elif name == "rest_events":
            bins = [args.build / "beacon-rest"]
        elif name in ("rest", "rest_rewards", "rest_block_rewards", "rest_engine"):
            bins = [beacon, args.build / "beacon-rest"]
            if name == "rest":
                bins.append(args.build / "light")
        else:
            bins = [argv[0]]
        if args.execution is not None and args.execution in argv:
            bins.append(args.execution)
        if name in ("range_engine", "head_engine", "resume_engine", "range_columns"):
            bins.append(args.build / "range-sync")
            if args.libp2p:
                bins.append(args.libp2p)
        if args.native_libp2p and args.native_libp2p in argv:
            bins.append(args.native_libp2p)
            if name in ("range_engine", "resume_engine"):
                bins.append(args.build / "beacon-peers")
        for exe in bins:
            if not exe.is_file() or not os.access(exe, os.X_OK):
                raise ValueError(f"{name} needs executable {exe}")
        # Keep asserts enabled even when the caller exports PYTHONOPTIMIZE.
        if name in NATIVE:
            cmd = [args.build / NATIVE[name], *argv]
        else:
            driver = DRIVERS.get(name, name)
            # -B still reads timestamp-based bytecode. Start each driver with
            # an empty cache under its fresh working directory so same-size
            # helper edits within one second cannot run stale Python.
            cmd = [sys.executable, "-E", "-B", "-X", "pycache_prefix=.orb-pyc", "-u",
                   TESTS / (driver + ".py"), *argv]
        prepared.append((name, cmd, bins))
    return prepared


def stop(process):
    # The suite owns its process group, including any temporary Engine.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def run(args):
    start = time.monotonic()
    tasks = suites(args)
    args.logs.mkdir(parents=True, exist_ok=True)
    print(f"{len(tasks)} offline suites, {args.jobs} concurrent, {args.threads} jobs per replay")
    if args.changed:
        print("Development only. Reusing unchanged results.", flush=True)
    executed, cached, failures = run_selected(args, tasks, lambda pending: execute(args, pending))
    summary = "Development results" if args.changed else f"{executed - failures}/{executed} passed"
    print(f"{summary} in {time.monotonic() - start:.2f}s"
          f"  executed {executed}  cached {cached}  failed {failures}")
    return int(failures > 0)


def execute(args, tasks):
    queue = deque(tasks)
    logs = Path(tempfile.mkdtemp(prefix="run-", dir=args.logs))
    print(f"Logs  {logs}", flush=True)
    failures = 0
    active = {}
    with tempfile.TemporaryDirectory(prefix="orb-tests-") as tmp:
        try:
            while queue or active:
                while queue and len(active) < args.jobs:
                    name, cmd, _ = queue.popleft()
                    work = Path(tmp) / name
                    work.mkdir()
                    env = dict(os.environ, TMPDIR=str(work), ORB_TEST_JOBS=str(args.threads),
                               NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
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
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--build", type=Path, default=Path("build"), help="C++ executable directory")
    parser.add_argument("--cache", type=Path, help="cached Orb 1–322 inputs and EL genesis")
    parser.add_argument("--execution", type=Path, help="Orbit-capable eth-cpp binary")
    parser.add_argument("--vectors", type=Path, help="add column, light client, proposal, PTC and gossip fixtures")
    parser.add_argument("--columns", type=Path,
                        help="public Orb slot 7814 column capture, optionally with slot 7813 parent data")
    parser.add_argument("--selection", type=Path,
                        help="public Orb slots 8032–8033 column selection capture")
    parser.add_argument("--deposit", type=Path, help="public Orb 7813–7815 deposit inclusion capture")
    parser.add_argument("--siblings", type=Path, help="public Orb 8096–8128 sibling branch capture")
    parser.add_argument("--missed", type=Path, help="public Orb missed-boundary capture at 8416")
    parser.add_argument("--hegota", type=Path, help="public Hegota devnet 0 capture, slots 60064 to 61088")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--libp2p", type=Path, help="interpose the independent Go test transport")
    group.add_argument("--native-libp2p", type=Path,
                       help="test the native requester with the Go loopback listener")
    parser.add_argument("--bogota", action="store_true", help="add the V6 payload construction suite")
    parser.add_argument("--blob-fixture", type=Path, help="add build, retrieval and availability suites using this pinned JSON")
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"),
                        help="KZG setup for the V6 blob suite")
    parser.add_argument("--snapshot", type=Path, help="public orb_snapshot.py directory")
    parser.add_argument("--ptc", type=Path, help="saved PTC responses and state")
    parser.add_argument("--next", type=Path, help="saved next-epoch responses and state")
    parser.add_argument("--devnet", type=Path, help="Fulu to Gloas 39-slot capture")
    parser.add_argument("--changed", action="store_true", help="development only, reuse unchanged passing suites")
    parser.add_argument("--only", nargs="+", metavar="SUITE", help="run only named suites")
    parser.add_argument("-j", "--jobs", type=int, default=min(4, max(1, CPUS // 3)),
                        help="maximum simultaneous suites (1–32)")
    parser.add_argument("--threads", type=int, help="nested replay and fixture jobs (1–32)")
    parser.add_argument("--timeout", type=int, default=900, help="seconds per suite (default 900)")
    parser.add_argument("--logs", type=Path, help="log parent directory (default BUILD/orb-tests)")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 32 or args.timeout < 1:
        parser.error("use 1–32 jobs and a positive timeout")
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
