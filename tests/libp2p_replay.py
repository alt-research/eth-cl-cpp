#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay a published archive with a native requester and a go-libp2p loopback host."""
import argparse
from bisect import bisect_right
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import filecmp
from pathlib import Path
import re
import socket
import subprocess
import tempfile

TIMEOUT = 1800
WINDOW = 16
HEAD = "beacon_blocks_by_head/1"
RANGE = "beacon_blocks_by_range/2"
COLUMNS = "data_column_sidecars_by_root/1"
COLUMN_RANGE = "data_column_sidecars_by_range/1"
PAYLOAD = "execution_payload_envelopes_by_root/1"
PAYLOAD_RANGE = "execution_payload_envelopes_by_range/1"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


@contextmanager
def service(command, *fds):
    # Archive startup replays the full branch. Drain the live request log
    # concurrently so even long column runs cannot fill the stdout pipe.
    proc = subprocess.Popen(command, pass_fds=fds, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, text=True)
    with proc.stdout, ThreadPoolExecutor(max_workers=1) as reader:
        try:
            first = reader.submit(proc.stdout.readline).result(timeout=TIMEOUT).strip()
            require(first, f"{command[0]} exited before readiness")
            trace = reader.submit(proc.stdout.readlines)
            yield first, trace
            require(proc.poll() is None, f"{command[0]} exited during replay")
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def archive(args):
    slots, selected = [], set()
    for path in args.ranges:
        with (path / "manifest.tsv").open() as manifest:
            tag, start, _, _, marker, _ = manifest.readline().strip().split("\t")
            require(tag == "# eth-cl-cpp-archive-v1", f"unexpected manifest in {path}")
            start = int(start)
            if not slots:
                anchor = start
            else:
                require(start == slots[-1], "disconnected archive ranges")
            if marker == "verified":
                selected.add(start)
            elif marker == "skipped":
                selected.discard(start)
            next(manifest)  # Column headings
            for line in manifest:
                slot, _, _, _, marker = line.strip().split("\t")
                slots.append(int(slot))
                if marker in ("none", "verified"):
                    selected.add(int(slot))
    require(slots and slots[-1] == args.slot, "wrong archive tip")
    # Fulu columns belong to the block. A Gloas bid can have sidecars in
    # storage even when the child skipped that bid.
    covered = {s for s in selected if (args.columns / f"{s}.ssz").is_file()} if args.columns else set()
    return anchor, slots, covered


def request_plan(anchor, slots, status, by_head, covered, column_range_slots):
    if by_head:
        return [HEAD] * ((len(slots) + WINDOW - 1) // WINDOW)
    # Status v2 advertises the earliest available block. Forward sync resumes
    # after the last returned block and advances empty windows by slot count.
    cursor = slots[0] - 1 if status == "status/2" else anchor
    plan = []
    first = 0
    while cursor < slots[-1]:
        plan.append(RANGE)
        end = min(cursor + WINDOW, slots[-1])
        stop = bisect_right(slots, end, lo=first)
        if column_range_slots:
            # A new block result starts a fresh column window. Missing and
            # blob-free slots consume distance without starting a request.
            next_slot = cursor + 1
            for slot in slots[first:stop]:
                if slot >= next_slot and slot in covered:
                    plan.append(COLUMN_RANGE)
                    next_slot = slot + column_range_slots
        cursor = slots[stop - 1] if stop > first else end
        first = stop
    return plan


def check(args, report, trace, anchor, slots, covered):
    lines = report.splitlines()
    require(lines[:3] == [f"slot {args.slot}", f"block_root {args.target_root.lower()}",
                          f"state_root {args.state_root.lower()}"], report)
    summary = re.fullmatch(r"blocks (\d+) envelopes (\d+) engine unchecked", lines[3])
    require(summary and int(summary[1]) == len(slots), report)
    envelopes = int(summary[2])
    require(lines[4].startswith(f"exchanges {len(trace)} peak_buffered_bytes "), report)
    methods = []
    for n, row in enumerate(trace, 1):
        match = re.fullmatch(rf"{n} /eth2/beacon_chain/req/([a-z_]+/[12])/ssz_snappy 1", row.strip())
        require(match, f"unexpected stream index, protocol or connection on request {n}: {row}")
        methods.append(match[1])
    require(methods and methods[0] in ("status/1", "status/2"), "missing initial Status")
    status = methods[0]
    method = HEAD if args.by_head else RANGE
    plan = request_plan(anchor, slots, status, args.by_head, covered, args.column_range_slots)
    batches = plan.count(method)
    expected = Counter([status, *plan])
    require(methods[1:2] == [method], "expected block request immediately after Status")
    if args.by_head:
        require(methods[1:1 + batches] == [HEAD] * batches, "interleaved ancestry download")
    if args.column_range_slots:
        require(not envelopes and covered.issubset(slots), "expected a Fulu block archive")
        require(methods[1:] == plan, f"expected forward requests {plan}, observed {methods[1:]}")
    actual = Counter(methods)
    if envelopes:
        require(status == "status/2" and 0 < actual[PAYLOAD] <= envelopes, actual)
        expected[PAYLOAD] = actual[PAYLOAD]
        if not args.by_head and actual[PAYLOAD_RANGE]:
            require(actual[PAYLOAD_RANGE] <= batches, actual)
            expected[PAYLOAD_RANGE] = actual[PAYLOAD_RANGE]
    if args.setup:
        require(status == "status/2", "column retrieval requires Status v2")
        if not args.column_range_slots and covered:
            expected[COLUMNS] = len(covered)
        count = expected[COLUMNS] + expected[COLUMN_RANGE]
        require(f"verified_columns {64 * len(covered)} column_requests {count}" in lines, report)
    require(actual == expected, f"expected {expected}, observed {actual}")
    print(report, end="")
    mux = "Mplex" if args.mplex else "Yamux"
    print(f"One loopback TCP/Noise/{mux} connection, byte-identical state,", dict(actual))


def replay(args, tmp):
    manifest = archive(args)
    common = [args.build / "range-sync", "--state-root", args.anchor_root,
              "--target-root", args.target_root, "--threads", str(args.threads),
              "--timeout-ms", "300000"]
    if args.config:
        common.extend(["--config", args.config])
    if args.setup:
        common.extend(["--require-columns", args.setup])
    path, out = tmp / "archive", args.checkpoint or tmp / "replayed.ssz"
    require(not out.exists() and not out.is_symlink(), "refusing to overwrite a checkpoint")
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(8)
        fd = listener.fileno()
        serve = [*common, "--serve-fd", str(fd)]
        if args.columns:
            serve.extend(["--archive-columns", args.columns])
        with service([*serve, args.state, *args.ranges], fd) as (ready, _):
            require(ready == "archive ready", ready)
            listener.close()
            host = [args.build / "libp2p-native", path, args.fork_id,
                    "--mplex" if args.mplex else "--both"]
            if args.ipv6:
                host.append("--ipv6")
            if args.reciprocal:
                host.append("--reciprocal")
            with service(host) as (first, trace):
                tag, peer_id, enr, _ = first.split()
                require(tag == "ready" and enr.startswith("enr:"), "bad listener greeting")
                fetch = [*common, "--peer-enr", enr, "--allow-loopback", "--target-slot", str(args.slot),
                         "--target-state-root", args.state_root, "--slots-per-request", str(WINDOW),
                         "--out", out]
                if args.by_head:
                    fetch.append("--by-head")
                if args.column_range_slots:
                    fetch.extend(["--column-range-slots", str(args.column_range_slots)])
                report = subprocess.check_output([*fetch, args.state], text=True, timeout=TIMEOUT)
                require(f"libp2p_peer {peer_id}" in report.splitlines() and
                        "status_requests 1 selected_peer 0" in report.splitlines(),
                        "unexpected libp2p identity or Status count")
    require(filecmp.cmp(out, args.expected, shallow=False), "checkpoint bytes differ from expected SSZ")
    check(args, report, trace.result(), *manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "state", "expected"):
        parser.add_argument(name, type=Path)
    parser.add_argument("ranges", type=Path, nargs="+")
    for option in ("--anchor-root", "--target-root", "--state-root", "--fork-id"):
        parser.add_argument(option, required=True)
    parser.add_argument("--slot", type=int, required=True)
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--checkpoint", type=Path, help="retain the received state at a new path")
    parser.add_argument("--by-head", action="store_true")
    parser.add_argument("--column-range-slots", type=int, metavar="N",
                        help="group Fulu columns into forward requests spanning at most N slots")
    parser.add_argument("--mplex", action="store_true", help="only offer Mplex on the Go host")
    parser.add_argument("--ipv6", action="store_true", help="use the IPv6 loopback interface")
    parser.add_argument("--reciprocal", action="store_true",
                        help="require peer-initiated control exchanges before the first Status reply")
    for option in ("--config", "--setup", "--columns"):
        parser.add_argument(option, type=Path)
    args = parser.parse_args()
    if bool(args.setup) != bool(args.columns):
        parser.error("--setup and --columns must be supplied together")
    if args.column_range_slots is not None:
        if not 1 <= args.column_range_slots <= 128 or args.by_head or not args.setup:
            parser.error("--column-range-slots requires 1..128, --setup and --columns without --by-head")
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        replay(args, Path(directory))


if __name__ == "__main__":
    main()
