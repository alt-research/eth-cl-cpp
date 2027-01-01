#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare Linux beacon-forks builds on a fixed signed Fulu mainnet trace."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
from statistics import median
import subprocess
import tempfile
from time import monotonic

START = 16001344
ROOT = "0x1841d48f054acadba99502bd7df1e069f6c81196f91dc8a28c623156a35f56b4"
MANIFEST = "e86686aed6975bb060768b60b6ad15ef33d05603e77cb13a4070ba367ef9f087"


def check(ok, problem):
    if not ok:
        raise ValueError(problem)


def digest(path):
    h = sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def log(**row):
    print(json.dumps(row), flush=True)


def run(args, tmp):
    binaries = dict(before=args.before.resolve(), after=args.after.resolve())
    cfg = args.config.resolve()
    anchor, ab, directory = args.state.resolve(), args.anchor_block.resolve(), args.directory.resolve()
    manifest = Path(__file__).resolve().parents[1] / "docs/results/mainnet-16001507.sha256"
    check(digest(manifest) == MANIFEST, "wrong signed manifest")
    check(digest(anchor) == "a9477e8af71f5ce9660f33a21badccb833268d5ee81545245eb92cefd8471dfa", "wrong state")
    check(digest(ab) == "9b0a96d3728c24f5705b593355b083f52158c7b5fad6e826d6cceb65e6d5425a", "wrong anchor block")
    check(digest(cfg) == "018d5589e77de9732a03aa82f52ad8a62d19032c4cc7e134fc28b2cd604f3ed5", "wrong config")
    files = {START: ab}
    for line in manifest.read_text().splitlines()[:args.blocks + 1]:
        h, name = line.split()
        path = directory / name
        check(digest(path) == h, name)
        files[int(path.stem)] = path
    tip = list(files)[-2]
    parents, states = {}, {}
    for slot, path in files.items():
        raw = path.read_bytes()
        check(int.from_bytes(raw[:4], "little") == 100 and int.from_bytes(raw[100:108], "little") == slot, slot)
        parents[slot] = "0x" + raw[116:148].hex()
        states[slot] = "0x" + raw[148:180].hex()
    check(states[START] == ROOT, "wrong anchor commitment")
    expected, lines = [], []
    nxt = dict(zip(files, list(files)[1:]))
    for slot in range(START, tip + 1):
        if slot in files:
            head = slot
            if slot != START:
                lines.append(f"{slot} 0 block {files[slot]}")
        expected.append((slot, head, parents[nxt[head]], states[head]))
        lines.append(f"{slot} 4000 observe_head")
    events = tmp / "events"
    cmd = ["--config", cfg, "--events", events, "--anchor-state-root", ROOT, "--anchor-block", ab,
           "--target-block-root", expected[-1][2], "--target-state-root", states[tip],
           "--assume-available", "--consensus-only", "--snapshot-budget-mib", "24576", anchor]
    first, second = (files[START + i].read_bytes() for i in (1, 2))
    bad = tmp / "control.ssz"
    bad.write_bytes(first[:4] + second[4:100] + first[100:])
    events.write_text(("\n".join(lines) + "\n").replace(str(files[START + 1]), str(bad)))
    for binary in binaries.values():
        for budget in ("0", "2047", "65537", "-1", "2G"):
            p = subprocess.run([binary, "--snapshot-budget-mib", budget], capture_output=True, timeout=10)
            check(p.returncode == 1 and not p.stdout and b"snapshot budget" in p.stderr, p.stderr[:512])
        p = subprocess.run([binary, *cmd], capture_output=True, timeout=100)
        check(p.returncode == 1 and not p.stdout and b"signature" in p.stderr.lower(), p.stderr[:512])
    events.write_text("\n".join(lines) + "\n")
    log(case="signed_fulu_fork_choice", threads=4, cpus=sorted(os.sched_getaffinity(0)), start=START, end=tip,
        blocks=args.blocks, manifest=MANIFEST, state=digest(anchor), config=digest(cfg), anchor_block=digest(ab),
        binaries={k: digest(v) for k, v in binaries.items()}, rejected_by_both=digest(bad),
        terminal=expected[-1][2:], availability="assumed", execution="consensus_only", snapshot_budget_mib=24576)
    trace = None
    samples = {k: [] for k in binaries}
    for pair in range(1, args.pairs + 1):
        for key in list(binaries)[::1 if pair % 2 else -1]:
            with tempfile.TemporaryFile() as out:
                start = monotonic()
                with subprocess.Popen([binaries[key], *cmd], stdout=out) as p:
                    _, status, usage = os.wait4(p.pid, 0)
                    p.returncode = os.waitstatus_to_exitcode(status)
                    check(p.returncode == 0, (key, p.returncode))
                elapsed = monotonic() - start
                out.seek(0)
                data = out.read()
            if trace is None:
                rows = list(map(json.loads, data.splitlines()))
                check(len(rows) == len(expected), "missing observation")
                for row, want in zip(rows, expected):
                    check(tuple(row[k] for k in ("slot", "head_slot", "head", "state")) == want
                          and row["execution_mode"] == "consensus_only" and row["availability"] == "assumed"
                          and row["verified"] == (row["slot"] == tip), row)
                trace = data
            check(data == trace, (pair, key, "different fork choice trace"))
            sample = dict(seconds=elapsed, cpu_s=usage.ru_utime + usage.ru_stime,
                          peak_bytes=usage.ru_maxrss * 1024)
            log(pair=pair, client=key, observations=len(expected), trace=sha256(trace).hexdigest(), **sample)
            samples[key].append(sample)
    log(medians={k: {field: median(r[field] for r in seq) for field in seq[0]} for k, seq in samples.items()},
        after_wins={f: sum(a[f] < b[f] for a, b in zip(samples["after"], samples["before"])) for f in sample})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after", "config", "state", "anchor_block", "directory"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--blocks", type=int, default=64, choices=range(2, 73))
    parser.add_argument("--pairs", type=int, default=4, choices=range(1, 13))
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_AS, (20 << 30, 20 << 30))
    with tempfile.TemporaryDirectory() as tmp:
        run(args, Path(tmp))
