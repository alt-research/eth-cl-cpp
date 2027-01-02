#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare full list permutations with identical seeds, sizes and CPU budgets."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
from statistics import median
import subprocess


def compare(rows, threads, reference, pairs):
    if len(rows) != pairs * 2:
        raise ValueError("incomplete pair")
    hashes = {}
    for i, row in enumerate(rows):
        name = ("cpp", reference, reference, "cpp")[i % 4]
        if (row["client"] != name or row["pair"] != i // 2 + 1 or row["threads"] != threads
                or not re.fullmatch("[a-f0-9]{64}", row["sha256"])
                or hashes.setdefault(name, row["sha256"]) != row["sha256"]):
            raise ValueError("changed order, executable or CPU count")
        perms = row["permutations"]
        if (perms != rows[0]["permutations"] or len(perms) != 4 or len(set(perms)) != 4
                or not all(re.fullmatch("0x[0-9a-f]{64}", digest) for digest in perms)):
            raise ValueError("different permutations")
        for key in ("seconds", "cpu_s"):
            if not math.isfinite(row[key]) or row[key] <= 0:
                raise ValueError("invalid measurement")
    for key in ("seconds", "cpu_s"):
        a, b = ([row[key] for row in rows if row["client"] == name] for name in ("cpp", reference))
        print(threads, key, "cpp", median(a), reference, median(b), "cpp wins",
              sum(x < y for x, y in zip(a, b)), "of", pairs)
    return rows[0]["permutations"]


def verify_reports():
    root = Path(__file__).resolve().parents[1] / "docs/results"
    expected = None
    for suffix, digest in (
            ("lighthouse", "d2f265f5c3b7bb731f69bd1b785d670a74d736018507d6eafc1a1f84aa63e79d"),
            ("1", "3daf03efd885b06b44b683705470d4a0fa69dfa2e07e457b9922d0ab30cbca8e"),
            ("8", "a13237267844062850800ef10899bde9cae15563ecb6d94edbd75e68d9173636")):
        raw = (root / f"shuffle-644039-{suffix}.jsonl").read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("changed shuffle report")
        lighthouse = suffix == "lighthouse"
        perms = compare(list(map(json.loads, raw.splitlines())), 1 if lighthouse else int(suffix),
                        "lighthouse" if lighthouse else "previous_cpp", 6)
        if expected is not None and perms != expected:
            raise ValueError("different Lighthouse and C++ permutations")
        expected = perms


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cpp", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("result", type=Path)
    parser.add_argument("--lighthouse", action="store_true")
    parser.add_argument("--pairs", type=int, default=6)
    args = parser.parse_args()
    threads = len(os.sched_getaffinity(0))
    if args.pairs < 2 or args.pairs % 2 or (args.lighthouse and threads != 1):
        parser.error("use an even pair count and pin Lighthouse comparisons to one CPU")
    label = "lighthouse" if args.lighthouse else "previous_cpp"
    clients = [("cpp", args.cpp), (label, args.reference)]
    rows = []
    for i in range(args.pairs):
        for name, path in (reversed(clients) if i % 2 else clients):
            cmd = [path.resolve()]
            if name != "lighthouse":
                cmd.append(str(threads))
            output = subprocess.check_output(cmd, text=True, timeout=120)
            passes = [line.split() for line in output.splitlines()]
            if [p[0] for p in passes] != list("1234") or any(len(p) != 4 for p in passes):
                raise ValueError("missing measurement")
            rows.append(dict(client=name, pair=i + 1, threads=threads,
                             sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                             seconds=sum(float(p[1]) for p in passes),
                             cpu_s=sum(float(p[2]) for p in passes),
                             permutations=[p[3] for p in passes]))
    compare(rows, threads, label, args.pairs)
    with args.result.open("x") as out:
        for row in rows:
            print(json.dumps(row), file=out)


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 1:
        verify_reports()
    else:
        run()
