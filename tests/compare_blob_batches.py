#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare two C++ followers on the same recorded Orb data over loopback."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
from statistics import median
import sys

from orbit_availability import public_columns, require, trial


def cpu():
    stats = resource.getrusage(resource.RUSAGE_CHILDREN)
    return stats.ru_utime + stats.ru_stime


def summarize(rows):
    require(len(rows) == 16 and len({r["state"] for r in rows}) == 1, "incomplete or different replay")
    for delay in (0, 100):
        samples = [r for r in rows if r["delay_ms"] == delay]
        require(len(samples) == 8 and all(
            r["pair"] == i // 2 + 1 and r["client"] == ("old", "new", "new", "old")[i % 4]
            and r["cpus"] == rows[0]["cpus"] and r["seconds"] > 0 and r["cpu_s"] > 0
            and r["sha256"] == rows[int(r["client"] == "new")]["sha256"]
            for i, r in enumerate(samples)), "changed order, binaries or CPU budget")
        for field in ("seconds", "cpu_s"):
            a, b = ([r[field] for r in samples if r["client"] == c] for c in ("old", "new"))
            print(delay, field, "old", median(a), "new", median(b), "new wins",
                  sum(x < y for x, y in zip(b, a)), "of 4")


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("result", type=Path)
    for name in ("cache", "columns", "setup"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    columns = public_columns(args)
    expected = None
    rows = []
    for delay in (0, 100):
        for pair in range(4):
            for name in (("new", "old") if pair % 2 else ("old", "new")):
                args.binary = getattr(args, name)
                timings = []
                before = cpu()
                post = trial(args, columns, "blobs", blob_delay_ms=delay, timings=timings)
                consumed = cpu() - before
                if expected is None:
                    expected = post
                require(post == expected and len(timings) == 1, "different output")
                rows.append(dict(pair=pair + 1, client=name, delay_ms=delay,
                                 seconds=timings[0], cpu_s=consumed, state=post.hex(),
                                 sha256=sha256(args.binary.read_bytes()).hexdigest(),
                                 cpus=sorted(os.sched_getaffinity(0))))
    summarize(rows)
    with args.result.open("x") as out:
        for row in rows:
            print(json.dumps(row), file=out)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        raw = (Path(__file__).resolve().parents[1] / "docs/results/orb-blob-overlap.jsonl").read_bytes()
        require(sha256(raw).hexdigest() == "09974b10eaaca19f89eb139d97081219c36b9e66517a09adb599b3ce1d19717a",
                "changed blob measurements")
        summarize(list(map(json.loads, raw.splitlines())))
    else:
        run()
