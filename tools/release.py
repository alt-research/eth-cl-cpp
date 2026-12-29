#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run the pinned release in one bounded queue, retaining each original suite report."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

FORKS = "phase0 altair bellatrix capella deneb electra fulu gloas heze izar".split()
UPDATES = [f"minimal/{fork}/light_client/data_collection" for fork in FORKS[1:8]]
GROUPS = {"states": (21, 79738), "branches": (79, 12980), "gossip": (20, 3629),
          "collection": (1, 18)}


def suites():
    yield "states", "general/altair"
    for fork in FORKS:
        for preset in ("minimal", "mainnet"):
            yield "states", f"{preset}/{fork}"
            yield "gossip", f"{preset}/{fork}/networking"
    for fork in FORKS[1:8]:
        for handler in ("block_tree", "attester_slashing", "block_cover", "block_weight",
                        "invalid_message", "shuffling"):
            yield "branches", f"minimal/{fork}/fork_choice_compliance/{handler}_test"
    for fork in FORKS[1:]:
        yield "branches", f"minimal/{fork}/fast_confirmation"
        for preset in ("minimal", "mainnet"):
            yield "branches", f"{preset}/{fork}/fork_choice"
            if fork in FORKS[2:7]:
                yield "branches", f"{preset}/{fork}/sync"
    yield "collection", "collection"


def priority(task):
    # Start the long mainnet state and compliance cases early. Shorter tests
    # can fill idle workers while the most expensive groups are still running.
    group, selector = task
    if group == "collection":
        return 0
    preset, fork, *_ = selector.split("/")
    rank = FORKS.index(fork)
    if group == "states" and preset == "mainnet":
        return 80 + rank
    if group == "gossip" and preset == "mainnet" and rank >= 7:
        return 65
    if "fork_choice_compliance" in selector:
        return 60 if selector.endswith("block_tree_test") else 40
    if group == "states":
        return 45 + rank
    return 10 + rank


def run(args, group, selector):
    full = args.group == "all"
    binary = args.bin
    if full:
        binary /= "conformance" if group == "states" else "branches"
    base = args.compliance if "/fork_choice_compliance/" in selector else args.tests
    directory = args.log / group if full and group != "collection" else args.log
    output = directory / selector.replace("/", "-")
    inputs = UPDATES if group == "collection" else [selector]
    began = time.monotonic()
    with output.with_suffix(".err").open("w") as error:
        proc = subprocess.run([binary, base, *inputs], stdout=subprocess.PIPE, stderr=error, text=True)
    elapsed = time.monotonic() - began
    text = proc.stdout.strip()
    output.with_suffix(".count").write_text(text + "\n")
    result = re.fullmatch(r"([1-9][0-9]*) passed, 0 failed", text)
    if proc.returncode or not result:
        raise ValueError(f"{selector} failed, see {output}.err and {output}.count")
    return int(result[1]), elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=["all", "states", "branches", "gossip"])
    parser.add_argument("bin", type=Path)
    parser.add_argument("tests", type=Path)
    parser.add_argument("log", type=Path)
    parser.add_argument("compliance", nargs="?", type=Path)
    parser.add_argument("--jobs", type=int, default=os.getenv("JOBS", "6"))
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("JOBS must be positive")
    args.bin = args.bin.resolve()
    args.compliance = args.compliance or args.tests
    full = args.group == "all"
    groups = list(GROUPS) if full else [args.group]
    tasks = [(group, name) for group, name in suites() if group in groups]
    tasks.sort(key=priority, reverse=True)
    expected = json.loads(Path(__file__).with_name("release-counts.json").read_text())
    if {selector for _, selector in suites()} != set(expected):
        sys.exit("release suite inventory differs from pinned counts")
    args.log.mkdir()
    if full:
        for group in ("states", "branches", "gossip"):
            (args.log / group).mkdir()
    start = time.monotonic()
    counts, seconds = {}, {}
    with ThreadPoolExecutor(min(args.jobs, len(tasks))) as pool:
        jobs = {pool.submit(run, args, *task): task for task in tasks}
        for job in as_completed(jobs):
            group, selector = task = jobs[job]
            try:
                count, elapsed = job.result()
            except (ValueError, OSError) as err:
                print(err, file=sys.stderr, flush=True)
                continue
            if count != expected[selector]:
                print(f"{selector} ran {count} cases, expected {expected[selector]}", file=sys.stderr)
                continue
            counts[task] = count
            seconds[selector] = round(elapsed, 4)
            print(f"{selector} {count} passed, 0 failed", flush=True)
    (args.log / "timings.json").write_text(json.dumps({
        "jobs": args.jobs, "elapsed": round(time.monotonic() - start, 4), "suites": seconds,
    }, indent=2, sort_keys=True) + "\n")
    for group in groups:
        rows = [(name, count) for (g, name), count in counts.items() if g == group]
        total = sum(count for _, count in rows)
        if (len(rows), total) != GROUPS[group]:
            sys.exit(f"{group} incomplete, got {len(rows)} suites and {total} cases")
        if full:
            name = "consensus" if group == "states" else group
            lines = [] if group == "collection" else [
                f"{s} {n} passed, 0 failed" for s, n in sorted(rows)]
            lines.append(f"{total} passed, 0 failed")
            (args.log / f"{name}.txt").write_text("\n".join(lines) + "\n")
    print(f"{sum(counts.values())} passed, 0 failed")


if __name__ == "__main__":
    main()
