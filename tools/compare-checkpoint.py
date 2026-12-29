#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Time fresh checkpoint saves with two C++ clients and verify every output."""
import argparse
import json
import math
from pathlib import Path
import platform
from statistics import median
import subprocess
import tempfile

from compare import digest


def run(args):
    binaries = {"cpp": args.client, "previous_cpp": args.reference}
    expected = digest(args.state)
    print(json.dumps({"platform": platform.platform(), "threads": args.threads,
                      "bytes": args.state.stat().st_size, "state": expected,
                      "config": digest(args.config),
                      "binaries": {key: digest(exe) for key, exe in binaries.items()}}), flush=True)
    samples = {key: [] for key in binaries}
    root = None
    with tempfile.TemporaryDirectory() as tmp:
        # Exclude one warm-up pair. Both clients create and fsync a new file
        # on each run. Time after state load and before the digest comparison.
        for pair in range(args.pairs + 1):
            seconds = {}
            for key in list(binaries)[::1 if pair % 2 else -1]:
                out = Path(tmp) / f"{pair}-{key}.ssz"
                result = subprocess.check_output(
                    [binaries[key].resolve(), "state", "--threads", str(args.threads),
                     "--config", args.config, "--out", out, args.state], text=True)
                fields = result.split()
                elapsed = float(fields[fields.index("process_s") + 1])
                value = fields[fields.index("state_root") + 1]
                if not math.isfinite(elapsed) or elapsed <= 0:
                    raise ValueError("invalid checkpoint timing")
                if digest(out) != expected or (root is not None and value != root):
                    raise ValueError(f"{key} checkpoint mismatch on pair {pair}")
                root = value
                out.unlink()
                if pair:
                    samples[key].append(elapsed)
                    seconds[key] = elapsed
            if pair:
                print(json.dumps({"pair": pair, "seconds": seconds}), flush=True)
    times = {key: median(values) for key, values in samples.items()}
    wins = sum(a < b for a, b in zip(samples["cpp"], samples["previous_cpp"]))
    print(json.dumps({"root": root, "median_seconds": times, "faster_pairs": wins,
                      "speedup": times["previous_cpp"] / times["cpp"]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("client", "reference", "config", "state"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--threads", type=int, default=6)
    parser.add_argument("--pairs", type=int, default=10)
    args = parser.parse_args()
    if args.threads < 1 or args.pairs < 1:
        parser.error("threads and pairs must be positive")
    run(args)
