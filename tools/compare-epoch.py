#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare empty-slot processing and peak resident memory in two C++ builds."""
import argparse
import json
import math
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import tempfile
import time

from compare import digest


def sample(binary, args):
    cmd = [binary.resolve(), "slots", "--quiet", "--threads", str(args.threads),
           "--config", args.config, args.state, str(args.slot)]
    # wait4 gives resource usage for this child alone. Avoid blocking on a
    # full pipe or using an accumulated high-water mark across children.
    with tempfile.TemporaryFile() as output:
        start = time.monotonic()
        with subprocess.Popen(cmd, stdout=output) as child:
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, cmd)
        wall = time.monotonic() - start
        output.seek(0)
        fields = output.read().decode().split()
    if int(fields[fields.index("slot") + 1]) != args.slot:
        raise ValueError("did not reach target slot")
    roots = {key: fields[fields.index(key) + 1] for key in ("state_root", "block_root")}
    elapsed = float(fields[fields.index("process_s") + 1])
    load = float(fields[fields.index("load_s") + 1])
    if not math.isfinite(load) or load <= 0:
        raise ValueError("invalid checkpoint load time")
    if not math.isfinite(elapsed) or elapsed <= 0:
        raise ValueError("invalid processing time")
    scale = 1 if platform.system() == "Darwin" else 1024
    return roots, dict(load_s=load, process_s=elapsed, wall_s=wall, peak_bytes=usage.ru_maxrss * scale)


def run(args):
    with args.state.open("rb") as state:
        state.seek(40)
        start = int.from_bytes(state.read(8), "little")
    if not (start < args.slot and args.threads > 0 and args.pairs > 0):
        raise ValueError("expected a later slot and positive thread and pair counts")
    if platform.system() not in ("Linux", "Darwin"):
        raise ValueError("peak memory units supported on Linux and macOS only")
    binaries = {"cpp": args.client, "previous_cpp": args.reference}
    print(json.dumps(dict(platform=platform.platform(), threads=args.threads, start=start,
                          slot=args.slot, config=digest(args.config), state=digest(args.state),
                          binaries={k: digest(v) for k, v in binaries.items()})), flush=True)
    expected = None
    samples = {k: [] for k in binaries}
    for pair in range(args.pairs + 1):
        row = {}
        for key in list(binaries)[::1 if pair % 2 else -1]:
            roots, stats = sample(binaries[key], args)
            if expected is None:
                expected = roots
                print(json.dumps(roots), flush=True)
            elif roots != expected:
                raise ValueError(f"root mismatch in {key} pair {pair}: {roots}")
            if pair:  # Exclude one warm-up pair.
                samples[key].append(stats)
                row[key] = stats
        if pair:
            print(json.dumps(dict(pair=pair, **row)), flush=True)
    print(json.dumps({"medians": {k: {f: median(r[f] for r in rows) for f in rows[0]}
                                  for k, rows in samples.items()}}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("client", "reference", "config", "state"):
        parser.add_argument(name, type=Path)
    parser.add_argument("slot", type=int)
    parser.add_argument("--threads", type=int, default=6)
    parser.add_argument("--pairs", type=int, default=8)
    run(parser.parse_args())
