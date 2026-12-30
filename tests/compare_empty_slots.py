#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check the recorded 32-empty-slot CLI comparison and print its Markdown table."""
from hashlib import sha256
import json
import math
from pathlib import Path
import runpy
from statistics import median
import sys

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "docs/results/mainnet-empty-32-8cpu-x86_64.jsonl"
CPP = "071070c1a0675fb7adf77e184b7267c62a13b6dad2a570d4c8fbb2ec2fa0b530"
CLIENTS = {"cpp": "C++ beacon", "nimbus": "Nimbus ncli", "lighthouse": "Lighthouse lcli", "teku": "Teku"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def main():
    sys.path.insert(0, str(ROOT / "tools"))
    tool = runpy.run_path(str(ROOT / "tools/compare-empty-slots.py"))
    raw = LOG.read_bytes()
    digest = "a7b13ee9b48f55a98dff07eb79787362ddfc59d63c90aaee05f31230a0f4867a"
    require(sha256(raw).hexdigest() == digest, "changed timing record")
    cfg, *rows, summary = map(json.loads, raw.splitlines())
    names, post = list(CLIENTS), tool["POST"]
    images = tool["IMAGES"]
    binaries = {"cpp": CPP, "nimbus": tool["NIMBUS"], **{k: v[1] for k, v in images.items()}}
    require(cfg == dict(inputs=tool["INPUTS"], start=15976032, slot=15976064, state_root=tool["ROOT"],
                        post_ssz=post, clients=names, binaries=binaries, images={k: v[0] for k, v in images.items()},
                        cpus=list(range(8)), cpp_threads=8, runs=4), "unexpected inputs, binaries or CPU set")
    require(len(rows) == 5 * len(names), "expected one warmup and four rounds per client")
    require(rows[:4] == [dict(client=n, warmup="ssz", post=post) for n in names], "wrong warmup outputs")
    samples = {name: [] for name in names}
    for i, row in enumerate(rows[4:]):
        run, pos = divmod(i, len(names))
        name = names[(pos + run) % len(names)]
        elapsed = row["seconds"]
        require(row == dict(run=run + 1, client=name, seconds=elapsed, post=post), "wrong rotation or SSZ")
        require(type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed > 0, "invalid timing")
        samples[name].append(elapsed)
    times = {name: median(values) for name, values in samples.items()}
    require(summary == {"median_seconds": times}, "incorrect medians")
    print("| Command | Median | Observed range | Time / C++ time |")
    print("| --- | ---: | ---: | ---: |")
    for name, values in samples.items():
        print(f"| {CLIENTS[name]} | {times[name]:.3f} s | {min(values):.3f}–{max(values):.3f} s "
              f"| {times[name] / times['cpp']:.2f}× |")


if __name__ == "__main__":
    main()
