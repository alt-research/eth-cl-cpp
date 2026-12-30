#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Alternate two independent builds of ssz_encode_bench.cpp."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess
import sys


def run(binary):
    rows = subprocess.check_output([binary], text=True, timeout=60).splitlines()
    result = {}
    for line in rows:
        name, size, ns = line.split()
        if name in result or int(size) <= 0 or not 0 < float(ns) < 1e9:
            raise ValueError(line)
        result[name] = {"bytes": int(size), "ns": float(ns)}
    if len(result) != 6:
        raise ValueError("missing benchmark case")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    binaries = vars(args)
    digests = {k: sha256(path.read_bytes()).hexdigest() for k, path in binaries.items()}
    print(json.dumps({"binary_sha256": digests, "unit": "ns per encoding", "iterations": 150000}))
    pairs = []
    for i in range(12):
        order = list(binaries)
        if i % 2:
            order.reverse()
        pair = {k: run(binaries[k].resolve()) for k in order}
        base, after = pair["baseline"], pair["candidate"]
        if base.keys() != after.keys() or any(base[n]["bytes"] != after[n]["bytes"] for n in base):
            raise ValueError("inconsistent benchmark cases")
        pairs.append(pair)
        print(json.dumps({"pair": i + 1, "order": order, **pair}), flush=True)
    for name in pairs[0]["baseline"]:
        medians = [median(p[k][name]["ns"] for p in pairs) for k in binaries]
        print(name, *medians, file=sys.stderr)


if __name__ == "__main__":
    main()
