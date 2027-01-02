#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare JSON decoders on the Sepolia capture and a repeated 128-update page."""
from hashlib import sha256
import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from orbit import require

CLIENTS = ("base", "packed")
PAIRS = 8
WORK = (("capture", 200), ("page", 4))


def measure(args):
    paths = {key: getattr(args, key).resolve(strict=True) for key in (*CLIENTS, "launcher")}

    def hashes():
        return {key: sha256(file.read_bytes()).hexdigest() for key, file in paths.items()}

    header = dict(builds=hashes(), cpus=sorted(os.sched_getaffinity(0)))
    yield header
    for workload, runs in WORK:
        for pair in range(PAIRS):
            for client in (CLIENTS[::-1] if pair % 2 else CLIENTS):
                command = [paths["launcher"], paths[client], args.refs, str(runs)]
                if workload == "page":
                    command.append("--full-page")
                proc = subprocess.run(command, check=True, capture_output=True, timeout=45)
                ns, user, system, rss = map(int, proc.stderr.split())
                yield dict(pair=pair, client=client, workload=workload, wall_ns=ns,
                           cpu_us=user + system, peak_kib=rss, decode=json.loads(proc.stdout))
    require(header["builds"] == hashes(), "changed benchmark binaries")


def summary(data):
    header, *rows = data
    require(len(header["cpus"]) == 1 and len(set(header["builds"].values())) == 3,
            "need one CPU and three distinct builds")
    require(len(rows) == 2 * PAIRS * len(WORK), "missing samples")
    result = {}
    for workload, runs in WORK:
        values = {client: [] for client in CLIENTS}
        size = None
        for pair in range(PAIRS):
            for client in (CLIENTS[::-1] if pair % 2 else CLIENTS):
                r = rows.pop(0)
                d = r["decode"]
                size = size or d["bytes_per_run"]
                require((r["pair"], r["client"], r["workload"]) == (pair, client, workload)
                        and d["warmups"] == 1 and d["runs"] == runs and d["bytes_per_run"] == size
                        and d.get("repeated_pairs", 1) == (64 if workload == "page" else 1)
                        and d["digest"] == "0x90485d1eceb2acef58545b6826db2a2dcb667f2021e7739286fe126cb5c2032a",
                        "changed fixture, order or output")
                times = [d[k + "_ns"] for k in ("bootstrap", "range", "finality", "optimistic")]
                require(min(*times, r["cpu_us"], r["peak_kib"]) > 0 and
                        sum(times) == d["elapsed_ns"] < r["wall_ns"], "invalid counters")
                values[client].append(dict(decode_ms=d["elapsed_ns"] / runs / 1e6,
                                           process_cpu_ms=r["cpu_us"] / 1000, peak_mb=r["peak_kib"] * .001024))
        metrics = {}
        for key in values["base"][0]:
            a, b = [[sample[key] for sample in values[c]] for c in CLIENTS]
            metrics[key] = dict(base=median(a), packed=median(b), wins=sum(y < x for x, y in zip(a, b)))
        result[workload] = dict(bytes_per_run=size, metrics=metrics)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path)
    for name in (*CLIENTS, "launcher", "refs"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.verify:
        *data, totals = map(json.loads, args.verify.read_text().splitlines())
        require(summary(data) == totals, "incorrect JSON decode summary")
    else:
        if not all((args.base, args.packed, args.launcher, args.refs)):
            parser.error("provide --base, --packed, --launcher and --refs")
        data = list(measure(args))
        totals = summary(data)
        for row in data:
            print(json.dumps(row))
    print(json.dumps(totals))
