#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check the published mainnet registry comparisons without running either server."""
import argparse
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import re
from statistics import median

from compare_registry_rest import CONFIG, reference, unique_fields
from upstream_rest import GENESIS, PINS, STATE_ROOT, MainnetGenesis, pinned, registry_cases, require

RESULTS = Path(__file__).resolve().parents[1] / "docs/results"
LOGS = {
    "before": "d73a3ae20b3789da5761a91286798aceeddb57e15b62a63cb678aa26df8bb362",
    "first-rattle": "3ed77461809b6e756b53eb35c863924d14919721002e7509cb76c82a47135910",
    "rattle": "779cec597966ebd7b7e5f9d23f2d3181a72f3687128491d017d16f8a9dc8a69b",
    "current-rattle": "7915869c9628723955e951efeeec7446662d16d279dcbe53bff42996e10a48e8",
    "history-rattle": "fe54fb44cdf43b961e84c6b61b83c11d310c2c92fc96a7224602db1189b343b9",
}
PAIRS = 8
ROUTES = ("validators", "validator_balances", "validator_identities")
METRICS = ("seconds", "cpu_s")


def check_route(route, rows, clients, wire, normalized, bodies):
    samples = {client: [] for client in clients}
    for i, row in enumerate(rows):
        pair, position = divmod(i, 2)
        client = clients[(pair + position) % 2]
        label = f"{route} pair {pair + 1} {client}"
        require(row["route"] == route and row["client"] == client and row["pair"] == pair + 1,
                f"wrong sample or order for {label}")
        require(all(type(row[k]) in (float, int) and isfinite(row[k]) and row[k] > 0 for k in METRICS),
                f"bad timing for {label}")
        size, digest = row["bytes"], row["sha256"]
        require(type(size) is int and 0 < size < (24 << 20) and re.fullmatch("[0-9a-f]{64}", digest),
                f"bad response size or digest for {label}")
        # Rattle may serialize fields in a different order. Keep its raw
        # content stable across runs, and compare normalized hashes to C++.
        rattle = client == "rattle_folder"
        require(bodies.setdefault((route, rattle), (size, digest)) == (size, digest),
                f"changed wire response for {label}")
        if not rattle:
            require(digest == wire[route], f"wrong C++ bytes for {label}")
        if normalized is not None:
            require(row["normalized_sha256"] == normalized[route], f"wrong normalized JSON for {label}")
        samples[client].append(row)

    summary = {}
    for metric in METRICS:
        a, b = [[row[metric] for row in samples[key]] for key in clients]
        old, new = median(a), median(b)
        summary[metric] = {clients[0]: old, clients[1]: new, "speedup": old / new,
                           "faster_pairs": sum(y < x for x, y in zip(a, b))}
    return summary


def report(name, clients, medians, peaks):
    a, b = clients

    def display(m):
        return (f"{m[a] * 1000:.3f} / {m[b] * 1000:.3f} ms "
                f"({m['speedup']:.2f}x, {m['faster_pairs']}/{PAIRS})")

    print(f"{name} | {a} / {b} | peak RSS {peaks[a] / 1e6:.2f} / {peaks[b] / 1e6:.2f} MB")
    for route, summary in medians.items():
        print(f"{route} | wall {display(summary['seconds'])} | CPU {display(summary['cpu_s'])}")


def check(directory, refs):
    bodies = {}
    builds = {}
    wire = normalized = None
    for name, checksum in LOGS.items():
        path = directory / f"registry-genesis-{name}-8cpu-x86_64.jsonl"
        raw = path.read_bytes()
        require(sha256(raw).hexdigest() == checksum, f"changed record {path.name}")
        info, *rows, end = [json.loads(line, object_pairs_hook=unique_fields) for line in raw.splitlines()]
        cross = name != "before"
        clients = ("rattle_folder", "cpp") if cross else ("before", "after")
        binaries = info["binaries"]
        require(set(binaries) == set(clients) and len(set(binaries.values())) == 2 and
                all(re.fullmatch("[0-9a-f]{64}", v) for v in binaries.values()), f"bad builds in {name}")
        builds[name] = binaries
        inputs = dict(case="mainnet_genesis_registry", validators=21063, genesis=PINS[GENESIS],
                      state_root=STATE_ROOT, cpus=list(range(8)), warmups=4, pairs=PAIRS)
        if cross:
            inputs.update(case="mainnet_genesis_registry_rattle_folder", config=CONFIG,
                          validation="normalized_json_sha256")
        require(all(info[key] == value for key, value in inputs.items()), f"wrong inputs in {name}")
        expected = info["expected"]
        require(set(expected) == set(ROUTES) and all(re.fullmatch("[0-9a-f]{64}", v) for v in expected.values()),
                f"wrong reference hashes in {name}")
        if not cross:
            wire = expected
        elif normalized is None:
            normalized = expected
        else:
            require(normalized == expected, "normalized references changed between runs")
        count = 2 * PAIRS
        require(len(rows) == count * len(ROUTES), f"incomplete pairs in {name}")
        medians = {route: check_route(route, rows[i * count:(i + 1) * count], clients, wire, normalized, bodies)
                   for i, route in enumerate(ROUTES)}
        require(medians == end["medians"], f"wrong medians, speedups or pair wins in {name}")
        peaks = end["server_lifetime_peak_bytes"]
        require(set(peaks) == set(clients) and all(type(v) is int and v > 0 and v % 1024 == 0
                                                  for v in peaks.values()), f"bad peak RSS in {name}")
        report(name, clients, medians, peaks)
    before, first = builds["before"], builds["first-rattle"]
    cached, current = builds["rattle"], builds["current-rattle"]
    recent = builds["history-rattle"]
    require(before["after"] == first["cpp"] and
            first["rattle_folder"] == cached["rattle_folder"] == current["rattle_folder"] and
            current["rattle_folder"] == recent["rattle_folder"] and
            len(set(before.values()) | set(cached.values()) | set(current.values()) | set(recent.values())) == 6,
            "unexpected client changes across runs")
    if refs:
        genesis = MainnetGenesis(pinned(refs, GENESIS))
        for route, _, digest in registry_cases(genesis):
            require(wire[route] == digest.hex() and normalized[route] == sha256(reference(genesis, route)).hexdigest(),
                    f"{route} reference does not match pinned SSZ")
    print(f"Verified {len(builds)} registry records and {len(builds) * len(ROUTES) * PAIRS} pairs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, nargs="?", default=RESULTS)
    parser.add_argument("--refs", type=Path, help="rebuild the raw and normalized references from Grandine SSZ")
    args = parser.parse_args()
    check(args.results, args.refs)
