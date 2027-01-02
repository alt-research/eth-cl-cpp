#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check the published 250-block logs and print per-client medians."""
from collections import defaultdict
import json
import math
from pathlib import Path
from statistics import median

from measure import BAD, FINAL, MANIFEST, START, check, digest

RESULTS = Path(__file__).resolve().parents[2] / "docs/results"
PREFIX = RESULTS / "mainnet-16002171"
TRIALS = {
    "rattle": (4, "78af58ad405866ecc8d9ffc1613f7cb8b452bdb57937c0429d8c99d57def7d80"),
    "prysm": (2, "6abe8dd0a650a391fd91183596cfe6f620434154281edd204558c85c63335dc7"),
    "teku": (1, "82f59e6f219a45ce33a83aec614fd58e5ce7288c035f0c6a74e0eeb6b8e2a33c"),
    "lodestar": (1, "ce6f6711b046076fb1c180123766e794110526bb386b3c15e29c1d19c4b86a28"),
    "ethlambda": (1, "b0dc793c8151eb2934b8c4b51e5ed4bede52aed5ab628bc19c39a3260ce64c14"),
    "nimbus": (1, "5af4df98604001afe8ec2b93008441b0bac761181e6937f63694352b8e593c82"),
    "grandine": (1, "f443becea047e8c12f18852f0e7fdb3869ba8d93e74bd41eee342c62be8938d1"),
    "lighthouse_cached": (1, "dec772840e63266de7953cc9debfa429f1dffaef296d512794fbf6ff947776d5"),
    "lighthouse": (1, "c27f2734d0ce6225f16ea162e300f59e23153108999510af0d8540f8a6a473d6"),
    "blood": (1, "b5be2a1a9d65bb1b75f76673e53a6e9517e9d0b4d6c458b0e6fbf4da60a5a8ee"),
    "caplin": (1, "904f900937a30f65ef9ddd8743ee5f865ca062494b81143b88fec53bfb3ea218"),
}


def read_runs():
    check(digest(PREFIX.with_suffix(".sha256")) == MANIFEST, "unexpected block list")
    header = json.loads(Path(f"{PREFIX}-finalized.json").read_text())["headers"]["16002171"]
    check(header[0] == 16002171 and header[3] is True, "unexpected target")
    results = defaultdict(list)
    cpp = None
    for label, (count, checksum) in TRIALS.items():
        path = Path(f"{PREFIX}-bulk-{label}.jsonl")
        check(digest(path) == checksum, f"changed log for {label}")
        meta, *rows = map(json.loads, path.read_text().splitlines())
        check(meta["start"] == START and meta["expected"] == FINAL and meta["blocks"] == 250, label)
        check(meta["cpus"] in (list(range(8)), list(range(8, 16))), label)
        if label in ("rattle", "prysm"):
            if cpp is None:
                cpp = meta["binaries"]["cpp"]
            check(meta["binaries"]["cpp"] == cpp and meta["threads"] == 8, label)
            check(meta["first"] == "00000000000016001921.ssz" and meta["last"] == "00000000000016002171.ssz", label)
            check(meta["signature_control"] == {"kind": "BLS", "sha256": BAD,
                                               "outcomes": {"cpp": "rejected", label: "rejected"}}, label)
            rows.pop()  # Recompute from individual observations, ignoring the supplied summary.
            clients = ["cpp", label]
        else:
            check(meta["client"] == label and meta["manifest"] == MANIFEST, label)
            check(meta["signature_control"] == BAD and meta["rejected"] is True, label)
            clients = [label]
        expected_order = [(c, i + 1) for i in range(count) for c in (clients[::-1] if i % 2 else clients)]
        check([(r["client"], r["run"]) for r in rows] == expected_order, label)
        for row in rows:
            if label == "blood":
                check("0x" + row["last_block_state_root"] == header[2], label)
            else:
                check(row.get("post", row.get("output")) == FINAL, label)
            check(math.isclose(row["user_s"] + row["system_s"], row["cpu_s"]), label)
            check(all(math.isfinite(row[k]) and row[k] > 0 for k in ("cpu_s", "peak_bytes", "seconds")), label)
            results[row["client"]].append(row)
    return results


def main():
    results = read_runs()
    print("client runs elapsed_s blocks/s cpu_s average_cores peak_MB")
    other = {name: results.pop(name) for name in ("lighthouse", "blood")}
    ordered = sorted(results.items(), key=lambda pair: median(r["seconds"] for r in pair[1]))
    for name, rows in [*ordered, *other.items()]:
        if name == "lighthouse":
            print("Separate diagnostics (Lighthouse without key cache, Blood without SSZ output)")
        wall = median(r["seconds"] for r in rows)
        cpu = median(r["cpu_s"] for r in rows)
        rss = median(r["peak_bytes"] for r in rows)
        print(name, len(rows), f"{wall:.3f} {250/wall:.2f} {cpu:.2f} {cpu/wall:.2f} {rss/1e6:.2f}")


if __name__ == "__main__":
    main()
