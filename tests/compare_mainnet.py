#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify both signed mainnet timing records and the CLI eligibility gate offline."""
import hashlib
import json
import math
from pathlib import Path
import runpy
import statistics

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/compare-mainnet.py"
LOG = ROOT / "docs/results/mainnet-15976033-x86_64.jsonl"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def main():
    tool = runpy.run_path(str(TOOL))
    reject = tool["rejected_signature"]
    for diagnostic in ("invalid BLS signature", "signature verification failed",
                       "failed to verify proposer signature"):
        check(reject(1, diagnostic, 0), "missed signature rejection")
        for code, size in ((0, 0), (1, 1), (125, 0), (-9, 0)):
            check(not reject(code, diagnostic, size), "accepted inconclusive control")
    for diagnostic in ("invalid path", "Error: could not open file", "BLS verification enabled",
                       "signature enabled\nfailed to bind socket"):
        check(not reject(1, diagnostic, 0), "accepted unrelated error")

    first = verify(tool, LOG, "1d1d4256fc9ca16e613f9cea6e0ebea711a5e4084ceac04659af572ce62323c0")
    repeat = verify(tool, LOG.with_name("mainnet-15976033-repeat-x86_64.jsonl"),
                    "8a375474c06091a0b2254fcd94e3f7827b18b0e709ab4149b9a51ec0773699d3")
    binaries = dict(first["binaries"])
    binaries["cpp"] = repeat["binaries"]["cpp"]
    check(binaries != first["binaries"] and {**first, "binaries": binaries} == repeat,
          "the repeat must change only the C++ executable in the run configuration")
    print("Two mainnet runs, ten controls and 32 timed SSZ results verified")


def verify(tool, path, digest):
    raw = path.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == digest, f"changed timing log {path.name}")
    rows = iter(map(json.loads, raw.splitlines()))
    cfg = next(rows)
    for name, identifier in (("inputs", "INPUTS"), ("state_root", "STATE"), ("block_root", "BLOCK"),
                             ("images", "IMAGES"), ("post_ssz", "POST")):
        check(cfg[name] == tool[identifier], f"changed {name}")
    clients = tool["CLIENTS"]
    for client in clients:
        check(next(rows) == {"client": client, "warmup": "root" if client == "prysm" else "ssz"},
              "missing warmup")
    eligible = []
    for client in clients:
        control = next(rows)
        check(control["client"] == client, "missing signature control")
        if control["signature_control"] == "rejected":
            check(control["exit"] == 1 and control["output_bytes"] == 0, "invalid control")
            eligible.append(client)
        else:
            check(client == "prysm" and control["exit"] == 0 and
                  control["signature_control"] == "returned_expected_state", "unexpected exclusion")
    check(next(rows) == {"timed": eligible, "excluded": ["prysm"]}, "wrong eligibility")
    check(cfg["runs"] == len(eligible) == 4, "incomplete rotation")
    samples = {c: [] for c in eligible}
    for i in range(cfg["runs"]):
        for client in eligible[i:] + eligible[:i]:
            sample = next(rows)
            check(sample["run"] == i + 1 and sample["client"] == client and sample["check"] == "ssz",
                  "wrong client order or output")
            seconds = sample["seconds"]
            check(math.isfinite(seconds) and seconds > 0, "invalid elapsed time")
            samples[client].append(seconds)
    expected = {c: statistics.median(v) for c, v in samples.items()}
    check(next(rows) == {"median_seconds": expected} and not list(rows), "incorrect medians")
    return cfg


if __name__ == "__main__":
    main()
