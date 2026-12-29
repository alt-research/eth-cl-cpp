#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare retained SSZ decode times from two reqresp-bench binaries on one Orb prefix."""
import argparse
from hashlib import sha256
import json
import math
from pathlib import Path
import platform
from statistics import median
import subprocess


FIXTURE = {
    "blocks": 177,
    "envelopes": 176,
    "ssz_bytes": 117712768,
    "response_bytes": 117735189,
    "digest": "0x435fbae8463c422eb4945fe17030b932aa83d9a8518f925e6399f7f887b202ce",
}
METRICS = ("retained_seconds", "retained_blocks", "retained_envelopes")


def digest(path):
    h = sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sample(binary, cache):
    # Use the C++ timer. Process startup, fixture preparation, warmup and
    # checking the recovered bytes are outside the measured intervals.
    proc = subprocess.run([binary, cache, "1"], capture_output=True)
    if proc.returncode:
        raise ValueError(f"benchmark exited with status {proc.returncode}")
    try:
        fixture, pair, summary = map(json.loads, proc.stdout.splitlines())
    except ValueError:
        raise ValueError("expected three JSONL records") from None
    if fixture != {"type": "fixture", **FIXTURE, "warmup_pairs": 1, "runs": 1}:
        raise ValueError("unexpected fixture or warmup settings")
    if (not isinstance(pair, dict) or pair.get("type") != "pair" or pair.get("pair") != 1
            or pair.get("first") != "reencode" or pair.get("digest") != FIXTURE["digest"]):
        raise ValueError("unexpected pair or digest")
    if not isinstance(summary, dict) or summary.get("type") != "median":
        raise ValueError("missing process median")
    for mode in ("reencode", "retained"):
        total, blocks, envelopes = (pair.get(f"{mode}_{part}")
                                    for part in ("seconds", "blocks", "envelopes"))
        if not all(type(x) in (int, float) and math.isfinite(x) and x > 0
                   for x in (total, blocks, envelopes)):
            raise ValueError(f"invalid {mode} timings")
        # The benchmark prints ten significant digits per field.
        if (not math.isclose(total, blocks + envelopes, rel_tol=5e-9)
                or summary.get(f"{mode}_seconds") != total):
            raise ValueError(f"inconsistent {mode} timings")
    ratio = pair.get("speedup")
    if (type(ratio) not in (int, float) or summary.get("speedup") != ratio
            or not math.isclose(ratio, pair["reencode_seconds"] / pair["retained_seconds"],
                                rel_tol=5e-9)):
        raise ValueError("inconsistent process speedup")
    return {key: pair[key] for key in METRICS}


def emit(record):
    print(json.dumps(record, allow_nan=False), flush=True)


def compare(args):
    binaries = {"before": args.before.absolute(), "after": args.after.absolute()}
    if binaries["before"].samefile(binaries["after"]):
        raise ValueError("provide two separate benchmark executables")
    hashes = {name: digest(path) for name, path in binaries.items()}
    samples = {name: [] for name in binaries}
    for pair in range(args.pairs + 1):
        order = ("before", "after") if pair % 2 else ("after", "before")
        values = {}
        for name in order:
            try:
                values[name] = sample(binaries[name], args.cache)
            except ValueError as e:
                raise ValueError(f"pair {pair}, {name}: {e}") from None
        if pair == 0:
            emit({"type": "fixture", **FIXTURE, "machine": platform.machine(),
                  "system": platform.system(), "exe_sha256": hashes, "pairs": args.pairs,
                  "warmup_pairs": 1, "warmup_order": order, "process_warmup_pairs": 1,
                  "process_runs": 1})
            continue
        for name in binaries:
            samples[name].append(values[name])
        emit({"type": "pair", "pair": pair, "order": order, **values})

    if any(digest(path) != hashes[name] for name, path in binaries.items()):
        raise ValueError("an executable changed during the comparison")
    medians = {name: {key: median(row[key] for row in rows) for key in METRICS}
               for name, rows in samples.items()}
    emit({"type": "median", **medians,
          "speedup": medians["before"]["retained_seconds"] / medians["after"]["retained_seconds"]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path, metavar="BEFORE")
    parser.add_argument("after", type=Path, metavar="AFTER")
    parser.add_argument("cache", type=Path, metavar="CACHE")
    parser.add_argument("--pairs", type=int, default=7, help="measured pairs after warmup (default 7)")
    args = parser.parse_args()
    if args.pairs < 1:
        parser.error("--pairs must be positive")
    try:
        compare(args)
    except OSError as e:
        parser.exit(1, f"benchmark I/O error: {e.strerror}\n")
    except ValueError as e:
        parser.exit(1, f"{e}\n")


if __name__ == "__main__":
    main()
