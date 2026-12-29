#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline PTC tests against signed spec messages and an anchored Orb block archive."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, HEAD, SLOTS, STATE, require


def run(binary, vectors, cache):
    def invoke(*args, error=None):
        result = subprocess.run([binary, *args], capture_output=True, text=True, timeout=180)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("ptc-pool-test: ") and error in result.stderr,
                    f"expected {error}, got {result.stdout} {result.stderr}")
            return
        require(result.returncode == 0 and not result.stderr, result.stderr)
        return result.stdout

    if vectors:
        report = invoke(vectors)
        require(report == "minimal cases 34 accepted 93 rejected 8 ignored 7 replaced_seats 3 "
                          "repeated_assignment 1 status_pairs 4\n"
                          "mainnet cases 34 accepted 327 rejected 8 ignored 7 replaced_seats 6 "
                          "repeated_assignment 1 status_pairs 4\n", report)
        print(report, end="")
    if not cache:
        return

    config, state = (cache / "cl" / name for name in ("config.yaml", "genesis.ssz"))
    for path, digest in ((config, CONFIG_SHA), (state, GENESIS_SHA)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"wrong capture file {path}")
    blocks = [cache / "blocks" / f"{slot}.ssz" for slot in SLOTS]
    args = ["--orb", config, state]
    report = invoke(*args, GENESIS, *blocks)
    require(report == f"orb blocks 177 committee_seats 5664 embedded_ptc_votes 0 head {HEAD} "
                      f"state {STATE}\n", report)
    one, two, three = blocks[:3]
    invoke(*args, HEAD, one, error="trusted parent state root mismatch")
    invoke(*args, GENESIS[:-2], one, error="expected 32-byte")
    invoke(*args, GENESIS[:-1] + "z", one, error="invalid hex")
    invoke(*args, GENESIS, one, three, error="block does not extend checkpoint")
    invoke(*args, GENESIS, one, one, error="block slot out of replay range")
    with tempfile.TemporaryDirectory() as tmp:
        corrupt = Path(tmp) / "two.ssz"
        raw = bytearray(two.read_bytes())
        raw[4] ^= 1
        corrupt.write_bytes(raw)
        invoke(*args, GENESIS, one, corrupt, error="invalid XMSS signature")
    print("Orb checked 177 signed blocks and 5664 PTC seats, no block-carried PTC votes, 6 rejections")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, help="consensus-spec-tests v1.7.3 tests folder")
    parser.add_argument("--cache", type=Path, help="pinned Orb devnet 1 capture folder")
    args = parser.parse_args()
    if not args.vectors and not args.cache:
        parser.error("supply --vectors or --cache or both")
    run(args.binary, args.vectors, args.cache)
