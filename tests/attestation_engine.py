#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare unsigned fork-choice votes with Orb history using a fresh eth-cpp."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orbit import EL_GENESIS, PAYLOADS, require
from orbit_engine import GENESIS_SHA, server


def run(args, directory):
    genesis = args.cache / "execution/genesis-spec.json"
    require(sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb EL genesis")
    database = directory / "database"
    with server(args, database, genesis) as (engine, read):
        require(read("latest")["hash"] == EL_GENESIS, "expected fresh EL genesis")
        result = subprocess.check_output([args.test, args.cache, *engine], text=True, timeout=180)
        rows = [line.split() for line in result.splitlines() if line.startswith("validated ")]
        require([int(row[1]) for row in rows] == PAYLOADS[:32] and
                "signed_vote_matches 9 Engine VALID" in result, "incomplete Engine-backed votes")
        tip = read("latest")
        require(int(tip["number"], 16) == 32 and tip["hash"] == rows[-1][2], "wrong Engine head")
    with server(args, database, genesis) as (_, read):
        require(read("latest")["hash"] == tip["hash"], "lost head on restart")
        previous = EL_GENESIS
        for height, (_, slot, expected) in enumerate(rows, start=1):
            block = read(hex(height))
            require(block["hash"] == expected and block["parentHash"] == previous,
                    f"wrong persisted branch at Orb slot {slot}")
            previous = expected
    print(result.splitlines()[-1])
    print("Verified all 32 canonical execution blocks after restart")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("test", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 65))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
