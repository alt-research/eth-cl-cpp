#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild self-bids from local Gloas and Orb signed captures. No network calls."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess

from orbit import GENESIS, HEAD, STATE, capture, require


def verify(binary, case):
    name, context, counts, head, root = case
    result = subprocess.run([binary, *context], capture_output=True, text=True, timeout=120)
    require(result.returncode == 0 and not result.stderr, f"{name} {result.stderr}")
    columns = ("blocks", "bids", "zero_recipients", "blobs", "requests", "parent_requests",
               "empty_parents", "rejected")
    stats = " ".join(f"{key} {n}" for key, n in zip(columns, counts))
    require(result.stdout == f"{stats} block_root {head} state_root {root}\n",
            f"unexpected {name} replay {result.stdout}")
    return f"{name} {stats}"


def run(args):
    config, genesis, blocks = capture(args.cache, True)
    cases = [("Orb", [config, genesis, GENESIS, args.cache / "envelopes", *blocks],
              (177, 176, 31, 1226, 0, 0, 1, 16), HEAD, STATE)]
    if args.devnet:
        data = args.devnet
        anchor = "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"
        files = [data / "blocks" / f"{slot:08d}.ssz" for slot in range(1, 40)]
        cases.append(("Gloas", [data / "config.yaml", data / "states/start.ssz", anchor,
                                data / "envelopes", *files],
                      (39, 24, 2, 282, 0, 0, 0, 17),
                      "0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e",
                      "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"))
    if args.checkpoint:
        state, archive = args.checkpoint
        anchor = "0x27f64a092a5e93381cc1cc14ff3059f38d3813e34f3c26bffaa34c6eb656d369"
        cases.append(("Orb 7815-7816", [config, state, anchor, archive / "payload",
                                        archive / "7815.ssz", archive / "7816.ssz"],
                      (2, 2, 0, 6, 0, 1, 0, 16),
                      "0xafefce6c8ebe009c9d45899e05c31b17d04bf7ea6116b5012d37d8850ab3b997",
                      "0xfeea30d54f254746ba9e13e2469d73154112d34f335fd0ff253b0638d7a1f7a2"))
    with ThreadPoolExecutor(max_workers=len(cases)) as workers:
        for line in workers.map(lambda case: verify(args.binary, case), cases):
            print(line)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    parser.add_argument("--devnet", type=Path)
    parser.add_argument("--checkpoint", type=Path, nargs=2, metavar=("STATE_7814", "ARCHIVE_DIR"))
    run(parser.parse_args())
