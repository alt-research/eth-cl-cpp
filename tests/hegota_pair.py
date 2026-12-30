#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Pair the C++ clients from Hegotá devnet 1 genesis and check each execution restart."""
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from hegota_checkpoints import REPORT, checkpoints, digest
from orbit import require
from orbit_engine import server

SOURCE = "https://beacon.hegota-devnet-1.ethpandaops.io"
EL_GENESIS = "405a95f387c2381e54e4a0b8eb4b40408d9baec1e5c61c7f66a71877859064e1"
EL_HASH = "0x7dac4ac0870055e4944c45803ed0fedfb860324968dba9300bdc84a7cf2c94a4"
SETUP = "d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7"
BOGOTA = 1798564140  # Beacon genesis + 640 slots of 12 seconds


def labels(get_block):
    out = {}
    for tag in ("latest", "safe", "finalized"):
        block = get_block(tag, allow_unset=True)
        out[tag] = None if block is None else [int(block["number"], 16), block["hash"]]
    return out


def run(args, tmp):
    require(digest(args.genesis) == EL_GENESIS and digest(args.setup) == SETUP,
            "wrong Hegotá execution genesis or trusted setup")
    rows = checkpoints(args)
    require(rows[0]["end"] == 0, "a new Engine requires Beacon genesis")
    args.output.mkdir(mode=0o700)
    db = tmp / "db"
    state = args.state
    previous = dict(latest=[0, EL_HASH], safe=None, finalized=None)
    for a, b in zip(rows, rows[1:]):
        end = b["end"]
        dest = args.output / f"{end}.ssz"
        with server(args, db, args.genesis, orbit=False) as (engine, read):
            require(labels(read) == previous, f"unexpected Engine head before {end}")
            cmd = [args.beacon, "follow", "--config", args.config, "--state-root", a["state"],
                   "--source", SOURCE, "--by-root", "--finalized-slot", str(end),
                   "--threads", str(args.jobs), "--prefetch-ancestry", "4", "--prefetch-envelopes", "2",
                   "--retry-root-reads", "--retry-envelopes", "--require-columns", args.setup,
                   "--prefetch-columns", "2", "--bogota-time", str(BOGOTA), "--update-forkchoice",
                   "--forkchoice-timeout-ms", "180000", "--archive-dir", args.output / "archive",
                   "--out", dest, "--trace-payloads", *engine, state]
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                  timeout=1200)
            (args.output / f"{end}.log").write_text(proc.stdout)
            require(proc.returncode == 0, proc.stdout[-600:])
            log = proc.stdout.splitlines()
            require(digest(dest) == b["sha256"] and f'state_root {b["state"]}' in log and
                    f'block_root {b["block"]}' in log and
                    f'blocks {b["blocks"]} envelopes {b["envelopes"]} engine enabled' in log,
                    f"wrong paired checkpoint at {end}")
            cols = [line.split() for line in log if line.startswith("verified_columns ")]
            require(all(row[4] == "64" for row in cols) and 64 * len(cols) == b["columns"]
                    and 64 * sum(int(row[6]) for row in cols) == b["cell_proofs"],
                    f"wrong data availability checks at {end}")
            previous = labels(read)
            require(previous == b["labels"], f"wrong Engine head at {end}")
        with server(args, db, args.genesis, orbit=False) as (_, read):
            require(labels(read) == previous, f"restart changed execution labels at {end}")
        print(f'Checked slot {end}, execution height {previous["latest"][0]} and restart', flush=True)
        state = dest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("execution", type=Path)
    for name in ("config", "state", "genesis", "setup", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--report", type=Path, default=REPORT)
    parser.add_argument("--through", type=int, default=64, help="end at this recorded checkpoint")
    parser.add_argument("--jobs", type=int, default=4, choices=range(1, 65))
    with TemporaryDirectory() as directory:
        run(parser.parse_args(), Path(directory))
