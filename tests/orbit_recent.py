#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay Orb slots 7777–7936 across a restart using a copy of a peer-synced EL."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from orbit import BEACON, CONFIG, CONFIG_SHA, EL_GENESIS, fetch, require
from orbit_engine import GENESIS_SHA, GENESIS_URL, server

# Captured public commitments. The terminal state of each leg is also compared
# byte for byte and becomes the local input to the next leg.
START = "0x992dee18c3f6c7821035df5c37e3e9ac58060bde12cfcf9ab0221465ac3739ca"
SNAPSHOT = "0x03289134c925b735fc48e59a326d897c0374f60fa485a87e2891d8146a074768"
LEGS = [
    (7776, 7904, "0xd41b364c8317dd4cbd984be5a867c8d4a673cbb89a6d0fc400635843cc80c45b",
     "0xa67e5182035fabc26c5fa6b60e388d3847382fe6d57897c03becaf632c76b6a9", 7477, 7412),
    (7904, 7936, "0x90796970de9b62a4b8a4e192d1dbb1406ef821ba6b6719e64ca1861eb20c5f8e",
     "0xc3e35c8e0b76c7fa5b95f423e6d6c3686ee368ee8c0784797f20510485073a95", 7508, 7444),
]
SLOTS = sorted(set(range(7777, 7937)) - {7802, 7921})


def capture(folder, offline):
    for sub in ("blocks", "envelopes"):
        (folder / sub).mkdir(parents=True, exist_ok=True)
    genesis, config = folder / "genesis.json", folder / "config.yaml"
    jobs = [(GENESIS_URL, genesis), (CONFIG + "/config.yaml", config)]
    for slot in (7776, 7904, 7936):
        jobs.append((f"{BEACON}/v2/debug/beacon/states/{slot}", folder / f"{slot}-state.ssz"))
    for slot in SLOTS:
        jobs.append((f"{BEACON}/v2/beacon/blocks/{slot}", folder / f"blocks/{slot}.ssz"))
        if slot != 7839:  # the next block did not select this bid
            jobs.append((f"{BEACON}/v1/beacon/execution_payload_envelopes/{slot}",
                         folder / f"envelopes/{slot}.ssz"))
    if not offline:
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(fetch, jobs))
    for _, file in jobs:
        require(file.is_file() and file.stat().st_size, f"missing input {file}")
    for file, expected in ((genesis, GENESIS_SHA), (config, CONFIG_SHA)):
        require(sha256(file.read_bytes()).hexdigest() == expected, f"wrong config {file}")
    return genesis, config


def copy_database(src, target):
    # Never start the Engine on the supplied DB. Require a closed, checkpointed
    # snapshot. Reject changes during the copy, including new SQLite sidecars.
    def stable():
        for suffix in ("-wal", "-journal"):
            sidecar = src.with_name(src.name + suffix)
            require(not sidecar.exists() or sidecar.stat().st_size == 0,
                    f"expected a closed SQLite snapshot without a pending {suffix}")
        info = src.stat()
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    before = stable()
    if sys.platform != "darwin" or subprocess.run(["cp", "-c", src, target]).returncode:
        shutil.copyfile(src, target)
    require(stable() == before and target.stat().st_size == before[2], "database changed during copy")


def run(args, tmp):
    genesis, config = capture(args.cache, args.offline)
    db = tmp / "execution"
    db.mkdir()
    copy_database(args.snapshot.resolve(), db / "chain.sqlite")
    state, state_root = args.cache / "7776-state.ssz", START
    trace = []
    latest = 7424
    expected_labels = None

    def check_labels(read):
        for label, height in expected_labels.items():
            block = read(label)
            require(int(block["number"], 16) == height and
                    block["hash"] == trace[height - 7352][3], f"incorrect EL {label}")

    for start, stop, tip, post, end_height, final_height in LEGS:
        with server(args, db, genesis) as (engine, read):
            if expected_labels is None:
                require(read("0x0")["hash"] == EL_GENESIS and read("latest")["hash"] == SNAPSHOT,
                        "expected peer snapshot through Orb execution block 7424")
            else:
                check_labels(read)
            slots = [i for i in SLOTS if start < i <= stop]
            dest = tmp / f"{stop}.ssz"
            cmd = [args.beacon, "blocks", "--config", config, "--threads", str(args.jobs),
                   "--state-root", state_root, "--target-root", tip, "--out", dest,
                   "--payload-dir", args.cache / "envelopes", "--archive-dir", tmp / "archive",
                   "--trace-payloads", "--quiet", "--bogota-time", "0", "--update-forkchoice",
                   *engine, state, *[args.cache / f"blocks/{i}.ssz" for i in slots]]
            output = subprocess.check_output(cmd, text=True, timeout=480).splitlines()
            require("state_root " + post in output and "block_root " + tip in output and
                    dest.read_bytes() == (args.cache / f"{stop}-state.ssz").read_bytes(),
                    "wrong checkpoint")
            rows = [line.split() for line in output if line.startswith("payload ")]
            require([int(row[1]) for row in rows] == [i for i in slots if i != 7839],
                    "missing or extra payload")
            for row in rows:
                require(int(row[2]) == 7352 + len(trace) and
                        (not trace or row[4] == trace[-1][3]), "disconnected execution chain")
                trace.append(row)
            expected_labels = {"latest": end_height, "safe": final_height, "finalized": final_height}
            check_labels(read)
            print(f"Slot {stop} matched, {len(slots)} blocks, {len(rows)} payloads, "
                  f"{end_height - latest} new, EL head {end_height}, finalized {final_height}",
                  flush=True)
            latest, state, state_root = end_height, dest, post

    with server(args, db, genesis) as (_, read):
        check_labels(read)
        for _, slot, number, digest, parent, root, count, gas in trace:
            block = read(hex(int(number)))
            require(digest == block["hash"] and root == block["stateRoot"] and
                    parent == block["parentHash"] and int(slot) == int(block["slotNumber"], 16) and
                    int(count) == len(block["transactions"]) and int(gas) == int(block["gasUsed"], 16),
                    f"wrong execution record {number}")
    print("Verified", len(trace), "persisted records and", sum(int(r[6]) for r in trace),
          "transactions after both restarts")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("snapshot", type=Path, help="closed eth-cpp chain.sqlite at block 7424")
    parser.add_argument("--cache", type=Path, default=Path("build/orb-recent"))
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--jobs", type=int, choices=range(1, 65), default=6)
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
