#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Capture and verify a pair of public Orb slots. Never accesses a validator directory."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

from orbit import BEACON, CONFIG, CONFIG_SHA, require


def fetch(folder, name, route, post=None):
    binary = name.endswith(".ssz")
    url = route if route == CONFIG + "/config.yaml" else BEACON + "/" + route
    cmd = ["curl", "-fsS", "--max-time", "25",
           "-H", "Accept: application/" + ("octet-stream" if binary else "json")]
    if post is not None:
        cmd += ["-H", "Content-Type: application/json", "--data", json.dumps(post)]
    data = subprocess.check_output([*cmd, url])
    (folder / name).write_bytes(data)
    if name.endswith(".json"):
        return json.loads(data)
    return data


def wait(until):
    time.sleep(max(0, until - time.time()))


def capture(binary, folder):
    config = fetch(folder, "config.yaml", CONFIG + "/config.yaml")
    require(hashlib.sha256(config).hexdigest() == CONFIG_SHA, "wrong Orb configuration")
    genesis = fetch(folder, "genesis.json", "v1/beacon/genesis")["data"]
    launch = int(genesis["genesis_time"])
    require(launch == 1798466460, "wrong genesis time")
    fetch(folder, "contract.json", "v1/config/deposit_contract")

    for _ in range(3):
        slot = int((time.time() - launch + 9) // 12)
        epoch, start = slot // 32, launch + slot * 12
        wait(start + 3)
        head = fetch(folder, "head.json", "v1/beacon/headers/head")["data"]
        if int(head["header"]["message"]["slot"]) != slot:
            continue
        fetch(folder, "sync.json", "v1/node/syncing")
        with ThreadPoolExecutor(4) as pool:
            tasks = [
                pool.submit(fetch, folder, "state.ssz", f"v2/debug/beacon/states/{slot}"),
                pool.submit(fetch, folder, "committees.json",
                            f"v1/beacon/states/{slot}/committees?epoch={epoch}"),
                pool.submit(fetch, folder, "proposers.json", f"v1/validator/duties/proposer/{epoch}"),
                pool.submit(fetch, folder, "duties.json", f"v1/validator/duties/attester/{epoch}",
                            list(map(str, range(128)))),
            ]
            wait(start + 15)
            child = fetch(folder, "child.json", "v1/beacon/headers/head")["data"]
            msg = child["header"]["message"]
            if int(msg["slot"]) != slot + 1 or msg["parent_root"] != head["root"]:
                continue
            fetch(folder, "child-sync.json", "v1/node/syncing")
            fetch(folder, "attestation.json",
                  f"v1/validator/attestation_data?committee_index=0&slot={slot+1}")
            fetch(folder, "block.ssz", "v2/beacon/blocks/" + child["root"])
            for job in tasks:
                job.result()
        for mode in ("audit", "probe"):
            subprocess.run([binary, mode, folder / "config.yaml", "--fixture", folder],
                           check=True, timeout=30)
        if not tasks[-1].result()["data"]:
            print("No sampled attesters this epoch. Capture another epoch for attester mutations.")
        return
    raise RuntimeError("no recent consecutive blocks, retry when the chain advances")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path, help="new folder for public API responses")
    args = parser.parse_args()
    require(not args.output.exists(), "choose a new output directory")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        snapshot = Path(tmp) / "snapshot"
        snapshot.mkdir()
        capture(args.binary.resolve(), snapshot)
        snapshot.rename(args.output)
