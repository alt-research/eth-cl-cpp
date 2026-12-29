#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare public Orb PTC assignments with the window in a saved Izar state."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from orb_attester import changed, check_fixtures
from orb_snapshot import fetch

BASE = ("head.json", "genesis.json", "sync.json", "contract.json", "state.ssz")


def capture(binary, source, out):
    """Add the two public PTC replies to a fresh, independent fixture directory."""
    if out.exists():
        raise ValueError("choose a new output folder")
    config = source / "config.yaml"
    subprocess.run([binary, "audit", config, "--fixture", source], check=True, timeout=30)
    slot = int(json.loads((source / "head.json").read_bytes())["data"]["header"]["message"]["slot"])
    committees = json.loads((source / "committees.json").read_bytes())["data"]
    ids = sorted({index for row in committees for index in row["validators"]}, key=int)
    out.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        folder = Path(tmp) / "ptc"
        folder.mkdir()
        for name in (*BASE, "config.yaml"):
            (folder / name).write_bytes((source / name).read_bytes())
        fetch(folder, "ptc.json", f"v1/beacon/states/{slot}/ptc?slot={slot}")
        fetch(folder, "ptc-duties.json", f"v1/validator/duties/ptc/{slot // 32}", ids)
        subprocess.run([binary, "ptc", folder / "config.yaml", "--fixture", folder],
                       check=True, timeout=30)
        folder.rename(out)


def run(binary, source):
    originals = {f: (source / f).read_bytes() for f in (*BASE, "ptc.json", "ptc-duties.json")}
    cases = []

    def mutate(file, *path, new=None):
        obj = json.loads(originals[file])
        target = obj
        for part in path[:-1]:
            target = target[part]
        field = path[-1]
        target[field] = changed(target[field]) if new is None else new
        cases.append((".".join(map(str, [file, *path])), {file: json.dumps(obj).encode()}))

    seats = json.loads(originals["ptc.json"])["data"]["validators"]
    duties = json.loads(originals["ptc-duties.json"])["data"]
    mutate("ptc.json", "execution_optimistic")
    mutate("ptc.json", "data", "slot")
    mutate("ptc.json", "data", "validators", 0)
    mutate("ptc.json", "data", "validators", new=seats[:-1])
    mutate("ptc.json", "data", "validators", new=seats[1:] + seats[:1])
    mutate("ptc-duties.json", "execution_optimistic")
    mutate("ptc-duties.json", "dependent_root")
    for field in ("slot", "validator_index", "pubkey"):
        mutate("ptc-duties.json", "data", 0, field)
    mutate("ptc-duties.json", "data", 0, "validator_index", new="18446744073709551616")
    mutate("ptc-duties.json", "data", 0, "slot", new="0" + duties[0]["slot"])
    mutate("ptc-duties.json", "data", new=duties[:-1])
    mutate("ptc-duties.json", "data", new=duties[:-1] + duties[:1])
    mutate("ptc-duties.json", "data", new=duties + duties[:1])
    mutate("head.json", "data", "canonical")
    mutate("head.json", "execution_optimistic")
    cases.append(("truncated duties", {"ptc-duties.json": b'{"data":'}))
    cases.append(("truncated state", {"state.ssz": originals["state.ssz"][:-1]}))
    checked = check_fixtures(binary, source / "config.yaml", "ptc", originals, cases)
    print(f"Orb PTC audit passed, {checked} altered fixtures rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("source", type=Path)
    parser.add_argument("--capture", type=Path, metavar="NEW_FOLDER",
                        help="fetch the PTC data for an existing orb_snapshot.py capture")
    args = parser.parse_args()
    if args.capture:
        capture(args.binary, args.source, args.capture)
    run(args.binary, args.capture or args.source)
