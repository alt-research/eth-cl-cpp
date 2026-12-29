#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify a saved Orb validator lookahead schedule. Network use requires --capture."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from orb_attester import changed, check_fixtures
from orb_snapshot import fetch

BASE = ("genesis.json", "contract.json", "head.json", "sync.json", "state.ssz")


def capture(binary, source, out):
    if out.exists():
        raise ValueError("choose a new output folder")
    config = source / "config.yaml"
    subprocess.run([binary, "audit", config, "--fixture", source], check=True, timeout=30)
    slot = int(json.loads((source / "head.json").read_bytes())["data"]["header"]["message"]["slot"])
    epoch = slot // 32 + 1
    out.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        folder = Path(tmp) / "next"
        folder.mkdir()
        for name in (*BASE, "config.yaml"):
            (folder / name).write_bytes((source / name).read_bytes())
        committees = fetch(folder, "committees.json",
                           f"v1/beacon/states/{slot}/committees?epoch={epoch}")
        ids = sorted({v for row in committees["data"] for v in row["validators"]}, key=int)
        fetch(folder, "duties.json", f"v1/validator/duties/attester/{epoch}", ids)
        subprocess.run([binary, "next", folder / "config.yaml", "--fixture", folder],
                       check=True, timeout=30)
        folder.rename(out)


def run(binary, source):
    originals = {f: (source / f).read_bytes() for f in (*BASE, "committees.json", "duties.json")}
    duties = json.loads(originals["duties.json"])
    committees = json.loads(originals["committees.json"])["data"]
    head = json.loads(originals["head.json"])["data"]
    slot = int(head["header"]["message"]["slot"])
    epoch = slot // 32 + 1
    members = sum(len(row["validators"]) for row in committees)
    expected = (f"head {slot} epoch {epoch} validators {members} matched_duties {members}\n"
                f"verified next epoch {epoch} committees {len(committees)} members {members} "
                f"dependent_root {duties['dependent_root']}")
    cases = []

    def mutate(name, *path, new=None):
        doc = json.loads(originals[name])
        target = doc
        for part in path[:-1]:
            target = target[part]
        field = path[-1]
        target[field] = changed(target[field]) if new is None else new
        label = ".".join(map(str, [name, *path]))
        cases.append((label, {name: json.dumps(doc).encode()}))

    mutate("head.json", "data", "canonical")
    mutate("committees.json", "execution_optimistic")
    mutate("committees.json", "data", 0, "slot", new=str(slot))
    mutate("committees.json", "data", 0, "index")
    mutate("committees.json", "data", 0, "validators", 0)
    mutate("committees.json", "data", new=committees[:-1])
    mutate("committees.json", "data", new=committees[:-1] + committees[:1])
    mutate("duties.json", "execution_optimistic")
    mutate("duties.json", "dependent_root")
    mutate("duties.json", "dependent_root", new=head["root"])
    for field in ("validator_index", "pubkey", "slot", "committee_index",
                  "committee_length", "committees_at_slot", "validator_committee_index"):
        mutate("duties.json", "data", 0, field)
    rows = duties["data"]
    mutate("duties.json", "data", 0, "slot", new=str(int(rows[0]["slot"]) - 32))
    mutate("duties.json", "data", -1, "slot", new=str(int(rows[-1]["slot"]) + 32))
    mutate("duties.json", "data", new=rows[:-1])
    mutate("duties.json", "data", new=rows[:-1] + rows[:1])
    cases.append(("truncated duty list", {"duties.json": b'{"data":['}))
    checked = check_fixtures(binary, source / "config.yaml", "next", originals, cases, expected)
    print(f"Orb next-epoch audit passed, {checked} altered fixtures rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("source", type=Path)
    parser.add_argument("--capture", type=Path, metavar="NEW_FOLDER",
                        help="fetch next-epoch data for a public orb_snapshot.py capture")
    args = parser.parse_args()
    if args.capture:
        capture(args.binary, args.source, args.capture)
    run(args.binary, args.capture or args.source)
