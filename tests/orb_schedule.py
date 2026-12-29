#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare single-validator public schedules with independent Orb duty captures."""
import argparse
import json
from pathlib import Path
import subprocess

from orbit import require


def run(args):
    def load(source, name):
        return json.loads((source / (name + ".json")).read_bytes())

    def check(source, index, reject=False):
        cmd = [args.binary, "schedule", source / "config.yaml", str(index), "--fixture", source]
        row = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
        if reject:
            require(row.returncode == 1 and not row.stdout and
                    any(x in row.stderr for x in ("bad decimal field", "unknown validator index")),
                    f"wrong rejection for {index} {row.stderr}")
            return
        require(row.returncode == 0, row.stderr)
        data = json.loads(row.stdout)
        header = load(source, "head")["data"]["header"]["message"]
        epoch = int(header["slot"]) // 32
        require(data["head_slot"] == int(header["slot"]) and data["state_root"] == header["state_root"]
                and data["validator_index"] == int(index), "wrong head or validator")
        require([x["epoch"] for x in data["epochs"]] == [epoch, epoch + 1], "wrong epochs")
        require(data["activation_time"] == 1798466460 + data["activation_epoch"] * 384,
                "incorrect activation time")
        return data

    for offset, source in enumerate([args.snapshot, args.next]):
        duties = load(source, "duties")
        for observed in duties["data"][:3]:
            result = check(source, observed["validator_index"])
            expected = {k: int(v) for k, v in observed.items() if k not in ("validator_index", "pubkey")}
            epoch = result["epochs"][offset]
            require(epoch["active"] and result["pubkey"] == observed["pubkey"] and
                    epoch["attestation"] == expected and epoch["decision_root"] == duties["dependent_root"],
                    "unexpected attester schedule")

    proposers = load(args.snapshot, "proposers")["data"]
    index = proposers[0]["validator_index"]
    proposer = check(args.snapshot, index)
    require(proposer["pubkey"] == proposers[0]["pubkey"] and
            proposer["epochs"][0]["proposer_slots"] ==
            sorted(int(d["slot"]) for d in proposers if d["validator_index"] == index),
            "unexpected proposer schedule")

    ptc = load(args.ptc, "ptc")["data"]
    index = ptc["validators"][0]
    member = check(args.ptc, index)
    seats = [{"slot": int(ptc["slot"]), "seat": i}
             for i, key in enumerate(ptc["validators"]) if key == index]
    require(member["epochs"][0]["ptc"] == seats, "unexpected PTC positions")
    for bad in ("-1", "00", "1e4", "18446744073709551616", "18446744073709551615"):
        check(args.ptc, bad, reject=True)
    print("Matched Orb attester, next-epoch, proposer and ordered PTC schedules, 5 rejections")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "snapshot", "next", "ptc"):
        parser.add_argument(name, type=Path)
    run(parser.parse_args())
