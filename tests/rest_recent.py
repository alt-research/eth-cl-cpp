#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check recent roots against raw SSZ from the signed Fulu witness interval."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from upstream_rest import request, require, serve


REPORT = Path(__file__).resolve().parents[1] / "docs/results/mainnet-15985728-witness.json"
HISTORY = 8192


def check(binary, checkpoint):
    record = json.loads(REPORT.read_bytes())
    start, end = record["start"], record["end"]
    first, last = start["slot"], end["slot"]
    # Fulu mainnet fixed section through latest_block_header, then two
    # Vector[Root, SLOTS_PER_HISTORICAL_ROOT] fields. Read only that prefix.
    with checkpoint.open("rb") as f:
        prefix = f.read(176 + 64 * HISTORY)
    require(len(prefix) == 176 + 64 * HISTORY and int.from_bytes(prefix[40:48], "little") == last,
            "expected the mainnet slot 15985728 checkpoint")

    def root(kind, slot):
        if slot == last:
            return end[kind + "_root"]
        offset = 176 + 32 * ((HISTORY if kind == "state" else 0) + slot % HISTORY)
        return "0x" + prefix[offset:offset + 32].hex()

    slots = range(first, last + 1)
    require(all(root(kind, first) == start[kind + "_root"] for kind in ("block", "state")),
            "unlinked starting checkpoint")
    history = b"".join(bytes.fromhex(root("block", s)[2:]) for s in slots)
    require(sha256(history).hexdigest() == record["history_sha256"], "block history differs")
    missed = [s for s in slots if root("block", s) == root("block", s - 1)]
    require(missed == record["skipped_slots"], "wrong missed slots")

    with serve(binary, checkpoint, state_root=end["state_root"]) as port:
        def get(kind, name, code=200):
            path = f"/eth/v1/beacon/{kind}s/{name}/root"
            status, _, obj = request(port, {"url": path})
            require(status == code, f"{path} expected {code}, got {status}")
            return obj

        status, _, result = request(port, {"url": "/eth/v1/beacon/states/head/finality_checkpoints"})
        require(status == 200, "missing checkpoint information")
        cp = result["data"]["finalized"]
        final = int(cp["epoch"]) * 32
        require(first <= final < last and cp["root"] == root("block", final), "wrong finalized boundary")
        for kind in ("state", "block"):
            get(kind, first - HISTORY, 404)
            get(kind, last + 1, 404)
            require(get(kind, "finalized")["data"]["root"] == root(kind, final), "wrong finalized root")
            for slot in slots:
                if kind == "block" and slot in missed:
                    get(kind, slot, 404)
                    continue
                value = root(kind, slot)
                expected = {"data": {"root": value}, "execution_optimistic": True,
                            "finalized": slot <= final}
                require(get(kind, slot) == expected and get(kind, value) == expected,
                        f"wrong {kind} root or flags at {slot}")
    print(f"Fulu {first}..{last} checked {len(slots)} states, {len(slots)-len(missed)} blocks, "
          f"{len(missed)} missed slots and finalized boundary {final}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("checkpoint", type=Path)
    options = parser.parse_args()
    check(options.binary, options.checkpoint)
