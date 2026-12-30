#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare public schedules with Orb duty captures and raw Izar participation bytes."""
import argparse
from functools import lru_cache
import json
from pathlib import Path
from struct import unpack_from
import subprocess

from orbit import require


@lru_cache(maxsize=3)
def participation(source):
    state = (source / "state.ssz").read_bytes()
    # Izar BeaconState, mainnet preset. Progressive-container gaps have
    # no serialized bytes. The fixed prefix ends with Fork and BeaconBlockHeader.
    prefix = 8 + 32 + 8 + (4 + 4 + 8) + (8 + 8 + 3 * 32)
    lists = prefix + 2 * 8192 * 32  # block_roots, state_roots
    # Three offsets for historical_roots, validators and balances, followed
    # by the fixed randao_mixes and slashings vectors.
    flags = lists + 3 * 4 + 65536 * 32 + 8192 * 8
    # Two participation offsets, four justification bits and three Checkpoints.
    scores = flags + 2 * 4 + 1 + 3 * (8 + 32)
    require(len(state) >= scores + 4, "short Izar state")
    slot, = unpack_from("<Q", state, 8 + 32)
    balances, = unpack_from("<I", state, lists + 2 * 4)
    previous, current = unpack_from("<II", state, flags)
    inactivity, = unpack_from("<I", state, scores)
    count = current - previous
    require(scores < balances < previous < current < inactivity <= len(state)
            and previous - balances == 8 * count and inactivity - current == count,
            "Izar balances and participation lengths disagree")
    epoch = slot // 32
    rows = [(epoch - 1, state[previous:current])] if epoch else []
    # The last variable-size field is a ring of three AttestingSet values.
    # Its offset precedes the fixed core_entry_balance in the state prefix.
    fixed, = unpack_from("<I", state, lists)
    start, = unpack_from("<I", state, fixed - 12)
    sets = state[start:]
    offsets = [*unpack_from("<III", sets), len(sets)]
    membership = {}
    for i in range(3):
        record = sets[offsets[i]:offsets[i + 1]]
        e, core, orbit, candidates = unpack_from("<QIIQ", record)
        require(e % 3 == i and core == 24 and core <= orbit <= len(record)
                and orbit % 8 == len(record) % 8 == 0, "invalid attesting set")
        a = set(unpack_from(f"<{(orbit - core) // 8}Q", record, core))
        b = set(unpack_from(f"<{(len(record) - orbit) // 8}Q", record, orbit))
        require(not a.intersection(b) and len(a) + len(b) == (len(record) - core) // 8
                and len(b) <= candidates <= count, "invalid member lists")
        membership[e] = a, b, candidates
    return slot, rows + [(epoch, state[current:inactivity])], membership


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
        slot, rows, membership = participation(source)
        require(slot == int(header["slot"]), "SSZ slot differs from captured header")
        def selection(e):
            core, orbit, candidates = membership[e]
            group = "core" if int(index) in core else "orbit" if int(index) in orbit else None
            return dict(member=group, core_size=len(core), orbit_size=len(orbit),
                        orbit_candidate_count=candidates)

        expected = []
        for at, values in rows:
            flags = values[int(index)]
            expected.append(dict(epoch=at, selection=selection(at), flags=flags, timely_source=bool(flags & 1),
                                 timely_target=bool(flags & 2), timely_head=bool(flags & 4)))
        actual = data.get("participation")
        # JSON booleans and integers can compare equal in Python.
        require(actual == expected and all(type(row[k]) is type(v) for row, want in zip(actual, expected)
                                           for k, v in want.items()),
                f"wrong participation at slot {slot} for validator {index}: {actual} vs {expected}")
        require([x["epoch"] for x in data["epochs"]] == [epoch, epoch + 1], "wrong epochs")
        for x in data["epochs"]:
            selected = selection(x["epoch"])
            require(x["selection"] == selected and
                    (x["attestation"] is None) == (selected["member"] is None),
                    "committee and raw attesting set disagree")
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

    slot, rows, membership = participation(args.snapshot)
    core, orbit, _ = membership[slot // 32]
    unassigned = next(i for i in range(len(rows[-1][1])) if i not in core and i not in orbit)
    for index in (min(core), min(orbit), unassigned):
        check(args.snapshot, str(index))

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
    print("Matched Orb schedules, ordered PTC seats, raw SSZ selection and participation, 5 rejections")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "snapshot", "next", "ptc"):
        parser.add_argument(name, type=Path)
    run(parser.parse_args())
