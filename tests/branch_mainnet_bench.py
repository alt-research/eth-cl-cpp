#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare two beacon-forks builds on one or two consecutive signed Fulu blocks."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from resource import getrusage, RUSAGE_CHILDREN
from statistics import median
import tempfile

from branch_bench import sample
from libp2p_mesh_mainnet import ANCHOR, CHILD, POST, SECOND, SECOND_POST, STATE, checked
from orbit import require


def anchor_votes(child):
    # Inspect only the pinned Fulu fixture. Other branches are absent from
    # this one-block store, so their votes cannot exercise committee lookup.
    def offset(data, pos=0):
        return int.from_bytes(data[pos:pos + 4], "little")

    signed = child.read_bytes()
    block = signed[offset(signed):]
    body = block[offset(block, 80):]
    votes = body[offset(body, 208):offset(body, 212)]
    offsets = [offset(votes, i) for i in range(0, offset(votes), 4)] + [len(votes)]
    anchor = bytes.fromhex(ANCHOR[2:])
    participants = []
    for lo, hi in zip(offsets, offsets[1:]):
        vote = votes[lo:hi]
        if vote[20:52] == vote[100:132] == anchor:
            # Count the set bits except the bitlist delimiter.
            participants.append(bin(int.from_bytes(vote[offset(vote):], "little")).count("1") - 1)
    require(participants and min(participants) > 0, "no votes for the anchor")
    return participants


def run(args, events):
    config = checked(args.config, "018d5589e77de9732a03aa82f52ad8a62d19032c4cc7e134fc28b2cd604f3ed5")
    state = checked(args.state, "91de0d6bbbc43f55d2744bf597567d7e81a6f2ff8951dbddf7968a6f225a8a4c")
    anchor = checked(args.first / "blocks/00000000000015982656.ssz",
                     "3b5e62a2ca1acb5dc7d85000454c469f3843e8cc125da260d3b27d9dd3126670")
    child = checked(args.second / "blocks/00000000000015982657.ssz",
                    "7caba89f7a0ff6fc1ae37372c99aeaa1acfb23a9685395ba50ed1c23a4df8c9c")
    expected = [(ANCHOR, STATE), (CHILD, POST)]
    lines = ["15982656 0 observe_head", f"15982657 0 block {child}", "15982657 4000 observe_head"]
    if args.two_blocks:
        second = checked(args.second / "blocks/00000000000015982658.ssz",
                         "b22e846577b7ebdbff7ecfcff5860bafd35817a38a7cab78fbc81ae49a6fd7b9")
        lines.extend([f"15982658 0 block {second}", "15982658 4000 observe_head"])
        expected.append((SECOND, SECOND_POST))
    events.write_text("\n".join(lines) + "\n")
    head, post = expected[-1]
    cmd = ["--config", config, "--events", events, "--anchor-state-root", STATE, "--anchor-block", anchor,
           "--target-block-root", head, "--target-state-root", post, "--assume-available", "--consensus-only", state]
    members = anchor_votes(child)
    binaries = dict(before=args.before.resolve(), after=args.after.resolve())
    samples = {key: [] for key in binaries}
    trace = None
    for pair in range(args.pairs + 1):
        row = {}
        for key in list(binaries)[::1 if pair % 2 else -1]:
            start = getrusage(RUSAGE_CHILDREN)
            data, values = sample(binaries[key], cmd)
            end = getrusage(RUSAGE_CHILDREN)
            values["cpu_s"] = (end.ru_utime - start.ru_utime) + (end.ru_stime - start.ru_stime)
            if trace is None:
                observations = list(map(json.loads, data.splitlines()))
                require(len(observations) == len(expected), "wrong observation count")
                for n, (obs, (head, root)) in enumerate(zip(observations, expected)):
                    require(obs["slot"] == obs["head_slot"] == 15982656 + n and obs["head"] == head and
                            obs["state"] == root and obs["verified"] is (n == len(expected) - 1)
                            and obs["availability"] == "assumed"
                            and obs["execution_mode"] == "consensus_only" and "mesh_blocks" not in obs, obs)
                trace = data
                print(json.dumps(dict(case="fulu_included_votes", cpus=sorted(os.sched_getaffinity(0)),
                                      observations=observations, anchor_participants=members,
                                      trace=sha256(data).hexdigest(),
                                      binaries={k: sha256(v.read_bytes()).hexdigest()
                                                for k, v in binaries.items()})), flush=True)
            require(data == trace, f"{key} observation mismatch in pair {pair}")
            if pair:
                samples[key].append(values)
                row[key] = values
        if pair:
            print(json.dumps(dict(pair=pair, **row)), flush=True)
    print(json.dumps({"medians": {k: {f: median(r[f] for r in rows) for f in rows[0]}
                                  for k, rows in samples.items()}}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after", "config", "state", "first", "second"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--pairs", type=int, default=4)
    parser.add_argument("--two-blocks", action="store_true", help="exercise consecutive block imports")
    args = parser.parse_args()
    if args.pairs < 1 or not hasattr(os, "sched_getaffinity"):
        parser.error("need a positive pair count on Linux")
    with tempfile.TemporaryDirectory() as tmp:
        run(args, Path(tmp) / "events")
