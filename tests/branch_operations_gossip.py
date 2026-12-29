#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed operations and sync committee messages with a test genesis and signed child."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import tempfile

from branch_gossip import fork_digest, topic
from branch_slashing_gossip import GENESIS, continuation, message, pinned, root, uncompressed
from orbit import require

GROUPS = {
    ("fulu", "proposer_slashing"): "cc72036fc9f7c5d2df3bbd086784aebdbb254a3a17088590e6276f45f60ea9e5",
    ("izar", "proposer_slashing"): "99f56adeb5d98a427f498e2ca2f49cc46122a077be71b688fb36b8a14a16e00c",
    ("fulu", "bls_to_execution_change"): "18295b5b853111b776a8c8bb3b949391c17d9fd7a366d9c2a273e06df0a3960e",
    ("fulu", "sync_committee_message"): "7afdf81edeae0f392624f8542ff36e803ef2c0f267a0eeb3d5744515314f050d",
    ("fulu", "sync_committee_contribution_and_proof"):
        "8afeb64fd5328e22de6bfdc19bc3b4b886bc04baef3beec8fbf1be1616cd97ca",
}


# The minimal sync committee period is 64 slots. This signed slot-126
# block extends genesis and wins the zero-weight tie over the slot-1 child.
LATE = "0xa83c14e36546a3f17fe2d852694c6f13d45474b9053f48e3eb5ab8854b230119"
LATE_STATE = "0x0661b2665ca00d2b0d77d721043e1f7671852752f117fec4c10700037925ef22"
VOTE_FIELDS = {"index", "source_epoch", "target_epoch", "target_root"}


def diagnostic(fork, name, case, verdict, i):
    if verdict == "ignore":
        slot = "future_slot" in case or "past_slot" in case
        return "gossip ignored: " + ("wrong sync slot" if slot else "duplicate gossip")
    if case == "missed_period_boundary_slot":
        if name == "sync_committee_message":
            return "not on sync committee"
        return ("invalid sync aggregator", "invalid BLS signature")[i]
    if "signature" in case or case == "reject_invalid_selection_proof":
        return "invalid XMSS signature" if fork == "izar" else "invalid BLS signature"
    if case.endswith("index_out_of_range"):
        return "there is no such validator"
    return {
        "reject_headers_identical": "two headers are the same",
        "reject_proposer_indices_not_matching": "two headers have different proposers",
        "reject_proposer_not_slashable": "a proposer can't be slashed",
        "reject_slots_not_matching": "two headers are for different slots",
        "reject_not_bls_credentials": "a validator has a withdrawal address already",
        "reject_pubkey_mismatch": "a key doesn't belong to a validator's credentials",
        "reject_wrong_subnet": "not on sync committee",
        "reject_aggregator_not_in_subcommittee": "invalid sync aggregator",
        "reject_invalid_subcommittee_index": "invalid sync subnet",
        "reject_no_participants": "no contributors",
    }[case]


def timeline(initial, packets, end):
    # Keep the authenticated observations at every slot. The slot-1 head
    # becomes too old to prepare a vote after a further 64 empty slots.
    events = [*initial, *packets]
    for s in range(1, end + 1):
        op = "observe_head" if 65 < s < 126 else "observe"
        events.append(f"{s} 5999 {op}")
    return sorted(events, key=lambda line: tuple(map(int, line.split()[:2])))


def run(args, tmp, fork, name, sha):
    base = args.vectors / "minimal" / fork
    group = base / "networking" / ("gossip_" + name) / "pyspec_tests"
    folders = sorted(group.glob("gossip_" + name + "__*"))
    paths = [p for folder in folders
             for p in (folder / "meta.yaml", folder / "config.yaml", *folder.glob("*.ssz_snappy"))]
    require(pinned(paths, group) == sha, f"changed {group} inputs")
    anchor = group / ("gossip_" + name + "__valid")
    state = anchor / "state.ssz_snappy"
    raw = uncompressed(state.read_bytes())
    digest = fork_digest(raw[52:56], raw[8:40], 0, 9)
    first, expected = continuation(base, fork, state)

    def invoke(folder, lines, target, error=None):
        genesis, = (p for p in folder.glob("block_*.ssz_snappy") if message(p)[:8] == bytes(8))
        trusted = root(message(genesis)[48:80])
        log = tmp / "events"
        log.write_text("\n".join(lines) + "\n")
        cmd = [args.binary, "--config", folder / "config.yaml", "--events", log,
               "--genesis-state-root", trusted, "--target-block-root", target["head"],
               "--target-state-root", target["state"], "--assume-available", "--assume-valid",
               folder / "state.ssz_snappy"]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.strip() == "beacon-forks: " + error, f"{folder} {error} {result.stderr}")
            return
        require(trusted == GENESIS[fork] and result.returncode == 0, f"{folder} {result.stderr}")
        return [json.loads(s) for s in result.stdout.splitlines()]

    def control(folder, initial, end, target):
        lines = timeline(initial, [], end)
        rows = invoke(folder, lines, target)
        require(len(rows) == end and rows[0] == dict(expected, verified=end == 1), "wrong first head")
        for slot, row in enumerate(rows, 1):
            suppressed = 65 < slot < 126
            choice = expected if slot < 126 else target
            require(row["slot"] == slot and row["verified"] is (slot == end) and
                    row["head"] == choice["head"] and row["state"] == choice["state"] and
                    row["head_slot"] == (1 if slot < 126 else 126) and
                    VOTE_FIELDS.intersection(row) == (set() if suppressed else VOTE_FIELDS),
                    f"wrong observation {row}")
        if end == 127:
            stale = [line.replace("observe_head", "observe") for line in lines]
            invoke(folder, stale, target, "attestation head outside history")
        return rows

    totals = Counter()
    for folder in folders:
        case = folder.name.split("__", 1)[1]
        meta = (folder / "meta.yaml").read_text()
        packets = re.findall(r"- \{(?:current_time_ms: (\d+),\s+)?(?:subnet_id: (\d+),\s+)?"
                             r"message:\s+(\w+_0x[0-9a-f]{64}),\s+expected: (valid|ignore|reject)\b", meta)
        require(packets and len(packets) == meta.count("expected:"), f"unexpected timeline {folder}")
        initial = first[:-1]
        target = expected
        if case == "missed_period_boundary_slot":
            late, = folder.glob("block_0x4a0eaee0*.ssz_snappy")
            require(root(message(late)[48:80]) == LATE_STATE, "wrong late block")
            initial.append(f"126 0 block {late}")
            target = dict(head=LATE, state=LATE_STATE)
        accepted = []
        for i, (at, subnet, stem, verdict) in enumerate(packets):
            route = topic(digest, f"sync_committee_{subnet}" if subnet else name)
            path = folder / (stem + ".ssz_snappy")
            slot, offset = divmod(int(at or 0), 6000)
            end = max(1, slot)
            packet = f"{slot} {offset} gossip {route} {path}"
            lines = timeline(initial, [*accepted, packet], end)
            if verdict == "valid":
                accepted.append(packet)
                require(invoke(folder, lines, target) == control(folder, initial, end, target),
                        "auxiliary gossip unexpectedly changed fork choice")
                if case == "valid":
                    stripped = {k: v for k, v in expected.items() if k not in VOTE_FIELDS}
                    head_only = [*lines[:-1], "1 5999 observe_head"]
                    require(invoke(folder, head_only, target) == [stripped], "head-only report mismatch")
                    invoke(folder, head_only, dict(target, head=GENESIS[fork]), "target block root mismatch")
                    invoke(folder, [*head_only, packet], target, "expected contiguous slots starting at "
                           "the initial replay slot, at most 8192")
                    invoke(folder, [packet.replace(route, topic(digest, "beacon_block")), *first],
                           target, "unsupported genesis gossip topic")
            else:
                invoke(folder, lines, target, diagnostic(fork, name, case, verdict, i))
            totals[verdict] += 1
    print(f"Verified {fork} {name} in {len(folders)} timelines, {totals['valid']} valid, "
          f"{totals['ignore']} ignored and {totals['reject']} rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        for (fork, name), sha in GROUPS.items():
            run(args, Path(directory), fork, name, sha)
