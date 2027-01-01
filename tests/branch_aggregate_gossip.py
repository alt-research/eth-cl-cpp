#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Fulu aggregates and show the next-slot fork-choice effect offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

from branch_gossip import fork_digest, frame_events, topic
from branch_slashing_gossip import uncompressed
from orbit import require

NAME = "gossip_beacon_aggregate_and_proof"
FAILED = "reject_block_failed_validation"
GENESIS = "0x3b0408f6e87fe0b77962776a90450adaab24e4ed51f4f42d7348dc7833d76b1c"
ANCHOR = "0xb74d39065fccf42e828bf0220c1c433ff8d4b46d8c24254d5509a10e525e7d05"
# Two signed blocks on the same parent. Slot 1 wins a zero-weight tie by root.
FIRST = "0xd732ef4e56577b5a756d9af8926eb3c9d5efb3f4a0b80436f3215f7d2d3af6fe"
SECOND = "0xb78367b000c4afd97fc39be463e062b4798471f1a821cd9316b9249fbe82e029"
STATES = {
    FIRST: "0x61d5b8dc9267583f47ddc4dd6e5185368190d834f1d65cc9cd264e4ed51d89a3",
    SECOND: "0x1ddab517b38455dd5e0d484ae54eceb9ecdd69fe7a627bee4b93899cb1e8f457",
}
PAYLOADS = {
    FIRST: "0x0aec72c56cf3466d69252f20dd2aba62c0341263609d17bf82bff61f5554acb6",
    SECOND: "0x56225fe4cb8d25e646ef76fc3b8a35edb77fa66cee21d96d96c67226456f8cc4",
}
ZERO = "0x" + "00" * 32

# Original receipt times compatible with a slot-1 replay, without artificial
# finality, prior failure flags or committee assignments on a different branch.
CASES = {
    "valid": "",
    "accepts_at_slot_start": "",
    "accept_same_data_for_disjoint_committees": "",
    "valid_two_aggregators_same_data": "",
    "ignore_already_seen_aggregate": "gossip ignored: duplicate gossip",
    "ignore_already_seen_aggregator": "gossip ignored: duplicate gossip",
    "ignore_same_data_root_without_superset": "gossip ignored: duplicate gossip",
    "ignore_far_future_slot": "gossip ignored: outside attestation epochs",
    "ignore_block_not_seen": "gossip ignored: unknown block",
    "ignores_first_slot_before_epoch_window_opens": "gossip ignored: outside attestation epochs",
    "ignores_first_slot_after_epoch_window_closes": "gossip ignored: outside attestation epochs",
    "ignores_last_slot_after_epoch_window_closes": "gossip ignored: outside attestation epochs",
    "reject_aggregation_bits_size_mismatch": "wrong aggregation bits length",
    "reject_aggregation_bits_size_mismatch_after_seen": "wrong aggregation bits length",
    "reject_aggregator_index_out_of_range": "invalid aggregator",
    "reject_aggregator_not_in_committee": "invalid aggregator",
    "reject_committee_index_out_of_range": "committee",
    "reject_epoch_mismatch": "target epoch mismatch",
    "reject_invalid_aggregate_signature": "invalid BLS signature",
    "reject_invalid_aggregator_signature": "invalid BLS signature",
    "reject_invalid_selection_proof": "invalid BLS signature",
    "reject_multiple_committees": "expected single committee",
    "reject_no_participants": "invalid aggregator",
    "reject_nonzero_data_index": "invalid payload flag",
    "reject_target_not_ancestor": "target not on branch",
    "reject_zero_committees": "expected single committee",
}


def fixtures(root):
    base = root / "networking" / NAME / "pyspec_tests"
    paths = {case: base / (NAME + "__" + case) for case in [*CASES, FAILED]}
    digest = sha256()
    for name, folder in sorted(paths.items()):
        for f in sorted([folder / "config.yaml", folder / "meta.yaml", *folder.glob("*.ssz_snappy")]):
            digest.update(f.relative_to(base).as_posix().encode() + b"\0")
            digest.update(sha256(f.read_bytes()).digest())
    require(digest.hexdigest() == "0a2bd9f4e688909104d0819a72b88fd692cbf5ee808282d48f901f6c47b5e710",
            "changed minimal Fulu aggregate fixtures")
    first = (root / "fork_choice/get_head/pyspec_tests/shorter_chain_but_heavier_weight" /
             f"block_{FIRST}.ssz_snappy")
    require(sha256(first.read_bytes()).hexdigest() ==
            "6d7355e7e1125930d2d16304d95251a2132fbdace88a06cd60d9bb58e13d9669",
            "changed Fulu slot-1 block")
    second, = paths[FAILED].glob("block_0xe40ebe*.ssz_snappy")
    for slot, block, head in ((1, first, FIRST), (2, second, SECOND)):
        msg = uncompressed(block.read_bytes())[100:]  # offset and BLS signature
        require(int.from_bytes(msg[:8], "little") == slot and "0x" + msg[16:48].hex() == ANCHOR
                and "0x" + msg[48:80].hex() == STATES[head], "wrong signed sibling")
    return paths, first, second


def observation(slot, head, retained, last):
    return dict(slot=slot, head_slot=1 if head == FIRST else 2, head=head, state=STATES[head],
                branch="pending", index=0, source_epoch=0, target_epoch=0, target_root=ANCHOR,
                finalized_epoch=0, execution=PAYLOADS[head], confirmed=ANCHOR, safe=ZERO,
                finalized=ZERO, removed=0, retained=retained, execution_mode="assumed",
                availability="assumed", verified=last)


def native_votes(binary, tmp, digest, version, second, signed, invoke, prefix, voted):
    from backfill_cli import bad_signature
    from libp2p_replay import service
    from range_light import frame, method, scripted_peers, u64

    # The checked local head is still FIRST at receipt. The peer advertises
    # SECOND, but only the signed publication may move fork choice at slot 3.
    common = bytes.fromhex(digest) + bytes(40)
    local = frame(common + bytes.fromhex(FIRST[2:]) + u64(1) + u64(2))
    remote = frame(common + bytes.fromhex(SECOND[2:]) + u64(2) + u64(1))
    status = [(0, method("status", 2), local, b"\0" + remote)]
    fork_id = digest + version.hex() + "ff" * 8
    block = tmp / "rival.ssz"
    block.write_bytes(uncompressed(second.read_bytes()))
    vote = tmp / "aggregate.ssz"
    vote.write_bytes(signed)
    damaged = bad_signature(vote, tmp / "bad-aggregate.ssz")
    tail = ["2 3001 mesh_aggregate", "2 3002 observe", "3 0 observe"]

    def exchange(mux, *, pair=False, router=False, fault=None):
        # In paired mode neither the rival block nor its vote comes from
        # the event log. Both publications must use the same connection.
        events = [*prefix[:-1], "2 3000 mesh_block" if pair else prefix[-1], *tail]
        with scripted_peers(None, None, 0, status) as (socket, _):
            host = [binary, socket, fork_id, mux, "--reciprocal"]
            host.extend(["--mesh-pair", "--mesh", block] if pair else ["--mesh-aggregate"])
            host.extend(["--mesh", damaged if fault == "signature" else vote])
            if router:
                host.append("--router")
            if fault == "topic":
                host.extend(["--mesh-fault", "topic"])
            with service(host) as (ready, trace):
                tag, _, enr, _ = ready.split()
                require(tag == "ready" and enr.startswith("enr:"), ready)
                error = {"signature": "invalid BLS signature", "topic": "unsolicited GossipSub topic"}
                rows = invoke(events, SECOND, error.get(fault), enr=enr)
        sender = "router" if router else "2"
        require(trace.result() == ["1 /eth2/beacon_chain/req/status/2/ssz_snappy 1\n",
                                   f"{sender} /meshsub/1.1.0 1 GRAFT\n"], trace.result())
        if fault:
            return
        for row in rows:
            count = int(row["slot"] >= 2)
            aggregates = row.pop("mesh_aggregates", None if pair else 0)
            require(type(aggregates) is int and aggregates == count, "wrong native aggregate count")
            if pair:
                blocks = row.pop("mesh_blocks", None)
                require(type(blocks) is int and blocks == count, "wrong paired block count")
            else:
                require("mesh_blocks" not in row, "unexpected mesh block count")
        require(rows == voted, "native aggregate changed receipt or fork-choice timing")

    for mux in ("--both", "--mplex"):
        exchange(mux)
        exchange(mux, router=True)
        exchange(mux, fault="signature")
        exchange(mux, pair=True)
        exchange(mux, pair=True, router=True)
        exchange(mux, pair=True, fault="signature")
        exchange(mux, pair=True, fault="topic")
    print("Yamux and Mplex delivered the slot-2 block and aggregate on one connection, "
          "switched the head at slot 3 and rejected invalid signatures and wrong topics")


def run(args, tmp):
    paths, first, second = fixtures(args.vectors.resolve() / "minimal/fulu")
    genesis = paths["valid"] / "state.ssz_snappy"
    state = uncompressed(genesis.read_bytes())
    digest = fork_digest(state[52:56], state[8:40], 0, 9)
    require(digest == "fdb20282", "unexpected Fulu fork digest")
    blocks = topic(digest, "beacon_block")
    aggregates = topic(digest, "beacon_aggregate_and_proof")
    initial = f"1 0 gossip {blocks} {first}"
    log = tmp / "events"

    def invoke(events, target=FIRST, error=None, *, enr=None):
        log.write_text("\n".join(events) + "\n")
        cmd = [args.binary, "--config", paths["valid"] / "config.yaml", "--events", log,
               "--genesis-state-root", GENESIS, "--target-block-root", target,
               "--target-state-root", STATES[target], "--assume-valid", "--assume-available"]
        if enr:
            cmd.extend(["--allow-loopback", "--peer-enr", enr, "--peer-timeout-ms", "12000"])
        result = subprocess.run([*cmd, genesis], capture_output=True, text=True, timeout=30)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        if error:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("beacon-forks: ") and error in result.stderr,
                    f"expected {error!r}, got {result}")
            return
        require(result.returncode == 0, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    # The upstream failed-block case simulates a failure by withholding the
    # post-state of an otherwise correctly signed slot-2 block. Here we fully
    # import it instead. This is the same signed aggregate as the unseen case.
    vote, = paths["ignore_block_not_seen"].glob("aggregate_*.ssz_snappy")
    require((paths[FAILED] / vote.name).read_bytes() == vote.read_bytes(), "different rival vote")
    signed = uncompressed(vote.read_bytes())
    # SignedAggregateAndProof.message offset, then AggregateAndProof.aggregate.
    at = int.from_bytes(signed[:4], "little")
    at += int.from_bytes(signed[at + 8:at + 12], "little")
    require(at == 208 and "0x" + signed[at + 20:at + 52].hex() == SECOND, "wrong vote target")
    inner = tmp / "attestation.ssz"
    inner.write_bytes(signed[at:])
    # The late block gets no proposer boost. The aggregate must change the
    # selected execution branch only after the slot-3 tick.
    prefix = [initial, "1 1 observe", f"2 3000 gossip {blocks} {second}"]
    packet = f"2 3001 gossip {aggregates} {vote}"
    observations = [observation(1, FIRST, 2, False), observation(2, FIRST, 3, False)]
    baseline = invoke([*prefix, "2 3002 observe", "3 0 observe"])
    require(baseline == [*observations, observation(3, FIRST, 3, True)], "wrong unvoted branch")
    queued = [*prefix, packet, "2 3002 observe", "3 0 observe"]
    voted = invoke(queued, SECOND)
    framed = frame_events(tmp / "siblings", queued)
    require(invoke(framed, SECOND) == voted, "GossipSub aggregate did not switch the slot-3 head")
    invoke([*framed[:4], packet, "2 3002 observe"], error="gossip ignored: duplicate gossip")
    direct = invoke([*prefix, "2 3002 observe", f"3 0 attestation {inner}", "3 0 observe"], SECOND)
    delayed = invoke([*prefix, "2 3002 observe", f"3 0 gossip {aggregates} {vote}", "3 0 observe"], SECOND)
    require(voted == direct == delayed == [*observations, observation(3, SECOND, 3, True)],
            "aggregate did not change the slot-3 head and execution hash")
    if args.native_libp2p:
        native_votes(args.native_libp2p, tmp, digest, state[52:56], second, signed, invoke, prefix, voted)
    invoke([*prefix, packet, "2 3002 observe", "3 0 observe"], error="target block root mismatch")
    invoke([*prefix, packet, packet, "2 3002 observe"], error="gossip ignored: duplicate gossip")
    invoke([*prefix, f"2 3001 attestation {inner}", "2 3002 observe"], error="vote does not match branch")

    packets = []
    for case, error in CASES.items():
        folder = paths[case]
        meta = (folder / "meta.yaml").read_text()
        rows = re.findall(r"current_time_ms: (\d+), message:\s*(aggregate_0x\w+),\s*expected: (\w+)", meta)
        outcome = "ignore" if error.startswith("gossip ignored") else "reject" if error else "valid"
        require(rows and rows[-1][2] == outcome, f"changed expectation for {case}")
        slot = int(rows[0][0]) // 6000
        events = [initial] + [f"{s} 5999 observe" for s in range(1, slot)]
        for ms, stem, _ in rows:
            when, offset = divmod(int(ms), 6000)
            require(when == slot, f"multiple receipt slots in {case}")
            path = folder / (stem + ".ssz_snappy")
            packets.append(stem)
            events.append(f"{slot} {offset} gossip {aggregates} {path}")
        events.append(f"{slot} 5999 observe")
        framed = frame_events(tmp / case, events)
        if error:
            invoke(events, error=error)
            invoke(framed, error=error)
        else:
            expected = [observations[0], observation(2, FIRST, 2, True)]
            require(slot == 1 and invoke([*events, "2 0 observe"]) == expected,
                    f"wrong aggregate result in {case}")
            require(invoke([*framed, "2 0 observe"]) == expected, f"wrong GossipSub result in {case}")
    require((len(packets), len(set(packets))) == (32, 24), "changed aggregate packet coverage")
    print(f"Matched {len(CASES)} Fulu aggregate cases ({len(packets)} messages) via raw gossip and "
          "GossipSub and verified "
          "the slot-3 branch switch with queued, delayed and direct votes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--native-libp2p", type=Path, help="also receive the rival vote over loopback")
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
