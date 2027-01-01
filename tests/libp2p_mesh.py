#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify native GossipSub block delivery and fork choice against the signed Fulu devnet."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from backfill_cli import bad_signature
from branch_devnet import fixture
from branch_gossip import fork_digest
from libp2p_replay import service
from orbit import require
from range_light import archive, serve


def exercise(build, data, tmp):
    state = data / "states/start.ssz"
    blocks = {int(p.stem): p for p in sorted((data / "blocks").glob("*.ssz"), key=lambda p: int(p.stem))}
    envelopes = {int(p.stem): p for p in (data / "envelopes").glob("*.ssz")}
    require(list(blocks) == list(range(1, 40)), "expected the signed 39-block devnet capture")
    heads, states, _ = fixture(data, blocks, envelopes)
    digest = fork_digest(bytes.fromhex("70000038"), state.read_bytes()[8:40])
    require(digest == "b11e37f7", "unexpected Fulu topic digest")
    # The next fork on this minimal devnet is Gloas, scheduled for epoch 2.
    fork_id = digest + "80000038" + (2).to_bytes(8, "little").hex()
    events = tmp / "events"
    common = [build / "beacon-forks", "--config", data / "config.yaml", "--events", events,
              "--genesis-state-root", states[0], "--consensus-only", "--assume-available"]

    # Check configuration and schedule errors before ENR resolution or dialing.
    peer_flags = ["--peer-enr", "enr:invalid", "--allow-loopback"]
    targets = ["--target-block-root", heads[1], "--target-state-root", states[1]]
    observed = [*peer_flags, "--observe-mesh"]
    line = "1 0 mesh_block\n"
    end = "1 1000 observe_head\n"

    def invalid(schedule, flags, error, *, consensus=True):
        events.write_text(schedule)
        args = list(common)
        if not consensus:
            args.remove("--consensus-only")
            args.append("--assume-valid")
        result = subprocess.run([*args, *flags, state], text=True, capture_output=True, timeout=20)
        require(result.returncode == 1 and not result.stdout and error in result.stderr and
                "Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)

    invalid(line + end, targets, "mesh_block events require one explicit peer")
    invalid("1 0 mesh_envelope\n" + end, [*peer_flags, *targets], "envelope requires Gloas or later")
    invalid(end, [*peer_flags, *targets], "mesh_block events require one explicit peer")
    invalid(line * 2 + end, observed, "one mesh_block event per slot")
    aggregate = "1 0 mesh_aggregate\n"
    invalid(aggregate + end, targets, "mesh_aggregate events require one explicit peer")
    invalid(aggregate + end, observed, "requires a final mesh_block")
    invalid(aggregate * 2 + end, [*peer_flags, *targets], "one mesh_aggregate event per slot")
    invalid(aggregate + line + end, observed, "requires a final mesh_block")
    invalid(line + aggregate + line + end, [*peer_flags, *targets], "one mesh_block event per slot")
    invalid(aggregate + line + aggregate + end, [*peer_flags, *targets], "one mesh_aggregate event per slot")
    invalid(line + "1 1000 observe\n", observed, "requires a final mesh_block")
    invalid(line + end + "2 0 mesh_block\n2 1 observe_head\n3 1 observe_head\n",
            observed, "requires a final mesh_block")
    invalid(line + end, [*targets, *observed], "--observe-mesh requires")
    invalid(line + end, observed, "--observe-mesh requires", consensus=False)
    invalid(line + end, ["--observe-mesh"], "--observe-mesh requires")
    for timeout in ("0", "300001"):
        invalid(line + end, [*observed, "--peer-timeout-ms", timeout], "1..300000")
    request = "\0".join(map(str, [*common[1:], *observed, state])).encode()
    batch = subprocess.run([common[0], "--batch"], input=f"{len(request)}\n".encode() + request,
                           capture_output=True, timeout=20)
    reply = b"beacon-forks: peer access is disabled in batch mode\n"
    require(batch.returncode == 0 and not batch.stderr and
            batch.stdout == f"1 {len(reply)}\n".encode() + reply, batch)

    def invoke(slot, *, enr=None, schedule=(), observe=False, error=None):
        lines = []
        for i in range(1, slot + 1):
            event = "mesh_block" if i in schedule else f"block {blocks[i]}"
            lines.extend([f"{i} 0 {event}", f"{i} 1000 observe_head"])
        events.write_text("\n".join(lines) + "\n")
        args = list(common)
        if observe:
            args.append("--observe-mesh")
        else:
            args.extend(["--target-block-root", heads[slot], "--target-state-root", states[slot]])
        if enr:
            args.extend(["--peer-enr", enr, "--allow-loopback", "--peer-timeout-ms", "12000"])
        result = subprocess.run([*args, state], text=True, capture_output=True, timeout=40)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        if error:
            require(result.returncode == 1 and not result.stdout and error in result.stderr.lower(), result)
            return
        require(result.returncode == 0, result)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        require(len(rows) == slot, result)
        for i, row in enumerate(rows, 1):
            received = row.pop("mesh_blocks", 0)
            require(type(received) is int and received == sum(n <= i for n in schedule) and
                    row["head_slot"] == row["slot"] == i and row["head"] == heads[i] and
                    row["state"] == states[i] and row["execution_mode"] == "consensus_only" and
                    row["verified"] is (i == slot and not observe), result)
        return rows

    def exchange(socket, mux, slot, *, schedule=(), fault=None, observe=False, router=False, error=None):
        schedule = schedule or (slot,)
        payloads = [blocks[n] for n in schedule]
        if fault == "signature":
            payloads[-1] = bad_signature(payloads[-1], tmp / "corrupt.ssz")
        host = [build / "libp2p-native", socket, fork_id, mux, "--reciprocal"]
        for block in payloads:
            host.extend(["--mesh", block])
        if router:
            host.append("--router")
        if fault and fault != "signature":
            host.extend(["--mesh-fault", fault])
        with service(host) as (first, trace):
            tag, _, enr, _ = first.split()
            require(tag == "ready" and enr.startswith("enr:"), first)
            rows = invoke(slot, enr=enr, schedule=schedule, observe=observe, error=error)
        # Only the deliberately premature publication may precede GRAFT.
        phase = "PREMATURE" if fault == "premature" else "GRAFT"
        source = "router" if router else "2"
        require(trace.result() == ["1 /eth2/beacon_chain/req/status/2/ssz_snappy 1\n",
                                   f"{source} /meshsub/1.1.0 1 {phase}\n"], trace.result())
        return rows

    full = range(1, 16)
    history = invoke(15)
    for slot in (1, 2):
        # On the second run, the local first block is already in fork choice
        # when the peer delivers its child. Failed runs must emit neither head.
        reference = invoke(slot)
        files = [blocks[i] for i in range(1, slot + 1)]
        cli, source = archive(build, data, state, states[0], heads[slot], files, tmp / f"slot-{slot}")
        with serve(cli, state, source, light=False) as peer:
            for mux in ("--both", "--mplex"):
                require(exchange(peer, mux, slot) == reference, "mesh changed fork choice")
                require(exchange(peer, mux, slot, router=True) == reference, "router changed fork choice")
                if slot == 1:
                    expected = [dict(reference[0], verified=False)]
                    require(exchange(peer, mux, slot, observe=True) == expected, "wrong observed head")
                    # Status is current at slot 1. Continue through an epoch transition
                    # with no second connection, Status or subscription negotiation.
                    for router in (False, True):
                        require(exchange(peer, mux, 15, schedule=full, router=router) == history,
                                "persistent subscription changed fork choice")
                    require(exchange(peer, mux, 3, schedule=(1, 3), observe=True) == history[:3],
                            "local event interrupted mesh subscription")
                    for fault, error in (("signature", "invalid bls signature"), ("prune", "prune"),
                                         ("topic", "wrong topic digest")):
                        exchange(peer, mux, 2, schedule=(1, 2), fault=fault, error=error)
                else:
                    for fault, error in (("signature", "invalid bls signature"), ("topic", "wrong topic digest"),
                                         ("from", "unexpected gossipsub publication field"), ("prune", "prune"),
                                         ("premature", "before graft")):
                        exchange(peer, mux, slot, fault=fault, error=error)
    print("Yamux and Mplex with Go router, fragmented RPCs, 15 signed heads over one subscription, "
          "16 wire and 18 CLI rejections passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as name:
        exercise(args.build, args.devnet.resolve(), Path(name))
