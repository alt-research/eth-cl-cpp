#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Deliver two signed Orb block/envelope pairs on one loopback GossipSub stream."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from backfill_cli import bad_signature
from branch_replay import ASSUME, fixture
from libp2p_replay import service
from orbit import GENESIS, capture, require
from range_light import frame, method, scripted_peers, u64
from range_peer import ORB_FORK_ID


def run(build, cache, tmp):
    config, genesis, blocks = capture(cache, True)
    direct, expected, _, commitments = fixture(cache, blocks)
    tip = expected[1]
    log = tmp / "events"
    common = [build / "beacon-forks", "--config", config, "--genesis-state-root", GENESIS,
              "--target-block-root", tip["head"], "--target-state-root", tip["state"],
              "--events", log, *ASSUME]

    def invoke(events, enr=None, error=None):
        log.write_text("\n".join(events) + "\n")
        flags = ["--allow-loopback", "--peer-enr", enr, "--peer-timeout-ms", "15000"] if enr else []
        result = subprocess.run([*common, *flags, genesis], capture_output=True, text=True, timeout=60)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        if error:
            require(result.returncode == 1 and not result.stdout and error in result.stderr, result)
            return
        require(result.returncode == 0, result)
        return [json.loads(line) for line in result.stdout.splitlines()]

    # Independent signed children supply the beacon roots. The fixture
    # also checks the ordered execution hashes against a pinned digest.
    reference = invoke(direct[:6])
    require(len(reference) == 2, "expected two Orb observations")
    for slot, row in enumerate(reference, 1):
        confirmed, safe = commitments[row["confirmed"]]
        require(confirmed < slot and row == dict(expected[slot - 1], confirmed=row["confirmed"],
                safe=safe, execution_mode="assumed", availability="assumed", verified=slot == 2),
                f"wrong signed reference at {slot}")
    # Without its envelope, slot 2's Empty branch retains slot 1's payload.
    require(invoke([*direct[:4], direct[5]]) ==
            [reference[0], dict(reference[1], branch="empty", execution=reference[0]["execution"])],
            "missing envelope failed to change execution branch")

    prefix = bytes.fromhex(ORB_FORK_ID[:8]) + bytes(40)
    local = frame(prefix + bytes.fromhex(tip["target_root"][2:]) + u64(0) + u64(1))
    remote = frame(prefix + bytes.fromhex(expected[0]["head"][2:]) + u64(1) + u64(1))
    status = [(0, method("status", 2), local, b"\0" + remote)]
    envelopes = [cache / f"envelopes/{slot}.ssz" for slot in (1, 2)]
    corrupt = bad_signature(envelopes[1], tmp / "invalid.ssz")
    events = [f"{slot} {offset} {op}" for slot in (1, 2)
              for offset, op in enumerate(("mesh_block", "mesh_envelope", "observe"))]
    invoke(events, error="mesh_envelope events require one explicit peer")
    invoke([events[0], events[1], *events[1:]], "enr:invalid", "one mesh_envelope event per slot")

    def exchange(mux, *, router=False, fault=None, envelopes_only=False):
        schedule = list(events)
        handshake = status
        if envelopes_only:
            # The slot-1 block was imported before the first mesh event.
            schedule[0], schedule[3] = direct[0], direct[3]
            prior = frame(prefix + bytes.fromhex(expected[0]["head"][2:]) + u64(1) + u64(2))
            handshake = [(0, method("status", 2), prior, b"\0" + remote)]
        with scripted_peers(None, None, 0, handshake) as (socket, _):
            host = [build / "libp2p-native", socket, ORB_FORK_ID, mux, "--reciprocal", "--mesh-envelope"]
            if not envelopes_only:
                host.append("--mesh-pair")
            for i, envelope in enumerate(envelopes):
                if not envelopes_only:
                    host.extend(["--mesh", blocks[i]])
                host.extend(["--mesh", corrupt if i == 1 and fault == "signature" else envelope])
            if router:
                host.append("--router")
            if fault == "topic":
                host.extend(["--mesh-fault", "topic"])
            with service(host) as (ready, trace):
                tag, _, enr, _ = ready.split()
                require(tag == "ready" and enr.startswith("enr:"), ready)
                errors = {"signature": "invalid XMSS signature", "topic": "unsolicited GossipSub topic"}
                rows = invoke(schedule, enr, errors.get(fault))
        sender = "router" if router else "2"
        require(trace.result() == ["1 /eth2/beacon_chain/req/status/2/ssz_snappy 1\n",
                                   f"{sender} /meshsub/1.1.0 1 GRAFT\n"], trace.result())
        if not fault:
            for n, row in enumerate(rows, 1):
                require(row.pop("mesh_envelopes") == n, "wrong mesh envelope count")
                if not envelopes_only:
                    require(row.pop("mesh_blocks") == n, "wrong mesh block count")
            require(rows == reference, "wrong native Orb branch or counters")

    for mux in ("--both", "--mplex"):
        exchange(mux)
        exchange(mux, router=True)
        exchange(mux, fault="signature")
        exchange(mux, fault="topic")
        exchange(mux, envelopes_only=True, router=True)
        exchange(mux, envelopes_only=True, fault="topic")
    print("Yamux and Mplex matched two signed Orb block/envelope pairs via direct and router peers "
          "and rejected a corrupt or misrouted second envelope without publishing observations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("cache", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(args.build, args.cache.resolve(), Path(directory))
