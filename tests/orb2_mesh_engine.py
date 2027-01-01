#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Deliver signed Orb 2 proposals and envelopes through a Go router to a fresh C++ pair."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory

from branch_gossip import fork_digest
from hegota_pair import SETUP, labels
from libp2p_replay import service
import orb2_checkpoint as orb2
from orbit import require
from orbit_engine import server
from public_devnet_checkpoint import execution_count, fetch, header
from range_light import frame, method, scripted_peers, u64

NETWORK = "orb-devnet-2"
SOURCE = f"https://beacon.{NETWORK}.ethpandaops.io"
HEAD = "0xa583543bad459b8bc58d8a94a758663ac9bf4c6c293eebc6a34e19550f1d3a08"
STATE = "0x6f8d5a3104225ac0421e6a431acae9805b83808a910d1277aceb607f0a74197e"
EXECUTION = [orb2.EL_BLOCK,
             "0x24aa701b778100e55e754c9fb36d9f1a245dbbc28f9f81124faba4e5d4b1f1e1",
             "0xcbdb88f8665af48d521ae9023cdbc6ae275ca9981d4c7af0e520fc3bf22777dd"]


def inputs(args, work):
    config, genesis, el = (args.network / f for f in ("config.yaml", "genesis.ssz", "genesis.json"))
    for path, digest in ((config, orb2.CONFIG), (genesis, orb2.GENESIS), (el, orb2.EL_SPEC),
                         (args.setup, SETUP)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"unexpected {path.name}")
    require(header(SOURCE, 0) == (0, orb2.BLOCK, orb2.STATE), "wrong network genesis")
    tips = [header(SOURCE, slot) for slot in (1, 2)]
    require(tips[-1] == (2, HEAD, STATE), "unexpected finalized Orb 2 header")
    files = []
    for slot, root, _ in tips:
        for route, kind in (("v2/beacon/blocks", "block"),
                            ("v1/beacon/execution_payload_envelopes", "envelope")):
            path = work / f"{slot}-{kind}.ssz"
            path.write_bytes(fetch(f"{SOURCE}/eth/{route}/{root}", True))
            files.append(path)
    return config, genesis, el, tips, files


def run(args, work):
    config, genesis, el, tips, files = inputs(args, work)
    version = bytes.fromhex("a0335060")
    digest = fork_digest(version, genesis.read_bytes()[8:40])
    fork_id = digest + version.hex() + "ff" * 8
    prefix = bytes.fromhex(digest) + bytes(40)
    local = frame(prefix + bytes.fromhex(orb2.BLOCK[2:]) + u64(0) + u64(1))
    remote = frame(prefix + bytes.fromhex(tips[0][1][2:]) + u64(1) + u64(1))
    status = [(0, method("status", 2), local, b"\0" + remote)]
    events = work / "events"
    events.write_text("".join(f"{slot} 0 mesh_block\n{slot} 1 mesh_envelope\n{slot} 2 observe\n"
                              for slot in (1, 2)))
    columns = work / "columns"
    columns.mkdir()  # Both bids are blob-free. Reject any unexpected commitments.
    cmd = [args.build / "beacon-forks", "--config", config, "--genesis-state-root", orb2.STATE,
           "--events", events, "--target-block-root", HEAD, "--target-state-root", STATE,
           "--require-columns", args.setup, "--column-dir", columns, "--allow-loopback",
           "--peer-timeout-ms", "15000"]
    for mux in ("--both", "--mplex"):
        db = work / mux[2:]
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with server(args, db, el, devnet=NETWORK, rpc_port=port) as (engine, read):
            require(read("latest")["hash"] == orb2.EL_BLOCK, "expected execution genesis")
            before = execution_count(port)
            with scripted_peers(None, None, 0, status) as (path, _):
                host = [args.build / "libp2p-native", path, fork_id, mux, "--reciprocal",
                        "--router", "--mesh-pair", "--mesh-envelope"]
                for file in files:
                    host.extend(["--mesh", file])
                with service(host) as (ready, trace):
                    tag, _, enr, _ = ready.split()
                    require(tag == "ready" and enr.startswith("enr:"), ready)
                    result = subprocess.run([*cmd, "--engine", engine[1], "--jwt", engine[3],
                                             "--peer-enr", enr, genesis],
                                            capture_output=True, text=True, timeout=60)
                    require(result.returncode == 0, result.stderr)
            require(trace.result() == ["1 /eth2/beacon_chain/req/status/2/ssz_snappy 1\n",
                                       "router /meshsub/1.1.0 1 GRAFT\n"], trace.result())
            rows = [json.loads(line) for line in result.stdout.splitlines()]
            require(len(rows) == 2 and execution_count(port) - before == 2, "wrong execution count")
            for (slot, block, state), row in zip(tips, rows):
                require(row["slot"] == row["head_slot"] == row["mesh_blocks"] == row["mesh_envelopes"] == slot
                        and row["head"] == block and row["state"] == state and row["branch"] == "full"
                        and row["execution_mode"] == "engine" and row["execution"] == EXECUTION[slot]
                        and row["availability"] == "verified" and row["verified_columns"] == 0
                        and row["verified"] is (slot == 2), f"unexpected head at {slot}")
            expected = labels(read)
            require(expected["latest"] == [2, EXECUTION[2]], "wrong canonical execution head")
        with server(args, db, el, devnet=NETWORK) as (_, read):
            require(labels(read) == expected, "execution labels changed on restart")
            for slot in (1, 2):
                block = read(hex(slot))
                require(block["hash"] == EXECUTION[slot] and block["parentHash"] == EXECUTION[slot - 1],
                        "wrong persisted execution branch")
        print(json.dumps(dict(network=NETWORK, mux="yamux" if mux == "--both" else "mplex",
                              head=HEAD, state=STATE, executed=2, after_restart=expected)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "network", "execution", "setup"):
        parser.add_argument(name, type=Path)
    parser.set_defaults(jobs=2)
    with TemporaryDirectory() as directory:
        run(parser.parse_args(), Path(directory))
