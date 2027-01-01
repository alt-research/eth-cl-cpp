#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Resume an Orb 2 checkpoint over native libp2p with a disposable eth-cpp copy."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess

from hegota_pair import SETUP, labels
from orbit import require
from orbit_engine import server
import orb2_checkpoint as orb2
from public_devnet_checkpoint import (NETWORKS, copy_snapshot, execution_count, fetch, header,
                                      verify_public_execution)

NETWORK = "orb-devnet-2"
SOURCE = f"https://beacon.{NETWORK}.ethpandaops.io"


def digest(path):
    h = sha256()
    with path.open("rb") as f:
        for buf in iter(lambda: f.read(1 << 20), b""):
            h.update(buf)
    return h.hexdigest()


def run(args):
    require(digest(args.setup) == SETUP and digest(args.config) == orb2.CONFIG
            and digest(args.execution_genesis) == orb2.EL_SPEC, "wrong Orb 2 inputs")
    genesis = fetch(SOURCE + "/eth/v1/beacon/genesis")["data"]
    require(genesis["genesis_validators_root"] == NETWORKS[NETWORK][1], "wrong beacon network")
    start, _, root = header(SOURCE, args.resume_slot)
    end, block, state = header(SOURCE, args.end_slot if args.end_slot is not None else "finalized")
    require(0 < start < end, "need a newer finalized checkpoint")
    head = int(fetch(SOURCE + "/eth/v1/beacon/headers/head")["data"]["header"]["message"]["slot"])
    require(head >= end, "inconsistent beacon head")
    require(args.anchor.read_bytes() == fetch(SOURCE + "/eth/v2/debug/beacon/states/" + root, True),
            "wrong anchor SSZ")
    expected = fetch(SOURCE + "/eth/v2/debug/beacon/states/" + state, True)
    work = args.work_dir
    work.mkdir(mode=0o700)
    db, archive, target = work / "db", work / "archive", work / "target.ssz"
    copy_snapshot(args.execution_snapshot, db)
    require(digest(db / "chain.sqlite") == args.snapshot_sha256, "wrong execution snapshot")
    ranges = archive / "ranges"
    ranges.mkdir(parents=True)
    for src in args.history:
        match = re.fullmatch(r"(\d{20})-(\d{20})-0x[0-9a-f]{64}", src.name)
        require(match and int(match[1]) <= int(match[2]) <= start and
                not work.resolve().is_relative_to(src.resolve()), "invalid history range")
        shutil.copytree(src, ranges / src.name)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with server(args, db, args.execution_genesis, devnet=NETWORK, rpc_port=port) as (auth, read):
        require(read("0x0")["hash"] == orb2.EL_BLOCK, "wrong execution genesis")
        prior = labels(read)
        before = execution_count(port)
        cmd = [args.range_sync.resolve(), "--config", args.config, "--threads", str(args.jobs),
               "--peer-cache", args.peer_cache, "--peer-id", args.peer_id, "--wall-clock",
               "--timeout-ms", "45000", "--state-root", root, "--target-slot", str(end),
               "--target-root", block, "--target-state-root", state, "--require-columns", args.setup,
               "--column-indices", "custody", "--archive-dir", archive, "--out", target,
               "--update-forkchoice", *auth, args.anchor]
        log = subprocess.check_output(cmd, text=True, timeout=600)
        (work / "peer.log").write_text(log)
        rows = {row.split()[0]: row.split()[1:] for row in log.splitlines() if row.strip()}
        require(rows["libp2p_peer"] == [args.peer_id] and int(rows["status_requests"][0]) > 0,
                "missing authenticated peer exchange")
        require(rows["slot"] == [str(end)] and rows["block_root"] == [block]
                and rows["state_root"] == [state] and target.read_bytes() == expected,
                "wrong native checkpoint")
        executed = execution_count(port) - before
        blocks = int(rows["blocks"][0])
        require(0 < blocks <= end - start and executed > 0 and
                rows["blocks"][1:] == ["envelopes", str(executed), "engine", "enabled"],
                "incomplete paired execution")
        after = labels(read)
        require(after["latest"][0] - prior["latest"][0] in (executed, executed - 1)
                and after["latest"][0] > prior["latest"][0], "wrong execution progress")
        for tag, value in prior.items():
            if value:
                require(after[tag] and after[tag][0] >= value[0]
                        and read(hex(value[0]))["hash"] == value[1], f"lost previous {tag}")
    with server(args, db, args.execution_genesis, devnet=NETWORK) as (_, read):
        require(labels(read) == after, "execution labels changed on restart")
        for height, h in filter(None, after.values()):
            require(read(hex(height))["hash"] == h, "noncanonical execution label")
    result = dict(network=NETWORK, source="native libp2p", target_from=SOURCE, sampled_head=head,
                  anchor=start, end=end, block_root=block, state_root=state, sha256=digest(target),
                  peer_id=args.peer_id, blocks=blocks, envelopes=executed, executed=executed,
                  status_requests=int(rows["status_requests"][0]), exchanges=int(rows["exchanges"][0]),
                  columns=int(rows["verified_columns"][0]), column_requests=int(rows["verified_columns"][2]),
                  labels_before=prior, labels_after_restart=after, engine_checked=True,
                  range_sync_sha256=digest(args.range_sync), eth_cpp_sha256=digest(args.execution),
                  closed_db_sha256=digest(db / "chain.sqlite"))
    verify_public_execution(result)
    result.update(prior=result.pop("labels_before"), after_restart=result.pop("labels_after_restart"),
                  public_cl_match=True, public_el_match=True)
    record = json.dumps(result, indent=2)
    (work / "paired-join.json").write_text(record + "\n")
    print(record)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("range_sync", type=Path)
    for name in ("config", "setup", "anchor", "peer-cache", "execution", "execution-genesis",
                 "execution-snapshot", "work-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--history", type=Path, action="append", default=[],
                        help="copy an earlier archive range for safe and finalized label lookup")
    parser.add_argument("--resume-slot", type=int, required=True)
    parser.add_argument("--end-slot", type=int)
    parser.add_argument("--snapshot-sha256", required=True)
    parser.add_argument("--peer-id", required=True)
    parser.set_defaults(jobs=4)
    run(parser.parse_args())
