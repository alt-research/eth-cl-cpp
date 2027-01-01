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


def public_peers(tool, work):
    # A load-balanced API can advertise a different peer on the next run.
    # Keep the imported records separate from the operator's signed cache.
    peers = fetch(SOURCE + "/eth/v1/node/peers?state=connected")["data"]
    advertised = {}
    for item in peers:
        enr = item.get("enr")
        if item["state"] != "connected" or not enr:
            continue
        require(isinstance(enr, str) and re.fullmatch(r"enr:[A-Za-z0-9_-]+", enr),
                "invalid public ENR")
        require(advertised.setdefault(enr, item["peer_id"]) == item["peer_id"],
                "conflicting public peer IDs")
    require(advertised, "no connected peers with signed records")
    record, cache = work / "public.enr", work / "peer-cache"
    record.write_text("".join(enr + "\n" for enr in advertised))
    result = json.loads(subprocess.check_output(
        [tool.resolve(), "--cache", cache, record], timeout=30))
    require(result["peers"] and all(advertised.get(p["enr"]) == p["peer_id"]
                                    for p in result["peers"]), "signed ENR differs from public peer ID")
    return cache, {p["peer_id"] for p in result["peers"]}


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
    cache, candidates = (public_peers(args.public_peers, work) if args.public_peers
                         else (args.peer_cache, {args.peer_id}))
    selection = ["--peer-id", args.peer_id]
    if args.public_peers:
        selection = ["--retry-columns", "--peer-attempt-log", args.attempt_log or work / "attempts"]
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
               "--peer-cache", cache, *selection, "--wall-clock",
               "--timeout-ms", "45000", "--state-root", root, "--target-slot", str(end),
               "--target-root", block, "--target-state-root", state, "--require-columns", args.setup,
               "--column-indices", "custody", "--archive-dir", archive, "--out", target,
               "--update-forkchoice", *auth, args.anchor]
        log = subprocess.check_output(cmd, text=True, timeout=600)
        (work / "peer.log").write_text(log)
        rows = {row.split()[0]: row.split()[1:] for row in log.splitlines() if row.strip()}
        peer, = rows["libp2p_peer"]
        require(peer in candidates and int(rows["status_requests"][0]) > 0,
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
                  peer_id=peer, blocks=blocks, envelopes=executed, executed=executed,
                  status_requests=int(rows["status_requests"][0]), exchanges=int(rows["exchanges"][0]),
                  columns=int(rows["verified_columns"][0]), column_requests=int(rows["verified_columns"][2]),
                  labels_before=prior, labels_after_restart=after, engine_checked=True,
                  range_sync_sha256=digest(args.range_sync), eth_cpp_sha256=digest(args.execution),
                  closed_db_sha256=digest(db / "chain.sqlite"))
    verify_public_execution(result)
    if args.public_peers:
        result.update(public_peer_records=len(candidates),
                      custody_providers=int(rows["custody_providers"][0]),
                      column_fallbacks=int(rows["column_fallbacks"][0]))
    result.update(prior=result.pop("labels_before"), after_restart=result.pop("labels_after_restart"),
                  public_cl_match=True, public_el_match=True)
    record = json.dumps(result, indent=2)
    (work / "paired-join.json").write_text(record + "\n")
    print(record)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("range_sync", type=Path)
    for name in ("config", "setup", "anchor", "execution", "execution-genesis",
                 "execution-snapshot", "work-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--history", type=Path, action="append", default=[],
                        help="copy an earlier archive range for safe and finalized label lookup")
    parser.add_argument("--resume-slot", type=int, required=True)
    parser.add_argument("--end-slot", type=int)
    parser.add_argument("--snapshot-sha256", required=True)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--peer-cache", type=Path)
    selection.add_argument("--public-peers", type=Path, metavar="BEACON_PEERS",
                           help="import connected peers' signed records with beacon-peers")
    parser.add_argument("--attempt-log", type=Path,
                        help="reserve a fresh public peer batch across independent runs")
    parser.add_argument("--peer-id")
    parser.set_defaults(jobs=4)
    args = parser.parse_args()
    if bool(args.peer_cache) != bool(args.peer_id):
        parser.error("--peer-cache and --peer-id must be supplied together")
    if args.attempt_log and not args.public_peers:
        parser.error("--attempt-log requires --public-peers")
    run(args)
