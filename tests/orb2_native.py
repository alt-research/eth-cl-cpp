#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Resume an Orb 2 checkpoint over native libp2p with a disposable eth-cpp copy."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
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


def check_fresh(nodes, log):
    # Avoid copying the execution snapshot when the public list hasn't
    # rotated. The C++ client still locks, validates and reserves the IDs.
    require(nodes, "no fresh signed public TCP peers")
    try:
        fd = os.open(log, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return set(nodes)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 67 * 65536,
                "invalid peer attempt log")
        prior = set(f.read(info.st_size).splitlines())
    fresh = {node for node in nodes if node.encode() not in prior}
    require(fresh, "no fresh signed public TCP peers")
    return fresh


def check_coverage(peers, candidates, log):
    # Even several fresh peers can advertise the same columns. Only
    # range-sync can establish whether those columns are actually served.
    usable = [p for p in peers if p["peer_id"] in candidates]
    fresh = check_fresh([p["node_id"] for p in usable], log)
    columns = {c for p in usable if p["node_id"] in fresh for c in p["custody_columns"]}
    require(len(columns) >= 64, f"insufficient fresh custody coverage ({len(columns)}/64)")


def public_peers(tool, work, config, epoch, genesis_root, attempt_log=None, discovered=None):
    # The API node need not appear in its own peer list. Let beacon-peers
    # verify its identity even if its ENR has no usable consensus address.
    record, cache = work / "public.enr", work / "peer-cache"
    require(not cache.exists(), "expected a fresh public peer cache")
    base = [tool.resolve(), "--cache", cache, "--config", config, "--epoch", str(epoch),
            "--genesis-root", genesis_root]
    cmd = [*base, "--role", "consensus"]
    identity = subprocess.run([*cmd, "--beacon", SOURCE], capture_output=True, timeout=30)
    require(identity.returncode == 0, "could not verify public node identity")
    result = json.loads(identity.stdout)
    advertised = {p["enr"]: p["peer_id"] for p in result["peers"]}
    peers = fetch(SOURCE + "/eth/v1/node/peers?state=connected")["data"]
    for item in peers:
        enr = item.get("enr")
        if item["state"] != "connected" or not enr:
            continue
        require(isinstance(enr, str) and re.fullmatch(r"enr:[A-Za-z0-9_-]+", enr),
                "invalid public ENR")
        peer_id = item.get("peer_id")
        require(isinstance(peer_id, str) and peer_id, "missing public peer ID")
        require(advertised.setdefault(enr, peer_id) == peer_id, "conflicting public peer IDs")
    require(advertised, "no signed public peers")
    record.write_text("".join(enr + "\n" for enr in advertised))
    result = json.loads(subprocess.check_output([*cmd, record], timeout=30))
    require(all(advertised.get(p["enr"]) == p["peer_id"] for p in result["peers"]),
            "signed ENR differs from public peer ID")
    if discovered is not None:
        # Check the connected list independently before a newer discovery
        # record could replace an advertised ENR. Only the C++ directory
        # decides which signed records survive conflict and fork filtering.
        directory = work / "discovered"
        directory.mkdir(mode=0o700)
        extra = directory / "peers.enr"
        with discovered.open("rb") as f:
            records = f.read(4 * 1024 * 1024 + 1)
        require(0 < len(records) <= 4 * 1024 * 1024, "invalid discovery input size")
        with extra.open("xb") as f:
            f.write(records)
        # Opening the copy as a cache checks its checksum, order and
        # conflict witnesses before the ordinary file import below.
        verified = subprocess.run([tool.resolve(), "--cache", directory, "--limit", "1"],
                                  capture_output=True, timeout=30)
        require(verified.returncode == 0, "invalid discovery cache")
        result = json.loads(subprocess.check_output([*cmd, extra], timeout=30))
    candidates = {p["peer_id"] for p in result["peers"]
                  if any("/tcp/" in a for a in p["multiaddrs"])}
    require(candidates, "no compatible public TCP peers")
    if attempt_log is not None:
        # A fresh consensus peer may lack the custody metadata required
        # by automatic range selection. Apply the same C++ filter first.
        custody = json.loads(subprocess.check_output(
            [*base, "--role", "custody", "--custody-columns"], timeout=30))
        check_coverage(custody["peers"], candidates, attempt_log)
    return cache, candidates


def peer_selection(peer_id, attempt_log, work):
    if peer_id is None:
        return ["--retry-columns", "--reserve-on-dial", "--peer-attempt-log", attempt_log or work / "attempts"]
    flags = ["--peer-id", peer_id]
    if attempt_log:
        flags += ["--peer-attempt-log", attempt_log]
    return flags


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
    if args.public_peers:
        cache, candidates = public_peers(args.public_peers, work, args.config, head // 32,
                                         genesis["genesis_validators_root"], args.attempt_log or work / "attempts",
                                         args.discovered_enrs)
    else:
        cache, candidates = args.peer_cache, {args.peer_id}
    selection = peer_selection(args.peer_id, args.attempt_log, work)
    if args.dial_timeout_ms is not None:
        selection = [*selection, "--dial-timeout-ms", str(args.dial_timeout_ms)]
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
        try:
            log = subprocess.check_output(cmd, text=True, timeout=600)
        except subprocess.CalledProcessError as exc:
            # Keep range-sync's peer diagnostic, without echoing Engine
            # connection arguments in an exception traceback.
            raise RuntimeError(f"native replay failed with exit {exc.returncode}") from None
        except subprocess.TimeoutExpired:
            raise RuntimeError("native replay timed out") from None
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
    if args.dial_timeout_ms is not None:
        result.update(dial_timeout_ms=args.dial_timeout_ms)
    if args.public_peers:
        requests, fallback_label, retries, rejected_label, failures = rows["range_requests"]
        require(fallback_label == "range_fallbacks" and rejected_label == "rejected_range_responses"
                and 0 <= int(retries) == int(failures) <= 1 and int(requests) > int(retries),
                "inconsistent first block retry")
        result.update(public_peer_records=len(candidates),
                      range_requests=int(requests), range_fallbacks=int(retries),
                      rejected_range_responses=int(failures),
                      custody_providers=int(rows["custody_providers"][0]),
                      column_fallbacks=int(rows["column_fallbacks"][0]))
        if args.discovered_enrs:
            result.update(discovery_sha256=digest(work / "discovered" / "peers.enr"))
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
    parser.add_argument("--dial-timeout-ms", type=int, help="cap native connection setup within 45000 ms")
    parser.add_argument("--snapshot-sha256", required=True)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--peer-cache", type=Path)
    selection.add_argument("--public-peers", type=Path, metavar="BEACON_PEERS",
                           help="import the public node and its connected peers with beacon-peers")
    parser.add_argument("--attempt-log", type=Path,
                        help="exclude prior reservations in both automatic and pinned peer modes")
    parser.add_argument("--discovered-enrs", type=Path, metavar="FILE",
                        help="merge a signed peers.enr from public discovery into automatic selection")
    parser.add_argument("--peer-id")
    parser.set_defaults(jobs=4)
    args = parser.parse_args()
    if args.discovered_enrs and not (args.public_peers and args.attempt_log):
        parser.error("--discovered-enrs requires --public-peers and --attempt-log")
    if args.dial_timeout_ms is not None and not 1 <= args.dial_timeout_ms <= 45000:
        parser.error("--dial-timeout-ms must be 1..45000")
    if bool(args.peer_cache) != (args.peer_id is not None) or args.peer_id == "":
        parser.error("--peer-cache and --peer-id must be supplied together")
    run(args)
