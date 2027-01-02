#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare the C++ client with a finalized public devnet checkpoint on demand."""
import argparse
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
from tempfile import TemporaryDirectory

from hegota_checkpoints import CONFIG as HEGOTA, ROOT
from hegota_pair import BOGOTA, EL_GENESIS, EL_HASH, SETUP, labels
from orbit_engine import server
import orb2_checkpoint as orb2
from orbit import require

NETWORKS = {
    "orb-devnet-2": (orb2.CONFIG, "0x80aaec9d75ea1a408bb8a2c3c85d370c5582200dd3debfbf5e078d9749821063"),
    "hegota-devnet-1": (HEGOTA, "0xc0150c68bf2042cb73f8ece7fffa2e6f8c8cbdc9a6b835f8d7f5de7367e4ded5"),
}


def fetch(url, binary=False):
    limit = 96 << 20 if binary else 65536
    mime = "application/octet-stream" if binary else "application/json"
    response = subprocess.check_output(["curl", "-q", "-sS", "--max-time", "60", "--max-filesize",
                                        str(limit), "-H", "Accept: " + mime, "-w", "%{http_code}", url])
    raw, status = response[:-3], response[-3:]
    if status == b"404":
        raise FileNotFoundError(url)
    require(status == b"200", f"HTTP {status!r} from {url}")
    require(0 < len(raw) <= limit, "unexpected response length")
    return raw if binary else json.loads(raw)


def header(url, slot):
    obj = fetch(f"{url}/eth/v1/beacon/headers/{slot}")
    data = obj["data"]
    msg = data["header"]["message"]
    require(obj["finalized"] is True and obj["execution_optimistic"] is False and
            data["canonical"] is True and ROOT.fullmatch(data["root"]) and
            ROOT.fullmatch(msg["state_root"]), "unverified public header")
    n = int(msg["slot"])
    require(n >= 0 and (slot == "finalized" or n == slot), "wrong public slot")
    return n, data["root"], msg["state_root"]


def verify_public_execution(result):
    """Compare fixed canonical heights, since the public head may have advanced."""
    network = result["network"]
    require(network in NETWORKS and result["engine_checked"], "missing paired devnet replay")
    orb = network == "orb-devnet-2"
    url = f"https://rpc.{network}.ethpandaops.io"

    def rpc(method, params):
        body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params))
        raw = subprocess.check_output(["curl", "-q", "-fsS", "--max-time", "25",
                                       "--max-filesize", "4000000", "-H", "Content-Type: application/json",
                                       "-d", body, url])
        reply = json.loads(raw)
        require(reply.get("jsonrpc") == "2.0" and reply.get("id") == 1 and "error" not in reply
                and reply.get("result") is not None, f"missing public {method} result")
        return reply["result"]

    chain = int(rpc("eth_chainId", []), 16)
    require(chain == (708091751 if orb else 702633016), "wrong public execution chain")
    checks = {0: orb2.EL_BLOCK if orb else EL_HASH}
    for labels_at in (result.get("labels_before", {}), result["labels_after_restart"]):
        for row in labels_at.values():
            if row is not None:
                height, block = row
                require(checks.setdefault(height, block) == block, "conflicting execution labels")
    for height, block in sorted(checks.items()):
        data = rpc("eth_getBlockByNumber", [hex(height), False])
        require(int(data["number"], 16) == height and data["hash"] == block,
                f"public execution mismatch at {height}")
    result.update(chain_id=chain, public_el_hashes_checked=sorted(checks))


def execution_count(port):
    conn = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request("GET", "/metrics")
        reply = conn.getresponse()
        require(reply.status == 200, "missing eth-cpp metrics")
        metrics = reply.read(65536).decode()
    finally:
        conn.close()
    count = re.search(r"^eth_cpp_valid_blocks_total (\d+)$", metrics, re.M)
    require(count, "missing executed block counter")
    return int(count[1])


def copy_snapshot(source, db):
    # A historical overlap test must never update forkchoice on the source DB.
    # Work from a disposable copy of a closed, checkpointed eth-cpp database.
    db.mkdir()
    wal = Path(str(source) + "-wal")
    journal = Path(str(source) + "-journal")

    def identity():
        require(all(not path.exists() or not path.stat().st_size for path in (wal, journal)),
                "snapshot must be closed and checkpointed")
        st = source.stat()
        return st.st_ino, st.st_size, st.st_mtime_ns

    before = identity()
    shutil.copyfile(source, db / "chain.sqlite")
    require(identity() == before, "execution snapshot changed during copy")


def canonical_payloads(read, rows):
    # Only count the requested interval. A snapshot can contain history
    # before or after it, and a fresh Engine can have a pending final bid.
    digest = sha256()
    transactions = gas = 0
    for row in rows:
        height = int(row[2])
        el = read(hex(height))
        require(int(el["number"], 16) == height and
                (el["hash"], el["parentHash"], el["stateRoot"]) == tuple(row[3:6]),
                f"canonical execution mismatch at {height}")
        hashes = el["transactions"]
        require(isinstance(hashes, list) and len(hashes) == int(row[6]) and
                int(el["gasUsed"], 16) == int(row[7]), f"execution totals differ at {height}")
        for tx in hashes:
            require(isinstance(tx, str) and ROOT.fullmatch(tx), "invalid transaction hash")
            digest.update(bytes.fromhex(tx[2:]))
        transactions += len(hashes)
        gas += int(row[7])
    return dict(last_canonical_execution=int(rows[-1][2]), canonical_transactions=transactions,
                canonical_gas=gas, canonical_transactions_sha256=digest.hexdigest())


def replay_execution(args, tmp, cmd, result):
    orb = args.network == "orb-devnet-2"
    advance = orb or args.resume_slot is not None
    spec, genesis = (orb2.EL_SPEC, orb2.EL_BLOCK) if orb else (EL_GENESIS, EL_HASH)
    require(sha256(args.execution_genesis.read_bytes()).hexdigest() == spec, "wrong EL genesis")
    db = tmp / "db"
    if args.execution_snapshot:
        copy_snapshot(args.execution_snapshot, db)
    options = [] if orb else ["--bogota-time", str(BOGOTA)]
    if advance:
        options += ["--update-forkchoice", "--forkchoice-timeout-ms", "120000"]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with server(args, db, args.execution_genesis, devnet=args.network, rpc_port=port) as (auth, read):
        require(read("0x0")["hash"] == genesis, "wrong execution network")
        prior = labels(read)
        initial = execution_count(port)
        # Long intervals also fetch multiple blob batches per payload.
        # Bound the whole run while keeping the per-request limits intact.
        timeout = min(3600, max(600, 8 * (result["slot"] - result["start"])))
        try:
            log = subprocess.check_output([args.beacon.resolve(), *cmd[:-1], "--trace-payloads",
                                           *options, *auth, cmd[-1]], text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"paired replay exceeded {timeout}s") from None
        executed = execution_count(port) - initial
        rows = [line.split() for line in log.splitlines() if line.startswith("payload ")]
        require(rows and all(len(row) == 8 for row in rows) and
                len(rows) == executed == len({row[3] for row in rows}),
                "payload count differs from actual eth-cpp executions")
        after = labels(read)
        canonical = rows
        if advance:
            base, parent = prior["latest"]
            if args.resume_slot is None:
                require([base, parent] == [0, genesis], "wrong initial execution head")
            else:
                require(base > 0, "empty execution snapshot")
                result.update(labels_before=prior, resume_slot=args.resume_slot)
            count = after["latest"][0] - base
            require(count > 0 and count in (executed, executed - 1), "wrong execution head")
            for i, row in enumerate(rows):
                require(int(row[2]) == base + i + 1 and row[4] == parent, "disconnected execution chain")
                parent = row[3]
            canonical = rows[:count]
            require(canonical[-1][3] == after["latest"][1], "execution head hash mismatch")
            for tag in ("safe", "finalized"):
                if prior[tag]:
                    require(after[tag] and after[tag][0] >= prior[tag][0] and
                            read(hex(prior[tag][0]))["hash"] == prior[tag][1],
                            f"lost previous {tag} block")
        else:
            require(after == prior, "replay moved execution forkchoice")
        summary = canonical_payloads(read, canonical)
    with server(args, db, args.execution_genesis, devnet=args.network) as (_, read):
        require(labels(read) == after, "execution restart changed labels")
        require(canonical_payloads(read, canonical) == summary, "execution restart changed transactions")
    result.update(summary, engine_checked=True, executed=executed, first_execution=int(rows[0][2]),
                  last_execution=int(rows[-1][2]), labels_after_restart=after,
                  eth_cpp_sha256=sha256(args.execution.read_bytes()).hexdigest())
    return log


def verify_archive(args, tmp, result, anchor, root, expected, log):
    # Reopen exactly the range written by the follower. No HTTP or Engine
    # endpoints are passed to this independent read of the archived SSZ.
    branch, = (tmp / "archive" / "ranges").iterdir()
    columns = branch / "columns"
    if not columns.exists():  # A range without blobs has no sidecar files.
        columns = tmp / "empty"
        columns.mkdir()
    out = tmp / "offline.ssz"
    cmd = [args.beacon.resolve(), "blocks", "--config", args.config, "--threads", "4",
           "--payload-dir", branch / "envelopes", "--column-dir", columns,
           "--require-columns", args.setup, "--state-root", root, "--target-root",
           result["block_root"], "--out", out, anchor, *sorted((branch / "blocks").glob("*.ssz"))]
    replay = subprocess.check_output(cmd, text=True, timeout=300)
    summary = f'blocks {result["blocks"]} envelopes {result["envelopes"]} engine unchecked'
    require(summary in replay.splitlines() and out.read_bytes() == expected,
            "offline archive replay differs from live checkpoint")
    live = [r for r in log.splitlines() if r.startswith("verified_columns ")]
    offline = [r for r in replay.splitlines() if r.startswith("verified_columns ")]
    require(offline == live, "offline column coverage differs from live verification")
    result["archive_checked"] = True


def run(args, tmp):
    orb = args.network == "orb-devnet-2"
    recover_blobs = getattr(args, "recover_blobs", False)
    from_blobs = getattr(args, "columns_from_blobs", False)
    require(not (recover_blobs and from_blobs), "choose one blob mode")
    require(not (recover_blobs or from_blobs) or args.setup, "blob modes require a trusted setup")
    pair = (args.execution, args.execution_genesis, args.execution_snapshot)
    require(not args.verify_archive or args.setup, "archive replay requires a trusted setup")
    if args.verify_public_el:
        require(args.execution and (orb or args.resume_slot is not None),
                "public EL verification requires an advancing eth-cpp replay")
    if args.resume_slot is not None:
        require(args.resume_slot > 0 and args.execution_snapshot and args.verify_archive,
                "resume requires a positive slot, closed execution snapshot and archive verification")
    if any(pair):
        require(args.execution and args.execution_genesis and args.setup,
                "paired replay requires eth-cpp, execution genesis and a trusted setup")
        if orb and args.resume_slot is None:
            require(not args.execution_snapshot and args.end_slot is not None and args.end_slot > 0,
                    "Orb 2 starts at genesis and requires an explicit positive --end-slot")
        elif not orb:
            require(args.execution_snapshot, "Hegotá 1 requires a closed execution snapshot")
    if args.setup:
        require(sha256(args.setup.read_bytes()).hexdigest() == SETUP, "wrong KZG setup")
    source = f"https://beacon.{args.network}.ethpandaops.io"
    digest, genesis = NETWORKS[args.network]
    require(sha256(args.config.read_bytes()).hexdigest() == digest, "wrong network configuration")
    require(fetch(source + "/eth/v1/beacon/genesis")["data"]["genesis_validators_root"] == genesis,
            "unexpected public network")
    end, block, state = header(source, args.end_slot if args.end_slot is not None else "finalized")
    target = tmp / "target.ssz"
    expected = fetch(f"{source}/eth/v2/debug/beacon/states/{state}", True)
    common = ["--config", args.config, "--threads", "4", "--out", target]
    result = dict(network=args.network, slot=end, block_root=block, state_root=state,
                  engine_checked=False, finality_source=source)
    if orb and not args.setup:
        anchor = tmp / "public.ssz"
        anchor.write_bytes(expected)
        cmd = ["state", *common, "--state-root", state, anchor]
        result.update(mode="checkpoint_only")
    else:
        require(args.setup and end > 0, "need a trusted setup and a post-genesis finalized block")
        if args.resume_slot is not None:
            require(args.resume_slot < end, "resume slot must precede finalized target")
            start, _, root = header(source, args.resume_slot)
        elif orb and args.execution:
            start, block0, root = header(source, 0)
            require((block0, root) == (orb2.BLOCK, orb2.STATE), "wrong Orb 2 genesis header")
        else:
            require(end >= 32, "need one finalized epoch")
            for slot in range(end - 32, end):
                try:
                    start, _, root = header(source, slot)
                    break
                except FileNotFoundError:
                    continue
            else:
                raise ValueError("no canonical block in prior 32 slots")
        anchor = tmp / "start.ssz"
        anchor.write_bytes(fetch(f"{source}/eth/v2/debug/beacon/states/{root}", True))
        if orb and start == 0:
            require(sha256(anchor.read_bytes()).hexdigest() == orb2.GENESIS, "wrong genesis bytes")
        cmd = ["follow", *common, "--state-root", root, "--source", source, "--by-root",
               "--finalized-slot", str(end), "--require-columns", args.setup,
               "--prefetch-ancestry", "3", "--prefetch-envelopes", "2"]
        if from_blobs:
            cmd.append("--columns-from-blobs")
        else:
            cmd.extend(["--recover-blobs" if recover_blobs else "--recover-columns",
                        "--prefetch-columns", "2"])
        cmd.append(anchor)
        if args.resume_slot is not None:
            cmd[-1:-1] = ["--retry-root-reads", "--retry-envelopes"]
        if args.verify_archive:
            cmd[-1:-1] = ["--archive-dir", tmp / "archive"]
        result.update(mode="signed_replay", start=start)
    if args.execution:
        log = replay_execution(args, tmp, cmd, result)
    else:
        log = subprocess.check_output([args.beacon.resolve(), *cmd], text=True, timeout=300)
    for key, value in [("state_root", state), ("block_root", block)]:
        require(f"{key} {value}" in log.splitlines(), f"wrong terminal {key}")
    require(target.read_bytes() == expected, "checkpoint bytes differ")
    if result["mode"] == "signed_replay":
        status = "enabled" if args.execution else "unchecked"
        counts = re.search(rf"^blocks (\d+) envelopes (\d+) engine {status}$", log, re.M)
        require(counts and 0 < int(counts[1]) <= end - start, "missing replay summary")
        if args.execution:
            require(int(counts[2]) == result["executed"], "not every envelope was executed")
        columns = re.findall(r"^verified_columns \d+ 0x[0-9a-f]{64} count (\d+) blobs (\d+)$", log, re.M)
        result.update(blocks=int(counts[1]), envelopes=int(counts[2]),
                      columns=sum(int(c) for c, _ in columns),
                      cell_proofs=sum(int(c) * int(b) for c, b in columns))
        if from_blobs:
            sourced = re.findall(r"^source_blobs (\d+) (0x[0-9a-f]{64}) count (\d+) commitments (\d+)$",
                                 log, re.M)
            checked = re.findall(r"^verified_columns (\d+) (0x[0-9a-f]{64}) count 64 blobs (\d+)$",
                                 log, re.M)
            require([(s, r, n) for s, r, b, n in sourced if 0 < int(b) <= int(n)] == checked
                    and len(sourced) == len(checked) == len(columns), "inconsistent blob source")
            result.update(blob_payloads=len(sourced), source_blobs=sum(int(b) for _, _, b, _ in sourced),
                          blob_batches=sum((int(b) + 5) // 6 for _, _, b, _ in sourced))
        if recover_blobs:
            def recoveries(label):
                rows = re.findall(rf"^{label} (\d+) (0x[0-9a-f]{{64}}) count (\d+)$", log, re.M)
                return {(int(slot), root): int(n) for slot, root, n in rows}
            blobs, missing = recoveries("recovery_blobs"), recoveries("recovered_columns")
            require(blobs.keys() == missing.keys(), "inconsistent recovery reports")
            result["blob_recoveries"] = [
                dict(slot=slot, root=root, blobs=n, restored_columns=missing[slot, root])
                for (slot, root), n in sorted(blobs.items())]
        if args.verify_archive:
            verify_archive(args, tmp, result, anchor, root, expected, log)
        if args.verify_public_el:
            verify_public_execution(result)
    print(json.dumps(dict(result, sha256=sha256(expected).hexdigest(),
                          beacon_sha256=sha256(args.beacon.read_bytes()).hexdigest())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("network", choices=NETWORKS)
    parser.add_argument("config", type=Path)
    parser.add_argument("--setup", type=Path)
    parser.add_argument("--recover-blobs", action="store_true",
                        help="rebuild missing columns from full blobs instead of spare columns")
    parser.add_argument("--columns-from-blobs", action="store_true",
                        help="derive all selected Gloas+ columns from blobs by versioned hash")
    parser.add_argument("--verify-archive", action="store_true",
                        help="repeat signed replay offline with the archived columns and envelopes")
    parser.add_argument("--verify-public-el", action="store_true",
                        help="check chain ID, genesis and restarted execution labels against public RPC")
    parser.add_argument("--end-slot", type=int, help="require this exact finalized slot instead of latest")
    parser.add_argument("--execution", type=Path, help="eth-cpp with named devnet support")
    parser.add_argument("--execution-genesis", type=Path)
    parser.add_argument("--execution-snapshot", type=Path,
                        help="closed chain.sqlite for a Hegotá overlap check or a paired resume")
    parser.add_argument("--resume-slot", type=int,
                        help="advance a copy of the execution snapshot from this finalized beacon slot")
    parser.set_defaults(jobs=4)
    with TemporaryDirectory() as tmp:
        run(parser.parse_args(), Path(tmp))
