#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Bind an offline eth-cpp witness replay or a saved header to a pinned mainnet CL state."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = re.compile(r"0x[0-9a-f]{64}")
QUANTITY = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]{0,15})")
FIELDS = ("number", "hash", "parentHash", "stateRoot", "receiptsRoot", "gasUsed")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def beacon_header(beacon, state, trusted, history_from=None):
    require(ROOT.fullmatch(trusted) and int(trusted, 16), "invalid beacon state root")
    flags = [] if history_from is None else ["--history-from", str(history_from)]
    result = subprocess.run([beacon.resolve(strict=True), "execution-header", "--threads", "3",
                             "--state-root", trusted, *flags, state.resolve(strict=True)], capture_output=True,
                            timeout=240, text=True)
    require(result.returncode == 0, "beacon execution-header failed")
    header = json.loads(result.stdout, object_pairs_hook=unique)
    require(isinstance(header, dict) and header.get("state_root") == trusted and
            type(header.get("slot")) is int and header["slot"] > 0, "wrong beacon checkpoint")
    if history_from is not None:
        history = header.get("history")
        require(isinstance(history, list) and 0 < len(history) <= 8192 and
                len(history) == header["slot"] - history_from and
                all(isinstance(v, str) and ROOT.fullmatch(v) and int(v, 16) for v in history),
                "invalid beacon block root history")
    for key in (*FIELDS, "block_root"):
        pattern = QUANTITY if key in ("number", "gasUsed") else ROOT
        value = header.get(key)
        require(isinstance(value, str) and pattern.fullmatch(value), f"invalid CL header {key}")
    return header


def compare(header, record):
    # Support the eth-cpp replay summary and a standalone execution RPC block.
    require(isinstance(record, dict), "expected execution record")
    if "selection" in record:
        selection = record["selection"]
        require(isinstance(selection, dict) and selection.get("tag") == "finalized" and
                selection.get("last") == int(header["number"], 16), "wrong finalized EL endpoint")
        record = selection.get("anchor")
    elif "result" in record:
        require(record.get("error") is None, "execution RPC error")
        record = record["result"]
    require(isinstance(record, dict), "missing execution record")
    for key in FIELDS:
        require(record.get(key) == header[key], f"execution record mismatch at {key}")


def verify_replay(result, header):
    # eth-cpp checks gas, receipts and state against the RLP block, then emits
    # its hash. Match the entire success line to the committed CL payload.
    number, gas = (int(header[key], 16) for key in ("number", "gasUsed"))
    expected = f'{number} {header["hash"]} is valid, with {gas} gas'
    summary = rf"1 passed, 0 invalid, 0 unchecked, [0-9]+ transactions, {gas} gas in [^\n]+ Mgas/s\n?"
    require(result.returncode == 0 and result.stdout.splitlines() == [expected] and
            re.fullmatch(summary, result.stderr), "eth-cpp replay mismatch")


def digest(path):
    total = sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            total.update(chunk)
    return total.hexdigest()


def run(args):
    require(bool(args.execution) == bool(args.witness), "supply --execution and --witness together")
    require(args.record or args.witness, "supply a saved record or an execution witness")
    header = beacon_header(args.beacon, args.state, args.state_root)
    output = dict(header=header, beacon_sha256=digest(args.beacon), record_matched=False,
                  witness_replayed=False, engine_synced=False)
    if args.record:
        require(args.record.is_file() and args.record.stat().st_size <= 8 << 20, "invalid record size")
        raw = args.record.read_bytes()
        compare(header, json.loads(raw, object_pairs_hook=unique))
        output.update(record_matched=True, record_sha256=sha256(raw).hexdigest())
    if args.witness:
        path = args.witness
        require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= 512 << 20,
                "expected a bounded regular witness file")
        before = digest(path)
        result = subprocess.run([args.execution.resolve(strict=True), "replay", "--network", "mainnet",
                                 "--jobs", "2", path.resolve(strict=True)],
                                capture_output=True, text=True, timeout=240)
        verify_replay(result, header)
        require(digest(path) == before, "execution witness changed during replay")
        output.update(witness_replayed=True, witness_sha256=before,
                      execution_sha256=digest(args.execution))
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("--state-root", required=True)
    parser.add_argument("--record", type=Path, help="eth-cpp selection summary or RPC block JSON")
    parser.add_argument("--execution", type=Path, help="eth-cpp executable for offline witness replay")
    parser.add_argument("--witness", type=Path, help="saved JSON containing block and witness")
    try:
        print(json.dumps(run(parser.parse_args()), sort_keys=True))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"mainnet-witness: {exc}")
