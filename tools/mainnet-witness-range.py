#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Execute cached mainnet witnesses between two independently pinned Fulu states."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory


single = runpy.run_path(str(Path(__file__).with_name("mainnet-witness.py")))
require, digest = single["require"], single["digest"]
LIMIT = 128 << 20  # eth-cpp tools/replay_rattle.py cache limit
DECIMAL = r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?"
GENESIS_TIME = 1606824023


def schedule(start, end):
    """Map each changed beacon root to one payload, oldest first."""
    roots = end.pop("history", None)
    size = end["slot"] - start["slot"]
    require(isinstance(roots, list) and 0 < size <= 8192 and len(roots) == size and
            roots[0] == start["block_root"], "invalid beacon history")
    roots.append(end["block_root"])
    require(all(isinstance(root, str) and single["ROOT"].fullmatch(root) and int(root, 16)
                for root in roots), "invalid history root")
    positions, skipped, seen = [], [], {roots[0]}
    for offset, root in enumerate(roots[1:], 1):
        slot = start["slot"] + offset
        parent = roots[offset - 1]
        if root == parent:
            skipped.append(slot)
            continue
        require(root not in seen, "repeated historical block")
        seen.add(root)
        positions.append((slot, parent))
    require(positions and positions[-1][0] == end["slot"] and
            len(positions) == int(end["number"], 16) - int(start["number"], 16),
            "execution count differs from beacon history")
    commitment = sha256(b"".join(bytes.fromhex(root[2:]) for root in roots)).hexdigest()
    return positions, skipped, commitment


def item(raw, pos, end):
    """Return the kind, payload start and exclusive end of a canonical RLP item."""
    require(pos < end, "truncated RLP item")
    tag = raw[pos]
    if tag < 128:
        return False, pos, pos + 1
    group = tag >= 192
    length = tag - (192 if group else 128)
    pos += 1
    if length > 55:
        stop = pos + length - 55
        require(stop <= end and raw[pos] != 0, "invalid RLP size")
        length = int.from_bytes(raw[pos:stop], "big")
        require(length > 55, "noncanonical RLP length")
        pos = stop
    require(pos + length <= end, "truncated RLP payload")
    require(group or length != 1 or raw[pos] >= 128, "noncanonical RLP byte")
    return group, pos, pos + length


def read_block(value):
    require(isinstance(value, str) and len(value) <= 2 + 2 * (8 << 20) and
            re.fullmatch(r"0x[0-9a-fA-F]+", value), "invalid raw block")
    raw = bytes.fromhex(value[2:])
    group, start, end = item(raw, 0, len(raw))
    require(group and end == len(raw), "expected a single RLP block")
    group, pos, stop = item(raw, start, end)
    require(group, "missing RLP header")
    fields = []
    while pos < stop:
        group, data, pos = item(raw, pos, stop)
        require(not group and len(fields) < 21, "invalid Fulu execution header")
        fields.append(raw[data:pos])
    require(len(fields) == 21 and all(len(fields[i]) == 32 for i in (0, 3, 5, 19)),
            "invalid Fulu execution fields")
    for index in (8, 10, 11):
        require(len(fields[index]) <= 8 and not fields[index].startswith(b"\0"), "bad RLP quantity")
    group, pos, stop = item(raw, stop, end)
    require(group, "missing transaction list")
    txs = 0
    while pos < stop:
        _, _, pos = item(raw, pos, stop)
        txs += 1
    # eth-cpp decodes the complete body, checks its commitments and hashes
    # this same RLP header. Count transactions independently of its summary.
    return dict(number=int.from_bytes(fields[8], "big"), gas=int.from_bytes(fields[10], "big"),
                parentHash="0x" + fields[0].hex(), stateRoot="0x" + fields[3].hex(),
                receiptsRoot="0x" + fields[5].hex(), parentBeaconRoot="0x" + fields[19].hex(),
                timestamp=int.from_bytes(fields[11], "big"), transactions=txs)


def invalid_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def decode(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=single["unique"],
                     parse_constant=invalid_constant)
    require(isinstance(obj, dict) and set(obj) == {"block", "witness"}, "invalid witness document")
    witness = obj["witness"]
    require(isinstance(witness, dict) and
            all(isinstance(witness.get(key), list) for key in ("headers", "state", "codes")) and
            witness["headers"], "invalid witness object")
    return read_block(obj["block"])


def verify(result, row, expected):
    single["verify_replay"](result, dict(number=hex(row["number"]), gasUsed=hex(row["gas"]),
                                         hash=expected))
    pattern = (rf'1 passed, 0 invalid, 0 unchecked, {row["transactions"]} transactions, '
               rf'{row["gas"]} gas in {DECIMAL} s, {DECIMAL} Mgas/s\n?')
    require(re.fullmatch(pattern, result.stderr), "invalid eth-cpp replay summary")


def check_block(args, staged, number, expected, start, end, position):
    path = args.cache / f"{number}.json"
    require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= LIMIT,
            f"missing or oversized witness {number}")
    with path.open("rb") as file:
        raw = file.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "oversized witness")
    row = decode(raw)
    require(row["number"] == number, f"wrong witness height {number}")
    if number == int(end["number"], 16):
        require(row["gas"] == int(end["gasUsed"], 16) and
                all(row[key] == end[key] for key in ("parentHash", "stateRoot", "receiptsRoot")),
                "wrong end execution commitment")
    if number == int(start["number"], 16) + 1:
        require(row["parentHash"] == start["hash"] and row["parentBeaconRoot"] == start["block_root"],
                "wrong start execution or beacon parent")
    slot, parent = position
    require(row["timestamp"] == GENESIS_TIME + 12 * slot and row["parentBeaconRoot"] == parent,
            f"wrong beacon slot or parent at {number}")
    # Only this private copy is opened by eth-cpp. The cache may be shared.
    staged.write_bytes(raw)
    result = subprocess.run([args.execution, "replay", "--network", "mainnet", "--jobs",
                             str(args.jobs), staged], text=True, capture_output=True, timeout=240)
    verify(result, row, expected)
    # Match the descending, insertion-ordered JSONL of tools/replay_rattle.py.
    record = dict(number=number, hash=expected, gas=row["gas"], parentHash=row["parentHash"],
                  witnessFileSHA256=sha256(raw).hexdigest())
    return record, row["transactions"], len(raw)


def run(args):
    require(1 <= args.jobs <= 64, "jobs must be 1..64")
    args.execution = args.execution.resolve(strict=True)
    beacon_sha, execution_sha = digest(args.beacon), digest(args.execution)
    start = single["beacon_header"](args.beacon, args.start, args.start_root)
    end = single["beacon_header"](args.beacon, args.end, args.end_root, history_from=start["slot"])
    positions, skipped, history_sha = schedule(start, end)
    base, tip = int(start["number"], 16), int(end["number"], 16)
    expected, records = end["hash"], sha256()
    transactions = gas = size = 0
    with TemporaryDirectory() as tmp:
        for number in range(tip, base, -1):
            record, count, length = check_block(args, Path(tmp) / "input.json", number, expected,
                                                start, end, positions[number - base - 1])
            records.update((json.dumps(record) + "\n").encode())
            expected = record["parentHash"]
            gas += record["gas"]
            transactions += count
            size += length
    require(expected == start["hash"], "disconnected witness chain")
    require(beacon_sha == digest(args.beacon) and execution_sha == digest(args.execution),
            "client changed during replay")
    return dict(start=start, end=end, first=base + 1, last=tip, blocks=tip - base, gas=gas,
                transactions=transactions, input_bytes=size, records_sha256=records.hexdigest(),
                history_sha256=history_sha, skipped_slots=skipped,
                beacon_sha256=beacon_sha, execution_sha256=execution_sha,
                witness_replayed=True, engine_synced=False)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("start", type=Path)
    parser.add_argument("end", type=Path)
    parser.add_argument("--start-root", required=True)
    parser.add_argument("--end-root", required=True)
    parser.add_argument("--execution", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    return parser.parse_args()


if __name__ == "__main__":
    try:
        print(json.dumps(run(arguments()), sort_keys=True, separators=(",", ":")))
    except (ValueError, OSError, RecursionError, subprocess.SubprocessError) as exc:
        sys.exit(f"mainnet-witness-range: {exc}")
