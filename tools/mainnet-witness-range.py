#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Execute cached mainnet witnesses between two independently pinned Fulu states."""
import argparse
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory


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


def check_block(args, staged, number, expected, start, end, position, *, replay=True):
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
    if replay:
        # Only this private copy is opened by eth-cpp. The cache may be shared.
        staged.write_bytes(raw)
        result = subprocess.run([args.execution, "replay", "--network", "mainnet", "--jobs",
                                 str(args.jobs), staged], text=True, capture_output=True, timeout=240)
        verify(result, row, expected)
    # Match the descending, insertion-ordered JSONL of tools/replay_rattle.py.
    record = dict(number=number, hash=expected, gas=row["gas"], parentHash=row["parentHash"],
                  witnessFileSHA256=sha256(raw).hexdigest())
    return record, row["transactions"], len(raw)


def snapshot(report):
    return (json.dumps(dict(format="mainnet-witness-range-v1", **report),
                       sort_keys=True, separators=(",", ":")) + "\n").encode()


def previous(path, pin):
    if pin is None:
        require(not path.is_symlink() and not path.exists(), "progress already exists, supply its pin")
        return None
    require(re.fullmatch("[0-9a-f]{64}", pin), "invalid progress pin")
    require(path.is_file() and not path.is_symlink(), "expected regular progress file")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 256 << 10,
                "invalid progress file")
        raw = file.read((256 << 10) + 1)
    require(len(raw) == info.st_size and sha256(raw).hexdigest() == pin, "progress digest mismatch")
    return raw


def finished(path, pin):
    raw = previous(path, pin)
    row = json.loads(raw.decode("utf-8"), object_pairs_hook=single["unique"],
                     parse_constant=invalid_constant)
    require(isinstance(row, dict), "expected a witness range report")
    if "format" in row:
        row.pop("format")
        require(raw == snapshot(row), "invalid progress snapshot")
    elif "progress_sha256" in row:
        commitment = row.pop("progress_sha256")
        require(commitment == sha256(snapshot(row)).hexdigest(), "wrong embedded progress digest")
    counts = ("first", "last", "blocks", "gas", "transactions", "input_bytes")
    hashes = ("beacon_sha256", "execution_sha256", "history_sha256", "records_sha256")
    require(set(row) == {*counts, *hashes, "start", "end", "skipped_slots", "witness_replayed",
                         "engine_synced"}, "unexpected witness report fields")
    require(row["witness_replayed"] is True and row["engine_synced"] is False,
            "expected a completed offline replay")
    require(all(type(row[k]) is int and 0 <= row[k] < 2**64 for k in counts) and
            all(isinstance(row[k], str) and re.fullmatch("[0-9a-f]{64}", row[k]) and
                int(row[k], 16) for k in hashes), "invalid report count or digest")
    start, end = row["start"], row["end"]
    for header in (start, end):
        require(isinstance(header, dict) and
                set(header) == {*single["FIELDS"], "slot", "state_root", "block_root"} and
                type(header["slot"]) is int and 0 < header["slot"] < 2**64, "invalid checkpoint")
        for key, value in header.items():
            if key == "slot":
                continue
            quantity = key in ("number", "gasUsed")
            pattern = single["QUANTITY" if quantity else "ROOT"]
            require(isinstance(value, str) and pattern.fullmatch(value) and (quantity or int(value, 16)),
                    f"invalid checkpoint {key}")
    skipped, blocks = row["skipped_slots"], row["blocks"]
    delta = end["slot"] - start["slot"]
    require(isinstance(skipped, list) and 0 < blocks <= delta <= 8192 and
            blocks + len(skipped) == delta and
            all(type(s) is int and start["slot"] < s < end["slot"] for s in skipped) and
            skipped == sorted(set(skipped)), "invalid slot coverage")
    require(row["first"] == int(start["number"], 16) + 1 and
            row["last"] == int(end["number"], 16) and row["last"] - row["first"] + 1 == blocks and
            row["gas"] >= int(end["gasUsed"], 16) and 0 < row["input_bytes"] <= blocks * LIMIT,
            "invalid execution coverage")
    return row


def compare(left, left_pin, right, right_pin):
    a, b = finished(left, left_pin), finished(right, right_pin)
    binaries = [a.pop("execution_sha256"), b.pop("execution_sha256")]
    require(binaries[0] != binaries[1], "expected distinct execution binaries")
    for key in a:
        require(a[key] == b[key], f"witness reports disagree at {key}")
    # Comparison only. Never issue a replay result or resumable progress pin.
    a.pop("witness_replayed")
    return dict(**a, reports_matched=True, execution_binaries=binaries,
                report_sha256=[left_pin, right_pin])


def publish(path, pin, raw):
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Serialize cooperating publishers and reject a stale continuation.
        fcntl.flock(directory, fcntl.LOCK_EX)
        if previous(path, pin) == raw:
            return
        with NamedTemporaryFile(dir=path.parent, delete=False) as file:
            tmp = Path(file.name)
            try:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
                if pin is None:
                    os.link(tmp, path)
                    tmp.unlink()
                else:
                    os.replace(tmp, path)
                os.fsync(directory)
            finally:
                tmp.unlink(missing_ok=True)
    finally:
        os.close(directory)


def run(args):
    require(1 <= args.jobs <= 64, "jobs must be 1..64")
    require(args.progress or (args.resume_sha256 is None and args.max_blocks is None),
            "bounded work and resume require --progress")
    require(args.max_blocks is None or 1 <= args.max_blocks <= 8192, "max blocks must be 1..8192")
    old = None
    if args.progress:
        require(args.progress.parent.resolve() != args.cache.resolve() or
                not re.fullmatch(r"[0-9]+\.json", args.progress.name), "progress overlaps witness cache")
        old = previous(args.progress, args.resume_sha256)
    args.execution = args.execution.resolve(strict=True)
    beacon_sha, execution_sha = digest(args.beacon), digest(args.execution)
    start = single["beacon_header"](args.beacon, args.start, args.start_root)
    end = single["beacon_header"](args.beacon, args.end, args.end_root, history_from=start["slot"])
    positions, skipped, history_sha = schedule(start, end)
    base, tip = int(start["number"], 16), int(end["number"], 16)
    context = dict(start=start, end=end, last=tip, history_sha256=history_sha, skipped_slots=skipped,
                   beacon_sha256=beacon_sha, execution_sha256=execution_sha, engine_synced=False)
    restored = 0
    if old is not None:
        saved = json.loads(old.decode("utf-8"), object_pairs_hook=single["unique"],
                           parse_constant=invalid_constant)
        require(isinstance(saved, dict) and type(saved.get("blocks")) is int and
                0 < saved["blocks"] <= len(positions) and
                all(saved.get(k) == v for k, v in context.items()), "incompatible progress")
        restored = saved["blocks"]
    limit = min(len(positions), restored + (args.max_blocks or len(positions)))
    expected, records = end["hash"], sha256()
    transactions = gas = size = 0

    def report(count):
        return dict(**context, first=tip - count + 1, blocks=count, gas=gas,
                    transactions=transactions, input_bytes=size, records_sha256=records.hexdigest(),
                    witness_replayed=count == len(positions))

    with TemporaryDirectory() as tmp:
        for offset in range(limit):
            number = tip - offset
            record, count, length = check_block(args, Path(tmp) / "input.json", number, expected,
                                                start, end, positions[number - base - 1],
                                                replay=offset >= restored)
            records.update((json.dumps(record) + "\n").encode())
            expected = record["parentHash"]
            gas += record["gas"]
            transactions += count
            size += length
            # Rebuild every field, including the ordered exact-file digest,
            # before using the previous run's parent hash for new execution.
            if offset + 1 == restored:
                require(snapshot(report(restored)) == old, "changed witness cache or progress")
    require(limit < len(positions) or expected == start["hash"], "disconnected witness chain")
    require(beacon_sha == digest(args.beacon) and execution_sha == digest(args.execution),
            "client changed during replay")
    result = report(limit)
    if args.progress:
        raw = snapshot(result)
        publish(args.progress, args.resume_sha256, raw)
        result["progress_sha256"] = sha256(raw).hexdigest()
    return result


def comparison_arguments():
    parser = argparse.ArgumentParser(prog=f"{sys.argv[0]} compare",
                                     description="Compare two pinned, completed witness reports")
    parser.add_argument("left", type=Path)
    parser.add_argument("left_pin", metavar="LEFT_SHA256")
    parser.add_argument("right", type=Path)
    parser.add_argument("right_pin", metavar="RIGHT_SHA256")
    return parser.parse_args(sys.argv[2:])


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, epilog="See also: compare --help")
    parser.add_argument("beacon", type=Path)
    parser.add_argument("start", type=Path)
    parser.add_argument("end", type=Path)
    parser.add_argument("--start-root", required=True)
    parser.add_argument("--end-root", required=True)
    parser.add_argument("--execution", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--progress", type=Path, help="publish progress after this run succeeds")
    parser.add_argument("--resume-sha256", help="pin from the previous trusted run's progress_sha256")
    parser.add_argument("--max-blocks", type=int, help="maximum new executions for this run")
    return parser.parse_args()


if __name__ == "__main__":
    try:
        result = compare(**vars(comparison_arguments())) if sys.argv[1:2] == ["compare"] else run(arguments())
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    except (ValueError, OSError, RecursionError, subprocess.SubprocessError) as exc:
        sys.exit(f"mainnet-witness-range: {exc}")
