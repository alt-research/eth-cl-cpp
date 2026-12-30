#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Orb ranges against saved public and cross-client checkpoint digests."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import unpack_from
import subprocess
from tempfile import TemporaryDirectory

from orbit import CONFIG_SHA, require

CHECKPOINTS = Path(__file__).resolve().parents[1] / "docs/results/orb-8320-10656.jsonl"
CONTINUATION = CHECKPOINTS.with_name("orb-after-10656.jsonl")
PAIRED = CHECKPOINTS.with_name("orb-12064-paired.jsonl")
PAIRED_ENDS = (*range(12160, 13441, 64), 13472, 13536, 13600, 13696, 13792, 13824,
               13920, 13952, 14048, 14112, 14208, 14304, 14400, 14432, 14528, 14624,
               14752, 14784)
HASH = re.compile(r"0x[0-9a-f]{64}")
# Native target slot, signed blocks, blob-bearing envelopes and cell proofs.
NATIVE = ((14816, 27, 24, 12736), (14822, 6, 7, 3200), (14848, 26, 27, 12032),
          (14880, 25, 25, 13312), (14912, 29, 30, 14720), (14976, 55, 51, 26048),
          (15232, 248, 233, 111552))
SKIPPED_BIDS = {9386, 9696, 10247, 10338, 10467, 10728, 11034, 11089, 11113, 11371,
                11390, 11592, 11639, 11809, 13187, 13373, 13555, 13962, 14130, 14342,
                14541, 14641, 14974}


def paired_checkpoints(path):
    # Each restart must extend the exact sequence, including the 128-slot range.
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    require(len(rows) == len(PAIRED_ENDS), "unexpected paired Orb checkpoint count")
    start = 12064
    for row, end in zip(rows, PAIRED_ENDS):
        require(type(row["start"]) is int and type(row["end"]) is int and
                (row["start"], row["end"]) == (start, end),
                f"expected paired Orb checkpoint {start} to {end}")
        require(row["restart_checked"] is True and row["canonical_header_checked"] is True
                and row["rattle_byte_match"] is True, f"unverified paired checkpoint at {end}")
        # Each selected blob-bearing payload contributes 64 columns and
        # one cell proof per blob per column in these captures.
        cols, proofs = row["verified_columns"], row["cell_proofs"]
        require(all(type(n) is int for n in (row["blocks"], row["envelopes"], cols, proofs)) and
                0 < row["blocks"] <= end - start and 0 < row["envelopes"] <= row["blocks"] + 1 and
                0 <= cols <= 64 * row["envelopes"] and cols % 64 == proofs % 64 == 0 and
                proofs >= cols and (cols == 0) == (proofs == 0),
                f"inconsistent paired counts at {end}")
        labels = row["execution_labels"]
        height, root = labels["latest"]
        require(labels["safe"] == labels["finalized"] and
                all(type(n) is int and isinstance(h, str) and HASH.fullmatch(h)
                    for n, h in (labels["latest"], labels["safe"], labels["finalized"])) and
                0 < labels["safe"][0] <= height,
                f"unexpected paired execution labels at {end}")
        # The live follower imports a selected anchor bid. Offline 'blocks'
        # starts with the first child and only counts envelopes in the input.
        yield dict(slot=end, state=row["state"], block=row["block"], sha256=row["sha256"],
                   blocks=row["blocks"], envelopes=row["envelopes"] - (start not in SKIPPED_BIDS),
                   latest=height, execution_hash=root, labels=labels)
        start = end


def native_checkpoint(previous, end, blocks, requests, proofs):
    data = json.loads(CHECKPOINTS.with_name(f"orb-{end}-native.json").read_text())
    result = data["result"]
    children = blocks - sum(previous["slot"] < n < end for n in SKIPPED_BIDS)
    envelopes = children + (previous["slot"] not in SKIPPED_BIDS)
    require(data["network"] == "orb-devnet-1" and data["execution_checked"] is True and
            data["public_header_match"] is True and data["public_execution_match"] is True and
            data["block_and_envelope_source"] == "native libp2p" and
            data["column_source"] == "same libp2p peer as blocks" and
            data["anchor"] == previous["slot"] and data["anchor_sha256"] == previous["sha256"] and
            data["start_labels"] == previous["labels"] and data["end"] == end and
            result["slot"] == [str(end)], f"wrong native Orb checkpoint linkage at {end}")
    indices = data["column_indices"]
    require(len(indices) == 64 and all(type(i) is int and 0 <= i < 128 for i in indices) and
            indices == sorted(set(indices)) and indices[0] < 64 <= indices[-1] and
            result["verified_columns"] == [str(requests * 64), "column_requests", str(requests)] and
            result["blocks"] == [str(blocks), "envelopes", str(envelopes), "engine", "enabled"],
            f"wrong native counts or column selection at {end}")
    peer, = result["libp2p_peer"]
    if end >= 14822:
        require(peer == previous["peer"] and indices == previous["indices"] and
                result["custody_indices"] == [",".join(map(str, indices))] and
                data["strict_discovery_excluded_zero_syncnets"] is True,
                "custody selection differs from the explicit native selection")
    if end >= 14848:
        require(result["custody_providers"] == ["1"], "wrong native custody provider count")
    # Through 14,912 a zero fork-choice label preserved the existing label.
    # At 14,976 finality advances to the previous range's execution head.
    labels = data["labels_after_restart"]
    height, root = labels["latest"]
    zero = "0x" + "00" * 32
    if end == 15232:
        # The finalized execution block now falls inside this range. Its
        # hash must also occur in the signed payload chain below.
        requested = "0x956680b69690d407c3b46c3ee8f6290010e01fec9f3b74b665f844c30a709dbe"
        final = [14538, requested]
    else:
        requested = previous["execution_hash"] if end == 14976 else zero
        final = previous["labels"]["latest" if end == 14976 else "finalized"]
    require(type(height) is int and height == previous["latest"] + envelopes - 1 and
            result["execution_head"] == [root, "safe", requested, "finalized", requested] and
            labels["safe"] == labels["finalized"] == final,
            f"wrong native execution labels at {end}")
    state, = result["state_root"]
    block, = result["block_root"]
    return dict(slot=end, state=state, block=block, sha256=data["output_sha256"],
                blocks=blocks, envelopes=children, latest=height, execution_hash=root, labels=labels,
                peer=peer, indices=indices, column_lists=requests, proofs=proofs)


def checkpoints(through=None):
    rows = [json.loads(line) for line in CHECKPOINTS.read_text().splitlines()]
    require(len(rows) == 74 and rows[0]["slot"] == 8320 and rows[-1]["slot"] == 10656,
            "incomplete Orb checkpoint table")
    tail = [json.loads(line) for line in CONTINUATION.read_text().splitlines()]
    require([row["slot"] for row in tail] == [*range(10688, 10977, 32), 12064],
            "incomplete Orb continuation table")
    rows.extend(tail)
    rows.extend(paired_checkpoints(PAIRED))
    for native in NATIVE:
        if through is not None and through < native[0]:
            break
        rows.append(native_checkpoint(rows[-1], *native))
    for row in rows:
        roots = ("block", "state", "execution_hash")
        require(re.fullmatch("[0-9a-f]{64}", row["sha256"]) and row["latest"] > 0 and
                all(HASH.fullmatch(row[key]) for key in roots),
                "invalid Orb checkpoint digest")
    for a, b in zip(rows, rows[1:]):
        # Per-range verification includes the final bid. The Engine head
        # instead counts the anchor bid if the next signed block selected it.
        skipped = sum(a["slot"] < n < b["slot"] for n in SKIPPED_BIDS)
        advance = b["blocks"] - skipped - (a["slot"] in SKIPPED_BIDS)
        require(b["latest"] == a["latest"] + advance, "wrong checkpoint execution height")
        limit = 96 if a["slot"] >= 12064 else 33
        if (a["slot"], b["slot"]) == (10976, 12064):
            limit = 1088
        elif (a["slot"], b["slot"]) == (14624, 14752):
            limit = 128
        elif (a["slot"], b["slot"]) == (14976, 15232):
            limit = 256
        require(0 < b["blocks"] <= b["slot"] - a["slot"] <= limit and
                b["envelopes"] == b["blocks"] - skipped, "invalid range dimensions")
    return rows


def native_columns(path, indices, slot, root, blobs):
    # Check Izar SSZ list offsets, selection and attribution. The paired
    # capture performed KZG verification. This checks the archived inventory.
    width = 56 + (2048 + 48) * blobs
    require(path.stat().st_size == 64 * (4 + width), f"wrong column list size at {slot}")
    raw = path.read_bytes()
    offsets = unpack_from("<64I", raw)
    for i, index in enumerate(indices):
        at = 256 + i * width
        require(offsets[i] == at and unpack_from("<QIIQ32s", raw, at) ==
                (index, 56, 56 + 2048 * blobs, slot, bytes.fromhex(root[2:])),
                f"wrong native column {index} at {slot}")


def native_inventory(folder, blocks, a, b):
    # Recover each block root from its signed child, ending at the pinned
    # header. The C++ replay authenticates the same links and state roots.
    roots = {}
    head = b["block"]
    for path in reversed(blocks):
        slot = int(path.stem)
        roots[slot] = head
        raw = path.read_bytes()
        msg, = unpack_from("<I", raw)
        require(unpack_from("<Q", raw, msg)[0] == slot, f"wrong signed block slot at {slot}")
        head = "0x" + raw[msg + 16:msg + 48].hex()
    require(head == a["block"] and set((folder / "blocks").iterdir()) == set(blocks),
            f'wrong native blocks after {a["slot"]}')
    roots[a["slot"]] = head
    envelopes = folder / "envelopes"
    chosen = sorted(n for n in roots if n == b["slot"] or n not in SKIPPED_BIDS)
    require(len(chosen) == b["envelopes"] + (a["slot"] not in SKIPPED_BIDS) and
            set(envelopes.iterdir()) == {envelopes / f"{slot}.ssz" for slot in chosen},
            f'wrong native envelope inventory at {b["slot"]}')
    # Native sync imported the anchor bid too. Its signed envelope is not
    # consumed by offline blocks, but its execution hash links to the child.
    parent = a["execution_hash"]
    columns, proofs = set(), 0
    for height, slot in enumerate(chosen, a["latest"] + 1):
        raw = (envelopes / f"{slot}.ssz").read_bytes()
        msg, = unpack_from("<I", raw)
        payload = msg + unpack_from("<I", raw, msg)[0]
        header = raw[payload:payload + 540]
        require(len(header) == 540 and "0x" + raw[msg + 16:msg + 48].hex() == roots[slot] and
                "0x" + header[:32].hex() == parent and unpack_from("<Q", header, 404)[0] == height and
                unpack_from("<Q", header, 532)[0] == slot, f"wrong native envelope at {slot}")
        if slot == b["slot"]:
            require(parent == b["execution_hash"], f"wrong native execution head at {slot}")
        parent = "0x" + header[472:504].hex()
        finalized, expected = b["labels"]["finalized"]
        if height == finalized:
            require(parent == expected, f"wrong finalized execution hash at height {height}")
        blobs, remainder = divmod(unpack_from("<Q", header, 512)[0], 131072)
        require(not remainder, f"invalid blob gas at {slot}")
        if blobs:
            path = folder / "columns" / f"{slot}.ssz"
            native_columns(path, b["indices"], slot, roots[slot], blobs)
            columns.add(path)
            proofs += 64 * blobs
    require(set((folder / "columns").iterdir()) == columns and
            len(columns) == b["column_lists"] and proofs == b["proofs"],
            f'wrong native column inventory at {b["slot"]}')


def inputs(archive, a, b):
    slot = b["slot"]
    matches = [p for base in archive for p in (base / "ranges").glob(f'*-{slot:020d}-{b["block"]}')]
    require(len(matches) == 1, f"need one published range ending at {slot}")
    folder, = matches
    blocks = sorted((folder / "blocks").glob("*.ssz"))
    require(len(blocks) == b["blocks"] and all(re.fullmatch(r"[0-9]{20}\.ssz", p.name) for p in blocks)
            and int(blocks[0].stem) > a["slot"] and int(blocks[-1].stem) == slot,
            f"wrong block list ending at {slot}")
    # SignedBeaconBlock starts with a little-endian message offset. The
    # message starts with two uint64 fields and the parent block root.
    with blocks[0].open("rb") as first:
        first.seek(int.from_bytes(first.read(4), "little") + 16)
        require("0x" + first.read(32).hex() == a["block"], f'wrong parent at {a["slot"]}')
    if "indices" in b:
        native_inventory(folder, blocks, a, b)
    return folder / "envelopes", blocks


def batches(archive, selected, tmp, uninterrupted):
    if uninterrupted:
        # Keep argv small even with long archive paths. Only temporary
        # symlinks are created. The children read their inputs from tmp.
        payloads = tmp / "payloads"
        payloads.mkdir()
        combined = []
    for a, b in zip(selected, selected[1:]):
        folder, blocks = inputs(archive, a, b)
        if not uninterrupted:
            yield [a, b], folder, blocks
            continue
        for block in blocks:
            name = Path(block.name)
            (tmp / name).symlink_to(block)
            combined.append(name)
            envelope = folder / f"{int(block.stem)}.ssz"
            if envelope.is_file():
                (payloads / envelope.name).symlink_to(envelope)
    if uninterrupted:
        yield selected, payloads, combined


def check_cpp(report, rows, blocks, previous):
    end = rows[-1]
    # A range ending at 9696 verifies its own envelope. A single pass
    # extending through 9697 skips it because the child chose its parent.
    slots = [int(p.stem) for p in blocks]
    selected = [n for n in slots if n not in SKIPPED_BIDS or n == end["slot"]]
    count = len(selected)
    if len(rows) == 2:
        require(count == end["envelopes"], "wrong range envelope count")
    expected = [f'state_root {end["state"]}', f'block_root {end["block"]}',
                f'blocks {len(blocks)} envelopes {count} engine unchecked']
    require(all(line in report for line in expected), f'unexpected C++ replay report at {end["slot"]}')
    headers = [line.split() for line in report if line[:1].isdigit()]
    require([int(row[0]) for row in headers] == slots, "signed slots differ from archive names")
    by_slot = {int(row[0]): row for row in headers}
    for row in rows[1:]:
        slot = row["slot"]
        require(by_slot[slot] == [str(slot), row["block"], "state", row["state"]],
                f"wrong checkpoint roots at {slot}")
    payloads = [line.split() for line in report if line.startswith("payload ")]
    require(all(len(p) == 8 and all(HASH.fullmatch(h) for h in p[3:6]) for p in payloads),
            "malformed selected payload hashes")
    require([int(p[1]) for p in payloads] == selected, "wrong selected envelope slots")
    # Compare against the execution labels recorded by eth-cpp at capture.
    # A checkpoint identifies the parent of the pending payload. In the
    # skipped case the next selected bid extends that same parent.
    for row in rows[1:]:
        p = next(p for p in payloads if int(p[1]) >= row["slot"])
        require(int(p[2]) == row["latest"] + 1 and p[4] == row["execution_hash"],
                f'execution label mismatch at {row["slot"]}')
    for p in payloads:
        # Include range boundaries. A terminal envelope may be valid on
        # its own but skipped by the next signed block.
        if previous:
            require(int(previous[2]) + 1 == int(p[2]) and previous[3] == p[4],
                    f"execution chain discontinuity at slot {p[1]}")
        if int(p[1]) not in SKIPPED_BIDS:
            previous = p
    return previous, count


def replay(args, tmp):
    require(sha256(args.config.read_bytes()).hexdigest() == CONFIG_SHA, "wrong Orb configuration")
    initial = args.state.read_bytes()
    start = int.from_bytes(initial[40:48], "little")
    selected = [r for r in checkpoints(args.through) if start <= r["slot"] <= args.through]
    require(len(selected) >= 2 and selected[0]["slot"] == start and selected[-1]["slot"] == args.through,
            "select a saved start state and a later checkpoint")
    require(sha256(initial).hexdigest() == selected[0]["sha256"], "wrong start state SSZ")
    # In the pinned mainnet-preset Izar layout both old sync committees
    # have no SSZ bytes. latest_block_hash follows the inactivity offset.
    flags = 176 + 2 * 8192 * 32 + 3 * 4 + 65536 * 32 + 8192 * 8
    latest = flags + 2 * 4 + 1 + 3 * (8 + 32) + 4
    require("0x" + initial[latest:latest + 32].hex() == selected[0]["execution_hash"],
            "wrong start execution hash")
    del initial
    clients = {"cpp": args.beacon.resolve(strict=True)}
    if args.rattle:
        clients["rattle"] = args.rattle.resolve(strict=True)
    digests = {name: sha256(exe.read_bytes()).hexdigest() for name, exe in clients.items()}
    require(len(set(digests.values())) == len(clients), "expected distinct client executables")
    print("Executable SHA-256", json.dumps(digests), flush=True)
    sources = dict.fromkeys(clients, args.state.resolve())
    total = envelopes = 0
    previous = None
    work = batches([a.resolve() for a in args.archive], selected, tmp, args.uninterrupted)
    for step, (rows, folder, blocks) in enumerate(work):
        a, b = rows[0], rows[-1]
        slot = b["slot"]
        # Each client extends its own prior output. Keep at most two snapshots
        # per client, and never write to the source archive or starting state.
        for name, exe in clients.items():
            dest = tmp / f"{name}-{step % 2}.ssz"
            require(not dest.exists(), "unexpected output file")
            cmd = [exe, "blocks", "--config", args.config.resolve(), "--threads", str(args.threads),
                   "--payload-dir", folder, "--out", dest]
            if name == "cpp":
                cmd.extend(["--trace-payloads", "--state-root", a["state"], "--target-root", b["block"]])
            cmd.extend([sources[name], *blocks])
            report = subprocess.check_output(cmd, cwd=tmp, text=True, timeout=600).splitlines()
            if name == "cpp":
                previous, count = check_cpp(report, rows, blocks, previous)
                envelopes += count
            require(sha256(dest.read_bytes()).hexdigest() == b["sha256"],
                    f"{name} post-state differs from the checkpoint SSZ at slot {slot}")
            if step:
                sources[name].unlink()
            sources[name] = dest
        if args.rattle:
            require(sources["cpp"].read_bytes() == sources["rattle"].read_bytes(),
                    f"clients disagree at {slot}")
        total += len(blocks)
        print(f'{a["slot"]} to {slot} matched {b["sha256"]}', flush=True)
    count = len(selected) - 1
    label = "range" if count == 1 else "ranges"
    print(f"Matched {', '.join(clients)} over {count} {label}, "
          f"blocks {total}, envelopes {envelopes}, missed slots {args.through - start - total}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True, help="one starting state from the checkpoint table")
    parser.add_argument("--archive", type=Path, action="append", required=True,
                        help="public Orb archive containing ranges/ (repeat for separate captures)")
    parser.add_argument("--rattle", type=Path, help="also replay each range with the reference beacon executable")
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--through", type=int, default=10656)
    parser.add_argument("--uninterrupted", action="store_true",
                        help="check every C++ checkpoint root and only the final SSZ in one pass per client")
    options = parser.parse_args()
    with TemporaryDirectory() as directory:
        replay(options, Path(directory).resolve())
