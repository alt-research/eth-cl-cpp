#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify PeerDAS columns while importing signed Fulu blocks from one or more archives."""
import argparse
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from branch_gossip import fork_digest
from branch_slashing_gossip import uncompressed
from orbit import require
from range_columns import BY_RANGE, BY_ROOT
from range_light import RANGE, frame, interval, scripted_peers, serve
from rest_blobs import encoded
from rest_fulu_columns import ANCHOR, FIRST, HEAD, POST, archive


def request(root, indices=range(64)):
    raw = pack(f"<I32sI{len(indices)}Q", 4, bytes.fromhex(root[2:]), 36, *indices)
    return frame(raw)


def column_range(start, count, indices=range(64)):
    # SSZ start_slot, count and the offset to the list of uint64 indices.
    return frame(pack(f"<QQI{len(indices)}Q", start, count, 20, *indices))


def changed(raw, offset):
    value = bytearray(raw)
    value[offset] ^= 1
    return bytes(value)


def index_list(indices):
    return ",".join(map(str, indices))


def check_arguments(binary):
    def reject(*flags, reason="column indices"):
        result = subprocess.run([binary, *flags], text=True, capture_output=True, timeout=10)
        require(result.returncode == 1 and not result.stdout and reason in result.stderr, result)

    values = list(range(64))
    good = ["--column-indices", index_list(values)]
    reject(*good, reason="--column-indices requires --require-columns")
    reject(*good, "--require-columns", "unused", "--serve-fd", "3", reason="in requester mode")
    reject(*good, *good, reason="duplicate option")
    reject("--column-indices", reason="missing option value")
    for invalid in (values[:-1], [*values, 64], [*values, ""], ["", *values], [*values[:20], "", *values[21:]]):
        reject("--column-indices", index_list(invalid))
    for value in (0, 128, -1, "+63", " 63", "63 ", "063", "0x3f", 2**64):
        reject("--column-indices", index_list([*values[:-1], value]))
    option = "--column-range-slots"
    forward = ["--stream-socket", "primary", "--require-columns", "unused"]
    for size in ("0", "129"):
        reject(*forward, option, size, reason=option)
    for incompatible in (["--by-head"], ["--column-peer", "other"],
                         ["--column-source", "http://127.0.0.1:1"]):
        reject(*forward, option, "2", *incompatible, reason=option)
    reject("--stream-socket", "primary", option, "2", reason=option)


def run(args, root):
    check_arguments(args.build / "range-sync")
    cmd, directory, last, columns = archive(args, root)
    source = last.parents[1]
    cfg = cmd[cmd.index("--config") + 1]
    initial = cmd[cmd.index("--archive-state") + 1]
    anchor = uncompressed(initial.read_bytes())
    context = b"\0" + bytes.fromhex(fork_digest(anchor[52:56], anchor[8:40], 0, 9))
    # Use a reversed, full archive. Only the requested half may be persisted.
    for slot in (1, 2):
        (directory / f"{slot}.ssz").write_bytes(encoded(columns[slot][::-1]))
    first = source / "blocks" / f"{1:020}.ssz"
    base = first.stat().st_size + last.stat().st_size
    width = len(columns[2][0])
    server = [args.build / "range-sync", "--config", cfg, "--threads", "2", "--state-root", ANCHOR,
              "--target-root", HEAD, "--require-columns", args.setup]
    local = ["--archive-columns", directory]

    def sync(*, peer=None, extras=(), by_head=False, count=2, rejected=0, budget=None, error=None,
             indices=None, fallbacks=2, range_peer=None, column_slots=None):
        with TemporaryDirectory(dir=root) as folder:
            dest, out = Path(folder) / "archive", Path(folder) / "received.ssz"
            out.write_bytes(anchor)
            argv = [*server, "--target-slot", "2", "--target-state-root", POST,
                    "--archive-dir", dest, "--out", out]
            if budget is not None:
                argv += ["--max-buffered-bytes", str(budget)]
            if by_head:
                argv.append("--by-head")
            if indices is not None:
                argv += ["--column-indices", index_list(indices)]
            if column_slots is not None:
                argv += ["--column-range-slots", str(column_slots)]
            if range_peer:
                argv += ["--range-peer", range_peer]
            for path in extras:
                argv += ["--column-peer", path]
            argv += ["--stream-socket", peer, initial] if peer else [*local, initial, source]
            result = subprocess.run(argv, text=True, capture_output=True, timeout=120)
            problem = f"range requester exited {result.returncode} {result.stdout} {result.stderr}"
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, problem)
            if error:
                require(result.returncode == 1 and error in result.stderr, problem)
                require(out.read_bytes() == anchor and "verified_columns" not in result.stdout
                        and not list(dest.glob("ranges/*")) and not list(dest.glob(".stage-*"))
                        and not list(dest.rglob("columns/*.ssz")), "published failed Fulu replay")
                return
            lines = result.stdout.splitlines()
            require(result.returncode == 0 and f"block_root {HEAD}" in lines and f"state_root {POST}" in lines
                    and "blocks 2 envelopes 0 engine unchecked" in lines
                    and f"verified_columns 128 column_requests {count}" in lines, problem)
            if extras:
                require(f"column_fallbacks {fallbacks} rejected_column_responses {rejected}" in lines, problem)
            if range_peer:
                require("range_requests 2 range_fallbacks 1 rejected_range_responses 0" in lines, problem)
            if column_slots is not None:
                # One Status, one block range and only the expected column ranges.
                require(f"exchanges {count + 2} peak_buffered_bytes " in result.stdout, problem)
            peak = int(result.stdout.split("peak_buffered_bytes ")[1].split()[0])
            expected = budget or base + width * 64 * (column_slots or 1)
            require(peak == expected, f"unexpected peak {peak}, expected {expected}")
            require(out.read_bytes() == (root / "post.ssz").read_bytes(), "different Fulu post-state")
            received, = (dest / "ranges").iterdir()
            for file in (first, last, source / "manifest.tsv"):
                require((received / file.relative_to(source)).read_bytes() == file.read_bytes(),
                        "changed signed Fulu history")
            for slot in (1, 2):
                raw = (received / "columns" / f"{slot}.ssz").read_bytes()
                selected = range(64) if indices is None else sorted(indices)
                require(raw == encoded([columns[slot][i] for i in selected]), "wrong archived Fulu columns")

    sync()
    sync(budget=base + 17 * width, count=8)
    sync(budget=base + width - 1, error="column exceeds range sync buffer limit")
    parity = list(range(64, 128))
    sync(indices=parity[::-1], by_head=True)
    with serve([*server, *local], initial, source, light=False) as peer:
        sync(peer=peer, by_head=True)

        # Forbid a by-root fallback even on failure. The archive returns
        # range chunks ordered by (slot, index) despite reversed input files.
        with scripted_peers(peer, BY_ROOT, 0, []) as (forward, _):
            both = column_range(1, 2)
            with scripted_peers(forward, BY_RANGE, 0, [(0, both, None)]) as (primary, _):
                sync(peer=primary, column_slots=2, count=1)
            separate = [(0, column_range(slot, 1, parity), None) for slot in (1, 2)]
            with scripted_peers(forward, BY_RANGE, 0, separate) as (primary, _):
                sync(peer=primary, column_slots=1, indices=parity[::-1])
            # Exactly one row fits alongside the buffered blocks. Split
            # the window before issuing the request, never during decoding.
            with scripted_peers(forward, BY_RANGE, 0, separate) as (primary, _):
                sync(peer=primary, column_slots=2, indices=parity, budget=base + 64 * width)
            with scripted_peers(forward, BY_RANGE, 0, []) as (primary, _):
                sync(peer=primary, column_slots=2, budget=base + 64 * width - 1,
                     error="column range requires room for one complete selection")

            # A clean EOF after 127 columns cannot commit the complete first
            # slot. Change only the final signature or proof and reframe the
            # chunk so the Snappy checksum is valid in both corruption cases.
            prefix = b"".join(context + frame(row) for row in columns[1][:64] + columns[2][:63])
            for offset, error in ((None, "incomplete column response"),
                                  (132, "wrong signed Fulu column header"),
                                  (-1, "invalid column subset KZG proof")):
                tail = b"" if offset is None else context + frame(changed(columns[2][63], offset))
                with scripted_peers(forward, BY_RANGE, 0, [(0, both, prefix + tail)]) as (primary, _):
                    sync(peer=primary, column_slots=2, error=error)

        def rows(slot, indices):
            return b"".join(context + frame(columns[slot][i]) for i in reversed(indices))

        steps = []
        for slot, block in enumerate((FIRST, HEAD), 1):
            steps.append((0, request(block), rows(slot, range(0, 64, 2))))
            steps.append((1, request(block, range(1, 64, 2)), rows(slot, range(1, 64, 2))))
        with scripted_peers(peer, BY_ROOT, 1, steps) as (primary, others):
            sync(peer=primary, extras=others, count=4)

        # Eight bounded batches cross the systematic/parity boundary. A
        # provider supplying every other requested index leaves an exact
        # noncontiguous remainder. The last corrupt batch must be discarded.
        mixed = [*range(0, 64, 2), *range(65, 128, 2)]
        steps = []
        for slot, block in enumerate((FIRST, HEAD), 1):
            for start in range(0, 64, 17):
                batch = mixed[start:start + 17]
                partial = rows(slot, batch[::2])
                missing = batch[1::2]
                if slot == 2 and start == 51:
                    partial = rows(slot, batch[:-1]) + context + frame(changed(columns[slot][127], -1))
                    missing = batch
                steps.append((0, request(block, batch), partial))
                steps.append((1, request(block, missing), None))
        with scripted_peers(peer, BY_ROOT, 1, steps) as (primary, others):
            window = interval(1, 2)
            with scripted_peers(primary, RANGE, 1, [(0, window, b""), (1, window, None)]) as (relay, history):
                sync(peer=relay, extras=others, range_peer=history[0], indices=mixed[1::2] + mixed[::2],
                     budget=base + 17 * width, count=16, fallbacks=8, rejected=1)

        # A valid proof for another index cannot fill the requested set.
        wrong = rows(1, parity[:-1]) + rows(1, [0])
        with scripted_peers(peer, BY_ROOT, 0, [(0, request(FIRST, parity), wrong)]) as (primary, _):
            sync(peer=primary, indices=parity, error="unrequested or repeated response")
        corrupt = rows(2, parity[:-1]) + context + frame(changed(columns[2][127], -1))
        failed = [(0, request(FIRST, parity), None), (0, request(HEAD, parity), corrupt)]
        with scripted_peers(peer, BY_ROOT, 0, failed) as (primary, _):
            sync(peer=primary, indices=parity, error="invalid column subset KZG proof")

        # Change just the proposer signature. The unsigned header still has
        # the requested root and the cell proofs and commitment path are intact.
        bad_signature = context + frame(changed(columns[1][63], 132))
        bad_proof = context + frame(changed(columns[2][63], -1))
        failed = [(0, request(FIRST), rows(1, range(63)) + bad_signature),
                  (1, request(FIRST), None),
                  (0, request(HEAD), rows(2, range(63)) + bad_proof),
                  (1, request(HEAD), None)]
        with scripted_peers(peer, BY_ROOT, 1, failed) as (primary, others):
            sync(peer=primary, extras=others, count=4, by_head=True, rejected=2)
        with scripted_peers(peer, BY_ROOT, 0, failed[:1]) as (primary, _):
            sync(peer=primary, error="wrong signed Fulu column header")
        with scripted_peers(peer, BY_ROOT, 0, [(0, request(FIRST), None), failed[2]]) as (primary, _):
            sync(peer=primary, error="invalid column subset KZG proof")
        with scripted_peers(peer, BY_ROOT, 0, [(0, request(FIRST), None),
                                              (0, request(HEAD), rows(2, range(63)))]) as (primary, _):
            sync(peer=primary, error="incomplete column response")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    args = parser.parse_args()
    with TemporaryDirectory() as folder:
        run(args, Path(folder))
    print("Fulu sync passed with by-root and by-range columns, bounded requests and rollback")
