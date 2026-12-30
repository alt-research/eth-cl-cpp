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
from range_columns import BY_ROOT
from range_light import frame, scripted_peers, serve
from rest_blobs import encoded
from rest_fulu_columns import ANCHOR, FIRST, HEAD, POST, archive


def request(root, indices=range(64)):
    raw = pack(f"<I32sI{len(indices)}Q", 4, bytes.fromhex(root[2:]), 36, *indices)
    return frame(raw)


def changed(raw, offset):
    value = bytearray(raw)
    value[offset] ^= 1
    return bytes(value)


def run(args, root):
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

    def sync(*, peer=None, extras=(), by_head=False, count=2, rejected=0, budget=None, error=None):
        with TemporaryDirectory(dir=root) as folder:
            dest, out = Path(folder) / "archive", Path(folder) / "received.ssz"
            out.write_bytes(anchor)
            argv = [*server, "--target-slot", "2", "--target-state-root", POST,
                    "--archive-dir", dest, "--out", out]
            if budget is not None:
                argv += ["--max-buffered-bytes", str(budget)]
            if by_head:
                argv.append("--by-head")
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
                require(f"column_fallbacks 2 rejected_column_responses {rejected}" in lines, problem)
            peak = int(result.stdout.split("peak_buffered_bytes ")[1].split()[0])
            require(peak == (budget or base + width * 64), f"unexpected peak {peak}")
            require(out.read_bytes() == (root / "post.ssz").read_bytes(), "different Fulu post-state")
            received, = (dest / "ranges").iterdir()
            for file in (first, last, source / "manifest.tsv"):
                require((received / file.relative_to(source)).read_bytes() == file.read_bytes(),
                        "changed signed Fulu history")
            for slot in (1, 2):
                raw = (received / "columns" / f"{slot}.ssz").read_bytes()
                require(raw == encoded(columns[slot][:64]), "wrong archived Fulu columns")

    sync()
    sync(budget=base + 17 * width, count=8)
    sync(budget=base + width - 1, error="column exceeds range sync buffer limit")
    with serve([*server, *local], initial, source, light=False) as peer:
        sync(peer=peer, by_head=True)

        def rows(slot, indices):
            return b"".join(context + frame(columns[slot][i]) for i in reversed(indices))

        steps = []
        for slot, block in enumerate((FIRST, HEAD), 1):
            steps.append((0, request(block), rows(slot, range(0, 64, 2))))
            steps.append((1, request(block, range(1, 64, 2)), rows(slot, range(1, 64, 2))))
        with scripted_peers(peer, BY_ROOT, 1, steps) as (primary, others):
            sync(peer=primary, extras=others, count=4)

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
    print("Fulu signed range and head sync passed with verified columns, bounded batches, peer fallback and rollback")
