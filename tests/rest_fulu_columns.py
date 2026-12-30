#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Recover Fulu blobs from signed PeerDAS fork-choice vectors and check the archive API."""
import argparse
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import subprocess
import tempfile

from branch_slashing_gossip import uncompressed
from orbit import require
from rest_blobs import COLUMNS, FILTER, UNKNOWN, both, columns, encoded, reject, request
from rest_block_rewards import serve

ANCHOR = "0x3b0408f6e87fe0b77962776a90450adaab24e4ed51f4f42d7348dc7833d76b1c"
FIRST = "0x759ccb966be377fa277ebbec027428d432a9e7770ffc3fc4120ee2ab26a6852c"
HEAD = "0xd46c49e774ca12f7040794ae18ed838635a828425792683f031314faad0be562"
POST = "0xc7694b45b0275e98060bce45522b254a8cac0fc345d3b25afbcfc51e2ce01ef2"


def archive(args, tmp):
    case = args.vectors / "minimal/fulu/fork_choice/on_block/pyspec_tests/on_block_peerdas__ok"
    cfg, initial = case / "config.yaml", case / "anchor_state.ssz_snappy"
    digest = sha256()
    for path in sorted([cfg, case / "steps.yaml", *case.glob("*.ssz_snappy")]):
        digest.update(path.name.encode() + b"\0")
        digest.update(sha256(path.read_bytes()).digest())
    require(digest.hexdigest() == "0fabafdbe89c36aa9646c0bca48cbb3ea330e66a26ce7430204300effb9e4fd3",
            "changed minimal PeerDAS fixture")
    blocks = [case / f"block_{root}.ssz_snappy" for root in (FIRST, HEAD)]
    out, history = tmp / "post.ssz", tmp / "archive"
    result = subprocess.check_output([args.build / "beacon", "blocks", "--config", cfg, "--quiet",
                                      "--threads", "2", "--state-root", ANCHOR, "--target-root", HEAD,
                                      "--archive-dir", history, "--out", out, initial, *blocks],
                                     text=True, timeout=60).splitlines()
    require("block_root " + HEAD in result and "state_root " + POST in result, "wrong signed Fulu replay")
    branch, = (history / "ranges").iterdir()
    directory = tmp / "columns"
    directory.mkdir()
    command = [args.build / "beacon-rest", "--port", "0", "--config", cfg, "--state-root", POST,
               "--archive-state", initial, "--archive-state-root", ANCHOR, "--archive-head-root", HEAD,
               "--archive-range", branch, "--archive-columns", directory, "--require-columns", args.setup, out]
    rows = {1: [None] * 128, 2: [None] * 128}
    for path in case.glob("column_*.ssz_snappy"):
        raw = uncompressed(path.read_bytes())
        index, cells, keys, proofs, slot = unpack_from("<QIIIQ", raw)
        require((cells, keys, proofs, len(raw)) == (356, 4452, 4548, 4644) and
                slot in rows and index < 128 and rows[slot][index] is None, "wrong Fulu sidecar")
        rows[slot][index] = raw
    require(all(all(values) for values in rows.values()), "incomplete PeerDAS matrix")
    return command, directory, branch / "blocks" / f"{2:020}.ssz", rows


def column_json(row):
    def parts(start, end, width):
        return ["0x" + row[i:i+width].hex() for i in range(start, end, width)]

    index, cells, keys, proofs, slot, proposer = unpack_from("<QIIIQQ", row)
    parent, state, body = parts(36, 132, 32)
    header = dict(slot=str(slot), proposer_index=str(proposer), parent_root=parent,
                  state_root=state, body_root=body)
    return dict(index=str(index), column=parts(cells, keys, 2048), kzg_commitments=parts(keys, proofs, 48),
                kzg_proofs=parts(proofs, len(row), 48), kzg_commitments_inclusion_proof=parts(228, 356, 32),
                signed_block_header=dict(message=header, signature="0x" + row[132:228].hex()))


def sidecars(port, identifier, rows):
    columns(port, identifier, rows, version="fulu", convert=column_json)


def run(args, tmp):
    command, directory, block, rows = archive(args, tmp)
    file = directory / "2.ssz"
    # Supply only parity cells in reverse order. The original 64 systematic
    # cells form an independent byte-level reference for each recovered blob.
    second = rows[2]
    parity = second[:63:-1]
    blobs = [b"".join(row[i:i+2048] for row in second[:64]) for i in (356, 2404)]
    second_hash = "0x01" + sha256(second[0][4500:4548]).hexdigest()[2:]
    for bad, reason in ((parity[:-1], "insufficient distinct columns"),
                        (parity + [parity[0]], "repeated archived column index"),
                        (parity + [rows[1][0]], "wrong signed Fulu column header")):
        file.write_bytes(encoded(bad))
        reject(command, reason)
    # Every change is in a surplus column after an already sufficient set.
    for offset, reason in ((20, "wrong signed Fulu column header"),    # slot
                           (100, "wrong signed Fulu column header"),   # body root
                           (132, "wrong signed Fulu column header"),   # signature
                           (228, "invalid Fulu commitments branch"),
                           (4452, "wrong Fulu column commitments"),
                           (356, "invalid supplied column proof"),
                           (4548, "invalid supplied column proof")):
        bad = bytearray(second[0])
        bad[offset] ^= 1
        file.write_bytes(encoded(parity + [bad]))
        reject(command, reason)
    file.write_bytes(encoded(parity))
    with serve(command) as port:
        request(port, FIRST, 404)
        both(port, "1?" + FILTER + UNKNOWN, [])
        sidecars(port, FIRST, [])
        both(port, "head", blobs)
        both(port, HEAD + "?" + FILTER + second_hash, blobs[1:])
        sidecars(port, "head", second[64:])
        sidecars(port, HEAD + "?indices=127,3&indices=64", [second[64], second[127]])
        sidecars(port, "2?indices=0,63", [])
        file.unlink()
        both(port, 2, blobs)
        sidecars(port, "head?indices=126", [second[126]])
        block.write_bytes(block.read_bytes()[:-1])
        request(port, HEAD, 503)
        request(port, 2, 503, route=COLUMNS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as path:
        run(args, Path(path))
    print("Verified Fulu PeerDAS archive recovery, exact JSON/SSZ sidecars and blobs, and rejection cases.")
