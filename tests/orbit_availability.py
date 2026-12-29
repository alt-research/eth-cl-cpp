#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed Orb payload availability with cached sidecars and a loopback Beacon API."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from threading import Thread

from column_sync import ANCHOR, BLOCK, POST
from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, require

PARENT = "0x587acc724356daf33379cfe78d0f991b219472d0acbba2908ba0038ffb10ab9b"
FIRST = "0xf7fe3c94fe4a89b358695ec350f5ac4cd5caa56a0b0339d4226a92b25dfb1e67"
FIRST_POST = "0xb736526637cea2e7e32d140c51ff4b2b3f59a5ec2637346ce3f512fe7ca8dcce"
ROOTS = {7813: PARENT, 7814: BLOCK}
BLOBS = {7813: 7, 7814: 8}
# Hash the requested sidecars in index order. The public API may reorder the list.
DIGESTS = {
    7813: "a5bf9a2f67d3eaa9ba113a01b2875ba1aea6adb36157fcce0a397fb623c92bb0",
    7814: "2bc934c364fab4a87af1785c8779e58ba11cae6bc556b3a668b9aa8d7806e898",
}
FINALIZED = "/eth/v1/beacon/headers/finalized"
BLOCKS = "/eth/v2/beacon/blocks/"
ENVELOPES = "/eth/v1/beacon/execution_payload_envelopes/"
COLUMNS = "/eth/v1/debug/beacon/data_column_sidecars/"
INDICES = "?indices=" + ",".join(map(str, range(64)))
ERRORS = {
    "root": "column belongs to another block",
    "slot": "column belongs to another block",
    "index": "wrong column subset dimensions",
    "duplicate": "unrequested or repeated column response",
    "unrequested": "unrequested or repeated column response",
    "404": "required data columns unavailable",
    "incomplete": "wrong column subset response size",
    "truncated": "wrong column subset response size",
    "proof": "invalid column subset KZG proof",
    "cell": "invalid column subset KZG proof",
}


def sidecars(path, slot):
    raw = path.read_bytes()
    offsets = struct.unpack_from("<128I", raw) + (len(raw),)
    require(offsets[0] == 4 * 128, f"expected 128 columns at {slot}")
    columns = {}
    for start, end in zip(offsets, offsets[1:]):
        item = raw[start:end]
        index, cells, proofs, at, root = struct.unpack_from("<QIIQ32s", item)
        require(at == slot and "0x" + root.hex() == ROOTS[slot] and index < 128 and
                index not in columns and cells == 56 and proofs == cells + BLOBS[slot] * 2048
                and len(item) == proofs + BLOBS[slot] * 48, f"bad public column at {slot}")
        columns[index] = item
    ordered = [columns[i] for i in range(128)]
    require(sha256(b"".join(ordered[:64])).hexdigest() == DIGESTS[slot], f"wrong sidecars at {slot}")
    return ordered


def response(columns, fault):
    # Rebuild the SSZ List[DataColumnSidecar] offsets after selecting the
    # requested indices. Invalid rows remain valid SSZ except for truncation.
    selected = columns[:64]
    if fault == "reordered":
        selected.reverse()
    elif fault == "duplicate":
        selected[63] = selected[0]
    elif fault == "unrequested":
        selected[63] = columns[64]  # Genuine proof for an index outside the query.
    elif fault == "incomplete":
        selected.pop()
    elif fault in ("root", "slot", "index", "proof", "cell"):
        bad = bytearray(selected[-1])
        if fault == "index":
            struct.pack_into("<Q", bad, 0, 128)
        else:
            bad[{"root": 24, "slot": 16, "proof": -1, "cell": 56}[fault]] ^= 1
        selected[-1] = bad
    count = len(selected)
    offsets = [count * 4 + i * len(selected[0]) for i in range(count)]
    body = struct.pack(f"<{count}I", *offsets) + b"".join(selected)
    return body[:-1] if fault == "truncated" else body


def check_archived_columns(branch, columns):
    stored = branch / "columns"
    require({p.name for p in stored.glob("*")} == {f"{s}.ssz" for s in columns},
            f"wrong archived column files in {branch}")
    for slot, rows in columns.items():
        path = stored / f"{slot}.ssz"
        # The reference rows were independently indexed by their SSZ index.
        # Byte equality covers the list offsets and all 64 cells/proof sets.
        require(path.is_file() and not path.is_symlink() and path.read_bytes() == response(rows, None),
                f"wrong archived columns or index order at {slot}")


def trial(args, columns, mode, bad_slot=None, fault=None, *, archive=None):
    empty = mode == "empty"
    by_root = mode in ("by-root", "empty")
    enabled = mode != "disabled"
    anchor, slot, root, post = ((GENESIS, 1, FIRST, FIRST_POST) if empty else
                                (ANCHOR, 7814, BLOCK, POST))
    state = args.cache / "cl/genesis.ssz" if empty else args.columns / "parent.ssz"
    block = args.cache / "blocks/1.ssz" if empty else args.columns / "block.ssz"
    envelope = args.cache / "envelopes/1.ssz" if empty else args.columns / "envelope.ssz"
    block_path = BLOCKS + (root if by_root else str(slot))
    files = {block_path: block, ENVELOPES + root: envelope}
    if not empty:
        files[ENVELOPES + PARENT] = args.columns / "parent-envelope.ssz"
    routes = {COLUMNS + r + INDICES: s for s, r in ROOTS.items()} if enabled and not empty else {}
    message = dict(slot=str(slot), state_root=post)
    header = dict(root=root, header=dict(message=message), canonical=True)
    target = json.dumps(dict(finalized=True, execution_optimistic=False, data=header)).encode()
    requests = []

    class Source(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            requests.append((self.path, self.headers.get("Accept")))
            if self.path == FINALIZED:
                raw = target
            elif self.path in files:
                raw = files[self.path].read_bytes()
            elif self.path in routes:
                at = routes[self.path]
                if at == bad_slot and fault == "404":
                    return self.send_error(404)
                raw = response(columns[at], fault if at == bad_slot else mode)
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "application/json" if self.path == FINALIZED
                             else "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    name = f"{mode} {bad_slot or slot} {fault or 'valid'}"
    with tempfile.TemporaryDirectory() as folder, HTTPServer(("127.0.0.1", 0), Source) as server:
        worker = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        out = Path(folder) / "checkpoint.ssz"
        if archive is None:
            archive = Path(folder) / "archive"
        previous = state.read_bytes()
        out.write_bytes(previous)
        cmd = [args.binary, "follow", "--config", args.cache / "cl/config.yaml",
               "--state-root", anchor, "--quiet", "--trace-payloads", "--threads", "2",
               "--source", f"http://127.0.0.1:{server.server_port}", "--out", out,
               "--archive-dir", archive]
        if by_root:
            cmd.append("--by-root")
        if mode == "by-root":
            cmd.extend(["--prefetch-envelopes", "2"])
        elif mode == "numeric":
            cmd.extend(["--prefetch", "2"])
        if enabled:
            cmd.extend(["--require-columns", args.setup])
        try:
            result = subprocess.run([*cmd, state], capture_output=True, text=True, timeout=90)
        finally:
            server.shutdown()
            worker.join()
        lines = result.stdout.splitlines()
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        queued = [at for at in routes.values() if not bad_slot or at <= bad_slot]
        expected = [(COLUMNS + ROOTS[s] + INDICES, "application/octet-stream") for s in queued]
        actual = [(path, accept) for path, accept in requests if path.startswith(COLUMNS)]
        require(actual == expected, f"{name} wrong column GETs {actual} {result.stderr}")
        require([path for path, _ in requests if path.startswith(BLOCKS)] == [block_path],
                f"{name} wrong block requests {result.stderr}")
        # Prefetched envelopes may arrive in either order. For each accepted
        # bid, the successful column check must precede its payload trace.
        trace = [line if line.startswith("verified_columns ") else " ".join(line.split()[:2])
                 for line in lines if line.startswith(("verified_columns ", "payload "))]
        expected = []
        for s in ([1] if empty else ROOTS):
            if s == bad_slot:
                break
            if s in queued:
                expected.append(f"verified_columns {s} {ROOTS[s]} count 64 blobs {BLOBS[s]}")
            expected.append(f"payload {s}")
        require(trace == expected, f"{name} unexpected verification order {trace} {result.stderr}")
        ranges = list((archive / "ranges").glob("*"))
        require(not list(archive.glob(".stage-*")), f"{name} left staged data")
        if bad_slot:
            require(result.returncode == 1 and ERRORS[fault] in result.stderr,
                    f"{name} wrong error {result.returncode} {result.stderr}")
            require(not ranges and not list(archive.rglob("columns/*.ssz"))
                    and out.read_bytes() == previous and "source_finalized " not in result.stdout,
                    f"{name} published failed replay")
        else:
            require(result.returncode == 0 and f"source_finalized {slot} {root}" in lines
                    and f"state_root {post}" in lines and f"block_root {root}" in lines,
                    f"{name} wrong replay {result.stderr}")
            require(len(ranges) == 1 and out.read_bytes() != previous, f"{name} missing checked output")
            check_archived_columns(ranges[0], columns if enabled and not empty else {})
            return sha256(out.read_bytes()).digest()


def public_columns(args):
    require(sha256((args.cache / "cl/config.yaml").read_bytes()).hexdigest() == CONFIG_SHA,
            "wrong Orb config")
    return {7813: sidecars(args.columns / "parent-columns.ssz", 7813),
            7814: sidecars(args.columns / "columns.ssz", 7814)}


def run(args):
    require(sha256((args.cache / "cl/genesis.ssz").read_bytes()).hexdigest() == GENESIS_SHA,
            "wrong Orb genesis")
    columns = public_columns(args)
    cases = [("disabled",), ("empty",), ("numeric",), ("by-root",), ("reordered",)]
    cases.extend([("numeric", 7813, "404"), ("by-root", 7813, "proof")])
    for i, fault in enumerate(ERRORS):
        cases.append(("by-root" if i % 2 else "numeric", 7814, fault))
    with ThreadPoolExecutor(max_workers=2) as pool:
        outputs = list(pool.map(lambda case: trial(args, columns, *case), cases))
    require(outputs[0] == outputs[2] == outputs[3] == outputs[4], "column checks changed the checkpoint")
    print("Orb slots 7813 and 7814 verified 64 columns each, 7 and 8 blobs, numeric and by root.")
    print("Reordered, disabled and blob-free controls passed. Rejected 12 bad responses without publication.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--columns", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    run(parser.parse_args())
