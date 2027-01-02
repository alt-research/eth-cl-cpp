#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Fulu PeerDAS blocks over loopback with an independent mock Engine."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from struct import unpack_from
import subprocess
import tempfile
from threading import Event, Thread
from types import SimpleNamespace

from branch_slashing_gossip import number, root, uncompressed
from orbit import require
from orbit_availability import BLOCKS, COLUMNS, FINALIZED, INDICES, check_archived_columns, response
from rest_blobs import ROUTE as BLOBS
from rest_fulu_columns import ANCHOR, FIRST, HEAD, POST, archive

ROOTS = {1: FIRST, 2: HEAD}
ZERO = "0x" + "00" * 32
CAPS = "engine_exchangeCapabilities"
NEW = "engine_newPayloadV4"
FCU = "engine_forkchoiceUpdatedV3"
FAULTS = {
    "404": "required data columns unavailable",
    "incomplete": "wrong column subset response size",
    "truncated": "wrong column subset response size",
    "offset": "invalid column subset SSZ offset",
    "duplicate": "unrequested or repeated column response",
    "unrequested": "unrequested or repeated column response",
    "index": "wrong column subset dimensions",
    "other block": "wrong signed Fulu column header",
    "signature": "wrong signed Fulu column header",
    "body root": "wrong signed Fulu column header",
    "inclusion": "invalid Fulu commitments branch",
    "commitments": "wrong Fulu column commitments",
    "cell": "invalid column subset KZG proof",
    "proof": "invalid column subset KZG proof",
    "block signature": "invalid BLS signature",
    "parity proof": "invalid column subset KZG proof",
    "parity index": "unrequested or repeated column response",
    "parity incomplete": "wrong column subset response size",
    "partial duplicate": "unrequested or repeated column response",
    "partial proof": "invalid column subset KZG proof",
    "blob order": "recovered blob commitment mismatch",
    "blob truncated": "wrong recovery blob response size",
}


def fixture(args):
    # This helper pins the upstream config, steps, states, blocks and all
    # 256 columns, then computes the reference state by offline signed replay.
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        _, _, _, columns = archive(args, tmp)
        reference = (tmp / "post.ssz").read_bytes()
    case = args.vectors / "minimal/fulu/fork_choice/on_block/pyspec_tests/on_block_peerdas__ok"
    blocks, payloads = {}, {}
    for slot, key in ROOTS.items():
        raw = blocks[slot] = uncompressed((case / f"block_{key}.ssz_snappy").read_bytes())
        msg = raw[100:]
        require(number(raw[:4]) == 100 and number(msg[:8]) == slot, "wrong Fulu signed block")
        body = msg[number(msg[80:84]):]
        # Fulu minimal has a 32-member sync committee and four offsets at
        # the end of the fixed body for payload, changes, keys and requests.
        execution, _, keys, requests = unpack_from("<4I", body, 320)
        commitments = body[keys:requests]
        require(len(commitments) == 96 and all(
            row[20:100] == msg[:80] and row[132:228] == raw[4:100] and row[4452:4548] == commitments
            for row in columns[slot]), "sidecars do not match the signed Fulu block")
        hashes = ["0x01" + sha256(commitments[i:i+48]).hexdigest()[2:] for i in (0, 48)]
        payload = body[execution:]
        payloads[slot] = (root(payload[472:504]), hashes, root(msg[16:48]))
    require(root(blocks[2][148:180]) == POST and payloads[2][2] == FIRST,
            "wrong terminal signed commitments")
    # Original systematic cells, independent of the requested subset.
    blobs = [b"".join(row[i:i+2048] for row in columns[2][:64]) for i in (356, 2404)]
    require(blobs[0] != blobs[1], "blob order control requires distinct blobs")
    return SimpleNamespace(config=case / "config.yaml", state=case / "anchor_state.ssz_snappy",
                           reference=reference, blocks=blocks, columns=columns, payloads=payloads,
                           blobs=blobs)


def reply(columns, slot, fault):
    rows = columns[slot]
    if fault in ("duplicate", "index", "unrequested", "incomplete", "truncated"):
        return response(rows, fault)
    selected = list(rows[:64])
    # Use the last requested index so verification must include the entire batch.
    last = bytearray(selected[-1])
    flips = {"body root": 100, "signature": 132, "inclusion": 228, "cell": 356}
    if fault in flips:
        last[flips[fault]] ^= 1
    elif fault == "commitments":
        last[4452:4548] = last[4500:4548] + last[4452:4500]
    elif fault == "proof":
        # A genuine, well-formed proof for another column.
        last[-48:] = rows[0][-48:]
    elif fault == "other block":
        last = columns[3 - slot][63]
    selected[-1] = last
    data = bytearray(response(selected, "reordered"))
    if fault == "offset":
        data[4] ^= 1
    return data


def trial(args, data, mode, bad_slot=None, fault=None, selection=None, recover=None):
    """Require out-of-order downloads but in-order authentication and Engine calls."""
    by_root = mode in ("root", "parallel", "disabled")
    concurrent = mode == "parallel"
    enabled = mode != "disabled"
    archive_enabled = mode != "no-archive"
    paths = {BLOCKS + (key if by_root else str(s)): s for s, key in ROOTS.items()}
    query, columns = INDICES, data.columns
    if selection is not None:
        query = "?indices=" + ",".join(map(str, sorted(selection)))
        # Keep the other 64 valid rows as controls outside the selection.
        order = sorted(selection) + sorted(set(range(128)) - set(selection))
        columns = {s: [rows[i] for i in order] for s, rows in data.columns.items()}
    routes = {COLUMNS + key + query: s for s, key in ROOTS.items()} if enabled else {}
    if recover == "blobs":
        spare = BLOBS + HEAD
    elif recover == "columns":
        # Two omitted indices inside a reordered list. Check one further
        # exact-root query and preserve the initial selection in the archive.
        extra = columns[2][64:66]
        spare = COLUMNS + HEAD + "?indices=" + ",".join(str(number(c[:8])) for c in extra)
    header = dict(root=HEAD, canonical=True, header=dict(message=dict(slot="2", state_root=POST)))
    target = json.dumps(dict(data=header, execution_optimistic=False, finalized=True)).encode()
    gets, delivered, calls = [], [], []
    second_done = Event()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 45

        def log_message(self, *_):
            pass

        def send(self, body, kind="application/octet-stream"):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            gets.append((self.path, self.headers.get("Accept")))
            if self.path == FINALIZED:
                return self.send(target, "application/json")
            if self.path in paths:
                slot = paths[self.path]
                body = bytearray(data.blocks[slot])
                if slot == bad_slot and fault == "block signature":
                    body[4] ^= 1
                return self.send(body)
            if recover and self.path == spare:
                if recover == "blobs":
                    body = b"".join(data.blobs[::-1] if fault == "blob order" else data.blobs)
                    return self.send(body[:-1] if fault == "blob truncated" else body)
                rows = extra[::-1]
                if fault == "parity proof":
                    rows[0] = rows[0][:-48] + rows[1][-48:]
                elif fault == "parity index":
                    rows[0] = columns[2][0]
                elif fault == "parity incomplete":
                    rows.pop()
                return self.send(response(rows, None))
            if self.path not in routes:
                return self.send_error(404)
            slot = routes[self.path]
            if concurrent and slot == 1 and not second_done.wait(15):
                return self.send_error(504)
            if recover and slot == 2:
                rows = [c for i, c in enumerate(columns[2][:64]) if i not in (2, 60)]
                if fault == "partial duplicate":
                    rows[1] = rows[0]
                elif fault == "partial proof":
                    rows[0] = rows[0][:-48] + rows[1][-48:]
                delivered.append(slot)
                self.send(response(rows, "reordered"))
            elif slot == bad_slot and fault == "404":
                self.send_error(404)
            else:
                body = reply(columns, slot, fault if slot == bad_slot else None)
                delivered.append(slot)
                self.send(body)
            if slot == 2:
                second_done.set()

        def do_POST(self):
            if self.path != "/engine":
                return self.send_error(405)
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method, params = request["method"], request["params"]
            calls.append((method, params, tuple(delivered)))
            if method == CAPS:
                result = [NEW, FCU]
            elif method == NEW:
                result = dict(status="VALID", latestValidHash=params[0]["blockHash"])
            elif method == FCU:
                status = dict(status="VALID", latestValidHash=params[0]["headBlockHash"])
                result = dict(payloadStatus=status, payloadId=None)
            else:
                return self.send_error(400)
            self.send(json.dumps(dict(jsonrpc="2.0", id=request["id"], result=result)).encode(),
                      "application/json")

    label = f"{mode} {recover or 'strict'} {fault or 'valid'} slot {bad_slot or 2}"
    with tempfile.TemporaryDirectory() as folder, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tmp = Path(folder)
        out, history = tmp / "checkpoint.ssz", tmp / "history"
        original = b"previous checkpoint"
        out.write_bytes(original)
        mock = tmp / "mock.hex"
        mock.write_text(os.urandom(32).hex())
        endpoint = f"http://127.0.0.1:{server.server_port}"
        command = [args.build / "beacon", "follow", "--config", data.config, "--state-root", ANCHOR,
                   "--source", endpoint, "--quiet", "--trace-payloads", "--threads", "2", "--out", out,
                   "--execution-endpoint", endpoint + "/engine", "--execution-jwt-secret", mock,
                   "--update-forkchoice"]
        if archive_enabled:
            command.extend(["--archive-dir", history])
        if enabled:
            command.extend(["--require-columns", args.setup])
        if recover:
            command.append("--recover-" + recover)
        if selection is not None:
            command.extend(["--column-indices", ",".join(map(str, selection))])
        if by_root:
            command.append("--by-root")
        if concurrent:
            command.extend(["--prefetch-columns", "2", "--prefetch-envelopes", "2"])
        if mode == "numeric":
            command.extend(["--prefetch", "2"])
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            env = dict(os.environ, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
            result = subprocess.run([*command, data.state], text=True, capture_output=True,
                                    timeout=90, env=env)
        finally:
            server.shutdown()
            worker.join()
        error = result.stderr.strip()
        require("Sanitizer" not in error and "runtime error:" not in error, error)
        if fault:
            require(result.returncode == 1 and error.endswith(": " + FAULTS[fault]),
                    f"{label} wrong failure {result.returncode}: {error}")
        else:
            require(result.returncode == 0 and not error, f"{label} replay failed: {error}")

        expected = [(FINALIZED, "application/json")]
        expected.extend((p, "application/octet-stream") for p, s in paths.items()
                        if by_root or mode == "numeric" or not bad_slot or s <= bad_slot)
        expected.extend((p, "application/octet-stream") for p, s in routes.items()
                        if concurrent or not bad_slot or s < bad_slot or
                        (s == bad_slot and fault != "block signature"))
        if recover and not (fault or "").startswith("partial"):
            expected.append((spare, "application/octet-stream"))
        require(sorted(gets) == sorted(expected), f"{label} unexpected HTTP reads {gets}")
        if by_root:
            require([p for p, _ in gets if p in paths] == list(paths)[::-1],
                    f"{label} wrong ancestry order")
        if concurrent:
            require(delivered == [2, 1], f"{label} failed to overlap column downloads")
        accepted = [s for s in ROOTS if not bad_slot or s < bad_slot]
        expected_methods = [CAPS] + [NEW] * len(accepted) + ([] if fault else [FCU])
        require([method for method, _, _ in calls] == expected_methods,
                f"{label} unexpected Engine submissions {[m for m, _, _ in calls]}")
        expected_trace = []
        for s in accepted:
            _, params, before = calls[s]
            block_hash, hashes, parent = data.payloads[s]
            require((not enabled or s in before) and params[0]["blockHash"] == block_hash
                    and params[1:] == [hashes, parent, []], f"{label} wrong newPayload at {s}")
            if enabled:
                expected_trace.append(f"verified_columns {s} {ROOTS[s]} count 64 blobs 2")
            expected_trace.append(f"payload {s}")
        lines = result.stdout.splitlines()
        recovered = [line for line in lines if line.startswith("recovered_columns ")]
        require(recovered == ([f"recovered_columns 2 {HEAD} count 2"] if recover and not fault else []),
                f"{label} wrong recovery report")
        blob_reads = [line for line in lines if line.startswith("recovery_blobs ")]
        require(blob_reads == ([f"recovery_blobs 2 {HEAD} count 2"] if recover == "blobs" and not fault else []),
                f"{label} wrong blob recovery report")
        trace = [line if line.startswith("verified_columns ") else " ".join(line.split()[:2])
                 for line in lines if line.startswith(("verified_columns ", "payload "))]
        require(trace == expected_trace, f"{label} payload before verification {trace}")
        ranges = list((history / "ranges").glob("*"))
        require(not list(history.glob(".stage-*")), f"{label} left staged files")
        if fault:
            require(out.read_bytes() == original and not ranges and not list(history.rglob("*.ssz"))
                    and "source_finalized " not in result.stdout, f"{label} published failed replay")
            return
        choice = dict(headBlockHash=data.payloads[2][0], safeBlockHash=ZERO, finalizedBlockHash=ZERO)
        require(calls[-1][1] == [choice, None], f"{label} wrong terminal fork choice")
        require(out.read_bytes() == data.reference and f"source_finalized 2 {HEAD}" in lines
                and f"state_root {POST}" in lines, f"{label} wrong terminal state")
        if archive_enabled:
            branch, = ranges
            check_archived_columns(branch, columns if enabled else {})
            require(not list((branch / "envelopes").iterdir()), "unexpected Fulu envelope")
            manifest = (branch / "manifest.tsv").read_text().splitlines()
            for s in ROOTS:
                require((branch / "blocks" / f"{s:020}.ssz").read_bytes() == data.blocks[s]
                        and manifest[s + 1].endswith("\tnone"), "wrong Fulu archive")
        else:
            require(not history.exists(), "unexpected archive")


def bad_selections(args, data):
    valid = [str(i) for i in range(64)]
    flag = "--column-indices"
    good = [flag, ",".join(valid)]
    required = ["--require-columns", args.setup]
    options = [good, [*required, *good, *good]]
    for first in ("--recover-columns", "--recover-blobs"):
        options.append([first])
        for second in ("--recover-columns", "--recover-blobs"):
            options.append([*required, first, second])
    for values in (valid[:-1], valid + ["65"], valid + [""], *(
            valid[:-1] + [last] for last in ("0", "063", "-1", " 63", "128", "63x", "", "+63"))):
        options.append([*required, flag, ",".join(values)])
    for extra in options:
        cmd = [args.build / "beacon", "follow", "--source", "http://127.0.0.1:1",
               "--config", data.config, *extra, data.state]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        require(result.returncode == 1 and ("column" in result.stderr or "--recover-blobs" in result.stderr)
                and not result.stdout
                and "Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                f"unexpected selection validation: {result}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=2)
    args = parser.parse_args()
    data = fixture(args)
    bad_selections(args, data)
    tests = [(mode,) for mode in ("numeric", "root", "parallel", "disabled", "no-archive")]
    for fault in FAULTS:
        mode = "parallel" if fault in ("proof", "signature") else "root"
        if fault.startswith("partial"):
            tests.extend((mode, 2, fault, None, method) for method in ("columns", "blobs"))
        elif fault.startswith("blob "):
            tests.append((mode, 2, fault, None, "blobs"))
        elif fault.startswith("parity"):
            tests.append((mode, 2, fault, None, "columns"))
        else:
            tests.append((mode, 2, fault))
    tests.extend([("parallel", 1, "proof"), ("direct", 1, "404")])
    parity = list(range(127, 63, -1))
    mixed = list(range(1, 128, 2))
    for method in ("columns", "blobs"):
        tests.extend([("parallel", None, None, None, method), ("root", None, None, parity, method),
                      ("numeric", None, None, mixed, method)])
    tests.extend([("parallel", None, None, parity), ("numeric", None, None, mixed),
                  ("parallel", 2, "unrequested", parity), ("root", 1, "proof", mixed)])
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        list(pool.map(lambda case: trial(args, data, *case), tests))
    print(f"Fulu HTTP follow passed {len(tests)} cases with 64 columns per signed block, "
          "concurrent by-root downloads, deterministic archives and Engine V4/FCU V3 ordering")


if __name__ == "__main__":
    main()
