#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed Orb payload availability with cached sidecars and a loopback Beacon API."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from threading import Barrier, BrokenBarrierError, Event, Thread
import time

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
BLOB_PATH = "/eth/v1/beacon/blobs/"
BLOB_ERRORS = {
    "swapped": "recovered blob commitment mismatch",
    "truncated": "wrong recovery blob response size",
    "short_first": "wrong recovery blob response size",
    "bad_both": "recovered blob commitment mismatch",
}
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


def blob_batches(state, block, columns, bad_slot, fault):
    # The Izar checkpoint's fixed section ends with the bid and expected
    # withdrawals offsets, the 96 x 32 PTC window, the sets offset and balance.
    fixed, = struct.unpack_from("<I", state, 176 + 8192 * 64)
    start, end = struct.unpack_from("<II", state, fixed - 20 - 96 * 32 * 8)
    bids = {7813: state[start:end]}

    # In the signed child, the bid follows the VRF, graffiti and three list offsets.
    def field(raw, pos=0):
        return raw[struct.unpack_from("<I", raw, pos)[0]:]

    body = field(field(block), 80)
    start, end = struct.unpack_from("<II", body, 33 * 40 + 32 + 3 * 4)
    bids[7814] = field(body[start:end])
    batches = {}
    for slot, bid in bids.items():
        commitments = field(bid, 188)
        require(struct.unpack_from("<Q", bid, 164)[0] == slot and
                len(commitments) == BLOBS[slot] * 48, f"wrong bid at {slot}")
        hashes = ["0x01" + sha256(commitments[i:i+48]).hexdigest()[2:]
                  for i in range(0, len(commitments), 48)]
        # Rebuild each raw blob from the pinned systematic cells. No c-kzg
        # computations or network responses from the client under test are used.
        blobs = [b"".join(row[i:i+2048] for row in columns[slot][:64])
                 for i in range(56, 56 + 2048 * BLOBS[slot], 2048)]
        for i in range(0, len(hashes), 6):
            path = BLOB_PATH + ROOTS[slot] + "?versioned_hashes=" + ",".join(hashes[i:i+6])
            batch = blobs[i:i+6]
            if slot == bad_slot and i == 0:
                if fault == "short_first":
                    # No further lookahead once the first length check fails.
                    batches[path] = slot, b"".join(batch)[:-1]
                    break
                elif fault == "bad_both":
                    require(batch[0] != batch[1], "need distinct initial blobs")
                    batch[0], batch[1] = batch[1], batch[0]
            elif slot == bad_slot and i == 6:
                if fault == "swapped":
                    require(len(batch) == 2 and batch[0] != batch[1], "need distinct final blobs")
                    batch.reverse()
                elif fault == "truncated":
                    batch[-1] = batch[-1][:-1]
                elif fault == "bad_both":
                    # The first commitment error must win even if the
                    # overlapping tail request returns HTTP 503 first.
                    batches[path] = slot, None
                    continue
            batches[path] = slot, b"".join(batch)
    return batches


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


def check_options(cmd, setup, state, out, archive):
    flag = "--prefetch-columns"
    required = ["--by-root", "--require-columns", setup]
    previous = out.read_bytes()
    for flags in (["--by-root", flag, "2"], ["--require-columns", setup, flag, "2"],
                  [*required, flag, "0"], [*required, flag, "5"], [*required, flag, "2", flag, "3"]):
        result = subprocess.run([*cmd, *flags, state], capture_output=True, text=True, timeout=15)
        require(result.returncode == 1 and "prefetch-columns" in result.stderr
                and "Sanitizer" not in result.stderr and "runtime error:" not in result.stderr
                and out.read_bytes() == previous and not archive.exists(),
                f"wrong column prefetch rejection {flags} {result.stderr}")
    option = "--columns-from-blobs"
    for flags in (["--by-root"], ["--require-columns", setup], [*required, option],
                  [*required, flag, "1"], [*required, "--recover-columns"], [*required, "--recover-blobs"]):
        result = subprocess.run([*cmd, option, *flags, state], capture_output=True, text=True, timeout=15)
        require(result.returncode == 1 and option in result.stderr and out.read_bytes() == previous
                and not archive.exists(), f"wrong blob option rejection {flags} {result.stderr}")


def trial(args, columns, mode, bad_slot=None, fault=None, *, archive=None, prefetch=None,
          blob_delay_ms=0, timings=None):
    empty = mode == "empty"
    from_blobs = mode == "blobs"
    by_root = mode in ("by-root", "columns-only", "empty", "blobs")
    enabled = mode != "disabled"
    pending = fault == "pending"
    engine = from_blobs or (prefetch is not None and not empty)
    anchor, slot, root, post = ((GENESIS, 1, FIRST, FIRST_POST) if empty else
                                (ANCHOR, 7814, BLOCK, POST))
    state = args.cache / "cl/genesis.ssz" if empty else args.columns / "parent.ssz"
    block = args.cache / "blocks/1.ssz" if empty else args.columns / "block.ssz"
    envelope = args.cache / "envelopes/1.ssz" if empty else args.columns / "envelope.ssz"
    block_path = BLOCKS + (root if by_root else str(slot))
    files = {block_path: block, ENVELOPES + root: envelope}
    if not empty:
        files[ENVELOPES + PARENT] = args.columns / "parent-envelope.ssz"
    routes = {COLUMNS + r + INDICES: s for s, r in ROOTS.items()} if enabled and not empty and not from_blobs else {}
    message = dict(slot=str(slot), state_root=post)
    header = dict(root=root, header=dict(message=message), canonical=True)
    target = json.dumps(dict(finalized=True, execution_optimistic=False, data=header)).encode()
    requests, completed, calls = [], [], []
    barrier = Barrier(2, timeout=10) if routes and prefetch and prefetch > 1 else None
    terminal_sent, anchor_sent = Event(), Event()

    class Source(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 45

        def log_message(self, *_):
            pass

        def reply(self, raw, kind="application/octet-stream"):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            requests.append((self.path, self.headers.get("Accept")))
            if self.path == FINALIZED:
                return self.reply(target, "application/json")
            if pending and self.path == ENVELOPES + root:
                return self.send_error(404)
            if self.path in files:
                return self.reply(files[self.path].read_bytes())
            if self.path in batches:
                raw = batches[self.path][1]
                if blob_delay_ms:
                    time.sleep(blob_delay_ms / 1000)
                return self.send_error(503) if raw is None else self.reply(raw)
            if self.path not in routes:
                return self.send_error(404)
            at = routes[self.path]
            if barrier:
                # Both requests must be live before either can complete.
                try:
                    barrier.wait()
                except BrokenBarrierError:
                    return self.send_error(504)
                if at == 7813 and not terminal_sent.wait(10):
                    return self.send_error(504)
            if pending and at == 7814:
                self.send_error(503)
            elif at == bad_slot and fault == "404":
                self.send_error(404)
            else:
                self.reply(response(columns[at], fault if at == bad_slot else mode))
            completed.append(at)
            (terminal_sent if at == 7814 else anchor_sent).set()

        def do_POST(self):
            # A loopback Engine stub records calls independently of --trace-payloads.
            if not engine or self.path != "/engine":
                return self.send_error(405)
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method, arg = req["method"], req["params"][0]
            if method == "engine_exchangeCapabilities":
                calls.append((method,))
                result = arg
            elif method == "engine_newPayloadV6":
                calls.append((method, int(arg["slotNumber"], 16), arg["blockHash"]))
                result = dict(status="VALID", latestValidHash=arg["blockHash"], inclusionListSatisfied=True)
            elif method == "engine_forkchoiceUpdatedV5":
                calls.append((method, arg["headBlockHash"]))
                status = dict(status="VALID", latestValidHash=arg["headBlockHash"], inclusionListSatisfied=True)
                result = dict(payloadStatus=status, payloadId=None)
            else:
                return self.send_error(400)
            self.reply(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)).encode(),
                       "application/json")

    name = f"{mode} {bad_slot or slot} {fault or 'valid'}"
    if prefetch:
        name += f" prefetch {prefetch}"
    with tempfile.TemporaryDirectory() as folder, ThreadingHTTPServer(("127.0.0.1", 0), Source) as server:
        out = Path(folder) / "checkpoint.ssz"
        if archive is None:
            archive = Path(folder) / "archive"
        previous = state.read_bytes()
        batches = blob_batches(previous, block.read_bytes(), columns, bad_slot, fault) if from_blobs else {}
        out.write_bytes(previous)
        url = f"http://127.0.0.1:{server.server_port}"
        base = [args.binary, "follow", "--config", args.cache / "cl/config.yaml",
               "--state-root", anchor, "--quiet", "--trace-payloads", "--threads", "2",
               "--source", url, "--out", out, "--archive-dir", archive]
        cmd = base.copy()
        if by_root:
            cmd.append("--by-root")
        if mode == "by-root":
            cmd.extend(["--prefetch-envelopes", "2"])
        elif mode == "numeric":
            cmd.extend(["--prefetch", "2"])
        if enabled:
            cmd.extend(["--require-columns", args.setup])
        if from_blobs:
            cmd.append("--columns-from-blobs")
        if prefetch:
            cmd.extend(["--prefetch-columns", str(prefetch)])
        if engine:
            secret = Path(folder) / "mock.hex"
            secret.write_text("00" * 32)
            cmd.extend(["--execution-endpoint", url + "/engine", "--execution-jwt-secret",
                        secret, "--bogota-time", "0", "--update-forkchoice"])
        worker = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            if prefetch == 1:
                check_options(base, args.setup, state, out, archive)
                require(not requests, "invalid flags fetched public data")
            start = time.perf_counter()
            result = subprocess.run([*cmd, state], capture_output=True, text=True, timeout=90)
            if timings is not None:
                timings.append(time.perf_counter() - start)
        finally:
            server.shutdown()
            worker.join()
        lines = result.stdout.splitlines()
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        sources = ROOTS if from_blobs else routes.values()
        queued = [at for at in sources if barrier or not bad_slot or at <= bad_slot]
        paths = ([path for path, (at, _) in batches.items() if at in queued] if from_blobs else
                 [COLUMNS + ROOTS[s] + INDICES for s in queued])
        expected = [(path, "application/octet-stream") for path in paths]
        actual = [(path, accept) for path, accept in requests if path.startswith((COLUMNS, BLOB_PATH))]
        if barrier:
            require(anchor_sent.wait(1) and completed == [7814, 7813],
                    f"{name} expected concurrent terminal-first replies {completed} {result.stderr}")
            actual.sort()
            expected.sort()
        require(actual == expected, f"{name} wrong column GETs {actual} {result.stderr}")
        require([path for path, _ in requests if path.startswith(BLOCKS)] == [block_path],
                f"{name} wrong block requests {result.stderr}")
        if prefetch:
            paths = [path for path, _ in requests]
            require(paths[:2] == [FINALIZED, block_path] and
                    sorted(paths) == sorted([FINALIZED, *files, *routes]),
                    f"{name} unexpected Beacon requests {paths}")
        # Prefetched envelopes may arrive in either order. For each accepted
        # bid, the successful column check must precede its payload trace.
        trace = [" ".join(line.split()[:2]) if line.startswith("payload ") else line
                 for line in lines if line.startswith(("source_blobs ", "verified_columns ", "payload "))]
        expected = []
        for s in ([1] if empty else ROOTS):
            if s == bad_slot or (pending and s == slot):
                break
            if s in queued:
                if from_blobs:
                    expected.append(f"source_blobs {s} {ROOTS[s]} count {BLOBS[s]} commitments {BLOBS[s]}")
                expected.append(f"verified_columns {s} {ROOTS[s]} count 64 blobs {BLOBS[s]}")
            expected.append(f"payload {s}")
        require(trace == expected, f"{name} unexpected verification order {trace} {result.stderr}")
        if engine:
            payloads = [line.split() for line in lines if line.startswith("payload ")]
            expected = [("engine_exchangeCapabilities",)]
            expected.extend(("engine_newPayloadV6", int(row[1]), row[3]) for row in payloads)
            if not bad_slot:
                # Only the parent has a verified child, even if both envelopes arrived.
                expected.append(("engine_forkchoiceUpdatedV5", payloads[0][3]))
            require(calls == expected, f"{name} unexpected Engine calls {calls} {result.stderr}")
        ranges = list((archive / "ranges").glob("*"))
        require(not list(archive.glob(".stage-*")), f"{name} left staged data")
        if bad_slot:
            errors = BLOB_ERRORS if from_blobs else ERRORS
            require(result.returncode == 1 and errors[fault] in result.stderr,
                    f"{name} wrong error {result.returncode} {result.stderr}")
            require(not ranges and not list(archive.rglob("columns/*.ssz"))
                    and out.read_bytes() == previous and "source_finalized " not in result.stdout,
                    f"{name} published failed replay")
        else:
            require(result.returncode == 0 and f"source_finalized {slot} {root}" in lines
                    and f"state_root {post}" in lines and f"block_root {root}" in lines,
                    f"{name} wrong replay {result.stderr}")
            require(len(ranges) == 1 and out.read_bytes() != previous, f"{name} missing checked output")
            checked = {s: columns[s] for s in queued if not pending or s != slot}
            check_archived_columns(ranges[0], checked)
            if pending:
                manifest = (ranges[0] / "manifest.tsv").read_text().splitlines()
                require(f"pending_envelope {slot} {root}" in lines and
                        manifest[-1].endswith("\tpending") and
                        not (ranges[0] / "envelopes" / f"{slot}.ssz").exists() and
                        (ranges[0] / "envelopes/7813.ssz").read_bytes() ==
                        files[ENVELOPES + PARENT].read_bytes(), "wrong pending terminal archive")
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
    # Exercise independent column prefetch and combined envelope prefetch.
    prefetched = [(1, "by-root"), (2, "columns-only"), (3, "by-root"), (4, "by-root"),
                  (2, "by-root", 7813, "proof"), (3, "by-root", 7814, "proof"),
                  (4, "columns-only", None, "pending"), (4, "empty")]
    with ThreadPoolExecutor(max_workers=2) as pool:
        outputs = list(pool.map(lambda case: trial(args, columns, *case), cases))
        results = list(pool.map(lambda case: trial(args, columns, *case[1:], prefetch=case[0]),
                                prefetched))
        blobs = list(pool.map(lambda case: trial(args, columns, "blobs", *case),
                              [(), (7813, "truncated"), (7814, "swapped"),
                               (7813, "short_first"), (7814, "bad_both")]))
    require(outputs[0] == outputs[2] == outputs[3] == outputs[4], "column checks changed the checkpoint")
    require(blobs == [outputs[0]] + [None] * 4, "blob-derived columns changed the checkpoint")
    require(results == [outputs[0]] * 4 + [None, None, outputs[0], outputs[1]],
            "column prefetch changed a checkpoint")
    print("Orb slots 7813 and 7814 verified 64 columns each, 7 and 8 blobs, numeric and by root.")
    print("Reordered, disabled and blob-free controls passed. Rejected 12 bad responses without publication.")
    print("Column windows 1–4 preserved proof and Engine order, rollback and pending terminal handling.")
    print("Blob batches 6+1 and 6+2 reproduced archived columns. Rejected truncated and swapped tails.")
    print("Short first batch stopped lookahead. First commitment failure survived a failed tail GET.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--columns", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    run(parser.parse_args())
