#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay checked ranges from disk, then test publication failures and Orb recovery."""
import argparse
import csv
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
from threading import Event, Thread

from orbit import GENESIS, SLOTS, capture, require
from orbit_pending import TARGETS


def run(cmd, error=None):
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if error:
        require(result.returncode == 1 and error in result.stderr,
                f"expected {error!r}, got {result.returncode} {result.stderr}")
    else:
        require(result.returncode == 0, result.stderr)
    return result.stdout


def manifest(path):
    with (path / "manifest.tsv").open() as source:
        tag, slot, block, state, envelope, engine = source.readline().strip().split("\t")
        require(tag == "# eth-cl-cpp-archive-v1", "unknown manifest version")
        rows = list(csv.DictReader(source, delimiter="\t"))
    require(path.name == f"{int(rows[0]['slot']):020}-{int(rows[-1]['slot']):020}-{rows[-1]['block_root']}",
            "range identifier mismatch")
    parent = block
    for row in rows:
        number = int(row["slot"])
        data = (path / f"blocks/{number:020}.ssz").read_bytes()
        start = int.from_bytes(data[:4], "little")
        require(row["parent_root"] == parent == "0x" + data[start + 16:start + 48].hex(),
                "manifest does not link to its parent")
        require(row["state_root"] == "0x" + data[start + 48:start + 80].hex(), "wrong state root")
        payload = path / f"envelopes/{number}.ssz"
        require(payload.exists() == (row["envelope"] == "verified"), "envelope status mismatch")
        parent = row["block_root"]
    return (int(slot), block, state, envelope, engine), rows


class Source(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def respond(self, body):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        slot = self.server.target
        if self.path == "/eth/v1/beacon/headers/finalized":
            block, state = TARGETS[slot]
            message = dict(slot=str(slot), state_root=state)
            data = dict(canonical=True, root=block, header=dict(message=message))
            return self.respond(dict(finalized=True, execution_optimistic=False, data=data))
        path = self.server.files.get(self.path)
        if not path or self.server.hide and self.path.endswith(TARGETS[134][0]):
            return self.send_error(404)
        self.respond(path.read_bytes())

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if req["method"] == "engine_exchangeCapabilities":
            result = req["params"][0]
        elif req["method"].startswith("engine_newPayload"):
            result = dict(status="VALID", latestValidHash=req["params"][0]["blockHash"])
        else:
            interrupted = self.server.interrupted
            self.server.reached.set()
            if not self.server.release.wait(20):  # interrupted process
                return
            if interrupted:
                return
            status = dict(status=self.server.status, latestValidHash=req["params"][0]["headBlockHash"])
            result = dict(payloadStatus=status, payloadId=None)
        self.respond(dict(id=req["id"], jsonrpc="2.0", result=result))


def local(args, tmp, server, url):
    root = tmp / "local"
    data = args.devnet
    blocks = sorted((data / "blocks").glob("*.ssz"))
    state = data / "states/start.ssz"
    out = tmp / "checkpoint.ssz"
    base = [args.beacon, "blocks", "--config", data / "config.yaml", "--threads", "3",
            "--quiet", "--out", out, state]
    cmd = [*base, "--archive-dir", root, "--payload-dir", data / "envelopes"]
    out.write_bytes(b"old")
    run([args.beacon, "state", "--archive-dir", root, state], "expected one --archive-dir")
    run([*cmd, "--archive-dir", root, *blocks[:1]], "expected one --archive-dir")
    run([*cmd, "--out", root / "ranges/x", *blocks[:1]], "outside archive")
    run([*cmd, "--max-gap", "0", *blocks[:1]], "out of replay range")
    run([*cmd, *blocks[:1], blocks[2]], "does not extend")
    bad = tmp / "bad.ssz"
    raw = bytearray(blocks[1].read_bytes())
    raw[4] ^= 1
    bad.write_bytes(raw)
    run([*cmd, blocks[0], bad], "signature")
    run([*base, "--archive-dir", root, *blocks[:16]], "missing Gloas payload source")
    require(not list(root.glob("ranges/*")) and not list(root.glob(".stage-*")), "bad replay published")
    require(out.read_bytes() == b"old", "bad replay modified the checkpoint")

    # Kill a writer after the final private manifest is synced but before FCU returns.
    key = tmp / "mock.hex"
    key.write_text(secrets.token_hex(32))
    flags = ["--execution-endpoint", url, "--execution-jwt-secret", key, "--update-forkchoice",
             "--state-root", "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"]
    engine = [*cmd, *flags, *blocks[:2]]
    server.reached, server.release = Event(), Event()
    server.release.set()
    server.interrupted = False
    server.status = "VALID"
    zero = "0x" + "00" * 32
    run([*engine, "--target-root", zero], "trusted target block root mismatch")
    run([*engine, "--target-root", zero, "--target-root", zero], "expected one --target-root")
    run([*engine, "--target-root", "00"], "invalid target root")
    run([*engine, "--state-root", zero], "duplicate state root")
    run([args.beacon, "state", "--target-root", zero, state], "expected one --target-root")
    require(not server.reached.is_set() and not list(root.glob("ranges/*")) and
            out.read_bytes() == b"old", "bad target published checkpoint or fork choice")
    server.release.clear()
    server.interrupted = True
    with subprocess.Popen(engine, stdout=subprocess.DEVNULL) as proc:
        try:
            require(server.reached.wait(15), "never reached fork choice")
            require(not list(root.glob("ranges/*")) and list(root.glob(".stage-*/manifest.tsv")),
                    "published before fork choice")
        finally:
            proc.kill()
            proc.wait()
            server.release.set()
    stale, = root.glob(".stage-*")
    server.interrupted = False
    server.status = "INVALID"
    run(engine, "rejected fork choice")
    require(not list(root.glob("ranges/*")) and out.read_bytes() == b"old", "rejected FCU published")
    server.status = "VALID"
    run(engine)
    short, = root.glob("ranges/*")
    require(manifest(short)[0][-1] == "engine" and stale.exists(), "failed interrupted replay recovery")

    # A checked publication can precede a checkpoint write failure. Retry it unchanged.
    target = tmp / "missing" / "new.ssz"
    run([*cmd, "--out", target, *blocks], "cannot open temporary checkpoint")
    path, = (p for p in root.glob("ranges/*") if p != short)
    anchor, rows = manifest(path)
    require(anchor[0] == 0 and anchor[-1] == "unchecked", "wrong range anchor")
    require([r["envelope"] for r in rows] == ["none"] * 15 + ["verified"] * 24, "wrong statuses")
    inode = path.stat().st_ino
    run([*cmd, "--target-root", rows[-1]["block_root"], *blocks])
    require(path.stat().st_ino == inode, "replaced existing identical range")
    expected = (data / "states/before.ssz").read_bytes()
    require(out.read_bytes() == expected, "wrong checkpoint")
    run([*base, "--payload-dir", path / "envelopes", *sorted(path.glob("blocks/*.ssz"))])
    require(out.read_bytes() == expected, "archive replay failed")
    file = path / "blocks" / f"{1:020}.ssz"
    out.write_bytes(b"prior")
    file.write_bytes(b"damaged")
    run([*cmd, *blocks], "archive range conflicts")
    require(file.read_bytes() == b"damaged" and out.read_bytes() == b"prior", "conflict replaced files")
    file.unlink()
    file.symlink_to(blocks[0].resolve())
    run([*cmd, *blocks], "archive range conflicts")
    require(file.is_symlink(), "followed existing symlink")
    print("Gloas archive replay, interrupted writer, Engine rejection and collisions passed")


def orb(args, tmp, server, url):
    config, genesis, blocks = capture(args.cache, True)
    root = tmp / "orb"
    out = tmp / "orb.ssz"
    server.files = {"/eth/v2/beacon/blocks/" + p.stem: p for p in blocks}
    for slot in SLOTS:
        if slot > 135 or slot == 133:
            continue
        file = args.cache / f"envelopes/{slot}.ssz"
        with file.open("rb") as source:
            source.seek(int.from_bytes(source.read(4), "little") + 16)
            server.files["/eth/v1/beacon/execution_payload_envelopes/0x" + source.read(32).hex()] = file
    cmd = [args.beacon, "follow", "--source", url, "--threads", "3", "--prefetch", "3",
           "--archive-dir", root, "--config", config, "--out", out, "--quiet"]
    server.target, server.hide = 134, True
    run([*cmd, "--state-root", GENESIS, genesis])
    first, = root.glob("ranges/*")
    _, rows = manifest(first)
    require([int(r["slot"]) for r in rows] == [s for s in SLOTS if s <= 134], "missed slot archived")
    require([r["envelope"] for r in rows[-2:]] == ["skipped", "pending"], "wrong bid resolution")
    before = (first / "manifest.tsv").read_bytes()
    checkpoint = out.read_bytes()
    server.target = 135
    resume = [*cmd, "--state-root", TARGETS[134][1], out]
    run(resume, "required payload envelope unavailable")
    require(out.read_bytes() == checkpoint and list(root.glob("ranges/*")) == [first], "missing parent")
    server.hide = False
    run(resume)
    second, = (p for p in root.glob("ranges/*") if p != first)
    anchor, rows = manifest(second)
    require(anchor == (134, *TARGETS[134], "verified", "unchecked"), "missing anchor recovery")
    require((first / "manifest.tsv").read_bytes() == before and
            (second / "envelopes/134.ssz").read_bytes() == (args.cache / "envelopes/134.ssz").read_bytes(),
            "delayed envelope missing or previous manifest changed")
    require(len(rows) == 1 and rows[0]["block_root"] == TARGETS[135][0], "wrong recovered range")
    run([*cmd, out])
    require(len(list(root.glob("ranges/*"))) == 2, "empty range published")
    print("Orb missed slots, skipped bid 133, pending bid 134 and later recovery at 135 passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("--cache", type=Path, help="also check offline Orb slots 1–135")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Source) as server:
        Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        try:
            local(args, Path(tmp), server, url)
            if args.cache:
                orb(args, Path(tmp), server, url)
        finally:
            server.shutdown()
