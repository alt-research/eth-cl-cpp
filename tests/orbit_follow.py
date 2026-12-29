#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay Orb from a loopback Beacon API, restart both clients at 96 and 135."""
import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread

from orbit import GENESIS, HEAD, PAYLOADS, STATE, STATE_SHA, capture, require
from orbit_engine import GENESIS_SHA, server
from orbit_pending import TARGETS

MID = "0x359ce1212bec3447212267852e22b5122b07c19f44c8b7eb5caf09e11c84776a"
MID_HEAD = "0x60e227401d7088c69e427ce4b6d7dd7637b61e0450325edee15032e8758347e2"


def run(args, tmp):
    config, state, blocks = capture(args.cache, True)
    genesis = args.cache / "execution/genesis-spec.json"
    require(sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong EL genesis")
    files = {"/eth/v2/beacon/blocks/" + p.stem: p for p in blocks}
    # The next block names the previous message root, including the block
    # with no execution envelope and blocks preceding skipped slots.
    child_parent = HEAD
    for path in reversed(blocks):
        files["/eth/v2/beacon/blocks/" + child_parent] = path
        with path.open("rb") as f:
            f.seek(int.from_bytes(f.read(4), "little") + 16)
            child_parent = "0x" + f.read(32).hex()
    for slot in PAYLOADS:
        path = args.cache / f"envelopes/{slot}.ssz"
        # The Izar envelope's first offset skips the signature. Two further
        # offsets and the builder index precede the beacon block root.
        with path.open("rb") as f:
            f.seek(int.from_bytes(f.read(4), "little") + 16)
            root = "0x" + f.read(32).hex()
        files["/eth/v1/beacon/execution_payload_envelopes/" + root] = path

    class Source(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == "/eth/v1/beacon/headers/finalized":
                msg = dict(slot=str(end), state_root=expected)
                data = dict(canonical=True, root=head, header=dict(message=msg))
                raw = json.dumps(dict(finalized=True, execution_optimistic=False, data=data)).encode()
            elif self.path in files:
                raw = files[self.path].read_bytes()
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    db = tmp / "execution"
    with HTTPServer(("127.0.0.1", 0), Source) as source:
        Thread(target=source.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{source.server_port}"
        try:
            for start, end, anchor, expected, head in ((0, 96, GENESIS, MID, MID_HEAD),
                                                       (96, 135, MID, TARGETS[135][1], TARGETS[135][0]),
                                                       (135, 192, TARGETS[135][1], STATE, HEAD)):
                out = tmp / f"{end}.ssz"
                with server(args, db, genesis) as (engine, read):
                    cmd = [args.beacon, "follow", "--state-root", anchor, "--config", config,
                           "--threads", str(args.jobs), "--source", url, "--out", out,
                           "--archive-dir", tmp / "archive", "--trace-payloads", "--update-forkchoice", "--quiet", *engine, state]
                    if end == 135:
                        cmd.insert(2, "--by-root")
                        guarded = out.with_name("guarded.ssz")
                        guarded.write_bytes(b"untouched")
                        bad = [*cmd]
                        bad[bad.index(out)] = guarded
                        for options in (["--prefetch", "2"], ["--by-root"]):
                            invalid = subprocess.run([*bad, *options], capture_output=True, timeout=15)
                            require(invalid.returncode == 1 and guarded.read_bytes() == b"untouched",
                                    "accepted conflicting ancestry options")
                        key = "/eth/v2/beacon/blocks/" + head
                        original = files.pop(key)
                        for other in (None, blocks[0]):
                            if other:
                                files[key] = other
                            invalid = subprocess.run(bad, capture_output=True, timeout=30)
                            require(invalid.returncode == 1 and guarded.read_bytes() == b"untouched",
                                    "published an unavailable or mismatched target by root")
                        files[key] = original
                    result = subprocess.check_output(cmd, text=True, timeout=480)
                    rows = [line.split() for line in result.splitlines() if line.startswith("payload ")]
                    require([int(r[1]) for r in rows] == [i for i in PAYLOADS if start <= i <= end],
                            "missing payload or missing anchor revalidation")
                    # A terminal bid lacks a canonical child. Its verified
                    # envelope may be imported, but it must not become head.
                    latest = read("latest")
                    require(latest["hash"] == rows[-1][4] == rows[-2][3] and
                            int(latest["number"], 16) == int(rows[-1][2]) - 1,
                            "promoted a pending envelope")
                    if end == 192:
                        # Finality at 128 predates the 135 anchor. The saved
                        # block commits to height 117 through its parent bid.
                        require(int(read("finalized")["number"], 16) == 117,
                                "failed to recover finalized parent across restart")
                    print("followed beacon slot", end, "canonical EL", int(latest["number"], 16),
                          "pending EL", rows[-1][2], flush=True)
                state = out
        finally:
            source.shutdown()
    require(sha256(state.read_bytes()).hexdigest() == STATE_SHA, "wrong checkpoint bytes")
    with server(args, db, genesis) as (_, read):
        for label, height in (("latest", 175), ("safe", 117), ("finalized", 117)):
            require(int(read(label)["number"], 16) == height, "wrong persisted " + label)
    print("Verified checkpoint bytes and execution labels after both restarts")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    parser.add_argument("--jobs", type=int, default=6, choices=range(1, 65))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
