#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Resolve missing terminal envelopes on both branches of the Orb 133–135 capture."""
import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread

from orbit import GENESIS, PAYLOADS, capture, require
from orbit_engine import GENESIS_SHA, server

# Block roots from the immediate children, with the corresponding post-state roots.
TARGETS = {
    133: ("0x9b3c65324d71d2d09c9d9d46314f00b5f6d7b1e9eb42c92093c401b7789ec0a2",
          "0xfd2a3440d34e48704edd799120f81442530cde4ca72977dfd50055b45c50da3e"),
    134: ("0x30d6dacbbbf58a828c4dc91708b3164659db3b2074f9c477c2c82b210cc85b36",
          "0x344651e65d0d16cf7f61f66824fd41ed546dc3c5a1cc39c12a6c4b7004692e67"),
    135: ("0xb892d42fd81e3d815c565f267b9e7fbaa661fb6d8f633c48124c36f9ea9e6a51",
          "0x0e228d696fbbc538f40e902714ed64af0ebbc6e9f708e468dd5a785db8cd23f8"),
}


def run(args, tmp):
    config, initial, blocks = capture(args.cache, True)
    genesis = args.cache / "execution/genesis-spec.json"
    require(sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong EL genesis")
    files = {"/eth/v2/beacon/blocks/" + p.stem: p for p in blocks}
    prefix = "/eth/v1/beacon/execution_payload_envelopes/"
    for slot in PAYLOADS:
        if slot > 135:
            break
        path = args.cache / f"envelopes/{slot}.ssz"
        with path.open("rb") as f:
            f.seek(int.from_bytes(f.read(4), "little") + 16)
            files[prefix + "0x" + f.read(32).hex()] = path

    class Source(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 60

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path.startswith(prefix):
                queries.append(self.path[len(prefix):])
            if self.path == "/eth/v1/beacon/headers/finalized":
                root, state = TARGETS[self.server.target]
                message = dict(slot=str(self.server.target), state_root=state)
                data = dict(canonical=True, root=root, header=dict(message=message))
                raw = json.dumps(dict(finalized=True, execution_optimistic=False, data=data)).encode()
            elif self.path not in files or (self.server.hide and self.path == prefix + TARGETS[134][0]):
                return self.send_error(404)
            else:
                raw = files[self.path].read_bytes()
                if self.server.corrupt and self.path == "/eth/v2/beacon/blocks/134":
                    raw = raw[:4] + bytes([raw[4] ^ 1]) + raw[5:]
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    out = tmp / "checkpoint.ssz"
    queries = []
    with ThreadingHTTPServer(("127.0.0.1", 0), Source) as source, server(args, tmp / "db", genesis) as (engine, read):
        Thread(target=source.serve_forever, args=(0.01,), daemon=True).start()
        url = f"http://127.0.0.1:{source.server_port}"

        def advance(end, hide=True, mode="update", corrupt=False):
            queries.clear()
            source.corrupt = corrupt
            source.target, source.hide = end, hide
            start = GENESIS if end == 133 else TARGETS[end - 1][1]
            flags = {"update": ["--update-forkchoice", *engine], "engine": engine, "consensus": []}[mode]
            cmd = [args.beacon, "follow", "--state-root", start, "--config", config,
                   "--threads", str(args.jobs), "--source", url, "--out", out, "--quiet",
                   *flags, initial if end == 133 else out]
            result = subprocess.run(cmd, text=True, capture_output=True, timeout=480)
            if corrupt:
                require(result.returncode == 1 and "signature" in result.stderr,
                        f"invalid child was not rejected by signature check {result.stderr}")
            elif end == 135 and hide:
                require(result.returncode == 1 and "required payload envelope unavailable" in result.stderr,
                        "missing included envelope accepted or unrelated failure")
            else:
                require(result.returncode == 0 and f"state_root {TARGETS[end][1]}\n" in result.stdout,
                        result.stderr or "wrong beacon state")
                pending = f"pending_envelope {end} {TARGETS[end][0]}\n"
                require((pending in result.stdout) == hide, "wrong pending envelope status")
            return int(read("latest")["number"], 16)

        try:
            # Slot 133 never had an included envelope. A verified 134 skips
            # that bid. Hide 134's real envelope until 135 proves it necessary.
            height = PAYLOADS.index(130) + 1
            require(advance(133) == height and queries[-1] == TARGETS[133][0], "wrong head at 133")
            prior = out.read_bytes()
            require(advance(134, corrupt=True) == height and out.read_bytes() == prior,
                    "invalid child resolved a pending bid")
            require(advance(134) == height and queries == [TARGETS[134][0]], "did not skip 133")
            prior = out.read_bytes()
            for mode in ("consensus", "engine", "update"):
                require(advance(135, mode=mode) == height and queries == [TARGETS[134][0]],
                        f"{mode} failed to recheck 134 after restart")
                require(out.read_bytes() == prior, "replaced good checkpoint")
            require(advance(135, hide=False) == height + 1 and
                    queries == [TARGETS[134][0], TARGETS[135][0]], "wrong recovered execution head")
        finally:
            source.shutdown()
    print("Skipped Orb bid 133 and required 134 after restart, then recovered at 135")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    parser.add_argument("--jobs", type=int, default=6, choices=range(1, 65))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
