#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check Orb 8384–8415 with HTTP or libp2p column requests and a disposable Bogota Engine."""
import argparse
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread

from orbit import CONFIG_SHA, require
from orbit_availability import COLUMNS, INDICES
from orbit_engine import GENESIS_SHA, server
from orbit_follow import EnvelopeProbe
from range_light import serve
from range_peer import process
from range_column_capture import (ANCHOR, FIRST, HEAD, LAST, POST, POST_SHA, RANGE, SLOTS, START_SHA,
                                  check_columns, inputs, payloads, serve_http)


@contextmanager
def trace(engine):
    # The proxy only counts payloads and canonical updates. All results come
    # from the running eth-cpp process, including the retry after a failure.
    probe = EnvelopeProbe(1, int(engine[1].rsplit(":", 1)[1]), None)

    class Forward(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 60

        def log_message(self, *_):
            pass

        def do_POST(self):
            probe.forward(self)

        def reply(self, data, status):
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Forward) as proxy:
        thread = Thread(target=proxy.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield [engine[0], f"http://127.0.0.1:{proxy.server_port}", *engine[2:]], probe
        finally:
            proxy.shutdown()
            thread.join()


@contextmanager
def requester(args, tmp, http, bad, columns):
    common = ["--config", args.config, "--threads", str(args.jobs), "--state-root", ANCHOR,
              "--require-columns", args.setup]
    if http:
        files, _ = inputs(args.fixture / RANGE, columns, False)
        if bad:
            del files[COLUMNS + HEAD + INDICES]
        with serve_http(files) as url:
            yield [args.beacon, "follow", *common, "--source", url, "--quiet",
                   "--by-root", "--prefetch-envelopes", "4"]
        return

    if bad:
        missing = tmp / "short"
        missing.mkdir()
        for slot in SLOTS[:-1]:
            path = columns / f"{slot}.ssz"
            if path.is_file():
                shutil.copyfile(path, missing / path.name)
        columns = missing
    base = [args.client, *common, "--target-root", HEAD]
    sender = [*base, "--archive-columns", columns]
    with serve(sender, args.state, args.fixture / RANGE, light=False) as peer:
        path = tmp / ("bridge-first" if bad else "bridge-retry")
        with process([args.libp2p, path, peer], tmp / "bridge.log") as (ready, bridge):
            require(ready == "ready tcp /noise /yamux/1.0.0", ready)
            yield [*base, "--target-slot", "8415", "--target-state-root", POST, "--by-head",
                   "--stream-socket", path]
            require(bridge.poll() is None, "peer bridge terminated")


def run(args, tmp, http):
    print("Checking", "HTTP" if http else "libp2p", flush=True)
    for file, digest in ((args.genesis, GENESIS_SHA), (args.config, CONFIG_SHA), (args.state, START_SHA)):
        require(sha256(file.read_bytes()).hexdigest() == digest, f"unexpected {file.name}")
    hashes, blobs = payloads(args.fixture / RANGE)
    columns = args.fixture / "columns"
    # Copy just the closed seed database. All new state belongs to this test.
    wal = Path(str(args.seed) + "-wal")
    require(args.seed.is_file() and not args.seed.is_symlink() and
            not (wal.exists() and wal.stat().st_size), "expected a closed seed database")
    db = tmp / "engine"
    db.mkdir()
    shutil.copyfile(args.seed, db / "chain.sqlite")
    out = tmp / "receiver.ssz"
    shutil.copyfile(args.state, out)
    with server(args, db, args.genesis) as (engine, read):
        require(read("latest")["hash"] == FIRST, "seed is not at execution height 7946")
        for bad in (True, False):
            archive = tmp / ("failed" if bad else "accepted")
            with requester(args, tmp, http, bad, columns) as base, trace(engine) as (rpc, probe):
                cmd = [*base, "--archive-dir", archive, "--out", out, "--update-forkchoice",
                       "--bogota-time", "0", *rpc, args.state]
                result = subprocess.run(cmd, text=True, capture_output=True, timeout=240)
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                    result.stderr)
            wanted = SLOTS[:-1] if bad else SLOTS
            methods = ["engine_exchangeCapabilities"] + ["engine_newPayloadV6"] * len(wanted)
            if not bad:
                methods.append("engine_forkchoiceUpdatedV5")
            require(probe.methods == methods and probe.submitted == wanted and
                    probe.payload_hashes == hashes[1:1 + len(wanted)],
                    f"unexpected Engine calls {probe.methods} {probe.submitted} {result.stderr}")
            if bad:
                missing = "required data columns unavailable" if http else "incomplete column response"
                require(result.returncode == 1 and missing in result.stderr and
                        not probe.updates and not list(archive.glob("ranges/*")) and
                        not list(archive.glob(".stage-*")) and read("latest")["hash"] == FIRST and
                        out.read_bytes() == args.state.read_bytes(),
                        f"wrong failed range {result.stderr} {result.stdout}")
                print("Missing terminal columns stopped before payload 7976. Head stayed at 7946.")
            else:
                if http:
                    require(f"source_finalized 8415 {HEAD}" in result.stdout and
                            result.stdout.count("verified_columns ") == len(blobs), result.stdout)
                else:
                    require("exchanges 33 " in result.stdout and
                            "verified_columns 1792 column_requests 28" in result.stdout, result.stdout)
                require(result.returncode == 0 and probe.updates == [LAST] and
                        "blocks 29 envelopes 30 engine enabled" in result.stdout and
                        f"state_root {POST}" in result.stdout and
                        sha256(out.read_bytes()).hexdigest() == POST_SHA and read("latest")["hash"] == LAST,
                        f"wrong accepted range {result.stderr} {result.stdout}")
                check_columns(archive, columns, blobs)
                print("Verified 29 blocks, 30 envelopes, 217 blobs and 1792 persisted sidecars.")
    with server(args, db, args.genesis) as (_, read):
        require(read("latest")["hash"] == LAST, "restart changed the head")
        for height, expected in enumerate(hashes[:-1], 7946):
            block = read(hex(height))
            require(block["hash"] == expected and int(block["number"], 16) == height and
                    (height == 7946 or block["parentHash"] == hashes[height - 7947]),
                    f"wrong canonical execution block {height}")
    print("Verified 7946–7975 after restart. The slot-8415 bid awaits a child.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("execution", "genesis", "config", "seed", "state", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--transport", choices=("http", "libp2p", "both"), default="both")
    parser.add_argument("--beacon", type=Path, default=Path("build/beacon"))
    parser.add_argument("--client", type=Path, default=Path("build/range-sync"))
    parser.add_argument("--libp2p", type=Path, default=Path("build/libp2p-peer"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--jobs", type=int, default=4, choices=range(1, 33))
    args = parser.parse_args()
    for mode in ("http", "libp2p"):
        if args.transport in (mode, "both"):
            with tempfile.TemporaryDirectory(dir="/tmp") as directory:
                run(args, Path(directory), mode == "http")
