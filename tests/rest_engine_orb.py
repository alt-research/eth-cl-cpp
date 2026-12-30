#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check Orb snapshot retention, event publication and optional V6 validation over real loopback sockets."""
from argparse import ArgumentParser
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from threading import Event, Thread

from column_prefetch_bench import fixture
from orbit import require
from orbit_availability import BLOCKS, COLUMNS, FINALIZED, INDICES
from orbit_engine import GENESIS_SHA, server
from range_column_capture import ANCHOR, FIRST, HEAD, POST, POST_SHA, RANGE, SLOTS, FixtureServer, payloads
from range_column_engine import trace
from rest_block_rewards import serve
from rest_events import HEAD as HEAD_QUERY, events, expect, quiet
from rest_follow import ROOT, STATE, get


@contextmanager
def source(bodies):
    # Hold each finalized header at the server so checks can inspect the
    # previous local checkpoint without racing another attempt.
    ready = [Event() for _ in range(3)]
    resume = [Event() for _ in ready]
    terminal = COLUMNS + HEAD + INDICES
    require(terminal in bodies, "missing terminal fixture")
    withheld = Event()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 120

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == FINALIZED:
                self.server.stage += 1
                i = self.server.stage
                if i >= len(ready):
                    return self.send_error(503)
                ready[i].set()
                if not resume[i].wait(120):
                    return self.send_error(504)
            if self.path == terminal and self.server.stage == 0:
                withheld.set()
                return self.send_error(404)
            if self.path not in bodies:
                return self.send_error(404)
            raw = bodies[self.path]
            self.send_response(200)
            media = "json" if self.path == FINALIZED else "octet-stream"
            self.send_header("Content-Type", "application/" + media)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            try:
                self.wfile.write(raw)
            except (ConnectionResetError, BrokenPipeError):
                self.close_connection = True

    with FixtureServer(("127.0.0.1", 0), Handler) as http:
        http.stage = -1
        thread = Thread(target=http.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{http.server_port}", ready, resume, withheld
        finally:
            for gate in resume:
                gate.set()
            http.shutdown()
            thread.join()


def exercise(args, rpc, check):
    bodies, _ = fixture(args)
    # The previous and current dependent roots lie in the SHA-pinned
    # anchor state's historical block ring. Both tips are in epoch 262.
    anchor = args.state.read_bytes()

    def historical(slot):
        start = 176 + (slot % 8192) * 32
        return "0x" + anchor[start:start + 32].hex()

    with source(bodies) as (url, ready, resume, withheld):
        cmd = [args.client, "--config", args.config, "--port", "0", "--state-root", ANCHOR,
               "--follow-source", url, "--poll-seconds", "1", "--require-columns", args.setup,
               "--prefetch-envelopes", "4", "--prefetch-columns", "4", *rpc, args.state]
        with serve(cmd) as port, events(port, HEAD_QUERY) as stream:
            require(ready[0].wait(60), "first header timeout")
            for i in range(2):
                require(get(port, ROOT)["root"] == ANCHOR and get(port, STATE, True) == anchor,
                        "published an unverified view")
                require(get(port, "/eth/v1/node/syncing")["is_optimistic"] is True,
                        "trusted anchor was marked execution-validated")
                quiet(stream)
                resume[i].set()
                require(ready[i + 1].wait(240), f"no poll after attempt {i + 1}")
                require(withheld.is_set(), "did not request withheld columns")
                check(i)
            require(get(port, ROOT)["root"] == POST and sha256(get(port, STATE, True)).hexdigest() == POST_SHA,
                    "wrong post-state after retry")
            require(get(port, BLOCKS + "head", True) == bodies[BLOCKS + HEAD], "wrong signed tip")
            status = get(port, "/eth/v1/node/syncing")
            optimistic = not rpc
            require(status["head_slot"] == "8415" and status["is_optimistic"] is optimistic,
                    f"wrong execution status {status}")
            expect(stream, "head", dict(slot="8415", block=HEAD, state=POST, epoch_transition=False,
                                        previous_duty_dependent_root=historical(8351),
                                        current_duty_dependent_root=historical(8383),
                                        execution_optimistic=optimistic))
            quiet(stream)
            print("Withheld terminal columns retained 8384. Retry published 8415 and one matching head event.")


def with_engine(args, tmp):
    require(sha256(args.genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb genesis")
    wal = Path(str(args.seed) + "-wal")
    require(args.seed.is_file() and not args.seed.is_symlink() and
            (not wal.exists() or wal.stat().st_size == 0), "expected closed seed database")
    shutil.copyfile(args.seed, tmp / "chain.sqlite")
    hashes, _ = payloads(args.fixture / RANGE)
    with server(args, tmp, args.genesis) as (engine, read), trace(engine) as (rpc, probe):
        require(read("latest")["hash"] == FIRST, "wrong seed at 7946")

        def check(attempt):
            slots = SLOTS[:-1] + (SLOTS if attempt else [])
            expected = hashes[1:-1] + (hashes[1:] if attempt else [])
            methods = [m for m in probe.methods if m != "engine_exchangeCapabilities"]
            require(probe.submitted == slots and probe.payload_hashes == expected and
                    methods == ["engine_newPayloadV6"] * len(slots) and not probe.updates,
                    f"unexpected Engine requests {probe.methods} {probe.submitted}")
            require(read("latest")["hash"] == FIRST, "read-only validation moved canonical head")

        exercise(args, [*rpc, "--bogota-time", "0"], check)
    with server(args, tmp, args.genesis) as (_, read):
        require(read("latest")["hash"] == FIRST, "canonical head changed after restarting eth-cpp")
    print("Checked 29 then 30 V6 submissions. No fork-choice update. Execution head remained at 7946.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, default=Path("build/beacon-rest"))
    for name in ("config", "state", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("execution", "genesis", "seed"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--jobs", type=int, choices=range(1, 33), default=4)
    args = parser.parse_args()
    if all((args.execution, args.genesis, args.seed)):
        with TemporaryDirectory() as directory:
            with_engine(args, Path(directory))
    elif any((args.execution, args.genesis, args.seed)):
        parser.error("provide --execution, --genesis and --seed together")
    else:
        exercise(args, [], lambda i: None)
