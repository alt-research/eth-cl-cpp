#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay Orb from a loopback Beacon API, restart both clients at 96 and 135."""
import argparse
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Barrier, BrokenBarrierError, Event, Lock, Thread

from orbit import GENESIS, HEAD, PAYLOADS, STATE, STATE_SHA, capture, require
from orbit_engine import GENESIS_SHA, server
from orbit_pending import TARGETS

MID = "0x359ce1212bec3447212267852e22b5122b07c19f44c8b7eb5caf09e11c84776a"
MID_HEAD = "0x60e227401d7088c69e427ce4b6d7dd7637b61e0450325edee15032e8758347e2"
ENVELOPE = "/eth/v1/beacon/execution_payload_envelopes/"
RESUMED = [slot for slot in PAYLOADS if 96 <= slot <= 135]


class EnvelopeProbe:
    def __init__(self, width, port, fault):
        self.port, self.fault = port, fault
        self.wave = RESUMED[:width]
        self.arrived = Barrier(width, timeout=10)
        self.sent = Event()
        self.lock = Lock()
        self.active = self.peak = 0
        self.requested, self.submitted, self.updates = [], [], []
        self.methods, self.payload_hashes = [], []

    def get(self, handler, file):
        slot = int(file.stem) if file else -1
        with self.lock:
            self.requested.append(slot)
            self.active += 1
            self.peak = max(self.peak, self.active)
        # Require every member of the first window to be in flight before
        # replying. Complete the last one first, irrespective of arrival order.
        try:
            if slot in self.wave:
                self.arrived.wait()
                if slot != self.wave[-1] and not self.sent.wait(10):
                    raise BrokenBarrierError
            if not file or self.fault == (slot, 404):
                status = 404
            elif self.fault == (slot, 503):
                status = 503
            else:
                status = 200
                raw = file.read_bytes()
                if self.fault == (slot, "signature"):
                    raw = raw[:4] + bytes([raw[4] ^ 1]) + raw[5:]
        except BrokenBarrierError:
            status = 504
        finally:
            # Stop counting immediately before releasing the response. Once
            # curl receives the last byte it may issue the next GET at once.
            with self.lock:
                self.active -= 1
        if status == 200:
            handler.reply(raw)
        else:
            handler.send_error(status)
        if slot == self.wave[-1]:
            self.sent.set()

    def forward(self, handler, upstream=None):
        # Observe calls on the way to the same isolated eth-cpp. Do not
        # manufacture Engine results or depend on the CL trace alone.
        body = handler.rfile.read(int(handler.headers["Content-Length"]))
        call = json.loads(body)
        self.methods.append(call["method"])
        if call["method"].startswith("engine_newPayload"):
            self.submitted.append(int(call["params"][0]["slotNumber"], 16))
            self.payload_hashes.append(call["params"][0]["blockHash"])
        if call["method"].startswith("engine_forkchoiceUpdated"):
            self.updates.append(call["params"][0]["headBlockHash"])
        conn = upstream or HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            conn.request("POST", "/", body, {"Content-Type": "application/json",
                                             "Authorization": handler.headers["Authorization"]})
            response = conn.getresponse()
            handler.reply(response.read(), response.status)
        finally:
            if upstream is None:
                conn.close()


def check_prefetch(source, cmd, read, tmp):
    base = list(cmd)
    port_index = base.index("--execution-endpoint") + 1
    port = int(base[port_index].rsplit(":", 1)[1])
    base[port_index] = base[base.index("--source") + 1]
    out = tmp / "prefetched.ssz"
    original = base[-1].read_bytes()
    out.write_bytes(original)
    base[base.index("--out") + 1] = out
    archive = tmp / "prefetched"
    base[base.index("--archive-dir") + 1] = archive

    def labels():
        return [read(tag)["hash"] for tag in ("latest", "safe", "finalized")]

    before = labels()

    def replay(width, fault=None, error=None):
        probe = source.probe = EnvelopeProbe(width, port, fault)
        pending = fault == (135, 404)
        command = [*base, "--prefetch-envelopes", str(width)]
        if pending:
            command.remove("--update-forkchoice")
            command[command.index("--archive-dir") + 1] = tmp / "terminal-pending"
        try:
            result = subprocess.run(command, text=True, capture_output=True, timeout=480)
        finally:
            source.probe = None
        require(probe.peak == width and not probe.active, f"wrong concurrent GET count {probe.peak}")
        require(all(s in RESUMED for s in probe.requested), "requested a skipped or unknown bid")
        rows = [line.split() for line in result.stdout.splitlines() if line.startswith("payload ")]
        require([int(r[1]) for r in rows] == probe.submitted == RESUMED[:len(rows)],
                "Engine requests or validated payloads out of order")
        if error:
            require(result.returncode == 1 and error in result.stderr,
                    f"wrong failure for {fault} {result.stderr}")
            require(probe.submitted == RESUMED[:RESUMED.index(fault[0])],
                    f"failed out of order at {fault}")
            require(not probe.updates and labels() == before and out.read_bytes() == original
                    and not list((archive / "ranges").glob("*")), "published a failed envelope batch")
            return
        require(result.returncode == 0, result.stderr)
        expected = RESUMED[:-1] if pending else RESUMED
        require(sorted(probe.requested) == RESUMED and probe.submitted == expected,
                "incorrect envelope set including resumed and terminal bids")
        if pending:
            require(f"pending_envelope 135 {TARGETS[135][0]}" in result.stdout.splitlines()
                    and not probe.updates and labels() == before, "wrong pending terminal handling")
            return rows
        require(probe.updates == [rows[-2][3]] and read("latest")["hash"] == rows[-2][3],
                "wrong fork choice after prefetched replay")
        return rows

    replay(1, (97, 503), "HTTP 503")
    replay(2, (96, 404), "required payload envelope unavailable")
    replay(3, (99, "signature"), "invalid XMSS signature")
    replay(4, (135, 503), "HTTP 503")
    partial = replay(2, (135, 404))
    pending_state = out.read_bytes()
    rows = replay(4)
    checkpoint = out.read_bytes()
    require(partial == rows[:-1] and pending_state == checkpoint, "pending terminal changed replay")
    print(f"Envelope GET windows 2, 3 and 4 overlapped. All {len(rows)} payloads reached eth-cpp in order.",
          flush=True)
    return rows, checkpoint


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
        files[ENVELOPE + root] = path

    class Source(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 60
        upstream = None

        def log_message(self, *_):
            pass

        def do_GET(self):
            probe = self.server.probe
            if self.path.startswith(ENVELOPE) and probe:
                return probe.get(self, files.get(self.path))
            if self.path == "/eth/v1/beacon/headers/finalized":
                msg = dict(slot=str(end), state_root=expected)
                data = dict(canonical=True, root=head, header=dict(message=msg))
                raw = json.dumps(dict(finalized=True, execution_optimistic=False, data=data)).encode()
            elif self.path in files:
                raw = files[self.path].read_bytes()
            else:
                self.send_error(404)
                return
            self.reply(raw)

        def do_POST(self):
            probe = self.server.probe
            if not probe:
                return self.send_error(405)
            # One upstream connection per incoming HTTP connection, never
            # shared by worker threads or retained across Engine restarts.
            if self.upstream is None:
                self.upstream = HTTPConnection("127.0.0.1", probe.port, timeout=60)
            probe.forward(self, self.upstream)

        def finish(self):
            try:
                super().finish()
            finally:
                if self.upstream is not None:
                    self.upstream.close()

        def reply(self, raw, status=200):
            self.send_response(status)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    db = tmp / "execution"
    with ThreadingHTTPServer(("127.0.0.1", 0), Source) as source:
        source.probe = None
        worker = Thread(target=source.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        url = f"http://127.0.0.1:{source.server_port}"
        try:
            for start, end, anchor, expected, head in ((0, 96, GENESIS, MID, MID_HEAD),
                                                       (96, 135, MID, TARGETS[135][1], TARGETS[135][0]),
                                                       (135, 192, TARGETS[135][1], STATE, HEAD)):
                out = tmp / f"{end}.ssz"
                with server(args, db, genesis) as (engine, read):
                    cmd = [args.beacon, "follow", "--state-root", anchor, "--config", config,
                           "--threads", str(args.jobs), "--source", url, "--out", out,
                           "--archive-dir", tmp / "archive", "--trace-payloads",
                           "--update-forkchoice", "--quiet", *engine, state]
                    if end == 135:
                        cmd.insert(2, "--by-root")
                        guarded = out.with_name("guarded.ssz")
                        guarded.write_bytes(b"untouched")
                        bad = [*cmd]
                        bad[bad.index(out)] = guarded
                        flag = "--prefetch-envelopes"
                        numeric = [item for item in bad if item != "--by-root"]
                        for invocation in ([*bad, "--prefetch", "2"], [*bad, "--by-root"],
                                           [*numeric, flag, "2"], [*bad, flag, "0"], [*bad, flag, "5"],
                                           [*bad, flag, "2", flag, "2"]):
                            invalid = subprocess.run(invocation, capture_output=True, timeout=15)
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
                        prefetched, checkpoint = check_prefetch(source, cmd, read, tmp)
                    result = subprocess.check_output(cmd, text=True, timeout=480)
                    rows = [line.split() for line in result.splitlines() if line.startswith("payload ")]
                    if end == 135:
                        require(rows == prefetched and out.read_bytes() == checkpoint,
                                "prefetch changed the serial execution trace or checkpoint")
                    require([int(r[1]) for r in rows] == [i for i in PAYLOADS if start <= i <= end],
                            "missing payload or missing anchor revalidation")
                    # A terminal bid lacks a canonical child. Its verified
                    # envelope may be imported, but it must not become head.
                    latest = read("latest")
                    require(f"execution_head {latest['hash']} " in result and
                            latest["hash"] == rows[-1][4] == rows[-2][3] and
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
            worker.join()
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
