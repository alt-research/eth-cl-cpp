#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay Orb from a loopback Beacon API, restart both clients at 96 and 135."""
import argparse
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import signal
import subprocess
import tempfile
from threading import Barrier, BrokenBarrierError, Event, Lock, Thread
from time import monotonic

from orbit import EL_GENESIS, GENESIS, HEAD, PAYLOADS, STATE, STATE_SHA, capture, require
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


class RetryProbe(EnvelopeProbe):
    def get(self, handler, file):
        slot = int(file.stem) if file else -1
        with self.lock:
            self.requested.append(slot)
            attempt = self.requested.count(slot)
        if not file or (slot == 3 and self.fault == "terminal"):
            return handler.reply(b"", 404)
        raw = file.read_bytes()
        if slot == 2:
            if self.fault == "missing" or (self.fault in ("once", "late-invalid") and attempt == 1):
                return handler.reply(b"", 404)
            if self.fault == "503":
                return handler.reply(b"", 503)
            if self.fault == "server-once" and attempt == 1:
                return handler.reply(b"", 500)
            if self.fault in ("invalid", "late-invalid"):
                raw = raw[:4] + bytes([raw[4] ^ 1]) + raw[5:]
        handler.reply(raw)


def watch_once(cmd, marker):
    # A watch continues polling after publishing a range. Stop it only once
    # its flushed source_finalized line confirms the checkpoint is durable.
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            deadline = monotonic() + 30
            while monotonic() < deadline:
                try:
                    stdout, stderr = proc.communicate(timeout=0.1)
                    raise ValueError(f"watch exited before next poll: {stdout!r} {stderr!r}")
                except subprocess.TimeoutExpired as partial:
                    if marker.encode() not in (partial.stdout or b"").splitlines():
                        continue
                    proc.terminate()
                    stdout, stderr = proc.communicate(timeout=5)
                    require(proc.returncode == -signal.SIGTERM, "watch exited unexpectedly")
                    return stdout.decode(), stderr.decode()
            raise ValueError("watch publication timed out")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()


def watch_retry(args, tmp, source, url, config, state, genesis, parent, head, post):
    marker = f"source_finalized 3 {head}"
    missing = "required payload envelope unavailable"
    prefetch = ["--by-root", "--prefetch-envelopes", "2"]
    checkpoints = set()
    with server(args, tmp / "watch-db", genesis) as (engine, read):
        require(read("latest")["hash"] == EL_GENESIS, "expected fresh execution genesis")
        port = int(engine[1].rsplit(":", 1)[1])
        engine[1] = url

        def trial(name, fault, flags, delays, error=None, watch=True, root_delays=()):
            out, archive = tmp / f"{name}.ssz", tmp / f"{name}-archive"
            out.write_bytes(b"prior checkpoint")
            cmd = [args.beacon, "follow", "--config", config, "--state-root", GENESIS,
                   "--source", url, "--out", out, "--archive-dir", archive, "--quiet",
                   "--threads", str(args.jobs), "--update-forkchoice", *engine, *flags,
                   *(["--watch"] if watch else []), state]
            probe = source.probe = RetryProbe(1, port, fault)
            try:
                if error:
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                    stdout, stderr = result.stdout, result.stderr
                    require(result.returncode == 1 and error in stderr, f"{name}: {stderr}")
                elif not watch:
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                    stdout, stderr = result.stdout, result.stderr
                    require(result.returncode == 0, f"{name}: {stderr}")
                else:
                    stdout, stderr = watch_once(cmd, marker)
            finally:
                source.probe = None
            require("Sanitizer" not in stderr and "runtime error:" not in stderr, stderr)
            retries = [line for line in stderr.splitlines() if line.startswith("retry_envelope ")]
            require(retries == [f"retry_envelope 2 {parent} after {ms}ms" for ms in delays],
                    f"{name}: unexpected retry log {stderr}")
            roots = [line for line in stderr.splitlines() if line.startswith("retry_root ")]
            require(roots == [f"retry_root {parent} source 0 after {ms}ms" for ms in root_delays],
                    f"{name}: unexpected root retry log {stderr}")
            expected = [1] + [2] * (1 + len(delays) + len(root_delays))
            if not error or "--prefetch-envelopes" in flags:
                expected.append(3)
            require(sorted(probe.requested) == expected, f"{name}: unexpected GETs {probe.requested}")
            if error:
                require(probe.submitted == [1] and not probe.updates and read("latest")["hash"] == EL_GENESIS
                        and "source_finalized " not in stdout and out.read_bytes() == b"prior checkpoint"
                        and not list(archive.glob("ranges/*")) and not list(archive.glob(".stage-*")),
                        f"{name}: failed retry published a range or advanced execution")
                return
            pending = fault == "terminal"
            require(stdout.splitlines().count(marker) == 1 and
                    (f"pending_envelope 3 {head}" in stdout.splitlines()) == pending and
                    probe.submitted == ([1, 2] if pending else [1, 2, 3]) and
                    probe.updates == [probe.payload_hashes[1]] and
                    read("latest")["hash"] == probe.payload_hashes[1], f"{name}: wrong Engine trace")
            branch, = (archive / "ranges").iterdir()
            row = (branch / "manifest.tsv").read_text().splitlines()[-1].split("\t")
            require(row == ["3", head, parent, post, "pending" if pending else "verified"] and
                    (branch / "envelopes/2.ssz").is_file() and
                    (branch / "envelopes/3.ssz").is_file() != pending, f"{name}: wrong archived bid")
            checkpoints.add(sha256(out.read_bytes()).digest())
            return out

        trial("single", "once", [], [], missing, watch=False)
        trial("exhausted", "missing", [], [250, 750, 2000], missing)
        trial("invalid", "invalid", [], [], "invalid XMSS signature")
        trial("http-error", "503", [], [], "HTTP 503")
        trial("late-invalid", "late-invalid", prefetch, [250], "invalid XMSS signature")
        retry = ["--retry-envelopes"]
        limited = [*prefetch, "--finalized-slot", "3", *retry]
        trial("once-exhausted", "missing", retry, [250, 750, 2000], missing, watch=False)
        trial("once-invalid", "late-invalid", limited, [250], "invalid XMSS signature", watch=False)
        trial("once-503", "503", retry, [], "HTTP 503", watch=False)
        trial("watch-503", "503", prefetch, [], "HTTP 503", root_delays=(250, 750))
        for name, flags, error in (
            ("wrong-slot", ["--by-root", "--finalized-slot", "4"], "wrong finalized header slot"),
            ("not-final", ["--by-root", "--finalized-slot", "5"], "not finalized"),
            ("optimistic", ["--by-root", "--finalized-slot", "6"], "optimistic"),
            ("sibling", ["--by-root", "--finalized-slot", "7"], "noncanonical"),
            ("watch", [*limited, "--watch"], "--finalized-slot"),
            ("proof", [*limited, "--verify-finality"], "--finalized-slot"),
            ("no-root", ["--finalized-slot", "3"], "--finalized-slot"),
            ("repeat", [*limited, "--finalized-slot", "3"], "--finalized-slot"),
            ("retry-twice", [*retry, *retry], "--retry-envelopes"),
        ):
            before = tmp / f"{name}.ssz"
            before.write_bytes(b"old")
            cmd = [args.beacon, "follow", "--config", config, "--state-root", GENESIS,
                   "--source", url, "--out", before, *flags, state]
            bad = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            require(bad.returncode == 1 and error in bad.stderr and not bad.stdout and
                    before.read_bytes() == b"old", f"{name} accepted bad target: {bad}")
        trial("once-numeric", "once", retry, [250], watch=False)
        trial("once-server", "server-once", [*limited, "--retry-root-reads"], [], watch=False,
              root_delays=(250,))
        trial("watch-server", "server-once", prefetch, [], root_delays=(250,))
        trial("once-target", "once", limited, [250], watch=False)
        trial("once-terminal", "terminal", limited, [], watch=False)
        trial("numeric", "once", [], [250])
        trial("prefetched", "once", prefetch, [250])
        out = trial("deferred", "terminal", prefetch, [])
        report = subprocess.check_output([args.beacon, "state", "--config", config, "--quiet", out],
                                         text=True, timeout=30).splitlines()
        require(len(checkpoints) == 1 and f"state_root {post}" in report and f"block_root {head}" in report,
                "watch retry changed the independently committed checkpoint")
    print("Watch and one-shot replays checked bounded 404 and 5xx recovery, historical targets and deferred tips")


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
        # No nonzero checkpoint has reached the EL by slot 96. Older
        # eth-cpp builds expose their startup anchor, newer builds return
        # null. Preserve the distinction across failed or pending requests.
        checkpoints = [read(tag, allow_unset=True) for tag in ("safe", "finalized")]
        return [read("latest")["hash"]] + [block["hash"] if block is not None else None
                                         for block in checkpoints]

    before = labels()
    require(before[1:] in ([None, None], [EL_GENESIS, EL_GENESIS]), "unexpected EL checkpoint at slot 96")
    print("EL checkpoint tags at slot 96", "unset" if before[1] is None else "genesis", flush=True)

    def replay(width, fault=None, error=None):
        probe = source.probe = EnvelopeProbe(width, port, fault)
        pending = fault == (135, 404)
        command = [*base, "--prefetch-envelopes", str(width)]
        if width == 4:
            command += ["--prefetch-ancestry", "4"]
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
        if width == 4:
            # Slot 135 is requested by root. Misses at 132, 126 and 98
            # resolve to parents 130, 125 and 97 across four missed slots.
            require("ancestry_hits 31 ancestry_fallbacks 3" in result.stdout.splitlines(),
                    "incorrect ancestry hints on the 96 to 135 restart")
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
            if self.path == "/eth/v1/beacon/headers/finalized" or (
                    args.watch_retry and self.path.startswith("/eth/v1/beacon/headers/")):
                requested = self.path.rsplit("/", 1)[1]
                if args.watch_retry:
                    require(requested in ("finalized", "3", "4", "5", "6", "7"), "wrong header path")
                msg = dict(slot=str(end), state_root=expected)
                data = dict(canonical=requested != "7", root=head, header=dict(message=msg))
                raw = json.dumps(dict(finalized=requested != "5", execution_optimistic=requested == "6",
                                      data=data)).encode()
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
            if args.watch_retry:
                # Signed block 3 commits to its parent and post-state. Its
                # own block root is independently named by signed child 4.
                end = 3
                raw = blocks[2].read_bytes()
                pos = int.from_bytes(raw[:4], "little")
                parent = "0x" + raw[pos + 16:pos + 48].hex()
                expected = "0x" + raw[pos + 48:pos + 80].hex()
                child = blocks[3].read_bytes()
                pos = int.from_bytes(child[:4], "little")
                head = "0x" + child[pos + 16:pos + 48].hex()
                return watch_retry(args, tmp, source, url, config, state, genesis, parent, head, expected)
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
                        ancestry = "--prefetch-ancestry"
                        numeric = [item for item in bad if item != "--by-root"]
                        for invocation in ([*bad, "--prefetch", "2"], [*bad, "--by-root"],
                                           [*numeric, ancestry, "2"], [*bad, ancestry, "0"],
                                           [*bad, ancestry, "9"], [*bad, ancestry, "3", ancestry, "3"],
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
                    if end == 96:
                        zero = "0x" + "00" * 32
                        require(f"execution_head {latest['hash']} safe {zero} finalized {zero}"
                                in result.splitlines(), "unexpected checkpoint mapping at slot 96")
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
    parser.add_argument("--watch-retry", action="store_true", help="run the focused envelope retry regression")
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
