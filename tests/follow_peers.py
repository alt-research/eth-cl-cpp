#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise authenticated by-root HTTP fallback with signed Orb and Fulu fixtures."""
import argparse
from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
from queue import Queue
import socket
import subprocess
import tempfile
from threading import Event, Thread

from follow_fulu_columns import ROOTS as FULU, fixture, reply
from orb_missed_anchor import HEAD, HEAD_130, ROOTS, STATE, STATE_130, STATE_SHA, check_archive
from orbit import GENESIS, capture, require
from orbit_availability import BLOCKS, COLUMNS, ENVELOPES, FINALIZED
from range_column_capture import FixtureServer
from rest_blobs import reject
from rest_block_rewards import serve
from rest_follow import ROOT, STATE as STATE_ROUTE, get
from rest_fulu_columns import ANCHOR, POST

PARTIAL = object()


def header(slot, head, state):
    message = dict(slot=str(slot), state_root=state)
    data = dict(root=head, canonical=True, header=dict(message=message))
    return json.dumps(dict(data=data, finalized=True, execution_optimistic=False)).encode()


def changed(raw, index):
    return raw[:index] + bytes([raw[index] ^ 1]) + raw[index+1:]


@contextmanager
def sources(files):
    # Distinct loopback ports, including a source behind a path prefix.
    seen, faults = [], {}

    class Server(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 45

        def log_message(self, *_):
            pass

        def do_GET(self):
            index, prefix = self.server.peer
            path = self.path.removeprefix(prefix)
            seen.append((index, path))
            media = "application/json" if path == FINALIZED else "application/octet-stream"
            if (not self.path.startswith(prefix + "/") or self.headers.get("Accept") != media or
                    "Authorization" in self.headers or (index and path == FINALIZED)):
                return self.send_error(400)
            body = faults.get((index, path), files.get(path, 400))
            if callable(body):
                body = body()
            if body is None:  # release the last REST poll during shutdown
                self.close_connection = True
                return
            code, raw = (body, b"") if isinstance(body, int) else (200, body)
            self.send_response(code)
            if body is PARTIAL:
                self.close_connection = True
                self.send_header("Connection", "close")
                raw = b"\x04"
            self.send_header("Content-Length", str(len(raw) + int(body is PARTIAL)))
            self.send_header("Content-Type", media)
            self.end_headers()
            self.wfile.write(raw)

    servers, urls = [], []
    try:
        for i, prefix in enumerate(("", "/backup", "")):
            http = FixtureServer(("127.0.0.1", 0), Server)
            http.peer = i, prefix
            worker = Thread(target=http.serve_forever, args=(0.01,), daemon=True)
            worker.start()
            servers.append((http, worker))
            urls.append(f"http://127.0.0.1:{http.server_port}{prefix}/")
        yield urls, seen, faults
    finally:
        for http, worker in servers:
            http.shutdown()
            worker.join()
            http.server_close()


def flags(peers):
    return [item for url in peers for item in ("--fallback-source", url)]


def run(cmd, seen, faults, overrides, tmp, *, failure=None, archive_cache=None, refused=0):
    seen.clear()
    faults.clear()
    faults.update(overrides)
    with tempfile.TemporaryDirectory(dir=tmp) as trial:
        out, archive = Path(trial) / "state.ssz", Path(trial) / "archive"
        out.write_bytes(b"previous")
        result = subprocess.run([*cmd, "--archive-dir", archive, "--out", out],
                                capture_output=True, text=True, timeout=90)
        attempts = [(n, path) for n, path in seen if n]
        downloads = sum(not isinstance(overrides.get(key), int) and overrides.get(key) is not PARTIAL
                        for key in attempts)
        count = len(attempts) + refused
        stats = [s for s in result.stderr.splitlines() if s.startswith("fallback_")]
        require(stats == ([f"fallback_attempts {count} fallback_downloads {downloads}"] if count else []) and
                "http://" not in result.stderr and "Sanitizer" not in result.stderr and
                "runtime error:" not in result.stderr, f"unexpected diagnostics: {result.stderr}")
        if failure:
            require(result.returncode == 1 and failure in result.stderr and
                    "source_finalized " not in result.stdout and out.read_bytes() == b"previous" and
                    not list((archive / "ranges").glob("*")), f"{failure}: {result} {seen}")
            return
        require(result.returncode == 0, f"failed follow: {result.stderr} {seen}")
        if archive_cache:
            check_archive(archive, archive_cache)
        return result.stdout.splitlines(), out.read_bytes()


def watch(cmd, urls, files, seen, faults, required, terminal):
    # The first poll sees corrupt backup bytes. The next sees a unanimous
    # required 404, then a successful primary watch retry and a backup tip.
    waiting = Queue()
    gates = [Event() for _ in range(3)]
    seen.clear()
    faults.clear()

    def poll():
        i = seen.count((0, FINALIZED)) - 1
        waiting.put(i)
        if i >= len(gates) or not gates[i].wait(30):
            return 504
        return files[FINALIZED] if i < len(gates) - 1 else None

    faults[0, FINALIZED] = poll
    faults[0, required] = 404
    faults[1, required] = changed(files[required], 4)
    try:
        with serve([*cmd, "--follow-source", urls[0], *flags(urls[1:]), "--poll-seconds", "1",
                    "--prefetch-envelopes", "2"]) as port:
            for i, expected in enumerate((STATE_130, STATE_130, STATE)):
                require(waiting.get(timeout=50) == i and get(port, ROOT)["root"] == expected,
                        f"wrong REST checkpoint at poll {i}")
                if i == 1:
                    require([n for n, path in seen if path == required] == [0, 1],
                            "invalid alternate was bypassed")
                    faults[0, required] = lambda: (404 if seen.count((0, required)) == 2 else files[required])
                    faults[1, required] = faults[2, required] = 404
                    faults[0, terminal] = 503
                if i == 2:
                    require(sha256(get(port, STATE_ROUTE, True)).hexdigest() == STATE_SHA and
                            [n for n, path in seen if path == required] == [0, 1, 0, 1, 2, 0] and
                            [n for n, path in seen if path == terminal][-2:] == [0, 1] and
                            all(path in files and (not n or path != FINALIZED) for n, path in seen),
                            f"wrong watch retry or checkpoint: {seen}")
                else:
                    gates[i].set()
    finally:
        for gate in gates:
            gate.set()


def orb(args, tmp):
    config, initial, blocks = capture(args.cache, True)
    beacon = args.build / "beacon"
    anchor = tmp / "130.ssz"
    report = subprocess.check_output(
        [beacon, "blocks", "--config", config, "--threads", "2", "--quiet", "--state-root", GENESIS,
         "--target-root", HEAD_130, "--payload-dir", args.cache / "envelopes", "--out", anchor,
         initial, *(p for p in blocks if int(p.stem) <= 130)], text=True, timeout=180)
    require("state_root " + STATE_130 in report.splitlines(), "wrong Orb anchor")
    files = {FINALIZED: header(135, HEAD, STATE)}
    for route, directory, slots in ((BLOCKS, "blocks", (133, 134, 135)),
                                    (ENVELOPES, "envelopes", (130, 134, 135))):
        for slot in slots:
            files[route + ROOTS[slot]] = (args.cache / directory / f"{slot}.ssz").read_bytes()
    tip, mid = BLOCKS + HEAD, BLOCKS + ROOTS[134]
    parent, terminal = ENVELOPES + HEAD_130, ENVELOPES + HEAD
    base = ["--config", config, "--state-root", STATE_130, anchor]
    rest = [args.build / "beacon-rest", "--port", "0", *base]
    with sources(files) as (urls, seen, faults):
        main, backup, last = urls
        follow = [beacon, "follow", "--threads", "2", "--quiet", "--trace-payloads", *base]
        cmd = [*follow, "--source", main, "--by-root", *flags(urls[1:])]
        # Reject bad combinations before consulting any source.
        for extra in (["--source", main, *flags([backup])],
                      ["--source", main, "--source", last, "--by-root", *flags([backup])],
                      ["--source", main, "--by-root", *flags([main.rstrip("/")])],
                      ["--source", main, "--by-root", *flags([backup, backup])],
                      ["--source", main, "--by-root", *flags([backup + "?extra"])],
                      ["--source", main, "--by-root", *flags([backup + "../alt"])],
                      ["--source", main, "--by-root", *flags(["http://127.0.0.1:99999"])],
                      ["--source", main, "--by-root", *flags([last + str(i) for i in range(4)])],
                      ["--source", main.replace("http:", "https:"), "--by-root", *flags([backup])]):
            run([*follow, *extra], seen, faults, {}, tmp, failure="--fallback-source")
            require(not seen, "contacted a peer with invalid options")
        reject([*rest, *flags([backup])], "--fallback-source")
        reject([*rest, "--follow-source", main, *flags([main])], "duplicate --fallback-source")
        run([*follow, "--source", main, "--by-root"], seen, faults, {(0, parent): 404}, tmp,
            failure="required payload envelope unavailable")
        retry = ["--retry-root-reads"]
        for extra in (retry, ["--by-root", *retry, *retry]):
            run([*follow, "--source", main, *extra], seen, faults, {}, tmp, failure=retry[0])
            require(not seen, "invalid retry options contacted a peer")

        # These primary-only reads repeat just the failed object. The second
        # envelope arrives from a prefetch worker after the first 500.
        single = [*follow, "--source", main, "--by-root", *retry, "--prefetch-envelopes", "2"]
        responses = {tip: [502, 504, files[tip]], parent: [500, files[parent]]}
        _, data = run(single, seen, faults,
                      {(0, p): lambda p=p: responses[p].pop(0) for p in responses},
                      tmp, archive_cache=args.cache)
        require(sha256(data).hexdigest() == STATE_SHA and
                Counter(p for _, p in seen) == Counter(files.keys()) + Counter([tip, tip, parent]),
                f"wrong retry trace {seen}")
        for body, failure, count in ((500, "HTTP 500", 3), (429, "HTTP 429", 1),
                                     (403, "HTTP 403", 1), (b"", "empty response", 1),
                                     (PARTIAL, "beacon ", 1), (b"\x04", "truncated SSZ offset", 1)):
            run(single, seen, faults, {(0, tip): body}, tmp, failure=failure)
            require(seen == [(0, FINALIZED)] + [(0, tip)] * count, f"unbounded root retry {seen}")
        run(single, seen, faults, {(0, FINALIZED): 500}, tmp, failure="HTTP 500")
        require(seen == [(0, FINALIZED)], "retried finalized header")
        # An outage followed by a 404 cannot establish a pending terminal bid.
        run(single, seen, faults, {(0, terminal): lambda: 503 if seen.count((0, terminal)) == 1 else 404},
            tmp, failure="HTTP 503")
        require(seen.count((0, terminal)) == 2, "retried a terminal 404")

        def trial(overrides, extra=(), failure=None, expected=None, pending=False):
            result = run([*cmd, *extra], seen, faults, overrides, tmp, failure=failure,
                         archive_cache=None if pending else args.cache)
            alternates = {path: [n for n, p in seen if p == path] for n, path in seen if n}
            require(alternates == (expected or {}), f"wrong fallback order: {seen}")
            require(all(path in files for _, path in seen), f"read a skipped bid or slot: {seen}")
            if failure:
                return
            lines, raw = result
            trace = [int(row.split()[1]) for row in lines if row.startswith("payload ")]
            require(Counter(p for n, p in seen if not n) == Counter(files.keys()) and
                    sha256(raw).hexdigest() == STATE_SHA and "state_root " + STATE in lines and
                    f"source_finalized 135 {HEAD}" in lines and
                    (f"pending_envelope 135 {HEAD}" in lines) == pending and
                    trace == ([130, 134] if pending else [130, 134, 135]), f"wrong branch {lines}")

        trial({})
        trial({(0, tip): 500}, retry, expected={tip: [0, 1]})
        trial({(0, mid): 503, (1, mid): 500, (2, mid): 404}, retry, failure="HTTP 503",
              expected={mid: [0, 1, 2, 0, 0]})
        trial({(0, tip): 404, (0, mid): 502, (1, mid): 408, (0, parent): 404, (1, parent): 503,
               (0, terminal): 429, (1, terminal): 504}, ["--prefetch-envelopes", "3"],
              expected={tip: [0, 1], mid: [0, 1, 2], parent: [0, 1, 2], terminal: [0, 1, 2]})
        trial({(0, parent): 404}, expected={parent: [0, 1]})
        trial({(i, terminal): 404 for i in range(3)}, pending=True, expected={terminal: [0, 1, 2]})
        trial({(0, terminal): 503, (1, terminal): 404, (2, terminal): 404}, failure="HTTP 503",
              expected={terminal: [0, 1, 2]})
        trial({(i, parent): 404 for i in range(3)}, failure="required payload envelope unavailable",
              expected={parent: [0, 1, 2]})
        trial({(i, mid): 404 for i in range(3)}, failure="missing block by root", expected={mid: [0, 1, 2]})
        trial({(0, FINALIZED): 503}, failure="HTTP 503")
        optimistic = json.loads(files[FINALIZED])
        optimistic["execution_optimistic"] = True
        trial({(0, FINALIZED): json.dumps(optimistic).encode()}, failure="source target is optimistic")
        trial({(0, FINALIZED): header(135, HEAD, STATE_130)}, failure="finalized state root mismatch")
        for status in (307, 400, 403, 500):
            trial({(0, tip): status}, failure=f"HTTP {status}")
        trial({(0, tip): b""}, failure="empty response")
        trial({(0, tip): b"\x04"}, failure="truncated SSZ offset")
        trial({(0, tip): PARTIAL}, failure="beacon ")
        trial({(0, tip): 404, (1, tip): 400}, failure="HTTP 400", expected={tip: [0, 1]})
        trial({(0, tip): 404, (1, tip): files[mid]}, failure="invalid finalized ancestry",
              expected={tip: [0, 1]})
        trial({(0, parent): changed(files[parent], 4)}, failure="invalid XMSS signature")
        trial({(0, parent): 404, (1, parent): files[terminal]}, failure="envelope block root mismatch",
              expected={parent: [0, 1]})
        trial({(0, tip): 404, (1, tip): changed(files[tip], 4)}, failure="invalid XMSS signature",
              expected={tip: [0, 1]})
        offset = int.from_bytes(files[tip][:4], "little") + 16
        trial({(0, tip): 404, (1, tip): changed(files[tip], offset)}, failure="fetched block root mismatch",
              expected={tip: [0, 1]})
        require(seen == [(0, FINALIZED), (0, tip), (1, tip)], "walked an unauthenticated parent link")
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))  # bound but never listening
            unavailable = f"http://127.0.0.1:{closed.getsockname()[1]}"
            transport = [*follow, "--source", main, "--by-root", *flags([unavailable, backup, last])]
            _, data = run(transport, seen, faults, {(0, parent): 404, (1, parent): 404}, tmp, refused=1)
            require(sha256(data).hexdigest() == STATE_SHA and (2, parent) in seen,
                    "connection failure did not recover")
        watch(rest, urls, files, seen, faults, parent, terminal)


def fulu(args, tmp):
    data = fixture(args)
    parity = {s: rows[64:] for s, rows in data.columns.items()}
    indices = ",".join(map(str, range(64, 128)))
    columns = {s: COLUMNS + key + "?indices=" + indices for s, key in FULU.items()}
    files = {FINALIZED: header(2, FULU[2], POST), BLOCKS + "1": 404}
    for s, key in FULU.items():
        files[BLOCKS + key] = data.blocks[s]
        files[columns[s]] = reply(parity, s, None)
    with sources(files) as (urls, seen, faults):
        cmd = [args.build / "beacon", "follow", "--config", data.config, "--state-root", ANCHOR,
               "--source", urls[0], *flags(urls[1:]), "--by-root", "--threads", "2", "--quiet",
               "--require-columns", args.setup, "--column-indices", indices, data.state]
        missing = {(0, columns[1]): 404, (0, columns[2]): 503, (1, columns[2]): 404}
        for extra in ([], ["--prefetch-columns", "2", "--prefetch-ancestry", "2"]):
            lines, raw = run([*cmd, *extra], seen, faults, missing, tmp)
            require(raw == data.reference and [s for s in lines if s.startswith("verified_columns ")] ==
                    [f"verified_columns {s} {key} count 64 blobs 2" for s, key in FULU.items()],
                    "wrong verified columns or checkpoint")
            require([n for n, p in seen if p == columns[1]] == [0, 1] and
                    [n for n, p in seen if p == columns[2]] == [0, 1, 2] and
                    all(not n or p in columns.values() for n, p in seen),
                    f"wrong column query or slot hint leaked to backup: {seen}")
        retry = [*cmd, "--prefetch-columns", "2", "--retry-root-reads"]
        query = columns[2]
        _, raw = run(retry, seen, faults, {
            (0, query): lambda: 500 if seen.count((0, query)) == 1 else files[query],
            (1, query): 404, (2, query): 503}, tmp)
        require(raw == data.reference and [n for n, p in seen if p == query] == [0, 1, 2, 0],
                f"wrong column recovery order {seen}")
        for bad in (0, 1):
            overrides = {(0, columns[2]): 404, (bad, columns[2]): reply(parity, 2, "proof")}
            run(retry, seen, faults, overrides, tmp,
                failure="invalid column subset KZG proof")
            require([n for n, p in seen if p == columns[2]] == list(range(bad + 1)),
                    "bad proof triggered another request")
        run(cmd, seen, faults, {(n, columns[2]): 404 for n in range(3)}, tmp,
            failure="required data columns unavailable")
        require([n for n, p in seen if p == columns[2]] == [0, 1, 2], "wrong column retry bound")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        orb(args, Path(tmp))
        fulu(args, Path(tmp))
    print("Verified Orb and Fulu root-only fallback, watch recovery, 128 selected sidecars and failure isolation.")
