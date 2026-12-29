#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Measure serial and four-way column reads on one signed Orb 8384–8415 replay."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from time import perf_counter, sleep

from orbit import CONFIG_SHA, require
from orbit_availability import COLUMNS, ENVELOPES, FINALIZED, INDICES
from range_column_capture import ANCHOR, HEAD, POST, POST_SHA, RANGE, SLOTS, START_SHA, FixtureServer, inputs


def fixture(args):
    for path, digest in ((args.config, CONFIG_SHA), (args.state, START_SHA)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"unexpected {path}")
    files, blobs = inputs(args.fixture / RANGE, args.fixture / "columns", download=False)
    # inputs walks backwards from HEAD. Match verification in forward replay
    # order even when the server receives the column GETs out of order.
    roots = {int(path.stem): route[len(ENVELOPES):] for route, path in files.items()
             if route.startswith(ENVELOPES)}
    trace = []
    for slot in SLOTS:
        if slot in blobs:
            root = roots[slot]
            require(COLUMNS + root + INDICES in files, f"missing columns at {slot}")
            trace.append(f"verified_columns {slot} {root} count 64 blobs {blobs[slot]}")
        trace.append(f"payload {slot}")
    bodies = {route: path.read_bytes() for route, path in files.items()}
    message = dict(slot=str(SLOTS[-1]), state_root=POST)
    data = dict(root=HEAD, header=dict(message=message), canonical=True)
    bodies[FINALIZED] = json.dumps(dict(finalized=True, execution_optimistic=False, data=data)).encode()
    require(len(bodies) == 1 + 29 + 30 + 28, "unexpected Orb fixture size")
    return bodies, trace


def sample(args, bodies, trace, window, output):
    requests = Counter()
    lock = Lock()
    active = peak = 0

    class Source(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True  # StreamRequestHandler sets TCP_NODELAY
        timeout = 60

        def log_message(self, *_):
            pass

        def do_GET(self):
            nonlocal active, peak
            with lock:
                requests[self.path] += 1
            if self.path not in bodies:
                return self.send_error(404)
            if self.path.startswith(COLUMNS):
                # Count simultaneous reads only, excluding socket flushing
                # and idle HTTP/1.1 keep-alive connections.
                with lock:
                    active += 1
                    peak = max(peak, active)
                try:
                    if args.delay_ms:
                        sleep(args.delay_ms / 1000)
                    body = bodies[self.path]
                finally:
                    with lock:
                        active -= 1
            else:
                body = bodies[self.path]
            kind = "application/json" if self.path == FINALIZED else "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with FixtureServer(("127.0.0.1", 0), Source) as server:
        cmd = [args.beacon, "follow", "--by-root", "--prefetch-envelopes", "4",
               "--threads", "4", "--quiet", "--trace-payloads", "--config", args.config,
               "--state-root", ANCHOR, "--out", output, "--require-columns", args.setup,
               "--source", f"http://127.0.0.1:{server.server_port}"]
        if window > 1:
            cmd.extend(["--prefetch-columns", str(window)])
        worker = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            env = dict(os.environ, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
            start = perf_counter()
            result = subprocess.run([*cmd, args.state], env=env, capture_output=True,
                                    text=True, timeout=240)
            seconds = perf_counter() - start
        finally:
            server.shutdown()
            worker.join()
    require(result.returncode == 0, f"window {window} replay failed: {result.stderr}")
    require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
    expected = Counter(bodies.keys())
    require(requests == expected, f"missing {expected - requests}, extra {requests - expected}")
    require(active == 0 and 1 <= peak <= window, f"window {window} saw {peak} concurrent reads")
    lines = result.stdout.splitlines()
    actual = [line if line.startswith("verified_columns ") else " ".join(line.split()[:2])
              for line in lines if line.startswith(("verified_columns ", "payload "))]
    require(actual == trace, f"unexpected column or payload trace {actual}")
    digest = sha256(output.read_bytes()).hexdigest()
    require(f"source_finalized {SLOTS[-1]} {HEAD}" in lines and f"block_root {HEAD}" in lines
            and f"state_root {POST}" in lines and "blocks 29 envelopes 30 engine unchecked" in lines
            and digest == POST_SHA, f"window {window} produced a different checkpoint")
    output.unlink()
    return dict(window=window, seconds=seconds, peak_column_reads=peak,
                column_requests=sum(n for path, n in requests.items() if path.startswith(COLUMNS)),
                state_sha256=digest)


def run(args):
    bodies, trace = fixture(args)
    print(json.dumps(dict(type="config", binary_sha256=sha256(args.beacon.read_bytes()).hexdigest(),
                          setup_sha256=sha256(args.setup.read_bytes()).hexdigest(),
                          system=platform.system(), machine=platform.machine(), threads=4,
                          start_root=ANCHOR, end_root=POST, head=HEAD,
                          envelope_window=4, column_delay_ms=args.delay_ms, runs=args.runs,
                          warmup_pairs=1, signed_blocks=29, signed_envelopes=30,
                          column_roots=28, verified_columns=28 * 64, blobs=217,
                          engine="unchecked")), flush=True)
    samples = {1: [], 4: []}
    with TemporaryDirectory() as folder:
        for pair in range(args.runs + 1):
            for window in ((1, 4) if pair % 2 else (4, 1)):
                result = sample(args, bodies, trace, window, Path(folder) / "state.ssz")
                if pair:
                    samples[window].append(result)
                print(json.dumps(dict(type="sample" if pair else "warmup", pair=pair, **result)),
                      flush=True)
    serial, prefetched = (median(row["seconds"] for row in samples[w]) for w in (1, 4))
    peaks = [max(row["peak_column_reads"] for row in samples[w]) for w in (1, 4)]
    require(args.delay_ms == 0 or peaks[1] > 1, "no overlap observed with delayed column prefetch")
    print(json.dumps(dict(type="median", runs=args.runs, serial_seconds=serial,
                          prefetched_seconds=prefetched, speedup=serial / prefetched,
                          serial_peak=peaks[0], prefetched_peak=peaks[1])))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--beacon", type=Path, default=Path("build/beacon"))
    parser.add_argument("--fixture", type=Path, default=Path("build/overnight/capture15"))
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--runs", type=int, default=5, choices=range(1, 51), metavar="N")
    parser.add_argument("--delay-ms", type=int, default=40, choices=range(0, 1001), metavar="MS")
    run(parser.parse_args())
