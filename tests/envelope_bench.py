#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare serial and pipelined HTTP envelopes using the same signed Orb branch."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from time import perf_counter, sleep
from orbit import require
from orbit_siblings import ANCHOR, BLOCKS, BRANCH, ENVELOPES, FINALIZED, PAYLOADS, STATE_SHA, capture


def run(args):
    files, roots, _ = capture(args.cache, False)
    bodies = {name: path.read_bytes() for name, path in files.items()}
    expected = Counter([FINALIZED, *(BLOCKS + roots[k] for k in BRANCH),
                        *(ENVELOPES + roots[k] for k in PAYLOADS)])
    requests = []
    lock = Lock()
    active = peak = 0

    class Source(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            nonlocal active, peak
            with lock:
                requests.append(self.path)
                active += 1
                peak = max(active, peak)
            try:
                if self.path not in bodies:
                    self.send_error(404)
                    return
                body = bodies[self.path]
                if self.path.startswith(ENVELOPES):
                    sleep(args.delay_ms / 1000)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                with lock:
                    active -= 1

    times = {1: [], 4: []}
    print(json.dumps({"binary": sha256(args.binary.read_bytes()).hexdigest(),
                      "envelope_delay_ms": args.delay_ms, "threads": 3, "pairs": args.pairs,
                      "signed_blocks": len(BRANCH), "signed_envelopes": len(PAYLOADS)}))
    with TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Source) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for sample in range(args.pairs):
                for window in ((4, 1) if sample % 2 else (1, 4)):
                    with lock:
                        require(active == 0, "prior requests incomplete")
                        requests.clear()
                        peak = 0
                    out = Path(tmp) / "state.ssz"
                    cmd = [args.binary, "follow", "--source", f"http://127.0.0.1:{server.server_port}",
                           "--by-root", "--prefetch-envelopes", str(window), "--threads", "3",
                           "--config", args.cache / "config.yaml", "--state-root", ANCHOR,
                           "--out", out, "--quiet", args.cache / "check-8096.ssz"]
                    start = perf_counter()
                    subprocess.run(cmd, stdout=subprocess.DEVNULL, timeout=120, check=True)
                    elapsed = perf_counter() - start
                    digest = sha256(out.read_bytes()).hexdigest()
                    out.unlink()
                    with lock:
                        require(Counter(requests) == expected, "different request set")
                    require(digest == STATE_SHA, "wrong checkpoint")
                    times[window].append(elapsed)
                    print(json.dumps({"pair": sample + 1, "window": window, "seconds": elapsed,
                                      "peak_handlers": peak, "state_sha256": digest}), flush=True)
        finally:
            server.shutdown()
            thread.join()
    serial, prefetched = map(median, times.values())
    print(json.dumps({"serial_seconds": serial, "prefetched_seconds": prefetched,
                      "speedup": serial / prefetched}))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/peer-siblings"))
    parser.add_argument("--delay-ms", type=int, default=50, choices=range(0, 1001), metavar="MS")
    parser.add_argument("--pairs", type=int, default=5, choices=range(1, 51), metavar="N")
    run(parser.parse_args())
