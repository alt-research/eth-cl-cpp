#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise continuous checkpoint publication using signed Fulu PeerDAS data."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
import subprocess
import tempfile
from threading import Event, Thread

from branch_slashing_gossip import uncompressed
from follow_fulu_columns import ROOTS, fixture, reply
from orbit import require
from orbit_availability import BLOCKS, COLUMNS, FINALIZED
from rest_blobs import reject
from rest_block_rewards import serve
from rest_fulu_columns import ANCHOR, POST

STATE = "/eth/v2/debug/beacon/states/head"
ROOT = "/eth/v1/beacon/states/head/root"


def get(port, route, binary=False):
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    media = "application/octet-stream" if binary else "application/json"
    try:
        conn.request("GET", route, headers={"Accept": media})
        result = conn.getresponse()
        raw = result.read()
        require(result.status == 200 and result.headers.get_content_type() == media,
                f"unexpected local response {route} {result.status} {raw[:96]}")
        return raw if binary else json.loads(raw)["data"]
    finally:
        conn.close()


def run(args):
    data = fixture(args)
    indices = list(range(64, 128))
    query = "?indices=" + ",".join(map(str, indices))
    flag = ["--column-indices", ",".join(map(str, reversed(indices)))]
    parity = {s: rows[64:] for s, rows in data.columns.items()}
    first = "0x" + data.blocks[1][148:180].hex()
    roots = [ANCHOR, first, POST]
    with tempfile.TemporaryDirectory() as work:
        out = Path(work) / "one.ssz"
        block = Path(work) / "block.ssz"
        block.write_bytes(data.blocks[1])
        subprocess.run([args.build / "beacon", "blocks", "--quiet", "--threads", "2",
                        "--config", data.config, "--state-root", ANCHOR, "--target-root", ROOTS[1],
                        "--out", out, data.state, block], stdout=subprocess.PIPE, check=True, timeout=50)
        states = [uncompressed(data.state.read_bytes()), out.read_bytes(), data.reference]
    # Hold each finalized header until the test has read the entire previous
    # checkpoint. The third tuple member is the state which must still be live.
    stages = [(1, "signature", 0), (1, None, 0), (2, "proof", 1), (2, "state", 1),
              (2, "optimistic", 1), (2, None, 1), (1, "behind", 2), (2, None, 2), (2, None, 2)]
    waiting = Queue()
    fetched = []
    gates = [Event() for _ in stages]

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == FINALIZED:
                self.server.index += 1
                i = self.server.index
                if i >= len(stages):
                    return self.send_error(503)
                waiting.put(i)
                if not gates[i].wait(30):
                    return self.send_error(504)
            i = self.server.index
            slot, fault, _ = stages[i]
            fetched.append((i, self.path))
            if self.path == FINALIZED:
                header = dict(message=dict(slot=str(slot),
                                           state_root=ANCHOR if fault == "state" else roots[slot]))
                head = dict(canonical=True, root=ROOTS[slot], header=header)
                raw = json.dumps(dict(finalized=True, execution_optimistic=fault == "optimistic",
                                      data=head)).encode()
            elif self.path == BLOCKS + ROOTS[slot]:
                raw = data.blocks[slot]
                if fault == "signature":
                    raw = raw[:4] + bytes([raw[4] ^ 1]) + raw[5:]
            elif self.path == COLUMNS + ROOTS[slot] + query:
                raw = reply(parity, slot, fault)
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    cmd = [args.build / "beacon-rest", "--config", data.config, "--port", "0",
           "--state-root", ANCHOR, data.state]
    with ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream:
        upstream.index = -1
        source = ["--follow-source", f"http://127.0.0.1:{upstream.server_port}"]
        reject([*cmd, "--poll-seconds", "1"], "require --follow-source")
        reject([*cmd, *source, "--poll-seconds", "0"], "--poll-seconds")
        reject([*cmd, *source, "--prefetch-ancestry", "9"], "invalid follow prefetch")
        reject([*cmd, *source, "--prefetch-columns", "2"], "invalid follow prefetch")
        reject([*cmd, *source, *flag], "--column-indices requires")
        reject([*cmd, *source, *flag, *flag], "unknown argument")
        reject([*cmd, *source, "--archive-light"], "conflict with --follow-source")
        worker = Thread(target=upstream.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            with serve([*cmd, *source, "--poll-seconds", "1", "--require-columns", args.setup,
                        "--prefetch-columns", "2", "--prefetch-ancestry", "3", *flag]) as port:
                with ThreadPoolExecutor(4) as pool:
                    for i, (_, _, previous) in enumerate(stages):
                        require(waiting.get(timeout=50) == i, "missing or concurrent poll")
                        require(get(port, ROOT)["root"] == roots[previous], "wrong published root")
                        if previous:
                            require(get(port, BLOCKS + "head", True) == data.blocks[previous],
                                    "signed head does not match snapshot")
                        reads = [pool.submit(get, port, STATE, True) for _ in range(4)]
                        require(all(f.result() == states[previous] for f in reads), "torn SSZ read")
                        if i + 1 < len(stages):
                            gates[i].set()
                    require([i for i, path in fetched if path.startswith(BLOCKS)] == [0, 1, 2, 3, 5],
                            f"advanced past invalid or old head: {fetched}")
                    require((2, COLUMNS + ROOTS[2] + query) in fetched, "bad proof not exercised")
        finally:
            for gate in gates:
                gate.set()
            upstream.shutdown()
            worker.join()
    print("Published two signed Fulu checkpoints, retained the last view through four rejected "
          "advances, an older header and an unchanged tip.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--vectors", type=Path, default=Path("../eth-cl-refs/vectors/tests"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    run(parser.parse_args())
