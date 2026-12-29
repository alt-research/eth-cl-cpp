#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify read-only V1–V4 lookups using two isolated eth-cpp pools and a loopback mock."""
import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread

from build_blob import FIXTURE, binary, local, wrap
from build_payload import CAPS
from orbit import require

V1, V2, V3, V4 = METHODS = [f"engine_getBlobsV{i}" for i in range(1, 5)]
MASK = "0x09" + "00" * 14 + "80"


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        require(self.headers["Authorization"].startswith("Bearer "), "missing JWT")
        method, params, result = self.server.replies.pop(0)
        require(request["method"] == method and request["params"] == params, f"wrong request {method}")
        reply = dict(jsonrpc="2.0", id=request["id"])
        if result == "bad id":
            reply.update(id=0, result=None)
        elif result == "error":
            reply["error"] = {"code": -38004, "message": "Too large request"}
        else:
            reply["result"] = result
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def replies(fixture, blob, v4):
    key = fixture["blobHash"]
    cells, proofs = v4["blob_cells"], v4["proofs"]

    def row(c, p):
        return {"blob_cells": c, "proofs": p}

    def flip(value):
        return value[:-2] + f"{int(value[-2:], 16) ^ 1:02x}"

    sparse = [row([cells[0], None, None], [proofs[0], None, None]),
              row([cells[0], cells[1], None], [proofs[0], proofs[1], None])]
    steps = [(CAPS, [METHODS], METHODS), (V4, [[key, key], MASK], sparse),
             (V4, [[key], MASK], None), (V3, [[key]], [None]), (V3, [[key]], None)]
    for bad in ([], [row(cells, proofs[:-1])], [row(cells[:-1], proofs)],
                [row([None, *cells[1:]], proofs)], [row(cells, [None, *proofs[1:]])],
                [row(["0x00", *cells[1:]], proofs)],
                [row([flip(cells[0]), *cells[1:]], proofs)],
                [row(cells, [*proofs[:2], flip(proofs[2])])],
                [row(cells[::-1], proofs[::-1])], "bad id", "error"):
        steps.append((V4, [[key], MASK], bad))
    steps.extend([(V2, [[key]], [None]), (V3, [[key]], [{"blob": flip(blob), "proofs": fixture["proofs"]}]),
                  (V1, [[key]], None), (V1, [[key]], [{"blob": blob, "proof": flip(fixture["proof"])}]),
                  (V4, [[key] * 64, "0x" + "ff" * 16], [None] * 64),
                  (V4, [[key] * 64, "0x" + "ff" * 16], [None] * 64),
                  (CAPS, [METHODS], [V3]), (V3, [[key]], [{"blob": blob, "proofs": fixture["proofs"]}])])
    return steps


def run(args, tmp):
    raw = args.fixture.read_bytes()
    require(sha256(raw).hexdigest() == FIXTURE, "unexpected blob fixture")
    fixture = json.loads(raw)
    old, new = tmp / "cancun", tmp / "bogota"
    old.mkdir()
    new.mkdir()
    with local(args, old, fixture["sender"], cancun=True) as (a, auth_a, cancun), \
            local(args, new, fixture["sender"]) as (b, auth_b, bogota):
        # Submit both wire formats of the same pre-signed public transaction
        # only to disposable chain-31337 pools.
        for rpc, legacy in ((cancun, True), (bogota, False)):
            wire, blob, _ = wrap(fixture, cancun=legacy)
            require(rpc("eth_sendRawTransaction", wire) == fixture["txHash"], "fixture rejected")
        v4 = bogota(V4, [fixture["blobHash"]], MASK)[0]
        for cell, i in zip(v4["blob_cells"], (0, 3, 127)):
            require(sha256(binary(cell)).hexdigest() == fixture["cellDigests"][i], "wrong cell order")
        with HTTPServer(("127.0.0.1", 0), Mock) as mock:
            mock.replies = replies(fixture, blob, v4)
            Thread(target=mock.serve_forever, args=(0.01,), daemon=True).start()
            try:
                subprocess.run([args.binary, args.setup, args.fixture, str(a), auth_a, str(b), auth_b,
                                str(mock.server_port)], check=True, timeout=90)
                require(not mock.replies, "some malformed responses not exercised")
            finally:
                mock.shutdown()
        for rpc in (cancun, bogota):
            require(rpc("eth_getBlockByNumber", "latest", False)["number"] == "0x0",
                    "blob retrieval advanced the execution head")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("--fixture", type=Path, default=Path("../eth-c++/tests/blob.json"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
