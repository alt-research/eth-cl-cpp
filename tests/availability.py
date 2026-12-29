#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Checked Engine and peer recovery on signed fixtures with a disposable loopback Engine."""
import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread

from build_columns import sample_blobs
from orbit import require

METHODS = [f"engine_getBlobsV{i}" for i in range(1, 5)]
MASK = "0x" + "ff" * 16


def cases(blobs, data):
    yield "engine_exchangeCapabilities", [METHODS], METHODS
    raw = data.read_bytes()
    size = 48 + 128 * (2048 + 48)
    require(len(raw) == 15 * size, "wrong mock fixture length")
    hashes, cells, proofs, full = [], [], [], []
    for n in range(15):
        start = size * n
        hashes.append("0x01" + sha256(raw[start:start + 48]).hexdigest()[2:])
        start += 48
        cells.append(["0x" + raw[k:k + 2048].hex() for k in range(start, start + 128 * 2048, 2048)])
        start += 128 * 2048
        proofs.append(["0x" + raw[k:k + 48].hex() for k in range(start, start + 128 * 48, 48)])
        full.append(dict(blob="0x" + blobs[n * 131072:(n + 1) * 131072].hex(), proofs=proofs[n]))

    def sparse(n, indices):
        return dict(blob_cells=[c if i in indices else None for i, c in enumerate(cells[n])],
                    proofs=[p if i in indices else None for i, p in enumerate(proofs[n])])

    v2, v3, v4 = METHODS[1:]
    single = [hashes[:1]]
    selected = [hashes[:1], MASK]
    yield v3, single, full[:1]
    yield v2, single, full[:1]
    yield v2, single, None
    yield v3, single, [None]
    yield v4, selected, [sparse(0, range(0, 122, 2))]
    yield v4, selected, [sparse(0, range(63))]
    unpaired = sparse(0, {7})
    unpaired["proofs"][7] = None
    yield v4, selected, [unpaired]
    corrupt = sparse(0, {7})
    corrupt["proofs"][7] = proofs[0][8]
    yield v4, selected, [corrupt]
    yield v4, selected, "error"
    yield v2, single, [None]
    mixed = list(full)
    mixed[4] = None
    yield v3, [hashes], mixed
    yield v4, [hashes, MASK], [sparse(i, range(64, 127) if i % 2 else range(63)) for i in range(15)]
    yield v4, [hashes, MASK], [sparse(i, range(i % 2, 128, 2)) for i in range(15)]
    yield v3, [hashes], [full[1], full[0]] + [None] * 13


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        require(self.headers["Authorization"].startswith("Bearer "), "missing test authentication")
        method, params, result = next(self.server.cases)
        require(request["method"] == method and request["params"] == params, f"unexpected {method} request")
        reply = dict(jsonrpc="2.0", id=request["id"])
        if result == "error":
            reply["error"] = dict(code=-38004, message="Too large request")
        else:
            reply["result"] = result
        data = json.dumps(reply, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, default=Path("../eth-cl-refs/vectors/tests"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder, HTTPServer(("127.0.0.1", 0), Handler) as mock:
        source, fixture, token = (Path(folder) / name for name in ("blobs.bin", "cells.bin", "test.jwt"))
        source.write_bytes(sample_blobs())
        token.write_text("42" * 32)
        mock.cases = cases(source.read_bytes(), fixture)
        worker = Thread(target=mock.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            subprocess.run([args.binary, args.setup, args.vectors, source, fixture, str(mock.server_port),
                            token], check=True, timeout=180)
            require(next(mock.cases, None) is None, "unused Engine cases")
        finally:
            mock.shutdown()
            worker.join()
