#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check DVT middleware routing and combined proofs using signed networking vectors."""
import argparse
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from branch_slashing_gossip import uncompressed
from orbit import require
from rest_block_rewards import serve
from rest_operation_pool import hexstr, reject
from rest_rewards import JSON, SSZ, uint
from rest_sync_contribution import fixture

FLAG = "--selection-middleware-port"


class Middleware(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.calls.append((self.path, self.headers["Content-Type"],
                                  self.headers.get("X-Local"), json.loads(raw)))
        self.send_response(self.server.code)
        if self.server.code == 307:
            self.send_header("Location", "/unexpected")
        body = json.dumps(self.server.result).encode()
        self.send_header("Content-Type", JSON)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def selections(folder, sync):
    rows = []
    meta = (folder / "meta.yaml").read_text()
    for stem in re.findall(r"message:\s+(\w+_0x[0-9a-f]{64}),\s+expected: valid", meta):
        raw = uncompressed((folder / (stem + ".ssz_snappy")).read_bytes())
        if sync:
            require(len(raw) == 345, "unexpected sync contribution size")
            rows.append(dict(validator_index=str(uint(raw, 0)), slot=str(uint(raw, 8)),
                             subcommittee_index=str(uint(raw, 48)), selection_proof=hexstr(raw[153:249])))
        else:
            require(uint(raw, 0, 4) == 100 and uint(raw, 108, 4) == 108, "wrong aggregate offsets")
            rows.append(dict(validator_index=str(uint(raw, 100)), slot=str(uint(raw, 212)),
                             selection_proof=hexstr(raw[112:208])))
    require(len(rows) == (1 if sync else 2), "unexpected selection fixture count")
    return rows


def exercise(build, vectors, work, middleware, sync):
    root = vectors / "minimal/altair/networking"
    folder = (fixture(root, "sync_committee_contribution_and_proof", "valid") if sync else
              fixture(root, "beacon_aggregate_and_proof", "valid_two_aggregators_same_data"))
    combined = selections(folder, sync)
    slot = int(combined[0]["slot"])
    # Preserve the genesis validators root and fork versions. Set only the
    # wall clock origin and slot duration on a disposable fixture.
    config, state = work / "config.yaml", work / "state.ssz"
    settings = (folder / "config.yaml").read_text().splitlines()
    config.write_text("\n".join(s for s in settings if not s.startswith("SLOT_DURATION_MS:"))
                      + "\nSLOT_DURATION_MS: 60000\n")
    raw = uncompressed((folder / "state.ssz_snappy").read_bytes())
    state.write_bytes((int(time.time()) - 60 * slot).to_bytes(8, "little") + raw[8:])
    report = subprocess.check_output([build / "beacon", "state", "--config", config, state],
                                     text=True, timeout=20)
    trusted, = re.findall(r"^state_root (0x[0-9a-f]{64})$", report, re.M)
    command = [build / "beacon-rest", "--port", "0", "--config", config, "--state-root", trusted, state]
    path = "/eth/v1/validator/" + ("sync" if sync else "beacon") + "_committee_selections"
    # The beacon listener lacks the middleware's share registry. Use a
    # distinct opaque share and require the exact public full proof back.
    items = [dict(row, selection_proof="0x" + "ab" * 96) for row in combined]

    def send(payload, expected=200, method="POST", suffix="", **headers):
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            if not isinstance(payload, bytes):
                payload = json.dumps(payload).encode()
            conn.request(method, path + suffix, body=payload, headers={"Content-Type": JSON, **headers})
            reply = conn.getresponse()
            raw = reply.read()
            require(reply.status == expected, f"{path} got {reply.status} expected {expected}, {raw[:120]}")
            if method == "GET":
                require(reply.getheader("Allow") == "POST", "wrong method gate")
            return json.loads(raw)
        finally:
            conn.close()

    for value in ("0", "65536", "localhost"):
        reject([*command, FLAG, value], "port" if value != "localhost" else "integer")
    with serve(command) as port:
        send(items, 501)
    middleware.calls = []
    middleware.result = {"data": combined}
    middleware.code = 200
    with serve([*command, FLAG, str(middleware.server_port)]) as port:
        send(b"", 405, method="GET")
        send(items, 403, Origin="null")
        send(items, 406, Accept=SSZ)
        send(items, 415, **{"Content-Type": SSZ})
        send(items, 400, suffix="?port=1")
        require(send([]) == {"data": []}, "wrong empty result")
        first = items[0]
        for item in (dict(first, validator_index="999999"), dict(first, slot=str(slot + 1)),
                     dict(first, slot=slot), dict(first, slot="01"), dict(first, extra="0"),
                     dict(first, selection_proof="0x01"), dict(first, subcommittee_index="4")):
            send([item], 400)
        send([first, first], 400)
        send(json.dumps(items).replace('"slot":', '"slot":"1","slot":').encode(), 400)
        require(not middleware.calls, "forwarded rejected request")
        require(send(items, **{"X-Local": "private"}) == {"data": combined}, "wrong combined proofs")
        require(middleware.calls == [(path, JSON, None, items)], "wrong middleware request")
        for data in [items, [], [dict(combined[0], slot="999"), *combined[1:]]]:
            middleware.result = {"data": data}
            send(items, 500)
        if not sync:
            middleware.result = {"data": combined[::-1]}
            send(items, 500)
            # A proof that is valid for the same slot under another key
            # must fail even when the middleware keeps duty order intact.
            middleware.result = {"data": [dict(a, selection_proof=b["selection_proof"])
                                          for a, b in zip(combined, reversed(combined))]}
            send(items, 500)
        middleware.result = {"data": combined}
        for code, expected in [(400, 400), (503, 503), (307, 500), (204, 500)]:
            middleware.code = code
            send(items, expected)
        require(all(c[0] == path for c in middleware.calls), "followed middleware redirect")
    # A checkpoint outside the current epoch cannot authorize new duties.
    state.write_bytes(raw)
    report = subprocess.check_output([build / "beacon", "state", "--config", config, state],
                                     text=True, timeout=20)
    old_root, = re.findall(r"^state_root (0x[0-9a-f]{64})$", report, re.M)
    middleware.calls.clear()
    with serve([*command[:-2], old_root, state, FLAG, str(middleware.server_port)]) as port:
        send(items, 503)
        require(not middleware.calls, "forwarded request on stale checkpoint")
    print(path, "verified", len(combined), "signed Altair selections and rejected mismatched replies")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--vectors", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Middleware) as relay:
        thread = threading.Thread(target=relay.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            for sync in (False, True):
                exercise(args.build, args.vectors, Path(tmp), relay, sync)
        finally:
            relay.shutdown()
            thread.join(timeout=5)
