#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check duty subscriptions and DVT combined proofs using signed networking vectors."""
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
SUBSCRIBE = "--subscription-port"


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

    def send(payload, expected=200, method="POST", suffix="", route=None, **headers):
        endpoint = route or path
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            if not isinstance(payload, bytes):
                payload = json.dumps(payload).encode()
            conn.request(method, endpoint + suffix, body=payload, headers={"Content-Type": JSON, **headers})
            reply = conn.getresponse()
            raw = reply.read()
            require(reply.status == expected, f"{endpoint} got {reply.status} expected {expected}, {raw[:120]}")
            if method == "GET":
                require(reply.getheader("Allow") == "POST", "wrong method gate")
            return json.loads(raw) if raw else None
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
    # Build the subscription from the corresponding duty endpoint. Verify the
    # duty independently against the slot or subnet in the signed fixture.
    subscriptions = path.replace("_selections", "_subscriptions")
    epoch = slot // 8
    kind = "sync" if sync else "attester"
    ids = [row["validator_index"] for row in combined]
    for value in ("0", "65536", "localhost"):
        reject([*command, SUBSCRIBE, value], "port" if value != "localhost" else "integer")
    middleware.code = 200
    middleware.result = {}
    middleware.calls.clear()
    with serve([*command, FLAG, str(middleware.server_port)]) as port:
        send([], 501, route=subscriptions)
    path = subscriptions
    with serve([*command, SUBSCRIBE, str(middleware.server_port)]) as port:
        send(items, 501, route=path.replace("_subscriptions", "_selections"))
        duties = send(ids, route=f"/eth/v1/validator/duties/{kind}/{epoch}")["data"]
        require(sorted(d["validator_index"] for d in duties) == sorted(ids), "wrong duty holders")
        if sync:
            seats = duties[0]["validator_sync_committee_indices"]
            require(any(int(i) // 8 == int(combined[0]["subcommittee_index"]) for i in seats),
                    "signed proof is outside returned seats")
            # Minimal sync committees rotate every eight epochs. The last
            # epoch before this exclusive boundary still uses these seats.
            until = str(8 * (epoch // 8 + 1))
            batch = [dict(validator_index=ids[0], sync_committee_indices=seats, until_epoch=until)]
            bad = [dict(until_epoch=str(epoch)), dict(until_epoch=str(int(until) + 16)),
                   dict(sync_committee_indices=[]), dict(sync_committee_indices=seats * 2),
                   dict(sync_committee_indices=["32"]), dict(sync_committee_indices=[int(seats[0])]),
                   dict(validator_index=str(int(ids[0]) ^ 1))]
        else:
            require(all(int(d["slot"]) == slot for d in duties), "wrong aggregate slots")
            batch = [dict(validator_index=d["validator_index"], slot=d["slot"],
                          committee_index=d["committee_index"], committees_at_slot=d["committees_at_slot"],
                          is_aggregator=i == 0) for i, d in enumerate(duties)]
            bad = [dict(slot=str(slot + 1)), dict(slot=str(slot + 16)), dict(is_aggregator="false"),
                   dict(committee_index=batch[0]["committees_at_slot"]), dict(committees_at_slot="0")]
        send(b"", 405, method="GET")
        send(batch, 403, Origin="null")
        send(batch, 415, **{"Content-Type": SSZ})
        send(batch, 400, suffix="?target=other")
        send([], 200)
        first = batch[0]
        for change in [*bad, dict(extra="0"), dict(validator_index=1), dict(validator_index="01")]:
            send([dict(first, **change)], 400)
        send(batch + [dict(first, validator_index="999999")], 400)
        send([first, first], 400)
        send(json.dumps(batch).replace('"validator_index":', '"validator_index":"1","validator_index":').encode(),
             400)
        require(not middleware.calls, "unexpected subscription relay before validation")
        require(send(batch, **{"X-Local": "secret"}) is None, "expected empty acknowledgment")
        require(middleware.calls == [(path, JSON, None, batch)], "lost a validator or leaked caller headers")
        for code, expected in ((400, 400), (503, 503), (307, 500), (204, 500), (500, 500)):
            middleware.code = code
            send(batch, expected)
        require(len(middleware.calls) == 6 and all(c[0] == path for c in middleware.calls),
                "followed subscription redirect or retried")
    print(path, "checked", len(batch), "duties, relay and negative controls")
    path = path.replace("_subscriptions", "_selections")
    # A checkpoint outside the current epoch cannot authorize new duties.
    state.write_bytes(raw)
    report = subprocess.check_output([build / "beacon", "state", "--config", config, state],
                                     text=True, timeout=20)
    old_root, = re.findall(r"^state_root (0x[0-9a-f]{64})$", report, re.M)
    middleware.calls.clear()
    with serve([*command[:-2], old_root, state, FLAG, str(middleware.server_port),
                SUBSCRIBE, str(middleware.server_port)]) as port:
        send(items, 503)
        send(batch, 503, route=subscriptions)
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
