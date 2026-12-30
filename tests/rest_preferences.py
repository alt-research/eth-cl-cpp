#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Gloas and Heze proposer preferences through a pinned checkpoint."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
from pathlib import Path
import subprocess
import tempfile

from branch_bids_gossip import chunks, fields, pair, tree
from branch_slashing_gossip import message, root, uncompressed
from orbit import require
from rest_block_rewards import request, serve
from rest_rewards import JSON, SSZ, uint

ROUTE = "/eth/v1/beacon/proposer_preferences"
PINS = {
    "gloas": ("378584f963100b248036bb28e0bc83fdc9cc7feb2e7506d497250b17ab8b2819",
              "736a4cd494874cfcc369c6647f0ec610d7f7935d1cc6c30ca97594a04c99513d"),
    "heze": ("482d9eb6bde70329ae33e0f44d3ea0aa03b0dcbe438f425116c12113f1e19d60",
             "e51517e85557f039089c475cabaf99342b0944e420630ceb8c3734a4103038f5"),
}


def cases(vectors, fork):
    base = vectors / "minimal" / fork / "networking/gossip_proposer_preferences/pyspec_tests"
    folders = [base / ("gossip_proposer_preferences__valid_genesis_dependent_root_" + name)
               for name in ("at_lookahead_epoch", "in_genesis_epoch")]
    records = []
    for folder, digest in zip(folders, PINS[fork]):
        require("expected: valid" in (folder / "meta.yaml").read_text(), "wrong expected verdict")
        raw = uncompressed((folder / f"proposer_preferences_0x{digest}.ssz_snappy").read_bytes())
        body = tree(fields(raw[:76], 32, 8, 8, 20, 8))
        require(len(raw) == 172 and pair(body, chunks(raw[76:])).hex() == digest, "wrong signed record")
        records.append(raw)
    require([uint(r, 32) for r in records] == [8, 1] and records[0][:32] == records[1][:32],
            "unexpected proposal slots or genesis root")
    genesis, = folders[0].glob("block_*.ssz_snappy")
    return folders[0], root(message(genesis)[48:80]), records[::-1]


def row(raw):
    return {"message": {"dependent_root": root(raw[:32]), "proposal_slot": str(uint(raw, 32)),
                        "validator_index": str(uint(raw, 40)), "fee_recipient": "0x" + raw[48:68].hex(),
                        "target_gas_limit": str(uint(raw, 68))},
            "signature": "0x" + raw[76:].hex()}


def get(port, fork, query, accept, selected):
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("GET", ROUTE + query, headers={"Accept": accept})
        resp = conn.getresponse()
        raw = resp.read()
        require(resp.status == 200 and resp.getheader("Eth-Consensus-Version") == fork,
                f"bad preference response {query} {raw[:100]}")
        binary = accept.startswith(SSZ)
        require(resp.headers.get_content_type() == (SSZ if binary else JSON), "wrong content type")
        if binary:
            require(raw == b"".join(selected), "wrong SSZ preferences")
        else:
            require(json.loads(raw) == {"version": fork, "data": [row(r) for r in selected]},
                    "wrong JSON preferences")
        return len(raw)
    finally:
        conn.close()


def check(binary, vectors, fork, work):
    base, trusted, records = cases(vectors, fork)
    common = [binary, "--port", "0", "--config", base / "config.yaml", "--state-root", trusted,
              base / "state.ssz_snappy"]
    path = work / "preferences.ssz"
    cmd = [*common, "--proposer-preferences", path]
    anchor = root(records[0][:32])
    unknown = root(bytes(32))
    with serve(common) as port:
        request(port, "", 404, route=ROUTE)

    path.write_bytes(b"".join(reversed(records)))
    with serve(cmd) as port:
        # Responses are immutable even if the file changes after startup.
        path.write_bytes(b"")
        with ThreadPoolExecutor(3) as pool:
            queries = [("", records), ("?slot=1", records[:1]), ("?slot=2", []),
                       ("?dependent_root=" + anchor, records),
                       (f"?dependent_root={anchor}&slot=8", records[1:]),
                       (f"?slot=8&dependent_root={unknown}", [])]
            jobs = [pool.submit(get, port, fork, query, accept, expected)
                    for query, expected in queries for accept in (JSON, SSZ, SSZ + ", " + JSON + ";q=0.5")]
            for job in jobs:
                job.result()
        require(request(port, "", method="HEAD", route=ROUTE) == jobs[0].result(), "bad HEAD length")
        for bad in ("slot=", "slot=-1", "slot=18446744073709551616", "slot=1&slot=8",
                    "slot=1&", "dependent_root=0x01", f"dependent_root={anchor}&dependent_root={anchor}",
                    "validator_index=1"):
            request(port, "?" + bad, 400, route=ROUTE)
        request(port, "", 405, method="POST", route=ROUTE)
        request(port, "", 406, accept="text/plain", route=ROUTE)
    with serve(cmd) as port:
        get(port, fork, "", SSZ, [])
        get(port, fork, "", JSON, [])

    raw = records[0]
    for value, reason in ((raw + raw, "duplicate preference slot"),
                          (raw[:-1], "wrong proposer preferences length"),
                          (raw * 17, "bounded uncompressed"),
                          (bytes(32) + raw[32:], "wrong preference dependent root"),
                          (raw[:40] + bytes([255]) * 8 + raw[48:], "wrong preference proposer"),
                          (raw[:32] + (16).to_bytes(8, "little") + raw[40:], "proposers aren't known"),
                          (raw[:68] + bytes([raw[68] ^ 1]) + raw[69:], "invalid BLS signature")):
        path.write_bytes(value)
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        require(result.returncode == 1 and not result.stdout and reason in result.stderr, result)
    print(f"{fork} verified two signed preferences, HTTP filters, JSON, SSZ and seven invalid lists")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("vectors", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        for fork in PINS:
            check(args.binary, args.vectors, fork, Path(work))
