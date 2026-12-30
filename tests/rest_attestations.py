#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify both attestation GETs against independent signed networking vectors."""
import argparse
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import subprocess
import tempfile

from branch_aggregate_gossip import NAME
from branch_bids_gossip import fields, tree
from branch_slashing_gossip import message, root, uncompressed
from orbit import require
from rest_block_rewards import request, serve
from rest_evidence_pool import variable_list
from rest_operation_pool import hexstr, reject
from rest_rewards import JSON, SSZ, uint

FLAG = "--pool-attestations"
POOL = "/eth/v2/beacon/pool/attestations"
AGG = "/eth/v2/validator/aggregate_attestation"
FORKS = ("phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas", "heze")


def records(folder):
    # Strip only the SignedAggregateAndProof wrapper. The API takes and
    # returns the inner Attestation, whose signature covers AttestationData.
    votes = []
    for path in sorted(folder.glob("aggregate_0x*.ssz_snappy")):
        raw = uncompressed(path.read_bytes())
        start = uint(raw, 0, 4)
        start += uint(raw, start + 8, 4)
        require(start == 208 and uint(raw, start + 4) == 1, "wrong signed fixture")
        votes.append(raw[start:])
    require(len(votes) == 2 and votes[0][4:132] == votes[1][4:132], "expected matching votes")
    return votes


def data_root(v):
    return root(tree(fields(v[4:52], 8, 8, 32) +
                     [tree(fields(v[p:p + 40], 8, 32)) for p in (52, 92)]))


def row(v):
    def checkpoint(pos):
        return {"epoch": str(uint(v, pos)), "root": root(v[pos + 8:pos + 40])}

    offset = uint(v, 0, 4)
    require(offset in (228, 229), "wrong minimal aggregation bits offset")
    obj = {"aggregation_bits": hexstr(v[offset:]), "signature": hexstr(v[132:228]),
           "data": {"slot": str(uint(v, 4)), "index": str(uint(v, 12)),
                    "beacon_block_root": root(v[20:52]),
                    "source": checkpoint(52), "target": checkpoint(92)}}
    if offset != 228:
        obj["committee_bits"] = hexstr(v[228:offset])
    return obj


def check_response(port, fork, path, expected, accept=JSON):
    binary = isinstance(expected, bytes)
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("GET", path, headers={"Accept": accept})
        resp = conn.getresponse()
        raw = resp.read()
        require(resp.status == 200 and resp.getheader("Eth-Consensus-Version") == fork
                and resp.headers.get_content_type() == (SSZ if binary else JSON),
                f"wrong {fork} response {path} {raw[:100]}")
        if binary:
            require(raw == expected, "aggregate differs from signed spec SSZ")
        else:
            require(json.loads(raw) == {"version": fork, "data": expected}, f"wrong {fork} JSON")
        return len(raw)
    finally:
        conn.close()


def check(build, vectors, fork, tmp):
    base = vectors / "minimal" / fork / "networking" / NAME / "pyspec_tests"
    folder = base / (NAME + "__valid_two_aggregators_same_data")
    a, b = records(folder)
    # Another test independently signs the union of these two disjoint
    # participants. Its second gossip wrapper is ignored for aggregator
    # reuse, but the inner BLS aggregate is valid.
    oracle = records(base / (NAME + "__ignore_same_data_root_without_superset"))
    union, = [v for v in oracle if v not in (a, b)]
    offset = uint(a, 0, 4)
    require(a[4:132] == union[4:132] and
            bytes(x | y for x, y in zip(a[offset:], b[offset:])) == union[offset:],
            "unexpected spec participation")
    anchor, = folder.glob("block_0x*.ssz_snappy")
    config, state = folder / "config.yaml", tmp / "slot-1.ssz"
    # The fixture votes for the genesis head after an empty slot.
    log = subprocess.check_output([build / "beacon", "slots", "--config", config,
                                   "--state-root", root(message(anchor)[48:80]), "--out", state,
                                   folder / "state.ssz_snappy", "1"], text=True, timeout=60)
    trusted, = re.findall(r"^state_root (0x[0-9a-f]{64})$", log, re.M)
    require("block_root " + root(a[20:52]) in log, "wrong head after skipped slot")
    common = [build / "beacon-rest", "--port", "0", "--config", config, "--state-root", trusted, state]
    path = tmp / "attestations.ssz"
    cmd = [*common, FLAG, path]
    digest = data_root(a)
    query = f"?committee_index=0&attestation_data_root={digest}&slot=1"
    with serve(common) as port:
        request(port, "", 404, route=POOL)
        request(port, query, 404, route=AGG)
    path.write_bytes(variable_list([a, b]))
    with serve(cmd) as port:
        path.write_bytes(b"")
        rows = [row(a), row(b)]
        check_response(port, fork, POOL, rows)
        check_response(port, fork, POOL + "?slot=1&committee_index=0", rows)
        for other in ("?slot=0", "?committee_index=1"):
            check_response(port, fork, POOL + other, [])
        for other in (query.replace(digest, root(bytes(32))), query.replace("slot=1", "slot=0"),
                      query.replace("index=0", "index=1")):
            request(port, other, 404, route=AGG)
        if fork in ("phase0", "altair"):
            size = check_response(port, fork, AGG + query, row(union))
            require(size == request(port, query, method="HEAD", route=AGG), "wrong HEAD size")
            check_response(port, fork, AGG + query, union, SSZ)
            check_response(port, fork, AGG + query, union, JSON + ";q=0.5, " + SSZ)
            request(port, query, 406, route=AGG, accept="text/plain")
        else:
            for accept in (JSON, SSZ):
                request(port, query, 503, route=AGG, accept=accept)
            request(port, "?slot=1", 503, route="/eth/v1/validator/attestation_data")
        for bad in ("", "?slot=1", "?slot=1&committee_index=0", query.replace(digest, "0x01"),
                    query + "&slot=1", query + "&committee_index=0", query + "&id=1", query + "&"):
            request(port, bad, 400, route=AGG)
        for bad in ("?slot=", "?slot=-1", "?committee_index=18446744073709551616", query):
            request(port, bad, 400, route=POOL)
        request(port, "", 406, route=POOL, accept=SSZ)
        for route in (POOL, AGG):
            request(port, "", 405, method="POST", route=route)
    with serve(cmd) as port:
        check_response(port, fork, POOL, [])
        request(port, query, 404, route=AGG)
    reject([*cmd, "--follow-source", "http://127.0.0.1:1"], "operation pools conflict")

    # Swapping the two signatures preserves the sum but invalidates each
    # input. An implementation that checks only the merged vote would pass.
    swapped = [x[:132] + y[132:228] + x[228:] for x, y in ((a, b), (b, a))]
    for items, reason in ((swapped, "invalid BLS signature"),
                          ([a, a], "overlapping attestation participants"),
                          ([a, union], "overlapping attestation participants")):
        path.write_bytes(variable_list(items))
        reject(cmd, reason)
    for pos in (4, 20, 60, 100):
        bad = bytearray(a)
        bad[pos] ^= 1
        path.write_bytes(variable_list([bad]))
        reject(cmd, "does not match checkpoint")
    if fork == "fulu":
        # Electra and later can have distinct committees for one data root.
        votes = sorted(records(base / (NAME + "__accept_same_data_for_disjoint_committees")),
                       key=lambda v: v[228])
        require([v[228] for v in votes] == [1, 2] and data_root(votes[0]) == digest,
                "wrong disjoint committees")
        path.write_bytes(variable_list(votes))
        with serve(cmd) as port:
            for i, v in enumerate(votes):
                check_response(port, fork, POOL + f"?committee_index={i}", [row(v)])
                request(port, query.replace("index=0", f"index={i}"), 503, route=AGG)
        for bits in (0, 3):
            path.write_bytes(variable_list([a[:228] + bytes([bits]) + a[229:]]))
            reject(cmd, "expected one committee")
        path.write_bytes(bytes(4))
        reject(cmd, "invalid operation pool offsets")
    print(f"{fork} verified committee pool, aggregate lookup, execution status and invalid imports")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("vectors", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        for fork in FORKS:
            check(args.build, args.vectors, fork, Path(tmp))
