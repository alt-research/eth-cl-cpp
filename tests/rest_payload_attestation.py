#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Read signed Gloas and Heze PTC aggregates at a replayed checkpoint."""
import argparse
from http.client import HTTPConnection
import json
from pathlib import Path
import subprocess
import tempfile

from branch_bids_gossip import chunks, fields, tree
from branch_slashing_gossip import message, root, uncompressed
from orbit import require
from rest_block_rewards import request, serve
from rest_operation_pool import hexstr, reject
from rest_rewards import JSON, SSZ, uint

ROUTE = "/eth/v1/beacon/pool/payload_attestations"
FLAG = "--pool-payload-attestations"
SUITE = "on_payload_attestation_message"


def replay(build, base, work, case):
    folder = base / (SUITE + "_" + case)
    anchor = uncompressed((folder / "anchor_block.ssz_snappy").read_bytes())
    block, = folder.glob("block_0x*.ssz_snappy")
    trusted = root(message(block)[48:80])
    head = block.stem.removeprefix("block_")
    config, state = folder / "config.yaml", work / "post.ssz"
    output = subprocess.check_output(
        [build / "beacon", "blocks", "--config", config, "--state-root", root(anchor[48:80]),
         "--target-root", head, "--out", state, folder / "anchor_state.ssz_snappy", block],
        text=True, timeout=60).splitlines()
    require("state_root " + trusted in output and "block_root " + head in output,
            "unexpected replay commitments")

    # In the two-member case the spec sets ptc[0] = 0 and ptc[1] = 1.
    # In the re-vote case both messages are from the first PTC member.
    # The signed data excludes validator_index, so one signature and the
    # corresponding seat bit form a valid one-participant aggregate.
    votes = []
    for path in folder.glob("payload_attestation_message_0x*.ssz_snappy"):
        raw = uncompressed(path.read_bytes())
        data = tree(fields(raw[8:50], 32, 8, 1, 1))
        digest = root(tree([chunks(raw[:8]), data, chunks(raw[50:])]))
        require(len(raw) == 146 and path.stem == "payload_attestation_message_" + digest
                and root(raw[8:40]) == head and uint(raw, 40) == 1, "unexpected signed vote")
        seat = 0 if case == "valid" else uint(raw, 0)
        require(seat in (0, 1), "wrong fixture PTC seat")
        votes.append((1 << seat).to_bytes(2, "little") + raw[8:])
    require(len(votes) == 2, "missing payload votes")
    cmd = [build / "beacon-rest", "--port", "0", "--config", config, "--state-root", trusted, state]
    return cmd, sorted(votes)


def row(raw):
    return {"aggregation_bits": hexstr(raw[:2]), "signature": hexstr(raw[44:]),
            "data": {"beacon_block_root": root(raw[2:34]), "slot": str(uint(raw, 34)),
                     "payload_present": bool(raw[42]), "blob_data_available": bool(raw[43])}}


def read(port, fork, query, votes, accept=JSON, binary=False, method="GET"):
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, ROUTE + query, headers={"Accept": accept})
        resp = conn.getresponse()
        raw = resp.read()
        require(resp.status == 200 and resp.getheader("Eth-Consensus-Version") == fork
                and resp.headers.get_content_type() == (SSZ if binary else JSON),
                f"unexpected pool response {resp.status} {raw[:100]}")
        if method == "HEAD":
            require(not raw and int(resp.getheader("Content-Length")) == len(b"".join(votes)),
                    "wrong SSZ HEAD response")
        elif binary:
            require(raw == b"".join(votes), "wrong SSZ list")
        else:
            require(json.loads(raw) == {"version": fork, "data": [row(v) for v in votes]},
                    "wrong payload attestations")
    finally:
        conn.close()


def check(build, vectors, fork, work):
    base = vectors / "minimal" / fork / "fork_choice" / SUITE / "pyspec_tests"
    path = work / "votes.ssz"
    common, votes = replay(build, base, work, "multiple_ptc_members_vote_independently")
    require([v[0] for v in votes] == [1, 2] and [v[43] for v in votes] == [1, 0],
            "wrong independent votes")
    cmd = [*common, FLAG, path]
    with serve(common) as port:
        request(port, "", 404, route=ROUTE)
    path.write_bytes(b"".join(votes))
    with serve(cmd) as port:
        path.write_bytes(b"")
        for query, expected in (("", votes), ("?slot=1", votes), ("?slot=0", []), ("?slot=2", [])):
            read(port, fork, query, expected)
            read(port, fork, query, expected, SSZ, True)
        read(port, fork, "", votes, JSON + ";q=0.2, " + SSZ, True)
        read(port, fork, "", votes, SSZ + ";q=0, */*")
        read(port, fork, "", votes, SSZ, True, "HEAD")
        for bad in ("slot=", "slot=-1", "slot=18446744073709551616", "slot=1&slot=1",
                    "slot=1&", "epoch=0"):
            request(port, "?" + bad, 400, route=ROUTE)
        request(port, "", 405, method="POST", route=ROUTE)
        request(port, "", 406, accept="text/plain", route=ROUTE)
    with serve(cmd) as port:
        read(port, fork, "", [])
        read(port, fork, "", [], SSZ, True)
    reject([*cmd, "--follow-source", "http://127.0.0.1:1"], "operation pools conflict")
    first = votes[0]
    for raw, reason in ((first * 5, "bounded uncompressed"),
                        (first[:-1], "wrong payload attestation length"),
                        (first * 2, "duplicate payload vote data"),
                        (bytes(2) + first[2:], "no attesters"),
                        (first[:2] + bytes(32) + first[34:], "does not match checkpoint head"),
                        (first[:34] + bytes(8) + first[42:], "does not match checkpoint head"),
                        (first[:42] + bytes([2]) + first[43:], "noncanonical SSZ boolean"),
                        (bytes([2, 0]) + first[2:], "invalid BLS signature"),
                        (first[:43] + bytes(1) + first[44:], "invalid BLS signature")):
        path.write_bytes(raw)
        reject(cmd, reason)

    common, votes = replay(build, base, work, "valid")
    # A later message supersedes the first in the fork-choice vector. Each
    # validates separately, but a static pool must not count the voter twice.
    cmd = [*common, FLAG, path]
    for vote in votes:
        path.write_bytes(vote)
        with serve(cmd) as port:
            read(port, fork, "?slot=1", [vote])
    path.write_bytes(b"".join(votes))
    reject(cmd, "conflicting payload votes")
    print(f"{fork} verified two PTC members, signed re-votes, JSON, SSZ, filters and invalid imports")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("vectors", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        for fork in ("gloas", "heze"):
            check(args.build, args.vectors, fork, Path(folder))
