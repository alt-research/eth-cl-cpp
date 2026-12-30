#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed sync messages at a missed slot just before committee rotation."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

from branch_bids_gossip import chunks, fields, tree
from branch_slashing_gossip import message, root, uncompressed
from orbit import require
from rest_block_rewards import request, serve
from rest_operation_pool import hexstr, reject
from rest_rewards import SSZ, uint

FLAG = "--pool-sync-messages"
ROUTE = "/eth/v1/validator/sync_committee_contribution"
FORKS = ("altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas", "heze")


def fixture(base, kind, case="missed_period_boundary_slot"):
    prefix = "gossip_" + kind
    return base / prefix / "pyspec_tests" / (prefix + "__" + case)


def packet(folder, verdict):
    meta = (folder / "meta.yaml").read_text()
    name, = re.findall(r"message:\s+(\w+_0x[0-9a-f]{64}),\s+expected: " + verdict, meta)
    raw = uncompressed((folder / (name + ".ssz_snappy")).read_bytes())
    if name.startswith("sync_committee_message_"):
        digest = tree(fields(raw, 8, 32, 8, 96))
    else:
        # SignedContributionAndProof is fixed-width on the minimal preset.
        inner = tree(fields(raw[8:153], 8, 32, 8, 1, 96))
        proof = tree([chunks(raw[:8]), inner, chunks(raw[153:249])])
        digest = tree([proof, chunks(raw[249:])])
        require(len(raw) == 345 and raw[56].bit_count() == 1, "expected a single sync member")
    require(name.endswith(root(digest)), "fixture SSZ root mismatch")
    return raw


def next_members(raw, fork):
    # Independently parse the fixed sections of the minimal BeaconState.
    offset = 176 + 64 * 64 + 4 + (0 if fork == "heze" else 84)
    begin, end = uint(raw, offset, 4), uint(raw, offset + 4, 4)
    indices = {raw[p:p+48]: i for i, p in enumerate(range(begin, end, 121))}
    first = offset + 8 + 64 * 32 + 64 * 8 + 8 + 1 + 3 * 40 + 4
    second = first + 33 * 48
    require(raw[first:second] != raw[second:second + 33 * 48], "committee did not rotate")
    return [indices[raw[p:p+48]] for p in range(second, second + 32 * 48, 48)]


def replay(build, folder, head, work):
    config = folder / "config.yaml"
    genesis, block = sorted(folder.glob("block_*.ssz_snappy"), key=lambda p: uint(message(p), 0))
    require(uint(message(genesis), 0) == 0 and uint(message(block), 0) == 126, "wrong fork history")
    post, checkpoint = work / "post.ssz", work / "checkpoint.ssz"
    start, target = (root(message(p)[48:80]) for p in (genesis, block))
    report = subprocess.check_output(
        [build / "beacon", "blocks", "--config", config, "--state-root", start, "--target-root", head,
         "--out", post, folder / "state.ssz_snappy", block], text=True, timeout=60)
    require("state_root " + target in report, "wrong slot 126 state")
    report = subprocess.check_output(
        [build / "beacon", "slots", "--config", config, "--state-root", target, "--out", checkpoint,
         post, "127"], text=True, timeout=60)
    trusted, = re.findall(r"^state_root (0x[0-9a-f]{64})$", report, re.M)
    require("block_root " + head in report, "missed slot changed head")
    cmd = [build / "beacon-rest", "--config", config, "--port", "0", "--state-root", trusted, checkpoint]
    return cmd, checkpoint.read_bytes()


def check(build, vectors, fork, work):
    base = vectors / "minimal" / fork / "networking"
    folder = fixture(base, "sync_committee_message")
    vote = packet(folder, "valid")
    head = root(vote[8:40])
    require(uint(vote, 0) == 127, "expected boundary slot")
    common, raw = replay(build, folder, head, work)
    members = next_members(raw, fork)
    require(uint(vote, 40) in members, "missing valid sync voter")
    caps = fixture(base, "sync_committee_contribution_and_proof")
    signed = packet(caps, "valid")
    subnet = uint(signed, 48)
    pos = 8 * subnet + signed[56].bit_length() - 1
    require(members[pos] == uint(signed, 0), "wrong signed contribution position")

    # Both wrappers contain one real participant signing the same root. The
    # second wrapper uses its *old* position and fails as a contribution. Its
    # signature is valid for the validator and the new seat can be derived.
    votes = {uint(vote, 40): vote}
    for proof in (signed, packet(caps, "reject, reason: invalid aggregate signature")):
        require(proof[8:48] == vote[:40] and uint(proof, 0) in members, "wrong sync fixture")
        individual = proof[8:48] + proof[:8] + proof[57:153]
        require(votes.setdefault(uint(proof, 0), individual) == individual, "conflicting fixture vote")
    require(len(votes) >= 2, "expected independent participants")
    path = work / "votes.ssz"
    cmd = [*common, FLAG, path]
    query = f"?subcommittee_index={subnet}&beacon_block_root={head}&slot=127"
    with serve(common) as port:
        request(port, query, 404, route=ROUTE)
    path.write_bytes(votes[uint(signed, 0)])
    with serve(cmd) as port:
        path.write_bytes(b"")
        if fork == "altair":
            obj, size = request(port, query, route=ROUTE)
            require(obj == {"data": dict(slot="127", subcommittee_index=str(subnet),
                                         beacon_block_root=head, aggregation_bits=hexstr(signed[56:57]),
                                         signature=hexstr(signed[57:153]))},
                    "contribution differs from the independent signed proof")
            require(request(port, query, method="HEAD", route=ROUTE) == size, "wrong HEAD size")
            request(port, query, 406, accept=SSZ, route=ROUTE)
        else:
            request(port, query, 503, route=ROUTE)
        for other in (query.replace(head, root(bytes(32))), query.replace("slot=127", "slot=126")):
            request(port, other, 404, route=ROUTE)
        for bad in ("", "?slot=127", query.replace(head, "0x11"), query.replace("slot=127", "slot=-1"),
                    query.replace(f"index={subnet}", "index=4"), query + "&slot=127", query + "&",
                    query + "&subcommittee_index=0", query + "&beacon_block_root=" + head,
                    query + "&committee_index=1", query.replace("slot=127", "slot=18446744073709551616")):
            request(port, bad, 400, route=ROUTE)
        request(port, query, 405, method="POST", route=ROUTE)
    with serve(cmd) as port:
        request(port, query, 404, route=ROUTE)
    answers = {}
    for order in (list(votes.values()), list(reversed(votes.values()))):
        path.write_bytes(b"".join(order))
        with serve(cmd) as port:
            for sub in range(4):
                q = f"?slot=127&beacon_block_root={head}&subcommittee_index={sub}"
                keys = members[8*sub:8*sub+8]
                bits = sum(1 << i for i, idx in enumerate(keys) if idx in votes)
                status = 404 if not bits else 200 if fork == "altair" else 503
                obj, _ = request(port, q, status, route=ROUTE)
                if status == 200:
                    data = obj["data"]
                    require(data["aggregation_bits"] == hexstr(bytes([bits]))
                            and data["subcommittee_index"] == str(sub)
                            and data["slot"] == "127" and data["beacon_block_root"] == head
                            and len(data["signature"]) == 194 and answers.setdefault(sub, obj) == obj,
                            "wrong sync aggregate or order-dependent response")
    # Signature swapping can preserve an aggregate while invalidating its inputs.
    a, b = list(votes.values())[:2]
    outside = next(i for i in range(64) if i not in members)
    for data, error in ((a[:48] + b[48:] + b[:48] + a[48:], "invalid BLS signature"),
                        (a * 2, "duplicate sync message"),
                        (a[:40] + outside.to_bytes(8, "little") + a[48:], "not on sync committee"),
                        (bytes(8) + a[8:], "does not match checkpoint"),
                        (a[:8] + bytes(32) + a[40:], "does not match checkpoint"),
                        (a[:-1], "invalid operation pool length"),
                        (a * 1025, "invalid operation pool length")):
        path.write_bytes(data)
        reject(cmd, error)
    reject([*cmd, "--follow-source", "http://127.0.0.1:1"], "operation pools conflict")
    print(f"{fork} verified {len(votes)} signed sync messages, rotation, query and import checks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("vectors", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        for fork in FORKS:
            check(args.build, args.vectors, fork, tmp)
        for fork in ("phase0", "izar"):
            path = fixture(args.vectors / "minimal" / fork / "networking", "proposer_slashing", "valid")
            block, = path.glob("block_*.ssz_snappy")
            reject([args.build / "beacon-rest", "--port", "0", "--config", path / "config.yaml",
                    "--state-root", root(message(block)[48:80]), path / "state.ssz_snappy",
                    FLAG, tmp / "votes.ssz"], "sync messages require Altair through Heze")
