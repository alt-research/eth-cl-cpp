#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed sync messages at a missed slot just before committee rotation."""
import argparse
from http.client import HTTPConnection
from http.server import HTTPServer
import json
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from branch_bids_gossip import chunks, fields, tree
from branch_slashing_gossip import message, root, uncompressed
from orbit import require
from rest_block_rewards import request, serve
from rest_operation_pool import hexstr, reject
from rest_rewards import JSON, SSZ, uint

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


def signed_row(raw):
    vote = dict(slot=str(uint(raw, 8)), beacon_block_root=root(raw[16:48]),
                subcommittee_index=str(uint(raw, 48)), aggregation_bits=hexstr(raw[56:57]),
                signature=hexstr(raw[57:153]))
    message = dict(aggregator_index=str(uint(raw, 0)), selection_proof=hexstr(raw[153:249]),
                   contribution=vote)
    return dict(message=message, signature=hexstr(raw[249:]))


def submission(build, work, common, state, votes, outside, answers, signed, old):
    from rest_selections import Middleware

    path = "/eth/v1/beacon/pool/sync_committees"
    proofs = "/eth/v1/validator/contribution_and_proofs"
    proof = signed_row(signed)
    rows = [dict(slot="127", beacon_block_root=root(vote[8:40]), validator_index=str(idx),
                 signature=hexstr(vote[48:])) for idx, vote in votes.items()]
    first, second = rows[:2]

    def send(batch, expected=200, method="POST", suffix="", route=path, **headers):
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            body = batch if isinstance(batch, bytes) else json.dumps(batch).encode()
            conn.request(method, route + suffix, body, {"Content-Type": JSON, "X-Local": "private", **headers})
            reply = conn.getresponse()
            raw = reply.read()
            require(reply.status == expected, f"got {reply.status}, expected {expected}: {raw[:120]}")
            if method == "GET":
                require(reply.getheader("Allow") == "POST", "wrong sync message method gate")
            return json.loads(raw) if raw else None
        finally:
            conn.close()

    def contribution(subnet, code=200):
        query = f"?subcommittee_index={subnet}&beacon_block_root={first['beacon_block_root']}&slot=127"
        return request(port, query, code, route=ROUTE)[0]

    # Only alter the disposable checkpoint's time origin and slot duration.
    # The missed slot still refers to the same signed block and committee.
    config, live = work / "clock.yaml", work / "clock.ssz"
    lines = common[2].read_text().splitlines()
    config.write_text("\n".join(s for s in lines if not s.startswith("SLOT_DURATION_MS:"))
                      + "\nSLOT_DURATION_MS: 60000\n")
    live.write_bytes((int(time.time()) - 60 * 127).to_bytes(8, "little") + state[8:])
    report = subprocess.check_output([build / "beacon", "state", "--config", config, live],
                                     text=True, timeout=20)
    trusted, = re.findall(r"^state_root (0x[0-9a-f]{64})$", report, re.M)
    command = [common[0], "--config", config, "--port", "0", "--state-root", trusted, live]
    with serve(command) as port:
        send(rows, 501)
        send([proof], 501, route=proofs)
    with HTTPServer(("127.0.0.1", 0), Middleware) as publisher:
        flag = ["--sync-publisher-port", str(publisher.server_port)]
        publisher.calls, publisher.code, publisher.result = [], 200, {}
        thread = threading.Thread(target=publisher.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            with serve([*common, *flag]) as port:
                send(rows, 503)
                send([proof], 503, route=proofs)
            with serve([*command, *flag]) as port:
                send(b"", 405, method="GET")
                send(rows, 403, Origin="null")
                send(rows, 415, **{"Content-Type": SSZ})
                send(rows, 400, suffix="?other=1")
                send([], 200)
                send([{}] * 513, 413)
                send(json.dumps(rows).replace('"slot":', '"slot":"127","slot":').encode(), 400)
                bad = [dict(first, signature=second["signature"]), dict(second, signature=first["signature"]),
                       dict(first, validator_index=str(outside)), dict(first, slot="126"),
                       dict(first, beacon_block_root=root(bytes(32))), dict(first, signature="0x00"),
                       dict(first, slot=127), dict(first, extra=True)]
                errors = send(bad, 400)
                require([e["index"] for e in errors["failures"] if e["message"]] == list(range(len(bad)))
                        and not publisher.calls, "invalid rows reached publisher or lost failure indices")
                for code in (307, 400, 500):
                    publisher.code = code
                    send([first], 500)
                    for sub in answers:
                        contribution(sub, 404)
                require(publisher.calls == [(path, JSON, None, [first])] * 3, "unexpected publish retry")
                publisher.code = 200
                errors = send([first, bad[2], first], 400)
                require([e["index"] for e in errors["failures"]] == [1], "lost mixed batch error")
                send(rows)
                send(rows[::-1])
                require(publisher.calls[3:] == [(path, JSON, None, [first]), (path, JSON, None, rows[1:])],
                        "duplicate publication, leaked caller headers or lost valid signatures")
                for sub, expected in answers.items():
                    require(contribution(sub) == expected, "submitted contribution differs from signed import")
                publisher.calls.clear()
                send(b"", 405, method="GET", route=proofs)
                send([proof], 403, Origin="null", route=proofs)
                send([proof], 415, route=proofs, **{"Content-Type": SSZ})
                send([proof], 400, suffix="?other=1", route=proofs)
                send([], route=proofs)
                send([{}] * 513, 413, route=proofs)
                for key in ("message", "aggregator_index", "slot"):
                    duplicate = json.dumps([proof]).replace(f'"{key}":', f'"{key}":null,"{key}":')
                    send(duplicate.encode(), 400, route=proofs)
                msg = proof["message"]
                vote = msg["contribution"]

                def change(**fields):
                    return dict(proof, message=dict(msg, contribution=dict(vote, **fields)))

                invalid = [signed_row(old), dict(proof, signature=vote["signature"]),
                           dict(proof, message=dict(msg, selection_proof=vote["signature"])),
                           dict(proof, message=dict(msg, aggregator_index=str(outside))),
                           change(slot="126"), change(slot=127), change(subcommittee_index="4"),
                           change(beacon_block_root=root(bytes(32))), change(aggregation_bits="0x00"),
                           change(aggregation_bits="0x0001"), change(extra=True), dict(proof, extra=True)]
                errors = send(invalid, 400, route=proofs)
                failures = errors["failures"]
                require([e["index"] for e in failures] == list(range(len(invalid))) and not publisher.calls,
                        "lost contribution error indices or published malformed proofs")
                require([e["message"] for e in failures[:3]] ==
                        ["invalid aggregate sync signature", "invalid contribution proof signature",
                         "invalid sync selection proof"], "wrong signature verification stage")
                publisher.code = 307
                send([proof], 500, route=proofs)
                publisher.code = 200
                errors = send([invalid[0], proof, proof, invalid[1]], 400, route=proofs)
                require([e["index"] for e in errors["failures"]] == [0, 3], "wrong mixed batch errors")
                send([proof], route=proofs)
                require(publisher.calls == [(proofs, JSON, None, [proof])] * 2,
                        "lost contribution on retry, redirect or duplicate publication")
                for sub, expected in answers.items():
                    require(contribution(sub) == expected, "proof changed the independent message pool")
        finally:
            publisher.shutdown()
            thread.join(timeout=5)
    print("Checked signed sync submissions, indexed failures, acknowledgment and contribution readback")
    print("Checked signed contribution and proofs, committee rotation, three signature checks and retries")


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
    old = packet(caps, "reject, reason: invalid aggregate signature")
    for proof in (signed, old):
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
    if fork == "altair":
        submission(build, work, common, raw, votes, outside, answers, signed, old)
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
