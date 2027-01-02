#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check operation imports and submissions with signed Fulu and Izar vectors."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import HTTPServer
import json
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from branch_operations_gossip import GROUPS, diagnostic
from branch_slashing_gossip import GENESIS, message, pinned, root, uncompressed
from orbit import require
from rest_block_rewards import request, serve
from rest_rewards import JSON, SSZ, uint

SLASHING, CHANGE, EXIT = "proposer_slashing", "bls_to_execution_change", "voluntary_exit"
FLAGS = {SLASHING: "--pool-proposer-slashings", CHANGE: "--pool-bls-changes", EXIT: "--pool-voluntary-exits"}
ROUTES = {name: "/eth/v1/beacon/pool/" + name + "s" for name in FLAGS}
EVIDENCE = "attester_slashing"
FLAGS[EVIDENCE] = "--pool-attester-slashings"
ROUTES[EVIDENCE] = "/eth/v2/beacon/pool/attester_slashings"


def hexstr(raw):
    return "0x" + raw.hex()


def row(fork, name, raw):
    if name == EXIT:
        require(fork == "fulu" and len(raw) == 112, "wrong exit width")
        return {"message": {"epoch": str(uint(raw, 0)), "validator_index": str(uint(raw, 8))},
                "signature": hexstr(raw[16:])}
    if name == CHANGE:
        require(fork == "fulu" and len(raw) == 172, "wrong BLS change width")
        return {"message": {"validator_index": str(uint(raw, 0)), "from_bls_pubkey": hexstr(raw[8:56]),
                            "to_execution_address": hexstr(raw[56:76])},
                "signature": hexstr(raw[76:])}
    izar = fork == "izar"
    width = 112 + (2264 if izar else 96)
    require(len(raw) == width * 2, "wrong proposer slashing width")

    def header(buf):
        return {"message": {"slot": str(uint(buf, 0)), "proposer_index": str(uint(buf, 8)),
                            "parent_root": root(buf[16:48]), "state_root": root(buf[48:80]),
                            "body_root": root(buf[80:112])},
                ("pq_signature" if izar else "signature"): hexstr(buf[112:])}

    return {"signed_header_1": header(raw[:width]), "signed_header_2": header(raw[width:])}


def reject(cmd, why):
    result = subprocess.run(cmd, text=True, capture_output=True, timeout=20)
    require(result.returncode == 1 and not result.stdout and why in result.stderr, result)


def fixtures(binary, vectors, work, fork, name):
    prefix = "gossip_" + name
    group = vectors / "minimal" / fork / "networking" / prefix / "pyspec_tests"
    folders = sorted(group.glob(prefix + "__*"))
    paths = [p for folder in folders
             for p in (folder / "meta.yaml", folder / "config.yaml", *folder.glob("*.ssz_snappy"))]
    require(pinned(paths, group) == GROUPS[fork, name], f"changed inputs in {group}")
    path = work / f"{fork}-{name}.ssz"
    valid = None
    for folder in folders:
        case = folder.name.split("__", 1)[1]
        block, = folder.glob("block_*.ssz_snappy")
        trusted = root(message(block)[48:80])
        common = [binary, "--config", folder / "config.yaml", "--port", "0", "--state-root", trusted,
                  folder / "state.ssz_snappy"]
        meta = (folder / "meta.yaml").read_text()
        packets = re.findall(r"message:\s+(\w+_0x[0-9a-f]{64}),\s+expected: (valid|ignore|reject)\b", meta)
        require(packets and len(packets) == meta.count("expected:"), f"unknown packet format {folder}")
        raw = b"".join(uncompressed((folder / f"{stem}.ssz_snappy").read_bytes()) for stem, _ in packets)
        path.write_bytes(raw)
        cmd = [*common, FLAGS[name], path]
        verdict = packets[-1][1]
        if verdict == "valid":
            require(trusted == GENESIS[fork] and case == "valid", "unexpected valid fixture")
            valid = common, path, raw
        elif verdict == "ignore":
            require(case == "ignore_already_seen", "unexpected ignored fixture")
            reject(cmd, "duplicate validator in operation pool")
        else:
            reject(cmd, diagnostic(fork, name, case, verdict, 0))
    require(valid, "missing valid fixture")
    print(f"{fork} {name} checked {len(folders) - 1} rejected or duplicate imports")
    return valid


def change_batch(send, relay, port, valid):
    path = ROUTES[CHANGE]
    msg = valid["message"]
    changed = dict(valid, message=dict(msg, to_execution_address="0x" + "ff" * 20))
    if changed == valid:
        changed["message"]["to_execution_address"] = "0x" + "00" * 20
    invalid = dict(valid, signature="0x" + "00" * 96)
    for key in ("message", "signature", "validator_index", "from_bls_pubkey", "to_execution_address"):
        duplicate = json.dumps([valid]).replace(f'"{key}":', f'"{key}":null,"{key}":')
        send(duplicate.encode(), 400)
    for body in (valid, b"[", b"[]\0", [[valid]]):
        send(body, 400)
    send([{}] * 513, 413)
    send([])
    malformed = [dict(msg, validator_index=value) for value in ("01", 0, "9999", str(2**64))]
    malformed += [dict(msg, to_execution_address="0x01"), dict(msg, from_bls_pubkey="0x" + "00" * 48),
                  dict(msg, from_bls_pubkey="0x" + "gg" * 48), dict(msg, extra=True)]
    bad = [invalid, changed, dict(valid, signature="0x01"), dict(valid, extra=True),
           *(dict(valid, message=message) for message in malformed)]
    result = send(bad, 400)
    require([item["index"] for item in result["failures"]] == list(range(len(bad))),
            "wrong BLS change errors")
    require(not relay.calls, "invalid BLS changes reached publisher")
    for code in (307, 400, 500):
        relay.code = code
        send([valid], 500)
        require(request(port, "", route=path)[0] == {"data": []}, "unacknowledged BLS change leaked")
    relay.code = 200
    normalized = dict(valid, signature="0x" + valid["signature"][2:].upper())
    result = send([invalid, normalized, valid, changed], 400)
    require(result["code"] == 400 and [item["index"] for item in result["failures"]] == [0, 3],
            "wrong mixed BLS change errors")
    send([valid])
    send([changed], 400)


def pending_partial(state, validator):
    # Minimal Fulu ends its fixed section with a consolidation offset
    # and 16 proposer indices. Both final variable queues start empty.
    fixed = uint(state, 176 + 128 * 32, 4)
    pos = fixed - 16 * 8 - 4
    require(uint(state, pos - 4, 4) == uint(state, pos, 4) == len(state), "unexpected withdrawal queues")
    partial = b"".join(n.to_bytes(8, "little") for n in (validator, 1, 65))
    return state[:pos] + (len(state) + len(partial)).to_bytes(4, "little") + state[pos + 4:] + partial


def submit_evidence(send, relay, fork, proof):
    send(proof, 400, version=None)
    send(proof, 400, version="deneb")
    send(proof, 400, **{"eth-consensus-version": fork})
    for key in ("attestation_1", "data", "target", "root", "attesting_indices"):
        duplicate = json.dumps(proof).replace(f'"{key}":', f'"{key}":null,"{key}":')
        send(duplicate.encode(), 400)
    first, second = proof["attestation_1"], proof["attestation_2"]
    data = second["data"]
    bad_signature = (dict(second, pq_signatures=["0x" + "00" * 2264] * len(second["attesting_indices"]))
                     if fork == "izar" else dict(second, signature="0x" + "00" * 96))
    for vote in (first, bad_signature, dict(second, extra=True), dict(second, attesting_indices=[]),
                 dict(second, attesting_indices=["0", "0"]), dict(second, attesting_indices=[0]),
                 dict(second, attesting_indices=["9999999"]), dict(second, attesting_indices=[["0"]]),
                 dict(second, data=dict(data, slot="01")), dict(second, data=dict(data, source={})),
                 dict(second, data=dict(data, beacon_block_root="0x01"))):
        send(dict(proof, attestation_2=vote), 400)
    send([proof], 400)
    send(json.dumps(proof).encode() + b"\0", 400)
    require(not relay.calls, "invalid attester slashing reached publisher")
    for code in (307, 400, 500):
        relay.code = code
        send(proof, 500)
    relay.code = 200
    send(proof)
    send(proof)
    send(dict(proof, attestation_2=bad_signature), 400)


def submission(common, work, fork, name, raw, pool, invalid_exits=()):
    from rest_selections import Middleware

    change_flag = "--bls-change-publisher-port"
    exit_flag = "--exit-publisher-port"
    flag = {CHANGE: change_flag, EXIT: exit_flag, SLASHING: "--slashing-publisher-port",
            EVIDENCE: "--attester-slashing-publisher-port"}[name]
    path = ROUTES[name]
    proof = raw if name == EVIDENCE else row(fork, name, raw)
    payload = [proof] if name == CHANGE else proof
    consensus = fork if name == EVIDENCE else None

    def send(obj, expected=200, suffix="", route=path, version=consensus, **headers):
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            if version is not None:
                headers["Eth-Consensus-Version"] = version
            conn.request("POST", route + suffix, body, {"Content-Type": JSON, "X-Local": "private", **headers})
            response = conn.getresponse()
            data = response.read()
            require(response.status == expected and (expected != 200 or not data),
                    f"{fork} {route} got {response.status} expected {expected}: {data[:120]}")
            return json.loads(data) if data else None
        finally:
            conn.close()

    # Keep fork versions, validators and the signed operations intact.
    # Move the clock origin of this disposable state into the current epoch.
    binary, config = common[0], common[2]
    state = common[-1].read_bytes()
    if name != EXIT:
        state = uncompressed(state)
    slot = uint(state, 40)
    require(slot == (512 if name == EXIT else 0), "unexpected operation checkpoint")
    current = work / f"{fork}-live.ssz"
    current.write_bytes((int(time.time()) - 1 - slot * 6).to_bytes(8, "little") + state[8:])

    def state_root(path):
        report = subprocess.check_output([binary.with_name("beacon"), "state", "--config", config, path],
                                         text=True, timeout=20)
        trusted, = re.findall(r"^state_root (0x[0-9a-f]{64})$", report, re.M)
        return trusted

    trusted = state_root(current)
    command = [*common[:-2], trusted, current]
    for value in ("0", "65536"):
        reject([*command, flag, value], "publisher port of 1..65535")
    reject([*command, flag, "1", FLAGS[name], pool], "conflicts with static")

    class Publisher(Middleware):
        def do_POST(self):
            # The previous version must remain available until acknowledgment.
            self.server.observed.append(request(port, "", route=path)[0])
            self.server.versions.append(self.headers.get_all("Eth-Consensus-Version"))
            super().do_POST()

    with HTTPServer(("127.0.0.1", 0), Publisher) as relay:
        relay.calls, relay.observed, relay.result = [], [], {}
        relay.versions = []
        publish = [flag, str(relay.server_port)]
        if fork == "izar":
            publish += [change_flag, str(relay.server_port), exit_flag, str(relay.server_port)]
        thread = threading.Thread(target=relay.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            with serve([*common, *publish]) as port:
                send(payload, 503)
            if name == EXIT:
                delayed = work / "pending.ssz"
                delayed.write_bytes(pending_partial(current.read_bytes(), int(proof["message"]["validator_index"])))
                with serve([*common[:-2], state_root(delayed), delayed, *publish]) as port:
                    send(proof, 400)
            with serve([*command, *publish]) as port:
                empty = {"data": []}
                if consensus:
                    empty["version"] = consensus
                if fork == "izar":
                    send([], 503, route=ROUTES[CHANGE])
                    send({}, 503, route=ROUTES[EXIT])
                require(request(port, "", route=path)[0] == empty, "initial operation pool not empty")
                send(payload, 403, Origin="null")
                send(payload, 415, **{"Content-Type": SSZ})
                send(payload, 400, suffix="?extra=1")
                limit = {CHANGE: 262144, EVIDENCE: 4 << 20}.get(name, 16384)
                send(b"", 413, **{"Content-Length": str(limit + 1)})
                if name == CHANGE:
                    change_batch(send, relay, port, proof)
                elif name == EVIDENCE:
                    submit_evidence(send, relay, fork, proof)
                elif name == EXIT:
                    msg = proof["message"]
                    for key in ("message", "signature", "epoch", "validator_index"):
                        duplicate = json.dumps(proof).replace(f'"{key}":', f'"{key}":null,"{key}":')
                        send(duplicate.encode(), 400)
                    for bad in ([proof], {}, dict(proof, extra=True), dict(proof, signature="0x01"),
                                dict(proof, message=dict(msg, epoch=0)), dict(proof, message=dict(msg, epoch="01")),
                                dict(proof, message=dict(msg, validator_index="9999")), *invalid_exits):
                        send(bad, 400)
                    require(not relay.calls, "invalid exit reached publisher")
                    for code in (307, 400, 500):
                        relay.code = code
                        send(proof, 500)
                    relay.code = 200
                    send(dict(proof, signature="0x" + proof["signature"][2:].upper()))
                    send(proof)
                    send(dict(proof, signature="0x" + "00" * 96), 400)
                else:
                    one, two = proof["signed_header_1"], proof["signed_header_2"]
                    signature = "pq_signature" if fork == "izar" else "signature"
                    for key in ("signed_header_1", "message", "proposer_index"):
                        duplicate = json.dumps(proof).replace(f'"{key}":', f'"{key}":null,"{key}":')
                        send(duplicate.encode(), 400)
                    wrong = dict(one, **{signature: two[signature]})
                    altered = [one, dict(two, message=dict(two["message"], proposer_index="9999")),
                               dict(two, message=dict(two["message"], slot="01")),
                               dict(two, message=dict(two["message"], slot=0)),
                               dict(two, message=dict(two["message"], slot="9999")),
                               dict(two, **{signature: one[signature]}),
                               dict(two, **{signature: "0x01"}), dict(two, extra=True)]
                    for bad in ([proof], {}, dict(proof, signed_header_1=wrong), dict(proof, extra=True),
                                *(dict(proof, signed_header_2=header) for header in altered)):
                        send(bad, 400)
                    require(not relay.calls, "invalid evidence reached publisher")
                    for code in (307, 400, 500):
                        relay.code = code
                        send(proof, 500)
                        require(request(port, "", route=path)[0] == empty, "unacknowledged slashing leaked")
                    relay.code = 200
                    send(proof)
                    send(proof)
                    send(dict(signed_header_1=two, signed_header_2=one))
                    send(dict(proof, signed_header_1=wrong), 400)
                require(relay.calls == [(path, JSON, None, payload)] * 4 and relay.observed == [empty] * 4
                        and relay.versions == [([consensus] if consensus else None)] * 4,
                        "unexpected publish, caller header leakage or premature pool update")
                data, size = request(port, "", route=path)
                require(data == dict(empty, data=[proof]), "wrong acknowledged operation")
                require(request(port, "", method="HEAD", route=path) == size, "wrong pool HEAD length")
                request(port, "", 406, accept=SSZ, route=path)
                request(port, "?extra=1", 400, route=path)
                root_response = request(port, "", route="/eth/v1/beacon/states/head/root")[0]
                require(root_response["data"]["root"] == trusted, "operation changed the checkpoint")
        finally:
            relay.shutdown()
            thread.join(timeout=5)
    print(f"{fork} verified signed {name}, indexed pool, publish retries and duplicate handling")


def check(binary, vectors, work, fork):
    items = {}
    for name in ([SLASHING, CHANGE] if fork == "fulu" else [SLASHING]):
        common, path, raw = fixtures(binary, vectors, work, fork, name)
        items[name] = path, raw
        path.write_bytes(raw[:-1])
        reject([*common, FLAGS[name], path], "invalid operation pool length")
        path.write_bytes(bytes((1 << 20) + 1))
        reject([*common, FLAGS[name], path], "bounded uncompressed")
        path.write_bytes(raw)
        reject([*common, FLAGS[name], path, "--follow-source", "http://127.0.0.1:1"],
               "operation pools conflict")
        submission(common, work, fork, name, raw, path)
        if fork == "izar":
            reject([*common, FLAGS[CHANGE], path], "BLS changes require Capella through Heze")
    cmd = [*common, *(flag for name, (path, _) in items.items() for flag in (FLAGS[name], path))]
    with serve(common) as port:
        for route in ROUTES.values():
            request(port, "", 404, route=route)
    with serve(cmd) as port:
        for path, _ in items.values():
            path.write_bytes(b"")
        for name, (_, raw) in items.items():
            route = ROUTES[name]
            expected = {"data": [row(fork, name, raw)]}
            with ThreadPoolExecutor(3) as pool:
                jobs = [pool.submit(request, port, "", route=route) for _ in range(6)]
                for job in jobs:
                    data, size = job.result()
                    require(data == expected, f"wrong pool data for {route}")
            require(request(port, "", method="HEAD", route=route) == size, "wrong HEAD length")
            request(port, "?slot=0", 400, route=route)
            request(port, "", 405, method="POST", route=route)
            request(port, "", 406, accept=SSZ, route=route)
    with serve(cmd) as port:
        for name in items:
            require(request(port, "", route=ROUTES[name])[0] == {"data": []}, "wrong empty pool")
    print(f"{fork} verified {len(items)} signed pools, immutable JSON, HEAD and empty imports")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("vectors", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        for fork in ("fulu", "izar"):
            check(args.binary, args.vectors, Path(tmp), fork)
