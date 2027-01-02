#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify signed exits and variable-length slashing pools on minimal checkpoints."""
import argparse
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import subprocess
import tempfile

from branch_bids_gossip import chunks, fields, pair, tree
from branch_slashing_gossip import GENESIS, GROUP_SHA, message, pinned, root, uncompressed
from orbit import require
from rest_block_rewards import request, serve
from rest_operation_pool import EVIDENCE, EXIT, hexstr, reject, row as operation_row, submission
from rest_rewards import JSON, SSZ, uint

EXITS = "/eth/v1/beacon/pool/voluntary_exits"
SLASHINGS = "/eth/v2/beacon/pool/attester_slashings"
EXIT_FLAG = "--pool-voluntary-exits"
SLASHING_FLAG = "--pool-attester-slashings"
EXIT_PINS = {
    "valid": "8ced3e20aa2e3a0b95c08fbf71385a458e8c43c6d7ac6ffd296e0c372fad8369",
    "valid_previous_epoch": "d777825535008e924dda3c5a57021290e10127ef5aad69b830c4fd3368d0736b",
    "reject_deneb_signature": "efd4bc7d6bb96ec39cb2d23f24d2f49dac1dc2027bcecec4ba4787e6c4933682",
    "reject_invalid_signature": "b0b5a33550523740fe976db505127150c4c25a65db3152d4eaf25728abebaab4",
    "ignore_epoch_in_future": "790017ac219f44427e3605039da7b3cd1e1ed6ed1c5f6bfd054658f022f93edb",
}


def offset(n):
    return n.to_bytes(4, "little")


def variable_list(items):
    start = 4 * len(items)
    heads = []
    for item in items:
        heads.append(offset(start))
        start += len(item)
    return b"".join(heads + items)


def indexed(raw, izar):
    # AttestationData occupies 128 bytes after the offset to attesting_indices.
    begin = uint(raw, 0, 4)
    end = uint(raw, 132, 4) if izar else len(raw)
    require(begin == (136 if izar else 228) and begin < end <= len(raw) and not (end - begin) % 8,
            "bad indexed attestation layout")

    def checkpoint(at):
        return {"epoch": str(uint(raw, at)), "root": root(raw[at + 8:at + 40])}

    indices = [str(uint(raw, i)) for i in range(begin, end, 8)]
    answer = {"attesting_indices": indices,
              "data": {"slot": str(uint(raw, 4)), "index": str(uint(raw, 12)),
                       "beacon_block_root": root(raw[20:52]), "source": checkpoint(52),
                       "target": checkpoint(92)}}
    if izar:
        require(len(raw) - end == len(indices) * 2264, "wrong XMSS witness count")
        answer["pq_signatures"] = [hexstr(raw[i:i + 2264]) for i in range(end, len(raw), 2264)]
    else:
        answer["signature"] = hexstr(raw[132:228])
    return answer


def slashing(raw, fork):
    start, middle = uint(raw, 0, 4), uint(raw, 4, 4)
    require(start == 8 and start < middle < len(raw), "bad attester slashing layout")
    return {"attestation_1": indexed(raw[start:middle], fork == "izar"),
            "attestation_2": indexed(raw[middle:], fork == "izar")}


def check_response(cmd, path, route, rows, version=None):
    with serve(cmd) as port:
        path.write_bytes(b"")
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", route, headers={"Accept": JSON})
            resp = conn.getresponse()
            raw = resp.read()
            expected = {"data": rows}
            if version:
                expected["version"] = version
            require(resp.status == 200 and resp.headers.get_content_type() == JSON
                    and resp.getheader("Eth-Consensus-Version") == version
                    and json.loads(raw) == expected, f"wrong {route} response {raw[:120]}")
        finally:
            conn.close()
        require(request(port, "", method="HEAD", route=route) == len(raw), "wrong HEAD length")
        request(port, "?slot=0", 400, route=route)
        request(port, "", 405, method="POST", route=route)
        request(port, "", 406, accept=SSZ, route=route)


def slashings(build, vectors, work, fork):
    group = vectors / "minimal" / fork / "networking/gossip_attester_slashing/pyspec_tests"
    folders = sorted(group.glob("gossip_attester_slashing__*"))
    files = [p for folder in folders
             for p in (folder / "meta.yaml", folder / "config.yaml", *folder.glob("*.ssz_snappy"))]
    require(pinned(files, group) == GROUP_SHA[fork], f"changed {fork} slashing fixtures")
    path = work / "slashings.ssz"
    for folder in folders:
        block, = folder.glob("block_*.ssz_snappy")
        trusted = root(message(block)[48:80])
        common = [build / "beacon-rest", "--config", folder / "config.yaml", "--port", "0",
                  "--state-root", trusted, folder / "state.ssz_snappy"]
        # Several rejected cases change the registry at genesis. Check that the
        # checkpoint alone opens, so an unrelated state failure cannot pass.
        with serve(common) as port:
            request(port, "", 404, route=SLASHINGS)
        cmd = [*common, SLASHING_FLAG, path]
        meta = (folder / "meta.yaml").read_text()
        packets = re.findall(r"message:\s+(attester_slashing_0x[0-9a-f]{64}),\s+expected: (\w+)", meta)
        require(packets and len(packets) == meta.count("expected:"), "wrong packet sequence")
        items = [uncompressed((folder / f"{stem}.ssz_snappy").read_bytes()) for stem, _ in packets]
        path.write_bytes(variable_list(items))
        case = folder.name.partition("__")[2]
        if packets[-1][1] != "valid":
            reason = {"ignore_already_seen": "redundant attester slashing",
                      "ignore_valid": "attester slashings disabled",
                      "ignore_not_slashable_data": "attester slashings disabled",
                      "reject_too_many_signatures": "too many attester slashing signatures",
                      "reject_no_slashable_validators": "nobody can be slashed"}.get(case, "beacon-rest ")
            reject(cmd, reason)
            continue
        require(trusted == GENESIS[fork] and case == "valid", "unexpected valid slashing")
        check_response(cmd, path, SLASHINGS, [slashing(item, fork) for item in items], fork)
        check_response(cmd, path, SLASHINGS, [], fork)
        submission(common, work, fork, EVIDENCE, slashing(items[0], fork), path)
        reject([*cmd, "--follow-source", "http://127.0.0.1:1"], "operation pools conflict")
        if fork == "izar":
            reject([*common, EXIT_FLAG, path], "voluntary exits unavailable from Izar")
        for bad in (offset(0), offset(5) + b"x", offset(8) + offset(8), offset(8) + offset(100)):
            path.write_bytes(bad)
            reject(cmd, "invalid operation pool offsets")
        path.write_bytes(offset(4100) + bytes(4096))
        reject(cmd, "invalid operation pool length")
    print(f"{fork} checked all {len(folders)} signed slashing timelines and invalid offset tables")
    return group / "gossip_attester_slashing__valid"


def exits(build, vectors, work, genesis):
    # The exit gossip fixtures set the slot directly. Start from the same
    # validator registry and actually advance to epoch 64 to populate history.
    config = genesis / "config.yaml"
    state = work / "advanced.ssz"
    log = subprocess.check_output([build / "beacon", "slots", "--config", config,
                                   "--state-root", GENESIS["fulu"], "--out", state,
                                   genesis / "state.ssz_snappy", "512"], text=True, timeout=90)
    trusted, = re.findall(r"^state_root (0x[0-9a-f]{64})$", log, re.M)
    path = work / "exits.ssz"
    common = [build / "beacon-rest", "--config", config, "--port", "0", "--state-root", trusted, state]
    cmd = [*common, EXIT_FLAG, path]
    with serve(common) as port:
        request(port, "", 404, route=EXITS)
    group = vectors / "minimal/fulu/networking/gossip_voluntary_exit/pyspec_tests"
    signed = {}
    for case, digest in EXIT_PINS.items():
        folder = group / ("gossip_voluntary_exit__" + case)
        raw = uncompressed((folder / f"voluntary_exit_0x{digest}.ssz_snappy").read_bytes())
        require(len(raw) == 112 and pair(tree(fields(raw[:16], 8, 8)), chunks(raw[16:])).hex() == digest,
                "wrong signed exit")
        path.write_bytes(raw)
        signed[case] = raw
        if case.startswith("valid"):
            check_response(cmd, path, EXITS, [operation_row("fulu", EXIT, raw)])
            path.write_bytes(raw * 2)
            reject(cmd, "duplicate validator in operation pool")
        elif case.startswith("reject"):
            reject(cmd, "invalid BLS signature")
        else:
            reject(cmd, "an exit isn't valid yet")
    path.write_bytes(b"")
    check_response(cmd, path, EXITS, [])
    reject([*cmd, "--follow-source", "http://127.0.0.1:1"], "operation pools conflict")
    invalid = [operation_row("fulu", EXIT, raw) for key, raw in signed.items() if not key.startswith("valid")]
    submission(common, work, "fulu", EXIT, signed["valid"], path, invalid)
    submission(common, work, "fulu", EXIT, signed["valid_previous_epoch"], path, invalid)
    print(f"Fulu verified {len(EXIT_PINS)} signed exit fixtures at slot 512")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("vectors", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        genesis = slashings(args.build, args.vectors, Path(tmp), "fulu")
        slashings(args.build, args.vectors, Path(tmp), "izar")
        exits(args.build, args.vectors, Path(tmp), genesis)
