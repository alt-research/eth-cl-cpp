#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check read-only operation pools against signed Fulu and Izar networking vectors."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import tempfile

from branch_operations_gossip import GROUPS, diagnostic
from branch_slashing_gossip import GENESIS, message, pinned, root, uncompressed
from orbit import require
from rest_block_rewards import request, serve
from rest_rewards import SSZ, uint

SLASHING, CHANGE = "proposer_slashing", "bls_to_execution_change"
FLAGS = {SLASHING: "--pool-proposer-slashings", CHANGE: "--pool-bls-changes"}
ROUTES = {name: "/eth/v1/beacon/pool/" + name + "s" for name in FLAGS}


def hexstr(raw):
    return "0x" + raw.hex()


def row(fork, name, raw):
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
