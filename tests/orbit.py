#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare authenticated beacon payloads with eth-cpp's isolated Orbit replay."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

CONFIG = "https://config.orb-devnet-1.ethpandaops.io/cl"
BEACON = "https://beacon.orb-devnet-1.ethpandaops.io/eth"
CONFIG_SHA = "a96e822be5a771d7141a6998a7c622cfdfeb6574c208f5d94a343c99f2c10641"
GENESIS_SHA = "40bec00c22f7df5c2276b15beace254bc6b29c0b2367ddeeb410a8760d555d39"
GENESIS = "0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8"
HEAD = "0x654a056134943ff08e0db93963264821bba8a360a024a047e9c9683e29856fc8"
STATE = "0x560a723151d0abe59e2b644c7d69a1807dbb1e49a186062fed63773e4b24615e"
STATE_SHA = "d61035ebcd2e680825d88af9786d353a1d3286b5b44e468917d510749590739e"
EL_GENESIS = "0x71bcf39917c62c8e80f6c63101812fa44dec06ce0482c1c48d8b63ab1d104eb6"
EL_HASHES = "32dfb6fc1acfca35d683dd2452e5d527bef11d4f8ca734b054d4552de92ef96c"
# Fixed finalized range. Omit only known missed slots, never an arbitrary HTTP error.
SLOTS = sorted(set(range(1, 193)) - {22, 25, 50, 51, 53, 57, 87, 94, 98, 126, 131, 132, 153, 159, 176})
# The block at 134 builds on the block at 133 but on the payload of 130.
PAYLOADS = [slot for slot in SLOTS if slot != 133]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fetch(item):
    url, path = item
    if path.exists():
        return
    binary = path.suffix == ".ssz"
    accept = "application/octet-stream" if binary else "*/*"
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        subprocess.run(["curl", "-fsSL", "--retry", "3", "--max-time", "75",
                        "--max-filesize", "33554432", "-H", "Accept: " + accept,
                        url, "-o", tmp], check=True)
        require(tmp.stat().st_size > 0, f"empty file from {url}")
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def capture(cache, offline):
    for name in ("cl", "blocks", "envelopes"):
        (cache / name).mkdir(exist_ok=True, parents=True)
    config = cache / "cl/config.yaml"
    genesis = cache / "cl/genesis.ssz"
    if not offline:
        header = json.loads(subprocess.check_output(
            ["curl", "-fsSL", "--retry", "3", "--max-time", "45", BEACON + "/v1/beacon/headers/192"]))
        require(header["finalized"] and not header["execution_optimistic"] and
                header["data"]["canonical"] and header["data"]["root"] == HEAD and
                header["data"]["header"]["message"]["state_root"] == STATE, "public anchor mismatch")
        fetch((CONFIG + "/config.yaml", config))
        fetch((CONFIG + "/genesis.ssz", genesis))
    require(sha256(config.read_bytes()).hexdigest() == CONFIG_SHA, "wrong Orbit config")
    require(sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orbit genesis")
    blocks = [cache / "blocks" / f"{slot}.ssz" for slot in SLOTS]
    if not offline:
        files = [(f"{BEACON}/v2/beacon/blocks/{slot}", path) for slot, path in zip(SLOTS, blocks)]
        files += [(f"{BEACON}/v1/beacon/execution_payload_envelopes/{slot}",
                   cache / "envelopes" / f"{slot}.ssz") for slot in PAYLOADS]
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(fetch, files))
    return config, genesis, blocks


def replay(args, tmp):
    cache = args.cache
    config, genesis, blocks = capture(cache, args.offline)
    dest = tmp / "verified.ssz"
    base = [args.beacon, "blocks", "--config", config, "--threads", str(args.jobs), "--quiet",
            "--trace-payloads", "--out", dest]
    cmd = base + ["--payload-dir", cache / "envelopes", "--state-root", GENESIS, genesis]
    output = subprocess.check_output(cmd + blocks, text=True)
    require(f"block_root {HEAD}\n" in output and f"state_root {STATE}\n" in output and
            "blocks 177 envelopes 176 engine unchecked" in output and "finalized_epoch 4 " in output,
            "wrong beacon replay result")
    require(sha256(dest.read_bytes()).hexdigest() == STATE_SHA, "checkpoint bytes differ")
    rows = [line.split() for line in output.splitlines() if line.startswith("payload ")]
    require([int(row[1]) for row in rows] == PAYLOADS, "payload slot mismatch")
    # Restart from a committed epoch boundary and compare the entire post-state.
    mid = tmp / "mid.ssz"
    pivot = SLOTS.index(96) + 1
    first = cmd.copy()
    first[first.index(dest)] = mid
    subprocess.run(first + blocks[:pivot], check=True, stdout=subprocess.DEVNULL)
    resume = base + ["--payload-dir", cache / "envelopes", "--state-root",
                     "0x359ce1212bec3447212267852e22b5122b07c19f44c8b7eb5caf09e11c84776a", mid]
    subprocess.run(resume + blocks[pivot:], check=True, stdout=subprocess.DEVNULL)
    require(sha256(dest.read_bytes()).hexdigest() == STATE_SHA, "restart changed checkpoint bytes")
    # The VRF reveal starts at the first byte of the block body.
    block = blocks[0].read_bytes()
    start = int.from_bytes(block[:4], "little")
    body = start + int.from_bytes(block[start + 80:start + 84], "little")
    # Failures must leave the last good checkpoint unchanged.
    for label, path, offset, message in [
            ("block", blocks[0], 4, "invalid XMSS signature"),
            ("randao", blocks[0], body, "invalid RANDAO proof"),
            ("envelope", cache / "envelopes/1.ssz", 4, "invalid XMSS signature"),
            ("offset", blocks[0], 0, "block slot out of replay range")]:
        data = bytearray(path.read_bytes())
        data[offset] ^= 1
        bad = tmp / "1.ssz"
        bad.write_bytes(data)
        trial = cmd + [bad]
        if label == "envelope":
            trial = base + ["--payload-dir", tmp, "--state-root", GENESIS, genesis, blocks[0]]
        result = subprocess.run(trial, capture_output=True, text=True)
        require(result.returncode == 1 and message in result.stderr, f"{label} rejection failed")
        require(sha256(dest.read_bytes()).hexdigest() == STATE_SHA, "failure replaced checkpoint")
    print("177 signed blocks, 176 envelopes, restart and four rejection checks, verified slot 192", flush=True)
    return rows


def compare(args, rows):
    folder = args.cache / "execution"
    cmd = [sys.executable, args.eth_cpp / "tools/orbit.py", args.eth_cpp / "build/eth-cpp",
           "--to", str(len(PAYLOADS)), "--jobs", str(args.jobs), "--cache", folder]
    if args.offline:
        cmd.append("--offline")
    output = subprocess.check_output(cmd, text=True)
    results = [line.split() for line in output.splitlines()]
    require(len(results) == len(PAYLOADS) + 1 and results[0][:3] == ["0", EL_GENESIS, "matched,"],
            "execution replay length or genesis mismatch")
    digest = sha256(bytes.fromhex(EL_GENESIS[2:]))
    txs = gas = 0
    previous = EL_GENESIS
    for height, row in enumerate(rows, 1):
        _, slot, number, block_hash, parent, state, count, used = row
        result = results[height]
        block = json.loads((folder / "blocks" / f"{height:06d}.json").read_bytes())
        require(int(number) == height == int(block["number"], 16) and
                result[:3] == [number, block_hash, "matched,"] and
                int(block["slotNumber"], 16) == int(slot) and block_hash == block["hash"] and
                previous == parent == block["parentHash"] and state == block["stateRoot"] and
                int(count) == len(block["transactions"]) == int(result[3]) and
                int(used) == int(block["gasUsed"], 16) == int(result[5]),
                f"CL/EL mismatch at slot {slot}, execution height {height}")
        txs += int(count)
        gas += int(used)
        previous = block_hash
        digest.update(bytes.fromhex(block_hash[2:]))
    require(digest.hexdigest() == EL_HASHES, "unexpected execution chain")
    print(f"Matched {len(rows)} execution payloads, {txs} transactions, {gas} gas. Tip {previous}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("beacon", type=Path)
    p.add_argument("eth_cpp", type=Path, help="eth-cpp checkout with build/eth-cpp and tools/orbit.py")
    p.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    p.add_argument("--offline", action="store_true")
    p.add_argument("--jobs", type=int, default=4)
    args = p.parse_args()
    if not 1 <= args.jobs <= 64:
        p.error("--jobs must be in 1..64")
    with tempfile.TemporaryDirectory() as tmp:
        compare(args, replay(args, Path(tmp)))


if __name__ == "__main__":
    main()
