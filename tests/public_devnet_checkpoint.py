#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare the C++ client with a finalized public devnet checkpoint on demand."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from hegota_checkpoints import CONFIG as HEGOTA, ROOT
from orb2_checkpoint import CONFIG as ORB
from orbit import require

NETWORKS = {
    "orb-devnet-2": (ORB, "0x80aaec9d75ea1a408bb8a2c3c85d370c5582200dd3debfbf5e078d9749821063"),
    "hegota-devnet-1": (HEGOTA, "0xc0150c68bf2042cb73f8ece7fffa2e6f8c8cbdc9a6b835f8d7f5de7367e4ded5"),
}


def fetch(url, binary=False):
    limit = 96 << 20 if binary else 65536
    mime = "application/octet-stream" if binary else "application/json"
    response = subprocess.check_output(["curl", "-q", "-sS", "--max-time", "60", "--max-filesize",
                                        str(limit), "-H", "Accept: " + mime, "-w", "%{http_code}", url])
    raw, status = response[:-3], response[-3:]
    if status == b"404":
        raise FileNotFoundError(url)
    require(status == b"200", f"HTTP {status!r} from {url}")
    require(0 < len(raw) <= limit, "unexpected response length")
    return raw if binary else json.loads(raw)


def header(url, slot):
    obj = fetch(f"{url}/eth/v1/beacon/headers/{slot}")
    data = obj["data"]
    msg = data["header"]["message"]
    require(obj["finalized"] is True and obj["execution_optimistic"] is False and
            data["canonical"] is True and ROOT.fullmatch(data["root"]) and
            ROOT.fullmatch(msg["state_root"]), "unverified public header")
    n = int(msg["slot"])
    require(n >= 0 and (slot == "finalized" or n == slot), "wrong public slot")
    return n, data["root"], msg["state_root"]


def run(args, tmp):
    source = f"https://beacon.{args.network}.ethpandaops.io"
    digest, genesis = NETWORKS[args.network]
    require(sha256(args.config.read_bytes()).hexdigest() == digest, "wrong network configuration")
    require(fetch(source + "/eth/v1/beacon/genesis")["data"]["genesis_validators_root"] == genesis,
            "unexpected public network")
    end, block, state = header(source, "finalized")
    target = tmp / "target.ssz"
    expected = fetch(f"{source}/eth/v2/debug/beacon/states/{end}", True)
    common = ["--config", args.config, "--threads", "4", "--out", target]
    result = dict(network=args.network, slot=end, block_root=block, state_root=state,
                  engine_checked=False, finality_source=source)
    if args.network == "orb-devnet-2":
        anchor = tmp / "public.ssz"
        anchor.write_bytes(expected)
        cmd = ["state", *common, "--state-root", state, anchor]
        result.update(mode="checkpoint_only")
    else:
        require(args.setup is not None and end >= 32, "need a trusted setup and one finalized epoch")
        for slot in range(end - 32, end):
            try:
                start, _, root = header(source, slot)
                break
            except FileNotFoundError:
                continue
        else:
            raise ValueError("no canonical block in prior 32 slots")
        anchor = tmp / "start.ssz"
        anchor.write_bytes(fetch(f"{source}/eth/v2/debug/beacon/states/{start}", True))
        cmd = ["follow", *common, "--state-root", root, "--source", source, "--by-root",
               "--finalized-slot", str(end), "--require-columns", args.setup, "--recover-columns",
               "--prefetch-ancestry", "3", "--prefetch-envelopes", "2", "--prefetch-columns", "2", anchor]
        result.update(mode="signed_replay", start=start)
    log = subprocess.check_output([args.beacon.resolve(), *cmd], text=True, timeout=300)
    for key, value in [("state_root", state), ("block_root", block)]:
        require(f"{key} {value}" in log.splitlines(), f"wrong terminal {key}")
    require(target.read_bytes() == expected, "checkpoint bytes differ")
    if result["mode"] == "signed_replay":
        counts = re.search(r"^blocks (\d+) envelopes (\d+) engine unchecked$", log, re.M)
        require(counts and 0 < int(counts[1]) <= end - start, "missing replay summary")
        columns = re.findall(r"^verified_columns \d+ 0x[0-9a-f]{64} count (\d+) blobs (\d+)$", log, re.M)
        result.update(blocks=int(counts[1]), envelopes=int(counts[2]),
                      columns=sum(int(c) for c, _ in columns),
                      cell_proofs=sum(int(c) * int(b) for c, b in columns))
    print(json.dumps(dict(result, sha256=sha256(expected).hexdigest(),
                          beacon_sha256=sha256(args.beacon.read_bytes()).hexdigest())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("network", choices=NETWORKS)
    parser.add_argument("config", type=Path)
    parser.add_argument("--setup", type=Path)
    with TemporaryDirectory() as tmp:
        run(parser.parse_args(), Path(tmp))
