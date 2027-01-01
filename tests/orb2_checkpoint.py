#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify pinned ethPandaOps Orb devnet 2 genesis offline."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

CONFIG = "9378336caa5f5308201aafe9974c52101769a2aa1c6b766f7e4a5e922905517b"
GENESIS = "91e5928571b4981e13f0a14e68b77d7852349d2eb7001b07d356caad5f349c75"
STATE = "0xb27c8999c47c1188653c7c997e5a5433566220c638edf943d0de228c3515e56c"
BLOCK = "0xe17087df8e28e09683738c036ffb7ac7b9839826a07152a42edb53bb03d5200a"
EL_SPEC = "5de46c76dfba20c646c525ebca1ed778725db12410ecb1edb8cc403e3c50aac8"
EL_BLOCK = "0x74e07e53738298628622b93e4fcda6da1652115b66bd4ac71674ad230e3c21bc"


def run(beacon, network, execution=None):
    config, genesis = network / "config.yaml", network / "genesis.ssz"
    for path, expected in [(config, CONFIG), (genesis, GENESIS)]:
        if sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"unexpected Orb devnet 2 input {path}")
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "roundtrip.ssz"
        flags = ["--config", config, "--state-root", STATE, "--quiet"]
        result = subprocess.check_output([beacon, "state", *flags, "--out", output, genesis], text=True)
        for line in ["slot 0 fork izar validators 45216", f"state_root {STATE}", f"block_root {BLOCK}",
                     f"latest_block_hash {EL_BLOCK}"]:
            if line not in result.splitlines():
                raise ValueError(f"missing {line}")
        if output.read_bytes() != genesis.read_bytes():
            raise ValueError("Orb devnet 2 SSZ changed after round trip")
        print("Orb devnet 2 genesis matched both roots and round-tripped exactly")
        if execution:
            from types import SimpleNamespace
            from orbit_engine import server
            spec = network / "genesis.json"
            if sha256(spec.read_bytes()).hexdigest() != EL_SPEC:
                raise ValueError("unexpected Orb devnet 2 execution genesis")
            args = SimpleNamespace(execution=execution.resolve(), jobs=2)
            for _ in range(2):
                with server(args, Path(tmp) / "db", spec, devnet="orb-devnet-2") as (_, read):
                    head = read("latest")
                    if int(head["number"], 16) or head["hash"] != EL_BLOCK:
                        raise ValueError("execution genesis differs from consensus state")
            print("Orb devnet 2 eth-cpp genesis matched the CL before and after restart")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("network", type=Path)
    parser.add_argument("--execution", type=Path, help="eth-cpp with --devnet support")
    args = parser.parse_args()
    run(args.beacon.resolve(), args.network, args.execution)
