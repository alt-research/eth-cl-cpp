#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise availability recovery against two disposable eth-cpp instances on loopback."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from build_blob import FIXTURE, local, prepare, wrap
from orbit import require


def run(args, tmp):
    raw = args.fixture.read_bytes()
    require(sha256(raw).hexdigest() == FIXTURE, "wrong public blob fixture")
    fixture = json.loads(raw)
    wire, _, digest = wrap(fixture)
    warm, cold = tmp / "warm", tmp / "cold"
    warm.mkdir()
    cold.mkdir()
    # These helpers create separate chain-31337 databases and temporary
    # Engine authentication files. No endpoint is supplied by the caller.
    with local(args, warm, fixture["sender"]) as (port, auth, rpc), \
            local(args, cold, fixture["sender"]) as (empty_port, empty_auth, empty):
        genesis = empty("eth_getBlockByNumber", "latest", False)["hash"]
        parent = prepare(rpc)
        require(rpc("eth_sendRawTransaction", wire) == fixture["txHash"], "fixture rejected")
        report = subprocess.check_output(
            [args.binary, args.setup, parent, str(port), auth, str(empty_port), empty_auth],
            text=True, timeout=120)
        require(f"bundle_digest {digest}\n" in report and f"tx {fixture['payload']}\n" in report,
                "candidate differs from the pinned transaction or blob bundle")
        require(rpc("eth_getBlockByNumber", "latest", False)["hash"] == parent and
                empty("eth_getBlockByNumber", "latest", False)["hash"] == genesis,
                "candidate selected or cold execution head changed")
        for line in report.splitlines():
            if not line.startswith("tx "):
                print(line, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("--fixture", type=Path, default=Path("../eth-c++/tests/blob.json"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
