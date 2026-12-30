#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Fulu mainnet proposals over one loopback subscription with KZG subset checks."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
import tempfile

from libp2p_replay import require, service

ANCHOR = "0xde5ec4b4d5fa204c28ab5bc1d37a0b8873776d48613b96e446d22e8954de6a64"
STATE = "0x15b6a2861ea5113b5fb1cb5c4cbe6ee68a28c8b095cc15fd1d8a1db9580caa5b"
CHILD = "0x09966e409aaaead44bf6098ddccf119b458c015b78e1053d808bd5cc232b9dc7"
POST = "0x442c440daae8c71c862df0cfcdd7a532b5a3afbfd51f7d13a28e1110d3a176ae"
SECOND = "0x4a564e03e919a06f472132df2c66c554ffe4bb2f8014ef0d89704f9d5b7d2a78"
SECOND_POST = "0x45b806121375dc2db236486ac988cdce49457caf31327814ccbc233e9f5850b8"
FORK_ID = "8c9f62fe0700000000b7070000000000"


def checked(path, digest):
    h = sha256()
    with path.open("rb") as f:
        for data in iter(lambda: f.read(1 << 20), b""):
            h.update(data)
    require(h.hexdigest() == digest, f"wrong fixture digest for {path}")
    return path.resolve()


def run(args, tmp):
    build = args.build
    config = checked(args.config, "018d5589e77de9732a03aa82f52ad8a62d19032c4cc7e134fc28b2cd604f3ed5")
    state = checked(args.state, "91de0d6bbbc43f55d2744bf597567d7e81a6f2ff8951dbddf7968a6f225a8a4c")
    setup = checked(args.setup, "d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7")
    anchor = checked(args.first / "blocks/00000000000015982656.ssz",
                     "3b5e62a2ca1acb5dc7d85000454c469f3843e8cc125da260d3b27d9dd3126670")
    child = checked(args.second / "blocks/00000000000015982657.ssz",
                    "7caba89f7a0ff6fc1ae37372c99aeaa1acfb23a9685395ba50ed1c23a4df8c9c")
    columns = tmp / "columns"
    columns.mkdir()
    blocks = [child]
    heads = [(ANCHOR, STATE), (CHILD, POST)]
    sidecars = [
        (args.first / "columns/15982656.ssz", ANCHOR,
         "67903d2d3d932dba4ce0a01f1d55af36963f79b26ee29915c6fcc7f681e48bc8"),
        (args.second / "columns/15982657.ssz", CHILD,
         "7ef13e47f4d1331f5955d91eb1953566a03f3b6e33bef871f8155242469ef358"),
    ]
    if args.pair:
        blocks.append(checked(args.second / "blocks/00000000000015982658.ssz",
                              "b22e846577b7ebdbff7ecfcff5860bafd35817a38a7cab78fbc81ae49a6fd7b9"))
        heads.append((SECOND, SECOND_POST))
        sidecars.append((args.second / "columns/15982658.ssz", SECOND,
                         "cc19fc6c4e1df5c2f17cd72817286fe7a6e41ab5859a1f5fc8ed4180d6e32d9b"))
    for path, root, digest in sidecars:
        (columns / f"{root}.ssz").symlink_to(checked(path, digest))
    # The handshake happens before the first proposal. No peer Status may
    # advertise a head later than the first simulated receipt slot.
    archive = tmp / "archive"
    common = ["--config", config, "--state-root", STATE, "--target-root", CHILD, "--threads", "4"]
    subprocess.run([build / "beacon", "blocks", *common, "--quiet", "--archive-dir", archive,
                    state, child], stdout=subprocess.PIPE, timeout=240, check=True)
    folder, = (archive / "ranges").iterdir()
    events = tmp / "events"
    lines = ["15982656 0 observe_head"]
    for slot in range(15982657, 15982657 + len(blocks)):
        lines.extend([f"{slot} 0 mesh_block", f"{slot} 4000 observe_head"])
    events.write_text("\n".join(lines) + "\n")
    target, post = heads[-1]
    path = tmp / "server"
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(8)
        fd = listener.fileno()
        server = [build / "range-sync", *common, "--serve-fd", str(fd), state, folder]
        with service(server, fd) as (ready, _):
            require(ready == "archive ready", ready)
            listener.close()
            for mux in ("--both", "--mplex"):
                host = [build / "libp2p-native", path, FORK_ID, mux, "--reciprocal"]
                for block in blocks:
                    host.extend(["--mesh", block])
                if args.router:
                    host.append("--router")
                with service(host) as (first, trace):
                    tag, _, enr, _ = first.split()
                    require(tag == "ready" and enr.startswith("enr:"), first)
                    cmd = [build / "beacon-forks", "--config", config, "--events", events,
                           "--anchor-state-root", STATE, "--anchor-block", anchor,
                           "--target-block-root", target, "--target-state-root", post,
                           "--require-columns", setup, "--column-dir", columns, "--consensus-only",
                           "--peer-enr", enr, "--allow-loopback", "--peer-timeout-ms", "30000", state]
                    result = subprocess.run(cmd, timeout=240, text=True, capture_output=True)
                    require(result.returncode == 0, result)
                    rows = [json.loads(line) for line in result.stdout.splitlines()]
                    require(len(rows) == len(heads), rows)
                    for n, (root, state_root) in enumerate(heads):
                        row = rows[n]
                        require(row["head"] == root and row["state"] == state_root and
                                row["head_slot"] == row["slot"] == 15982656 + n and
                                row["mesh_blocks"] == n and row["verified"] is (n == len(blocks)) and
                                row["availability"] == "verified" and row["verified_columns"] == 64 * (n + 1)
                                and row["execution_mode"] == "consensus_only", row)
                source = "router" if args.router else "2"
                require(trace.result() == ["1 /eth2/beacon_chain/req/status/2/ssz_snappy 1\n",
                                           f"{source} /meshsub/1.1.0 1 GRAFT\n"], trace.result())
                print(json.dumps({"transport": "yamux" if mux == "--both" else "mplex",
                                  "router": args.router, "head": rows[-1]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--router", action="store_true", help="publish with go-libp2p-pubsub")
    parser.add_argument("--pair", action="store_true", help="continue on the same streams through slot 15982658")
    for item in ("build", "config", "setup", "state", "first", "second"):
        parser.add_argument(item, type=Path)
    with tempfile.TemporaryDirectory(dir="/tmp") as name:
        run(parser.parse_args(), Path(name))
