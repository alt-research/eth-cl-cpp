#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Distinguish skipped and undecided Gloas bids in Orb by-range and by-root replies."""
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from orbit import BEACON, CONFIG_SHA, require
from range_columns import BY_RANGE, BY_ROOT, PREFIX
from range_light import frame, query, serve

ANCHOR = "0x4138d58eb4997afbe88c462f78f2532132f69ea86b315c1514a74948e8b414fb"
PARENT = "0x9fbbcf6c84f5ca5b2127d1c7a9e1ee8ab9fb0670fa3dfe9f283c3fba08c18542"
HEAD = "0x83fc68e6bd6c698ffe58883b5fcfcfed502fd3b2efc8498671865a1df37da599"
POST = "0xe251a92612dadb1623a107e0a3ba724e80eb7e0a3591ba8847cba3ff7a5ce443"
FILES = {
    "parent.ssz": (None,
                   "dcc76e27f538d8401967efb5904600d5dffe1332c196b1fd69671baddc065d4d"),
    "block.ssz": (f"v2/beacon/blocks/{HEAD}",
                  "3211ce9416ae948c8ef5238fc6e5c40317b4fae24d3d24a05ea225463d32e3d4"),
    "envelopes/8033.ssz": (f"v1/beacon/execution_payload_envelopes/{HEAD}",
                           "e75d57c0feb92228a9c44122e5a6ec5f07be6ec33cf7ed451b228b874ccb4d9b"),
    "columns/8032.ssz": (f"v1/debug/beacon/data_column_sidecars/{PARENT}?indices=0",
                         "6101a86bb1e1b8b3e9f22200252e4496f2fd99ad1c2b334d43ed4e8e90d0c236"),
    "columns/8033.ssz": (f"v1/debug/beacon/data_column_sidecars/{HEAD}?indices=0",
                         "913257221fb15c5d69f640f53d26c35484ca45bd848e189cd22aef9447a1d63a"),
}


def run(args, tmp):
    directory = args.fixture
    require(sha256(args.config.read_bytes()).hexdigest() == CONFIG_SHA, "unexpected Orb config")
    if args.download:
        require(args.state and args.state.is_file(), "--download needs --state for slot 8032")
        directory.mkdir(parents=True)
        (directory / "envelopes").mkdir()
        (directory / "columns").mkdir()
        shutil.copyfile(args.state, directory / "parent.ssz")
    else:
        require(not args.state, "offline replay uses the cached parent.ssz")
    for name, (route, expected) in FILES.items():
        path = directory / name
        if args.download and route:
            subprocess.run(["curl", "-qfsS", "--max-time", "60", "--max-filesize", "33554432",
                            "--retry", "1", "-H", "Accept: application/octet-stream",
                            "-o", path, f"{BEACON}/{route}"], check=True)
        require(sha256(path.read_bytes()).hexdigest() == expected, f"wrong Orb file {name}")
    state = directory / "parent.ssz"
    common = ["--config", args.config, "--state-root", ANCHOR, "--target-root", HEAD, "--threads", "2"]
    result = subprocess.run([args.beacon, "blocks", *common, "--archive-dir", tmp,
                             "--payload-dir", directory / "envelopes", state, directory / "block.ssz"],
                            check=True, stdout=subprocess.PIPE, text=True, timeout=60)
    require(f"state_root {POST}\n" in result.stdout, "wrong child state")
    source, = (tmp / "ranges").iterdir()
    server = [args.client, *common, "--require-columns", args.setup,
              "--archive-columns", directory / "columns"]
    expected = {}
    for slot in (8032, 8033):
        raw = (directory / "columns" / f"{slot}.ssz").read_bytes()
        require(raw[:4] == pack("<I", 4), "expected one sidecar")
        expected[slot] = PREFIX + frame(raw[4:])
    for pending in (False, True):
        if pending:
            # Simulate a terminal 404 in our disposable range. The head's
            # sidecars still exist independently of its signed envelope.
            manifest = source / "manifest.tsv"
            data = manifest.read_bytes()
            require(data.endswith(b"\tverified\n"), "expected checked terminal envelope")
            manifest.write_bytes(data.removesuffix(b"verified\n") + b"pending\n")
            (source / "envelopes/8033.ssz").unlink()
        with serve(server, state, source, light=False) as peer:
            for slot, root in ((8032, PARENT), (8033, HEAD)):
                body = pack("<I32sIQ", 4, bytes.fromhex(root[2:]), 36, 0)
                require(query(peer, BY_ROOT, body) == expected[slot], f"missing column by root at {slot}")
            body = pack("<QQIQ", 8032, 2, 20, 0)
            require(query(peer, BY_RANGE, body) == (b"" if pending else expected[8033]),
                    "range exposed a skipped or unconfirmed payload, or lost a checked head")
    print("Orb 8032 skipped, 8033 checked then pending. All four by-root lookups survived.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--beacon", type=Path, default=Path("build/beacon"))
    parser.add_argument("--client", type=Path, default=Path("build/range-sync"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state", type=Path, help="saved slot-8032 checkpoint for a new capture")
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--download", action="store_true")
    with TemporaryDirectory() as temporary:
        run(parser.parse_args(), Path(temporary))
