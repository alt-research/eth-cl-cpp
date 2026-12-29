#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Recover Orb slot 7814 from two public 32-column SSZ responses and check the full result."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import tempfile

from orbit import BEACON, CONFIG_SHA, require

ANCHOR = "0xb5cfe4004ba15e82d70dfc06a8d1cce6fadc122947d69df63ee9dab680c1fe8d"
BLOCK = "0x0a42f9314844f4a05140651bcb4b0ee1cf110bd9a1c1988108f8959153bb74d1"
POST = "0x27f64a092a5e93381cc1cc14ff3059f38d3813e34f3c26bffaa34c6eb656d369"
BLOBS = "acb6e3b5fa362f11fb5bba3f1bb03ccae2da4e21135fc501d24a23da4e4d5d8c"
PATH = "v1/debug/beacon/data_column_sidecars/7814"
FILES = {
    "parent": "v2/debug/beacon/states/7813",
    "block": "v2/beacon/blocks/7814",
    "envelope": "v1/beacon/execution_payload_envelopes/7814",
    "child": "v2/beacon/blocks/7815",  # Also enables the offline deposit check.
    "blobs": "v1/beacon/blobs/7814",
    "columns": PATH,
    "first": PATH + "?indices=" + ",".join(map(str, range(64, 96))),
    "second": PATH + "?indices=" + ",".join(map(str, range(96, 128))),
}


def capture(directory, parent, with_parent_columns=False):
    directory.mkdir(parents=True)

    def fetch(item):
        name, route = item
        if name == "parent" and parent:
            shutil.copyfile(parent, directory / "parent.ssz")
            return
        subprocess.run(["curl", "-q", "-fsS", "--max-time", "60", "--max-filesize", "33554432",
                        "--retry", "2", "-H", "Accept: application/octet-stream", "-o",
                        directory / (name + ".ssz"), f"{BEACON}/{route}"], check=True)

    files = dict(FILES)
    if with_parent_columns:
        root = "0x587acc724356daf33379cfe78d0f991b219472d0acbba2908ba0038ffb10ab9b"
        files["parent-columns"] = f"v1/debug/beacon/data_column_sidecars/{root}"
        files["parent-envelope"] = f"v1/beacon/execution_payload_envelopes/{root}"
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(fetch, files.items()))


def run(args):
    if args.download:
        capture(args.columns, args.parent, args.with_parent_columns)
    config = args.cache / "cl/config.yaml"
    require(sha256(config.read_bytes()).hexdigest() == CONFIG_SHA, "wrong Orb configuration")
    data = {name: args.columns / (name + ".ssz") for name in FILES}
    require(sha256(data["blobs"].read_bytes()).hexdigest() == BLOBS, "unexpected blob bytes")
    common = [args.binary, config, data["parent"], ANCHOR, data["block"], data["envelope"], args.setup]
    expected = [data["first"], data["second"], "--expect-columns", data["columns"],
                "--expect-blobs", data["blobs"]]
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "blobs.ssz"
        result = subprocess.check_output([*common, *expected, "--out-blobs", target],
                                         text=True, timeout=120)
        require(result == f"slot 7814 root {BLOCK} state {POST} requests 2 distinct 64 rebuilt 128 "
                          f"blobs 8 blob_sha256 0x{BLOBS}\n", result)
        require(target.read_bytes() == data["blobs"].read_bytes(), "output differs")
        print(result.strip())

        def reject(argv, reason):
            proc = subprocess.run([*argv, "--out-blobs", target], text=True, timeout=90,
                                  capture_output=True)
            require(proc.returncode == 1 and not proc.stdout and
                    proc.stderr.startswith("column-sync: ") and reason in proc.stderr and
                    "Sanitizer" not in proc.stderr and "runtime error" not in proc.stderr,
                    proc.stderr)

        reject([*common, *expected], "cannot create new output")
        require(target.read_bytes() == data["blobs"].read_bytes(), "clobbered output")
        target.unlink()
        reject([*common, data["first"], data["first"]], "not enough authenticated columns")
        bad = Path(tmp) / "wrong.ssz"
        body = bytearray(data["second"].read_bytes())
        body[-1] ^= 1
        bad.write_bytes(body)
        reject([*common, data["first"], bad], "proof")
        reject([*common, data["first"], data["second"], "--expect-columns", data["first"]],
               "incomplete reference set")
        body = bytearray(data["columns"].read_bytes())
        a, b = (int.from_bytes(body[i:i+4], "little") for i in (0, 4))
        body[a:a+8] = body[b:b+8]
        bad.write_bytes(body)
        reject([*common, data["first"], data["second"], "--expect-columns", bad],
               "duplicate or missing")
        require(not target.exists(), "failed case published blobs")
        print("Matched all 128 public sidecars and eight blobs, rejected five invalid operations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--columns", type=Path, required=True)
    parser.add_argument("--download", action="store_true", help="download once into a new directory")
    parser.add_argument("--with-parent-columns", action="store_true",
                        help="include the slot-7813 envelope and columns for follow tests")
    parser.add_argument("--parent", type=Path, help="use preserved slot-7813 SSZ during download")
    args = parser.parse_args()
    if args.with_parent_columns and not args.download:
        parser.error("--with-parent-columns requires --download")
    run(args)
