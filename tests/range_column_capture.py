#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify an Orb 8384–8415 fixture offline or capture one with explicit --download."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
from struct import unpack_from
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit

from orbit import BEACON, CONFIG_SHA, require
from orbit_availability import BLOCKS, COLUMNS, ENVELOPES, FINALIZED, INDICES, check_archived_columns

ANCHOR = "0x2007f025e963f1fe1d25536d1f7e81fbd20f90b6282833dcfde7b000843a7bd2"
HEAD = "0x0f9e1b27aad01758f9b4239203608dadc4e87d4ad7f9dedea0e87025f54ac2de"
POST = "0xab9d7ed03a05734fecd361b0a5190a024275f4db21e23cb3b0025bc6f6349927"
START_SHA = "2b9c652c71260bbf00af19350603297cccda2ffe03e05609d25e769ef7f257cc"
POST_SHA = "57f52c957c52640f405295e82a681a70fbd6519af410c22d7d32e569b1fc973b"
FIRST = "0x880627d9443fc8ad7d3f9cb63e30505f19571b23ef2d27e7ec0fe4f3fb12b10a"
LAST = "0xecabe99e1701da52481cc39332082de577b6ed569305757779e9910cfc0e5a7c"
SLOTS = [n for n in range(8384, 8416) if n not in (8397, 8402)]
PARENT = "0x61c17f63b23d3acc5d0b284682315cf44ad38c9d9d6f3567f8b2227f32501956"
RANGE = Path("archive/ranges") / f"{SLOTS[1]:020d}-{SLOTS[-1]:020d}-{HEAD}"


def payloads(source):
    # Derive the expected execution chain from the cached signed envelopes.
    # The C++ archive and requester independently authenticate the full SSZ.
    hashes = [FIRST]
    blobs = {}
    for height, slot in enumerate(SLOTS, 7947):
        data = (source / "envelopes" / f"{slot}.ssz").read_bytes()
        message = int.from_bytes(data[:4], "little")
        start = message + int.from_bytes(data[message:message + 4], "little")
        header = data[start:start + 540]
        require(len(header) == 540 and "0x" + header[:32].hex() == hashes[-1] and
                int.from_bytes(header[404:412], "little") == height and
                int.from_bytes(header[532:540], "little") == slot, f"wrong envelope at {slot}")
        hashes.append("0x" + header[472:504].hex())
        gas = int.from_bytes(header[512:520], "little")
        require(gas % 131072 == 0, "bad blob gas")
        if gas:
            blobs[slot] = gas // 131072
    require(hashes[-2] == LAST and len(blobs) == 28 and sum(blobs.values()) == 217,
            "unexpected Orb branch")
    return hashes, blobs


def check_columns(archive, source, blobs):
    # The API may send sidecars out of order. Reconstruct the expected list
    # independently from its SSZ offset table and each column's index.
    columns = {}
    for slot, count in blobs.items():
        raw = (source / f"{slot}.ssz").read_bytes()
        offsets = unpack_from("<64I", raw) + (len(raw),)
        require(offsets[0] == 256, f"expected 64 columns at {slot}")
        indexed = {}
        for start, end in zip(offsets, offsets[1:]):
            index, cells, proofs, at = unpack_from("<QIIQ", raw, start)
            require(index < 64 and index not in indexed and slot == at and cells == 56 and
                    proofs == cells + count * 2048 and end - start == proofs + count * 48,
                    f"invalid column at {slot}")
            indexed[index] = raw[start:end]
        columns[slot] = [indexed[i] for i in range(64)]
    branch, = (archive / "ranges").iterdir()
    check_archived_columns(branch, columns)


def fetch(route, limit):
    # Only the pinned Orb HTTPS origin. Do not follow redirects or fetch a
    # mutable head, slot number, state, config or execution database.
    conn = HTTPSConnection(urlsplit(BEACON).hostname, timeout=30)
    try:
        conn.request("GET", route, headers={"Accept": "application/octet-stream"})
        reply = conn.getresponse()
        require(reply.status == 200, f"Orb HTTP {reply.status} for {route}")
        data = reply.read(limit + 1)
        require(0 < len(data) <= limit, f"bad Orb response size for {route}")
        return data
    finally:
        conn.close()


def inputs(source, columns, download):
    files = {}

    def obtain(route, path, limit):
        if download:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(fetch(route, limit))
        require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit,
                f"missing or invalid fixture {path}")
        return route, path

    # Descend from a pinned block root across the two known missed slots.
    # These SSZ offsets guide retrieval only. C++ rechecks every signed link.
    root, roots = HEAD, {}
    for slot in reversed(SLOTS[1:]):
        roots[slot] = root
        route, path = obtain(BLOCKS + root, source / "blocks" / f"{slot:020d}.ssz", 4 << 20)
        files[route] = path
        raw = path.read_bytes()
        start, = unpack_from("<I", raw)
        require(start + 80 <= len(raw) and unpack_from("<Q", raw, start)[0] == slot,
                f"wrong block at {slot}")
        root = "0x" + raw[start + 16:start + 48].hex()
    require(root == PARENT, "wrong slot-8384 parent")
    roots[SLOTS[0]] = root

    def envelope(slot):
        return obtain(ENVELOPES + roots[slot], source / "envelopes" / f"{slot}.ssz", 4 << 20)

    def sidecars(slot):
        size = 64 * (60 + 2096 * blobs[slot])
        require(size <= 4 << 20, f"unexpected blob count at {slot}")
        route, path = obtain(COLUMNS + roots[slot] + INDICES, columns / f"{slot}.ssz", size)
        require(path.stat().st_size == size, f"wrong sidecar list size at {slot}")
        return route, path

    with ThreadPoolExecutor(max_workers=2) as pool:
        files.update(pool.map(envelope, SLOTS))
        _, blobs = payloads(source)
        files.update(pool.map(sidecars, blobs))
    return files, blobs


class FixtureServer(ThreadingHTTPServer):
    # Both pools may connect four workers at once. The standard backlog
    # of five can drop one of those connections on macOS.
    request_queue_size = 16


@contextmanager
def serve_http(files):
    # follow checks the pending envelope from slot 8384 as well as the 29
    # signed children. Its only source is this fixed, local fixture.
    message = dict(slot=str(SLOTS[-1]), state_root=POST)
    data = dict(root=HEAD, header=dict(message=message), canonical=True)
    tip = json.dumps(dict(finalized=True, execution_optimistic=False, data=data)).encode()

    class Source(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 60

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == FINALIZED:
                raw, kind = tip, "application/json"
            elif self.path in files:
                raw, kind = files[self.path].read_bytes(), "application/octet-stream"
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with FixtureServer(("127.0.0.1", 0), Source) as server:
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


def replay(args, files, target, output):
    with serve_http(files) as url:
        cmd = [args.beacon, "follow", "--by-root", "--quiet", "--config", args.config,
               "--threads", "4", "--state-root", ANCHOR, "--out", output,
               "--archive-dir", target / "archive", "--require-columns", args.setup,
               "--source", url, args.state]
        report = subprocess.check_output(cmd, text=True, timeout=240).splitlines()
    require(f"source_finalized 8415 {HEAD}" in report and f"block_root {HEAD}" in report and
            f"state_root {POST}" in report and "blocks 29 envelopes 30 engine unchecked" in report and
            sha256(output.read_bytes()).hexdigest() == POST_SHA, "wrong checked Orb replay")


def run(args):
    for path, digest in ((args.state, START_SHA), (args.config, CONFIG_SHA)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"unexpected {path}")
    if args.download:
        require(not args.fixture.exists() and not args.fixture.is_symlink(), "fixture already exists")
        args.fixture.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=args.fixture.parent if args.download else None) as folder:
        tmp = Path(folder)
        source = tmp / "inputs" if args.download else args.fixture / RANGE
        columns = (source if args.download else args.fixture) / "columns"
        files, blobs = inputs(source, columns, args.download)
        checked = tmp / "checked"
        replay(args, files, checked, tmp / "post.ssz")
        check_columns(checked / "archive", columns, blobs)
        branch = checked / RANGE
        if args.download:
            # Publish only a complete checked fixture, alongside a standalone
            # columns directory compatible with range_column_engine.py.
            shutil.copytree(branch / "columns", checked / "columns")
            checked.rename(args.fixture)
        else:
            # Older captures kept the sidecars only in the standalone folder.
            for path in branch.rglob("*"):
                relative = path.relative_to(branch)
                if relative.parts[0] == "columns" and not (source / "columns").exists():
                    continue
                if path.is_file():
                    require((source / relative).read_bytes() == path.read_bytes(),
                            f"cached {relative} differs from replay")
    print("Verified Orb slots 8384–8415, 29 signed blocks, 30 envelopes, 217 blobs and 1792 columns.")
    print("Verified fixture", args.fixture)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--beacon", type=Path, default=Path("build/beacon"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--state", type=Path, required=True, help="trusted slot-8384 post-block SSZ")
    parser.add_argument("--config", type=Path, required=True, help="pinned Orb config.yaml")
    parser.add_argument("--fixture", type=Path, required=True, help="directory containing archive and columns")
    parser.add_argument("--download", action="store_true", help="capture public SSZ into a new fixture")
    run(parser.parse_args())
