#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare GET /eth/v1/beacon/blobs with public Orb blobs and signed Izar bids."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
import selectors
import shutil
from struct import pack, unpack_from
import subprocess
import tempfile

from column_sync import ANCHOR, BLOCK, BLOBS, POST
from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, require
from orbit_availability import FIRST, FIRST_POST, PARENT, sidecars
from rest_block_rewards import JSON, SSZ, field, serve

ROUTE = "/eth/v1/beacon/blobs/"
FILTER = "versioned_hashes="
UNKNOWN = "0x01" + "00" * 31
SIZE = 131072


def hashes(signed_block):
    # Izar BeaconBlockBody has VRF, graffiti and three variable list offsets
    # before signed_execution_payload_bid. The bid's final field is List[KZGCommitment].
    body = field(field(signed_block.read_bytes()), 80)
    start, stop = unpack_from("<II", body, 33 * 40 + 32 + 3 * 4)
    commitments = field(field(body[start:stop]), 188)
    require(len(commitments) % 48 == 0, "unaligned signed bid commitment list")
    return ["0x01" + sha256(commitments[i:i+48]).hexdigest()[2:]
            for i in range(0, len(commitments), 48)]


def fixture(directory):
    # The expected bytes are the independent public /blobs/7814 response.
    # Cross-check its order from the first 64 systematic cells of each blob.
    raw = (directory / "blobs.ssz").read_bytes()
    require(len(raw) == 8 * SIZE and sha256(raw).hexdigest() == BLOBS, "wrong public blob response")
    blobs = [raw[i:i+SIZE] for i in range(0, len(raw), SIZE)]
    keys = hashes(directory / "block.ssz")
    require(len(keys) == len(set(keys)) == len(set(blobs)) == 8, "expected eight distinct commitments")
    columns = sidecars(directory / "columns.ssz", 7814)
    for i, blob in enumerate(blobs):
        offset = 56 + 2048 * i
        require(b"".join(row[offset:offset+2048] for row in columns[:64]) == blob,
                f"systematic cells disagree with public blob {i}")
    return keys, blobs, columns


def archive(args, tmp, empty=False):
    cfg = args.cache / "cl/config.yaml"
    payloads = tmp / "envelopes"
    payloads.mkdir(parents=True)
    if empty:
        slot, anchor, root, state = 1, GENESIS, FIRST, FIRST_POST
        initial, block = args.cache / "cl/genesis.ssz", args.cache / "blocks/1.ssz"
        require(sha256(initial.read_bytes()).hexdigest() == GENESIS_SHA and not hashes(block),
                "expected the Orb genesis and a blob-free block at slot 1")
        shutil.copyfile(args.cache / "envelopes/1.ssz", payloads / "1.ssz")
    else:
        slot, anchor, root, state = 7814, ANCHOR, BLOCK, POST
        initial, block = args.columns / "parent.ssz", args.columns / "block.ssz"
        shutil.copyfile(args.columns / "parent-envelope.ssz", payloads / "7813.ssz")
        shutil.copyfile(args.columns / "envelope.ssz", payloads / "7814.ssz")
    out, history = tmp / "post.ssz", tmp / "archive"
    report = subprocess.check_output([args.build / "beacon", "blocks", "--threads", "2", "--quiet",
                                      "--config", cfg, "--state-root", anchor, "--target-root", root,
                                      "--archive-dir", history, "--payload-dir", payloads,
                                      "--out", out, initial, block], text=True, timeout=90).splitlines()
    require("state_root " + state in report and "block_root " + root in report, "wrong archive commitments")
    branch, = (history / "ranges").iterdir()
    base = [args.build / "beacon-rest", "--port", "0", "--config", cfg, "--state-root", state]
    options = ["--archive-state", initial, "--archive-state-root", anchor, "--archive-head-root", root,
               "--archive-range", branch]
    return base, options, out, branch / "blocks" / f"{slot:020}.ssz"


def reject(cmd, reason):
    # A malformed archive must fail before a listen address is published.
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(proc.stdout, selectors.EVENT_READ)
                require(poll.select(60) and not proc.stdout.readline(), f"server started with {reason}")
            out, err = proc.communicate(timeout=10)
            require(proc.returncode == 1 and not out and err.startswith("beacon-rest ") and reason in err and
                    "Sanitizer" not in err and "runtime error:" not in err,
                    f"wrong startup failure for {reason}: {err}")
        finally:
            if proc.poll() is None:
                proc.terminate()


def request(port, identifier, status=200, *, accept=None, method="GET"):
    conn = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, ROUTE + str(identifier), headers={} if accept is None else {"Accept": accept})
        response = conn.getresponse()
        body = response.read()
        require(response.status == status,
                f"{method} {identifier}: expected {status}, got {response.status} {body[:150]}")
        mime = response.headers.get_content_type()
        size = int(response.getheader("Content-Length"))
        require(not body if method == "HEAD" else size == len(body), "incorrect response length")
        if status != 200:
            require(mime == JSON, "expected a JSON error")
            if method != "HEAD":
                error = json.loads(body)
                require(error["code"] == status and error["message"], "malformed Beacon API error")
            if status == 405:
                require(response.getheader("Allow") == "GET, HEAD", "wrong allowed methods")
        else:
            require(response.getheader("Eth-Consensus-Version") is None, "unexpected fork metadata")
        return mime, size, body
    finally:
        conn.close()


def compare(port, identifier, expected, *, accept=None, binary=False):
    mime, size, body = request(port, identifier, accept=accept)
    require(mime == (SSZ if binary else JSON), f"wrong media type at {identifier}")
    if binary:
        # List[Blob, MAX_BLOB_COMMITMENTS_PER_BLOCK] has fixed-size elements.
        require(body == b"".join(expected), f"wrong SSZ blob order or data at {identifier}")
    else:
        obj = json.loads(body)
        require(set(obj) == {"execution_optimistic", "finalized", "data"} and
                obj["execution_optimistic"] is True and obj["finalized"] is False and
                obj["data"] == ["0x" + blob.hex() for blob in expected], f"wrong JSON blobs at {identifier}")
    require(request(port, identifier, accept=accept, method="HEAD") == (mime, size, b""),
            "HEAD and GET metadata differ")


def both(port, identifier, expected):
    compare(port, identifier, expected)
    compare(port, identifier, expected, accept=SSZ, binary=True)


def queries(port, keys, blobs):
    for alias in ("head", BLOCK, 7814):
        both(port, alias, blobs)
    for identifier in ("finalized", "genesis", 7813, PARENT, 7815, POST, UNKNOWN):
        request(port, identifier, 404)
    for identifier in ("justified", "-1", str(2**64), "0x12", "0x" + "zz" * 32):
        request(port, identifier, 400)
    request(port, "head", 405, method="POST")
    request(port, "head", 406, accept="text/plain")
    request(port, "head", 406, accept=f"{JSON};q=0,{SSZ};q=0,*/*")
    path = "head?" + FILTER
    upper = "0x" + keys[2][2:].upper()
    for bad in ("", keys[0][:-1], keys[0] + "0", keys[0][2:], "0X" + keys[0][2:],
                keys[0][:-1] + "g", keys[0] + ",", "," + keys[0], keys[0] + ",," + keys[1],
                keys[0] + "," + keys[0], keys[2] + "&" + FILTER + upper, keys[1] + "&indices=1"):
        request(port, path + bad, 400)
    request(port, "head?indices=1", 400)
    both(port, path + UNKNOWN, [])
    both(port, path + "0x" + "00" * 32, [])
    both(port, path + ",".join(reversed(keys)), blobs)
    # Mixed repeated and comma-separated filters. Neither hash order nor
    # query order equals the first occurrence order in the signed bid.
    mixed = BLOCK + "?" + FILTER + keys[6] + "," + UNKNOWN + "&" + FILTER + upper + "," + keys[5]
    both(port, mixed, [blobs[2], blobs[5], blobs[6]])
    compare(port, path + keys[0], blobs[:1], accept=f"{JSON};q=0.1,{SSZ}", binary=True)
    compare(port, path + keys[7], blobs[7:], accept=f"{SSZ};q=0,*/*")
    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(lambda i: both(port, "7814?" + FILTER + keys[i], [blobs[i]]), range(8)))


def encoded(rows):
    offsets = [4 * len(rows) + len(rows[0]) * i for i in range(len(rows))]
    return pack(f"<{len(rows)}I", *offsets) + b"".join(rows)


def run(args, tmp):
    cfg = args.cache / "cl/config.yaml"
    require(sha256(cfg.read_bytes()).hexdigest() == CONFIG_SHA, "wrong Orb configuration")
    keys, blobs, rows = fixture(args.columns)
    base, options, post, _ = archive(args, tmp / "empty", empty=True)
    with serve([*base, *options, post]) as port:
        for alias in (1, FIRST, "head", "head?" + FILTER + keys[0]):
            both(port, alias, [])

    base, options, post, block = archive(args, tmp / "eight")
    directory = tmp / "columns"
    directory.mkdir()
    path = directory / "7814.ssz"
    flags = ["--archive-columns", directory, "--require-columns", args.setup]
    command = [*base, *options, *flags, post]
    for proof in ([], ["--block", block]):
        with serve([*base, *proof, post]) as port:
            request(port, "head", 404)
    for extra in ([], flags):
        with serve([*base, *options, *extra, post]) as port:
            request(port, 7814, 404)
            request(port, BLOCK + "?" + FILTER + keys[0], 404, accept=SSZ)
            both(port, "head?" + FILTER + UNKNOWN, [])

    reject([*base, *flags, post], "archive requires")
    for bad in (flags[:2], flags[2:]):
        reject([*base, *options, *bad, post], "must be used together")
    reject([*base, *options, *flags[:3], cfg, post], "wrong KZG trusted setup")
    reject([*base, *options, flags[0], tmp / "absent", *flags[2:], post], "invalid archive column directory")
    path.symlink_to((args.columns / "columns.ssz").resolve())
    reject(command, "regular archive column file")
    path.unlink()
    parity = rows[64:][::-1]
    faulty = bytearray(rows[0])
    # Swap in good KZG proofs for a different index. This 65th column
    # cannot be skipped even though there are already 64 valid ones.
    proofs, = unpack_from("<I", faulty, 12)
    faulty[proofs:] = rows[1][proofs:]
    shifted = bytearray(encoded(parity))
    shifted[4] ^= 1  # Shift the second list offset by one, preserving the overall size.
    for fault, data in (("insufficient distinct columns", encoded(parity[:-1])),
                        ("repeated archived column index", encoded(parity + [parity[0]])),
                        ("bad archive column offset", shifted),
                        ("bad archive column file size", encoded(parity)[:-1]),
                        ("bad archive column file size", encoded(rows + [rows[0]])),
                        ("invalid supplied column proof", encoded(parity + [faulty]))):
        path.write_bytes(data)
        reject(command, fault)
    for offset in (16, 24, 56):  # slot, block root, first cell
        changed = bytearray(parity[-1])
        changed[offset] ^= 1
        path.write_bytes(encoded(parity[:-1] + [changed]))
        reject(command, "invalid supplied column proof" if offset == 56 else "another block")

    # Supply only extension cells, in reverse order, to require recovery.
    path.write_bytes(encoded(parity))
    with serve(command) as port:
        queries(port, keys, blobs)
        path.write_bytes(b"changed after verification")
        both(port, BLOCK, blobs)
        original = block.read_bytes()
        block.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        request(port, "head", 503)
        request(port, BLOCK + "?" + FILTER + keys[0], 503, accept=SSZ)
        block.write_bytes(original)
        both(port, 7814, blobs)
    path.write_bytes(encoded(rows))
    with serve(command) as port:
        both(port, "head", blobs)
    print("REST matched all eight public Orb blobs from 64 parity and 128 full columns, filters and empty bid")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--columns", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        run(args, Path(tmp))
