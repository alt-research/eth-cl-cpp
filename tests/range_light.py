#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Negotiate archive control, historical light client and block requests on private Unix streams."""
import argparse
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import socket
import subprocess
import tempfile

from orbit import GENESIS, SLOTS, require
from range_peer import exchange, handshake_tests, process, token


def method(name, version=1):
    return token(f"/eth2/beacon_chain/req/{name}/{version}/ssz_snappy")


VERSION = token("/multistream/1.0.0")
PING = method("ping")
GOODBYE = method("goodbye")
METADATA2 = method("metadata", 2)
METADATA3 = method("metadata", 3)
HEAD = method("beacon_blocks_by_head")
BOOT = method("light_client_bootstrap")
PERIODS = method("light_client_updates_by_range")
FINAL = method("light_client_finality_update")
OPT = method("light_client_optimistic_update")
IDENTIFIER = b"\xff\x06\0\0sNaPpY"


def u64(n):
    return n.to_bytes(8, "little")


def crc_entry(n):
    for _ in range(8):
        n = (n >> 1) ^ (0x82f63b78 if n & 1 else 0)
    return n


CRC32C = tuple(crc_entry(i) for i in range(256))


def frame(raw):
    # Reconstruct the writer's uncompressed Snappy frames independently.
    n = len(raw)
    require(n > 0, "unexpected empty fixture")
    out = bytearray()
    while n >= 128:
        out.append(128 | (n & 127))
        n >>= 7
    out.append(n)
    out.extend(IDENTIFIER)
    for start in range(0, len(raw), 65536):
        chunk = raw[start:start+65536]
        crc = 0xffffffff
        for b in chunk:
            crc = CRC32C[(crc ^ b) & 255] ^ (crc >> 8)
        crc ^= 0xffffffff
        masked = (((crc >> 15) | (crc << 17)) + 0xa282ead8) & 0xffffffff
        out.append(1)
        out.extend((len(chunk) + 4).to_bytes(3, "little"))
        out.extend(masked.to_bytes(4, "little"))
        out.extend(chunk)
    return bytes(out)


def query(path, name, request=b"", *, fallback=()):
    offer = b"".join(fallback) + name
    reply = exchange(path, VERSION + offer + (frame(request) if request else b""))
    selected = token("na") * len(fallback) + name
    require(reply.startswith(selected), f"negotiation failed for {name!r}")
    return reply[len(selected):]


def control(path):
    # A response has one success byte and a single SSZ payload, without a
    # fork digest. Use the Lodestar Ping(1) fixture from Rattle messages.rs.
    lodestar = bytes.fromhex("08 ff060000734e61507059 010c00000175de410100000000000000")
    require(frame(u64(1)) == lodestar, "independent Ping encoder mismatch")
    zero = b"\0" + frame(u64(0))
    require(exchange(path, VERSION + PING + lodestar) == PING + zero, "echoed remote sequence")
    require(query(path, PING, u64(2**64 - 1)) == zero, "incorrect local sequence")
    metadata = u64(0) + bytes(8) + b"\0"  # sequence, attnets, syncnets
    require(query(path, METADATA2) == b"\0" + frame(metadata), "unexpected subscriptions")
    require(query(path, METADATA3, fallback=(method("metadata", 4),)) ==
            b"\0" + frame(metadata + u64(0)), "unexpected column custody")
    # Wrong sizes, bad CRC, a trailing message and a body on a bodyless
    # method must each return just one InvalidRequest response.
    bad_crc = bytearray(lodestar)
    bad_crc[-1] ^= 1
    for method_id in (PING, GOODBYE):
        for raw in (b"", frame(bytes(7)), frame(bytes(9)), lodestar[:-1], bad_crc,
                    lodestar * 2, bytes(65536), bytes(65537)):
            require(exchange(path, VERSION + method_id + raw) == method_id + b"\1\0",
                    "malformed control request")
    for method_id in (METADATA2, METADATA3):
        for raw in (b"\0", lodestar):
            require(exchange(path, VERSION + method_id + raw) == method_id + b"\1\0",
                    "accepted metadata request body")
    for reason in (1, 2, 3, 128, 2**64 - 1):
        require(query(path, GOODBYE, u64(reason)) == zero, "wrong Goodbye acknowledgement")
    require(query(path, PING, u64(9)) == zero, "Goodbye changed listener state")


def unpack(wire, *contexts):
    chunks = []
    for context in contexts:
        prefix = b"\0" + bytes.fromhex(context)
        require(wire.startswith(prefix), f"wrong response context {wire[:5].hex()}")
        n = 0
        for pos in range(6, 9):
            b = wire[pos-1]
            n |= (b & 127) << (7 * (pos - 6))
            if b < 128:
                break
        # All objects decoded here fit in one uncompressed chunk.
        require(n <= 65536, "unexpected fixture length")
        offset = pos + len(IDENTIFIER) + 8
        data = wire[offset:offset+n]
        require(len(data) == n and wire[:offset+n] == prefix + frame(data), "invalid Snappy chunk")
        chunks.append(data)
        wire = wire[offset+n:]
    require(not wire, "unexpected trailing response")
    return chunks


@contextmanager
def serve(cli, state, source, *, light=True):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, socket.socket(socket.AF_UNIX) as listener:
        path = Path(tmp) / "archive"
        listener.bind(str(path))
        listener.listen(8)
        fd = listener.fileno()
        args = [*cli, "--serve-fd", str(fd)]
        if light:
            args.append("--archive-light")
        with process([*args, state, source], Path(tmp) / "log", fd) as (ready, _):
            require(ready == "archive ready", ready)
            listener.close()
            yield path


def archive(build, directory, state, trusted, head, blocks, target, *extra):
    common = ["--config", directory / "config.yaml", "--threads", "2", "--state-root", trusted,
              "--target-root", head]
    subprocess.run([build / "beacon", "blocks", *common, "--quiet", "--archive-dir", target,
                    *extra, state, *blocks], check=True, stdout=subprocess.PIPE, timeout=90)
    source, = (target / "ranges").iterdir()
    return [build / "range-sync", *common], source


def devnet(build, data, tmp):
    trusted = "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"
    head = "0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e"
    target = "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"
    fork_root = "0x7090d01c36bafbe206267be60152c7f3f20d1aced707edc7259916ee346eed1c"
    fulu, gloas = "b11e37f7", "637c25d2"
    state = data / "states/start.ssz"
    blocks = sorted((data / "blocks").glob("*.ssz"))
    payloads = ["--payload-dir", data / "envelopes"]
    cli, source = archive(build, data, state, trusted, head, blocks, tmp / "all", *payloads)
    root18 = blocks[18].read_bytes()[116:148]  # signed block 19's parent
    by_head = root18 + u64(5)
    request = [*cli, "--target-slot", "39", "--target-state-root", target, "--out", tmp / "result"]
    for invalid, error in ((["--archive-light"], "requires --serve-fd"),
                           (["--archive-light", "--archive-light"], "duplicate option")):
        rejected = subprocess.run([*request, *invalid, state, source], text=True, capture_output=True, timeout=15)
        require(rejected.returncode == 1 and error in rejected.stderr and not (tmp / "result").exists(),
                "incorrect client option handling")
    expected_state = (data / "states/before.ssz").read_bytes()

    def sync(*inputs):
        subprocess.run([*request, *inputs], check=True, timeout=60, stdout=subprocess.PIPE)
        require((tmp / "result").read_bytes() == expected_state, "changed synchronized state")
        (tmp / "result").unlink()

    sync(state, source)
    for enabled in (False, True):
        with serve(cli, state, source, light=enabled) as path:
            handshake_tests(path)
            control(path)
            # When the optional methods are disabled, reject all four on
            # this stream before accepting the baseline descending request.
            fallback = () if enabled else (BOOT, PERIODS, FINAL, OPT)
            wire = query(path, HEAD, by_head, fallback=fallback)
            reply = unpack(wire, gloas, gloas, gloas, fulu, fulu)
            require(reply == [blocks[i-1].read_bytes() for i in (18, 17, 16, 15, 14)],
                    "wrong descending block sequence")
            require(not query(path, HEAD, bytes(32) + u64(5)), "unknown head returned data")
            if enabled:
                require(query(path, BOOT, bytes(32)) == b"\3\0", "missing bootstrap error")
                require(not query(path, PERIODS, u64(1) + u64(128)), "unexpected period")
                require(not query(path, PERIODS, bytes(16)), "accepted zero count")
                require(not query(path, OPT, b"bad"), "accepted optimistic request body")
                boot, = unpack(query(path, BOOT, bytes.fromhex(fork_root[2:])), gloas)
                require(boot[:8] == u64(16), "wrong finalized bootstrap")
                for method_id in (FINAL, OPT):
                    update, = unpack(query(path, method_id), gloas)
                    require(update[:8] == u64(38) and update[-8:] == u64(39), "wrong latest slots")
            # A stock range client still completes status and all ordinary
            # block and envelope queries, also after malformed light requests.
            sync("--stream-socket", path, state)
    cli, source = archive(build, data, state, trusted, fork_root, blocks[:16], tmp / "fork", *payloads)
    with serve(cli, state, source) as path:
        for method_id in (FINAL, OPT):
            update, = unpack(query(path, method_id), fulu)
            offset = int.from_bytes(update[:4], "little")
            require(update[offset-8:offset+8] == u64(16) + u64(15), "wrong Fulu attestation at fork")
    print("Range peer passed Ping, Metadata v2/v3, Goodbye, fallback, descending blocks and Fulu to Gloas sync")


def upstream(build, minimal, tmp):
    folder = minimal / "fulu/light_client/data_collection/pyspec_tests/light_client_data_collection"
    trusted = "0x3b0408f6e87fe0b77962776a90450adaab24e4ed51f4f42d7348dc7833d76b1c"
    head = "0x9448b75bbbfca498d502761c9679e4c76dddeea306ad4e8eb7aff16b97240374"
    state = folder / "initial_state.ssz_snappy"
    slots = (1, 3, 7, 13, *range(24, 40), *range(50, 64), *range(65, 90))
    blocks = [next(folder.glob(f"block_{slot}_*.ssz_snappy")) for slot in slots]
    cli, source = archive(build, folder, state, trusted, head, blocks, tmp / "vectors")
    row = next(line for line in (source / "manifest.tsv").read_text().splitlines() if line.startswith("72\t"))
    root72 = bytes.fromhex(row.split()[1][2:])
    with serve(cli, state, source) as path:
        # Each context includes the scheduled blob parameters at the attested epoch.
        early, late = "a387456f", "bf078a80"
        updates = unpack(query(path, PERIODS, u64(0) + u64(128)), early, late)
        require(unpack(query(path, PERIODS, u64(1) + u64(1)), late) == updates[1:], "wrong period")
        boot, = unpack(query(path, BOOT, root72), late)
        final, = unpack(query(path, FINAL), late)
        optimistic, = unpack(query(path, OPT), late)
        # SHA-256 of the official Snappy-decoded bootstrap_72, update_13,
        # update_88, finality_update_88 and optimistic_update_88 respectively.
        require([sha256(data).hexdigest() for data in (boot, *updates, final, optimistic)] == [
            "9fb37c282683a872efbc503729922a5be2c32f4e541dbbf6899ed86732b6c8a9",
            "ec1861f611bbc8e3414271372e2b96f26441f3bde3cbfc6e1828ba65c64052de",
            "d6cf21c57fd8272b83af0aaadbaddec5fcea1dd2fc289fc3ab7dce77cc403870",
            "8ad36ec3139ba221ebf26216e6ace91e496ba2ead0ea939023c7f9bb6a0bd905",
            "7987680ae45fc605243a015588c72c4c4795123f3e768708e83202d6a939e853"
        ], "light responses differ from upstream SSZ")
    print("Range peer matched all four methods and two Fulu periods against upstream SSZ")


def orb(build, cache, tmp):
    head = "0xb892d42fd81e3d815c565f267b9e7fbaa661fb6d8f633c48124c36f9ea9e6a51"
    state = cache / "cl/genesis.ssz"
    files = {s: cache / f"blocks/{s}.ssz" for s in SLOTS if s <= 135}
    cli, source = archive(build, cache / "cl", state, GENESIS, head, list(files.values()),
                          tmp / "orb", "--payload-dir", cache / "envelopes")
    try:
        with serve(cli, state, source):
            raise ValueError("enabled light client protocols on Izar")
    except RuntimeError as error:
        require("Izar has no sync committees" in str(error), str(error))
    with serve(cli, state, source, light=False) as path:
        control(path)
        wire = query(path, HEAD, bytes.fromhex(head[2:]) + u64(5), fallback=(BOOT, PERIODS, FINAL, OPT))
        prefix = bytes.fromhex("008f08b7c1")
        expected = b"".join(prefix + frame(files[i].read_bytes()) for i in (135, 134, 133, 130, 129))
        require(wire == expected, "wrong Orb descending block frames")
    print("Range peer rejected Izar light protocols and matched Orb blocks across two missed slots")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("minimal", type=Path)
    parser.add_argument("--cache", type=Path, help="optional public Orb archive inputs through slot 135")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        devnet(args.build, args.devnet, Path(root))
        upstream(args.build, args.minimal, Path(root))
        if args.cache:
            orb(args.build, args.cache, Path(root))
