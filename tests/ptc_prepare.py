#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline PTC preparation from the pinned Orb devnet 1 block and execution envelope."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, require

BLOCK_SHA = "b0ecc2bf180a90071fef7bb919d0d324df9ef5e00f7beaa629befda1ceef0740"
ENVELOPE_SHA = "61c9494ecc21d3eb41371427edad6187f8a020055f4a8e4a90ade42d2177ae54"
HEAD = "0xf7fe3c94fe4a89b358695ec350f5ac4cd5caa56a0b0339d4226a92b25dfb1e67"
VALIDATORS = bytes.fromhex("18a05bd2075f7881c4a5562f741cb19c62ce919bad61efc48e7976fed24402e3")
PUBKEY = "0x3470abad0eaddb852d098b095a7ae11202c0bcefa11fec4c91978474dfa72ef2c3ab7530bbd2ae85"


def sha(data):
    return sha256(data).digest()


def chunk(n):
    return n.to_bytes(32, "little")


def run(binary, cache, tmp):
    config = cache / "cl" / "config.yaml"
    state = cache / "cl" / "genesis.ssz"
    block = cache / "blocks" / "1.ssz"
    envelope = cache / "envelopes" / "1.ssz"
    for path, digest in ((config, CONFIG_SHA), (state, GENESIS_SHA), (block, BLOCK_SHA),
                         (envelope, ENVELOPE_SHA)):
        require(sha(path.read_bytes()).hex() == digest, f"wrong capture file {path}")

    checked = rejected = 0

    def check(*flags, settings=config, anchor=GENESIS, child=block, slot=1, head=HEAD,
              index=19855, payload=envelope, arrival=4900, observed=5000, blobs="available",
              error=None):
        nonlocal checked, rejected
        cmd = [binary, settings, state, anchor, child, str(slot), head, str(index),
               payload, str(arrival), str(observed), blobs, *flags]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("ptc-prepare: ") and error in result.stderr,
                    f"expected rejection {error} for {cmd}, got {result.stderr}")
            rejected += 1
            return
        require(result.returncode == 0 and not result.stderr, str(cmd) + result.stderr)
        checked += 1
        return result.stdout

    domain = bytes.fromhex("0c000000") + sha(bytes.fromhex("a0882295") + bytes(28) + VALIDATORS)[:28]
    head = bytes.fromhex(HEAD[2:])
    wire = b""
    for arrival, elapsed, present, blobs in [(6001, 9000, 0, 0), (6000, 9000, 0, 1),
                                             (5999, 9000, 1, 0), (4900, 5000, 1, 1)]:
        out = check(arrival=arrival, observed=elapsed, blobs="available" if blobs else "unavailable")
        root = sha(sha(sha(head + chunk(1)) + sha(chunk(present) + chunk(blobs))) + domain)
        wire = (19855).to_bytes(8, "little") + head + (1).to_bytes(8, "little")
        wire += bytes([present, blobs]) + bytes(2264)
        require(out == f"validator 19855 slot 1 seats 1 head {HEAD} payload_present {present} "
                       f"blob_data_available {blobs} checked_signature 0\n"
                       f"pubkey {PUBKEY} signing_root 0x{root.hex()}\n"
                       f"unsigned_ssz 0x{wire.hex()}\n", "unexpected PTC wire or signing root")

    check(anchor=HEAD, error="trusted parent state root mismatch")
    check(anchor=GENESIS[:-1], error="expected a 32-byte")
    check(head=GENESIS, error="unexpected PTC head")
    check(head=HEAD[:-1] + "g", error="invalid hex")
    check(slot=2, error="unexpected slot")
    check(slot="01", error="invalid decimal")
    check(index=3007, error="not on PTC")
    check(index=2**64, error="invalid decimal")
    check(index=2**64-1, error="no such validator")
    check(blobs="unknown", error="expected blob availability")
    check(blobs="unavailable", observed=8999, error="premature negative")
    check(arrival=6000, observed=8999, error="premature negative")
    check(arrival=5001, error="invalid PTC observation time")
    check(observed=9001, error="invalid PTC observation time")
    check(payload=cache / "envelopes" / "2.ssz", error="envelope block root mismatch")
    altered = tmp / "changed.yaml"
    altered.write_text(config.read_text().replace("PAYLOAD_DUE_BPS: 5000", "PAYLOAD_DUE_BPS: 6000"))
    check(settings=altered, error="expected Orb devnet 1")

    def flip(path, offset):
        contents = bytearray(path.read_bytes())
        contents[offset] ^= 1
        result = tmp / "changed.ssz"
        result.write_bytes(contents)
        return result

    # Signed containers start with a four-byte offset and a 2264-byte Izar signature.
    check(child=flip(block, 4), error="invalid XMSS signature")
    check(child=flip(block, 2268 + 16), error="block does not extend checkpoint")
    check(payload=flip(envelope, 4), error="invalid XMSS signature")
    check(payload=flip(envelope, 2268 + 8), error="payload disagrees with bid")
    check(payload=flip(envelope, 2268 + 16), error="envelope block root mismatch")
    check(payload=flip(envelope, 2268 + 48), error="payload parent or slot mismatch")
    # A late, invalid envelope is still rejected, even for a negative vote.
    check(payload=flip(envelope, 4), arrival=6000, observed=9000, error="invalid XMSS signature")

    candidate = tmp / "candidate.ssz"
    candidate.write_bytes(wire)
    check("--check", candidate, error="invalid PTC signature")
    check("--check", flip(candidate, 0), error="wrong PTC duty or block")
    check("--check", flip(candidate, 40), error="wrong PTC duty or block")
    check("--check", flip(candidate, 49), error="wrong PTC payload status")
    check("--check", error="ptc-prepare CONFIG")
    print(f"Offline Orb PTC preparation passed, {checked} status pairs and {rejected} rejections")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(args.binary, args.cache, Path(directory))
