#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed Orb execution envelope reconstruction and the keyless offline CLI."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from orbit import GENESIS, HEAD, STATE, capture, require


def invoke(*args, error=None):
    result = subprocess.run(args, capture_output=True, text=True, timeout=150)
    require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
    if error:
        require(result.returncode == 1 and not result.stdout and
                result.stderr.startswith("izar-envelope: ") and error in result.stderr,
                f"expected {error}, got {result.stdout} {result.stderr}")
    else:
        require(result.returncode == 0 and not result.stderr, f"{args[:3]} {result.stderr}")
        return result.stdout


def check_cli(binary, config, genesis, block, envelope, tmp):
    # Slot 1 is blob-free. Transcode the two variable-length objects to
    # NewPayloadRequest independently of the C++ SSZ codec. The signed block
    # supplies the parent root. The envelope header and signature stay out.
    wire = envelope.read_bytes()
    require(struct.unpack_from("<I", wire)[0] == 2268, "unexpected signed envelope offset")
    unsigned = wire[2268:]
    start, requests = struct.unpack_from("<II", unsigned)
    require(start == 80 and start < requests < len(unsigned), "wrong payload offsets")
    parent = block.read_bytes()[2268 + 16:2268 + 48]
    end = 44 + requests - start
    body = struct.pack("<II32sI", 44, end, parent, end) + unsigned[start:]
    request, output = tmp / "request.ssz", tmp / "unsigned.ssz"
    request.write_bytes(body)
    base = [binary, config, genesis, GENESIS, block, request]
    expected = ("slot 1 proposer 23050 "
                "block_root 0xf7fe3c94fe4a89b358695ec350f5ac4cd5caa56a0b0339d4226a92b25dfb1e67 "
                "payload_hash 0x8a00a41cae77d3f855f962052a98764d28f4eb4bbfc771cd89c4364a1b505faa "
                "signing_root 0x5498cde629adc138bec16af7d4c5b2b3f185c41e65960ba4f450aa00253d82d6 "
                "checked_signature ")
    require(invoke(*base, "--out", output) == expected + "0\n" and output.read_bytes() == unsigned,
            "local envelope differs")
    require(invoke(*base, "--check", envelope) == expected + "1\n", "signature check differs")
    invoke(*base, "--out", output, error="cannot create new output file")
    require(output.read_bytes() == unsigned, "existing output changed")
    candidate = tmp / "rejected.ssz"

    def reject(args, reason):
        invoke(*args, "--out", candidate, error=reason)
        require(not candidate.exists(), "a rejected build emitted an envelope")

    def changed(original, index):
        data = bytearray(original.read_bytes())
        data[index] ^= 1
        path = tmp / "mutated.ssz"
        path.write_bytes(data)
        return path

    for root, reason in ((GENESIS[:-1], "expected a 32-byte"), (GENESIS[:-1] + "g", "invalid hex"),
                         (STATE, "trusted parent state root mismatch")):
        reject([*base[:3], root, *base[4:]], reason)
    reject([*base, "--check", changed(envelope, 4)], "invalid XMSS signature")
    reject([*base, "--check", changed(envelope, 2268 + 16)], "captured envelope differs")
    invoke(*base, "--check", envelope, "--check", envelope, error="unknown or duplicate option")
    reject([*base[:4], changed(block, 4), request], "invalid XMSS signature")
    reject([*base[:5], changed(request, 8)], "wrong envelope slot or parent")
    reject([*base[:5], changed(request, 44 + 52)], "wrong self-build execution hash")
    print("Orb slot 1 CLI reconstructed the unsigned SSZ and verified its builder signature")


def run(args):
    config, genesis, blocks = capture(args.cache, True)
    envelopes = args.cache / "envelopes"
    result = invoke(args.driver, config, genesis, GENESIS, envelopes, *blocks)
    require(result == "blocks 177 envelopes 176 skipped 1 requests 0 parent_requests 0 blobs 1226 "
                      f"rejected 26 block_root {HEAD} state_root {STATE}\n", result)
    print("Orb replay", result.strip())
    with tempfile.TemporaryDirectory() as directory:
        check_cli(args.cli, config, genesis, blocks[0], envelopes / "1.ssz", Path(directory))
    if args.checkpoint:
        state, archive = args.checkpoint
        with state.open("rb") as f:
            slot = struct.unpack_from("<Q", f.read(48), 40)[0]
        require(slot in (7813, 7814), "expected slot 7813 or 7814 checkpoint")
        if slot == 7813:
            anchor = "0xb5cfe4004ba15e82d70dfc06a8d1cce6fadc122947d69df63ee9dab680c1fe8d"
            expected = "blocks 3 envelopes 3 skipped 0 requests 1 parent_requests 1 blobs 14"
        else:
            anchor = "0x27f64a092a5e93381cc1cc14ff3059f38d3813e34f3c26bffaa34c6eb656d369"
            expected = "blocks 2 envelopes 2 skipped 0 requests 0 parent_requests 1 blobs 6"
        result = invoke(args.driver, config, state, anchor, archive / "payload",
                        *(archive / f"{n}.ssz" for n in range(slot + 1, 7817)))
        require(result == expected + " rejected 26 "
                "block_root 0xafefce6c8ebe009c9d45899e05c31b17d04bf7ea6116b5012d37d8850ab3b997 "
                "state_root 0xfeea30d54f254746ba9e13e2469d73154112d34f335fd0ff253b0638d7a1f7a2\n",
                result)
        print("Additional Orb branch", result.strip())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver", type=Path)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, nargs=2, metavar=("STATE", "ARCHIVE_DIR"))
    run(parser.parse_args())
