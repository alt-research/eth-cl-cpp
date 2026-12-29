#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed Izar inclusion evidence using the offline Orbit genesis capture."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, require

VOTED = "0xf7fe3c94fe4a89b358695ec350f5ac4cd5caa56a0b0339d4226a92b25dfb1e67"
INCLUDED = "0xccc6d4683347f7a50418befdee70c0594dd6598cb3b763f28eb2b5b51f0ccb2d"
TIP = "0x1d1c021f54eefd7a4bc3513cec2d24710c6d658db42bc1c62e16e02aa3a24ccf"
VOTE_DATA = "0x7320be00ded6cc1af9e0bdf0114eac7436bae0012726dc75d33d50691120f727"
BLOCK_TWO_SHA = "b2a7913336fafc9974c69956d3352494a058340edfc7292a6bc9ba37fbdcae1e"


def run(binary, cache, tmp):
    config, state = (cache / "cl" / name for name in ("config.yaml", "genesis.ssz"))
    one, two, three = blocks = [cache / "blocks" / f"{i}.ssz" for i in (1, 2, 3)]
    envelopes = cache / "envelopes"
    for path, digest in ((config, CONFIG_SHA), (state, GENESIS_SHA), (two, BLOCK_TWO_SHA)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"wrong capture file {path}")

    checked = rejected = 0

    def check(*flags, index="38630", slot="1", anchor=GENESIS, branch=blocks, error=None):
        nonlocal checked, rejected
        cmd = [binary, config, state, anchor, index, slot, *branch, *flags]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("inclusion: ") and error in result.stderr,
                    f"expected rejection {error} for {cmd}, got {result.stdout} {result.stderr}")
            rejected += 1
            return
        require(result.returncode == 0 and not result.stderr, str(cmd) + result.stderr)
        checked += 1
        return result.stdout

    # Committee 1, position 0 uses the second aggregation range. Its
    # signature is at position 185 in the sorted list of signed indices.
    result = check("--tip", TIP, "--vote-head", VOTED, "--payload-dir", envelopes)
    require(result == f"validator 38630 vote_slot 1 voted_head {VOTED} data_root {VOTE_DATA} "
                      "committee 1 position 0 signature_index 185\n"
                      f"inclusion_slot 2 block_root {INCLUDED} tip {TIP} blocks 3 envelopes 3\n",
            result)
    result = check(index="3007", branch=[one, two])
    require("committee 0 position 0 signature_index 15\ninclusion_slot 2 " in result, result)
    result = check(index="4446", slot="0")
    require("committee 0 position 14 signature_index 0\ninclusion_slot 3 " in result, result)

    # Both validators belong to participating committees but their bits are clear.
    for absent in ("37197", "35190"):
        check(index=absent, branch=[one, two], error="no matching vote")
    check(index="4446", slot="0", branch=[one, two], error="no matching vote")
    check(slot="2", error="no matching vote")
    check("--vote-head", TIP, error="no matching vote")
    check("--tip", INCLUDED, error="terminal root mismatch")
    check(anchor=VOTED, error="trusted parent state root mismatch")
    check(index="18446744073709551615", error="unknown validator")
    check(index="18446744073709551616", error="invalid decimal")
    check(slot="-1", error="invalid decimal")
    check(slot="01", error="invalid decimal")
    for bad in (GENESIS[2:], GENESIS[:-2], GENESIS + "00", "0X" + GENESIS[2:]):
        check(anchor=bad, error="expected a 32-byte 0x root")
    check(anchor=GENESIS[:-1] + "z", error="invalid hex")
    check("--tip", GENESIS[:-1] + "g", error="invalid hex")
    check("--vote-head", "0x00", error="expected a 32-byte 0x root")
    check("--tip", TIP, "--tip", TIP, error="repeated root")
    check("--tip", error="missing")
    check(branch=[], error="inclusion CONFIG")
    check(branch=[one, three], error="block does not extend")
    check(branch=[one, two, two], error="block slot out of replay range")

    def flip(file, offset):
        data = bytearray(file.read_bytes())
        data[offset] ^= 1
        target = tmp / file.name
        target.write_bytes(data)
        return target

    # Offset 422745 starts validator 38630's XMSS signature in the pinned block.
    check(branch=[one, flip(two, 422745)], error="invalid XMSS signature")
    # Reject a corrupted block after the matching vote, with no partial output.
    check(branch=[one, two, flip(three, 4)], error="invalid XMSS signature")
    print(f"Offline Izar inclusion passed, {checked} matches, {rejected} rejections")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        run(args.binary, args.cache, Path(tmp))
