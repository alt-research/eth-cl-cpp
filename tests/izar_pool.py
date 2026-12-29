#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Reconstruct Izar attestation groups from an offline Orb devnet 1 capture."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, HEAD, SLOTS, STATE, require

BLOCK_TWO_SHA = "b2a7913336fafc9974c69956d3352494a058340edfc7292a6bc9ba37fbdcae1e"


def run(binary, cache, tmp):
    config, state = (cache / "cl" / name for name in ("config.yaml", "genesis.ssz"))
    blocks = [cache / "blocks" / f"{slot}.ssz" for slot in SLOTS]
    one, two, three = blocks[:3]
    for path, digest in ((config, CONFIG_SHA), (state, GENESIS_SHA), (two, BLOCK_TWO_SHA)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"wrong capture file {path}")

    rejected = 0

    def check(branch, error=None, anchor=GENESIS):
        nonlocal rejected
        result = subprocess.run([binary, config, state, anchor, *branch],
                                capture_output=True, text=True, timeout=180)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("izar-pool-test: ") and error in result.stderr,
                    f"expected {error}, got {result.stdout} {result.stderr}")
            rejected += 1
            return
        require(result.returncode == 0 and not result.stderr, result.stderr)
        return result.stdout

    report = check(blocks)
    require(report == "blocks 177 groups 338 signatures 45608 orbit 5632 multi_committee 318 "
                      "previous_epoch 12 reward_signatures 45608 inputs 1 groups_limit 1 "
                      f"orbit_limit 1 stale 1 head {HEAD} state {STATE}\n", report)
    check([], "izar-pool-test CONFIG")
    check([one], "trusted parent state root mismatch", anchor=HEAD)
    check([one], "expected a 32-byte", anchor=GENESIS[:-1])
    check([one], "invalid hex", anchor=GENESIS[:-1] + "g")
    check([one, one], "invalid proposal slot")
    check([one, three], "block does not extend checkpoint")

    def changed(offset, mask=1):
        data = bytearray(two.read_bytes())
        data[offset] ^= mask
        path = tmp / "two.ssz"
        path.write_bytes(data)
        return path

    # In the pinned second block the first attestation starts at byte 3728.
    # Both committees are selected, with a 256-bit aggregation and delimiter.
    check([one, changed(3728 + 136)], "bits don't fit")
    check([one, changed(3728 + 144)], "wrong number of signatures")
    check([one, changed(3728 + 144, 0x11)], "reconstructed Izar attestations differ")
    check([one, changed(3728 + 12)], "reconstructed Izar attestations differ")
    check([one, changed(422745)], "reconstructed Izar attestations differ")
    # Exchange two otherwise valid signatures to test sorted index binding.
    raw = two.read_bytes()
    offset, width = 3905, 2264
    path = tmp / "swapped.ssz"
    path.write_bytes(raw[:offset] + raw[offset + width:offset + 2 * width] +
                     raw[offset:offset + width] + raw[offset + 2 * width:])
    check([one, path], "reconstructed Izar attestations differ")
    check([one, changed(4)], "invalid XMSS signature")
    print(f"Offline Izar pool rebuilt 338 groups across 177 blocks, 45608 votes, {rejected} rejections")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        run(args.binary, args.cache, Path(folder))
