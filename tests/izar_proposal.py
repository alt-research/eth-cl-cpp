#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Rebuild unsigned Izar proposals from Orb and official consensus-spec-tests inputs."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, HEAD, SLOTS, STATE, require


def invoke(binary, *args, error=None):
    result = subprocess.run([binary, *args], capture_output=True, text=True, timeout=180)
    require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
    if error is not None:
        require(result.returncode == 1 and not result.stdout and
                result.stderr.startswith("izar-proposal-test: ") and error in result.stderr,
                f"expected {error}, got {result.stdout} {result.stderr}")
        return result.stderr
    require(result.returncode == 0 and not result.stderr, f"{args[:3]} {result.stderr}")
    return result.stdout


def run_vectors(binary, vectors):
    for preset, expected in (("minimal", (41, 19, 5)), ("mainnet", (38, 16, 2))):
        cases = vectors / preset / "izar/sanity/blocks/pyspec_tests"
        paths = sorted(path for path in cases.iterdir() if path.is_dir())

        def case(path):
            args = (binary, "--vector", preset, path)
            negative = not (path / "post.ssz_snappy").exists()
            unsigned = "bls_setting: 2" in (path / "meta.yaml").read_text()
            if negative or unsigned:
                result = invoke(*args, error="izar-proposal-test:")
                reasons = {"invalid XMSS signature", "vector contains ineligible or unverified votes"}
                if negative:
                    reasons.update({"Izar slashing budget exceeded", "nobody can be slashed",
                                    "a proposer can't be slashed", "wrong Izar proposal slot",
                                    "wrong proposal slot", "wrong Izar proposal parent",
                                    "a payload's requests aren't those of its bid",
                                    "reconstructed candidate differs from archived proposal"})
                require(result.strip().removeprefix("izar-proposal-test: ") in reasons,
                        f"{path} {result}")
                return Counter({"negative" if negative else "unsigned": 1})
            fields = iter(invoke(*args).split())
            return Counter(dict(positive=1, **{key: int(value) for key, value in zip(fields, fields)}))

        with ThreadPoolExecutor(max_workers=3) as workers:
            stats = sum(workers.map(case, paths), Counter())
        require((stats["positive"], stats["negative"], stats["unsigned"]) == expected, str(stats))
        totals = tuple(stats[key] for key in ("blocks", "external_bids", "slashings", "regrouped"))
        require(totals == ((55, 2, 130, 5) if preset == "minimal" else (52, 2, 181, 4)), str(stats))
        print(f"{preset} signed cases {stats['positive']}, blocks {stats['blocks']}, "
              f"regrouped {stats['regrouped']}, external bids {stats['external_bids']}, "
              f"slashings {stats['slashings']}, negatives {stats['negative']}, "
              f"signature-disabled positive fixtures refused {stats['unsigned']}")


def run_orb(binary, cache, checkpoint):
    config, state = (cache / "cl" / name for name in ("config.yaml", "genesis.ssz"))
    for path, digest in ((config, CONFIG_SHA), (state, GENESIS_SHA)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"wrong capture file {path}")
    blocks = [cache / "blocks" / f"{slot}.ssz" for slot in SLOTS]
    envelopes = cache / "envelopes"
    args = [binary, config, state]
    report = invoke(*args, GENESIS, envelopes, *blocks)
    require(report == "blocks 177 self_bids 177 skipped_payloads 1 envelopes 176 nonempty_requests 0 "
                      f"groups 338 votes 45608 head {HEAD} state {STATE}\n", report)
    one, two, three = blocks[:3]
    invoke(*args, HEAD, envelopes, one, error="trusted parent state root mismatch")
    invoke(*args, GENESIS[:-1], envelopes, one, error="expected 32-byte")
    invoke(*args, GENESIS[:-1] + "g", envelopes, one, error="invalid hex")
    invoke(*args, GENESIS, envelopes, one, three, error="bid does not extend checkpoint")
    invoke(*args, GENESIS, envelopes, one, one, error="bid slot outside replay window")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)

        def changed(path, offset):
            raw = bytearray(path.read_bytes())
            raw[offset] ^= 1
            target = folder / path.name
            target.write_bytes(raw)
            return target

        # The first 4-byte offset and 2264-byte proposer signature precede
        # the signed block message. Its fixed part is 84 bytes.
        for offset in (0, 8, 16, 48):
            invoke(*args, GENESIS, envelopes, changed(one, 2268 + offset),
                   error="reconstructed candidate differs")
        invoke(*args, GENESIS, envelopes, changed(one, 4), error="archived proposer signature")
        invoke(*args, GENESIS, envelopes, changed(one, 2268 + 84), error="invalid RANDAO proof")
        invoke(*args, GENESIS, envelopes, one, changed(two, 422745), error="reconstructed candidate differs")
        changed(envelopes / "1.ssz", 4)
        invoke(*args, GENESIS, folder, one, two, error="invalid XMSS signature")
    print("Orb proposals matched all 177 signed blocks and 176 envelopes, 13 negative replays")

    if checkpoint:
        # The optional public branch includes a nonempty parent execution request.
        state, archive = checkpoint
        root = "0x27f64a092a5e93381cc1cc14ff3059f38d3813e34f3c26bffaa34c6eb656d369"
        report = invoke(binary, config, state, root, archive / "payload",
                        archive / "7815.ssz", archive / "7816.ssz")
        require(report == "blocks 2 self_bids 2 skipped_payloads 0 envelopes 2 nonempty_requests 1 "
                          "groups 4 votes 509 head 0xafefce6c8ebe009c9d45899e05c31b17d04bf7ea6116b5012d37d8850ab3b997 "
                          "state 0xfeea30d54f254746ba9e13e2469d73154112d34f335fd0ff253b0638d7a1f7a2\n",
                report)
        print("Orb proposals at 7815 and 7816 matched with nonempty parent requests")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--vectors", type=Path)
    parser.add_argument("--checkpoint", type=Path, nargs=2, metavar=("STATE_7814", "ARCHIVE_DIR"))
    args = parser.parse_args()
    if not (args.vectors or args.cache) or (args.checkpoint and not args.cache):
        parser.error("supply --vectors or --cache (required for --checkpoint)")
    if args.vectors:
        run_vectors(args.binary, args.vectors)
    if args.cache:
        run_orb(args.binary, args.cache, args.checkpoint)
