#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Reproduce signed consensus-specs v1.7.3 column gossip vectors offline."""
import argparse
from pathlib import Path
from random import Random
import subprocess
import tempfile


def sample_blobs(count=15):
    # The gossip fixtures include the signed block and expected sidecar, but
    # omit blob bytes. Use the public sample generator's seed and field encoding
    # from consensus-specs test/helpers/blob.py, no proposer/builder credentials.
    rng = Random(5566)
    modulus = 52435875175126190479447740508185965837690552500527637822603658699938581184513
    return b"".join(rng.randrange(modulus).to_bytes(32, "big") for _ in range(4096 * count))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, default=Path("../eth-cl-refs/vectors/tests"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--threads", type=int, default=4, choices=range(1, 33))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        blobs = Path(folder) / "test-blobs.bin"
        blobs.write_bytes(sample_blobs())
        subprocess.run([args.binary, args.setup, args.vectors, blobs, str(args.threads)],
                       check=True, timeout=150)


if __name__ == "__main__":
    main()
