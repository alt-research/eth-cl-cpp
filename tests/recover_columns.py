#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Recover Gloas and Izar columns from subsets of the official signed gossip fixtures."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_columns import sample_blobs


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, default=Path("../eth-cl-refs/vectors/tests"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--threads", type=int, default=4, choices=range(1, 33))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        blobs = Path(tmp) / "blobs.bin"
        blobs.write_bytes(sample_blobs())
        subprocess.run([args.binary, args.setup, args.vectors, blobs, str(args.threads)],
                       check=True, timeout=240)
