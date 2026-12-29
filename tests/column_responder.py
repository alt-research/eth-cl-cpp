#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check the bounded column responder with official signed gossip blocks."""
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
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        blobs = Path(tmp) / "blobs.bin"
        blobs.write_bytes(sample_blobs())
        subprocess.run([args.binary, args.setup, args.vectors, blobs], check=True, timeout=150)
