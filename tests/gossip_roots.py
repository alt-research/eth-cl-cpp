#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check that fixture identity errors cannot satisfy expected gossip verdicts."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory


def check(binary, root, selector, wrong=None):
    p = subprocess.run([binary, root, selector], text=True, capture_output=True, timeout=60)
    if wrong is None:
        if p.returncode != 0 or p.stdout.strip() != "1 passed, 0 failed" or p.stderr:
            raise ValueError(f"original fixture failed {p}")
    elif (p.returncode != 1 or p.stdout.strip() != "0 passed, 1 failed"
          or not p.stderr.strip().endswith("gossip fixture root mismatch: " + wrong)):
        raise ValueError(f"expected a root mismatch for {wrong} {p}")


def exercise(binary, vectors, case, verdicts):
    topic = case.split("__")[0]
    selector = Path("minimal/izar/networking") / topic / "pyspec_tests" / case
    check(binary, vectors, selector)
    source = vectors / selector
    meta = (source / "meta.yaml").read_text()
    messages = re.findall(r"message:\s*([a-z_]+_0x[0-9a-f]{64}),\s*expected: (\w+)", meta)
    if [v for _, v in messages] != verdicts:
        raise ValueError("unexpected message sequence")
    anchor = re.search(r"block:\s*(block_0x[0-9a-f]{64})", meta)
    if not anchor:
        raise ValueError("missing anchor")
    with TemporaryDirectory() as tmp:
        dest = Path(tmp) / selector
        shutil.copytree(source, dest)
        # Preserve SSZ and every expected verdict. Change only the root in
        # the metadata and filename so the file still resolves and decodes.
        for name in [anchor[1], *(m for m, _ in messages)]:
            wrong = name[:-1] + ("1" if name[-1] == "0" else "0")
            original, renamed = (dest / (item + ".ssz_snappy") for item in (name, wrong))
            if renamed.exists():
                raise ValueError("ambiguous fixture name")
            original.rename(renamed)
            (dest / "meta.yaml").write_text(meta.replace(name, wrong))
            check(binary, tmp, selector, wrong)
            renamed.rename(original)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("branches", type=Path)
    parser.add_argument("vectors", type=Path)
    args = parser.parse_args()
    exercise(args.branches, args.vectors, "gossip_beacon_block__reject_wrong_proposer_index",
             ["reject"])
    exercise(args.branches, args.vectors, "gossip_execution_payload_bid__ignore_on_head_parent_timely_head",
             ["valid", "valid", "ignore"])
    print("Checked 2 original gossip timelines and 6 incorrect roots across all three verdicts")
