#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Plan retention on disposable archives built from signed, offline captures."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from backfill_cli import GLOAS_16, GLOAS_GENESIS, GLOAS_HEAD, GLOAS_STATE
from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, HEAD, SLOTS, STATE, STATE_SHA, require


def run(cmd, error=None):
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
    if error:
        require(result.returncode == 1 and not result.stdout and error in result.stderr, result)
    else:
        require(result.returncode == 0 and not result.stderr, result)
    return result.stdout


def snapshot(folder):
    def record(path):
        info = path.lstat()
        digest = sha256(path.read_bytes()).digest() if not path.is_symlink() and path.is_file() else None
        return info.st_ino, info.st_mode, info.st_mtime_ns, digest
    return {p.relative_to(folder): record(p) for p in folder.rglob("*")}


def exercise(build, data, tmp, *, orb=False):
    store = tmp / "archive"
    if orb:
        config, initial = data / "cl/config.yaml", data / "cl/genesis.ssz"
        require(sha256(config.read_bytes()).hexdigest() == CONFIG_SHA and
                sha256(initial.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb inputs")
        genesis, tip, terminal = GENESIS, HEAD, STATE
        blocks = {s: data / f"blocks/{s}.ssz" for s in SLOTS}
        ends = [63, 64, 128, 192]
        final_epoch, final_slot = 4, 128
    else:
        config, initial = data / "config.yaml", data / "states/start.ssz"
        genesis, tip, terminal = GLOAS_GENESIS, GLOAS_HEAD, GLOAS_STATE
        blocks = {s: data / f"blocks/{s:08d}.ssz" for s in range(1, 40)}
        ends = [7, 15, 16, 23, 39]
        final_epoch, final_slot = 2, 16

    # Pin every boundary to the signed state's commitment and its actual
    # child's parent root. Slot numbers alone do not identify a branch.
    roots, heads = {0: genesis}, {ends[-1]: tip}
    previous = 0
    for slot, path in blocks.items():
        raw = path.read_bytes()
        at = int.from_bytes(raw[:4], "little")
        require(int.from_bytes(raw[at:at+8], "little") == slot, "wrong captured slot")
        heads[previous] = "0x" + raw[at+16:at+48].hex()
        roots[slot] = "0x" + raw[at+48:at+80].hex()
        previous = slot
    require(roots[previous] == terminal and (orb or heads[16] == GLOAS_16), "wrong capture")
    states = {0: initial}
    start = 0
    for end in ends:
        states[end] = tmp / f"{end}.ssz"
        batch = [path for s, path in blocks.items() if start < s <= end]
        out = run([build / "beacon", "blocks", "--quiet", "--threads", "2", "--config", config,
                   "--archive-dir", store, "--state-root", roots[start], "--target-root", heads[end],
                   "--payload-dir", data / "envelopes", "--out", states[end], states[start], *batch])
        require(f"state_root {roots[end]}\n" in out, "wrong replayed state")
        start = end
    parts = sorted((store / "ranges").iterdir())
    require(len(parts) == len(ends), "wrong archive shape")
    if orb:
        require(sha256(states[192].read_bytes()).hexdigest() == STATE_SHA, "wrong Orb state")
    else:
        require(states[39].read_bytes() == (data / "states/before.ssz").read_bytes(), "wrong tip")

    def check(cut, keep=None, *, error=None, trusted=genesis, head=tip, pin=None, extra=()):
        cmd = [build / "archive-retention", "--config", config, "--archive-dir", store,
               "--state-root", trusted, "--target-root", head, "--retain-state-root",
               pin or roots[cut], *extra, initial, states[cut]]
        before = snapshot(tmp)
        out = run(cmd, error)
        require(snapshot(tmp) == before, "planner modified the archive or checkpoint")
        if error:
            return
        rows, candidates, cold, hot = [], 0, 0, 0
        for end, part in zip(ends, parts):
            blocks_n = len(list((part / "blocks").iterdir()))
            envelopes = len(list((part / "envelopes").iterdir()))
            size = sum(p.stat().st_size for p in part.rglob("*") if p.is_file())
            if end < keep:
                action = "candidate"
                candidates += 1
                cold += size
            else:
                action = "retain"
                hot += size
            rows.append(f"{action}\t{part.name}\t{blocks_n}\t{envelopes}\t{size}")
        expected = ["mode plan", f"target_slot {ends[-1]} target_root {tip}",
                    f"finalized_epoch {final_epoch} finalized_slot {final_slot} finalized_root {heads[final_slot]}",
                    f"restart_slot {cut} restart_root {heads[cut]} keep_from_block {keep}",
                    f"candidate_ranges {candidates} candidate_bytes {cold} retained_ranges {len(parts)-candidates} retained_bytes {hot}",
                    "action\trange\tblocks\tenvelopes\tbytes", *rows]
        require(out.splitlines() == expected, out)

    if orb:
        # The slot-128 state still needs the signed slot-64 block to
        # recover its own finalized execution label after a restart.
        check(128, 64)
        print("Orb retention kept the slot-64 witness, including skipped slots and the 133 bid skip")
        return

    check(7, 7)
    check(15, 15)
    check(16, 16)
    check(16, error="unknown, missing or duplicate", extra=["--apply"])
    check(16, error="retained state root mismatch", pin=roots[7])
    check(16, error="trusted state root mismatch", trusted=roots[7])
    check(16, error="wrong selected archive head", head=heads[23])
    check(23, error="not finalized")
    check(39, error="nonterminal range")
    old = states[16].read_bytes()
    changed = bytearray(old)
    changed[176] ^= 1
    states[16].write_bytes(changed)
    report = run([build / "beacon", "state", "--config", config, "--threads", "2", states[16]])
    pin = next(line.split()[1] for line in report.splitlines() if line.startswith("state_root "))
    check(16, error="off the selected branch", pin=pin)
    states[16].write_bytes(old)

    for path, message in ((store / ".stage-interrupted", "only ranges"),
                          (parts[2] / "columns", "unsupported archive entry"),
                          (store / "ranges" / (parts[0].name[:-64] + "f"*64), "overlapping")):
        path.mkdir()
        check(16, error=message)
        path.rmdir()
    saved = tmp / "saved"
    parts[1].rename(saved)
    check(16, error="disconnected archive anchor")
    saved.rename(parts[1])
    block = parts[0] / f"blocks/{1:020d}.ssz"
    block.rename(saved)
    block.symlink_to(saved)
    check(16, error="regular file")
    block.unlink()
    os.link(saved, block)
    check(16, error="shared archive file")
    saved.unlink()
    old = block.read_bytes()
    block.write_bytes(old[:4] + bytes([old[4] ^ 1]) + old[5:])
    check(16, error="signature")
    block.write_bytes(old)

    # A legitimate HTTP 404 at the archive tip still defers a retention plan.
    manifest = parts[-1] / "manifest.tsv"
    payload = parts[-1] / "envelopes/39.ssz"
    original = manifest.read_text()
    require(original.endswith("\tverified\n"), "expected a verified terminal envelope")
    manifest.write_text(original.removesuffix("verified\n") + "pending\n")
    payload.rename(saved)
    check(16, error="missing signed payload envelope")
    saved.rename(payload)
    manifest.write_text(original)

    # Recreate a recovered anchor envelope across a publication boundary.
    manifest = parts[2] / "manifest.tsv"
    payload = parts[2] / "envelopes/16.ssz"
    manifest.write_text(manifest.read_text().replace("\tverified\n", "\tpending\n"))
    payload.rename(saved)
    check(16, error="archive envelope disagrees with verified child")
    saved.rename(parts[3] / "envelopes/16.ssz")
    manifest = parts[3] / "manifest.tsv"
    manifest.write_text(manifest.read_text().replace("\tnone\tunchecked", "\tverified\tunchecked"))
    check(16, 16)
    print("Fulu/Gloas retention verified 39 blocks, exact inventories, restart, recovery and rejections")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("--orb", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        exercise(args.build, args.devnet, Path(tmp))
    if args.orb:
        with TemporaryDirectory() as tmp:
            exercise(args.build, args.orb, Path(tmp), orb=True)
