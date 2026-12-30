#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check retrospective Orb votes at missed slots 131–132 and the skipped bid at 133."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from branch_missed import field, number, root
from orb_probe_history import check_full_duty, data_root, expected
from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, SLOTS, require
from orbit_pending import TARGETS
from range_engine import HEAD_130, STATE_130

ROOTS = {130: (HEAD_130, STATE_130), **TARGETS}


def bid(block):
    # Izar blocks contain a signed bid after the VRF, graffiti and three lists.
    body = field(field(block), 80)
    message = field(field(body, 1364))
    return root(message, 0), root(message, 64)


def claims(block, slot):
    # Preserve the signed data of *both* views. Their common slot and
    # checkpoints don't imply agreement on the head or payload index.
    body = field(field(block), 80)
    votes = body[number(body, 1360, 4):number(body, 1364, 4)]
    offsets = [number(votes, i, 4) for i in range(0, number(votes, 0, 4), 4)] + [len(votes)]
    result = {}
    for begin, end in zip(offsets, offsets[1:]):
        vote = votes[begin:end]
        if number(vote, 4) == slot:
            key = (root(vote, 20), number(vote, 12))
            require(key not in result, "unexpected repeated vote data")
            result[key] = vote[4:132]
    return result


def run(args, tmp):
    config, genesis = args.cache / "cl/config.yaml", args.cache / "cl/genesis.ssz"
    require(sha256(config.read_bytes()).hexdigest() == CONFIG_SHA and
            sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb inputs")
    envelopes = args.cache / "envelopes"
    blocks = {s: args.cache / f"blocks/{s}.ssz" for s in SLOTS if s <= 135}
    post = {s: tmp / f"post-{s}.ssz" for s in (130, 133, 134)}

    # Replay through the signed 130 envelope. The snapshot at 133 must be
    # post-block, before the next signed bid proves the payload was skipped.
    for start, end in ((0, 130), (130, 133), (133, 134)):
        trusted = ROOTS[start][1] if start else GENESIS
        paths = [file for s, file in blocks.items() if start < s <= end]
        payloads = [] if end == 133 else ["--payload-dir", envelopes]
        cmd = [args.beacon, "blocks", "--config", config, "--quiet", "--threads", str(args.jobs),
               "--state-root", trusted, "--target-root", ROOTS[end][0], "--out", post[end],
               *payloads, post[start] if start else genesis, *paths]
        lines = subprocess.check_output(cmd, timeout=360, text=True).splitlines()
        checked = len(paths) if payloads else 0
        require("state_root " + ROOTS[end][1] in lines and "block_root " + ROOTS[end][0] in lines
                and f"blocks {len(paths)} envelopes {checked} engine unchecked" in lines,
                f"wrong signed replay through {end}")

    captured = {s: blocks[s].read_bytes() for s in ROOTS}
    bids = {s: bid(block) for s, block in captured.items()}
    require(bids[130][1] == bids[133][0] == bids[134][0] != bids[133][1]
            and bids[135][0] == bids[134][1], "wrong execution ancestry at 133")

    def invoke(slot, parent, child, *extra, error=None, block=None, tip=None):
        cmd = [args.binary, "probe-history", config, str(slot), ROOTS[parent][1], post[parent],
               tip or ROOTS[child][0], block or blocks[child], *extra]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if error:
            require(result.returncode == 1 and not result.stdout and error in result.stderr,
                    f"expected {error}, got {result.returncode} {result.stderr}")
            return
        require(result.returncode == 0, result.stderr)
        return json.loads(result.stdout)

    # Slot 133 is a real block. Only its payload was skipped. The two
    # actually missed slots belong to the prior Full head at 130.
    history = post[134].read_bytes()
    for slot, parent, child, counts in ((130, 130, 133, (238, 0)),
                                        (131, 130, 133, (231, 0)),
                                        (132, 130, 133, (233, 0)),
                                        (133, 133, 134, (8, 225)),
                                        (134, 134, 135, (224, 10))):
        full = bids[child][0] == bids[parent][1]
        args_in = [envelopes / f"{parent}.ssz"] if full else []
        wanted = expected(slot, ROOTS[parent][0], ROOTS[child][0], captured[child],
                          post[parent].read_bytes(), history, counts)
        wanted["branch"] = "full" if full else "empty"
        actual = invoke(slot, parent, child, *args_in, "--expect-data-root", wanted["data_root"])
        require(actual == wanted, f"wrong duty or attestation at {slot}")
        if slot > parent:
            check_full_duty(args.binary, config, post[parent].read_bytes(), ROOTS[parent][1],
                            args_in[0].read_bytes(), wanted)
        if not full:
            require(invoke(slot, parent, child) == wanted, "different unpinned Empty result")

    canonical = TARGETS[133][0]
    seen = claims(captured[134], 133)
    require(set(seen) == {(canonical, 0), (HEAD_130, 1)}, "wrong competing 133 votes")
    chosen, other = seen[canonical, 0], seen[HEAD_130, 1]
    require(chosen[48:] == other[48:], "different signed checkpoints")
    # Hold the authentic signed replay fixed and alter just the claimed
    # head or index, then present the complete competing signed claim.
    mismatch = "attestation data root mismatch"
    option = "--expect-data-root"
    for candidate in (chosen[:8] + other[8:16] + chosen[16:],
                      chosen[:16] + other[16:48] + chosen[48:], other):
        invoke(133, 133, 134, option, data_root(candidate), error=mismatch)
    delayed = claims(captured[135], 134)[canonical, 1]
    invoke(134, 134, 135, envelopes / "134.ssz", option, data_root(delayed), error=mismatch)
    invoke(134, 133, 134, error="vote outside parent-child interval")
    invoke(133, 133, 134, envelopes / "130.ssz", error="unselected parent envelope")
    invoke(132, 130, 133, error="required parent envelope")
    invoke(133, 133, 134, tip=canonical, error="wrong child or parent root")
    invoke(133, 133, 134, option, error="missing or repeated --expect-data-root")
    invoke(133, 133, 134, option, "0x12", error="bad root length")
    invoke(133, 133, 134, option, data_root(chosen), option, data_root(chosen),
           error="missing or repeated --expect-data-root")
    bad = tmp / "bad-child.ssz"
    raw = bytearray(captured[134])
    raw[4] ^= 1
    bad.write_bytes(raw)
    invoke(133, 133, 134, block=bad, error="invalid XMSS signature")
    print("Verified Orb 130–134, 934 signed seats including 8 for Empty 133 and 464 at missed slots")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
