#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay both signed Orb siblings in one fork-choice store from a trusted checkpoint."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from orbit import require
from orbit_siblings import (ANCHOR, ANCHOR_BLOCK, BLOCKS, ENVELOPES, HEAD, PAYLOADS,
                            SIBLING, SLOTS, STATE, capture)

ANCHOR_SHA = "c2b5e3b12ff8840134f7d8b732cf061cbffc899cc429dda98c9003748d98b769"
EXECUTION_8113 = "0x4391e6f48c9039357ecc4bca0f75ed06b3a006d8756b670f0982605d58a212cf"


def offset(raw, pos=0):
    return int.from_bytes(raw[pos:pos + 4], "little")


def root(raw):
    require(len(raw) == 32, "short SSZ root")
    return "0x" + raw.hex()


def commitments(blocks, envelopes, roots):
    # The head can select its own payload, but the safe label comes from
    # the confirmed block's bid parent. Index the latter by beacon root.
    execution, parents = {}, {}
    previous = None
    for slot in PAYLOADS:
        raw = envelopes[slot].read_bytes()
        message = raw[offset(raw):]
        header = message[offset(message):offset(message) + 540]
        require(root(message[16:48]) == roots[slot] and
                int.from_bytes(header[532:540], "little") == slot, f"wrong envelope {slot}")
        parent = parents[roots[slot]] = root(header[:32])
        require(previous is None or parent == previous, f"disconnected execution chain at {slot}")
        execution[slot] = previous = root(header[472:504])

    # 8115 has no envelope. Its signed Izar bid follows the fixed VRF
    # reveal, graffiti and three SSZ list offsets in the block body.
    raw = blocks[8115].read_bytes()
    block = raw[offset(raw):]
    body = block[offset(block, 80):]
    signed = body[offset(body, 33 * 40 + 32 + 3 * 4):]
    bid = signed[offset(signed):]
    require(root(bid[32:64]) == roots[8113] and
            root(bid[:32]) == execution[8113] == EXECUTION_8113 and
            root(bid[64:96]) != execution[8113], "wrong signed sibling bid")
    execution[8115] = parents[SIBLING] = root(bid[:32])
    return execution, parents


def run(args, tmp):
    cache = args.cache.resolve()
    files, roots, messages = capture(cache, False)
    anchor = args.anchor_block.resolve()
    require(sha256(anchor.read_bytes()).hexdigest() == ANCHOR_SHA, "wrong signed 8096 anchor")
    blocks = {s: files[BLOCKS + roots[s]] for s in SLOTS}
    envelopes = {s: files[ENVELOPES + roots[s]] for s in PAYLOADS}
    states = {8096: ANCHOR, **{s: m["state_root"] for s, m in messages.items()}}
    execution, parents = commitments(blocks, envelopes, roots)
    # Follow the parent links in the captured signed headers. Neither sibling
    # can confirm the other, and 8115 is absent from 8116's ancestry.
    ancestry = {ANCHOR_BLOCK: {ANCHOR_BLOCK}}
    for slot in SLOTS:
        ancestry[roots[slot]] = ancestry[messages[slot]["parent_root"]] | {roots[slot]}
    checkpoint, events = cache / "check-8096.ssz", tmp / "observations"
    proof = ["--anchor-state-root", ANCHOR, "--anchor-block", anchor]

    def invoke(lines, *, options=proof, start=checkpoint, tip=HEAD, post=STATE, error=None):
        events.write_text("\n".join(lines) + "\n")
        cmd = [args.binary, "--config", cache / "config.yaml", *options, "--events", events,
               "--target-block-root", tip, "--target-state-root", post, "--assume-available",
               "--assume-valid", start]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=120)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("beacon-forks: ") and error in result.stderr,
                    f"expected {error!r}, got {result}")
            return
        require(result.returncode == 0, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def schedule(delayed=False, sibling=blocks[8115]):
        lines = [f"8096 0 envelope {envelopes[8096]}", "8096 4 observe"]
        for slot in SLOTS:
            # In the second walk 8115 is the only child of 8113 when we
            # observe it. Deliver its competitor just before its child 8116.
            if delayed and slot == 8116:
                lines.extend([f"8116 0 block {blocks[8114]}", f"8116 1 envelope {envelopes[8114]}"])
            if not (delayed and slot == 8114):
                path = sibling if slot == 8115 else blocks[slot]
                lines.append(f"{slot} 2 block {path}")
                if slot in envelopes:
                    lines.append(f"{slot} 3 envelope {envelopes[slot]}")
            lines.append(f"{slot} 4 observe")
        return lines

    def check(delayed):
        rows = invoke(schedule(delayed))
        require(len(rows) == 33, "missing fork-choice observations")
        for slot, row in enumerate(rows, 8096):
            head = row["head_slot"]
            unseen = delayed and slot in (8114, 8115)
            require(8096 <= head <= slot and not (unseen and head == 8114), "unknown selected block")
            require(row["slot"] == slot and row["head"] == roots[head] and row["state"] == states[head]
                    and row["branch"] == ("empty" if head == 8115 else "full")
                    and row["execution"] == execution[head], f"wrong selected branch at {slot}: {row}")
            require(row["index"] == int(head < slot and head != 8115) and
                    row["target_epoch"] == slot // 32 and row["target_root"] == roots[slot // 32 * 32],
                    f"wrong attestation at {slot}")
            require(row["confirmed"] in ancestry[row["head"]] and
                    row["safe"] == parents[row["confirmed"]], f"wrong confirmation at {slot}: {row}")
            require(row["verified"] is (slot == 8128) and row["removed"] == 0 and
                    row["retained"] == slot - 8095 - int(unseen) and row["finalized_epoch"] == 253 and
                    row["availability"] == row["execution_mode"] == "assumed" and
                    row["finalized"] == parents[ANCHOR_BLOCK], f"wrong retained history at {slot}: {row}")
        require(rows[0]["head"] == ANCHOR_BLOCK and rows[-1]["head"] == HEAD and
                rows[-1]["state"] == STATE and rows[-1]["retained"] == 33, "wrong terminal branch")
        if delayed:
            require(rows[18]["head"] == roots[8113] and rows[19]["head"] == SIBLING and
                    rows[19]["execution"] == EXECUTION_8113, "did not select the signed alternative")
        else:
            require(rows[18]["head"] == roots[8114], "missed the timely 8114 block")
        return rows

    timely, delayed = check(False), check(True)
    require(timely[-1] == delayed[-1], "arrival order changed terminal selection")

    def tamper(path, pos, name):
        raw = bytearray(path.read_bytes())
        raw[pos] ^= 1
        bad = tmp / f"{name}.ssz"
        bad.write_bytes(raw)
        return bad

    initial = schedule()[:2]
    wrong_proof = "supply --genesis-state-root or both --anchor-state-root and --anchor-block"
    for opts in (proof[:2], proof[2:], [*proof, "--genesis-state-root", ANCHOR]):
        invoke(initial, options=opts, error=wrong_proof)
    invoke(initial, options=["--anchor-state-root", STATE, *proof[2:]], error="anchor state root mismatch")
    invoke(initial, options=[*proof[:3], blocks[8097]], error="anchor block mismatch")
    # Alter only the anchor graffiti, keeping its slot, post-state, bid and signature.
    raw = anchor.read_bytes()
    message = offset(raw)
    graffiti = message + offset(raw, message + 80) + 33 * 40
    invoke(initial, options=[*proof[:3], tamper(anchor, graffiti, "body")], error="anchor block mismatch")
    invoke(initial, options=[*proof[:3], tamper(anchor, 4, "signature")], error="invalid XMSS signature")
    bad = tamper(envelopes[8096], 4, "envelope")
    invoke([f"8096 0 envelope {bad}", initial[1]], error="invalid XMSS signature")
    invoke(initial, start=tamper(checkpoint, 40, "non-boundary"), error="expected nonzero epoch boundary anchor")
    invoke([f"8096 0 block {anchor}", *initial], error="duplicate beacon block")
    invoke(initial[1:], error="unknown execution payload timestamp")
    invoke(schedule()[2:5], error="contiguous")
    # Even an eventually losing sibling must pass the signature check.
    invoke(schedule(sibling=tamper(blocks[8115], 4, "sibling")), error="invalid XMSS signature")
    invoke(schedule(), tip=SIBLING, post=states[8115], error="target block root mismatch")
    print("Orb retained 33 blocks, selected signed sibling 8115 before late 8114 and converged at 8128")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--anchor-block", type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory:
        run(parser.parse_args(), Path(directory))
