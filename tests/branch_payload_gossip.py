#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed payload votes from the pinned minimal Izar fork-choice vectors."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

from branch_gossip import fork_digest, topic
from orbit import require

# All cases start from the same genesis, then the same signed block and payload.
# Roots come from anchor_block, steps.yaml and the signed SSZ block headers.
GENESIS = "0xfa84275b311322affc516ce92bc8c06a2d69514856cf26374ebf3d44efe11108"
ANCHOR = "0x975c5137160bf0c19c02fb50006296c88ed3648309520f46f5b0efc70cfbfa38"
REGISTRY = bytes.fromhex("406e66a320d469224165eb09bdd13e5ce7f8581eecb13914164fe08033e38ae7")
FIRST = "0x9f03dca9cbefee89e72819d1380bceb488d45b706c3e6d19f121f4627a98ce69"
CHILD = "0x525acff52da2fe9cc4aaaaa195608cb315047bf3180cc5116f732428f989136b"
STATES = {
    FIRST: "0xb386c30bad43681741ff4d534234411fec66bdf7868aa5d488faabef7cc2da17",
    CHILD: "0x8d4ba7fc3b02b10dba293ff57d19432093f2706e9256e96228edf859355c276c",
    "0xfe6779b904aa01480bf0391bf6fcc1312e1adfedc208a60ad483e1b1dfad65fc":
        "0x07ec40d83696edc98d5a0521bb250690d2f2d8f0b83bd64ef0456f043a86f970",
    "0x66b6ac8071f40bf0e9b133fb6e42ef6d76cfcdbd185211a2b6bdc243c1cfd6e1":
        "0xa121821bc52ee266d26b0e16d8946890d4e45933aced2965a56fa1839822f103",
}
INITIAL = dict(slot=1, head_slot=1, head=FIRST, state=STATES[FIRST], branch="full", index=0,
               source_epoch=0, target_epoch=0, target_root=ANCHOR, finalized_epoch=0,
               execution="0x7dea11f870b1e91046574b86c0b8153066bf02fdc5a2cdd8227ab0c3e5921a65",
               safe="0x74e5323ecda27ff1e0f17f8656b9775b5cc3eef19b69bda9f6dde0e3233654bc",
               finalized="0x" + "00" * 32, confirmed=ANCHOR, retained=2, removed=0,
               execution_mode="assumed", availability="assumed", verified=True)
VOTE = "payload_attestation_message"
DIGEST = fork_digest(bytes.fromhex("09000001"), REGISTRY, 0, 9)
GROUPS = ("get_head", "payload_boost", "payload_data_availability", "payload_timeliness")


def cases(base):
    folders = [path for group in GROUPS for path in sorted((base / group / "pyspec_tests").iterdir())
               if path.is_dir() and any(path.glob(VOTE + "_*.ssz_snappy"))]
    # Bind the exact set of inputs before extracting this small subset of steps.yaml.
    digest = sha256()
    for folder in folders:
        for f in sorted([folder / "config.yaml", folder / "steps.yaml", *folder.glob("*.ssz_snappy")]):
            digest.update(f.relative_to(base).as_posix().encode() + b"\0")
            digest.update(sha256(f.read_bytes()).digest())
    require(len(folders) == 17 and digest.hexdigest() ==
            "b1ca44b6adbb0bd82f832279c670d477cd3694f8b2b4b0bf13338f9c06cf57ae",
            "changed minimal Izar payload-vote fixtures")
    return folders


def timeline(folder, *, direct=False):
    steps = (folder / "steps.yaml").read_text()
    ticks = re.findall(r"tick: (\d+)", steps)
    require(ticks in (["6", "12"], ["6", "15"]), "unexpected slot timing")
    delay = (int(ticks[1]) - 12) * 1000
    names = re.findall(r"\b(?:block|execution_payload_envelope|payload_attestation_message)_0x[0-9a-f]{64}", steps)
    block, envelope, *votes, child = names
    require(block == "block_" + FIRST and envelope.startswith("execution_payload_envelope_") and
            child.startswith("block_") and votes and all(v.startswith(VOTE + "_") for v in votes),
            f"unexpected steps in {folder.name}")
    head = re.findall(r"head:\s+slot: (\d+)\s+root: '(0x\w+)'\s+payload_status: (\d+)", steps)[-1]
    slot, target, status = head
    require((slot, target, status) in (("1", FIRST, "1"), ("2", child[6:], "0")),
            f"unexpected head in {folder.name}")

    def event(name, kind, op, time="1 0"):
        action = op if direct else "gossip " + topic(DIGEST, kind)
        return f"{time} {action} {folder / (name + '.ssz_snappy')}"

    prefix = [event(block, "beacon_block", "block"), event(envelope, "execution_payload", "envelope"),
              *(event(v, VOTE, "payload_vote") for v in votes), "1 0 observe"]
    return prefix, [event(child, "beacon_block", "block", f"2 {delay}"), f"2 {delay} observe"], target


def run(args, tmp):
    folders = cases(args.vectors.resolve() / "minimal/izar/fork_choice")
    log = tmp / "events"
    require(DIGEST == "6ff4c8ff", "wrong minimal Izar fork digest")

    def invoke(folder, lines, target=FIRST, error=None):
        log.write_text("\n".join(lines) + "\n")
        cmd = [args.binary, "--config", folder / "config.yaml", "--events", log,
               "--genesis-state-root", GENESIS, "--target-block-root", target,
               "--target-state-root", STATES[target], "--assume-valid", "--assume-available",
               folder / "anchor_state.ssz_snappy"]
        r = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
        require("Sanitizer" not in r.stderr and "runtime error:" not in r.stderr, r.stderr)
        if error:
            require(r.returncode == 1 and not r.stdout and r.stderr.startswith("beacon-forks: ") and
                    error in r.stderr, f"{folder.name}: expected {error!r}, got {r}")
            return
        require(r.returncode == 0, f"{folder.name}: {r.stderr}")
        return [json.loads(line) for line in r.stdout.splitlines()]

    packets, completed = [], 0
    for folder in folders:
        prefix, tail, target = timeline(folder)
        packets.extend(sha256(Path(line.split()[-1]).read_bytes()).digest() for line in prefix[2:-1])
        require(invoke(folder, prefix) == [INITIAL], f"wrong vote prefix in {folder.name}")
        if target not in (FIRST, CHILD):
            # An Empty child on the genesis payload inherits no known execution
            # timestamp. The checkpoint CLI must withhold even the slot-1 report.
            invoke(folder, prefix + tail, target, "unknown execution payload timestamp")
            continue
        terminal = dict(INITIAL, slot=2, index=1, retained=3)
        if target == CHILD:
            terminal.update(head_slot=2, head=CHILD, state=STATES[CHILD], branch="empty", index=0)
        expected = [dict(INITIAL, verified=False), terminal]
        raw, suffix, _ = timeline(folder, direct=True)
        require(invoke(folder, prefix + tail, target) == invoke(folder, raw + suffix, target) == expected,
                f"wrong payload-vote decision in {folder.name}")
        completed += 1
    require((len(packets), len(set(packets)), completed) == (95, 17, 7), "changed payload-vote coverage")

    full = next(f for f in folders if f.name == "get_head_full_payload_tiebreak")
    prefix, _, _ = timeline(full)
    block, envelope, vote = prefix[:3]
    other = timeline(full.with_name("get_head_empty_payload_tiebreak"))[0][2]
    # Both signed messages are from validator 0, with opposing payload flags.
    for duplicate in (vote, other):
        invoke(full, [block, envelope, vote, duplicate, "1 0 observe"], error="gossip ignored: duplicate gossip")
    invoke(full, [vote, *prefix], error="gossip ignored: unknown block")
    invoke(full, [block, envelope, vote.replace(DIGEST, "00000000", 1), "1 0 observe"],
           error="wrong topic digest")
    for delay, error in ((0, "payload vote slot mismatch"), (501, "gossip ignored: wrong PTC slot")):
        late = vote.replace("1 0 ", f"2 {delay} ", 1)
        invoke(full, [block, envelope, "1 0 observe", late, f"2 {delay} observe"], error=error)

    # The pinned Snappy stream ends in literal signature bytes. A one-bit
    # change must reach signature validation with unchanged message data.
    bad = tmp / "bad.ssz_snappy"
    raw = bytearray(Path(vote.split()[-1]).read_bytes())
    raw[-1] ^= 1
    bad.write_bytes(raw)
    changed = vote.rsplit(" ", 1)[0] + " " + str(bad)
    invoke(full, [block, envelope, changed, "1 0 observe"], error="invalid XMSS signature")
    print(f"Verified {len(packets)} Izar payload votes ({len(set(packets))} distinct), "
          f"{completed} two-slot decisions, {len(folders) - completed} missing-timestamp refusals")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
