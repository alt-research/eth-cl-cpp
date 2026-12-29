#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed attester slashings from pinned Fulu and Izar vectors offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

from branch_gossip import fork_digest, raw_snappy, topic
from orbit import require

# The networking genesis blocks carry these state roots. Their filenames
# commit to signed containers, unlike the fork-choice block identifiers.
GENESIS = {
    "fulu": "0x3b0408f6e87fe0b77962776a90450adaab24e4ed51f4f42d7348dc7833d76b1c",
    "izar": "0x2ac1279561c663f07fc853c8638919902e637e11673d7558cc76008c0a18fe76",
}
GROUP_SHA = {
    "fulu": "d8014867cc2516e9f3906c312793366f7e104ce95f27b3ff8ec3e152e9574439",
    "izar": "340acdd829d11a92f80292677cd1869feaad563333cb33e9e7a449fdfbaec79a",
}
FIRST = {
    "fulu": "0x74accc6cc86aa84d9b90602053aee7738f063e0fe5855192d08e5a1a6778fe36",
    "izar": "0xf66fa2e88a0fec013b90273ac1562e71017654d197da7dbe423035197c748c57",
}
ZERO = "0x" + "00" * 32


def uncompressed(data):
    """Read raw Snappy blocks from the small pinned SSZ fixtures."""
    pos = 0

    def take(n):
        nonlocal pos
        require(pos + n <= len(data), "short Snappy input")
        pos += n
        return int.from_bytes(data[pos - n:pos], "little")

    size = 0
    for shift in range(0, 35, 7):
        byte = take(1)
        size |= (byte & 127) << shift
        if byte < 128:
            break
    else:
        raise ValueError("invalid Snappy length")
    require(size <= 16 << 20, "oversized vector")
    out = bytearray()
    while pos < len(data):
        tag = take(1)
        kind, length = tag & 3, tag >> 2
        if not kind:
            n = 1 + (length if length < 60 else take(length - 59))
            require(len(out) + n <= size and pos + n <= len(data), "bad Snappy literal")
            out.extend(data[pos:pos + n])
            pos += n
        else:
            off = take(1 << (kind - 1))
            if kind == 1:
                off |= (tag & 224) << 3
            n = 4 + (length & 7) if kind == 1 else length + 1
            require(0 < off <= len(out) and len(out) + n <= size, "bad Snappy copy")
            for _ in range(n):
                out.append(out[-off])
    require(len(out) == size, "incomplete Snappy fixture")
    return bytes(out)


def number(value):
    return int.from_bytes(value, "little")


def root(value):
    require(len(value) == 32, "truncated SSZ root")
    return "0x" + value.hex()


def message(path):
    signed = uncompressed(path.read_bytes())
    return signed[number(signed[:4]):]


def pinned(paths, base):
    digest = sha256()
    for path in sorted(paths):
        digest.update(path.relative_to(base).as_posix().encode() + b"\0")
        digest.update(sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def continuation(base, fork, genesis):
    # A standalone slashing cannot supply a terminal execution commitment.
    # Append a real signed child on exactly the same genesis after receipt.
    if fork == "fulu":
        case = base / "fork_choice/get_head/pyspec_tests/chain_no_attestations"
        state = case / "anchor_state.ssz_snappy"
        block = case / ("block_" + FIRST[fork] + ".ssz_snappy")
        body = message(block)[84:]
        payload = body[number(body[320:324]):]
        events = [f"1 1 block {block}"]
    else:
        case = (base / "networking/gossip_execution_payload_envelope/pyspec_tests" /
                "gossip_execution_payload_envelope__valid")
        state = case / "state.ssz_snappy"
        block, = case.glob("block_0xc185f5f7*.ssz_snappy")
        envelope, = case.glob("execution_payload_envelope_*.ssz_snappy")
        env = message(envelope)
        require(root(env[16:48]) == FIRST[fork], "wrong Izar envelope")
        payload = env[number(env[:4]):]
        events = [f"1 1 block {block}", f"1 2 envelope {envelope}"]
    require(state.read_bytes() == genesis.read_bytes(), "different continuation genesis")
    signed = message(block)
    require(number(signed[:8]) == 1 and number(payload[428:436]) == 6, "wrong first slot")
    anchor = root(signed[16:48])
    expected = dict(slot=1, head_slot=1, head=FIRST[fork], state=root(signed[48:80]),
                    branch="full" if fork == "izar" else "pending", index=0,
                    source_epoch=0, target_epoch=0, target_root=anchor, finalized_epoch=0,
                    execution=root(payload[472:504]), confirmed=anchor, finalized=ZERO,
                    safe=root(payload[:32]) if fork == "izar" else ZERO,
                    retained=2, removed=0, verified=True, availability="assumed", execution_mode="assumed")
    return events + ["1 3 observe"], expected


def diagnostic(case, verdict):
    if verdict == "ignore":
        disabled = case in ("ignore_valid", "ignore_not_slashable_data")
        return "gossip ignored: " + ("attester slashings disabled" if disabled else "duplicate gossip")
    if "no_slashable" in case:
        # These fixtures have a different genesis. Demand the slashing
        # error, since rejection of the unrelated child proves nothing.
        return "nobody can be slashed"
    return "reject"


def malformed_overlap(tmp, invoke, anchor, first, route):
    valid, = anchor.glob("attester_slashing_*.ssz_snappy")
    original = uncompressed(valid.read_bytes())
    offsets = []
    for start in (number(original[:4]), number(original[4:8])):
        offset = start + number(original[start:start + 4])
        require(original[offset:offset + 32] == bytes_for((6, 15, 30, 33)), "unexpected witness set")
        offsets.append(offset)

    # Disjoint votes and previously seen intersections are ignored before
    # checking index order. With a fresh witness, the same disorder rejects.
    path = tmp / "changed.ssz_snappy"
    seen = f"1 0 gossip {route} {valid}"
    packet = f"1 0 gossip {route} {path}"
    ignored = "gossip ignored: duplicate gossip"
    for indices, prior, error in (([(4, 3, 2, 1)], [], ignored),
                                  ([(33, 30, 15, 6)], [seen], ignored),
                                  ([(33, 30, 15, 6)], [], "reject"),
                                  ([(34, 30, 15, 6), (6, 15, 30, 34)], [seen], "reject")):
        data = bytearray(original)
        for pos, values in zip(offsets, indices):
            data[pos:pos + 32] = bytes_for(values)
        path.write_bytes(raw_snappy(data))
        invoke(anchor, [*prior, packet, *first], error=error)


def bytes_for(indices):
    return b"".join(i.to_bytes(8, "little") for i in indices)


def competing_heads(base, invoke, anchor, first, route):
    # The signed slot-4 vote supports the slot-3 sibling. Discarding the
    # equivocators restores slot 4, as in the final official head check.
    case = base / "fork_choice/get_head/pyspec_tests/discard_equivocations_on_attester_slashing"
    require(pinned([case / "steps.yaml", *case.glob("*.ssz_snappy")], case) ==
            "09d03172b6d1aa7ab4ffa367de8ec776aa0a5254bb05096187daa359cc3c18cd",
            "changed Fulu fork-choice inputs")
    names = re.findall(r"\b(?:attestation|attester_slashing|block)_0x[0-9a-f]{64}",
                       (case / "steps.yaml").read_text())
    left, right, vote, evidence = [case / (name + ".ssz_snappy") for name in names]
    a, b = (path.stem[6:] for path in (left, right))
    require(root(uncompressed(vote.read_bytes())[20:52]) == a and FIRST["fulu"] < a < b,
            "wrong competing branch")
    # The fixture begins at genesis and jumps to 36s. Fill the intervening
    # observations with a signed lower-root sibling that has no votes.
    prefix = [*first, *(f"{s} 0 observe" for s in range(2, 6)),
              f"6 0 block {left}", f"6 0 block {right}"]
    support = f"6 0 attestation {vote}"
    slashing = f"6 0 gossip {route} {evidence}"

    def head(path, *ops):
        signed = message(path)
        body = signed[84:]
        payload = body[number(body[320:324]):]
        target = {"head": path.stem[6:], "state": root(signed[48:80])}
        rows = invoke(anchor, [*prefix, *ops, "6 0 observe"], target)
        last = rows[-1]
        require(len(rows) == 6 and last["head"] == target["head"] and last["state"] == target["state"]
                and last["head_slot"] == number(signed[:8]) and last["execution"] == root(payload[472:504])
                and last["retained"] == 4 and last["verified"] and not any(r["verified"] for r in rows[:-1]),
                f"wrong slashing decision {last}")
        return rows

    head(left, support)
    require(head(right) == head(right, support, slashing) == head(right, slashing, support) ==
            head(right, support, f"6 0 slashing {evidence}"), "equivocating votes affected fork choice")


def run(args, tmp, fork):
    base = args.vectors.resolve() / "minimal" / fork
    group = base / "networking/gossip_attester_slashing/pyspec_tests"
    folders = sorted(group.glob("gossip_attester_slashing__*"))
    paths = [p for folder in folders
             for p in (folder / "meta.yaml", folder / "config.yaml", *folder.glob("*.ssz_snappy"))]
    require(pinned(paths, group) == GROUP_SHA[fork], f"changed {fork} gossip inputs")
    anchor = group / "gossip_attester_slashing__valid"
    state = anchor / "state.ssz_snappy"
    raw = uncompressed(state.read_bytes())
    digest = fork_digest(raw[52:56], raw[8:40], 0, 9)
    require(digest == {"fulu": "fdb20282", "izar": "1b4ae784"}[fork], "wrong fork digest")
    route = topic(digest, "attester_slashing")
    first, expected = continuation(base, fork, state)

    def invoke(folder, lines, target=expected, error=None):
        # Some negative vectors deliberately slash validators in genesis.
        # Use each case's own state and the root in its supplied anchor.
        genesis, = folder.glob("block_*.ssz_snappy")
        trusted = root(message(genesis)[48:80])
        if error is None:
            require(trusted == GENESIS[fork], "wrong valid slashing genesis")
        log = tmp / "events"
        log.write_text("\n".join(lines) + "\n")
        cmd = [args.binary, "--config", folder / "config.yaml", "--events", log,
               "--genesis-state-root", trusted, "--target-block-root", target["head"],
               "--target-state-root", target["state"], "--assume-available", "--assume-valid",
               folder / "state.ssz_snappy"]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        if error is not None:
            verdict = ("gossip ignored:" not in result.stderr if error == "reject"
                       else error in result.stderr)
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("beacon-forks: ") and verdict,
                    f"{folder.name}: expected {error!r}, got {result}")
            return
        require(result.returncode == 0, f"{folder.name}: {result.stderr}")
        return [json.loads(line) for line in result.stdout.splitlines()]

    require(invoke(anchor, first) == [expected], "wrong branch without a slashing")
    totals = {"valid": 0, "ignore": 0, "reject": 0}
    for folder in folders:
        case = folder.name.partition("__")[2]
        meta = (folder / "meta.yaml").read_text()
        packets = re.findall(r"current_time_ms: 0, message:\s+(attester_slashing_0x[0-9a-f]{64}),"
                             r"\s+expected: (valid|ignore|reject)", meta)
        require(packets and len(packets) == meta.count("expected:"), "unexpected slashing timeline")
        events = []
        for name, verdict in packets:
            packet = folder / (name + ".ssz_snappy")
            # The CLI starts at slot 1. Both conflicting votes are already
            # known, and slashings have no one-slot propagation limit.
            events.append(f"1 0 gossip {route} {packet}")
            if verdict == "valid":
                direct = f"1 0 slashing {packet}"
                require(invoke(folder, [*events, *first]) == invoke(folder, [direct, *first]) == [expected],
                        "direct and gossiped slashings diverged")
            else:
                invoke(folder, [*events, *first], error=diagnostic(case, verdict))
            totals[verdict] += 1
    require(tuple(totals.values()) == ((2, 5, 8) if fork == "fulu" else (2, 2, 20)),
            f"changed {fork} verdicts")
    malformed_overlap(tmp, invoke, anchor, first, route)
    if fork == "fulu":
        competing_heads(base, invoke, anchor, first, route)
    print(f"Verified {fork} attester slashings in {len(folders)} timelines, "
          f"{totals['valid']} valid, {totals['ignore']} ignored and {totals['reject']} rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        for name in ("fulu", "izar"):
            run(args, Path(folder), name)
