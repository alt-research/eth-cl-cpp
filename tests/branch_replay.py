#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Orb branch observations offline, optionally with disposable eth-cpp."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from orbit import EL_GENESIS, EL_HASHES, GENESIS, HEAD, PAYLOADS, SLOTS, STATE, capture, require
from orbit_engine import GENESIS_SHA, server

ZERO = "0x" + "00" * 32
ASSUME = ("--assume-available", "--assume-valid")


def number(raw):
    return int.from_bytes(raw, "little")


def root(raw):
    require(len(raw) == 32, "short fixture root")
    return "0x" + raw.hex()


def fixture(cache, blocks):
    # Each signed child supplies its parent's beacon root, including the
    # empty bid at 133. Independently pin the terminal block and post-state.
    heads, states, parents = {192: HEAD}, {}, {0: EL_GENESIS}
    previous = 0
    for slot, path in zip(SLOTS, blocks):
        raw = path.read_bytes()
        start = number(raw[:4])
        header = raw[start:start + 80]
        require(number(header[:8]) == slot, f"wrong block at {slot}")
        heads[previous] = root(header[16:48])
        states[slot] = root(header[48:80])
        # Gloas fast confirmation uses the parent execution hash of the
        # confirmed bid. Decode it even for the skipped payload at 133.
        message = raw[start:]
        body = message[number(message[80:84]):]
        pos = 33 * 40 + 32 + 3 * 4  # VRF proof, graffiti, three SSZ offsets
        signed = body[number(body[pos:pos + 4]):]
        bid = signed[number(signed[:4]):]
        parents[slot] = root(bid[:32])
        previous = slot
    require(states[192] == STATE, "wrong terminal Orb state")

    # Decode the fixed part of each signed Izar envelope and authenticate
    # the ordered execution hashes with the independent Orb commitment.
    execution, canonical = {0: EL_GENESIS}, []
    hashes = sha256(bytes.fromhex(EL_GENESIS[2:]))
    previous = EL_GENESIS
    for height, slot in enumerate(PAYLOADS, 1):
        raw = (cache / f"envelopes/{slot}.ssz").read_bytes()
        message = raw[number(raw[:4]):]
        start = number(message[:4])
        header = message[start:start + 540]
        require(len(header) == 540 and root(message[16:48]) == heads[slot] and
                number(header[404:412]) == height and number(header[532:540]) == slot and
                root(header[:32]) == previous, f"wrong envelope at {slot}")
        execution[slot] = root(header[472:504])
        hashes.update(header[472:504])
        canonical.append((execution[slot], previous, root(header[52:84]), number(header[420:428])))
        previous = execution[slot]
    require(hashes.hexdigest() == EL_HASHES, "wrong execution commitments")

    events, expected = [], []
    head = payload = removed = 0
    retained = 1
    for slot in range(1, 193):
        if slot in SLOTS:
            head = slot
            retained += 1
            events.append(f"{slot} 0 block {cache}/blocks/{slot}.ssz")
        if slot in PAYLOADS:
            payload = slot
            events.append(f"{slot} 1 envelope {cache}/envelopes/{slot}.ssz")
        events.append(f"{slot} 2 observe")
        # This capture has no missed epoch boundary. Epoch 2 is the first
        # justified and finalized checkpoint after genesis.
        epoch = slot // 32
        source = (0, 0, 0, 2, 3, 4, 5)[epoch]
        final = (0, 0, 0, 0, 2, 3, 4)[epoch]
        boundary = 32 * final
        floor = 1 + SLOTS.index(boundary) if final else 0
        cut = floor - removed
        retained -= cut
        removed = floor
        # The finalized ePBS checkpoint commits to the parent execution hash.
        finalized = canonical[PAYLOADS.index(boundary)][1] if final else ZERO
        expected.append(dict(slot=slot, head_slot=head, head=heads[head], state=states[head],
                             branch="empty" if head == 133 else "full", index=int(head != slot),
                             source_epoch=source, target_epoch=epoch, target_root=heads[32 * epoch],
                             finalized_epoch=final, execution=execution[payload],
                             finalized=finalized, removed=cut, retained=retained, verified=slot == 192))
    require(removed == 118 and retained == 60 and expected[-1]["finalized"] == canonical[116][0] and
            parents[190] == canonical[172][0],
            "wrong Orb pruning or finality fixture")
    return events, expected, canonical, {heads[s]: (s, parent) for s, parent in parents.items()}


def run(args, tmp):
    cache = args.cache.resolve()
    config, genesis, blocks = capture(cache, True)
    events, expected, canonical, commitments = fixture(cache, blocks)
    path = tmp / "events"

    # Regression samples for this fixed receipt schedule. Official
    # fast-confirmation timelines check the underlying algorithm.
    samples = {1: 0, 32: 30, 64: 62, 96: 93, 128: 125, 133: 125, 134: 130, 160: 157, 192: 190}

    def invoke(lines, end=1, *, flags=ASSUME, block=None, state=None, anchor=GENESIS, omit=None, error=None):
        goal = expected[end - 1]
        path.write_text("".join(line + "\n" for line in lines))
        cmd = [args.binary, "--config", config, "--genesis-state-root", anchor, "--events", path,
               "--target-block-root", block or goal["head"], "--target-state-root", state or goal["state"],
               *flags, genesis]
        if omit:
            pos = cmd.index(omit)
            del cmd[pos:pos + 2]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=480 if end == 192 else 45)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and result.stderr.startswith("beacon-forks: ")
                    and error in result.stderr, f"expected rejection {error!r} for {lines!r}: {result}")
            return
        require(result.returncode == 0, result.stderr)
        rows = result.stdout.splitlines()
        require(len(rows) == end, f"expected {end} observations, got {len(rows)}")
        for slot, line in enumerate(rows, 1):
            row = json.loads(line)
            confirmed = row["confirmed"]
            at, safe = commitments[confirmed]
            observation = expected[slot - 1]
            require(observation["finalized_epoch"] * 32 <= at <= observation["head_slot"],
                    f"confirmation outside retained ancestry at {slot}")
            if slot in samples:
                require(at == samples[slot], f"unexpected confirmed block at {slot}")
            want = dict(expected[slot - 1], verified=slot == end, availability="assumed",
                        confirmed=confirmed, safe=safe,
                        execution_mode="engine" if "--engine" in flags else "assumed")
            if "--consensus-only" in flags:
                for field in ("execution", "safe", "finalized"):
                    del want[field]
                want["execution_mode"] = "consensus_only"
            require(row == want and all(type(row[k]) is type(v) for k, v in want.items()),
                    f"observation {slot} differs: {row!r}, expected {want!r}")

    first, two = events[:3], events[:6]
    invoke(first)
    for key in ("--genesis-state-root", "--target-block-root", "--target-state-root"):
        invoke(first, omit=key, error="")
    invoke(first, anchor=STATE, error="genesis state root mismatch")
    invoke(two, 2, block=HEAD, error="target block root mismatch")
    invoke(two, 2, state=STATE, error="target state root mismatch")
    invoke(first, flags=("--assume-valid",), error="--assume-available is required")
    url, absent = "http://127.0.0.1:1", tmp / "absent"
    consensus = ("--assume-available", "--consensus-only")
    invoke(two, 2, flags=consensus)
    invoke(two, 2, flags=consensus, block=HEAD, error="target block root mismatch")
    invoke(two, 2, flags=consensus, state=STATE, error="target state root mismatch")
    for mode in (("--assume-valid",), ("--engine", url), ("--jwt", absent),
                 ("--engine", url, "--jwt", absent)):
        invoke(first, flags=(*consensus, *mode), error="--consensus-only conflicts with")
    for mode in ((), ("--engine", url), ("--jwt", absent),
                 ("--assume-valid", "--engine", url, "--jwt", absent)):
        invoke(first, flags=("--assume-available", *mode),
               error="supply --assume-valid or both --engine and --jwt")
    invoke(first, flags=("--assume-available", "--engine", "http://192.0.2.1:1", "--jwt", absent),
           error="expected loopback Engine")

    block, envelope, observe = first
    # Exercise an independently received aggregate immediately before the
    # block that includes it. This Izar body has one vote in its dynamic list.
    raw = blocks[1].read_bytes()
    message = raw[number(raw[:4]):]
    body = message[number(message[80:84]):]
    # VRF proof, graffiti and two dynamic slashing offsets precede this offset.
    at = 33 * 40 + 32 + 2 * 4
    votes = body[number(body[at:at + 4]):number(body[at + 4:at + 8])]
    require(number(votes[:4]) == 4 and number(votes[8:16]) == 1, "wrong signed aggregate")
    vote = tmp / "attestation.ssz"
    vote.write_bytes(votes[4:])
    with_vote = [*first, f"2 0 attestation {vote}", *two[3:]]
    invoke(with_vote, 2)
    invoke([block, envelope, f"1 1 attestation {vote}", observe], error="vote does not match")
    vote.write_bytes(votes[4:-1] + bytes([votes[-1] ^ 1]))
    invoke(with_vote, 2, error="invalid XMSS signature")
    # A payload vote must identify a member of that slot's committee.
    payload = tmp / "payload-vote.ssz"
    payload.write_bytes(b"\xff" * 8 + bytes.fromhex(expected[0]["head"][2:]) +
                        (1).to_bytes(8, "little") + b"\x01\x01" + bytes(2264))
    invoke([block, envelope, f"1 1 payload_vote {payload}", observe], error="not a payload committee member")
    invoke([block, envelope, f"1 1 slashing {payload}", observe], error="")
    for malformed in ([], first[:-1], [*first, observe], [*first, "3 0 observe"],
                      [*first, block], [block, block, envelope, observe], [block, observe],
                      [f"1 0 envelope {cache}/envelopes/1.ssz", f"1 1 block {blocks[0]}", observe],
                      [block, envelope, "1 0 observe"], [block, envelope, "1 999999 observe"],
                      [block, envelope, observe + " extra"], ["1 0 block", envelope, observe],
                      [block, "1 1 unsupported", observe], events[3:6],
                      [f"1 0 block {blocks[1]}", envelope, observe],
                      [block, f"1 1 envelope {cache}/envelopes/2.ssz", observe]):
        invoke(malformed, error="")
    for i, name in enumerate(("block", "envelope")):
        data = bytearray((cache / f"{name}s/1.ssz").read_bytes())
        data[4] ^= 1  # First byte of the signed container's XMSS signature.
        bad = tmp / f"bad-{name}.ssz"
        bad.write_bytes(data)
        lines = first.copy()
        lines[i] = f"1 {i} {name} {bad}"
        invoke(lines, error="invalid XMSS signature")
        invoke(lines, flags=consensus, error="invalid XMSS signature")

    invoke(events, 192)
    print("Matched 192 observations, 177 signed blocks, 176 envelopes, skipped bid 133 and 118 removals",
          flush=True)
    if not args.execution:
        return
    paired(args, tmp, invoke, events, canonical)


def paired(args, tmp, invoke, events, canonical):
    two = events[:6]
    spec = args.cache.resolve() / "execution/genesis-spec.json"
    require(sha256(spec.read_bytes()).hexdigest() == GENESIS_SHA, "wrong execution genesis")
    database = tmp / "database"

    def labels(read):
        for name, height in (("latest", 176), ("safe", 173), ("finalized", 117)):
            value = read(name)
            require((int(value["number"], 16), value["hash"]) == (height, canonical[height - 1][0]),
                    f"wrong Engine {name}")

    with server(args, database, spec) as (engine, read):
        require(read("latest")["hash"] == EL_GENESIS, "expected fresh eth-cpp")
        flags = ("--assume-available", "--engine", engine[1], "--jwt", engine[3])
        # A complete first observation followed by either incorrect terminal
        # commitment must never make the first payload canonical.
        for key, wrong in (("block", HEAD), ("state", STATE)):
            invoke(two, 2, flags=flags, error=f"target {key} root mismatch", **{key: wrong})
            require(read("latest")["hash"] == EL_GENESIS, f"early fork choice on bad {key} root")
        invoke(events, 192, flags=flags)
        labels(read)
    with server(args, database, spec) as (_, read):
        labels(read)
        for height, want in enumerate(canonical, 1):
            value = read(hex(height))
            require((value["hash"], value["parentHash"], value["stateRoot"], int(value["gasUsed"], 16)) == want,
                    f"wrong persisted canonical block {height}")
    print("Restarted eth-cpp and verified all 176 canonical blocks, safe at 173 and finalized at 117")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--execution", type=Path)
    parser.add_argument("--jobs", type=int, default=6, choices=range(1, 65))
    with tempfile.TemporaryDirectory() as directory:
        run(parser.parse_args(), Path(directory))
