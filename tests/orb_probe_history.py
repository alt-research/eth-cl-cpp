#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Match historical unsigned Orb votes to the signed 8417 and 8418 aggregates."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import subprocess
import tempfile

from branch_missed import CONFIG_SHA, POST, PRIOR, SLOTS, field, fixture, number, root
from orbit import require


def data_root(data):
    # AttestationData contains three basic fields and two Checkpoints.
    def checkpoint(i):
        return sha256(data[i:i + 8] + bytes(24) + data[i + 8:i + 40]).digest()

    row = [data[:8] + bytes(24), data[8:16] + bytes(24), data[16:48],
           checkpoint(48), checkpoint(88), bytes(32), bytes(32), bytes(32)]
    while len(row) > 1:
        row = [sha256(a + b).digest() for a, b in zip(row[::2], row[1::2])]
    return "0x" + row[0].hex()


def committee(state, slot):
    # Decode the fixed Orb mainnet-preset RANDAO vector and the last dynamic
    # field, attesting_sets. Compute the 256 seats without using the CLI.
    epoch = slot // 32
    history_end = 176 + 8192 * 64
    sets = field(state, number(state, history_end, 4) - 12)
    active = field(sets, epoch % 3 * 4)
    require(unpack_from("<QII", active) == (epoch, 24, 24 + 7168 * 8), "wrong attesting set")
    validators = sorted(unpack_from("<8192Q", active, 24))
    # Early duties wrap to the end of the RANDAO vector, including epoch zero.
    at = history_end + 12 + ((epoch - 2) % 65536) * 32
    seed = sha256(b"\x01\0\0\0" + epoch.to_bytes(8, "little") + state[at:at + 32]).digest()

    def member(index):
        for i in range(90):
            prefix = seed + bytes([i])
            flip = (number(sha256(prefix).digest(), 0) - index) % len(validators)
            high = max(index, flip)
            source = sha256(prefix + (high // 256).to_bytes(4, "little")).digest()
            if source[high // 8 % 32] & (1 << (high % 8)):
                index = flip
        return validators[index]

    return [member(slot % 32 * 256 + i) for i in range(256)]


def expected(slot, head, tip, block, state, history, counts):
    # The endpoint of a skipped epoch boundary repeats the prior block root.
    epoch = slot // 32

    def ancestor(at):
        return root(history, 176 + 32 * (at % 8192))

    parent = number(state, 40)
    source, target = ancestor((epoch - 1) * 32), ancestor(epoch * 32)
    body = field(field(block), 80)
    votes = body[number(body, 1360, 4):number(body, 1364, 4)]
    offsets = [number(votes, i, 4) for i in range(0, number(votes, 0, 4), 4)] + [len(votes)]
    positions, others = [], 0
    for begin, end in zip(offsets, offsets[1:]):
        vote = votes[begin:end]
        if number(vote, 4) != slot:
            continue
        bits = vote[number(vote, 0, 4):number(vote, 132, 4)]
        require(number(vote, 136) == 3 and len(bits) == 33 and bits[-1] == 1,
                "expected both 128-seat committees")
        selected = [i for i in range(256) if bits[i // 8] & (1 << (i % 8))]
        if root(vote, 20) != head:
            others += len(selected)
            continue
        require(number(vote, 12) == int(parent < slot) and number(vote, 52) == epoch - 1
                and root(vote, 60) == source and number(vote, 92) == epoch
                and root(vote, 100) == target, "wrong signed checkpoint or payload index")
        commitment = data_root(vote[4:132])
        positions.extend(selected)
    require((len(positions), others) == counts, "unexpected competing vote counts")
    members = committee(state, slot)
    return dict(slot=slot, head_slot=parent, beacon_block_root=head, child_root=tip,
                branch="full", index=int(parent < slot), data_root=commitment,
                source=dict(epoch=epoch - 1, root=source), target=dict(epoch=epoch, root=target),
                dependent_root=ancestor((epoch - 1) * 32 - 1),
                matches=[dict(committee_index=i // 128, position=i % 128, validator_index=members[i])
                         for i in positions])


def run(args, tmp):
    require(sha256(args.config.read_bytes()).hexdigest() == CONFIG_SHA, "wrong Orb config")
    data = args.fixture
    blocks = {s: data / f"blocks/{s}.ssz" for s in SLOTS}
    envelopes = {s: data / f"envelopes/{s}.ssz" for s in SLOTS}
    heads, states, _, _ = fixture(data, blocks, envelopes)
    history = (data / "state-8447.ssz").read_bytes()
    post = {8415: data / "state-8415.ssz", 8417: tmp / "state-8417.ssz"}
    subprocess.run([args.beacon, "blocks", "--config", args.config, "--quiet", "--state-root", POST,
                    "--target-root", heads[8417], "--payload-dir", data / "envelopes",
                    "--out", post[8417], post[8415], blocks[8417]],
                   check=True, stdout=subprocess.DEVNULL, timeout=90)

    def invoke(slot=8416, parent=8415, child=8417, *, tip=None, trusted=None, block=None,
               envelope=envelopes[8415], error=None):
        cmd = [args.binary, "probe-history", args.config, str(slot), trusted or states[parent],
               post[parent], tip or heads[child], block or blocks[child]]
        if envelope:
            cmd.append(envelope)
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if error:
            require(result.returncode == 1 and not result.stdout and error in result.stderr,
                    f"expected {error}, got {result.returncode} {result.stderr}")
            return
        require(result.returncode == 0, result.stderr)
        return json.loads(result.stdout)

    for slot, parent, child, counts in ((8415, 8415, 8417, (16, 239)),
                                        (8416, 8415, 8417, (253, 2)),
                                        (8417, 8417, 8418, (7, 237))):
        actual = invoke(slot, parent, child, envelope=envelopes[parent])
        wanted = expected(slot, heads[parent], heads[child], blocks[child].read_bytes(),
                          post[parent].read_bytes(), history, counts)
        require(actual == wanted, f"vote mismatch at {slot}: {[k for k in wanted if wanted[k] != actual.get(k)]}")
    invoke(slot=8414, error="outside parent-child interval")
    invoke(slot=8417, error="outside parent-child interval")
    invoke(slot="08416", error="bad decimal field")
    invoke(trusted=PRIOR, error="post-state root mismatch")
    invoke(tip=heads[8418], error="wrong child or parent root")
    invoke(child=8418, error="wrong child or parent root")
    invoke(envelope=None, error="required parent envelope")
    invoke(envelope=envelopes[8417], error="envelope block root mismatch")
    for arg, path in (("block", blocks[8417]), ("envelope", envelopes[8415])):
        bad = tmp / "invalid.ssz"
        raw = bytearray(path.read_bytes())
        raw[4] ^= 1
        bad.write_bytes(raw)
        invoke(**{arg: bad}, error="invalid XMSS signature")
    print("Verified signed Orb votes at 8415, missed boundary 8416 and 8417, 276 matching seats")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
