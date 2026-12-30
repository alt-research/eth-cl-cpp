#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed public Beacon block and payload gossip from the offline Orb capture."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import unpack_from
import subprocess
import tempfile

from orbit import GENESIS, PAYLOADS, SLOTS, capture, require


def raw_snappy(raw, *, copies=True):
    """Encode raw Snappy with literals and overlapping copies of zero runs."""
    size = len(raw)
    out = bytearray()
    while size >= 128:
        out.append(0x80 | (size & 127))
        size >>= 7
    out.append(size)

    def literals(first, end):
        for pos in range(first, end, 65536):
            n = min(end - pos, 65536)
            if n <= 60:
                out.append((n - 1) << 2)
            else:
                width = 1 if n <= 256 else 2
                out.append((59 + width) << 2)
                out.extend((n - 1).to_bytes(width, "little"))
            out.extend(raw[pos:pos + n])

    start = 0
    if copies:
        for run in re.finditer(rb"\x00{8,}", raw):
            literals(start, run.start() + 1)
            left = run.end() - run.start() - 1
            while left:
                n = min(64, left)
                out.extend((((n - 1) << 2) | 2, 1, 0))
                left -= n
            start = run.end()
    literals(start, len(raw))
    return bytes(out)


def fork_digest(version, genesis_validators_root, blob_epoch=0, max_blobs=21):
    """Fulu compute_fork_digest using the effective blob schedule entry."""
    require(len(version) == 4 and len(genesis_validators_root) == 32, "wrong fork inputs")
    base = sha256(version + bytes(28) + genesis_validators_root).digest()
    mask = sha256(blob_epoch.to_bytes(8, "little") + max_blobs.to_bytes(8, "little")).digest()
    return bytes(a ^ b for a, b in zip(base[:4], mask)).hex()


def topic(digest, kind):
    return f"/eth2/{digest}/{kind}/ssz_snappy"


def gossip_event(directory, slot, offset, digest, kind, source):
    path = directory / f"{slot}-{offset}-{kind}.ssz_snappy"
    path.write_bytes(raw_snappy(source.read_bytes()))
    return f"{slot} {offset} gossip {topic(digest, kind)} {path}"


def sized(data):
    """Unsigned varint prefix for the meshsub stream and protobuf bytes fields."""
    n = len(data)
    prefix = bytearray()
    while n >= 128:
        prefix.append(128 | (n & 127))
        n >>= 7
    prefix.append(n)
    return bytes(prefix) + data


def publication(name, data, extra=b""):
    # libp2p pubsub rpc.proto, RPC.publish = 2, Message.data = 2, Message.topic = 4.
    return b"\x12" + sized(b"\x12" + sized(data) + b"\x22" + sized(name.encode()) + extra)


def frame_events(directory, events):
    """Wrap each raw gossip packet in its own independent StrictNoSign RPC."""
    directory.mkdir()
    framed = []
    for i, event in enumerate(events):
        slot, offset, op, *args = event.split()
        if op == "gossip":
            name, raw = args
            path = directory / f"{i}.rpc"
            path.write_bytes(sized(publication(name, Path(raw).read_bytes())))
            event = f"{slot} {offset} gossipsub {name} {path}"
        framed.append(event)
    return framed


def gossipsub_checks(invoke, tmp, config, direct, wire, framed):
    # No partial output, even after a valid signed slot and observation.
    prior = framed[:3]
    _, _, _, name, raw = wire[3].split()
    data = Path(raw).read_bytes()
    msg = publication(name, data)
    frame = sized(msg)
    path = tmp / "invalid.rpc"
    event = f"2 0 gossipsub {name} {path}"
    tail = framed[4:6]

    def reject(body, error):
        path.write_bytes(body)
        invoke([*prior, event, *tail], 2, error=error)

    single = "expected one GossipSub publication"
    sub = b"\x0a" + sized(b"\x08\x01\x12" + sized(name.encode()))
    graft = b"\x1a" + sized(b"\x1a" + sized(b"\x0a" + sized(name.encode())))
    for body in (sub, graft, sub + msg, msg + graft, msg + msg):
        reject(sized(body), single)
    for body in (sized(b""), frame + b"\x00", frame + frame):
        reject(body, "expected one nonempty GossipSub RPC")
    reject(b"\x81\x00\x00", "noncanonical GossipSub length")
    reject(frame[:-1], "truncated GossipSub field")
    reject(sized(msg[:-1]), "truncated GossipSub field")
    for extra in (b"\x0a\x00", b"\x22" + sized(name.encode())):
        reject(sized(publication(name, data, extra)), "unexpected GossipSub publication field")
    reject(sized(publication(name, b"")), "invalid GossipSub data size")
    reject(sized(publication(name, b"\xff\xff\xff\xff\x0f")), "invalid Snappy length")
    reject(sized(publication(name.replace("8f08b7c1", "00000000"), data)), "wrong topic digest")
    changed = bytearray(Path(direct[3].split()[-1]).read_bytes())
    changed[4] ^= 1  # Signed container offset precedes the proposer signature.
    reject(sized(publication(name, raw_snappy(changed))), "invalid XMSS signature")
    invoke([*prior, framed[3].replace("beacon_block", "execution_payload"), *tail],
           2, error="GossipSub topic mismatch")
    invoke([*prior, event.rsplit(" ", 1)[0], *tail], 2, error="expected gossip topic and GossipSub file")
    invoke([*prior, event + " extra", *tail], 2, error="unexpected event fields")
    invoke([*prior, wire[3], framed[3], *tail], 2, error="gossip ignored: duplicate proposal")
    invoke([*prior, framed[3], tail[0], wire[4], tail[1]], 2, error="gossip ignored: duplicate gossip")

    # Check the input bound before parsing any protobuf and the exact decoded
    # limit independently of the size of the compressed packet and its framing.
    limit = 10485760
    with path.open("wb") as f:
        f.truncate(32 + limit + limit // 6 + 1024 + 1)
    invoke([*prior, event, *tail], 2, error="empty or oversized input file")
    custom = tmp / "bounded.yaml"
    setting = f"MAX_PAYLOAD_SIZE: {limit}"
    text = config.read_text()
    require(text.count(setting) == 1, "unexpected public payload limit")
    maximum = max(Path(row.split()[-1]).stat().st_size for row in direct[:2])
    custom.write_text(text.replace(setting, f"MAX_PAYLOAD_SIZE: {maximum}"))
    require(invoke(prior, network=custom) == invoke(direct[:3]), "exact GossipSub payload bound")
    path.write_bytes(sized(publication(name, bytes(32 + maximum + maximum // 6 + 1))))
    invoke([*prior, event, *tail], 2, network=custom, error="invalid GossipSub data size")
    custom.write_text(text.replace(setting, f"MAX_PAYLOAD_SIZE: {maximum - 1}"))
    invoke(prior, network=custom, error="invalid Snappy length")


def orb_singles(genesis, block, slot, head):
    """Recover signed epoch-zero singles from a captured Izar aggregate."""
    def offset(raw, pos):
        return unpack_from("<I", raw, pos)[0]

    # The last dynamic field of an Izar state is attesting_sets, followed
    # in the fixed section by core_entry_balance. Decode epoch zero's core
    # and orbit indices together. The public Orb config uses 7168 + 1024.
    history_end = 176 + 2 * 8192 * 32
    fixed = offset(genesis, history_end)
    sets = genesis[offset(genesis, fixed - 12):]
    active = sets[offset(sets, 0):offset(sets, 4)]
    require(unpack_from("<QII", active) == (0, 24, 24 + 7168 * 8) and len(active) == 24 + 8192 * 8,
            "unexpected Orb genesis attesting set")
    validators = sorted(unpack_from("<8192Q", active, 24))
    # Phase0 compute_shuffled_index with the Izar attesting set. Historical
    # roots, validators and balances offsets precede the RANDAO mixes.
    pos = history_end + 12 + (65536 - 2) * 32
    seed = sha256(b"\x01" + bytes(11) + genesis[pos:pos + 32]).digest()

    def member(index):
        for round_id in range(90):
            prefix = seed + bytes([round_id])
            pivot = int.from_bytes(sha256(prefix).digest()[:8], "little")
            flip = (pivot - index) % len(validators)
            high = max(index, flip)
            source = sha256(prefix + (high // 256).to_bytes(4, "little")).digest()
            if source[(high // 8) % 32] & (1 << (high % 8)):
                index = flip
        return validators[index]

    # The first aggregate in each block votes for its parent. Its list
    # offset follows the VRF proof, graffiti and the two slashing offsets.
    message = block[offset(block, 0):]
    body = message[offset(message, 80):]
    at = 33 * 40 + 32 + 2 * 4
    votes = body[offset(body, at):offset(body, at + 4)]
    first = offset(votes, 0)
    aggregate = votes[first:offset(votes, 4) if first > 4 else len(votes)]
    data = aggregate[4:132]
    require(unpack_from("<QQ", data) == (slot, 0) and data[16:48] == message[16:48] == bytes.fromhex(head[2:]),
            "unexpected Orb attestation target")
    # Epoch zero has 8192 / 32 / 128 = 2 committees per slot. Both are
    # selected. Bits concatenate their seats, signatures sort by validator.
    sigs = offset(aggregate, 132)
    bits = int.from_bytes(aggregate[offset(aggregate, 0):sigs], "little")
    require(unpack_from("<Q", aggregate, 136)[0] == 3 and bits >> 256 == 1,
            "wrong committees or aggregation bitlist")
    members = [member(slot * 256 + seat) for seat in range(256)]
    signed = sorted((validator, seat // 128) for seat, validator in enumerate(members) if bits >> seat & 1)
    require(len(aggregate) == sigs + len(signed) * 2264, "wrong XMSS signature count")
    if slot == 1:
        # Cross-check against tests/inclusion.py's two pinned witnesses.
        require(members[0] == 3007 and members[128] == 38630 and
                signed[15] == (3007, 0) and signed[185] == (38630, 1), "wrong committee shuffle")
    singles = {}
    for n, (validator, committee) in enumerate(signed):
        sig = aggregate[sigs + n * 2264:sigs + (n + 1) * 2264]
        singles[validator] = committee.to_bytes(8, "little") + validator.to_bytes(8, "little") + data + sig
    return aggregate, singles


def attestation_checks(invoke, tmp, config, genesis, blocks, expected, digest, wire):
    _, first = orb_singles(genesis, blocks[1].read_bytes(), 1, expected[0]["head"])
    aggregate, second = orb_singles(genesis, blocks[2].read_bytes(), 2, expected[1]["head"])
    require((len(first), len(second)) == (228, 223), "wrong Orb signer counts")
    aggregate_file = tmp / "aggregate.ssz"
    aggregate_file.write_bytes(aggregate)

    def packet(slot, validator, value):
        path = tmp / f"single-{slot}-{validator}.ssz_snappy"
        path.write_bytes(raw_snappy(value))
        return path

    def event(slot, path, subnet=0):
        return f"{slot} 1 gossip {topic(digest, f'beacon_attestation_{subnet}')} {path}"

    # ATTESTATION_SUBNET_COUNT_IZAR = 1 puts both committees on subnet 0.
    current = {i: packet(1, i, value) for i, value in first.items()}
    later = [packet(2, i, value) for i, value in second.items()]
    a, b = event(1, current[3007]), event(1, current[38630])
    block, envelope, observe = wire[:3]
    unchanged = invoke(wire[:3])
    require(invoke([block, a, envelope, b, observe]) == unchanged,
            "pending singles changed their own slot")

    # Withhold block 3. Its first aggregate alone advances confirmation
    # from genesis to block 1, proving the singles actually reached fork choice.
    missed = "3 2 observe"
    no_votes = invoke([*wire[:6], missed], 2)
    reference = invoke([*wire[:6], f"3 1 attestation {aggregate_file}", missed], 2)
    without = [json.loads(line) for line in no_votes.splitlines()]
    with_votes = [json.loads(line) for line in reference.splitlines()]
    require(len(with_votes) == 3 and without[:2] == with_votes[:2] and
            without[-1]["confirmed"] == expected[0]["target_root"] and
            with_votes[-1] == dict(without[-1], confirmed=expected[0]["head"]),
            "aggregate did not advance confirmation at the missed slot")
    queued = [*wire[:2], *(event(1, path) for path in current.values()), *wire[2:5],
              *(event(2, path) for path in later), wire[5], missed]
    delayed = [*wire[:6], *(event(3, path) for path in reversed(later)), missed]
    require(invoke(queued, 2) == reference, "current-slot singles failed to drain before observation")
    require(invoke(delayed, 2) == reference, "delayed singles changed confirmation")
    require(invoke(frame_events(tmp / "queued", queued), 2) == reference,
            "GossipSub singles did not advance confirmation at the missed slot")

    invoke([a, observe], error="gossip ignored: unknown block")
    invoke([block, a, a, observe], error="gossip ignored: duplicate gossip")
    invoke([block, envelope, a, observe, event(2, current[3007]), "2 2 observe"],
           error="gossip ignored: duplicate gossip")
    invoke([block, event(1, later[0]), observe], error="gossip ignored: outside attestation epochs")
    invoke([block, event(1, current[38630], 1), observe], error="unavailable topic or subnet")
    # Make both subnets active in a test configuration so membership is
    # checked separately from the topic range check. Committee 1 moves to 1.
    custom = tmp / "two-subnets.yaml"
    custom.write_text(config.read_text().replace("ATTESTATION_SUBNET_COUNT_IZAR: 1",
                                                 "ATTESTATION_SUBNET_COUNT_IZAR: 2"))
    require(invoke([block, envelope, a, event(1, current[38630], 1), observe], network=custom) == unchanged,
            "wrong single-attestation subnet assignment")
    invoke([block, b, observe], network=custom, error="wrong attestation subnet")
    for pos, error in ((0, "not on committee"), (24, "vote on current payload"), (144, "invalid XMSS signature")):
        changed = bytearray(first[3007])
        changed[pos] ^= 1
        bad = packet(1, "bad", changed)
        invoke([block, envelope, event(1, bad), observe], error=error)
        invoke([*wire[:3], event(2, bad), "2 2 observe"], error=error)


def run(args, tmp):
    from branch_replay import ASSUME, fixture, paired

    cache = args.cache.resolve()
    config, genesis, blocks = capture(cache, True)
    direct, expected, canonical, commitments = fixture(cache, blocks)
    initial = genesis.read_bytes()
    version, registry = initial[52:56], initial[8:40]
    digest = fork_digest(version, registry)
    require(digest == "8f08b7c1", "wrong Orb fork digest")
    kinds = {"block": "beacon_block", "envelope": "execution_payload"}
    wire = []
    for line in direct:
        slot, offset, op, *files = line.split()
        if op in kinds:
            line = gossip_event(tmp, int(slot), int(offset), digest, kinds[op], Path(files[0]))
        wire.append(line)
    require(len(wire) == len(SLOTS) + len(PAYLOADS) + 192, "missing signed events")

    def invoke(lines, end=1, *, error=None, network=config, state=None, block=None, flags=ASSUME):
        log = tmp / "events"
        log.write_text("\n".join(lines) + "\n")
        tip = expected[end - 1]
        cmd = [args.binary, "--config", network, "--genesis-state-root", GENESIS,
               "--events", log, "--target-block-root", block or tip["head"],
               "--target-state-root", state or tip["state"], *flags, genesis]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=480 if end == 192 else 60)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        if error is not None:
            require(result.returncode == 1 and result.stdout == "" and
                    result.stderr.startswith("beacon-forks: ") and error in result.stderr,
                    f"expected {error!r} before publication, got {result}")
            return
        require(result.returncode == 0, result.stderr)
        if "--engine" in flags:
            actual = [json.loads(line) for line in result.stdout.splitlines()]
            require(end == 192 and actual == [dict(json.loads(line), execution_mode="engine") for line in rows],
                    "Engine changed the gossip trace")
        return result.stdout

    # Check the uncompressed run independently before requiring byte-for-byte
    # equality of all observations, including finality, pruning and the Empty bid.
    baseline = invoke(direct, 192)
    rows = baseline.splitlines()
    require(len(rows) == len(expected), "wrong number of observations")
    for value, observation in zip(rows, expected):
        row = json.loads(value)
        confirmed = row["confirmed"]
        slot, safe = commitments[confirmed]
        require(observation["finalized_epoch"] * 32 <= slot <= observation["head_slot"],
                "confirmation outside selected ancestry")
        want = dict(observation, confirmed=confirmed, safe=safe, execution_mode="assumed",
                    availability="assumed")
        require(row == want and all(type(row[k]) is type(v) for k, v in want.items()),
                f"unexpected direct observation {row!r}")
    require(invoke(wire, 192) == baseline, "gossip changed the signed Orb fork-choice trace")
    framed = frame_events(tmp / "framed", wire)
    require(invoke(framed, 192) == baseline, "GossipSub changed the signed Orb fork-choice trace")
    gossipsub_checks(invoke, tmp, config, direct, wire, framed)

    block, envelope, observe, next_block, next_envelope, next_observe = wire[:6]
    # The direct and gossip routes feed the same fork-choice store.
    mixed = [block, direct[1], observe, direct[3], next_envelope, next_observe]
    require(invoke(mixed, 2) == invoke(direct[:6], 2), "mixed inputs changed the branch")
    invoke(wire[:6], 2, state=GENESIS, error="target state root mismatch")

    # Rotate only the blob parameter epoch. A signed slot-3 message delayed
    # to slot 32 must use the new subscription digest even with the same limit.
    schedule = "BLOB_SCHEDULE:\n  - EPOCH: 0\n    MAX_BLOBS_PER_BLOCK: 21"
    rotation = tmp / "rotation.yaml"
    text = config.read_text()
    require(text.count(schedule) == 1, "unexpected Orb blob schedule")
    rotation.write_text(text.replace(schedule, schedule + "\n  - EPOCH: 1\n    MAX_BLOBS_PER_BLOCK: 21"))
    rotated = fork_digest(version, registry, 1, 21)
    skips = [f"{s} 2 observe" for s in range(3, 32)]

    def delayed(events, selected):
        late = ["32 " + line.split(" ", 1)[1].replace(digest, selected) for line in events[6:9]]
        return [*events[:6], *skips, *late]

    reference = invoke(delayed(direct, digest), 3, network=rotation)
    require(len(reference.splitlines()) == 32 and
            invoke(delayed(wire, rotated), 3, network=rotation) == reference,
            "receipt-epoch blob rotation changed the branch")
    invoke(delayed(wire, digest), 3, network=rotation, error="wrong topic digest")
    require(invoke(frame_events(tmp / "rotated", delayed(wire, rotated)), 3, network=rotation) == reference,
            "GossipSub did not use the receipt epoch for the delayed block")

    # All malformed and ignored packets terminate replay. Even a successful
    # first observation must be withheld if a later event is rejected.
    def bad_block(value, reason):
        invoke([value, envelope, observe], error=reason)

    bad_block(block.replace(digest, "c1e11ffb"), "wrong topic digest")  # Pre-Fulu rule
    bad_block(block.replace(digest, fork_digest(version, registry, 0, 9)), "wrong topic digest")
    bad_block(block.replace(digest, digest.upper()), "invalid digest")
    bad_block(block.replace("/ssz_snappy ", "/ssz "), "invalid topic")
    bad_block(block.replace("beacon_block", "unknown"), "unknown gossip topic")
    bad_block(block.replace("beacon_block", "data_column_sidecar_0"), "unsupported branch gossip topic")
    bad_block(block.replace("beacon_block", "beacon_aggregate_and_proof"), "unavailable topic or subnet")
    bad_block(block.replace("beacon_block", "execution_payload"), "")
    bad_block(block.rsplit(" ", 1)[0], "expected gossip topic and Snappy file")
    bad_block(block + " extra", "unexpected event fields")
    invoke([envelope, observe], error="gossip ignored: unknown block")
    invoke([block, envelope, envelope, observe], error="gossip ignored: duplicate gossip")
    invoke([block, block, envelope, observe], error="gossip ignored: duplicate proposal")
    invoke([block, envelope, next_block.replace("2 0 ", "1 1 "), observe],
           error="gossip ignored: future or finalized")
    invoke([*wire[:3], next_block.replace(digest, "00000000"), next_envelope, next_observe],
           2, error="wrong topic digest")

    packet = tmp / "bad.snappy"
    changed = block.rsplit(" ", 1)[0] + " " + str(packet)
    first = blocks[0].read_bytes()
    literals = raw_snappy(first, copies=False)
    require(literals != raw_snappy(first), "duplicate fixture requires two encodings")
    packet.write_bytes(literals)
    invoke([block, changed, envelope, observe], error="gossip ignored: duplicate proposal")
    for broken, reason in ((literals[:-1], "bad Snappy literal"), (literals + b"\x00", "bad Snappy literal"),
                           (b"\x80", "short Snappy input"), (b"\x80" * 5, "Snappy length overflow"),
                           (b"\x01\x02\x00\x00", "bad Snappy back reference"),
                           (b"\xff\xff\xff\xff\x0f", "invalid Snappy length")):
        packet.write_bytes(broken)
        bad_block(changed, reason)
    for i, path in enumerate((blocks[0], cache / "envelopes/1.ssz")):
        raw = bytearray(path.read_bytes())
        raw[4] ^= 1  # The signed container's offset precedes the XMSS signature.
        packet.write_bytes(raw_snappy(raw))
        lines = wire[:3]
        lines[i] = lines[i].rsplit(" ", 1)[0] + " " + str(packet)
        invoke(lines, error="invalid XMSS signature")
    vote = (b"\xff" * 8 + bytes.fromhex(expected[0]["head"][2:]) +
            (1).to_bytes(8, "little") + b"\x01\x01" + bytes(2264))
    packet.write_bytes(raw_snappy(vote))
    wrong_voter = f"1 1 gossip {topic(digest, 'payload_attestation_message')} {packet}"
    invoke([block, envelope, wrong_voter, observe], error="not on PTC")
    attestation_checks(invoke, tmp, config, initial, blocks, expected, digest, wire)
    print(f"Matched {len(SLOTS)} signed blocks and {len(PAYLOADS)} envelopes over 192 Orb slots "
          f"on fork {digest} via gossip and GossipSub, including 451 signed singles, pruning, "
          "skipped payload and negative cases")
    if args.execution:
        paired(args, tmp, invoke, wire, canonical)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--execution", type=Path, help="also verify against a disposable eth-cpp chain")
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 65))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
