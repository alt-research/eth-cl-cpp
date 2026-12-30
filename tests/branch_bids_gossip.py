#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay the signed minimal Izar preference and bid vectors without fixture-store privileges."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import unpack_from
import subprocess
import tempfile
from typing import NamedTuple

from branch_gossip import fork_digest, raw_snappy, topic
from branch_slashing_gossip import number, pinned, root, uncompressed
from orbit import require

PREF = "proposer_preferences"
BID = "execution_payload_bid"
PAYLOAD = "execution_payload"
SLOT_MS = 6000
# ATTESTATION_DUE_BPS_GLOAS=2500 and PAYLOAD_ATTESTATION_DUE_BPS=7500.
# The upstream late marker clears both flags. Use the first millisecond
# after the later deadline, before a following bid at offset 4540.
LATE_MS = SLOT_MS * 7500 // 10000 + 1
ZERO = bytes(32)
GROUP_SHA = {
    PREF: "0fa7c5b3d2a16bc4a91e15aee7839beae9d87015854329d84b731d35c7dc36ce",
    BID: "b8a026521ef070cf3aa1c2d366ccc0b042436e186cff975ea976ad394022161b",
}
# Five unsigned tips have no child, envelope, preference or bid committing
# to them in these two groups. Replayed via beacon blocks, then cross-checked
# against the official signed SSZ filenames using the actual signatures below.
TIPS = (
    "1d820611686f60e7bd1d9a2086dc03e15f72112ca7a4351769cc3cf28deeee2e",
    "7ab0424c8805a9676a4ec87642abca9da36920a3a08bebd524a1856efbcc5f9e",
    "106c8f48cfbb9af0103426bb59229807ca2bbd25282d2050c85970aa0a5ba127",
    "ff9f3c86247bc176bf25213eed5818ef41339229a88c3defb186ce4e8b9f9ff0",
    "c7a44b1389eaa12230b82bc28519a04d155c78d48f14c9291fd96ce7d8fbe138",
)


def pair(a, b):
    return sha256(a + b).digest()


def tree(items, width=0):
    width = width or (1 << (len(items) - 1).bit_length())
    layer = items + [ZERO] * (width - len(items))
    while len(layer) > 1:
        layer = [pair(a, b) for a, b in zip(layer[::2], layer[1::2])]
    return layer[0]


def chunks(raw):
    return tree([raw[p:p + 32].ljust(32, b"\0") for p in range(0, len(raw), 32)])


def fields(data, *sizes):
    require(len(data) == sum(sizes), "wrong fixed SSZ length")
    items = []
    pos = 0
    for size in sizes:
        items.append(chunks(data[pos:pos + size]))
        pos += size
    return items


def progressive(items, width=1):
    if not items:
        return ZERO
    return pair(tree(items[:width], width), progressive(items[width:], 4 * width))


def sequence(items):
    return pair(progressive(items), len(items).to_bytes(32, "little"))


def container(items):
    return pair(progressive(items), ((1 << len(items)) - 1).to_bytes(32, "little"))


def envelope_root(msg):
    # The pinned payloads have empty extra_data, transactions and withdrawals,
    # a one-byte access list and at most one builder exit in execution_requests.
    require(unpack_from("<II", msg) == (80, 621), "unexpected envelope layout")
    p, r = msg[80:621], msg[621:]
    require(all(number(p[i:i + 4]) == 540 for i in (436, 504, 508, 528))
            and p[540:] == b"\xc0", "unexpected payload lists")
    require(len(r) in (28, 96) and unpack_from("<7I", r) == (28,) * 5 + (len(r),) * 2,
            "unexpected execution requests")
    empty = sequence([])
    payload = container(fields(p[:436], 32, 20, 32, 32, 256, 32, 8, 8, 8, 8)
                        + [empty] + fields(p[440:504], 32, 32) + [empty, empty]
                        + fields(p[512:528], 8, 8) + [sequence([chunks(p[540:])]), chunks(p[532:540])])
    exits = [tree(fields(r[28:], 20, 48))] if len(r) > 28 else []
    requests = container([empty] * 4 + [sequence(exits), empty, empty])
    return container([payload, requests] + fields(msg[8:80], 8, 32, 32))


class Header(NamedTuple):
    slot: int
    parent: str
    state: str
    block: str


def fixtures(vectors):
    """Pin every input and link each unsigned block root to its signed identifier."""
    folders, objects = [], {}
    for kind, digest in GROUP_SHA.items():
        base = vectors / "minimal/izar/networking" / ("gossip_" + kind) / "pyspec_tests"
        cases = sorted(base.glob("gossip_" + kind + "__*"))
        paths = [p for f in cases for p in (f / "config.yaml", f / "meta.yaml", *f.glob("*.ssz_snappy"))]
        require(pinned(paths, base) == digest, f"changed {kind} fixtures")
        folders.extend((kind, f) for f in cases)
        for path in paths:
            if "_0x" in path.stem:
                objects.setdefault(path.stem, path)

    candidates = {bytes.fromhex(tip) for tip in TIPS}
    blocks, envelopes = {}, {}
    for name, path in objects.items():
        kind, expected = name.split("_0x")
        raw = uncompressed(path.read_bytes())
        if kind == PREF:
            msg, sig = raw[:76], raw[76:]
            candidates.add(msg[:32])
            body = tree(fields(msg, 32, 8, 8, 20, 8))
        else:
            require(number(raw[:4]) == 2268, f"wrong Izar signature offset in {name}")
            msg, sig = raw[2268:], raw[4:2268]
            if kind == "block":
                candidates.add(msg[16:48])
                blocks[name] = (msg, chunks(sig))
                continue
            if kind == BID:
                candidates.add(msg[32:64])
                require(number(msg[188:192]) == 224 and (len(msg) - 224) % 48 == 0,
                        "unexpected commitment list")
                blobs = [chunks(msg[p:p + 48]) for p in range(224, len(msg), 48)]
                body = container(fields(msg[:188], 32, 32, 32, 32, 20, 8, 8, 8, 8, 8)
                                 + [sequence(blobs), msg[192:224]])
            else:
                require(kind == PAYLOAD + "_envelope", f"unexpected fixture {name}")
                candidates.add(msg[16:48])
                envelopes[name] = root(msg[16:48])
                body = envelope_root(msg)
        require(len(sig) == 2264 and pair(body, chunks(sig)).hex() == expected,
                f"wrong signed root for {name}")

    headers = {}
    for name, (msg, signature) in blocks.items():
        matches = [r for r in candidates if "block_" + root(pair(r, signature)) == name]
        require(len(matches) == 1, f"missing or ambiguous unsigned root for {name}")
        headers[name] = Header(number(msg[:8]), root(msg[16:48]), root(msg[48:80]), root(matches[0]))
    require((len(headers), len(objects) - len(headers)) == (138, 89), "incomplete fixture inventory")
    return folders, headers, envelopes


class Event(NamedTuple):
    ms: int
    kind: str
    path: Path
    expected: str = "valid"


def entries(section):
    # The hash-pinned subset uses flow mappings wrapped over multiple lines.
    return [dict(re.findall(r"(\w+):\s+(\w+)", row))
            for row in re.findall(r"- \{(.*?)\}", section, re.S)]


def timeline(folder, headers):
    blocks, packets = (folder / "meta.yaml").read_text().split("messages:\n")
    blocks, *override = blocks.split("finalized_checkpoint:")
    history = [item for item in entries(blocks) if item.get("pending") != "true"]
    messages = entries(packets)
    names = {item["message"] for item in messages}
    chain = [headers[item["block"]] for item in history]
    require(chain[0].slot == 0, "missing genesis block")
    events, delivered = [], set()
    now = 0
    for i, item in enumerate(history[1:], 1):
        # Keep the generator's block order, including late siblings. Replay
        # pending blocks as absent and never wind the clock backwards.
        late = LATE_MS if item.get("late") == "true" else 0
        now = max(now, chain[i].slot * SLOT_MS + late)
        events.append(Event(now, "block", folder / (item["block"] + ".ssz_snappy")))
        payload = item.get("payload")
        if payload and (payload not in names or i + 1 < len(history)):
            # A later child may require the envelope already. Import it once,
            # via gossip only if the vector includes the matching packet.
            kind = PAYLOAD if payload in names else "envelope"
            events.append(Event(now, kind, folder / (payload + ".ssz_snappy")))
            delivered.add(payload)
    at = now
    for item in messages:
        name = item["message"]
        if name in delivered:
            continue
        kind = name.split("_0x")[0]
        if kind == PAYLOAD + "_envelope":
            kind = PAYLOAD
        at = int(item.get("current_time_ms", max(at, now)))
        events.append(Event(at, kind, folder / (name + ".ssz_snappy"), item["expected"]))
    end = max(1, max(e.ms for e in events) // SLOT_MS)
    events.extend(Event((slot + 1) * SLOT_MS - 1, "observe", folder) for slot in range(1, end + 1))
    return chain, sorted(events, key=lambda e: e.ms), bool(override)


def check_rows(rows, chain, events, envelopes):
    known = {h.block: h for h in chain}
    tip = max(chain, key=lambda h: h.slot)
    ancestry = [tip]
    while ancestry[-1].slot:
        parent = known[ancestry[-1].parent]
        require(parent.slot < ancestry[-1].slot, "nondecreasing parent slot")
        ancestry.append(parent)
    require(len(rows) == events[-1].ms // SLOT_MS, "missing observation")
    full = {envelopes[e.path.stem]: e.ms // SLOT_MS for e in events if e.kind in (PAYLOAD, "envelope")}
    # The two 33-slot cases and the 55-slot case include the signed votes
    # that actually advance justification and finality in the public blocks.
    voting = tip.slot in (33, 55)
    retained = 1
    for slot, row in enumerate(rows, 1):
        head = next(h for h in ancestry if h.slot <= slot)
        target = next(h for h in ancestry if h.slot <= slot - slot % 8)
        filled = head.block in full and full[head.block] <= slot
        removed = 16 if voting and slot == 32 else 0
        retained += sum(e.kind == "block" and e.ms // SLOT_MS == slot for e in events) - removed
        expected = dict(slot=slot, head_slot=head.slot, head=head.block, state=head.state,
                        branch="full" if filled else "empty", index=int(filled and head.slot < slot),
                        target_epoch=slot // 8, target_root=target.block,
                        source_epoch=(3 if slot >= 32 else 2) if voting and slot >= 24 else 0,
                        finalized_epoch=2 if voting and slot >= 32 else 0, removed=removed,
                        retained=retained, availability="assumed", execution_mode="consensus_only",
                        verified=slot == len(rows))
        require(row.get("confirmed") in {h.block for h in ancestry if h.slot <= slot},
                f"unrelated confirmation at {slot}")
        require(row == dict(expected, confirmed=row["confirmed"])
                and row["verified"] is expected["verified"],
                f"unexpected observation at {slot}: {row}, expected {expected}")


def run(binary, folder, tmp, chain, digest, events, error=None, mode="--consensus-only"):
    lines = []
    for event in events:
        slot, offset = divmod(event.ms, SLOT_MS)
        op = event.kind
        if op in (PREF, BID, PAYLOAD):
            op = "gossip " + topic(digest, op)
        if op != "observe":
            op += " " + str(event.path)
        lines.append(f"{slot} {offset} {op}\n")
    log = tmp / "events"
    log.write_text("".join(lines))
    target = max(chain, key=lambda h: h.slot)
    command = [binary, "--config", folder / "config.yaml", "--genesis-state-root", chain[0].state,
               "--events", log, "--assume-available", mode, "--target-block-root", target.block,
               "--target-state-root", target.state, folder / "state.ssz_snappy"]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if error:
        require(result.returncode == 1 and not result.stdout
                and result.stderr.strip() == "beacon-forks: " + error,
                f"{folder.name} expected {error}, got {result.returncode}, "
                f"stdout={result.stdout[:100]!r}, stderr={result.stderr[:500]!r}")
        return None
    require(result.returncode == 0 and not result.stderr, f"{folder.name} replay: {result.stderr}")
    return [json.loads(line) for line in result.stdout.splitlines()]


# The generator's helpers/gloas/bid.py::activate_builders rewrites both the
# store and the post-state. Never import that artificial finalized_checkpoint.
# The late-head case additionally requires a backwards clock in the fixture.
LATE_HEAD = "ignore_on_head_parent_for_head_slot"
NEEDS_ACTIVATION = {
    "ignore_builder_bid_limit_reached", "ignore_builder_cannot_cover",
    "ignore_builder_exit_in_parent_payload", "ignore_equal_value", "ignore_not_highest_value",
    LATE_HEAD, "reject_builder_not_payload_version", "reject_invalid_signature",
}
ADVANCED = "valid_requires_state_advanced_across_epoch"


def diagnostic(kind, case, verdict):
    if kind == PREF:
        messages = {
            "ignore_dependent_block_not_possible": "not the deciding block",
            "ignore_duplicate": "duplicate gossip",
            "ignore_outside_slot_start_disparity": "outside preferences window",
            "ignore_slot_before_lookahead": "outside preferences window",
            "ignore_slot_from_past_epoch": "outside preferences window",
            "reject_invalid_signature": "invalid XMSS signature",
            "reject_wrong_proposer": "wrong proposer",
        }
        default = "unknown proposer duties" if verdict == "ignore" else "dependent block too new"
        why = messages.get(case, default)
    else:
        messages = {
            "ignore_builder_bid_limit_excludes_pending_balance": "insufficient builder balance",
            "ignore_builder_exit_with_pending_balance": "builder exiting",
            "ignore_fee_recipient_mismatch": "missing or incompatible preference",
            "ignore_preferences_not_seen": "missing or incompatible preference",
            "ignore_on_head_parent_timely_head": "cannot replace head",
            "ignore_parent_block_hash_unknown": "unknown parent gas limit",
            "ignore_parent_block_unknown": "unknown bid parent",
            "ignore_parent_state_unavailable": "unknown bid parent",
            "ignore_slot_past_parent_lookahead": "unknown proposer",
            "reject_builder_index_out_of_range": "sequence index out of range",
            "reject_builder_not_active": "inactive builder",
            "reject_incorrect_prev_randao": "bid randomness",
            "reject_slot_not_higher_than_parent": "bid predates parent",
        }
        if case.startswith("ignore_gas_limit_"):
            why = "gas limit mismatch"
        else:
            why = messages.get(case, "outside bidding window" if verdict == "ignore" else "invalid bid")
    return ("gossip ignored: " if verdict == "ignore" else "") + why


def direct(events):
    return [e._replace(kind="envelope") if e.kind == PAYLOAD else e for e in events]


def check_accepted_bid(events, tip):
    # Independently relate the authenticated fee recipient, proposed slot
    # and both parent hashes. This includes slot 34's first accepted bid,
    # which precedes the ignored replacement in the same upstream case.
    packets = [e for e in events if e.kind in (PREF, PAYLOAD, BID)]
    require([e.kind for e in packets] == [PREF, PAYLOAD, BID], "wrong bid receipt order")
    preference, envelope, signed = [uncompressed(e.path.read_bytes()) for e in packets]
    bid, payload = signed[2268:], envelope[2268 + 80:]
    require(number(bid[164:172]) == number(preference[32:40]) == tip.slot + 1
            and bid[128:148] == preference[48:68] and bid[:32] == payload[472:504]
            and root(bid[32:64]) == tip.block, "wrong accepted bid context")


def check_case(binary, folder, kind, headers, envelopes, tmp):
    case = folder.name.split("__")[1]
    chain, events, override = timeline(folder, headers)
    state = uncompressed((folder / "state.ssz_snappy").read_bytes())
    require(number(state[:8]) == number(state[40:48]) == 0, "expected minimal genesis")
    digest = fork_digest(state[52:56], state[8:40], 0, 9)

    def replay(log, error=None, mode="--consensus-only"):
        return run(binary, folder, tmp, chain, digest, log, error, mode)

    base = [e for e in events if e.kind not in (PREF, BID)]
    control = replay(direct(base))
    check_rows(control, chain, events, envelopes)
    blocked = kind == BID and (case in NEEDS_ACTIVATION or (case.startswith("valid") and case != ADVANCED))
    if blocked:
        require(override and control[-1]["finalized_epoch"] == 0, "unexpected builder activation history")
    accepted = [e for e in events if e.expected == "valid" and not (blocked and e.kind == BID)]
    require(replay(accepted) == control, f"gossip changed fork choice in {folder.name}")
    if any(e.kind == BID for e in accepted):
        check_accepted_bid(accepted, chain[-1])
    packets = [e for e in events if e.kind == kind]
    if blocked:
        replay(sorted(accepted + [packets[0]], key=lambda e: e.ms), "inactive builder")
    else:
        for e in packets:
            if e.expected != "valid":
                # A rejected or ignored packet stops a replay. Exercise each
                # independent failure, including both far-future preferences.
                log = sorted(accepted + [e], key=lambda event: event.ms)
                replay(log, diagnostic(kind, case, e.expected))

    if case == "valid":
        require([h.slot for h in chain] == list(range(17)), "expected contiguous 16-block history")
        replay(accepted, "unknown execution payload timestamp", "--assume-valid")
    if case == LATE_HEAD:
        # At the fixture's +100 ms receipt a late head cannot exist yet.
        # As a separate control, deliver the same signed packet just after
        # the late head. Do not count this as a matched upstream timeline.
        delayed = packets[0]._replace(ms=17 * SLOT_MS + LATE_MS + 1)
        replay(sorted(accepted + [delayed], key=lambda e: e.ms), "gossip ignored: cannot replace head")
    if case == ADVANCED:
        bid, = packets
        require(bid.ms == 334500 and control[-1]["finalized_epoch"] == 2, "missing active bid history")
        replay(direct(events), "gossip ignored: unknown parent gas limit")
        duplicate = bid._replace(ms=bid.ms + 1)
        replay(sorted(events + [duplicate], key=lambda e: e.ms), "gossip ignored: not a better bid")
        raw = bytearray(uncompressed(bid.path.read_bytes()))
        raw[4] ^= 1
        bad = tmp / "mutated_bid.ssz_snappy"
        bad.write_bytes(raw_snappy(bytes(raw)))
        replay([e._replace(path=bad) if e == bid else e for e in events], "invalid XMSS signature")
    return "inactive" if blocked else packets[-1].expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    args = parser.parse_args()
    folders, headers, envelopes = fixtures(args.vectors)
    counts = {PREF: Counter(), BID: Counter()}
    with tempfile.TemporaryDirectory() as dirname:
        for kind, folder in folders:
            outcome = check_case(args.binary, folder, kind, headers, envelopes, Path(dirname))
            counts[kind][outcome] += 1
    require(counts[PREF] == dict(valid=10, ignore=10, reject=5), f"unexpected preferences {counts[PREF]}")
    require(counts[BID] == dict(valid=1, ignore=16, reject=7, inactive=25),
            f"unexpected bids {counts[BID]}")
    print("Izar gossip replay passed: 25 preference and 24 bid verdicts, 25 additional inactive-builder "
          "controls without fixture finality overrides, 138 signed block roots and 89 signed message roots")


if __name__ == "__main__":
    main()
