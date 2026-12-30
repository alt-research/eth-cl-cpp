#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Deneb and Electra blob gossip and complete sidecar lists offline."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import os
from pathlib import Path
import re
from struct import unpack_from
import tempfile

from branch_batch import check_framing, replays
from branch_bids_gossip import ZERO, chunks, fields, pair, tree
from branch_column_gossip import block
from branch_gossip import raw_snappy, topic
from branch_slashing_gossip import number, pinned, root, uncompressed
from orbit import require

NETWORKING = {
    "deneb": "f1206bba7ce2ff7f43eedd59ceaf4b3eeddd05b1d837d82825985c08e406c1f4",
    "electra": "3ca539a3eb5afa851e14ca0fa8a06fad3baf63e86e068c22d0e706ae6ee481be",
}
SIMPLE = {
    "deneb": "22226af7479b5e751b14566d76483f82f19388700b1e29e74a75a3ef9438ed5b",
    "electra": "23c0ec5def52b5f0b679b389b78c2ed1d609836e3d8ca431b2f4723dbb77c8ad",
}
MULTIPLE = {
    "deneb": "9909ffd3fe2370bace80fe6ee562e08e801b4a3bfc8c6d6a9ad931a878226adc",
    "electra": "cc3cd891304e9d55805a1d062c9f0745573cb1b9e4f1536fad6f05277c116d48",
}
BOUNDARY = {
    "deneb": "930607f98b7d58f8125590e07365fbdfea7fbde7bc0758737f9c08bd00a812ac",
    "electra": "e913937068dea2631e6cd7dac59dfdb1986bd8b927b69b7a58626c391f1423cc",
}
HEADER = 8 + 131072 + 2 * 48
CASES = "gossip_blob_sidecar__"
DIAGNOSTICS = {
    "ignore_already_seen": "gossip ignored: duplicate gossip",
    "ignore_future_slot": "gossip ignored: future or finalized",
    "ignore_parent_not_seen": "gossip ignored: unknown block",
    "reject_index_out_of_range": "blob index or subnet",
    "reject_invalid_inclusion_proof": "blob commitment inclusion",
    "reject_invalid_kzg_proof": "invalid blob proof",
    "reject_invalid_proposer_signature": "invalid BLS signature",
    "reject_malformed_blob": "invalid blob proof",
    "reject_malformed_kzg_proof": "invalid blob proof",
    "reject_proposer_index_out_of_range": "there is no such validator",
    "reject_slot_not_higher_than_parent": "non-increasing slot",
    "reject_wrong_proposer_index": "wrong proposer",
    "reject_wrong_subnet": "blob index or subnet",
}


def digest_of(path, fork):
    state = uncompressed(path.read_bytes())
    # Both forks use the first four bytes of the ForkData root directly.
    digest = sha256(state[52:56] + bytes(28) + state[8:40]).hexdigest()[:8]
    require(digest == {"deneb": "0cbce901", "electra": "9acb230d"}[fork], "wrong fork digest")
    return digest


def inclusion(item, index, siblings):
    path = (11 << 13) + index
    for level, sibling in enumerate(siblings):
        item = pair(sibling, item) if (path >> level) & 1 else pair(item, sibling)
    return item


def sidecar(folder):
    path, = folder.glob("blob_sidecar_*.ssz_snappy")
    raw = uncompressed(path.read_bytes())
    require(len(raw) == HEADER + 208 + 17 * 32, "wrong fixed blob sidecar length")
    h = raw[HEADER:HEADER + 112]
    signed = pair(tree(fields(h, 8, 8, 32, 32, 32)), chunks(raw[HEADER + 112:HEADER + 208]))
    siblings = fields(raw[HEADER + 208:], *([32] * 17))
    values = fields(raw[:HEADER], 8, 131072, 48, 48)
    sidecar_root = tree([*values, signed, tree(siblings)])
    require("blob_sidecar_" + root(sidecar_root) == path.stem, "changed sidecar root")
    included = inclusion(values[2], number(raw[:8]), siblings) == h[80:]
    return path, raw, h, included


def observation(fork, slot, head_slot, head, post, genesis, last):
    result = dict(slot=slot, head_slot=head_slot, head=head, state=post, confirmed=genesis,
                  branch="pending", finalized_epoch=0, retained=1 + head_slot, removed=0,
                  availability="assumed", execution_mode="consensus_only", verified=last)
    if fork == "electra":
        result.update(index=0, source_epoch=0, target_epoch=slot // 8, target_root=genesis)
    return result


def replay(args, tmp, fork, case, folder, genesis):
    path, raw, h, included = sidecar(folder)
    if case in ("valid", "reject_invalid_inclusion_proof"):
        require(included == (case == "valid"), "unexpected inclusion proof")
    state = folder / "state.ssz_snappy"
    digest = digest_of(state, fork)
    history, messages = (folder / "meta.yaml").read_text().split("messages:\n")
    blocks = [folder / (name + ".ssz_snappy") for name in
              re.findall(r"block:\s+(block_0x\w+)", history.split("finalized_checkpoint:")[0])]
    trusted = root(block(blocks[0], genesis)[48:80])
    head, post, head_slot = genesis, trusted, 0
    prefix = []
    failed = "failed: true" in history
    if len(blocks) == 2 and not failed:
        head = root(h[16:48])
        signed = block(blocks[1], head)
        head_slot, post = number(signed[:8]), root(signed[48:80])
        require(head_slot == 1 and root(signed[16:48]) == genesis, "unexpected signed parent")
        prefix.append((6000, "block " + str(blocks[1])))

    def packet(ms, subnet=0, source=path, version=digest):
        return ms, f"gossip {topic(version, f'blob_sidecar_{subnet}')} {source}"

    packets, verdicts = [], []
    for row in re.findall(r"- \{(.*?)\}", messages, re.S):
        values = dict(re.findall(r"(\w+):\s+(\w+)", row))
        require(values["message"] == path.stem, "wrong sidecar in meta")
        packets.append(packet(int(values["current_time_ms"]), values["subnet_id"]))
        verdicts.append(values["expected"])
    require(case.startswith(verdicts[-1]), "incorrect upstream verdict")
    end = max(1, packets[-1][0] // 6000)
    op = "observe_head" if fork == "deneb" else "observe"
    observations = [((slot + 1) * 6000 - 1, op) for slot in range(1, end + 1)]
    expected = [observation(fork, slot, head_slot, head, post, genesis, slot == end)
                for slot in range(1, end + 1)]
    assumed = ["--assume-available", "--kzg-setup", args.setup]

    def invoke(ops, error=None, flags=assumed, compare=False):
        log = tmp / "events"
        events = sorted(prefix + ops + observations, key=lambda item: item[0])
        lines = [f"{ms // 6000} {ms % 6000} {event}" for ms, event in events]
        cmd = [args.binary, "--config", folder / "config.yaml", "--events", log,
               "--genesis-state-root", trusted, "--target-block-root", head,
               "--target-state-root", post, "--consensus-only", *flags, state]
        return args.execute(cmd, log, lines, error, compare=compare)

    # Failed validation and synthetic finality in the vector harness cannot
    # be installed via signed events. Test the actual CLI policy separately.
    if failed:
        invoke(packets, "gossip ignored: unknown block")
        return "control"
    if "finalized_checkpoint:" in history:
        require(invoke(packets) == expected, f"unexpected finality override in {case}")
        return "control"
    if verdicts[-1] != "valid":
        if len(packets) > 1:
            require(verdicts == ["valid", "ignore"] and invoke(packets[:-1]) == expected,
                    "first copy must be accepted")
        error = DIAGNOSTICS[case]
        require(error.startswith("gossip ignored: ") == (verdicts[-1] == "ignore"), case)
        invoke(packets, error)
        return verdicts[-1]

    if fork == "deneb" and case == "valid":
        # The first transcript fails authentication. Then change the bytes
        # at the same path after a successful load. Both rejection and
        # acceptance must agree byte-for-byte with the standalone CLI.
        staged = tmp / "staged setup"
        flags = ["--assume-available", "--kzg-setup", staged]
        setup = args.setup.read_bytes()
        wrong = setup[:-1] + bytes([setup[-1] ^ 1])
        staged.write_bytes(wrong)
        invoke(packets, "wrong KZG trusted setup", flags, compare=True)
        staged.write_bytes(setup)
        require(invoke(packets, flags=flags, compare=True) == expected, "bad setup poisoned next replay")
        staged.write_bytes(wrong)
        invoke(packets, "wrong KZG trusted setup", flags, compare=True)
        invalid = "invalid KZG trusted setup file"
        # Some privileged test runners can still read a mode-000 regular file.
        staged.chmod(0)
        if not os.access(staged, os.R_OK):
            invoke(packets, invalid, flags, compare=True)
        staged.unlink()
        invoke(packets, invalid, flags, compare=True)
        staged.mkdir()
        invoke(packets, invalid, flags, compare=True)
        staged.rmdir()
        staged.touch()
        invoke(packets, "wrong KZG trusted setup", flags, compare=True)
        with staged.open("wb") as file:
            file.truncate(2 << 20)
        invoke(packets, "wrong KZG trusted setup", flags, compare=True)
        with staged.open("ab") as file:
            file.write(b"\0")
        invoke(packets, invalid, flags, compare=True)
        staged.write_bytes(setup)
        compressed = staged.with_suffix(".ssz_snappy")
        staged.rename(compressed)
        invoke(packets, invalid, [*flags[:-1], compressed], compare=True)
        compressed.rename(staged)
        require(invoke(packets, flags=flags, compare=True) == expected, "setup recovery failed")
        # Reject after the first successful receipt. The next commands must
        # see neither this rejection nor any of the prior seen sets.
        invoke(packets * 2, DIAGNOSTICS["ignore_already_seen"])

    control = invoke([], flags=["--assume-available"])
    require(invoke(packets) == control == expected, f"{case} changed fork choice")
    if case == "valid":
        invoke(packets, "blob gossip requires --kzg-setup or --require-blobs",
               ["--assume-available"])
        invoke(packets, "--assume-available is required unless using --require-blobs or --require-columns",
               ["--kzg-setup", args.setup])
        invoke(packets, "wrong KZG trusted setup", ["--assume-available", "--kzg-setup", folder / "meta.yaml"])
        invoke([packet(6500, "00")], "noncanonical subnet")
        invoke([packet(6500, 6 if fork == "deneb" else 9)], "unavailable topic or subnet")
        invoke([packet(6500, version="00000000")], "wrong topic digest")
        invalid = tmp / "bad.ssz_snappy"
        invalid.write_bytes(b"\xff\xff\xff\xff\x0f")
        invoke([packet(6500, source=invalid)], "invalid Snappy length")
        # A future packet and one missing its parent are both ignored before
        # checking a bad branch. After acceptance a duplicate wins even if
        # supplied with the wrong subnet and an invalid branch.
        broken = raw[:-1] + bytes([raw[-1] ^ 1])
        invalid.write_bytes(raw_snappy(broken))
        invoke([packet(5499, source=invalid)], DIAGNOSTICS["ignore_future_slot"])
        invoke([packet(6500), packet(6501, subnet=1, source=invalid)],
               DIAGNOSTICS["ignore_already_seen"])
        missing = broken[:HEADER + 16] + b"\x12" * 32 + broken[HEADER + 48:]
        invalid.write_bytes(raw_snappy(missing))
        invoke([packet(6500, source=invalid)], DIAGNOSTICS["ignore_parent_not_seen"])
    return "valid"


# Build Merkle branches from the signed minimal blocks and the supplied
# KZG proofs. The payloads carry one or more identical blob transactions.
ZERO_HASHES = [ZERO]
for _ in range(25):
    ZERO_HASHES.append(pair(ZERO_HASHES[-1], ZERO_HASHES[-1]))


def list_root(items, depth, length):
    if not items:
        return pair(ZERO_HASHES[depth], ZERO)
    node = tree(items)
    for level in range((len(items) - 1).bit_length(), depth):
        node = pair(node, ZERO_HASHES[level])
    return pair(node, length.to_bytes(32, "little"))


def payload_root(p, count):
    # Minimal preset, empty extra_data and withdrawals. Transaction SSZ is
    # List[ByteList[2**30], 2**20], so a transaction spans up to 2**25 chunks.
    require(unpack_from("<I", p, 436)[0] == 528 and
            unpack_from("<II", p, 504) == (528, len(p)) and number(p[528:532]) == 4 * count,
            "unexpected execution lists")
    offsets = [*unpack_from(f"<{count}I", p, 528), len(p) - 528]
    tx = p[528 + offsets[0]:528 + offsets[1]]
    require(tx[:1] == b"\x03" and all(p[528 + a:528 + b] == tx for a, b in zip(offsets, offsets[1:])),
            "unexpected blob transaction")
    parts = [tx[i:i + 32].ljust(32, b"\0") for i in range(0, len(tx), 32)]
    txs = list_root([list_root(parts, 25, len(tx))] * count, 20, count)
    fixed = fields(p[:436], 32, 20, 32, 32, 256, 32, 8, 8, 8, 8)
    return tree([*fixed, list_root([], 0, 0), *fields(p[440:504], 32, 32),
                 txs, list_root([], 2, 0), *fields(p[512:528], 8, 8)])


def full_sidecars(fork, path, blob, proof, head, count=1):
    raw = uncompressed(path.read_bytes())
    msg = raw[100:]
    body = msg[84:]
    offset, changes, commitments = unpack_from("<III", body, 320)
    electra = fork == "electra"
    end = unpack_from("<I", body, 332)[0] if electra else len(body)
    require(number(raw[:4]) == 100 and number(msg[80:84]) == 84
            and unpack_from("<5I", body, 200) == (offset,) * 5
            and offset == (336 if electra else 332) and changes == commitments
            and end - commitments == 48 * count and len(blob) == 131072 and len(proof) == 48,
            "unexpected minimal signed block or blob")
    key = body[commitments:commitments + 48]
    p = body[offset:changes]
    require(key * count == body[commitments:end] and b"\x01" + sha256(key).digest()[1:] in p[532:],
            "wrong commitments or missing versioned hash")
    first = [chunks(body[:96]), tree(fields(body[96:168], 32, 8, 32)), body[168:200]]
    limits = (4, 0, 3, 4, 4) if electra else (4, 1, 7, 4, 4)
    first.extend(list_root([], depth, 0) for depth in limits)
    requests = ZERO
    if electra:
        require(len(body) == end + 12 and unpack_from("<III", body, end) == (12, 12, 12),
                "nonempty execution requests")
        requests = tree([list_root([], depth, 0) for depth in (13, 4, 1)])
    sync = tree(fields(body[220:320], 4, 96))
    # Each position has its own path in the 4096-element list at body
    # field 11. Only the signed commitment and blob proof are repeated.
    suffix = [count.to_bytes(32, "little"), list_root([], 4, 0),
              pair(sync, payload_root(p, count)), tree([requests], 4), tree(first)]
    layer = [chunks(key)] * count
    paths = [[] for _ in range(count)]
    for level in range(12):
        if len(layer) % 2:
            layer.append(ZERO_HASHES[level])
        for index, siblings in enumerate(paths):
            siblings.append(layer[(index >> level) ^ 1])
        layer = [pair(a, b) for a, b in zip(layer[::2], layer[1::2])]
    result = []
    for index, siblings in enumerate(paths):
        siblings.extend(suffix)
        header = msg[:80] + inclusion(chunks(key), index, siblings)
        require(root(tree(fields(header, 8, 8, 32, 32, 32))) == head,
                "inclusion branch does not match signed block")
        result.append(index.to_bytes(8, "little") + blob + key + proof +
                      header + raw[4:100] + b"".join(siblings))
    return result, root(p[472:504])


def simple_blocks(fork, folder):
    steps = (folder / "steps.yaml").read_text()
    rows = re.findall(r"block:\s+(block_0x\w+)\s+blobs:\s+(blobs_0x\w+)\s+"
                      r"proofs:\s+- '0x(\w+)'\s+valid: true", steps)
    require(len(rows) == 2, "unexpected signed fork-choice history")
    for block_name, blob_name, proof in rows:
        block_path = folder / (block_name + ".ssz_snappy")
        blob = uncompressed((folder / (blob_name + ".ssz_snappy")).read_bytes())
        require(blob_name == "blobs_" + root(list_root([chunks(blob)], 12, 1)),
                "wrong official blob list root")
        (raw,), execution = full_sidecars(fork, block_path, blob, bytes.fromhex(proof), block_name[6:])
        yield block_path, raw, execution


def check_availability(args, tmp, fork, folder):
    state = folder / "anchor_state.ssz_snappy"
    digest = digest_of(state, fork)
    steps = (folder / "steps.yaml").read_text()
    trusted = root(uncompressed((folder / "anchor_block.ssz_snappy").read_bytes())[48:80])
    genesis = re.search(r"head:\s+slot: 0\s+root: '(0x\w+)'", steps).group(1)
    direct, gossip, expected, saved = [], [], [], []
    previous = genesis
    op = "observe_head" if fork == "deneb" else "observe"
    for slot, (block_path, raw, execution) in enumerate(simple_blocks(fork, folder), 1):
        h = raw[HEADER:HEADER + 112]
        head, post = block_path.stem[6:], root(h[48:80])
        require(number(h[:8]) == slot and root(h[16:48]) == previous, "broken signed ancestry")
        previous = head
        sidecar_path, packet = tmp / (head + ".ssz"), tmp / (head + ".ssz_snappy")
        sidecar_path.write_bytes(raw)
        packet.write_bytes(raw_snappy(raw))
        saved.append((sidecar_path, raw))
        # The first sidecar arrives before its own signed block, the second
        # after. Both require a known and authenticated parent.
        direct.extend([f"{slot} 200 block {block_path}", f"{slot} 500 {op}"])
        blob_event = f"{slot} {100 * slot} gossip {topic(digest, 'blob_sidecar_0')} {packet}"
        block_event = f"{slot} 150 gossip {topic(digest, 'beacon_block')} {block_path}"
        gossip.extend([blob_event, block_event] if slot == 1 else [block_event, blob_event])
        gossip.append(direct[-1])
        obs = observation(fork, slot, slot, head, post, genesis, slot == 2)
        obs.update(execution_mode="assumed", execution=execution, safe=root(ZERO), finalized=root(ZERO))
        expected.append(obs)

    strict = ["--require-blobs", args.setup, "--blob-dir", tmp]

    def invoke(lines, error=None, flags=strict, mode="--assume-valid"):
        log = tmp / "events"
        cmd = [args.binary, "--config", folder / "config.yaml", "--events", log,
               "--genesis-state-root", trusted, "--target-block-root", head,
               "--target-state-root", post, mode, *flags, state]
        return args.execute(cmd, log, lines, error)

    # Local gossip success never exempts a signed block from the full list.
    require(invoke(direct, flags=["--assume-available"]) == expected, "wrong signed block labels")
    require(invoke(gossip, flags=["--assume-available", "--kzg-setup", args.setup]) == expected,
            "gossip alone changed availability")
    checked = [dict(value, availability="verified", verified_blobs=i)
               for i, value in enumerate(expected, 1)]
    require(invoke(direct) == invoke(gossip) == checked, "wrong strict signed replay")
    if fork == "deneb":
        invoke([line.replace("observe_head", "observe") for line in direct], "Deneb requires observe_head")
    for flags in (strict[:2], strict[2:]):
        invoke(direct, "supply both --require-blobs and --blob-dir", flags)
    for conflict in (["--assume-available"], ["--kzg-setup", args.setup],
                     ["--require-columns", args.setup, "--column-dir", tmp]):
        invoke(direct, "--require-blobs conflicts with other availability options", strict + conflict)
    invoke(direct, "--require-columns requires Fulu or later",
           ["--require-columns", args.setup, "--column-dir", tmp])

    # Fail after the first successful observation. No partial reports, even
    # in consensus-only mode. An intact slot-1 gossip packet cannot replace
    # its own missing SSZ list either.
    first, one = saved[0]
    second, two = saved[1]
    first.unlink()
    invoke(gossip, "expected regular input file")
    first.write_bytes(one)
    second.unlink()
    invoke(direct, "expected regular input file", mode="--consensus-only")

    def flip(at):
        return two[:at] + bytes([two[at] ^ 1]) + two[at + 1:]

    swapped = two[:HEADER - 48] + one[HEADER - 48:HEADER] + two[HEADER:]
    require(swapped != two, "indistinguishable KZG proofs")
    for altered, reason in (
        (two[:-1], "incomplete blob sidecar response"),
        (two + b"\0", "empty or oversized input file"),
        (flip(0), "wrong or duplicate blob index"),
        (one, "wrong signed blob header"),
        (flip(HEADER + 112), "wrong signed blob header"),
        (flip(HEADER - 96), "blob commitment inclusion"),
        (flip(len(two) - 1), "blob commitment inclusion"),
        (swapped, "invalid blob proof"),
    ):
        second.write_bytes(altered)
        invoke(direct, reason)


def check_positions(args, tmp, fork, simple, networking):
    execute = args.execute
    # Pair two additional signed sanity cases with the same genesis. Recover
    # the signed message root from each published post-state's latest header.
    suite = args.vectors / "minimal" / fork / "sanity/blocks/pyspec_tests"
    state = simple / "anchor_state.ssz_snappy"
    trusted = root(uncompressed((simple / "anchor_block.ssz_snappy").read_bytes())[48:80])
    digest = digest_of(state, fork)
    op = "observe_head" if fork == "deneb" else "observe"
    for case, pins in (("empty_epoch_transition", BOUNDARY), ("one_blob_max_txs", MULTIPLE)):
        folder = suite / case
        path, post_state = folder / "blocks_0.ssz_snappy", folder / "post.ssz_snappy"
        config, pre = folder / "config.yaml", folder / "pre.ssz_snappy"
        require(pinned([path, post_state, config, pre], folder) == pins[fork]
                and pre.read_bytes() == state.read_bytes(), f"unexpected {fork} {case} fixtures")
        msg = uncompressed(path.read_bytes())[100:]
        h = uncompressed(post_state.read_bytes())[64:176]
        require(h[:48] == msg[:48] and h[48:80] == ZERO, "wrong post-state header")
        head = root(tree(fields(msg[:80] + h[80:], 8, 8, 32, 32, 32)))
        post = root(msg[48:80])
        log = tmp / "events"
        cmd = [args.binary, "--config", config, "--events", log, "--target-block-root", head,
               "--target-state-root", post, "--assume-valid", "--require-blobs", args.setup,
               "--blob-dir", tmp]
        if case == "empty_epoch_transition":
            require(number(msg[:8]) == 8, "wrong signed checkpoint slot")
            body = msg[number(msg[80:84]):]
            payload = body[number(body[320:324]):]
            execution = root(payload[472:504])
            cmd.extend(["--anchor-state-root", post, "--anchor-block", path, post_state])
            checked = observation(fork, 8, 8, head, post, head, True)
            checked.update(execution_mode="assumed", execution=execution, finalized_epoch=1, retained=1,
                           safe=execution, finalized=execution, availability="verified", verified_blobs=0)
            require(execute(cmd, log, [f"8 100 {op}"]) == [checked], "wrong zero-blob checkpoint")
            # This history has authentic epoch-1 finality at startup. The
            # slot-8 packet is stale before parent lookup, even on a sibling.
            stale = networking.parent / (CASES + "ignore_not_later_than_finalized_slot")
            stale_path, _, stale_header, _ = sidecar(stale)
            require(number(stale_header[:8]) == 8, "wrong stale slot")
            route = topic(digest, "blob_sidecar_0")
            execute(cmd, log, [f"8 500 gossip {route} {stale_path}", f"8 501 {op}"],
                    "gossip ignored: future or finalized")
            execute([*cmd, "--post-block-state", post_state], log,
                    [f"8 100 {op}"], "--post-block-state requires Fulu or later")
            continue

        # Each transaction commits to the same public sample as the valid
        # networking packet. The six or nine positions are still distinct.
        _, raw, _, _ = sidecar(networking)
        count = 6 if fork == "deneb" else 9
        items, execution = full_sidecars(fork, path, raw[8:HEADER - 96], raw[HEADER - 48:HEADER],
                                         head, count)
        require(all(item[HEADER - 96:HEADER] == raw[HEADER - 96:HEADER] for item in items),
                "different network and block commitments")
        cmd.extend(["--genesis-state-root", trusted, state])
        checked = observation(fork, 1, 1, head, post, root(msg[16:48]), True)
        checked.update(execution_mode="assumed", execution=execution, safe=root(ZERO),
                       finalized=root(ZERO), availability="verified", verified_blobs=count)
        lines = [f"1 200 block {path}", f"1 500 {op}"]
        packets = []
        for index, item in enumerate(items):
            packet = tmp / f"sidecar-{index}.ssz_snappy"
            packet.write_bytes(raw_snappy(item))
            route = topic(digest, f"blob_sidecar_{index}")
            packets.append(f"1 {index} gossip {route} {packet}")
        response = tmp / (head + ".ssz")
        response.write_bytes(b"".join(reversed(items)))
        require(execute(cmd, log, packets + lines) == [checked], "failed reversed list or subnet")

        # The other signed block is for the same parent, proposer and slot.
        # The first block keeps its proposer boost. Even the unselected
        # sibling needs its own sidecar, despite sharing the gossip tuple.
        sibling, side, _ = next(simple_blocks(fork, simple))
        require(side[HEADER:HEADER + 48] == items[0][HEADER:HEADER + 48] and
                side[HEADER + 48:HEADER + 112] != items[0][HEADER + 48:HEADER + 112],
                "expected competing signed blocks")
        sibling_log = [*packets, lines[0], f"1 300 block {sibling}", lines[1]]
        sibling_file = tmp / (sibling.stem[6:] + ".ssz")
        sibling_file.write_bytes(items[0])
        execute(cmd, log, sibling_log, "wrong signed blob header")
        sibling_file.write_bytes(side)
        require(execute(cmd, log, sibling_log) == [dict(checked, retained=3, verified_blobs=count + 1)],
                "wrong labels for competing branch")

        response.write_bytes(b"".join(items[:-1] + [items[0]]))
        execute(cmd, log, lines, "wrong or duplicate blob index")
        response.write_bytes(b"".join(items[:-1]))
        execute(cmd, log, lines, "incomplete blob sidecar response")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--jobs", type=int, choices=(1, 2), default=2)
    parser.add_argument("--single", action="store_true", help="launch a fresh CLI for each command")
    args = parser.parse_args()

    def run(job):
        fork, case, folder, context = job
        with tempfile.TemporaryDirectory(dir=args.binary.parent) as temp:
            if case == "simple_blob_data":
                check_availability(args, Path(temp), fork, folder)
                return "strict"
            if case == "positions":
                check_positions(args, Path(temp), fork, folder, context)
                return "positions"
            return replay(args, Path(temp), fork, case, folder, context)

    jobs = []
    for fork in NETWORKING:
        base = args.vectors / "minimal" / fork
        suite = base / "networking/gossip_blob_sidecar/pyspec_tests"
        cases = {d.name[len(CASES):]: d for d in sorted(suite.glob(CASES + "*"))}
        paths = [p for d in cases.values()
                 for p in (d / "config.yaml", d / "meta.yaml", *d.glob("*.ssz_snappy"))]
        require(pinned(paths, suite) == NETWORKING[fork], f"changed {fork} networking fixtures")
        genesis = root(sidecar(cases["valid"])[2][16:48])
        jobs.extend((fork, case, folder, genesis) for case, folder in cases.items())
        simple = base / "fork_choice/on_block/pyspec_tests/simple_blob_data"
        paths = [simple / "steps.yaml", simple / "config.yaml", *simple.glob("*.ssz_snappy")]
        require(pinned(paths, simple) == SIMPLE[fork], f"changed {fork} fork-choice fixtures")
        jobs.append((fork, "simple_blob_data", simple, None))
        jobs.append((fork, "positions", simple, cases["valid"]))
    if not args.single:
        check_framing(args.binary)
    with replays(args.binary, args.single) as args.execute:
        # Exercise setup failure and recovery before any other command.
        first = next(job for job in jobs if job[:2] == ("deneb", "valid"))
        jobs.remove(first)
        results = Counter([run(first)])
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            results.update(pool.map(run, jobs))
    require(results == Counter(valid=4, ignore=6, reject=20, control=6, strict=2, positions=2),
            str(results))
    print("Deneb and Electra blob gossip passed 4 valid, 6 ignore, 20 reject, "
          "6 signed-history controls, 2 strict two-block replays, 6 and 9 sidecars, "
          "2 competing branch checks and 2 signed epoch checkpoints")


if __name__ == "__main__":
    main()
