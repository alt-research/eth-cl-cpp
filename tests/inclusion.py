#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check signed Izar inclusion evidence using the offline Orbit genesis capture."""
import argparse
import importlib.util
import json
from types import SimpleNamespace
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, HEAD, SLOTS, STATE, require

VOTED = "0xf7fe3c94fe4a89b358695ec350f5ac4cd5caa56a0b0339d4226a92b25dfb1e67"
INCLUDED = "0xccc6d4683347f7a50418befdee70c0594dd6598cb3b763f28eb2b5b51f0ccb2d"
TIP = "0x1d1c021f54eefd7a4bc3513cec2d24710c6d658db42bc1c62e16e02aa3a24ccf"
VOTE_DATA = "0x7320be00ded6cc1af9e0bdf0114eac7436bae0012726dc75d33d50691120f727"
VALIDATOR_KEY = "0xfa3ad38e6bcdb9d9e02a6688c2d1e927f58e0e0400a7449f3a365e632038b1fc36990e007e248620"
GENESIS_VALIDATORS = "0x18a05bd2075f7881c4a5562f741cb19c62ce919bad61efc48e7976fed24402e3"
BLOCK_TWO_SHA = "b2a7913336fafc9974c69956d3352494a058340edfc7292a6bc9ba37fbdcae1e"
END = "0x7c948248678cf62978b4d45237858ec0f4663a58725114d2928b08f21c338016"
# Slot 0 has two committees. Validator 4446 is at position 14 of committee
# zero, included in block 3. Position 1 is clear in every included aggregate.
PRESENT = "0x3c8bbcbae194cd1392919529e43413f90283573ce8b0b3028e47b17817ed826c89000cb01959426a"
ABSENT = "0x2a1b777aa0d335db8e2c15047b0c744c245a98aa7b28b067abd2ff0657f002ef211d1cb3bd0746e4"


def single_root(block, committee, validator, signature_index):
    """Reconstruct an Izar SingleAttestation from the pinned slot 2 aggregate."""
    def tree(raw):
        # Pad fixed-width fields to a power-of-two number of SSZ chunks.
        raw = raw.ljust(1 << (len(raw) - 1).bit_length(), b"\0")
        while len(raw) > 32:
            raw = b"".join(sha256(raw[i:i + 64]).digest() for i in range(0, len(raw), 64))
        return raw

    # The first attestation starts at 3728. Its 128-byte AttestationData
    # follows the aggregation bits offset, before the signature list offset.
    start = 3728
    data = block[start + 4:start + 132]
    source = tree(data[48:56] + bytes(24) + data[56:88])
    target = tree(data[88:96] + bytes(24) + data[96:128])
    vote = tree(data[:8] + bytes(24) + data[8:16] + bytes(24) + data[16:48] + source + target)
    require("0x" + vote.hex() == VOTE_DATA, "unexpected slot 1 vote data")

    # Signatures follow sorted validator indices, independently of committee
    # positions. XMSSSignature is a ByteVector[2264] with no length mix-in.
    first = start + int.from_bytes(block[start + 132:start + 136], "little")
    offset = first + 2264 * signature_index
    signature = block[offset:offset + 2264]
    require(first == 3905 and len(signature) == 2264, "unexpected signature list")
    fields = committee.to_bytes(32, "little") + validator.to_bytes(32, "little")
    return "0x" + tree(fields + vote + tree(signature)).hex()


def observer_poll(binary, config, out, index, pubkey, duty, get, head, state, final_epoch):
    # The C++ schedule and HTTP providers have separate tests. Substitute
    # only those inputs, leaving the actual capture driver and C++ inclusion intact.
    from contextlib import redirect_stdout
    from io import StringIO
    from unittest.mock import patch

    script = Path(__file__).resolve().parents[1] / "tools/orb-observe.py"
    spec = importlib.util.spec_from_file_location("observer", script)
    observer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(observer)
    observer.proof.get = get
    build = binary.parent
    if binary.name != "inclusion":
        build = out.parent / "observer-bin"
        build.mkdir(exist_ok=True)
        if not (build / "inclusion").exists():
            (build / "inclusion").symlink_to(binary.resolve())

    def schedule(cmd, timeout):
        require(cmd == [build / "orb-validator", "schedule", config, str(index)], cmd)
        rows = [dict(epoch=e, active=True, decision_root=GENESIS,
                     attestation={"slot": duty} if duty // 32 == e else None)
                for e in (head // 32, head // 32 + 1)]
        return json.dumps(dict(validator_index=index, pubkey=pubkey, head_slot=head, state_root=state,
                               finalized_epoch=final_epoch, epochs=rows)).encode()

    with patch.object(subprocess, "check_output", schedule), redirect_stdout(StringIO()) as stream:
        observer.main(["--once", "--build", str(build), "--config", str(config), "--index", str(index),
                       "--pubkey", pubkey, "--out", str(out), "--slot", str(duty)])
    row = json.loads((out / "observer.json").read_bytes())["slots"][str(duty)]
    require(json.loads(stream.getvalue())["observation"] == row, "observer stored a different result")
    return row


def check_observer(binary, cache, tmp, header):
    from branch_missed import field, root

    # Recover each archived block root from its next signed child's parent.
    slots = [s for s in SLOTS if s <= 63]
    paths = {s: cache / f"blocks/{s}.ssz" for s in slots}
    reverse = {root(field(paths[child].read_bytes()), 16): s for s, child in zip(slots, slots[1:])}
    reverse[END] = 63
    require(len(reverse) == len(slots) and reverse[TIP] == 3, "wrong observer ancestry")

    def get(route, binary=False, missed=False):
        if route.startswith("v1/beacon/headers/"):
            name = route.rsplit("/", 1)[1]
            response = header(63 if name == "finalized" else int(name))
            response["finalized"] = finalized
            return json.dumps(response).encode()
        if route == "v2/debug/beacon/states/0":
            require(not finalized, "refetched pruned genesis checkpoint")
            return (cache / "cl/genesis.ssz").read_bytes()
        require(binary and not missed and route.startswith("v2/beacon/blocks/0x"), route)
        slot = reverse[route.rsplit("/", 1)[1]]
        raw = paths[slot].read_bytes()
        if fault and slot == 4:
            if index == 12211:
                raise OSError("simulated lost response")
            return raw[:4] + bytes([raw[4] ^ 1]) + raw[5:]
        return raw

    for index, pubkey, result in ((4446, PRESENT, "true"), (12211, ABSENT, "false")):
        out = tmp / f"observer-{index}"
        args = binary, cache / "cl/config.yaml", out, index, pubkey, 0, get
        fault = finalized = False
        first = observer_poll(*args, 3, header(3)["data"]["header"]["message"]["state_root"], 0)
        if result == "true":
            require(first["status"] == "included_preliminary" and first["preliminary"]["result"] ==
                    (tmp / "evidence/verified.txt").read_text().splitlines(), first)
        else:
            require(first["status"] == "pending" and "preliminary" not in first, first)
        fault = finalized = True
        try:
            observer_poll(*args, 192, STATE, 2)
        except (ValueError, OSError) as exc:
            require(("invalid XMSS signature" if index == 4446 else "lost response") in str(exc), str(exc))
        else:
            raise ValueError("observer accepted a failed signed replay")
        pending = json.loads((out / "observer.json").read_bytes())["slots"]["0"]
        require(pending["status"] == first["status"] and "finalized" not in pending, pending)
        fault = False
        checked = observer_poll(*args, 192, STATE, 2)
        expected = (tmp / f"window-{result}/window.txt").read_text().splitlines()
        status = "included_finalized" if result == "true" else "absent_finalized"
        require(checked["status"] == status and checked["finalized"]["result"] == expected and
                checked["finalized"]["tip"] == END and checked["finalized"]["audit_window"], checked)
    print("Observer matched two signed window audits after a corrupt signature and a lost response")


def check_capture(binary, cache, tmp):
    # Enter through the public capture driver, with every response supplied
    # locally. Both headers come from Orb. Signatures are verified in SSZ.
    driver = Path(__file__).resolve().parents[1] / "tools/orb-inclusion.py"
    spec = importlib.util.spec_from_file_location("capture", driver)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    headers = {
        0: ("0x136fc0ba92152f69223e2f17eb2061176ac8a6ddd6978f8cf21fb6a098f3e381",
            0, "0x" + "00" * 32, GENESIS,
            "0xcd1c5dc1435445d9fcf6e03e26b4cfa28464be043b8649baf419a049d66a457a"),
        3: (TIP, 10651, INCLUDED,
            "0xeefd5761b3ce7bc91b6e2d986c3a927aa6578505cce265bc886e48c48182fb6a",
            "0xab71852710f26f7bbe8a9d5553f5b9da2d682723d3e52ccc82d9a74095b7ab4a"),
        63: (END, 17179, "0x89f73b7837daba3924f8da31ce6992df37afe8065b814f69d3e4a992f1740000",
             "0x6f7f973f8672e083c75f5c7667421aa7402f4d24f2766e323b61382eab0cc11a",
             "0xbf88c240057d4bca96c35d67ba78135721209bd5cea1d311c20ad2039c9fc7d6"),
    }

    def header(slot):
        digest, proposer, parent, state, body = headers[slot]
        fields = dict(slot=str(slot), proposer_index=str(proposer), parent_root=parent,
                      state_root=state, body_root=body)
        return dict(execution_optimistic=False, finalized=True,
                    data=dict(root=digest, canonical=True, header=dict(message=fields)))

    def fixture(route, binary=False, missed=False):
        if route.startswith("v1/beacon/headers/"):
            return json.dumps(header(int(route.split("/")[-1]))).encode()
        if route == "v2/debug/beacon/states/0":
            return (cache / "cl/genesis.ssz").read_bytes()
        require(binary and missed and route.startswith("v2/beacon/blocks/"), route)
        slot = int(route.split("/")[-1])
        if slot == 4 or slot in missing:
            return None
        return (cache / f"blocks/{slot}.ssz").read_bytes()

    def rejected(operation, reason):
        try:
            operation()
        except ValueError as error:
            require(reason in str(error), str(error))
            return
        raise ValueError("capture accepted " + reason)

    tool.get = fixture
    missing = set()
    args = SimpleNamespace(binary=binary, slot=0, index=4446, through=4, finalized=True,
                           from_capture=None, by_root=False, state_ssz=None,
                           config=cache / "cl/config.yaml",
                           pubkey=PRESENT)
    folder = tmp / "evidence"
    folder.mkdir()
    out = tool.capture(args, folder)
    require("inclusion_slot 3 " in out and out == (folder / "verified.txt").read_text(), out)
    command = [binary.resolve(), *json.loads((folder / "args.json").read_bytes())]
    require(subprocess.check_output(command, text=True, cwd=folder) == out, "offline mismatch")
    missing.add(2)
    # The public endpoint may have pruned old states. Refresh only the headers.
    args.from_capture = folder
    replay = tmp / "refreshed"
    replay.mkdir()
    require(tool.capture(args, replay) == out, "saved SSZ failed refreshed header check")
    # The second aggregate at slot 3 starts at byte 508781. Its first
    # signature is validator 4446's vote for slot 0.
    args.single_root = "0x4449a9ff8d8efc068149b7903525f50d6f1a149020807af1ce6eae559173e7f2"
    exact = tmp / "exact"
    exact.mkdir()
    evidence = tool.capture(args, exact)
    saved = json.loads((exact / "args.json").read_bytes())
    require(f" single_root {args.single_root}\n" in evidence and
            saved[-2:] == ["--single-root", args.single_root] and
            subprocess.check_output([binary.resolve(), *saved], text=True, cwd=exact) == evidence,
            "exact signed vote missing from replay")
    args.single_root = VOTE_DATA
    mismatch = tmp / "mismatch"
    mismatch.mkdir()
    rejected(lambda: tool.capture(args, mismatch), "no matching vote")
    require(not (mismatch / "verified.txt").exists(), "published wrong signed vote")
    args.single_root = None
    args.from_capture = None
    missing_dir = tmp / "missing"
    missing_dir.mkdir()
    rejected(lambda: tool.capture(args, missing_dir), "block does not extend")
    require(not (missing_dir / "verified.txt").exists(), "published partial result")
    numeric = tool.get
    seen = []
    replacement = {}

    def by_root(route, binary=False, missed=False):
        if args.state_ssz is not None and route.startswith("v2/debug/beacon/states/"):
            raise ValueError("refetched preserved state")
        if not route.startswith("v2/beacon/blocks/"):
            return numeric(route, binary, missed)
        digest = route.rsplit("/", 1)[1]
        require(binary and not missed and digest in (VOTED, INCLUDED, TIP), "used numeric block route")
        seen.append(digest)
        slot = {VOTED: 1, INCLUDED: 2, TIP: 3}[digest]
        return replacement.get(slot, (cache / f"blocks/{slot}.ssz").read_bytes())

    tool.get = by_root
    args.by_root, args.through = True, 3
    resolved = tmp / "resolved"
    resolved.mkdir()
    require(tool.capture(args, resolved) == out and seen == [TIP, INCLUDED, VOTED],
            "by-root branch differs despite the missing numeric response")
    args.from_capture = resolved
    refresh = tmp / "root-refresh"
    refresh.mkdir()
    require(tool.capture(args, refresh) == out and len(seen) == 3, "refetched saved blocks")
    args.from_capture = None
    args.state_ssz = folder / "state.ssz"
    archived = tmp / "state-only"
    archived.mkdir()
    require(tool.capture(args, archived) == out and len(seen) == 6, "state-only branch mismatch")
    args.state_ssz = tmp / "truncated.ssz"
    args.state_ssz.write_bytes(b"")
    broken = tmp / "invalid-state"
    broken.mkdir()
    rejected(lambda: tool.capture(args, broken), "bad saved SSZ")
    args.state_ssz = None
    for label, payload, reason in (
            ("malformed", b"bad", "block prefix"),
            ("wrong-slot", (cache / "blocks/3.ssz").read_bytes(), "ancestor slot"),
            ("signature", bytes(byte ^ int(i == 4) for i, byte in
                                enumerate((cache / "blocks/2.ssz").read_bytes())), "signature")):
        replacement[2] = payload
        bad = tmp / ("root-" + label)
        bad.mkdir()
        rejected(lambda: tool.capture(args, bad), reason)
        require(not (bad / "verified.txt").exists(), "published invalid ancestor")
    print("By-root capture and refresh passed with missing numeric slot, 3 invalid ancestors rejected")
    for name, value, error in (("execution_optimistic", True, "optimistic"),
                               ("canonical", False, "noncanonical"),
                               ("root", INCLUDED, "header root mismatch"),
                               ("finalized", False, "has not finalized")):
        row = header(3)
        (row if name in row else row["data"])[name] = value
        rejected(lambda: tool.check_header(row, 3, True), error)
    rejected(lambda: tool.check_header(header(3), 2, False), "header slot mismatch")
    # Closing a whole window is a different claim from matching one packet.
    # In particular a negative audit must never look like positive evidence.
    def historical(route, binary=False, missed=False):
        if route.startswith("v2/beacon/blocks/"):
            n = int(route.split("/")[-1])
            return (cache / f"blocks/{n}.ssz").read_bytes() if n in SLOTS else None
        return numeric(route, binary, missed)

    tool.get = historical
    args.audit_window, args.by_root = True, False
    args.through = 62
    rejected(lambda: tool.capture(args, tmp), "incomplete attestation window")
    args.through, args.single_root = 63, VOTE_DATA
    rejected(lambda: tool.capture(args, tmp), "does not accept")
    args.single_root = None
    for validator, pubkey, answer in ((4446, PRESENT, "true"), (12211, ABSENT, "false")):
        args.index, args.pubkey = validator, pubkey
        directory = tmp / ("window-" + answer)
        directory.mkdir()
        evidence = tool.capture(args, directory)
        count = sum(s <= 63 for s in SLOTS)
        prefix = (f"window_included {answer} validator {validator} vote_slot 0 last_eligible_slot 63 "
                  f"through 63 tip {END} blocks {count}\n")
        require(evidence.startswith(prefix) and (evidence == prefix) == (answer == "false") and
                ("inclusion_slot 3 " in evidence) == (answer == "true") and
                (directory / "window.txt").read_text() == evidence and
                not (directory / "verified.txt").exists(), evidence)
        saved = json.loads((directory / "args.json").read_text())
        require("--audit-window" in saved and "--vote-head" not in saved, "filtered window audit")
    check_observer(binary, cache, tmp, header)
    print("Complete slot-0 window confirmed one included and one absent duty through slot 63")
    print("Orb evidence matched the signed vote, rejected a different root and checked header errors")

    # Count the two signed slot-zero aggregation bitlists independently.
    # The first person tested in each committee voted in block 1. Stopping
    # at the target's first match would miss the additional seats in block 3.
    from branch_missed import field, number
    from orb_probe_history import committee
    genesis = (cache / "cl/genesis.ssz").read_bytes()
    seats = committee(genesis, 0)
    require(seats[1] == 12211 and seats[14] == 4446, "wrong genesis committee")
    registry = number(genesis, 176 + 8192 * 64 + 4, 4)
    masks = [0, 0]
    for slot in (1, 3):
        body = field(field((cache / f"blocks/{slot}.ssz").read_bytes()), 80)
        items = body[number(body, 1360, 4):number(body, 1364, 4)]
        offsets = [number(items, i, 4) for i in range(0, number(items, 0, 4), 4)] + [len(items)]
        for a, b in zip(offsets, offsets[1:]):
            att = items[a:b]
            if number(att, 4):
                continue
            bits = att[number(att, 0, 4):number(att, 132, 4)]
            require(number(att, 136) == 3 and len(bits) == 33 and bits[-1] == 1,
                    "unexpected signed genesis vote layout")
            for group in (0, 1):
                masks[group] |= int.from_bytes(bits[group * 16:group * 16 + 16], "little")
    counts = [bin(value).count("1") for value in masks]
    require(counts == [93, 103], "unexpected slot-zero participation")
    args.committee_summary = True
    for group, position in ((0, 0), (1, 0), (0, 1)):
        args.index = seats[128 * group + position]
        at = registry + args.index * 150 + 1
        args.pubkey = "0x" + genesis[at:at + 40].hex()
        args.from_capture = directory
        where = tmp / f"committee-{group}-{position}"
        where.mkdir()
        lines = tool.capture(args, where).splitlines()
        count = counts[group]
        require(lines[1] == f"committee_summary {group} position {position} assigned 128 "
                f"included {count} absent {128 - count}", lines)
        present = bool(masks[group] & (1 << position))
        require(lines[0].startswith(f"window_included {str(present).lower()} ") and
                (not present or lines[-1].startswith("inclusion_slot 1 ")), lines)
    print("Counted 93 and 103 distinct committee seats across two signed blocks")


def run(binary, cache, tmp):
    config, state = (cache / "cl" / name for name in ("config.yaml", "genesis.ssz"))
    one, two, three = blocks = [cache / "blocks" / f"{i}.ssz" for i in (1, 2, 3)]
    envelopes = cache / "envelopes"
    for path, digest in ((config, CONFIG_SHA), (state, GENESIS_SHA), (two, BLOCK_TWO_SHA)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"wrong capture file {path}")

    checked = rejected = 0

    def check(*flags, index="38630", slot="1", anchor=GENESIS, branch=blocks, error=None):
        nonlocal checked, rejected
        cmd = [binary, config, state, anchor, index, slot, *branch, *flags]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("inclusion: ") and error in result.stderr,
                    f"expected rejection {error} for {cmd}, got {result.stdout} {result.stderr}")
            rejected += 1
            return
        require(result.returncode == 0 and not result.stderr, str(cmd) + result.stderr)
        checked += 1
        return result.stdout

    # Committee 1, position 0 uses the second aggregation range. Its
    # signature is at position 185 in the sorted list of signed indices.
    flags = ("--tip", TIP, "--vote-head", VOTED, "--payload-dir", envelopes,
             "--genesis-root", GENESIS_VALIDATORS, "--pubkey", VALIDATOR_KEY)
    result = check(*flags)
    require(result == f"validator 38630 vote_slot 1 voted_head {VOTED} data_root {VOTE_DATA} "
                      "committee 1 position 0 signature_index 185\n"
                      f"inclusion_slot 2 block_root {INCLUDED} tip {TIP} blocks 3 envelopes 3\n",
            result)
    block = two.read_bytes()
    first = single_root(block, 1, 38630, 185)
    second = single_root(block, 0, 3007, 15)
    exact = check(*flags, "--single-root", first)
    require(exact == result.replace("signature_index 185\n", f"signature_index 185 single_root {first}\n"),
            exact)
    result = check(index="3007", branch=[one, two])
    require("committee 0 position 0 signature_index 15\ninclusion_slot 2 " in result, result)
    exact = check("--single-root", second, index="3007", branch=[one, two])
    require(exact == result.replace("signature_index 15\n", f"signature_index 15 single_root {second}\n"),
            exact)
    result = check(index="4446", slot="0")
    require("committee 0 position 14 signature_index 0\ninclusion_slot 3 " in result, result)

    # Matching the same vote data and head is insufficient. Change just the
    # committee, validator or signature, then use the other valid single.
    for wrong in (single_root(block, 0, 38630, 185), single_root(block, 1, 3007, 185),
                  single_root(block, 1, 38630, 15), second, VOTE_DATA):
        check("--vote-head", VOTED, "--single-root", wrong, branch=[one, two],
              error="no matching vote")
    check("--single-root", first, "--vote-head", TIP, error="no matching vote")
    check("--single-root", first, "--single-root", first, error="repeated root")
    check("--single-root", first[:-2], error="expected a 32-byte 0x root")
    check("--single-root", first[:-1] + "z", error="invalid hex")
    check("--single-root", error="missing")

    # Both validators belong to participating committees but their bits are clear.
    for absent in ("37197", "35190"):
        check(index=absent, branch=[one, two], error="no matching vote")
    check(index="4446", slot="0", branch=[one, two], error="no matching vote")
    check("--pubkey", VALIDATOR_KEY, index="3007", error="validator key mismatch")
    check("--pubkey", VALIDATOR_KEY, "--pubkey", VALIDATOR_KEY, error="repeated public key")
    check("--pubkey", VALIDATOR_KEY[:-2], error="expected a 40-byte")
    check("--genesis-root", GENESIS, error="genesis validators root mismatch")
    check("--vote-head", VOTED, slot="0", error="voted head differs from checkpoint")
    check(slot="2", error="no matching vote")
    check("--vote-head", TIP, error="no matching vote")
    check("--tip", INCLUDED, error="terminal root mismatch")
    check(anchor=VOTED, error="trusted parent state root mismatch")
    check(index="18446744073709551615", error="unknown validator")
    check(index="18446744073709551616", error="invalid decimal")
    check(slot="-1", error="invalid decimal")
    check(slot="01", error="invalid decimal")
    for bad in (GENESIS[2:], GENESIS[:-2], GENESIS + "00", "0X" + GENESIS[2:]):
        check(anchor=bad, error="expected a 32-byte 0x root")
    check(anchor=GENESIS[:-1] + "z", error="invalid hex")
    check("--tip", GENESIS[:-1] + "g", error="invalid hex")
    check("--vote-head", "0x00", error="expected a 32-byte 0x root")
    check("--tip", TIP, "--tip", TIP, error="repeated root")
    check("--tip", error="missing")
    check(branch=[], error="inclusion CONFIG")
    check(branch=[one, three], error="block does not extend")
    check(branch=[one, two, two], error="block slot out of replay range")
    audit = ("--audit-window", "--tip", TIP, "--pubkey", PRESENT)
    check(*audit, index="4446", slot="0", error="incomplete attestation window")
    check(*audit, "--audit-window", error="repeated --audit-window")
    check("--committee-summary", error="--committee-summary requires --audit-window")
    check(*audit, "--committee-summary", "--committee-summary", error="repeated --committee-summary")
    check(*audit, "--committee-summary", index="4446", slot="0", error="incomplete attestation window")
    check(*audit, error="must start at the attestation slot")
    check("--anchor-slot", "0", error="--anchor-slot requires --audit-window")
    check(*audit, "--anchor-slot", error="missing or repeated --anchor-slot")
    check(*audit, "--anchor-slot", "0", "--anchor-slot", "0", error="repeated --anchor-slot")
    check(*audit, "--anchor-slot", "1", error="expected post-block state")
    check(*audit, "--anchor-slot", "2", error="within one epoch")
    check(*audit, "--anchor-slot", "0", slot="33", error="within one epoch")
    check(*audit, index="12211", slot="0", error="validator key mismatch at attestation slot")
    check("--audit-window", "--tip", TIP, "--pubkey", VALIDATOR_KEY, slot="0",
          error="validator is not assigned")
    for extra in ((), ("--tip", TIP), ("--pubkey", PRESENT), (*audit[1:], "--single-root", TIP),
                  (*audit[1:], "--vote-head", VOTED)):
        check("--audit-window", *extra, error="window audit requires")

    def flip(file, offset):
        data = bytearray(file.read_bytes())
        data[offset] ^= 1
        target = tmp / file.name
        target.write_bytes(data)
        return target

    # Offset 422745 starts validator 38630's XMSS signature in the pinned block.
    check("--single-root", first, branch=[one, flip(two, 422745)], error="invalid XMSS signature")
    # Reject a corrupted block after the matching vote, with no partial output.
    check(branch=[one, two, flip(three, 4)], error="invalid XMSS signature")
    check(*audit, index="4446", slot="0", branch=[one, two, flip(three, 4)], error="invalid XMSS signature")
    check(*audit, "--committee-summary", index="4446", slot="0",
          branch=[one, two, flip(three, 4)], error="invalid XMSS signature")

    # Audit signed duties across epochs. Never turn a short prefix into an absence.
    def history(index, key, *extra, tip=TIP, **kwargs):
        return check("--tip", tip, "--pubkey", key, "--genesis-root", GENESIS_VALIDATORS,
                     *extra, index=str(index), slot="--history", **kwargs)

    prefix = history(12211, ABSENT)
    require(prefix.splitlines()[1:] == ["epoch 0 vote_slot 0 last_eligible_slot 63 pending"], prefix)
    full = [cache / f"blocks/{s}.ssz" for s in SLOTS if s <= 63]
    negative = history(12211, ABSENT, tip=END, branch=full)
    require(negative.splitlines()[1] == "epoch 0 vote_slot 0 last_eligible_slot 63 absent", negative)
    both = history(4446, PRESENT, tip=END, branch=full)
    require(len(both.splitlines()) == 3 and
            both.splitlines()[1].startswith(f"epoch 0 vote_slot 0 last_eligible_slot 63 included 3 block_root {TIP} ") and
            both.splitlines()[2].startswith("epoch 1 vote_slot 49 last_eligible_slot 95 included 52 "), both)
    from branch_missed import number
    genesis = state.read_bytes()
    key_start = number(genesis, 176 + 8192 * 64 + 4, 4) + 1
    unassigned = history(0, "0x" + genesis[key_start:key_start + 40].hex())
    require(unassigned.splitlines()[1:] == ["epoch 0 unassigned"], unassigned)
    history(4446, ABSENT, error="validator key mismatch")
    history(4446, PRESENT, tip=INCLUDED, error="terminal root mismatch")
    history(4446, PRESENT, "--vote-head", VOTED, error="history requires")
    check("--tip", TIP, "--pubkey", PRESENT, slot="--history", error="history requires")
    history(38630, VALIDATOR_KEY, branch=[one, two, flip(three, 4)], error="invalid XMSS signature")
    print(f"Offline Izar inclusion passed, {checked} matches, {rejected} rejections")


def check_liveness(rest, config, snapshots, states, votes):
    from http.client import HTTPConnection
    from orb_probe_history import committee
    from rest_block_rewards import serve
    from rest_follow import get

    def checkpoint(slot):
        return serve([rest, "--config", config, "--state-root", states[slot],
                      "--port", "0", snapshots[slot]])

    # In this signed prefix the five aggregates earn participation flags.
    # In general an included vote can be late and liveness alone cannot
    # establish which aggregate included a particular validator.
    anchor = snapshots[125].read_bytes()
    assignments = {}
    with checkpoint(125) as port:
        for duty in votes:
            rows = get(port, f"/eth/v1/beacon/states/head/committees?epoch={duty // 32}&slot={duty}")
            members = [str(i) for i in committee(anchor, duty)]
            require(rows == [dict(index=str(i), slot=str(duty), validators=members[i*128:(i+1)*128])
                             for i in range(2)], f"wrong REST committees for {duty}")
            assignments[duty] = members

    checked = 0
    for tip in (158, 160):
        with checkpoint(tip) as port:
            for duty, (included, _, _, seats) in votes.items():
                epoch = duty // 32
                if epoch + 1 != tip // 32:
                    continue
                require(included <= tip, "aggregate is later than the liveness checkpoint")
                members = assignments[duty]
                conn = HTTPConnection("127.0.0.1", port, timeout=15)
                try:
                    conn.request("POST", f"/eth/v1/validator/liveness/{epoch}",
                                 body=json.dumps(members), headers={"Content-Type": "application/json"})
                    res = conn.getresponse()
                    require(res.status == 200, f"liveness query for {duty} returned {res.status}")
                    result = json.loads(res.read())["data"]
                finally:
                    conn.close()
                expected = {index: position in seats for position, index in enumerate(members)}
                require(len(result) == len(expected) == 256 and
                        all(row["is_live"] is expected[row["index"]] for row in result) and
                        {row["index"] for row in result} == set(expected), f"liveness mismatch at {duty}")
                checked += len(expected)
    require(checked == 1280, "incomplete committee liveness check")
    print("REST matched 1,280 seats to five signed aggregates including missed slots 126, 131 and 132")


def earlier_window(binary, beacon, cache, tmp, rest=None):
    from branch_missed import field, number, root
    from orb_probe_history import committee, data_root

    driver = Path(__file__).resolve().parents[1] / "tools/orb-inclusion.py"
    spec = importlib.util.spec_from_file_location("capture_earlier", driver)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    config = cache / "cl/config.yaml"
    blocks = {s: cache / f"blocks/{s}.ssz" for s in SLOTS}
    # Read the authenticated branch's parent pointers and the real signed
    # aggregates independently of the inclusion verifier. Each selected duty
    # in this fixture has one aggregate with two 128-seat committees.
    heads, states = {192: HEAD}, {0: GENESIS}
    votes = {}
    prior = 0
    for slot, path in blocks.items():
        if slot < 125:
            continue
        msg = field(path.read_bytes())
        states[slot] = root(msg, 48)
        if prior:
            heads[prior] = root(msg, 16)
        prior = slot
        body = field(msg, 80)
        items = body[number(body, 1360, 4):number(body, 1364, 4)]
        offsets = [number(items, i, 4) for i in range(0, number(items, 0, 4), 4)] + [len(items)]
        for a, b in zip(offsets, offsets[1:]):
            vote = items[a:b]
            duty = number(vote, 4)
            if duty not in (126, 128, 131, 132, 157):
                continue
            bits = vote[number(vote, 0, 4):number(vote, 132, 4)]
            require(duty not in votes and number(vote, 136) == 3 and len(bits) == 33 and bits[32] == 1,
                    "unexpected signed vote layout")
            seats = [i for i in range(256) if bits[i // 8] & (1 << (i % 8))]
            votes[duty] = slot, root(vote, 20), data_root(vote[4:132]), seats
    require(heads[125] == "0xb3a0080b4be1f24801f27fea0f318e79ec97c6cb755ebfd092cc3bb7fd7c8811"
            and states[192] == STATE and 159 not in blocks, "wrong earlier Orb branch")
    # Produce genuine headers from checked post-block states, including the
    # blocks immediately before and after the missed window end at 159.
    snapshots, headers = {0: cache / "cl/genesis.ssz"}, {}
    archive = tmp / "archive"
    for start, end in ((0, 125), (125, 158), (158, 160), (160, 192)):
        snapshots[end] = tmp / f"state-{end}.ssz"
        paths = [file for s, file in blocks.items() if start < s <= end]
        cmd = [beacon, "blocks", "--config", config, "--threads", "3", "--quiet",
               "--state-root", states[start], "--target-root", heads[end],
               "--out", snapshots[end], snapshots[start], *paths]
        if start:
            cmd.extend(["--archive-dir", archive, "--payload-dir", cache / "envelopes"])
        report = subprocess.check_output(cmd, text=True, timeout=180)
        raw = snapshots[end].read_bytes()
        require("state_root " + states[end] in report and number(raw, 40) == number(raw, 64) == end,
                f"wrong checkpoint {end}")
        msg = dict(slot=str(end), proposer_index=str(number(raw, 72)), parent_root=root(raw, 80),
                   state_root=states[end], body_root=root(raw, 144))
        headers[end] = dict(execution_optimistic=False, finalized=True,
                            data=dict(root=heads[end], canonical=True, header=dict(message=msg)))
    anchor = snapshots[125].read_bytes()
    if rest:
        check_liveness(rest, config, snapshots, states, votes)
    reverse = {r: s for s, r in heads.items()}
    requests, damaged = [], {}

    def offline(route, binary=False, missed=False):
        requests.append(route)
        last = route.split("/")[-1]
        if route.startswith("v1/beacon/headers/"):
            return json.dumps(headers[int(last)]).encode()
        if route == "v2/debug/beacon/states/125":
            return damaged.get("state", anchor)
        require(binary and route.startswith("v2/beacon/blocks/"), route)
        s = int(last) if missed else reverse[last]
        if s in damaged:
            return damaged[s]
        return blocks[s].read_bytes() if s in blocks else None

    tool.get = offline

    def key(index):
        registry = number(anchor, 176 + 8192 * 64 + 4, 4)
        at = registry + index * 150 + 1
        return "0x" + anchor[at:at + 40].hex()

    def window(duty, through, present, by_root):
        included, voted, digest, selected = votes[duty]
        members = committee(anchor, duty)
        seat = next(i for i in range(128, 256) if (i in selected) == present)
        index = members[seat]
        args = SimpleNamespace(binary=binary, config=config, slot=duty, index=index, pubkey=key(index),
                               audit_window=True, committee_summary=True, anchor_slot=125, through=through, by_root=by_root,
                               finalized=True, from_capture=None, state_ssz=None)
        path = tmp / f"duty-{duty}"
        path.mkdir()
        requests.clear()
        result = tool.capture(args, path)
        slots = [s for s in blocks if 125 < s <= through]
        if by_root:
            require([r.split("/")[-1] for r in requests if r.startswith("v2/beacon/blocks/")]
                    == [heads[s] for s in reversed(slots)], "wrong signed ancestors")
        last = (duty // 32 + 2) * 32 - 1
        expected = (f"window_included {str(present).lower()} validator {index} vote_slot {duty} "
                    f"last_eligible_slot {last} through {through} tip {heads[through]} blocks {len(slots)}\n")
        count = sum(i >= 128 for i in selected)
        expected += (f"committee_summary 1 position {seat - 128} assigned 128 "
                     f"included {count} absent {128 - count}\n")
        if present:
            sig = sorted(members[i] for i in selected).index(index)
            expected += (f"validator {index} vote_slot {duty} voted_head {voted} data_root {digest} "
                         f"committee 1 position {seat - 128} signature_index {sig}\n"
                         f"inclusion_slot {included} block_root {heads[included]} tip {heads[through]} "
                         f"blocks {len(slots)} envelopes 0\n")
        saved = json.loads((path / "args.json").read_bytes())
        require(result == expected == (path / "window.txt").read_text() and
                (path / "anchor.json").is_file() and not (path / "verified.txt").exists()
                and saved[-2:] == ["--anchor-slot", "125"], result)
        return args, path

    early, early_dir = window(126, 160, True, False)

    # The first observed child was 127, with no block at the duty 126.
    # Only checkpoint 125 becomes available when the state service recovers.
    probes = []

    def missed_get(route, binary=False, missed=False):
        probes.append(route)
        if route == "v1/beacon/headers/finalized":
            return json.dumps(headers[160]).encode()
        if route.startswith("v1/beacon/headers/") and route.rsplit("/", 1)[1] not in ("125", "160"):
            if missed:
                return None
            raise ValueError("HTTP 404 for missed slot")
        if route == "v2/debug/beacon/states/125" and not restored:
            require(missed, "expected a checkpoint probe")
            return None
        return offline(route, binary, missed)

    out = tmp / "observer-126"
    args = binary, config, out, early.index, early.pubkey, 126, missed_get
    restored = False
    for at, final, reason in ((127, 2, "nearby checkpoint unavailable"),
                              (192, 5, "finalized checkpoint unavailable")):
        probes.clear()
        try:
            observer_poll(*args, at, states[at], final)
        except ValueError as exc:
            require(reason == str(exc), str(exc))
        else:
            raise ValueError("missing observer data unexpectedly accepted")
        if at == 127:
            require(probes == ["v1/beacon/headers/126", "v1/beacon/headers/125",
                               "v2/debug/beacon/states/125", "v1/beacon/headers/124"], probes)
        pending = json.loads((out / "observer.json").read_bytes())["slots"]["126"]
        require(pending["status"] == "pending" and "finalized" not in pending and
                "provisional_anchor" not in pending, pending)
    restored = True
    observed = observer_poll(*args, 192, STATE, 5)
    expected = (early_dir / "window.txt").read_text().splitlines()
    require(observed["status"] == "included_finalized" and observed["finalized"]["anchor_slot"] == 125 and
            observed["finalized"]["result"] == expected[:1] + expected[2:], observed)
    print("Observer proved missed-duty 126 through 160 after checkpoint 125 became available")

    # The alternative recovery path retains the real signed branch's post-state
    # before pruning. It still needs fresh finalized headers and signed replay.
    cached = tmp / "observer-cached-126"
    args = binary, config, cached, early.index, early.pubkey, 126, missed_get
    provisional = observer_poll(*args, 127, states[127], 2)
    staged = cached / "provisional-anchor-126.ssz"
    require(provisional["status"] == "pending" and "finalized" not in provisional and
            provisional["provisional_anchor"]["slot"] == 125 and staged.read_bytes() == anchor,
            provisional)
    restored = False
    probes.clear()
    recovered = observer_poll(*args, 192, STATE, 5)
    require(recovered["status"] == "included_finalized" and
            recovered["finalized"] == observed["finalized"] and not staged.exists() and
            "provisional_anchor" not in recovered, recovered)
    require("v1/beacon/headers/125" in probes and "v2/debug/beacon/states/125" not in probes and
            [p.split("/")[-1] for p in probes if p.startswith("v2/beacon/blocks/")] ==
            [heads[s] for s in reversed(blocks) if 125 < s <= 160], probes)
    print("Observer verified the same signed inclusion from the cached state after pruning")

    window(128, 192, True, False)
    window(132, 192, False, False)
    window(157, 192, True, False)  # exactly 32 slots after the checkpoint
    audit, saved = window(131, 192, True, True)
    requests.clear()
    refreshed = tmp / "refreshed-anchor"
    refreshed.mkdir()
    result = tool.capture(SimpleNamespace(**{**vars(audit), "from_capture": saved}), refreshed)
    require(result == (saved / "window.txt").read_text() and
            requests == ["v1/beacon/headers/125", "v1/beacon/headers/192"], "wrong anchor refresh")

    def reject(reason, source=audit, **changes):
        args = SimpleNamespace(**{**vars(source), **changes})
        with tempfile.TemporaryDirectory(dir=tmp) as td:
            try:
                tool.capture(args, Path(td))
            except ValueError as exc:
                require(reason in str(exc) and not (Path(td) / "window.txt").exists(), str(exc))
                return
        raise ValueError("accepted invalid audit " + reason)

    reject("requires --audit-window", audit_window=False)
    reject("--committee-summary requires --audit-window", audit_window=False, anchor_slot=None)
    ranges = sorted((archive / "ranges").iterdir())
    require(len(ranges) == 3, "expected three disjoint ranges")
    local = SimpleNamespace(**{**vars(audit), "archive_range": ranges, "state_ssz": snapshots[125]})
    recovered = tmp / "local"
    recovered.mkdir()
    requests.clear()
    require(tool.capture(local, recovered) == result and
            requests == ["v1/beacon/headers/125", "v1/beacon/headers/192"],
            "archived votes or request set changed")
    reject("requires --state-ssz", local, state_ssz=None)
    reject("requires --state-ssz", local, by_root=False)
    reject("unordered", local, archive_range=ranges[::-1])
    reject("overlapping", local, archive_range=[ranges[0], *ranges])
    reject("missing saved branch tip", local, archive_range=ranges[:-1])
    reject("block does not extend", local, archive_range=ranges[::2])
    # Corrupt only the temporary public archive, never the fixture.
    old = ranges[0] / "blocks" / f"{127:020d}.ssz"
    raw = old.read_bytes()
    old.unlink()
    old.symlink_to(blocks[127].resolve())
    reject("unexpected archive block link", local)
    old.unlink()
    old.write_bytes(blocks[128].read_bytes())
    reject("unexpected block slot", local)
    old.write_bytes(raw[:4] + bytes([raw[4] ^ 1]) + raw[5:])
    reject("invalid XMSS signature", local)
    old.write_bytes(raw)
    print("Verified three published archive ranges with two header requests and nine invalid inputs")
    reject("within one epoch", anchor_slot=98)
    reject("within one epoch", anchor_slot=132)
    reject("64 child slots", through=196)
    reject("incomplete attestation window", early, through=159)
    reject("post-block state", state_ssz=snapshots[158])
    reject("validator key mismatch at attestation slot", pubkey=VALIDATOR_KEY)
    reject("not assigned", index=early.index, pubkey=early.pubkey)
    headers[125]["finalized"] = False
    reject("has not finalized")
    headers[125]["finalized"] = True
    headers[192]["execution_optimistic"] = True
    reject("optimistic")
    headers[192]["execution_optimistic"] = False
    damaged["state"] = anchor[:144] + bytes([anchor[144] ^ 1]) + anchor[145:]
    reject("anchor header differs from checkpoint")
    damaged["state"] = anchor[:176] + bytes([anchor[176] ^ 1]) + anchor[177:]
    reject("trusted parent state root mismatch")
    damaged.clear()
    damaged[128] = None
    reject("block does not extend", by_root=False)
    damaged[128] = blocks[127].read_bytes()
    reject("block does not extend")
    damaged[128] = blocks[129].read_bytes()
    reject("ancestor slot")
    for s in (127, 192):
        damaged.clear()
        raw = blocks[s].read_bytes()
        damaged[s] = raw[:4] + bytes([raw[4] ^ 1]) + raw[5:]
        reject("invalid XMSS signature")
    print("Checked duties 126, 128, 131, 132 and 157 from 125, including the missed cutoff at 159")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    parser.add_argument("--beacon", type=Path, help="also test earlier window anchors from Orb genesis")
    parser.add_argument("--rest", type=Path, help="check committee seats and liveness with beacon-rest")
    args = parser.parse_args()
    if args.rest and not args.beacon:
        parser.error("--rest requires --beacon")
    with tempfile.TemporaryDirectory() as tmp:
        run(args.binary, args.cache, Path(tmp))
        check_capture(args.binary, args.cache, Path(tmp))
        if args.beacon:
            earlier_window(args.binary, args.beacon, args.cache, Path(tmp), args.rest)
