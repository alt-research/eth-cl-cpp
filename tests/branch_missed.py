#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay the public Orb checkpoint after the missed boundary at slot 8416."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from orbit import CONFIG_SHA, require
from orbit_siblings import header_root
from range_column_capture import HEAD as PRIOR, LAST as EL_PARENT, PARENT as SOURCE, POST, POST_SHA

SLOTS = (8415, 8417, 8418)
BOUNDARY = "0x4787c037a99a7f7c0c7458789fad60c86fa5020e15b0374aaa4288772d03af07"
CHANGED = "0xf9d6c14398aaa66ba31f7d3ed239ff4a745f36548ed8561b4550eb61fd7ea8eb"
HEAD = "0x37b0fc264d2c42fc9ac17e813cb310741dcacc5d94adc6cb4efcd531837abccd"
TERMINAL = "0x28b121c9f25d4aee2b39322efd1183ebd47b50523ef06b2a312bab776d87e936"
FILES = {
    "state-8415.ssz": POST_SHA,
    "state-8447.ssz": "9ba6a68a46251d70fc7487b79672f09d92cf6ca76427eeb85e7d2eeed58174e7",
    "blocks/8415.ssz": "4e667fbe3cf1f8e05cbbe98299bfde0d004595abf20ed36810c77ae022755368",
    "blocks/8417.ssz": "c5a22bff7968c09f4103dfe768da3818db0b45f76982fe166b20583f52ac1fb8",
    "blocks/8418.ssz": "7de7e21fe05e0596a14cd4873157398741d2b5d9ae1046a8cc0211a61c5c9f76",
    "envelopes/8415.ssz": "46069ee4830b39ce3fe6674eccf316558f8e8d3f64445b7bab90ad4015eae06b",
    "envelopes/8417.ssz": "bf0999cc90496fbc140bb754c309db921378f7c873bd00d09d7f704b29eec086",
    "envelopes/8418.ssz": "426d4e6da7b8f1aea89245f85cee15fe107e7433113319a638252dce19b615af",
}
COLUMNS_SHA = {
    8415: "c4d4e908be1d79780cab2d23c2c00377cdd00c21945b853c8092c2f9113901e3",
    8417: "183cadafd9bf6822b4c8f6f3ac345e1c0cf8e8394b7430639794802c75ae7afd",
    8418: "ba48c254a1ebc8e9c69591aa2562920eea39b54968867c897a0baa3aca27094a",
}


def number(raw, pos, size=8):
    return int.from_bytes(raw[pos:pos + size], "little")


def field(raw, pos=0):
    return raw[number(raw, pos, 4):]


def root(raw, pos):
    return "0x" + raw[pos:pos + 32].hex()


def fixture(data, blocks, envelopes):
    for name, digest in FILES.items():
        require(sha256((data / name).read_bytes()).hexdigest() == digest, f"wrong {name}")
    require(json.loads((data / "header-8416.json").read_bytes())["code"] == 404,
            "missing missed-slot capture")
    heads, states, execution, blobs = {}, {}, {}, {}
    parent, prior = None, EL_PARENT
    for height, slot in enumerate(SLOTS, 7976):
        header = json.loads((data / f"header-{slot}.json").read_bytes())
        msg = header["data"]["header"]["message"]
        heads[slot] = header_root(msg)
        block = field(blocks[slot].read_bytes())
        states[slot] = root(block, 48)
        require(header["finalized"] and not header["execution_optimistic"] and header["data"]["canonical"]
                and heads[slot] == header["data"]["root"] and int(msg["slot"]) == number(block, 0) == slot
                and int(msg["proposer_index"]) == number(block, 8) and msg["state_root"] == states[slot]
                and msg["parent_root"] == root(block, 16) and (not parent or parent == msg["parent_root"]),
                f"wrong block commitment at {slot}")
        body = field(block, 80)
        # Izar has three operation list offsets after its VRF and graffiti.
        pos = 33 * 40 + 32 + 3 * 4
        signed = body[number(body, pos, 4):number(body, pos + 4, 4)]
        bid = field(signed)
        envelope = field(envelopes[slot].read_bytes())
        payload = field(envelope)
        execution[slot] = root(payload, 472)
        gas = number(payload, 512)
        blobs[slot] = gas // 131072
        require(root(envelope, 16) == heads[slot] and root(envelope, 48) == root(bid, 32) == msg["parent_root"]
                and number(payload, 404) == height and number(payload, 532) == number(bid, 164) == slot
                and root(payload, 0) == root(bid, 0) == prior and root(bid, 64) == execution[slot]
                and gas == blobs[slot] * 131072 and len(field(bid, 188)) == 48 * blobs[slot],
                f"wrong bid or envelope at {slot}")
        if parent:
            # Some included votes support a different block at the boundary.
            # Require an actual signed vote for this head and checkpoint.
            votes = body[number(body, pos - 4, 4):number(body, pos, 4)]
            captured = [field(votes, i) for i in range(0, number(votes, 0, 4), 4)]
            require(any(number(v, 4) == slot - 1 and number(v, 12) == int(slot == 8417)
                        and root(v, 20) == parent and number(v, 52) == 262 and root(v, 60) == SOURCE
                        and number(v, 92) == 263 and root(v, 100) == PRIOR for v in captured),
                    f"missing canonical vote in block {slot}")
        parent, prior = heads[slot], execution[slot]
    require(heads[8415] == PRIOR and states[8415] == POST and heads[8418] == HEAD
            and states[8418] == TERMINAL and list(blobs.values()) == [7, 14, 6], "wrong captured branch")
    # The public history repeats the block root at slot 8416 while committing
    # to a different state after the epoch transition.
    history = (data / "state-8447.ssz").read_bytes()
    require(number(history, 40) == 8447, "wrong public checkpoint")
    for slot in range(8415, 8419):
        pos = 176 + 32 * (slot % 8192)
        head = PRIOR if slot == 8416 else heads[slot]
        post = BOUNDARY if slot == 8416 else states[slot]
        require(root(history, pos) == head and root(history, pos + 32 * 8192) == post,
                f"public history mismatch at {slot}")
    return heads, states, execution, blobs


def transition(args, tmp, data, blocks, post, boundary):
    def beacon(mode, trusted, *files):
        cmd = [args.beacon, mode, "--threads", "3", "--config", args.config, "--quiet",
               "--state-root", trusted, *files]
        return subprocess.check_output(cmd, text=True, timeout=90).splitlines()

    out = tmp / "state-8418.ssz"
    lines = beacon("slots", POST, "--out", boundary, post, "8416")
    raw = boundary.read_bytes()
    require(sha256(raw).hexdigest() == "74be3146187e9c9fc9239ff7fbd7fd2c690231fabe62dc9c1d3926f767c2ff3b"
            and "state_root " + BOUNDARY in lines and
            "block_root " + PRIOR in lines and number(raw, 40) == 8416 and
            number(raw, 64) == 8415 and root(raw, 112) == POST, "wrong missed-slot transition")
    for trusted, start in ((POST, post), (BOUNDARY, boundary)):
        lines = beacon("blocks", trusted, "--payload-dir", data / "envelopes", "--target-root", HEAD,
                       "--out", out, start, blocks[8417], blocks[8418])
        require("state_root " + TERMINAL in lines and "block_root " + HEAD in lines
                and sha256(out.read_bytes()).hexdigest() ==
                "169c3f686897c8263374f07201ddd815efa05055eb6d6373aeac99fe4ab33e72", "wrong resumed branch")
    # Change a historical root and trust that altered snapshot's own root.
    # The latest header still matches, but advancing 8415 cannot reproduce it.
    changed = tmp / "changed.ssz"
    changed.write_bytes(raw[:176] + bytes([raw[176] ^ 1]) + raw[177:])
    require("block_root " + PRIOR in beacon("state", CHANGED, changed), "wrong negative checkpoint")
    return changed


def paired(args, db, directory, invoke, rows, execution):
    from orbit_engine import server
    from range_column_engine import trace

    def labels(read):
        for label in ("latest", "safe", "finalized"):
            expected = rows[-1]["execution" if label == "latest" else label]
            require(read(label)["hash"] == expected, f"wrong persisted {label}")

    with server(args, db, args.genesis) as (engine, read):
        require(read("latest")["hash"] == execution[8415], "wrong pre-boundary execution head")
        with trace(engine) as (rpc, probe):
            flags = ["--engine", rpc[1], "--jwt", rpc[3], "--bogota-time", "0"]
            actual = invoke(columns=directory, engine=flags)
        require(actual == [dict(row, execution_mode="engine") for row in rows],
                "Engine replay changed branch observations")
        require(probe.methods == ["engine_exchangeCapabilities", *(["engine_newPayloadV6"] * 3),
                                  "engine_forkchoiceUpdatedV5"] and probe.submitted == list(SLOTS)
                and probe.payload_hashes == [execution[s] for s in SLOTS]
                and probe.updates == [execution[8418]], "wrong Engine replay order")
        labels(read)
    with server(args, db, args.genesis) as (_, read):
        labels(read)
        parent = EL_PARENT
        for height, slot in enumerate(SLOTS, 7976):
            block = read(hex(height))
            require(int(block["number"], 16) == height and block["parentHash"] == parent
                    and block["hash"] == execution[slot], f"wrong canonical block at {height}")
            parent = execution[slot]
        heights = [int(read(label)["number"], 16) for label in ("latest", "safe", "finalized")]
    print("Verified Bogota missed-boundary restart with latest, safe, finalized", *heights)


def run(args, tmp, *, paired_db=None):
    data = args.fixture.resolve()
    require(sha256(args.config.read_bytes()).hexdigest() == CONFIG_SHA, "wrong Orb network")
    blocks = {s: data / f"blocks/{s}.ssz" for s in SLOTS}
    envelopes = {s: data / f"envelopes/{s}.ssz" for s in SLOTS}
    heads, states, execution, blobs = fixture(data, blocks, envelopes)
    post, boundary = data / "state-8415.ssz", tmp / "state-8416.ssz"
    changed = transition(args, tmp, data, blocks, post, boundary)
    events = tmp / "events"
    log = [f"8416 0 envelope {envelopes[8415]}", "8416 2 observe"]
    for s in SLOTS[1:]:
        log.extend([f"{s} 0 block {blocks[s]}", f"{s} 1 envelope {envelopes[s]}", f"{s} 2 observe"])

    def invoke(lines=log, *, start=boundary, trusted=BOUNDARY, proof=blocks[8415], prior=post,
               tip=HEAD, state=TERMINAL, columns=None, engine=("--assume-valid",), error=None):
        events.write_text("\n".join(lines) + "\n")
        anchor = (["--anchor-state-root", trusted, "--anchor-block", proof] if proof else
                  ["--genesis-state-root", trusted])
        if prior:
            anchor.extend(["--post-block-state", prior])
        mode = ["--require-columns", args.setup, "--column-dir", columns] if columns else ["--assume-available"]
        cmd = [args.binary, "--config", args.config, *anchor, "--events", events,
               "--target-block-root", tip, "--target-state-root", state, *mode, *engine, start]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=90)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and result.stderr.startswith("beacon-forks: ")
                    and error in result.stderr, f"expected {error!r}, got {result}")
            return
        require(result.returncode == 0, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def check(directory=None):
        rows = invoke(columns=directory)
        require(len(rows) == 3, "missing boundary observations")
        for i, (head, row) in enumerate(zip(SLOTS, rows)):
            # Confirmation remains at the prior block for these three
            # observations. Its bid parent supplies both checkpoint labels.
            confirmed = row["confirmed"]
            require(confirmed == PRIOR, "wrong confirmation")
            want = dict(slot=8416 + i, head_slot=head, head=heads[head], state=states[head],
                        branch="full", index=int(i == 0), source_epoch=262, target_epoch=263,
                        target_root=PRIOR, finalized_epoch=263, execution=execution[head],
                        confirmed=confirmed, safe=EL_PARENT, finalized=EL_PARENT,
                        removed=0, retained=i + 1, availability="verified" if directory else "assumed",
                        execution_mode="assumed", verified=i == 2)
            if directory:
                want["verified_columns"] = 64 * (i + 1)
            require(row == want and all(type(row[k]) is type(v) for k, v in want.items()),
                    f"wrong observation: {row!r}, expected {want!r}")
        return rows

    rows = check()
    require(invoke(log[:2], tip=PRIOR, state=POST) == [dict(rows[0], verified=True)],
            "wrong prior post-state at the missed boundary")
    empty = invoke([*log[:3], log[4]], tip=heads[8417], state=states[8417])
    require(empty == [rows[0], dict(rows[1], branch="empty", execution=execution[8415], verified=True)],
            "Empty branch lost the prior execution payload")
    invoke(prior=None, error="expected anchor block post-state")
    invoke(proof=None, error="--post-block-state requires")
    invoke(start=post, trusted=POST, error="expected nonzero epoch boundary anchor")
    invoke(trusted=POST, error="anchor state root mismatch")
    invoke(prior=tmp / "state-8418.ssz", error="wrong post-block state")
    invoke(start=changed, trusted=CHANGED, error="post-block state does not reproduce checkpoint")
    invoke(proof=blocks[8417], error="anchor block mismatch")
    invoke(log[2:], error="contiguous")
    invoke(log[1:], error="unknown execution payload timestamp")
    invoke([*log[:3], *log[4:]], error="missing parent payload")
    invoke([log[0], *log], error="duplicate execution envelope")
    invoke(log[:2], tip=PRIOR, state=BOUNDARY, error="target state root mismatch")
    invoke(tip=PRIOR, error="target block root mismatch")
    invoke(state=POST, error="target state root mismatch")
    bad = tmp / "bad.ssz"
    raw = bytearray(blocks[8417].read_bytes())
    at = number(raw, 0, 4)
    raw[at:at + 8] = (8416).to_bytes(8, "little")
    bad.write_bytes(raw)
    invoke([f"8416 0 block {bad}", *log], error="block conflicts with trusted missed slots")
    for path in (blocks[8415], envelopes[8415]):
        raw = bytearray(path.read_bytes())
        raw[4] ^= 1
        bad.write_bytes(raw)
        if path == blocks[8415]:
            invoke(proof=bad, error="invalid XMSS signature")
        else:
            invoke([f"8416 0 envelope {bad}", *log[1:]], error="invalid XMSS signature")
    if args.setup:
        from branch_columns import sidecars, wrong_proofs
        from orbit_availability import response
        directory = tmp / "columns"
        directory.mkdir()
        for s in SLOTS:
            cells = sidecars(data / f"columns/{s}.ssz", s, heads[s], blobs[s])
            require(sha256(b"".join(cells)).hexdigest() == COLUMNS_SHA[s], f"wrong columns at {s}")
            (directory / f"{heads[s]}.ssz").write_bytes(response(cells, "reordered"))
        verified = check(directory)
        if paired_db is not None:
            paired(args, paired_db, directory, invoke, verified, execution)
        anchor = directory / f"{PRIOR}.ssz"
        cells = sidecars(anchor, 8415, PRIOR, blobs[8415])
        anchor.write_bytes(wrong_proofs(cells))
        invoke(columns=directory, error="invalid column subset KZG proof")
        anchor.unlink()
        invoke(columns=directory, error="expected regular input file")
    print("Verified Orb 8415 post-state, missed epoch boundary 8416 and signed branch through 8418")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--setup", type=Path)
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
