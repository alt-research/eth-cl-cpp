#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline fork-choice replay of the public 39-block Fulu/Gloas devnet."""
import argparse
import base64
from hashlib import sha256
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
from threading import Thread

from backfill_cli import GLOAS_16, GLOAS_GENESIS, GLOAS_HEAD, GLOAS_STATE
from branch_gossip import fork_digest, gossip_event
from orbit import require

ZERO = "0x" + "00" * 32
BEFORE_SHA = "1ea9c602812b892466cf2090aff78146afb260c57aac42005c29f9fc15df957b"
EL_HASHES = "9a38d6491d8b00b9f708a8c223d1aea6eb1a05045c11b0ebdeb904c3314a9b23"
# Synthetic checkpoints obtained by withholding the real boundary blocks.
SKIPPED = {
    8: "0x1651087269d636022bf6417278371069f08219fcbea3952a8101bb823b559a11",
    16: "0x6f0f538c2a340e57852625bf55ecef9640e8985db96d8f30f9dde88bda3cc6f6",
    24: "0x4b0cc13403f555e5cdbadcdff75b150d792f27683408f42bd604746991322db4",
}


def number(raw):
    return int.from_bytes(raw, "little")


def root(raw):
    require(len(raw) == 32, "short SSZ root")
    return "0x" + raw.hex()


def field(raw, pos=0):
    return raw[number(raw[pos:pos + 4]):]


def fixture(data, blocks, envelopes):
    # The independent slot-39 state contains both 64-entry historical
    # vectors immediately after the fixed header. There were no missed slots.
    before = (data / "states/before.ssz").read_bytes()
    require(sha256(before).hexdigest() == BEFORE_SHA, "wrong devnet terminal state")
    heads = {s: root(before[176 + s * 32:208 + s * 32]) for s in range(39)}
    states = {s: root(before[2224 + s * 32:2256 + s * 32]) for s in range(39)}
    heads[39], states[39] = GLOAS_HEAD, GLOAS_STATE
    require(states[0] == GLOAS_GENESIS and heads[16] == GLOAS_16, "wrong checkpoint history")

    # Fulu embeds its payload after the 32-member sync aggregate.
    # Gloas instead puts a signed bid after the BLS changes list offset.
    execution, hashes = {}, sha256()
    for slot, path in blocks.items():
        msg = field(path.read_bytes())
        require(number(msg[:8]) == slot and root(msg[16:48]) == heads[slot - 1] and
                root(msg[48:80]) == states[slot], f"wrong signed header at {slot}")
        body = field(msg, 80)
        if slot < 16:
            payload = field(body, 320)
        else:
            bid = field(field(body, 324))
            envelope = field(envelopes[slot].read_bytes())
            payload = field(envelope)
            require(root(envelope[16:48]) == heads[slot] and envelope[48:80] == msg[16:48] and
                    bid[:32] == payload[:32] and bid[32:64] == msg[16:48] and
                    bid[64:96] == payload[472:504] and number(payload[532:540]) == slot,
                    f"wrong Gloas bid or envelope at {slot}")
        if slot == 1:
            execution[0] = root(payload[:32])
        require(number(payload[404:412]) == slot and root(payload[:32]) == execution[slot - 1],
                f"disconnected payload at {slot}")
        execution[slot] = root(payload[472:504])
        hashes.update(payload[472:504])
    require(hashes.hexdigest() == EL_HASHES, "changed devnet execution commitments")
    return heads, states, execution


def engine_checks(tmp, invoke, heads, execution, cases, schedule):
    secret = secrets.token_bytes(32)
    jwt = tmp / "jwt.hex"
    jwt.write_text(secret.hex())
    exchange = "engine_exchangeCapabilities"
    methods = [f"engine_newPayloadV{i}" for i in range(1, 7)]
    methods += [f"engine_forkchoiceUpdatedV{i}" for i in range(1, 6)]

    class Engine(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 15

        def log_message(self, *_):
            pass

        def do_POST(self):
            token = self.headers.get("Authorization", "")
            msg, _, sig = token.removeprefix("Bearer ").rpartition(".")
            mac = base64.urlsafe_b64encode(hmac.digest(secret, msg.encode(), sha256)).rstrip(b"=")
            if not token.startswith("Bearer ") or not hmac.compare_digest(mac, sig.encode()):
                return self.send_error(401)
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            name, params = request["method"], request["params"]
            self.server.calls.append((name, params))
            fault = self.server.fault
            if name == exchange:
                result = self.server.methods
            elif name == self.server.methods[0]:
                result = dict(status="INVALID" if fault == "payload" else "VALID",
                              latestValidHash=ZERO if fault == "hash" else params[0]["blockHash"])
            elif name == self.server.methods[1]:
                status = dict(status="INVALID" if fault == "fcu" else "VALID",
                              latestValidHash=params[0]["headBlockHash"])
                result = dict(payloadId=None, payloadStatus=status)
            else:
                return self.send_error(400)
            data = json.dumps(dict(jsonrpc="2.0", id=request["id"], result=result)).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def check(anchor, rows, replay, fault, error=None):
        split = anchor >= 16
        new, fcu = f"engine_newPayloadV{4 + split}", f"engine_forkchoiceUpdatedV{3 + split}"
        server.methods, server.fault, server.calls = [new, fcu], fault, []
        first, last = anchor or 1, rows[-1]["head_slot"]
        bad = {fault: ZERO} if fault in ("head", "state") else {}
        result = invoke(anchor, last, engine=engine, error=error, **bad, **replay)
        calls = server.calls
        # Missed slots repeat a head without resubmitting its payload.
        count = 1 if fault in ("payload", "hash") else last - first + 1
        update = fault in ("", "fcu")
        require([name for name, _ in calls] == [exchange] + [new] * count + [fcu] * update and
                calls[0][1] == [methods], f"wrong Engine trace for {anchor} {fault}")
        for slot, (_, params) in enumerate(calls[1:1 + count], first):
            block, hashes, parent, requests = params
            require(block["blockHash"] == execution[slot] and block["blockNumber"] == hex(slot) and
                    block["parentHash"] == execution[slot - 1] and parent == heads[slot - 1] and
                    isinstance(hashes, list) and isinstance(requests, list) and
                    ("blockAccessList" in block) == ("slotNumber" in block) == split and
                    (not split or block["slotNumber"] == hex(slot)), f"wrong payload {slot}")
        if update:
            state = dict(headBlockHash=execution[last], safeBlockHash=rows[-1]["safe"],
                         finalizedBlockHash=rows[-1]["finalized"])
            require(calls[-1][1] == [state, None] + [None] * split, f"wrong fork choice at {last}")
        if not error:
            require(result == [dict(row, execution_mode="engine") for row in rows], "Engine changed heads")
        return calls

    with ThreadingHTTPServer(("127.0.0.1", 0), Engine) as server:
        engine = ("--engine", f"http://127.0.0.1:{server.server_port}", "--jwt", jwt)
        worker = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            for anchor, rows, replay in cases:
                raw_calls = check(anchor, rows, replay, "")
                if not replay:
                    wire = schedule(anchor, rows[-1]["slot"], gossip=True)
                    require(check(anchor, rows, dict(lines=wire), "") == raw_calls,
                            f"gossip changed Engine calls from slot {anchor}")
                    # A duplicate after two valid payloads must neither
                    # resubmit the payload nor send a terminal fork choice.
                    prefix = schedule(anchor, rows[1]["slot"], gossip=True)
                    prefix.insert(-1, prefix[-2])
                    partial = check(anchor, rows[:2], dict(lines=prefix), "duplicate", "gossip ignored")
                    require(partial == raw_calls[:3], "duplicate gossip changed Engine prefix")
                if anchor:
                    for fault, error in (("payload", "execution engine did not return VALID"),
                                         ("hash", "engine hash mismatch"),
                                         ("head", "target block root mismatch"),
                                         ("state", "target state root mismatch"),
                                         ("fcu", "execution engine rejected fork choice")):
                        check(anchor, rows[:2], replay, fault, error)
        finally:
            server.shutdown()
            worker.join()


def run(args, tmp):
    data = args.devnet.resolve()
    config = data / "config.yaml"
    blocks = {s: data / f"blocks/{s:08}.ssz" for s in range(1, 40)}
    envelopes = {s: data / f"envelopes/{s}.ssz" for s in range(16, 40)}
    heads, states, execution = fixture(data, blocks, envelopes)
    slots = {value: slot for slot, value in heads.items()}
    checkpoints = {0: data / "states/start.ssz"}
    for slot in (7, 8, 15, 16, 23):
        # The linear transition handles the fork activation. Each fork-choice
        # run is confined to the schema of its authenticated starting state.
        checkpoints[slot] = tmp / f"state-{slot}.ssz"
        cmd = [args.beacon, "blocks", "--config", config, "--threads", "3", "--quiet",
               "--state-root", states[0], "--target-root", heads[slot], "--payload-dir",
               data / "envelopes", "--out", checkpoints[slot], checkpoints[0],
               *(blocks[s] for s in range(1, slot + 1))]
        lines = subprocess.check_output(cmd, text=True, timeout=60).splitlines()
        require("state_root " + states[slot] in lines and "block_root " + heads[slot] in lines,
                f"wrong checkpoint at {slot}")

    # Derive both topic digests from the signed fixture network. Its blob
    # schedule starts at epoch zero with 21 blobs on both sides of the fork.
    genesis_root = checkpoints[0].read_bytes()[8:40]
    fulu_digest = fork_digest(bytes.fromhex("70000038"), genesis_root, 0, 21)
    gloas_digest = fork_digest(bytes.fromhex("80000038"), genesis_root, 0, 21)
    require((fulu_digest, gloas_digest) == ("b11e37f7", "637c25d2"), "wrong devnet topic digests")
    wire_blocks = {s: gossip_event(tmp, s, 0, fulu_digest if s < 16 else gloas_digest, "beacon_block", path)
                   for s, path in blocks.items() if s != 16}
    wire_payloads = {s: gossip_event(tmp, s, 1, gloas_digest, "execution_payload", path)
                     for s, path in envelopes.items()}

    def schedule(anchor, end, *, gossip=False):
        lines = []
        for s in range(anchor or 1, end + 1):
            if s != anchor:
                lines.append(wire_blocks[s] if gossip else f"{s} 0 block {blocks[s]}")
            if s in envelopes:
                lines.append(wire_payloads[s] if gossip else f"{s} 1 envelope {envelopes[s]}")
            lines.append(f"{s} 2 observe")
        return lines

    def invoke(anchor, end, *, lines=None, proof=None, head=None, state=None, error=None,
               boundary=None, trusted=None, post=None,
               availability=("--assume-available",), engine=("--assume-valid",)):
        events = tmp / "events"
        events.write_text("\n".join(schedule(anchor, end) if lines is None else lines) + "\n")
        start = (["--anchor-state-root", trusted or states[anchor], "--anchor-block", proof or blocks[anchor]]
                 if anchor else ["--genesis-state-root", states[0]])
        if post:
            start.extend(["--post-block-state", post])
        cmd = [args.forks, "--config", config, *start, "--events", events, "--target-block-root",
               head or heads[end], "--target-state-root", state or states[end], *availability,
               *engine, boundary or checkpoints[anchor]]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("beacon-forks: ") and error in result.stderr,
                    f"expected rejection {error!r}, got {result}")
            return
        require(result.returncode == 0, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def check(anchor, end):
        rows = invoke(anchor, end)
        wire = schedule(anchor, end, gossip=True)
        require(invoke(anchor, end, lines=wire) == rows, f"gossip changed observations from {anchor}")
        first = anchor or 1
        require(len(rows) == end - first + 1, "missing slot observation")
        split = anchor == 16
        # A checkpoint is the trusted finality floor. Pre-ePBS labels name
        # the block's own payload. Gloas labels name its signed bid parent.
        def label(slot):
            return execution[slot - int(split)] if slot else ZERO

        for slot, row in enumerate(rows, first):
            confirmed = slots[row["confirmed"]]
            require(anchor <= confirmed <= max(anchor, slot - 1),
                    f"confirmation outside known ancestry at {slot}")
            epoch = slot // 8
            expected = dict(slot=slot, head_slot=slot, head=heads[slot], state=states[slot],
                            branch="full" if split else "pending", index=0,
                            source_epoch=(0, 0, 0, 2, 3)[epoch], target_epoch=epoch,
                            target_root=heads[8 * epoch], finalized_epoch=anchor // 8,
                            execution=execution[slot], confirmed=heads[confirmed], safe=label(confirmed),
                            finalized=label(anchor), removed=0, retained=slot - anchor + 1,
                            availability="assumed", execution_mode="assumed", verified=slot == end)
            require(row == expected and all(type(row[k]) is type(v) for k, v in expected.items()),
                    f"observation {slot} differs: {row!r}, expected {expected!r}")
        require(slots[rows[-1]["confirmed"]] > anchor, "confirmation did not advance")
        return rows

    fulu, resumed, gloas = check(0, 15), check(8, 15), check(16, 39)
    cases = [(0, fulu, {}), (8, resumed, {}), (16, gloas, {})]
    require(fulu[-1]["head"] == resumed[-1]["head"] and gloas[0]["finalized"] == fulu[-1]["execution"],
            "checkpoint replay broke the execution chain")
    require(invoke(8, 8) == [dict(resumed[0], verified=True)], "wrong Fulu anchor observation")
    initial = schedule(16, 16)
    # Without 17's envelope its Empty branch inherits the checked payload
    # from 16. If the block itself is delayed, the vote supports Full 16.
    empty = invoke(16, 17, lines=[*initial, f"17 0 block {blocks[17]}", "17 2 observe"])
    require(empty == [gloas[0], dict(gloas[1], branch="empty", execution=execution[16], verified=True)],
            "wrong Empty selection at 17")
    missed = invoke(16, 17, lines=[*initial, "17 2 observe"], head=heads[16], state=states[16])
    require(missed == [gloas[0], dict(gloas[0], slot=17, index=1, verified=True)],
            "wrong Full selection after a missed slot")

    def corrupt(path):
        raw = bytearray(path.read_bytes())
        raw[4] ^= 1  # First byte of the BLS signature, leaving the message unchanged.
        bad = tmp / "bad-signature.ssz"
        bad.write_bytes(raw)
        return bad

    def skip(slot, trusted):
        prior = slot - 1
        post = checkpoints[prior]
        boundary = tmp / f"skipped-{slot}.ssz"
        cmd = [args.beacon, "slots", "--config", config, "--threads", "3", "--quiet",
               "--state-root", states[prior], "--out", boundary, post, str(slot)]
        lines = subprocess.check_output(cmd, text=True, timeout=60).splitlines()
        raw = boundary.read_bytes()
        at = prior * 32
        require("state_root " + trusted in lines and "block_root " + heads[prior] in lines and
                trusted != states[slot] and number(raw[40:48]) == slot and number(raw[64:72]) == prior and
                root(raw[112:144]) == states[prior] == root(raw[2224 + at:2256 + at]) and
                root(raw[176 + at:208 + at]) == heads[prior], f"wrong synthetic checkpoint at {slot}")

        split = prior in envelopes
        receipt = [f"{slot} 0 envelope {envelopes[prior]}"] if split else []
        observations = [f"{s} 2 observe" for s in (slot, slot + 1)]
        replay = dict(boundary=boundary, trusted=trusted, post=post, lines=receipt + observations)

        def restart(**options):
            return invoke(prior, prior, **dict(replay, **options))

        if slot == 16:
            # Even a correctly advanced boundary cannot bridge the schema
            # change from the signed Fulu post-state to Gloas.
            restart(error="post-block state outside fixed fork")
            return

        # Both minimal-preset states have 64 roots per historical vector
        # and 64 entries each in the RANDAO and slashings vectors.
        source = number(raw[6977:6985])
        require((source, root(raw[6985:7017])) == ((2, heads[16]) if split else (0, ZERO)),
                "wrong advanced current justified checkpoint")
        label = execution[prior - int(split)]
        rows = restart()
        require(len(rows) == 2, "missing observations after skipped boundary")
        for s, row in enumerate(rows, slot):
            expected = dict(slot=s, head_slot=prior, head=heads[prior], state=states[prior],
                            branch="full" if split else "pending", index=int(split),
                            source_epoch=source, target_epoch=slot // 8, target_root=heads[prior],
                            finalized_epoch=slot // 8, confirmed=heads[prior], execution=execution[prior],
                            safe=label, finalized=label, removed=0, retained=1, availability="assumed",
                            execution_mode="assumed", verified=s == slot + 1)
            require(row == expected and all(type(row[k]) is type(v) for k, v in expected.items()),
                    f"wrong missed boundary observation at {s}: {row!r}, expected {expected!r}")
        cases.append((prior, rows, replay))

        # Compare to the same two missed slots without a restart. Trusted
        # finality advances on restart but the vote and head must be unchanged.
        anchor = 16 if split else 0
        prefix = schedule(anchor, prior)
        continuous = invoke(anchor, prior, lines=prefix + observations)
        require(len(continuous) == prior - (anchor or 1) + 3, "missing continuous observations")
        for a, b in zip(continuous[-2:], rows):
            require(all(a[k] == b[k] for k in ("slot", "head_slot", "head", "state", "branch", "index",
                                              "source_epoch", "target_epoch", "target_root", "execution")),
                    "restart changed the selected branch or vote")
        if split:
            # The trusted checkpoint needs 23's payload to establish its
            # execution timestamp, but gossip older than slot 24 is stale.
            old = gossip_event(tmp, slot, 0, gloas_digest, "execution_payload", envelopes[prior])
            restart(lines=[old, *observations], error="gossip ignored: old envelope")
            # A running node knows payload 22's timestamp on the Empty
            # branch. A fresh checkpoint by itself cannot establish it.
            empty = invoke(anchor, prior, lines=prefix[:-2] + [prefix[-1]] + observations)
            require(len(empty) == len(continuous) and
                    all(row["branch"] == "empty" and row["index"] == 0 and
                        row["head"] == heads[prior] and row["state"] == states[prior] and
                        row["execution"] == execution[prior - 1] and row["source_epoch"] == source and
                        row["target_epoch"] == slot // 8 and row["target_root"] == heads[prior]
                        for row in empty[-2:]), "wrong Empty selection over the skipped boundary")
            restart(lines=observations, error="unknown execution payload timestamp")
            restart(post=checkpoints[15], error="post-block state outside fixed fork")

        restart(post=None, error="expected anchor block post-state")
        restart(proof=corrupt(blocks[prior]), error="invalid BLS signature")
        restart(proof=blocks[slot], error="anchor block mismatch")
        restart(trusted=states[slot], error="anchor state root mismatch")
        restart(state=trusted, error="target state root mismatch")
        restart(lines=[f"{prior} 2 observe"], error="contiguous")
        restart(lines=[f"{slot} 0 block {blocks[slot]}", *observations],
                error="block conflicts with trusted missed slots")
        restart(lines=[*receipt, observations[0], f"{slot + 1} 0 block {blocks[slot + 1]}", observations[1]],
                error="unknown beacon block")
        # Replace an unrelated history entry, preserving the latest header.
        # Repin the modified boundary to isolate the slot replay check.
        changed = tmp / "changed.ssz"
        for path in (post, boundary):
            data = bytearray(path.read_bytes())
            data[176] ^= 1
            changed.write_bytes(data)
            if path == post:
                restart(post=changed, error="wrong post-block state")
            else:
                cmd = [args.beacon, "state", "--config", config, "--quiet", changed]
                lines = subprocess.check_output(cmd, text=True, timeout=60).splitlines()
                changed_root = next(v.split()[1] for v in lines if v.startswith("state_root "))
                require(changed_root != trusted and "block_root " + heads[prior] in lines,
                        "unexpected modified checkpoint")
                restart(boundary=changed, trusted=changed_root,
                        error="post-block state does not reproduce checkpoint")

    for slot, trusted in SKIPPED.items():
        skip(slot, trusted)
    engine_checks(tmp, invoke, heads, execution, cases, schedule)

    # Valid SSZ on a different fork's topic, an envelope ahead of its block,
    # and a full child before the selected parent payload are all fatal.
    wrong = wire_blocks[1].replace(fulu_digest, gloas_digest, 1)
    invoke(0, 1, lines=[wrong, "1 2 observe"], error="wrong topic digest")
    start = schedule(16, 16, gossip=True)
    invoke(16, 17, lines=[*start, wire_payloads[17], "17 2 observe"], error="gossip ignored: unknown block")
    invoke(16, 18, lines=[*start, wire_blocks[17], "17 2 observe", wire_blocks[18], "18 2 observe"],
           error="gossip ignored: missing parent payload")
    invalid = tmp / "invalid"
    invalid.mkdir()
    for anchor, slot, digest in ((0, 1, fulu_digest), (16, 17, gloas_digest)):
        bad = gossip_event(invalid, slot, 0, digest, "beacon_block", corrupt(blocks[slot]))
        lines = schedule(anchor, slot, gossip=True)
        lines[lines.index(wire_blocks[slot])] = bad
        invoke(anchor, slot, lines=lines, error="invalid BLS signature")
    bad = gossip_event(invalid, 17, 1, gloas_digest, "execution_payload", corrupt(envelopes[17]))
    invoke(16, 17, lines=[*start, wire_blocks[17], bad, "17 2 observe"], error="invalid BLS signature")

    for anchor, slot in ((0, 1), (16, 17)):
        bad = corrupt(blocks[slot])
        lines = [line.replace(str(blocks[slot]), str(bad)) for line in schedule(anchor, slot)]
        invoke(anchor, slot, lines=lines, error="invalid BLS signature")
    for anchor in (8, 16):
        invoke(anchor, anchor, engine=("--assume-valid", "--hegota-devnet-0"),
               error="expected the Hegota devnet 0 config")
        invoke(anchor, anchor, post=checkpoints[anchor], error="expected a missed epoch boundary")
        invoke(anchor, anchor, proof=corrupt(blocks[anchor]), error="invalid BLS signature")
        invoke(anchor, anchor, proof=blocks[anchor + 1], error="anchor block mismatch")
        invoke(anchor, anchor, availability=("--require-columns", config, "--column-dir", tmp),
               error="--require-columns requires Izar")
    invoke(16, 16, lines=[f"16 1 envelope {corrupt(envelopes[16])}", initial[1]],
           error="invalid BLS signature")
    invoke(16, 16, lines=initial[1:], error="unknown execution payload timestamp")
    invoke(16, 16, lines=[f"16 0 envelope {envelopes[17]}", initial[1]], error="future execution envelope")
    invoke(0, 16, error="event outside fixed fork")
    invoke(0, 1, lines=[f"1 0 block {blocks[16]}", "1 1 observe"], error="block outside fixed fork")
    invoke(16, 17, lines=[*initial, f"17 0 block {blocks[15]}", "17 1 observe"],
           error="block outside fixed fork")
    invoke(0, 1, lines=[f"1 0 envelope {envelopes[16]}", "1 1 observe"],
           error="envelope requires Gloas or later")
    invoke(0, 15, head=heads[14], error="target block root mismatch")
    invoke(16, 39, state=states[38], error="target state root mismatch")
    print("Verified Fulu 1..15 and restart at 8, Gloas 16..39, missed checkpoints 8 and 24, signatures, "
          "raw SSZ and gossip, fork bounds and mock Engine V4/V5 with terminal FCU V3/V4")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("forks", type=Path)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("devnet", type=Path)
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
