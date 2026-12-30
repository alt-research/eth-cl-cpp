#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Observe one public Orb validator's schedule and verified attestation inclusion."""
import argparse
import fcntl
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location("orb_inclusion", Path(__file__).with_name("orb-inclusion.py"))
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
require = proof.require
GENESIS_TIME = 1798466460  # Orb devnet 1, checked by orb-validator schedule
FINAL = ("included_finalized", "absent_finalized")
ERRORS = (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError)


def number(value):
    require(type(value) is int and 0 <= value < 2**64, "invalid unsigned integer")
    return value


def last_eligible(slot):
    return (slot // 32 + 2) * 32 - 1


def save(path, data):
    # Write the full ledger, including past epochs and pending attempts, as one snapshot.
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        pending = Path(tmp) / "observer.json"
        with pending.open("w") as out:
            json.dump(data, out, indent=2, sort_keys=True)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        pending.replace(path)


def schedule(args):
    raw = subprocess.check_output([args.build / "orb-validator", "schedule", args.config,
                                   str(args.index)], timeout=90)
    result = json.loads(raw)
    if number(result["validator_index"]) != args.index or result["pubkey"] != args.pubkey:
        raise SystemExit("public schedule identity mismatch")
    head = number(result["head_slot"])
    proof.root(result["state_root"])
    require(number(result["finalized_epoch"]) <= head // 32, "future finality")
    rows = result["epochs"]
    require(isinstance(rows, list) and len(rows) == 2, "expected current and next duties")
    for epoch, row in enumerate(rows, head // 32):
        require(number(row["epoch"]) == epoch, "wrong schedule epoch")
        proof.root(row["decision_root"])
        duty = row["attestation"]
        if duty is not None:
            require(number(duty["slot"]) // 32 == epoch and row["active"] is True,
                    "invalid attester slot")
    return result


def pending(slots, slot):
    return slots.setdefault(str(slot), {"status": "pending"})


def update(slots, row):
    # A schedule is a prediction. Keep superseded observations, but never
    # turn the loss of an assignment into an absent vote.
    duty = row["attestation"]
    assigned = duty["slot"] if duty else None
    for key, record in slots.items():
        if int(key) // 32 == row["epoch"] and "assignment" in record:
            record["superseded"] = int(key) != assigned
    if duty:
        record = pending(slots, assigned)
        record["assignment"] = dict(duty, decision_root=row["decision_root"])


def finalized_tip(slot, record):
    # Numeric sibling headers have both been labelled canonical on Orb.
    # Select an ancestor of a checked finalized checkpoint instead. Resume
    # older lookups across polls without increasing the per-poll bound.
    cursor = record.get("cursor")
    for _ in range(16):
        name = cursor["parent"] if cursor else "finalized"
        if cursor:
            proof.root(name)
        header = json.loads(proof.get("v1/beacon/headers/" + name))
        msg = header["data"]["header"]["message"]
        at = int(msg["slot"])
        digest, _ = proof.check_header(header, at, True)
        if cursor:
            require(at < cursor["before"] and digest == name, "wrong finalized ancestor")
        if at <= slot + 64:
            if at < last_eligible(slot):
                record.pop("cursor", None)
            return at, digest
        cursor = record["cursor"] = {"parent": msg["parent_root"], "before": at}
    return None


def public_state(at):
    route = f"v2/debug/beacon/states/{at}"
    try:
        return proof.get(route, binary=True, missed=True)
    except ValueError as exc:
        # This public endpoint also returns 403 for a pruned state. Only
        # skip this state lookup, never a header, signed block or failed proof.
        if str(exc) == f"{route} returned b'403'":
            return None
        raise


def provisional_path(directory, slot):
    return directory / f"provisional-anchor-{slot}.ssz"


def reusable(path, hint, at, digest, state):
    if not (isinstance(hint, dict) and type(hint.get("slot")) is int and hint["slot"] == at
            and hint.get("head") == digest and hint.get("state_root") == state):
        return False
    try:
        if path.is_symlink() or not path.is_file() or not 176 <= path.stat().st_size <= 64 << 20:
            return False
        raw = path.read_bytes()
        if sha256(raw).hexdigest() != hint.get("sha256"):
            return False
        proof.check_anchor(raw, at, digest, state)
        return True
    except (OSError, ValueError):
        return False


def stage_earlier(record, cache, at, digest, state, raw, folder):
    proof.check_anchor(raw, at, digest, state)
    staged = folder / "earlier.ssz"
    staged.write_bytes(raw)
    staged.replace(cache)
    record["provisional_anchor"] = dict(slot=at, head=digest, state_root=state,
                                         sha256=sha256(raw).hexdigest())


def import_earlier(source, directory, slot, record):
    # A public capture made before pruning can restore a pending audit. Never
    # import the capture's verdict or trust a header supplied by the caller.
    require(record["status"] == "pending" and not record.get("superseded"),
            "expected a pending duty")
    require(not source.is_symlink() and source.is_file() and 176 <= source.stat().st_size <= 64 << 20,
            "invalid saved checkpoint")
    raw = source.read_bytes()
    at = int.from_bytes(raw[40:48], "little")
    require(slot - at in (1, 2), "expected a checkpoint one or two slots earlier")
    header = json.loads(proof.get(f"v1/beacon/headers/{at}"))
    digest, state = proof.check_header(header, at, False)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        stage_earlier(record, provisional_path(directory, slot), at, digest, state, raw, Path(tmp))
    for key in ("lookback", "retry_anchor", "tried_finality"):
        record.pop(key, None)


def remember_earlier(slot, record, cache, folder):
    # A numeric 404 might be temporary. Keep one nearby post-state while
    # available, without inferring that a slot was skipped or a vote was cast.
    for offset in range(1, min(slot, 2) + 1):
        at = slot - offset
        header = proof.get(f"v1/beacon/headers/{at}", missed=True)
        if header is None:
            continue
        digest, state = proof.check_header(json.loads(header), at, False)
        if not reusable(cache, record.get("provisional_anchor"), at, digest, state):
            raw = public_state(at)
            if raw is None:
                continue
            stage_earlier(record, cache, at, digest, state, raw, folder)
        record.update(status="pending", note="earlier checkpoint saved, awaiting finalized window")
        return
    raise ValueError("nearby checkpoint unavailable")


def anchor(slot, record, audit, cache, folder):
    # Pruned states and genuine missed blocks look alike over HTTP. Try
    # earlier checkpoints only for the auditor, which verifies the gap.
    first = record.pop("lookback", 0) if audit else 0
    limit = min(slot, 32) if audit else 0
    # A valid header can appear before its state. Retry the nearest such
    # checkpoint on the next poll while still advancing the bounded search.
    retry = record.pop("retry_anchor", None)
    offsets = [retry] if retry is not None and 0 <= retry < first else []
    end = min(limit + 1, first + 3 - len(offsets))
    offsets.extend(range(first, end))
    hint = record.get("provisional_anchor") if audit else None
    prior = provisional_path(cache.parent, slot)
    # Prefer the saved state to a new state download, but count its fresh
    # finalized header check as one of the same three candidates per poll.
    if isinstance(hint, dict) and type(hint.get("slot")) is int:
        offset = slot - hint["slot"]
        if offset in (1, 2) and offset in offsets:
            offsets.remove(offset)
            offsets.insert(0, offset)
    for offset in offsets:
        at = slot - offset
        raw = proof.get(f"v1/beacon/headers/{at}", missed=True)
        if raw is None:
            continue
        digest, state = proof.check_header(json.loads(raw), at, True)
        if not offset and cache.is_file() and record.get("cached_root") == state:
            return at, cache
        if offset in (1, 2) and reusable(prior, hint, at, digest, state):
            return at, prior
        raw = public_state(at)
        if raw is None:
            if audit:
                record.setdefault("retry_anchor", offset)
            continue
        proof.check_anchor(raw, at, digest, state)
        path = folder / "checkpoint.ssz"
        path.write_bytes(raw)
        record.pop("retry_anchor", None)
        return at, path
    if end <= limit:
        record["lookback"] = end
    raise ValueError("finalized checkpoint unavailable")


def verify(args, slot, record, tip, finalized, expected, folder):
    # Use the exact same signed ancestry verifier and pinned public API as
    # the standalone evidence tool. No numeric child scans or missing-block guesses.
    audit = finalized and tip >= last_eligible(slot)
    cache = args.out / f"checkpoint-{slot}.ssz"
    start, state = slot, None
    if finalized:
        start, state = anchor(slot, record, audit, cache, folder)
    else:
        latest = proof.get(f"v1/beacon/headers/{slot}", missed=True)
        if latest is None:
            return remember_earlier(slot, record, provisional_path(args.out, slot), folder)
        current = proof.check_header(json.loads(latest), slot, False)[1]
        if cache.is_file() and current == record.get("cached_root"):
            state = cache
    capture = argparse.Namespace(config=args.config, index=args.index, pubkey=args.pubkey,
                                 binary=args.build / "inclusion", slot=slot, through=tip,
                                 by_root=True, finalized=finalized, audit_window=audit,
                                 anchor_slot=start if audit else None, from_capture=None,
                                 state_ssz=state)
    try:
        result = proof.capture(capture, folder)
    except ValueError as exc:
        if audit and state == provisional_path(args.out, slot):
            # A structurally intact checkpoint may still have a bad SSZ root
            # or name a sibling outside the signed branch. Allow recovery on
            # a later poll without another replay in this one.
            if str(exc) == "inclusion: trusted parent state root mismatch":
                record.pop("provisional_anchor", None)
            elif str(exc) in ("unexpected ancestor slot", "branch does not reach vote"):
                record["lookback"] = slot - start + 1
        if audit or str(exc) != "inclusion: no matching vote in supplied blocks":
            raise
        # The C++ verifier emits this one outcome only after all transitions
        # and both commitments pass. Keep the checkpoint for the later audit.
        result = None
    header = json.loads((folder / "tip.json").read_bytes())
    digest, state_root = proof.check_header(header, tip, finalized)
    require((digest if finalized else state_root) == expected, "branch changed during replay")
    saved = json.loads((folder / ("anchor.json" if audit else "vote.json")).read_bytes())
    head, state = proof.check_header(saved, start, finalized)
    if result is None:
        (folder / "state.ssz").replace(cache)
        record.update(status="pending", cached_root=state, note="no matching same-slot vote in this prefix")
        return
    lines = result.splitlines()
    included = True
    if audit:
        check = re.fullmatch(r"window_included (true|false) validator " + str(args.index) +
                             f" vote_slot {slot} last_eligible_slot {last_eligible(slot)}"
                             f" through {tip} tip {digest} blocks [1-9][0-9]*", lines[0])
        require(check, "unexpected complete-window result")
        included = check[1] == "true"
        lines = lines[1:]
    if included:
        require(len(lines) == 2 and lines[0].startswith(f"validator {args.index} vote_slot {slot} ") and
                lines[1].startswith("inclusion_slot ") and f" tip {digest} " in lines[1],
                "unexpected vote evidence")
    else:
        require(not lines, "contradictory window evidence")
    evidence = dict(through=tip, tip=digest, anchor_slot=start, anchor=head, state_root=state,
                    audit_window=audit, result=result.splitlines())
    if finalized:
        record.pop("cached_root", None)
        record.pop("provisional_anchor", None)
        record.pop("cursor", None)
        record.update(status="included_finalized" if included else "absent_finalized", finalized=evidence)
    else:
        # Preserve a verified public checkpoint in case the API prunes it
        # before finality. A fresh header and full C++ recheck are mandatory.
        (folder / "state.ssz").replace(cache)
        record.update(status="included_preliminary", preliminary=evidence, cached_root=state)


def due(slot, record, head, boundary):
    if record["status"] in FINAL or record.get("superseded") or slot >= head:
        return False
    if record.get("cursor"):
        return True
    if boundary >= last_eligible(slot):
        return boundary > record.get("tried_finality", -1)
    if "preliminary" in record:
        return boundary >= record["preliminary"]["through"] and boundary > record.get("tried_finality", -1)
    return head - slot <= 16 and head >= record.get("retry_at", 0)


def next_poll(data, now):
    # Check one slot into each new epoch even if the head is briefly behind.
    # Between boundaries only wake for a duty, an early retry or queued work.
    clock = max(0, int((now - GENESIS_TIME) // 12))
    snap = data["schedule"]
    target = (clock // 32 + 1) * 32 + 1
    if clock // 32 > snap["head_slot"] // 32:
        return 24
    for k, row in data["slots"].items():
        slot = int(k)
        if row["status"] in FINAL or row.get("superseded"):
            continue
        if due(slot, row, snap["head_slot"], snap["finalized_epoch"] * 32):
            target = min(target, clock + 5)
        if "preliminary" not in row and clock <= slot + 16:
            target = min(target, row.get("retry_at", slot + 2))
    return max(24, min(384, int(GENESIS_TIME + target * 12 - now)))


def poll(args, path, data):
    current = schedule(args)
    head, boundary = current["head_slot"], current["finalized_epoch"] * 32
    slots = data["slots"]
    for row in current["epochs"]:
        update(slots, row)
    data.update(schedule=current, poll=data["poll"] + 1)
    save(path, data)
    queue = [(r.get("poll", 0), int(k)) for k, r in slots.items() if due(int(k), r, head, boundary)]
    report = dict(index=args.index, head_slot=head, finalized_epoch=current["finalized_epoch"],
                  duties=[row["attestation"] for row in current["epochs"]], queued=len(queue))
    if queue:
        _, slot = min(queue)
        record = slots[str(slot)]
        record.update(poll=data["poll"], checked_at_head=head)
        record.pop("note", None)
        try:
            final = boundary >= last_eligible(slot) or "preliminary" in record or "cursor" in record
            if final:
                selected = finalized_tip(slot, record)
                minimum = record.get("preliminary", {}).get("through", last_eligible(slot))
                if selected is None:
                    record["note"] = "following finalized ancestry"
                elif selected[0] < minimum:
                    record["note"] = "waiting for a signed descendant covering the window"
                    record["tried_finality"] = boundary
            else:
                selected = head, current["state_root"]
                record["retry_at"] = head + 4
            if "note" not in record:
                with tempfile.TemporaryDirectory(dir=args.out) as tmp:
                    verify(args, slot, record, selected[0], final, selected[1], Path(tmp))
                if final:
                    record["tried_finality"] = boundary
        except ERRORS as exc:
            record["note"] = str(exc)[:250]
            raise
        finally:
            save(path, data)
        report.update(slot=slot, observation=record)
        if record["status"] in FINAL:
            (args.out / f"checkpoint-{slot}.ssz").unlink(missing_ok=True)
            provisional_path(args.out, slot).unlink(missing_ok=True)
    if args.slot is not None:
        report["requested"] = {"slot": args.slot, "status": slots[str(args.slot)]["status"]}
    delay = next_poll(data, time.time())
    if not args.once:
        report["next_poll_seconds"] = delay
    print(json.dumps(report), flush=True)
    return delay


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--index", type=int, required=True)
    parser.add_argument("--pubkey", required=True, help="40-byte public Izar key, 0x-prefixed")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--build", type=Path, default=Path("build"))
    parser.add_argument("--out", required=True, type=Path, help="dedicated observer state directory")
    parser.add_argument("--slot", type=int, help="also resume a pending duty from this slot")
    parser.add_argument("--earlier-state", type=Path,
                        help="cache an earlier public SSZ for a pending --slot after pruning")
    parser.add_argument("--once", action="store_true", help="poll once, with at most one replay")
    args = parser.parse_args(argv)
    require(args.earlier_state is None or args.slot is not None, "--earlier-state requires --slot")
    number(args.index)
    require(re.fullmatch("0x[0-9a-fA-F]{80}", args.pubkey), "expected 40-byte public key")
    args.pubkey = args.pubkey.lower()
    require(sha256(args.config.read_bytes()).hexdigest() == proof.CONFIG_SHA, "wrong Orb config")
    args.out.mkdir(exist_ok=True, parents=True)
    path = args.out / "observer.json"
    identity = dict(version=1, index=args.index, pubkey=args.pubkey)
    fd = os.open(args.out, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if path.exists():
            data = json.loads(path.read_bytes())
            require(all(data[k] == v for k, v in identity.items()), "observer identity mismatch")
            for key in data["slots"]:
                require(key == str(number(int(key))), "invalid saved duty slot")
        else:
            require(not any(args.out.iterdir()), "expected an empty observer directory")
            data = dict(identity, slots={}, poll=0)
        if args.slot is not None:
            record = pending(data["slots"], number(args.slot))
            if args.earlier_state is not None:
                import_earlier(args.earlier_state, args.out, args.slot, record)
            save(path, data)
        backoff = 30
        while True:
            try:
                delay = poll(args, path, data)
                backoff = 30
            except ERRORS as exc:
                if args.once:
                    raise
                print(f"Orb observer unavailable: {exc}", file=sys.stderr, flush=True)
                delay, backoff = backoff, min(backoff * 2, 120)
            if args.once:
                return
            time.sleep(delay)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except ERRORS as exc:
        sys.exit(f"Orb observer: {exc}")
