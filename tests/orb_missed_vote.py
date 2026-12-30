#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Keyless fixture-only Orb probe for the missed slot between 12948 and 12950."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from branch_missed import field, header_root, number, root
from orb_attester import changed, snapshot
from orb_probe_history import committee, data_root, full_inputs
from orbit import CONFIG_SHA, require


def encoded(data):
    return json.dumps(data).encode()


def fixtures(folder):
    parent = json.loads((folder / "parent.json").read_bytes())
    child = json.loads((folder / "child.json").read_bytes())
    state = (folder / "parent.ssz").read_bytes()
    envelope = (folder / "12948-envelope.ssz").read_bytes()
    evidence = json.loads((folder / "evidence.json").read_bytes())
    head = parent["data"]["root"]
    tip = child["data"]["root"]
    for header, slot in ((parent, 12948), (child, 12950)):
        message = header["data"]["header"]["message"]
        require(int(message["slot"]) == slot and header_root(message) == header["data"]["root"],
                f"wrong public header at {slot}")
    require(number(state, 40) == 12948 and root(field(envelope), 16) == head,
            "wrong public post-state or envelope")
    require(evidence["branch"] == "full" and evidence["head_slot"] == 12948
            and evidence["slot"] == 12949 and evidence["index"] == 1
            and evidence["beacon_block_root"] == head and evidence["child_root"] == tip
            and len(evidence["matches"]) == 246, "wrong historical vote evidence")

    # Recover the vote directly from the signed child's attestation list.
    # The child and evidence are never exposed to the simulated duty.
    block = field((folder / "12950.ssz").read_bytes())
    require(number(block, 0) == 12950 and root(block, 16) == head
            and root(block, 48) == child["data"]["header"]["message"]["state_root"],
            "wrong historical child")
    body = field(block, 80)
    votes = body[number(body, 1360, 4):number(body, 1364, 4)]
    seats = 0
    for pos in range(0, number(votes, 0, 4), 4):
        vote = field(votes, pos)
        if data_root(vote[4:132]) != evidence["data_root"]:
            continue
        require(number(vote, 4) == 12949 and number(vote, 12) == 1 and root(vote, 20) == head,
                "wrong signed vote")
        for name, offset, epoch in (("source", 52, 403), ("target", 92, 404)):
            checkpoint = evidence[name]
            require(number(vote, offset) == checkpoint["epoch"] == epoch
                    and root(vote, offset + 8) == checkpoint["root"]
                    and root(state, 176 + 32 * ((epoch * 32) % 8192)) == checkpoint["root"],
                    f"wrong signed {name}")
        bits = vote[number(vote, 0, 4):number(vote, 132, 4)]
        require(bits and bits[-1], "missing SSZ aggregation delimiter")
        seats += sum(bin(b).count("1") for b in bits) - 1
    require(seats == 246, "wrong number of matching signed seats")

    files = full_inputs(state, envelope, parent, evidence)
    expected = (f"verified unsigned vote slot 12949 head {head} source 403 target 404 "
                f"index 1 head_slot 12948 data_root {evidence['data_root']}")
    return files, expected, encoded(child)


def run(args, work):
    files, expected, later = fixtures(args.fixture)
    config = args.config.read_bytes()
    require(sha256(config).hexdigest() == CONFIG_SHA, "wrong public Orb configuration")
    parent = json.loads(files["head.json"])["data"]["header"]["message"]
    child = json.loads(later)["data"]
    history = subprocess.check_output([
        args.binary.resolve(), "probe-history", args.config, "12949", parent["state_root"],
        args.fixture / "parent.ssz", child["root"], args.fixture / "12950.ssz",
        args.fixture / "12948-envelope.ssz"], timeout=60, text=True)
    evidence = json.loads(history)
    require(evidence == json.loads((args.fixture / "evidence.json").read_bytes()),
            "signed transition differs from saved evidence")
    seats = committee(files["state.ssz"], 12949)
    require(seats[128 + 103] == 45221 and all(
        seats[item["committee_index"] * 128 + item["position"]] == item["validator_index"]
        for item in evidence["matches"]), "independent committee derivation disagrees")
    (work / "config.yaml").write_bytes(config)
    directory = work / "probe"
    directory.mkdir()
    for name, raw in files.items():
        (directory / name).write_bytes(raw)
    command = [args.binary.resolve(), "probe", "config.yaml", "--fixture", "probe"]
    # The signer shares this preparation code. Only public data through
    # slot 12948 and the simulated API replies are available in this directory.
    specific = [command[0], "probe-duty", "config.yaml", "12949", "45221", "--fixture", "probe"]
    result = subprocess.run(specific, cwd=work, text=True, capture_output=True, timeout=60)
    require(result.returncode == 0 and not result.stderr and json.loads(result.stdout) == dict(
        validator_index=45221, committee_index=1, slot=12949, head_slot=12948, index=1,
        data_root=evidence["data_root"]), f"unexpected unsigned duty result {result}")
    other = next(i for i in range(256) if i not in seats)
    for invalid in (specific[:-2], [*specific[:4], str(other), *specific[5:]],
                    [*specific[:3], "12948", *specific[4:]]):
        result = subprocess.run(invalid, cwd=work, text=True, capture_output=True, timeout=60)
        require(result.returncode == 1 and not result.stdout and "Orb validator:" in result.stderr,
                "accepted invalid duty or missing fixture")
    rejected = 0

    def check(label, changes, success=False):
        nonlocal rejected
        for name, raw in changes.items():
            if raw is None:
                (directory / name).unlink()
            else:
                (directory / name).write_bytes(raw)
        before = snapshot(work)
        result = subprocess.run(command, cwd=work, text=True, capture_output=True, timeout=60)
        require(snapshot(work) == before, f"{label}: probe wrote files")
        if success:
            ok = result.returncode == 0 and result.stdout == expected + "\n" and not result.stderr
        else:
            ok = result.returncode == 1 and not result.stdout and "Orb validator:" in result.stderr
            rejected += 1
        require(ok and "Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                f"{label}: {result}")
        for name in changes:
            if name in files:
                (directory / name).write_bytes(files[name])
            else:
                (directory / name).unlink()

    def alter(name, path, value=None):
        obj = json.loads(files[name])
        row = obj
        *parents, key = path.split(".")
        for part in parents:
            row = row[part]
        row[key] = changed(row[key]) if value is None else value
        return encoded(obj)

    check("historical Full vote", {}, success=True)
    for name in files:
        check("missing " + name, {name: None})
    for name in ("head.json", "child.json", "confirm.json"):
        for key in ("execution_optimistic", "data.canonical", "data.root", "data.header.message.body_root"):
            check(name + key, {name: alter(name, key)})
    for name in ("sync.json", "child-sync.json", "confirm-sync.json"):
        for key in ("is_syncing", "is_optimistic", "el_offline"):
            check(name + key, {name: alter(name, "data." + key)})
        check(name + " stale", {name: alter(name, "data.sync_distance", "3")})
        check(name + " disagreement", {name: alter(name, "data.head_slot", "12945")})
    for prefix in ("child", "confirm"):
        name = prefix + "-sync.json"
        check(prefix + " advanced", {prefix + ".json": later, name: alter(name, "data.head_slot", "12950")})
    sibling = json.loads(alter("confirm.json", "data.header.message.body_root"))
    sibling["data"]["root"] = header_root(sibling["data"]["header"]["message"])
    check("same-slot changed head", {"child.json": encoded(sibling)})
    check("same-slot changed confirmation", {"confirm.json": encoded(sibling)})
    check("confirmation sync ahead", {"confirm-sync.json": alter("confirm-sync.json", "data.head_slot",
                                                                  "12949")})
    check("Full changed to Empty", {"attestation-confirm.json": alter("attestation-confirm.json",
                                                                     "data.index", "0")})
    for key, value in (("index", "0"), ("index", "2"), ("slot", "12948"), ("slot", "12950"),
                       ("slot", "012949"), ("beacon_block_root", None), ("source.epoch", None),
                       ("source.root", None), ("target.epoch", None), ("target.root", None)):
        check(f"wrong {key} {value}", {"attestation.json": alter("attestation.json", "data." + key, value)})
    check("truncated attestation", {"attestation.json": b'{"data":'})
    for name in ("attestation.json", "attestation-confirm.json"):
        check("optimistic " + name, {name: encoded(dict(json.loads(files[name]),
                                                       execution_optimistic=True))})
    primary, second, third = "attestation.json", "attestation-2.json", "attestation-3.json"
    stale = alter(primary, "data.slot", "12948")
    good = files[primary]
    check("retry on stale slot then index", {primary: stale, second: alter(primary, "data.index", "0"),
                                             third: good}, success=True)
    check("retry on stale head then epoch", {primary: alter(primary, "data.beacon_block_root"),
                                             second: alter(primary, "data.target.epoch"),
                                             third: good}, success=True)
    check("reject fourth attempt", {primary: stale, second: stale, third: stale, "attestation-4.json": good})
    check("reconfirm after retry", {primary: stale, second: good, "confirm.json": encoded(sibling)})
    check("optimistic after retry", {primary: stale, second: good,
                                     "confirm.json": alter("confirm.json", "execution_optimistic")})
    check("invalid source stops retry", {primary: alter(primary, "data.source.root"), second: good})
    check("invalid target stops retry", {primary: alter(primary, "data.target.root"), second: good})
    name = "parent-envelope.ssz"
    raw = files[name]
    start = number(raw, 0, 4)
    for offset in (0, 4, start + 16, start + 48, len(raw) - 1):
        modified = raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset + 1:]
        check(f"changed envelope at {offset}", {name: modified})
    check("truncated envelope", {name: raw[:-1]})
    state = bytearray(files["state.ssz"])
    state[176] ^= 1
    check("wrong post-state", {"state.ssz": state})
    print(f"Unsigned Orb missed duty 12949 matched 246 signed seats, rejected {rejected} altered inputs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    with TemporaryDirectory() as tmp:
        run(parser.parse_args(), Path(tmp))
