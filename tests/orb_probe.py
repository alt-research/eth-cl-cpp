#!/usr/bin/env python3
"""Exercise the keyless Orb vote probe against a saved public parent and child."""
import json
from pathlib import Path
import subprocess
import struct
import sys
from tempfile import TemporaryDirectory

from orb_attester import changed, check_fixtures


def flipped(raw, offset):
    result = bytearray(raw)
    result[offset] ^= 1
    return result


def main(binary, config, source):
    names = ("genesis.json", "contract.json", "sync.json", "head.json", "state.ssz",
             "child-sync.json", "child.json", "block.ssz", "attestation.json")
    originals = {name: (source / name).read_bytes() for name in names}
    vote = json.loads(originals["attestation.json"])["data"]
    head = json.loads(originals["head.json"])["data"]
    child = json.loads(originals["child.json"])["data"]
    message = child["header"]["message"]
    expected = (f"verified unsigned vote slot {message['slot']} head {child['root']} "
                f"source {vote['source']['epoch']} target {vote['target']['epoch']}")
    block = originals["block.ssz"]
    # SignedBeaconBlock contains a message offset and a fixed-size XMSS signature.
    offset, = struct.unpack_from("<I", block)
    if (offset != 4 + 2264 or struct.unpack_from("<I", block, offset + 80) != (84,) or
            struct.unpack_from("<QQ", block, offset) !=
            (int(message["slot"]), int(message["proposer_index"]))):
        raise ValueError("expected an Izar block matching the saved child header")

    cases = []

    def run(label, changes):
        cases.append((label, changes))

    def mutate(name, path, replacement=None):
        filename = name + ".json"
        document = json.loads(originals[filename])
        fields = path.split(".")
        row = document
        for field in fields[:-1]:
            row = row[field]
        field = fields[-1]
        row[field] = changed(row[field]) if replacement is None else replacement
        run(f"{name}.{path}={row[field]}", {filename: json.dumps(document).encode()})

    for field in ("slot", "index", "beacon_block_root", "source.epoch", "source.root",
                  "target.epoch", "target.root"):
        mutate("attestation", "data." + field)
    mutate("attestation", "data.index", "2")
    mutate("attestation", "data.slot", "0" + vote["slot"])
    mutate("attestation", "data.target.epoch", str(1 << 64))
    mutate("attestation", "data.source.root", "0x01")
    mutate("attestation", "data.beacon_block_root", head["root"])
    run("truncated vote JSON", {"attestation.json": b'{"data":'})

    for name in ("sync", "child-sync"):
        for field in ("is_syncing", "is_optimistic", "el_offline"):
            mutate(name, "data." + field)
        mutate(name, "data.sync_distance", "3")
        slot = int(json.loads(originals[name + ".json"])["data"]["head_slot"])
        for delta in (-3, 3):
            mutate(name, "data.head_slot", str(slot + delta))
    for name in ("head", "child"):
        for field in ("execution_optimistic", "data.canonical", "data.root"):
            mutate(name, field)
        for field in ("slot", "proposer_index", "parent_root", "body_root", "state_root"):
            mutate(name, "data.header.message." + field)
    # A stale response can have a valid root and a consistent syncing record.
    run("parent repeated as child", {"child.json": originals["head.json"],
                                     "child-sync.json": originals["sync.json"]})
    mutate("genesis", "data.genesis_validators_root")
    mutate("contract", "data.chain_id")
    run("changed parent state", {"state.ssz": flipped(originals["state.ssz"], 176)})
    run("truncated block", {"block.ssz": block[:-1]})
    for label, pos in (("message offset", 0), ("signature", offset - 1),
                       ("slot", offset), ("proposer", offset + 8),
                       ("parent root", offset + 16), ("state root", offset + 48),
                       ("body offset", offset + 80), ("body", offset + 84)):
        run("changed block " + label, {"block.ssz": flipped(block, pos)})
    rejected = check_fixtures(binary, config, "probe", originals, cases, expected)
    # Exercise real retries against the same verified, signed child. Each
    # later reply must independently match its slot, head, source and target.
    def reply(**fields):
        return json.dumps({"data": {**vote, **fields}}).encode()

    good = reply()
    parent = reply(index="1", beacon_block_root=head["root"])
    older = reply(slot=str(int(vote["slot"]) - 1))
    wrong_epoch = reply(target={**vote["target"], "epoch": str(int(vote["target"]["epoch"]) + 1)})
    bad_target = reply(target={**vote["target"], "root": changed(vote["target"]["root"])})
    sequences = [
        ([parent, good], None),
        ([older, wrong_epoch, good], None),
        ([reply(beacon_block_root=head["root"]), good], None),
        ([parent, older, parent, good], "nonzero payload index"),
        ([parent, bad_target, good], "wrong attestation target root"),
        ([parent, b'{"data":', good], "malformed attestation JSON"),
    ]
    for responses, error in sequences:
        with TemporaryDirectory() as folder:
            path = Path(folder)
            for name, raw in originals.items():
                (path / name).write_bytes(raw)
            for i, raw in enumerate(responses, 1):
                (path / ("attestation.json" if i == 1 else f"attestation-{i}.json")).write_bytes(raw)
            result = subprocess.run([binary, "probe", config, "--fixture", path], capture_output=True,
                                    text=True, timeout=30)
            if error is None:
                ok = result.returncode == 0 and result.stdout.strip() == expected and not result.stderr
            else:
                ok = result.returncode == 1 and not result.stdout and error in result.stderr
            if not ok or "Sanitizer" in result.stderr or "runtime error:" in result.stderr:
                raise AssertionError(f"unexpected retry outcome {result}")
    print(f"Orb unsigned vote probe passed, {rejected} altered fixtures rejected, "
          f"{len(sequences)} retry sequences checked")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
