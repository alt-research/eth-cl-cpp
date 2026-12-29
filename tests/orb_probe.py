#!/usr/bin/env python3
"""Exercise the keyless Orb vote probe against a saved public parent and child."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def flipped(raw, offset):
    result = bytearray(raw)
    result[offset] ^= 1
    return result


def changed(value):
    if isinstance(value, bool):
        return not value
    if value.startswith("0x"):
        return value[:-1] + ("1" if value[-1] == "0" else "0")
    return str(int(value) + 1)


def snapshot(directory):
    # Check the working directory as well as the fixture. A write followed by
    # deletion or restoration should also change directory or file metadata.
    files = {}
    for path in (directory, *directory.rglob("*")):
        stat = path.lstat()
        files[path.relative_to(directory)] = (
            stat.st_ino, stat.st_mode, stat.st_mtime_ns, stat.st_ctime_ns,
            path.read_bytes() if path.is_file() and not path.is_symlink() else None,
        )
    return files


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

    failures = []
    rejected = 0
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        fixture = work / "probe"
        fixture.mkdir()
        for name, raw in originals.items():
            (fixture / name).write_bytes(raw)
        (work / "config.yaml").write_bytes(config.read_bytes())
        command = [binary.resolve(), "probe", "config.yaml", "--fixture", "probe"]

        def run(label, changes=None):
            nonlocal rejected
            changes = changes or {}
            for name, raw in changes.items():
                (fixture / name).write_bytes(raw)
            before = snapshot(work)
            result = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=30)
            if snapshot(work) != before:
                raise AssertionError(f"{label} modified the probe inputs or wrote files")
            for name in changes:
                (fixture / name).write_bytes(originals[name])
            if "Sanitizer" in result.stderr or "runtime error:" in result.stderr:
                raise RuntimeError(f"{label} sanitizer failure: {result.stderr}")
            if not changes:
                if result.returncode or result.stdout.strip() != expected:
                    raise RuntimeError(f"{label} failed: {result.stdout} {result.stderr}")
            elif result.returncode == 0 or "verified unsigned vote" in result.stdout:
                failures.append(label)
            elif result.returncode != 1 or "Orb validator:" not in result.stderr:
                raise RuntimeError(f"{label} exited {result.returncode}: {result.stderr}")
            else:
                rejected += 1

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

        run("original probe")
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
        run("restored probe")
    if failures:
        raise AssertionError("accepted altered responses: " + ", ".join(failures))
    print(f"Orb unsigned vote probe passed, {rejected} altered fixtures rejected")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
