#!/usr/bin/env python3
"""Verify the read-only Orbit duty audit against a saved public checkpoint.

Only public fixture files are copied. This test never requests keys,
creates a signing backend, or talks to a beacon node.
"""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def changed(value):
    if isinstance(value, bool):
        return not value
    if value.startswith("0x"):
        return value[:-1] + ("1" if value[-1] == "0" else "0")
    return str(int(value) + 1)


def main(binary, config, source):
    names = ("head", "duties", "genesis", "sync", "contract", "committees", "proposers")
    originals = {f"{key}.json": (source / f"{key}.json").read_bytes() for key in names}
    originals["state.ssz"] = (source / "state.ssz").read_bytes()
    documents = {key: json.loads(originals[f"{key}.json"]) for key in names}
    if not documents["duties"]["data"]:
        raise ValueError("The audit fixture needs at least one attester in the first 128 validators")
    failures = []
    rejected = 0
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for name, raw in originals.items():
            (directory / name).write_bytes(raw)
        command = [binary.resolve(), "audit", config.resolve(), "--fixture", directory]

        def run():
            result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            if result.returncode < 0 or "Sanitizer" in result.stderr or "runtime error:" in result.stderr:
                raise RuntimeError(f"audit process failed unexpectedly: {result.stderr}")
            return result

        def valid():
            result = run()
            if result.returncode:
                raise RuntimeError(f"original fixture failed: {result.stdout} {result.stderr}")

        def check(label, name, raw):
            nonlocal rejected
            path = directory / name
            path.write_bytes(raw)
            result = run()
            path.write_bytes(originals[name])
            if result.returncode == 0:
                failures.append(label)
            else:
                rejected += 1

        def mutate(key, path, replacement=None):
            obj = copy.deepcopy(documents[key])
            x = obj
            for step in path[:-1]:
                x = x[step]
            field = path[-1]
            x[field] = changed(x[field]) if replacement is None else replacement
            label = ".".join(map(str, [key, *path]))
            check(label, key + ".json", json.dumps(obj).encode())

        valid()
        for key, fields in [
            ("genesis", ["genesis_time", "genesis_validators_root", "genesis_fork_version"]),
            ("contract", ["address", "chain_id"]),
            ("sync", ["is_syncing", "is_optimistic", "el_offline"]),
            ("head", ["canonical", "root"]),
        ]:
            for field in fields:
                mutate(key, ["data", field])
        sync_slot = int(documents["sync"]["data"]["head_slot"])
        mutate("sync", ["data", "head_slot"], str(sync_slot + 128))
        mutate("sync", ["data", "sync_distance"], "128")
        mutate("head", ["execution_optimistic"])
        for field in ["slot", "proposer_index", "parent_root", "body_root", "state_root"]:
            mutate("head", ["data", "header", "message", field])
        for name in ("committees", "proposers"):
            mutate(name, ["execution_optimistic"])
            mutate(name, ["data", 0, "slot"])
            rows = documents[name]["data"]
            mutate(name, ["data"], rows[:-1])
            mutate(name, ["data"], rows[:-1] + [rows[0]])
        mutate("proposers", ["dependent_root"])
        mutate("proposers", ["data", 0, "pubkey"])
        mutate("proposers", ["data", 0, "validator_index"])
        mutate("committees", ["data", 0, "index"])
        mutate("committees", ["data", 0, "validators", 0])
        mutate("committees", ["data", 0, "validators"], [])
        mutate("duties", ["execution_optimistic"])
        mutate("duties", ["dependent_root"])
        for field in ["pubkey", "validator_index", "committee_index", "committee_length",
                      "committees_at_slot", "validator_committee_index", "slot"]:
            mutate("duties", ["data", 0, field])
        rows = documents["duties"]["data"]
        mutate("duties", ["data"], [])
        mutate("duties", ["data"], [*rows, rows[0]])
        mutate("duties", ["data", 0, "validator_index"], "18446744073709551616")
        check("invalid duties JSON", "duties.json", b'{"data":')
        # Alter a fixed-section byte with no effect on SSZ layout. This
        # requires recomputing the state root, even for a well-formed state.
        state = bytearray(originals["state.ssz"])
        state[176] ^= 1
        check("changed historical block root", "state.ssz", state)
        check("truncated state", "state.ssz", originals["state.ssz"][:-1])
        valid()
        if any((directory / name).read_bytes() != raw for name, raw in originals.items()):
            raise RuntimeError("the audit modified a fixture")
        if {p.name for p in directory.iterdir()} != set(originals):
            raise RuntimeError("the audit wrote additional files")
    if failures:
        raise AssertionError("accepted altered responses: " + ", ".join(failures))
    print(f"Orbit duty audit passed, {rejected} altered fixtures rejected")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
