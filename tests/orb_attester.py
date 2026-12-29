#!/usr/bin/env python3
"""Verify the read-only Orbit duty audit against a saved public checkpoint.

Only public fixture files are copied. This test never requests keys,
creates a signing backend, or talks to a beacon node.
"""
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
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


def snapshot(directory):
    # Check the working directory as well as the fixture. A write followed by
    # deletion or restoration should also change directory or file metadata.
    files = {}
    for path in (directory, *directory.rglob("*")):
        stat = path.lstat()
        files[path.relative_to(directory)] = (
            stat.st_ino, stat.st_mode, stat.st_mtime_ns, stat.st_ctime_ns,
            stat.st_size,
        )
    return files


def check_fixtures(binary, config, mode, originals, cases, expected=None):
    # Each worker reuses its own copies, never the source or another worker's
    # files. Check each altered input in a fresh process with the regular CLI.
    jobs = int(os.environ.get("ORB_TEST_JOBS", min(6, max(1, (os.cpu_count() or 1) // 2))))
    command = [binary.resolve(), mode, "config.yaml", "--fixture", mode]
    settings = config.read_bytes()

    def group(batch):
        failures = []
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            fixture = work / mode
            fixture.mkdir()
            for name, raw in originals.items():
                (fixture / name).write_bytes(raw)
            (work / "config.yaml").write_bytes(settings)
            for label, changes in batch:
                for name, raw in changes.items():
                    (fixture / name).write_bytes(raw)
                before = snapshot(work)
                result = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=30)
                if snapshot(work) != before:
                    raise AssertionError(f"{label} modified the {mode} inputs or wrote files")
                # Compare directly against the bytes written, avoiding a second
                # 10 MiB snapshot of the same parent before every process.
                if ((work / "config.yaml").read_bytes() != settings or
                        any((fixture / name).read_bytes() != changes.get(name, raw)
                            for name, raw in originals.items())):
                    raise AssertionError(f"{label} changed fixture content")
                for name in changes:
                    (fixture / name).write_bytes(originals[name])
                if "Sanitizer" in result.stderr or "runtime error:" in result.stderr:
                    raise RuntimeError(f"{label} sanitizer failure: {result.stderr}")
                if not changes:
                    if result.returncode or (expected is not None and result.stdout.strip() != expected):
                        raise RuntimeError(f"{label} failed: {result.stdout} {result.stderr}")
                elif result.returncode == 0 or "verified unsigned vote" in result.stdout:
                    failures.append(label)
                elif result.returncode != 1 or "Orb validator:" not in result.stderr:
                    raise RuntimeError(f"{label} exited {result.returncode}: {result.stderr}")

            if {f.name: f.read_bytes() for f in fixture.iterdir()} != originals:
                raise AssertionError(f"{mode} fixtures were not restored")
        return failures

    if jobs < 1:
        raise ValueError("ORB_TEST_JOBS must be positive")
    jobs = min(jobs, len(cases))
    group([("original " + mode, {})])
    batches = [cases[i::jobs] for i in range(jobs)]
    batches[-1].append(("restored " + mode, {}))
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        failures = [name for rejected in pool.map(group, batches) for name in rejected]
    if failures:
        raise AssertionError("accepted altered responses: " + ", ".join(failures))
    return len(cases)


def main(binary, config, source):
    names = ("head", "duties", "genesis", "sync", "contract", "committees", "proposers")
    originals = {f"{key}.json": (source / f"{key}.json").read_bytes() for key in names}
    originals["state.ssz"] = (source / "state.ssz").read_bytes()
    documents = {key: json.loads(originals[f"{key}.json"]) for key in names}
    if not documents["duties"]["data"]:
        raise ValueError("The audit fixture needs at least one attester in the first 128 validators")
    cases = []

    def check(label, name, raw):
        cases.append((label, {name: raw}))

    def mutate(key, path, replacement=None):
        obj = copy.deepcopy(documents[key])
        x = obj
        for step in path[:-1]:
            x = x[step]
        field = path[-1]
        x[field] = changed(x[field]) if replacement is None else replacement
        label = ".".join(map(str, [key, *path]))
        check(label, key + ".json", json.dumps(obj).encode())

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
    rejected = check_fixtures(binary, config, "audit", originals, cases)
    print(f"Orbit duty audit passed, {rejected} altered fixtures rejected")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
