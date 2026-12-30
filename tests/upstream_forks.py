#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare native fork handling with pinned Ethrex, Lodestar, Grandine and Rattle fixtures."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess

from upstream_extra import pinned, require

SOURCES = {
    "ethrex": ("ethrex/tooling/partial/src/light_client/sync.rs",
               "f4c150272463b07533b9ce2ccc6ecc07f55cc33a654417864044e9c02ecaa959"),
    "sepolia": ("ethrex/tooling/partial/testdata/sepolia/spec.json",
                "8271570b007c08223657f334ab8fa844be2637662075f9e219026c542af55069"),
    "lodestar": ("lodestar/src/config/beacon_config_test.zig",
                 "051a4b9f45c6fdc90de191f697510e04ac9c9a60b4aa8f450f56dbbda5ad020c"),
    "mainnet": ("lodestar/src/config/networks/mainnet.zig",
                "9e4858b69081e3b6d9335f5359b23d7a193d09a380f8906b5754255bd3a8a6ef"),
    "indices": ("lodestar/src/constants/root.zig",
                "f8e9333ecc95ec958fac3da6b5a529f26803dc663743609b507be622803fbe6d"),
    "grandine": ("grandine/helper_functions/src/accessors.rs",
                 "4601b70d136330c6836b124ace1cf0457a5b3a2b18eaa53d8f6b4af0122b72ef"),
    "minimal": ("grandine/helper_functions/src/misc.rs",
                "fd4d74c70227b94607ae55db1b61f6d7e64841adec8ae2146aa54467d5b13d49"),
    "rattle": ("rattle/crates/config/src/tests.rs",
               "03063962ca6fc5df172ceb7665e5f6e550247d410079e54d2bfa559216b0dc8e"),
}
FAR = 2**64 - 1
ZERO = "0x" + "00" * 32
FORKS = "phase0 altair bellatrix capella deneb electra fulu gloas".split()


def array(text):
    return "0x" + bytes(int(v.strip(), 0) for v in text.split(",")).hex()


def rust(src, function):
    start = re.search(r"^( *)[^\n]*?fn " + function + r"\(\)", src, re.MULTILINE)
    return src[start.end():].split("\n" + start[1] + "}", 1)[0]


def indices(src):
    def constants(name):
        return {k: int(v) for k, v in re.findall(
            r"const (\w+_GINDEX\w*)(?:: u64)? = (\d+);", src[name])}

    ethrex = constants("ethrex")
    lodestar = constants("indices")
    require(len(ethrex) == 11 and len(lodestar) == 10 and lodestar.items() <= ethrex.items(),
            "light client constants disagree")
    for fork in FORKS[1:]:
        suffix = "_GLOAS" if fork == "gloas" else "_ELECTRA" if fork in ("electra", "fulu") else ""
        fields = ["FINALIZED_ROOT", "CURRENT_SYNC_COMMITTEE", "NEXT_SYNC_COMMITTEE"]
        expected = [ethrex[field + "_GINDEX" + suffix] for field in fields]
        if fork not in ("altair", "bellatrix"):
            key = "EXECUTION_BLOCK_HASH_GINDEX_GLOAS" if fork == "gloas" else "EXECUTION_PAYLOAD_GINDEX"
            expected.append(ethrex[key])
        yield "Proofs", dict(op="indices", fork=fork), expected


def fork_data(version, genesis):
    return sha256(bytes.fromhex(version[2:]) + bytes(28) + bytes.fromhex(genesis[2:])).digest()


def digests(network, genesis, schedule, config, blobs):
    # Include the neighboring epochs of each actual fork or blob limit change.
    starts = {epoch for epoch, _, _ in schedule} | {epoch for epoch, _ in blobs}
    epochs = {0, FAR - 1} | {n + d for n in starts if n for d in (-1, 0, 1)}
    for epoch in sorted(epochs):
        _, name, version = max(row for row in schedule if row[0] <= epoch)
        digest = fork_data(version, genesis)[:4]
        if name in ("fulu", "gloas"):
            parameters = max(row for row in blobs if row[0] <= epoch)
            mask = sha256(struct.pack("<QQ", *parameters)).digest()
            digest = bytes(a ^ b for a, b in zip(digest, mask))
        row = dict(op="digest", epoch=epoch, genesis=genesis, config=json.dumps(config))
        yield network, row, [name, version, "0x" + digest.hex()]


def sepolia(src):
    spec = json.loads(src["sepolia"])["data"]
    config = {k: v for k, v in spec.items() if k.endswith(("_FORK_EPOCH", "_FORK_VERSION"))}
    config["PRESET_BASE"] = "mainnet"
    test = rust(src["ethrex"], "fork_version_follows_the_schedule")
    for at, version in re.findall(r"spec\.fork_version\(([^)]+)\), \[([^]]+)\]", test):
        row = dict(op="version", epoch=FAR if at == "u64::MAX" else int(at), config=json.dumps(config))
        if at == "u64::MAX":
            require(array(version) == config["GLOAS_FORK_VERSION"], "unexpected Ethrex sentinel answer")
            yield "Sentinel", row, {"invalid": "unsupported fork activated"}
        else:
            yield "Ethrex", row, array(version)
    # Derive the reference timeline separately from the Rust test, not the input JSON.
    text = rust(src["ethrex"], "sepolia")
    genesis = re.search(r'genesis_validators_root:\s*"(0x\w+)"', text)[1]
    forks = re.findall(r"\((\d+), \[([^]]+)\]\)", text)
    require(len(forks) == len(FORKS), "wrong Sepolia fork count")
    timeline = [(int(at), name, array(v)) for name, (at, v) in zip(FORKS, forks)]
    # This capture omits BLOB_SCHEDULE. Use its effective Electra baseline only.
    yield from digests("Sepolia", genesis, timeline, config, [(timeline[5][0], 9)])


def domain(purpose, genesis, previous, current, transition, epoch):
    return dict(op="domain", purpose=purpose, genesis=genesis, previous=previous,
                current=current, transition=transition, epoch=epoch)


def grandine(src):
    test = rust(src["minimal"], "test_compute_domain")
    version, expected = re.findall(r'hex!\("(\w+)"\)', test)
    row = domain("attester", ZERO, "0x" + version, "0x" + version, 0, 0)
    yield "Grandine", row, "0x" + expected

    test = rust(src["grandine"], "test_get_domain_from_fork_info_at_the_fork_boundary")
    versions = {k: array(v) for k, v in re.findall(r"(\w+_version): Version::from\(\[([^]]+)\]", test)}
    genesis = "0x" + (bytes([int(re.search(r"repeat_byte\((\d+)\)", test)[1])]) * 32).hex()
    transition = int(re.search(r"epoch: (\d+)", test)[1])
    for epoch, field in re.findall(r"domain_at\((\d+)\), expected\(fork\.(\w+)\)", test):
        row = domain("attester", genesis, versions["previous_version"], versions["current_version"],
                     transition, int(epoch))
        yield "Grandine boundary", row, "0x01000000" + fork_data(versions[field], genesis)[:28].hex()


def lodestar(src):
    tests, text = src["lodestar"], src["mainnet"]
    genesis = re.search(r'genesis_validators_root = b\(32, "(0x\w+)"', text)[1]
    versions = dict(re.findall(r'\.(\w+_FORK_VERSION) = b\(4, "(0x\w+)"', text))
    epochs = {k: int(v) for k, v in re.findall(r"\.(\w+_FORK_EPOCH) = (\d+)", text)}
    config = dict(versions, **epochs, PRESET_BASE="mainnet")
    timeline = [(0, "phase0", versions["GENESIS_FORK_VERSION"])]
    timeline.extend((epochs[f.upper() + "_FORK_EPOCH"], f, versions[f.upper() + "_FORK_VERSION"])
                    for f in FORKS[1:])
    blobs = [(int(a), int(b)) for a, b in re.findall(
        r"\.EPOCH = (\d+),\s+\.MAX_BLOBS_PER_BLOCK = (\d+)", text)]
    config["BLOB_SCHEDULE"] = [dict(EPOCH=a, MAX_BLOBS_PER_BLOCK=b) for a, b in blobs]
    baseline = int(re.search(r"\.MAX_BLOBS_PER_BLOCK_ELECTRA = (\d+)", text)[1])
    blobs.append((epochs["ELECTRA_FORK_EPOCH"], baseline))
    yield from digests("Mainnet", genesis, timeline, config, blobs)

    for purpose, expected in re.findall(r'const (exit|attester)_domain = b\(32, "(0x\w+)"', tests):
        at = epochs["ALTAIR_FORK_EPOCH"]
        row = domain(purpose, genesis, versions["GENESIS_FORK_VERSION"],
                     versions["ALTAIR_FORK_VERSION"], at, at)
        yield "Lodestar", row, expected
    test = tests.split('test "computeDomain - mainnet deposit domain vector"')[1].split("\n}")[0]
    expected = re.search(r'hexToBytes\(&expected, "(\w+)"', test)[1]
    yield "Lodestar", domain("deposit", ZERO, "0x00000000", "0x00000000", 0, 0), "0x" + expected

    test = tests.split('test "Heze fork activation and domains"')[1].split("\n}")[0]
    at = int(re.search(r"\.HEZE_FORK_EPOCH = (\d+)", test)[1])
    root = "0x" + (bytes([int(re.search(r"@splat\((\d+)\)", test)[1])]) * 32).hex()
    before, after = versions["GLOAS_FORK_VERSION"], versions["HEZE_FORK_VERSION"]
    for epoch, version in ((at - 1, before), (at, after), (FAR, after)):
        row = domain("attester", root, before, after, at, epoch)
        yield "Heze boundary", row, "0x01000000" + fork_data(version, root)[:28].hex()

    test = tests.split('test "blob parameters select latest active entry')[1].split("\n}")[0]
    for key, value in re.findall(r"chain\.(\w+_FORK_EPOCH) = (\d+);", test):
        config[key] = int(value)
    config["BLOB_SCHEDULE"] = [dict(EPOCH=int(a), MAX_BLOBS_PER_BLOCK=int(b)) for a, b in
                               re.findall(r"\.EPOCH = (\d+), \.MAX_BLOBS_PER_BLOCK = (\d+)", test)]
    for at, since, count in re.findall(r"\.epoch = (\d+), \.from = (\d+), \.count = (\d+)", test):
        row = dict(op="blobs", config=json.dumps(config), epoch=int(at))
        yield "Lodestar", row, [int(since), int(count), int(count)]


def number(value):
    if value[0].isdigit():
        return int(value)
    return {"u64::MAX": FAR, "u64::MAX - 1": FAR - 1, "never": FAR}[value]


def rattle(src):
    # Rust continuations remove the newline and leading whitespace.
    text = re.sub(r"\\\n\s*", "", src["rattle"])
    test = rust(text, "a_fork_that_the_file_does_not_plan")
    original = json.loads(re.search(r'let text = (".*");', test)[1])
    extra = json.loads(re.search(r'format!\(("\{text\}[^"]+")', test)[1]).replace("{text}", "")
    for which, value, fork in re.findall(r"(spec|planned)\.fork_at\(([^)]+)\), Fork::(\w+)", test):
        row = dict(op="fork", config=original + (extra if which == "planned" else ""), epoch=number(value))
        yield "Rattle fork", row, fork.lower()

    test = rust(text, "the_pause_of_attester_slashings")
    networks = dict(re.findall(r'let (\w+) = (".*");', test))
    overrides = re.search(r"for told in \[([^]]+)\]", test)[1].split(", ")
    for network, value in re.findall(r"\((\w+), ([\d_]+|u64::MAX)\),", test):
        config = "PRESET_BASE: 'mainnet'\n" + json.loads(networks[network])
        yield "Rattle pause", dict(op="pause", config=config), number(value)
        for override in overrides:
            extra = f"ATTESTER_SLASHINGS_DISABLED_EPOCH: {number(override)}\n"
            yield "Rattle pause", dict(op="pause", config=config + extra), number(override)
    minimal = json.loads(re.search(r'let minimal = read\(b(".*")\)', test)[1])
    yield "Rattle pause", dict(op="pause", config=minimal), FAR

    base = json.loads(re.search(r'const TO_ELECTRA: &str = (".*");', text)[1])
    test = rust(text, "schedules")
    base += re.search(r'\{TO_ELECTRA\}(.*)\{name\}', test)[1].replace("\\n", "\n")

    def schedule(entries, gas=False):
        field = "GAS_LIMIT" if gas else "MAX_BLOBS_PER_BLOCK"
        config = base + ("GAS_LIMIT_SCHEDULE:\n" if gas else "BLOB_SCHEDULE:\n")
        for at, value in re.findall(r"\((\w+), (\d+)\)", entries):
            config += f"  - EPOCH: {number(at)}\n    {field}: {value}\n"
        return config

    config = schedule(re.search(r"let spec = blobs\(&\[([^]]+)\]", test)[1])
    for at, since, count in re.findall(r"blob_parameters\((\d+)\), \((\d+), (\d+)\)", test):
        row = dict(op="blobs", config=config, epoch=int(at))
        yield "Rattle blobs", row, [int(since), int(count), int(count)]
    for entries, reason in re.findall(r'\(blobs\(&\[([^]]+)\]\), "([^"]+)"\)', test):
        msg = {"4097 blobs": "blob limit exceeds commitment capacity",
               "epoch 5 has two": "duplicate schedule epoch"}[reason]
        yield "Rattle blobs", dict(op="blobs", config=schedule(entries), epoch=5), {"invalid": msg}

    config = schedule(re.search(r"let spec = gas\(&\[([^]]+)\]", test)[1], gas=True)
    for at, limit in re.findall(r"scheduled_gas_limit\((\d+)\), (?:Some\((\d+)\)|None)", test):
        yield "Rattle gas", dict(op="gas", config=config, epoch=int(at)), int(limit) if limit else None
    duplicate = re.search(r"let twice = gas\(&\[([^]]+)\]", test)[1]
    row = dict(op="gas", config=schedule(duplicate, gas=True), epoch=5)
    yield "Rattle gas", row, {"invalid": "duplicate schedule epoch"}


def run(binary, refs):
    src = {name: pinned(refs / path, digest) for name, (path, digest) in SOURCES.items()}
    cases = [case for generate in (indices, sepolia, grandine, lodestar, rattle) for case in generate(src)]
    counts = Counter(group for group, *_ in cases)
    require(counts == {"Proofs": 7, "Ethrex": 4, "Sentinel": 1, "Sepolia": 23,
                       "Grandine": 1, "Grandine boundary": 2, "Mainnet": 29,
                       "Lodestar": 8, "Heze boundary": 3, "Rattle fork": 5,
                       "Rattle pause": 13, "Rattle blobs": 4, "Rattle gas": 3},
            f"incomplete fork fixture inventory {counts}")
    inputs = [json.dumps(row, sort_keys=True) for _, row, _ in cases]
    require(len(set(inputs)) == len(cases), "duplicate fork fixture input")
    batch = "\n".join(inputs) + "\n"
    result = subprocess.run([binary], input=batch, text=True, capture_output=True, timeout=30)
    require(result.returncode == 0 and not result.stderr, f"fork adapter failed {result.stderr[:300]}")
    output = result.stdout.splitlines()
    require(len(output) == len(cases), "wrong number of fork results")
    for (group, row, expected), line in zip(cases, output):
        require(json.loads(line) == expected, f"{group} {str(row)[:170]}: {line[:200]} != {expected}")
    print("Matched 4 Ethrex, 8 Lodestar, 1 Grandine and 25 Rattle fixture rows.")
    print("Checked 7 fork layouts against client constants, 52 derived digests and 5 derived domains.")
    print("Confirmed one difference at u64::MAX. Ethrex returns Gloas and C++ rejects the sentinel.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-files", action="store_true", help="print relative fixture paths and exit")
    parser.add_argument("binary", type=Path, nargs="?")
    parser.add_argument("refs", type=Path, nargs="?")
    args = parser.parse_args()
    if args.list_files:
        for path, _ in SOURCES.values():
            print(path)
    elif args.binary and args.refs:
        run(args.binary, args.refs)
    else:
        parser.error("supply binary and refs, or use --list-files")
