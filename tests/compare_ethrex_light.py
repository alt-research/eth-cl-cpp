#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare complete C++ and Ethrex light client processes on signed Sepolia JSON."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

from ethrex_light import DIGESTS, change, status
from orbit import require
from orbit_siblings import header_root


REVISION = "bf2962772cfb218d11bd0379dc0b3415a99244d0"
WARMUPS = 4


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def json_file(path, obj):
    path.write_text(json.dumps(obj, separators=(",", ":")))
    return path


def inputs(refs, tmp, rounds, advance):
    root = refs / "ethrex/tooling/partial/testdata/sepolia"
    objects = {}
    for key, expected in DIGESTS.items():
        raw = (root / f"{key}.json").read_bytes()
        require(sha256(raw).hexdigest() == expected, f"unexpected Ethrex {key}.json")
        objects[key] = json.loads(raw)

    # Use the same flat config and individual versioned responses in both
    # clients. The first element of the captured range predates the store's
    # committee period. The second teaches the next committee.
    config = json_file(tmp / "config.yaml", {"PRESET_BASE": "mainnet", **objects["spec"]["data"]})
    genesis = objects["genesis"]["data"]["genesis_validators_root"]
    trusted = objects["finalized_header"]["data"]
    start = objects["bootstrap"]["data"]["header"]
    past, full = objects["updates"]
    optimistic, finality = objects["optimistic"], objects["finality_update"]
    latest = finality["data"]["attested_header"]
    require(trusted["header"]["message"] == start["beacon"] and
            header_root(start["beacon"]) == trusted["root"] and
            finality["data"]["finalized_header"] == start and
            past["data"]["next_sync_committee"] == objects["bootstrap"]["data"]["current_sync_committee"],
            "inconsistent trusted checkpoint")
    require([int(h["beacon"]["slot"]) for h in
             (start, optimistic["data"]["attested_header"], latest)] == [11393472, 11393546, 11393552],
            "wrong Sepolia timeline")
    updates = [full, optimistic, finality]
    now = max(int(u["data"]["signature_slot"]) for u in updates) + 1
    anchor, bootstrap = trusted["root"], root / "bootstrap.json"
    if advance:
        # Use the proven earlier committee so the last update must actually
        # move finality. Construct the shared bootstrap outside the timing.
        from ethrex_finality import EARLY, earlier_bootstrap
        earlier = earlier_bootstrap(objects)
        require(int(earlier["data"]["header"]["beacon"]["slot"]) == 11386944,
                "wrong starting slot for finality advance")
        anchor, bootstrap = EARLY, json_file(tmp / "bootstrap.json", earlier)
    prefix = ["--beacon-json", config, genesis, anchor, str(now)]
    packets = [bootstrap, json_file(tmp / "full.json", full),
               *([root / "optimistic.json", root / "finality_update.json"] * rounds)]
    heads = [status("finalized", start), status("optimistic", latest)]
    return prefix, packets, updates, heads


def controls(tmp, binaries, prefix, packets, updates):
    # Only replace the signature, with another genuine signature of the same
    # width. In a multi-round run corrupt the *last* pair of responses.
    signatures = [u["data"]["sync_aggregate"]["sync_committee_signature"] for u in updates]
    require(len(set(signatures)) == 3, "expected distinct sync committee signatures")
    result = {}
    for i, index in enumerate((1, len(packets) - 2, len(packets) - 1)):
        invalid = change(updates[i], "sync_aggregate", "sync_committee_signature", value=signatures[i - 1])
        altered = packets.copy()
        path = json_file(tmp / "altered.json", invalid)
        altered[index] = path
        row = {"position": index, "sha256": digest(path), "outcomes": {}}
        for client, binary in binaries.items():
            proc = subprocess.run([binary, *prefix, *altered], capture_output=True, timeout=30)
            require(proc.returncode == 1 and not proc.stdout and b"bad sync committee signature" in proc.stderr
                    and b"Sanitizer" not in proc.stderr and b"runtime error:" not in proc.stderr,
                    f"{client} signature control at {index}: {proc.returncode}, {proc.stderr[:300]!r}")
            require(digest(path) == row["sha256"], "signature control changed")
            row["outcomes"][client] = "rejected"
        result[packets[index].name] = row
    return result


def measure(launcher, command, expected):
    # wait4 from a small native parent keeps Python's RSS out of the sample.
    # Both clients still pay for process startup, parsing, verification and exit.
    proc = subprocess.run([launcher, *command], capture_output=True, timeout=35)
    require(proc.returncode == 0 and proc.stdout == expected and proc.stderr.count(b"\n") == 1,
            f"{command[0]}: {proc.returncode}, {proc.stdout[:640]!r}, {proc.stderr[:300]!r}")
    elapsed, user, system, peak = map(int, proc.stderr.split())
    require(elapsed > 0 and user + system > 0 and peak > 0, "missing resource measurement")
    user_s, system_s = user / 1e6, system / 1e6
    return dict(seconds=elapsed / 1e9, cpu_s=user_s + system_s, user_s=user_s, system_s=system_s,
                peak_bytes=peak * 1024, output=sha256(proc.stdout).hexdigest())


def run(args, tmp):
    reference = args.reference_label
    binaries = {"cpp": args.cpp.resolve(strict=True), reference: args.reference.resolve(strict=True)}
    hashes = {k: digest(p) for k, p in binaries.items()}
    launcher = args.launcher.resolve(strict=True)
    launcher_digest = digest(launcher)
    require(hashes["cpp"] != hashes[reference], "expected distinct light executables")
    prefix, packets, updates, heads = inputs(args.refs, tmp, args.rounds, args.advance)
    expected = ("\n".join(heads) + "\n").encode()
    paths = [prefix[1], *dict.fromkeys(packets)]
    checksums = {p.name: digest(p) for p in paths}
    commands = {key: list(map(str, [path, *prefix, *packets])) for key, path in binaries.items()}
    negatives = controls(tmp, binaries, prefix, packets, updates)
    print(json.dumps(dict(platform=platform.platform(), cpus=sorted(os.sched_getaffinity(0)),
                          binaries=hashes, launcher=launcher_digest, measurement="native_wait4",
                          ethrex_commit=REVISION, config=checksums["config.yaml"],
                          genesis=prefix[2], anchor=prefix[3], current_slot=int(prefix[4]),
                          inputs=checksums, packets=[p.name for p in packets], rounds=args.rounds,
                          heads=heads, expected=sha256(expected).hexdigest(), controls=negatives,
                          warmups=WARMUPS, pairs=args.pairs)), flush=True)
    results = {key: [] for key in binaries}
    for pair in range(1 - WARMUPS, args.pairs + 1):
        for key in list(binaries)[::1 if pair % 2 else -1]:
            row = measure(launcher, commands[key], expected)
            if pair > 0:
                results[key].append(row)
                print(json.dumps(dict(pair=pair, client=key, **row)), flush=True)
    require(launcher_digest == digest(launcher) and checksums == {p.name: digest(p) for p in paths} and
            hashes == {k: digest(p) for k, p in binaries.items()}, "changed inputs or executables")
    summary = {}
    for metric in ("seconds", "cpu_s", "peak_bytes"):
        cpp, other = [[r[metric] for r in rows] for rows in results.values()]
        summary[metric] = {"cpp": median(cpp), reference: median(other),
                           reference + "_over_cpp": median(other) / median(cpp),
                           "cpp_lower": sum(a < b for a, b in zip(cpp, other)),
                           "tied": sum(a == b for a, b in zip(cpp, other))}
    print(json.dumps(dict(medians=summary)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cpp", "reference", "refs"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--reference-label", choices=("ethrex", "compact", "packed", "size", "stdio", "affinity", "bootstrap", "borrow", "ungrouped", "grouped"),
                        default="ethrex", help="label the second executable when comparing C++ builds")
    parser.add_argument("--launcher", type=Path, required=True, help="compiled tests/measure_child.c")
    parser.add_argument("--pairs", type=int, default=24)
    parser.add_argument("--advance", action="store_true",
                        help="start at slot 11386944 and advance finality to 11393472")
    parser.add_argument("--rounds", type=int, default=1,
                        help="repeat the signed optimistic and finality updates in each process")
    args = parser.parse_args()
    if platform.system() != "Linux" or len(os.sched_getaffinity(0)) not in (1, 8):
        parser.error("use taskset to select one or eight Linux CPUs for both clients")
    if args.pairs < 20 or args.pairs % 2 or not 1 <= args.rounds <= 64:
        parser.error("use an even number of at least 20 pairs and 1..64 rounds")
    with TemporaryDirectory() as work:
        run(args, Path(work))
