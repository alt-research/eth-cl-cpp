#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build just the requested runners and run selected checks on every edit."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ("minimal/izar/operations/block_header", "minimal/izar/operations/attestation",
         "minimal/izar/networking/gossip_beacon_block")
GROUPS = {"unit", "journal", "attestation", "orb-watch", "xmss", "keystore", "deposit", "reqresp", "peers",
          "changed", "signing", "ptc-sign", "orb-observe", "api-inventory", "enr", "engine",
          "peer-directory", "peer-cli", "discovery", "discovery-geth", "libp2p", "gossipsub",
          "rest-preferences", "rest-operation-pool", "follow-finality", "ethrex"}
BRANCH = {"fork_choice", "fork_choice_compliance", "fast_confirmation", "sync"}


def plan(args):
    targets, checks = set(), []
    if "changed" in args.selectors and any(name in GROUPS - {"changed"} for name in args.selectors):
        raise ValueError("run changed separately from the uncached standalone test groups")
    build = "build" if args.release else "build-dev"
    if args.orb_cache and "peers" not in args.selectors:
        raise ValueError("--orb-cache requires the peers selector")
    if args.ethrex_refs and "ethrex" not in args.selectors:
        raise ValueError("--ethrex-refs requires the ethrex selector")
    if args.execution and "engine" not in args.selectors:
        raise ValueError("--execution requires the engine selector")
    if args.mainnet and "engine" not in args.selectors:
        raise ValueError("--mainnet requires the engine selector")
    if args.execution and not (args.execution.is_file() and os.access(args.execution, os.X_OK)):
        raise ValueError(f"expected an executable file: {args.execution}")
    if args.mainnet and not args.mainnet.is_dir():
        raise ValueError(f"missing mainnet capture directory: {args.mainnet}")
    for name in dict.fromkeys(args.selectors or SMOKE):
        if name == "ethrex":
            refs = args.ethrex_refs or Path(os.environ.get("UPSTREAM_EXTRA_REFS", "../eth-cl-refs"))
            capture = refs / "ethrex/tooling/partial/testdata/sepolia"
            if not (capture / "bootstrap.json").is_file():
                raise ValueError(f"missing Ethrex Sepolia capture: {capture}")
            binary = f"{build}/light"
            targets.add(binary)
            for case in ("http", "finality", "light", "stream"):
                checks.append((sys.executable, "-B", f"tests/ethrex_{case}.py", binary, str(refs)))
            continue
        if name == "engine":
            if not args.devnet.is_dir():
                raise ValueError(f"missing Engine capture directory: {args.devnet}")
            binary = f"{build}/beacon"
            targets.add(binary)
            options = []
            for flag, path in (("--execution", args.execution), ("--mainnet", args.mainnet)):
                if path:
                    options.extend((flag, str(path)))
            checks.append((sys.executable, "-B", "tests/engine_checkpoint.py",
                           binary, str(args.devnet), *options))
            checks.append((sys.executable, "-B", "tests/network.py", binary, str(args.devnet)))
            continue
        if name == "follow-finality":
            if not (args.devnet / "states/start.ssz").is_file():
                raise ValueError(f"missing Fulu and Gloas capture: {args.devnet}")
            targets.update((f"{build}/beacon", f"{build}/beacon-rest", f"{build}/range-sync"))
            checks.append((sys.executable, "-B", "tests/follow_finality.py", build, str(args.devnet),
                           "--range-sync", f"{build}/range-sync"))
            checks.append((sys.executable, "-B", "tests/range_finality.py", build, str(args.devnet)))
            continue
        if name in ("rest-preferences", "rest-operation-pool"):
            if not (args.vectors / "minimal").is_dir():
                raise ValueError(f"missing minimal vectors: {args.vectors}")
            binary = f"{build}/beacon-rest"
            targets.add(binary)
            script = "tests/" + name.replace("-", "_") + ".py"
            checks.append((sys.executable, "-B", script, binary, str(args.vectors)))
            if name == "rest-operation-pool":
                targets.add(f"{build}/beacon")
                checks.append((sys.executable, "-B", "tests/rest_evidence_pool.py", build,
                               str(args.vectors)))
                checks.append((sys.executable, "-B", "tests/rest_payload_attestation.py", build,
                               str(args.vectors)))
                checks.append((sys.executable, "-B", "tests/rest_attestations.py", build,
                               str(args.vectors)))
                checks.append((sys.executable, "-B", "tests/rest_sync_contribution.py", build,
                               str(args.vectors)))
                checks.append((sys.executable, "-B", "tests/rest_selections.py", build,
                               "--vectors", str(args.vectors)))
            continue
        if name == "peers":
            captures = [args.devnet] + ([args.orb_cache] if args.orb_cache else [])
            for path in captures:
                if not path.is_dir():
                    raise ValueError(f"missing peer capture directory: {path}")
            for runner in ("archive-req-test", "range-sync-test"):
                binary = f"{build}/{runner}"
                targets.add(binary)
                checks.append((binary, *map(str, captures)))
            continue
        if name in GROUPS:
            targets.add("test-" + name)
            continue
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or len(path.parts) < 3:
            raise ValueError("use a relative preset/fork/suite path or a test group: " + name)
        if path.parts[0] not in ("mainnet", "minimal", "general"):
            raise ValueError("expected minimal, mainnet or general: " + name)
        if not (args.vectors / path).is_dir():
            raise ValueError("missing fixture directory: " + str(args.vectors / path))
        suite = path.parts[2]
        handler = path.parts[3] if len(path.parts) > 3 else ""
        branches = suite in BRANCH or (suite == "networking" and handler.startswith("gossip_")) or (
            suite == "light_client" and handler == "data_collection")
        if not handler and suite in ("networking", "light_client"):
            raise ValueError("choose a specific handler for " + name)
        binary = f"{build}/" + ("branches" if branches else "conformance")
        targets.add(binary)
        checks.append((binary, str(args.vectors), str(path)))
    return ["make", "-sj" + str(args.jobs), "DEV=" + str(int(not args.release)),
            "BUILD=" + build, *sorted(targets)], checks


def run_case(command):
    proc = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    label = Path(command[0]).name if command[0].endswith("-test") else command[-1]
    if command[0] == sys.executable:
        label = Path(command[2]).stem
    print(label, proc.stdout.strip(), flush=True)
    return proc.returncode


def run(args):
    start = time.monotonic()
    make, checks = plan(args)
    status = subprocess.run(make).returncode
    if status == 0 and checks:
        with ThreadPoolExecutor(min(args.jobs, len(checks))) as pool:
            statuses = list(pool.map(run_case, checks))
            status = int(any(statuses))
    print("FAILED" if status else "OK", f"{time.monotonic() - start:.3f}s", flush=True)
    return status


def sources():
    files = [ROOT / "Makefile"]
    for base in ("include", "src", "tests", "tools"):
        files.extend((ROOT / base).rglob("*"))
    return {p: p.stat().st_mtime_ns for p in files if p.is_file() and
            p.suffix in ("", ".mk", ".cpp", ".hpp", ".inc", ".sh", ".py")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("selectors", nargs="*", help="fixture paths or " + ", ".join(sorted(GROUPS)))
    parser.add_argument("-j", "--jobs", type=int, default=min(os.cpu_count() or 4, 8))
    parser.add_argument("--release", action="store_true", help="use the optimized release build")
    parser.add_argument("--watch", action="store_true", help="recheck when local source files change")
    parser.add_argument("--vectors", type=Path,
                        default=Path(os.environ.get("CL_VECTORS", "../eth-cl-refs/vectors/tests")))
    parser.add_argument("--devnet", type=Path, default=Path("../eth-cl-refs/devnet"),
                        help="saved Fulu and Gloas inputs for peers, engine or follow-finality")
    parser.add_argument("--execution", type=Path, help="eth-cpp binary for the disposable engine test")
    parser.add_argument("--mainnet", type=Path, help="slot 15976032 capture for the engine test")
    parser.add_argument("--orb-cache", type=Path, help="also run peers against the signed Orb prefix")
    parser.add_argument("--ethrex-refs", type=Path, help="parent directory of the pinned ethrex checkout")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("jobs must be positive")
    args.vectors = args.vectors.resolve()
    args.devnet = args.devnet.resolve()
    if args.ethrex_refs:
        args.ethrex_refs = args.ethrex_refs.resolve()
    if args.execution:
        args.execution = args.execution.resolve()
    if args.mainnet:
        args.mainnet = args.mainnet.resolve()
    if args.orb_cache:
        args.orb_cache = args.orb_cache.resolve()
    os.chdir(ROOT)
    last = None
    try:
        while True:
            current = sources() if args.watch else {}
            if current != last:
                last = current
                result = run(args)
                if not args.watch:
                    return result
            time.sleep(0.25)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
