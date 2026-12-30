# SPDX-License-Identifier: GPL-3.0-only
"""Development-only pass records for check-orb.py. No build directory scans."""
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
STORE = ".orb-passes-v1.json"
COLUMN_VECTORS = ("column_responder", "build_columns", "availability", "recover_columns", "column_subset")
FULU_COLUMNS = {
    "range_fulu_columns": ("beacon", "range-sync"),
    "serve_fulu_columns": ("beacon", "range-sync"),
    "rest_fulu_columns": ("beacon", "beacon-rest"),
    "follow_fulu_columns": ("beacon",),
    "follow_peers": ("beacon", "beacon-rest"),
    "rest_follow": ("beacon", "beacon-rest"),
    "branch_fork_columns": ("beacon", "beacon-forks"),
}
EXTENDED_COLUMNS = ("parent", "block", "envelope", "columns", "parent-envelope", "parent-columns")
COLUMN_FILES = {
    "column_sync": ("parent", "block", "envelope", "first", "second", "blobs", "columns"),
    "deposit_check": ("parent", "block", "envelope", "child"),
    "orbit_availability": EXTENDED_COLUMNS,
    "rest_blobs": ("parent", "parent-envelope", "block", "envelope", "columns", "blobs"),
    "rest_follow_data": (*EXTENDED_COLUMNS, "blobs"),
    "range_columns": EXTENDED_COLUMNS,
    "range_column_selection": ("parent", "block", "envelopes/8033", "columns/8032", "columns/8033"),
}


def column_inputs(args, name):
    """Exact public files for validation and incremental checks, including shared capture directories."""
    directory = args.deposit if name == "deposit_check" else args.columns
    if name == "range_column_selection":
        directory = args.selection
    for stem in COLUMN_FILES[name]:
        yield directory / (stem + ".ssz")
    yield args.cache / "cl/config.yaml"
    if name in ("orbit_availability", "rest_blobs", "rest_follow_data"):
        for control in ("cl/genesis.ssz", "blocks/1.ssz", "envelopes/1.ssz"):
            yield args.cache / control
    if name == "rest_follow_data":
        for control in ("blocks/2.ssz", "blocks/3.ssz", "envelopes/2.ssz"):
            yield args.cache / control


def vectors(base, name):
    # Only the groups actually consumed by the pinned drivers. The surrounding
    # checkout includes many GB of unrelated state transition vectors.
    fulu = base / "minimal/fulu"
    heads = fulu / "fork_choice/get_head/pyspec_tests"
    if name == "branch_blob_gossip":
        for fork in ("deneb", "electra"):
            path = base / "minimal" / fork
            yield path / "networking/gossip_blob_sidecar/pyspec_tests"
            yield path / "fork_choice/on_block/pyspec_tests/simple_blob_data"
            for case in ("one_blob_max_txs", "empty_epoch_transition"):
                yield path / "sanity/blocks/pyspec_tests" / case
        return
    if name == "branch_column_gossip":
        for fork in ("fulu", "izar"):
            yield base / "minimal" / fork / "networking/gossip_data_column_sidecar/pyspec_tests"
        return
    if name in FULU_COLUMNS or name == "rest_follow_data":
        yield fulu / "fork_choice/on_block/pyspec_tests/on_block_peerdas__ok"
        if name == "branch_fork_columns":
            for fork in ("gloas", "heze"):
                path = base / "minimal" / fork
                yield path / "fork_choice/on_attestation/pyspec_tests/validate_on_attestation_beacon_root_payload_check"
                yield path / "networking/gossip_data_column_sidecar/pyspec_tests/gossip_data_column_sidecar__valid"
        return
    if name == "branch_bids_gossip":
        for topic in ("proposer_preferences", "execution_payload_bid"):
            yield base / "minimal/izar/networking" / ("gossip_" + topic) / "pyspec_tests"
        return
    if name == "branch_aggregate_gossip":
        yield fulu / "networking/gossip_beacon_aggregate_and_proof/pyspec_tests"
        yield heads / "shorter_chain_but_heavier_weight"
        return
    if name in ("branch_slashing_gossip", "branch_operations_gossip"):
        group = "attester_slashing" if name == "branch_slashing_gossip" else "proposer_slashing"
        for fork in ("fulu", "izar"):
            yield base / "minimal" / fork / "networking" / ("gossip_" + group) / "pyspec_tests"
        yield heads / "chain_no_attestations"
        if name == "branch_slashing_gossip":
            yield heads / "discard_equivocations_on_attester_slashing"
        else:
            for topic in ("bls_to_execution_change", "sync_committee_message",
                          "sync_committee_contribution_and_proof"):
                yield fulu / "networking" / ("gossip_" + topic) / "pyspec_tests"
        yield (base / "minimal/izar/networking/gossip_execution_payload_envelope/pyspec_tests" /
               "gossip_execution_payload_envelope__valid")
        return
    if name == "branch_payload_gossip":
        for group in ("get_head", "payload_boost", "payload_data_availability", "payload_timeliness"):
            yield base / "minimal/izar/fork_choice" / group / "pyspec_tests"
        return
    if name in ("light_req", "range_light"):
        forks = ("altair", "bellatrix", "capella", "deneb", "electra", "fulu")
        for fork in (forks if name == "light_req" else ("fulu",)):
            yield base / "minimal" / fork / "light_client/data_collection/pyspec_tests/light_client_data_collection"
        if name == "range_light":
            yield base / "minimal/fulu/light_client/sync/pyspec_tests/light_client_sync"
            yield base / "minimal/izar/sanity/slots/pyspec_tests/slots_1/config.yaml"
        return
    for preset in ("minimal", "mainnet"):
        root = base / preset
        if name == "izar_proposal":
            yield root / "izar/sanity/blocks/pyspec_tests"
        elif name == "ptc_pool":
            yield root / "izar/networking/gossip_payload_attestation_message/pyspec_tests"
            for group in ("on_payload_attestation_message", "payload_boost", "payload_timeliness",
                          "payload_data_availability"):
                yield root / "izar/fork_choice" / group / "pyspec_tests"
        elif name in COLUMN_VECTORS:
            if name in ("availability", "column_subset") and preset == "mainnet":
                continue
            for fork in ("gloas", "izar"):
                folder = root / fork / "networking/gossip_data_column_sidecar/pyspec_tests"
                for suffix in ("valid", "valid_slot_within_clock_disparity"):
                    yield folder / ("gossip_data_column_sidecar__" + suffix)
        else:
            raise ValueError(f"no vector dependency list for {name}")


def missed_inputs(directory, name):
    if name == "branch_column_gossip":
        for item in ("state-8415.ssz", "state-8416.ssz", "blocks/8415.ssz", "envelopes/8415.ssz",
                     "columns/8415.ssz"):
            yield directory / item
        return
    for slot in (8415, 8447):
        yield directory / f"state-{slot}.ssz"
    for slot in range(8415, 8419):
        yield directory / f"header-{slot}.json"
        if slot != 8416:
            for kind in ("blocks", "envelopes"):
                yield directory / kind / f"{slot}.ssz"
            if name == "branch_missed":
                yield directory / "columns" / f"{slot}.ssz"


def inputs(args, name, cmd, binaries):
    yield from binaries
    for path in cmd:
        if not isinstance(path, Path):
            continue
        if name in ("branch_missed", "orb_probe_history", "branch_column_gossip") and path == args.missed:
            yield from missed_inputs(path, name)
        elif name in COLUMN_FILES and path in (args.columns, args.deposit, args.selection):
            yield from column_inputs(args, name)
        elif path == args.cache:
            if name in COLUMN_FILES:
                continue  # column_inputs includes the relevant files under --cache.
            # The Orb capture can share its parent with unrelated outputs.
            yield path / "cl/config.yaml"
            yield path / "cl/genesis.ssz"
            yield path / "blocks"
            if name not in ("ptc_pool", "izar_pool"):
                yield path / "envelopes"
            if args.execution in cmd:
                yield path / "execution/genesis-spec.json"
            if name == "rest" and (path / "payload1.json").exists():
                yield path / "payload1.json"
        elif args.vectors and path in (args.vectors, args.vectors / "minimal"):
            yield from vectors(args.vectors, name)
        elif path == args.build:
            # These drivers take a directory argument and invoke the
            # explicit binaries validated by suites(), already included above.
            if name not in FULU_COLUMNS and name not in (
                    "rest", "rest_rewards", "rest_block_rewards", "rest_events", "rest_engine", "range_light",
                    "orb_missed_anchor",
                    "backfill_cli", "backfill_peer", "rest_blobs", "rest_follow_data"):
                raise ValueError("build directory cannot be a fixture")
        elif name == "branch_hegota" and path == args.hegota:
            for part in ("config.yaml", "start.ssz", "expected.ssz", "blocks", "envelopes"):
                yield path / part
        elif path == args.siblings:
            for part in ("config.yaml", "check-8096.ssz", "headers", "blocks", "envelopes"):
                yield path / part
        else:
            yield path


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def fingerprints(args, tasks):
    # inputs() dispatches on resolved path. Reject ambiguous
    # aliases before a full fixture could be mistaken for a narrower capture.
    roots = {}
    groups = ((args.build, args.logs), (args.devnet, args.snapshot, args.next, args.ptc),
              (args.cache,), (args.columns, args.deposit), (args.selection,), (args.siblings,),
              (args.vectors, args.vectors and args.vectors / "minimal"))
    for role, paths in enumerate(groups):
        for path in paths:
            if path is not None and roots.setdefault(path, role) != role:
                raise ValueError(f"ambiguous fixture or output directory: {path}")

    # Re-read bytes on every pass, deduplicating shared files and subtrees
    # only within this scan. Restored mtimes cannot conceal an edit.
    seen = {}

    def digest(path):
        if path in seen:
            return seen[path]
        before = path.lstat()
        h = sha256(encode(identity(before)))
        if stat.S_ISDIR(before.st_mode):
            if args.logs.is_relative_to(path) or args.build.is_relative_to(path):
                raise ValueError(f"fixture overlaps build or logs: {path}")
            for entry in sorted(path.iterdir()):
                h.update(encode(entry.name))
                h.update(digest(entry))
        elif stat.S_ISREG(before.st_mode):
            with path.open("rb") as source:
                while data := source.read(1024 * 1024):
                    h.update(data)
        else:
            raise ValueError(f"expected regular input or directory: {path}")
        if identity(before) != identity(path.lstat()):
            raise ValueError(f"input changed while reading {path}")
        seen[path] = h.digest()
        return seen[path]

    def bundle(paths):
        h = sha256()
        for path in sorted(set(paths)):
            h.update(encode(str(path)))
            h.update(digest(path))
        return h.hexdigest()

    helpers = [p for directory in ("tests", "tools") for p in (ROOT / directory).glob("*.py")]
    helpers.append(Path(sys.executable).resolve())
    settings = (bundle(helpers), sys.version, args.jobs, args.threads, args.timeout,
                {k: os.environ.get(k) for k in ("PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
                                                "ASAN_OPTIONS", "UBSAN_OPTIONS", "TSAN_OPTIONS")})
    result = {}
    for name, cmd, binaries in tasks:
        files = bundle(inputs(args, name, cmd, binaries))
        mode = os.environ.get("ETHCPP_NATIVE_BOGOTA") if args.execution in cmd else None
        result[name] = sha256(encode([name, list(map(str, cmd)), settings, mode, files])).hexdigest()
    return result


def load(path):
    try:
        if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > 65536:
            return {}
        data = json.loads(path.read_bytes())
        if isinstance(data, dict) and all(isinstance(v, str) and len(v) == 64 for v in data.values()):
            return data
    except (FileNotFoundError, ValueError, RecursionError):
        pass
    return {}


def save(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(encode(data))
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def selected(args, tasks, execute):
    """Return executed, cached, failed. Only a complete stable pass publishes records."""
    path = args.logs / STORE
    if not args.changed and not path.exists():
        return len(tasks), 0, execute(tasks)
    lock = os.open(args.logs, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Avoid overlapping developers publishing stale passes to the same log root.
        fcntl.flock(lock, fcntl.LOCK_EX)
        records = load(path)
        previous = {name: records.pop(name, None) for name, _, _ in tasks}
        if any(previous.values()):
            save(path, records)
        if not args.changed:
            return len(tasks), 0, execute(tasks)
        before = fingerprints(args, tasks)
        pending = []
        for task in tasks:
            name = task[0]
            if previous[name] == before[name]:
                print(f"{name:16}           CACHED", flush=True)
            else:
                pending.append(task)
        failures = execute(pending) if pending else 0
        if not failures:
            after = fingerprints(args, tasks)
            if before != after:
                changed = ", ".join(k for k in before if before[k] != after[k])
                raise ValueError(f"inputs changed during the run ({changed}), rerun before reusing passes")
            save(path, {**records, **before})
        return len(pending), len(tasks) - len(pending), failures
    finally:
        os.close(lock)
