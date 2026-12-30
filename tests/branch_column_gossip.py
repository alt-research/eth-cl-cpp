#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Fulu and Izar data-column gossip with the pinned KZG setup."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import unpack_from
import subprocess
import tempfile

from branch_bids_gossip import chunks, fields, pair, sequence, tree
from branch_gossip import fork_digest, raw_snappy, topic
from branch_slashing_gossip import message, number, pinned, root, uncompressed
from orbit import CONFIG_SHA, require

GROUP_SHA = {
    "fulu": "850c0a756f722603fdf414d7e8ae469bf94c3a87601d3718f9d87ac28fb0d35c",
    "izar": "89a94eca6e423e20fed64ab7fc9ea9b3b2fd15eeebb89889a1ee89bd961130d9",
}
NAME = "gossip_data_column_sidecar__"
DISPARITY = "valid_slot_within_clock_disparity"


def list_root(raw, size, fulu):
    require(len(raw) % size == 0, "misaligned sidecar list")
    parts = [chunks(raw[i:i + size]) for i in range(0, len(raw), size)]
    if fulu:
        return pair(tree(parts, 4096), len(parts).to_bytes(32, "little"))
    return sequence(parts)


def sidecar(path, fork):
    """Independently check both SSZ layouts and the Fulu commitment branch."""
    raw = uncompressed(path.read_bytes())
    if fork == "fulu":
        start, keys, proofs = unpack_from("<III", raw, 8)
        require(356 == start <= keys <= proofs <= len(raw), "bad Fulu sidecar offsets")
        cells, commitments = raw[start:keys], raw[keys:proofs]
        header = tree(fields(raw[20:132], 8, 8, 32, 32, 32))
        signed = pair(header, chunks(raw[132:228]))
        commitments_root = list_root(commitments, 48, True)
        branch = fields(raw[228:start], 32, 32, 32, 32)
        value = commitments_root
        for level, sibling in enumerate(branch):
            value = pair(sibling, value) if (11 >> level) & 1 else pair(value, sibling)
        body = tree([chunks(raw[:8]), list_root(cells, 2048, True), commitments_root,
                     list_root(raw[proofs:], 48, True), signed, tree(branch)])
        included = value == raw[100:132]
    else:
        start, proofs = unpack_from("<II", raw, 8)
        require(56 == start <= proofs <= len(raw), "bad Izar sidecar offsets")
        cells, commitments, included = raw[start:proofs], None, None
        body = tree([chunks(raw[:8]), list_root(cells, 2048, False),
                     list_root(raw[proofs:], 48, False), chunks(raw[16:24]), raw[24:56]])
    require("data_column_sidecar_" + root(body) == path.stem, f"sidecar root mismatch {path}")
    return raw, cells, raw[proofs:], commitments, included


def fixtures(vectors, fork):
    base = vectors / "minimal" / fork / "networking/gossip_data_column_sidecar/pyspec_tests"
    cases = {f.name[len(NAME):]: f for f in sorted(base.glob(NAME + "*"))}
    paths = [p for f in cases.values()
             for p in (f / "meta.yaml", f / "config.yaml", *f.glob("*.ssz_snappy"))]
    require(pinned(paths, base) == GROUP_SHA[fork], f"changed {fork} column fixtures")
    return cases


def column_path(folder):
    path, = folder.glob("data_column_sidecar_*.ssz_snappy")
    return path


def matching_columns(fulu, izar):
    # The two forks use different containers but the same public sample
    # blobs. Compare all three lists in order, independently of the client.
    for case, count in (("valid", 15), (DISPARITY, 1)):
        _, cells, proofs, commitments, included = sidecar(column_path(fulu[case]), "fulu")
        _, other_cells, other_proofs, _, _ = sidecar(column_path(izar[case]), "izar")
        child, = [m for m in map(message, izar[case].glob("block_*.ssz_snappy")) if number(m[:8])]
        body = child[number(child[80:84]):]
        # The bid follows the VRF, graffiti and three list offsets.
        start, end = unpack_from("<II", body, 33 * 40 + 32 + 3 * 4)
        signed = body[start:end]
        bid = signed[number(signed[:4]):]
        require(included and len(cells) == 2048 * count and len(proofs) == 48 * count
                and cells == other_cells and proofs == other_proofs
                and len(commitments) == 48 * count and commitments == bid[number(bid[188:192]):],
                f"mismatched {count}-blob commitments, cells or proofs")


def block(path, block_root):
    raw = uncompressed(path.read_bytes())
    start = number(raw[:4])
    signed = pair(bytes.fromhex(block_root[2:]), chunks(raw[4:start]))
    require("block_" + root(signed) == path.stem, f"signed block root mismatch {path}")
    return raw[start:]


def diagnostic(case, fork):
    fulu = fork == "fulu"
    errors = {
        "ignore_already_seen": "gossip ignored: duplicate gossip",
        "ignore_block_unseen": "gossip ignored: unknown block",
        "ignore_parent_not_seen": "gossip ignored: unknown block",
        "ignore_future_slot": "gossip ignored: " + ("future or finalized" if fulu else "future column"),
        "reject_slot_not_higher_than_parent": "non-increasing slot",
        "reject_index_out_of_range": "invalid column commitments",
        "reject_invalid_inclusion_proof": "invalid column commitments",
        "reject_too_many_commitments": "invalid column commitments",
        "reject_invalid_proposer_signature": "invalid BLS signature",
        "reject_proposer_index_out_of_range": "there is no such validator",
        "reject_wrong_proposer_index": "wrong proposer",
        "reject_slot_mismatch": "wrong column slot",
        "reject_wrong_subnet": "wrong column subnet",
    }
    return errors.get(case, "invalid column proof" if fulu else "invalid block column")


def execute(cmd, path, lines, error=None):
    path.write_text("\n".join(lines) + "\n")
    result = subprocess.run(cmd, text=True, capture_output=True, timeout=45)
    if error:
        require(result.returncode == 1 and not result.stdout
                and result.stderr.strip() == "beacon-forks: " + error,
                f"{lines} expected {error}, got {result.returncode}, "
                f"out={result.stdout[:150]!r} err={result.stderr[:400]!r}")
        return None
    require(result.returncode == 0 and not result.stderr, f"{lines}: {result.stderr}")
    return [json.loads(line) for line in result.stdout.splitlines()]


def replay(args, tmp, fork, case, folder, genesis):
    path = column_path(folder)
    raw, _, proofs, _, included = sidecar(path, fork)
    if case == "reject_invalid_inclusion_proof":
        require(included is False, "expected a broken Fulu inclusion branch")
    state = folder / "state.ssz_snappy"
    data = uncompressed(state.read_bytes())
    # Only __valid sets a BLOB_SCHEDULE entry at epoch zero. The other
    # fixtures retain the Electra default of nine, even at the same slot.
    scheduled = "MAX_BLOBS_PER_BLOCK: 15" in (folder / "config.yaml").read_text()
    digest = fork_digest(data[52:56], data[8:40], 0, 15 if scheduled else 9)
    digests = {"fulu": ("fdb20282", "4a40d0a0"), "izar": ("1b4ae784", "acb835a6")}
    require(digest == digests[fork][case == "valid"], "wrong fork digest")
    history, messages = (folder / "meta.yaml").read_text().split("messages:\n")
    blocks = [folder / (name + ".ssz_snappy") for name in
              re.findall(r"block:\s+(block_0x\w+)", history.split("finalized_checkpoint:")[0])]
    trusted = root(block(blocks[0], genesis)[48:80])
    head, post, head_slot = genesis, trusted, 0
    prefix = []
    failed = "failed: true" in history
    if len(blocks) == 2 and not failed:
        head = root(raw[36:68] if fork == "fulu" else raw[24:56])
        signed = block(blocks[1], head)
        head_slot, post = number(signed[:8]), root(signed[48:80])
        require(head_slot == 1 and root(signed[16:48]) == genesis, "unexpected signed child")
        prefix.append((6000, "block " + str(blocks[1])))

    def packet(ms, subnet=0, source=path, version=digest):
        route = topic(version, f"data_column_sidecar_{subnet}")
        return ms, f"gossip {route} {source}"

    packets, verdicts = [], []
    for row in re.findall(r"- \{(.*?)\}", messages, re.S):
        fields = dict(re.findall(r"(\w+):\s+(\w+)", row))
        require(fields["message"] == path.stem, "unexpected sidecar reference")
        packets.append(packet(int(fields["current_time_ms"]), fields["subnet_id"]))
        verdicts.append(fields["expected"])
    require(case.startswith(verdicts[-1]), "wrong case verdict")
    end = max(1, packets[-1][0] // 6000)
    observations = [((n + 1) * 6000 - 1, "observe") for n in range(1, end + 1)]
    expected = [dict(slot=slot, head_slot=head_slot, head=head, state=post,
                     branch="pending" if fork == "fulu" else "empty", index=0, source_epoch=0,
                     target_epoch=slot // 8, target_root=genesis, finalized_epoch=0, confirmed=genesis,
                     retained=1 + head_slot, removed=0, availability="assumed",
                     execution_mode="consensus_only", verified=slot == end) for slot in range(1, end + 1)]
    assumed = ["--assume-available", "--kzg-setup", args.setup]
    strict = ["--require-columns", args.setup, "--column-dir", tmp]

    def invoke(ops, error=None, flags=assumed):
        log = tmp / "events"
        events = sorted(prefix + ops + observations, key=lambda e: e[0])
        lines = [f"{ms // 6000} {ms % 6000} {op}" for ms, op in events]
        cmd = [args.binary, "--config", folder / "config.yaml", "--events", log,
               "--genesis-state-root", trusted, "--target-block-root", head,
               "--target-state-root", post, "--consensus-only", *flags, state]
        return execute(cmd, log, lines, error)

    # Failed-block caches and synthetic finality cannot be populated with
    # signed inputs. Check the actual producer-facing result separately.
    if failed:
        invoke(packets, "gossip ignored: unknown block")
        return "control"
    if "finalized_checkpoint:" in history:
        require(invoke(packets) == expected, f"unexpected finality override {case}")
        return "control"
    if fork == "izar" and case == DISPARITY:
        # The fixture preloads a slot-1 block at slot 0. Replay cannot use
        # future blocks. The same packet passes immediately after the block.
        invoke(packets, "gossip ignored: unknown block")
        require(invoke([packet(6000)]) == expected, "late Izar column not accepted")
        return "control"
    if verdicts[-1] != "valid":
        if len(packets) > 1:
            require(invoke(packets[:-1]) == expected, "first column must be accepted")
        error = diagnostic(case, fork)
        require(error.startswith("gossip ignored: ") == (verdicts[-1] == "ignore"), "wrong diagnostic")
        invoke(packets, error)
        return verdicts[-1]

    control = invoke([], flags=["--assume-available"])
    require(invoke(packets) == control == expected, f"{case} column changed fork choice: {control}")
    if case == "valid":
        invoke(packets, "unsupported branch gossip topic without --kzg-setup or --require-columns",
               ["--assume-available"])
        invoke(packets, "wrong KZG trusted setup",
               ["--assume-available", "--kzg-setup", folder / "meta.yaml"])
        invoke(packets, "--kzg-setup conflicts with --require-columns",
               [*strict, "--kzg-setup", args.setup])
        invoke(packets, "duplicate option", [*assumed, "--kzg-setup", args.setup])
        invoke(packets, "--assume-available is required unless both --require-columns "
               "and --column-dir are supplied", ["--kzg-setup", args.setup])
        invoke([packet(6500, "00")], "noncanonical subnet")
        invoke([packet(6500, 128)], "unavailable topic or subnet")
        invoke([packet(6500, version="00000000")], "wrong topic digest")
        oversized = tmp / "oversized.ssz_snappy"
        oversized.write_bytes(b"\xff\xff\xff\xff\x0f")
        invoke([packet(6500, source=oversized)], "invalid Snappy length")
        # Keep every proof well-formed but substitute the proof of another
        # commitment at the same index. No signed bytes or cells change.
        changed = tmp / "swapped.ssz_snappy"
        require(proofs[:48] != proofs[48:96], "indistinguishable proofs")
        changed.write_bytes(raw_snappy(raw[:-len(proofs)] + proofs[48:96] + proofs[:48] + proofs[96:]))
        invoke([packet(6500, source=changed)], diagnostic("reject_invalid_kzg_proofs", fork))
        if fork == "fulu":
            invoke(packets, "--require-columns requires Izar", strict)
        else:
            # No envelope was delivered. Gossip never counts as one of
            # the 64 systematic columns checked per delivered envelope.
            checked = [dict(r, availability="verified", verified_columns=0) for r in control]
            require(invoke(packets, flags=strict) == checked, "gossip counted towards availability")
    return "valid"


def orb(args, tmp):
    """Verify that even all 64 gossip columns cannot bypass strict envelope checks."""
    from branch_columns import sidecars, wrong_proofs
    from branch_missed import BOUNDARY, COLUMNS_SHA, FILES, POST, PRIOR

    data = args.orb_fixture
    block_file, envelope = data / "blocks/8415.ssz", data / "envelopes/8415.ssz"
    post, boundary = data / "state-8415.ssz", data / "state-8416.ssz"
    require(sha256(args.orb_config.read_bytes()).hexdigest() == CONFIG_SHA, "wrong Orb config")
    for path in (block_file, envelope, post):
        require(sha256(path.read_bytes()).hexdigest() == FILES[path.relative_to(data).as_posix()],
                f"wrong Orb fixture {path}")
    source = data / "columns/8415.ssz"
    columns = sidecars(source, 8415, PRIOR, 7)
    require(sha256(b"".join(columns)).hexdigest() == COLUMNS_SHA[8415], "wrong Orb columns")
    state = boundary.read_bytes()
    expected = "74be3146187e9c9fc9239ff7fbd7fd2c690231fabe62dc9c1d3926f767c2ff3b"
    require(sha256(state).hexdigest() == expected, "wrong advanced Orb state")
    digest = fork_digest(state[52:56], state[8:40])
    packets = []
    for index, column in enumerate(columns):
        path = tmp / f"column-{index}.ssz_snappy"
        path.write_bytes(raw_snappy(column))
        route = topic(digest, f"data_column_sidecar_{index}")
        packets.append(f"8416 0 gossip {route} {path}")
    log = tmp / "events"
    directory = tmp / "columns"
    directory.mkdir()
    response = directory / (PRIOR + ".ssz")
    strict = ["--require-columns", args.setup, "--column-dir", directory]

    def invoke(flags, prefix=packets, error=None):
        cmd = [args.binary, "--config", args.orb_config, "--events", log, "--assume-valid",
               "--anchor-state-root", BOUNDARY, "--anchor-block", block_file,
               "--post-block-state", post, "--target-block-root", PRIOR,
               "--target-state-root", POST, *flags, boundary]
        return execute(cmd, log, [*prefix, f"8416 1 envelope {envelope}", "8416 2 observe"], error)

    control, = invoke(["--assume-available"], [])
    require(control["availability"] == "assumed" and "verified_columns" not in control
            and control["head"] == PRIOR and control["branch"] == "full" and control["verified"],
            "wrong Orb control")
    require(invoke(["--assume-available", "--kzg-setup", args.setup]) == [control],
            "gossip changed Orb availability")
    invoke(strict, error="expected regular input file")
    response.write_bytes(wrong_proofs(columns))
    invoke(strict, error="invalid column subset KZG proof")
    response.write_bytes(source.read_bytes())
    checked = [dict(control, availability="verified", verified_columns=64)]
    require(invoke(strict) == invoke(strict, []) == checked, "gossip double-counted Orb columns")
    print("Orb slot 8415: 64 valid gossip columns cannot replace or inflate strict envelope verification")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=3)
    parser.add_argument("--orb-fixture", type=Path)
    parser.add_argument("--orb-config", type=Path)
    args = parser.parse_args()
    require(bool(args.orb_fixture) == bool(args.orb_config),
            "supply --orb-fixture and --orb-config together")
    groups = {fork: fixtures(args.vectors, fork) for fork in GROUP_SHA}
    matching_columns(groups["fulu"], groups["izar"])
    tasks = []
    for fork, cases in groups.items():
        if fork == "fulu":
            genesis = root(uncompressed(column_path(cases["valid"]).read_bytes())[36:68])
        else:
            child, = [m for m in map(message, cases["valid"].glob("block_*.ssz_snappy"))
                      if number(m[:8])]
            genesis = root(child[16:48])
        tasks.extend((fork, case, fixture, genesis) for case, fixture in cases.items())

    def check(task):
        # Every invocation initializes the trusted setup. Run a bounded
        # number of independent replays, each with its own input files.
        with tempfile.TemporaryDirectory() as folder:
            return replay(args, Path(folder), *task)

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        counts = Counter(pool.map(check, tasks))
    if args.orb_fixture:
        with tempfile.TemporaryDirectory() as folder:
            orb(args, Path(folder))
    require(counts == dict(valid=3, ignore=6, reject=17, control=5), f"unexpected outcomes {counts}")
    print("Fulu and Izar column gossip passed: 26 upstream cases and 5 signed-history controls, "
          "matching 1-blob and 15-blob columns across forks, KZG and availability checks")


if __name__ == "__main__":
    main()
