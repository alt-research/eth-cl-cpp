#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Plan and export retained ranges from signed, offline captures."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
from tempfile import TemporaryDirectory

from backfill_cli import GLOAS_16, GLOAS_GENESIS, GLOAS_HEAD, GLOAS_STATE
from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, HEAD, SLOTS, STATE, STATE_SHA, require


def restrict_output():
    # Force a short write followed by EFBIG inside the private export stage.
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (64, 64))


def run(cmd, error=None, *, short_write=False, timeout=180):
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                            preexec_fn=restrict_output if short_write else None)
    require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
    if error:
        require(result.returncode == 1 and not result.stdout and error in result.stderr, result)
    else:
        require(result.returncode == 0 and not result.stderr, result)
    return result.stdout


def snapshot(folder):
    def record(path):
        info = path.lstat()
        digest = sha256(path.read_bytes()).digest() if not path.is_symlink() and path.is_file() else None
        return info.st_ino, info.st_mode, info.st_mtime_ns, digest
    return {p.relative_to(folder): record(p) for p in folder.rglob("*")}


def independent(src, dst):
    before, after = snapshot(src), snapshot(dst)
    require(before.keys() == after.keys(), "wrong export inventory")
    for rel, (inode, _, _, digest) in before.items():
        require(not (dst / rel).is_symlink() and inode != after[rel][0] and
                digest == after[rel][3], f"shared or changed export object {rel}")


def exercise(build, data, tmp, *, orb=False):
    store = tmp / "archive"
    if orb:
        config, initial = data / "cl/config.yaml", data / "cl/genesis.ssz"
        require(sha256(config.read_bytes()).hexdigest() == CONFIG_SHA and
                sha256(initial.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb inputs")
        genesis, tip, terminal = GENESIS, HEAD, STATE
        blocks = {s: data / f"blocks/{s}.ssz" for s in SLOTS}
        ends = [63, 64, 128, 192]
        final_epoch, final_slot = 4, 128
    else:
        config, initial = data / "config.yaml", data / "states/start.ssz"
        genesis, tip, terminal = GLOAS_GENESIS, GLOAS_HEAD, GLOAS_STATE
        blocks = {s: data / f"blocks/{s:08d}.ssz" for s in range(1, 40)}
        ends = [7, 15, 16, 23, 39]
        final_epoch, final_slot = 2, 16

    # Pin every boundary to the signed state's commitment and its actual
    # child's parent root. Slot numbers alone do not identify a branch.
    roots, heads = {0: genesis}, {ends[-1]: tip}
    previous = 0
    for slot, path in blocks.items():
        raw = path.read_bytes()
        at = int.from_bytes(raw[:4], "little")
        require(int.from_bytes(raw[at:at+8], "little") == slot, "wrong captured slot")
        heads[previous] = "0x" + raw[at+16:at+48].hex()
        roots[slot] = "0x" + raw[at+48:at+80].hex()
        previous = slot
    require(roots[previous] == terminal and (orb or heads[16] == GLOAS_16), "wrong capture")
    states = {0: initial}
    start = 0
    for end in ends:
        states[end] = tmp / f"{end}.ssz"
        batch = [path for s, path in blocks.items() if start < s <= end]
        out = run([build / "beacon", "blocks", "--quiet", "--threads", "2", "--config", config,
                   "--archive-dir", store, "--state-root", roots[start], "--target-root", heads[end],
                   "--payload-dir", data / "envelopes", "--out", states[end], states[start], *batch])
        require(f"state_root {roots[end]}\n" in out, "wrong replayed state")
        start = end
    parts = sorted((store / "ranges").iterdir())
    require(len(parts) == len(ends), "wrong archive shape")
    if orb:
        require(sha256(states[192].read_bytes()).hexdigest() == STATE_SHA, "wrong Orb state")
    else:
        require(states[39].read_bytes() == (data / "states/before.ssz").read_bytes(), "wrong tip")

    def restart(export, cut, keep):
        require(list(export.iterdir()) == [export / "ranges"], "unexpected export content")
        copied = sorted((export / "ranges").iterdir())
        expected = [p for end, p in zip(ends, parts) if end >= keep]
        require([p.name for p in copied] == [p.name for p in expected], "wrong retained ranges")
        resumed, start = states[cut], cut
        for src, dst in zip(expected, copied):
            independent(src, dst)
            end = int(dst.name[21:41])
            if end <= cut:
                continue
            # A fresh beacon process receives only the checkpoint and exported objects.
            following = tmp / f"resumed-{end}.ssz"
            out = run([build / "beacon", "blocks", "--quiet", "--threads", "2",
                       "--config", config, "--state-root", roots[start], "--target-root", heads[end],
                       "--payload-dir", dst / "envelopes", "--out", following, resumed,
                       *sorted((dst / "blocks").iterdir())])
            require(f"state_root {roots[end]}\n" in out and
                    following.read_bytes() == states[end].read_bytes(), "wrong exported restart")
            resumed, start = following, end
        require(start == ends[-1], "export did not reach tip")

    def check(cut, keep=None, *, error=None, trusted=genesis, head=tip, pin=None, extra=(),
              export=None, short_write=False):
        cmd = [build / "archive-retention", "--config", config, "--archive-dir", store,
               "--state-root", trusted, "--target-root", head, "--retain-state-root",
               pin or roots[cut], *extra, initial, states[cut]]
        if export:
            cmd.extend(["--export-dir", export])
        before = snapshot(tmp)
        out = run(cmd, error, short_write=short_write)
        after = snapshot(tmp)
        if export and not error:
            require(export.parent == tmp and not export.is_symlink(), "invalid export path")
            after = {p: entry for p, entry in after.items() if p.parts[0] != export.name}
        require(after == before, "retention modified inputs or left staging files")
        if error:
            return
        rows, candidates, cold, hot = [], 0, 0, 0
        for end, part in zip(ends, parts):
            blocks_n = len(list((part / "blocks").iterdir()))
            envelopes = len(list((part / "envelopes").iterdir()))
            size = sum(p.stat().st_size for p in part.rglob("*") if p.is_file())
            if end < keep:
                action = "candidate"
                candidates += 1
                cold += size
            else:
                action = "retain"
                hot += size
            rows.append(f"{action}\t{part.name}\t{blocks_n}\t{envelopes}\t{size}")
        expected = ["mode export" if export else "mode plan", f"target_slot {ends[-1]} target_root {tip}",
                    f"finalized_epoch {final_epoch} finalized_slot {final_slot} finalized_root {heads[final_slot]}",
                    f"restart_slot {cut} restart_root {heads[cut]} keep_from_block {keep}",
                    f"candidate_ranges {candidates} candidate_bytes {cold} retained_ranges {len(parts)-candidates} retained_bytes {hot}",
                    "action\trange\tblocks\tenvelopes\tbytes", *rows]
        require(out.splitlines() == expected, out)
        if export:
            restart(export, cut, keep)

    dest = tmp / "retained"
    if orb:
        # The slot-128 state still needs the signed slot-64 block to
        # recover its own finalized execution label after a restart.
        check(128, 64)
        check(128, 64, export=dest)
        print("Orb export retained the slot-64 witness and replayed from 128 through the 133 bid skip")
        return

    check(7, 7)
    check(15, 15)
    check(16, 16)
    check(16, error="unknown, missing or duplicate", extra=["--apply"])
    check(16, error="unknown, missing or duplicate", extra=["--export-dir", dest], export=dest)
    dest.mkdir()
    check(16, error="destination already exists", export=dest)
    dest.rmdir()
    dest.symlink_to(tmp / "missing")
    check(16, error="destination already exists", export=dest)
    dest.unlink()
    alias = tmp / "alias"
    alias.symlink_to(store / "ranges")
    check(16, error="outside the source archive", export=alias / "new")
    alias.unlink()
    check(16, error="outside the source archive", export=store / "new")
    check(16, error="output write failed", export=dest, short_write=True)
    check(16, error="retained state root mismatch", pin=roots[7])
    check(16, error="trusted state root mismatch", trusted=roots[7])
    check(16, error="wrong selected archive head", head=heads[23])
    check(23, error="not finalized")
    check(39, error="nonterminal range")
    old = states[16].read_bytes()
    changed = bytearray(old)
    changed[176] ^= 1
    states[16].write_bytes(changed)
    report = run([build / "beacon", "state", "--config", config, "--threads", "2", states[16]])
    pin = next(line.split()[1] for line in report.splitlines() if line.startswith("state_root "))
    check(16, error="off the selected branch", pin=pin)
    states[16].write_bytes(old)

    for path, message in ((store / ".stage-interrupted", "only ranges"),
                          (parts[2] / "columns", "unsupported archive entry"),
                          (store / "ranges" / (parts[0].name[:-64] + "f"*64), "overlapping")):
        path.mkdir()
        check(16, error=message)
        path.rmdir()
    saved = tmp / "saved"
    parts[1].rename(saved)
    check(16, error="disconnected archive anchor")
    saved.rename(parts[1])
    block = parts[0] / f"blocks/{1:020d}.ssz"
    block.rename(saved)
    block.symlink_to(saved)
    check(16, error="regular file")
    block.unlink()
    os.link(saved, block)
    check(16, error="shared archive file")
    saved.unlink()
    old = block.read_bytes()
    block.write_bytes(old[:4] + bytes([old[4] ^ 1]) + old[5:])
    check(16, error="signature")
    check(16, error="signature", export=dest)
    block.write_bytes(old)

    # A legitimate HTTP 404 at the archive tip still defers a retention plan.
    manifest = parts[-1] / "manifest.tsv"
    payload = parts[-1] / "envelopes/39.ssz"
    original = manifest.read_text()
    require(original.endswith("\tverified\n"), "expected a verified terminal envelope")
    manifest.write_text(original.removesuffix("verified\n") + "pending\n")
    payload.rename(saved)
    check(16, error="missing signed payload envelope")
    saved.rename(payload)
    manifest.write_text(original)

    # Recreate a recovered anchor envelope across a publication boundary.
    manifest = parts[2] / "manifest.tsv"
    payload = parts[2] / "envelopes/16.ssz"
    manifest.write_text(manifest.read_text().replace("\tverified\n", "\tpending\n"))
    payload.rename(saved)
    check(16, error="archive envelope disagrees with verified child")
    saved.rename(parts[3] / "envelopes/16.ssz")
    manifest = parts[3] / "manifest.tsv"
    manifest.write_text(manifest.read_text().replace("\tnone\tunchecked", "\tverified\tunchecked"))
    check(16, 16)
    check(16, 16, export=dest)
    check(16, error="destination already exists", export=dest)
    print("Fulu/Gloas retention verified 39 blocks, exact exports, restart, recovery and rejections")


def fulu(args, tmp):
    from branch_slashing_gossip import uncompressed
    from rest_blobs import encoded
    from rest_fulu_columns import ANCHOR, FIRST, HEAD, archive

    # Pin the complete upstream PeerDAS case and split it at its first post-state.
    _, _, second, rows = archive(args, tmp)
    case = args.vectors / "minimal/fulu/fork_choice/on_block/pyspec_tests/on_block_peerdas__ok"
    cfg = case / "config.yaml"
    first = second.with_name(f"{1:020d}.ssz")
    cut = "0x" + first.read_bytes()[148:180].hex()
    store, dest = tmp / "split", tmp / "retained"
    initial, retained = tmp / "initial.ssz", tmp / "retained.ssz"
    initial.write_bytes(uncompressed((case / "anchor_state.ssz_snappy").read_bytes()))
    for source, block, root, target, out in ((initial, first, ANCHOR, FIRST, retained),
                                             (retained, second, cut, HEAD, tmp / "tip.ssz")):
        run([args.build / "beacon", "blocks", "--quiet", "--config", cfg, "--threads", "2",
             "--archive-dir", store, "--state-root", root, "--target-root", target,
             "--out", out, source, block])
    cmd = [args.build / "archive-retention", "--config", cfg, "--archive-dir", store,
           "--state-root", ANCHOR, "--target-root", HEAD, "--retain-state-root", cut,
           "--export-dir", dest, initial, retained]
    setup = ["--require-columns", args.setup]
    selected = list(range(0, 128, 2))
    custom = ["--column-indices", ",".join(map(str, reversed(selected)))]

    def reject(reason, flags):
        before = snapshot(tmp)
        run([*cmd, *flags], reason)
        require(snapshot(tmp) == before, "failed retention changed the Fulu snapshot")

    reject("missing required archive columns", setup)
    paths = {}
    for slot, part in enumerate(sorted((store / "ranges").iterdir()), 1):
        (part / "columns").mkdir()
        paths[slot] = part / f"columns/{slot}.ssz"
        paths[slot].write_bytes(encoded(rows[slot][:64]))
    # Both valid selections reach the finality guard. The two-block vector
    # has no signed finalized checkpoint and must never publish an export.
    finality = "missing signed finalized checkpoint witness"
    reject("unsupported archive entry", [])
    reject("--column-indices requires --require-columns", custom)
    reject("wrong KZG trusted setup", ["--require-columns", cfg])
    reject(finality, setup)
    # The second range starts at checkpoint 1, although its only block is 2.
    switch = ["--column-indices-from", "1", custom[1]]
    mixed = [*setup, *switch]
    reject("--column-indices-from requires --require-columns", switch)
    reject("expected a column selection start slot", [*setup, *switch[:2]])
    reject("expected 64 distinct", [*setup, *switch[:2], "0,1"])
    for slot in ("0", "01"):
        reject("canonical and strictly increasing", [*setup, switch[0], slot, custom[1]])
    reject("canonical and strictly increasing", [*mixed, *switch])
    terminal = [switch[0], "2", custom[1]]
    reject("canonical and strictly increasing", [*setup, *terminal, *switch])
    reject("later range anchor", [*setup, *terminal])
    reject("unrequested or repeated column response", mixed)
    paths[2].write_bytes(encoded([rows[2][i] for i in selected]))
    reject(finality, mixed)
    tampered = bytearray(paths[2].read_bytes())
    tampered[-1] ^= 1
    paths[2].write_bytes(tampered)
    reject("invalid column subset KZG proof", mixed)
    for slot, path in paths.items():
        path.write_bytes(encoded([rows[slot][i] for i in selected]))
    flags = [*setup, *custom]
    reject("unrequested or repeated column response", setup)
    reject(finality, flags)
    path = paths[1]
    original = path.read_bytes()
    path.write_bytes(original[:-1])
    reject("wrong archive column list size", flags)
    path.write_bytes(encoded([rows[1][i] for i in reversed(selected)]))
    reject("archive columns out of order", flags)
    path.write_bytes(paths[2].read_bytes())
    reject("wrong signed Fulu column header", flags)
    for offset, error in ((228, "invalid Fulu commitments branch"),
                          (4548, "invalid column subset KZG proof")):
        changed = bytearray(original)
        changed[256 + 63 * len(rows[1][0]) + offset] ^= 1
        path.write_bytes(changed)
        reject(error, flags)
    path.unlink()
    path.symlink_to(paths[2])
    reject("regular file", flags)
    path.unlink()
    os.link(paths[2], path)
    reject("shared archive file", flags)
    path.unlink()
    reject("empty archive column store", flags)
    path.with_name("01.ssz").write_bytes(original)
    reject("unlisted archive column object", flags)
    print("Fulu retention checked signed headers, KZG, selections and finality refusal")


def orb_witness(state):
    # The pinned Izar state has no serialized eth1 fields. Its block-root
    # ring repeats the preceding root across a missed finality boundary.
    flags = 176 + 2 * 8192 * 32 + 3 * 4 + 65536 * 32 + 8192 * 8
    final = flags + 2 * 4 + 1 + 2 * (8 + 32)
    boundary = 32 * int.from_bytes(state[final:final + 8], "little")
    root = state[final + 8:final + 40]

    def block(slot):
        pos = 176 + slot % 8192 * 32
        return state[pos:pos + 32]

    require(12064 < boundary < int.from_bytes(state[40:48], "little") and block(boundary) == root,
            "wrong finalized checkpoint in retained state")
    while boundary > 12064 and block(boundary - 1) == root:
        boundary -= 1
    return boundary


def paired(args, tmp):
    # Select only the named ranges. The source archives stay read-only.
    reports = Path(__file__).resolve().parents[1] / "docs/results"
    start = json.loads((reports / "orb-after-10656.jsonl").read_text().splitlines()[-1])
    paired_file = reports / "orb-12064-paired.jsonl"
    rows = [json.loads(s) for s in paired_file.read_text().splitlines()]
    require(start["slot"] == 12064 and [r["end"] for r in rows[:4]] == [12160, 12224, 12288, 12352],
            "wrong paired Orb ranges")
    changes = []
    if args.paired_through == 12352:
        rows = rows[:4]
        cut, capture = rows[2], "paired138"
    else:
        from orb_checkpoints import NATIVE, native_checkpoint, paired_checkpoints
        # The expected selection comes from the pinned reports, never from a sidecar.
        previous = list(paired_checkpoints(paired_file))[-1]
        cut, capture = rows[-1], "paired293"
        for spec in NATIVE:
            if spec[0] > args.paired_through:
                break
            previous = native_checkpoint(previous, *spec)
            rows.append(dict(end=previous["slot"], block=previous["block"], blocks=previous["blocks"],
                             envelopes=previous["envelopes"] + 1, cell_proofs=previous["proofs"],
                             verified_columns=64 * previous["column_lists"]))
        require(len(rows) == {14880: 43, 14912: 44, 14976: 45, 15232: 46}[args.paired_through] and
                cut["end"] == 14784 and rows[-1]["end"] == args.paired_through,
                "wrong native Orb ranges")
        changes = ["--column-indices-from", "14784", ",".join(map(str, previous["indices"]))]
    initial = args.paired_states / "seed/end.ssz"
    retained = args.paired_retained or args.paired_states / capture / str(cut["end"]) / "end.ssz"
    checkpoint = retained.read_bytes()
    require(sha256(args.config.read_bytes()).hexdigest() == CONFIG_SHA and
            sha256(initial.read_bytes()).hexdigest() == start["sha256"] and
            sha256(checkpoint).hexdigest() == cut["sha256"], "wrong paired Orb pins")
    keep = orb_witness(checkpoint)
    del checkpoint
    store, dest = tmp / "archive", tmp / "retained"
    (store / "ranges").mkdir(parents=True)
    staged = {}

    def stage(row):
        end = row["end"]
        if end not in staged:
            matches = [p for base in args.paired_archive
                       for p in (base / "ranges").glob(f'*-{end:020d}-{row["block"]}')]
            require(len(matches) == 1 and not matches[0].is_symlink(), f"need one real range at {end}")
            part, = matches
            staged[end] = shutil.copytree(part, store / "ranges" / part.name, symlinks=True)
        return staged[end]

    command = [args.build / "archive-retention", "--config", args.config, "--archive-dir", store,
               "--retain-state-root", cut["state"], "--require-columns", args.setup, "--export-dir", dest]
    if changes:
        # First isolate the switch to avoid replaying 39 ranges on each rejection.
        boundary = rows.index(cut)
        prior, following = rows[boundary - 1], rows[boundary + 1]
        source = args.paired_states / capture / "14752/end.ssz"
        require(prior["end"] == 14752 and sha256(source.read_bytes()).hexdigest() == prior["sha256"],
                "wrong Orb state before custody change")
        stage(cut)
        native = stage(following)
        short = [*command, "--state-root", prior["state"], "--target-root", following["block"],
                 source, retained]
        before = snapshot(tmp)
        run(short, "unrequested or repeated column response")
        run([*short, changes[0], "14785", changes[2]], "later range anchor")
        require(snapshot(tmp) == before, "wrong selection changed the Orb archive")
        first = min((native / "columns").iterdir(), key=lambda p: int(p.stem))
        altered = bytearray(first.read_bytes())
        altered[-1] ^= 1
        first.write_bytes(altered)
        before = snapshot(tmp)
        run([*short, *changes], "invalid column subset KZG proof")
        require(snapshot(tmp) == before, "bad proof changed the Orb archive")
        altered[-1] ^= 1
        first.write_bytes(altered)
        print("Orb custody change rejected a stale selection, a non-anchor and a bad proof", flush=True)

    parts = [stage(row) for row in rows]
    before = snapshot(store)
    out = run([*command, "--state-root", start["state"], "--target-root", rows[-1]["block"],
               *changes, initial, retained], timeout=3600).splitlines()
    count = sum(row["verified_columns"] for row in rows)
    proofs = sum(row["cell_proofs"] for row in rows)
    require(snapshot(store) == before and f"verified_columns {count} cell_proofs {proofs}" in out and
            any(s.endswith(f" keep_from_block {keep}") for s in out), "wrong Orb export or proof counts")
    expected = [p.name for p, row in zip(parts, rows) if row["end"] >= keep]
    require(sorted(p.name for p in (dest / "ranges").iterdir()) == expected,
            "wrong Orb retained ranges")
    for i, part in enumerate(parts):
        size = sum(p.stat().st_size for p in part.rglob("*") if p.is_file())
        action = "retain" if rows[i]["end"] >= keep else "candidate"
        require(f'{action}\t{part.name}\t{rows[i]["blocks"]}\t{rows[i]["envelopes"]}\t{size}' in out,
                "wrong Orb archive byte accounting")
        if action == "retain":
            independent(part, dest / "ranges" / part.name)
    print(f"Orb retention verified {count} columns and {proofs} cell proofs through {args.paired_through}, "
          f"exported {len(expected)}/{len(rows)} ranges from witness {keep}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path, nargs="?")
    parser.add_argument("--orb", type=Path)
    parser.add_argument("--setup", type=Path)
    parser.add_argument("--vectors", type=Path)
    parser.add_argument("--paired-archive", type=Path, action="append")
    parser.add_argument("--paired-states", type=Path)
    parser.add_argument("--paired-retained", type=Path)
    parser.add_argument("--paired-through", type=int, choices=(12352, 14880, 14912, 14976, 15232), default=12352)
    parser.add_argument("--config", type=Path)
    args = parser.parse_args()
    if not any((args.devnet, args.orb, args.vectors, args.paired_archive)):
        parser.error("supply at least one archive fixture")
    if (args.vectors or args.paired_archive) and not args.setup:
        parser.error("column fixtures require --setup")
    if (args.paired_retained or args.paired_through != 12352) and not args.paired_archive:
        parser.error("paired replay options require --paired-archive")
    if any((args.paired_archive, args.paired_states, args.config)) and not all(
            (args.paired_archive, args.paired_states, args.config)):
        parser.error("supply --paired-archive, --paired-states and --config together")
    if args.devnet:
        with TemporaryDirectory() as tmp:
            exercise(args.build, args.devnet, Path(tmp))
    if args.orb:
        with TemporaryDirectory() as tmp:
            exercise(args.build, args.orb, Path(tmp), orb=True)
    for enabled, fixture in ((args.vectors, fulu), (args.paired_archive, paired)):
        if enabled:
            with TemporaryDirectory() as tmp:
                fixture(args, Path(tmp))
