#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check Orb fork-choice observations against signed blocks, KZG columns and optional eth-cpp."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
from struct import unpack_from
import subprocess
import tempfile

from orbit import CONFIG_SHA, require
from orbit_availability import BLOCKS, COLUMNS, ENVELOPES, ERRORS, INDICES, response
from orbit_engine import GENESIS_SHA, server
from range_column_capture import ANCHOR, FIRST, HEAD, PARENT, POST, RANGE, SLOTS, START_SHA, inputs, payloads
from range_column_engine import trace

ANCHOR_SHA = "dff4508ad2602a0486bf5d1d69b411f9d0292f8c025b735dbcf1e1701230bc33"


def sidecars(path, slot, root, blobs):
    raw = path.read_bytes()
    width = 56 + 2096 * blobs
    require(len(raw) == 64 * (4 + width) and
            unpack_from("<64I", raw) == tuple(256 + i * width for i in range(64)),
            f"wrong sidecar list at {slot}")
    rows = {}
    for pos in range(256, len(raw), width):
        index, cells, proofs, at, block = unpack_from("<QIIQ32s", raw, pos)
        require(index < 64 and index not in rows and at == slot and "0x" + block.hex() == root and
                cells == 56 and proofs == cells + 2048 * blobs, f"bad column at {slot}")
        rows[index] = raw[pos:pos + width]
    return [rows[i] for i in range(64)]


def wrong_proofs(rows):
    # Substitute genuine, correctly encoded proofs from another index.
    # All SSZ fields, cell bytes and the proof count remain well formed.
    at, = unpack_from("<I", rows[-1], 12)
    require(rows[0][at:] != rows[-1][at:], "fixture lacks distinct proofs")
    return response([*rows[:-1], rows[-1][:at] + rows[0][at:]], None)


def prepare(args, directory, events):
    for path, digest in ((args.config, CONFIG_SHA), (args.state, START_SHA), (args.anchor_block, ANCHOR_SHA)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"wrong {path.name}")
    source = args.fixture.resolve() / RANGE
    files, blobs = inputs(source, args.fixture.resolve() / "columns", False)
    hashes, _ = payloads(source)
    directory.mkdir()
    lines, observations, ends = [], [], {}
    verified = retained = 0
    for slot in range(8384, 8416):
        if slot in SLOTS:
            envelope = source / "envelopes" / f"{slot}.ssz"
            data = envelope.read_bytes()
            message, = unpack_from("<I", data)
            root = "0x" + data[message + 16:message + 48].hex()
            require(files[ENVELOPES + root] == envelope, f"wrong signed envelope at {slot}")
            block = args.anchor_block if slot == 8384 else files[BLOCKS + root]
            raw = block.read_bytes()
            start, = unpack_from("<I", raw)
            state = "0x" + raw[start + 48:start + 80].hex()
            # Izar's signed bid follows the VRF, graffiti and three list
            # offsets. Bind its parent and own hash to the envelope chain.
            body = start + unpack_from("<I", raw, start + 80)[0]
            signed = body + unpack_from("<I", raw, body + 33 * 40 + 32 + 3 * 4)[0]
            bid = signed + unpack_from("<I", raw, signed)[0]
            require("0x" + raw[bid:bid + 32].hex() == hashes[retained] and
                    "0x" + raw[bid + 64:bid + 96].hex() == hashes[retained + 1],
                    f"bid differs from signed envelope at {slot}")
            if slot == 8384:
                require(root == PARENT and state == ANCHOR, "wrong signed anchor")
            else:
                lines.append(f"{slot} 0 block {block}")
            lines.append(f"{slot} 1 envelope {envelope}")
            head = slot
            retained += 1
            if slot in blobs:
                source_file = files[COLUMNS + root + INDICES]
                dest = directory / (root + ".ssz")
                if slot in (8384, 8415):
                    rows = sidecars(source_file, slot, root, blobs[slot])
                    ends[slot] = dest, rows
                    dest.write_bytes(response(rows, "reordered"))
                else:
                    shutil.copyfile(source_file, dest)
                verified += 64
        # No column files for the two blob-free blocks, and no traffic at
        # the two missed slots. Each such observation preserves the count.
        lines.append(f"{slot} 2 observe")
        observations.append(dict(slot=slot, head_slot=head, head=root, state=state, branch="full",
                                 index=int(head != slot), source_epoch=261, target_epoch=262, target_root=PARENT,
                                 finalized_epoch=262, execution=hashes[retained], finalized=FIRST,
                                 removed=0, retained=retained, verified=slot == 8415,
                                 availability="verified", verified_columns=verified))
    require(root == HEAD and state == POST and verified == 1792 and len(ends) == 2 and retained == 30,
            "wrong terminal branch commitments")
    events.write_text("\n".join(lines) + "\n")
    return observations, hashes, ends


def paired(args, tmp, invoke, terminal, hashes):
    require(sha256(args.genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong execution genesis")
    # Only a closed seed can be copied by itself. Start both processes on
    # the private copy, never in the seed directory.
    wal = Path(str(args.seed) + "-wal")
    require(args.seed.is_file() and not args.seed.is_symlink() and
            not (wal.exists() and wal.stat().st_size), "expected a closed seed database")
    db = tmp / "engine"
    db.mkdir()
    shutil.copyfile(args.seed, db / "chain.sqlite")

    def labels(read):
        for name, height in (("latest", 7976), ("safe", 7973), ("finalized", 7946)):
            block = read(name)
            require(int(block["number"], 16) == height and block["hash"] == hashes[height - 7946],
                    f"unexpected execution {name}")

    path, rows = terminal
    with server(args, db, args.genesis) as (engine, read):
        require(read("latest")["hash"] == FIRST, "expected execution seed at 7946")
        for bad in (True, False):
            path.write_bytes(wrong_proofs(rows) if bad else response(rows, "reordered"))
            with trace(engine) as (rpc, probe):
                mode = ["--engine", rpc[1], "--jwt", rpc[3], "--bogota-time", "0"]
                invoke(mode=mode, error=ERRORS["proof"] if bad else None)
            wanted = SLOTS[:-1] if bad else SLOTS
            methods = ["engine_exchangeCapabilities"] + ["engine_newPayloadV6"] * len(wanted)
            if not bad:
                methods.append("engine_forkchoiceUpdatedV5")
            require(probe.methods == methods and probe.submitted == wanted and
                    probe.payload_hashes == hashes[1:1 + len(wanted)] and
                    probe.updates == ([] if bad else [hashes[-1]]),
                    f"unexpected Bogota trace {probe.methods} {probe.submitted} {probe.updates}")
            if bad:
                require(read("latest")["hash"] == FIRST, "bad terminal proof changed execution head")
            else:
                labels(read)
    with server(args, db, args.genesis) as (_, read):
        labels(read)
        for height, expected in enumerate(hashes, 7946):
            block = read(hex(height))
            require(int(block["number"], 16) == height and block["hash"] == expected and
                    (height == 7946 or block["parentHash"] == hashes[height - 7947]),
                    f"wrong canonical execution block at {height}")
    print("Verified Bogota retry and restart with latest 7976, safe 7973 and finalized 7946")
    if args.missed_fixture:
        # Continue on the same disposable database. The second run must
        # revalidate the known 8415 payload from the earlier post-state.
        from branch_missed import run as resume
        missed = tmp / "missed"
        missed.mkdir()
        extension = argparse.Namespace(**vars(args))
        extension.fixture = args.missed_fixture
        resume(extension, missed, paired_db=db)


def run(args, tmp):
    directory, events = tmp / "columns", tmp / "events"
    expected, hashes, ends = prepare(args, directory, events)
    columns = ["--require-columns", args.setup, "--column-dir", directory]

    def invoke(flags=columns, *, mode=("--assume-valid",), error=None):
        cmd = [args.binary, "--config", args.config, "--anchor-state-root", ANCHOR,
               "--anchor-block", args.anchor_block, "--events", events, "--target-block-root", HEAD,
               "--target-state-root", POST, *flags, *mode, args.state]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        if error is not None:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.startswith("beacon-forks: ") and error in result.stderr,
                    f"expected {error!r}, got {result.returncode} {result.stderr}")
            return
        require(result.returncode == 0, result.stderr)
        report = result.stdout.splitlines()
        require(len(report) == len(expected), "missing branch observations")
        parents = {}
        for line, observation in zip(report, expected):
            row = json.loads(line)
            # Only roots already reached in the signed chain can be confirmed.
            # A missed slot repeats the preceding root and its parent hash.
            parents[observation["head"]] = hashes[observation["retained"] - 1]
            confirmed = row.get("confirmed")
            require(confirmed in parents, f"confirmation outside known ancestry: {row}")
            want = dict(observation, safe=parents[confirmed],
                        execution_mode="engine" if "--engine" in mode else "assumed")
            if want["slot"] == 8384:
                want["confirmed"] = PARENT
            elif want["slot"] == 8415:
                want["confirmed"] = expected[8413 - 8384]["head"]
                require(want["safe"] == hashes[7973 - 7946], "terminal safe is not the 8412 payload")
            require(all(type(row.get(k)) is type(v) and row[k] == v for k, v in want.items()),
                    f"wrong slot {want['slot']} observation: {row}, expected {want}")

    for flags in (columns[:2], columns[2:], [*columns, "--assume-available"]):
        invoke(flags, error="--assume-available")
    invoke([columns[0], args.config, *columns[2:]], error="wrong KZG trusted setup")
    invoke([*columns, "--bogota-time", "0"], error="--bogota-time requires --engine")
    invoke([*columns[:-1], tmp / "missing"], error="expected column directory")
    path, rows = ends[8384]
    path.unlink()
    invoke(error="expected regular input file")
    for fault in ("root", "slot", "index", "duplicate", "truncated", "incomplete", "cell", "proof"):
        path.write_bytes(response(rows, fault))
        invoke(error=ERRORS[fault])
    path.write_bytes(response(rows, None) + b"\0")
    invoke(error="empty or oversized input file")
    path.write_bytes(response(rows, "reordered"))
    if not args.execution:
        terminal, last = ends[8415]
        terminal.write_bytes(wrong_proofs(last))
        invoke(error=ERRORS["proof"])
        terminal.write_bytes(response(last, "reordered"))
    invoke()
    print("Matched 32 Orb observations, 30 envelopes, 217 blobs and 1792 verified columns", flush=True)
    if args.execution:
        paired(args, tmp, invoke, ends[8415], hashes)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    for name in ("state", "anchor-block", "config", "fixture", "setup"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("execution", "genesis", "seed"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--missed-fixture", type=Path, help="continue the paired run through Orb 8418")
    parser.add_argument("--beacon", type=Path, help="beacon executable for the missed-boundary replay")
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 33))
    args = parser.parse_args()
    if len({bool(args.execution), bool(args.genesis), bool(args.seed)}) != 1:
        parser.error("supply --execution, --genesis and --seed together")
    if bool(args.missed_fixture) != bool(args.beacon) or (args.missed_fixture and not args.execution):
        parser.error("--missed-fixture and --beacon require a paired run and each other")
    with tempfile.TemporaryDirectory() as directory:
        run(args, Path(directory))
