#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay public Hegotá devnet 1 checkpoints from a paired offline archive."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from orbit import require

REPORT = Path(__file__).resolve().parents[1] / "docs/results/hegota-1-paired.jsonl"
GENESIS = "357ad23ee5e13fdac17b9f33a6f32abc58c349785af53eccbb277c87f6987855"
GENESIS_BLOCK = "0xc591f32088200b61ee7e9d1e9566bff37f07728cdf10ddd95fc8b5a306b96acb"
GENESIS_STATE = "0x887aebaa882fcb9539860e92a2529c437ce706825a528322901f846311ebcf07"
CONFIG = "4c6f8923bf7b273d899b1369ccc924f7af37d1c0715e120e1ab6c714a0b319d3"
ROOT = re.compile("0x[0-9a-f]{64}")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def checkpoints(args):
    require(digest(args.config) == CONFIG, "wrong Hegotá devnet 1 configuration")
    with args.state.open("rb") as f:
        f.seek(40)
        start = int.from_bytes(f.read(8), "little")
    rows = {0: dict(end=0, sha256=GENESIS, block=GENESIS_BLOCK, state=GENESIS_STATE)}
    end = 0
    for line in args.report.read_text().splitlines():
        row = json.loads(line)
        require(all(type(row[k]) is int for k in
                    ("start", "end", "blocks", "envelopes", "columns", "cell_proofs")) and
                row["start"] == end and 0 < row["blocks"] <= row["end"] - end and
                0 < row["envelopes"] <= row["blocks"] + (end != 0) and
                0 <= row["columns"] <= 64 * row["envelopes"] and row["columns"] % 64 == 0 and
                row["cell_proofs"] >= row["columns"] and row["cell_proofs"] % 64 == 0 and
                (row["columns"] == 0) == (row["cell_proofs"] == 0),
                f"invalid paired range after {end}")
        end = row["end"]
        require(all(ROOT.fullmatch(row[k]) for k in ("block", "state")) and
                all(re.fullmatch("[0-9a-f]{64}", row[k]) for k in ("sha256", "cl", "el")),
                f"invalid checkpoint digest at {end}")
        labels = row["labels"]
        require(labels["safe"] == labels["finalized"], f"unexpected execution labels at {end}")
        for name in ("latest", "safe", "finalized"):
            label = labels[name]
            if name != "latest" and label is None:
                continue
            height, root = label
            require(type(height) is int and 0 <= height <= labels["latest"][0] and ROOT.fullmatch(root),
                    f"invalid {name} execution label at {end}")
        rows[end] = row
    through = args.through if args.through is not None else end
    require(start in rows and through in rows and start < through, "select two saved checkpoints")
    require(digest(args.state) == rows[start]["sha256"], "wrong starting state SSZ")
    return [row for slot, row in rows.items() if start <= slot <= through]


def files(folder):
    require(folder.is_dir() and not folder.is_symlink(), f"invalid directory {folder}")
    entries = set(folder.iterdir())
    require(all(p.is_file() and not p.is_symlink() and p.stat().st_size for p in entries),
            f"invalid archive objects in {folder}")
    return entries


def inputs(archives, a, b, pending):
    start, end = a["end"], b["end"]
    matches = [p for base in archives for p in (base / "ranges").glob(f'*-{end:020d}-{b["block"]}')]
    require(len(matches) == 1 and not matches[0].is_symlink(), f"need one range ending at {end}")
    folder, = matches
    anchor, header, *records = (folder / "manifest.tsv").read_text().splitlines()
    tag, slot, head, state, status, mode = anchor.split("\t")
    require(tag == "# eth-cl-cpp-archive-v1" and slot == str(start) and mode == "engine" and
            ROOT.fullmatch(head) and ROOT.fullmatch(state) and
            (head, state) == (a["block"], a["state"]) and
            (status in ("verified", "skipped") if start else status == "none") and
            header == "slot\tblock_root\tparent_root\tstate_root\tenvelope" and
            len(records) == b["blocks"], f"wrong archive anchor or count at {start}")
    blocks, selected, headers = [], [], []
    last = start
    for record in records:
        raw, block, parent, post, mark = record.split("\t")
        slot = int(raw)
        require(raw == str(slot) and last < slot <= end and parent == head and
                ROOT.fullmatch(block) and ROOT.fullmatch(post) and mark in ("verified", "skipped"),
                f"invalid manifest record at {slot}")
        blocks.append(folder / f"blocks/{slot:020d}.ssz")
        headers.append(f"{slot} {block} state {post}")
        if mark == "verified":
            selected.append(slot)
        last, head = slot, block
    require((last, head, post, mark) == (end, b["block"], b["state"], "verified") and
            folder.name == f'{blocks[0].stem}-{end:020d}-{head}' and
            files(folder / "blocks") == set(blocks), f"wrong signed block inventory at {end}")
    # Follow rechecks a selected anchor. Offline blocks starts with its first child.
    payloads = folder / "envelopes"
    expected = {payloads / f"{s}.ssz" for s in selected}
    if status == "verified":
        anchor = payloads / f"{start}.ssz"
        expected.add(anchor)
        if pending:
            require(digest(anchor) == pending, f"changed anchor envelope at {start}")
    require(len(expected) == b["envelopes"] and files(payloads) == expected,
            f"wrong envelope inventory at {end}")
    columns = folder / "columns"
    names = files(columns) if columns.exists() else set()
    require(len(names) * 64 == b["columns"] and all(payloads / p.name in expected for p in names),
            f"wrong column inventory at {end}")
    return state, blocks, payloads, headers, selected


def replay(args, tmp):
    rows = checkpoints(args)
    clients = {"cpp": args.beacon}
    if args.rattle:
        require(digest(args.beacon) != digest(args.rattle), "expected distinct client executables")
        clients["rattle"] = args.rattle
    states = dict.fromkeys(clients, args.state)
    pending = None
    for i, (a, b) in enumerate(zip(rows, rows[1:])):
        end = b["end"]
        root, blocks, payloads, headers, selected = inputs(args.archive, a, b, pending)
        for name, exe in clients.items():
            dest = tmp / f"{name}-{i % 2}.ssz"
            cmd = [exe, "blocks", "--config", args.config, "--threads", str(args.threads),
                   "--payload-dir", payloads, "--out", dest]
            if name == "cpp":
                cmd.extend(["--trace-payloads", "--state-root", root, "--target-root", b["block"]])
            report = subprocess.check_output([*cmd, states[name], *blocks], text=True, timeout=900).splitlines()
            require(digest(dest) == b["sha256"], f"{name} state SSZ mismatch at {end}")
            if name == "cpp":
                require([s for s in report if s[:1].isdigit()] == headers and
                        f'state_root {b["state"]}' in report and f'block_root {b["block"]}' in report and
                        f'blocks {len(blocks)} envelopes {len(selected)} engine unchecked' in report,
                        f"wrong replay report at {end}")
                trace = [s.split() for s in report if s.startswith("payload ")]
                require([int(p[1]) for p in trace] == selected and
                        [int(trace[-1][2]) - 1, trace[-1][4]] == b["labels"]["latest"],
                        f"wrong selected payloads or terminal parent at {end}")
            if i:
                states[name].unlink()
            states[name] = dest
        pending = digest(payloads / f"{end}.ssz")
        print(f'{a["end"]} to {end} matched {b["sha256"]} with {", ".join(clients)}', flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True, help="genesis or a reported checkpoint SSZ")
    parser.add_argument("--archive", type=Path, action="append", required=True)
    parser.add_argument("--report", type=Path, default=REPORT)
    parser.add_argument("--rattle", type=Path)
    parser.add_argument("--through", type=int, help="last checkpoint slot (default final report row)")
    parser.add_argument("--threads", type=int, default=2)
    with TemporaryDirectory() as directory:
        replay(parser.parse_args(), Path(directory))
