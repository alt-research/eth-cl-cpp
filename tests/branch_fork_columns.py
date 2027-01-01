#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check offline Fulu, Gloas and Heze availability during signed branch replay."""
import argparse
from pathlib import Path
from struct import pack
import subprocess
import tempfile

from backfill_cli import GLOAS_16, GLOAS_GENESIS
from branch_column_gossip import execute
from branch_gossip import topic
from branch_slashing_gossip import message, number, pinned, root, uncompressed
from orbit import require
from rest_blobs import encoded
from rest_block_rewards import field
from rest_fulu_columns import ANCHOR, FIRST, HEAD, POST, archive

MISSED = "0x7a37e0fee91131272dbedfd4c42823112e1046e2530bb40cfe15ae83250b852e"
# Signed slot-8 envelope, then a signed 15-blob bid with no delivered envelope.
PINS = {
    "gloas": ("7cfbb857c89efa2ce0d79463e44a87c6f3a052aaa4619e78b8dcb918981306df",
              "fffe8adfa3b364e804294dccbf579d21cc8f1897f09f0580813b07bfe2ecf19e",
              "0xe05d7cd3f79a3a9cbb8d7a6812582b7ffbbb93b4287634d81694372f26553877"),
    "heze": ("1e37008f9b95e2ecba10facaab26328a13c5ed6cfcefd7afa62a254348e0b031",
             "58ffce5e248aa70e1ee1e0ec228ce6f894150dd5865b942cad69d575f499e1b5",
             "0xae49129410d178a1a4d6d26a072821978b671f6964a79ca40816d53cc84935b2"),
}


def transition(args, config, start, trusted, head, state, out, *blocks):
    action = ["blocks", "--target-root", head] if blocks else ["slots"]
    cmd = [args.build / "beacon", *action, "--config", config, "--quiet", "--threads", "2",
           "--state-root", trusted, "--out", out, start, *(blocks or ["8"])]
    result = subprocess.check_output(cmd, text=True, timeout=60).splitlines()
    require("state_root " + state in result and "block_root " + head in result, "wrong replay roots")


def replay(args, tmp, config, head, state, start, events, *, error=None, mode="--assume-valid",
           assumed=False, setup=None, indices=None):
    log = tmp / "events"
    flags = (["--assume-available"] if assumed else
             ["--require-columns", setup or args.setup, "--column-dir", tmp / "columns"])
    if indices is not None:
        flags.extend(["--column-indices", ",".join(map(str, indices))])
    cmd = [args.build / "beacon-forks", "--config", config, "--target-block-root", head,
           "--target-state-root", state, "--events", log, mode, *flags, *start]
    return execute(cmd, log, events, error)


def fulu(args, tmp):
    # This helper pins the complete upstream PeerDAS case and replays its two
    # signed blocks from genesis. It does not start an HTTP server.
    source, directory, last, columns = archive(args, tmp)
    config = source[source.index("--config") + 1]
    initial = source[source.index("--archive-state") + 1]
    first = config.parent / f"block_{FIRST}.ssz_snappy"
    second = config.parent / f"block_{HEAD}.ssz_snappy"
    start = ["--genesis-state-root", ANCHOR, initial]
    direct = [f"1 0 block {first}", "1 2 observe", f"2 0 block {second}", "2 2 observe"]
    wire = [*direct[:2], f"2 0 gossip {topic('fdb20282', 'beacon_block')} {second}", direct[-1]]
    common = args, tmp, config, HEAD, POST
    control = replay(*common, start, direct, assumed=True)
    require([row["head"] for row in control] == [FIRST, HEAD] and control[-1]["state"] == POST and
            control[-1]["verified"], "wrong Fulu branch")
    for slot, head in ((1, FIRST), (2, HEAD)):
        (directory / (head + ".ssz")).write_bytes(encoded(columns[slot][:64][::-1]))
    checked = replay(*common, start, wire)
    require(checked == [dict(row, availability="verified", verified_columns=64 * row["slot"])
                        for row in control], "Fulu availability changed observations")
    # A native requester can select a reconstructible set outside 0..63.
    odd = range(127, 0, -2)
    replay(*common, start, wire, indices=odd, error="unrequested or repeated column response")
    replay(*common, start, wire, indices=odd, assumed=True, error="--column-indices requires --require-columns")
    replay(*common, start, wire, indices=[1] * 64, error="column indices must be distinct and increasing in 0..127")
    replay(*common, start, wire, indices=range(63), error="expected 64 distinct comma-separated column indices in 0..127")
    for slot, head in ((1, FIRST), (2, HEAD)):
        (directory / (head + ".ssz")).write_bytes(encoded(columns[slot][1::2]))
    require(replay(*common, start, wire, indices=odd) == checked, "odd column replay changed observations")
    override = ["--anchor-column-indices", ",".join(map(str, odd))]
    replay(*common, [*override, *start], wire,
           error="--anchor-column-indices requires --require-columns and a signed checkpoint")
    for slot, head in ((1, FIRST), (2, HEAD)):
        (directory / (head + ".ssz")).write_bytes(encoded(columns[slot][:64][::-1]))
    # Withhold slots 3..8 and authenticate the earlier signed anchor. The
    # lookup must still use slot 2 and the original signed header.
    boundary = tmp / "boundary.ssz"
    transition(args, config, source[-1], POST, HEAD, MISSED, boundary)
    anchor = ["--anchor-state-root", MISSED, "--anchor-block", last, "--post-block-state",
              source[-1], boundary]
    row, = replay(*common, anchor, ["8 2 observe"])
    require(row["slot"] == 8 and row["head_slot"] == 2 and row["head"] == HEAD == row["target_root"]
            and row["verified_columns"] == 64 and row["verified"], "wrong missed Fulu anchor")
    terminal = directory / (HEAD + ".ssz")
    terminal.write_bytes(encoded(columns[2][1::2]))
    replay(*common, anchor, ["8 2 observe"], error="unrequested or repeated column response")
    require(replay(*common, [*override, *anchor], ["8 2 observe"]) == [row],
            "anchor column selection changed checkpoint observation")
    terminal.unlink()
    replay(*common, anchor, ["8 2 observe"], error="expected regular input file")
    replay(*common, start, direct, error="expected regular input file", mode="--consensus-only")
    # The valid first block must not produce partial reports on a bad second one.
    rows = columns[2]
    faults = [(rows[64], "unrequested or repeated column response"),
              (rows[0], "unrequested or repeated column response"),
              (columns[1][63], "wrong signed Fulu column header")]
    for pos, reason in ((132, "wrong signed Fulu column header"), (228, "invalid Fulu commitments branch"),
                        (4452, "wrong Fulu column commitments"), (4548, "invalid column subset KZG proof")):
        changed = bytearray(rows[63])
        changed[pos] ^= 1
        faults.append((changed, reason))
    for bad, reason in faults:
        terminal.write_bytes(encoded([*rows[:63], bad]))
        replay(*common, start, direct, error=reason)
    return columns[1][:64]


def split_payloads(args, tmp, fork):
    base = args.vectors / "minimal" / fork
    full, pending, missed = PINS[fork]
    case = base / "fork_choice/on_attestation/pyspec_tests/validate_on_attestation_beacon_root_payload_check"
    cfg, out = case / "config.yaml", tmp / "anchor.ssz"
    require(pinned([cfg, case / "steps.yaml", *case.glob("*.ssz_snappy")], case) == full,
            f"changed {fork} slot-8 fixture")
    blocks = sorted(case.glob("block_*.ssz_snappy"), key=lambda p: number(message(p)[:8]))[:8]
    genesis = root(uncompressed((case / "anchor_block.ssz_snappy").read_bytes())[48:80])
    envelope, = case.glob("execution_payload_envelope_*.ssz_snappy")
    env = message(envelope)
    head, state = root(env[16:48]), root(message(blocks[-1])[48:80])
    transition(args, cfg, case / "anchor_state.ssz_snappy", genesis, head, state, out, *blocks)
    start = ["--anchor-state-root", state, "--anchor-block", blocks[-1], out]
    row, = replay(args, tmp, cfg, head, state, start, [f"8 1 envelope {envelope}", "8 2 observe"])
    require(row["branch"] == "full" and row["execution"] == root(field(env)[472:504]) and
            row["availability"] == "verified" and row["verified_columns"] == 0 and row["verified"],
            f"wrong {fork} blob-free envelope")

    # The signed 15-blob bid fixture includes no envelope. A missed
    # boundary with an empty head must not fetch columns or award credit.
    case = base / "networking/gossip_data_column_sidecar/pyspec_tests/gossip_data_column_sidecar__valid"
    cfg = case / "config.yaml"
    require(pinned([cfg, *case.glob("*.ssz_snappy")], case) == pending, f"changed {fork} blob bid")
    parent, child = sorted(case.glob("block_*.ssz_snappy"), key=lambda p: number(message(p)[:8]))
    genesis = root(message(parent)[48:80])
    column, = case.glob("data_column_sidecar_*.ssz_snappy")
    raw = uncompressed(column.read_bytes())
    require(len(raw) == 56 + 2096 * 15, "wrong sidecar size")
    head, state = root(raw[24:56]), root(message(child)[48:80])
    transition(args, cfg, case / "state.ssz_snappy", genesis, head, state, out, child)
    boundary = tmp / "boundary.ssz"
    transition(args, cfg, out, state, head, missed, boundary)
    start = ["--anchor-state-root", missed, "--post-block-state", out, "--anchor-block", child, boundary]
    row, = replay(args, tmp, cfg, head, state, start, ["8 2 observe"], mode="--consensus-only")
    require(row["branch"] == "empty" and row["head_slot"] == 1 and row["verified_columns"] == 0
            and row["verified"], f"wrong {fork} undelivered bid")


def devnet(args, tmp, rows):
    cfg, out = args.devnet / "config.yaml", tmp / "gloas.ssz"
    blocks = [args.devnet / f"blocks/{i:08}.ssz" for i in range(1, 17)]
    state = root(field(blocks[-1].read_bytes())[48:80])
    transition(args, cfg, args.devnet / "states/start.ssz", GLOAS_GENESIS, GLOAS_16, state, out, *blocks)
    start = ["--anchor-state-root", state, "--anchor-block", blocks[-1], out]
    env = args.devnet / "envelopes/16.ssz"
    require(number(field(field(env.read_bytes()))[512:520]) == 6 * 131072, "wrong blob gas")
    common = args, tmp, cfg, GLOAS_16, state, start, [f"16 1 envelope {env}", "16 2 observe"]
    replay(*common, error="expected regular input file")
    # Authentic cells and proofs from two unrelated blobs, repeated to match
    # this signed six-blob bid. All Gloas SSZ fields and indices are correct.
    foreign = [pack("<QIIQ32s", i, 56, 56 + 6 * 2048, 16, bytes.fromhex(GLOAS_16[2:]))
               + row[356:4452] * 3 + row[4548:] * 3 for i, row in enumerate(rows)]
    (tmp / "columns" / (GLOAS_16 + ".ssz")).write_bytes(encoded(foreign))
    replay(*common, error="invalid column subset KZG proof")
    replay(*common, error="wrong KZG trusted setup", setup=cfg)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--devnet", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        rows = fulu(args, tmp)
        for fork in PINS:
            split_payloads(args, tmp, fork)
        devnet(args, tmp, rows)
    print("Checked 128 Fulu columns, signed checkpoint recovery, Gloas and Heze full/empty branches, "
          "and missing or mismatched column rejection.")
