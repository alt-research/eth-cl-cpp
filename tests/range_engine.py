#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Sync a cached Orb archive over stream sockets into a disposable eth-cpp database."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
from shutil import copytree
import subprocess
import tempfile

from orbit import EL_GENESIS, EL_HASHES, GENESIS, HEAD, PAYLOADS, SLOTS, STATE, STATE_SHA, capture, require
from orbit_engine import GENESIS_SHA, server
from range_light import frame, u64
from range_peer import source_peer

WINDOW = 16
HEAD_130 = "0x495c6ca8c71baa261f882091e11a66fac0d1be7d197a632e125b126bb8bd604c"
STATE_130 = "0x00cdb4c12c9a59b7837f3eeff16bccb5ec78e2c24e83fe1b4a132335fd8097c5"


def reverse_requests(blocks, anchor, end):
    # Derive all ancestor roots from the captured signed children's parent
    # fields and the pinned terminal root, independently of the archive index.
    roots = {SLOTS[-1]: bytes.fromhex(HEAD[2:])}
    for parent, child in zip([0, *SLOTS[:-1]], blocks):
        with child.open("rb") as source:
            source.seek(int.from_bytes(source.read(4), "little") + 16)
            roots[parent] = source.read(32)
    # The post-state at 130 finalized epoch 2, whose block is at slot 64.
    finality = roots[64] + u64(2) if anchor else bytes(40)
    yield "status/2", bytes.fromhex("8f08b7c1") + finality + roots[anchor] + u64(anchor) + u64(anchor + 1)
    slots = [slot for slot in SLOTS if anchor < slot <= end]
    descending = slots[::-1]
    for i in range(0, len(descending), WINDOW):
        child = descending[i - 1] if i else descending[0]
        yield "beacon_blocks_by_head/1", roots[descending[i]] + u64(min(WINDOW, child - anchor))
    # A replay batch consumes parent bids, including a resumed anchor.
    # Only the last batch also requests its terminal bid.
    ancestry = [anchor, *slots]
    for i in range(0, len(slots), WINDOW):
        stop = i + WINDOW if i + WINDOW < len(slots) else len(ancestry)
        parents = ancestry[i:stop]
        yield "execution_payload_envelopes_by_root/1", b"".join(roots[s] for s in parents if s in PAYLOADS)


def check_streams(bridge, count, blocks, by_head, anchor, *, end=SLOTS[-1], offset=0):
    expected = list(reverse_requests(blocks, anchor, end)) if by_head else []
    require(count == (len(expected) if by_head else 28), "unexpected stream count")
    names = set()
    for number in range(1, count + 1):
        index, method, *trace = bridge.stdout.readline().split()
        if getattr(bridge, "native_peer", None):
            # The prefix and full resume intentionally run in separate
            # requester processes. Each must share one connection internally.
            require(trace.pop() == ("2" if offset else "1"), "connection changed mid-range")
        require(int(index) == offset + number, "mismatched peer stream count")
        if number == 1:
            require(method == "/eth2/beacon_chain/req/status/2/ssz_snappy", "missing initial Status v2")
        if by_head:
            name, request = expected[number - 1]
            require(method == f"/eth2/beacon_chain/req/{name}/ssz_snappy" and
                    trace == [sha256(frame(request)).hexdigest()], f"wrong {name} request on stream {number}")
        names.add(method)
    print("Negotiated", count, "streams", sorted(names), flush=True)


def native_status(bridge, report, fallback):
    if not getattr(bridge, "native_peer", None):
        return 0
    skipped = int(fallback)
    require(f"libp2p_peer {bridge.native_peer}" in report.splitlines() and
            f"status_requests {1 + skipped} selected_peer {skipped}" in report.splitlines(),
            "incorrect authenticated Status selection")
    return skipped


def run(args, tmp):
    anchor = 130 if args.resume_130 else 0
    config, state, blocks = capture(args.cache, True)
    genesis = args.cache / "execution/genesis-spec.json"
    require(sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "unexpected EL genesis")
    network = ["--config", config, "--threads", str(args.jobs)]
    common = [*network, "--state-root", GENESIS]
    replay = [args.beacon, "blocks", *common, "--payload-dir", args.cache / "envelopes",
              "--quiet", "--trace-payloads", state]
    src = tmp / "source"
    report = subprocess.check_output([*replay, "--archive-dir", src, *blocks], text=True, timeout=480)
    require(f"block_root {HEAD}\n" in report and f"state_root {STATE}\n" in report, "bad source roots")
    rows = [line.split() for line in report.splitlines() if line.startswith("payload ")]
    require([int(row[1]) for row in rows] == PAYLOADS, "wrong source payload slots")
    hashes = sha256(bytes.fromhex(EL_GENESIS[2:]))
    previous = EL_GENESIS
    for height, row in enumerate(rows, 1):
        require(int(row[2]) == height and row[4] == previous, "disconnected archived payload")
        previous = row[3]
        hashes.update(bytes.fromhex(previous[2:]))
    require(hashes.hexdigest() == EL_HASHES, "wrong execution commitments")
    source, = (src / "ranges").iterdir()
    dest = tmp / "received"
    out = tmp / "checked.ssz"
    out.write_bytes(b"last good")
    cli = [args.client, *network, "--out", out, "--archive-dir", dest]
    if args.by_head:
        cli.extend(["--by-head", "--slots-per-request", str(WINDOW)])
    base = [*cli, "--target-slot", "192"]
    goals = ["--target-root", HEAD, "--target-state-root", STATE]
    for flags in (goals[:2], goals[2:], [*goals, "--timeout-ms", "0"],
                  [*goals, "--update-forkchoice"], [*goals, "--bogota-time", "0"]):
        proc = subprocess.run([*base, "--state-root", GENESIS, *flags, state, source],
                              capture_output=True, timeout=30)
        require(proc.returncode == 1 and out.read_bytes() == b"last good" and not dest.exists(),
                "invalid CLI input accepted or checkpoint changed")

    # The local source and receiver must independently check the same block
    # and state roots. A bad target cannot publish a prefix or notify the EL.
    tiny = tmp / "two-block-source"
    subprocess.check_output([*replay, "--archive-dir", tiny, *blocks[:2]], timeout=60)
    tiny_range, = (tiny / "ranges").iterdir()
    child = blocks[2].read_bytes()
    start = int.from_bytes(child[:4], "little") + 16
    second = "0x" + child[start:start + 32].hex()
    database = tmp / "database"
    labels = {"latest": 175, "safe": 117, "finalized": 117}

    def check(read, expected=labels):
        for label, height in expected.items():
            block = read(label)
            require(int(block["number"], 16) == height and block["hash"] == rows[height - 1][3],
                    "unexpected execution " + label)

    with server(args, database, genesis) as (engine, read):
        require(read("latest")["hash"] == EL_GENESIS, "expected fresh execution genesis")
        methods = subprocess.check_output([args.beacon, "engine", *engine], text=True, timeout=60)
        # The original Orb EL only understands V5. Explicitly exercise the
        # supported activation profile without ever retrying a rejected payload.
        activation = "0" if "engine_newPayloadV6" in methods.splitlines() else str(2**64 - 1)
        mode = [*engine, "--update-forkchoice", "--bogota-time", activation]
        bad = subprocess.run([*cli, *mode, "--state-root", GENESIS, "--target-slot", "2", "--target-root", second,
                              "--target-state-root", GENESIS, state, tiny_range],
                             text=True, capture_output=True, timeout=10)
        require(bad.returncode == 1 and "target mismatch" in bad.stderr, "wrong target accepted")
        require(out.read_bytes() == b"last good" and not list(dest.glob("ranges/*")) and
                not list(dest.glob(".stage-*")) and read("latest")["hash"] == EL_GENESIS,
                "failed target advanced the execution head or published a range")

        print("Engine payload profile", "Bogota V6" if activation == "0" else "Amsterdam V5", flush=True)
        checkpoint = state
        if anchor:
            checkpoint = tmp / "130.ssz"
            prefix = blocks[:SLOTS.index(anchor) + 1]
            report = subprocess.check_output([*replay, *mode, "--out", checkpoint, "--target-root", HEAD_130,
                                              "--archive-dir", dest, *prefix], text=True, timeout=480)
            require(f"state_root {STATE_130}\n" in report and "finalized_epoch 2 " in report and
                    read("latest")["hash"] == rows[PAYLOADS.index(anchor)][3], "wrong checkpoint at 130")
        with source_peer(args, common, state, source, checkpoint) as (inputs, bridge):
            trusted = STATE_130 if anchor else GENESIS
            offset = 0
            if anchor:
                # The missed-anchor driver imports the checkpoint constants above.
                from orb_missed_anchor import HEAD as tip, STATE as root, STATE_SHA as digest

                # Existing ranges are immutable. Give the shorter replay its own
                # output and archive, retaining the local slot-64 finality witness.
                short = tmp / "135.ssz"
                branch = tmp / "received-135"
                copytree(dest, branch, copy_function=os.link)
                prior = PAYLOADS.index(64)  # ePBS checkpoint commits to the parent payload.
                final = rows[prior - 1][3]
                require(final == rows[prior][4] and final != rows[labels["finalized"] - 1][3],
                        "expected distinct local and advertised finality")
                expected = {"latest": PAYLOADS.index(anchor) + 1, "safe": prior, "finalized": prior}
                check(read, expected)
                cmd = [args.client, *network, "--out", short, "--archive-dir", branch, "--by-head",
                       "--slots-per-request", str(WINDOW), "--state-root", trusted, *mode,
                       "--current-slot", "192", "--target-slot", "135", "--target-root", tip,
                       "--target-state-root", root, *inputs]
                report = subprocess.check_output(cmd, text=True, timeout=120)
                latest = rows[PAYLOADS.index(134)][3]
                require(f"execution_head {latest} safe {final} finalized {final}" in report.splitlines() and
                        f"slot 135\nblock_root {tip}\nstate_root {root}\n" in report and
                        "blocks 3 envelopes 3 engine enabled\nexchanges 3 " in report,
                        "wrong advanced-peer execution result: " + report)
                require(sha256(short.read_bytes()).hexdigest() == digest, "wrong slot-135 checkpoint")
                check(read, {**expected, "latest": PAYLOADS.index(134) + 1})
                # Status, one ancestor request and one envelope request for 130/134/135.
                offset = 3
                if bridge:
                    native_status(bridge, report, False)
                    check_streams(bridge, offset, blocks, True, anchor, end=135)
                print("Peer 192 verified to 135, EL through 134, pending 135, retained epoch 2", flush=True)
            result = subprocess.check_output([*base, "--state-root", trusted, *mode, *goals, *inputs],
                                             text=True, timeout=480)
            if bridge:
                count = int(result.split("exchanges ")[1].split()[0])
                skipped = native_status(bridge, result, args.by_head and not anchor)
                check_streams(bridge, count - skipped, blocks, args.by_head, anchor, offset=offset)
        counts = "blocks 57 envelopes 57" if anchor else "blocks 177 envelopes 176"
        require(f"slot 192\nblock_root {HEAD}\nstate_root {STATE}\n" in result and
                counts + " engine enabled" in result and
                "exchanges " in result, "incomplete range sync")
        require(sha256(out.read_bytes()).hexdigest() == STATE_SHA, "wrong checkpoint bytes")
        received = sorted((dest / "ranges").iterdir())
        if anchor:
            require(len(received) == 2 and (received[1] / "envelopes/130.ssz").is_file(),
                    "missing recovered anchor envelope")
        else:
            require(len(received) == 1 and received[0].name == source.name, "wrong destination range")
        for group in ("blocks", "envelopes"):
            originals = [p.name for p in (source / group).iterdir()]
            copies = [p for directory in received for p in (directory / group).iterdir()]
            if anchor and group == "envelopes":
                originals.append("130.ssz")
            require(sorted(originals) == sorted(p.name for p in copies) and
                    all((source / group / p.name).read_bytes() == p.read_bytes() for p in copies),
                    "changed archived " + group)
        check(read)
        print(result.strip(), flush=True)
    with server(args, database, genesis) as (_, read):
        check(read)
        for row in rows[:-1]:
            block = read(hex(int(row[2])))
            require(block["hash"] == row[3] and block["parentHash"] == row[4] and
                    block["stateRoot"] == row[5] and len(block["transactions"]) == int(row[6]) and
                    int(block["gasUsed"], 16) == int(row[7]), "wrong canonical execution data")
    print("Verified 175 canonical execution blocks after restart, pending 176, safe and finalized 117")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("client", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("--by-head", action="store_true", help="fetch blocks by descending parent links")
    parser.add_argument("--resume-130", action="store_true", help="resume --by-head from slot 130 on separate peers")
    parser.add_argument("--separate", action="store_true", help="use separate C++ peers")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--libp2p", type=Path, help="interpose the test-only Go libp2p pair")
    group.add_argument("--native-libp2p", type=Path, help="use a native libp2p requester")
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    parser.add_argument("--jobs", type=int, default=6, choices=range(1, 65))
    args = parser.parse_args()
    if args.resume_130:
        args.by_head = args.separate = True
    with tempfile.TemporaryDirectory() as folder:
        run(args, Path(folder))
