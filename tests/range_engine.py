#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Sync a cached Orb archive over stream sockets into a disposable eth-cpp database."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orbit import EL_GENESIS, EL_HASHES, GENESIS, HEAD, PAYLOADS, STATE, STATE_SHA, capture, require
from orbit_engine import GENESIS_SHA, server
from range_peer import source_peer


def run(args, tmp):
    config, state, blocks = capture(args.cache, True)
    genesis = args.cache / "execution/genesis-spec.json"
    require(sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "unexpected EL genesis")
    common = ["--config", config, "--threads", str(args.jobs), "--state-root", GENESIS]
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
    cli = [args.client, *common, "--out", out, "--archive-dir", dest]
    base = [*cli, "--target-slot", "192"]
    goals = ["--target-root", HEAD, "--target-state-root", STATE]
    for flags in (goals[:2], goals[2:], [*goals, "--timeout-ms", "0"],
                  [*goals, "--update-forkchoice"], [*goals, "--bogota-time", "0"]):
        proc = subprocess.run([*base, *flags, state, source], capture_output=True, timeout=30)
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

    def check(read):
        for label, height in labels.items():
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
        bad = subprocess.run([*cli, *mode, "--target-slot", "2", "--target-root", second,
                              "--target-state-root", GENESIS, state, tiny_range],
                             text=True, capture_output=True, timeout=60)
        require(bad.returncode == 1 and "target mismatch" in bad.stderr, "wrong target accepted")
        require(out.read_bytes() == b"last good" and not list(dest.glob("ranges/*")) and
                not list(dest.glob(".stage-*")) and read("latest")["hash"] == EL_GENESIS,
                "failed target advanced the execution head or published a range")

        print("Engine payload profile", "Bogota V6" if activation == "0" else "Amsterdam V5", flush=True)
        with source_peer(args, common, state, source) as (inputs, bridge):
            result = subprocess.check_output([*base, *mode, *goals, *inputs], text=True, timeout=480)
            if bridge:
                count = int(result.split("exchanges ")[1].split()[0])
                require(count == 28, "unexpected stream count")
                methods = [bridge.stdout.readline().strip().split() for _ in range(count)]
                require([int(num) for num, _ in methods] == list(range(1, count + 1)),
                        "mismatched peer stream count")
                require(methods[0][1] == "/eth2/beacon_chain/req/status/2/ssz_snappy",
                        "missing initial Status v2")
                print("Negotiated", count, "streams", sorted({name for _, name in methods}))
        require(f"slot 192\nblock_root {HEAD}\nstate_root {STATE}\n" in result and
                "blocks 177 envelopes 176 engine enabled" in result and
                "exchanges " in result, "incomplete range sync")
        require(sha256(out.read_bytes()).hexdigest() == STATE_SHA, "wrong checkpoint bytes")
        received, = (dest / "ranges").iterdir()
        require(received.name == source.name, "wrong destination range")
        for group in ("blocks", "envelopes"):
            originals = sorted((source / group).iterdir())
            copies = sorted((received / group).iterdir())
            require([p.name for p in originals] == [p.name for p in copies] and
                    all(a.read_bytes() == b.read_bytes() for a, b in zip(originals, copies)),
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
    parser.add_argument("--separate", action="store_true", help="use separate C++ peers")
    parser.add_argument("--libp2p", type=Path, help="interpose the test-only Go libp2p pair")
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    parser.add_argument("--jobs", type=int, default=6, choices=range(1, 65))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
