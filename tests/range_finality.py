#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify a proof-selected range against the signed 39-block Fulu/Gloas archive."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from follow_finality import GENESIS, HEAD as TIP, FINAL as BLOCK16, POST16, snapshot
from orbit import require
from orbit_siblings import header_root
from range_light import (ENVELOPES, FINAL, HEAD, RANGE, archive, damaged, frame, interval, method,
                         query, scripted_peers, serve, u64, unpack)


STATUS = method("status", 2)
GLOAS = bytes.fromhex("637c25d2")
FULU = bytes.fromhex("b11e37f7")
TARGET = bytes.fromhex(BLOCK16[2:])
# Minimal Gloas LightClientHeader has a fixed BeaconBlockHeader, execution
# block hash and eleven proof nodes. The finality branch has nine nodes.
HEADER = 112 + 32 + 11 * 32
AGGREGATE = 2 * HEADER + 9 * 32


def branch(node, siblings, index):
    for i in range(0, len(siblings), 32):
        other = siblings[i:i + 32]
        node = sha256(other + node if index & 1 else node + other).digest()
        index >>= 1
    require(index == 1, "wrong proof depth")
    return node


def inspect_proof(peer, blocks):
    raw, = unpack(query(peer, FINAL), GLOAS.hex())
    require(len(raw) == AGGREGATE + 4 + 96 + 8 and raw[-8:] == u64(39),
            "unexpected minimal Gloas finality layout")
    for slot, offset in ((38, 0), (16, HEADER)):
        header = raw[offset:offset + HEADER]
        require(header[:8] == u64(slot) and header[:80] == blocks[slot][100:180],
                f"light header does not match block {slot}")
        fields = {"slot": slot, "proposer_index": int.from_bytes(header[8:16], "little"),
                  "parent_root": "0x" + header[16:48].hex(), "state_root": "0x" + header[48:80].hex(),
                  "body_root": "0x" + header[80:112].hex()}
        require(header_root(fields) == "0x" + blocks[slot + 1][116:148].hex(),
                f"child does not commit to header {slot}")
        require(branch(header[112:144], header[144:], 2856) == header[80:112],
                f"bad execution commitment at slot {slot}")
    require(branch(TARGET, raw[2 * HEADER:AGGREGATE], 735) == raw[48:80],
            "finalized block missing from attested state")
    aggregate = raw[AGGREGATE:-8]
    participants = sum(bin(byte).count("1") for byte in aggregate[:4])
    require(participants >= 22 and aggregate in blocks[39], "wrong signed committee participation")
    return raw, participants


def exercise(build, data, tmp):
    config = data / "config.yaml"
    states, trusted = {0: data / "states/start.ssz"}, {0: GENESIS}
    files = [data / f"blocks/{slot:08}.ssz" for slot in range(1, 40)]
    blocks = {slot: path.read_bytes() for slot, path in enumerate(files, 1)}
    roots = {slot: blocks[slot + 1][116:148] for slot in range(39)}
    envelope = (data / "envelopes/16.ssz").read_bytes()
    require(roots[16] == TARGET and "0x" + blocks[16][148:180].hex() == POST16,
            "signed block commitments changed")
    # Produce the expected post-state without using the light proof or the
    # requester. Each signed block commits to its own state root.
    for slot in (15, 16, 17):
        states[slot] = tmp / f"post-{slot}.ssz"
        trusted[slot] = "0x" + blocks[slot][148:180].hex()
        subprocess.run([build / "beacon", "blocks", "--quiet", "--config", config,
                        "--threads", "2", "--state-root", GENESIS, "--out", states[slot],
                        "--payload-dir", data / "envelopes", states[0], *files[:slot]],
                       timeout=90, check=True, stdout=subprocess.PIPE)
    cli, source = archive(build, data, states[0], GENESIS, TIP, files, tmp / "served",
                          "--payload-dir", data / "envelopes")
    expected = states[16].read_bytes()

    def status(slot, reply=None, provider=0):
        local = GLOAS + bytes(40) + roots[slot] + u64(slot) + u64(slot + 1)
        return provider, STATUS, frame(local), reply

    def packet(payload, context=GLOAS):
        return b"\0" + context + frame(payload)

    with serve(cli, states[0], source, light=True) as peer:
        proof, participants = inspect_proof(peer, blocks)
        verified = f"verified_finality 16 {BLOCK16} signature_slot 39 participants {participants}"
        advertised = GLOAS + TARGET + u64(2) + bytes.fromhex(TIP[2:]) + u64(39) + u64(1)
        proof_step = (0, FINAL, b"", None)
        advance = (0, RANGE, interval(16, 1), None)
        payload = (0, ENVELOPES, frame(TARGET), None)

        def run(label, steps, *, slot=15, clock=39, root=None, extra=(), omit=None, alternate=False,
                success=False, error=None, fresh=False):
            directory = tmp / label
            directory.mkdir()
            out, store = directory / "checkpoint.ssz", directory / "history"
            if not success and not fresh:
                out.write_bytes(states[slot].read_bytes())
                (store / "ranges").mkdir(parents=True)
                (store / "prior").write_bytes(b"existing history")
            previous = snapshot(directory)
            # Match every multistream offer, complete request frame and socket
            # identity, including zero-length LightFinality requests. A None
            # reply forwards that exact request to the real archive listener.
            with scripted_peers(peer, None, int(alternate), steps) as (primary, others):
                cmd = [build / "range-sync", "--config", config, "--threads", "2",
                       "--peer-finality", "--out", out, "--archive-dir", store]
                if omit != "--stream-socket":
                    cmd.extend(["--stream-socket", primary])
                if omit != "--state-root":
                    cmd.extend(["--state-root", root or trusted[slot]])
                if omit != "--current-slot":
                    cmd.extend(["--current-slot", str(clock)])
                if alternate:
                    cmd.extend(["--sync-peer", others[0]])
                result = subprocess.run([*cmd, *extra, states[slot]], capture_output=True,
                                        text=True, timeout=90)
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                    f"{label}: {result}")
            require(not list(store.glob(".stage-*")), f"{label} left a staged range")
            if not success:
                require(result.returncode == 1 and not result.stdout and result.stderr and
                        (not error or error in result.stderr), f"{label}: {result}")
                require(snapshot(directory) == previous and not list(store.glob("ranges/*")),
                        f"{label} published a failed range")
                return
            lines = result.stdout.splitlines()
            require(result.returncode == 0 and lines[:5] ==
                    [verified, "slot 16", f"block_root {BLOCK16}", f"state_root {POST16}",
                     f"blocks {16 - slot} envelopes 1 engine unchecked"] and
                    f"exchanges {len(steps)} peak_buffered_bytes " in result.stdout,
                    f"{label}: {result}")
            if alternate:
                require("status_requests 2 selected_peer 1" in lines, result)
            require(out.read_bytes() == expected, f"{label} did not reproduce the slot-16 SSZ")
            saved, = (store / "ranges").iterdir()
            manifest = (saved / "manifest.tsv").read_text().splitlines()
            require(len(manifest) == 2 + 16 - slot and
                    manifest[-1].split("\t") == ["16", BLOCK16, "0x" + roots[15].hex(), POST16,
                                                  "verified"], f"{label} wrong archived tip")
            require(snapshot(saved / "blocks") ==
                    {Path(f"{i:020}.ssz"): blocks[i] for i in range(slot + 1, 17)} and
                    snapshot(saved / "envelopes") == {Path("16.ssz"): envelope},
                    f"{label} wrong archived signed data")

        run("from-genesis", [status(0), proof_step, (0, RANGE, interval(1, 16), None), payload],
            slot=0, success=True)
        run("from-fulu", [status(15), proof_step, advance, payload], success=True)
        # Only Status failure permits a switch of primary. Fetch proof, reverse
        # ancestry and the selected Gloas envelope from the same second peer.
        run("status-fallback", [status(15, b""), status(15, provider=1), (1, FINAL, b"", None),
                                (1, HEAD, frame(TARGET + u64(1)), None),
                                (1, ENVELOPES, frame(TARGET), None)],
            extra=("--by-head",), alternate=True, success=True)

        # The target must come solely from the proof. Reject partial and
        # complete explicit targets and missing anchors before any exchange.
        for flag in ("--state-root", "--current-slot", "--stream-socket"):
            run("missing" + flag, [], omit=flag)
        for name, flags in (
            ("explicit-slot", ("--target-slot", "16")),
            ("explicit-block", ("--target-root", BLOCK16)),
            ("explicit-state", ("--target-state-root", POST16)),
            ("explicit-target", ("--target-slot", "16", "--target-root", BLOCK16,
                                 "--target-state-root", POST16)),
            ("post-block-state", ("--post-block-state", states[15])),
            ("duplicate", ("--peer-finality",)),
            ("two-sources", ("--finality-source", "http://127.0.0.1:1")),
            ("two-clocks", ("--wall-clock",)),
        ):
            run(name, [], extra=flags)
        run("wrong-anchor", [], root=POST16)
        run("future-head", [status(15)], clock=38)
        # Supply a compatible slot-38 Status but keep the genuine slot-39
        # signature, proving the requester still uses its own trusted clock.
        earlier = advertised[:44] + roots[38] + u64(38) + u64(1)
        run("future-signature", [status(15, b"\0" + frame(earlier)), proof_step], clock=38)
        run("conflicting-status", [status(15, b"\0" + frame(damaged(advertised, 4))), proof_step])
        for slot in (16, 17):
            run(f"nonadvance-{slot}", [status(slot), proof_step], slot=slot)

        # Reframe every altered SSZ object with a correct CRC32C. A bad
        # proof cannot trigger fallback or any block or envelope request.
        for name, offset, reason in (
            ("signature", -9, "bad sync committee signature"),
            ("attested-parent", 16, "bad sync committee signature"),
            ("state-root", HEADER + 48, "invalid finality branch"),
            ("finality-path", 2 * HEADER, "invalid finality branch"),
            ("execution-path", HEADER + 144, "invalid execution block hash proof"),
        ):
            run(name, [status(15), (0, FINAL, b"", packet(damaged(proof, offset)))],
                error=reason, alternate=True, fresh=name == "signature")
        minority = proof[:AGGREGATE] + u64((1 << 21) - 1)[:4] + proof[AGGREGATE + 4:]
        run("minority", [status(15), (0, FINAL, b"", packet(minority))], error="supermajority")
        for name, reply in (
            ("empty", b""), ("unavailable", b"\3\0"), ("wrong-context", packet(proof, FULU)),
            ("truncated", packet(proof)[:-1]), ("bad-crc", damaged(packet(proof), -1)),
            ("trailing", packet(proof) + b"\0"), ("duplicate-proof", packet(proof) * 2),
        ):
            run(name, [status(15), (0, FINAL, b"", reply)])

        # A genuine proof cannot excuse a different state, bad signature
        # or missing payload during the subsequent signed range replay.
        before = [status(15), proof_step]
        run("different-block", before + [(0, RANGE, advance[2], packet(damaged(blocks[16], 148)))])
        run("block-signature", before + [(0, RANGE, advance[2], packet(damaged(blocks[16], 4))), payload])
        run("missing-envelope", before + [advance, (0, ENVELOPES, payload[2], b"")])
        run("envelope-signature", before + [advance, (0, ENVELOPES, payload[2],
                                                      packet(damaged(envelope, 4)))])
    print("Verified peer finality to slot 16 from genesis and Fulu, including Status failover, "
          "proof checks and publication rollback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        exercise(args.build, args.devnet, Path(root))
