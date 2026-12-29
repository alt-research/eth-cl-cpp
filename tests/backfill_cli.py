#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check descending historical envelope walks against public Gloas and Orb captures."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orb_missed_anchor import HEAD, ROOTS, STATE, STATE_SHA
from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, SLOTS, require

# The devnet's independent slot-39 state finalized the block at slot 16.
GLOAS_GENESIS = "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"
GLOAS_STATE = "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"
GLOAS_HEAD = "0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e"
GLOAS_16 = "0x7090d01c36bafbe206267be60152c7f3f20d1aced707edc7259916ee346eed1c"


def replay(build, config, genesis, genesis_root, envelopes, blocks, head, state_root, out):
    cmd = [build / "beacon", "blocks", "--config", config, "--threads", "3", "--quiet",
           "--state-root", genesis_root, "--target-root", head, "--payload-dir", envelopes,
           "--out", out, genesis, *blocks]
    lines = subprocess.check_output(cmd, text=True, timeout=180).splitlines()
    require("block_root " + head in lines and "state_root " + state_root in lines,
            f"unexpected terminal roots for {config}")


def check(build, label, args, expected=None, error=None):
    result = subprocess.run([build / "backfill", *args], text=True, capture_output=True, timeout=60)
    context = f"{label} exited {result.returncode}: {result.stdout!r} {result.stderr!r}"
    if expected is None:
        require(result.returncode == 1 and not result.stdout and result.stderr.startswith("backfill: ")
                and (error is None or error in result.stderr), context)
    else:
        verified, skipped, slot, root = expected
        line = (f"verified {verified} unavailable 0 skipped {skipped} "
                f"oldest_slot {slot} oldest_root {root}\n")
        require(result.returncode == 0 and result.stdout == line and not result.stderr, context)


def bad_signature(envelope, output):
    raw = bytearray(envelope.read_bytes())
    # The signed container begins with a message offset followed by the fixed signature.
    raw[4] ^= 1
    output.write_bytes(raw)
    return output


def gloas(build, data, tmp):
    config = data / "config.yaml"
    state = tmp / "39.ssz"
    blocks = {s: data / f"blocks/{s:08d}.ssz" for s in range(1, 40)}
    replay(build, config, data / "states/start.ssz", GLOAS_GENESIS, data / "envelopes",
           blocks.values(), GLOAS_HEAD, GLOAS_STATE, state)
    require(state.read_bytes() == (data / "states/before.ssz").read_bytes(), "wrong Gloas state")
    walk = [config, state, GLOAS_STATE, blocks[39], GLOAS_HEAD]
    for slot in range(38, 15, -1):
        walk.extend([blocks[slot], data / f"envelopes/{slot}.ssz"])
    check(build, "Gloas to fork boundary", walk, (23, 0, 16, GLOAS_16))
    bad = bad_signature(walk[-1], tmp / "bad-bls.ssz")
    check(build, "last BLS signature", [*walk[:-1], bad], error="invalid backfill BLS signature")
    check(build, "pre-Gloas parent", [*walk, blocks[15], "-"])


def orb(build, data, tmp):
    config, genesis = data / "cl/config.yaml", data / "cl/genesis.ssz"
    require(sha256(config.read_bytes()).hexdigest() == CONFIG_SHA and
            sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb inputs")
    state = tmp / "135.ssz"
    blocks = {s: data / f"blocks/{s}.ssz" for s in SLOTS if s <= 135}
    replay(build, config, genesis, GENESIS, data / "envelopes", blocks.values(), HEAD, STATE, state)
    require(sha256(state.read_bytes()).hexdigest() == STATE_SHA, "wrong Orb state")

    registry = [config, state, STATE]
    tip = [*registry, blocks[135], HEAD]
    newest = [blocks[134], data / "envelopes/134.ssz"]
    skipped = [blocks[133], "-"]
    oldest = [blocks[130], data / "envelopes/130.ssz"]
    walk = [*tip, *newest, *skipped, *oldest]
    check(build, "Orb with skipped bid", walk, (2, 1, 130, ROOTS[130]))
    check(build, "skip only", [*registry, blocks[134], ROOTS[134], *skipped],
          (0, 1, 133, ROOTS[133]))
    retained = [blocks[133], ROOTS[133], *oldest]
    check(build, "retained child across missed slots", [*registry, *retained],
          (1, 0, 130, ROOTS[130]))

    check(build, "wrong state root", [config, state, HEAD, *walk[3:]], error="registry state root")
    check(build, "wrong child root", [*registry, blocks[135], ROOTS[134], *newest])
    check(build, "wrong child file", [*registry, blocks[134], HEAD, *newest])
    check(build, "missing parent", [*tip, *newest, *oldest])
    check(build, "duplicate parent", [*tip, *newest, *newest])
    check(build, "skip selected bid", [*tip, blocks[134], "-"], error="not a skipped bid")
    check(build, "unlinked skip", [*tip, *skipped])
    # Slot 134 chose the execution payload of 130. Its envelope cannot stand in for 133.
    check(build, "substitute earlier envelope", [*tip, *newest, blocks[133], oldest[1]])
    check(build, "skip last selected bid", [*walk[:-1], "-"], error="not a skipped bid")
    bad = bad_signature(oldest[1], tmp / "bad-xmss.ssz")
    check(build, "last XMSS signature", [*walk[:-1], bad], error="invalid backfill XMSS signature")

    # Re-root a synthetic state to isolate the retained child check. Both supplied
    # roots still authenticate their own SSZ files but they no longer agree.
    raw = bytearray(state.read_bytes())
    offset = 176 + 32 * 133  # BeaconState fixed prefix, then block_roots[133]
    require(raw[offset:offset + 32] == bytes.fromhex(ROOTS[133][2:]), "wrong retained slot 133")
    raw[offset] ^= 1
    changed = tmp / "changed-history.ssz"
    changed.write_bytes(raw)
    report = subprocess.check_output([build / "beacon", "state", "--config", config, "--quiet",
                                      changed], text=True, timeout=60)
    root = next(line.split()[1] for line in report.splitlines() if line.startswith("state_root "))
    require(root != STATE, "changed history did not change the state root")
    check(build, "conflicting retained child", [config, changed, root, *retained],
          error="wrong historical child")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("orb_cache", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        gloas(args.build, args.devnet, Path(tmp))
        orb(args.build, args.orb_cache, Path(tmp))
    print("Backfill CLI verified Gloas 39 to 16 and Orb 135 to 130, including skipped bid 133")


if __name__ == "__main__":
    main()
