#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check a signed Fulu execution target against the public block and independent SSZ offsets."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from orbit import require

TRUSTED = "0xb4cb4a01587c8a28f1fe916f407685df0a9024584c955687634b1ea7636cb524"
BLOCK = "0xa1e62772057e40692c5e105719aa5e68b055cfb8e36a9bf498ec631b7478c247"
SLOT = 15985024


def word(b, pos, width=4):
    return int.from_bytes(b[pos:pos + width], "little")


def archive_check(args, tmp, target):
    """Test the exact printed selector against a disposable eth-cpp history database."""
    execution, genesis, chain = args.history
    for path, expected in (
        (genesis, "5b5fe7c3dadce103ab839585584c1a54f873b1e26ee51cdeffa6132e7ddb8680"),
        (chain, "d8c0d80a06b4d9dbb2964d219e3cb454d84c7aa726ba3ceb33acbe1b6c5c7b6b"),
    ):
        require(sha256(path.read_bytes()).hexdigest() == expected, f"wrong Era1 input {path}")
    db = tmp / "history"
    history = [execution, "history", "--genesis", genesis, "--data", db]
    sync = [execution, "sync", "--mainnet", "--genesis", genesis, "--db", db / "chain.sqlite",
            "--cache", tmp / "cache"]
    tip = "0x6e06861fcf5b367431b78f3bd12e496abe0602a6760db756c37a6445742faae3"

    def invoke(*argv, error=None):
        proc = subprocess.run(argv, text=True, capture_output=True, timeout=360)
        require("Sanitizer" not in proc.stderr and "runtime error:" not in proc.stderr, proc)
        if error:
            require(proc.returncode == 2 and not proc.stdout and proc.stderr.strip() == error, proc)
            return
        require(proc.returncode == 0, proc)
        row = json.loads(proc.stdout)
        require(row["number"] == 24575 and row["hash"] == tip and
                row["stateRoot"] == "0x25071684fbcd47c1c72efd7fb11621c0ed901498a50434e530345fd654997f21", row)
        return row

    imported = invoke(*history, "--chain", chain, "--jobs", "3")
    require(imported["imported"] == 24575 and imported["ommers"] == 2547, imported)
    before = invoke(*history, "--status")
    matched = invoke(*sync, "--height", "24575", "--hash", tip)
    require(matched["alreadyPresent"] == 1 and matched["imported"] == 0, matched)
    # No peers or transport. The signed target cannot authorize skipping missing history.
    invoke(*sync, *target, error="mainnet target must be within 1024 blocks ahead of the archive head")
    require(before == invoke(*history, "--status"), "archive head changed on rejection")
    audit = invoke(*history, "--audit", "--from", "1", "--through", "24575", "--jobs", "3")
    require(audit["blocks"] == 24575 and audit["seals"] == 27122 and
            audit["sha256OfBlocks"] == "0x" + sha256(chain.read_bytes()).hexdigest(), audit)
    state = invoke(*history, "--audit-state", "latest")
    require(state["accounts"] == 9565, state)
    print("eth-cpp reopened height 24575, refused the gap, audited 27122 seals and 9565 accounts")


def run(args, tmp):
    proof = args.update.read_bytes()
    signed = args.block.read_bytes()
    require(sha256(proof).hexdigest() == "e29d252221fc56ed3fe70cbfe91b543b2c2e9f21b026038f0b8cfc1e1e4beb67"
            and sha256(signed).hexdigest() == "ecae8ddb0144fa17ea0f749ed1b05928ae8c8bfbdd1db9569dfdac49dd9cb2db",
            "wrong public input")
    # The full signed block and the proof's finalized payload header
    # must agree on the execution number and hash independently of C++.
    message = signed[word(signed, 0):]
    body = message[word(message, 80):]
    payload = body[word(body, 380):]
    height = word(payload, 404, 8)
    digest = "0x" + payload[472:504].hex()
    attested, final = word(proof, 0), word(proof, 4)
    header = final + word(proof, final + 112)
    require(word(message, 0, 8) == SLOT and word(proof, final, 8) == SLOT and
            proof[final:final + 80] == message[:80] and proof[header + 472:header + 504] == payload[472:504]
            and word(proof, header + 404, 8) == height and word(proof, attested, 8) > SLOT,
            "wrong block or execution commitment")
    require(height == 26743996 and digest == "0xb5b52b1d97aa5b357a639e2430c86b9d52ef87092588bf141d85f2c0430d8a66",
            "wrong execution selector")

    def check(raw, *, fork="fulu", trusted=TRUSTED, error=None, extra=()):
        path = tmp / "update.ssz"
        path.write_bytes(raw)
        command = [args.beacon, "execution-target", "--threads", "4", *extra]
        if trusted:
            command += ["--state-root", trusted]
        proc = subprocess.run([*command, args.anchor, f"{fork}:{path}"], text=True, capture_output=True,
                              timeout=120)
        require("Sanitizer" not in proc.stderr and "runtime error:" not in proc.stderr, proc)
        if error is None:
            require(proc.returncode == 0 and proc.stdout == f"--height {height} --hash {digest}\n"
                    and proc.stderr == f"verified_finality {SLOT} {BLOCK} signature_slot 15985093 participants 508\n",
                    proc)
            return proc.stdout.split()
        else:
            require(proc.returncode == 1 and not proc.stdout and error in proc.stderr, proc)

    target = check(proof)
    check(proof, trusted=None, error="requires --state-root")
    check(proof, trusted=BLOCK, error="trusted state root mismatch")
    check(proof, fork="electra", error="version disagrees")
    check(proof, fork="gloas", error="Capella through Fulu")
    check(proof, extra=("--source", "http://127.0.0.1:1"), error="accepts only")
    check(proof, extra=("--config", "custom.yaml"), error="accepts only")
    check(bytes(65537), error="invalid finality update size")
    # Flip a bit in the finalized height, hash, beacon state commitment,
    # finality path and sync aggregate. No rejected run may emit arguments.
    for offset, why in ((header + 404, "execution payload proof"), (header + 472, "execution payload proof"),
                        (final + 48, "finality branch"), (8, "finality branch"),
                        (attested - 9, "bad sync committee signature")):
        modified = bytearray(proof)
        modified[offset] ^= 1
        check(modified, error=why)
    minority = bytearray(proof)
    minority[attested - 168:attested - 104] = bytes([1]) + bytes(63)
    check(minority, error="supermajority")
    print(f"Signed mainnet block {SLOT} matched height {height}, hash {digest}, 13 rejections passed")
    if args.history:
        archive_check(args, tmp, target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("beacon", "anchor", "update", "block"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--history", type=Path, nargs=3, metavar=("ETH_CPP", "GENESIS", "CHAIN"),
                        help="also check the eth-cpp archive boundary with the first three mainnet Era1 files")
    with TemporaryDirectory() as directory:
        run(parser.parse_args(), Path(directory))
