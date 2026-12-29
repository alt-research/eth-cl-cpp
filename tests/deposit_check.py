#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify a public Orb request and its signed child offline. No key material or Engine."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile

from orbit import require

ANCHOR = "0xb5cfe4004ba15e82d70dfc06a8d1cce6fadc122947d69df63ee9dab680c1fe8d"
PARENT = "0x0a42f9314844f4a05140651bcb4b0ee1cf110bd9a1c1988108f8959153bb74d1"
POST = "0x27f64a092a5e93381cc1cc14ff3059f38d3813e34f3c26bffaa34c6eb656d369"
CHILD = "0x3a56102e4a343e70334cb113c0bebdc7e91371eca1727b33755a624862791fe9"
RESULT = "0x7d6c97678f7e192611d260d75700c7c0c5be41db56091f61a21369c401eb4adc"
EXECUTION = "0xe67b2216fc7a6db46288dbade30713fb05bcdd92be2726e074b14ee350fdab8b"


def hx(data):
    return "0x" + data.hex()


def flip(data):
    return bytes([data[0] ^ 1]) + data[1:]


def digest(data):
    return sha256(data).digest()


def run(args, tmp):
    state, block, payload, child = (args.capture / f"{name}.ssz" for name in
                                    ("parent", "block", "envelope", "child"))
    # Decode the one DepositRequest independently of the C++ SSZ reader.
    raw = payload.read_bytes()
    message = struct.unpack_from("<I", raw)[0]
    requests = message + struct.unpack_from("<I", raw, message + 4)[0]
    begin, end = struct.unpack_from("<II", raw, requests)
    deposit = raw[requests + begin:requests + end]
    key, credentials, amount, signature, index = struct.unpack("<48s32sQ96sQ", deposit)
    require(begin == 28 and key[:8] == bytes(8) and credentials[:12] == b"\x02" + bytes(11)
            and amount == 32_000_000_000 and index == 9, "wrong public fixture")
    public, address = key[8:], credentials[12:]
    sig_root = digest(digest(signature[:64]) + digest(signature[64:] + bytes(32)))
    data_root = digest(digest(digest(key + bytes(16)) + credentials) +
                       digest(amount.to_bytes(32, "little") + sig_root))
    common = dict(payload_slot="7814", payload_block_root=PARENT, execution_hash=EXECUTION,
                  deposit_count="1", child_slot="7815", child_root=CHILD, child_state_root=RESULT)
    included = dict(common, status="included", deposit_index=str(index), pubkey=hx(public),
                    amount_gwei=str(amount), withdrawal=hx(address), credentials=hx(credentials),
                    data_root=hx(data_root), pending_slot="7815")
    absent = dict(common, status="absent")
    selector = ["--deposit-index", str(index)]
    pubkey = ["--pubkey", hx(public)]
    wrong_key = ["--pubkey", hx(flip(public))]
    terms = ["--amount-gwei", str(amount), "--withdrawal", hx(address),
             "--credentials", hx(credentials), "--data-root", hx(data_root)]
    args_base = [args.config, state, payload, child, "--block", block, "--state-root", ANCHOR,
                 "--target-root", CHILD]
    cases = []

    def add(name, flags, expected, base=args_base):
        cases.append((name, [args.binary, *base, *flags], expected))

    add("index", selector, included)
    add("public key", pubkey, included)
    add("padded key", ["--pubkey", hx(key), *terms], included)
    add("all assertions", [*pubkey, *selector, *terms], included)
    add("absent index", ["--absent", "--deposit-index", str(index + 1)],
        dict(absent, deposit_index=str(index + 1)))
    add("absent key", ["--absent", *wrong_key], dict(absent, pubkey=wrong_key[1]))
    add("absent present", ["--absent", *pubkey], "deposit present")
    add("ambiguous absence", ["--absent", *pubkey, *selector], "absence requires")
    add("filtered absence", ["--absent", *wrong_key, *terms], "absence requires")
    add("key mismatch", [*selector, *wrong_key], "no matching deposit")
    add("index mismatch", [*pubkey, "--deposit-index", str(index + 1)], "no matching deposit")
    add("amount", [*selector, "--amount-gwei", str(amount - 1)], "deposit amount mismatch")
    add("withdrawal", [*selector, "--withdrawal", hx(flip(address))], "withdrawal address mismatch")
    add("data root", [*selector, "--data-root", hx(flip(data_root))], "deposit data root mismatch")
    add("credential prefix", [*selector, "--credentials", hx(flip(credentials))],
        "withdrawal credentials mismatch")
    add("padding", ["--pubkey", hx(flip(key))], "invalid Izar public key padding")
    add("short key", ["--pubkey", hx(public[:-1])], "wrong hex width")
    add("bad decimal", ["--deposit-index", "09"], "canonical unsigned decimal")
    add("overflow", ["--deposit-index", str(2**64)], "canonical unsigned decimal")
    add("duplicate", [*selector, *selector], "repeated option")
    add("missing selector", [], "supply a key or deposit index")
    add("no trusted child", selector, "supply trusted", args_base[:-2])
    add("wrong parent", selector, "trusted state root mismatch",
        [POST if x == ANCHOR else x for x in args_base])
    add("wrong child", selector, "trusted child root mismatch",
        [PARENT if x == CHILD else x for x in args_base])

    def corrupt(name, file, offset, flags=selector):
        path = tmp / (name + ".ssz")
        data = bytearray(file.read_bytes())
        data[offset] ^= 1
        path.write_bytes(data)
        add(name, flags, "deposit-check:", [path if x == file else x for x in args_base])

    for file in (block, payload, child):
        corrupt(file.stem + "-signature", file, 4)
    corrupt("request-amount", payload, requests + begin + 80)
    corrupt("request-credentials", payload, requests + begin + 48, ["--absent", *wrong_key])
    corrupt("child-request-index", child, child.read_bytes().index(deposit) + 184)
    corrupt("child-parent", child, struct.unpack_from("<I", child.read_bytes())[0] + 16)
    config = tmp / "wrong-network.yaml"
    config.write_text(args.config.read_text().replace("708091751", "708091752"))
    add("wrong chain", selector, "Orb devnet 1 configuration", [config, *args_base[1:]])

    # A second entry point starts directly at the payload's trusted post-state.
    post = tmp / "post.ssz"
    subprocess.run([args.binary.with_name("beacon"), "blocks", "--config", args.config,
                    "--quiet", "--state-root", ANCHOR, "--target-root", PARENT,
                    "--out", post, state, block], check=True, stdout=subprocess.DEVNULL, timeout=60)
    add("post-state", [*selector, *terms], included,
        [args.config, post, payload, child, "--state-root", POST, "--target-root", CHILD])

    def check(case):
        name, cmd, expect = case
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if isinstance(expect, str):
            require(result.returncode == 1 and not result.stdout and expect in result.stderr,
                    f"{name} did not reject cleanly {result.stderr}")
        else:
            require(result.returncode == 0 and not result.stderr, f"{name} failed {result.stderr}")
            lines = result.stdout.splitlines()
            require(len(lines) == len(expect) and dict(row.split() for row in lines) == expect,
                    f"{name} wrong evidence")

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(check, cases))
    print(f"Orb deposit at 7814 queued by child 7815. Passed {len(cases)} inclusion and rejection checks.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--capture", type=Path, default=Path("build/public-columns-orb"))
    parser.add_argument("--config", type=Path, default=Path("../eth-cl-refs/orb-devnet-1/cl/config.yaml"))
    with tempfile.TemporaryDirectory() as tmp:
        run(parser.parse_args(), Path(tmp))
