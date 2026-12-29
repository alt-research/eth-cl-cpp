#!/usr/bin/env python3
"""Independent SSZ, signing root and durable receipt checks for offline Izar PTC."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def sha(data):
    return hashlib.sha256(data).digest()


def word(n):
    return struct.pack("<Q", n)


def chunk(n):
    return n.to_bytes(32, "little")


genesis = b"\x11" * 32
key = bytes.fromhex("e9ce0b754b44ade66dac62d07cdb877a4d1bb2141beefa186f3213a79701e119ac017ec2d4e67982")
fork_root = sha(bytes.fromhex("ab012345") + bytes(28) + genesis)
domain = bytes.fromhex("0c000000") + fork_root[:28]


def frame(magic, tag, data):
    mark = sha(tag + genesis + word(0))[:8]
    end = sha(mark + word(len(data)) + data)[:8]
    return magic + genesis + mark + struct.pack("<I", len(data)) + data + end


def records(used, source, target, ptc=0, slot=0):
    leaves = frame(b"xmss leaves 1\n", b"leaves", key + word(2048) + word(used))
    history = {"metadata": {"interchange_format_version": "5",
                            "genesis_validators_root": "0x" + genesis.hex()},
               "data": [{"pubkey": "0x" + (bytes(8) + key).hex(), "signed_blocks": [],
                         "signed_attestations": [{"source_epoch": str(source),
                                                  "target_epoch": str(target)}]}]}
    body = json.dumps(history, separators=(",", ":")).encode()
    signed = frame(b"validator journal 1\n", b"mark", body)
    receipt = (b"eth-cl-cpp votes 2\n" if ptc else b"eth-cl-cpp votes 1\n") + word(source) + word(target)
    if ptc:
        receipt += word(ptc) + word(slot)
    receipt += sha(signed) + sha(leaves)
    return {"leaves.journal": leaves, "signed.journal": signed,
            "attester.receipt": receipt + sha(receipt)}


def verify_rattle(reference, vectors):
    # Build the pinned verifier directly, without Cargo or network access.
    git = ["git", "-C", reference]
    revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    if revision != "32df904beb911d11afec18de716c78ba67abca05":
        raise ValueError("unexpected Rattle revision")
    subprocess.run([*git, "diff", "--exit-code", "HEAD", "--", "crates/hashes", "crates/xmss"],
                   check=True)
    driver = """
    fn main() {
        use std::io::Read;
        let mut rows = Vec::new();
        std::io::stdin().read_to_end(&mut rows).unwrap();
        let width = xmss::PUBLIC_KEY + xmss::MESSAGE + xmss::SIGNATURE;
        assert_eq!(rows.len(), 4 * width);
        for row in rows.chunks_exact(width) {
            let (key, data) = row.split_at(xmss::PUBLIC_KEY);
            let (message, signature) = data.split_at(xmss::MESSAGE);
            assert!(xmss::verify(key.try_into().unwrap(), message.try_into().unwrap(), signature));
        }
    }
    """
    with tempfile.TemporaryDirectory() as tmp:
        rust = ["rustc", "--edition=2024", "--out-dir", tmp]
        for name in ("hashes", "xmss"):
            deps = ["--extern", f"hashes={tmp}/libhashes.rlib"] if name == "xmss" else []
            subprocess.run([*rust, "--crate-type=lib", "--crate-name", name, *deps,
                            reference / "crates" / name / "src/lib.rs"], check=True)
        subprocess.run([*rust, "--crate-name", "ptc_check", "--extern", f"xmss={tmp}/libxmss.rlib",
                        "-L", f"dependency={tmp}", "-"], input=driver, text=True, check=True)
        subprocess.run([Path(tmp) / "ptc_check"], input=vectors, check=True)
    print("Rattle 32df904 verified all four C++ XMSS PTC signatures")


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
parser.add_argument("--rattle", type=Path, help="optional pinned eth-cl-rattle checkout")
args = parser.parse_args()
vectors = bytearray()
with tempfile.TemporaryDirectory() as tmp:
    data = Path(tmp)
    (data / "lock").touch()
    for name, contents in records(3, 4, 5).items():
        (data / name).write_bytes(contents)
    rows = subprocess.check_output([args.binary.resolve(), tmp], text=True, timeout=60).splitlines()
    cases = [(197, 1, 1, 3), (261, 1, 0, 6), (293, 0, 1, 7), (325, 0, 0, 8)]
    assert len(rows) == len(cases)
    for row, (slot, payload, blobs, leaf) in zip(rows, cases):
        wire, signed = [bytes.fromhex(x.removeprefix("0x")) for x in row.split()]
        head = wire[8:40]
        assert head != bytes(32) and len(wire) == 50 + 2264
        assert wire[:50] == word(1) + head + word(slot) + bytes([payload, blobs])
        assert int.from_bytes(wire[50:54], "big") == leaf
        data_root = sha(sha(head + chunk(slot)) + sha(chunk(payload) + chunk(blobs)))
        expected = sha(data_root + domain)
        assert signed == expected
        vectors += key + expected + bytes(8) + wire[50:]
    assert {p.name: p.read_bytes() for p in data.iterdir() if p.name != "lock"} == records(9, 5, 6, 5, 325)
print("Offline Izar PTC domain, four payload/blob cases, wire and mixed leaf reservations passed")
if args.rattle:
    verify_rattle(args.rattle, vectors)
