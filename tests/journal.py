#!/usr/bin/env python3
"""Independent Rattle frame encodings for a temporary, entirely synthetic key."""
import fcntl
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()
network, key = b"1" * 32, b"\x92" * 40
cap = 1 << 20
receipt_name = "attester.receipt"


def digest(data):
    return hashlib.sha256(data).digest()


def word(n):
    return struct.pack("<Q", n)


def frame(magic, tag, net, data):
    mark = digest(tag + net + word(0))[:8]
    checksum = digest(mark + word(len(data)) + data)[:8]
    return magic + net + mark + struct.pack("<I", len(data)) + data + checksum


def records(used=0, source=0, target=0, total=cap, net=network, pub=key, ptc=0, slot=0):
    leaves = frame(b"xmss leaves 1\n", b"leaves", net, pub + word(total) + word(used))
    history = {"metadata": {"interchange_format_version": "5",
                            "genesis_validators_root": "0x" + net.hex()}, "data": []}
    if used > ptc:
        history["data"].append({
            "pubkey": "0x" + (bytes(8) + pub).hex(), "signed_blocks": [],
            "signed_attestations": [{"source_epoch": str(source), "target_epoch": str(target)}],
        })
    body = json.dumps(history, separators=(",", ":")).encode()
    signed = frame(b"validator journal 1\n", b"mark", net, body)
    files = {"leaves.journal": leaves, "signed.journal": signed}
    if used:
        version = b"2" if ptc else b"1"
        data = b"eth-cl-cpp votes " + version + b"\n" + word(source) + word(target)
        if ptc:
            data += word(ptc) + word(slot)
        data += digest(signed) + digest(leaves)
        files[receipt_name] = data + digest(data)
    return files


def run(*args, fail=False):
    result = subprocess.run([binary, root, *map(str, args)], capture_output=True,
                            text=True, timeout=8)
    assert result.returncode == int(fail), (args, fail, result)
    return result.stdout.strip()


def seed(**kwargs):
    for path in root.iterdir():
        path.unlink()
    (root / "lock").touch()
    for name, data in records(**kwargs).items():
        (root / name).write_bytes(data)


def verify(expected):
    assert {p.name: p.read_bytes() for p in root.iterdir() if p.name != "lock"} == expected


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    run(0, 0, fail=True)
    seed()
    run("locked")
    run("fork")
    with (root / "lock").open("r+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        run(1, 2, fail=True)
    verify(records())
    run("concurrent")
    verify(records(1, 1, 2))
    for bad in [(1, 2), (2, 2), (0, 3), (1, 1), (4, 3)]:
        run(*bad, fail=True)
    verify(records(1, 1, 2))
    assert run(1, 3) == "1"  # Restart with a non-decreasing source.
    assert run(2, 4) == "2"
    verify(records(3, 2, 4))

    seed()
    assert run(0, 0) == "0"
    run(0, 0, fail=True)
    verify(records(1))
    seed(total=1)
    assert run(0, 1) == "0"
    run(0, 2, fail=True)
    seed(used=cap-1, target=cap-1, total=1 << 32)
    assert run(2, cap) == str(cap-1)
    run(3, cap+1, fail=True)
    verify(records(cap, 2, cap, 1 << 32))
    for options in ({"net": bytes(32)}, {"pub": bytes(40)}, {"total": 0},
                    {"total": (1 << 32) + 1}, {"used": 2, "target": 0},
                    {"used": 1, "source": 2, "target": 1}):
        seed(**options)
        run(3, 4, fail=True)

    # The PTC and attester share one allocation stream but independent watermarks.
    seed()
    run("mixed")
    verify(records(2, 1, 2, ptc=1, slot=57))
    run("ptc", 57, fail=True)
    run("ptc", 56, fail=True)
    run(1, 2, fail=True)
    run(0, 3, fail=True)
    assert run("ptc", 58) == "2"
    assert run(2, 3) == "3"
    verify(records(4, 2, 3, ptc=2, slot=58))
    seed(total=3)
    assert run("ptc", 0) == "0"
    run("ptc", 0, fail=True)
    assert run("ptc", 1) == "1"
    verify(records(2, total=3, ptc=2, slot=1))
    assert run(0, 0) == "2"
    run("ptc", 2, fail=True)
    run(0, 1, fail=True)
    verify(records(3, total=3, ptc=2, slot=1))
    for opts in (dict(used=1, ptc=2, slot=1), dict(used=2, ptc=2, slot=0),
                 dict(used=1, ptc=1, target=1), dict(used=3, ptc=1, target=0)):
        seed(**opts)
        run("ptc", 5, fail=True)
        run(2, 4, fail=True)
    # Each interrupted v1 -> v2 transition fails closed on restart.
    old = records(1, 1, 2)
    for name in ["leaves.journal", receipt_name]:
        seed(used=2, source=1, target=2, ptc=1, slot=80)
        path = root / name
        current = path.read_bytes()
        for broken in (old[name], current[:-1], current + b"x", bytes(len(current))):
            path.write_bytes(broken)
            run("ptc", 81, fail=True)
            run(2, 4, fail=True)

    # Every single-file rollback, incomplete write or unexpected tail fails closed.
    old = records(1, 1, 2)
    current = records(2, 2, 3)
    for name, data in current.items():
        seed(used=2, source=2, target=3)
        path = root / name
        for broken in [old[name], data[:-1], data + b"x", bytes(len(data)),
                       data[:37] + bytes([data[37] ^ 1]) + data[38:]]:
            path.write_bytes(broken)
            run(3, 4, fail=True)
            assert path.read_bytes() == broken
        path.unlink()
        run(3, 4, fail=True)
        path.symlink_to("lock")
        run(3, 4, fail=True)
    for pending in ["signed.journal.new", "leaves.journal.new", "attester.receipt.new"]:
        seed()
        (root / pending).touch()
        run(1, 2, fail=True)

    # Mid-session damage poisons the instance even if another writer restores the file.
    seed(used=1, source=1, target=2)
    with subprocess.Popen([binary, root, "interactive"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as live:
        try:
            assert live.stdout.readline() == "ready\n"
            run(2, 3, fail=True)
            for value in [b"bad", old["leaves.journal"]]:
                (root / "leaves.journal").write_bytes(value)
                print("attempt", file=live.stdin, flush=True)
                assert live.stdout.readline() == "rejected\n"
        finally:
            live.stdin.close()
            live.wait(5)
        assert live.returncode == 0
    verify(old)

print("Journal framing, reservation, locking, restart, corruption and exhaustion tests passed")
