#!/usr/bin/env python3
"""Export a single chain from an eth-cl-rattle v1 loose record store."""
import argparse
import hashlib
from pathlib import Path
import tempfile

def read_record(path, kind):
    raw = path.read_bytes()
    if len(raw) < 136 or raw[:16] != b"ethstore\x01" + bytes([kind]) + bytes(6):
        raise ValueError(f"unexpected record header in {path}")
    slot = int.from_bytes(raw[16:24], "little")
    root = raw[24:56].hex()
    payload = raw[136:]
    if path.stem != f"{slot:012d}-{root}" or len(payload) != int.from_bytes(raw[96:104], "little"):
        raise ValueError(f"wrong name or size in {path}")
    check = hashlib.sha256(raw[:104] + hashlib.sha256(payload).digest()).digest()
    if raw[104:136] != check:
        raise ValueError(f"checksum mismatch in {path}")
    return slot, root, raw[56:88].hex(), payload

def export(start, end, out):
    folder = start.parent.parent
    first, anchor, _, state = read_record(start, 1)
    out.mkdir()
    (out / "start.ssz").write_bytes(state)
    (out / "blocks").mkdir()
    (out / "envelopes").mkdir()
    blocks = {}
    last, target, _, _ = read_record(end, 2)
    for path in (folder / "blocks").glob("*.block"):
        slot, root = path.stem.split("-")
        if first < int(slot) <= last:
            if root in blocks:
                raise ValueError(f"duplicate block {root}")
            blocks[root] = path
    cursor = target
    ceiling = last + 1
    count = 0
    while cursor != anchor:
        path = blocks[cursor]
        slot, root, parent, payload = read_record(path, 2)
        # SignedBeaconBlock has a variable message after its fixed signature.
        # The message moved when Izar replaced BLS with XMSS.
        offset = int.from_bytes(payload[:4], "little")
        if offset not in (4 + 96, 4 + 2264) or len(payload) < offset + 84:
            raise ValueError(f"malformed signed block at {slot}")
        message_slot = int.from_bytes(payload[offset:offset + 8], "little")
        if not first < slot < ceiling or message_slot != slot or payload[offset + 16:offset + 48].hex() != parent:
            raise ValueError(f"broken parent link at {slot}")
        ceiling = slot
        (out / "blocks" / f"{slot:012d}.ssz").write_bytes(payload)
        envelope = folder / "envelopes" / (path.stem + ".envelope")
        if envelope.exists():
            _, _, _, body = read_record(envelope, 3)
            (out / "envelopes" / f"{slot}.ssz").write_bytes(body)
        cursor = parent
        count += 1
    print(f"{count} blocks from slot {first} to {last}, target 0x{target}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("start", type=Path, help="state file in states/")
    parser.add_argument("end", type=Path, help="target file in blocks/")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.destination.exists():
        parser.error("destination exists")
    with tempfile.TemporaryDirectory(dir=args.destination.parent) as tmp:
        staging = Path(tmp) / "replay"
        export(args.start, args.end, staging)
        staging.rename(args.destination)
