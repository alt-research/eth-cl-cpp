#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Collect public Orb vote evidence and verify the signed branch with the C++ client."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

BASE = "https://beacon.orb-devnet-1.ethpandaops.io/eth/"
CONFIG_SHA = "a96e822be5a771d7141a6998a7c622cfdfeb6574c208f5d94a343c99f2c10641"
GENESIS = "0x18a05bd2075f7881c4a5562f741cb19c62ce919bad61efc48e7976fed24402e3"


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def get(route, binary=False, missed=False):
    mime = "octet-stream" if binary else "json"
    limit = 64 << 20 if binary else 1 << 20
    raw = subprocess.check_output([
        "curl", "-q", "-sS", "--max-time", "45", "--max-filesize", str(limit),
        "-H", "Accept: application/" + mime, "-w", "%{http_code}", BASE + route,
    ], timeout=50)
    if raw[-3:] == b"404" and missed:
        return None
    require(raw[-3:] == b"200" and len(raw) > 3, f"{route} returned {raw[-3:]!r}")
    return raw[:-3]


def root(value):
    require(re.fullmatch("0x[0-9a-f]{64}", value), "invalid root")
    return bytes.fromhex(value[2:])


def uint(value):
    require(re.fullmatch("0|[1-9][0-9]{0,19}", value) and int(value) < 2**64,
            "invalid header integer")
    return int(value).to_bytes(32, "little")


def header_root(slot, proposer, parent, state, body):
    chunks = [slot, proposer, parent, state, body] + [bytes(32)] * 3
    while len(chunks) > 1:
        chunks = [sha256(a + b).digest() for a, b in zip(chunks[::2], chunks[1::2])]
    return chunks[0]


def check_header(response, slot, finalized):
    data = response["data"]
    require(response["execution_optimistic"] is False and data["canonical"] is True,
            "optimistic or noncanonical branch")
    require(not finalized or response["finalized"] is True, "endpoint has not finalized this slot")
    msg = data["header"]["message"]
    require(msg["slot"] == str(slot), "header slot mismatch")
    digest = header_root(uint(msg["slot"]), uint(msg["proposer_index"]), root(msg["parent_root"]),
                         root(msg["state_root"]), root(msg["body_root"]))
    require(digest == root(data["root"]), "header root mismatch")
    return data["root"], msg["state_root"]


def check_anchor(raw, slot, head, state):
    # Orb Izar BeaconState has the slot at byte 40 and its latest header
    # at 64. A post-block header's zero state root is filled from the
    # checkpoint commitment. The C++ client checks the complete SSZ root.
    stamp = slot.to_bytes(8, "little")
    require(len(raw) >= 176 and raw[40:48] == raw[64:72] == stamp and raw[112:144] == bytes(32),
            "expected post-block state at window anchor")
    digest = header_root(stamp + bytes(24), raw[72:80] + bytes(24), raw[80:112],
                         root(state), raw[144:176])
    require(digest == root(head), "anchor header differs from checkpoint")


def signed_slot(raw):
    prefix = 4 + 2264
    require(len(raw) >= prefix + 48 and int.from_bytes(raw[:4], "little") == prefix,
            "invalid signed Izar block prefix")
    return int.from_bytes(raw[prefix:prefix + 8], "little")


def archived_blocks(ranges, start, end):
    # Limit lookup to the exact requested interval. Directory names select
    # files only. The signed branch and both public headers are authoritative.
    require(len(ranges) <= end - start, "too many archive ranges")
    blocks = {}
    previous = 0
    for path in ranges:
        match = re.fullmatch(r"([0-9]{20})-([0-9]{20})-0x[0-9a-f]{64}", path.name)
        require(match and path.parent.name == "ranges" and
                all(p.is_dir() and not p.is_symlink() for p in (path.parent, path, path / "blocks")) and
                (path / "manifest.tsv").is_file() and not (path / "manifest.tsv").is_symlink(),
                "expected a published archive range")
        first, last = map(int, match.groups())
        require(previous < first <= last < 2**64 and start < last and first <= end,
                "unordered, overlapping or unrelated archive ranges")
        for slot in range(max(first, start + 1), min(last, end) + 1):
            file = path / "blocks" / f"{slot:020d}.ssz"
            require(not file.is_symlink(), "unexpected archive block link")
            if file.exists():
                blocks[slot] = file
        previous = last
    require(end in blocks, "missing saved branch tip")
    return blocks


def by_root(folder, anchor_head, tip, start, end):
    # The Orb configuration uses Izar from genesis. These fixed fields are
    # retrieval hints. The C++ verifier authenticates every link and signature.
    prefix = 4 + 2264
    expected, ceiling = tip, end + 1
    slots = []
    while expected != anchor_head:
        require(len(slots) < end - start, "branch does not reach vote")
        raw = get(f"v2/beacon/blocks/{expected}", binary=True)
        slot = signed_slot(raw)
        require(start < slot < ceiling and (slots or slot == end), "unexpected ancestor slot")
        parent = "0x" + raw[prefix + 16:prefix + 48].hex()
        require(parent != expected, "self-linked ancestor")
        (folder / f"{slot}.ssz").write_bytes(raw)
        slots.append(slot)
        expected, ceiling = parent, slot
    require(slots, "no child block available")
    return slots[::-1]


def capture(args, folder):
    single = getattr(args, "single_root", None)
    audit = getattr(args, "audit_window", False)
    summary = getattr(args, "committee_summary", False)
    anchor = getattr(args, "anchor_slot", None)
    start = args.slot if anchor is None else anchor
    require(0 <= args.slot < args.through < 2**64 and args.through - args.slot <= 64,
            "request between one and 64 child slots")
    require(anchor is None or audit, "--anchor-slot requires --audit-window")
    require(not summary or audit, "--committee-summary requires --audit-window")
    require(0 <= start <= args.slot and args.slot - start <= 32,
            "window anchor must be within one epoch before the attestation slot")
    if audit:
        require(single is None, "window audit does not accept a single-root filter")
        require(args.through >= (args.slot // 32 + 2) * 32 - 1, "incomplete attestation window")
    if single is not None:
        require(re.fullmatch("0x[0-9a-fA-F]{64}", single), "expected a signed single root")
    config = args.config.read_bytes()
    require(sha256(config).hexdigest() == CONFIG_SHA, "wrong Orb config")
    ranges = getattr(args, "archive_range", None)
    if ranges:
        require(args.state_ssz and args.from_capture is None and args.by_root,
                "--archive-range requires --state-ssz and --by-root")
    archived = archived_blocks(ranges, start, args.through) if ranges else None
    (folder / "config.yaml").write_bytes(config)

    def header(slot, name):
        response = json.loads(get(f"v1/beacon/headers/{slot}"))
        checked = check_header(response, slot, args.finalized)
        (folder / name).write_text(json.dumps(response, indent=2) + "\n")
        return checked

    anchor_head, state_root = header(start, "vote.json" if anchor is None else "anchor.json")

    def ssz(route, name, missed=False):
        if name == "state.ssz" and args.state_ssz is not None:
            file = args.state_ssz
        elif archived is not None:
            file = archived.get(int(Path(name).stem))
            if file is None:
                return None
        elif args.from_capture is None:
            return get(route, binary=True, missed=missed)
        else:
            file = args.from_capture / name
        if missed and not file.exists():
            return None
        require(file.is_file() and 0 < file.stat().st_size <= 64 << 20, f"bad saved SSZ {name}")
        return file.read_bytes()

    def block(slot):
        raw = ssz(f"v2/beacon/blocks/{slot}", f"{slot}.ssz", missed=True)
        if raw is not None:
            require(signed_slot(raw) == slot, "unexpected block slot")
            (folder / f"{slot}.ssz").write_bytes(raw)
            return slot

    with ThreadPoolExecutor(4) as pool:
        state = pool.submit(ssz, f"v2/debug/beacon/states/{start}", "state.ssz")
        if args.by_root and args.from_capture is None and archived is None:
            tip, _ = header(args.through, "tip.json")
            slots = by_root(folder, anchor_head, tip, start, args.through)
        else:
            slots = [s for s in pool.map(block, range(start + 1, args.through + 1)) if s]
            require(slots, "no child block available")
            require(not args.by_root or slots[-1] == args.through, "missing saved branch tip")
            tip, _ = header(slots[-1], "tip.json")
        raw = state.result()
        if anchor is not None:
            check_anchor(raw, start, anchor_head, state_root)
        (folder / "state.ssz").write_bytes(raw)
    # If a provider hid an intermediate block, parent linkage fails in C++.
    argv = ["config.yaml", "state.ssz", state_root, str(args.index), str(args.slot),
            *[f"{s}.ssz" for s in slots], *(["--audit-window"] if audit else ["--vote-head", anchor_head]),
            "--tip", tip,
            "--pubkey", args.pubkey, "--genesis-root", GENESIS]
    if summary:
        argv.append("--committee-summary")
    if anchor is not None:
        argv.extend(["--anchor-slot", str(anchor)])
    if single is not None:
        argv.extend(["--single-root", single])
    result = subprocess.run([args.binary.resolve(), *argv], cwd=folder, capture_output=True,
                            text=True, timeout=120)
    require(result.returncode == 0, result.stderr.strip() or "inclusion verification failed")
    (folder / "args.json").write_text(json.dumps(argv, indent=2) + "\n")
    if audit:
        require(result.stdout.startswith(("window_included true ", "window_included false ")),
                "missing window audit result")
        if summary:
            require("\ncommittee_summary " in result.stdout, "missing committee summary")
    (folder / ("window.txt" if audit else "verified.txt")).write_text(result.stdout)
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--binary", type=Path, default=Path("build/inclusion"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--index", type=int, required=True)
    parser.add_argument("--pubkey", required=True, help="40-byte public Izar validator key")
    parser.add_argument("--single-root", action="append", metavar="ROOT",
                        help="require the exact signed SingleAttestation SSZ root")
    parser.add_argument("--slot", type=int, required=True, help="slot of the signed vote")
    parser.add_argument("--through", type=int, required=True, help="last child slot to request")
    parser.add_argument("--out", required=True, type=Path, help="new evidence directory")
    saved = parser.add_mutually_exclusive_group()
    saved.add_argument("--from-capture", type=Path,
                       help="reuse saved SSZ while fetching both current canonical headers")
    saved.add_argument("--state-ssz", type=Path,
                       help="use a saved public checkpoint and fetch fresh headers and child blocks")
    parser.add_argument("--archive-range", type=Path, action="append",
                        help="read signed blocks from a local range with --state-ssz --by-root (repeatable)")
    parser.add_argument("--by-root", action="store_true",
                        help="require a block at --through and follow its parent roots to the checkpoint")
    parser.add_argument("--finalized", action="store_true", help="require finalized API headers")
    parser.add_argument("--audit-window", action="store_true",
                        help="check for any included vote through the end of the following epoch")
    parser.add_argument("--committee-summary", action="store_true",
                        help="count distinct included committee seats with --audit-window")
    parser.add_argument("--anchor-slot", action="append", metavar="SLOT",
                        help="audit from a post-block checkpoint up to 32 slots before --slot")
    args = parser.parse_args()
    if args.anchor_slot is not None:
        if len(args.anchor_slot) != 1 or not re.fullmatch("0|[1-9][0-9]{0,19}", args.anchor_slot[0]):
            parser.error("supply one decimal --anchor-slot")
        args.anchor_slot = int(args.anchor_slot[0])
    if args.single_root is not None:
        if len(args.single_root) != 1 or not re.fullmatch("0x[0-9a-fA-F]{64}", args.single_root[0]):
            parser.error("supply one 32-byte --single-root with a 0x prefix")
        args.single_root = args.single_root[0]
    if not 0 <= args.slot < args.through < 2**64 or args.through - args.slot > 64:
        parser.error("request between one and 64 child slots")
    if not 0 <= args.index < 2**64 or not re.fullmatch("0x[0-9a-fA-F]{80}", args.pubkey):
        parser.error("expected a validator index and 40-byte 0x public key")
    try:
        require(not args.out.exists(), "choose a new evidence directory")
        args.out.parent.mkdir(exist_ok=True, parents=True)
        with tempfile.TemporaryDirectory(dir=args.out.parent) as tmp:
            folder = Path(tmp) / "capture"
            folder.mkdir()
            result = capture(args, folder)
            args.out.mkdir()
            try:
                folder.replace(args.out)
            except OSError:
                args.out.rmdir()
                raise
        print(result, end="")
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"Orb capture failed: {exc}")


if __name__ == "__main__":
    main()
