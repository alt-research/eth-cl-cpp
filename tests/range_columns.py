#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Sync a public Orb block and both selected payloads with KZG checks on private streams."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import shutil
from socketserver import StreamRequestHandler, UnixStreamServer
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread

from orbit import require
from orbit_availability import ANCHOR, BLOCK, POST, ROOTS, check_archived_columns, public_columns, trial
from range_light import PING, VERSION, frame, method, query, serve
from range_peer import exchange, process

BY_ROOT = method("data_column_sidecars_by_root")
BY_RANGE = method("data_column_sidecars_by_range")
# Successful response with Orb Izar fork context, as in tests/range_light.py.
PREFIX = bytes.fromhex("008f08b7c1")
CHECKPOINT = "9cb603cdaab97bdafc2f30b43b6537b094283c5e17662111e3f7dff23cf76318"


def request(slot):
    # One variable-length DataColumnsByRootIdentifier with 64 uint64 indices.
    return frame(pack("<I32sI64Q", 4, bytes.fromhex(ROOTS[slot][2:]), 36, *range(64)))


def check_range(peer, columns):
    indices = (0, 63, 127)
    body = pack("<QQI3Q", 7813, 2, 20, *indices)
    expected = b"".join(PREFIX + frame(columns[slot][i]) for slot in ROOTS for i in indices)
    require(query(peer, BY_RANGE, body) == expected, "wrong ColumnsByRange data or fork context")


def check_request_limits(peer, columns):
    # Exercise the entire Fulu identifier list. The two archived roots at
    # opposite ends verify that the last Snappy chunk reaches the responder.
    roots = [bytes.fromhex(ROOTS[7813][2:]), *(i.to_bytes(32, "little") for i in range(126)),
             bytes.fromhex(ROOTS[7814][2:])]
    records = [pack("<32sI128Q", root, 36, *range(128)) for root in roots]
    offsets = [4 * len(records) + i * len(records[0]) for i in range(128)]
    body = pack("<128I", *offsets) + b"".join(records)
    require(len(body) == 136192, "unexpected full ColumnsByRoot SSZ length")
    expected = b"".join(PREFIX + frame(c) for slot in (7813, 7814) for c in columns[slot])
    require(query(peer, BY_ROOT, body) == expected, "full ColumnsByRoot request failed")

    # One byte beyond the SSZ bound, then beyond the negotiated wire bound.
    # Both streams must end without returning even a prefix of the sidecars.
    require(not query(peer, BY_ROOT, body + b"\0"), "accepted oversized column SSZ")
    limit = 10 + 32 + len(body) + len(body) // 6
    require(exchange(peer, VERSION + BY_ROOT + bytes(limit + 1)) == BY_ROOT,
            "accepted oversized column stream")
    require(exchange(peer, VERSION + PING + bytes(65537)) == PING + b"\1\0",
            "invalid control request did not preserve the 64 KiB limit")


@contextmanager
def altered(peer, reply):
    """Forward authentic streams, replacing only the final ColumnsByRoot response."""
    seen, failures = [], []

    class Relay(StreamRequestHandler):
        timeout = 15

        def handle(self):
            try:
                self.request.sendall(VERSION)
                require(self.rfile.read(len(VERSION)) == VERSION, "wrong greeting")
                # All methods in this replay have one-byte multistream lengths.
                lead = self.rfile.read(1)
                require(lead and 0 < lead[0] < 128, "expected one method")
                proto = lead + self.rfile.read(lead[0])
                self.request.sendall(proto)
                raw = self.rfile.read(65537)
                require(len(raw) <= 65536, "oversized request")
                if proto == BY_ROOT:
                    seen.append(raw)
                    if len(seen) == 2:
                        self.request.sendall(reply)
                        return
                data = exchange(peer, VERSION + proto + raw)
                require(data.startswith(proto), "archive negotiation failed")
                self.request.sendall(data[len(proto):])
            except Exception as exc:
                failures.append(exc)

    with TemporaryDirectory(dir="/tmp") as tmp:
        path = Path(tmp) / "relay"
        with UnixStreamServer(str(path), Relay) as server:
            thread = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            try:
                yield path
            finally:
                server.shutdown()
                thread.join()
    require(not failures, f"stream relay failed {failures}")
    require(seen == [request(slot) for slot in ROOTS], "wrong column roots, order or indices")


def wire_cases(columns):
    chunks = [PREFIX + frame(row) for row in columns[:64]]
    before = b"".join(chunks[:-1])
    yield "reordered", b"".join(reversed(chunks)), None
    yield "short", before, "incomplete column response"
    yield "truncated", before + chunks[-1][:-1], "truncated range stream"
    stale_crc = bytearray(chunks[-1])
    stale_crc[-1] ^= 1
    yield "checksum", before + stale_crc, "bad Snappy chunk"
    yield "duplicate", before + chunks[0], "unrequested or repeated response"
    for name, offset, error in (("root", 24, "unrequested or repeated response"),
                                ("slot", 16, "invalid range column response"),
                                ("proof", -1, "invalid column subset KZG proof")):
        # Regenerate the Snappy checksum so the client reaches SSZ/KZG validation.
        bad = bytearray(columns[63])
        bad[offset] ^= 1
        yield name, before + PREFIX + frame(bad), error


def bridge_test(executable, peer, sync):
    with TemporaryDirectory(dir="/tmp") as tmp:
        path = Path(tmp) / "client"
        cmd = [executable, path, peer, "--request-hashes"]
        with process(cmd, Path(tmp) / "bridge.log") as (ready, bridge):
            require(ready == "ready tcp /noise /yamux/1.0.0", ready)
            count = 0
            for head in (False, True):
                sync("libp2p", peer=path, head=head)
                expected = ["status/2", "beacon_blocks_by_head/1" if head else "beacon_blocks_by_range/2"]
                if not head:
                    expected.append("execution_payload_envelopes_by_range/1")
                expected.append("execution_payload_envelopes_by_root/1")
                expected.extend(["data_column_sidecars_by_root/1"] * len(ROOTS))
                hashes = iter(sha256(request(slot)).hexdigest() for slot in ROOTS)
                for name in expected:
                    count += 1
                    n, protocol, digest = bridge.stdout.readline().split()
                    require(int(n) == count and protocol == f"/eth2/beacon_chain/req/{name}/ssz_snappy",
                            f"unexpected libp2p stream {count} {protocol}")
                    if name == "data_column_sidecars_by_root/1":
                        require(digest == next(hashes), f"wrong libp2p column query on stream {n}")


def run(args, tmp):
    columns = public_columns(args)
    archive = tmp / "archive"
    digest = trial(args, columns, "by-root", archive=archive)
    require(digest.hex() == CHECKPOINT, "wrong follow checkpoint")
    source, = (archive / "ranges").iterdir()

    def snapshot():
        return {p.relative_to(archive): sha256(p.read_bytes()).digest()
                for p in archive.rglob("*") if p.is_file()}

    # Repeat publication over the same range with the HTTP sidecars reversed.
    original = snapshot()
    require(trial(args, columns, "reordered", archive=archive) == digest and snapshot() == original,
            "reordered follow changed the committed archive")
    state = args.columns / "parent.ssz"
    signed = ["blocks/00000000000000007814.ssz", "envelopes/7813.ssz", "envelopes/7814.ssz"]
    for name, filename in zip(signed, ("block.ssz", "parent-envelope.ssz", "envelope.ssz")):
        require((source / name).read_bytes() == (args.columns / filename).read_bytes(),
                f"wrong signed source {name}")
    base = sum((source / name).stat().st_size for name in signed)
    directory = tmp / "sidecars"
    directory.mkdir()
    for slot, filename in ((7813, "parent-columns.ssz"), (7814, "columns.ssz")):
        shutil.copyfile(args.columns / filename, directory / f"{slot}.ssz")
    common = [args.client, "--config", args.cache / "cl/config.yaml", "--threads", "2",
              "--state-root", ANCHOR, "--target-root", BLOCK]
    verification = ["--require-columns", args.setup]
    server = [*common, *verification, "--archive-columns", directory]

    def sync(name, *, peer=None, head=False, budget=None, requests=2, error=None, local=directory):
        with TemporaryDirectory(dir=tmp) as work:
            out, dest = Path(work) / "checkpoint.ssz", Path(work) / "received"
            shutil.copyfile(state, out)
            cmd = [*common, "--target-slot", "7814", "--target-state-root", POST, "--out", out,
                   "--archive-dir", dest]
            if requests:
                cmd += verification
            if budget:
                cmd += ["--max-buffered-bytes", str(budget)]
            if head:
                cmd.append("--by-head")
            cmd += (["--stream-socket", peer, state] if peer else
                    ["--archive-columns", local, state, source])
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            problem = f"{name} ({proc.returncode}) {proc.stderr} {proc.stdout}"
            require("Sanitizer" not in proc.stderr and "runtime error:" not in proc.stderr, problem)
            if error:
                require(proc.returncode == 1 and error in proc.stderr, problem)
                require(state.read_bytes() == out.read_bytes() and not list(dest.glob("ranges/*"))
                        and not list(dest.rglob("columns/*.ssz"))
                        and not list(dest.glob(".stage-*")) and "verified_columns" not in proc.stdout,
                        f"{name} published a failed range")
                return
            summary = [f"verified_columns 128 column_requests {requests}"] if requests else []
            reports = [row for row in proc.stdout.splitlines() if row.startswith("verified_columns ")]
            require(proc.returncode == 0 and reports == summary and
                    f"slot 7814\nblock_root {BLOCK}\nstate_root {POST}\n" in proc.stdout and
                    "blocks 1 envelopes 2 engine unchecked" in proc.stdout, problem)
            exchanges = int(proc.stdout.split("exchanges ")[1].split()[0])
            peak = int(proc.stdout.split("peak_buffered_bytes ")[1].split()[0])
            require(exchanges == requests + (3 if head else 4) and
                    (not budget or peak <= budget), problem)
            received, = (dest / "ranges").iterdir()
            check_archived_columns(received, columns if requests else {})
            require(sha256(out.read_bytes()).digest() == digest and received.name == source.name
                    and all((source / f).read_bytes() == (received / f).read_bytes()
                            for f in [*signed, "manifest.tsv"]), f"{name} changed checked data")

    sync("in process")
    sync("reuse follow columns", local=source / "columns")
    with serve(server, state, source, light=False) as peer:
        check_range(peer, columns)
        check_request_limits(peer, columns)
        sync("without column checks", peer=peer, requests=0)
        sync("forward", peer=peer)
        sync("by head", peer=peer, head=True)
        if args.libp2p:
            bridge_test(args.libp2p, peer, sync)
        # Fit 18 parent or 16 child columns in addition to the signed messages.
        sync("split", peer=peer, budget=base + 16 * len(columns[7814][0]), requests=8)
        sync("no space", peer=peer, budget=base + len(columns[7813][0]) - 1,
             error="column exceeds range sync buffer limit")

        def check(case):
            name, reply, error = case
            with altered(peer, reply) as relay:
                sync(name, peer=relay, head=True, error=error)

        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(check, wire_cases(columns[7814])))

    # Damage disposable copies only. The real archive verifies a file before
    # serving it. The requester must also reject a peer without a stored slot.
    dead = directory / "7814.ssz"
    bad = bytearray(dead.read_bytes())
    bad[-1] ^= 1
    dead.write_bytes(bad)
    sync("bad archive proof", error="invalid responder column proof")
    dead.unlink()
    sync("missing terminal columns", error="incomplete column response")
    print("Orb 7813–7814 confirmed both payloads and 128 columns over forward and by-head streams.")
    print("Repeated the HTTP archive byte-for-byte and reused its checked columns directly.")
    print("Checked range replies, reordered columns, bounded requests and failed sync rollback.")
    if args.libp2p:
        print("Verified four 64-index requests across loopback libp2p TCP, Noise and Yamux.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, metavar="beacon")
    parser.add_argument("client", type=Path, metavar="range-sync")
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--columns", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--libp2p", type=Path)
    with TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
