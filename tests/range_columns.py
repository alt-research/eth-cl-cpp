#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Sync a public Orb block and both selected payloads with KZG checks on private streams."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread

from orbit import require
from orbit_availability import (ANCHOR, BLOCK, COLUMNS, ERRORS, POST, ROOTS, check_archived_columns,
                                public_columns, response, trial)
from range_light import (ENVELOPES, HEAD, INVALID_REQUEST, PING, RANGE, VERSION, frame, invalid_request,
                         method, query, scripted_peers, serve)
from range_peer import ORB_FORK_ID, exchange, process

BY_ROOT = method("data_column_sidecars_by_root")
BY_RANGE = method("data_column_sidecars_by_range")
# Successful response with Orb Izar fork context, as in tests/range_light.py.
PREFIX = bytes.fromhex("008f08b7c1")
CHECKPOINT = "9cb603cdaab97bdafc2f30b43b6537b094283c5e17662111e3f7dff23cf76318"


def request(slot, indices=range(64)):
    # One variable-length DataColumnsByRootIdentifier with uint64 indices.
    return frame(pack(f"<I32sI{len(indices)}Q", 4, bytes.fromhex(ROOTS[slot][2:]), 36, *indices))


def check_range(peer, columns):
    indices = (0, 63, 127)
    invalid_request(peer, BY_RANGE, pack("<QQIQ", 7813, 2, 21, 0))
    invalid_request(peer, BY_RANGE, pack("<QQI2Q", 7813, 2, 20, 0, 128))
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
    # Both streams must return only InvalidRequest, without a sidecar prefix.
    invalid_request(peer, BY_ROOT, body + b"\0")
    limit = 10 + 32 + len(body) + len(body) // 6
    require(exchange(peer, VERSION + BY_ROOT + bytes(limit + 1), oversize=True) ==
            BY_ROOT + INVALID_REQUEST,
            "accepted oversized column stream")
    require(exchange(peer, VERSION + PING + bytes(65537), oversize=True) == PING + INVALID_REQUEST,
            "invalid control request did not preserve the 64 KiB limit")
    invalid_request(peer, BY_ROOT, pack("<I32sI2Q", 4, roots[0], 36, 0, 128))
    invalid_request(peer, BY_ROOT, pack("<I32sIQ", 4, roots[0], 35, 0))
    require(query(peer, BY_ROOT, pack("<I32sIQ", 4, bytes(32), 36, 0)) == b"",
            "unknown column root returned data")
    require(query(peer, BY_ROOT, pack("<I32sIQ", 4, roots[0], 36, 0)) ==
            PREFIX + frame(columns[7813][0]), "wrong column after rejected requests")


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


def peer_cases(columns, base):
    # A fully serving primary must leave even the maximum seven extras idle.
    yield "complete primary", 7, [(0, request(s), None) for s in ROOTS], {}

    # The same parity selection must bind the pending checkpoint and tip,
    # regardless of the CLI order or which peer supplies the proof set.
    parity = range(64, 128)
    steps = [(peer, request(slot, parity), None if peer else b"") for slot in ROOTS for peer in (0, 1)]
    yield "parity selection", 1, steps, {"head": True, "indices": parity[::-1]}

    chunks = {s: [PREFIX + frame(row) for row in columns[s][:64]] for s in ROOTS}

    def rows(slot, indices):
        return b"".join(chunks[slot][i] for i in reversed(indices))

    # Each small batch restarts at peer zero. Every reply is unordered,
    # and only indices missing after the previous peer may be requested.
    room = 16 * len(columns[7814][0])
    split = []
    for slot in ROOTS:
        width = room // len(columns[slot][0])
        for start in range(0, 64, width):
            batch = range(start, min(start + width, 64))
            missing = batch[1::2]
            # An empty stream does not invalidate the primary's partial set.
            second = missing[::2] if start else ()
            last = missing[1::2] if start else missing
            split.extend([(0, request(slot, batch), rows(slot, batch[::2])),
                          (1, request(slot, missing), rows(slot, second)),
                          (2, request(slot, last), rows(slot, last))])
    yield "split and unordered", 2, split, {"budget": base + room}

    # A bad proof or a truncated final frame invalidates the whole stream.
    # The second peer must be asked for all 64 indices, including the prefix.
    corrupt = bytearray(columns[7813][63])
    corrupt[-1] ^= 1
    damaged = [rows(7813, range(63)) + PREFIX + frame(corrupt),
               rows(7814, range(63)) + chunks[7814][63][:-1]]
    replacement = []
    for slot, reply in zip(ROOTS, damaged):
        replacement.extend([(0, request(slot), reply), (1, request(slot), None)])
    yield "replace rejected streams", 1, replacement, {"head": True, "rejected": 2}

    # Exhaust honest partial responders after the parent was fully checked.
    partial = [(0, request(7813), None),
               (0, request(7814), rows(7814, range(60))),
               (1, request(7814, range(60, 64)), rows(7814, (60, 62))),
               (2, request(7814, (61, 63)), b"")]
    yield "honest exhaustion", 2, partial, {"error": "incomplete column response"}


def check_peer_options(common, verification, peer, directory, state, source):
    target = ["--target-slot", "7814", "--target-state-root", POST]
    remote = [*target, "--stream-socket", peer, state]
    local = [*verification, "--archive-columns", directory, state, source]
    extra = peer.with_name("extra")

    def reject(flags, paths, reason):
        cmd = [*common, *flags]
        for path in paths:
            cmd += ["--column-peer", path]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        require(proc.returncode == 1 and reason in proc.stderr and "Sanitizer" not in proc.stderr
                and "runtime error:" not in proc.stderr, f"wrong column peer error {proc.stderr}")

    for flags in (remote, [*target, *local], ["--serve-fd", "3", *local]):
        reject(flags, [extra], "--column-peer requires")
    checked = [*verification, *remote]
    for flags in (checked, [*target, *local]):
        reject([*flags, "--column-indices", "custody"], [], "custody requires native peers")
    for paths in ([peer], [extra, extra], [extra, extra / ".." / extra.name]):
        reject(checked, paths, "duplicate column peer path")
    for path in ("", ".", "x" * 128):
        reject(checked, [path], "invalid column peer path")
    reject(checked, [peer.with_name(f"extra-{i}") for i in range(8)], "too many column peers")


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
                # The archive starts at 7814. The pending parent at 7813
                # must be requested by root together with the terminal bid.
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
                    if name == "execution_payload_envelopes_by_root/1":
                        roots = b"".join(bytes.fromhex(root[2:]) for root in ROOTS.values())
                        require(digest == sha256(frame(roots)).hexdigest(), "wrong envelope roots")


def block_requests(state, head):
    # Mainnet-preset Izar BeaconState. Follow the fixed SSZ fields through
    # both root rings, three list offsets, randao, slashings, two participation
    # offsets, justification bits and the two justified checkpoints.
    lists = 8 + 32 + 8 + 16 + 112 + 2 * 8192 * 32
    flags = lists + 3 * 4 + 65536 * 32 + 8192 * 8
    with state.open("rb") as source:
        source.seek(flags + 2 * 4 + 1 + 2 * 40)
        checkpoint = source.read(40)
    require(len(checkpoint) == 40, "missing finalized checkpoint in Orb anchor")
    parent, child = (bytes.fromhex(ROOTS[slot][2:]) for slot in (7813, 7814))
    # Status v2 puts the finalized root before its epoch. The unsigned
    # checkpoint is the local head but only its successor is available.
    status = PREFIX[1:] + checkpoint[8:] + checkpoint[:8] + parent + pack("<QQ", 7813, 7814)
    block = ((HEAD, frame(child + pack("<Q", 1))) if head else
             (RANGE, frame(pack("<QQQ", 7814, 1, 1))))
    return [(method("status", 2), frame(status)), block, (ENVELOPES, frame(parent + child))]


def check_native_trace(trace, requests, label):
    expected = [f"{n} {proto[1:-1].decode()} {sha256(body).hexdigest()} 1\n"
                for n, (proto, body) in enumerate(requests, 1)]
    rows = trace.result()
    require(rows == expected, f"wrong {label} request order, bytes or connection: {rows!r}")


def native_test(executable, peer, state, sync):
    from libp2p_replay import service

    for head, mux in ((False, "--both"), (True, "--mplex")):
        server = [executable, peer, ORB_FORK_ID, mux, "--request-hashes"]
        with service(server) as (ready, trace):
            tag, identity, record, wrong = ready.split()
            require(tag == "ready" and record.startswith("enr:") and record != wrong,
                    "bad native column peer fixture")
            # The loopback record has no custody field. Reject it before
            # opening a stream, then run the ordinary fixed-index exchange.
            sync("no custody metadata", native=(identity, record), custody=True,
                 error="invalid peer custody metadata")
            sync("native libp2p", native=(identity, record), head=head)
        requests = block_requests(state, head) + [(BY_ROOT, request(slot)) for slot in ROOTS]
        check_native_trace(trace, requests, mux)


def custody_peer(ready, count):
    tag, identity, record, wrong, discovery_id = ready.split()
    require(tag == "ready" and record.startswith("enr:") and record != wrong and
            len(discovery_id) == 64, "bad native custody fixture")
    # Discovery prints the node ID big-endian. DAS hashes SSZ uint256
    # encodings. Orb has 128 groups with one column per group.
    node = int(discovery_id, 16)
    groups = set()
    while len(groups) < count:
        digest = sha256(node.to_bytes(32, "little")).digest()
        groups.add(int.from_bytes(digest[:8], "little") % 128)
        node = (node + 1) % (1 << 256)
    return identity, record, groups


def native_custody(executable, peer, state, sync):
    from libp2p_replay import service

    cmd = [executable, peer, ORB_FORK_ID, "--request-hashes", "--custody-groups"]
    with service([*cmd, "55", "--both"]) as (ready, primary):
        identity, first, left = custody_peer(ready, 55)
        # The pair cannot cover 64 even if all eight additional groups are
        # distinct. Neither peer should see Status before this rejection.
        with service([*cmd, "8", "--mplex"]) as (other, insufficient):
            _, record, small = custody_peer(other, 8)
            require(len(left | small) < 64, "unexpected complete coverage")
            sync("insufficient custody", native=(identity, first, record), custody=True,
                 error="insufficient custody coverage")
        check_native_trace(insufficient, [], "insufficient custody")

        with service([*cmd, "56", "--mplex"]) as (other, secondary):
            second_id, second, right = custody_peer(other, 56)
            indices = sorted(left | right)[:64]
            require(identity != second_id and len(indices) == 64, "expected complementary custodians")
            sync("joint custody", native=(identity, first, second), custody=True,
                 indices=indices, requests=4)

    # All overlapping indices belong to the first provider. The other
    # connection carries Status once and only the missing columns per root.
    assigned = [i for i in indices if i in left]
    remaining = [i for i in indices if i not in left]
    require(assigned and remaining and set(remaining) <= right, "wrong custody partition")
    blocks = block_requests(state, False)
    check_native_trace(primary, blocks + [(BY_ROOT, request(s, assigned)) for s in ROOTS], "Yamux custody")
    check_native_trace(secondary, blocks[:1] + [(BY_ROOT, request(s, remaining)) for s in ROOTS],
                       "Mplex custody")
    print("Two native custodians supplied disjoint verified columns after separate Status exchanges.")


def http_columns(peer, state, sync, columns, base, *, head=False, split=False, bad_slot=None, fault=None,
                 recover=False, partial_slot=None, spare_fault=None):
    # Only serve the requested SSZ subset. A parity query reverses both the
    # CLI selection and reply order, independent of the canonical GET order.
    indices = range(64, 128) if head else range(64)
    room = 16 * (len(columns[7814][0]) + 4) if split else None
    routes, seen = {}, []
    error = ERRORS.get(fault or spare_fault)
    if partial_slot and not recover:
        error = ERRORS["incomplete"]
    if recover and split:
        error = "column recovery requires room for the full selection"

    def path(root, batch):
        return COLUMNS + root + "?indices=" + ",".join(map(str, batch))

    for slot, root in ROOTS.items():
        if recover and split:
            break  # Recovery requires room for the original selection before the first GET.
        if slot == partial_slot:
            # Omit two interior rows from a valid list. Rebuild its offsets and
            # reorder both replies. A corrupt first response must stop here.
            partial = [i for n, i in enumerate(indices) if n not in (3, 60)]
            routes[path(root, indices)] = slot, partial, fault or "reordered"
            if not recover or fault:
                break
            spares = (0, 1) if head else (64, 65)
            if spare_fault == "unrequested":
                # A real proof for a missing original index is outside the spare query.
                routes[path(root, spares)] = slot, (indices[3], spares[1]), "reordered"
            else:
                routes[path(root, spares)] = slot, spares, spare_fault or "reordered"
            if spare_fault:
                break
            continue
        count = room // (len(columns[slot][0]) + 4) if room else 64
        for start in range(0, 64, count):
            batch = indices[start:start + count]
            routes[path(root, batch)] = slot, batch, fault if slot == bad_slot else "reordered"
        if slot == bad_slot:
            break
    require(not split or len(routes) == (0 if recover else 8), "unexpected HTTP column batches")

    class Source(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15

        def log_message(self, *_):
            pass

        def do_GET(self):
            seen.append((self.path, self.headers.get("Accept")))
            if self.path not in routes:
                return self.send_error(400)
            slot, batch, mode = routes[self.path]
            if mode == "404":
                return self.send_error(404)
            body = response([columns[slot][i] for i in batch], mode)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Eth-Consensus-Version", "izar")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    # Account for every stream separately from the HTTP requests. There
    # must be no ReqResp fallback, even when the API response is invalid.
    steps = [(0, proto, body, None) for proto, body in block_requests(state, head)]
    with ThreadingHTTPServer(("127.0.0.1", 0), Source) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            if not (head or split or fault or recover or partial_slot):
                with scripted_peers(peer, None, 0, []) as (primary, _):
                    sync("source without KZG", peer=primary, column_source=url, requests=0,
                         error="--column-source")
                    sync("source and column peer", peer=primary, column_source=url,
                         extras=[primary.with_name("extra")], error="--column-source")
                    sync("recovery without HTTP", peer=primary, recover=True,
                         error="--recover-columns requires --column-source")
                    sync("recovery without KZG", peer=primary, column_source=url,
                         recover=True, requests=0, error="--column-source")
                require(not seen, "invalid options contacted column source")
            with scripted_peers(peer, None, 0, steps) as (primary, _):
                sync(f"HTTP columns {bad_slot or partial_slot} {fault} spare {spare_fault}",
                     peer=primary, head=head, recover=recover, recovered_slot=partial_slot,
                     column_source=url, requests=len(routes) or 1, indices=indices[::-1] if head else None,
                     budget=base + room if split else None, error=error)
        finally:
            server.shutdown()
            thread.join()
    expected = [(path, "application/octet-stream") for path in routes]
    require(seen == expected, f"wrong HTTP column requests {seen}")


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

    def sync(name, *, peer=None, native=None, head=False, budget=None, requests=2, error=None, local=directory,
             extras=(), fallbacks=0, rejected=0, indices=None, column_source=None,
             recover=False, recovered_slot=None, custody=False):
        with TemporaryDirectory(dir=tmp) as work:
            out, dest = Path(work) / "checkpoint.ssz", Path(work) / "received"
            shutil.copyfile(state, out)
            cmd = [*common, "--target-slot", "7814", "--target-state-root", POST, "--out", out,
                   "--archive-dir", dest]
            if requests:
                cmd += verification
            if column_source:
                cmd += ["--column-source", column_source]
            if recover:
                cmd.append("--recover-columns")
            if custody:
                cmd += ["--column-indices", "custody"]
            elif indices is not None:
                cmd += ["--column-indices", ",".join(map(str, indices))]
            if budget:
                cmd += ["--max-buffered-bytes", str(budget)]
            if head:
                cmd.append("--by-head")
            for path in extras:
                cmd += ["--column-peer", path]
            if native:
                identity, *records = native
                for record in records:
                    cmd += ["--peer-enr", record]
                cmd += ["--allow-loopback", state]
            elif peer:
                cmd += ["--stream-socket", peer, state]
            else:
                cmd += ["--archive-columns", local, state, source]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            problem = f"{name} ({proc.returncode}) {proc.stderr} {proc.stdout}"
            require("Sanitizer" not in proc.stderr and "runtime error:" not in proc.stderr, problem)
            if error:
                require(proc.returncode == 1 and error in proc.stderr, problem)
                require(state.read_bytes() == out.read_bytes() and not list(dest.glob("ranges/*"))
                        and not list(dest.rglob("columns/*.ssz"))
                        and not list(dest.glob(".stage-*")) and "verified_columns" not in proc.stdout
                        and "column_fallbacks" not in proc.stdout,
                        f"{name} published a failed range")
                return
            summary = [f"verified_columns 128 column_requests {requests}"] if requests else []
            if extras:
                summary.append(f"column_fallbacks {fallbacks} rejected_column_responses {rejected}")
            reports = [row for row in proc.stdout.splitlines()
                       if row.startswith(("verified_columns ", "column_fallbacks "))]
            recovered = [row for row in proc.stdout.splitlines() if row.startswith("recovered_columns ")]
            require(recovered == ([f"recovered_columns {recovered_slot} {ROOTS[recovered_slot]} count 2"]
                                  if recovered_slot else []), problem)
            require(proc.returncode == 0 and reports == summary and
                    f"slot 7814\nblock_root {BLOCK}\nstate_root {POST}\n" in proc.stdout and
                    "blocks 1 envelopes 2 engine unchecked" in proc.stdout, problem)
            statuses = len(records) if native and custody else 1
            if native:
                require(f"libp2p_peer {identity}" in proc.stdout.splitlines() and
                        f"status_requests {statuses} selected_peer 0" in proc.stdout.splitlines(), problem)
            if custody:
                expected = ["custody_indices " + ",".join(map(str, indices)),
                            f"custody_providers {statuses}"]
                require(sorted(row for row in proc.stdout.splitlines() if row.startswith("custody_"))
                        == expected, problem)
            exchanges = int(proc.stdout.split("exchanges ")[1].split()[0])
            peak = int(proc.stdout.split("peak_buffered_bytes ")[1].split()[0])
            require(exchanges == (3 if column_source else requests + 2 + statuses) and
                    (not budget or peak <= budget), problem)
            if column_source:
                # The largest HTTP reply includes the outer SSZ list offsets.
                require(peak == (budget or base + 64 * (len(columns[7814][0]) + 4)), problem)
            received, = (dest / "ranges").iterdir()
            expected = columns if indices is None else {
                slot: [rows[i] for i in sorted(indices)] for slot, rows in columns.items()
            }
            check_archived_columns(received, expected if requests else {})
            require(sha256(out.read_bytes()).digest() == digest and received.name == source.name
                    and all((source / f).read_bytes() == (received / f).read_bytes()
                            for f in [*signed, "manifest.tsv"]), f"{name} changed checked data")

    sync("in process")
    sync("reuse follow columns", local=source / "columns")
    with serve(server, state, source, light=False) as peer:
        check_peer_options(common, verification, peer, directory, state, source)
        check_range(peer, columns)
        check_request_limits(peer, columns)
        sync("without column checks", peer=peer, requests=0)
        sync("forward", peer=peer)
        sync("by head", peer=peer, head=True)
        http_columns(peer, state, sync, columns, base)
        http_columns(peer, state, sync, columns, base, head=True)
        http_columns(peer, state, sync, columns, base, split=True)
        for slot, fault in ((7813, "404"), (7814, "proof"), (7814, "root"),
                            (7814, "duplicate"), (7814, "truncated")):
            http_columns(peer, state, sync, columns, base, bad_slot=slot, fault=fault)
        http_columns(peer, state, sync, columns, base, partial_slot=7813)
        # The terminal selection has eight blobs. Its initial and spare SSZ
        # replies together must account for the original peak buffer usage.
        http_columns(peer, state, sync, columns, base, recover=True, partial_slot=7813)
        http_columns(peer, state, sync, columns, base, recover=True, partial_slot=7814, head=True)
        http_columns(peer, state, sync, columns, base, recover=True, split=True)
        for fault in ("proof", "truncated"):
            http_columns(peer, state, sync, columns, base, recover=True, partial_slot=7814, fault=fault)
        for fault in ("proof", "unrequested", "incomplete"):
            http_columns(peer, state, sync, columns, base, recover=True, partial_slot=7814, spare_fault=fault)
        if args.libp2p:
            bridge_test(args.libp2p, peer, sync)
        if args.native_libp2p:
            native_test(args.native_libp2p, peer, state, sync)
            native_custody(args.native_libp2p, peer, state, sync)
        # Fit 18 parent or 16 child columns in addition to the signed messages.
        sync("split", peer=peer, budget=base + 16 * len(columns[7814][0]), requests=8)
        sync("no space", peer=peer, budget=base + len(columns[7813][0]) - 1,
             error="column exceeds range sync buffer limit")

        def cases():
            for name, reply, error in wire_cases(columns[7814]):
                steps = [(0, request(7813), None), (0, request(7814), reply)]
                yield name, 0, steps, {"head": True, "error": error}
            yield from peer_cases(columns, base)

        def check(case):
            name, count, steps, options = case
            with scripted_peers(peer, BY_ROOT, count, steps) as (primary, extras):
                sync(name, peer=primary, extras=extras, requests=len(steps),
                     fallbacks=sum(number != 0 for number, _, _ in steps), **options)

        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(check, cases()))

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
    print("Verified HTTP sidecars with three block streams, parity indices, split requests and rollback.")
    print("Recovered missing HTTP columns with one spare query and reproduced both archive selections.")
    print("Checked range replies, reordered columns, bounded requests and failed sync rollback.")
    print("Checked missing-only column retries, corrupt stream replacement and peer exhaustion.")
    if args.libp2p:
        print("Verified four 64-index requests across loopback libp2p TCP, Noise and Yamux.")
    if args.native_libp2p:
        print("Native Orb replay matched five request hashes and 128 verified columns per connection "
              "over Yamux forward and mplex by head.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, metavar="beacon")
    parser.add_argument("client", type=Path, metavar="range-sync")
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--columns", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--libp2p", type=Path)
    parser.add_argument("--native-libp2p", type=Path, help="test the C++ requester with go-libp2p on loopback")
    with TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
