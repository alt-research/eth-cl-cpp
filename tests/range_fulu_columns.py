#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify PeerDAS columns while importing signed Fulu blocks from one or more archives."""
import argparse
import json
from contextlib import ExitStack
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from branch_gossip import fork_digest
from branch_slashing_gossip import uncompressed
from orbit import require
from range_columns import BY_RANGE, BY_ROOT, check_native_trace, custody_peer
from range_light import RANGE, frame, interval, method, scripted_peers, serve
from rest_blobs import encoded
from rest_fulu_columns import ANCHOR, FIRST, HEAD, POST, archive


def request(root, indices=range(64)):
    raw = pack(f"<I32sI{len(indices)}Q", 4, bytes.fromhex(root[2:]), 36, *indices)
    return frame(raw)


def column_range(start, count, indices=range(64)):
    # SSZ start_slot, count and the offset to the list of uint64 indices.
    return frame(pack(f"<QQI{len(indices)}Q", start, count, 20, *indices))


def changed(raw, offset):
    value = bytearray(raw)
    value[offset] ^= 1
    return bytes(value)


def index_list(indices):
    return ",".join(map(str, indices))


def check_arguments(binary):
    def reject(*flags, reason="column indices"):
        result = subprocess.run([binary, *flags], text=True, capture_output=True, timeout=10)
        require(result.returncode == 1 and not result.stdout and reason in result.stderr, result)

    values = list(range(64))
    for size in ("0", "536870913"):
        reject("--archive-column-bytes", size, reason="--archive-column-bytes must be")
    reject("--archive-column-bytes", "536870912", reason="requires --archive-columns")
    good = ["--column-indices", index_list(values)]
    reject(*good, reason="--column-indices requires --require-columns")
    reject(*good, "--require-columns", "unused", "--serve-fd", "3", reason="in requester mode")
    reject(*good, *good, reason="duplicate option")
    reject("--column-indices", reason="missing option value")
    for invalid in (values[:-1], [*values, 64], [*values, ""], ["", *values], [*values[:20], "", *values[21:]]):
        reject("--column-indices", index_list(invalid))
    for value in (0, 128, -1, "+63", " 63", "63 ", "063", "0x3f", 2**64):
        reject("--column-indices", index_list([*values[:-1], value]))
    option = "--column-range-slots"
    forward = ["--stream-socket", "primary", "--require-columns", "unused"]
    for size in ("0", "129"):
        reject(*forward, option, size, reason=option)
    for incompatible in (["--by-head"], ["--column-peer", "other"],
                         ["--column-source", "http://127.0.0.1:1"]):
        reject(*forward, option, "2", *incompatible, reason=option)
    reject("--stream-socket", "primary", option, "2", reason=option)
    for flags in ([], [option, "2"], [option, "2", "--sync-peer", "other", "--range-peer", "third"]):
        reject(*forward, *flags, "--retry-ranges", reason="--retry-ranges")
    reject(*forward, option, "2", "--defer-reserves", reason="--defer-reserves requires")
    for limit in ("1", "65"):
        reject("--peer-limit", limit, reason="--peer-limit must be 2..64")
    reject("--peer-limit", "64", reason="--peer-limit requires automatic")
    reject("--reserve-on-dial", reason="--reserve-on-dial requires automatic")
    reject("--reserve-on-dial", "--peer-cache", "unused", "--column-indices", "custody",
           "--defer-reserves", reason="--reserve-on-dial requires automatic")
    reject("--reserve-on-dial", "--peer-cache", "unused", "--column-indices", "custody",
           "--retry-columns", reason="--reserve-on-dial requires automatic")
    reject("--peer-limit", "5", "--peer-cache", "unused", "--peer-attempt-log", "unused",
           "--column-indices", "custody", "--split-finality", "--proof-peers", "4",
           "--defer-reserves", reason="--peer-limit must leave two data candidates")


def run(args, root):
    check_arguments(args.build / "range-sync")
    cmd, directory, last, columns = archive(args, root)
    source = last.parents[1]
    cfg = cmd[cmd.index("--config") + 1]
    initial = cmd[cmd.index("--archive-state") + 1]
    anchor = uncompressed(initial.read_bytes())
    context = b"\0" + bytes.fromhex(fork_digest(anchor[52:56], anchor[8:40], 0, 9))
    # Use a reversed, full archive. Only the requested half may be persisted.
    for slot in (1, 2):
        (directory / f"{slot}.ssz").write_bytes(encoded(columns[slot][::-1]))
    first = source / "blocks" / f"{1:020}.ssz"
    base = first.stat().st_size + last.stat().st_size
    width = len(columns[2][0])
    server = [args.build / "range-sync", "--config", cfg, "--threads", "2", "--state-root", ANCHOR,
              "--target-root", HEAD, "--require-columns", args.setup]
    local = ["--archive-columns", directory]

    def sync(*, peer=None, extras=(), by_head=False, count=2, rejected=0, budget=None, error=None,
             indices=None, fallbacks=2, range_peer=None, column_slots=None, reserves=(),
             selected=1, block_retries=0, split=False, native=(), defer=False,
             expected_statuses=None, failures=None, contributions=None, limit=None, custodians=1,
             archive_bytes=None, reserved=None, retry_columns=False, empty_pages=0, max_gap=None,
             on_dial=False):
        with TemporaryDirectory(dir=root) as folder:
            dest, out = Path(folder) / "archive", Path(folder) / "received.ssz"
            out.write_bytes(anchor)
            argv = [*server, "--target-slot", "2", "--target-state-root", POST,
                    "--archive-dir", dest, "--out", out]
            if budget is not None:
                argv += ["--max-buffered-bytes", str(budget)]
            if max_gap is not None:
                argv += ["--max-gap", str(max_gap)]
            if archive_bytes is not None:
                argv += ["--archive-column-bytes", str(archive_bytes)]
            if by_head:
                argv.append("--by-head")
            if native:
                argv += ["--allow-loopback", "--column-indices", "custody"]
                if limit:
                    listing, cache, log = (Path(folder) / f for f in ("records", "cache", "attempts"))
                    listing.write_text("".join(record + "\n" for _, record, _ in native))
                    report = json.loads(subprocess.check_output([
                        args.build / "beacon-peers", "--cache", cache, "--config", cfg, "--epoch", "0",
                        "--genesis-root", "0x" + anchor[8:40].hex(), "--role", "custody", listing
                    ], timeout=30))
                    nodes = {row["peer_id"]: row["node_id"] for row in report["peers"]}
                    argv += ["--peer-cache", cache, "--peer-attempt-log", log]
                    if not retry_columns:
                        argv += ["--peer-limit", str(limit)]
                else:
                    for _, record, _ in native:
                        argv += ["--peer-enr", record]
            elif indices is not None:
                argv += ["--column-indices", index_list(indices)]
            retry_ranges = bool(reserves or (native and column_slots is not None))
            if retry_ranges:
                argv += ["--retry-ranges"]
                for path in reserves:
                    argv += ["--sync-peer", path]
            if retry_columns:
                argv += ["--retry-columns"]
            if defer:
                argv += ["--defer-reserves"]
            if on_dial:
                argv += ["--reserve-on-dial"]
            if split:
                argv += ["--slots-per-request", "1"]
            if column_slots is not None:
                argv += ["--column-range-slots", str(column_slots)]
            if range_peer:
                argv += ["--range-peer", range_peer]
            for path in extras:
                argv += ["--column-peer", path]
            if native:
                argv += [initial]
            else:
                argv += ["--stream-socket", peer, initial] if peer else [*local, initial, source]
            result = subprocess.run(argv, text=True, capture_output=True, timeout=120)
            problem = f"range requester exited {result.returncode} {result.stdout} {result.stderr}"
            if limit:
                rows = log.read_text().splitlines()
                if reserved is not None:
                    # Provider indices refer to the resolved batch.
                    require(rows == [nodes[p[0]] for p in reserved], problem)
                    native = reserved
                require(len(rows) == len(set(rows)) == len(native) <= limit and
                        set(rows) == {nodes[identity] for identity, _, _ in native}, problem)
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, problem)
            if failures is not None:
                seen = [line.split(" reason ")[0] for line in result.stderr.splitlines()
                        if line.startswith("rejected_peer ")]
                expected = [f"rejected_peer {i} protocol {proto[1:-1].decode()} start {slot} count {n}"
                            for i, proto, slot, n in failures]
                require(seen == expected, problem)
            if error:
                require(result.returncode == 1 and error in result.stderr, problem)
                require(out.read_bytes() == anchor and "verified_columns" not in result.stdout
                        and not list(dest.glob("ranges/*")) and not list(dest.glob(".stage-*"))
                        and not list(dest.rglob("columns/*.ssz")), "published failed Fulu replay")
                return
            lines = result.stdout.splitlines()
            require(result.returncode == 0 and f"block_root {HEAD}" in lines and f"state_root {POST}" in lines
                    and "blocks 2 envelopes 0 engine unchecked" in lines
                    and f"verified_columns 128 column_requests {count}" in lines, problem)
            if extras or retry_ranges or retry_columns:
                require(f"column_fallbacks {fallbacks} rejected_column_responses {rejected}" in lines, problem)
            if range_peer:
                require("range_requests 2 range_fallbacks 1 rejected_range_responses 0" in lines, problem)
            if retry_ranges:
                providers = [l.split() for l in lines if l.startswith("range_provider ")]
                values = [(int(p[1]), int(p[3]), int(p[5])) for p in providers]
                require(sum(b for _, b, _ in values) == 2 and sum(c for _, _, c in values) == 128,
                        problem)
                if contributions is not None:
                    require(values == contributions, problem)
                if native:
                    require(all(p[6:] == ["peer_id", native[int(p[1])][0]] for p in providers), problem)
                statuses = expected_statuses or (3 if native else len(reserves) + 1)
                intervals = (2 if split else 1) + block_retries + empty_pages
                require(f"status_requests {statuses} selected_peer {selected}" in lines and
                        f"range_requests {intervals} range_fallbacks {block_retries} "
                        f"rejected_range_responses {block_retries}" in lines and
                        f"exchanges {statuses + count + intervals} peak_buffered_bytes " in result.stdout, problem)
            elif native:
                require(f"status_requests {expected_statuses} selected_peer {selected}" in lines
                        and f"exchanges {expected_statuses + count + 1 + block_retries} peak_buffered_bytes "
                        in result.stdout
                        and not any(l.startswith("range_provider ") for l in lines), problem)
                if retry_columns:
                    require(f"range_requests {1 + block_retries} range_fallbacks {block_retries} "
                            f"rejected_range_responses {block_retries}" in lines, problem)
            elif column_slots is not None:
                # One Status, one block range and only the expected column ranges.
                require(f"exchanges {count + 2} peak_buffered_bytes " in result.stdout, problem)
            if native:
                require(f"libp2p_peer {native[selected][0]}" in lines
                        and f"custody_providers {custodians}" in lines
                        and f"custody_indices {index_list(indices)}" in lines, problem)
            peak = int(result.stdout.split("peak_buffered_bytes ")[1].split()[0])
            expected = budget or base + width * 64 * (column_slots or 1)
            if split:
                expected = max(first.stat().st_size, last.stat().st_size) + width * 64
            require(peak == expected, f"unexpected peak {peak}, expected {expected}")
            require(out.read_bytes() == (root / "post.ssz").read_bytes(), "different Fulu post-state")
            received, = (dest / "ranges").iterdir()
            for file in (first, last, source / "manifest.tsv"):
                require((received / file.relative_to(source)).read_bytes() == file.read_bytes(),
                        "changed signed Fulu history")
            for slot in (1, 2):
                raw = (received / "columns" / f"{slot}.ssz").read_bytes()
                selected = range(64) if indices is None else sorted(indices)
                require(raw == encoded([columns[slot][i] for i in selected]), "wrong archived Fulu columns")

    sync()
    # The responder retains each SSZ sidecar, excluding the input list offsets.
    retained = sum(len(item) for slot in (1, 2) for item in columns[slot])
    sync(archive_bytes=retained - 1, error="column responder capacity exceeded")
    sync(archive_bytes=retained)
    sync(budget=base + 17 * width, count=8)
    sync(budget=base + width - 1, error="column exceeds range sync buffer limit")
    parity = list(range(64, 128))
    sync(indices=parity[::-1], by_head=True)
    with serve([*server, *local, "--archive-column-bytes", str(retained)], initial, source,
               light=False) as peer:
        sync(peer=peer, by_head=True)

        # Forbid a by-root fallback even on failure. The archive returns
        # range chunks ordered by (slot, index) despite reversed input files.
        with scripted_peers(peer, BY_ROOT, 0, []) as (forward, _):
            both = column_range(1, 2)
            with scripted_peers(forward, BY_RANGE, 0, [(0, both, None)]) as (primary, _):
                sync(peer=primary, column_slots=2, count=1)
            separate = [(0, column_range(slot, 1, parity), None) for slot in (1, 2)]
            with scripted_peers(forward, BY_RANGE, 0, separate) as (primary, _):
                sync(peer=primary, column_slots=1, indices=parity[::-1])
            # Exactly one row fits alongside the buffered blocks. Split
            # the window before issuing the request, never during decoding.
            with scripted_peers(forward, BY_RANGE, 0, separate) as (primary, _):
                sync(peer=primary, column_slots=2, indices=parity, budget=base + 64 * width)
            with scripted_peers(forward, BY_RANGE, 0, []) as (primary, _):
                sync(peer=primary, column_slots=2, budget=base + 64 * width - 1,
                     error="column range requires room for one complete selection")

            # A clean EOF after 127 columns cannot commit the complete first
            # slot. Change only the final signature or proof and reframe the
            # chunk so the Snappy checksum is valid in both corruption cases.
            prefix = b"".join(context + frame(row) for row in columns[1][:64] + columns[2][:63])
            for offset, error in ((None, "incomplete column response"),
                                  (132, "wrong signed Fulu column header"),
                                  (-1, "invalid column subset KZG proof")):
                tail = b"" if offset is None else context + frame(changed(columns[2][63], offset))
                with scripted_peers(forward, BY_RANGE, 0, [(0, both, prefix + tail)]) as (primary, _):
                    sync(peer=primary, column_slots=2, error=error)

        # Pin every request, including the original pre-replay Status of each
        # standby. A transport failure must never re-issue an applied block.
        status = method("status", 2)
        local_status = frame(context[1:] + bytes(40) + first.read_bytes()[116:148] + pack("<QQ", 0, 1))
        blocks = (RANGE, interval(1, 2))
        batch = (BY_RANGE, both)

        def retry(data, replies=(None, None), **kwargs):
            trace = [(i, status, local_status, r) for i, r in enumerate(replies)] + data
            with scripted_peers(peer, None, len(replies) - 1, trace) as (primary, others):
                sync(peer=primary, reserves=others, column_slots=2, **kwargs)

        # One missing column invalidates both rows. A peer with a broken
        # Status cannot be used, even if the first candidate disconnects.
        retry([(0, *blocks, None), (0, *batch, prefix), (2, *batch, None)],
              replies=(None, b"\0\x54", None), selected=2, fallbacks=1, rejected=1,
              budget=base + width * 128)
        retry([(0, *blocks, None), (0, *batch, prefix), (1, *batch, b"")],
              error="incomplete column response")
        # A reserve that only retains slot 2 cannot restart at slot 1.
        # The target itself cannot be absent from a clean terminal interval.
        pruned = b"\0" + frame(context[1:] + bytes(40) + bytes.fromhex(HEAD[2:]) + pack("<QQ", 2, 2))
        # A pruned first choice must not shift the cursor for the next peer.
        for defer in (False, True):
            retry([(1, *blocks, None), (1, *batch, None)], replies=(pruned, None),
                  selected=1, count=1, fallbacks=0, failures=[(0, status, 0, 0)], defer=defer)
        retry([], replies=(pruned, pruned), error="provider history pruned")
        retry([(0, *blocks, b""), (2, *blocks, None), (2, *batch, None)],
              replies=(None, pruned, None), selected=2, count=1, block_retries=1, fallbacks=0)
        # A valid primary can finish without a usable standby.
        retry([(0, *blocks, None), (0, *batch, None)], replies=(None, b""),
              selected=0, count=1, fallbacks=0)
        retry([(0, *blocks, None), (0, *batch, prefix + context + frame(changed(columns[2][63], -1)))],
              error="invalid column subset KZG proof")
        # A full row followed by a broken frame cannot leak into the retry.
        whole = prefix + context + frame(columns[2][63])
        retry([(0, *blocks, None), (0, *batch, whole + b"\0"), (1, *batch, None)],
              fallbacks=1, rejected=1)
        # The cursor and current peer both survive the first switch. Retire
        # a second source when its next block response has a malformed tail.
        retry([(0, RANGE, interval(1, 1), None), (0, BY_RANGE, column_range(1, 1), b""),
               (1, BY_RANGE, column_range(1, 1), None),
               (1, RANGE, interval(2, 1), context + frame(last.read_bytes()) + b"\0"),
               (2, RANGE, interval(2, 1), None), (2, BY_RANGE, column_range(2, 1), None)],
              replies=(None, None, None), count=3, selected=2, block_retries=1, split=True,
              fallbacks=1, rejected=1, contributions=[(0, 1, 0), (1, 0, 64), (2, 1, 64)])

        # On-demand reserves see only the starting checkpoint, including
        # when a switch occurs inside the second private Chain::apply.
        hello = (status, local_status)
        def deferred(trace, extras, **kwargs):
            steps = [(0, *hello, None), *trace]
            with scripted_peers(peer, None, extras, steps) as (primary, others):
                sync(peer=primary, reserves=others, column_slots=2, defer=True, **kwargs)

        deferred([(0, *blocks, None), (0, *batch, None)], 2, selected=0,
                 count=1, fallbacks=0, expected_statuses=1, failures=[])
        # Slot 2 is genuine, but its parent is slot 1, not the anchor.
        # Discard a clean suffix before replay and retry the whole window.
        suffix = context + frame(last.read_bytes())
        deferred([(0, *blocks, suffix), (1, *hello, None), (1, *blocks, None),
                  (1, *batch, None)], 1, count=1, fallbacks=0, block_retries=1,
                 failures=[(0, RANGE, 1, 2)], contributions=[(1, 2, 128)])
        deferred([(0, *blocks, suffix), (1, *hello, None), (1, *blocks, suffix)],
                 1, error="disconnected range response", failures=[(0, RANGE, 1, 2), (1, RANGE, 1, 2)])
        # The first page hid the parent. Retrying only slot 2 would
        # disconnect every honest replacement from the anchor.
        for reply in (None, b""):
            deferred([(0, RANGE, interval(1, 1), b""), (0, RANGE, interval(2, 1), reply),
                      (1, *hello, None), (1, RANGE, interval(1, 1), None),
                      (1, BY_RANGE, column_range(1, 1), None),
                      (1, RANGE, interval(2, 1), None), (1, BY_RANGE, column_range(2, 1), None)],
                     1, split=True, count=2, block_retries=1, empty_pages=1, fallbacks=0,
                     failures=[(0, RANGE, 2, 1)], contributions=[(1, 2, 128)])
        # At the gap limit there is no room to ask for a later child.
        # Switch before treating a peer's empty page as a permanent gap.
        deferred([(0, RANGE, interval(1, 1), b""), (1, *hello, None),
                  (1, RANGE, interval(1, 1), None), (1, BY_RANGE, column_range(1, 1), None),
                  (1, RANGE, interval(2, 1), None), (1, BY_RANGE, column_range(2, 1), None)],
                 1, split=True, count=2, block_retries=1, max_gap=1, fallbacks=0,
                 failures=[(0, RANGE, 1, 1)], contributions=[(1, 2, 128)])
        # A conflicting terminal root is fatal even if the parent also differs.
        deferred([(0, *blocks, context + frame(changed(last.read_bytes(), 148)))],
                 1, error="range target mismatch", failures=[])
        deferred([(0, RANGE, interval(1, 1), None), (0, BY_RANGE, column_range(1, 1), None),
                  (0, RANGE, interval(2, 1), None), (0, BY_RANGE, column_range(2, 1), b""),
                  (1, *hello, pruned), (2, *hello, None), (2, BY_RANGE, column_range(2, 1), None)],
                 3, selected=2, split=True, count=3, fallbacks=1, rejected=1, expected_statuses=3,
                 failures=[(0, BY_RANGE, 2, 1), (1, status, 0, 0)])
        deferred([(0, *blocks, b""), (1, *hello, None), (1, *blocks, None), (1, *batch, prefix),
                  (2, *hello, None), (2, *batch, None)], 2, selected=2, count=2, block_retries=1,
                 fallbacks=1, rejected=1, failures=[(0, RANGE, 1, 2), (1, BY_RANGE, 1, 2)])
        deferred([(0, *blocks, None), (0, *batch, prefix), (1, *hello, b""), (2, *hello, None),
                  (2, *batch, b"")], 2, error="incomplete column response",
                 failures=[(0, BY_RANGE, 1, 2), (1, status, 0, 0), (2, BY_RANGE, 1, 2)])
        # A clean but invalid KZG proof is fatal even with an undialed spare.
        deferred([(0, *blocks, None), (0, *batch, prefix + context + frame(changed(columns[2][63], -1)))],
                 1, error="invalid column subset KZG proof", failures=[])

        if args.native_libp2p:
            from libp2p_replay import service

            # Two signed custody sets, one insufficient reserve and one full
            # reserve. Fail halfway through the second custodian's response.
            # Even the first custodian's complete rows must be replaced.
            fork_id = context[1:].hex() + anchor[52:56].hex() + "ff" * 8
            records, traces, script = [], [], []
            with scripted_peers(peer, BY_RANGE, 0, script) as (broken, _), ExitStack() as stack:
                for i, groups in enumerate((55, 56, 4, 128)):
                    host = [args.native_libp2p, broken if i == 1 else peer, fork_id,
                            "--request-hashes", "--custody-groups", str(groups),
                            "--mplex" if i % 2 else "--both"]
                    ready, trace = stack.enter_context(service(host))
                    records.append(custody_peer(ready, groups))
                    traces.append(trace)
                left, right = records[0][2], records[1][2]
                indices = sorted(left | right)[:64]
                first_set = [i for i in indices if i in left]
                second_set = [i for i in indices if i not in left]
                require(len(indices) == 64 and first_set and second_set, "need joint custody")
                partial = b"".join(context + frame(columns[1][i]) for i in second_set)
                script.append((0, column_range(1, 2, second_set), partial))
                sync(native=records, indices=indices, column_slots=2, count=3,
                     fallbacks=1, rejected=1, selected=3, budget=base + width * 128, defer=True,
                     failures=[(1, BY_RANGE, 1, 2)], contributions=[(0, 2, 0), (3, 0, 128)])
            for trace, expected in zip(traces, [
                    [hello, blocks, (BY_RANGE, column_range(1, 2, first_set))],
                    [hello, (BY_RANGE, column_range(1, 2, second_set))], [],
                    [hello, (BY_RANGE, column_range(1, 2, indices))]]):
                check_native_trace(trace, expected, "Fulu standby")
            print("Native split custody replaced a partial range using one full Status-checked standby")

            # Reuse only the signed records. Two IDs reserved on a prior run
            # must be excluded from both pools, even if one has full custody.
            cache = root / "rotation"
            listing = root / "rotation.enr"
            listing.write_text("".join(record + "\n" for _, record, _ in records))
            report = json.loads(subprocess.check_output([
                args.build / "beacon-peers", "--cache", cache, "--config", cfg, "--epoch", "0",
                "--genesis-root", "0x" + anchor[8:40].hex(), "--role", "custody", listing
            ], timeout=15))
            nodes = {row["peer_id"]: row["node_id"] for row in report["peers"]}
            require(len(nodes) == 4, "missing signed Fulu custody records")
            log = root / "reserved.log"
            reserved = "".join(nodes[records[i][0]] + "\n" for i in (2, 3))
            log.write_text(reserved)
            for proofs, reason in ((3, "insufficient cached proof peers"),
                                   (2, "requires a separate block peer")):
                out = root / "no-rotation.ssz"
                result = subprocess.run([
                    args.build / "range-sync", "--config", cfg, "--current-slot", "2",
                    "--peer-cache", cache, "--peer-attempt-log", log, "--allow-loopback",
                    "--split-finality", "--proof-peers", str(proofs), "--column-indices", "custody",
                    "--require-columns", args.setup, "--out", out, "--state-root", ANCHOR, initial
                ], text=True, capture_output=True, timeout=30)
                require(result.returncode == 1 and reason in result.stderr and not result.stdout
                        and not out.exists() and log.read_text() == reserved, result)
            print("Split selection excluded reserved proof and custody identities before dialing")

            # Reserve the batch before proof exchange. With no finality
            # handler, only the two smallest custodians should see Status.
            # Unique group counts make the expected order independent of IDs.
            def proof_pool(stack, name, counts):
                cache, listing = root / f"{name}-cache", root / f"{name}.enr"
                ids, logs, enrs = {}, {}, []
                for groups in counts:
                    ready, logs[groups] = stack.enter_context(service([
                        args.native_libp2p, peer, fork_id, "--both", "--no-finality",
                        "--custody-groups", str(groups)]))
                    enrs.append(ready.split()[2])
                    ids[groups] = "0x" + ready.split()[4]
                listing.write_text("".join(record + "\n" for record in enrs))
                subprocess.run([args.build / "beacon-peers", "--cache", cache, listing],
                               check=True, timeout=30, stdout=subprocess.PIPE)
                return cache, ids, logs

            def reserve(cache, log, out, rounds, *flags, full=False):
                result = subprocess.run([
                    args.build / "range-sync", "--config", cfg, "--current-slot", "2",
                    "--peer-cache", cache, "--peer-attempt-log", log, "--allow-loopback",
                    "--split-finality", "--proof-peers", "2", "--proof-batches", "1",
                    "--peer-limit", "6", "--finality-rounds", str(rounds), "--retry-ranges",
                    "--defer-reserves", "--column-indices", "custody", "--column-range-slots", "2",
                    "--require-columns", args.setup, "--out", out, "--state-root", ANCHOR, *flags, initial
                ], text=True, capture_output=True, timeout=30)
                reason = "peer attempt log full" if full else "no mutual multistream protocol"
                require(result.returncode == 1 and reason in result.stderr
                        and not result.stdout and not out.exists(), result)
                if full:
                    require("rejected_peer " not in result.stderr, "log error treated as remote failure")
                return log.read_text().splitlines()

            with ExitStack() as stack:
                cache, ids, logs = proof_pool(stack, "balanced", (4, 5, 128, 96, 80, 64, 63, 32))
                # Rounds, previously reserved IDs, expected data providers.
                cases = [(1, (), (128, 96, 80, 64)),
                         (2, (), (128, 96)),             # Leave four identities for the next round.
                         (2, (128,), (96, 80, 63, 32)),  # Round up three remaining.
                         (4, (), (128, 63, 32)),         # Leave one slot unused.
                         (4, (63, 32), (128, 96))]       # Retry needs two providers.
                for i, (rounds, excluded, data) in enumerate(cases):
                    log, out = root / f"balanced-{i}.log", root / f"balanced-{i}.ssz"
                    log.write_text("".join(ids[g] + "\n" for g in excluded))
                    expected = [ids[g] for g in (*excluded, 4, 5, *data)]
                    rows = reserve(cache, log, out, rounds)
                    require(rows == expected, (rounds, excluded, expected, rows))
            for groups, trace in logs.items():
                rows = trace.result()
                require(len(rows) == (len(cases) if groups in (4, 5) else 0)
                        and all("/status/2/" in row for row in rows), (groups, rows))
            print("Split rounds preserved reconstructing custodians and dialed only proof peers")

            # Both proof attempts fail. Reopen the same log, skip the two
            # contacted identities and retain every untouched data provider.
            with ExitStack() as stack:
                cache, ids, logs = proof_pool(stack, "ondial", (4, 5, 6, 7, 128, 96, 80, 64))
                # A local storage failure must end the whole run without
                # sending Status to any of the available proof peers.
                full = root / "full.log"
                previous = [f"0x{i:064x}" for i in range(65536)]
                full.write_text("\n".join(previous) + "\n")
                require(reserve(cache, full, root / "full.ssz", 1, "--reserve-on-dial", full=True)
                        == previous, "changed full reservation log")
                log = root / "ondial.log"
                for n in (2, 4):
                    rows = reserve(cache, log, root / f"ondial-{n}.ssz", 1, "--reserve-on-dial")
                    require(rows == [ids[g] for g in range(4, 4 + n)], rows)
            for groups, trace in logs.items():
                rows = trace.result()
                require(len(rows) == int(groups < 8) and all("/status/2/" in r for r in rows),
                        (groups, rows))
            print("Reservations followed actual proof attempts across restart")

            # Reopen one attempt log with three, two and one rounds left.
            # A greedy 6+6+3 split would leave no standby in the last batch.
            with ExitStack() as stack:
                counts = (4, 5, 6, 7, 8, 9, 128, 96, 80, 63, 62, 61, 60, 59, 58)
                cache, ids, logs = proof_pool(stack, "shared", counts)
                log = root / "shared.log"
                expected = []
                for rounds, batch in ((3, (4, 5, 128, 63, 62)),
                                      (2, (6, 7, 96, 61, 60)),
                                      (1, (8, 9, 80, 59, 58))):
                    expected.extend(ids[g] for g in batch)
                    rows = reserve(cache, log, root / f"shared-{rounds}.ssz", rounds)
                    require(rows == expected, (rounds, expected, rows))
            for groups, trace in logs.items():
                rows = trace.result()
                require(len(rows) == (1 if groups <= 9 else 0)
                        and all("/status/2/" in row for row in rows), (groups, rows))
            print("Three disjoint batches each reserved two proof peers, a full provider and two partials")

            # Seven closed full-custody hosts precede a working block peer
            # with an incomplete column response. Two partial reserves must
            # jointly reproduce its exact 64 indices, including the first row.
            def host(owner, path, groups):
                ready, trace = owner.enter_context(service([
                    args.native_libp2p, path, fork_id, "--request-hashes", "--both",
                    "--custody-groups", str(groups)]))
                return custody_peer(ready, groups), trace

            # Two full custodians. A clean short response can keep its
            # verified columns. Only the missing index goes to the spare.
            # Match the global request order as well as each native stream.
            first_request = (BY_ROOT, request(FIRST))
            second_request = (BY_ROOT, request(HEAD))
            gap = (BY_ROOT, request(FIRST, [17]))
            # The full provider serves the whole replay. Preserve the
            # unused by-root fallback for a later checkpoint restart.
            with ExitStack() as stack:
                primary, first_trace = host(stack, peer, 128)
                spare, spare_trace = host(stack, peer, 4)
                sync(native=[primary, spare], limit=8, on_dial=True, reserved=[primary],
                     retry_columns=True, indices=range(64), expected_statuses=1,
                     selected=0, count=2, fallbacks=0, rejected=0)
            check_native_trace(first_trace, [hello, blocks, first_request, second_request],
                               "by-root logged primary")
            check_native_trace(spare_trace, [], "by-root unused standby")
            print("By-root custody reserved one dial and preserved the unused peer")
            # Orb 2 lost its only provider immediately after Status. A
            # single response byte must still prevent a second block dial.
            for mux in ("--both", "--mplex"):
                for fault in ("--goodbye-range", "--reset-range", "--partial-range"):
                    partial = fault == "--partial-range"
                    with ExitStack() as stack:
                        ready, first_trace = stack.enter_context(service([
                            args.native_libp2p, peer, fork_id, mux, fault, "--custody-groups", "128"]))
                        primary = custody_peer(ready, 128)
                        spare, spare_trace = host(stack, peer, 128)
                        sync(native=[primary, spare], retry_columns=True, indices=range(64),
                             expected_statuses=2, selected=1, count=2, fallbacks=0, rejected=0,
                             block_retries=1, failures=[] if partial else [(0, RANGE, 1, 2)],
                             error="peer Goodbye (reason 0)" if partial else None)
                    require(first_trace.result() == [f"1 {status[1:-1].decode()} 1\n",
                                                     f"2 {RANGE[1:-1].decode()} 1\n"],
                            "unexpected requests to disconnected block provider")
                    check_native_trace(spare_trace, [] if partial else
                                       [hello, blocks, first_request, second_request], "first block standby")
            print("Pinned target survived a first block disconnect and rejected partial replies on both muxes")
            short_row = b"".join(context + frame(columns[1][i]) for i in reversed(range(64)) if i != 17)
            bad_cell = context + frame(changed(columns[1][17], -1))
            for retry_enabled, reply, error in (
                    (False, short_row, "incomplete column response"),
                    (True, short_row + bad_cell, "invalid column subset KZG proof"),
                    (True, short_row + b"\0", "truncated yamux stream"),
                    (True, short_row, None)):
                steps = [(0, *hello, None), (0, *blocks, None), (0, *first_request, reply)]
                if not error:
                    steps += [(1, *hello, None), (1, *gap, None), (0, *second_request, None)]
                with scripted_peers(peer, None, 1, steps) as (relay, others), ExitStack() as stack:
                    primary, first_trace = host(stack, relay, 128)
                    spare, spare_trace = host(stack, others[0], 128)
                    sync(native=[primary, spare], retry_columns=retry_enabled, error=error,
                         indices=range(64), expected_statuses=2, selected=0, custodians=2,
                         count=3, fallbacks=1, rejected=0)
                check_native_trace(first_trace, [hello, blocks, first_request] + ([] if error else [second_request]),
                                   "by-root primary")
                check_native_trace(spare_trace, [] if error else [hello, gap], "by-root standby")
            print("Native by-root retry fetched only the gap and rejected corrupt or truncated responses")

            # The largest two signed sets overlap too much. Only the third
            # candidate can complete the primary's selection within the cap.
            with ExitStack() as stack:
                primary, primary_trace = host(stack, peer, 44)

                def helper(groups, complete):
                    for _ in range(64):
                        with ExitStack() as candidate:
                            entry, trace = host(candidate, peer, groups)
                            if (len(primary[2] | entry[2]) >= 64) == complete:
                                stack.enter_context(candidate.pop_all())
                                return entry, trace
                    raise AssertionError("could not construct overlapping custody sets")

                overlap, overlap_trace = helper(32, False)
                short, short_trace = helper(31, False)
                spare, spare_trace = helper(31, True)
                sync(native=[primary, overlap], limit=2, defer=True, column_slots=2,
                     reserved=[], failures=[], error="insufficient custody coverage")
                # Every pair falls short, even after searching beyond the cap.
                sync(native=[primary, overlap, short], limit=2, defer=True, column_slots=2,
                     reserved=[], failures=[], error="insufficient custody coverage within peer limit")
                indices = sorted(primary[2] | spare[2])[:64]
                retained = sorted(set(indices) & primary[2])
                missing = sorted(set(indices) - primary[2])
                sync(native=[primary, overlap, spare], reserved=[primary, spare], limit=2,
                     defer=True, column_slots=2, indices=indices, custodians=2, selected=0,
                     expected_statuses=2, failures=[], fallbacks=0,
                     contributions=[(0, 2, 2 * len(retained)), (1, 0, 2 * len(missing))])
            check_native_trace(primary_trace, [hello, blocks, (BY_RANGE, column_range(1, 2, retained))],
                               "coverage primary")
            check_native_trace(overlap_trace, [], "redundant custodian")
            check_native_trace(short_trace, [], "insufficient replacement")
            check_native_trace(spare_trace, [hello, (BY_RANGE, column_range(1, 2, missing))],
                               "coverage replacement")
            print("Insufficient coverage reserved no IDs and a smaller complementary peer restored coverage")

            # Only the surviving primary and the spare together cover the
            # fixed selection. Keep the primary session but discard its rows
            # when the second provider stops after the first slot.
            for with_full in (False, True):
                script = []
                with scripted_peers(peer, BY_RANGE, 0, script) as (broken, _), ExitStack() as stack:
                    primary, primary_trace = host(stack, peer, 63)
                    secondary, secondary_trace = host(stack, broken, 128)
                    indices = list(range(64))
                    retained = sorted(set(indices) & primary[2])
                    missing = sorted(set(indices) - primary[2])
                    require(retained and missing, "need a split initial selection")
                    # Discovery IDs are random. Pick a standby that can fill
                    # the gap but cannot replace both peers on its own.
                    for _ in range(64):
                        with ExitStack() as candidate:
                            spare, spare_trace = host(candidate, peer, 126)
                            if set(missing) <= spare[2] and set(retained) - spare[2]:
                                stack.enter_context(candidate.pop_all())
                                break
                    else:
                        raise AssertionError("could not construct complementary standby")
                    part = column_range(1, 2, retained)
                    gap = column_range(1, 2, missing)
                    script.append((0, gap, b"".join(context + frame(columns[1][i]) for i in missing)))
                    pool = [primary, secondary]
                    failures = [(1, BY_RANGE, 1, 2)]
                    if with_full:
                        # A whole standby displaces both peers, then drops
                        # the final sidecar. Reuse only the healthy session.
                        standby, standby_trace = host(stack, broken, 128)
                        pool.append(standby)
                        script.append((0, both, prefix))
                        failures.append((2, BY_RANGE, 1, 2))
                    sync(native=[*pool, spare], indices=indices, column_slots=2, count=3 + len(failures),
                         selected=0, defer=True, expected_statuses=len(pool) + 1, custodians=2,
                         fallbacks=len(failures), rejected=len(failures), failures=failures,
                         budget=base + width * 128,
                         contributions=[(0, 2, 2 * len(retained)), (len(pool), 0, 2 * len(missing))])
                check_native_trace(primary_trace, [hello, blocks, (BY_RANGE, part), (BY_RANGE, part)],
                                   "surviving primary")
                check_native_trace(secondary_trace, [hello, (BY_RANGE, gap)], "retired secondary")
                check_native_trace(spare_trace, [hello, (BY_RANGE, gap)], "complementary standby")
                if with_full:
                    check_native_trace(standby_trace, [hello, (BY_RANGE, both)], "retired full standby")
            print("Surviving custodian resumed after one and two failures, with one Status per peer")

            # A large reserve need not cover 0..63. Pick a signed record
            # missing at least one original index, then require exactly the
            # same replacement-aware request on both connections.
            script = []
            with scripted_peers(peer, BY_RANGE, 0, script) as (broken, _), ExitStack() as stack:
                primary, first_trace = host(stack, broken, 128)
                for _ in range(16):
                    with ExitStack() as candidate:
                        spare, spare_trace = host(candidate, peer, 96)
                        indices = sorted(spare[2])[:64]
                        if indices[-1] >= 64:
                            stack.enter_context(candidate.pop_all())
                            break
                else:
                    raise AssertionError("could not construct non-covering 96-column reserve")
                batch = column_range(1, 2, indices)
                script.append((0, batch, b"".join(context + frame(columns[1][i]) for i in indices)))
                sync(native=[primary, spare], indices=indices, limit=2, defer=True, column_slots=2,
                     count=2, selected=1, expected_statuses=2, fallbacks=1, rejected=1,
                     failures=[(0, BY_RANGE, 1, 2)], contributions=[(0, 2, 0), (1, 0, 128)])
            check_native_trace(first_trace, [hello, blocks, (BY_RANGE, batch)], "full primary")
            check_native_trace(spare_trace, [hello, (BY_RANGE, batch)], "96-column standby")
            print("A 96-column standby missing default indices restored both rows alone")

            # The primary can serve any 64 indices, but only the partial
            # reserves are reachable after its first row. Neither a default
            # 0..63 selection nor a new selection after failure is acceptable.
            script = []
            with scripted_peers(peer, BY_RANGE, 0, script) as (broken, _), ExitStack() as stack:
                primary, first_trace = host(stack, broken, 128)
                left, left_trace = host(stack, peer, 40)
                for _ in range(32):
                    with ExitStack() as candidate:
                        right, right_trace = host(candidate, peer, 39)
                        indices = sorted(left[2] | right[2])[:64]
                        if len(indices) == 64 and indices[-1] >= 64:
                            stack.enter_context(candidate.pop_all())
                            break
                else:
                    raise AssertionError("could not construct partial reserve coverage")
                # Unique signed counts fix the cache order. Close a larger
                # standby covering the entire selection before Status.
                for _ in range(32):
                    with ExitStack() as closed:
                        offline, _trace = host(closed, peer, 127)
                    if set(indices).union(range(64)) <= offline[2]:
                        break
                else:
                    raise AssertionError("could not construct offline standby")
                first_row = b"".join(context + frame(columns[1][i]) for i in indices)
                script.append((0, column_range(1, 2, indices), first_row))
                kept = sorted(set(indices) & left[2])
                rest = sorted(set(indices) - left[2])
                sync(native=[primary, offline, left, right], indices=indices, limit=4, defer=True,
                     column_slots=2, count=3, custodians=2, selected=2, expected_statuses=4,
                     fallbacks=1, rejected=1, failures=[(0, BY_RANGE, 1, 2), (1, status, 0, 0)],
                     contributions=[(0, 2, 0), (2, 0, 2 * len(kept)), (3, 0, 2 * len(rest))])
            check_native_trace(first_trace, [hello, blocks, (BY_RANGE, column_range(1, 2, indices))],
                               "reserve-aware primary")
            for trace, part in ((left_trace, kept), (right_trace, rest)):
                check_native_trace(trace, [hello, (BY_RANGE, column_range(1, 2, part))], "partial reserve")
            print("A full custodian selected 64 indices recoverable from two partial reserves")

            # The lowest 64 in the standby union include a column only
            # the offline peer advertises. A different 64 have two or
            # more copies each, so losing that peer is survivable.
            script = []
            with scripted_peers(peer, BY_RANGE, 0, script) as (broken, _), ExitStack() as stack:
                primary, first_trace = host(stack, broken, 128)
                for _ in range(16):
                    with ExitStack() as candidate:
                        live = [host(candidate, peer, n) for n in (62, 61, 60)]
                        with ExitStack() as closed:
                            offline, _trace = host(closed, peer, 63)
                        masks = [entry[2] for entry, _ in live]
                        depth = [sum(i in mask for mask in [offline[2], *masks]) for i in range(128)]
                        union = sorted(set.union(offline[2], *masks))[:64]
                        indices = [i for i, n in enumerate(depth) if n >= 2][:64]
                        if (len(indices) < 64 or sum(n >= 3 for n in depth) >= 64
                                or not set(union).difference(*masks) or not offline[2].intersection(indices)):
                            continue
                        parts = [sorted(set(indices).intersection(mask).difference(*masks[:i]))
                                 for i, mask in enumerate(masks)]
                        if all(parts):
                            stack.enter_context(candidate.pop_all())
                            break
                else:
                    raise AssertionError("could not construct redundant standby coverage")
                first_row = b"".join(context + frame(columns[1][i]) for i in indices)
                script.append((0, column_range(1, 2, indices), first_row))
                sync(native=[primary, offline, *(entry for entry, _ in live)], indices=indices,
                     limit=5, defer=True, column_slots=2, count=4, selected=2, custodians=3,
                     expected_statuses=5, fallbacks=1, rejected=1,
                     failures=[(0, BY_RANGE, 1, 2), (1, status, 0, 0)],
                     contributions=[(0, 2, 0), *((i, 0, 2 * len(part)) for i, part in enumerate(parts, 2))])
            check_native_trace(first_trace, [hello, blocks, (BY_RANGE, column_range(1, 2, indices))],
                               "redundant selection")
            for (_, trace), part in zip(live, parts):
                check_native_trace(trace, [hello, (BY_RANGE, column_range(1, 2, part))], "surviving reserve")
            print("Doubly covered indices survived an offline partial reserve and incomplete primary")

            script = []
            with scripted_peers(peer, BY_RANGE, 0, script) as (broken, _), ExitStack() as stack:
                dead = args.pool_size - 3
                with ExitStack() as closed:
                    pool = [host(closed, peer, 128)[0] for _ in range(dead)]
                    primary, first_trace = host(stack, broken, 127)
                    original = set(sorted(primary[2])[:64])
                    # Keep two large standbys, neither covering the default
                    # selection. Their joint coverage must require both.
                    for _ in range(32):
                        with ExitStack() as candidate:
                            left, left_trace = host(candidate, peer, 90)
                            right, right_trace = host(candidate, peer, 89)
                            if original <= left[2] or original <= right[2]:
                                continue
                            if len(primary[2] & left[2] & right[2]) >= 64:
                                continue
                            indices = sorted(primary[2] & (left[2] | right[2]))[:64]
                            left_set = set(indices) & left[2]
                            if len(left_set) < 64 and set(indices) - right[2]:
                                stack.enter_context(candidate.pop_all())
                                break
                    else:
                        raise AssertionError("could not construct joint standby coverage")
                pool += [primary, left, right]
                first_row = b"".join(context + frame(columns[1][i]) for i in indices)
                script.append((0, column_range(1, 2, indices), first_row))
                remaining = sorted(set(indices) - left_set)
                sync(native=pool, indices=indices, column_slots=2, count=3, limit=args.pool_size,
                     custodians=2, fallbacks=1, rejected=1, selected=dead + 1, defer=True, on_dial=True,
                     expected_statuses=args.pool_size,
                     failures=[(i, status, 0, 0) for i in range(dead)] + [(dead, BY_RANGE, 1, 2)],
                     contributions=[(dead, 2, 0), (dead + 1, 0, 2 * len(left_set)),
                                    (dead + 2, 0, 2 * len(remaining))])
            check_native_trace(first_trace, [hello, blocks, (BY_RANGE, column_range(1, 2, indices))],
                               "incomplete primary")
            for trace, part in ((left_trace, sorted(left_set)), (right_trace, remaining)):
                check_native_trace(trace, [hello, (BY_RANGE, column_range(1, 2, part))], "joint standby")
            print(f"Two partial reserves in a pool of {args.pool_size} restored the full custody window")

            # A spare cannot renegotiate a smaller selection. With no way
            # to cover the other 32 columns, it should see no Status either.
            with scripted_peers(peer, BY_RANGE, 0, [(0, both, prefix)]) as (broken, _), ExitStack() as stack:
                full, primary_trace = host(stack, broken, 128)
                half, spare_trace = host(stack, peer, 32)
                sync(native=[full, half], indices=list(range(64)), column_slots=2, limit=2, defer=True,
                     error="incomplete column response", failures=[(0, BY_RANGE, 1, 2)],
                     on_dial=True, reserved=[full])
            check_native_trace(primary_trace, [hello, blocks, (BY_RANGE, both)], "failed full custodian")
            check_native_trace(spare_trace, [], "insufficient standby")

        def rows(slot, indices):
            return b"".join(context + frame(columns[slot][i]) for i in reversed(indices))

        steps = []
        for slot, block in enumerate((FIRST, HEAD), 1):
            steps.append((0, request(block), rows(slot, range(0, 64, 2))))
            steps.append((1, request(block, range(1, 64, 2)), rows(slot, range(1, 64, 2))))
        with scripted_peers(peer, BY_ROOT, 1, steps) as (primary, others):
            sync(peer=primary, extras=others, count=4)

        # Eight bounded batches cross the systematic/parity boundary. A
        # provider supplying every other requested index leaves an exact
        # noncontiguous remainder. The last corrupt batch must be discarded.
        mixed = [*range(0, 64, 2), *range(65, 128, 2)]
        steps = []
        for slot, block in enumerate((FIRST, HEAD), 1):
            for start in range(0, 64, 17):
                batch = mixed[start:start + 17]
                partial = rows(slot, batch[::2])
                missing = batch[1::2]
                if slot == 2 and start == 51:
                    partial = rows(slot, batch[:-1]) + context + frame(changed(columns[slot][127], -1))
                    missing = batch
                steps.append((0, request(block, batch), partial))
                steps.append((1, request(block, missing), None))
        with scripted_peers(peer, BY_ROOT, 1, steps) as (primary, others):
            window = interval(1, 2)
            with scripted_peers(primary, RANGE, 1, [(0, window, b""), (1, window, None)]) as (relay, history):
                sync(peer=relay, extras=others, range_peer=history[0], indices=mixed[1::2] + mixed[::2],
                     budget=base + 17 * width, count=16, fallbacks=8, rejected=1)

        # A valid proof for another index cannot fill the requested set.
        wrong = rows(1, parity[:-1]) + rows(1, [0])
        with scripted_peers(peer, BY_ROOT, 0, [(0, request(FIRST, parity), wrong)]) as (primary, _):
            sync(peer=primary, indices=parity, error="unrequested or repeated response")
        corrupt = rows(2, parity[:-1]) + context + frame(changed(columns[2][127], -1))
        failed = [(0, request(FIRST, parity), None), (0, request(HEAD, parity), corrupt)]
        with scripted_peers(peer, BY_ROOT, 0, failed) as (primary, _):
            sync(peer=primary, indices=parity, error="invalid column subset KZG proof")

        # Change just the proposer signature. The unsigned header still has
        # the requested root and the cell proofs and commitment path are intact.
        bad_signature = context + frame(changed(columns[1][63], 132))
        bad_proof = context + frame(changed(columns[2][63], -1))
        failed = [(0, request(FIRST), rows(1, range(63)) + bad_signature),
                  (1, request(FIRST), None),
                  (0, request(HEAD), rows(2, range(63)) + bad_proof),
                  (1, request(HEAD), None)]
        with scripted_peers(peer, BY_ROOT, 1, failed) as (primary, others):
            sync(peer=primary, extras=others, count=4, by_head=True, rejected=2)
        with scripted_peers(peer, BY_ROOT, 0, failed[:1]) as (primary, _):
            sync(peer=primary, error="wrong signed Fulu column header")
        with scripted_peers(peer, BY_ROOT, 0, [(0, request(FIRST), None), failed[2]]) as (primary, _):
            sync(peer=primary, error="invalid column subset KZG proof")
        with scripted_peers(peer, BY_ROOT, 0, [(0, request(FIRST), None),
                                              (0, request(HEAD), rows(2, range(63)))]) as (primary, _):
            sync(peer=primary, error="incomplete column response")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--native-libp2p", type=Path)
    parser.add_argument("--pool-size", type=int, choices=(10, 64), default=10,
                        help="size of the native joint reserve test, including closed hosts")
    args = parser.parse_args()
    if args.pool_size != 10 and not args.native_libp2p:
        parser.error("--pool-size 64 requires --native-libp2p")
    with TemporaryDirectory() as folder:
        run(args, Path(folder))
    print("Fulu sync passed with by-root and by-range columns, bounded requests and rollback")
