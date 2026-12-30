#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check Orb 8384–8415 with HTTP, libp2p or a second column peer and a disposable Bogota Engine."""
import argparse
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
from struct import pack, unpack_from
import subprocess
import tempfile
from threading import Thread

from orbit import CONFIG_SHA, require
from orbit_availability import COLUMNS, INDICES
from orbit_engine import GENESIS_SHA, server
from orbit_follow import EnvelopeProbe
from range_light import ENVELOPES, HEAD as BY_HEAD, RANGE as BY_RANGE, frame, interval, scripted_peers, serve, u64
from range_peer import process
from range_column_capture import (ANCHOR, FIRST, HEAD, LAST, POST, POST_SHA, RANGE, SLOTS, START_SHA,
                                  check_columns, inputs, payloads, serve_http)


@contextmanager
def trace(engine):
    # The proxy only counts payloads and canonical updates. All results come
    # from the running eth-cpp process, including the retry after a failure.
    probe = EnvelopeProbe(1, int(engine[1].rsplit(":", 1)[1]), None)

    class Forward(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 60

        def log_message(self, *_):
            pass

        def do_POST(self):
            probe.forward(self)

        def reply(self, data, status):
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Forward) as proxy:
        thread = Thread(target=proxy.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield [engine[0], f"http://127.0.0.1:{proxy.server_port}", *engine[2:]], probe
        finally:
            proxy.shutdown()
            thread.join()


def split_columns(source, target, blobs, bad):
    """Give the primary even indices at both ends and the second peer the missing odd indices."""
    primary, fallback = target / "primary", target / "fallback"
    primary.mkdir(parents=True)
    fallback.mkdir()
    ends = (SLOTS[0], SLOTS[-1])
    require(all(slot in blobs for slot in ends), "expected blobs at the anchor and terminal slots")
    for slot, count in blobs.items():
        path = source / f"{slot}.ssz"
        if slot not in ends:
            shutil.copyfile(path, primary / path.name)
            continue
        width = 56 + count * 2096
        raw = path.read_bytes()
        require(len(raw) == 64 * (4 + width) and
                unpack_from("<64I", raw) == tuple(256 + i * width for i in range(64)),
                f"invalid column list at {slot}")
        # The capture can be an API response in arbitrary order. Preserve the
        # original sidecar bytes and rebuild just the SSZ list offsets.
        rows = {}
        for offset in range(256, len(raw), width):
            index, = unpack_from("<Q", raw, offset)
            require(index < 64 and index not in rows, f"invalid column index at {slot}")
            rows[index] = raw[offset:offset + width]
        for parity, directory in enumerate((primary, fallback)):
            stop = 63 if bad and slot == SLOTS[-1] else 64
            indices = range(parity, stop, 2)
            n = len(indices)
            offsets = pack(f"<{n}I", *(4 * n + i * width for i in range(n)))
            (directory / path.name).write_bytes(offsets + b"".join(rows[i] for i in indices))
    return primary, fallback


@contextmanager
def requester(args, tmp, mode, bad, columns, blobs):
    common = ["--config", args.config, "--threads", str(args.jobs), "--state-root", ANCHOR,
              "--require-columns", args.setup]
    if mode == "http":
        files, _ = inputs(args.fixture / RANGE, columns, False)
        if bad:
            del files[COLUMNS + HEAD + INDICES]
        with serve_http(files) as url:
            yield [args.beacon, "follow", *common, "--source", url, "--quiet",
                   "--by-root", "--prefetch-envelopes", "4", "--prefetch-columns", "4"], None
        return

    fallback = None
    if mode in ("fallback", "providers-head", "providers-forward"):
        target = tmp / ("partial" if bad else "complete")
        columns, fallback = split_columns(columns, target, blobs, bad)
    elif bad:
        missing = tmp / "short"
        missing.mkdir()
        for slot in SLOTS[:-1]:
            path = columns / f"{slot}.ssz"
            if path.is_file():
                shutil.copyfile(path, missing / path.name)
        columns = missing
    base = [args.client, *common, "--target-root", HEAD]
    with ExitStack() as peers:
        def start(directory):
            sender = [*base, "--archive-columns", directory]
            return peers.enter_context(serve(sender, args.state, args.fixture / RANGE, light=False))

        peer = start(columns)
        extra = ["--column-peer", start(fallback)] if fallback else []
        path = tmp / ("bridge-first" if bad else "bridge-retry")
        with process([args.libp2p, path, peer], tmp / "bridge.log") as (ready, bridge):
            require(ready == "ready tcp /noise /yamux/1.0.0", ready)
            client = [*base, "--target-slot", "8415", "--target-state-root", POST]
            if mode != "providers-forward":
                client.append("--by-head")
            source = path
            if mode in ("providers-head", "providers-forward"):
                # Keep real Status negotiation and the authenticated archive.
                # Fail the first block request and withhold the primary's
                # by-root envelopes. Both fallbacks relay over the Go bridge.
                forward = mode == "providers-forward"
                count = SLOTS[-1] - SLOTS[0]
                batch = (interval(SLOTS[0] + 1, count) if forward else
                         frame(bytes.fromhex(HEAD[2:]) + u64(count)))
                source, others = peers.enter_context(scripted_peers(
                    path, BY_RANGE if forward else BY_HEAD, 1,
                    [(0, batch, b"\x03\0"), (1, batch, None)]))
                extra.extend(["--slots-per-request", str(count),
                              "--range-peer" if forward else "--head-peer", others[0]])
                # Forward range sync can get all parent envelopes by range.
                # The terminal is always requested by root. Descending sync
                # needs all 30 roots including the trusted anchor's pending bid.
                needed = SLOTS[-1:] if forward else SLOTS
                def envelope_root(slot):
                    raw = (args.fixture / RANGE / "envelopes" / f"{slot}.ssz").read_bytes()
                    start = int.from_bytes(raw[:4], "little") + 16
                    return raw[start:start + 32]

                roots = frame(b"".join(envelope_root(slot) for slot in needed))
                source, others = peers.enter_context(scripted_peers(
                    source, ENVELOPES, 1, [(0, roots, b""), (1, roots, None)]))
                extra.extend(["--envelope-peer", others[0]])
            yield [*client, "--stream-socket", source, *extra], path
            require(bridge.poll() is None, "peer bridge terminated")


def check_history(args, path, checkpoint):
    # The peer has 29 signed blocks. Its slot-8384 anchor is a state only.
    # Reuse the new, independently pinned post-state as the registry.
    require(sha256(checkpoint.read_bytes()).hexdigest() == POST_SHA, "wrong backfill registry")
    command = [args.client.with_name("backfill"), "--stream-socket", path, args.config,
               checkpoint, POST, HEAD]
    oldest = "0xfb1c79dfc732a8158bb35dd803f47df6638df1facd23bc740b90e8a4cb606e6b"
    for count in (29, 28):
        result = subprocess.run([*command, str(count)], text=True, capture_output=True, timeout=120)
        if count == 29:
            require(result.returncode == 1 and not result.stdout and
                    result.stderr == "backfill: required backfill block unavailable\n", result)
        else:
            require(result.returncode == 0 and not result.stderr and
                    result.stdout == "verified 28 unavailable 0 skipped 0 oldest_slot 8385 "
                                     f"oldest_root {oldest} requests 2\n", result)
    print("Backfill stopped before the unsigned anchor and verified 28 historical envelopes.")


def run(args, tmp, mode):
    http = mode == "http"
    print("Checking", "HTTP" if http else mode, flush=True)
    for file, digest in ((args.genesis, GENESIS_SHA), (args.config, CONFIG_SHA), (args.state, START_SHA)):
        require(sha256(file.read_bytes()).hexdigest() == digest, f"unexpected {file.name}")
    hashes, blobs = payloads(args.fixture / RANGE)
    columns = args.fixture / "columns"
    # Copy just the closed seed database. All new state belongs to this test.
    wal = Path(str(args.seed) + "-wal")
    require(args.seed.is_file() and not args.seed.is_symlink() and
            not (wal.exists() and wal.stat().st_size), "expected a closed seed database")
    db = tmp / "engine"
    db.mkdir()
    shutil.copyfile(args.seed, db / "chain.sqlite")
    out = tmp / "receiver.ssz"
    shutil.copyfile(args.state, out)
    with server(args, db, args.genesis) as (engine, read):
        require(read("latest")["hash"] == FIRST, "seed is not at execution height 7946")
        for bad in (True, False):
            archive = tmp / ("failed" if bad else "accepted")
            with requester(args, tmp, mode, bad, columns, blobs) as request, trace(engine) as (rpc, probe):
                base, peer = request
                cmd = [*base, "--archive-dir", archive, "--out", out, "--update-forkchoice",
                       "--bogota-time", "0", *rpc, args.state]
                result = subprocess.run(cmd, text=True, capture_output=True, timeout=240)
                if peer and not bad and result.returncode == 0:
                    check_history(args, peer, out)
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                    result.stderr)
            wanted = SLOTS[:-1] if bad else SLOTS
            methods = ["engine_exchangeCapabilities"] + ["engine_newPayloadV6"] * len(wanted)
            if not bad:
                methods.append("engine_forkchoiceUpdatedV5")
            require(probe.methods == methods and probe.submitted == wanted and
                    probe.payload_hashes == hashes[1:1 + len(wanted)],
                    f"unexpected Engine calls {probe.methods} {probe.submitted} {result.stderr}")
            if bad:
                missing = "required data columns unavailable" if http else "incomplete column response"
                require(result.returncode == 1 and missing in result.stderr and
                        not probe.updates and not list(archive.glob("ranges/*")) and
                        not list(archive.rglob("columns/*.ssz")) and
                        not list(archive.glob(".stage-*")) and read("latest")["hash"] == FIRST and
                        out.read_bytes() == args.state.read_bytes(),
                        f"wrong failed range {result.stderr} {result.stdout}")
                print("Missing terminal columns stopped before payload 7976. Head stayed at 7946.")
            else:
                if http:
                    require(f"source_finalized 8415 {HEAD}" in result.stdout and
                            result.stdout.count("verified_columns ") == len(blobs), result.stdout)
                else:
                    # Status, two descending block requests and two envelope
                    # requests precede or interleave the 28 primary column calls.
                    providers = mode in ("providers-head", "providers-forward")
                    extra = 2 if mode == "fallback" or providers else 0
                    lines = result.stdout.splitlines()
                    exchanges = 33 + extra + int(mode == "providers-forward")
                    require(f"exchanges {exchanges} " in result.stdout and
                            f"verified_columns 1792 column_requests {28 + extra}" in lines, result.stdout)
                    if providers:
                        method = "range" if mode == "providers-forward" else "head"
                        calls = 3 if method == "range" else 2
                        require(f"{method}_requests 2 {method}_fallbacks 1 rejected_{method}_responses 1"
                                in lines and f"envelope_requests {calls} envelope_fallbacks 1 "
                                "rejected_envelope_responses 0" in lines, result.stdout)
                        print(f"Recovered a rejected {method} request and missing envelopes via fallbacks.")
                    if extra:
                        require("column_fallbacks 2 rejected_column_responses 0" in lines, result.stdout)
                        print("Two partial replies completed over the second peer at slots 8384 and 8415.")
                require(result.returncode == 0 and probe.updates == [LAST] and
                        "blocks 29 envelopes 30 engine enabled" in result.stdout and
                        f"state_root {POST}" in result.stdout and
                        sha256(out.read_bytes()).hexdigest() == POST_SHA and read("latest")["hash"] == LAST,
                        f"wrong accepted range {result.stderr} {result.stdout}")
                check_columns(archive, columns, blobs)
                print("Verified 29 blocks, 30 envelopes, 217 blobs and 1792 persisted sidecars.")
    with server(args, db, args.genesis) as (_, read):
        require(read("latest")["hash"] == LAST, "restart changed the head")
        for height, expected in enumerate(hashes[:-1], 7946):
            block = read(hex(height))
            require(block["hash"] == expected and int(block["number"], 16) == height and
                    (height == 7946 or block["parentHash"] == hashes[height - 7947]),
                    f"wrong canonical execution block {height}")
    print("Verified 7946–7975 after restart. The slot-8415 bid awaits a child.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("execution", "genesis", "config", "seed", "state", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--transport", choices=("http", "libp2p", "fallback", "both",
                                               "providers-head", "providers-forward"), default="both",
                        help="both runs HTTP and libp2p, fallback splits columns, providers modes "
                             "also exercise block and envelope failures")
    parser.add_argument("--beacon", type=Path, default=Path("build/beacon"))
    parser.add_argument("--client", type=Path, default=Path("build/range-sync"))
    parser.add_argument("--libp2p", type=Path, default=Path("build/libp2p-peer"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--jobs", type=int, default=4, choices=range(1, 33))
    args = parser.parse_args()
    modes = ("http", "libp2p") if args.transport == "both" else (args.transport,)
    for mode in modes:
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            run(args, Path(directory), mode)
