#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check Orb snapshot retention, event publication and optional V6 validation over real loopback sockets."""
from argparse import ArgumentParser
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import shutil
from struct import unpack_from
from tempfile import TemporaryDirectory
from threading import Event

from column_prefetch_bench import fixture
from follow_peers import flags, sources
from orbit import require
from orbit_availability import BLOCKS, COLUMNS, ENVELOPES, FINALIZED, INDICES
from orbit_engine import GENESIS_SHA, server
from range_column_capture import ANCHOR, FIRST, HEAD, POST, POST_SHA, RANGE, SLOTS, payloads
from range_column_engine import trace
from rest_block_rewards import serve
from rest_blobs import JSON, ROUTE as BLOBS, SSZ, request
from rest_events import HEAD as HEAD_QUERY, events, expect, expect_v2, quiet
from rest_follow import ROOT, STATE, get
from rest_follow_data import env


@contextmanager
def source(bodies, fallback):
    # Hold each finalized header so checks see the previous local view.
    ready = [Event() for _ in range(3)]
    resume = [Event() for _ in ready]
    terminal = COLUMNS + HEAD + INDICES
    require(terminal in bodies, "missing terminal fixture")
    stage = -1

    def poll():
        nonlocal stage
        stage += 1
        if stage >= len(ready):
            return 503
        ready[stage].set()
        if not resume[stage].wait(120):
            return 504
        return bodies[FINALIZED] if stage < 2 else None

    def check(attempt):
        expected = {(0, terminal)}
        if fallback:
            expected.update((1, path) for path in (BLOCKS + HEAD, ENVELOPES + HEAD, terminal))
        # The last list must have been requested even on a failed advance.
        # The alternate must never choose a tip or receive unrelated GETs.
        calls = [p for p in seen if p[0] or p[1] == terminal]
        require(sorted(calls) == sorted(list(expected) * (attempt + 1)),
                f"unexpected fallback calls {calls}, last GETs {seen[-3:]}")

    with sources(bodies) as (urls, seen, faults):
        faults[(0, FINALIZED)] = poll
        if fallback:
            faults[(0, BLOCKS + HEAD)] = 503
            faults[(0, ENVELOPES + HEAD)] = 404
            faults[(0, terminal)] = 404
        faults[(int(fallback), terminal)] = lambda: 404 if stage == 0 else bodies[terminal]
        try:
            yield [urls[0], *flags(urls[1:2] if fallback else [])], ready, resume, check
        finally:
            for gate in resume:
                gate.set()


def check_tip_data(port, bodies, optimistic):
    # This signed tip carries seven blobs in the first 64 systematic columns.
    raw = bodies[COLUMNS + HEAD + INDICES]
    offsets = unpack_from("<64I", raw)
    require(all(unpack_from("<QIIQ", raw, start) == (i, 56, 56 + 7 * 2048, 8415)
                for i, start in enumerate(offsets)), "unexpected tip column order or dimensions")
    cells = [raw[start + 56:start + 56 + 7 * 2048] for start in offsets]
    blobs = b"".join(row[pos:pos+2048] for pos in range(0, 7 * 2048, 2048) for row in cells)
    require(get(port, COLUMNS + "head", True) == raw, "wrong terminal columns")
    require(get(port, BLOBS + HEAD, True) == blobs, "wrong terminal blobs")
    require(get(port, ENVELOPES + "8415", True) == bodies[ENVELOPES + HEAD], "wrong terminal envelope")
    for body in (env(port, HEAD, accept=JSON)[-1],
                 request(port, "head?indices=63", route=COLUMNS, accept=JSON)[-1],
                 request(port, "8415", route=BLOBS, accept=JSON)[-1]):
        obj = json.loads(body)
        require(obj["execution_optimistic"] is optimistic and obj["finalized"] is False,
                "wrong execution or finality metadata on tip data")
    print("Verified tip envelope, 64 columns, seven blobs and execution status.")


def exercise(args, rpc, check):
    bodies, _ = fixture(args)
    # The previous and current dependent roots lie in the SHA-pinned
    # anchor state's historical block ring. Both tips are in epoch 262.
    anchor = args.state.read_bytes()

    def historical(slot):
        start = 176 + (slot % 8192) * 32
        return "0x" + anchor[start:start + 32].hex()

    with source(bodies, args.fallback) as (endpoints, ready, resume, check_gets):
        cmd = [args.client, "--config", args.config, "--port", "0", "--state-root", ANCHOR,
               "--follow-source", *endpoints, "--poll-seconds", "1", "--require-columns", args.setup,
               "--prefetch-envelopes", "4", "--prefetch-columns", "4", *rpc, args.state]
        with serve(cmd) as port, events(port, HEAD_QUERY + ",head_v2") as stream:
            require(ready[0].wait(60), "first header timeout")
            for i in range(2):
                require(get(port, ROOT)["root"] == ANCHOR and get(port, STATE, True) == anchor,
                        "published an unverified view")
                require(get(port, "/eth/v1/node/syncing")["is_optimistic"] is True,
                        "trusted anchor was marked execution-validated")
                env(port, HEAD, 404)
                for route in (BLOBS, COLUMNS):
                    request(port, HEAD, 404, accept=SSZ, route=route)
                quiet(stream)
                resume[i].set()
                require(ready[i + 1].wait(240), f"no poll after attempt {i + 1}")
                check_gets(i)
                check(i)
            require(get(port, ROOT)["root"] == POST and sha256(get(port, STATE, True)).hexdigest() == POST_SHA,
                    "wrong post-state after retry")
            require(get(port, BLOCKS + "head", True) == bodies[BLOCKS + HEAD], "wrong signed tip")
            status = get(port, "/eth/v1/node/syncing")
            optimistic = not rpc
            require(status["head_slot"] == "8415" and status["is_optimistic"] is optimistic,
                    f"wrong execution status {status}")
            check_tip_data(port, bodies, optimistic)
            head = dict(slot="8415", block=HEAD, state=POST, epoch_transition=False,
                        previous_duty_dependent_root=historical(8351),
                        current_duty_dependent_root=historical(8383),
                        execution_optimistic=optimistic)
            expect(stream, "head", head)
            expect_v2(stream, "izar", head)
            quiet(stream)
            if args.fallback:
                print("Recovered the terminal block, envelope and columns from the alternate source.")
            print("Withheld terminal columns retained 8384. Retry published 8415 with one head and one full head_v2.")


def with_engine(args, tmp):
    require(sha256(args.genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb genesis")
    wal = Path(str(args.seed) + "-wal")
    require(args.seed.is_file() and not args.seed.is_symlink() and
            (not wal.exists() or wal.stat().st_size == 0), "expected closed seed database")
    shutil.copyfile(args.seed, tmp / "chain.sqlite")
    hashes, _ = payloads(args.fixture / RANGE)
    with server(args, tmp, args.genesis) as (engine, read), trace(engine) as (rpc, probe):
        require(read("latest")["hash"] == FIRST, "wrong seed at 7946")

        def check(attempt):
            slots = SLOTS[:-1] + (SLOTS if attempt else [])
            expected = hashes[1:-1] + (hashes[1:] if attempt else [])
            methods = [m for m in probe.methods if m != "engine_exchangeCapabilities"]
            require(probe.submitted == slots and probe.payload_hashes == expected and
                    methods == ["engine_newPayloadV6"] * len(slots) and not probe.updates,
                    f"unexpected Engine requests {probe.methods} {probe.submitted}")
            require(read("latest")["hash"] == FIRST, "read-only validation moved canonical head")

        exercise(args, [*rpc, "--bogota-time", "0"], check)
    with server(args, tmp, args.genesis) as (_, read):
        require(read("latest")["hash"] == FIRST, "canonical head changed after restarting eth-cpp")
    print("Checked 29 then 30 V6 submissions. No fork-choice update. Execution head remained at 7946.")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, default=Path("build/beacon-rest"))
    for name in ("config", "state", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("execution", "genesis", "seed"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    parser.add_argument("--jobs", type=int, choices=range(1, 33), default=4)
    parser.add_argument("--fallback", action="store_true",
                        help="source the tip block, envelope and columns from a second loopback peer")
    args = parser.parse_args()
    if all((args.execution, args.genesis, args.seed)):
        with TemporaryDirectory() as directory:
            with_engine(args, Path(directory))
    elif any((args.execution, args.genesis, args.seed)):
        parser.error("provide --execution, --genesis and --seed together")
    else:
        exercise(args, [], lambda i: None)
