#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify current-head envelope and column retention over loopback, including late delivery."""
import argparse
from collections import Counter
from contextlib import closing, contextmanager
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
from queue import Queue

from branch_devnet import field, number, root
from column_sync import ANCHOR, BLOCK, POST
from follow_fulu_columns import ROOTS as FULU, fixture as fulu_fixture, reply
from follow_peers import changed, header, sources
from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, require
from orbit_availability import (BLOCKS, COLUMNS, ENVELOPES, FINALIZED, FIRST, FIRST_POST, INDICES, PARENT,
                                response, sidecars)
from rest_blobs import (FILTER, JSON, SSZ, both, columns, fixture as orb_fixture, request)
from rest_block_rewards import serve
from rest_events import HEAD, HEAD_V2, events, expect, expect_v2, quiet
from rest_follow import ROOT, get
from rest_fulu_columns import ANCHOR as FULU_START, POST as FULU_END, sidecars as fulu_sidecars

PARITY = ",".join(map(str, range(64, 128)))
QUERY = "?indices=" + PARITY


@contextmanager
def follow(args, config, start, trusted, files, *, checked, parity=True, alternate=()):
    # Hold the next header until the assertions for the previous poll complete.
    ready, advance = Queue(), Queue()

    def poll():
        ready.put(True)
        return advance.get(timeout=90)

    with sources(files) as (urls, seen, faults):
        faults[0, FINALIZED] = poll
        setup = ["--require-columns", args.setup, "--prefetch-columns", "2"] if checked else []
        if checked and parity:
            setup += ["--column-indices", PARITY]
        if alternate:
            setup += ["--fallback-source", urls[1]]
        cmd = [args.build / "beacon-rest", "--config", config, "--state-root", trusted,
               "--port", "0", "--follow-source", urls[0], "--poll-seconds", "1",
               "--prefetch-envelopes", "2", *setup, start]

        def step(slot, block, state, overrides=None):
            seen.clear()
            faults.clear()
            faults[0, FINALIZED] = poll
            for route, body in (overrides or {}).items():
                faults[0, route] = body
            advance.put(header(slot, block, state))
            require(ready.get(timeout=100) and seen[-1:] == [(0, FINALIZED)] and
                    all(n <= 1 and p in files for n, p in seen[:-1]) and
                    Counter(p for n, p in seen if n) == Counter(alternate), f"unexpected reads {seen}")
            return Counter(path for _, path in seen[:-1])

        try:
            with serve(cmd) as port:
                require(ready.get(timeout=45), "no initial poll")
                yield port, step
        finally:
            advance.put(None)


def env(port, identifier, code=200, *, accept=SSZ, method="GET"):
    with closing(HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
        conn.request(method, ENVELOPES + str(identifier), headers={"Accept": accept})
        result = conn.getresponse()
        body = result.read()
        require(result.status == code, f"{identifier} expected HTTP {code}, got {result.status}")
        if code == 200:
            require(result.getheader("Eth-Consensus-Version") == "izar" and
                    result.headers.get_content_type() == accept, "wrong envelope metadata")
        return int(result.getheader("Content-Length")), body


def check_envelope(port, slot, key, raw):
    for alias in ("head", slot, key):
        require(env(port, alias) == (len(raw), raw), f"wrong envelope SSZ for {alias}")
    require(env(port, key, method="HEAD") == (len(raw), b""), "wrong HEAD response")
    size, body = env(port, "head", accept=JSON)
    require(size == len(body) and env(port, slot, accept=JSON, method="HEAD") == (size, b""),
            "wrong JSON HEAD response")
    obj = json.loads(body)
    data = obj["data"]
    message = data["message"]
    payload = field(field(raw))
    require(obj["version"] == "izar" and obj["execution_optimistic"] is True and
            obj["finalized"] is False and message["beacon_block_root"] == key and
            message["payload"]["slot_number"] == str(slot) and
            message["payload"]["block_hash"] == root(payload[472:504]) and
            data["signature"] == "0x" + raw[4:number(raw[:4])].hex(), "wrong signed envelope JSON")
    env(port, "head?indices=0", 400)
    env(port, "head", 406, accept="text/plain")


def unavailable(port, *aliases):
    for alias in aliases:
        env(port, alias, 404)
        request(port, alias, 404)
        request(port, alias, 404, route=COLUMNS)


def orb(args, cfg):
    start = args.columns / "parent.ssz"
    keys, blobs, rows = orb_fixture(args.columns)
    parents = sidecars(args.columns / "parent-columns.ssz", 7813)
    block, envelope = BLOCKS + BLOCK, ENVELOPES + BLOCK
    selected = COLUMNS + BLOCK + QUERY
    files = {block: (args.columns / "block.ssz").read_bytes(),
             envelope: (args.columns / "envelope.ssz").read_bytes(),
             ENVELOPES + PARENT: (args.columns / "parent-envelope.ssz").read_bytes(),
             selected: response(rows[64:], "reordered"),
             COLUMNS + PARENT + QUERY: response(parents[64:], "reordered")}
    initial = start.read_bytes()

    def history(slot):
        pos = 176 + (slot % 8192) * 32
        return root(initial[pos:pos+32])

    query = HEAD + ",head_v2,finalized_checkpoint"
    with follow(args, cfg, start, ANCHOR, files, checked=True) as (port, step), events(port, query) as stream:
        # A trusted post-state alone cannot supply the signed block or its payload.
        require(not step(7813, PARENT, ANCHOR), "downloaded data for an unsigned checkpoint")
        unavailable(port, "head", PARENT)
        step(7814, BLOCK, POST, {block: changed(files[block], 4)})
        require(get(port, ROOT)["root"] == ANCHOR, "accepted bad signed block")
        unavailable(port, "head", BLOCK)
        quiet(stream)

        # Both column sets arrived, but the terminal one was speculative.
        seen = step(7814, BLOCK, POST, {envelope: 404})
        require(seen == Counter(files.keys()) and get(port, ROOT)["root"] == POST and
                get(port, block, True) == files[block], "wrong pending terminal observation")
        row = dict(slot="7814", block=BLOCK, state=POST, epoch_transition=False,
                   previous_duty_dependent_root=history(7775),
                   current_duty_dependent_root=history(7807), execution_optimistic=True)
        expect(stream, "head", row)
        expect_v2(stream, "izar", row, "empty")
        unavailable(port, "head", 7814, BLOCK, PARENT)
        # Retry a missing terminal envelope once per unchanged, rechecked header.
        require(not step(7814, BLOCK, ANCHOR), "looked up a mismatched state")
        for overrides, expected in (({envelope: 404}, [envelope]),
                                    ({envelope: changed(files[envelope], 4)}, [envelope]),
                                    ({selected: response(rows[64:], "proof")}, [envelope, selected])):
            require(step(7814, BLOCK, POST, overrides) == Counter(expected), "wrong delayed reads")
            require(get(port, ROOT)["root"] == POST, "invalid late response changed checkpoint")
            unavailable(port, "head", BLOCK)
            quiet(stream)
        require(step(7814, BLOCK, POST) == Counter([envelope, selected]), "missing late column check")
        expect_v2(stream, "izar", row)
        check_envelope(port, 7814, BLOCK, files[envelope])
        columns(port, "head", rows[64:])
        columns(port, BLOCK + "?indices=127,1,65", [rows[65], rows[127]])
        columns(port, "7814?indices=0,63", [])
        both(port, BLOCK, blobs)
        both(port, "head?" + FILTER + keys[3], [blobs[3]])
        unavailable(port, PARENT, 7813, POST)
        require(not step(7814, BLOCK, POST, {envelope: 404, selected: 404}), "redownloaded held data")
        require(not step(7814, PARENT, POST), "downloaded a different same-slot block")
        check_envelope(port, 7814, BLOCK, files[envelope])
        both(port, 7814, blobs)
        quiet(stream)


def systematic(args, cfg):
    # The default selection carries the original blobs in column order.
    _, blobs, rows = orb_fixture(args.columns)
    parents = sidecars(args.columns / "parent-columns.ssz", 7813)
    files = {BLOCKS + BLOCK: (args.columns / "block.ssz").read_bytes(),
             ENVELOPES + BLOCK: (args.columns / "envelope.ssz").read_bytes(),
             ENVELOPES + PARENT: (args.columns / "parent-envelope.ssz").read_bytes(),
             COLUMNS + BLOCK + INDICES: response(rows, "reordered"),
             COLUMNS + PARENT + INDICES: response(parents, "reordered")}
    missing = {ENVELOPES + BLOCK: 404, COLUMNS + BLOCK + INDICES: 503}
    with follow(args, cfg, args.columns / "parent.ssz", ANCHOR, files,
                checked=True, parity=False, alternate=tuple(missing)) as (port, step):
        require(step(7814, BLOCK, POST, missing) == Counter(files.keys()) + Counter(missing.keys()),
                "wrong default selection or failed fallback")
        check_envelope(port, 7814, BLOCK, files[ENVELOPES + BLOCK])
        columns(port, "head", rows[:64])
        both(port, "head", blobs)


def replacement(args, cfg):
    initial = args.cache / "cl/genesis.ssz"
    require(sha256(initial.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb genesis")
    a, b, c = [(args.cache / f"blocks/{i}.ssz").read_bytes() for i in (1, 2, 3)]
    second, post = root(field(c)[16:48]), root(field(b)[48:80])
    require(root(field(b)[16:48]) == FIRST, "wrong signed Orb prefix")
    first_env, second_env = ENVELOPES + FIRST, ENVELOPES + second
    files = {BLOCKS + FIRST: a, BLOCKS + second: b,
             first_env: (args.cache / "envelopes/1.ssz").read_bytes(),
             second_env: (args.cache / "envelopes/2.ssz").read_bytes()}
    # In epoch zero both dependency lookups use the genesis block root.
    genesis_block = root(field(a)[16:48])
    row = dict(slot="1", block=FIRST, state=FIRST_POST, epoch_transition=False,
               previous_duty_dependent_root=genesis_block, current_duty_dependent_root=genesis_block,
               execution_optimistic=True)
    with follow(args, cfg, initial, GENESIS, files, checked=False) as (port, step), events(port, HEAD_V2) as stream:
        step(1, FIRST, FIRST_POST)
        expect_v2(stream, "izar", row)
        check_envelope(port, 1, FIRST, files[first_env])
        request(port, "head", 404)
        request(port, "head", 404, route=COLUMNS)
        # A valid signature for another block must not replace the first view.
        step(2, second, post, {second_env: files[first_env]})
        quiet(stream)
        check_envelope(port, 1, FIRST, files[first_env])
        env(port, second, 404)
        step(2, second, post, {second_env: 404})
        row.update(slot="2", block=second, state=post)
        expect_v2(stream, "izar", row, "empty")
        require(get(port, ROOT)["root"] == post, "missing second head")
        unavailable(port, "head", second, 1, FIRST)
        step(2, second, post)
        expect_v2(stream, "izar", row)
        check_envelope(port, 2, second, files[second_env])
        env(port, FIRST, 404)
        quiet(stream)
    with follow(args, cfg, initial, GENESIS, files, checked=True) as (port, step):
        require(step(1, FIRST, FIRST_POST) == Counter([BLOCKS + FIRST, first_env]),
                "requested columns for an empty bid")
        columns(port, FIRST, [])
        both(port, "head", [])


def fulu(args):
    data = fulu_fixture(args)
    parity = {slot: rows[64:] for slot, rows in data.columns.items()}
    files, blobs = {}, {}
    for slot, key in FULU.items():
        files[BLOCKS + key] = data.blocks[slot]
        files[COLUMNS + key + QUERY] = reply(parity, slot, None)
        blobs[slot] = [b"".join(row[pos:pos+2048] for row in data.columns[slot][:64])
                       for pos in (356, 2404)]
    one = root(data.blocks[1][148:180])
    with follow(args, data.config, data.state, FULU_START, files, checked=True) as (port, step):
        step(1, FULU[1], one)
        env(port, "head", 404)
        fulu_sidecars(port, "head", parity[1])
        both(port, FULU[1], blobs[1])
        step(2, FULU[2], FULU_END, {COLUMNS + FULU[2] + QUERY: reply(parity, 2, "signature")})
        require(get(port, ROOT)["root"] == one, "corrupt Fulu advance published")
        both(port, "head", blobs[1])
        unavailable(port, FULU[2])
        step(2, FULU[2], FULU_END)
        require(get(port, ROOT)["root"] == FULU_END, "missing second Fulu checkpoint")
        unavailable(port, 1, FULU[1])
        fulu_sidecars(port, FULU[2], parity[2])
        both(port, "head", blobs[2])
        env(port, FULU[2], 404)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    for name in ("cache", "columns", "vectors"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    args = parser.parse_args()
    cfg = args.cache / "cl/config.yaml"
    require(sha256(cfg.read_bytes()).hexdigest() == CONFIG_SHA, "wrong Orb config")
    orb(args, cfg)
    systematic(args, cfg)
    replacement(args, cfg)
    fulu(args)
    print("Verified late Orb envelopes, Izar head_v2 updates, both column selections and 12 distinct blobs.")
