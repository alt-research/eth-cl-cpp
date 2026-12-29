#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check attestation rewards against signed public history and empty-slot balance deltas."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
import json
from math import isqrt
from pathlib import Path
import selectors
import struct
import subprocess
import tempfile
from urllib.parse import urlsplit

from backfill_cli import GLOAS_GENESIS, GLOAS_HEAD, GLOAS_STATE
from orbit import GENESIS, SLOTS, require

REWARDS = "/eth/v1/beacon/rewards/attestations/"
STATE = "/eth/v2/debug/beacon/states/head"
JSON, SSZ = "application/json", "application/octet-stream"
GWEI = 10**9
FLAGS = ("source", "target", "head")


def uint(raw, pos, size=8):
    return int.from_bytes(raw[pos:pos + size], "little")


def words(raw):
    return [v for v, in struct.iter_unpack("<Q", raw)]


def registry(raw, izar):
    # Both captures have a fixed registry record, with a common 41-byte suffix.
    history, mixes, width = (8192, 65536, 150) if izar else (64, 64, 121)
    first = 176 + 64 * history
    reg = first + 4 + (0 if izar else 84)
    participation = reg + 8 + mixes * 32 + history * 8
    start, end = uint(raw, reg, 4), uint(raw, reg + 4, 4)
    prev, current = uint(raw, participation, 4), uint(raw, participation + 4, 4)
    balances = words(raw[end:prev])
    flags = raw[prev:current]
    require(len(flags) == len(balances) and len(flags) * width == end - start, "wrong registry")
    return start, width, balances, flags


def membership(raw, epoch):
    # The last two fixed-section fields are the offset of attesting_sets
    # and core_entry_balance. Each of the three sets has two variable lists.
    fixed = uint(raw, 176 + 8192 * 64, 4)
    sets = raw[uint(raw, fixed - 12, 4):]
    offsets = [uint(sets, i * 4, 4) for i in range(3)] + [len(sets)]
    i = epoch % 3
    selected = sets[offsets[i]:offsets[i + 1]]
    core, orbit = uint(selected, 8, 4), uint(selected, 12, 4)
    members = set(words(selected[core:orbit]))
    sampled = set(words(selected[orbit:]))
    candidates = uint(selected, 16)
    require(uint(selected, 0) == epoch and not members.intersection(sampled) and
            (len(members), len(sampled), candidates) == (7168, 1024, 38048), "wrong Orb attesting set")
    return members | sampled, sampled, candidates


def rewards(raw, after, epoch, izar):
    start, width, before, flags = registry(raw, izar)
    balances = registry(after, izar)[2]
    require(len(before) == len(balances), "registry changed at epoch boundary")
    keys, stake = [], []
    for i in range(len(before)):
        pos = start + i * width
        v = raw[pos:pos + width]
        keys.append("0x" + (v[1:41] if izar else v[:48]).hex())
        stake.append(uint(v, width - 41))
        require(not v[-33] and uint(v, width - 24) == 0 and uint(v, width - 16) == 2**64 - 1,
                f"unexpected slashed or inactive validator {i}")
    if izar:
        eligible, sampled, candidates = membership(raw, epoch)
    else:
        eligible, sampled, candidates = set(range(len(keys))), set(), 0
    # The base rate uses all active stake, while the Izar participation
    # denominator counts just the previous core and orbit. None of these
    # early epochs leak, and inactivity scores recover to zero.
    base = GWEI * 64 // isqrt(sum(stake))
    active = sum(stake[i] for i in eligible) // GWEI
    voting = [sum(stake[i] for i in eligible if flags[i] & (1 << bit)) // GWEI for bit in range(3)]
    weights = (15, 26, 15) if izar else (14, 26, 14)

    def components(increments, bits, orbit=False):
        values = {"inactivity": "0"}
        for bit, name in enumerate(FLAGS):
            share = base * increments * weights[bit]
            voted = bits & (1 << bit)
            amount = share * voting[bit] // (active * 64) if voted else (0 if bit == 2 else share // 64)
            if orbit:
                amount = amount * candidates // len(sampled)
            values[name] = str(amount if voted else -amount)
        return values

    ideal = [dict(effective_balance=str(i * GWEI), **components(i, 7))
             for i in range(1, (8192 if izar else 2048) + 1)]
    total = []
    for i, balance in enumerate(stake):
        parts = components(balance // GWEI, flags[i], i in sampled) if i in eligible else {}
        require(sum(map(int, parts.values())) == balances[i] - before[i],
                f"attestation components disagree with actual balance delta for validator {i}")
        if parts:
            total.append(dict(validator_index=str(i), **parts))
    return keys, ideal, total


@contextmanager
def serve(build, config, state, root):
    cmd = [build / "beacon-rest", "--port", "0", "--config", config, "--state-root", root, state]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(proc.stdout, selectors.EVENT_READ)
                require(poll.select(30), "checkpoint server startup timed out")
            url = urlsplit(proc.stdout.readline().strip())
            require(url.hostname == "127.0.0.1" and url.port, "expected loopback checkpoint server")
            yield url.port
            require(proc.poll() is None, "checkpoint server stopped during requests")
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def request(port, route, status=200, *, method="POST", payload=None, accept=JSON, media=JSON):
    conn = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        headers = {"Accept": accept}
        if payload is not None and media:
            headers["Content-Type"] = media
        conn.request(method, route, payload, headers)
        resp = conn.getresponse()
        body = resp.read()
        require(resp.status == status, f"{method} {route} returned {resp.status}, expected {status}: {body[:160]}")
        if status == 405:
            require(resp.getheader("Allow") == "POST", "wrong allowed methods")
        if method == "HEAD":
            require(not body, "HEAD response has a body")
            return
        if route == STATE:
            require(resp.headers.get_content_type() == SSZ, "expected state SSZ")
            return body
        require(resp.headers.get_content_type() == JSON, "expected JSON")
        obj = json.loads(body)
        if status == 200:
            require(resp.chunked and resp.getheader("Content-Length") is None, "expected streamed rewards")
        else:
            require(obj["code"] == status and obj["message"], "wrong error response")
        return obj
    finally:
        conn.close()


def check(port, epoch, raw, keys, ideal, total, izar):
    route = REWARDS + str(epoch)
    rows = {int(r["validator_index"]): r for r in total}
    first, last = min(rows), max(rows)
    unknown = "0x" + "ff" * (40 if izar else 48)
    empty = dict(head="0", target="0", source="0", inactivity="0")

    def query(ids, expected=None):
        obj = request(port, route, payload=None if ids is None else json.dumps(ids))
        wanted = total if expected is None else [rows.get(i, dict(validator_index=str(i), **empty))
                                                for i in expected]
        require(set(obj) == {"execution_optimistic", "finalized", "data"} and
                obj["execution_optimistic"] is True and obj["finalized"] is False, "wrong reward metadata")
        require(set(obj["data"]) == {"ideal_rewards", "total_rewards"}, "wrong reward fields")
        for name, values in (("ideal_rewards", ideal), ("total_rewards", wanted)):
            actual = obj["data"][name]
            require(len(actual) == len(values), f"wrong {name} count {len(actual)} vs {len(values)}")
            for i, (got, want) in enumerate(zip(actual, values)):
                if got != want:
                    raise ValueError(f"epoch {epoch} {name}[{i}] = {got!r}, expected {want!r}")

    require(request(port, STATE, method="GET", accept=SSZ) == raw, "wrong initial snapshot")
    # Simultaneous cold readers include full streams and key lookups.
    jobs = [(None,), ([],), ([keys[last], str(first), keys[first], unknown], [first, last]),
            ([str(2**64 - 1), unknown], [])]
    with ThreadPoolExecutor(max_workers=4) as pool:
        for job in [pool.submit(query, *args) for args in jobs]:
            job.result()
    query(list(map(str, reversed(range(2048)))), range(min(2048, len(keys))))
    if izar:
        other = next(i for i in range(len(keys)) if i not in rows)
        padded = "0x" + "00" * 8 + keys[first][2:]
        query([keys[other], padded, keys[first]], sorted([first, other]))
    for invalid in (["0", "0"], [0], ["-1"], [""], ["0x12"], [str(2**64)], {}, None, [["1"]]):
        request(port, route, 400, payload=json.dumps(invalid))
    request(port, route, 400, payload=b"[")
    request(port, route, 413, payload=json.dumps(list(map(str, range(2049)))))
    request(port, route, 415, payload=b"[]", media="text/plain")
    request(port, route, 406, payload=b"[]", accept=SSZ)
    request(port, route, 405, method="GET")
    request(port, route, 405, method="HEAD")
    request(port, route + "?id=0", 400)
    for value in ("-1", "head", str(2**64)):
        request(port, REWARDS + value, 400)
    request(port, REWARDS + str(epoch + 1), 404)
    if epoch:
        request(port, REWARDS + str(epoch - 1), 404)
    query([str(last)], [last])
    require(request(port, STATE, method="GET", accept=SSZ) == raw, "POST mutated snapshot")


def prepare(build, data, slot, folder, izar):
    config = data / ("cl/config.yaml" if izar else "config.yaml")
    genesis = data / ("cl/genesis.ssz" if izar else "states/start.ssz")
    slots = [s for s in SLOTS if s <= slot] if izar else range(1, slot + 1)

    def block(s):
        return data / "blocks" / (f"{s}.ssz" if izar else f"{s:08}.ssz")

    def commitment(s, pos):
        raw = block(s).read_bytes()
        at = uint(raw, 0, 4)
        require(uint(raw, at) == s, "wrong signed block")
        return "0x" + raw[at + pos:at + pos + 32].hex()

    root = commitment(slot, 48)
    head = GLOAS_HEAD if slot == 39 else commitment(slot + 1, 16)
    state, after = folder / "snapshot.ssz", folder / "next.ssz"
    common = ["--config", config, "--quiet", "--threads", "3"]
    cmd = [build / "beacon", "blocks", *common, "--state-root", GENESIS if izar else GLOAS_GENESIS,
           "--target-root", head, "--payload-dir", data / "envelopes", "--out", state, genesis,
           *(block(s) for s in slots)]
    lines = subprocess.check_output(cmd, timeout=180, text=True).splitlines()
    require("state_root " + root in lines and "block_root " + head in lines, "wrong replay commitments")
    raw = state.read_bytes()
    if slot == 39:
        require(root == GLOAS_STATE and raw == (data / "states/before.ssz").read_bytes(),
                "independent devnet snapshot differs")
    # Advance a single empty slot. The only balance changes on these epoch
    # boundaries are attestation rewards and penalties.
    lines = subprocess.check_output([build / "beacon", "slots", *common, "--state-root", root,
                                     "--out", after, state, str(slot + 1)], timeout=90, text=True)
    next_root = next(line.split()[1] for line in lines.splitlines() if line.startswith("state_root "))
    return config, state, root, raw, after, next_root


def run(build, data, slot, folder, izar=False):
    epoch = (slot + 1) // (32 if izar else 8) - 2
    config, state, root, raw, after, next_root = prepare(build, data, slot, folder, izar)
    keys, ideal, total = rewards(raw, after.read_bytes(), epoch, izar)
    with serve(build, config, state, root) as port:
        check(port, epoch, raw, keys, ideal, total, izar)
    if slot == 15:
        with serve(build, config, after, next_root) as port:
            request(port, REWARDS + "0", 404)
            request(port, REWARDS + "1", 404)
    print(f"Slot {slot} checked epoch {epoch}, {len(ideal)} ideal and {len(total)} eligible rewards")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("--orb", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        for height in (15, 23, 31, 39):
            run(args.build, args.devnet, height, Path(directory))
        if args.orb:
            run(args.build, args.orb, 63, Path(directory), izar=True)
