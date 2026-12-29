#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check Beacon API block rewards against public consensus balance changes."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
import json
from math import isqrt
from pathlib import Path
import selectors
import subprocess
import tempfile
from urllib.parse import urlsplit

from backfill_cli import GLOAS_GENESIS, GLOAS_HEAD, GLOAS_STATE
from orbit import GENESIS, require
from rest_rewards import GWEI, JSON, SSZ, membership, registry, uint

ROUTE = "/eth/v1/beacon/rewards/blocks/"
ORB_HEAD = "0x3b7a984797e8ddf3960c80335a5e7e9eaafe65b73ace9c0964bf94d02a9e205c"
ORB_STATE = "0x91e992fbbce318cafeafb312d7438702f1729c6fa45bdf5fe76a25d220c7a73c"


def field(raw, position=0):
    return raw[uint(raw, position, 4):]


def expected(slot, block, before, after, izar):
    """Remove any sync seat payment from the proposer's exact block balance delta."""
    proposer = uint(block, 8)
    body = field(block, 80)
    start, width, old, previous = registry(before, izar)
    end, stride, new, updated = registry(after, izar)
    require(len(new) == len(old) and stride == width, "changed validator count")
    stake = [uint(before, start + (i + 1) * width - 41) for i in range(len(old))]
    total_stake = sum(stake)
    rate = GWEI * 64 // isqrt(total_stake)
    # These signed blocks have no slashings. The two slashing list offsets
    # must coincide with the start of the variable-length attestation list.
    pos = 33 * 40 + 32 if izar else 96 + 72 + 32
    a, b, votes, stop = (uint(body, pos + i * 4, 4) for i in range(4))
    require(a == b == votes < stop, f"unexpected operations at slot {slot}")
    groups = uint(body, votes, 4) // 4
    sync, seats = 0, Counter()
    if izar:
        _, sampled, candidates = membership(before, 0)
    else:
        # The devnet uses 32 seats and 8 slots per epoch. A proposer who is
        # also a committee member receives a separate participant payment.
        first_sync = 176 + 64 * 64 + 4 + 84 + 8 + 64 * 32 + 64 * 8 + 8 + 1 + 3 * 40 + 4
        indices = {before[p:p + 48]: i for i, p in
                   enumerate(range(start, start + len(old) * width, width))}
        bits = uint(body, pos + 5 * 4, 4)
        reward = rate * (total_stake // GWEI) * 2 // 64 // 8 // 32
        for i in range(32):
            key = first_sync + i * 48
            member = indices[before[key:key + 48]]
            voted = bits & (1 << i)
            seats[member] += reward if voted else -reward
            if voted:
                sync += reward * 8 // 56

    # Epoch processing was already applied to 'before'. No withdrawals or
    # deposits move balances in these blocks. Check every other balance too.
    total = new[proposer] - old[proposer] - seats[proposer]
    require(all(new[i] - old[i] == seats[i] for i in range(len(old)) if i != proposer),
            f"unexpected balance movement at slot {slot}")
    attestations = total - sync

    # Independently sum the weights of newly earned participation flags.
    # Each aggregate rounds down separately, so combining their numerators
    # loses at most one gwei per additional aggregate. The balance delta above
    # gives the exact result even for blocks containing several aggregates.
    numerator = 0
    weights = (15, 26, 15) if izar else (14, 26, 14)
    left = start + (width + 9) * len(old)
    right = end + (width + 9) * len(new)
    for prior, post in ((previous, updated),
                        (before[left:left + len(old)], after[right:right + len(new)])):
        for i, (x, y) in enumerate(zip(prior, post)):
            if x == y:
                continue
            require(x | y == y, "lost participation flags")
            base = rate * (stake[i] // GWEI)
            if izar and i in sampled:
                base = base * candidates // len(sampled)
            numerator += base * sum(weight for bit, weight in enumerate(weights) if (y ^ x) & (1 << bit))
    require(groups and 0 <= numerator // 448 - attestations < groups,
            f"attestation flags disagree with slot {slot} proposer payment")
    data = dict(proposer_index=str(proposer), total=str(total), attestations=str(attestations),
                sync_aggregate=str(sync), proposer_slashings="0", attester_slashings="0")
    return dict(execution_optimistic=True, finalized=not izar and slot <= 16, data=data)


def prepare(build, data, tmp, izar):
    config = data / ("cl/config.yaml" if izar else "config.yaml")
    genesis = data / ("cl/genesis.ssz" if izar else "states/start.ssz")
    initial = GENESIS if izar else GLOAS_GENESIS
    slots = [*range(1, 22), 23] if izar else list(range(1, 40))
    blocks = {s: data / "blocks" / (f"{s}.ssz" if izar else f"{s:08}.ssz") for s in slots}
    # Signed child headers supply the prior root, including across missed
    # slot 22. The final root and state are independently pinned.
    roots, states = {slots[-1]: ORB_HEAD if izar else GLOAS_HEAD}, {0: initial}
    parent = 0
    for slot, path in blocks.items():
        msg = field(path.read_bytes())
        require(uint(msg, 0) == slot, "wrong captured block")
        roots[parent] = "0x" + msg[16:48].hex()
        states[slot] = "0x" + msg[48:80].hex()
        parent = slot
    require(states[parent] == (ORB_STATE if izar else GLOAS_STATE), "wrong terminal commitment")
    archive = tmp / "archive"
    before, prior = genesis, 0
    answers = {}
    for i, slot in enumerate(slots):
        common = ["--config", config, "--threads", "3", "--quiet", "--state-root", states[prior]]
        # At an epoch boundary isolate the block's changes from epoch rewards
        # and, at slot 16, the Fulu-to-Gloas upgrade.
        pre = before
        if not izar and slot % 8 == 0:
            pre = tmp / "pre.ssz"
            subprocess.check_output([build / "beacon", "slots", *common, "--out", pre, before, str(slot)],
                                    timeout=60)
        post = tmp / f"snapshot-{i % 2}.ssz"
        cmd = [build / "beacon", "blocks", *common, "--target-root", roots[slot],
               "--archive-dir", archive, "--payload-dir", data / "envelopes", "--out", post,
               before, blocks[slot]]
        report = subprocess.check_output(cmd, text=True, timeout=60).splitlines()
        require("state_root " + states[slot] in report and "block_root " + roots[slot] in report,
                f"wrong replay commitments at {slot}")
        answers[slot] = expected(slot, field(blocks[slot].read_bytes()), pre.read_bytes(),
                                 post.read_bytes(), izar)
        before, prior = post, slot
    if not izar:
        require(before.read_bytes() == (data / "states/before.ssz").read_bytes(), "wrong devnet state")
    ranges = sorted((archive / "ranges").iterdir())
    require(len(ranges) == len(slots), "incomplete archive")
    files = {s: path / "blocks" / f"{s:020}.ssz" for s, path in zip(slots, ranges)}
    args = [build / "beacon-rest", "--port", "0", "--config", config, "--state-root", states[prior]]
    history = ["--archive-state", genesis, "--archive-state-root", initial, "--archive-head-root", roots[prior]]
    for path in ranges:
        history.extend(["--archive-range", path])
    return args, history, before, blocks[prior], roots, answers, files


@contextmanager
def serve(cmd):
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(proc.stdout, selectors.EVENT_READ)
                require(poll.select(60), "checkpoint server timed out")
            url = urlsplit(proc.stdout.readline().strip())
            require(url.hostname == "127.0.0.1" and url.port, "expected loopback checkpoint server")
            yield url.port
            require(proc.poll() is None, "checkpoint server stopped")
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def request(port, identifier, status=200, *, method="GET", accept=JSON, route=ROUTE):
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, route + str(identifier), headers={"Accept": accept})
        resp = conn.getresponse()
        body = resp.read()
        require(resp.status == status and resp.headers.get_content_type() == JSON,
                f"{method} {identifier} returned {resp.status} instead of {status}: {body[:180]}")
        if method == "HEAD":
            require(not body, "HEAD response contains data")
            return int(resp.getheader("Content-Length"))
        obj = json.loads(body)
        if status != 200:
            require(obj["code"] == status and obj["message"], "wrong error response")
            if status == 405:
                require(resp.getheader("Allow") == "GET, HEAD", "wrong allowed methods")
        return obj, len(body)
    finally:
        conn.close()


def check(build, data, tmp, izar=False):
    base, history, state, signed, roots, answers, files = prepare(build, data, tmp, izar)
    last = max(answers)
    # A signature and a post-state alone cannot recover participation before
    # the block, so even the signed standalone head needs archive history.
    for proof in ([], ["--block", signed]):
        with serve([*base, *proof, state]) as port:
            for identifier in ("head", last, roots[last]):
                request(port, identifier, 404)

    def compare(slot):
        aliases = [slot, roots[slot]]
        if slot == last:
            aliases.append("head")
        if not izar and slot == 16:
            aliases.append("finalized")
        for identifier in aliases:
            obj, size = request(port, identifier)
            require(obj == answers[slot] and obj["execution_optimistic"] is True and
                    obj["finalized"] is answers[slot]["finalized"], f"wrong rewards at {slot}: {obj}")
            require(request(port, identifier, method="HEAD") == size, "HEAD length mismatch")

    for light in ([False] if izar else [False, True]):
        extra = ["--archive-light", "--block", signed] if light else []
        with serve([*base, *history, *extra, state]) as port:
            if light:
                update, _ = request(port, "finality_update", route="/eth/v1/beacon/light_client/")
                require(update["data"]["signature_slot"] == "39", "inactive light archive")
            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(compare, answers))
            for identifier in (0, "genesis", roots[0], last + 1, "0x" + "00" * 32):
                request(port, identifier, 404)
            if izar:
                request(port, "finalized", 404)
                request(port, 22, 404)
            for invalid in ("-1", "head?slot=1", "0x12", str(2**64), "not-a-block"):
                request(port, invalid, 400)
            request(port, "head", 405, method="POST")
            for mime in (SSZ, "text/plain", "application/json;q=0,*/*"):
                request(port, "head", 406, accept=mime)
            # Change the signature without changing the block root or file
            # length, then remove the file entirely. Restore the private copy.
            for slot in (1, last):
                path = files[slot]
                saved = path.read_bytes()
                try:
                    path.write_bytes(saved[:4] + bytes([saved[4] ^ 1]) + saved[5:])
                    request(port, roots[slot], 503)
                    path.unlink()
                    request(port, "head" if slot == last else slot, 503)
                    compare(2)
                finally:
                    path.write_bytes(saved)
                compare(slot)
    print(f"Verified {len(answers)} block reward reports, aliases, archive checks and HEAD lengths")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("--orb", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check(args.build, args.devnet, Path(directory))
    if args.orb:
        with tempfile.TemporaryDirectory() as directory:
            check(args.build, args.orb, Path(directory), True)
