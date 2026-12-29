#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check historical envelope requests against a verified C++ archive on private streams."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
from select import select
import subprocess
from tempfile import TemporaryDirectory

from backfill_cli import GLOAS_16, GLOAS_GENESIS, GLOAS_HEAD, GLOAS_STATE, HEAD, ROOTS, STATE, STATE_SHA
from light_exchange import Exchange, invoke
from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, SLOTS, require
from range_light import HEAD as BY_HEAD, archive, frame, method, serve, u64
from range_peer import process, token

PAYLOADS = method("execution_payload_envelopes_by_root")


def command(build, path, config, state, registry, child, count, timeout=None):
    args = [build / "backfill", "--stream-socket", path]
    if timeout is not None:
        args.extend(["--timeout-ms", str(timeout)])
    return [*args, config, state, registry, child, str(count)]


def check(cmd, expected=None, *, steps=None, error=None):
    if steps is None:
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
    else:
        result = invoke(cmd[2], cmd, steps)
    require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
    if expected is None:
        require(result.returncode == 1 and not result.stdout and result.stderr.startswith("backfill: ")
                and (error is None or error in result.stderr), result)
        return
    verified, skipped, slot, root, requests = expected
    line = (f"verified {verified} unavailable 0 skipped {skipped} "
            f"oldest_slot {slot} oldest_root {root} requests {requests}\n")
    require(result.returncode == 0 and result.stdout == line and not result.stderr, result)


def gloas(build, data, tmp):
    initial, state = data / "states/start.ssz", tmp / "39.ssz"
    blocks = [data / f"blocks/{s:08d}.ssz" for s in range(1, 40)]
    cli, source = archive(build, data, initial, GLOAS_GENESIS, GLOAS_HEAD, blocks,
                          tmp / "gloas", "--payload-dir", data / "envelopes", "--out", state)
    require(state.read_bytes() == (data / "states/before.ssz").read_bytes(), "wrong Gloas state")
    with serve(cli, initial, source, light=False) as path:
        args = build, path, data / "config.yaml", state, GLOAS_STATE, GLOAS_HEAD
        check(command(*args, 23), (23, 0, 16, GLOAS_16, 2))
        check(command(*args, 24))  # Slot 15 is before the Gloas fork.


def bridge_test(executable, peer, walks, tmp):
    def root(slot):
        return bytes.fromhex(ROOTS[slot][2:])

    # The request count includes the trusted child, but only selected parents
    # need envelopes. The second walk consists entirely of the skipped bid.
    requests = [(BY_HEAD, root(135) + u64(4)),
                (PAYLOADS, root(134) + root(130)),
                (BY_HEAD, root(134) + u64(2))]
    expected = [f"{i} {proto[1:-1].decode()} {sha256(frame(body)).hexdigest()}"
                for i, (proto, body) in enumerate(requests, 1)]
    path = tmp / "client"
    with process([executable, path, peer, "--request-hashes"], tmp / "bridge.log") as (ready, bridge):
        require(ready == "ready tcp /noise /yamux/1.0.0", ready)
        walks(path)
        trace = b""
        while trace.count(b"\n") < len(expected):
            require(select([bridge.stdout], [], [], 5)[0], "missing backfill stream")
            chunk = os.read(bridge.stdout.fileno(), 4096)
            require(chunk, "backfill bridge exited early")
            trace += chunk
        require(trace.decode().splitlines() == expected and not select([bridge.stdout], [], [], 0)[0],
                f"wrong backfill request order or bytes: {trace!r}")
    print("Backfill matched all three Orb request hashes in order over TCP, Noise and Yamux")


def orb(build, data, tmp, libp2p):
    config, initial = data / "cl/config.yaml", data / "cl/genesis.ssz"
    require(sha256(config.read_bytes()).hexdigest() == CONFIG_SHA and
            sha256(initial.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb inputs")
    state = tmp / "135.ssz"
    blocks = [data / f"blocks/{s}.ssz" for s in SLOTS if s <= 135]
    cli, source = archive(build, data / "cl", initial, GENESIS, HEAD, blocks, tmp / "orb",
                          "--payload-dir", data / "envelopes", "--out", state)
    require(sha256(state.read_bytes()).hexdigest() == STATE_SHA, "wrong Orb state")

    def walk(path, child, count, timeout=None, registry=STATE):
        return command(build, path, config, state, registry, child, count, timeout)

    def walks(path):
        check(walk(path, HEAD, 3), (2, 1, 130, ROOTS[130], 2))
        check(walk(path, ROOTS[134], 1, 10000), (0, 1, 133, ROOTS[133], 1))

    with serve(cli, initial, source, light=False) as peer:
        walks(peer)
        check(walk(peer, ROOTS[133], 1), (1, 0, 130, ROOTS[130], 2))
        check(walk(peer, STATE, 1))  # The registry root is not an archived block root.
        check(walk(peer, HEAD, 3, registry=HEAD), error="registry state root")
        if libp2p:
            bridge_test(libp2p, peer, walks, tmp)

    # Invalid local input must fail before a stream is opened. invoke checks
    # the complete exchange list, including the empty list.
    invalid = ((0, None), (128, None), (2**64 - 1, None), (1, 0), (1, 300001))
    for i, (count, timeout) in enumerate(invalid):
        check(walk(tmp / f"invalid-{i}", HEAD, count, timeout), steps=[])
    request = frame(bytes.fromhex(HEAD[2:]) + u64(4))
    check(walk(tmp / "declined", HEAD, 3), steps=[Exchange(BY_HEAD, request, b"", selection=token("na"))],
          error="no mutual multistream protocol")
    check(walk(tmp / "stalled", HEAD, 3, 250), steps=[Exchange(BY_HEAD, request, b"", stall=True)],
          error="timed out")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("orb_cache", type=Path)
    parser.add_argument("--libp2p", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(dir="/tmp") as folder:
        gloas(args.build, args.devnet, Path(folder))
        orb(args.build, args.orb_cache, Path(folder), args.libp2p)
    print("Backfill peer verified Gloas 39 to 16, Orb 135 to 130 and the skipped bid at 133")
