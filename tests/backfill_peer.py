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
from range_light import HEAD as BY_HEAD, archive, frame, method, scripted_peers, serve, u64
from range_peer import process, token

PAYLOADS = method("execution_payload_envelopes_by_root")


def command(build, path, config, state, registry, child, count, timeout=None, *,
            heads=(), envelopes=(), cap=None):
    args = [build / "backfill", "--stream-socket", path]
    if timeout is not None:
        args.extend(["--timeout-ms", str(timeout)])
    for peer in heads:
        args.extend(["--head-peer", peer])
    if cap is not None:
        args.extend(["--max-bytes", str(cap)])
    for peer in envelopes:
        args.extend(["--envelope-peer", peer])
    return [*args, config, state, registry, child, str(count)]


def check(cmd, expected=None, *, steps=None, error=None, stats=None, identity=None):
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
    if identity is not None:
        line += f"libp2p_peer {identity}\n"
    for role, (calls, extra, rejected) in (stats or {}).items():
        line += (f"{role}_requests {calls} {role}_fallbacks {extra} "
                 f"rejected_{role}_responses {rejected}\n")
    require(result.returncode == 0 and result.stdout == line and not result.stderr, result)


def scripted(peer, args, summary, heads, envelopes, *, providers=(2, 2), rejected=(0, 0),
             cap=None, error=None):
    """Check the exact roots, limits and method on every fresh stream.

    The outer relay passes ordinary by-head requests through to the inner
    relay. A None reply reads from the authenticated archive in either role.
    """
    with scripted_peers(peer, BY_HEAD, providers[0], heads) as (inner, head_paths):
        with scripted_peers(inner, PAYLOADS, providers[1], envelopes) as (primary, payload_paths):
            build, *rest = args
            cmd = command(build, primary, *rest, heads=head_paths, envelopes=payload_paths, cap=cap)
            stats = {}
            for role, steps, count, bad in zip(("head", "envelope"), (heads, envelopes),
                                               providers, rejected):
                if count:
                    stats[role] = len(steps), sum(number > 0 for number, _, _ in steps), bad
            expected = None if error else (*summary, len(heads) + len(envelopes))
            check(cmd, expected, stats=stats, error=error)


def gloas_peers(build, data, tmp, state, peer):
    # Lower only the local request limits, preserving the signed history.
    # A clean partial window must finish at its original boundary. Each new
    # window and root batch then starts with the primary.
    config = tmp / "limited.yaml"
    text = (data / "config.yaml").read_text()
    for name, limit in (("MAX_REQUEST_BLOCKS_DENEB", 3), ("MAX_REQUEST_PAYLOADS", 2)):
        require(text.count(name + ": 128") == 1, "unexpected devnet request limits")
        text = text.replace(name + ": 128", f"{name}: {limit}")
    config.write_text(text)
    blocks = {s: (data / f"blocks/{s:08d}.ssz").read_bytes() for s in range(35, 40)}
    roots = {s - 1: b[116:148] for s, b in blocks.items()}
    roots[39] = bytes.fromhex(GLOAS_HEAD[2:])
    payloads = {s: (data / f"envelopes/{s}.ssz").read_bytes() for s in range(34, 39)}
    prefix = bytes.fromhex("00637c25d2")

    def request(*slots):
        return frame(b"".join(roots[s] for s in slots))

    args = build, config, state, GLOAS_STATE, GLOAS_HEAD, 5
    heads = [(0, frame(roots[39] + u64(3)), prefix + frame(blocks[39])),
             (1, frame(roots[38] + u64(2)), None), (0, frame(roots[36] + u64(3)), None)]
    first = (0, request(38, 37), prefix + frame(payloads[37]))
    reversed_pair = prefix + frame(payloads[35]) + prefix + frame(payloads[36])
    envelopes = [first, (1, request(38), None), (0, request(36, 35), reversed_pair),
                 (0, request(34), None)]
    scripted(peer, args, (5, 0, 34, "0x" + roots[34].hex()), heads, envelopes)
    bad = bytearray(payloads[38])
    bad[4] ^= 1
    scripted(peer, args, None, heads, [first, (1, request(38), prefix + frame(bad))],
             error="invalid backfill BLS signature")


def gloas(build, data, tmp, native=None):
    initial, state = data / "states/start.ssz", tmp / "39.ssz"
    blocks = [data / f"blocks/{s:08d}.ssz" for s in range(1, 40)]
    cli, source = archive(build, data, initial, GLOAS_GENESIS, GLOAS_HEAD, blocks,
                          tmp / "gloas", "--payload-dir", data / "envelopes", "--out", state)
    require(state.read_bytes() == (data / "states/before.ssz").read_bytes(), "wrong Gloas state")
    with serve(cli, initial, source, light=False) as path:
        args = build, path, data / "config.yaml", state, GLOAS_STATE, GLOAS_HEAD
        check(command(*args, 23), (23, 0, 16, GLOAS_16, 2))
        check(command(*args, 24))  # Slot 15 is before the Gloas fork.
        scripted(path, (build, *args[2:], 24), None,
                 [(0, frame(bytes.fromhex(GLOAS_HEAD[2:]) + u64(25)), None)], [],
                 error="expected a Gloas or later block")
        gloas_peers(build, data, tmp, state, path)
        if native:
            # The fixed-size BLS signature puts the signed message at 100.
            # Each child commits to the preceding parent after slot and proposer.
            parents = b"".join(block.read_bytes()[116:148] for block in reversed(blocks[16:]))
            require(len(parents) == 23 * 32 and parents.endswith(bytes.fromhex(GLOAS_16[2:])),
                    "wrong Gloas parent commitments")
            requests = [(BY_HEAD, bytes.fromhex(GLOAS_HEAD[2:]) + u64(24)), (PAYLOADS, parents)]
            native_walk(native, build, path, tmp, "637c25d2", data / "config.yaml", state,
                        GLOAS_STATE, GLOAS_HEAD, 23, (23, 0, 16, GLOAS_16, 2), requests)


def check_trace(bridge, expected):
    trace = b""
    while trace.count(b"\n") < len(expected):
        require(select([bridge.stdout], [], [], 5)[0], "missing backfill stream")
        chunk = os.read(bridge.stdout.fileno(), 4096)
        require(chunk, "backfill bridge exited early")
        trace += chunk
    require(trace.decode().splitlines() == expected and not select([bridge.stdout], [], [], 0)[0],
            f"wrong backfill request order or bytes: {trace!r}")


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
        check_trace(bridge, expected)
    print("Backfill matched all three Orb request hashes in order over TCP, Noise and Yamux")


def native_walk(executable, build, peer, tmp, digest, config, state, registry, child, count,
                summary, requests, *, clock=None, controls=False):
    # Only the C++ client dials. Go owns the signed loopback ENRs and
    # records the exact decoded protocol, request hash and connection number.
    # Both pinned registries finalized epoch 2. Read its root from block_roots
    # at the epoch boundary (minimal and mainnet have different epoch lengths).
    slot, head, boundary = {GLOAS_STATE: (39, GLOAS_HEAD, 16), STATE: (135, HEAD, 64)}[registry]
    with state.open("rb") as source:
        prefix = source.read(72)
        version = prefix[52:56].hex()
        require(prefix[40:48] == prefix[64:72] == u64(slot), "wrong backfill registry head")
        source.seek(176 + 32 * boundary)
        final = source.read(32)
    # Report the trusted registry head even when the requested child is older.
    status = (bytes.fromhex(digest) + final + u64(2) + bytes.fromhex(head[2:]) +
              u64(slot) + u64(slot + 1))
    requests = [(method("status", 2), status), *requests]
    fork_id = digest + version + "ff" * 8
    cmd = [executable, peer, fork_id, "--request-hashes"]
    with process(cmd, tmp / "native.log") as (ready, server):
        tag, identity, enr, wrong = ready.split()
        require(tag == "ready" and enr != wrong and enr.startswith("enr:") and wrong.startswith("enr:"),
                "bad signed loopback ENRs")

        def walk(*options, record=enr, trusted=registry, allow=True):
            flags = ["--allow-loopback"] if allow else []
            return [build / "backfill", "--peer-enr", record, *flags, *options,
                    config, state, trusted, child, str(count)]

        if controls:
            check(walk(allow=False), error="disallowed libp2p address")
            check(walk(record=wrong), error="Noise identity differs from ENR")
            # Even a malformed ENR must not be resolved before validating the registry.
            check(walk(record="enr:invalid", trusted=child), error="registry state root mismatch")
            check(walk("--current-slot", "134"), error="current slot precedes registry")
            for flag, value in (("--peer-enr", enr), ("--stream-socket", peer),
                                ("--head-peer", peer), ("--envelope-peer", peer)):
                check(walk(flag, value))
            check(walk("--allow-loopback"), error="duplicate backfill option")
            check(walk("--current-slot", "135", "--current-slot", "135"),
                  error="duplicate backfill option")
            unix = command(build, peer, config, state, registry, child, count)
            for options in (["--allow-loopback"], ["--current-slot", "135"], ["--peer-enr", enr]):
                check([*unix[:3], *options, *unix[3:]])
        flags = ["--timeout-ms", "30000", "--max-bytes", str(64 << 20)]
        if clock is not None:
            # The newer fork ID is incompatible until we advance the trusted
            # negotiation clock. All signed reply contexts remain historical.
            check(walk(), error="incompatible peer fork digest")
            flags.extend(["--current-slot", str(clock)])
        check_trace(server, [])  # No rejected attempt can request a proof.
        check(walk(*flags), summary, identity=identity)
        # Serial 1 on every entry proves that backfill reuses its authenticated
        # connection across methods. No extra stream for a skipped bid.
        expected = [f"{i} {proto[1:-1].decode()} {sha256(frame(body)).hexdigest()} 1"
                    for i, (proto, body) in enumerate(requests, 1)]
        check_trace(server, expected)


def native_orb(executable, build, peer, tmp, config, state, initial, archive_dir):
    def root(slot):
        return bytes.fromhex(ROOTS[slot][2:])

    requests = [(BY_HEAD, root(135) + u64(4)), (PAYLOADS, root(134) + root(130))]
    native_walk(executable, build, peer, tmp, "8f08b7c1", config, state, STATE, HEAD, 3,
                (2, 1, 130, ROOTS[130], 2), requests, controls=True)

    # Keep the signed branch intact but rotate the blob schedule at epoch 5
    # after the slot-135 registry. Fulu's digest XORs in this epoch and limit.
    text = config.read_text()
    schedule = "BLOB_SCHEDULE:\n  - EPOCH: 0\n    MAX_BLOBS_PER_BLOCK: 21"
    require(text.count(schedule) == 1, "unexpected Orb blob schedule")
    rotated = tmp / "next-bpo.yaml"
    rotated.write_text(text.replace(schedule, schedule + "\n  - EPOCH: 5\n    MAX_BLOBS_PER_BLOCK: 21"))
    with state.open("rb") as source:
        prefix = source.read(56)
    base = sha256(prefix[52:56] + bytes(28) + prefix[8:40]).digest()
    mask = sha256(u64(5) + u64(21)).digest()
    digest = bytes(x ^ y for x, y in zip(base[:4], mask)).hex()
    # Serve the identical historical blocks with the rotated Status digest.
    cli = [build / "range-sync", "--config", rotated, "--threads", "2", "--state-root", GENESIS,
           "--target-root", HEAD, "--current-slot", "160"]
    with serve(cli, initial, archive_dir, light=False) as future_peer:
        native_walk(executable, build, future_peer, tmp, digest, rotated, state, STATE, ROOTS[134], 1,
                    (0, 1, 133, ROOTS[133], 1), [(BY_HEAD, root(134) + u64(2))], clock=160)
    print("Native backfill matched eight Gloas and Orb streams including Status/2, "
          "one connection per walk, skipped bids and a future blob schedule")


def orb_peers(build, data, tmp, state, peer):
    config = data / "cl/config.yaml"
    args = build, config, state, STATE, HEAD, 3
    summary = 2, 1, 130, ROOTS[130]
    slots = (135, 134, 133, 130)
    roots = {s: bytes.fromhex(ROOTS[s][2:]) for s in slots}
    blocks = {s: (data / f"blocks/{s}.ssz").read_bytes() for s in slots}
    envelopes = {s: (data / f"envelopes/{s}.ssz").read_bytes() for s in (130, 134, 135)}
    prefix = bytes.fromhex("008f08b7c1")
    b = {s: prefix + frame(raw) for s, raw in blocks.items()}
    e = {s: prefix + frame(raw) for s, raw in envelopes.items()}
    budget = sum(map(len, blocks.values())) + len(envelopes[134]) + len(envelopes[130])
    for slot, parent in zip(slots, slots[1:]):
        at = int.from_bytes(blocks[slot][:4], "little") + 16
        require(blocks[slot][at:at + 32] == roots[parent], "unexpected Orb parent")

    def run(heads, payloads, **kwargs):
        scripted(peer, args, summary, heads, payloads, **kwargs)

    tip, tail, pair, oldest = [frame(roots[s] + u64(4 - i)) for i, s in enumerate(slots)]
    selected = frame(roots[134] + roots[130])
    last = frame(roots[134])
    head, full = [(0, tip, None)], [(0, selected, None)]
    missing_head = "required backfill block unavailable"
    missing_payload = "required backfill envelope unavailable"
    run(head, full, cap=budget)
    run(head, [], cap=sum(map(len, blocks.values())), error="backfill byte limit exceeded")
    # With no extra sockets, short replies still progress on the same peer.
    run([(0, tip, b[135]), (0, tail, None)], [(0, selected, e[130]), (0, last, None)],
        providers=(0, 0), cap=budget)
    # Configuring fallbacks for one role leaves the other unchanged.
    run([(0, tip, b""), (1, tip, None)], [(0, selected, e[130]), (0, last, None)],
        providers=(1, 0), cap=budget)
    run([(0, tip, b[135]), (0, tail, None)], [(0, selected, b"\3\0"), (1, selected, None)],
        providers=(0, 1), rejected=(0, 1), cap=budget)

    # A short prefix moves to the oldest missing parent across slots 132
    # and 131. Rotate through the primary again. Neither skipped bid 133
    # nor already fulfilled 130 may occur on the final payload request.
    run([(0, tip, b""), (1, tip, b[135]), (2, tail, b[134]), (0, pair, b[133]),
         (1, oldest, None)],
        [(0, selected, e[130]), (1, last, b"\3\0"), (2, last, None)],
        rejected=(0, 1), cap=budget)
    run([(0, tip, b[135] + b[134]), (1, pair, b[133] + b[130][:-1]), (2, pair, None)],
        [(0, selected, e[130] + e[134])], rejected=(1, 0))

    # A discarded stream's decoded prefix is never committed or refunded.
    # Losing one byte of this exact budget makes the last envelope fail.
    broken_head = [(0, tip, b[135] + b[134][:-1]), (1, tip, None)]
    broken_env = [(0, selected, e[130] + b"\3\0"), (1, selected, e[130] + e[134])]
    spent = budget + len(blocks[135]) + len(envelopes[130])
    run(broken_head, broken_env, cap=spent, rejected=(1, 1))
    run(broken_head, broken_env + [(2, selected, b"")], cap=spent - 1, error=missing_payload)
    run(head, [(0, selected, e[130]), (1, last, e[134]), (2, last, None)],
        cap=budget - 1, error=missing_payload)

    # A partial trailing frame invalidates even a complete set of roots.
    bad_blocks = b"".join(b.values()) + b"\0"
    bad_envelopes = e[130] + e[134] + b"\0"
    run([(0, tip, bad_blocks), (1, tip, None)],
        [(0, selected, bad_envelopes), (1, selected, None)],
        providers=(1, 1), rejected=(1, 1), cap=2 * budget)
    run(head, [(0, selected, bad_envelopes), (1, selected, b"")],
        providers=(0, 1), error=missing_payload)

    # Every bad sequence discards the whole response. A wrong first root,
    # a broken link or a duplicate envelope never contributes progress.
    run([(0, tip, b[135] + b[133]), (1, tip, b[134]), (2, tip, None)],
        [(0, selected, e[130] * 2), (1, selected, e[134] + e[135]), (2, selected, None)],
        rejected=(2, 2))
    run([(0, tip, b[135] + b[134]), (1, pair, b[130]), (2, pair, b""), (0, pair, b"\3\0")],
        [], error=missing_head)
    run([(0, tip, b""), (1, tip, b""), (2, tip, b"")], [], error=missing_head)
    run(head, [(0, selected, e[130]), (1, last, b""), (2, last, b"")], error=missing_payload)
    # Relabel a real packet with the skipped block's root. A provider
    # returning this unrequested root cannot satisfy either selected bid.
    raw = envelopes[134]
    start = int.from_bytes(raw[:4], "little")
    require(raw[start + 16:start + 48] == roots[134], "unexpected Orb envelope root")
    skipped = prefix + frame(raw[:start + 16] + roots[133] + raw[start + 48:])
    wrong_context = bytes(5) + e[130][5:]
    run(head, [(0, selected, e[130] + skipped), (1, selected, wrong_context),
               (2, selected, e[135])], error=missing_payload)

    # These are clean replies to a requested root. Neither a bad signature
    # nor a changed builder or execution header can trigger another retry.
    payload = start + int.from_bytes(raw[start:start + 4], "little")
    for offset, error in ((4, "invalid backfill XMSS signature"),
                          (start + 8, "backfill envelope disagrees with bid"),
                          (payload + 84, "backfill execution hash mismatch")):
        changed = raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset + 1:]
        run(head, [(0, selected, e[130]), (1, last, prefix + frame(changed))], error=error)

    # A skip-only walk has zero envelope streams. The fallback must still
    # authenticate its child against the historical registry entry.
    skip = build, config, state, STATE, ROOTS[134], 1
    skip_summary = 0, 1, 133, ROOTS[133]
    two = frame(roots[134] + u64(2))
    scripted(peer, skip, skip_summary, [(0, two, b[134]), (1, frame(roots[133] + u64(1)), None)], [])
    # Independently authenticate each input but force disagreement on
    # block_roots[134]. A clean stream cannot override registry history.
    history = bytearray(state.read_bytes())
    offset = 176 + 32 * 134
    require(history[offset:offset + 32] == roots[134], "wrong historical Orb head")
    history[offset] ^= 1
    changed = tmp / "conflict.ssz"
    changed.write_bytes(history)
    report = subprocess.check_output([build / "beacon", "state", "--config", config,
                                      "--quiet", changed], text=True, timeout=60)
    root = next(line.split()[1] for line in report.splitlines() if line.startswith("state_root "))
    require(root != STATE, "modified registry root did not change")
    scripted(peer, (build, config, changed, root, ROOTS[134], 1), None,
             [(0, two, b""), (1, two, None)], [], error="wrong historical child")
    for name, step in (("decline-fallback", Exchange(BY_HEAD, two, b"", selection=token("na"))),
                       ("stalled-fallback", Exchange(BY_HEAD, two, b"", stall=True))):
        cmd = command(build, tmp / name, *skip[1:], 1500, heads=[peer])
        check(cmd, (*skip_summary, 2), steps=[step], stats={"head": (2, 1, 1)})
    # One socket may serve both roles when explicitly listed for each.
    cmd = command(build, tmp / "absent", *args[1:], heads=[peer], envelopes=[peer])
    check(cmd, (*summary, 4), stats={"head": (2, 1, 1), "envelope": (2, 1, 1)})


def invalid_options(build, config, state, tmp):
    def reject(options, reason):
        nonlocal index
        path = tmp / f"bad-flag-{index}"
        index += 1
        cmd = command(build, path, config, state, STATE, HEAD, 3)
        check([*cmd[:3], *options(path), *cmd[3:]], steps=[], error=reason)

    index = 0
    for role in ("head", "envelope"):
        flag = f"--{role}-peer"
        reject(lambda path: [flag, path], f"duplicate {role} peer path")
        reject(lambda path: [flag, tmp / "peer", flag, tmp / "x/../peer"],
               f"duplicate {role} peer path")
        for bad in ("", ".", "--timeout-ms", "x" * 128):
            reject(lambda path: [flag, bad], f"invalid {role} peer path")
        reject(lambda path: [v for n in range(8) for v in (flag, tmp / str(n))],
               f"too many {role} peers")
    for flag in ("--timeout-ms", "--max-bytes"):
        reject(lambda path: [flag, "1", flag, "2"], "duplicate backfill option")
    reject(lambda path: ["--max-bytes", "0"], "positive integer")
    reject(lambda path: ["--max-bytes", str((64 << 20) + 1)], "invalid backfill byte limit")


def orb(build, data, tmp, libp2p, native=None):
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
        orb_peers(build, data, tmp, state, peer)
        if libp2p:
            bridge_test(libp2p, peer, walks, tmp)
        if native:
            native_orb(native, build, peer, tmp, config, state, initial, source)

    # Invalid local input must fail before a stream is opened. invoke checks
    # the complete exchange list, including the empty list.
    invalid_options(build, config, state, tmp)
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
    parser.add_argument("--native-libp2p", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(dir="/tmp") as folder:
        gloas(args.build, args.devnet, Path(folder), args.native_libp2p)
        orb(args.build, args.orb_cache, Path(folder), args.libp2p, args.native_libp2p)
    print("Backfill peers verified Gloas 39 to 16, Orb 135 to 130, skipped bid 133, "
          "partial replies, retries and the shared byte cap")
