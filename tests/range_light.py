#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check archive control, light client and block requests on Unix sockets and loopback libp2p."""
import argparse
from contextlib import contextmanager, ExitStack
from hashlib import sha256
import os
from pathlib import Path
from select import select
import socket
from socketserver import StreamRequestHandler, UnixStreamServer
import subprocess
import tempfile
from threading import Thread

from light_exchange import Exchange, VERSION, invoke
from orbit import GENESIS, SLOTS, require
from range_peer import exchange, handshake_tests, process, token


def method(name, version=1):
    return token(f"/eth2/beacon_chain/req/{name}/{version}/ssz_snappy")


PING = method("ping")
GOODBYE = method("goodbye")
METADATA2 = method("metadata", 2)
METADATA3 = method("metadata", 3)
HEAD = method("beacon_blocks_by_head")
RANGE = method("beacon_blocks_by_range", 2)
ENVELOPES = method("execution_payload_envelopes_by_root")
BOOT = method("light_client_bootstrap")
PERIODS = method("light_client_updates_by_range")
FINAL = method("light_client_finality_update")
OPT = method("light_client_optimistic_update")
IDENTIFIER = b"\xff\x06\0\0sNaPpY"
INVALID_REQUEST = b"\x01\x00"


def u64(n):
    return n.to_bytes(8, "little")


def crc_entry(n):
    for _ in range(8):
        n = (n >> 1) ^ (0x82f63b78 if n & 1 else 0)
    return n


CRC32C = tuple(crc_entry(i) for i in range(256))


def frame(raw):
    # Reconstruct the writer's uncompressed Snappy frames independently.
    n = len(raw)
    require(n > 0, "unexpected empty fixture")
    out = bytearray()
    while n >= 128:
        out.append(128 | (n & 127))
        n >>= 7
    out.append(n)
    out.extend(IDENTIFIER)
    for start in range(0, len(raw), 65536):
        chunk = raw[start:start+65536]
        crc = 0xffffffff
        for b in chunk:
            crc = CRC32C[(crc ^ b) & 255] ^ (crc >> 8)
        crc ^= 0xffffffff
        masked = (((crc >> 15) | (crc << 17)) + 0xa282ead8) & 0xffffffff
        out.append(1)
        out.extend((len(chunk) + 4).to_bytes(3, "little"))
        out.extend(masked.to_bytes(4, "little"))
        out.extend(chunk)
    return bytes(out)


def query(path, name, request=b"", *, fallback=()):
    offer = b"".join(fallback) + name
    reply = exchange(path, VERSION + offer + (frame(request) if request else b""))
    selected = token("na") * len(fallback) + name
    require(reply.startswith(selected), f"negotiation failed for {name!r}")
    return reply[len(selected):]


def invalid_request(path, name, body):
    require(query(path, name, body) == INVALID_REQUEST, f"wrong InvalidRequest for {name!r}")


def archive_requests(path, root, status, advertised):
    # Reject both invalid SSZ and framing faults before serving any data.
    valid = frame(root + u64(1))
    bad_crc = valid[:-1] + bytes([valid[-1] ^ 1])
    for raw in (b"", valid[:-1], bad_crc, valid + b"\0", valid * 2):
        require(exchange(path, VERSION + HEAD + raw) == HEAD + INVALID_REQUEST,
                "malformed by-head frame did not receive exactly one error")
    for count in (0, 129):
        invalid_request(path, HEAD, root + u64(count))
    for version in (1, 2):
        blocks = method("beacon_blocks_by_range", version)
        invalid_request(path, blocks, u64(18) + u64(1) + u64(2))
        by_root = method("beacon_blocks_by_root", version)
        invalid_request(path, by_root, root + b"\0")
        require(query(path, by_root, bytes(32)) == b"", "unknown block root returned data")
        # A syntactically valid peer on another fork is disconnected. The
        # wrong Status layout is a request error even on a compatible fork.
        name = method("status", version)
        suffix = u64(1) if version == 2 else b""
        invalid_request(path, name, status + (b"" if suffix else u64(1)))
        wrong_fork = bytes([status[0] ^ 1]) + status[1:] + suffix
        require(query(path, name, wrong_fork) == b"", "wrong peer fork received a response")
        require(query(path, name, status + suffix) == b"\0" + frame(advertised + suffix),
                "wrong archive Status after rejected peer")
    invalid_request(path, ENVELOPES, root[:-1])
    invalid_request(path, method("execution_payload_envelopes_by_range"), u64(18) + u64(0))
    require(query(path, ENVELOPES, bytes(32)) == b"", "unknown payload root returned data")


def control(path):
    # A response has one success byte and a single SSZ payload, without a
    # fork digest. Use the Lodestar Ping(1) fixture from Rattle messages.rs.
    lodestar = bytes.fromhex("08 ff060000734e61507059 010c00000175de410100000000000000")
    require(frame(u64(1)) == lodestar, "independent Ping encoder mismatch")
    zero = b"\0" + frame(u64(0))
    require(exchange(path, VERSION + PING + lodestar) == PING + zero, "echoed remote sequence")
    require(query(path, PING, u64(2**64 - 1)) == zero, "incorrect local sequence")
    metadata = u64(0) + bytes(8) + b"\0"  # sequence, attnets, syncnets
    require(query(path, METADATA2) == b"\0" + frame(metadata), "unexpected subscriptions")
    require(query(path, METADATA3, fallback=(method("metadata", 4),)) ==
            b"\0" + frame(metadata + u64(0)), "unexpected column custody")
    # Wrong sizes, bad CRC, a trailing message and a body on a bodyless
    # method must each return just one InvalidRequest response.
    bad_crc = bytearray(lodestar)
    bad_crc[-1] ^= 1
    for method_id in (PING, GOODBYE):
        for raw in (b"", frame(bytes(7)), frame(bytes(9)), lodestar[:-1], bad_crc,
                    lodestar * 2, bytes(65536), bytes(65537)):
            reply = exchange(path, VERSION + method_id + raw, oversize=len(raw) > 65536)
            require(reply == method_id + INVALID_REQUEST, "malformed control request")
    for method_id in (METADATA2, METADATA3):
        for raw in (b"\0", lodestar):
            require(exchange(path, VERSION + method_id + raw) == method_id + INVALID_REQUEST,
                    "accepted metadata request body")
    for reason in (1, 2, 3, 128, 2**64 - 1):
        require(query(path, GOODBYE, u64(reason)) == zero, "wrong Goodbye acknowledgement")
    require(query(path, PING, u64(9)) == zero, "Goodbye changed listener state")


def unpack(wire, *contexts):
    chunks = []
    for context in contexts:
        prefix = b"\0" + bytes.fromhex(context)
        require(wire.startswith(prefix), f"wrong response context {wire[:5].hex()}")
        n = 0
        for pos in range(6, 9):
            b = wire[pos-1]
            n |= (b & 127) << (7 * (pos - 6))
            if b < 128:
                break
        # All objects decoded here fit in one uncompressed chunk.
        require(n <= 65536, "unexpected fixture length")
        offset = pos + len(IDENTIFIER) + 8
        data = wire[offset:offset+n]
        require(len(data) == n and wire[:offset+n] == prefix + frame(data), "invalid Snappy chunk")
        chunks.append(data)
        wire = wire[offset+n:]
    require(not wire, "unexpected trailing response")
    return chunks


@contextmanager
def scripted_peers(peer, protocol, extras, steps):
    """Match ordered (peer number, exact request frame, reply) triples.

    Peer zero forwards ordinary traffic to the archive. A None reply also
    forwards the selected request. Empty bytes represent an honest empty reply.
    With protocol=None, match every (peer number, protocol, request, reply).
    """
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
                number = self.server.number
                require(not number or protocol is None or proto == protocol,
                        "unexpected request to fallback peer")
                if protocol is None or proto == protocol:
                    index = len(seen)
                    key = (number, proto, raw) if protocol is None else (number, raw)
                    seen.append(key)
                    require(index < len(steps) and steps[index][:-1] == key,
                            f"unexpected provider or frame at request {index + 1}")
                    reply = steps[index][-1]
                    if reply is not None:
                        self.request.sendall(reply)
                        return
                data = exchange(peer, VERSION + proto + raw)
                require(data.startswith(proto), "archive negotiation failed")
                self.request.sendall(data[len(proto):])
            except Exception as exc:
                failures.append(exc)

    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, ExitStack() as stack:
        paths = [Path(tmp) / f"peer-{i}" for i in range(extras + 1)]
        for number, path in enumerate(paths):
            server = stack.enter_context(UnixStreamServer(str(path), Relay))
            server.number = number
            thread = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
        yield paths[0], paths[1:]
    require(not failures, f"stream relay failed {failures}")
    require(len(seen) == len(steps), f"received {len(seen)} of {len(steps)} scripted requests")


@contextmanager
def serve(cli, state, source, *, light=True):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, socket.socket(socket.AF_UNIX) as listener:
        path = Path(tmp) / "archive"
        listener.bind(str(path))
        listener.listen(8)
        fd = listener.fileno()
        args = [*cli, "--serve-fd", str(fd)]
        if light:
            args.append("--archive-light")
        with process([*args, state, source], Path(tmp) / "log", fd) as (ready, _):
            require(ready == "archive ready", ready)
            listener.close()
            yield path


def archive(build, directory, state, trusted, head, blocks, target, *extra):
    common = ["--config", directory / "config.yaml", "--threads", "2", "--state-root", trusted,
              "--target-root", head]
    subprocess.run([build / "beacon", "blocks", *common, "--quiet", "--archive-dir", target,
                    *extra, state, *blocks], check=True, stdout=subprocess.PIPE, timeout=90)
    source, = (target / "ranges").iterdir()
    return [build / "range-sync", *common], source


def light(build, path, config, genesis, trusted, now, *actions, error=None, timeout=None, options=(),
          mode="--stream-socket"):
    cmd = [build / "light", mode, path]
    if timeout:
        cmd.extend(["--timeout-ms", str(timeout)])
    cmd.extend([*options, config, genesis, trusted, str(now), *actions])
    result = subprocess.run(cmd, text=True, capture_output=True, timeout=25)
    require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
    if error is not None:
        require(result.returncode == 1 and not result.stdout and error in result.stderr
                and result.stderr.startswith("light: "), result)
        return
    require(result.returncode == 0 and len(result.stdout.splitlines()) == 2, result)
    return result.stdout.splitlines()


class CheckHeads:
    """Compare the stream client's two heads to the full beacon replay and raw SSZ responses."""

    def __init__(self, build, directory, state, source):
        self.build = build
        self.config = directory / "config.yaml"
        with state.open("rb") as f:
            self.genesis = "0x" + f.read(40)[8:].hex()
        first, _, *entries = (source / "manifest.tsv").read_text().splitlines()
        _, slot, block, root, *_ = first.split("\t")
        self.roots = {int(slot): (block, root)}
        for entry in entries:
            slot, block, _, root, _ = entry.split("\t")
            self.roots[int(slot)] = block, root
        self.headers = {}

    def remember(self, slot, payload, *, gloas=False):
        # Bootstrap and optimistic update both start with LightClientHeader.
        # Fulu has a variable-size execution header and Gloas a fixed hash.
        start = 0 if gloas else int.from_bytes(payload[:4], "little")
        header = payload[start:]
        require(header[:8] == u64(slot) and "0x" + header[48:80].hex() == self.roots[slot][1],
                f"unexpected witness for slot {slot}")
        self.headers[slot] = gloas, header

    def run(self, path, anchor, now, *actions, expected=None, error=None, timeout=None):
        require((expected is None) != (error is None), "specify either expected heads or a rejection")
        trusted = self.roots[anchor][0] if anchor is not None else "0x" + "00" * 32
        lines = light(self.build, path, self.config, self.genesis, trusted, now, *actions,
                      error=error, timeout=timeout)
        if expected is None:
            return
        for label, line, slot in zip(("finalized", "optimistic"), lines, expected):
            block, root = self.roots[slot]
            gloas, header = self.headers[slot]
            prefix = f"{label} slot {slot} block_root {block} state_root {root}"
            if gloas:
                require(line == f"{prefix} execution_hash 0x{header[112:144].hex()}", line)
                continue
            prefix += " execution_root 0x"
            require(line.startswith(prefix) and len(line) == len(prefix) + 64, line)
            # Validate the reported Fulu payload root with the four siblings
            # after the BeaconBlockHeader and the execution field's offset.
            node = bytes.fromhex(line[len(prefix):])
            index = 25
            for pos in range(116, 244, 32):
                sibling = header[pos:pos+32]
                node = sha256(sibling + node if index & 1 else node + sibling).digest()
                index >>= 1
            require(node == header[80:112], f"unproved execution root at {slot}")
        return lines


def native_request(peer, client, ready):
    tag, _, enr, wrong = ready.split()
    require(tag == "ready" and enr.startswith("enr:") and wrong.startswith("enr:"), ready)
    anchor = client.roots[0][0]
    local = ["--allow-loopback"]

    def fetch(*actions, record=enr, genesis=client.genesis, now=39, options=local, error=None):
        return light(client.build, record, client.config, genesis, anchor, now, *actions,
                     mode="--peer-enr", options=["--genesis-block-root", anchor, *options],
                     timeout=10000, error=error)

    # These calls must never open a light RPC stream. In particular the
    # current Gloas clock determines the digest even for a Fulu bootstrap.
    light(client.build, enr, client.config, client.genesis, anchor, 39, mode="--peer-enr",
          options=local, timeout=10000, error="--genesis-block-root")
    fetch(options=[], error="disallowed libp2p address")
    fetch(now=15, error="incompatible peer fork digest")
    fetch(genesis=f"0x{int(client.genesis, 16) ^ 1:064x}", error="incompatible peer fork digest")
    fetch(options=local * 2, error="duplicate --allow-loopback")
    fetch(options=[*local, "--light-peer", peer], error="--light-peer requires --stream-socket")
    fetch(options=[*local, "--max-bytes", "0"], error="invalid light byte limit")
    for flag, other in (("--peer-enr", wrong), ("--stream-socket", peer), ("--source", "unused"),
                        ("--ssz-source", "unused")):
        fetch(options=[*local, flag, other], error="unexpected light client option")
    light(client.build, peer, client.config, client.genesis, anchor, 39, options=local,
          error="--allow-loopback requires --peer-enr")
    fetch("optimistic", "updates:0:0", error="invalid light client range")
    fetch(record=wrong, error="Noise identity differs from ENR")
    return fetch(options=[*local, "--max-bytes", str(64 << 20)])


def bridge_test(executable, peer, client, direct, *, digest=None):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        path = Path(tmp) / "client"
        if digest:
            # The fixture's last scheduled fork is Gloas, version 0x80000038.
            cmd = [executable, peer, digest + "80000038" + "ff" * 8, "--request-hashes"]
        else:
            cmd = [executable, path, peer, "--request-hashes"]
        with process(cmd, Path(tmp) / "bridge.log") as (ready, bridge):
            if digest:
                result = native_request(peer, client, ready)
            else:
                require(ready == "ready tcp /noise /yamux/1.0.0", ready)
                result = client.run(path, 0, 39, expected=(16, 38), timeout=10000)
            require(result == direct, "different light heads over libp2p")
            genesis_block = bytes.fromhex(client.roots[0][0][2:])
            requests = [(BOOT, frame(genesis_block)),
                        (PERIODS, frame(u64(0) + u64(1))), (FINAL, b""), (OPT, b"")]
            if digest:
                # Altair light-client/p2p-interface.md: before bootstrap a
                # light-only node reports the genesis head, not the target.
                status = bytes.fromhex(digest) + bytes(40) + genesis_block + u64(0) + u64(1)
                requests.insert(0, (method("status", 2), frame(status)))
            trace = b""
            while trace.count(b"\n") < len(requests):
                require(select([bridge.stdout], [], [], 5)[0], "missing libp2p stream")
                chunk = os.read(bridge.stdout.fileno(), 4096)
                require(chunk, "libp2p bridge exited early")
                trace += chunk
            serial = " 1" if digest else ""
            expected = [f"{n} {method[1:-1].decode()} {sha256(body).hexdigest()}{serial}"
                        for n, (method, body) in enumerate(requests, 1)]
            require(trace.decode().splitlines() == expected, f"unexpected libp2p requests {trace!r}")
    if digest:
        print("Native light client verified Status/2 and four light RPCs over one TCP/Noise connection")
    else:
        print("Light client verified all four requests over loopback libp2p TCP, Noise and Yamux")


def native_directory(executable, peer, client, state, tmp, fulu, gloas):
    """Use the clock's fork to select cached TCP identities for an older target."""
    cache, records, out = tmp / "directory", tmp / "candidates.enr", tmp / "cached.ssz"
    saved = cache / "peers.enr"
    root, post = client.roots[15]
    target = ["--target-slot", "15", "--target-root", root, "--target-state-root", post]
    base = [client.build / "range-sync", "--config", client.config, "--threads", "2",
            "--state-root", client.roots[0][1], "--current-slot", "39", "--peer-cache", cache,
            "--out", out]

    def add(*enrs):
        records.write_text("".join(enr + "\n" for enr in enrs))
        subprocess.run([client.build / "beacon-peers", "--cache", cache, records],
                       check=True, timeout=15, stdout=subprocess.PIPE)

    def run(*flags, error=None, identity=None, index=0, options=target):
        snapshot = saved.read_bytes()
        cmd = [*base, *options, *flags, state]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
        require(saved.read_bytes() == snapshot, "range requester wrote the peer cache")
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        if error:
            require(result.returncode == 1 and error in result.stderr and not result.stdout and
                    not out.exists(), result)
            return
        lines = result.stdout.splitlines()
        require(result.returncode == 0 and f"libp2p_peer {identity}" in lines and
                f"status_requests {index+1} selected_peer {index}" in lines, result)
        require(out.read_bytes() == (tmp / "prefix-15.ssz").read_bytes(), "wrong cached-peer state")
        out.unlink()

    with ExitStack() as stack:
        def start(name, digest):
            cmd = [executable, peer, digest + "80000038" + "ff" * 8]
            greeting, _ = stack.enter_context(process(cmd, tmp / f"directory-{name}.log"))
            tag, identity, record, wrong = greeting.split()
            require(tag == "ready" and record != wrong, greeting)
            return identity, record, wrong

        old_id, old, _ = start("fulu", fulu)
        add(old)
        local = "--allow-loopback"
        run(local, error="no eligible cached TCP peers")
        first, enr, wrong = start(0, gloas)
        add(enr)
        run(error="no eligible cached TCP peers")
        run(local, "--peer-id", old_id, error="unavailable cached consensus peer")
        run(local, "--peer-enr", enr, error="choose --peer-enr")
        run(local, options=["--split-finality"], error="--split-finality requires a separate block peer")
        run(local, identity=first)

        # Ten current signed identities exceed the eight-peer budget. Each
        # listener owns only one of its ENR keys. The first matching key in
        # canonical node-ID order must win, even after Noise failures.
        identities = {enr: first}
        more = [wrong]
        for i in range(1, 5):
            identity, record, wrong = start(i, gloas)
            identities[record] = identity
            more.extend((record, wrong))
        add(*more)
        ordered = [line for line in saved.read_text().splitlines()[1:] if line != old]
        valid = [(i, identities[row]) for i, row in enumerate(ordered) if row in identities]
        require(len(ordered) == 10 and len(valid) == 5, "wrong cached ENR set")
        run(local, identity=valid[0][1], index=valid[0][0])
        run(local, "--peer-id", valid[-1][1], identity=valid[-1][1])
        log = tmp / "tcp-attempts.log"
        track = [local, "--peer-attempt-log", log]
        before = state.read_bytes()
        for collision in (state, out, client.config):
            run(local, "--peer-attempt-log", collision, error="peer attempt log aliases")
        run(local, "--peer-attempt-log", saved, error="peer attempt log inside peer cache")
        require(state.read_bytes() == before, "modified the trusted checkpoint")

        # The first pinned peer succeeds. Even the unused reserve is
        # excluded across restarts. A collision later in the next list
        # rejects the whole list before reserving the fresh first ID.
        run(*track, "--peer-id", valid[1][1], "--peer-id", valid[0][1], identity=valid[1][1])
        pinned = log.read_text().splitlines()
        require(len(pinned) == 2 and pinned[0] > pinned[1], "wrong pinned reservation order")
        run(*track, "--peer-id", valid[2][1], "--peer-id", valid[0][1],
            error="discovery ID already logged")
        require(log.read_text().splitlines() == pinned, "partially logged a rejected list")
        # Exactly eight identities remain, including the five Noise
        # mismatches. Exclude the two pinned IDs before applying the cap.
        run(*track, identity=valid[2][1], index=valid[2][0] - 2)
        rows = log.read_text().splitlines()
        require(len(rows) == len(set(rows)) == 10 and rows[:2] == pinned and rows[2:] == sorted(rows[2:])
                and all(len(row) == 66 and row.startswith("0x") for row in rows),
                "wrong automatic reservations")
        run(*track, error="no eligible cached TCP peers")
        require(log.read_text().splitlines() == rows, "changed exhausted TCP log")
        saved.write_bytes(saved.read_bytes()[:-1])
        run(local, error="incomplete peer cache")
    print("Native directory selected clock-compatible TCP peers and verified the Fulu prefix")


def gloas_prefix(client, peer, genesis, blocks, tmp):
    """Use the Gloas negotiation clock while replaying a Fulu target and crossing the fork."""
    config = ["--config", client.config, "--threads", "2"]
    start = genesis
    for anchor, slot, envelopes, flags in ((0, 15, 0, []), (15, 20, 5, ["--by-head"])):
        # Both roots come from the original signed capture. The child names
        # its parent, and that parent commits to the desired post-state.
        block = "0x" + blocks[slot].read_bytes()[116:148].hex()
        state = "0x" + blocks[slot - 1].read_bytes()[148:180].hex()
        require((block, state) == client.roots[slot], "wrong prefix fixture roots")
        out = tmp / f"prefix-{slot}.ssz"
        cmd = [client.build / "range-sync", *config, "--stream-socket", peer, "--current-slot", "39",
               "--state-root", client.roots[anchor][1], "--target-slot", str(slot),
               "--target-root", block, "--target-state-root", state, *flags, "--out", out, start]
        report = subprocess.check_output(cmd, text=True, timeout=60)
        require(report.splitlines()[:4] ==
                [f"slot {slot}", f"block_root {block}", f"state_root {state}",
                 f"blocks {slot - anchor} envelopes {envelopes} engine unchecked"], report)
        roots = subprocess.check_output([client.build / "beacon", "state", *config, "--quiet", out],
                                        text=True, timeout=30).splitlines()
        require(f"block_root {block}" in roots and f"state_root {state}" in roots,
                f"wrong saved prefix at slot {slot}")
        start = out
    print("Gloas peer at 39 served Fulu checkpoint 15 and resumed through slot 20")


def head_peers(client, peer, blocks, tmp, digest):
    """A clean two-block prefix, a broken stream and an independently checked suffix."""
    binary = client.build / "range-sync"
    first, out = tmp / "prefix-15.ssz", tmp / "multiple.ssz"
    root, post = client.roots[20]
    base = [binary, "--config", client.config, "--threads", "2", "--current-slot", "39",
            "--state-root", client.roots[15][1], "--target-slot", "20", "--by-head",
            "--target-root", root, "--target-state-root", post, "--out", out]

    def request(slot, count):
        # Each signed child's parent field identifies the first missing block.
        return frame(blocks[slot].read_bytes()[116:148] + u64(count))

    def chunk(slot):
        return b"\0" + bytes.fromhex(digest) + frame(blocks[slot - 1].read_bytes())

    tip, suffix = request(20, 5), request(18, 3)
    cases = [
        ([(0, tip, None)], "head_requests 1 head_fallbacks 0 rejected_head_responses 0"),
        ([(0, tip, chunk(20) + chunk(19)), (1, suffix, chunk(18) + chunk(17)[:-1]),
          (2, suffix, None)], "head_requests 3 head_fallbacks 2 rejected_head_responses 1"),
        ([(0, tip, b""), (1, tip, b""), (2, tip, chunk(19))], None),
    ]
    for steps, expected in cases:
        out.write_bytes(b"existing checkpoint")
        with scripted_peers(peer, HEAD, 2, steps) as (primary, extras):
            command = [*base, "--stream-socket", primary]
            for path in extras:
                command += ["--head-peer", path]
            result = subprocess.run([*command, first], text=True, capture_output=True, timeout=60)
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        if expected:
            require(result.returncode == 0 and expected in result.stdout.splitlines() and
                    out.read_bytes() == (tmp / "prefix-20.ssz").read_bytes(), result)
        else:
            require(result.returncode == 1 and not result.stdout and "ancestor unavailable" in result.stderr
                    and out.read_bytes() == b"existing checkpoint", result)

    def reject(flags, paths, reason):
        cmd = [binary, *flags]
        for path in paths:
            cmd += ["--head-peer", path]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        require(result.returncode == 1 and reason in result.stderr, result)

    remote = ["--stream-socket", peer]
    extra = peer.with_name("extra")
    for flags in (remote, ["--by-head"], ["--by-head", "--serve-fd", "3", *remote]):
        reject(flags, [extra], "--head-peer requires")
    valid = [*remote, "--by-head"]
    for paths in ([peer], [extra, extra / ".." / extra.name]):
        reject(valid, paths, "duplicate head peer path")
    for path in ("", ".", "--by-head", "x" * 128):
        reject(valid, [path], "invalid head peer path")
    reject(valid, [peer.with_name(f"extra-{i}") for i in range(8)], "too many head peers")
    print("Checked exact ancestry fallback roots, discarded broken streams and bounded retries")


def interval(slot, count):
    return frame(u64(slot) + u64(count) + u64(1))


def sync_peers(client, peer, blocks, tmp, advertised):
    """Negotiate one primary, then trace every stream through the Gloas fork."""
    binary = client.build / "range-sync"
    start, out = tmp / "prefix-15.ssz", tmp / "selection.ssz"
    root, post = client.roots[20]
    base = [binary, "--config", client.config, "--threads", "2", "--current-slot", "39",
            "--state-root", client.roots[15][1], "--target-slot", "20",
            "--target-root", root, "--target-state-root", post, "--out", out]
    # The requester has only a trusted post-state. Its earliest available
    # slot is 16. The child of each requested block commits to its root.
    roots = {i: blocks[i].read_bytes()[116:148] for i in range(15, 21)}
    status = method("status", 2)
    local = frame(advertised[:4] + bytes(40) + roots[15] + u64(15) + u64(16))
    remote = b"\0" + frame(advertised + u64(1))
    forward = RANGE, interval(16, 5)
    payloads = method("execution_payload_envelopes_by_range"), frame(u64(16) + u64(4))
    terminal = ENVELOPES, frame(roots[20])
    reverse = HEAD, frame(roots[20] + u64(5))
    all_bids = ENVELOPES, frame(b"".join(roots[i] for i in range(16, 21)))

    def check(replies, data, *, selected=0, reverse=False, providers=False, error=None):
        steps = [(i, status, local, reply) for i, reply in enumerate(replies)] + data
        out.write_bytes(b"existing checkpoint")
        # Four candidates, plus one optional method-specific provider.
        with scripted_peers(peer, None, 4, steps) as (primary, extras):
            command = [*base, "--stream-socket", primary]
            for path in extras[:3]:
                command += ["--sync-peer", path]
            if reverse:
                command.append("--by-head")
            if providers:
                command += ["--range-peer", extras[3], "--envelope-peer", extras[3]]
            result = subprocess.run([*command, start], text=True, capture_output=True, timeout=60)
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        if error:
            require(result.returncode == 1 and not result.stdout and error in result.stderr and
                    out.read_bytes() == b"existing checkpoint", result)
            return
        require(result.returncode == 0 and f"exchanges {len(steps)} " in result.stdout and
                f"status_requests {len(replies)} selected_peer {selected}" in result.stdout.splitlines() and
                out.read_bytes() == (tmp / "prefix-20.ssz").read_bytes(), result)

    def transfer(i):
        return [(i, *forward, None), (i, *payloads, None), (i, *terminal, None)]

    check([None], transfer(0))
    # A complete frame followed by a partial second frame or a second Status
    # must not select a peer, even when the first frame is acceptable.
    check([remote + remote[:2], remote * 2, b"\3\0", None], transfer(3), selected=3)
    wrong_digest = b"\0" + frame(damaged(advertised, 0) + u64(1))
    too_late = b"\0" + frame(advertised + u64(21))
    check([wrong_digest, too_late, None], [(2, *reverse, None), (2, *all_bids, None)],
          selected=2, reverse=True)
    check([b"", None], [(1, *forward, b""), (4, *forward, None), (1, *payloads, None),
                        (1, *terminal, b""), (4, *terminal, None)], selected=1, providers=True)
    wrong_tip = b"\0" + frame(advertised[:44] + roots[19] + u64(20) + u64(1))
    check([remote[:-1], wrong_digest, wrong_tip, too_late], [], error="selected target")
    # A malformed Status length must fail before waiting for a Snappy body.
    check([b"\0\x54", b"\0\x5b", b"\0\x5d", b"\0\x5d"], [], error="wrong status length")
    # Discovering a conflicting slot-16 checkpoint requires signed replay.
    # Once selected, a failed peer must never trigger a second Status.
    conflict = b"\0" + frame(damaged(advertised, 4) + u64(1))
    check([b"", conflict], transfer(1), error="advertised finality")
    check([wrong_digest, None], [(1, *forward, b"\3\0")], error="peer returned error 3")
    absent = peer.with_name("absent")
    result = subprocess.run([*base, "--stream-socket", absent, "--sync-peer", peer, start],
                            text=True, capture_output=True, timeout=60)
    require(result.returncode == 0 and "status_requests 2 selected_peer 1" in result.stdout and
            out.read_bytes() == (tmp / "prefix-20.ssz").read_bytes(), result)

    remote_flags = ["--stream-socket", peer]
    extra = ["--sync-peer", absent]
    for flags, reason in ((extra, "--sync-peer requires"),
                          ([*remote_flags, "--serve-fd", "3", *extra], "--sync-peer requires"),
                          ([*remote_flags, "--sync-peer", peer], "duplicate sync peer path"),
                          ([*remote_flags, *extra, *extra], "duplicate sync peer path"),
                          ([*remote_flags, *extra, "--range-peer", absent], "duplicate range peer path"),
                          ([*remote_flags, "--sync-peer", "--by-head"], "invalid sync peer path"),
                          ([*remote_flags, *(extra * 8)], "too many sync peers")):
        result = subprocess.run([binary, *flags], text=True, capture_output=True, timeout=10)
        require(result.returncode == 1 and reason in result.stderr, result)
    print("Status selected one primary for signed range and ancestry replay, including method fallbacks")


def range_peers(client, peer, blocks, tmp, digest):
    """Check forward provider rotation and the exact suffix of each signed response."""
    binary = client.build / "range-sync"
    start, out = tmp / "prefix-15.ssz", tmp / "forward.ssz"
    root, post = client.roots[20]
    base = [binary, "--config", client.config, "--threads", "2", "--current-slot", "39",
            "--state-root", client.roots[15][1], "--target-slot", "20",
            "--target-root", root, "--target-state-root", post, "--out", out]
    prefix = b"\0" + bytes.fromhex(digest)
    raw = {i: blocks[i - 1].read_bytes() for i in range(16, 21)}
    chunks = {i: prefix + frame(block) for i, block in raw.items()}

    def check(steps, *, rejected=0, budget=None, error=None):
        out.write_bytes(b"existing checkpoint")
        with scripted_peers(peer, RANGE, 2, steps) as (primary, extras):
            command = [*base, "--stream-socket", primary, "--range-peer", extras[0],
                       "--range-peer", extras[1], "--envelope-peer", extras[1]]
            if budget:
                command += ["--max-buffered-bytes", str(budget)]
            result = subprocess.run([*command, start], text=True, capture_output=True, timeout=60)
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        if error:
            require(result.returncode == 1 and not result.stdout and error in result.stderr and
                    out.read_bytes() == b"existing checkpoint", result)
            return
        other = sum(n != 0 for n, _, _ in steps)
        counts = (f"range_requests {len(steps)} range_fallbacks {other} "
                  f"rejected_range_responses {rejected}")
        require(result.returncode == 0 and counts in result.stdout.splitlines() and
                "envelope_fallbacks 0" in result.stdout and
                out.read_bytes() == (tmp / "prefix-20.ssz").read_bytes(), result)

    full, suffix = interval(16, 5), interval(18, 3)
    pair = chunks[16] + chunks[17]
    check([(0, full, None)])
    check([(0, full, pair), (1, suffix, chunks[18] + chunks[19][:-1]), (2, suffix, None)], rejected=1)
    check([(0, full, b""), (1, full, pair), (2, suffix, b"\3\0"), (0, suffix, None)], rejected=1)
    unavailable = "required range block unavailable"
    check([(0, full, b""), (1, full, b""), (2, full, b"")], error=unavailable)
    check([(i, full, None) for i in range(3)], budget=sum(map(len, raw.values())) - 1, error=unavailable)
    check([(0, full, b""), (1, full, chunks[17])], error="disconnected range response")
    invalid = bytearray(raw[16])
    invalid[4] ^= 1  # Proposer signature with valid SSZ and framing.
    check([(0, full, b""), (1, full, prefix + frame(invalid))], error="signature")
    invalid = bytearray(raw[20])
    invalid[148] ^= 1  # Terminal block has the wrong post-state commitment.
    check([(0, full, pair + chunks[18] + chunks[19] + prefix + frame(invalid))], error="target mismatch")

    def reject(flags, paths, reason):
        cmd = [binary, *flags]
        for path in paths:
            cmd += ["--range-peer", path]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        require(result.returncode == 1 and reason in result.stderr, result)

    remote = ["--stream-socket", peer]
    extra = peer.with_name("extra")
    for flags in ([], ["--by-head", *remote], ["--serve-fd", "3", *remote]):
        reject(flags, [extra], "--range-peer requires")
    for paths in ([peer], [extra, extra / ".." / extra.name]):
        reject(remote, paths, "duplicate range peer path")
    for path in ("", ".", "--by-head", "x" * 128):
        reject(remote, [path], "invalid range peer path")
    reject(remote, [peer.with_name(f"extra-{i}") for i in range(8)], "too many range peers")
    print("Forward providers recovered sparse replies with bounded retries and preserved signed targets")


def envelope_peers(client, peer, blocks, tmp, digest):
    """Recover missing payloads on independent sockets with exact root subsets and a fixed byte cap."""
    binary = client.build / "range-sync"
    start, out = tmp / "prefix-15.ssz", tmp / "envelopes.ssz"
    root, post = client.roots[20]
    base = [binary, "--config", client.config, "--threads", "2", "--current-slot", "39",
            "--state-root", client.roots[15][1], "--target-slot", "20",
            "--target-root", root, "--target-state-root", post, "--out", out]
    raw = {i: (client.config.parent / f"envelopes/{i}.ssz").read_bytes() for i in range(16, 22)}
    prefix = b"\0" + bytes.fromhex(digest)
    replies = {i: prefix + frame(data) for i, data in raw.items()}
    budget = sum(blocks[i - 1].stat().st_size + len(raw[i]) for i in range(16, 21))

    def request(*slots):
        # The parent field of the signed child authenticates each requested root.
        return frame(b"".join(blocks[i].read_bytes()[116:148] for i in slots))

    def check(steps, *, reverse=True, rejected=0, disconnected=False, cap=budget, error=None):
        out.write_bytes(b"existing checkpoint")
        with scripted_peers(peer, ENVELOPES, 2, steps) as (primary, extras):
            command = [*base, "--stream-socket", primary, "--max-buffered-bytes", str(cap)]
            if reverse:
                command += ["--by-head", "--head-peer", extras[0]]
            if disconnected:
                command += ["--envelope-peer", primary.with_name("absent")]
            for path in extras:
                command += ["--envelope-peer", path]
            result = subprocess.run([*command, start], text=True, capture_output=True, timeout=60)
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        if error:
            require(result.returncode == 1 and not result.stdout and error in result.stderr and
                    out.read_bytes() == b"existing checkpoint", result)
            return
        requests = len(steps) + int(disconnected) + int(not reverse)
        fallbacks = requests - 1 - int(not reverse)
        counts = (f"envelope_requests {requests} envelope_fallbacks {fallbacks} "
                  f"rejected_envelope_responses {rejected}")
        require(result.returncode == 0 and counts in result.stdout.splitlines() and
                f"peak_buffered_bytes {budget}\n" in result.stdout and
                out.read_bytes() == (tmp / "prefix-20.ssz").read_bytes(), result)

    full, tip = request(16, 17, 18, 19, 20), request(20)
    check([(0, full, None)])
    # Forward sync already received the four parents by range. Even after a
    # socket failure and ResourceUnavailable, request only the terminal root.
    check([(0, tip, b""), (1, tip, b"\3\0"), (2, tip, None)],
          reverse=False, disconnected=True, rejected=2)
    check([(0, full, replies[20] + replies[16]), (1, request(17, 18, 19), replies[18]),
           (2, request(17, 19), None)])
    # A valid prefix must disappear on a reset, duplicate, wrong root or context.
    check([(0, full, replies[16] + replies[17][:-1]), (1, full, replies[16] * 2),
           (2, full, None)], rejected=2)
    check([(0, full, replies[16] + replies[21]), (1, full, b"\0" * 5 + frame(raw[17])),
           (2, full, None)], rejected=2)
    unavailable = "required range envelope unavailable"
    check([(0, full, b""), (1, full, b""), (2, full, b"")], error=unavailable)
    check([(0, full, replies[20]), (1, request(16, 17, 18, 19), None),
           (2, request(16, 17, 18, 19), None)], cap=budget - 1, error=unavailable)
    invalid = bytearray(raw[20])
    invalid[4] ^= 1  # Valid SSZ and checksum, invalid builder signature.
    check([(0, tip, b""), (1, tip, prefix + frame(invalid))], reverse=False, error="signature")

    def reject(flags, paths, reason):
        cmd = [binary, *flags]
        for path in paths:
            cmd += ["--envelope-peer", path]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        require(result.returncode == 1 and reason in result.stderr, result)

    remote = ["--stream-socket", peer]
    extra = peer.with_name("extra")
    for flags in ([], ["--serve-fd", "3", *remote]):
        reject(flags, [extra], "--envelope-peer requires")
    for paths in ([peer], [extra, extra / ".." / extra.name]):
        reject(remote, paths, "duplicate envelope peer path")
    for path in ("", ".", "--by-head", "x" * 128):
        reject(remote, [path], "invalid envelope peer path")
    reject(remote, [peer.with_name(f"extra-{i}") for i in range(8)], "too many envelope peers")
    print("Gloas envelope peers preserved exact signed roots, byte limits and terminal verification")


def clocked_fulu(client, data, genesis, blocks, tmp, fulu, gloas, ahead):
    """The negotiation clock changes Status, never the signed tip or its block contexts."""
    tip, state = client.roots[15]
    cli, source = archive(client.build, data, genesis, client.roots[0][1], tip, blocks[:15],
                          tmp / "fulu")
    try:
        with serve([*cli, "--current-slot", "14"], genesis, source, light=False):
            raise ValueError("started an archive with a clock behind its tip")
    except RuntimeError as error:
        require("current slot precedes archive head" in str(error), str(error))

    clock = ["--current-slot", "39"]
    with serve([*cli, *clock], genesis, source, light=False) as path:
        status = method("status", 2)
        peer = ahead + u64(1)
        require(not query(path, status, bytes.fromhex(fulu) + peer[4:]),
                "accepted the archive tip digest instead of the clock digest")
        require(not query(path, status, ahead[:-8] + u64(40) + u64(1)), "accepted a future peer")
        root = bytes.fromhex(tip[2:])
        expected = bytes.fromhex(gloas) + bytes(40) + root + u64(15) + u64(1)
        require(query(path, status, peer) == b"\0" + frame(expected), "wrong clocked archive Status")
        forward = query(path, method("beacon_blocks_by_range", 2), u64(14) + u64(2) + u64(1))
        reverse = query(path, HEAD, root + u64(2))
        pair = [blocks[i-1].read_bytes() for i in (14, 15)]
        require(unpack(forward, fulu, fulu) == pair and unpack(reverse, fulu, fulu) == pair[::-1],
                "wrong historical Fulu responses")
        expected = (tmp / "prefix-15.ssz").read_bytes()
        for mode, flags in (("forward", []), ("reverse", ["--by-head"])):
            out = tmp / f"fulu-{mode}.ssz"
            cmd = [*cli, *clock, "--stream-socket", path, "--target-slot", "15",
                   "--target-state-root", state, *flags, "--out", out, genesis]
            report = subprocess.check_output(cmd, text=True, timeout=60)
            require(report.splitlines()[:4] ==
                    ["slot 15", f"block_root {tip}", f"state_root {state}",
                     "blocks 15 envelopes 0 engine unchecked"], report)
            require(out.read_bytes() == expected, f"different {mode} Fulu checkpoint")
    print("Fulu archive at 15 negotiated Gloas at 39 and matched both replay directions")


def devnet(build, data, tmp, libp2p, native_libp2p=None):
    trusted = "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"
    head = "0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e"
    target = "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"
    fork_root = "0x7090d01c36bafbe206267be60152c7f3f20d1aced707edc7259916ee346eed1c"
    fulu, gloas = "b11e37f7", "637c25d2"
    state = data / "states/start.ssz"
    blocks = sorted((data / "blocks").glob("*.ssz"))
    payloads = ["--payload-dir", data / "envelopes"]
    cli, source = archive(build, data, state, trusted, head, blocks, tmp / "all", *payloads)
    client = CheckHeads(build, data, state, source)
    anchor = bytes.fromhex(client.roots[0][0][2:])
    root18 = blocks[18].read_bytes()[116:148]  # signed block 19's parent
    by_head = root18 + u64(5)
    status = bytes.fromhex(gloas) + bytes(40) + anchor + u64(0)
    advertised = (bytes.fromhex(gloas + fork_root[2:]) + u64(2) + bytes.fromhex(head[2:]) + u64(39))
    request = [*cli, "--target-slot", "39", "--target-state-root", target, "--out", tmp / "result"]
    for invalid, error in ((["--archive-light"], "requires --serve-fd"),
                           (["--current-slot", "39"], "--current-slot requires --stream-socket or --serve-fd"),
                           (["--archive-light", "--archive-light"], "duplicate option")):
        rejected = subprocess.run([*request, *invalid, state, source], text=True, capture_output=True, timeout=15)
        require(rejected.returncode == 1 and error in rejected.stderr and not (tmp / "result").exists(),
                "incorrect client option handling")
    expected_state = (data / "states/before.ssz").read_bytes()

    def sync(*inputs):
        subprocess.run([*request, *inputs], check=True, timeout=60, stdout=subprocess.PIPE)
        require((tmp / "result").read_bytes() == expected_state, "changed synchronized state")
        (tmp / "result").unlink()

    sync(state, source)
    for enabled in (False, True):
        with serve(cli, state, source, light=enabled) as path:
            handshake_tests(path)
            control(path)
            archive_requests(path, root18, status, advertised)
            # When the optional methods are disabled, reject all four on
            # this stream before accepting the baseline descending request.
            fallback = () if enabled else (BOOT, PERIODS, FINAL, OPT)
            wire = query(path, HEAD, by_head, fallback=fallback)
            reply = unpack(wire, gloas, gloas, gloas, fulu, fulu)
            require(reply == [blocks[i-1].read_bytes() for i in (18, 17, 16, 15, 14)],
                    "wrong descending block sequence")
            require(not query(path, HEAD, bytes(32) + u64(5)), "unknown head returned data")
            if enabled:
                gloas_prefix(client, path, state, blocks, tmp)
                sync_peers(client, path, blocks, tmp, advertised)
                head_peers(client, path, blocks, tmp, gloas)
                range_peers(client, path, blocks, tmp, gloas)
                envelope_peers(client, path, blocks, tmp, gloas)
                invalid_request(path, BOOT, bytes(31))
                invalid_request(path, PERIODS, bytes(16))
                invalid_request(path, FINAL, b"bad")
                invalid_request(path, OPT, b"bad")
                require(query(path, BOOT, bytes(32)) == b"\3\0", "missing bootstrap error")
                require(not query(path, PERIODS, u64(1) + u64(128)), "unexpected period")
                boot, = unpack(query(path, BOOT, bytes.fromhex(fork_root[2:])), gloas)
                require(boot[:8] == u64(16), "wrong finalized bootstrap")
                seed, = unpack(query(path, BOOT, anchor), fulu)
                client.remember(0, seed)
                client.remember(16, boot, gloas=True)
                for method_id in (FINAL, OPT):
                    update, = unpack(query(path, method_id), gloas)
                    require(update[:8] == u64(38) and update[-8:] == u64(39), "wrong latest slots")
                client.remember(38, update, gloas=True)
                direct = client.run(path, 0, 39, expected=(16, 38))
                client.run(path, 0, 39, "finality", expected=(16, 38))
                client.run(path, 0, 39, "optimistic", expected=(0, 38))
                client.run(path, 16, 39, "bootstrap", expected=(16, 16))
                client.run(path, None, 39, "bootstrap", error="light peer returned error 3")
                client.run(path, 16, 15, "bootstrap", error="bootstrap is in the future")
                # An explicit range must return every requested period.
                client.run(path, 0, 39, "updates:1:1", error="wrong light client update count")
                client.run(path, 0, 39, "updates:0:2", error="wrong light client update count")
                if libp2p:
                    bridge_test(libp2p, path, client, direct)
                if native_libp2p:
                    # The signed slot-1 block independently commits to the
                    # genesis block root used in both Status and Bootstrap.
                    first = blocks[0].read_bytes()
                    require(first[100:108] == u64(1) and first[116:148] == anchor,
                            "wrong devnet genesis block commitment")
                    bridge_test(native_libp2p, path, client, direct, digest=gloas)
                    native_directory(native_libp2p, path, client, state, tmp, fulu, gloas)
            else:
                client.run(path, 0, 39, "bootstrap", error="no mutual multistream protocol")
            # A stock range client still completes status and all ordinary
            # block and envelope queries, also after malformed light requests.
            sync("--stream-socket", path, state)
    clocked_fulu(client, data, state, blocks, tmp, fulu, gloas, advertised)
    cli, source = archive(build, data, state, trusted, fork_root, blocks[:16], tmp / "fork", *payloads)
    with serve(cli, state, source) as path:
        for method_id in (FINAL, OPT):
            update, = unpack(query(path, method_id), fulu)
            offset = int.from_bytes(update[:4], "little")
            require(update[offset-8:offset+8] == u64(16) + u64(15), "wrong Fulu attestation at fork")
        client.remember(15, update)
        actions = "finality", "optimistic"
        direct = client.run(path, 0, 16, *actions, expected=(0, 15), timeout=5000)
        # The committee signs in Gloas, but both responses require a Fulu
        # context because the attested header was created in the previous fork.
        network = client.config, client.genesis, client.roots[0][0], 16
        light_script(build, network,
                     [(0, BOOT, frame(anchor), None), (0, FINAL, b"", b""), (1, FINAL, b"", None),
                      (0, OPT, b"", b"\3\0"), (1, OPT, b"", None)],
                     direct, peer=path, actions=actions, extras=1)
        client.run(path, 0, 15, "optimistic", error="invalid update slots")
    print("Range peer passed Ping, Metadata v2/v3, Goodbye, fallback, descending blocks and Fulu to Gloas sync")


def prysm_test(executable, peer, client, expected, direct):
    """Decode all C++ frames with Prysm, then reverse direction with Prysm-generated frames."""
    with tempfile.TemporaryDirectory(dir="/tmp") as raw:
        tmp = Path(raw)
        trusted = client.roots[72][0]
        check = subprocess.run([executable, peer, trusted, tmp], text=True, capture_output=True, timeout=50)
        require(check.returncode == 0 and check.stdout.splitlines() == expected, check)
        frames = [(tmp / f"{i}.ssz_snappy").read_bytes() for i in range(5)]
        # The bootstrap covers period 1, so the automatic sync requests only
        # the second of the two full updates that Prysm decoded.
        steps = [Exchange(BOOT, frame(bytes.fromhex(trusted[2:])), frames[0]),
                 Exchange(PERIODS, frame(u64(1) * 2), frames[2]),
                 Exchange(FINAL, b"", frames[3]), Exchange(OPT, b"", frames[4])]
        require(any(IDENTIFIER + b"\x00" in step.response for step in steps),
                "expected at least one compressed Prysm chunk")
        path = tmp / "peer"
        result = invoke(path, [client.build / "light", "--stream-socket", path, client.config,
                               client.genesis, trusted, "89"], steps)
        require(result.returncode == 0 and not result.stderr and result.stdout.splitlines() == direct, result)
    print("Prysm verified five C++ SSZ replies and C++ verified both heads on Prysm frames")


def light_script(build, network, steps, expected=None, *, peer=None, actions=(), error=None,
                 extras=2, cap=None):
    """Check every socket, protocol and complete request, including failed attempts."""
    with scripted_peers(peer, None, extras, steps) as (primary, paths):
        options = [v for p in paths for v in ("--light-peer", p)]
        if cap is not None:
            options.extend(["--max-bytes", str(cap)])
        result = light(build, primary, *network, *actions, options=options, error=error)
        require(result == expected, f"unexpected light client heads {result}")


def damaged(raw, offset):
    data = bytearray(raw)
    data[offset] ^= 1
    return bytes(data)


def light_peers(client, peer, direct, boot, updates, final, optimistic, early, late):
    """Use the same verified Fulu archive for the primary and each extra socket."""
    build, root = client.build, client.roots[72][0]
    network = client.config, client.genesis, root, 89
    bootstrap = frame(bytes.fromhex(root[2:]))
    page = frame(u64(1) * 2)
    seed, periods = (0, BOOT, bootstrap, None), (0, PERIODS, page, None)
    last, newest = (0, FINAL, b"", None), (0, OPT, b"", None)
    complete = [seed, periods, last, newest]
    cap = sum(map(len, (boot, updates[1], final, optimistic)))
    unavailable = "required light client response unavailable"

    def packet(data, digest=late):
        return b"\0" + bytes.fromhex(digest) + frame(data)

    def run(steps, **kw):
        light_script(build, network, steps, None if "error" in kw else direct, peer=peer, **kw)

    run(complete, cap=cap)
    run(complete, extras=0, cap=cap)
    run(complete, extras=0, cap=cap-1, error="invalid payload length")
    run([(i, BOOT, bootstrap, b"") for i in range(7)] + [(7, BOOT, bootstrap, None)] + complete[1:],
        extras=7, cap=cap)
    run(complete, cap=cap-1, error="invalid payload length")
    run([seed], cap=len(boot), error="light byte limit exceeded")
    # All four methods restart on the primary. An interrupted final frame
    # charges a complete preceding update, even though it must be fetched again.
    run([(0, BOOT, bootstrap, b""), (1, BOOT, bootstrap, b"\3\0"), (2, BOOT, bootstrap, None),
         (0, PERIODS, page, packet(updates[1])[:-1]), (1, PERIODS, page, b"\2\0"),
         (2, PERIODS, page, None), (0, FINAL, b"", b"\0"), (1, FINAL, b"", None),
         (0, OPT, b"", packet(optimistic) + b"\0"), (1, OPT, b"", None)],
        cap=cap + len(optimistic))
    for idx, (_, method_id, request, _) in enumerate(complete):
        run(complete[:idx] + [(n, method_id, request, reply)
                              for n, reply in enumerate((b"", b"\3\0", b"\0"))], error=unavailable)

    # A complete response failing any of these checks is terminal, even
    # on the first fallback with one untried healthy provider still present.
    def fatal(index, payload, reason):
        _, method_id, request, _ = complete[index]
        run(complete[:index] + [(0, method_id, request, b""), (1, method_id, request, payload)],
            error=reason)

    def offset(raw):
        return int.from_bytes(raw[:4], "little")

    different = query(peer, BOOT, bytes.fromhex(client.roots[0][0][2:]))
    require(different.startswith(b"\0"), "no earlier trusted bootstrap")
    fatal(0, different, "wrong bootstrap root")
    fatal(0, packet(damaged(boot, offset(boot)-1)), "invalid bootstrap committee proof")
    fatal(1, packet(updates[1], early), "wrong response epoch")
    fatal(1, packet(updates[0], early), "unexpected sync committee period")
    fatal(1, packet(updates[1]) * 2, "too many responses")
    fatal(2, packet(damaged(final, offset(final)-109)), "invalid finality branch")
    fatal(3, packet(final), "invalid payload length")
    fatal(3, damaged(packet(optimistic), -1), "bad Snappy chunk")
    # The trusted clock must hold even if the alternate serves an otherwise
    # well-formed bootstrap or signed update from the next slot.
    for now, steps, error in (
            (71, [(0, BOOT, bootstrap, b""), (1, BOOT, bootstrap, None)], "bootstrap is in the future"),
            (88, [seed, (0, PERIODS, page, b""), (1, PERIODS, page, None)], "invalid update slots")):
        light_script(build, (*network[:3], now), steps, peer=peer, error=error)
    for index, raw in enumerate((updates[1], final, optimistic), 1):
        # The signature ends immediately before the uint64 signature slot.
        forged = packet(damaged(raw, offset(raw)-9))
        fatal(index, forged, "bad sync committee signature")
        fatal(index, forged + b"\0", "bad sync committee signature")

    # The official collection lacks sufficient period-zero participation
    # to learn the next committee. Another provider cannot supply that trust.
    genesis = client.config, client.genesis, client.roots[0][0], 89
    light_script(build, genesis,
                 [(0, BOOT, frame(bytes.fromhex(genesis[2][2:])), None),
                  (0, PERIODS, frame(u64(0) + u64(2)), packet(updates[0], early)),
                  (1, PERIODS, page, None)], error="unknown signing committee", peer=peer)

    # Reject malformed plans before connecting to any socket.
    with scripted_peers(peer, None, 1, []) as (primary, paths):
        extra = paths[0]
        cases = [(["--light-peer", primary], "duplicate light peer path"),
                 (["--light-peer", extra, "--light-peer", extra.parent / "x/../peer-1"],
                  "duplicate light peer path"),
                 ([arg for i in range(8) for arg in ("--light-peer", str(i))], "too many light peers"),
                 (["--timeout-ms", "2", "--timeout-ms", "3"], "duplicate stream timeout"),
                 (["--max-bytes", "1", "--max-bytes", "2"], "duplicate light byte limit")]
        for bad in ("", ".", "x"*128, "--timeout-ms"):
            cases.append((["--light-peer", bad], "invalid light peer path"))
        for bad in ("0", "-1", "1x", str((64 << 20)+1)):
            cases.append((["--max-bytes", bad], "invalid light byte limit"))
        for options, error in cases:
            light(build, primary, *network, options=options, error=error)
        for action in ("updates:0:0", "updates:0:129", f"updates:{2**64 - 1}:2"):
            light(build, primary, *network, action, options=["--light-peer", extra],
                  error="invalid light client range")

    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        before = client.run(peer, 72, 89, "bootstrap", expected=(72, 72))
        for name, step in (("na", Exchange(BOOT, bootstrap, b"", selection=token("na"))),
                           ("stall", Exchange(BOOT, bootstrap, b"", stall=True))):
            path = Path(tmp) / name
            cmd = [build / "light", "--stream-socket", path, "--timeout-ms", "1000",
                   "--light-peer", peer, *network[:3], "89", "bootstrap"]
            result = invoke(path, cmd, [step])
            require(result.returncode == 0 and not result.stderr and result.stdout.splitlines() == before,
                    result)
        require(light(build, Path(tmp) / "absent", *network, options=["--light-peer", peer]) == direct,
                "unreachable primary changed light client heads")
    print("Fulu archive checked four-method failover, deadline, anchor, signature and byte limits")


def committee_handoff(build, minimal):
    """Replay two consecutive periods from the official high-participation Fulu sync test."""
    from branch_slashing_gossip import pinned, uncompressed

    base = minimal / "fulu/light_client/sync/pyspec_tests/light_client_sync"
    paths = [base / f for f in ("config.yaml", "meta.yaml", "steps.yaml", "bootstrap.ssz_snappy")]
    paths.extend(next(base.glob(f"update_0x{x}*_sf.ssz_snappy")) for x in ("d118", "94c8"))
    require(pinned(paths, base) == "9452c89c33c41a72c76b0cfd29849fd7c0267645dd0d262308fdb7cc219b6435",
            "unexpected Fulu committee fixtures")
    boot, first, second = [uncompressed(p.read_bytes()) for p in paths[3:]]

    def quoted(text, name):
        return text.split(name + ": '", 1)[1].split("'", 1)[0]

    meta = paths[1].read_text()
    earlier, checks = paths[2].read_text().split("- process_update:")[1:3]
    genesis = quoted(meta, "genesis_validators_root")
    trusted = quoted(meta, "trusted_block_root")
    early = quoted(earlier, "update_fork_digest")
    late = quoted(checks, "update_fork_digest")
    network = paths[0], genesis, trusted, 89

    # The second step commits to the heads. Recover their state roots
    # from the attested and finalized BeaconBlockHeader values in the SSZ.
    attested = int.from_bytes(second[:4], "little")
    committee_end = 4 + (32 + 1)*48 + 6*32
    finalized = int.from_bytes(second[committee_end:committee_end+4], "little")
    expected = []
    for kind, slot, at in (("finalized", 72, finalized), ("optimistic", 88, attested)):
        check = checks.split(kind + "_header:")[1]
        root, execution = quoted(check, "beacon_root"), quoted(check, "execution_root")
        require(second[at:at+8] == u64(slot), "wrong sync fixture header slot")
        state = "0x" + second[at+48:at+80].hex()
        expected.append(f"{kind} slot {slot} block_root {root} state_root {state} execution_root {execution}")

    def packet(data, digest=late):
        return b"\0" + bytes.fromhex(digest[2:]) + frame(data)

    # Project the signed second update onto the two short wire schemas.
    # Keep the original aggregate and signature slot, changing only SSZ offsets.
    def offset(n):
        return n.to_bytes(4, "little")

    att = second[attested:finalized]
    proof = second[committee_end+4:attested]
    signature = proof[-(4+96+8):]
    final = offset(8+len(proof)) + offset(8+len(proof)+len(att)) + proof + second[attested:]
    opt = offset(4+len(signature)) + signature + att
    start = (0, BOOT, frame(bytes.fromhex(trusted[2:])), packet(boot, quoted(meta, "bootstrap_fork_digest")))
    page, tail = frame(u64(0) + u64(2)), frame(u64(1) * 2)
    a, b = packet(first, early), packet(second)
    complete = (0, PERIODS, page, a+b)
    latest = [(0, FINAL, b"", packet(final)), (0, OPT, b"", packet(opt))]
    missing = "required light client response unavailable"
    budget = len(boot) + len(first) + len(second)

    def run(steps, *, automatic=False, error=None, **kwargs):
        actions = () if automatic else ("updates:0:2",)
        light_script(build, network, [start, *steps], None if error else expected,
                     actions=actions, error=error, **kwargs)

    run([complete], extras=0)
    run([(0, PERIODS, page, a)], extras=0, error="wrong light client update count")
    short = [(0, PERIODS, page, a), (1, PERIODS, tail, b)]
    run(short, cap=budget)
    run([*short, *latest], automatic=True)
    # A new missing period renews the attempt limit and wraps to the primary.
    run([(0, PERIODS, page, b""), (1, PERIODS, page, a),
         (2, PERIODS, tail, b"\3\0"), (0, PERIODS, tail, b)])
    run([(0, PERIODS, page, a)] + [(i, PERIODS, tail, b"") for i in (1, 2, 0)], error=missing)
    run([(0, PERIODS, page, b)], error="wrong light client update period")
    run([(0, PERIODS, page, a), (1, PERIODS, tail, a)], error="unexpected sync committee period")
    # Lost suffixes flush the whole attempt, including already decoded
    # committees. Repeat the exact original request, with no byte refund.
    broken = [(0, PERIODS, page, a+b[:-1]), (1, PERIODS, page, a+b)]
    run(broken, cap=budget+len(first))
    run(broken, cap=budget+len(first)-1, error="invalid payload length")
    run([(0, PERIODS, page, a+b"\3\0"), (1, PERIODS, page, a+b)])
    run([(0, PERIODS, page, a+b+b"\0"), (1, PERIODS, page, a+b)], cap=budget+len(first)+len(second))
    forged = packet(damaged(first, int.from_bytes(first[:4], "little")-9), early)
    run([(0, PERIODS, page, forged+b[:-1])], error="bad sync committee signature")
    run([(0, PERIODS, page, forged)], error="bad sync committee signature")
    print("Fulu sync verified signed committee handoff, short-page rotation and rollback after truncation")


def upstream(build, minimal, tmp, prysm=None):
    folder = minimal / "fulu/light_client/data_collection/pyspec_tests/light_client_data_collection"
    trusted = "0x3b0408f6e87fe0b77962776a90450adaab24e4ed51f4f42d7348dc7833d76b1c"
    head = "0x9448b75bbbfca498d502761c9679e4c76dddeea306ad4e8eb7aff16b97240374"
    state = folder / "initial_state.ssz_snappy"
    slots = (1, 3, 7, 13, *range(24, 40), *range(50, 64), *range(65, 90))
    blocks = [next(folder.glob(f"block_{slot}_*.ssz_snappy")) for slot in slots]
    # The initial vector is Snappy-compressed. Read the genesis validators
    # root from the independently replayed, uncompressed final state.
    post = tmp / "vectors.ssz"
    cli, source = archive(build, folder, state, trusted, head, blocks, tmp / "vectors", "--out", post)
    client = CheckHeads(build, folder, post, source)
    root72 = bytes.fromhex(client.roots[72][0][2:])
    with serve(cli, state, source) as path:
        # Each context includes the scheduled blob parameters at the attested epoch.
        early, late = "a387456f", "bf078a80"
        updates = unpack(query(path, PERIODS, u64(0) + u64(128)), early, late)
        require(unpack(query(path, PERIODS, u64(1) + u64(1)), late) == updates[1:], "wrong period")
        boot, = unpack(query(path, BOOT, root72), late)
        final, = unpack(query(path, FINAL), late)
        optimistic, = unpack(query(path, OPT), late)
        # SHA-256 of the official Snappy-decoded bootstrap_72, update_13,
        # update_88, finality_update_88 and optimistic_update_88 respectively.
        expected = [
            "9fb37c282683a872efbc503729922a5be2c32f4e541dbbf6899ed86732b6c8a9",
            "ec1861f611bbc8e3414271372e2b96f26441f3bde3cbfc6e1828ba65c64052de",
            "d6cf21c57fd8272b83af0aaadbaddec5fcea1dd2fc289fc3ab7dce77cc403870",
            "8ad36ec3139ba221ebf26216e6ace91e496ba2ead0ea939023c7f9bb6a0bd905",
            "7987680ae45fc605243a015588c72c4c4795123f3e768708e83202d6a939e853"
        ]
        require([sha256(data).hexdigest() for data in (boot, *updates, final, optimistic)] == expected,
                "light responses differ from upstream SSZ")
        client.remember(72, boot)
        client.remember(88, optimistic)
        direct = client.run(path, 72, 89, expected=(72, 88))
        explicit = client.run(path, 72, 89, "updates:1:1", expected=(72, 88))
        require(direct == explicit, "unexpected Fulu light heads")
        light_peers(client, path, direct, boot, updates, final, optimistic, early, late)
        if prysm:
            prysm_test(prysm, path, client, expected, direct)
        client.run(path, 72, 89, "updates:2:1", error="wrong light client update count")
    # Use a real listening socket and check the accept queue to distinguish
    # a local rejection from a failed attempt to negotiate an Izar request.
    config = minimal / "izar/sanity/slots/pyspec_tests/slots_1/config.yaml"
    with tempfile.TemporaryDirectory(dir="/tmp") as directory, socket.socket(socket.AF_UNIX) as listener:
        path = Path(directory) / "unused"
        listener.bind(str(path))
        listener.listen(1)
        light(build, path, config, client.genesis, head, 89, "bootstrap", error="Izar", timeout=500)
        light(build, path.parent / "absent", config, client.genesis, head, 89, "bootstrap",
              error="Izar", timeout=500, options=["--light-peer", path])
        require(not select([listener], [], [], 0)[0], "light client contacted an Izar peer")
    print("Range peer matched all four methods and two Fulu periods against upstream SSZ")


def orb(build, cache, tmp):
    from orb_missed_anchor import HEAD as head, ROOTS, STATE, STATE_130, STATE_SHA, check_archive

    state = cache / "cl/genesis.ssz"
    files = {s: cache / f"blocks/{s}.ssz" for s in SLOTS if s <= 135}
    cli, source = archive(build, cache / "cl", state, GENESIS, head, list(files.values()),
                          tmp / "orb", "--payload-dir", cache / "envelopes")
    try:
        with serve(cli, state, source):
            raise ValueError("enabled light client protocols on Izar")
    except RuntimeError as error:
        require("Izar has no sync committees" in str(error), str(error))
    with serve(cli, state, source, light=False) as path:
        control(path)
        wire = query(path, HEAD, bytes.fromhex(head[2:]) + u64(5), fallback=(BOOT, PERIODS, FINAL, OPT))
        prefix = bytes.fromhex("008f08b7c1")
        expected = b"".join(prefix + frame(files[i].read_bytes()) for i in (135, 134, 133, 130, 129))
        require(wire == expected, "wrong Orb descending block frames")
        start, out, archive_dir = tmp / "orb130.ssz", tmp / "orb135.ssz", tmp / "orb135"
        common = [build / "range-sync", "--config", cache / "cl/config.yaml", "--threads", "2"]
        report = subprocess.check_output([*common, "--stream-socket", path, "--current-slot", "135",
                                          "--state-root", GENESIS, "--target-slot", "130",
                                          "--target-root", ROOTS[130], "--target-state-root", STATE_130,
                                          "--out", start, state], text=True, timeout=120)
        require("envelope_requests" not in report and "range_requests" not in report,
                "changed single-peer report")

        def request(*slots):
            return frame(b"".join(bytes.fromhex(ROOTS[i][2:]) for i in slots))

        # The child at 133 needs the pending anchor at 130. The next child
        # skips bid 133. Resolve the terminal first, then the pending anchor.
        tip = prefix + frame((cache / "envelopes/135.ssz").read_bytes())
        anchor = prefix + frame((cache / "envelopes/130.ssz").read_bytes())
        steps = [(0, request(130, 134, 135), tip), (1, request(130, 134), anchor),
                 (2, request(134), None)]
        with scripted_peers(path, ENVELOPES, 2, steps) as (primary, extras):
            report = subprocess.check_output([*common, "--stream-socket", primary, "--by-head",
                                              "--envelope-peer", extras[0], "--envelope-peer", extras[1],
                                              "--state-root", STATE_130, "--target-slot", "135",
                                              "--target-root", head, "--target-state-root", STATE,
                                              "--out", out, "--archive-dir", archive_dir, start],
                                             text=True, timeout=60)
        require("envelope_requests 3 envelope_fallbacks 2 rejected_envelope_responses 0" in
                report.splitlines() and sha256(out.read_bytes()).hexdigest() == STATE_SHA, report)
        check_archive(archive_dir, cache)
        # Clean empty replies may advance the search past missed slots, never
        # the trusted state. A short reply after the gap leaves slot 134 open.
        a, b, c, d = interval(131, 2), interval(133, 2), interval(134, 1), interval(135, 1)
        block133 = prefix + frame(files[133].read_bytes())
        steps = [(0, a, b""), (1, a, b"\3\0"), (2, a, b""), (0, b, block133),
                 (1, c, None), (0, d, b""), (1, d, None)]
        out.unlink()
        with scripted_peers(path, RANGE, 2, steps) as (primary, extras):
            report = subprocess.check_output([*common, "--stream-socket", primary,
                                              "--range-peer", extras[0], "--range-peer", extras[1],
                                              "--slots-per-request", "2", "--state-root", STATE_130,
                                              "--target-slot", "135", "--target-root", head,
                                              "--target-state-root", STATE, "--out", out, start],
                                             text=True, timeout=60)
        require("range_requests 7 range_fallbacks 4 rejected_range_responses 1" in report.splitlines()
                and sha256(out.read_bytes()).hexdigest() == STATE_SHA, report)
        # The same gap with *only* errors cannot advance the cursor at all.
        with scripted_peers(path, RANGE, 2, [(i, a, b"\3\0") for i in range(3)]) as (primary, extras):
            result = subprocess.run([*common, "--stream-socket", primary,
                                     "--range-peer", extras[0], "--range-peer", extras[1],
                                     "--slots-per-request", "2", "--state-root", STATE_130,
                                     "--target-slot", "135", "--target-root", head,
                                     "--target-state-root", STATE, "--out", out, start],
                                    text=True, capture_output=True, timeout=60)
        require(result.returncode == 1 and "required range block unavailable" in result.stderr and
                not result.stdout and sha256(out.read_bytes()).hexdigest() == STATE_SHA, result)
    print("Izar rejected light requests and verified block and envelope failover across two misses and skipped bid 133")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("minimal", type=Path)
    parser.add_argument("--prysm", type=Path, help="check both directions with the Prysm codec")
    parser.add_argument("--libp2p", type=Path, help="also verify light sync over the loopback Go bridge")
    parser.add_argument("--native-libp2p", type=Path, help="verify the native C++ dialer against go-libp2p")
    parser.add_argument("--cache", type=Path, help="optional public Orb archive inputs through slot 135")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        devnet(args.build, args.devnet, Path(root), args.libp2p, args.native_libp2p)
        upstream(args.build, args.minimal, Path(root), args.prysm)
        committee_handoff(args.build, args.minimal)
        if args.cache:
            orb(args.build, args.cache, Path(root))
