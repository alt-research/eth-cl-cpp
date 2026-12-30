#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Negotiate archive control, historical light client and block requests on private Unix streams."""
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
    envelopes = method("execution_payload_envelopes_by_root")
    invalid_request(path, envelopes, root[:-1])
    invalid_request(path, method("execution_payload_envelopes_by_range"), u64(18) + u64(0))
    require(query(path, envelopes, bytes(32)) == b"", "unknown payload root returned data")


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
                require(not number or proto == protocol, "unexpected request to fallback peer")
                if proto == protocol:
                    index = len(seen)
                    seen.append((number, raw))
                    require(index < len(steps) and steps[index][:2] == (number, raw),
                            f"unexpected provider or frame at request {index + 1}")
                    reply = steps[index][2]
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


def light(build, path, config, genesis, trusted, now, *actions, error=None, timeout=None):
    cmd = [build / "light", "--stream-socket", path]
    if timeout:
        cmd.extend(["--timeout-ms", str(timeout)])
    cmd.extend([config, genesis, trusted, str(now), *actions])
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


def bridge_test(executable, peer, client, direct):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        path = Path(tmp) / "client"
        cmd = [executable, path, peer, "--request-hashes"]
        with process(cmd, Path(tmp) / "bridge.log") as (ready, bridge):
            require(ready == "ready tcp /noise /yamux/1.0.0", ready)
            result = client.run(path, 0, 39, expected=(16, 38), timeout=10000)
            require(result == direct, "different light heads over libp2p")
            requests = [(BOOT, frame(bytes.fromhex(client.roots[0][0][2:]))),
                        (PERIODS, frame(u64(0) + u64(1))), (FINAL, b""), (OPT, b"")]
            trace = b""
            while trace.count(b"\n") < len(requests):
                require(select([bridge.stdout], [], [], 5)[0], "missing libp2p stream")
                chunk = os.read(bridge.stdout.fileno(), 4096)
                require(chunk, "libp2p bridge exited early")
                trace += chunk
            expected = [f"{n} {method[1:-1].decode()} {sha256(body).hexdigest()}"
                        for n, (method, body) in enumerate(requests, 1)]
            require(trace.decode().splitlines() == expected, f"unexpected libp2p requests {trace!r}")
    print("Light client verified all four requests over loopback libp2p TCP, Noise and Yamux")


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


def devnet(build, data, tmp, libp2p):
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
                head_peers(client, path, blocks, tmp, gloas)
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
        client.run(path, 0, 16, "finality", "optimistic", expected=(0, 15), timeout=5000)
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
        require(not select([listener], [], [], 0)[0], "light client contacted an Izar peer")
    print("Range peer matched all four methods and two Fulu periods against upstream SSZ")


def orb(build, cache, tmp):
    head = "0xb892d42fd81e3d815c565f267b9e7fbaa661fb6d8f633c48124c36f9ea9e6a51"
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
    print("Range peer rejected Izar light protocols and matched Orb blocks across two missed slots")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("minimal", type=Path)
    parser.add_argument("--prysm", type=Path, help="check both directions with the Prysm codec")
    parser.add_argument("--libp2p", type=Path, help="also verify light sync over the loopback Go bridge")
    parser.add_argument("--cache", type=Path, help="optional public Orb archive inputs through slot 135")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        devnet(args.build, args.devnet, Path(root), args.libp2p)
        upstream(args.build, args.minimal, Path(root), args.prysm)
        if args.cache:
            orb(args.build, args.cache, Path(root))
