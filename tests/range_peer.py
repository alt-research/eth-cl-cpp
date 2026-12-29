# SPDX-License-Identifier: GPL-3.0-only
"""Run C++ negotiated peers on private Unix sockets, optionally with go-libp2p in between."""
from contextlib import contextmanager, ExitStack
import errno
from hashlib import sha256
from pathlib import Path
import selectors
import socket
import subprocess
import tempfile

from orbit import HEAD, require


def token(text):
    raw = text.encode() + b"\n"
    require(0 < len(raw) < 128, "unexpected test token")
    return bytes([len(raw)]) + raw


def exchange(path, payload, *, malformed=False, oversize=False):
    version = token("/multistream/1.0.0")
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(str(path))
        response = bytearray()
        while len(response) < len(version):
            part = stream.recv(256)
            require(part, "missing handshake")
            response.extend(part)
        require(response == version, "bad greeting")
        stream.sendall(payload)
        try:
            stream.shutdown(socket.SHUT_WR)
        except OSError as error:
            # An invalid offer or the first byte above a request limit can
            # close the peer before half-close on Darwin. Still read and
            # check the exact reply. Never mask a short write or recv error.
            if error.errno != errno.ENOTCONN or not (malformed or oversize):
                raise
        reply = bytearray()
        while True:
            try:
                chunk = stream.recv(1024)
            except ConnectionResetError:
                # Linux resets AF_UNIX when the decoder closes with unread
                # bytes. Only a deliberate malformed offer may do this.
                if not malformed or reply:
                    raise
                return reply
            if not chunk:
                return reply
            reply.extend(chunk)


def handshake_tests(path):
    version = token("/multistream/1.0.0")
    blocks = token("/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy")

    def query(payload, *, malformed=False):
        return exchange(path, payload, malformed=malformed)

    # Unknown methods may fall back. The accepted method consumes exactly
    # its delimiter, leaving the (here intentionally absent) request to SSZ.
    invalid_request = b"\x01\x00"
    require(query(version + token("/future/method") + blocks) == token("na") + blocks + invalid_request,
            "failed method fallback")
    require(query(version + b"\x80\x01" + b"z" * 127 + b"\n" + blocks) ==
            token("na") + blocks + invalid_request,
            "failed multi-byte prefix")
    for invalid in (token("/multistream/2.0.0"), version + b"\0", version + b"\x01\n",
                    version + b"\x81\x08", version + b"\x80\x00", version + b"\xff\xff",
                    version + b"\x05ab", version + b"\x04abcd", version + b"\x04a\nb\n"):
        require(not query(invalid, malformed=True), f"accepted malformed handshake {invalid!r}")
    require(query(version + token("/no") * 32) == token("na") * 32, "wrong negotiation limit")


@contextmanager
def process(args, log, *fds):
    with open(log, "w+") as errors:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=errors, pass_fds=fds, text=True)
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(proc.stdout, selectors.EVENT_READ)
                require(poll.select(90), "peer startup timeout")
            first = proc.stdout.readline().strip()
            if not first:
                errors.seek(0)
                raise RuntimeError("peer startup failed " + errors.read()[-1000:])
            yield first, proc
            require(proc.poll() is None, "peer terminated early")
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdout.close()


def orb_prefix(args, peer, checkpoint, tmp):
    """Request slots 131–135 from the existing slot-192 archive before resuming the EL."""
    # Import the independent checkpoint and archive checks only for the Orb driver.
    # The missed-anchor driver itself uses the process helper in this module.
    from orb_missed_anchor import HEAD as tip, ROOTS, STATE, STATE_130, STATE_SHA, check_archive

    base = [args.client, "--config", args.cache / "cl/config.yaml", "--threads", "2",
            "--stream-socket", peer, "--state-root", STATE_130, "--target-slot", "135"]
    clock = ["--current-slot", "192"]
    rejected = "range peer does not advertise selected target"

    def attempt(label, flags, *, block=tip, state=STATE, error=None, existing=False):
        out, archive = tmp / (label + ".ssz"), tmp / (label + "-archive")
        if existing:
            out.write_bytes(checkpoint.read_bytes())
        cmd = [*base, "--target-root", block, "--target-state-root", state, *flags,
               "--out", out, "--archive-dir", archive, checkpoint]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        if error:
            require(result.returncode == 1 and not result.stdout and error in result.stderr, result)
            intact = out.read_bytes() == checkpoint.read_bytes() if existing else not out.exists()
            require(intact and not list(archive.glob("ranges/*")) and not list(archive.glob(".stage-*")),
                    f"{label} published a failed prefix")
            return
        require(result.returncode == 0 and result.stdout.splitlines()[:4] ==
                ["slot 135", f"block_root {tip}", f"state_root {STATE}",
                 "blocks 3 envelopes 3 engine unchecked"], result)
        require(sha256(out.read_bytes()).hexdigest() == STATE_SHA, "wrong Orb prefix checkpoint")
        check_archive(archive, args.cache)

    attempt("strict", [], error=rejected, existing=True)
    attempt("early-clock", ["--current-slot", "134"], error="current slot precedes target")
    attempt("future-peer", ["--current-slot", "191", "--by-head"], error=rejected)
    attempt("duplicate", [*clock, *clock], error="duplicate option")
    attempt("invalid", ["--current-slot", "-1"], error="invalid numeric argument")
    attempt("peer-root", clock, block=HEAD, error=rejected)
    attempt("wrong-root", clock, block=ROOTS[134], error="target mismatch", existing=True)
    attempt("wrong-state", [*clock, "--by-head"], state=STATE_130, error="target mismatch")
    attempt("range", clock)
    attempt("head", ["--current-slot", "193", "--by-head"])
    print("Orb peer at 192 served both walks from 130 to 135 with skipped bid 133", flush=True)


@contextmanager
def source_peer(args, common, state, source, checkpoint):
    if not args.separate and not args.libp2p:
        yield [state, source], None
        return
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
        path = tmp / "archive"
        listener = stack.enter_context(socket.socket(socket.AF_UNIX))
        listener.bind(str(path))
        listener.listen(8)
        fd = listener.fileno()
        serve = [args.client, *common, "--target-root", HEAD, "--serve-fd", str(fd), state, source]
        first, _ = stack.enter_context(process(serve, tmp / "archive.log", fd))
        require(first == "archive ready", first)
        listener.close()
        handshake_tests(path)
        if args.resume_130:
            orb_prefix(args, path, checkpoint, tmp)
        bridge = None
        if args.libp2p:
            local = tmp / "client"
            bridge_args = [args.libp2p, local, path]
            if args.by_head:
                bridge_args.append("--request-hashes")
            first, bridge = stack.enter_context(process(bridge_args, tmp / "peer.log"))
            require(first == "ready tcp /noise /yamux/1.0.0", first)
            print(first, flush=True)
            path = local
        yield ["--stream-socket", path, checkpoint], bridge
