#!/usr/bin/env python3
"""Independent wire and signing-root checks using a disposable height-11 fixture."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
import os
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def sha(data):
    return hashlib.sha256(data).digest()


def word(n):
    return struct.pack("<Q", n)


def chunk(n):
    return n.to_bytes(32, "little")


genesis = bytes.fromhex("11" * 32)
key = bytes.fromhex("e9ce0b754b44ade66dac62d07cdb877a4d1bb2141beefa186f3213a79701e119ac017ec2d4e67982")
fork_root = sha(bytes.fromhex("ab012345") + bytes(28) + genesis)
domain = bytes.fromhex("01000000") + fork_root[:28]
head, source, target = (bytes([n]) * 32 for n in (0x22, 0x33, 0x44))


def signing_root(epoch, index):
    # Hash the five fields of AttestationData as an eight-leaf SSZ tree.
    slot = epoch * 32 + 5
    left = sha(sha(chunk(slot) + chunk(index)) + sha(head + sha(chunk(epoch - 1) + source)))
    right = sha(sha(sha(chunk(epoch) + target) + chunk(0)) + sha(bytes(64)))
    return sha(sha(left + right) + domain)


def frame(magic, tag, data):
    mark = sha(tag + genesis + word(0))[:8]
    end = sha(mark + word(len(data)) + data)[:8]
    return magic + genesis + mark + struct.pack("<I", len(data)) + data + end


def leaves(count):
    return frame(b"xmss leaves 1\n", b"leaves", key + word(2048) + word(count))


with tempfile.TemporaryDirectory() as tmp:
    data = Path(tmp)
    (data / "lock").touch()
    (data / "leaves.journal").write_bytes(leaves(0))
    history = {"metadata": {"interchange_format_version": "5",
                            "genesis_validators_root": "0x" + genesis.hex()}, "data": []}
    payload = json.dumps(history, separators=(",", ":")).encode()
    (data / "signed.journal").write_bytes(frame(b"validator journal 1\n", b"mark", payload))

    # (target epoch, attestation index, XMSS leaf). Only the deliberately
    # failed signing for epoch 4 consumes a leaf without producing a vote.
    votes = [(3, 0, 0), (5, 0, 2), (6, 1, 3)]
    roots = [signing_root(epoch, index).hex() for epoch, index, _ in votes]
    output = subprocess.check_output([Path(sys.argv[1]).resolve(), tmp, domain.hex(), *roots],
                                     text=True, timeout=60)
    rows = output.splitlines()
    assert len(rows) == len(votes)
    for row, (epoch, index, leaf) in zip(rows, votes):
        wire = bytes.fromhex(row.removeprefix("0x"))
        expected = (word(1) + word(14) + word(epoch * 32 + 5) + word(index) + head +
                    word(epoch - 1) + source + word(epoch) + target)
        assert wire[:144] == expected and len(wire) == 144 + 2264
        # The XMSS signature contains a big-endian index, unlike SSZ integers.
        assert int.from_bytes(wire[144:148], "big") == leaf
    assert (data / "leaves.journal").read_bytes() == leaves(4)
    assert (data / "attester.receipt").is_file()
print("Offline Izar attestation, domain, wire, restart and double-vote checks passed")


class Pool(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.received.append((self.path, self.headers["Eth-Consensus-Version"],
                                     self.headers["Content-Type"], body))
        self.send_response(self.server.status)
        if self.server.status == 307:
            self.send_header("Location", "/unexpected")
        self.send_header("Content-Length", "0")
        self.end_headers()


# Post only synthetic signatures to an ephemeral loopback server. A redirect
# or failure must never automatically repeat the request.
with HTTPServer(("127.0.0.1", 0), Pool) as pool:
    pool.received = []
    Thread(target=pool.serve_forever, daemon=True).start()
    try:
        for i, status in enumerate([200, 400, 503, 307]):
            pool.status = status
            sample = rows[i % len(rows)]
            result = subprocess.run([Path(sys.argv[1]).resolve(), "--post-fixture",
                                     str(pool.server_port)], input=sample, text=True,
                                    capture_output=True, timeout=5,
                                    env=dict(os.environ, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1"))
            assert result.returncode == int(status != 200), (status, result.stderr)
            if status != 200:
                assert f"HTTP {status}" in result.stderr
            assert len(pool.received) == i + 1
            assert pool.received[-1] == ("/eth/v2/beacon/pool/attestations", "izar",
                                         "application/octet-stream",
                                         bytes.fromhex(sample.removeprefix("0x")))
    finally:
        pool.shutdown()
print("Loopback Izar POST body, headers, empty success, failure and redirect checks passed")
