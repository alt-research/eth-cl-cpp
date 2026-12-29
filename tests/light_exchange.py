# SPDX-License-Identifier: GPL-3.0-only
"""Check a sequence of multistream-select requests against independent replies."""
from dataclasses import dataclass
from socketserver import StreamRequestHandler, UnixStreamServer
import subprocess
from threading import Event, Thread
from typing import Optional

from orbit import require
from range_peer import token

VERSION = token("/multistream/1.0.0")


@dataclass(frozen=True)
class Exchange:
    method: bytes
    request: bytes
    response: bytes
    selection: Optional[bytes] = None
    stall: bool = False


def invoke(path, command, steps):
    """Check each protocol offer and the complete half-closed request before replying."""
    received, failures = [], []
    finished = Event()

    class Peer(StreamRequestHandler):
        timeout = 5

        def handle(self):
            try:
                index = len(received)
                require(index < len(steps), "unexpected additional stream")
                step = steps[index]
                self.request.sendall(VERSION)
                require(self.rfile.read(len(VERSION)) == VERSION, "wrong multistream greeting")
                lead = self.rfile.read(1)
                require(lead and 0 < lead[0] < 128, "invalid protocol length")
                offered = lead + self.rfile.read(lead[0])
                require(offered == step.method, f"expected {step.method!r}, received {offered!r}")
                received.append(offered)
                if step.selection is not None:
                    self.request.sendall(step.selection)
                    require(not self.rfile.read(1), "sent request despite failed negotiation")
                    return
                self.request.sendall(offered)
                # An extra byte catches trailing data and proves the client
                # also closes its write side for the two bodyless methods.
                payload = self.rfile.read(len(step.request) + 1)
                require(payload == step.request, f"wrong request for {offered!r}: {payload.hex()}")
                self.request.sendall(step.response)
                if step.stall:
                    require(finished.wait(5), "client did not enforce stream deadline")
            except Exception as error:
                failures.append(error)

    with UnixStreamServer(str(path), Peer) as server:
        worker = Thread(target=server.serve_forever, args=(0.005,), daemon=True)
        worker.start()
        try:
            result = subprocess.run(command, text=True, capture_output=True, timeout=15)
        finally:
            finished.set()
            server.shutdown()
            worker.join()
    require(not failures, f"peer failed {failures} {result.stderr}")
    require(received == [step.method for step in steps], f"unexpected exchanges {received} {result.stderr}")
    return result
