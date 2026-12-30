#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Follow signed Fulu and Gloas blocks and check local Beacon API event streams."""
import argparse
from contextlib import ExitStack, contextmanager
from http.client import HTTPConnection, parse_headers
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
from select import select
import socket
from threading import Event, Thread
import time

from backfill_cli import GLOAS_16, GLOAS_GENESIS, GLOAS_HEAD, GLOAS_STATE
from orbit import require
from orbit_availability import BLOCKS, ENVELOPES, FINALIZED
from rest_block_rewards import serve
from rest_follow import ROOT, get

ROUTE = "/eth/v1/events"
HEAD = "?topics=head"
HEAD_V2 = "?topics=head_v2"
FINAL = "?topics=finalized_checkpoint"
SSE = "text/event-stream"


def reject(port, query, expected, method="GET", accept=SSE):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, ROUTE + query, headers={"Accept": accept})
        response = conn.getresponse()
        require(response.status == expected and response.headers.get_content_type() == "application/json",
                f"wrong status for {query}: {response.status}")
        if expected == 405:
            require(response.getheader("Allow") == "GET", "wrong methods")
        raw = response.read()
        require(not raw if method == "HEAD" else json.loads(raw)["code"] == expected, "bad error data")
    finally:
        conn.close()


@contextmanager
def events(port, query, *, retry=False, accept=SSE):
    deadline = time.monotonic() + 5
    while True:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
            sock.sendall((f"GET {ROUTE}{query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                          f"Accept: {accept}\r\n\r\n").encode())
            # Unbuffered reads let select detect any unsolicited messages after each record.
            with sock.makefile("rb", buffering=0) as stream:
                status = stream.readline(256)
                if retry and b" 503 " in status and time.monotonic() < deadline:
                    time.sleep(0.05)
                    continue
                require(status == b"HTTP/1.1 200 OK\r\n", f"bad event status {status}")
                headers = parse_headers(stream)
                require(headers.get_content_type() == SSE and headers["Cache-Control"] == "no-store"
                        and "Content-Length" not in headers, "wrong stream headers")
                require(stream.readline(128) == b": subscribed\n" and stream.readline(2) == b"\n",
                        "missing opening comment")
                yield stream
                return


def expect(stream, name, data):
    line = stream.readline(128)
    while line == b": keepalive\n":
        require(stream.readline(2) == b"\n", "bad heartbeat")
        line = stream.readline(128)
    require(line == f"event: {name}\n".encode(), f"wrong event {line}")
    raw = stream.readline(2048)
    require(raw.startswith(b"data: ") and json.loads(raw[6:]) == data and stream.readline(2) == b"\n",
            f"{name} {raw} != {data}")


def expect_v2(stream, version, head, status="full"):
    data = dict(head)
    data["current_epoch_dependent_root"] = data.pop("previous_duty_dependent_root")
    data["next_epoch_dependent_root"] = data.pop("current_duty_dependent_root")
    data["payload_status"] = status
    expect(stream, "head_v2", {"version": version, "data": data})


def quiet(*streams):
    for stream in select(streams, [], [], 0.05)[0]:
        line = stream.readline(128)
        require(line == b": keepalive\n" and stream.readline(2) == b"\n", f"unexpected record {line}")


def run(build, data):
    # The signed fixture has no skipped blocks. Each next parent authenticates the
    # previous block root, and each signed message carries its own post-state root.
    blocks = {slot: (data / f"blocks/{slot:08d}.ssz").read_bytes() for slot in range(1, 40)}
    roots = {slot - 1: "0x" + raw[116:148].hex() for slot, raw in blocks.items()}
    roots[39] = GLOAS_HEAD
    lookup = {root: slot for slot, root in roots.items()}
    states = {slot: "0x" + raw[148:180].hex() for slot, raw in blocks.items()}
    states[0] = GLOAS_GENESIS
    require(roots[16] == GLOAS_16 and states[39] == GLOAS_STATE, "wrong devnet fixture")
    cmd = [build / "beacon-rest", "--config", data / "config.yaml", "--port", "0",
           "--state-root", GLOAS_GENESIS, data / "states/start.ssz"]
    with serve(cmd) as port:
        reject(port, HEAD, 503)
        reject(port, HEAD_V2, 503)

    # Wait at each upstream request so that checks at a published head cannot race
    # a subsequent poll. No source header alone constitutes local finality.
    stages = [(8, "signature"), (8, None), (9, None),
              (16, "pending"), (16, "pending"), (16, None), (39, "envelope"),
              (39, None), (39, None), (8, None), (39, None)]
    waiting = Queue()
    gates = [Event() for _ in stages]
    faults = []
    withheld = []

    class Source(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 60

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == FINALIZED:
                self.server.index += 1
                i = self.server.index
                if i >= len(stages):
                    return self.send_error(503)
                waiting.put(i)
                if not gates[i].wait(45):
                    return self.send_error(504)
            tip, fault = stages[self.server.index]
            if self.path == FINALIZED:
                header = dict(message=dict(slot=str(tip), state_root=states[tip]))
                head = dict(canonical=True, root=roots[tip], header=header)
                raw = json.dumps(dict(data=head, finalized=True, execution_optimistic=False)).encode()
            else:
                slot = lookup.get(self.path.rsplit("/", 1)[-1])
                if not slot:
                    return self.send_error(404)
                if self.path == BLOCKS + roots[slot]:
                    raw = blocks[slot]
                    corrupt = fault == "signature"
                elif self.path == ENVELOPES + roots[slot] and slot >= 16:
                    if slot == tip and fault == "pending":
                        withheld.append(slot)
                        return self.send_error(404)
                    raw = (data / f"envelopes/{slot}.ssz").read_bytes()
                    corrupt = fault == "envelope"
                else:
                    return self.send_error(404)
                if slot == tip and corrupt:
                    faults.append(fault)
                    raw = raw[:4] + bytes([raw[4] ^ 1]) + raw[5:]
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            try:
                self.wfile.write(raw)
            except (ConnectionResetError, BrokenPipeError):
                self.close_connection = True

    with ThreadingHTTPServer(("127.0.0.1", 0), Source) as server:
        server.index = -1
        thread = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        source = f"http://127.0.0.1:{server.server_port}"
        try:
            with serve([*cmd, "--follow-source", source, "--poll-seconds", "1"]) as port, ExitStack() as stack:
                require(waiting.get(timeout=30) == 0, "first header not requested")
                for query in ("", "?topics=", "?topics=block", "?topics=chain_reorg",
                              HEAD_V2 + ",head_v2", HEAD_V2 + "&topics=head_v2", HEAD_V2 + ",block",
                              HEAD + "%2chead", HEAD + "%2C", HEAD + "%252Chead_v2",
                              "?topics=head,", HEAD + "&topics=head", HEAD + "&other=head",
                              HEAD + "&", "?topics=,head", "?topics=head,,finalized_checkpoint"):
                    reject(port, query, 400)
                for method in ("POST", "HEAD"):
                    reject(port, HEAD, 405, method=method)
                for media in ("application/*", "application/json", "*/*,text/event-stream;q=0"):
                    reject(port, HEAD, 406, accept=media)

                both = stack.enter_context(events(port, HEAD + "&topics=finalized_checkpoint"))
                comma = stack.enter_context(events(port, FINAL + ",head", accept="text/*"))
                head = stack.enter_context(events(port, HEAD))
                final = stack.enter_context(events(port, FINAL, accept="*/*"))
                v2 = stack.enter_context(events(port, HEAD_V2))
                combined = stack.enter_context(events(port, FINAL + "%2Chead_v2&topics=head"))
                stack.enter_context(events(port, HEAD))
                with events(port, HEAD):
                    reject(port, HEAD, 503)
                    reject(port, HEAD_V2, 503)
                    require(get(port, ROOT)["root"] == states[0], "streams blocked snapshot reads")
                stack.enter_context(events(port, HEAD, retry=True))
                quiet(head, final, both, comma, v2, combined)
                previous = 0
                pending = False
                for i, (slot, fault) in enumerate(stages[:-1]):
                    gates[i].set()
                    require(waiting.get(timeout=45) == i + 1, "missed source poll")
                    changed = slot > previous and fault in (None, "pending")
                    completed = slot == previous and pending and not fault
                    if changed or completed:
                        epoch = slot // 8
                        row = dict(slot=str(slot), block=roots[slot], state=states[slot],
                                   epoch_transition=previous // 8 < epoch,
                                   previous_duty_dependent_root=roots[max(0, (epoch - 1) * 8 - 1)],
                                   current_duty_dependent_root=roots[epoch * 8 - 1],
                                   execution_optimistic=True)
                        if changed:
                            for stream in (head, both, comma, combined):
                                expect(stream, "head", row)
                        pending = fault == "pending"
                        for stream in (v2, combined):
                            expect_v2(stream, "fulu" if slot < 16 else "gloas", row,
                                      "empty" if pending else "full")
                        if slot == 39:
                            cp = dict(block=GLOAS_16, state=states[16], epoch="2", execution_optimistic=True)
                            for stream in (final, both, comma, combined):
                                expect(stream, "finalized_checkpoint", cp)
                        previous = slot
                    quiet(head, final, both, comma, v2, combined)
                    require(get(port, ROOT)["root"] == states[previous], "changed or stale snapshot")
                require(faults == ["signature", "envelope"] and withheld == [16, 16],
                        "corruption or late-envelope checks were bypassed")
        finally:
            for gate in gates:
                gate.set()
            server.shutdown()
            thread.join()
    print("Matched four signed Fulu/Gloas heads, five head_v2 events and one finalized checkpoint. "
          "Rejected invalid, stale and duplicate events with eight streams open.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--devnet", type=Path, default=Path("../eth-cl-refs/devnet"))
    args = parser.parse_args()
    run(args.build, args.devnet)
