#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise Bogotá Engine negotiation and rejection using cached Orb slots 1 and 2."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
from threading import Thread
import time

from orbit import EL_GENESIS, GENESIS, capture, require

EXCHANGE = "engine_exchangeCapabilities"
PAYLOAD = "engine_newPayloadV"
FCU = "engine_forkchoiceUpdatedV"
LEGACY = [PAYLOAD + "5", FCU + "4"]
BOGOTA = [PAYLOAD + "6", FCU + "5"]
ZERO = "0x" + "00" * 32
TIMESTAMPS = [0x6b326ba8, 0x6b326bb4]
HASHES = [EL_GENESIS,
          "0x8a00a41cae77d3f855f962052a98764d28f4eb4bbfc771cd89c4364a1b505faa",
          "0x044b61a109801f1cccffc1ba8b93accb419c51ab13061c7fb9d8bcc9ebfcc955"]
PARENTS = ["0x136fc0ba92152f69223e2f17eb2061176ac8a6ddd6978f8cf21fb6a098f3e381",
           "0xf7fe3c94fe4a89b358695ec350f5ac4cd5caa56a0b0339d4226a92b25dfb1e67"]
STATE = "0xc88092c7a38a0c2523374088d8e3a8042d500e700348944146dfacfab72a7a43"
CHECKPOINT_SHA = "c3101de82abe82cf772523cc7a88574aba9ee2f138cf1583a97c458081e71eb6"


def authenticate(header, key):
    scheme, token = header.split()
    alg, claims, signature = token.encode().split(b".")
    digest = hmac.digest(key, alg + b"." + claims, "sha256")
    require(scheme == "Bearer" and hmac.compare_digest(
        signature, base64.urlsafe_b64encode(digest).rstrip(b"=")), "wrong JWT")
    require(json.loads(base64.urlsafe_b64decode(alg + b"=="))["alg"] == "HS256", "wrong algorithm")
    iat = json.loads(base64.urlsafe_b64decode(claims + b"=="))["iat"]
    require(abs(time.time() - iat) <= 60, "stale JWT")


def respond(server, request):
    method = request["method"]
    params = request["params"]
    server.calls.append(method)
    number = len(server.calls)
    require(server.calls == server.expected[:number], f"unexpected calls {server.calls}")
    require(request["jsonrpc"] == "2.0" and request["id"] == number, "bad RPC envelope")
    reply = dict(jsonrpc="2.0", id=number)
    if method == EXCHANGE:
        require(len(params) == 1 and set(LEGACY + BOGOTA) <= set(params[0]), "missing capabilities")
        reply["result"] = server.capabilities
    else:
        slot = min(number - 1, 2)
        status = dict(status="VALID", latestValidHash=HASHES[slot], validationError=None)
        if method == server.uppercase:
            status["latestValidHash"] = "0x" + HASHES[slot][2:].upper()
        if method in BOGOTA:
            status["inclusionListSatisfied"] = True
        if method.startswith(PAYLOAD):
            tail = [[], PARENTS[slot - 1], []]
            if method in BOGOTA:
                tail.append([])  # Historical imports have no local inclusion list.
            require(params[1:] == tail, "wrong newPayload parameters")
            payload = params[0]
            require(payload["parentHash"] == HASHES[slot - 1] and payload["blockHash"] == HASHES[slot]
                    and payload["blockNumber"] == payload["slotNumber"] == hex(slot)
                    and payload["timestamp"] == hex(TIMESTAMPS[slot - 1])
                    and payload["transactions"] == [] and payload["gasUsed"] == "0x0"
                    and payload["blockAccessList"].startswith("0x"), "wrong Orb payload")
            reply["result"] = status
        else:
            state = dict(headBlockHash=HASHES[2], safeBlockHash=ZERO, finalizedBlockHash=ZERO)
            require(params == [state, None, None], "wrong FCU state, attributes or custody columns")
            reply["result"] = dict(payloadStatus=status, payloadId=None)

    if number != server.target or server.fault is None:
        return reply
    fault = server.fault
    if fault in ("rpc", "rpc+result"):
        if fault == "rpc":
            del reply["result"]
        reply["error"] = dict(code=-38005, message="Unsupported fork")
    elif fault == "id":
        reply["id"] += 1
    elif fault == "string-id":
        reply["id"] = str(number)
    elif fault == "float-id":
        reply["id"] = float(number)
    elif fault == "version":
        reply["jsonrpc"] = "1.0"
    elif fault == "missing-version":
        del reply["jsonrpc"]
    elif fault == "hash":
        status["latestValidHash"] = ZERO
    elif fault.startswith("hash-"):
        digits = status["latestValidHash"][2:]
        status["latestValidHash"] = {
            "hash-unprefixed": digits,
            "hash-wrong-prefix": "0X" + digits,
            "hash-short": "0x" + digits[2:],
            "hash-odd": "0x" + digits[1:],
            "hash-long": "0x00" + digits,
            "hash-nonhex": "0xg" + digits[1:],
        }[fault]
    elif fault == "validation-error":
        status["validationError"] = "inconsistent VALID response"
    elif fault == "empty-validation-error":
        status["validationError"] = ""
    elif fault == "payload-id":
        reply["result"]["payloadId"] = "0x0102030405060708"
    elif fault in ("INVALID", "SYNCING"):
        status["status"] = fault
        if fault == "SYNCING":
            status["inclusionListSatisfied"] = None
    elif fault == "absent":
        del status["inclusionListSatisfied"]
    else:
        status["inclusionListSatisfied"] = {"false": False, "null": None, "integer": 1,
                                            "string": "true", "array": [True], "object": {}}[fault]
    return reply


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 60

    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            authenticate(self.headers["Authorization"], self.server.key)
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            raw = json.dumps(respond(self.server, request)).encode()
        except Exception as exc:
            self.server.failure = exc  # A mock failure must never count as rejection.
            self.send_error(500)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def run_group(args, tmp, server, fixture, group):
    config, state, blocks = fixture
    threads = min(4, max(1, (os.cpu_count() or 1) // args.jobs))
    server.key = secrets.token_bytes(32)
    secret = tmp / "jwt.hex"
    secret.write_text(server.key.hex())
    output = tmp / "checkpoint.ssz"
    cmd = [args.beacon, "blocks", "--state-root", GENESIS, "--config", config, "--threads", str(threads),
           "--payload-dir", args.cache / "envelopes", "--out", output, "--quiet",
           "--update-forkchoice", "--execution-endpoint", f"http://127.0.0.1:{server.server_port}",
           "--execution-jwt-secret", secret]
    env = dict(os.environ, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
    failures = []

    def check(index, name, pair=BOGOTA, capabilities=LEGACY + BOGOTA, activation=None, target=0,
              fault=None, first=None, uppercase=None):
        server.calls, server.failure = [], None
        server.uppercase = uppercase
        server.capabilities, server.target, server.fault = capabilities, target, fault
        server.expected = [EXCHANGE, first or pair[0], pair[0], pair[1]]
        if target:
            server.expected = server.expected[:target]
        flags = [] if activation is None else ["--bogota-time", str(activation)]
        output.unlink(missing_ok=True)
        # Alternate fresh output and an existing checkpoint to check both failure paths.
        existing = target and index % 2 == 0
        if existing:
            output.write_bytes(b"prior checkpoint")
        proc = subprocess.run([*cmd, *flags, state, *blocks[:2]], env=env,
                              capture_output=True, text=True, timeout=30)
        try:
            require(server.failure is None, f"mock failed {server.failure}")
            require(server.calls == server.expected, f"expected {server.expected}, saw {server.calls}")
            if target:
                require(proc.returncode > 0 and proc.stderr.strip(), "did not reject cleanly")
                require(output.read_bytes() == b"prior checkpoint" if existing else not output.exists(),
                        "published checkpoint on failure")
            else:
                require(proc.returncode == 0 and f"state_root {STATE}\n" in proc.stdout
                        and "blocks 2 envelopes 2 engine enabled" in proc.stdout, "wrong replay")
                require(hashlib.sha256(output.read_bytes()).hexdigest() == CHECKPOINT_SHA,
                        "wrong checkpoint")
        except (ValueError, OSError) as exc:
            failures.append(f"{name} {exc} {proc.stderr.strip()}")

    for index, (name, options) in group:
        check(index, name, **options)
    return failures


def run(args):
    fixture = capture(args.cache, True)
    cases = []

    def add(name, **options):
        cases.append((name, options))

    add("Bogotá")
    add("legacy", pair=LEGACY, capabilities=LEGACY)
    add("pre-activation", pair=LEGACY, activation=9999999999)
    add("activation at second block", activation=TIMESTAMPS[1], first=LEGACY[0])
    add("activation from genesis", capabilities=BOGOTA, activation=0)
    add("missing V6", capabilities=LEGACY, activation=0, target=1)
    add("missing FCUV5", capabilities=LEGACY + [BOGOTA[0]], target=3)
    add("capabilities error", target=1, fault="rpc")
    add("first payload", target=2, fault="false")
    for target, method in [(3, BOGOTA[0]), (4, BOGOTA[1])]:
        add(f"{method} uppercase hash digits", uppercase=method)
        for fault in ("false", "null", "absent", "integer", "string", "array", "object", "INVALID",
                      "SYNCING", "hash", "hash-unprefixed", "hash-wrong-prefix", "hash-short",
                      "hash-odd", "hash-long", "hash-nonhex", "validation-error",
                      "empty-validation-error", "rpc", "rpc+result", "id", "string-id",
                      "float-id", "version", "missing-version"):
            add(f"{method} {fault}", target=target, fault=fault)
    add("unexpected payload-id", target=4, fault="payload-id")

    # Each worker reuses its own mock, JWT and checkpoint. Pass the original
    # case index so serial and parallel runs test identical checkpoint states.
    def worker(group):
        with tempfile.TemporaryDirectory() as directory, ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            try:
                return run_group(args, Path(directory), server, fixture, group)
            finally:
                server.shutdown()
                thread.join()

    indexed = list(enumerate(cases))
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = pool.map(worker, [indexed[i::args.jobs] for i in range(args.jobs)])
        failures = [failure for group in results for failure in group]
    require(not failures, "\n".join(failures))
    print(f"{len(cases)} Bogotá and legacy Engine cases passed on cached Orb slots 1 and 2")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1),
                        help="concurrent loopback Engines (1–32, default up to 4)")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 32:
        parser.error("--jobs must be between 1 and 32")
    run(args)
