#!/usr/bin/env python3
"""Exercise Beacon and Engine API clients against the 39-slot Gloas devnet capture."""
import base64
import hashlib
import hmac
import json
import pathlib
import secrets
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

binary, folder = sys.argv[1:]
data = pathlib.Path(folder)
secret = secrets.token_bytes(32)
expected = (data / "states/before.ssz").read_bytes()
head = "0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e"
envelopes = {}
for file in (data / "envelopes").glob("*.ssz"):
    body = file.read_bytes()
    # Fixed portion of SignedExecutionPayloadEnvelope followed by two offsets,
    # builder_index, beacon_block_root, parent_beacon_block_root.
    envelopes["0x" + body[116:148].hex()] = body

class Server(BaseHTTPRequestHandler):
    verdict = "VALID"
    methods = []
    fault = ""
    def log_message(self, *_):
        pass

    def answer(self, payload):
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        key = self.path.rsplit("/", 1)[-1]
        if self.path == "/eth/v1/beacon/headers/finalized":
            obj = dict(canonical=True, root=head, header={"message": {"slot": "39"}})
            self.answer(json.dumps(dict(data=obj)).encode())
        elif self.path.startswith("/eth/v2/beacon/blocks/"):
            if self.fault == "missing" and key == "3":
                self.send_error(404)
                return
            b = bytearray((data / f"blocks/{int(key):08}.ssz").read_bytes())
            if self.fault == "signature" and key == "3":
                b[5] ^= 1
            self.answer(b)
        elif self.path.startswith("/eth/v1/beacon/execution_payload_envelopes/") and key in envelopes:
            b = bytearray(envelopes[key])
            if self.fault == "envelope":
                b[5] ^= 1
            self.answer(b)
        else:
            self.send_error(404)

    def do_POST(self):
        token = self.headers["Authorization"].removeprefix("Bearer ")
        msg, sig = token.rsplit(".", 1)
        mac = hmac.digest(secret, msg.encode(), hashlib.sha256)
        if not hmac.compare_digest(base64.urlsafe_b64encode(mac).decode().rstrip("="), sig):
            return self.send_error(401)
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if req["method"] == "engine_exchangeCapabilities":
            methods = [f"engine_newPayloadV{i}" for i in range(1, 6)]
            assert req["params"] == [methods]
            self.methods.append(req["method"])
            if self.fault == "no-v5":
                methods.pop()
            if self.fault == "bad-method":
                methods.append(None)
            response_id = req["id"] + (1 if self.fault == "bad-id" else 0)
            self.answer(json.dumps(dict(jsonrpc="2.0", id=response_id, result=methods)).encode())
            return
        assert len(req["params"]) == 4
        block = req["params"][0]
        assert ("slotNumber" in block) == (req["method"] == "engine_newPayloadV5")
        self.methods.append(req["method"])
        latest = "0x" + "00" * 32 if self.fault == "wrong-hash" else block["blockHash"]
        result = dict(status=self.verdict, latestValidHash=latest)
        self.answer(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)).encode())

with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Server) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:" + str(server.server_port)
    out = pathlib.Path(tmp) / "after.ssz"
    jwt = pathlib.Path(tmp) / "jwt.hex"
    jwt.write_text(secret.hex())
    cmd = [binary, "follow", "--source", url, "--config", data / "config.yaml",
           "--execution-endpoint", url, "--execution-jwt-secret", jwt, "--out", out,
           "--quiet", data / "states/start.ssz"]
    subprocess.run(cmd, check=True, timeout=30)
    assert out.read_bytes() == expected
    assert Server.methods[0] == "engine_exchangeCapabilities"
    assert Server.methods.count("engine_exchangeCapabilities") == 1
    assert Server.methods.count("engine_newPayloadV4") == 15
    assert Server.methods.count("engine_newPayloadV5") == 24
    for fault in ("SYNCING", "INVALID", "signature", "envelope", "missing", "no-v5", "bad-method", "bad-id", "wrong-hash"):
        Server.fault = fault
        Server.verdict = fault if fault.isupper() else "VALID"
        out.write_bytes(b"last-good")
        result = subprocess.run(cmd, capture_output=True, timeout=30)
        assert result.returncode == 1 and out.read_bytes() == b"last-good", fault
        print(fault, result.stderr.decode().strip())
    server.shutdown()
