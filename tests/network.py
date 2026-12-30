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
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
    # Beacon and Engine each keep their own curl connection open. Service
    # them concurrently even in a serial replay, with bounded idle reads.
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 30
    verdict = "VALID"
    methods = []
    fault = ""
    update = False
    heads = []
    submitted = []

    @classmethod
    def begin(cls, fault):
        cls.fault = fault
        cls.verdict = fault if fault.isupper() else "VALID"
        cls.methods.clear()
        cls.heads.clear()
        cls.submitted.clear()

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
            state_root = "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"
            message = dict(slot="39", state_root=head if self.fault == "state" else state_root)
            obj = dict(canonical=self.fault != "fork", root=state_root if self.fault == "target" else head,
                       header=dict(message=message))
            response = dict(data=obj, finalized=self.fault != "unfinalized",
                            execution_optimistic=self.fault == "optimistic")
            if self.fault == "missing-flags":
                del response["finalized"]
            self.answer(json.dumps(response).encode())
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
            if key == head:
                if self.fault == "terminal-404":
                    return self.send_error(404)
                if self.fault == "terminal-503":
                    return self.send_error(503)
                if self.fault == "terminal-empty":
                    return self.answer(b"")
                if self.fault == "terminal-corrupt":
                    b[5] ^= 1
            if self.fault == "included-404" and key != head:
                return self.send_error(404)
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
            methods = [f"engine_newPayloadV{i}" for i in range(1, 7)]
            if self.update:
                methods += [f"engine_forkchoiceUpdatedV{i}" for i in range(1, 6)]
            assert req["params"] == [methods]
            if self.fault == "no-fcu":
                methods.pop()
                methods.pop()
            self.methods.append(req["method"])
            if self.fault == "no-v5":
                methods.pop()
                methods.pop()
            if self.fault == "bad-method":
                methods.append(None)
            response_id = req["id"] + (1 if self.fault == "bad-id" else 0)
            self.answer(json.dumps(dict(jsonrpc="2.0", id=response_id, result=methods)).encode())
            return
        if req["method"].startswith("engine_forkchoiceUpdated"):
            self.methods.append(req["method"])
            assert self.update and req["method"] == "engine_forkchoiceUpdatedV4"
            state, attributes, custody = req["params"]
            assert attributes is None and custody is None
            # The terminal envelope is valid but its inclusion needs a child.
            expected_count = 38 if self.fault == "terminal-404" else 39
            assert len(self.heads) == expected_count and state["headBlockHash"] == self.heads[37]
            assert state["safeBlockHash"] == state["finalizedBlockHash"]
            assert state["safeBlockHash"] in self.heads + ["0x" + "00" * 32]
            status = dict(status="INVALID" if self.fault == "fcu-invalid" else "VALID",
                          latestValidHash=self.heads[-1 if self.fault == "fcu-hash" else 37])
            result = dict(payloadStatus=status, payloadId="0x1234" if self.fault == "fcu-id" else None)
            slow = self.fault == "slow-fcu"
            if slow:
                time.sleep(0.5)
            try:
                self.answer(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)).encode())
            except (BrokenPipeError, ConnectionResetError):
                if not slow:
                    raise
            return
        assert len(req["params"]) == 4
        block = req["params"][0]
        assert ("slotNumber" in block) == (req["method"] == "engine_newPayloadV5")
        self.methods.append(req["method"])
        self.submitted.append(req)
        if self.fault.startswith("pending-") and not self.heads:
            count = len(self.submitted)
            if self.fault == "pending-exhaust" or count == 1 or (
                    self.fault == "pending-recover" and count == 2):
                result = dict(status="SYNCING" if count == 1 else "ACCEPTED",
                              latestValidHash=None, validationError=None)
                if self.fault == "pending-hash":
                    result["latestValidHash"] = block["blockHash"]
                elif self.fault == "pending-error":
                    result["validationError"] = "unexpected error"
                elif self.fault == "pending-incomplete":
                    del result["validationError"]
                self.answer(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)).encode())
                return
        self.heads.append(block["blockHash"])
        wrong = self.fault in ("wrong-hash", "pending-wrong-hash")
        latest = "0x" + "00" * 32 if wrong else block["blockHash"]
        result = dict(status=self.verdict, latestValidHash=latest)
        self.answer(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)).encode())


class PrefetchServer(Server):
    def do_GET(self):
        if not self.path.startswith("/eth/v2/beacon/blocks/"):
            return super().do_GET()
        slot = int(self.path.rsplit("/", 1)[-1])
        self.server.slots.append(slot)
        if self.fault == "overlap":
            # Neither request can finish unless they are concurrent. Send
            # slot 2 first, regardless of which TCP connection arrived first.
            if slot == 1:
                self.server.first.set()
                if not self.server.second.wait(5):
                    return self.send_error(503)
            elif slot == 2:
                if not self.server.first.wait(5):
                    return self.send_error(503)
                super().do_GET()
                self.server.second.set()
                return
        if self.fault == "gap" and slot in (2, 3):
            return self.send_error(404)
        if self.fault == "unavailable" and slot == 2:
            return self.send_error(503)
        return super().do_GET()


with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Server) as server:
    worker = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    worker.start()
    url = "http://127.0.0.1:" + str(server.server_port)
    out = pathlib.Path(tmp) / "after.ssz"
    jwt = pathlib.Path(tmp) / "jwt.hex"
    jwt.write_text(secret.hex())
    cmd = [binary, "follow", "--source", url, "--config", data / "config.yaml",
           "--execution-endpoint", url, "--execution-jwt-secret", jwt, "--out", out,
           "--quiet", data / "states/start.ssz"]
    subprocess.run(cmd, check=True, timeout=30)
    assert out.read_bytes() == expected
    serial_heads = Server.heads.copy()
    assert Server.methods[0] == "engine_exchangeCapabilities"
    assert Server.methods.count("engine_exchangeCapabilities") == 1
    assert Server.methods.count("engine_newPayloadV4") == 15
    assert Server.methods.count("engine_newPayloadV5") == 24
    for fault in ("SYNCING", "INVALID", "signature", "envelope", "missing", "no-v5", "bad-method", "bad-id", "wrong-hash"):
        Server.begin(fault)
        out.write_bytes(b"last-good")
        result = subprocess.run(cmd, capture_output=True, timeout=30)
        assert result.returncode == 1 and out.read_bytes() == b"last-good", fault
        print(fault, result.stderr.decode().strip())
    Server.update = True
    trusted = "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"
    update = cmd[:2] + ["--update-forkchoice"] + cmd[2:]
    assert subprocess.run(update, capture_output=True, timeout=30).returncode != 0
    update[2:2] = ["--state-root", trusted]
    for flags in (["--payload-retries", "0"], ["--payload-retries", "7"],
                  ["--forkchoice-timeout-ms", "0"], ["--forkchoice-timeout-ms", "300001"],
                  ["--forkchoice-timeout-ms", "1s"],
                  ["--forkchoice-timeout-ms", "2", "--forkchoice-timeout-ms", "2"],
                  ["--payload-retries", "1", "--payload-retries", "2"]):
        Server.begin("")
        result = subprocess.run([*update, *flags], capture_output=True, timeout=10)
        assert result.returncode == 1 and not Server.methods, (flags, result.stderr)
    unused = [*cmd, "--state-root", trusted, "--forkchoice-timeout-ms", "500"]
    result = subprocess.run(unused, capture_output=True, timeout=10)
    assert result.returncode == 1 and b"requires --update-forkchoice" in result.stderr and not Server.methods
    for deadline, success in ((100, False), (300000, True)):
        Server.begin("slow-fcu")
        out.write_bytes(b"last-good")
        archive = pathlib.Path(tmp) / f"choice-{deadline}"
        result = subprocess.run([*update, "--forkchoice-timeout-ms", str(deadline),
                                 "--payload-retries", "2", "--archive-dir", archive],
                                capture_output=True, timeout=30)
        assert result.returncode == int(not success), result.stderr
        assert len(Server.submitted) == 39 and Server.methods.count("engine_forkchoiceUpdatedV4") == 1
        assert out.read_bytes() == (expected if success else b"last-good")
        assert len(list((archive / "ranges").glob("*"))) == int(success)
        assert (b"execution_head " in result.stdout) == success
        if not success:
            assert b"engine_forkchoiceUpdatedV4 failed with a 100 ms deadline" in result.stderr, result.stderr
    print("Fork choice timeout withheld the checkpoint and archive without resubmitting the update")
    for fault, retries, attempts in (("pending-recover", 0, 1), ("pending-recover", 2, 3),
                                     ("pending-exhaust", 1, 2), ("pending-wrong-hash", 2, 2),
                                     ("pending-hash", 2, 1), ("pending-error", 2, 1),
                                     ("pending-incomplete", 2, 1), ("INVALID", 2, 1)):
        Server.begin(fault)
        out.write_bytes(b"last-good")
        extra = ["--payload-retries", str(retries)] if retries else []
        result = subprocess.run([*update, *extra], capture_output=True, timeout=45)
        success = fault == "pending-recover" and retries == 2
        assert result.returncode == int(not success), (fault, result.stderr)
        assert out.read_bytes() == (expected if success else b"last-good")
        assert Server.methods.count("engine_forkchoiceUpdatedV4") == int(success)
        assert len(Server.submitted) == attempts + (38 if success else 0)
        first = Server.submitted[:attempts]
        assert all(r["method"] == first[0]["method"] and r["params"] == first[0]["params"] for r in first)
        assert len({r["id"] for r in first}) == attempts
    print("Bounded Engine retries required a matching VALID response before publication")
    for fault in ("", "no-fcu", "fcu-invalid", "fcu-hash", "fcu-id", "target", "signature", "state", "fork", "unfinalized", "optimistic", "missing-flags"):
        Server.begin(fault)
        out.write_bytes(b"last-good")
        result = subprocess.run(update, capture_output=True, timeout=30)
        sent = Server.methods.count("engine_forkchoiceUpdatedV4")
        assert sent == int(fault not in {"no-fcu", "target", "signature", "state", "fork", "unfinalized", "optimistic", "missing-flags"}), (fault, result.stderr)
        assert result.returncode == int(bool(fault)), (fault, result.stderr)
        assert out.read_bytes() == (b"last-good" if fault else expected), fault
        print("forkchoice", fault or "valid", result.stderr.decode().strip())
    for fault in ("terminal-404", "terminal-503", "terminal-empty", "terminal-corrupt", "included-404"):
        Server.begin(fault)
        out.write_bytes(b"last-good")
        result = subprocess.run(update, capture_output=True, timeout=30)
        pending = fault == "terminal-404"
        assert Server.methods.count("engine_forkchoiceUpdatedV4") == int(pending)
        assert result.returncode == int(not pending), (fault, result.stderr)
        assert out.read_bytes() == (expected if pending else b"last-good")
        assert (f"pending_envelope 39 {head}\n".encode() in result.stdout) == pending
    print("Gloas terminal 404 deferred, included 404 and invalid terminal responses rejected")
    server.shutdown()
    worker.join()

    with ThreadingHTTPServer(("127.0.0.1", 0), PrefetchServer) as parallel:
        worker = threading.Thread(target=parallel.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        endpoint = f"http://127.0.0.1:{parallel.server_port}"
        replay = [endpoint if arg == url else arg for arg in update]
        parallel.first, parallel.second = threading.Event(), threading.Event()
        try:
            for fault in ("", "overlap", "gap", "missing", "unavailable", "signature"):
                Server.begin(fault)
                parallel.slots = []
                out.write_bytes(b"last-good")
                flags = ["--prefetch", "2" if fault == "overlap" else "4"]
                if fault == "gap":
                    flags += ["--max-gap", "2"]
                result = subprocess.run([*replay, *flags], capture_output=True, timeout=30)
                success = fault in ("", "overlap")
                assert result.returncode == int(not success), (fault, result.stderr)
                assert out.read_bytes() == (expected if success else b"last-good"), fault
                assert Server.methods.count("engine_forkchoiceUpdatedV4") == int(success)
                if success:
                    assert sorted(parallel.slots) == list(range(1, 40))
                    assert Server.heads == serial_heads
                elif fault == "gap":
                    assert sorted(parallel.slots) == [1, 2, 3] and b"gap exceeds limit" in result.stderr
                elif fault == "unavailable":
                    assert b"HTTP 503" in result.stderr
            assert parallel.first.is_set() and parallel.second.is_set()
            for flags in (["--prefetch", "0"], ["--prefetch", "9"],
                          ["--prefetch", "2", "--prefetch", "1"]):
                result = subprocess.run([*replay, *flags], capture_output=True, timeout=5)
                assert result.returncode == 1 and b"prefetch" in result.stderr
            print("Prefetch overlap, slot order, gap limit, failures and checkpoint checks passed")
        finally:
            parallel.shutdown()
            worker.join()

    # A local blocks import explicitly requests the terminal envelope.
    files = pathlib.Path(tmp) / "payloads"
    files.mkdir()
    for path in (data / "envelopes").glob("*.ssz"):
        if path.name != "39.ssz":
            (files / path.name).write_bytes(path.read_bytes())
    local = [binary, "blocks", "--config", data / "config.yaml", "--payload-dir", files,
             "--state-root", trusted, "--out", out, "--quiet", data / "states/start.ssz",
             *sorted((data / "blocks").glob("*.ssz"))]
    out.write_bytes(b"last-good")
    result = subprocess.run(local, capture_output=True, timeout=30)
    assert result.returncode == 1 and b"39.ssz" in result.stderr and out.read_bytes() == b"last-good"
    (files / "39.ssz").write_bytes((data / "envelopes/39.ssz").read_bytes())
    result = subprocess.run(local, capture_output=True, timeout=30)
    assert result.returncode == 0 and out.read_bytes() == expected
    print("Local blocks still requires the terminal envelope")
