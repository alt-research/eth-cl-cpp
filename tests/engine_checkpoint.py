#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check read-only Engine preflight against signed Fulu fixtures and a loopback mock."""
import argparse
import base64
from hashlib import sha256
import hmac
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from select import select
import subprocess
import tempfile
from threading import Thread
import time

from backfill_cli import GLOAS_GENESIS, GLOAS_STATE
from branch_devnet import field, number, root
from orbit import require

DEVNET_BLOCK = "0b302caefc88f429c764e4d953f86a93bfad4f6ad7dc95c54eb5a57d59534c22"
MAINNET_BLOCK = "f91148ffc91d813c95d50c8737ee3f555b4c29ccb59c6611e5d13c8b02e58431"
CONTRACT = "0x00000000219ab540356cbb839cbe05303d7705fa"
METHODS = [f"engine_newPayloadV{i}" for i in range(1, 7)]
ZERO = "0x" + "00" * 32
TEST_AUTH = bytes(range(32))


def extract(path, digest, offset):
    # Expected RPC fields come directly from the signed block. The CLI
    # independently checks the post-state commitment and embedded header.
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest, "unexpected Fulu fixture")
    msg = field(raw)
    payload = field(field(msg, 80), offset)
    return root(msg[48:80]), dict(hash=root(payload[472:504]), parentHash=root(payload[:32]),
                                  number=hex(number(payload[404:412])),
                                  timestamp=hex(number(payload[428:436])),
                                  stateRoot=root(payload[52:84]), receiptsRoot=root(payload[84:116]))


class Mock(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 10

    def log_message(self, *_):
        pass

    def do_POST(self):
        auth = self.headers.get("Authorization", "")
        msg, _, sig = auth.removeprefix("Bearer ").rpartition(".")
        expected = base64.urlsafe_b64encode(hmac.digest(TEST_AUTH, msg.encode(), sha256)).rstrip(b"=")
        if not auth.startswith("Bearer ") or not hmac.compare_digest(expected, sig.encode()):
            return self.send_error(401)
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.calls.append((req["method"], req["params"]))
        fault = self.server.fault
        block = self.server.block.copy()
        if req["method"] == "engine_exchangeCapabilities":
            value = ["engine_newPayloadV3"] if fault == "version" else METHODS
        elif req["method"] == "eth_chainId":
            value = "0x0" if fault == "chain" else hex(self.server.chain)
        elif req["method"] == "eth_getBlockByHash":
            if fault in block:
                block[fault] = "0x0" if fault in ("number", "timestamp") else ZERO
            if fault == "uppercase":
                block = {k: "0x" + v[2:].upper() for k, v in block.items()}
            value = None if fault == "missing" else block
        elif req["method"] == "eth_getCode":
            value = "0xz0" if fault == "code" else "0x6001"
        else:
            return self.send_error(400)
        response = dict(jsonrpc="2.0", id=req["id"], result=value)
        if req["method"] == "eth_getCode" and fault == "pruned":
            del response["result"]
            response["error"] = dict(code=-32000, message=auth)
        body = (b"broken-json-" + auth.encode() if fault == "malformed"
                else json.dumps(response).encode())
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def trials(server, tmp, binary, state, trusted, block, chain, config=None):
    server.block, server.chain = block, chain
    jwt = tmp / "synthetic-auth"
    jwt.write_text(TEST_AUTH.hex())
    uri = f"http://127.0.0.1:{server.server_port}/private-route"
    cli = [binary, "engine", "--execution-endpoint", uri, "--execution-jwt-secret", jwt]
    anchor = ["--state-root", trusted, state]
    if config:
        anchor.extend(["--config", config])
    calls = [("engine_exchangeCapabilities", [METHODS]), ("eth_chainId", []),
             ("eth_getBlockByHash", [block["hash"], False]),
             ("eth_getCode", [CONTRACT, {"blockHash": block["hash"]}])]
    expected = (f"execution_checkpoint matched chain_id {chain} block_number {int(block['number'], 16)} "
                f"block_hash {block['hash']} state_root {block['stateRoot']} "
                f"timestamp {int(block['timestamp'], 16)} payload_method engine_newPayloadV4\n")
    checks = 0

    def check(fault="", error=None, count=4, args=anchor, prefix=cli):
        nonlocal checks
        server.calls, server.fault = [], fault
        result = subprocess.run([*prefix, *args], text=True, capture_output=True, timeout=45)
        require(server.calls == calls[:count], f"unexpected RPC sequence in {fault}")
        require(not any(x in result.stderr for x in (str(tmp), str(state), uri, "Bearer ",
                                                       TEST_AUTH.hex(), "broken-json", "private-route")),
                "leaked request or path in diagnostics")
        if error:
            require(result.returncode == 1 and not result.stdout and error in result.stderr,
                    f"{fault}: expected {error}, got {result.stderr}")
        else:
            wanted = expected if args else "\n".join(METHODS) + "\n"
            require(result.returncode == 0 and not result.stderr and result.stdout == wanted,
                    f"{fault}: unexpected preflight response {result.stdout} {result.stderr}")
        checks += 1

    check()
    check("missing", "checkpoint block unavailable", 3)
    if config:
        check("uppercase")
        check("capabilities", count=1, args=[])
        check("version", "required payload version", 1)
        check("chain", "chain ID mismatch", 2)
        for name in block:
            check(name, "checkpoint header mismatch", 3)
        check("code", "invalid execution checkpoint code")
        check("pruned", "checkpoint state query failed")
        check("malformed", "capability exchange failed", 1)
        check("wrong-root", "trusted state root mismatch", 0, [anchor[0], ZERO, *anchor[2:]])
        check("no-root", "requires one state", 0, anchor[2:])
        check("no-state", "requires one state", 0, anchor[:2])
        check("unreadable", "cannot load Engine checkpoint", 0, [*anchor[:2], tmp / "missing.ssz"])
        check("auth", "cannot read Engine API secret", 0, prefix=[*cli[:-1], tmp / "missing-auth"])
        check("fcu", "fork choice updates require", 0, [*anchor, "--update-forkchoice"])
        check("output", "engine requires", 0, [*anchor, "--out", tmp / "must-not-exist"])
        require(not (tmp / "must-not-exist").exists(), "published an Engine checkpoint")
        check("gloas", "Bellatrix through Fulu", 0,
              ["--config", config, "--state-root", GLOAS_STATE, config.parent / "states/before.ssz"])
    print(f"Chain {chain} block {int(block['number'], 16)}: {checks} Engine checks, no updates")


def isolated_engine(args, tmp, state, trusted):
    # A fresh allocation with the same chain ID but none of the public
    # ancestry. Only this process's private temporary directory is used.
    spec = dict(config=dict(chainId=3151908, londonBlock=0, terminalTotalDifficulty=0,
                            shanghaiTime=0, cancunTime=0, pragueTime=0, osakaTime=0),
                timestamp=hex(1797877607), gasLimit=hex(200000000), baseFeePerGas=hex(10**9),
                alloc={CONTRACT: dict(balance="0x0", code="0x6000")})
    genesis, data = tmp / "synthetic.json", tmp / "disposable"
    genesis.write_text(json.dumps(spec))
    cmd = [args.execution, "serve", "--genesis", genesis, "--data", data,
           "--port", "0", "--jobs", "1"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as process:
        try:
            require(select([process.stdout], [], [], 30)[0], "local Engine startup timeout")
            line = process.stdout.readline()
            require(line.startswith("listening"), "local Engine startup failed")
            port = int(line.rsplit(":", 1)[1])
            jwt = data / "jwt.hex"
            key = bytes.fromhex(jwt.read_text().strip().removeprefix("0x"))

            def encode(value):
                return base64.urlsafe_b64encode(value).rstrip(b"=")

            def read(method, params):
                stamp = encode(json.dumps({"iat": int(time.time())}).encode())
                msg = encode(b'{"alg":"HS256","typ":"JWT"}') + b"." + stamp
                auth = msg + b"." + encode(hmac.digest(key, msg, sha256))
                request = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params))
                conn = HTTPConnection("127.0.0.1", port, timeout=15)
                try:
                    conn.request("POST", "/", request, {"Authorization": "Bearer " + auth.decode(),
                                                        "Content-Type": "application/json"})
                    response = conn.getresponse()
                    require(response.status == 200, "local Engine read failed")
                    return json.loads(response.read())["result"]
                finally:
                    conn.close()

            config = args.devnet / "config.yaml"
            cli = [args.binary, "engine", "--config", config, "--execution-jwt-secret", jwt,
                   "--execution-endpoint", f"http://127.0.0.1:{port}", "--state-root"]
            initial = read("eth_getBlockByNumber", ["latest", False])
            require(initial["number"] == "0x0", "expected a fresh execution genesis")
            missing = subprocess.run([*cli, trusted, state], text=True, capture_output=True, timeout=30)
            require(missing.returncode == 1 and not missing.stdout and
                    "execution checkpoint block unavailable" in missing.stderr,
                    "wrong result for absent execution ancestor")

            # Synthetic positive control only. This minimal-preset genesis
            # has a 584-byte final ExecutionPayloadHeader with no extra data.
            raw = bytearray((args.devnet / "states/start.ssz").read_bytes())
            require(sha256(raw).hexdigest() ==
                    "b288b6c9f2c021c95787af7047b759526e4e1995fb1beeaa7edaf707003aef82",
                    "wrong Fulu genesis fixture")
            offset = len(raw) - 584
            require(raw[4316:4348] == raw[offset+472:offset+504], "unexpected Eth1Data commitment")
            raw[offset+52:offset+84] = bytes.fromhex(initial["stateRoot"][2:])
            raw[4316:4348] = raw[offset+472:offset+504] = bytes.fromhex(initial["hash"][2:])
            synthetic = tmp / "synthetic.ssz"
            synthetic.write_bytes(raw)
            report = subprocess.check_output([args.binary, "state", "--config", config, synthetic],
                                             text=True, timeout=30)
            anchor = next(x.split()[1] for x in report.splitlines() if x.startswith("state_root "))
            matched = subprocess.run([*cli, anchor, synthetic], text=True, capture_output=True, timeout=30)
            require(matched.returncode == 0 and not matched.stderr and
                    f"block_number 0 block_hash {initial['hash']} state_root {initial['stateRoot']} "
                    in matched.stdout, "failed synthetic execution checkpoint match")
            require(read("eth_getBlockByNumber", ["latest", False]) == initial and
                    read("eth_syncing", []) is False, "preflight changed execution head or sync target")
            print("Disposable eth-cpp matched synthetic genesis, rejected missing ancestor, stayed idle")
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()


def run(args, tmp):
    data = args.devnet
    config, state = data / "config.yaml", tmp / "fulu.ssz"
    blocks = [data / f"blocks/{n:08d}.ssz" for n in range(1, 16)]
    # The minimal preset uses a 32-member sync committee, mainnet uses 512.
    trusted, header = extract(blocks[-1], DEVNET_BLOCK, 320)
    replay = subprocess.check_output([args.binary, "blocks", "--config", config, "--state-root",
                                      GLOAS_GENESIS, "--quiet", "--threads", "2", "--out", state,
                                      data / "states/start.ssz", *blocks], text=True, timeout=90)
    require("state_root " + trusted in replay, "unexpected signed devnet replay")
    with HTTPServer(("127.0.0.1", 0), Mock) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        worker.start()
        try:
            trials(server, tmp, args.binary, state, trusted, header, 3151908, config)
            if args.mainnet:
                mainnet = extract(args.mainnet / "blocks/15976032.ssz", MAINNET_BLOCK, 380)
                trials(server, tmp, args.binary, args.mainnet / "anchor.ssz", *mainnet, 1)
        finally:
            server.shutdown()
            worker.join()
    if args.execution:
        isolated_engine(args, tmp, state, trusted)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("--mainnet", type=Path, help="optional public slot 15976032 capture")
    parser.add_argument("--execution", type=Path, help="optional eth-cpp executable for a disposable DB")
    with tempfile.TemporaryDirectory() as tmp:
        run(parser.parse_args(), Path(tmp))
