#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build one public blob fixture on a disposable Bogota chain, entirely over loopback."""
import argparse
from contextlib import contextmanager
from hashlib import sha256
import hmac
from http.client import HTTPConnection
from http.server import HTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread
import time

from build_payload import CAPS, FCU, GET, NEW, Fixture
from orbit import require
from orbit_engine import enc

FIXTURE = "7bb3bae3499a64513663036238e43e0c8358fbe50aa097cebe611624798672cc"
ZERO = "0x" + "00" * 32


def binary(text):
    return bytes.fromhex(text.removeprefix("0x"))


def wrap(fixture, *, cancun=False):
    # eth-c++ tests/blobs.py, commit 89faae25c689e13ce615572e2459604095403ed1.
    # Reconstruct the published transaction wrapper verbatim.
    def item(data, tag=128):
        n = len(data)
        if n < 56:
            return bytes([tag + n]) + data
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([tag + 55 + len(size)]) + size + data

    def group(*xs):
        return item(b"".join(xs), 192)

    blob = bytearray(131072)
    for i in range(31, len(blob), 32):
        blob[i] = i * 19 % 256
    commitment = binary(fixture["commitment"])
    proofs = [binary(fixture["proof"])] if cancun else [binary(p) for p in fixture["proofs"]]
    versioned = b"\x01" + sha256(commitment).digest()[1:]
    require(len(proofs) == (1 if cancun else 128) and
            versioned == binary(fixture["blobHash"]), "wrong KZG fixture")
    payload = binary(fixture["payload"])
    wire = b"\x03" + group(payload[1:], b"" if cancun else b"\x01", group(item(blob)), group(item(commitment)),
                          group(*(item(p) for p in proofs)))
    require(sha256(wire).hexdigest() == fixture["wrappers"][int(not cancun)], "changed blob wrapper")
    digest = sha256(blob + commitment + b"".join(proofs) + versioned).hexdigest()
    return "0x" + wire.hex(), "0x" + blob.hex(), "0x" + digest


@contextmanager
def local(args, tmp, sender, *, cancun=False):
    # Synthetic test chain for the fixture's pre-existing chain ID. There
    # are no external peers or connections to a running node.
    forks = ("shanghai", "cancun")
    if not cancun:
        forks += ("prague", "osaka", "bpo1", "bpo2", "amsterdam", "bogota")
    config = {name + "Time": 0 for name in forks}
    config.update(chainId=31337, londonBlock=0, terminalTotalDifficulty=0)
    alloc = {sender: {"balance": "0xde0b6b3a7640000"}}
    for address in ("00000961ef480eb55e80d19ad83579a64c007002", "0000bbddc7ce488642fb579f8b00f3a590007251",
                    "0000bff46984e3725691fa540a8c7589300d8282", "000064d678505ad48f8ccb093bc65613800e8282",
                    "8874c93c00294137fc7f76089058d1cdf40a8483", "b02e5e352e1abbd14ebb6968110cac90270b8483"):
        alloc["0x" + address] = {"balance": "0x0", "code": "0x00"}
    spec = tmp / "genesis.json"
    spec.write_text(json.dumps(dict(config=config, gasLimit=hex(30000000), baseFeePerGas=hex(10**9),
                                    timestamp="0x0", nonce="0x0", alloc=alloc)))
    db = tmp / "db"
    cmd = [args.execution, "serve", "--genesis", spec, "--data", db, "--jobs", "2", "--port", "0"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        try:
            line = proc.stdout.readline()
            require(line.startswith("listening"), "cannot start disposable execution client")
            port = int(line.rsplit(":", 1)[1])
            jwt = db / "jwt.hex"
            key = binary(jwt.read_text().strip())

            def rpc(method, *params):
                msg = enc(b'{"alg":"HS256","typ":"JWT"}') + b"." + enc(
                    json.dumps({"iat": int(time.time())}).encode())
                token = msg + b"." + enc(hmac.digest(key, msg, "sha256"))
                conn = HTTPConnection("127.0.0.1", port, timeout=20)
                try:
                    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params))
                    conn.request("POST", "/", body, {"Authorization": "Bearer " + token.decode(),
                                                     "Content-Type": "application/json"})
                    reply = conn.getresponse()
                    data = json.loads(reply.read())
                    require(reply.status == 200 and data.get("id") == 1 and "result" in data,
                            f"{method} failed: {data.get('error')}")
                    return data["result"]
                finally:
                    conn.close()

            require(int(rpc("eth_chainId"), 16) == 31337, "wrong local chain")
            yield port, jwt, rpc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


def prepare(rpc):
    # Bootstrap the first execution parent before the measured build.
    origin = rpc("eth_getBlockByNumber", "latest", False)["hash"]
    state = dict(headBlockHash=origin, safeBlockHash=ZERO, finalizedBlockHash=ZERO)
    attrs = dict(timestamp="0xc", prevRandao=ZERO, suggestedFeeRecipient="0x" + "00" * 20,
                 parentBeaconBlockRoot=ZERO, withdrawals=[], targetGasLimit=hex(30000000),
                 slotNumber="0x1", inclusionListTransactions=[])
    choice = rpc(FCU, state, attrs, None)
    require(choice["payloadStatus"]["status"] == "VALID" and
            choice["payloadStatus"]["latestValidHash"] == origin, "cannot select local genesis")
    built = rpc(GET, choice["payloadId"])
    parent = built["executionPayload"]
    accepted = rpc(NEW, parent, [], ZERO, built["executionRequests"], [])
    require(accepted["status"] == "VALID" and accepted["latestValidHash"] == parent["blockHash"] and
            accepted["inclusionListSatisfied"] is True, "bootstrap parent rejected")
    return parent["blockHash"]


def corrupt(field, index):
    def change(reply):
        parts = reply["blobsBundle"][field]
        item = bytearray(binary(parts[index]))
        item[-1] ^= 1
        parts[index] = "0x" + item.hex()
    return change


CASES = [(corrupt("blobs", 0), "blob commitment mismatch"),
         (corrupt("commitments", 0), "blob commitment mismatch"),
         (corrupt("proofs", 0), "cell proof mismatch"),
         (corrupt("proofs", 127), "cell proof mismatch"),
         (lambda r: r["blobsBundle"]["proofs"].pop(), "bundle dimensions")]


class BundleFixture(Fixture):
    def do_POST(self):
        # Only the first four calls reach the disposable execution client.
        # Each modified reply must stop its round trip before newPayload.
        calls = len(self.server.calls)
        if calls >= 4:
            index = min((calls - 4) // 3, len(CASES) - 1)
            self.server.change = GET, CASES[index][0]
        super().do_POST()


def run(args, tmp):
    raw = args.fixture.read_bytes()
    require(sha256(raw).hexdigest() == FIXTURE, "wrong public blob fixture")
    fixture = json.loads(raw)
    wrapper, blob, digest = wrap(fixture)
    with local(args, tmp, fixture["sender"]) as (port, jwt, rpc):
        parent = prepare(rpc)
        require(rpc("eth_sendRawTransaction", wrapper) == fixture["txHash"], "blob pool admission")
        with HTTPServer(("127.0.0.1", 0), BundleFixture) as proxy:
            proxy.calls, proxy.samples, proxy.change = [], {}, None
            proxy.upstream = port
            Thread(target=proxy.serve_forever, args=(0.01,), daemon=True).start()
            cmd = [args.builder, str(proxy.server_port), jwt, args.setup, parent,
                   *(error for _, error in CASES)]
            try:
                output = subprocess.check_output(cmd, text=True, timeout=60)
                expected = [CAPS, FCU, GET, NEW] + [CAPS, FCU, GET] * len(CASES)
                require([name for name, _ in proxy.calls] == expected, "wrong build sequence")
                candidate = json.loads(proxy.samples[GET])["result"]
                bundle = candidate["blobsBundle"]
                payload = candidate["executionPayload"]
                require(bundle == dict(blobs=[blob], commitments=[fixture["commitment"]],
                                        proofs=fixture["proofs"]), "EL did not return the fixture")
                require(payload["transactions"] == [fixture["payload"]] and
                        proxy.calls[3][1][1] == [fixture["blobHash"]] and
                        f"bundle_digest {digest}\n" in output and f"block_hash {payload['blockHash']}\n" in output,
                        "CL round trip changed blob data, commitment, proofs or versioned hash")
                require(rpc("eth_getBlockByNumber", "latest", False)["hash"] == parent,
                        "unsigned candidate became canonical")
                print(output.strip(), flush=True)
            finally:
                proxy.shutdown()
    print("Real one-blob build and 128 cell proofs passed. Rejected five mutations before submission.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builder", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("--fixture", type=Path, default=Path("../eth-c++/tests/blob.json"))
    parser.add_argument("--setup", type=Path, default=Path(".deps/c-kzg/src/trusted_setup.txt"))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
