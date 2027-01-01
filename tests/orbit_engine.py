#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Drive a fresh eth-cpp Orbit database through the Engine API and check it after restart."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
import time

from orbit import (EL_GENESIS, EL_HASHES, GENESIS, HEAD, PAYLOADS, STATE, STATE_SHA,
                   capture, fetch, require)

GENESIS_SHA = "87995aeb28021a00f8024a15edd565eb08cf026892ea474b8912b3939cf1965a"
GENESIS_URL = ("https://raw.githubusercontent.com/ethpandaops/ethereum-devnets/"
               "e6e9b85df258ad1d7903bd76199bbf8cf2eba274/networks/orb/devnet-1/"
               "config/network-config/genesis.json")


def enc(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


@contextmanager
def server(args, data, genesis, *, orbit=True, devnet=None, rpc_port=None):
    network = ["--devnet", devnet] if devnet else (["--orbit"] if orbit else [])
    cmd = [args.execution, "serve", *network, "--genesis", genesis, "--data", data,
           "--jobs", str(args.jobs), "--port", "0"]
    if rpc_port is not None:
        cmd.extend(["--rpc-port", str(rpc_port)])
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        try:
            line = proc.stdout.readline()
            require(line.startswith("listening 127.0.0.1:"), "eth-cpp failed to start on loopback")
            port = int(line.rsplit(":", 1)[1])
            secret = data / "jwt.hex"
            key = bytes.fromhex(secret.read_text().strip().removeprefix("0x"))

            def get_block(label, *, allow_unset=False):
                msg = enc(b'{"alg":"HS256","typ":"JWT"}') + b"." + enc(
                    json.dumps({"iat": int(time.time())}).encode())
                token = msg + b"." + enc(hmac.digest(key, msg, "sha256"))
                body = json.dumps(dict(jsonrpc="2.0", method="eth_getBlockByNumber",
                                       id=1, params=[label, False]))
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
                try:
                    conn.request("POST", "/", body, {"Authorization": "Bearer " + token.decode(),
                                                     "Content-Type": "application/json"})
                    response = conn.getresponse()
                    require(response.status == 200, "cannot read execution chain")
                    result = json.loads(response.read())
                    require(result.get("id") == 1 and "result" in result and "error" not in result,
                            "invalid EL block response for " + label)
                    if allow_unset and label in ("safe", "finalized") and result["result"] is None:
                        return None
                    require(isinstance(result["result"], dict) and result["result"], "missing EL block " + label)
                    return result["result"]
                finally:
                    conn.close()
            yield ["--execution-endpoint", f"http://127.0.0.1:{port}",
                   "--execution-jwt-secret", secret], get_block
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


def run(args, tmp):
    config, state, blocks = capture(args.cache, args.offline)
    genesis = args.cache / "execution/genesis-spec.json"
    if not args.offline:
        genesis.parent.mkdir(exist_ok=True)
        fetch((GENESIS_URL, genesis))
    require(hashlib.sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "unexpected EL genesis")
    data = tmp / "database"
    dest = tmp / "checkpoint.ssz"
    with server(args, data, genesis) as (engine, get_block):
        require(get_block("latest")["hash"] == EL_GENESIS, "expected fresh EL genesis")
        cmd = [args.beacon, "blocks", "--state-root", GENESIS, "--config", config,
               "--threads", str(args.jobs), "--payload-dir", args.cache / "envelopes",
               "--out", dest, "--trace-payloads", "--quiet", "--update-forkchoice",
               *engine, state, *blocks]
        output = subprocess.check_output(cmd, text=True, timeout=480)
        require(f"block_root {HEAD}\n" in output and f"state_root {STATE}\n" in output and
                "blocks 177 envelopes 176 engine enabled" in output and "finalized_epoch 4 " in output,
                "wrong CL commitments or payload count")
        require(hashlib.sha256(dest.read_bytes()).hexdigest() == STATE_SHA, "checkpoint mismatch")
        rows = [line.split() for line in output.splitlines() if line.startswith("payload ")]
        require([int(row[1]) for row in rows] == PAYLOADS, "different payload slots")
        hashes = hashlib.sha256(bytes.fromhex(EL_GENESIS[2:]))
        previous = EL_GENESIS
        for height, row in enumerate(rows, 1):
            require(int(row[2]) == height and row[4] == previous, "disconnected execution header")
            previous = row[3]
            hashes.update(bytes.fromhex(previous[2:]))
        require(hashes.hexdigest() == EL_HASHES, "execution payload hash sequence differs")
        # The finalized epoch-4 block at slot 128 commits to its bid's parent.
        final = next(row[4] for row in rows if row[1] == "128")
        require(rows[116][3] == final, "wrong finality mapping")
        labels = {"latest": (176, previous), "safe": (117, final), "finalized": (117, final)}

        def check(read):
            for tag, expected in labels.items():
                block = read(tag)
                require((int(block["number"], 16), block["hash"]) == expected, "wrong EL " + tag)

        check(get_block)
        print("\n".join(output.splitlines()[-7:]), flush=True)
    with server(args, data, genesis) as (_, read):
        check(read)
        for row in rows:
            block = read(hex(int(row[2])))
            require(block["hash"] == row[3] and block["parentHash"] == row[4] and
                    block["stateRoot"] == row[5] and len(block["transactions"]) == int(row[6]) and
                    int(block["gasUsed"], 16) == int(row[7]), "wrong canonical execution data")
    print("Verified all 176 canonical execution blocks after restart, latest 176, safe and finalized 117")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--jobs", type=int, default=6, choices=range(1, 65))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
