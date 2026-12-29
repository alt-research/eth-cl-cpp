#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Authenticate eth-cl-cpp to a disposable eth-cpp server on its own development genesis."""
import argparse
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("beacon", type=Path)
p.add_argument("eth_cpp", type=Path)
args = p.parse_args()

with tempfile.TemporaryDirectory() as tmp:
    data = Path(tmp)
    el = [args.eth_cpp / "build/eth-cpp", "serve", "--data", data, "--port", "0",
          "--genesis", args.eth_cpp / "tests/genesis.json"]
    with subprocess.Popen(el, stdout=subprocess.PIPE, text=True) as server:
        try:
            line = server.stdout.readline().strip()
            if not line.startswith("listening"):
                raise RuntimeError("eth-cpp failed to start")
            url = "http://127.0.0.1:" + str(int(line.rsplit(":", 1)[1]))
            cl = [args.beacon, "engine", "--execution-endpoint", url, "--execution-jwt-secret"]
            good = data / "jwt.hex"
            methods = subprocess.check_output(cl + [good], text=True, timeout=15).splitlines()
            if not all(f"engine_newPayloadV{i}" in methods for i in range(1, 6)):
                raise RuntimeError("missing payload version in authenticated response")
            bad = data / "incorrect.hex"
            raw = bytearray.fromhex(good.read_text().strip().removeprefix("0x"))
            raw[-1] ^= 1
            bad.write_text(raw.hex())
            result = subprocess.run(cl + [bad], text=True, capture_output=True, timeout=15)
            if result.returncode != 1 or "HTTP 401" not in result.stderr:
                raise RuntimeError("expected HTTP 401 for wrong JWT key")
            print("eth-cpp development genesis: newPayload V1–V5 advertised, wrong JWT rejected")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
