#!/usr/bin/env python3
"""Exercise the local checkpoint server using tests/network.py's Fulu/Gloas capture."""
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import pathlib
import selectors
import socket
import subprocess
import sys
import tempfile
import urllib.parse

build, capture = map(pathlib.Path, sys.argv[1:])
server = build / "beacon-rest"
config = capture / "config.yaml"
start = capture / "states/start.ssz"
before = capture / "states/before.ssz"
signed = capture / "blocks/00000039.ssz"
genesis_root = "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"
state_root = "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"
head = "0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e"
finalized = "0x7090d01c36bafbe206267be60152c7f3f20d1aced707edc7259916ee346eed1c"
zero = "0x" + "00" * 32
base = [server, "--port", "0", "--config", config]


@contextlib.contextmanager
def serve(*args):
    with subprocess.Popen([*base, *args], stdout=subprocess.PIPE, text=True) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                assert sel.select(15), "server startup timed out"
            url = urllib.parse.urlsplit(proc.stdout.readline().strip())
            assert url.hostname == "127.0.0.1" and url.port
            yield url.port
            assert proc.poll() is None
        finally:
            proc.terminate()
            proc.wait(5)


def request(path, code=200, method="GET", **headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, "/eth/" + path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        assert response.status == code, (path, response.status, body[:150])
        if method == "HEAD":
            assert not body
        elif body and response.headers.get_content_type() == "application/json":
            body = json.loads(body)
            if code >= 400:
                assert body["code"] == code
        return body, response.headers
    finally:
        conn.close()


def data(path):
    return request("v1/" + path)[0]["data"]


def reject(*args):
    result = subprocess.run([*base, *args], capture_output=True, timeout=10)
    assert result.returncode == 1 and not result.stdout, result
    return result.stderr


def hexstr(b):
    return "0x" + b.hex()


def header_root(h):
    words = [int(h[key]).to_bytes(32, "little") for key in ["slot", "proposer_index"]]
    words += [bytes.fromhex(h[key][2:]) for key in ["parent_root", "state_root", "body_root"]]
    words += [bytes(32)] * 3
    while len(words) > 1:
        words = [hashlib.sha256(l + r).digest() for l, r in zip(words[::2], words[1::2])]
    return hexstr(words[0])


assert b"trusted state root" in reject("--state-root", zero, before)
assert b"does not match" in reject("--state-root", state_root, "--block",
                                  capture / "blocks/00000038.ssz", before)
with tempfile.TemporaryDirectory() as tmp:
    damaged = bytearray(signed.read_bytes())
    damaged[10] ^= 1
    block = pathlib.Path(tmp) / "wrong-signature.ssz"
    block.write_bytes(damaged)
    assert b"signature" in reject("--state-root", state_root, "--block", block, before)

with serve("--state-root", genesis_root, start) as port:
    for name in ["head", "genesis", "0", "finalized", "justified", genesis_root]:
        obj, _ = request("v1/beacon/states/" + name + "/root")
        assert obj["finalized"] and obj["data"]["root"] == genesis_root
    request("v1/beacon/headers/head", 404)
    request("v2/beacon/blocks/head", 404)
    raw, headers = request("v2/debug/beacon/states/head", Accept="application/octet-stream")
    assert raw == start.read_bytes() and headers["Eth-Consensus-Version"] == "fulu"

with serve("--state-root", state_root, "--block", signed, before) as port:
    state = before.read_bytes()
    block = signed.read_bytes()
    assert data("node/version")["version"].startswith("eth-cl-cpp/")
    sync = data("node/syncing")
    assert sync["head_slot"] == "39" and sync["is_optimistic"] and sync["el_offline"]
    assert sync["is_syncing"] == (int(sync["sync_distance"]) > 0)
    request("v1/node/health", 206)
    request("v1/node/health?syncing_status=503", 503)
    request("v1/node/health?syncing_status=600", 400)
    assert data("beacon/genesis") == {
        "genesis_time": str(int.from_bytes(state[:8], "little")),
        "genesis_validators_root": hexstr(state[8:40]),
        "genesis_fork_version": "0x10000038",
    }
    assert data("config/deposit_contract") == {
        "chain_id": "3151908", "address": "0x00000000219ab540356cbb839cbe05303d7705fa",
    }
    assert data("beacon/states/head/fork") == data("config/fork_schedule")[-1]
    checkpoints = data("beacon/states/head/finality_checkpoints")
    assert checkpoints["finalized"] == {"epoch": "2", "root": finalized}
    assert checkpoints["current_justified"]["epoch"] == "3"
    for name in ["head", "39", state_root]:
        obj, _ = request("v1/beacon/states/" + name + "/root")
        assert obj == {"data": {"root": state_root}, "execution_optimistic": True,
                       "finalized": False}
    item = data("beacon/headers/head")
    header = item["header"]["message"]
    assert item["root"] == head and item["canonical"]
    assert header_root(header) == head and header["state_root"] == state_root
    assert item["header"]["signature"] == hexstr(block[4:100])
    for name in ["head", "39", head]:
        assert data("beacon/headers/" + name) == item
        assert data("beacon/blocks/" + name + "/root") == {"root": head}
    assert data("beacon/headers?slot=39&parent_root=" + header["parent_root"]) == [item]
    assert data("beacon/headers?slot=38") == []
    assert data("beacon/headers?parent_root=" + zero) == []
    val = data("beacon/states/head/validators/0")
    assert val["index"] == "0" and val["status"] == "active_ongoing"
    assert data("beacon/states/head/validators/" + val["validator"]["pubkey"]) == val
    # Minimal preset fixed section through the balances offset.
    registry = int.from_bytes(state[4360:4364], "little")
    balances = int.from_bytes(state[4364:4368], "little")
    assert val["validator"]["pubkey"] == hexstr(state[registry:registry+48])
    assert int(val["balance"]) == int.from_bytes(state[balances:balances+8], "little")
    assert data("beacon/states/head/randao?epoch=0")["randao"] == hexstr(state[4368:4400])
    assert data("beacon/states/head/randao")["randao"] == hexstr(state[4496:4528])
    request("v1/beacon/states/head/randao?epoch=5", 400)
    request("v1/beacon/states/head/validators/256", 404)
    request("v1/beacon/states/head/validators/0x00", 400)
    for path, expected in [("v2/beacon/blocks/head", block),
                           ("v2/debug/beacon/states/" + state_root, state)]:
        raw, headers = request(path, Accept="application/octet-stream")
        assert raw == expected and headers["Eth-Consensus-Version"] == "gloas"
        assert headers.get_content_type() == "application/octet-stream"
        _, headers = request(path, method="HEAD")
        assert int(headers["Content-Length"]) == len(expected)
        request(path, 406, Accept="application/json")
        request(path, 406, Accept="*/*,application/octet-stream;q=0")
    request("v1/beacon/states/head/root", 406, Accept="application/octet-stream")
    request("v1/beacon/states/not-a-slot/root", 400)
    request("v1/beacon/states/18446744073709551616/root", 400)
    request("v1/beacon/states/0x10/root", 400)
    request("v1/beacon/headers/justified", 400)
    request("v1/beacon/headers?slot=39&slot=39", 400)
    request("v1/beacon/states/" + head + "/root", 404)
    request("v1/beacon/states/finalized/root", 404)
    request("v1/beacon/headers/finalized", 404)
    request("v1/beacon/genesis", 403, Host="other.invalid")
    request("v1/beacon/genesis", 405, method="POST")
    request("v1/beacon/genesis", 400, **{"Content-Length": "3"})
    with socket.create_connection(("127.0.0.1", port), timeout=5) as pending:
        pending.sendall(b"GET /eth/v1/node/health HTTP/1.1\r\n")
        with concurrent.futures.ThreadPoolExecutor(5) as clients:
            result = list(clients.map(data, ["beacon/headers/head"] * 12))
            assert all(x == item for x in result)
print("Beacon REST Fulu and Gloas checkpoint tests passed")
