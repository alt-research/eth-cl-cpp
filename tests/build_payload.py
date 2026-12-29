#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Round-trip unsigned Bogota builds against an isolated, disposable Orb eth-cpp."""
import argparse
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread
from urllib.parse import urlparse

from orbit import GENESIS, capture, require
from orbit_engine import GENESIS_SHA, server

CAPS = "engine_exchangeCapabilities"
FCU = "engine_forkchoiceUpdatedV5"
GET = "engine_getPayloadV6"
NEW = "engine_newPayloadV6"
ANCHOR = "0xb736526637cea2e7e32d140c51ff4b2b3f59a5ec2637346ce3f512fe7ca8dcce"
BEACON = "0xf7fe3c94fe4a89b358695ec350f5ac4cd5caa56a0b0339d4226a92b25dfb1e67"
PARENT = "0x8a00a41cae77d3f855f962052a98764d28f4eb4bbfc771cd89c4364a1b505faa"
FEE = "0x" + "aa" * 20


class Fixture(BaseHTTPRequestHandler):
    """Capture replies from the temporary loopback server, then replay local mutations."""
    def log_message(self, *_):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        request = json.loads(body)
        method = request["method"]
        self.server.calls.append((method, request["params"]))
        if self.server.change is None:
            conn = HTTPConnection("127.0.0.1", self.server.upstream, timeout=10)
            try:
                conn.request("POST", "/", body, {"Authorization": self.headers["Authorization"],
                                                 "Content-Type": "application/json"})
                response = conn.getresponse()
                raw = response.read()
                require(response.status == 200, "disposable Engine rejected the request")
                self.server.samples[method] = raw
            finally:
                conn.close()
        else:
            sample = json.loads(self.server.samples[method])
            target, change = self.server.change
            if method == target:
                change(sample["result"])
            raw = json.dumps(sample).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def first_transaction(path):
    # Signed envelope -> envelope -> payload -> first SSZ transaction.
    data = path.read_bytes()

    def offset(index):
        return int.from_bytes(data[index:index + 4], "little")
    message = offset(0)
    payload = message + offset(message)
    txs = payload + offset(payload + 504)
    require(offset(txs) >= 8, "expected two or more transaction offsets")
    tx = data[txs + offset(txs):txs + offset(txs + 4)]
    require(len(tx) == 215 and tx[0] == 2, "unexpected public transaction fixture")
    return tx


def check_bid(file, reply, recipient):
    fields = dict(line.split() for line in reply.splitlines() if len(line.split()) == 2)
    raw = file.read_bytes()
    require(raw[:2268] == (2268).to_bytes(4, "little") + bytes(2264), "wrong Izar sentinel")
    bid = raw[2268:]
    require(len(bid) == 224 and "0x" + bid[:32].hex() == PARENT and
            "0x" + bid[64:96].hex() == fields["block_hash"] and
            "0x" + bid[128:148].hex() == recipient and bid[156:164] == bytes([255]) * 8 and
            bid[172:188] == bytes(16) and "0x" + bid[192:].hex() == fields["execution_requests_root"],
            "wrong self-build SSZ")
    return bid


def run(args, tmp):
    config, genesis, blocks = capture(args.cache, True)
    el_genesis = args.cache / "execution/genesis-spec.json"
    require(sha256(el_genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong execution genesis")
    envelopes = args.cache / "envelopes"
    tx = tmp / "transaction.bin"
    tx.write_bytes(first_transaction(envelopes / "3.ssz"))
    account = tmp / "post1.ssz"
    second = tmp / "post2.ssz"
    replay = [args.beacon, "blocks", "--config", config, "--payload-dir", envelopes, "--quiet"]
    build = [args.builder, "--config", config, "--target-gas-limit", "210000000",
             "--fee-recipient", FEE, "--bogota-time", "0"]
    with server(args, tmp / "database", el_genesis) as (engine, read):
        report = subprocess.check_output([*replay, "--state-root", GENESIS, "--out", account,
                                          *engine, "--bogota-time", "0", genesis, blocks[0]],
                                         text=True, timeout=60)
        require(f"state_root {ANCHOR}\n" in report and f"block_root {BEACON}\n" in report,
                "wrong slot-one checkpoint")
        with HTTPServer(("127.0.0.1", 0), Fixture) as proxy:
            proxy.calls, proxy.samples, proxy.change = [], {}, None
            proxy.upstream = urlparse(engine[1]).port
            Thread(target=proxy.serve_forever, args=(0.01,), daemon=True).start()
            local = [engine[0], f"http://127.0.0.1:{proxy.server_port}", *engine[2:]]
            full = [*build, *local, "--slot", "2", "--state-root", ANCHOR, "--parent-envelope",
                    envelopes / "1.ssz", "--include", tx, account]
            try:
                bid_path, request_path = tmp / "bid.ssz", tmp / "request.ssz"
                reply = subprocess.check_output([*full, "--bid-out", bid_path, "--request-out",
                                                 request_path], text=True, timeout=30)
                require("slot 2 number 2 gas_limit 200195311" in reply and
                        "transactions 1 withdrawals 0 blobs 0" in reply and "newPayloadV6 VALID" in reply,
                        "unexpected built payload")
                require([method for method, _ in proxy.calls] == [CAPS, FCU, GET, NEW],
                        "wrong Engine sequence")
                _, (choice, attrs, custody), payload_id, submitted = [p for _, p in proxy.calls]
                candidate = json.loads(proxy.samples[GET])["result"]
                listed = ["0x" + tx.read_bytes().hex()]
                require(choice["headBlockHash"] == PARENT and custody is None and
                        attrs["parentBeaconBlockRoot"] == BEACON and attrs["suggestedFeeRecipient"] == FEE and
                        attrs["inclusionListTransactions"] == listed and attrs["slotNumber"] == "0x2" and
                        payload_id == [json.loads(proxy.samples[FCU])["result"]["payloadId"]],
                        "wrong build attributes or ID")
                require(candidate["executionPayload"]["transactions"] == listed and
                        submitted == [candidate["executionPayload"], [], BEACON,
                                      candidate["executionRequests"], listed],
                        "submission differs from checked candidate")
                require(read("latest")["hash"] == PARENT, "unsigned candidate became canonical")
                bid = check_bid(bid_path, reply, FEE)
                require("0x" + bid[32:64].hex() == BEACON and "0x" + bid[96:128].hex() == attrs["prevRandao"]
                        and int.from_bytes(bid[148:156], "little") == 200195311 and
                        int.from_bytes(bid[164:172], "little") == 2, "bid differs from Engine attributes")
                before = bid_path.read_bytes()
                # NewPayloadRequest has three offsets and the parent beacon root.
                # With no blobs, versioned hashes and requests start at the same byte.
                request = request_path.read_bytes()
                require(int.from_bytes(request[:4], "little") == 44 and request[4:8] == request[40:44]
                        and request[8:40] == bid[32:64] and request[44:76] == bid[:32]
                        and request[516:548] == bid[64:96] and tx.read_bytes() in request[44:],
                        "wrong execution request SSZ")
                common = tmp / "same.ssz"
                for flags in (["--bid-out", bid_path], ["--zero-bid-recipient"],
                              ["--request-out", request_path],
                              ["--bid-out", common, "--request-out", common]):
                    rejected = subprocess.run([*full, *flags], capture_output=True, timeout=30)
                    require(rejected.returncode == 1 and bid_path.read_bytes() == before and
                            request_path.read_bytes() == request and not common.exists() and
                            len(proxy.calls) == 4, "invalid output arguments reached Engine")
                if args.proposal:
                    parts, block = tmp / "parts", tmp / "unsigned.ssz"
                    subprocess.run([args.proposal, "extract", config, account, ANCHOR, blocks[1], parts],
                                   check=True, stdout=subprocess.DEVNULL, timeout=30)
                    proposal = subprocess.check_output(
                        [args.proposal, "build", config, account, ANCHOR, "2", "--bid", bid_path,
                         "--vrf", parts / "vrf.ssz", "--parent-envelope", envelopes / "1.ssz",
                         "--out", block], text=True, timeout=30)
                    require(before in block.read_bytes() and f"parent_root {BEACON} " in proposal,
                            "unsigned proposal did not include the self-build bid")
                    print("Unsigned proposal:", proposal.strip(), flush=True)
                print(reply.strip(), flush=True)

                cases = [(CAPS, lambda r: r.remove(GET)),
                         (FCU, lambda r: r.update(payloadId="0x01")),
                         (FCU, lambda r: r["payloadStatus"].update(inclusionListSatisfied=None)),
                         (GET, lambda r: r.update(blockValue="0x00")),
                         (GET, lambda r: r.update(executionRequests=["0x00"])),
                         (GET, lambda r: r["blobsBundle"].update(proofs=["0x"])),
                         (NEW, lambda r: r.update(status="SYNCING")),
                         (NEW, lambda r: r.update(inclusionListSatisfied=False)),
                         (NEW, lambda r: r.update(latestValidHash=PARENT))]
                for key, value in (("slotNumber", "0x3"), ("timestamp", "0x1"), ("gasLimit", "0x1388"),
                                   ("prevRandao", GENESIS), ("parentHash", GENESIS), ("blockHash", PARENT),
                                   ("stateRoot", GENESIS), ("transactions", []), ("withdrawals", None),
                                   ("feeRecipient", "0x" + "bb" * 20), ("blockAccessList", "0xc0")):
                    cases.append((GET, lambda r, k=key, v=value: r["executionPayload"].update({k: v})))
                for method, change in cases:
                    proxy.calls.clear()
                    proxy.change = (method, change)
                    failed, other = tmp / "failed.ssz", tmp / "bad-request.ssz"
                    result = subprocess.run([*full, "--bid-out", failed, "--request-out", other],
                                            text=True, capture_output=True, timeout=30)
                    require(result.returncode == 1 and proxy.calls[-1][0] == method and
                            "newPayloadV6 VALID" not in result.stdout and not failed.exists()
                            and not other.exists(),
                            "accepted invalid " + method)
                print("Rejected", len(cases), "bad capability, attribute, commitment and status replies")
            finally:
                proxy.shutdown()
        # A different branch can explicitly skip the second historical bid.
        later = subprocess.check_output([*replay, "--state-root", ANCHOR, "--out", second,
                                         account, blocks[1]], text=True, timeout=60)
        root = next(s.split()[1] for s in later.splitlines() if s.startswith("state_root "))
        empty_bid = tmp / "empty.ssz"
        skipped = subprocess.check_output([*build, *engine, "--slot", "3", "--state-root", root,
                                           "--bid-out", empty_bid, "--zero-bid-recipient",
                                           "--empty-parent", "--parent-number", "1", "--parent-gas-limit",
                                           str(int(read("latest")["gasLimit"], 16)), second],
                                          text=True, timeout=30)
        require(f"parent_hash {PARENT}\n" in skipped and "newPayloadV6 VALID" in skipped and
                read("latest")["hash"] == PARENT, "empty variant selected wrong execution parent")
        check_bid(empty_bid, skipped, "0x" + "00" * 20)
        print("Verified full and empty parent variants without selecting either unsigned candidate")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("builder", type=Path)
    parser.add_argument("execution", type=Path)
    parser.add_argument("--proposal", type=Path, help="also assemble an unsigned Izar proposal")
    parser.add_argument("--cache", type=Path, default=Path("build/orb-devnet-1"))
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 65))
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
