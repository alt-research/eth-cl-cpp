#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay Nimbus and Lodestar Beacon REST fixtures on Grandine's mainnet genesis."""
import argparse
from collections import Counter
from contextlib import contextmanager
from email.utils import formatdate
from hashlib import sha256
import http.client
import json
from pathlib import Path
import re
import selectors
import struct
import subprocess
import tempfile
from urllib.parse import parse_qs, urlsplit


GENESIS = "grandine/predefined_chains/assets/mainnet_genesis_state.ssz"
NIMBUS = "nimbus-eth2/ncli/resttest-rules.json"
LODESTAR = "lodestar/packages/beacon-node/test/e2e/api/impl/beacon/state/queryArrayCompliance.test.ts"
PRESET = "lodestar/packages/params/src/presets/mainnet.ts"
PINS = {
    GENESIS: "bbdf6fa5ffd6ead8ca6714c60a17d14d48ccaabbb18622b8485f88b58633d620",
    NIMBUS: "d54095865b67e5b4f6dd9d85d459b99d54c28bb666a9f4ae42a2341297159412",
    LODESTAR: "f7cfdcbea821e12f8c7dee3473f836cbd1dfc16772b2a5276e23dcde02477d91",
    PRESET: "f13475b6b581497afae3514675228194c824a1ba6e5757c4c710faa919498f72",
}
STATE_ROOT = "0x7e76880eb67bbdc86250aa578958e9d0675e64e714337855204fb5abaaf82c2b"
# Zero-based indices in the pinned Nimbus file. Each range is a complete topic group.
RULES = [*range(204), *range(247, 263), *range(345, 355), *range(374, 388)]
# Keep known differences out of the parity count. A newly matching row also requires review.
LOCAL_STATUS = {
    **dict.fromkeys([*range(63, 67), *range(103, 107), *range(157, 161), *range(173, 177)], 200),
    **dict.fromkeys([*range(90, 94), *range(130, 134)], 200),
    **dict.fromkeys(range(138, 142), 404),
    **dict.fromkeys(range(382, 385), 400),
}


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def pinned(refs, name):
    data = (refs / name).read_bytes()
    require(sha256(data).hexdigest() == PINS[name], f"wrong fixture digest for {name}")
    return data


@contextmanager
def serve(binary, genesis, *, with_pid=False, state_root=STATE_ROOT):
    with tempfile.TemporaryDirectory() as work:
        command = [binary.resolve(), "--port", "0", "--state-root", state_root, genesis.resolve()]
        with subprocess.Popen(command, cwd=work, stdout=subprocess.PIPE, text=True) as proc:
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout, selectors.EVENT_READ)
                    require(sel.select(20), "beacon-rest did not start")
                url = urlsplit(proc.stdout.readline().strip())
                require(url.hostname == "127.0.0.1" and url.port, "missing loopback endpoint")
                yield (url.port, proc.pid) if with_pid else url.port
                require(proc.poll() is None, "beacon-rest stopped unexpectedly")
            finally:
                proc.terminate()
                proc.wait(5)


def request(port, query, wire_digest=None):
    # Nimbus prepareRequest uses the given URL and JSON bytes verbatim.
    path = query["url"]
    method = query.get("method", "GET")
    require(path.startswith("/eth/") and method in ("GET", "POST"), "unexpected REST fixture")
    body = query.get("body", {})
    data = body.get("data", "").encode()
    headers = {"Host": "127.0.0.1", "Date": formatdate(usegmt=True),
               "Content-Length": str(len(data)), **query.get("headers", {})}
    if body:
        headers["Content-Type"] = body["content-type"]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, path, data, headers)
        response = conn.getresponse()
        raw = response.read(24 << 20)
        require(len(raw) < 24 << 20 and response.getheader("Content-Type") == "application/json",
                f"{path} expected bounded JSON")
        if wire_digest is not None:
            require(sha256(raw).digest() == wire_digest, f"{path} changed registry JSON bytes")
            if not response.chunked:
                require(response.getheader("Content-Length") == str(len(raw)), f"{path} wrong JSON length")
        obj = json.loads(raw)
        if response.status != 200:
            require(obj.get("code") == response.status and isinstance(obj.get("message"), str)
                    and obj["message"], f"{path} bad error response")
        return response.status, response.headers, obj
    finally:
        conn.close()


# ncli/resttest.nim structCmp compares JSON types, checks each array member
# against the first template and permits extra object keys only in non-strict mode.
def shape(actual, sample, strict):
    if type(actual) != type(sample):
        return False
    if isinstance(actual, list):
        return not actual or bool(sample) and all(shape(x, sample[0], strict) for x in actual)
    if isinstance(actual, dict):
        if strict and actual.keys() != sample.keys():
            return False
        return all(k in actual and shape(actual[k], v, strict) for k, v in sample.items())
    return True


def nimbus_response(i, expected, status, headers, obj):
    code = expected["status"]
    require(code["operator"] in ("equals", "oneof"), f"Nimbus {i} unknown status operator")
    accepted = code["value"] if code["operator"] == "oneof" else [code["value"]]
    match = str(status) in accepted
    require(match == (i not in LOCAL_STATUS) and status == LOCAL_STATUS.get(i, status),
            f"Nimbus {i} expected {accepted}, local {LOCAL_STATUS.get(i)}, received {status}")
    for h in expected.get("headers", []):
        require(h["operator"] == "equals" and headers.get(h["key"], "").lower() == h["value"].lower(),
                f"Nimbus {i} response header mismatch")
    if not match:
        return "status"
    for check in expected.get("body", []):
        require(check["operator"] in ("jstructcmps", "jstructcmpns"), "unknown Nimbus body operator")
        item = obj
        for key in check.get("start", []):
            item = item[key]
        ok = shape(item, check["value"], check["operator"] == "jstructcmps")
        # Rule 185 omits activation_epoch. Check the actual record in full below.
        require(ok == (i != 185), f"Nimbus {i} response structure changed")
        if not ok:
            return "shape"
    return status


def hexstr(raw):
    return "0x" + raw.hex()


def digest(raw):
    return sha256(raw).digest()


def shuffle(seed, count, first=False):
    # Phase 0 compute_shuffled_index, mainnet. Reuse each 256-bit source
    # across positions within its round. Proposers here need only position 0.
    result = [0] if first else list(range(count))
    for round_number in range(90):
        prefix = seed + bytes([round_number])
        pivot = int.from_bytes(digest(prefix)[:8], "little") % count
        sources = {}
        for j, index in enumerate(result):
            flip = (pivot - index) % count
            position = max(index, flip)
            group = position // 256
            if group not in sources:
                sources[group] = digest(prefix + struct.pack("<I", group))
            if sources[group][position % 256 // 8] & (1 << (position % 8)):
                result[j] = flip
    return result


class MainnetGenesis:
    """Derive expected values from the Phase 0 SSZ layout and epoch-zero rules."""

    def __init__(self, raw):
        self.raw = raw
        # Fixed prefix through latest_block_header, block/state roots, historical
        # roots offset, Eth1Data, votes offset, deposit index and two list offsets.
        offset = 176 + 2 * 8192 * 32 + 4 + 72 + 4 + 8
        self.start, self.balances = struct.unpack_from("<II", raw, offset)
        self.n = (self.balances - self.start) // 121
        require(self.n == 21063 and self.balances + 8 * self.n == len(raw), "bad registry")
        self.keys = {}
        for i in range(self.n):
            pos = self.start + 121 * i
            self.keys[hexstr(raw[pos:pos + 48])] = i
            require(struct.unpack_from("<QBQQQQ", raw, pos + 80) ==
                    (32_000_000_000, 0, 0, 0, 2**64 - 1, 2**64 - 1), "expected active genesis validator")
        require(len(self.keys) == self.n, "repeated genesis key")
        # Complete the header's empty state_root before computing the genesis block root.
        fields = [raw[64:72].ljust(32, b"\0"), raw[72:80].ljust(32, b"\0"), raw[80:112],
                  bytes.fromhex(STATE_ROOT[2:]), raw[144:176], bytes(32), bytes(32), bytes(32)]
        while len(fields) > 1:
            fields = [digest(a + b) for a, b in zip(fields[::2], fields[1::2])]
        self.block = hexstr(fields[0])
        mixes = offset + 8
        self.randao = hexstr(raw[mixes:mixes + 32])
        mix = raw[mixes + 65534 * 32:mixes + 65535 * 32]
        members = shuffle(digest(struct.pack("<IQ", 1, 0) + mix), self.n)
        per_slot = max(1, min(64, self.n // 32 // 128))
        total = 32 * per_slot
        self.committees = []
        for i in range(total):
            indices = members[self.n * i // total:self.n * (i + 1) // total]
            self.committees.append({"index": str(i % per_slot), "slot": str(i // per_slot),
                                    "validators": list(map(str, indices))})
        # Every effective balance is maximal, so each slot's first candidate wins.
        self.proposers = []
        proposer_seed = digest(bytes(12) + mix)
        for slot in range(32):
            i = shuffle(digest(proposer_seed + struct.pack("<Q", slot)), self.n, first=True)[0]
            self.proposers.append({"slot": str(slot), "validator_index": str(i), "pubkey": self.pubkey(i)})

    def pubkey(self, i):
        pos = self.start + i * 121
        return hexstr(self.raw[pos:pos + 48])

    def row(self, route, i):
        if route == "validator_identities":
            return {"index": str(i), "pubkey": self.pubkey(i), "activation_epoch": "0"}
        balance, = struct.unpack_from("<Q", self.raw, self.balances + 8 * i)
        entry = {"index": str(i), "balance": str(balance)}
        if route == "validators":
            pos = self.start + i * 121
            validator = {"pubkey": self.pubkey(i), "withdrawal_credentials": hexstr(self.raw[pos + 48:pos + 80]),
                         "effective_balance": "32000000000", "slashed": False, "activation_eligibility_epoch": "0",
                         "activation_epoch": "0", "exit_epoch": str(2**64 - 1), "withdrawable_epoch": str(2**64 - 1)}
            entry.update(status="active_ongoing", validator=validator)
        return entry

    def registry(self, route, query, params, data):
        if "body" in query:
            body = json.loads(query["body"]["data"])
            if isinstance(body, list):
                ids, statuses = body, []
            else:
                ids, statuses = body.get("ids", []), body.get("statuses", [])
        else:
            ids = [key for part in params.get("id", []) for key in part.split(",")]
            statuses = params.get("status", [])
        indices = range(self.n)
        if ids:
            values = [self.keys.get(k, self.n) if k.startswith("0x") else int(k) for k in ids]
            indices = sorted({i for i in values if i < self.n})
        if statuses and not {"active", "active_ongoing"}.intersection(statuses):
            indices = []
        require(len(data) == len(indices), f"wrong count for {route}")
        for i, entry in zip(indices, data):
            require(entry == self.row(route, i), f"wrong {route} record at {i}")

    def check(self, query, obj):
        url = urlsplit(query["url"])
        route = url.path.split("/")[-1]
        params = parse_qs(url.query)
        data = obj["data"]
        if route == "genesis":
            require(data == {"genesis_time": str(int.from_bytes(self.raw[:8], "little")),
                             "genesis_validators_root": hexstr(self.raw[8:40]),
                             "genesis_fork_version": hexstr(self.raw[48:52])}, "wrong genesis")
            return
        require(obj["execution_optimistic"] is False, "optimistic genesis")
        if "/duties/" in url.path:
            require(obj["dependent_root"] == self.block, "wrong duties root")
            if "/proposer/" in url.path:
                expected = self.proposers
            else:
                c, = [c for c in self.committees if "0" in c["validators"]]
                expected = [{"slot": c["slot"], "committee_index": c["index"], "validator_index": "0",
                             "pubkey": self.pubkey(0), "committees_at_slot": str(len(self.committees) // 32),
                             "committee_length": str(len(c["validators"])),
                             "validator_committee_index": str(c["validators"].index("0"))}]
        else:
            require(obj["finalized"] is True, "non-final genesis state")
            if route in ("validators", "validator_balances", "validator_identities"):
                self.registry(route, query, params, data)
                return
            if "/validators/" in url.path:
                expected = self.row("validators", int(route))
            elif route == "root":
                expected = {"root": self.block if "/blocks/" in url.path else STATE_ROOT}
            elif route == "fork":
                expected = {"previous_version": hexstr(self.raw[48:52]),
                            "current_version": hexstr(self.raw[52:56]), "epoch": "0"}
            elif route == "finality_checkpoints":
                expected = {k: {"epoch": "0", "root": hexstr(bytes(32))}
                            for k in ("current_justified", "previous_justified", "finalized")}
            elif route == "randao":
                expected = {"randao": self.randao}
            elif route == "committees":
                expected = [c for c in self.committees if all(k not in params or c[k] in params[k]
                                                              for k in ("slot", "index"))]
            else:
                raise AssertionError(f"unchecked route {route}")
        require(data == expected, f"wrong result for {url.path}")


def registry_cases(genesis):
    # Preserve the byte layout of the original server, including row order,
    # booleans, uint64 strings and lowercase hex across HTTP chunk boundaries.
    for route in ("validators", "validator_balances", "validator_identities"):
        query = {"url": "/eth/v1/beacon/states/head/" + route}
        if route == "validator_identities":
            query.update(method="POST", body={"data": "[]", "content-type": "application/json"})
        expected = sha256(b'{"execution_optimistic":false,"finalized":true,"data":[')
        for i in range(genesis.n):
            if i:
                expected.update(b",")
            row = json.dumps(genesis.row(route, i), sort_keys=route == "validators", separators=(",", ":"))
            expected.update(row.encode())
        expected.update(b"]}")
        yield route, query, expected.digest()


def registry_encoding(port, genesis):
    for route, query, digest in registry_cases(genesis):
        status, headers, obj = request(port, query, digest)
        require(status == 200 and headers["Transfer-Encoding"] == "chunked" and len(obj["data"]) == genesis.n,
                f"{route} incomplete registry response")
        for _ in range(2):
            status, headers, obj = request(port, query, digest)
            require(status == 200 and "Transfer-Encoding" not in headers and "Content-Length" in headers
                    and len(obj["data"]) == genesis.n, f"{route} incomplete cached registry response")
    print(f"Verified exact JSON bytes for all three collections of {genesis.n} validators.")


def nimbus(port, rules, genesis):
    require(len(rules) == 442 and len(set(RULES)) == 244, "wrong Nimbus inventory")
    counts = Counter()
    for i in RULES:
        rule = rules[i]
        query = rule["request"]
        status, headers, obj = request(port, query)
        outcome = nimbus_response(i, rule["response"], status, headers, obj)
        if status == 200:
            genesis.check(query, obj)
        counts[outcome] += 1
    require(counts == {200: 94, 400: 104, 404: 14, "status": 31, "shape": 1},
            f"Nimbus coverage changed {counts}")
    print("Nimbus 212/244 matched (94 successes and 118 rejections). "
          "Checked 31 status differences and one identity schema difference.")


def lodestar(port, source, preset, genesis):
    # The Lodestar e2e harness emits repeated ids through its API client,
    # then tests two raw comma forms and one request beyond its server limit.
    columns = int(re.search(r"NUMBER_OF_COLUMNS: (\d+),", preset)[1])
    limit = int(re.search(r"const itemCounts = \[(\d+), NUMBER_OF_COLUMNS\]", source)[1])
    require((limit, columns) == (64, 128), "unexpected Lodestar bounds")
    forms = re.findall(r"/eth/v1/beacon/states/head/validators\?id=([^`]+)", source)
    require(forms == ["${ids}", "1%2C2", "${ids}"], "unexpected Lodestar raw queries")
    head = "/eth/v1/beacon/states/head/"
    cases = []
    for n in (limit, columns):
        for route in ("validators", "validator_balances"):
            cases.append((route, "&id=".join(map(str, range(n))), n))
    cases.extend([("validators", ",".join(map(str, range(limit))), limit),
                  ("validators", ",".join(map(str, range(columns + 1))), columns + 1),
                  ("validators", forms[1], 2)])
    counts = Counter()
    for route, ids, count in cases:
        query = {"url": head + route + "?id=" + ids}
        status, _, obj = request(port, query)
        if count > limit:
            require(status == 414 and obj["message"] == "At most 64 IDs per GET",
                    f"local GET limit changed for {route} with {count} IDs")
            counts["cap"] += 1
        else:
            require(status == 200 and len(obj["data"]) == count,
                    f"Lodestar {query['url']} expected {count} entries, got HTTP {status}")
            genesis.check(query, obj)
            counts["match"] += 1
    require(counts == {"match": 4, "cap": 3}, f"Lodestar coverage changed {counts}")
    print("Lodestar 4/7 matched. Checked three HTTP 414 responses at the local 64-ID GET limit.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, help="path to beacon-rest")
    parser.add_argument("refs", nargs="?", type=Path, help="directory of pinned fixtures")
    parser.add_argument("--list-files", action="store_true", help="print relative fixture paths")
    args = parser.parse_args()
    if args.list_files:
        print(*PINS, sep="\n")
        return
    if not args.binary or not args.refs:
        parser.error("supply beacon-rest and the fixture directory")
    genesis = MainnetGenesis(pinned(args.refs, GENESIS))
    rules = json.loads(pinned(args.refs, NIMBUS))
    source = pinned(args.refs, LODESTAR).decode()
    preset = pinned(args.refs, PRESET).decode()
    with serve(args.binary, args.refs / GENESIS) as port:
        registry_encoding(port, genesis)
        nimbus(port, rules, genesis)
        lodestar(port, source, preset, genesis)


if __name__ == "__main__":
    main()
