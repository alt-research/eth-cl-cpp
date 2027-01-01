#!/usr/bin/env python3
"""Exercise the local checkpoint server using tests/network.py's Fulu/Gloas capture."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import http.client
import http.server
import json
import math
import pathlib
import selectors
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse

from peer_cli import ADDRESS, HOLESKY, PEER, QUIC, TCP

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("build", type=pathlib.Path)
parser.add_argument("capture", type=pathlib.Path)
parser.add_argument("orb", type=pathlib.Path, nargs="?", help="public Orb snapshot")
parser.add_argument("--refs", type=pathlib.Path, help="reference checkouts with minimal vectors")
parser.add_argument("--pending-7816", type=pathlib.Path, help="raw public Orb state at slot 7816")
parser.add_argument("--orb-ptc", type=pathlib.Path, help="public Orb snapshot with PTC and duties")
parser.add_argument("--orb-next", type=pathlib.Path, help="public Orb snapshot with next-epoch committees and duties")
parser.add_argument("--replay-fork", action="store_true", help="use BUILD/beacon to replay to the Gloas fork")
parser.add_argument("--archive-orb", type=pathlib.Path, help="Orb genesis, blocks and payloads through slot 135")
parser.add_argument("--light", type=pathlib.Path, help="verify file and HTTP light client results in JSON and SSZ")
parser.add_argument("--light-checkpoint", action="store_true",
                    help="with --light and --replay-fork, resume from a downloaded finalized Gloas state")
args = parser.parse_args()
if args.pending_7816 and not args.orb:
    parser.error("--pending-7816 requires the Orb snapshot directory for config.yaml")
build, capture, orb = args.build, args.capture, args.orb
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


def request(path, code=200, method="GET", *, payload=None, **headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, "/eth/" + path, body=payload, headers=headers)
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


def raw_hex(value, size):
    data = bytes.fromhex(value.removeprefix("0x"))
    assert len(data) == size and value == hexstr(data)
    return data


def uint64(value):
    return int(value).to_bytes(8, "little")


spec_route = "v1/config/spec"
spec_forks = "phase0 altair bellatrix capella deneb electra fulu gloas heze izar".split()
spec_schedules = {"BLOB_SCHEDULE": "MAX_BLOBS_PER_BLOCK", "GAS_LIMIT_SCHEDULE": "GAS_LIMIT"}
# The pinned configs also contain two experimental forks outside this client's schedule.
experimental = {
    "EIP7805_FORK_VERSION", "EIP7805_FORK_EPOCH", "INCLUSION_LIST_DUE_BPS",
    "MAX_REQUEST_INCLUSION_LIST", "MIN_SLOTS_FOR_INCLUSION_LISTS_REQUESTS",
    "MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST", "EIP8198_FORK_VERSION", "EIP8198_FORK_EPOCH",
    "SLOT_DURATION_MS_EIP8198", "MIN_BLOB_DATA_RETENTION_MS",
}


def spec_fixture(path):
    # Read just the flat scalar and schedule entries in the pinned YAML.
    # Preserve byte widths, including leading zeros and the entire 256-bit TTD.
    result = {}
    for raw in path.read_text().splitlines():
        line = raw.partition("#")[0].rstrip()
        if not line or line == "---":
            continue
        key, value = line.strip().split(":", 1)
        value = value.strip().strip("'\"")
        if key in spec_schedules:
            assert value in ("", "[]")
            result[key] = rows = []
            continue
        dest = result
        if line[0].isspace():
            if key.startswith("- "):
                key = key[2:]
                rows.append({})
            dest = rows[-1]
        assert key not in dest and value, (path, line)
        if value.startswith("0x"):
            value = hexstr(bytes.fromhex(value[2:]))
        elif key not in ("CONFIG_NAME", "PRESET_BASE"):
            value = str(int(value))
        dest[key] = value
    return result


def spec_checks(network, *, errors=False):
    obj, headers = request(spec_route, Accept="application/json")
    assert set(obj) == {"data"} and headers.get_content_type() == "application/json"
    _, head_headers = request(spec_route, method="HEAD")
    assert head_headers.get_content_type() == "application/json"
    assert int(head_headers["Content-Length"]) == int(headers["Content-Length"]) > 0
    if errors:
        request(spec_route + "?epoch=1", 400)
        request(spec_route, 405, method="POST")
        request(spec_route, 406, Accept=binary_type)
        request(spec_route, 406, Accept="application/json;q=0,*/*")
        assert request(spec_route, Accept="application/octet-stream, application/json;q=0.3")[0] == obj
    actual = obj["data"]
    assert not experimental.intersection(actual)
    # beacon-APIs/apis/config/spec.yaml requires quoted integers throughout,
    # including schedule rows and participation weights.
    def decimal(value):
        assert isinstance(value, str) and value.isascii() and value.isdecimal() and str(int(value)) == value

    for key, value in actual.items():
        if key in spec_schedules:
            assert isinstance(value, list)
            for row in value:
                assert set(row) == {"EPOCH", spec_schedules[key]}
                for part in row.values():
                    decimal(part)
        elif key.startswith("PARTICIPATION_FLAG_WEIGHTS"):
            assert isinstance(value, list)
            for weight in value:
                decimal(weight)
        elif key not in ("CONFIG_NAME", "PRESET_BASE", "ENDIANNESS"):
            assert isinstance(value, str), (key, value)
            if value.startswith("0x"):
                assert len(value) > 2 and value == hexstr(bytes.fromhex(value[2:])), (key, value)
            else:
                decimal(value)

    fixture = spec_fixture(network)
    preset = fixture["PRESET_BASE"]
    assert preset in ("mainnet", "minimal")
    expected = {
        "PRESET_BASE": preset, "ENDIANNESS": "little", "GENESIS_SLOT": "0", "GENESIS_EPOCH": "0",
        "FAR_FUTURE_EPOCH": str(2**64 - 1), "DEPOSIT_CONTRACT_TREE_DEPTH": "32",
        "JUSTIFICATION_BITS_LENGTH": "4", "DOMAIN_BEACON_PROPOSER": "0x00000000",
        "DOMAIN_BEACON_ATTESTER": "0x01000000", "DOMAIN_AGGREGATE_AND_PROOF": "0x06000000",
        "DOMAIN_APPLICATION_MASK": "0x00000001", "DOMAIN_PTC_ATTESTER": "0x0c000000",
        "BUILDER_WITHDRAWAL_PREFIX": "0xb0", "VERSIONED_HASH_VERSION_KZG": "0x01",
        "PARTICIPATION_FLAG_WEIGHTS": ["14", "26", "14"],
        "PARTICIPATION_FLAG_WEIGHTS_IZAR": ["15", "26", "15"],
        "SLOTS_PER_EPOCH": "32" if preset == "mainnet" else "8",
        "PTC_SIZE_IZAR": "32" if preset == "mainnet" else "8",
    }
    # The devnet file includes extra client constants and the Orb config
    # carries every supported network field but no preset entries.
    refs = args.refs / "consensus-specs" if args.refs else None
    if refs and (refs / "presets" / preset).is_dir():
        fields = {}
        for fork in spec_forks:
            fields.update(spec_fixture(refs / "presets" / preset / (fork + ".yaml")))
        assert len(fields) == 87
        expected.update(fields)
    if refs and (refs / "configs" / (preset + ".yaml")).is_file():
        fields = spec_fixture(refs / "configs" / (preset + ".yaml"))
        supported = fields.keys() - experimental
        assert len(supported) == 96
        expected.update({key: fixture.get(key, fields[key]) for key in supported})
    else:
        for key in fixture:
            if (key.endswith(("_FORK_VERSION", "_FORK_EPOCH")) and key not in experimental or
                    key in ("CONFIG_NAME", "TERMINAL_TOTAL_DIFFICULTY", "TERMINAL_BLOCK_HASH",
                            "SLOT_DURATION_MS", "DEPOSIT_CHAIN_ID", "DEPOSIT_NETWORK_ID",
                            "DEPOSIT_CONTRACT_ADDRESS", "BLOB_SCHEDULE", "GAS_LIMIT_SCHEDULE")):
                expected[key] = fixture[key]
    for key, value in expected.items():
        assert actual.get(key) == value, (network, key, actual.get(key), value)
    assert actual["SECONDS_PER_SLOT"] == str(int(actual["SLOT_DURATION_MS"]) // 1000)
    assert data("config/deposit_contract") == {
        "chain_id": actual["DEPOSIT_CHAIN_ID"], "address": actual["DEPOSIT_CONTRACT_ADDRESS"]}
    version = actual["GENESIS_FORK_VERSION"]
    schedule = [{"previous_version": version, "current_version": version, "epoch": "0"}]
    for fork in spec_forks[1:]:
        epoch = actual[fork.upper() + "_FORK_EPOCH"]
        if epoch != actual["FAR_FUTURE_EPOCH"]:
            current = actual[fork.upper() + "_FORK_VERSION"]
            schedule.append({"previous_version": version, "current_version": current, "epoch": epoch})
            version = current
    assert data("config/fork_schedule") == schedule
    return actual


def izar_lookup(state=None):
    path = "beacon/states/head/validators/"
    result = data(path + "0")
    assert result["index"] == "0" and int(result["balance"]) >= 0
    v = result["validator"]
    assert "withdrawal_credentials" not in v
    assert data(path + v["pubkey"]) == result
    assert data(path + "0x" + "00" * 8 + v["pubkey"][2:]) == result
    request("v1/" + path + "0x" + "01" * 8 + v["pubkey"][2:], 400)
    request("v1/" + path + "0x" + "00" * 39, 400)
    request("v1/" + path + "0x" + "ff" * 40, 404)
    row = (bytes([int(v["version"])]) + raw_hex(v["pubkey"], 40) + raw_hex(v["vrf_root"], 40) +
           raw_hex(v["execution_address"], 20) + uint64(v["max_effective_balance"]) +
           uint64(v["effective_balance"]) + bytes([v["slashed"]]) +
           b"".join(uint64(v[key]) for key in ("activation_eligibility_epoch", "activation_epoch",
                                             "exit_epoch", "withdrawable_epoch")))
    if state is not None:
        assert row in state


def deposits(fork, state=None, count=None):
    route = "v1/beacon/states/head/pending_deposits"
    obj, headers = request(route)
    assert headers["Eth-Consensus-Version"] == obj["version"] == fork
    metadata = request("v1/beacon/states/head/root")[0]
    for key in ("execution_optimistic", "finalized"):
        assert obj[key] == metadata[key]
    payload = b"".join(raw_hex(row["pubkey"], 48) + raw_hex(row["withdrawal_credentials"], 32) +
                       uint64(row["amount"]) + raw_hex(row["signature"], 96) + uint64(row["slot"])
                       for row in obj["data"])
    if count is not None:
        assert len(obj["data"]) == count
    if state is not None:
        assert payload in state
    for accept in ("application/octet-stream", "application/json;q=0.3, application/octet-stream"):
        raw, headers = request(route, Accept=accept)
        assert raw == payload and headers["Eth-Consensus-Version"] == fork
        assert headers.get_content_type() == "application/octet-stream"
    _, headers = request(route, method="HEAD", Accept="application/octet-stream")
    assert int(headers["Content-Length"]) == len(payload)
    assert request(route, Accept="application/octet-stream;q=0,*/*")[0] == obj
    request(route, 406, Accept="text/plain")
    request(route + "?index=1", 400)
    request("v1/beacon/states/" + zero + "/pending_deposits", 404, Accept="application/octet-stream")


def attesters(epoch, ids, code=200, **headers):
    path = f"v1/validator/duties/attester/{epoch}"
    return request(path, code, "POST", payload=json.dumps(list(map(str, ids))),
                   **{"Content-Type": "application/json; charset=UTF-8", **headers})[0]


partial_route = "v1/beacon/states/head/pending_partial_withdrawals"
consolidation_route = "v1/beacon/states/head/pending_consolidations"


def pending_queue(route, fork, expected=None):
    metadata = request("v1/beacon/states/head/root")[0]
    result, headers = request(route)
    assert headers["Eth-Consensus-Version"] == result["version"] == fork
    for key in ("execution_optimistic", "finalized"):
        assert result[key] == metadata[key]
    if expected is not None:
        assert result["data"] == expected
    keys = (("source_index", "target_index") if route == consolidation_route else
            ("validator_index", "amount", "withdrawable_epoch"))
    raw = b"".join(uint64(row[key]) for row in result["data"] for key in keys)
    payload, headers = request(route, Accept=binary_type)
    assert payload == raw and headers["Eth-Consensus-Version"] == fork
    assert headers.get_content_type() == binary_type
    assert int(request(route, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(raw)
    assert request(route.replace("head", metadata["data"]["root"]))[0] == result
    request(route.replace("head", zero), 404)
    request(route + "?index=1", 400)
    request(route, 406, Accept="text/plain")
    request(route, 405, method="POST")


identities_path = "v1/beacon/states/head/validator_identities"
registry_path = "v1/beacon/states/head/validators"
balances_path = "v1/beacon/states/head/validator_balances"
binary_type = "application/octet-stream"


def post(path, obj, code=200, **headers):
    return request(path, code, "POST", payload=json.dumps(obj),
                   **{"Content-Type": "application/json", **headers})[0]


def proposer_preparations(directory):
    global base, port
    route = "v1/validator/prepare_beacon_proposer"
    flag = "--prepare-proposers"
    one = [flag, "1", "--state-root", genesis_root, start]
    address = "0x" + "aB" * 20
    other = "0x" + "00" * 20
    headers = {"Content-Type": "application/json"}

    def row(index, recipient=address):
        return {"validator_index": str(index), "fee_recipient": recipient}

    def try_index(index):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("POST", "/eth/" + route, body=json.dumps([row(index)]), headers=headers)
            response = conn.getresponse()
            body = response.read()
            if response.status == 200:
                assert not body and response.getheader("Content-Length") == "0"
            else:
                assert response.status == 400 and "capacity" in json.loads(body)["message"]
            return response.status
        finally:
            conn.close()

    for limit in ("0", "-1", "65537"):
        reject(flag, limit, "--state-root", genesis_root, start)
    reject(flag, "2", *one)
    with serve(flag, "1", "--state-root", state_root, before) as port:
        post(route, [row(0)], 404)  # Gloas uses signed preferences.

    # Keep the devnet's Fulu genesis, moving subsequent forks out of this
    # fixture's wall-clock window. Only the expiry test shortens the slots.
    custom = directory / "preparations.yaml"
    lines = []
    for line in config.read_text().splitlines():
        key = line.partition(":")[0]
        if key in ("GLOAS_FORK_EPOCH", "HEZE_FORK_EPOCH", "IZAR_FORK_EPOCH"):
            line = f"{key}: {2**64 - 1}"
        lines.append(line)
    custom.write_text("\n".join(lines) + "\n")
    previous = base
    base = [server, "--port", "0", "--config", custom]
    try:
        with serve("--state-root", genesis_root, start) as port:
            post(route, [row(0)], 404)
        with serve(*one) as port:
            for method in ("GET", "HEAD"):
                assert request(route, 405, method)[1]["Allow"] == "POST"
            post(route + "?slot=0", [row(0)], 400)
            post(route, [row(0)], 403, Origin="null")
            post(route, [row(0)], 403, Host="other.invalid")
            post(route, [row(0)], 415, **{"Content-Type": "text/plain"})
            request(route, 413, "POST", payload=b"", **headers, **{"Content-Length": "262145"})
            post(route, [row(0)] * 2049, 413)
            for invalid in (None, {}, [None], [row("")], [row(-1)], [row("01")], [row(2**64)],
                            [dict(row(0), validator_index=0)], [dict(row(0), extra=1)],
                            [{"fee_recipient": address}], [{"validator_index": "0"}],
                            [row(0, "0x" + "aa" * 19)], [row(0, "0x" + "aa" * 21)],
                            [row(0, "0x" + "XX" * 20)], [row(0, address[2:])],
                            [row(0, None)], [row(0), row(1, "bad")]):
                post(route, invalid, 400)
            duplicate = json.dumps([row(0)]).replace('{"validator_index"', '{"validator_index":"1","validator_index"')
            for raw in ("", "[", duplicate, "[]\0[]", "[" * 500 + "]" * 500):
                request(route, 400, "POST", payload=raw, **headers)
            # No malformed or oversized request may have occupied the sole
            # entry. Accept and refresh even a currently unknown index.
            assert post(route, []) == b""
            unknown = 2**64 - 1
            assert post(route, [row(unknown), row(unknown, other)]) == b""
            assert post(route, [row(unknown)], **{"Content-Type": "application/json; charset=utf-8"}) == b""
            assert try_index(0) == 400
        with serve(*one) as port:
            # Restart drops all mappings. A rejected batch inserts nothing,
            # even when only its final entry exceeded capacity.
            post(route, [row(0), row(1)], 400)
            with concurrent.futures.ThreadPoolExecutor(4) as clients:
                results = list(clients.map(try_index, range(2, 6)))
            assert sorted(results) == [200, 400, 400, 400]
            assert try_index(2 + results.index(200)) == 200
        with serve(flag, "2048", "--state-root", genesis_root, start) as port:
            assert post(route, [row(i) for i in range(2048)]) == b""
            assert try_index(2048) == 400
            assert try_index(0) == 200

        custom.write_text("\n".join("SLOT_DURATION_MS: 80" if line.startswith("SLOT_DURATION_MS:") else line
                                    for line in lines) + "\n")
        with serve(*one) as port:
            per_epoch = int(data("config/spec")["SLOTS_PER_EPOCH"])

            def epoch():
                # The checkpoint is at slot zero, so sync_distance is the
                # server's own wall slot. Bracket calls crossing a boundary.
                return int(data("node/syncing")["sync_distance"]) // per_epoch

            deadline = time.monotonic() + 15
            post(route, [row(0)])
            first = epoch()
            while epoch() == first:
                assert time.monotonic() < deadline
                time.sleep(0.05)
            lower = epoch()
            post(route, [row(0, other)])
            upper = epoch()
            while True:
                observed = epoch()
                if try_index(1) == 200:
                    assert epoch() >= lower + 3
                    break
                assert observed < upper + 3 and time.monotonic() < deadline
                time.sleep(0.05)
    finally:
        base = previous


def identity_snapshots(directory, deneb, schedule):
    global base, port
    # Bind the existing signed Holešky ENR to a disposable copy of a minimal
    # Deneb state. Only the genesis validators root and current fork version
    # enter its fork digest. Never use this fixture to contact a peer.
    network = directory / "identity.yaml"
    network.write_text(schedule.replace("DENEB_FORK_VERSION: 0x04000001",
                                        "DENEB_FORK_VERSION: 0x05017000"))
    state = bytearray(deneb)
    state[8:40] = raw_hex(HOLESKY, 32)
    state[52:56] = raw_hex("0x05017000", 4)
    checkpoint = directory / "identity.ssz"
    checkpoint.write_bytes(state)
    summary = subprocess.check_output([build / "beacon", "state", "--config", network, checkpoint],
                                      text=True, timeout=30)
    root = summary.split("state_root ")[1].split()[0]
    path = directory / "identity.json"
    options = ["--identity-snapshot", path, "--state-root", root, checkpoint]
    route = "v1/node/identity"
    # The ENR sequence is 20. Metadata has a separate sequence.
    compact = {"data": {"enr": QUIC, "metadata": {"seq_number": "37"}}}
    ip = "/ip4/136.243.170.178"
    suffix = "/p2p/" + quic_id
    verified = dict(enr=QUIC, peer_id=quic_id,
                    p2p_addresses=[ip + "/tcp/9000" + suffix, ip + "/udp/9001/quic-v1" + suffix],
                    discovery_addresses=[ip + "/udp/9000" + suffix],
                    metadata=dict(seq_number="37", attnets="0x0000000000060000", syncnets="0x00"))
    previous = base
    base = [server, "--port", "0", "--config", network]
    try:
        for value in (compact, {"data": dict(verified, p2p_addresses=verified["p2p_addresses"][::-1])}):
            path.write_text(json.dumps(value))
            with serve(*options) as port:
                path.unlink()
                response, headers = request(route)
                assert response == {"data": verified}
                assert request(route, method="HEAD")[1]["Content-Length"] == headers["Content-Length"]
                request(route, 406, Accept=binary_type)
                request(route, 405, method="POST")
                request(route + "?enr=1", 400)
                request("v1/node/peers", 503)
        for invalid in (dict(peer_id=PEER), dict(enr=QUIC[:-2] + "AA"),
                        dict(p2p_addresses=[ADDRESS]), dict(discovery_addresses=[]),
                        dict(p2p_addresses=[verified["p2p_addresses"][0]] * 2),
                        dict(metadata=dict(seq_number="37", syncnets="0x01")),
                        dict(metadata=dict(seq_number="37", attnets="0x0000000000000000")),
                        dict(metadata=dict(seq_number="37", custody_group_count="8")),
                        dict(unknown="value")):
            path.write_text(json.dumps({"data": {**verified, **invalid}}))
            reject(*options)
        path.write_text(json.dumps(compact))
        own_peers = directory / "self.json"
        own_peers.write_text(json.dumps(peer_list(quic)))
        assert b"own peer list" in reject("--peer-snapshot", own_peers, *options)
    finally:
        base = previous


def builder_registrations(directory):
    global base, port
    route = "v1/validator/register_validator"
    flag = "--builder-registration-port"
    # Public mainnet registration from flashbots/mev-boost-relay 7acedf38425f0e43a5b628d29f78ba55586ae502
    # internal/investigations/validator-registration-signature-check/main_test.go
    key = "0x84e975405f8691ad7118527ee9ee4ed2e4e8bae973f6e29aa9ca9ee4aea83605ae3536d22acc9aa1af0545064eacf82e"
    message = dict(pubkey=key, fee_recipient="0xdb65fed33dc262fe09d9a2ba8f80b329ba25f941",
                   gas_limit="30000000", timestamp="1606824043")
    signature = ("0xaf12df007a0c78abb5575067e5f8b089cfcc6227e4a91db7dd8cf517fe86fb944ead859f0781277d9b78c672e4a18c5d"
                 "06368b603374673cf2007966cece9540f3a1b3f6f9e1bf421d779c4e8010368e6aac134649c7a009210780d401a778a5")
    item = dict(message=message, signature=signature)
    unknown = dict(item, message=dict(message, pubkey="0x" + "00" * 48))
    wire = (raw_hex(message["fee_recipient"], 20) + uint64(message["gas_limit"]) +
            uint64(message["timestamp"]) + raw_hex(key, 48) + raw_hex(signature, 96))
    assert len(wire) == 180
    binary = {"Content-Type": binary_type}
    calls = []

    class Relay(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            calls.append((self.path, self.headers["Content-Type"], self.headers.get("X-Test"), json.loads(body)))
            self.send_response(self.server.status)
            if self.server.status == 307:
                self.send_header("Location", "/forbidden-redirect")
            self.send_header("Content-Length", "0")
            self.end_headers()

    def checkpoint(kind):
        # Change only a disposable checkpoint. The captured signature requires
        # the mainnet genesis version and the builder domain's zero root.
        state = bytearray(start.read_bytes())
        offset = 176 + 64 * 64 + 4 + 84
        at = int.from_bytes(state[offset:offset + 4], "little")
        state[at:at + 48] = raw_hex(key, 48)
        if kind == "pending":
            state[at + 89:at + 105] = b"\xff" * 16
        elif kind == "exited":
            state[at + 105:at + 113] = uint64(0)
        path = directory / f"{kind}.ssz"
        path.write_bytes(state)
        summary = subprocess.check_output([build / "beacon", "state", "--config", network, path],
                                          text=True, timeout=30)
        return ["--state-root", summary.split("state_root ")[1].split()[0], path]

    for bad in ("0", "65536", "http://127.0.0.1:1"):
        reject(flag, bad, "--state-root", genesis_root, start)
    settings = {"GENESIS_FORK_VERSION": "0x00000000", "GLOAS_FORK_EPOCH": str(2**64 - 1),
                "HEZE_FORK_EPOCH": str(2**64 - 1), "IZAR_FORK_EPOCH": str(2**64 - 1)}
    lines = []
    for line in config.read_text().splitlines():
        name = line.partition(":")[0]
        lines.append(f"{name}: {settings[name]}" if name in settings else line)
    network = directory / "builder.yaml"
    network.write_text("\n".join(lines) + "\n")
    with http.server.HTTPServer(("127.0.0.1", 0), Relay) as relay:
        relay.status = 200
        thread = threading.Thread(target=relay.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        flags = [flag, str(relay.server_port)]
        previous = base
        try:
            with serve(*flags, "--state-root", state_root, before) as port:
                post(route, [item], 404)
            base = [server, "--port", "0", "--config", network]
            active = checkpoint("active")
            with serve(*active) as port:
                post(route, [item], 500)
            with serve(*flags, *checkpoint("exited")) as port:
                assert post(route, [item]) == b""
            with serve(*flags, *active) as port:
                assert request(route, 405)[1]["Allow"] == "POST"
                post(route, [item], 403, Origin="null")
                post(route + "?url=ignored", [item], 400)
                post(route, [item], 415, **{"Content-Type": "text/plain"})
                assert post(route, [unknown]) == b""
                assert post(route, []) == b""
                assert request(route, 200, "POST", payload=b"", **binary)[0] == b""
                for bad in (wire[:-1], wire + bytes(1), wire * 513, wire[:-1] + bytes([wire[-1] ^ 1])):
                    request(route, 400, "POST", payload=bad, **binary)
                for bad in (None, [{}], [item] * 513, [dict(item, extra="bad")],
                            [dict(item, signature="0x00")], [dict(item, message=dict(message, gas_limit=1))],
                            [dict(item, message=dict(message, timestamp=str(2**64)))],
                            [item, dict(item, message=dict(message, gas_limit="30000001"))]):
                    post(route, bad, 400)
                duplicate = json.dumps([item]).replace('"pubkey":', '"pubkey":"bad","pubkey":')
                request(route, 400, "POST", payload=duplicate, **{"Content-Type": "application/json"})
                assert not calls
                assert post(route, [unknown, item], **{"X-Test": "local"}) == b""
                assert request(route, 200, "POST", payload=wire, **binary)[0] == b""
                expected = ("/eth/v1/builder/validators", "application/json", None, [item])
                assert calls == [expected] * 2
                for relay.status, response in ((400, 400), (307, 500), (500, 500), (204, 500)):
                    post(route, [item], response)
                assert calls == [expected] * 6
            relay.status = 200
            with serve(*flags, *checkpoint("pending")) as port:
                assert post(route, [item]) == b""
            network.write_text(network.read_text().replace("GENESIS_FORK_VERSION: 0x00000000",
                                                           "GENESIS_FORK_VERSION: 0x00000001"))
            with serve(*flags, *active) as port:
                post(route, [item], 400)
            assert calls == [expected] * 7
        finally:
            base = previous
            relay.shutdown()
            thread.join(timeout=5)


liveness_path = "v1/validator/liveness/"


def check_live(epoch, ids, observed):
    ids = list(ids)
    reply = post(liveness_path + str(epoch), list(map(str, ids)))
    expected = [{"index": str(i), "is_live": i in observed} for i in ids]
    assert reply == {"data": expected}, (epoch, ids[:3], len(ids))
    assert all(type(row["is_live"]) is bool for row in reply["data"])


def liveness(state, fork, blocks=(), mainnet=False):
    # Compare against the SSZ participating validators and the distinct
    # authenticated signed block inputs. A scheduled duty alone is insufficient.
    def number(buf, pos, size=8):
        assert pos + size <= len(buf)
        return int.from_bytes(buf[pos:pos+size], "little")

    slots, history, mixes = (32, 8192, 65536) if mainnet else (8, 64, 64)
    slot = number(state, 40)
    current = slot // slots
    reg = 176 + history * 64 + 4 + (0 if fork in ("heze", "izar") else 84)
    registry, balances = number(state, reg, 4), number(state, reg+4, 4)
    # RANDAO mixes and slashings precede the two dynamic participation fields.
    flags = reg + 8 + mixes * 32 + history * 8
    previous, present = number(state, flags, 4), number(state, flags+4, 4)
    count = (previous - balances) // 8
    assert count and balances - registry == count * (150 if fork == "izar" else 121)
    live = {}
    for epoch in range(max(0, current-1), current+1):
        start_at = present if epoch == current else previous
        if fork != "phase0":
            assert present - previous == count and start_at + count <= len(state)
            live[epoch] = {i for i, flags in enumerate(state[start_at:start_at+count]) if flags}
        else:
            # Minimal sanity/blocks/attestation has one PendingAttestation.
            # All four bits of slot 8 committee 0 are set. The pinned members
            # come from Phase0 compute_shuffled_index over 64 active indices
            # at positions 0..3, epoch 1, RANDAO mix 63 and 10 rounds.
            pending = state[start_at:present if epoch < current else len(state)]
            live[epoch] = set()
            if pending:
                assert count == 64 and epoch == 1 and number(pending, 0, 4) == 4
                assert number(pending, 8) == 8 and number(pending, 16) == 0
                assert pending[4 + number(pending, 4, 4):] == b"\x1f"
                live[epoch].update((2, 9, 25, 43))
    for block in blocks:
        if isinstance(block, pathlib.Path):
            with block.open("rb") as stream:
                stream.seek(number(stream.read(4), 0, 4))
                header = stream.read(16)
        else:
            at = number(block, 0, 4)
            header = block[at:at+16]
        proposed, index = number(header, 0), number(header, 8)
        assert 0 < proposed <= slot and index < count
        if proposed // slots in live:
            live[proposed // slots].add(index)
    for epoch, observed in live.items():
        for first in range(0, count, 2048):
            check_live(epoch, range(first, min(first + 2048, count)), observed)
    return live


def liveness_rejections(observed):
    path = liveness_path + "4"
    for method in ("GET", "HEAD", "PUT"):
        assert request(path, 405, method)[1]["Allow"] == "POST"
    for epoch in ("2", "5", "-1", str(2**64), "head", "4?index=0"):
        post(liveness_path + epoch, ["0"], 400)
    post(path, ["0"], 406, Accept=binary_type)
    post(path, ["0"], 415, **{"Content-Type": "text/plain"})
    for ids in ([], ["0", "256"], ["-1"], ["00"], [str(2**64)], [0], [True], [None],
                [["0"]], {"indices": ["0"]}, ["0"] * 2049):
        post(path, ids, 400)
    for body in ("", '["0",', '["0"][]'):
        request(path, 400, "POST", payload=body, **{"Content-Type": "application/json"})
    request(path, 413, "POST", payload=b"", **{"Content-Length": "65537", "Content-Type": "application/json"})
    # Preserve duplicates, order and epoch separation, even at the batch limit.
    ids = [232, 136, 69, 136] * 512
    assert observed[4].intersection(ids) == {136} and observed[3].issuperset(ids)
    with concurrent.futures.ThreadPoolExecutor(4) as clients:
        list(clients.map(lambda epoch: check_live(epoch, ids, observed[epoch]), (3, 4, 4, 3)))


def registry_records(state, fork, rows):
    # Read the minimal preset's validator and balance lists directly. Heze
    # removes the Eth1 fields and Izar replaces the first 80 bytes of each row.
    offset = 176 + 64 * 64 + 4 + (0 if fork in ("heze", "izar") else 84)

    def number(buf, pos, width=8):
        assert pos + width <= len(buf)
        return int.from_bytes(buf[pos:pos+width], "little")

    start = number(state, offset, 4)
    balances = number(state, offset + 4, 4)
    width = 150 if fork == "izar" else 121
    assert balances - start == width * len(rows)
    for i, row in enumerate(rows):
        record = state[start+i*width:start+(i+1)*width]
        if fork == "izar":
            fields = {"version": str(record[0]), "pubkey": hexstr(record[1:41]),
                      "vrf_root": hexstr(record[41:81]), "execution_address": hexstr(record[81:101]),
                      "max_effective_balance": str(number(record, 101))}
        else:
            fields = {"pubkey": hexstr(record[:48]), "withdrawal_credentials": hexstr(record[48:80])}
        common = record[-41:]
        fields.update(effective_balance=str(number(common, 0)), slashed=bool(common[8]),
                      activation_eligibility_epoch=str(number(common, 9)), activation_epoch=str(number(common, 17)),
                      exit_epoch=str(number(common, 25)), withdrawable_epoch=str(number(common, 33)))
        assert row["index"] == str(i) and row["balance"] == str(number(state, balances + 8*i))
        assert row["validator"] == fields and type(row["validator"]["slashed"]) is bool, (fork, i)


def registry_checks(count=None, state=None, fork=None):
    single = request(registry_path + "/0")[0]
    pair = [single["data"], request(registry_path + "/1")[0]["data"]]
    meta = {k: single[k] for k in ("execution_optimistic", "finalized")}
    balances = [{k: r[k] for k in ("index", "balance")} for r in pair]
    key = pair[0]["validator"]["pubkey"]
    ids = ["1", key, "0", str(2**64 - 1), "0x" + "ff" * ((len(key) - 2) // 2)]
    if len(key) == 82:
        ids.append("0x" + "00" * 8 + key[2:])
        request(registry_path + "?id=0x" + "ff" * 8 + key[2:], 400)
    else:
        request(registry_path + "?id=0x" + "00" * 40, 400)
    query = "?id=" + ",".join(ids[:-1]) + "&id=" + ids[-1]
    expected = {**meta, "data": pair}
    assert request(registry_path + query)[0] == expected
    assert request(registry_path + query.replace(",", "%2C"))[0] == expected
    assert post(registry_path, {"ids": ids, "statuses": None}) == expected
    assert request(balances_path + query)[0] == post(balances_path, ids) == {**meta, "data": balances}
    identities = [{"index": r["index"], "pubkey": "0x" + r["validator"]["pubkey"][2:].zfill(96),
                   "activation_epoch": r["validator"]["activation_epoch"]} for r in pair]
    assert post(identities_path, ids) == {**meta, "data": identities}
    assert post(identities_path, ids, Accept=binary_type) == b"".join(
        uint64(r["index"]) + raw_hex(r["pubkey"], 48) + uint64(r["activation_epoch"]) for r in identities)
    assert post(identities_path, [ids[3]], Accept=binary_type) == b""
    assert post(identities_path, [ids[3]])["data"] == []
    encoded = b"".join(uint64(r["index"]) + uint64(r["balance"]) for r in pair)
    assert request(balances_path + query, Accept=binary_type)[0] == encoded
    assert request(balances_path + query.replace(",", "%2c"), Accept=binary_type)[0] == encoded
    assert post(balances_path, ids, Accept=binary_type) == encoded
    assert request(balances_path + query, Accept=binary_type + ";q=0.5,application/json")[0]["data"] == balances
    for path in (registry_path, balances_path):
        assert request(path + "?id=" + ids[3])[0]["data"] == []
        assert request(path, method="HEAD")[1]["Transfer-Encoding"] == "chunked"
    assert request(balances_path + "?id=" + ids[3], Accept=binary_type)[0] == b""
    if count is None:
        return
    everyone = request(identities_path, method="POST")[0]
    assert everyone == post(identities_path, [])
    assert [int(row["index"]) for row in everyone["data"]] == list(range(count))
    validators, headers = request(registry_path)
    assert headers["Transfer-Encoding"] == "chunked"
    assert [int(v["index"]) for v in validators["data"]] == list(range(count))
    if state is not None:
        registry_records(state, fork, validators["data"])
    assert everyone["data"] == [
        {"index": r["index"], "pubkey": "0x" + r["validator"]["pubkey"][2:].zfill(96),
         "activation_epoch": r["validator"]["activation_epoch"]} for r in validators["data"]]
    assert validators == post(registry_path, {"ids": None, "statuses": []})
    assert validators == post(registry_path, {})
    values = request(balances_path)[0]
    assert values["data"] == [{k: r[k] for k in ("index", "balance")} for r in validators["data"]]
    assert values == post(balances_path, []) == request(balances_path, method="POST")[0]
    for status in ("pending", "active", "exited", "withdrawal", "active_ongoing"):
        filtered = [r for r in validators["data"] if r["status"] == status or
                    r["status"].startswith(status + "_")]
        assert request(f"{registry_path}?status={status}")[0]["data"] == filtered
        assert post(registry_path, {"statuses": [status]})["data"] == filtered


def registry_limits(state):
    # Check balances directly against the little-endian SSZ values in the captured state.
    offset = int.from_bytes(state[4364:4368], "little")
    raw = b"".join(uint64(i) + state[offset + i*8:offset + i*8 + 8] for i in range(256))
    assert request(balances_path, Accept=binary_type)[0] == raw
    assert request(balances_path, method="POST", Accept=binary_type)[0] == raw
    registry = int.from_bytes(state[4360:4364], "little")
    raw_ids = b"".join(uint64(i) + state[pos:pos+48] + state[pos+97:pos+105]
                       for i, pos in enumerate(range(registry, offset, 121)))
    assert request(identities_path, method="POST", Accept=binary_type)[0] == raw_ids
    for method in ("GET", "HEAD", "PUT"):
        assert request(identities_path, 405, method)[1]["Allow"] == "POST"
    post(identities_path, {}, 400)
    post(identities_path, ["a"], 400)
    post(identities_path, ["0", "0"], 400)
    post(identities_path, ["0"], 406, Accept="text/plain")
    post(identities_path + "?id=0", [], 400)
    ids = list(map(str, range(2049)))
    post(identities_path, ids, 413)
    assert request(registry_path + "?id=1,2&status=pending,exited&status=active")[0] == post(
        registry_path, {"ids": ["2", "1"], "statuses": ["active_ongoing"]})
    assert request(registry_path + "?id=1%2C2&status=pending%2cactive")[0] == post(
        registry_path, {"ids": ["1", "2"], "statuses": ["pending", "active"]})
    assert not post(registry_path, {"ids": ["0"], "statuses": ["withdrawal_done"]})["data"]
    for path in (registry_path, balances_path):
        assert len(request(path + "?id=" + ",".join(ids[:64]))[0]["data"]) == 64
        request(path + "?id=" + ",".join(ids[:65]), 414)
        request(path + "?id=" + "%2C".join(ids[:65]), 414)
        payload = lambda values: {"ids": values} if path == registry_path else values
        assert len(post(path, payload(ids[:2048]))["data"]) == 256
        post(path, payload(ids), 413)
        for query in ("id=", "id=1,", "id=0&id=0", "id=-1", "id=18446744073709551616",
                      "id=%2C1", "id=1%2c", "id=0%2C%2c2", "id=0,%2c2", "id=1%2C1",
                      "id=1%", "id=1%2", "id=1%252C2", "id=1%26id%3D2", "id=0%002",
                      "id=0x" + "gg" * 48, "id=0x11", "bogus=1"):
            request(path + "?" + query, 400)
        for invalid in ([0], [None], [["1"]], ["1", "1"], [""], ["not-a-key"]):
            post(path, payload(invalid), 400)
        post(path + "?id=0", payload(["0"]), 400)
        post(path, payload(["1"]), 415, **{"Content-Type": "text/plain"})
        assert request(path, 405, method="PUT")[1]["Allow"] == "GET, HEAD, POST"
        request(path, 406, Accept="text/plain")
        post(path.replace("/head/", "/" + zero + "/"), payload([]), 404)
        for body in ('{"ids":["1"],"ids":["2"]}', '[', '[' * 5000 + ']' * 5000):
            request(path, 400, "POST", payload=body, **{"Content-Type": "application/json"})
    request(registry_path, 406, Accept=binary_type)
    request(registry_path, 400, "POST")
    request(balances_path + "?status=active", 400)
    post(balances_path, {}, 400)
    for query in ("status=active,active", "status=activ", "status=", "status=ongoing"):
        request(registry_path + "?" + query, 400)
    for filters in ([], None, {"ids": "1"}, {"statuses": [1]}, {"status": ["active"]},
                    {"statuses": ["bad-status"]}, {"statuses": ["active", "active"]}):
        post(registry_path, filters, 400)


lookahead_path = "v1/beacon/states/head/proposer_lookahead"
sync_path = "v1/beacon/states/head/sync_committees"
builders_path = "v1/beacon/states/head/builders"
proposer_v2 = "v2/validator/duties/proposer/"


def scheduled_proposers(fork, state, slots):
    # Decode the two epochs and the corresponding keys straight from SSZ.
    # Heze drops the Eth1 fields. Izar also drops both sync committees and
    # stores a version byte before each 40-byte proposer key.
    history, mixes, seats = (64, 64, 32) if slots == 8 else (8192, 65536, 512)
    heze, izar = fork in ("heze", "izar"), fork == "izar"
    reg = 176 + history * 64 + 4 + (0 if heze else 84)
    validators = int.from_bytes(state[reg:reg+4], "little")
    balances = int.from_bytes(state[reg+4:reg+8], "little")
    width = 150 if izar else 121
    first_sync = reg + 8 + mixes * 32 + history * 8 + 8 + 1 + 3 * 40 + 4
    execution = first_sync + (0 if izar else 2 * (seats + 1) * 48)
    # Execution header offset or latest hash, withdrawal cursors and history,
    # optional deposit start index, churn fields and three pending queues.
    start = execution + (4 if fork == "fulu" else 32) + 20 + (0 if heze else 8) + 5 * 8 + 3 * 4
    first = int.from_bytes(state[40:48], "little") // slots * slots
    rows = []
    for pos in range(start, start + 16 * slots, 8):
        index = int.from_bytes(state[pos:pos+8], "little")
        at = validators + index * width
        assert at + width <= balances
        key = state[at+1:at+41] if izar else state[at:at+48]
        rows.append(dict(slot=str(first + len(rows)), validator_index=str(index), pubkey=hexstr(key)))
    return rows


def signed_proposers(rows, blocks):
    expected = {int(row["slot"]): int(row["validator_index"]) for row in rows}
    assert blocks
    for path in blocks:
        raw = path.read_bytes()
        at = int.from_bytes(raw[:4], "little")
        slot = int.from_bytes(raw[at:at+8], "little")
        assert expected[slot] == int.from_bytes(raw[at+8:at+16], "little")


def lookahead(fork, epoch, state, slots=8):
    obj, headers = request(lookahead_path)
    assert headers["Eth-Consensus-Version"] == obj["version"] == fork
    meta = request("v1/beacon/states/head/root")[0]
    for key in ("execution_optimistic", "finalized"):
        assert obj[key] == meta[key]
    assert len(obj["data"]) == 2 * slots
    proposals = scheduled_proposers(fork, state, slots)
    assert obj["data"] == [row["validator_index"] for row in proposals]
    assert data(f"validator/duties/proposer/{epoch}") == proposals[:slots]
    for offset in (0, 1):
        selected = epoch + offset
        # V2 depends on the block immediately before the preceding epoch.
        # The genesis state has no block root in its history ring yet.
        if int.from_bytes(state[40:48], "little"):
            decision = max(0, (selected - 1) * slots - 1)
            at = 176 + 32 * (decision % (64 if slots == 8 else 8192))
            anchor = hexstr(state[at:at+32])
        else:
            anchor = header_root(dict(slot=0, proposer_index=0, parent_root=zero,
                                      state_root=meta["data"]["root"], body_root=hexstr(state[144:176])))
        expected = proposals[offset * slots:(offset + 1) * slots]
        assert request(proposer_v2 + str(selected))[0] == {
            "dependent_root": anchor, "execution_optimistic": meta["execution_optimistic"], "data": expected}
    request(f"v1/validator/duties/proposer/{epoch+1}", 400)
    request(proposer_v2 + str(epoch+2), 400)
    raw = b"".join(uint64(v) for v in obj["data"])
    assert raw in state
    body, headers = request(lookahead_path, Accept=binary_type)
    assert body == raw and headers["Eth-Consensus-Version"] == fork
    assert request(lookahead_path.replace("head", meta["data"]["root"], 1))[0] == obj
    assert int(request(lookahead_path, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(raw)
    request(lookahead_path + "?epoch=0", 400)
    request(lookahead_path, 406, Accept="text/plain")
    request(lookahead_path.replace("head", zero, 1), 404)
    return proposals[slots:]


sync_duty = "v1/validator/duties/sync/"
payment_path = "v1/beacon/states/head/builder_pending_payments"
withdrawal_path = "v1/beacon/states/head/builder_pending_withdrawals"


sync_rewards_path = "v1/beacon/rewards/sync_committee/"


def sync_rewards(block_id="head", before=None, mainnet=False):
    route = sync_rewards_path + block_id
    obj = request(route, method="POST")[0]
    assert post(route, []) == obj
    block = request("v2/beacon/blocks/" + block_id, Accept="application/json")[0]
    msg = block["data"]["message"]
    root = data("beacon/blocks/" + block_id + "/root")["root"]
    for alias in (msg["slot"], root):
        assert post(sync_rewards_path + alias, []) == obj
    for key in ("execution_optimistic", "finalized"):
        assert obj[key] == block[key]

    # Independently apply Altair sync committee reward constants, including duplicate seats.
    members = data("beacon/states/head/sync_committees")["validators"]
    bits = raw_hex(msg["body"]["sync_aggregate"]["sync_committee_bits"], len(members) // 8)
    validators = data("beacon/states/head/validators")
    slots = 32 if mainnet else 8
    epoch = int(msg["slot"]) // slots
    active = sum(int(row["validator"]["effective_balance"]) for row in validators
                 if int(row["validator"]["activation_epoch"]) <= epoch < int(row["validator"]["exit_epoch"]))
    increment = 10**9
    base_reward = increment * 64 // math.isqrt(active)
    reward = base_reward * (active // increment) * 2 // 64 // slots // len(members)
    expected = {}
    signers = 0
    for i, member in enumerate(members):
        voted = bits[i // 8] >> (i % 8) & 1
        signers += voted
        expected[member] = expected.get(member, 0) + (reward if voted else -reward)
    rows = [{"validator_index": index, "reward": str(expected[index])} for index in sorted(expected, key=int)]
    assert obj["data"] == rows
    if before is not None:
        # A genesis fixture has no other changes. The proposer gets a separate bonus for each signer.
        bonus = signers * (reward * 8 // 56)
        assert len(validators) == len(before)
        for row in validators:
            index = row["index"]
            delta = int(row["balance"]) - before[index]
            assert delta == expected.get(index, 0) + (bonus if index == msg["proposer_index"] else 0)
    if mainnet:
        assert len(expected) < len(members)

    first = rows[0]["validator_index"]
    key = validators[int(first)]["validator"]["pubkey"]
    assert post(route, [first, key]) == {**obj, "data": rows[:1]}
    assert post(route, ["0x" + "ff" * 48, str(2**64 - 1)])["data"] == []
    absent = set(r["index"] for r in validators) - set(members)
    if absent:
        assert post(route, [next(iter(absent))])["data"] == []
    for invalid in (["0", "0"], [1], ["-1"], ["0x14"], {}, None, [["1"]]):
        post(route, invalid, 400)
    post(route, list(map(str, range(2049))), 413)
    post(route, [], 406, Accept=binary_type)
    post(route, [], 415, **{"Content-Type": "text/plain"})
    post(route + "?id=0", ["0"], 400)
    post(sync_rewards_path + "0x1234", [], 400)
    post(sync_rewards_path + zero, [], 404)
    assert request(route, 405)[1]["Allow"] == "POST"
    return signers


def sync_committees(epoch, state, distinct=False, heze=False, mainnet=False):
    # Parse fixed sections independently from the REST output. The historical roots
    # and slashings vector both have length 64 (minimal) or 8192 (mainnet).
    history, mixes, seats, epochs = (8192, 65536, 512, 256) if mainnet else (64, 64, 32, 8)
    registry_offset = 176 + history*64 + 4 + (0 if heze else 84)
    first_sync = registry_offset + 8 + mixes*32 + history*8 + 8 + 1 + 3*40 + 4
    registry = int.from_bytes(state[registry_offset:registry_offset+4], "little")
    end = int.from_bytes(state[registry_offset+4:registry_offset+8], "little")
    indices = {state[pos:pos+48]: str(i) for i, pos in enumerate(range(registry, end, 121))}
    keys = {i: hexstr(key) for key, i in indices.items()}
    period = epoch // epochs
    metadata = request("v1/beacon/states/head/root")[0]
    committees = []
    for number in range(2):
        first = (period + number) * epochs
        offset = first_sync + number * (seats + 1) * 48
        members = [indices[state[pos:pos+48]] for pos in range(offset, offset + seats*48, 48)]
        committees.append(members)
        width = seats // 4
        expected = {"validators": members,
                    "validator_aggregates": [members[i:i+width] for i in range(0, seats, width)]}
        result = request(f"{sync_path}?epoch={first}")[0]
        assert result["data"] == expected
        for key in ("execution_optimistic", "finalized"):
            assert result[key] == metadata[key]
        assert request(f"{sync_path}?epoch={first + epochs - 1}")[0] == result
        if number == 0:
            assert request(sync_path)[0] == result
        positions = {}
        for i, member in enumerate(members):
            positions.setdefault(member, []).append(str(i))
        if mainnet:
            assert len(positions) < seats
        ids = list(reversed(keys))
        expected_duties = [{"pubkey": keys[i], "validator_index": i,
                            "validator_sync_committee_indices": positions[i]} for i in ids if i in positions]
        duties = post(sync_duty + str(first), ids + [members[0]])
        assert duties == {"data": expected_duties, "execution_optimistic": metadata["execution_optimistic"]}
        assert post(sync_duty + str(first + epochs - 1), ids) == duties
        missing = set(ids) - set(members)
        if missing:
            assert post(sync_duty + str(first), list(missing))["data"] == []
    if distinct:
        assert committees[0] != committees[1]
    for bad in (str(period*epochs - 1), str((period+2)*epochs), "-1", "0&epoch=0", "18446744073709551616", ""):
        request(sync_path + "?epoch=" + bad, 400)
        post(sync_duty + bad, ["0"], 400)
    request(sync_path + "?slot=0", 400)
    request(sync_path.replace("head", zero), 404)
    request(sync_path, 406, Accept=binary_type)
    duty = sync_duty + str(epoch)
    for invalid in ([], [0], ["-1"], [str(len(keys))], ["0"] * 8193):
        post(duty, invalid, 400)
    post(duty + "?id=0", ["0"], 400)
    post(duty, ["0"], 406, Accept=binary_type)
    post(duty, ["0"], 415, **{"Content-Type": "text/plain"})
    assert request(duty, 405)[1]["Allow"] == "POST"


def builder_queues(fork, state, slots=8, case=None):
    def withdrawal_bytes(row):
        return raw_hex(row["fee_recipient"], 20) + uint64(row["amount"]) + uint64(row["builder_index"])

    meta = request("v1/beacon/states/head/root")[0]
    for route in (payment_path, withdrawal_path):
        result, headers = request(route)
        assert result["version"] == headers["Eth-Consensus-Version"] == fork
        for key in ("execution_optimistic", "finalized"):
            assert result[key] == meta[key]
        rows = result["data"]
        if route == payment_path:
            assert len(rows) == 2 * slots
            raw = b"".join(uint64(r["weight"]) + withdrawal_bytes(r["withdrawal"]) +
                           uint64(r["proposer_index"]) for r in rows)
            if case == "pending_payment":
                assert rows[0] == {"weight": "153600000001", "proposer_index": "0",
                                   "withdrawal": {"fee_recipient": "0x" + "60"*20,
                                                  "amount": "32000000000", "builder_index": "0"}}
                assert raw[52:] == bytes(52 * (2*slots-1))
        else:
            raw = b"".join(withdrawal_bytes(r) for r in rows)
            if case == "pending_withdrawal":
                assert rows == [{"fee_recipient": "0x" + "70"*20, "amount": "32000000000",
                                 "builder_index": "0"}]
        body, headers = request(route, Accept=binary_type)
        assert raw in state and body == raw and headers.get_content_type() == binary_type
        assert headers["Eth-Consensus-Version"] == fork
        assert int(request(route, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(raw)
        assert request(route.replace("head", meta["data"]["root"]))[0] == result
        request(route.replace("head", zero), 404)
        request(route + "?index=0", 400)
        request(route, 406, Accept="text/plain")
        request(route, 405, method="POST")


def builder_checks(fork, state, expected=None):
    result = request(builders_path, method="POST")[0]
    meta = request("v1/beacon/states/head/root")[0]
    for key in ("execution_optimistic", "finalized"):
        assert result[key] == meta[key]
    assert result == post(builders_path, {}) == post(builders_path, {"ids": [], "statuses": []})
    rows = result["data"]
    assert [int(r["index"]) for r in rows] == list(range(len(rows)))
    if expected:
        assert rows and rows[0]["status"] == expected
    width = 40 if fork == "izar" else 48
    encoded = bytearray()
    for row in rows:
        b = row["builder"]
        encoded.extend(raw_hex(b["pubkey"], width) + bytes([int(b["version"])]) +
                       raw_hex(b["execution_address"], 20) + uint64(b["balance"]) +
                       uint64(b["deposit_epoch"]) + uint64(b["withdrawable_epoch"]))
    assert encoded in state
    if rows:
        key = rows[0]["builder"]["pubkey"]
        assert post(builders_path, {"ids": [key, "0", str(2**64-1)]})["data"] == [rows[0]]
        if width == 40:
            assert post(builders_path, {"ids": ["0x" + "00"*8 + key[2:]]})["data"] == [rows[0]]
            post(builders_path, {"ids": ["0x" + "ff"*8 + key[2:]]}, 400)
        for status in ("pending", "active", "exited"):
            assert post(builders_path, {"statuses": [status]})["data"] == [
                r for r in rows if r["status"] == status]
            assert post(builders_path, {"ids": [key], "statuses": [status]})["data"] == [
                r for r in rows[:1] if r["status"] == status]
    assert not post(builders_path, {"ids": [str(2**64-1)]})["data"]
    for bad in ([], {"ids": [0]}, {"ids": None}, {"statuses": ["active_exiting"]},
                {"ids": ["0", "0"]}, {"ids": ["0x01"]}, {"ids": ["-1"]}, {"bogus": []}):
        post(builders_path, bad, 400)
    post(builders_path + "?id=0", {}, 400)
    post(builders_path, {}, 406, Accept=binary_type)
    post(builders_path.replace("head", zero), {}, 404)
    assert request(builders_path, 405, method="GET")[1]["Allow"] == "POST"


ptc_path = "v1/beacon/states/head/ptc"
ptc_duty = "v1/validator/duties/ptc/"


def check_ptc(slot, state, seats):
    route = f"{ptc_path}?slot={slot}"
    result = request(route)[0]
    metadata = request("v1/beacon/states/head/root")[0]
    for key in ("execution_optimistic", "finalized"):
        assert result[key] == metadata[key]
    row = result["data"]
    assert row["slot"] == str(slot) and len(row["validators"]) == seats
    expected = b"".join(map(uint64, row["validators"]))
    assert expected in state
    body, headers = request(route, Accept=binary_type)
    assert body == uint64(slot) + expected and headers.get_content_type() == binary_type
    assert int(request(route, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(body)
    return row


def ptc_window(state, current, fork_epoch):
    epoch = current // 8
    first = max(epoch - 1, fork_epoch)
    assert request(ptc_path)[0]["data"] == check_ptc(current, state, 16)
    keys = {r["index"]: r["pubkey"] for r in post(identities_path, [])["data"]}
    for selected in range(first, epoch + 2):
        expected = {}
        for slot in range(selected * 8, (selected + 1) * 8):
            seats = check_ptc(slot, state, 16)["validators"]
            for index in seats:
                assert expected.setdefault(index, slot) == slot
        result = post(ptc_duty + str(selected), list(keys))
        anchor_epoch = selected if selected == fork_epoch else selected - 1
        # A signed block at the boundary commits to the preceding block root.
        block = (capture / f"blocks/{8 * anchor_epoch:08}.ssz").read_bytes()
        offset = int.from_bytes(block[:4], "little")
        assert result["dependent_root"] == hexstr(block[offset+16:offset+48])
        assert result["execution_optimistic"]
        expected_rows = [{"pubkey": keys[i], "validator_index": i, "slot": str(slot)}
                         for i, slot in expected.items()]
        assert result["data"] == expected_rows
    for value in (str(first * 8 - 1), str((epoch+2)*8), "-1", "", "18446744073709551616", "32&slot=32"):
        request(ptc_path + "?slot=" + value, 400)
    request(ptc_path + "?epoch=4", 400)
    request(ptc_path.replace("head", zero), 404)
    request(ptc_path, 406, Accept="text/plain")
    for invalid in (first - 1, epoch + 2, "4?x=y", -1):
        post(ptc_duty + str(invalid), ["0"], 400)
    path = ptc_duty + str(epoch)
    for invalid in ([], ["0", "0"], ["256"], [1], ["-1"], [["1"]], ["0"] * 8193):
        post(path, invalid, 400)
    post(path, ["0"], 406, Accept=binary_type)
    post(path, ["0"], 415, **{"Content-Type": "text/plain"})
    assert request(path, 405)[1]["Allow"] == "POST"


attestation_path = "v1/validator/attestation_data"


def uint32(value):
    return int(value).to_bytes(4, "little")


def attestation_ssz(row, fork, mainnet):
    bits = bytes.fromhex(row["aggregation_bits"][2:])
    assert bits and bits[-1] and row["aggregation_bits"] == hexstr(bits)
    data = row["data"]
    fixed = uint64(data["slot"]) + uint64(data["index"]) + raw_hex(data["beacon_block_root"], 32)
    for name in ("source", "target"):
        fixed += uint64(data[name]["epoch"]) + raw_hex(data[name]["root"], 32)
    committee = b""
    if fork in ("electra", "fulu", "gloas", "heze", "izar"):
        committee = raw_hex(row["committee_bits"], 8 if mainnet else 1)
    else:
        assert "committee_bits" not in row
    if fork == "izar":
        assert "signature" not in row
        signatures = b"".join(raw_hex(sig, 2264) for sig in row["pq_signatures"])
        offset = 4 + len(fixed) + 4 + len(committee)
        return uint32(offset) + fixed + uint32(offset + len(bits)) + committee + bits + signatures
    assert "pq_signatures" not in row
    fixed += raw_hex(row["signature"], 96) + committee
    return uint32(4 + len(fixed)) + fixed + bits


bootstrap_path = "v1/beacon/light_client/bootstrap/"


def merkleize(leaves):
    leaves = leaves + [bytes(32)] * ((1 << (len(leaves) - 1).bit_length()) - len(leaves))
    while len(leaves) > 1:
        leaves = [hashlib.sha256(a + b).digest() for a, b in zip(leaves[::2], leaves[1::2])]
    return leaves[0]


def verify_branch(leaf, index, branch, root):
    assert len(branch) == index.bit_length() - 1
    for sibling in branch:
        node = raw_hex(sibling, 32)
        leaf = hashlib.sha256(node + leaf if index & 1 else leaf + node).digest()
        index >>= 1
    assert index == 1 and hexstr(leaf) == root


def execution_header_root(payload):
    bloom = raw_hex(payload["logs_bloom"], 256)
    extra = bytes.fromhex(payload["extra_data"][2:])
    fields = [raw_hex(payload["parent_hash"], 32), raw_hex(payload["fee_recipient"], 20) + bytes(12),
              raw_hex(payload["state_root"], 32), raw_hex(payload["receipts_root"], 32),
              merkleize([bloom[i:i+32] for i in range(0, 256, 32)]), raw_hex(payload["prev_randao"], 32)]
    fields += [int(payload[k]).to_bytes(32, "little") for k in ("block_number", "gas_limit", "gas_used", "timestamp")]
    fields += [hashlib.sha256(extra.ljust(32, b"\0") + len(extra).to_bytes(32, "little")).digest(),
               int(payload["base_fee_per_gas"]).to_bytes(32, "little")]
    fields += [raw_hex(payload[k], 32) for k in ("block_hash", "transactions_root", "withdrawals_root")]
    if "blob_gas_used" in payload:
        fields += [int(payload[k]).to_bytes(32, "little") for k in ("blob_gas_used", "excess_blob_gas")]
    return merkleize(fields)


def bootstrap(fork, digest=None):
    root = data("beacon/blocks/head/root")["root"]
    route = bootstrap_path + root
    if fork in ("phase0", "izar"):
        request(route, 404)
        return
    obj, headers = request(route)
    assert set(obj) == {"version", "data"}
    assert headers["Eth-Consensus-Version"] == obj["version"] == fork
    value = obj["data"]
    hdr = value["header"]
    beacon = hdr["beacon"]
    assert header_root(beacon) == root and beacon["state_root"] == data("beacon/states/head/root")["root"]
    committee = value["current_sync_committee"]

    def key_root(key):
        return hashlib.sha256(raw_hex(key, 48) + bytes(16)).digest()

    committee_root = hashlib.sha256(merkleize([key_root(k) for k in committee["pubkeys"]]) +
                                    key_root(committee["aggregate_pubkey"])).digest()
    index = 2945 if fork in ("gloas", "heze") else 86 if fork in ("electra", "fulu") else 54
    verify_branch(committee_root, index, value["current_sync_committee_branch"], beacon["state_root"])
    if fork in ("altair", "bellatrix"):
        assert set(hdr) == {"beacon"}
    elif fork in ("gloas", "heze"):
        verify_branch(raw_hex(hdr["execution_block_hash"], 32), 2856, hdr["execution_branch"], beacon["body_root"])
    else:
        verify_branch(execution_header_root(hdr["execution"]), 25, hdr["execution_branch"], beacon["body_root"])
    raw, headers = request(route, Accept=binary_type)
    assert headers.get_content_type() == binary_type and headers["Eth-Consensus-Version"] == fork
    assert int(request(route, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(raw)
    assert request(route, Accept="application/json;q=0.1,application/octet-stream")[0] == raw
    if digest:
        assert hashlib.sha256(raw).hexdigest() == digest
    if args.light:
        with tempfile.TemporaryDirectory() as tmp:
            filename = pathlib.Path(tmp) / "bootstrap.ssz"
            filename.write_bytes(raw)
            genesis = data("beacon/genesis")["genesis_validators_root"]
            cmd = [args.light, base[-1], genesis, root, beacon["slot"], f"{fork}:{filename}"]
            result = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=10)
            for label in ("finalized", "optimistic"):
                assert f"{label} slot {beacon['slot']} block_root {root} state_root {beacon['state_root']}" in result.stdout
            filename.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            result = subprocess.run(cmd, capture_output=True, timeout=10)
            assert result.returncode == 1 and not result.stdout
    for invalid in ("head", "genesis", "0", "0x1234", "0x" + "gg" * 32):
        request(bootstrap_path + invalid, 400)
    request(bootstrap_path + zero, 404)
    request(bootstrap_path + beacon["state_root"], 404)
    request(route + "?slot=0", 400)
    request(route, 405, method="POST")
    request(route, 406, Accept="text/plain")


def block_checks(fork, expected_block=None, mainnet=False):
    bootstrap(fork)
    full_path = "v2/beacon/blocks/head"
    route = full_path + "/attestations"
    header = data("beacon/headers/head")
    slot = header["header"]["message"]["slot"]
    root = header["root"]
    raw = request(full_path, Accept=binary_type)[0]
    if expected_block is not None:
        assert raw == expected_block
    full, headers = request(full_path, Accept="application/json")
    assert headers["Eth-Consensus-Version"] == full["version"] == fork
    assert full == request(full_path, Accept="*/*,application/octet-stream;q=0")[0]
    message = full["data"]["message"]
    body = message["body"]
    for key in ("slot", "proposer_index", "parent_root", "state_root"):
        assert message[key] == header["header"]["message"][key]
    signature = "pq_signature" if fork == "izar" else "signature"
    assert full["data"][signature] == header["header"][signature]
    meta = request("v1/beacon/blocks/head/root")[0]
    for key in ("execution_optimistic", "finalized"):
        assert full[key] == meta[key]
    obj, headers = request(route)
    assert headers["Eth-Consensus-Version"] == obj["version"] == fork
    assert obj == {**full, "data": body["attestations"]}
    for block_id in (slot, root):
        assert request(f"v2/beacon/blocks/{block_id}/attestations")[0] == obj
    # Locate the exact SSZ list inside the signed block, independently of its decoded body.
    start = int.from_bytes(raw[:4], "little")
    assert raw[4:start] == raw_hex(full["data"][signature], 2264 if fork == "izar" else 96)
    signed_message = raw[start:]
    block_body = signed_message[int.from_bytes(signed_message[80:84], "little"):]
    randao_size = 33*40 if fork == "izar" else 96
    eth1_size = 0 if fork in ("heze", "izar") else 72
    if fork == "izar":
        assert b"".join(raw_hex(r, 40) for r in body["vrf_reveal"]) == block_body[:randao_size]
    else:
        assert raw_hex(body["randao_reveal"], 96) == block_body[:96]
    offset = randao_size + eth1_size + 32 + 4 + 4
    first = int.from_bytes(block_body[offset:offset+4], "little")
    end = int.from_bytes(block_body[offset+4:offset+8], "little")
    expected = block_body[first:end]
    encoded = [attestation_ssz(row, fork, mainnet) for row in obj["data"]]
    offsets, pos = bytearray(), 4*len(encoded)
    for row in encoded:
        offsets += uint32(pos)
        pos += len(row)
    assert expected == offsets + b"".join(encoded)
    payload, headers = request(route, Accept=binary_type)
    assert payload == expected and headers["Eth-Consensus-Version"] == fork
    assert headers.get_content_type() == binary_type
    assert int(request(route, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(expected)
    request(route, 406, Accept="text/plain")
    request(route, 405, method="POST")
    request(route + "?slot=1", 400)
    request(route.replace("head", zero), 404)
    request(route.replace("head", "0x14"), 400)
    request("v1/beacon/blocks/head/attestations", 404)

    blinded_path = "v1/beacon/blinded_blocks/head"
    if fork in ("gloas", "heze", "izar"):
        request(blinded_path, 404)
    else:
        blinded, headers = request(blinded_path)
        assert headers["Eth-Consensus-Version"] == fork
        masked = request(blinded_path, Accept=binary_type)[0]
        if fork in ("phase0", "altair"):
            assert masked == raw and blinded == full
        else:
            payload = body["execution_payload"]
            blinded_body = blinded["data"]["message"]["body"]
            assert "execution_payload" not in blinded_body
            summary = blinded_body["execution_payload_header"]
            assert all(summary[k] == v for k, v in payload.items() if k not in ("transactions", "withdrawals"))
            expected_header = {k: v for k, v in payload.items() if k not in ("transactions", "withdrawals")}
            expected_header["transactions_root"] = summary["transactions_root"]
            if "withdrawals" in payload:
                expected_header["withdrawals_root"] = summary["withdrawals_root"]
            assert summary == expected_header
            assert masked[:start+84] == raw[:start+84]
            assert int(payload["base_fee_per_gas"]).to_bytes(32, "little") + raw_hex(payload["block_hash"], 32) in masked
            assert raw_hex(summary["transactions_root"], 32) in masked
            assert blinded_body["attestations"] == body["attestations"]
        request(blinded_path, 406, Accept="text/plain")
    return len(obj["data"])


def attestation_data(slot, state=None):
    # Only pre-execution minimal fixtures pass state here. Historical checkpoint
    # reads must never bypass the mandatory optimistic-head rejection.
    path = f"{attestation_path}?slot={slot}"
    synced = data("node/syncing")
    assert synced["el_offline"] and synced["is_optimistic"] == (state is None)
    assert request("v1/beacon/states/head/root")[0]["execution_optimistic"] == (state is None)
    for query in ("", "?slot=", "?slot=-1", "?slot=18446744073709551616", f"?slot={slot+1}",
                  f"?slot={slot-1}", f"?slot={slot}&slot={slot}", "?committee_index=0",
                  f"?slot={slot}&committee_index=-1", f"?slot={slot}&committee_index=200",
                  f"?slot={slot}&committee_index=0&committee_index=0", f"?id=0&slot={slot}"):
        request(attestation_path + query, 400)
    request(path, 405, method="POST")
    if state is None:
        for accept in ("application/json", binary_type):
            result, _ = request(path, 503, Accept=accept)
            assert "data" not in result and "optimistic" in result["message"]
            request(path + "&committee_index=0", 503, method="HEAD", Accept=accept)
        return

    raw_root = raw_hex(data("beacon/states/head/root")["root"], 32)
    header = state[64:176]
    words = [header[:8] + bytes(24), header[8:16] + bytes(24), header[16:48],
             header[48:80] if any(header[48:80]) else raw_root, header[80:112]] + [bytes(32)] * 3
    while len(words) > 1:
        words = [hashlib.sha256(a + b).digest() for a, b in zip(words[::2], words[1::2])]
    head_root = words[0]
    epoch = slot // 8
    boundary = 176 + 32 * ((epoch * 8) % 64)
    target_root = head_root if slot % 8 == 0 else state[boundary:boundary+32]
    source = state[6977:7017]
    for index in range(2):
        route = f"{attestation_path}?committee_index={index}&slot={slot}"
        answer = {"data": {"slot": str(slot), "index": str(index), "beacon_block_root": hexstr(head_root),
                           "source": {"epoch": str(int.from_bytes(source[:8], "little")), "root": hexstr(source[8:])},
                           "target": {"epoch": str(epoch), "root": hexstr(target_root)}}}
        assert request(route)[0] == answer
        if index == 0:
            assert request(path)[0] == answer
        encoded = uint64(slot) + uint64(index) + head_root + source + uint64(epoch) + target_root
        body, headers = request(route, Accept=binary_type)
        assert body == encoded and headers.get_content_type() == binary_type
        assert int(request(route, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == 128
    request(path + "&committee_index=2", 400)
    request(path, 406, Accept="text/plain")


def committee_checks(epoch, votes):
    path = "beacon/states/head/committees"
    first = epoch * 8
    result, headers = request("v1/" + path)
    meta = request("v1/beacon/states/head/root")[0]
    for key in ("execution_optimistic", "finalized"):
        assert result[key] == meta[key]
    rows = result["data"]
    assert rows == [{"slot": str(first + i // 4), "index": str(i % 4),
                     "validators": [v["validator_index"] for v in votes[i * 8:i * 8 + 8]]}
                    for i in range(32)]
    assert data(f"beacon/states/{meta['data']['root']}/committees?epoch={epoch}") == rows
    assert data(f"{path}?slot={first}") == rows[:4]
    assert data(f"{path}?index=0") == rows[::4]
    assert data(f"{path}?index=3&slot={first + 7}&epoch={epoch}") == [rows[-1]]
    assert request("v1/" + path, method="HEAD")[1]["Content-Length"] == headers["Content-Length"]
    request("v1/" + path, 406, Accept="application/octet-stream")
    request(f"v1/beacon/states/{zero}/committees", 404)
    for query in (f"epoch={epoch + 2}", f"slot={first - 1}", f"epoch={epoch}&slot={first + 8}",
                  f"epoch={epoch}&epoch={epoch}", f"slot={first}&slot={first}", "index=0&index=0",
                  "index=4", "index=-1", "epoch=", "index", "slot=18446744073709551616",
                  "slot=1a", "unknown=1", "index=0&", "index=1&&index=2"):
        request(f"v1/{path}?{query}", 400)


def minimal_duties(epoch, raw):
    start_slot = epoch * 8
    registry = int.from_bytes(raw[4360:4364], "little")

    def key(index):
        offset = registry + 121 * int(index)
        return hexstr(raw[offset:offset + 48])

    def signed_message(slot):
        ss = (capture / f"blocks/{slot:08}.ssz").read_bytes()
        return ss[int.from_bytes(ss[:4], "little"):]

    legacy = request(f"v1/validator/duties/proposer/{epoch}")[0]
    current = request(f"v2/validator/duties/proposer/{epoch}")[0]
    assert legacy["data"] == current["data"] and len(legacy["data"]) == 8
    for i, row in enumerate(legacy["data"], start_slot):
        assert row["slot"] == str(i) and row["pubkey"] == key(row["validator_index"])
        if i:
            assert int(row["validator_index"]) == int.from_bytes(signed_message(i)[8:16], "little")

    votes = attesters(epoch, reversed(range(256)))
    assert votes["dependent_root"] == current["dependent_root"]
    if epoch:
        assert legacy["dependent_root"] == hexstr(signed_message(start_slot)[16:48])
        assert current["dependent_root"] == hexstr(signed_message(start_slot - 8)[16:48])
    else:
        genesis_block = data("beacon/blocks/genesis/root")["root"]
        assert current["dependent_root"] == legacy["dependent_root"] == genesis_block
    committee_checks(epoch, votes["data"])
    assert len(votes["data"]) == 256
    assert {int(row["validator_index"]) for row in votes["data"]} == set(range(256))
    for offset, row in enumerate(votes["data"]):
        assert row["pubkey"] == key(row["validator_index"])
        assert int(row["slot"]) == start_slot + offset // 32
        assert int(row["committee_index"]) == (offset // 8) % 4
        assert int(row["validator_committee_index"]) == offset % 8
        assert row["committee_length"] == "8" and row["committees_at_slot"] == "4"
    upcoming = attesters(epoch + 1, range(256))
    assert upcoming["dependent_root"] == legacy["dependent_root"]
    next_rows = data(f"beacon/states/head/committees?epoch={epoch+1}")
    assert len(next_rows) == 32 and next_rows[0]["slot"] == str(start_slot + 8)
    assert [i for r in next_rows for i in r["validators"]] == [r["validator_index"] for r in upcoming["data"]]
    assert data(f"beacon/states/head/committees?slot={start_slot+8}&epoch={epoch+1}&index=0") == next_rows[:1]
    assert attesters(epoch, [0, 0, 1])["data"] == [
        r for r in votes["data"] if r["validator_index"] in ("0", "1")]


def duty_rejections():
    path = "v1/validator/duties/attester/4"
    for method in ("GET", "HEAD", "PUT"):
        assert request(path, 405, method)[1]["Allow"] == "POST"
    request("v1/validator/duties/proposer/5", 400)
    upcoming = proposer_v2 + "5"
    _, headers = request(upcoming, method="HEAD")
    assert headers["Content-Length"] == request(upcoming)[1]["Content-Length"]
    assert request(upcoming, 405, "POST")[1]["Allow"] == "GET, HEAD"
    request(upcoming, 406, Accept=binary_type)
    request(upcoming + "?query=y", 400)
    for epoch in ("3", "6", "4?query=y", "-1", "18446744073709551616"):
        request(f"v1/validator/duties/proposer/{epoch}", 400)
        request(proposer_v2 + epoch, 400)
        attesters(epoch, [0], 400)
    attesters(4, [0], 406, Accept="application/octet-stream")
    attesters(4, [0], 415, **{"Content-Type": "text/plain"})
    for ids in ([], [256], ["00"], ["-1"], ["x"], [2**64], [0] * 2049):
        attesters(4, ids, 400)
    for body in ("", "[0]", "{}", '["0",', '[["0"]]', "[true]", '[null]', '["0"][]'):
        request(path, 400, "POST", payload=body, **{"Content-Type": "application/json"})
    for headers, status in (("Content-Length: 65537", 413), ("Content-Length: 5\r\nContent-Length: 5", 400),
                            ("Transfer-Encoding: chunked", 400), ("Content-Length: 5", 200)):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            raw = (f"POST /eth/{path} HTTP/1.1\r\nHost: localhost:{port}\r\n"
                   f"Content-Type: application/json\r\n{headers}\r\n\r\n")
            sock.sendall(raw.encode())
            if status == 200:
                sock.sendall(b'["0"]')
            assert sock.recv(512).startswith(f"HTTP/1.1 {status} ".encode())


with tempfile.TemporaryDirectory() as tmp:
    peer_file = pathlib.Path(tmp) / "peers.json"
    peer_args = ["--peer-snapshot", peer_file, "--state-root", genesis_root, start]
    quic_id = "16Uiu2HAmUVPqTmmMDH6hkNRwLt5y3TAMTgpickwesvKDNfxLYBEz"
    tcp = dict(enr=TCP, peer_id=PEER, last_seen_p2p_address=ADDRESS,
               direction="inbound", state="connected")
    quic = dict(enr=QUIC, peer_id=quic_id, direction="outbound", state="disconnected",
                last_seen_p2p_address="/ip4/136.243.170.178/udp/9001/quic-v1/p2p/" + quic_id)

    def peer_list(*rows):
        return {"data": list(rows), "meta": {"count": len(rows)}}

    for invalid in [peer_list(tcp, tcp), peer_list(dict(tcp, peer_id=quic_id)),
                    peer_list(dict(tcp, enr=TCP[:-2] + "AA")),
                    peer_list(dict(tcp, last_seen_p2p_address=ADDRESS.replace("9000", "8000"))),
                    peer_list(dict(quic, state="invalid")), peer_list(dict(quic, direction="invalid")),
                    dict(peer_list(tcp), meta={"count": 2})]:
        peer_file.write_text(json.dumps(invalid))
        reject(*peer_args)
    peer_file.write_text('{"data":[],"meta":{"count":1,"count":0}}')
    reject(*peer_args)
    peer_file.write_text(json.dumps(peer_list(tcp, quic)))
    with serve(*peer_args) as port:
        peer_file.unlink()
        peers = "v1/node/peers"
        assert request(peers)[0] == peer_list(tcp, quic)
        assert request(peers + "?state=connected%2Cconnecting&direction=inbound")[0] == peer_list(tcp)
        assert request(peers + "?direction=outbound&state=connected&state=disconnected")[0] == peer_list(quic)
        assert request(peers + "?direction=outbound&state=connected")[0] == peer_list()
        assert data("node/peer_count") == dict(connected="1", disconnected="1", connecting="0", disconnecting="0")
        for row in (tcp, quic):
            route = peers + "/" + row["peer_id"]
            record, headers = request(route)
            assert record == {"data": row}
            assert request(route, method="HEAD")[1]["Content-Length"] == headers["Content-Length"]
            request(route, 405, method="POST")
            request(route, 406, Accept=binary_type)
            request(route + "?state=connected", 400)
        # The PeerId example and the two invalid forms are also in Nimbus
        # ncli/resttest-rules.json. A valid SHA-256 ID need not be in this capture.
        absent = "QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"
        request(peers + "/" + absent, 404)
        for bad in (absent[:-1], absent[:-1] + "l", "", "localhost", "1", "1" + PEER,
                    PEER[1:], PEER[:-1], PEER + "/extra", "z" * 61, "1" * 1024):
            request(peers + "/" + bad, 400)
        for filt in ["state=invalid", "direction=", "state=connected,connected",
                     "direction=inbound&direction=inbound", "state=connected&", "other=1"]:
            request(peers + "?" + filt, 400)
        request("v1/node/peer_count?direction=inbound", 400)
        request(peers, 406, Accept="application/octet-stream")
        request(peers, method="HEAD")
        request(peers, 405, method="POST")
    peer_file.write_text(json.dumps(peer_list()))
    with serve(*peer_args) as port:
        assert request(peers)[0] == peer_list()
        request(peers + "/" + PEER, 404)
        request(peers + "/" + quic_id, 404)
        request("v1/node/identity", 503)

    identity = pathlib.Path(tmp) / "identity.json"
    identity_args = ["--identity-snapshot", identity, "--state-root", genesis_root, start]
    for seq in (None, 37, "-1", "037", str(2**64)):
        identity.write_text(json.dumps({"data": {"enr": QUIC, "metadata": {"seq_number": seq}}}))
        reject(*identity_args)
    identity.write_text('{"data":{"metadata":{"seq_number":"1","seq_number":"2"},"enr":"' + QUIC + '"}}')
    assert b"duplicate peer field" in reject(*identity_args)
    identity.write_text(" " * 16385)
    assert b"invalid peer snapshot file" in reject(*identity_args)
    identity.write_text(json.dumps({"data": {"enr": QUIC, "metadata": {"seq_number": "37"}}}))
    assert b"checkpoint fork digest" in reject(*identity_args)
    assert b"requires static mode" in reject("--follow-source", "http://127.0.0.1:1", *identity_args)

assert b"trusted state root" in reject("--state-root", zero, before)
with tempfile.TemporaryDirectory() as tmp:
    proposer_preparations(pathlib.Path(tmp))
    if args.replay_fork:
        builder_registrations(pathlib.Path(tmp))
assert b"does not match" in reject("--state-root", state_root, "--block",
                                  capture / "blocks/00000038.ssz", before)
with tempfile.TemporaryDirectory() as tmp:
    damaged = bytearray(signed.read_bytes())
    damaged[10] ^= 1
    block = pathlib.Path(tmp) / "wrong-signature.ssz"
    block.write_bytes(damaged)
    assert b"signature" in reject("--state-root", state_root, "--block", block, before)

with serve("--state-root", genesis_root, start) as port:
    devnet_spec = spec_checks(config, errors=True)
    assert liveness(start.read_bytes(), "fulu") == {0: set()}
    post(liveness_path + "1", ["0"], 400)
    minimal_duties(0, start.read_bytes())
    initial_rows = lookahead("fulu", 0, start.read_bytes())
    signed_proposers(initial_rows, [capture / f"blocks/{i:08}.ssz" for i in range(8, 16)])
    attestation_data(0)
    request("v1/validator/payload_attestation_data?slot=0", 400)
    sync_committees(0, start.read_bytes())
    post(sync_rewards_path + "head", [], 404)
    request(builders_path, 400, method="POST")
    request(ptc_path, 400)
    post(ptc_duty + "0", ["0"], 400)
    registry_checks(256, start.read_bytes(), "fulu")
    deposits("fulu", start.read_bytes(), count=0)
    pending_queue(partial_route, "fulu", [])
    pending_queue(consolidation_route, "fulu", [])
    for name in ["head", "genesis", "0", "finalized", "justified", genesis_root]:
        obj, _ = request("v1/beacon/states/" + name + "/root")
        assert obj["finalized"] and obj["data"]["root"] == genesis_root
    request("v1/beacon/headers/head", 404)
    request("v2/beacon/blocks/head", 404)
    request("v2/beacon/blocks/head/attestations", 404)
    request("v2/beacon/blocks/head/attestations", 404, Accept=binary_type)
    request(bootstrap_path + head, 404)
    request("v1/beacon/blinded_blocks/head", 404)
    raw, headers = request("v2/debug/beacon/states/head", Accept="application/octet-stream")
    assert raw == start.read_bytes() and headers["Eth-Consensus-Version"] == "fulu"

# Network settings are effective values, independent of which checkpoint is
# loaded. A custom config can change future activations while retaining this
# signed Fulu history. Local YAML metadata must never be echoed back.
with tempfile.TemporaryDirectory() as tmp:
    custom = pathlib.Path(tmp) / "custom.yaml"
    overrides = {
        "CONFIG_NAME": "local-only-label", "GLOAS_FORK_EPOCH": "7",
        "GLOAS_FORK_VERSION": "0xABcd0012", "SLOT_DURATION_MS": "6_125",
        "TERMINAL_TOTAL_DIFFICULTY": str(2**256 - 1),
        "TERMINAL_BLOCK_HASH": "0x" + "00Af" * 16,
        "DOMAIN_AGGREGATE_AND_PROOF": "0xffffffff",
    }
    lines = []
    for line in config.read_text().splitlines():
        key = line.partition(":")[0]
        lines.append(f"{key}: {overrides[key]}" if key in overrides else line)
        if key == "BLOB_SCHEDULE":
            lines.extend(["  - EPOCH: 1_000", "    MAX_BLOBS_PER_BLOCK: 31", "    LOCAL_ONLY: private-label"])
    custom.write_text("\n".join(lines) + """
HEZE_UNUSED_SETTING: 'local-only-value'
LOCAL_ONLY_FORK_VERSION: 0xcdefabcd
LOCAL_ONLY_FORK_EPOCH: 18446744073709551615
LOCAL_METADATA:
  LABEL: 'local-only-value'
""")
    expected = dict(devnet_spec, GLOAS_FORK_EPOCH="7", GLOAS_FORK_VERSION="0xabcd0012",
                    SLOT_DURATION_MS="6125", TERMINAL_TOTAL_DIFFICULTY=str(2**256 - 1),
                    TERMINAL_BLOCK_HASH="0x" + "00af" * 16,
                    BLOB_SCHEDULE=[{"EPOCH": "1000", "MAX_BLOBS_PER_BLOCK": "31"},
                                   {"EPOCH": "0", "MAX_BLOBS_PER_BLOCK": "21"}])
    del expected["CONFIG_NAME"], expected["SECONDS_PER_SLOT"]
    base = [server, "--port", "0", "--config", custom]
    with serve("--state-root", genesis_root, start) as port:
        assert request(spec_route)[0] == {"data": expected}
        assert data("config/fork_schedule")[-1] == {
            "previous_version": "0x70000038", "current_version": "0xabcd0012", "epoch": "7"}
    base = [server, "--port", "0", "--config", config]

with serve("--state-root", state_root, before) as port:
    assert data("config/spec") == devnet_spec
    standalone_live = liveness(before.read_bytes(), "gloas")
    assert len(standalone_live[3]) == 256 and len(standalone_live[4]) == 224
    liveness_rejections(standalone_live)
    # No archive or signed head. Compare both rings against the post-state
    # committed by each signed block and the parent named by its child.
    for n in (0, 1, 15, 16, 17, 24, 38):
        child = (capture / f"blocks/{n+1:08}.ssz").read_bytes()
        block_hash = hexstr(child[116:148])
        post_hash = hexstr((capture / f"blocks/{n:08}.ssz").read_bytes()[148:180]) if n else genesis_root
        for kind, value in (("blocks", block_hash), ("states", post_hash)):
            aliases = [str(n), value]
            if not n:
                aliases.append("genesis")
            if n == 16:
                aliases.append("finalized")
            if n == 24 and kind == "states":
                aliases.append("justified")
            for name in aliases:
                assert request(f"v1/beacon/{kind}/{name}/root")[0] == {
                    "data": {"root": value}, "finalized": n <= 16, "execution_optimistic": True}
    for kind in ("states", "blocks"):
        for invalid in (zero, "40", "18446744073709551615"):
            request(f"v1/beacon/{kind}/{invalid}/root", 404)
        request(f"v1/beacon/{kind}/16/root", 406, Accept=binary_type)
        request(f"v1/beacon/{kind}/16/root", method="HEAD")
    request("v1/beacon/blocks/justified/root", 400)
    request("v1/beacon/headers/16", 404)
    request("v1/beacon/states/finalized/fork", 404)
    request("v2/debug/beacon/states/16", 404, Accept=binary_type)
    # Post-Capella execution proofs require the body, even for the correct root.
    assert data("beacon/blocks/head/root")["root"] == head
    request(bootstrap_path + head, 404)

with serve("--state-root", state_root, "--block", signed, before) as port:
    state = before.read_bytes()
    assert liveness(state, "gloas", [signed]) == standalone_live
    minimal_duties(4, state)
    lookahead("gloas", 4, state)
    attestation_data(39)
    sync_committees(4, state)
    builder_checks("gloas", state)
    builder_queues("gloas", state)
    ptc_window(state, 39, 2)
    registry_checks(256, state, "gloas")
    registry_limits(state)
    deposits("gloas", state)
    pending_queue(partial_route, "gloas")
    pending_queue(consolidation_route, "gloas")
    duty_rejections()
    block = signed.read_bytes()
    block_checks("gloas", block)
    sync_rewards()
    assert data("node/version")["version"].startswith("eth-cl-cpp/")
    request("v1/node/peers", 503)
    request("v1/node/peers/" + PEER, 503)
    request("v1/node/peers/localhost", 400)
    request("v1/node/peer_count", 503)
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
        if path.startswith("v2/debug/"):
            request(path, 406, Accept="application/json")
            request(path, 406, Accept="*/*,application/octet-stream;q=0")
        request(path, 406, Accept="text/plain")
    request("v1/beacon/states/head/root", 406, Accept="application/octet-stream")
    request("v1/beacon/states/not-a-slot/root", 400)
    request("v1/beacon/states/18446744073709551616/root", 400)
    request("v1/beacon/states/0x10/root", 400)
    request("v1/beacon/headers/justified", 400)
    request("v1/beacon/execution_payload_envelopes/head", 404)
    request("v1/beacon/headers?slot=39&slot=39", 400)
    request("v1/beacon/states/" + head + "/root", 404)
    assert data("beacon/states/finalized/root") == data("beacon/states/16/root")
    request("v1/beacon/headers/finalized", 404)
    request("v1/beacon/genesis", 403, Host="other.invalid")
    request("v1/beacon/genesis", 405, method="POST")
    request("v1/beacon/genesis", 400, **{"Content-Length": "3"})
    with socket.create_connection(("127.0.0.1", port), timeout=5) as pending:
        pending.sendall(b"GET /eth/v1/node/health HTTP/1.1\r\n")
        with concurrent.futures.ThreadPoolExecutor(5) as clients:
            result = list(clients.map(data, ["beacon/headers/head"] * 12))
            assert all(x == item for x in result)


def state_resources(alias):
    route = f"v1/beacon/states/{alias}/"
    paths = ("root", "fork", "finality_checkpoints", "randao", "committees?slot=16",
             "sync_committees", "ptc", "proposer_lookahead", "validators/0", "validators?id=0,1",
             "validator_balances?id=0,1", "pending_deposits", "pending_partial_withdrawals",
             "pending_consolidations", "builder_pending_payments", "builder_pending_withdrawals")
    values = {path: request(route + path)[0] for path in paths}
    ids = ["0", "1"]
    for path, query in (("validators", {"ids": ids}), ("validator_balances", ids),
                        ("validator_identities", ids), ("builders", {})):
        values["POST " + path] = post(route + path, query)
    return values


if args.replay_fork:
    with tempfile.TemporaryDirectory() as tmp:
        # A signed envelope can establish the local payload commitment even
        # on an optimistic head. Its arrival time still needs local evidence.
        ptc = ["--state-root", state_root, "--ptc-observation", "39", head]
        envelope = capture / "envelopes/39.ssz"
        length = int(devnet_spec["SLOT_DURATION_MS"])
        due = (length * int(devnet_spec["PAYLOAD_DUE_BPS"]) + 5000) // 10000
        deadline = (length * int(devnet_spec["PAYLOAD_ATTESTATION_DUE_BPS"]) + 5000) // 10000
        for arrival, elapsed in ((due - 1, due - 1), (due, deadline)):
            with serve(*ptc, envelope, str(arrival), str(elapsed), "available", before) as port:
                # Stale data is unavailable even with complete local evidence.
                request("v1/validator/payload_attestation_data?slot=39", 503, Accept=binary_type)
        assert b"premature negative" in reject(*ptc, envelope, str(due), str(deadline - 1),
                                               "available", before)
        assert b"invalid PTC observation time" in reject(*ptc, envelope, str(due), str(due - 1),
                                                         "available", before)
        assert b"envelope block root mismatch" in reject(*ptc, capture / "envelopes/38.ssz",
                                                         "1", "1", "available", before)
        damaged = bytearray(envelope.read_bytes())
        damaged[4] ^= 1
        invalid = pathlib.Path(tmp) / "invalid-envelope.ssz"
        invalid.write_bytes(damaged)
        assert b"signature" in reject(*ptc, invalid, str(due), str(deadline), "available", before)
        path = pathlib.Path(tmp) / "fork.ssz"
        root = "0x0ca44965626c9844a8d64151f42861453050117fbcbf6e5cf259e6bc26e83c7e"
        subprocess.run([build / "beacon", "blocks", "--quiet", "--config", config, "--out", path,
                        start, *(capture / f"blocks/{i:08}.ssz" for i in range(1, 17))],
                       check=True, timeout=30, stdout=subprocess.PIPE)
        with serve("--state-root", root, path) as port:
            fork_state, fork_root = path.read_bytes(), root
            ptc_window(fork_state, 16, 2)
print("Beacon REST Fulu and Gloas checkpoint tests passed")


envelope_path = "v1/beacon/execution_payload_envelopes/"
validator_envelope_path = "v1/validator/execution_payload_envelopes/"


def archived_envelope(source, slot, fork, is_final, alias=None):
    raw = (source / f"envelopes/{slot}.ssz").read_bytes()
    route = envelope_path + str(slot)
    obj, headers = request(route)
    assert obj["version"] == headers["Eth-Consensus-Version"] == fork
    assert obj["execution_optimistic"] is True and obj["finalized"] is is_final
    signed = obj["data"]
    message = signed["message"]
    payload = message["payload"]
    header = data(f"beacon/headers/{slot}")
    assert message["beacon_block_root"] == header["root"]
    assert message["parent_beacon_block_root"] == header["header"]["message"]["parent_root"]
    assert payload["slot_number"] == str(slot)
    assert message["builder_index"] == str(2**64 - 1)  # self-built payload
    full = request(f"v2/beacon/blocks/{slot}", Accept="application/json")[0]
    bid = full["data"]["message"]["body"]["signed_execution_payload_bid"]["message"]
    assert message["builder_index"] == bid["builder_index"]
    for key in ("block_hash", "prev_randao", "gas_limit"):
        assert payload[key] == bid[key]
    # Reconstruct the signed envelope independently. These captures have empty request lists.
    requests = ["deposits", "withdrawals", "consolidations", "builder_deposits", "builder_exits"]
    if fork == "izar":
        requests += ["validator_pq_registrations", "builder_pq_registrations"]
    assert message["execution_requests"] == dict.fromkeys(requests, [])
    tx_offsets, transactions = bytearray(), bytearray()
    for tx in payload["transactions"]:
        tx_offsets += uint32(4 * len(payload["transactions"]) + len(transactions))
        transactions += bytes.fromhex(tx[2:])
    txs = tx_offsets + transactions
    withdrawals = b"".join(uint64(w["index"]) + uint64(w["validator_index"]) +
                           raw_hex(w["address"], 20) + uint64(w["amount"]) for w in payload["withdrawals"])
    extra = bytes.fromhex(payload["extra_data"][2:])
    access = bytes.fromhex(payload["block_access_list"][2:])
    fixed = (raw_hex(payload["parent_hash"], 32) + raw_hex(payload["fee_recipient"], 20) +
             raw_hex(payload["state_root"], 32) + raw_hex(payload["receipts_root"], 32) +
             raw_hex(payload["logs_bloom"], 256) + raw_hex(payload["prev_randao"], 32) +
             b"".join(uint64(payload[k]) for k in ("block_number", "gas_limit", "gas_used", "timestamp")))
    offset = len(fixed) + 4 * 4 + 32 * 2 + 8 * 3
    encoded = (fixed + uint32(offset) + int(payload["base_fee_per_gas"]).to_bytes(32, "little") +
               raw_hex(payload["block_hash"], 32) + uint32(offset + len(extra)) +
               uint32(offset + len(extra) + len(txs)) + uint64(payload["blob_gas_used"]) +
               uint64(payload["excess_blob_gas"]) + uint32(offset + len(extra) + len(txs) + len(withdrawals)) +
               uint64(slot) + extra + txs + withdrawals + access)
    signature = raw_hex(signed["signature"], 2264 if fork == "izar" else 96)
    assert raw == (uint32(4 + len(signature)) + signature + uint32(80) + uint32(80 + len(encoded)) +
                   uint64(message["builder_index"]) + raw_hex(header["root"], 32) +
                   raw_hex(message["parent_beacon_block_root"], 32) + encoded +
                   uint32(4 * len(requests)) * len(requests))
    assert request(envelope_path + header["root"])[0] == obj
    if alias:
        assert request(envelope_path + alias)[0] == obj
    body, headers = request(route, Accept=binary_type)
    assert body == raw and headers["Eth-Consensus-Version"] == fork
    assert headers.get_content_type() == binary_type
    assert int(request(route, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(raw)
    request(route, 406, Accept="text/plain")
    request(route, 405, method="POST")
    request(route + "?slot=1", 400)
    return signed


def local_payload_cache(directory, post, bid, message):
    global base, port
    # Reconstruct the build-payload --request-out format independently from
    # the archived signed slot 16. The request has no signature or block root.
    raw = (capture / "envelopes/16.ssz").read_bytes()[100:]
    split = int.from_bytes(raw[4:8], "little")
    payload, operations = raw[80:split], raw[split:]
    keys = bid["blob_kzg_commitments"]
    assert len(keys) == 6 and raw[16:48] == raw_hex(finalized, 32)
    hashes = b"".join(b"\x01" + hashlib.sha256(raw_hex(key, 48)).digest()[1:] for key in keys)
    first_hash = 44 + len(payload)
    encoded = (uint32(44) + uint32(first_hash) + raw[48:80] + uint32(first_hash + len(hashes))
               + payload + hashes + operations)
    local = directory / "payload-request.ssz"
    local.write_bytes(encoded)
    option = ["--local-payload-request", local]
    path = validator_envelope_path + "16/"
    with serve("--state-root", fork_root, *option, post) as port:
        request(path + finalized, 404)  # Stale, even with a matching local request.
    assert b"Gloas or Heze" in reject("--state-root", genesis_root, *option, start)
    assert b"conflicts" in reject("--state-root", fork_root, *option,
                                 "--follow-source", "http://127.0.0.1:1", post)
    for pos, reason in ((8, b"parent or slot"), (44 + 472, b"disagrees with bid"),
                        (44 + 52, b"execution block hash"), (44 + 512, b"blob count"),
                        (first_hash + 1, b"payload commitment")):
        changed = bytearray(encoded)
        changed[pos] ^= 1
        local.write_bytes(changed)
        assert reason in reject("--state-root", fork_root, *option, post)
    local.write_bytes(encoded)

    # Give the fixture a long slot spanning the test clock. Preserve the
    # payload timestamp and execution hash. The synthetic checkpoint has a
    # different state root, so a lookup using the original block must fail.
    timestamp = int(message["payload"]["timestamp"])
    seconds, genesis = divmod(timestamp, 16)
    network = directory / "payload-network.yaml"
    network.write_text("\n".join(f"SLOT_DURATION_MS: {seconds * 1000}" if line.startswith("SLOT_DURATION_MS:")
                                 else line for line in config.read_text().splitlines()) + "\n")
    current = directory / "payload-state.ssz"
    current.write_bytes(uint64(genesis) + post.read_bytes()[8:])
    report = subprocess.check_output([build / "beacon", "state", "--config", network, current],
                                     text=True, timeout=30)
    trusted = report.split("state_root ")[1].split()[0]
    tip = report.split("block_root ")[1].split()[0]
    assert trusted != fork_root and tip != finalized
    expected = dict(message, beacon_block_root=tip)
    expected_wire = raw[:16] + raw_hex(tip, 32) + raw[48:]
    previous = base
    base = [server, "--port", "0", "--config", network]
    try:
        with serve("--state-root", trusted, current) as port:
            request(path + tip, 404)
        with serve("--state-root", trusted, *option, current) as port:
            local.write_bytes(b"changed after startup")
            route = path + tip
            obj, headers = request(route)
            assert headers["Eth-Consensus-Version"] == "gloas"
            assert obj == dict(version="gloas", data=expected)
            for accept in (binary_type, "application/json;q=0.1, " + binary_type):
                wire, headers = request(route, Accept=accept)
                assert wire == expected_wire and headers["Eth-Consensus-Version"] == "gloas"
                assert headers.get_content_type() == binary_type
            assert int(request(route, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(expected_wire)
            request(envelope_path + tip, 404)  # The local candidate has no signature.
            for missing in ("16/" + finalized, "15/" + tip, "17/" + tip):
                request(validator_envelope_path + missing, 404, Accept=binary_type)
            for bad in ("16", "16/", "16/0xab", "16/" + tip + "/extra", "head/" + tip,
                        "18446744073709551616/" + tip, "16/" + tip + "?slot=16"):
                request(validator_envelope_path + bad, 400)
            request(route, 405, method="POST")
            request(route, 406, Accept="text/plain")
    finally:
        base = previous


def replay_archive(directory, cfg, initial, output, envelopes, blocks):
    subprocess.run([build / "beacon", "blocks", "--quiet", "--threads", "2", "--config", cfg,
                    "--archive-dir", directory / "archive", "--payload-dir", envelopes, "--out", output,
                    initial, *blocks], check=True, stdout=subprocess.PIPE, timeout=30)


light_route = "v1/beacon/light_client/"
updates_route = light_route + "updates"
latest_routes = (light_route + "finality_update", light_route + "optimistic_update")


def light_source_checks(params, action, checkpoint, update=None, files=()):
    # A fresh store always follows the first signed attestation optimistically.
    # Finality can advance only with a newer, supermajority-backed checkpoint.
    final = optimistic = checkpoint
    if update:
        optimistic = update["attested_header"]
        assert int(optimistic["beacon"]["slot"]) > int(checkpoint["beacon"]["slot"])
        candidate = update.get("finalized_header")
        if candidate and int(candidate["beacon"]["slot"]) > int(checkpoint["beacon"]["slot"]):
            bits = bytes.fromhex(update["sync_aggregate"]["sync_committee_bits"][2:])
            if 3 * sum(bin(b).count("1") for b in bits) >= 2 * 8 * len(bits):
                final = candidate

    heads, with_execution = [], []
    for label, header in (("finalized", final), ("optimistic", optimistic)):
        h = header["beacon"]
        line = f"{label} slot {h['slot']} block_root {header_root(h)} state_root {h['state_root']}"
        heads.append(line)
        if "execution_block_hash" in header:
            line += " execution_hash " + header["execution_block_hash"]
        elif "execution" in header:
            line += " execution_root " + hexstr(execution_header_root(header["execution"]))
        with_execution.append(line)

    def run(*arguments):
        result = subprocess.run([args.light, *arguments], check=True, text=True, stdout=subprocess.PIPE, timeout=10)
        return result.stdout.splitlines()

    if files:
        assert run(*params, *files) == heads
    for source in ("--source", "--ssz-source"):
        actual = run(source, f"http://127.0.0.1:{port}", *params, action)
        assert actual == with_execution, (source, action, actual, with_execution)


def update_checks(fork, attested, signature, periods, digest=None):
    query = updates_route + "?start_period=0&count=128"
    objects, headers = request(query)
    raw, binary_headers = request(query, Accept=binary_type)
    assert binary_headers.get_content_type() == binary_type and "Eth-Consensus-Version" not in headers
    assert len(objects) == periods
    assert int(request(query, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(raw)
    assert request(updates_route + "?count=18446744073709551615&start_period=0")[0] == objects
    assert request(updates_route + "?count=1&start_period=1")[0] == objects[1:]
    for empty in ("count=0&start_period=0", "start_period=18446744073709551615&count=7"):
        assert request(updates_route + "?" + empty)[0] == []
        assert request(updates_route + "?" + empty, Accept=binary_type)[0] == b""
    for invalid in ("", "start_period=0", "count=1", "start_period=-1&count=1", "start_period=0&count=0&",
                    "start_period=0&count=1&count=1", "start_period=0&count=1&foo=0",
                    "count=1&start_period=0&start_period=1", "count=18446744073709551616&start_period=0"):
        request(updates_route + "?" + invalid, 400)
    request(query, 406, Accept="text/plain")
    request(query, 405, method="POST")
    wire = raw
    updates = []
    for period, obj in enumerate(objects):
        size = int.from_bytes(wire[:8], "little")
        assert 4 < size <= len(wire) - 8
        assert obj["data"]["attested_header"]["beacon"]["slot"] == str((13, 88)[period] if digest else 1)
        assert obj["version"] == (fork if digest else "fulu")
        if not digest:
            assert wire[8:12] == bytes.fromhex("b11e37f7")
        updates.append(wire[12:8 + size])
        wire = wire[8 + size:]
    assert wire == b""
    latest = []
    combined = hashlib.sha256(raw)
    for route in latest_routes:
        obj, headers = request(route)
        assert set(obj) == {"version", "data"} and headers["Eth-Consensus-Version"] == obj["version"] == fork
        value = obj["data"]
        assert value["attested_header"]["beacon"]["slot"] == str(attested)
        assert value["signature_slot"] == str(signature)
        assert header_root(value["attested_header"]["beacon"]) == data(f"beacon/headers/{attested}")["root"]
        signed = request(f"v2/beacon/blocks/{signature}", Accept="application/json")[0]
        assert value["sync_aggregate"] == signed["data"]["message"]["body"]["sync_aggregate"]
        payload, headers = request(route, Accept=binary_type)
        combined.update(payload)
        assert headers["Eth-Consensus-Version"] == fork and headers.get_content_type() == binary_type
        assert int(request(route, method="HEAD", Accept=binary_type)[1]["Content-Length"]) == len(payload)
        request(route, 405, method="POST")
        request(route, 406, Accept="text/plain")
        request(route + "?slot=1", 400)
        latest.append(value)
    finality, optimistic = latest
    assert optimistic == {k: v for k, v in finality.items() if k not in ("finalized_header", "finality_branch")}
    finalized_header = finality["finalized_header"]["beacon"]
    leaf = bytes(32) if finalized_header["slot"] == "0" else raw_hex(header_root(finalized_header), 32)
    index = 735 if fork == "gloas" else 169 if fork in ("electra", "fulu") else 105
    verify_branch(leaf, index, finality["finality_branch"], finality["attested_header"]["beacon"]["state_root"])
    if digest:
        assert finalized_header["slot"] == "72"
        assert finality == {k: v for k, v in objects[-1]["data"].items() if not k.startswith("next_sync_")}
        # Bind the retained state to the finality proof from the upstream
        # archive. Altair has no execution layer to mark optimistic.
        retained = request("v1/beacon/states/finalized/root")[0]
        assert retained["finalized"] and retained["data"] == {"root": finalized_header["state_root"]}
        assert request("v1/beacon/states/72/root")[0] == retained
        if fork == "altair":
            assert retained["execution_optimistic"] is False
        request("v1/beacon/states/finalized/ptc", 400)
        if args.light_checkpoint:
            route = "v2/debug/beacon/states/"
            raw, headers = request(route + finalized_header["state_root"], Accept=binary_type)
            assert headers["Eth-Consensus-Version"] == fork and raw[40:48] == uint64(72)
            assert request(route + "72", Accept=binary_type)[0] == raw
            assert request(route + "finalized", Accept=binary_type)[0] == raw
    elif fork == "gloas":
        assert header_root(finalized_header) == finalized

    genesis = data("beacon/genesis")["genesis_validators_root"]
    bootstraps = {}
    for i in ((0, 7, 13, 24, 32, 39, 56, 63, 72) if digest else (0, 16) if fork == "gloas" else (0,)):
        block_root = data(f"beacon/headers/{i}")["root"] if i else data("beacon/headers/1")["header"]["message"]["parent_root"]
        seed = request(bootstrap_path + block_root, Accept=binary_type)[0]
        combined.update(seed)
        bootstrap = request(bootstrap_path + block_root)[0]
        assert bootstrap["data"]["header"]["beacon"]["slot"] == str(i)
        bootstraps[i] = block_root, seed, bootstrap
    if digest:
        assert combined.hexdigest() == digest
    if args.light:
        # The upstream first period lacks enough votes to learn the next
        # committee. Verify each update from its own trusted checkpoint.
        for period, update in enumerate(updates):
            trusted, seed, bootstrap = bootstraps[72 if period else 0]
            checkpoint = bootstrap["data"]["header"]
            params = [base[-1], genesis, trusted, str(signature)]
            with tempfile.TemporaryDirectory() as tmp:
                boot, blob = pathlib.Path(tmp) / "bootstrap.ssz", pathlib.Path(tmp) / "update.ssz"
                boot.write_bytes(seed)
                blob.write_bytes(update)
                files = [f"{bootstrap['version']}:{boot}", f"{objects[period]['version']}:{blob}"]
                light_source_checks(params, "bootstrap", checkpoint, files=files[:1])
                light_source_checks(params, f"updates:{period}:1", checkpoint, objects[period]["data"], files)
                if period + 1 == periods:
                    light_source_checks(params, "finality", checkpoint, finality)
                    light_source_checks(params, "optimistic", checkpoint, optimistic)
                blob.write_bytes(update[:-1] + bytes([update[-1] ^ 128]))
                assert subprocess.run([args.light, *params, *files], capture_output=True, timeout=10).returncode == 1


def light_checkpoint_checks(directory, blocks):
    # Trust the Fulu genesis block from the local slot-1 block's parent.
    # The API supplies neither the trust anchor nor the expected state bytes.
    first = blocks[0].read_bytes()
    assert first[:4] == uint32(100) and first[100:108] == uint64(1)
    trusted = hexstr(first[116:148])
    genesis = hexstr(start.read_bytes()[8:40])
    seed = request(bootstrap_path + trusted)[0]
    initial = seed["data"]["header"]["beacon"]
    assert seed["version"] == "fulu" and initial["slot"] == "0"
    assert header_root(initial) == trusted and initial["state_root"] == genesis_root
    route = "v2/debug/beacon/states/"
    raw, headers = request(route + fork_root, Accept=binary_type)
    assert headers.get_content_type() == binary_type and headers["Eth-Consensus-Version"] == "gloas"
    assert headers.get("Content-Encoding", "identity") == "identity"
    assert raw == fork_state and raw[40:48] == uint64(16)
    for alias in ("16", "finalized"):
        assert request(route + alias, Accept=binary_type)[0] == raw
    assert request(route + state_root, Accept=binary_type)[0] == before.read_bytes()
    request(route + fork_root, 406, Accept="application/json")
    for wrong in (zero, finalized, head):
        request(route + wrong, 404, Accept=binary_type)

    for mode in ("--source", "--ssz-source"):
        checkpoint = directory / f"{mode[2:]}-16.ssz"
        cmd = [args.light, mode, f"http://127.0.0.1:{port}", "--out", checkpoint,
               config, genesis, trusted, "39", "finality", "optimistic"]
        result = subprocess.run(cmd, check=True, text=True, stdout=subprocess.PIPE, timeout=30)
        final, optimistic = result.stdout.splitlines()
        assert final.startswith(f"finalized slot 16 block_root {finalized} state_root {fork_root} ")
        assert optimistic.startswith(f"optimistic slot 38 block_root {hexstr(signed.read_bytes()[116:148])} ")
        assert checkpoint.read_bytes() == fork_state
        # The automatic sequence prepends a full committee update. It must
        # select the same checkpoint as the explicit individual actions.
        default = directory / f"auto-{mode[2:]}.ssz"
        automatic = [*cmd[:4], default, *cmd[5:-2]]
        result = subprocess.run(automatic, check=True, text=True, stdout=subprocess.PIPE, timeout=30)
        assert result.stdout.splitlines() == [final, optimistic] and default.read_bytes() == fork_state
        # Two rounds on an unchanged server must emit one head pair and
        # publish the final state exactly once, even across a fork.
        polled = directory / f"polled-{mode[2:]}.ssz"
        session = [*cmd[:4], polled, "--polls", "2", *cmd[5:-2]]
        result = subprocess.run(session, check=True, text=True, stdout=subprocess.PIPE, timeout=45)
        assert result.stdout.splitlines() == [final, optimistic] and polled.read_bytes() == fork_state
        resumed = directory / f"{mode[2:]}-39.ssz"
        subprocess.run([build / "beacon", "blocks", "--quiet", "--threads", "2", "--config", config,
                        "--state-root", fork_root, "--target-root", head, "--payload-dir", capture / "envelopes",
                        "--out", resumed, polled, *blocks[16:]], check=True, stdout=subprocess.PIPE, timeout=30)
        assert resumed.read_bytes() == before.read_bytes()
        # Publication is create-only even after a successful authenticated download.
        checkpoint.write_bytes(b"existing checkpoint")
        refused = subprocess.run(cmd, capture_output=True, timeout=30)
        assert refused.returncode == 1 and not refused.stdout and checkpoint.read_bytes() == b"existing checkpoint"
    print("Light JSON and SSZ clients saved finalized slot 16 and resumed to the signed slot 39 state")


def archived_block(slot, raw, fork, is_final):
    item = data(f"beacon/headers/{slot}")
    h = item["header"]["message"]
    assert h["slot"] == str(slot) and item["canonical"]
    root = header_root(h)
    assert item["root"] == root and data("beacon/headers/" + root) == item
    signature = "pq_signature" if fork == "izar" else "signature"
    assert item["header"][signature] == hexstr(raw[4:int.from_bytes(raw[:4], "little")])
    assert data(f"beacon/headers?slot={slot}&parent_root=" + h["parent_root"]) == [item]
    assert data("beacon/headers?parent_root=" + h["parent_root"]) == [item]
    assert data(f"beacon/headers?slot={slot}&parent_root=" + zero) == []
    assert data("beacon/blocks/" + root + "/root") == {"root": root}
    route = f"v2/beacon/blocks/{slot}"
    assert request("v2/beacon/blocks/" + root)[0] == raw
    assert request(route, Accept=binary_type)[0] == raw
    assert int(request(route, method="HEAD")[1]["Content-Length"]) == len(raw)
    full, headers = request(route, Accept="application/json")
    assert headers["Eth-Consensus-Version"] == full["version"] == fork
    assert full["execution_optimistic"] is True and full["finalized"] is is_final
    body = full["data"]["message"]["body"]
    votes = request(route + "/attestations")[0]
    assert votes == {**full, "data": body["attestations"]}
    request(route, 406, Accept="text/plain")
    return item


if args.replay_fork:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        middle, end = root / "middle.ssz", root / "end.ssz"
        blocks = [capture / f"blocks/{i:08}.ssz" for i in range(1, 40)]
        replay_archive(root, config, start, middle, capture / "envelopes", blocks[:15])
        # The Fulu vector survives activation of Gloas. Check every slot
        # against the signed blocks, including the first one at the fork.
        last_fulu = blocks[14].read_bytes()
        at = int.from_bytes(last_fulu[:4], "little")
        with serve("--state-root", hexstr(last_fulu[at+48:at+80]), "--block", blocks[14], middle) as port:
            transition = lookahead("fulu", 1, middle.read_bytes())
            signed_proposers(transition, blocks[15:23])
            sync_rewards()
            rewards15 = post(sync_rewards_path + "head", [])
        # Pin a deliberately malformed checkpoint so rejection must come
        # from the second epoch's out-of-bounds index, not the root check.
        bad = root / "invalid-lookahead.ssz"
        raw = bytearray(middle.read_bytes())
        at = raw.index(b"".join(uint64(r["validator_index"]) for r in transition))
        raw[at:at+8] = uint64(256)
        bad.write_bytes(raw)
        summary = subprocess.check_output([build / "beacon", "state", "--config", config, bad],
                                          text=True, timeout=30)
        invalid_root = summary.split("state_root ")[1].split()[0]
        assert b"invalid proposer lookahead index" in reject("--state-root", invalid_root, bad)
        replay_archive(root, config, middle, end, capture / "envelopes", blocks[15:])
        assert end.read_bytes() == before.read_bytes()
        first, second = sorted((root / "archive/ranges").iterdir())
        prefix = ["--state-root", state_root, "--archive-state", start,
                  "--archive-state-root", genesis_root, "--archive-head-root", head]
        ranges = ["--archive-range", first, "--archive-range", second]
        reject(*prefix, before)
        reject(*prefix[:-1], zero, *ranges, before)
        reject(*prefix[:5], zero, *prefix[6:], *ranges, before)
        reject(*prefix, "--archive-range", second, "--archive-range", first, before)
        reject(*prefix, "--archive-range", first, before)
        cached = first / "blocks" / f"{15:020}.ssz"
        reject("--state-root", state_root, "--archive-light", before)
        # Compare the historical view against the same slot as an independent
        # checkpoint. The later replay supplies only the new finality evidence.
        independent = root / "independent.ssz"
        independent.write_bytes(fork_state)
        with serve("--state-root", fork_root, "--block", blocks[15], independent) as port:
            sync_rewards()
            rewards16 = post(sync_rewards_path + "head", [])
            expected = state_resources("head")
            assert expected["root"]["data"]["root"] == fork_root and not expected["root"]["finalized"]
            expected = {key: {**value, "finalized": True} for key, value in expected.items()}
            balances = post(balances_path, ["0", "1"], Accept=binary_type)
            look = request("v1/beacon/states/head/proposer_lookahead", Accept=binary_type)[0]
        with serve(*prefix, *ranges, "--archive-light", before) as port:
            with concurrent.futures.ThreadPoolExecutor(6) as clients:
                samples = list(clients.map(state_resources, ["16", "finalized", fork_root] * 2))
                assert all(sample == expected for sample in samples)
            assert post(balances_path.replace("head", "16"), ["0", "1"], Accept=binary_type) == balances
            raw, headers = request("v1/beacon/states/finalized/proposer_lookahead", Accept=binary_type)
            assert raw == look and headers["Eth-Consensus-Version"] == "gloas"
            assert data("beacon/states/head/root") == {"root": state_root}
            assert data("beacon/states/head/finality_checkpoints") != expected["finality_checkpoints"]["data"]
            request("v1/beacon/states/finalized/randao?epoch=4", 400)
            for unavailable in ("15", "17", "justified"):
                request(f"v1/beacon/states/{unavailable}/fork", 404)
            for unavailable in (finalized, zero):
                request(f"v1/beacon/states/{unavailable}/root", 404)
            update_checks("gloas", 38, 39, 1)
            if args.light and args.light_checkpoint:
                light_checkpoint_checks(root, blocks)
        # At the fork, the signature is Gloas but the attested block is Fulu.
        boundary = root / "boundary.ssz"
        replay_archive(root, config, start, boundary, capture / "envelopes", blocks[:16])
        extra = next(d for d in (root / "archive/ranges").iterdir() if d not in (first, second))
        with serve("--state-root", fork_root, "--archive-state", start, "--archive-state-root", genesis_root,
                   "--archive-head-root", finalized, "--archive-range", extra, "--archive-light", boundary) as port:
            update_checks("fulu", 15, 16, 1)
            assert len(liveness(boundary.read_bytes(), "gloas", blocks[:16])[2]) == 1
            first_payload = archived_envelope(capture, 16, "gloas", False)["message"]
            body = request("v2/beacon/blocks/16", Accept="application/json")[0]["data"]["message"]["body"]
            first_bid = body["signed_execution_payload_bid"]["message"]
            request(validator_envelope_path + "16/" + finalized, 404)
        local_payload_cache(root, boundary, first_bid, first_payload)
        with serve(*prefix, *ranges, before) as port:
            observed = liveness(before.read_bytes(), "gloas", blocks)
            # Only the proposers at slots 33 and 34 have no participation flags.
            assert observed[4] - standalone_live[4] == {69, 232} and observed[3] == standalone_live[3]
            request("v2/debug/beacon/states/" + fork_root, 404, Accept=binary_type)
            for route in (*latest_routes, updates_route + "?start_period=0&count=5"):
                request(route, 404)
            block_checks("gloas", signed.read_bytes())
            request(bootstrap_path + finalized, 404)
            sync_rewards("38")
            # Both sides of the fork must agree with the independently
            # checked single-block views except for later finality.
            for n, reference in ((15, rewards15), (16, rewards16)):
                root_id = data(f"beacon/blocks/{n}/root")["root"]
                for alias in (str(n), root_id):
                    assert post(sync_rewards_path + alias, []) == {**reference, "finalized": True}
                row = reference["data"][0]
                index = row["validator_index"]
                key = data("beacon/states/head/validators/" + index)["validator"]["pubkey"]
                assert post(sync_rewards_path + str(n), [key])["data"] == [row]
                assert post(sync_rewards_path + str(n), [index, key])["data"] == [row]
            assert post(sync_rewards_path + "finalized", []) == {**rewards16, "finalized": True}
            assert not post(sync_rewards_path + "31", [])["finalized"]
            post(sync_rewards_path + "40", [], 404)
            post(sync_rewards_path + "15", ["0x14"], 400)
            damaged = second / "blocks" / f"{38:020}.ssz"
            raw = damaged.read_bytes()
            damaged.write_bytes(b"changed")
            post(sync_rewards_path + "38", [], 503)
            damaged.write_bytes(raw)
            # Recorded proposals remain immutable even when the backing
            # block file can no longer be returned by the archive.
            proposal = second / "blocks" / f"{33:020}.ssz"
            raw = proposal.read_bytes()
            proposal.write_bytes(b"changed")
            request("v2/beacon/blocks/33", 503)
            check_live(4, [69, 232], observed[4])
            proposal.write_bytes(raw)
            for i in (1, 15, 16, 17, 38, 39):
                archived_block(i, blocks[i - 1].read_bytes(), "fulu" if i < 16 else "gloas", i <= 16)
            assert data("beacon/headers/finalized") == data("beacon/headers/16")
            for i, alias in ((16, "finalized"), (17, None), (39, "head")):
                archived_envelope(capture, i, "gloas", i == 16, alias)
            for invalid in ("15", "40", "genesis", zero, state_root):
                request(envelope_path + invalid, 404)
            for invalid in ("justified", "0x1234", "-1", "18446744073709551616"):
                request(envelope_path + invalid, 400)
            env = second / "envelopes/16.ssz"
            original = env.read_bytes()
            env.write_bytes((second / "envelopes/17.ssz").read_bytes())
            request(envelope_path + "16", 503)
            request(envelope_path + finalized, 503, Accept=binary_type)
            env.unlink()
            request(envelope_path + "16", 503)
            env.write_bytes(original)
            assert request(envelope_path + "16", Accept=binary_type)[0] == original
            assert data("beacon/blocks/finalized/root") == {"root": finalized}
            assert data("beacon/headers?slot=40") == []
            request("v1/beacon/headers/40", 404)
            request("v1/beacon/headers/0", 404)
            assert data("beacon/states/finalized/root") == {"root": fork_root}
            request("v1/beacon/states/finalized/validators", 404)
            request("v2/debug/beacon/states/15", 404)
            masked = data("beacon/blinded_blocks/15")["message"]["body"]
            assert "execution_payload_header" in masked and "execution_payload" not in masked
            request("v1/beacon/blinded_blocks/16", 404)
            with concurrent.futures.ThreadPoolExecutor(6) as clients:
                results = clients.map(data, ["beacon/headers/16"] * 12)
                assert all(h["root"] == finalized for h in results)
            raw = cached.read_bytes()
            cached.write_bytes(raw[:4] + bytes([raw[4] ^ 1]) + raw[5:])
            request("v2/beacon/blocks/15", 503)
            request("v1/beacon/headers/15", 503)
            request("v1/beacon/blocks/15/root", 503)
            post(sync_rewards_path + "15", [], 503)
            cached.write_bytes(raw)
            assert request("v2/beacon/blocks/15")[0] == raw
        for file in (cached, second / "envelopes/16.ssz", first / "manifest.tsv"):
            raw = file.read_bytes()
            file.write_bytes(raw[:4] + bytes([raw[4] ^ 1]) + raw[5:])
            reject(*prefix, *ranges, before)
            reject(*prefix, *ranges, "--archive-light", before)
            file.write_bytes(raw)
        # A pending terminal is valid archive metadata, but it contains no signed payload.
        meta = second / "manifest.tsv"
        assert meta.read_bytes().endswith(b"verified\n")
        meta.write_bytes(meta.read_bytes().removesuffix(b"verified\n") + b"pending\n")
        (second / "envelopes/39.ssz").unlink()
        with serve(*prefix, *ranges, "--block", signed, before) as port:
            request(envelope_path + "head", 404)
            request(envelope_path + head, 404)
            assert data("beacon/headers/head")["root"] == head
            assert request(envelope_path + "38", Accept=binary_type)[0] == (capture / "envelopes/38.ssz").read_bytes()
        cached.unlink()
        cached.symlink_to(blocks[14].resolve())
        reject(*prefix, *ranges, before)
        # A resumed follower can recover the anchor's payload without retaining its signed block.
        anchor = root / "slot16.ssz"
        anchor.write_bytes(fork_state)
        replay_archive(root, config, anchor, root / "resumed.ssz", capture / "envelopes", blocks[16:])
        resumed = next(path for path in (root / "archive/ranges").iterdir() if path not in (first, second, extra))
        meta = resumed / "manifest.tsv"
        assert b"\tnone\tunchecked\n" in meta.read_bytes()
        meta.write_bytes(meta.read_bytes().replace(b"\tnone\tunchecked\n", b"\tverified\tunchecked\n"))
        resumed_args = ["--state-root", state_root, "--archive-state", anchor, "--archive-state-root", fork_root,
                        "--archive-head-root", head, "--archive-range", resumed, before]
        recovered = resumed / "envelopes/16.ssz"
        recovered.write_bytes((capture / "envelopes/17.ssz").read_bytes())
        reject(*resumed_args)
        recovered.write_bytes(original)
        with serve(*resumed_args, "--archive-light") as port:
            # The advancing finalized block is the unsigned anchor. Its missing body
            # prevents selection of this incomplete light history.
            for route in (*latest_routes, updates_route + "?start_period=0&count=1"):
                request(route, 404)
            request("v1/beacon/headers/16", 404)
            assert state_resources("finalized") == expected
            assert request(envelope_path + "16", Accept=binary_type)[0] == original
            assert request(envelope_path + finalized)[0] == request(envelope_path + "finalized")[0]
            assert request(envelope_path + "finalized")[0]["finalized"] is True
    print("Beacon REST verified multi-range Fulu and Gloas history tests passed")

if args.archive_orb:
    source = args.archive_orb
    cfg = source / "cl/config.yaml"
    initial = source / "cl/genesis.ssz"
    base = [server, "--port", "0", "--config", cfg]
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        end = root / "end.ssz"
        blocks = [source / f"blocks/{i}.ssz" for i in (*range(1, 22), 23)]
        replay_archive(root, cfg, initial, end, source / "envelopes", blocks)
        (directory,) = (root / "archive/ranges").iterdir()
        reject("--state-root", "0x91e992fbbce318cafeafb312d7438702f1729c6fa45bdf5fe76a25d220c7a73c",
               "--archive-state", initial, "--archive-light",
               "--archive-state-root", "0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8",
               "--archive-head-root", "0x3b7a984797e8ddf3960c80335a5e7e9eaafe65b73ace9c0964bf94d02a9e205c",
               "--archive-range", directory, end)
        with serve("--state-root", "0x91e992fbbce318cafeafb312d7438702f1729c6fa45bdf5fe76a25d220c7a73c",
                   "--archive-state", initial,
                   "--archive-state-root", "0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8",
                   "--archive-head-root", "0x3b7a984797e8ddf3960c80335a5e7e9eaafe65b73ace9c0964bf94d02a9e205c",
                   "--archive-range", directory, end) as port:
            spec_checks(cfg)
            liveness(end.read_bytes(), "izar", blocks, mainnet=True)
            upcoming = lookahead("izar", 0, end.read_bytes(), 32)
            signed_proposers(upcoming, [path for i in range(32, 64)
                                        if (path := source / f"blocks/{i}.ssz").is_file()])
            parent = archived_block(21, blocks[-2].read_bytes(), "izar", False)
            child = archived_block(23, blocks[-1].read_bytes(), "izar", False)
            assert child == data("beacon/headers/head")
            signed_first = archived_envelope(source, 1, "izar", False)
            if (source / "payload1.json").is_file():
                assert signed_first == json.loads((source / "payload1.json").read_text())["data"]
            archived_envelope(source, 23, "izar", False, "head")
            request(envelope_path + "22", 404)
            assert data("beacon/headers?parent_root=" + parent["root"]) == [child]
            assert data("beacon/headers?slot=22") == []
            assert data("beacon/headers?slot=22&parent_root=" + parent["root"]) == []
            for route in ("v1/beacon/headers/22", "v1/beacon/blocks/22/root",
                          "v2/beacon/blocks/22", "v2/beacon/blocks/22/attestations"):
                request(route, 404)
        last = root / "last.ssz"
        rest = [source / f"blocks/{i}.ssz" for i in range(24, 136) if (source / f"blocks/{i}.ssz").exists()]
        replay_archive(root, cfg, end, last, source / "envelopes", rest)
        first, second = sorted((root / "archive/ranges").iterdir())
        with serve("--state-root", "0x0e228d696fbbc538f40e902714ed64af0ebbc6e9f708e468dd5a785db8cd23f8",
                   "--archive-state", initial,
                   "--archive-state-root", "0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8",
                   "--archive-head-root", "0xb892d42fd81e3d815c565f267b9e7fbaa661fb6d8f633c48124c36f9ea9e6a51",
                   "--archive-range", first, "--archive-range", second, last) as port:
            lookahead("izar", 4, last.read_bytes(), 32)
            liveness(last.read_bytes(), "izar", blocks + rest, mainnet=True)
            archived_envelope(source, 64, "izar", True, "finalized")
            archived_envelope(source, 130, "izar", False)
            for missed in ("131", "132"):
                request(envelope_path + missed, 404)
                request("v1/beacon/headers/" + missed, 404)
            skipped = data("beacon/headers/133")
            assert skipped["header"]["message"]["parent_root"] == data("beacon/headers/130")["root"]
            request(envelope_path + "133", 404)
            request(envelope_path + skipped["root"], 404, Accept=binary_type)
            archived_envelope(source, 134, "izar", False)
            archived_envelope(source, 135, "izar", False, "head")
    print("Beacon REST verified Orb history through 135, missed slots and skipped bid tests passed")

if orb:
    def fixture(name):
        return json.loads((orb / f"{name}.json").read_text())

    message = fixture("head")["data"]["header"]["message"]
    epoch = int(message["slot"]) // 32
    base = [server, "--port", "0", "--config", orb / "config.yaml"]
    with serve("--state-root", message["state_root"], orb / "state.ssz") as port:
        spec_checks(orb / "config.yaml")
        liveness((orb / "state.ssz").read_bytes(), "izar", mainnet=True)
        izar_lookup((orb / "state.ssz").read_bytes())
        registry_checks()
        attestation_data(int(message["slot"]))
        lookahead("izar", epoch, (orb / "state.ssz").read_bytes(), 32)
        request(sync_path, 400)
        builder_checks("izar", (orb / "state.ssz").read_bytes())
        builder_queues("izar", (orb / "state.ssz").read_bytes(), slots=32)
        post(sync_duty + str(epoch), ["0"], 400)
        # Full binary list spans many chunks. Check every index and the sampled balances.
        full = request(balances_path, Accept=binary_type)[0]
        assert len(full) > 65536 and len(full) % 16 == 0
        assert all(full[i:i + 8] == uint64(i // 16) for i in range(0, len(full), 16))
        sample = ["0", "1", str(len(full) // 16 - 1)]
        assert post(balances_path, sample, Accept=binary_type) == b"".join(
            full[16*int(i):16*int(i)+16] for i in sample)
        identities = request(identities_path, method="POST", Accept=binary_type)[0]
        assert len(identities) == len(full) * 4
        assert post(identities_path, sample, Accept=binary_type) == b"".join(
            identities[64*int(i):64*int(i)+64] for i in sample)
        pending_queue(partial_route, "izar")
        pending_queue(consolidation_route, "izar")
        deposits("izar", (orb / "state.ssz").read_bytes())
        proposers = request(f"v1/validator/duties/proposer/{epoch}")[0]
        votes = attesters(epoch, range(128))
        for response, name in ((proposers, "proposers"), (votes, "duties")):
            reference = fixture(name)
            # The static server has no execution client even on a verified public capture.
            assert response["execution_optimistic"] is True
            assert response["dependent_root"] == reference["dependent_root"]
            assert sorted(response["data"], key=lambda r: (r["slot"], r["validator_index"])) == sorted(
                reference["data"], key=lambda r: (r["slot"], r["validator_index"]))
        committees = fixture("committees")["data"]
        assert data("beacon/states/head/committees") == committees
        slot = message["slot"]
        assert data(f"beacon/states/{slot}/committees?epoch={epoch}&slot={slot}") == [
            row for row in committees if row["slot"] == slot]
        expected = [(v, row["slot"], row["index"], str(i), str(len(row["validators"])))
                    for row in committees for i, v in enumerate(row["validators"])]
        for start_index in range(0, len(expected), 2048):
            batch = expected[start_index:start_index + 2048]
            rows = attesters(epoch, [r[0] for r in batch])["data"]
            assert sorted((r["validator_index"], r["slot"], r["committee_index"],
                           r["validator_committee_index"], r["committee_length"]) for r in rows) == sorted(batch)
            assert all(len(r["pubkey"]) == 82 and int(r["committees_at_slot"]) * 32 == len(committees)
                       for r in rows)
        assert len(expected) > 0
        print("Orb REST matched", len(proposers["data"]), "proposers,", len(committees),
              "committees and", len(expected), "positions")

    if args.pending_7816:
        root = "0xfeea30d54f254746ba9e13e2469d73154112d34f335fd0ff253b0638d7a1f7a2"
        signed_7816 = args.pending_7816.with_name("7816.ssz")
        extra = ["--block", signed_7816] if signed_7816.is_file() else []
        with serve("--state-root", root, *extra, args.pending_7816) as port:
            if extra:
                count = block_checks("izar", signed_7816.read_bytes(), mainnet=True)
                assert count > 0
                print("Orb signed block matched", count, "Izar attestations in JSON and SSZ")
            state = args.pending_7816.read_bytes()
            izar_lookup(state)
            deposits("izar", state, count=2)
            assert data("beacon/states/7816/pending_deposits") == data(
                f"beacon/states/{root}/pending_deposits")
            print("Orb checkpoint 7816 matched both Izar key formats and two pending deposits")


for folder in (args.orb_ptc, args.orb_next):
    if not folder:
        continue
    message = json.loads((folder / "head.json").read_text())["data"]["header"]["message"]
    slot = int(message["slot"])
    base = [server, "--port", "0", "--config", folder / "config.yaml"]
    with serve("--state-root", message["state_root"], folder / "state.ssz") as port:
        if folder == args.orb_ptc:
            epoch = slot // 32
            expected = json.loads((folder / "ptc.json").read_text())["data"]
            assert check_ptc(slot, (folder / "state.ssz").read_bytes(), 32) == expected
            assert request(ptc_path)[0]["data"] == expected
            duties = json.loads((folder / "ptc-duties.json").read_text())
            members = [i for r in data("beacon/states/head/committees") for i in r["validators"]]
            result = post(ptc_duty + str(epoch), members)
            assert result["dependent_root"] == duties["dependent_root"]
            assert result["execution_optimistic"] is True
            actual = result["data"]
            print("Orb PTC checked", len(expected["validators"]), "seats and", len(actual), "duties")
        else:
            epoch = slot // 32 + 1
            committees = json.loads((folder / "committees.json").read_text())["data"]
            assert data(f"beacon/states/{slot}/committees?epoch={epoch}") == committees
            duties = json.loads((folder / "duties.json").read_text())
            members = [i for r in committees for i in r["validators"]]
            actual = []
            for i in range(0, len(members), 2048):
                result = attesters(epoch, members[i:i+2048])
                assert result["execution_optimistic"] and result["dependent_root"] == duties["dependent_root"]
                actual.extend(result["data"])
            print("Orb next epoch checked", len(committees), "committees and", len(actual), "duties")
        assert actual and sorted(actual, key=lambda r: r["validator_index"]) == sorted(
            duties["data"], key=lambda r: r["validator_index"])


if args.refs:
    # Phase0 mainnet slots_1 pre-state commitment independently computed
    # from the 21 SSZ field roots. Compare file-based and built-in defaults.
    mainnet = args.refs / "vectors/tests/mainnet/phase0/sanity/slots/pyspec_tests/slots_1/pre.ssz_snappy"
    mainnet_config = args.refs / "consensus-specs/configs/mainnet.yaml"
    if mainnet.is_file() and mainnet_config.is_file():
        trusted = "0x444007eacb4d4d85c67739282b4f3e856c2b4fdb4bc0ad3eac4afa6055046071"
        base = [server, "--port", "0", "--config", mainnet_config]
        with serve("--state-root", trusted, mainnet) as port:
            mainnet_spec = spec_checks(mainnet_config)
        base = [server, "--port", "0"]
        with serve("--state-root", trusted, mainnet) as port:
            assert data("config/spec") == mainnet_spec
    orb_cl = args.refs / "orb-devnet-1/cl"
    if not (args.archive_orb or orb) and (orb_cl / "genesis.ssz").is_file() and (orb_cl / "config.yaml").is_file():
        base = [server, "--port", "0", "--config", orb_cl / "config.yaml"]
        with serve("--state-root", "0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8",
                   orb_cl / "genesis.ssz") as port:
            spec_checks(orb_cl / "config.yaml")

    # Minimal slots_1 pre-state commitments, in fork order. Exercise the
    # genesis fallback using the selected schema through every upgrade.
    commitments = {
        "phase0": "0x6dac111f479fe13b83e27465432a697bb7110f9023ecc3cbddff144045138766",
        "altair": "0xfc9b7ed1e03e48aedb91aa1372a0969bd408fcaa15003937f59fe54f81b83b3c",
        "bellatrix": "0x1f8b116ee025b53fba6a643de4ba27ca91303489a3623fe00db0688c7da5f955",
        "capella": "0x23438d897d2ef707b0854b5b35dfe9441ff2c2371ec5d9219cf1ffe3de68ff20",
        "deneb": "0xa1ea6175d7dec76dd07f0f5bdc85c8df19288c889416c4c310d3f13b6b8e0b9b",
        "electra": "0xd5da424c03bdafcae37ed9f6506b3024709f626e8dc4414c6c4e861b6936af75",
        "fulu": "0x3b0408f6e87fe0b77962776a90450adaab24e4ed51f4f42d7348dc7833d76b1c",
        "gloas": "0xaffb886e31c3c5ce8717233707041b56a708214a9250bd29c988bd5a018f4d5e",
        "heze": "0xbae56f1f2bf34a5cdedd39b97a31bce61d93bc8726aba5dc375f6a754278f7d5",
        "izar": "0x2ac1279561c663f07fc853c8638919902e637e11673d7558cc76008c0a18fe76",
    }
    # SHA-256 of official light_client/data_collection bootstrap_0 SSZ after Snappy decoding.
    bootstrap_digests = {
        "altair": "85ccbadc664da4959b3326f058f09e9bad12cc16871eb42fbe5c8dcf9fe000c5",
        "bellatrix": "4c1972110137eaa07059de5481e36a16d00ffc8129afcd231984aceb135899a8",
        "capella": "e45c0875a492a6ce481de361fca08163928ab31c37303bb804334013d3f0c434",
        "deneb": "9c946b14f4a9d06c8f8570733eced6cc574b198fe1dd785c2d60834d92b8ffd3",
        "electra": "c705145bd39d1443244327df6eaf56965448703dad2e6bb764925746fad90c92",
        "fulu": "48b54044e11e15c1aa9641b29d71780462e0534306885c17bcaa20c9312bcc1f",
        "gloas": "26c304bee1b45b217bea07cc76676d3eaba54ec057949742eb618d4e93216930",
    }
    block_roots = {
        "phase0": "0xf0fd92060ad19804218a57e22533034da64f3cdb8760cf4f4d1a5caab451bc3e",
        "altair": "0x6dd9159d45e341ec72737b77d6458529598f0b47f4285715da76191dc466088a",
        "bellatrix": "0x5d987f4aee6039fffc77d14701637d35dc14f3720d2608355635509c36ebbaaf",
        "capella": "0x19043cf05db646e3cae738cbc47dbb707a12736310b20e3ce53c3b32497b3bf0",
        "deneb": "0x481a6c28f3eff5b3d27c6b9c4e6e2d3db96a91a25b50b07b50f9fafb7b5e41a6",
        "electra": "0x32efe0173d63aa11ec8d93797f2ac61b83ded4dc70327965ccbbbe1e5c940719",
        "fulu": "0xf96f79a61986da273e8870c53e994e11a09ef7bf1351a079e7cb0776e476bc61",
        "gloas": "0xe832ad3740a88c58119b53b9861f44470bdcf673183d46430e4fd0ec538907e9",
        "heze": "0x1ead59bd7b350b564357bf19eebdcf43b2748e55502dd1054244841bca11b986",
        "izar": "0x685014bdcafa9e13a35073392a4c6d6091068166c1c2a6a886a65b3bcc4f6012",
    }
    # Nonempty queue fixtures cover the Electra list and Gloas progressive list.
    withdrawal_roots = {
        "electra": "0x6c960a81bad6a5871007ff1ed67a35a9c90b3310ea9f28d1571e917224a9506d",
        "gloas": "0x465f9b14bcc0d20fcb3b9f4a48d66ab3fa6128951544e3e717bbb5c786d6904d",
        "izar": "0x2eae1a468b5a69a3d44eeb5fdb687de747de578e7f78990f9f5c7d904cc87be8",
    }
    consolidation_roots = {
        "electra": "0xe40ea7821c7cf7e90538bcb17a30fa91f27dff862688c446f4595ce8d297f8a2",
        "gloas": "0x05847d29c9d9c63659d0470bf980159a9b0829570bac398673f6b324fef0e3c5",
    }
    builder_roots = {
        "gloas": {
            "pending_payment": "0x2581409d31d416a7e97c2afbe0ab0e6641949426a2f6bf0e2ed3fb01ba4f9908",
            "pending_withdrawal": "0x8bf005f07f499887354eedc7ab8f36223c1229e2dc5d93bd9087bb3cdc7af5f0",
            "success": "0x7de8883113a6aba2bc885a33d80b698d4a69faf5ba0383bead4891149939f4b1",
            "already_exited": "0x913124f8f8e5d1194ca776204416692f53fda9033f041dca249657dfb921da69",
            "inactive_deposit_epoch": "0xd8fdf50dcbb41b1ceffb5e635a9a4585685fc80d1747b4e137b716963a3962d7",
        },
        "izar": {
            "pending_payment": "0x5e07d35fffe5ccfae066f78d9141ca64cf4b4a3d39dcfc556e8d074876c3fb0c",
            "pending_withdrawal": "0xf530c3c671512a34591727531128280ceaeb51fadfb05ef4380525f63a8c181d",
            "success": "0xfbfb3ba763bd047a03b2e961ebb0a5171b0c6b95d56e4c0fccb2896eeeb89e33",
            "already_exited": "0x8ef3f30b0a8e7330597a13f4dc26f711269e0e94f8831c2d532f84b968260cdd",
            "inactive_deposit_epoch": "0xa50af07c9e0c924d385abbfe3846701c9fa87cff086491e0e04918706e2b5d1b",
        },
    }
    with tempfile.TemporaryDirectory() as tmp:
        schedule = (args.refs / "consensus-specs/configs/minimal.yaml").read_text()
        preset = pathlib.Path(tmp) / "schedule.yaml"
        base = [server, "--port", "0", "--config", preset]
        for fork, trusted in commitments.items():
            if fork != "phase0":
                name = fork.upper() + "_FORK_EPOCH: "
                schedule = schedule.replace(name + str(2**64 - 1), name + "0")
            preset.write_text(schedule)
            state_path = (args.refs / "vectors/tests/minimal" / fork /
                          "sanity/slots/pyspec_tests/slots_1/pre.ssz_snappy")
            with serve("--state-root", trusted, state_path) as port:
                spec_checks(preset)
                bootstrap(fork, bootstrap_digests.get(fork))
                if fork in ("phase0", "altair", "bellatrix", "capella", "deneb"):
                    request("v1/beacon/states/head/pending_deposits", 400)
                    request(partial_route, 400)
                    request(consolidation_route, 400, Accept=binary_type)
                else:
                    deposits(fork)
                    pending_queue(partial_route, fork, [])
                    pending_queue(consolidation_route, fork, [])
                if fork == "izar":
                    izar_lookup()
                else:
                    request("v1/beacon/states/head/validators/0x" + "00" * 40, 400)
                root = data("beacon/blocks/genesis/root")["root"]
                proposals = request("v1/validator/duties/proposer/0")[0]
                votes = attesters(0, range(64))
                raw = request("v2/debug/beacon/states/head", Accept=binary_type)[0]
                registry_checks(64, raw, fork)
                assert liveness(raw, fork) == {0: set()}
                if fork in ("phase0", "altair"):
                    attestation_data(0, raw)
                elif fork != "bellatrix":
                    attestation_data(0)
                if fork in ("phase0", "izar"):
                    request(sync_path, 400)
                    post(sync_duty + "0", ["0"], 400)
                else:
                    sync_committees(0, raw, heze=fork == "heze")
                if fork in ("fulu", "gloas", "heze", "izar"):
                    lookahead(fork, 0, raw)
                else:
                    request(lookahead_path, 400)
                    assert request(proposer_v2 + "0")[0] == proposals
                    request(proposer_v2 + "1", 400)
                if fork in ("gloas", "heze", "izar"):
                    builder_checks(fork, raw)
                    builder_queues(fork, raw)
                    expected_seats = 16 if fork != "izar" else 8
                    check_ptc(0, raw, expected_seats)
                    assert post(ptc_duty + "0", ["0"])["dependent_root"] == root
                else:
                    request(builders_path, 400, method="POST")
                    request(ptc_path, 400)
                    request(payment_path, 400)
                    request(withdrawal_path, 400, Accept=binary_type)
                rows = data("beacon/states/genesis/committees")
                assert [v for row in rows for v in row["validators"]] == [
                    d["validator_index"] for d in votes["data"]]
                assert votes["dependent_root"] == proposals["dependent_root"] == root
                assert [int(d["slot"]) for d in proposals["data"]] == list(range(8))
                assert sorted(int(d["validator_index"]) for d in votes["data"]) == list(range(64))
                assert all(len(d["pubkey"]) == (82 if fork == "izar" else 98)
                           for d in proposals["data"] + votes["data"])
            if fork == "deneb":
                identity_snapshots(pathlib.Path(tmp), raw, schedule)
            if fork == "heze":
                # A pre-upgrade BLS schedule cannot supply the new Izar keys.
                preset.write_text(schedule.replace(f"IZAR_FORK_EPOCH: {2**64 - 1}", "IZAR_FORK_EPOCH: 1"))
                with serve("--state-root", trusted, state_path) as port:
                    assert request(proposer_v2 + "0")[0] == proposals
                    request(proposer_v2 + "1", 400)
                preset.write_text(schedule)
            path = args.refs / "vectors/tests/minimal" / fork
            blocks_path = path / "sanity/blocks/pyspec_tests/attestation"
            with serve("--state-root", block_roots[fork], "--block", blocks_path / "blocks_1.ssz_snappy",
                       blocks_path / "post.ssz_snappy") as port:
                # The second block is empty and commits to the first block carrying the attestation.
                assert block_checks(fork) == 0
                raw = request("v2/debug/beacon/states/head", Accept=binary_type)[0]
                proposal = request("v2/beacon/blocks/head", Accept=binary_type)[0]
                observed = liveness(raw, fork, [proposal])
                assert len(observed[1]) == 4 and len(observed[2]) == 1
                if fork in ("phase0", "izar"):
                    post(sync_rewards_path + "head", [], 400)
                else:
                    sync_rewards()
                parent_root = data("beacon/headers/head")["header"]["message"]["parent_root"]
            # Same trusted state, without the signed proposal. The latest
            # block header alone must not establish liveness in epoch 2.
            with serve("--state-root", block_roots[fork], blocks_path / "post.ssz_snappy") as port:
                assert liveness(raw, fork) == {1: observed[1], 2: set()}
            if args.replay_fork:
                intermediate = pathlib.Path(tmp) / "intermediate.ssz"
                first_block = blocks_path / "blocks_0.ssz_snappy"
                replay = subprocess.run([build / "beacon", "blocks", "--quiet", "--config", preset,
                                         "--out", intermediate, blocks_path / "pre.ssz_snappy", first_block],
                                        check=True, timeout=30, stdout=subprocess.PIPE, text=True)
                root = next(line.split()[1] for line in replay.stdout.splitlines() if line.startswith("state_root "))
                with serve("--state-root", root, "--block", first_block, intermediate) as port:
                    assert data("beacon/blocks/head/root")["root"] == parent_root
                    assert block_checks(fork) == 1
            if fork == "altair":
                fixture_path = (path / "epoch_processing/sync_committee_updates/pyspec_tests" /
                                "sync_committees_progress_not_genesis/pre.ssz_snappy")
                trusted = "0xeed7fe83e9fd7486adc52f3d5b9982ac00c8d3d92c84ba57af9e97229a010ff0"
                with serve("--state-root", trusted, fixture_path) as port:
                    raw = request("v2/debug/beacon/states/head", Accept=binary_type)[0]
                    sync_committees(15, raw, distinct=True)
                    attestation_data(127, raw)
                    request(bootstrap_path + data("beacon/blocks/head/root")["root"], 404)
            if fork in builder_roots:
                statuses = {"success": "active", "already_exited": "exited", "inactive_deposit_epoch": "pending"}
                for case, root in builder_roots[fork].items():
                    fixture_path = (path / "operations/builder_exit_request/pyspec_tests" /
                                    ("process_builder_exit_request__" + case) / "pre.ssz_snappy")
                    with serve("--state-root", root, fixture_path) as port:
                        raw = request("v2/debug/beacon/states/head", Accept=binary_type)[0]
                        builder_checks(fork, raw, statuses.get(case, "active"))
                        builder_queues(fork, raw, case=case)
            if fork in withdrawal_roots:
                fixture_path = path / "operations/withdrawals/pyspec_tests/pending_withdrawals_at_max"
                with serve("--state-root", withdrawal_roots[fork], fixture_path / "pre.ssz_snappy") as port:
                    pending_queue(partial_route, fork, [
                        {"validator_index": str(i), "amount": "1000000000", "withdrawable_epoch": "0"}
                        for i in range(3)])
            if fork in consolidation_roots:
                fixture_path = (path / "epoch_processing/pending_consolidations/pyspec_tests" /
                                "all_consolidation_cases_together")
                with serve("--state-root", consolidation_roots[fork], fixture_path / "pre.ssz_snappy") as port:
                    pending_queue(consolidation_route, fork, [
                        {"source_index": str(i), "target_index": str(i+4)} for i in range(4)])
                    assert [r["index"] for r in data("beacon/states/head/validators?status=active_exiting")] == ["2"]
                    raw = request("v2/debug/beacon/states/head", Accept=binary_type)[0]
                    registry_records(raw, fork, request(registry_path)[0]["data"])
    if args.replay_fork:
        # Selected terminal state and block, then SHA-256 over the two length-prefixed
        # fork-digested updates, finality, optimistic update and nine bootstraps
        # in slot order from each official data_collection fixture.
        light_vectors = {
            "altair": ("0x8d06e94ab418c43c35e5b6dd2b587ee6c080dbb40b65fc131918274e7e40fcf5",
                          "0xdeb06d908d0c0f2038a407504d375b0b3361a49b435852ab1b8589a368de9bc1",
                          "4ffcf7b04b442be7f3d46de344d36dc87fe135e1a73e8f2a46a5684aba59e592"),
            "bellatrix": ("0x75726f89672eb970d9e3cf324652f38a42f02c35590d41a74d201c011f68ac6e",
                          "0x114740121ca7e934630dc2790e20832a6df27839f8e840fad3fbb305d8b21d19",
                          "d2e50643ccc3660e06e05636f2b18d91da7488d464d84b0028b9eddd89123f49"),
            "capella": ("0x7af341282e7719c11ac647b1c4c8c4b43ffbdb2e417f8fc8a1dc8305ee8a819e",
                          "0x998ac2238cf7e08aa43fd3010d5651d5bbf6260bf2cc4003ad5501204fd8463a",
                          "b7bed53fc9fc5bef1df82ec52b2aa05f3492f055f84210cbe5252cbb83c24afb"),
            "deneb": ("0x1456b6c02e9469e18edac2ca679a5a391cb459daa5d189238ad8dc2f4322e508",
                          "0xdbe0549922fca5b9bb13bd8b166d3fd59574a4c2ce99c3bf1ab30adb58c834eb",
                          "d4aa6f57be15795f257584503769954c253839c45c33ec2537cbc08582d4804e"),
            "electra": ("0x8b7f526cd0df3ea33cc7e6486a446e64387f5f73a54e76b34b12757b4a08a104",
                          "0x923fc51efc9874833a964867ac6d8410f845b0b683578265e980ea1a362b0956",
                          "27d0b67c152046ee3a16fb0d82aadfd2893f38fe1527f9160bf8ecf7a0a2fbb6"),
            "fulu": ("0x8d2abf6dcc36f30c583cc59bb07144aafd78f8a8a9bc94ce8ea9e8b4006b7d9c",
                          "0x9448b75bbbfca498d502761c9679e4c76dddeea306ad4e8eb7aff16b97240374",
                          "03e3aadd5f85750ee72d3a4e7a07a023c3e219b7fe7e04c0c88170f306e216e2"),
        }
        # Follow only the branch selected in the last new_head step.
        slots = (1, 3, 7, 13, *range(24, 40), *range(50, 64), *range(65, 90))
        for fork, (terminal_state, selected, digest) in light_vectors.items():
            folder = (args.refs / "vectors/tests/minimal" / fork /
                      "light_client/data_collection/pyspec_tests/light_client_data_collection")
            initial = folder / "initial_state.ssz_snappy"
            cfg = folder / "config.yaml"
            base = [server, "--port", "0", "--config", cfg]
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                output = root / "end.ssz"
                blocks = [next(folder.glob(f"block_{i}_*.ssz_snappy")) for i in slots]
                replay_archive(root, cfg, initial, output, folder, blocks)
                (directory,) = (root / "archive/ranges").iterdir()
                with serve("--state-root", terminal_state, "--archive-state", initial, "--archive-state-root", commitments[fork],
                           "--archive-head-root", selected, "--archive-range", directory, "--archive-light", output) as port:
                    update_checks(fork, 88, 89, 2, digest)
                    post(sync_rewards_path + "64", [], 404)
                    if fork == "altair":
                        rewards63 = post(sync_rewards_path + "63", [])
                        assert rewards63["finalized"] and not rewards63["execution_optimistic"]
                if fork == "altair":
                    # At slot 89 the 64-slot ring covers 25..88. Slots 40..49
                    # and the epoch boundary at 64 are empty on this branch.
                    raw = output.read_bytes()
                    # Verify the previous sync period against its actual
                    # signed block and post-state, before committee rotation.
                    prior = root / "slot63.ssz"
                    at = 176 + 32 * (64 + 63)
                    index = slots.index(63)
                    subprocess.run([build / "beacon", "blocks", "--quiet", "--config", cfg,
                                    "--out", prior, initial, *blocks[:index+1]],
                                   check=True, timeout=30, stdout=subprocess.PIPE)
                    with serve("--state-root", hexstr(raw[at:at+32]), "--block", blocks[index], prior) as port:
                        sync_rewards()
                        assert rewards63["data"] == post(sync_rewards_path + "head", [])["data"]
                    with serve("--state-root", terminal_state, output) as port:
                        for n in (25, 26, 39, 40, 49, 50, 64, 72, 88):
                            at = 176 + 32 * (64 + n % 64)
                            value = hexstr(raw[at:at+32])
                            for name in (str(n), value):
                                assert request(f"v1/beacon/states/{name}/root")[0] == {
                                    "data": {"root": value}, "finalized": n <= 72,
                                    "execution_optimistic": False}
                        for n in ("genesis", "24", "90"):
                            request(f"v1/beacon/states/{n}/root", 404)
                        for n in (24, 25, 40, 49, 64):
                            request(f"v1/beacon/blocks/{n}/root", 404)
                        for n in (26, 39, 50, 63, 65, 72, 88):
                            at = 176 + 32 * (n % 64)
                            value = hexstr(raw[at:at+32])
                            assert data(f"beacon/blocks/{n}/root") == {"root": value}
                            assert data(f"beacon/blocks/{value}/root") == {"root": value}
                    # Replay a prefix pinned by the slot-89 commitment. Its
                    # finalized epoch starts on the missed slot 64.
                    prior = root / "slot80.ssz"
                    at = 176 + 32 * (64 + 80 % 64)
                    trusted = hexstr(raw[at:at+32])
                    subprocess.run([build / "beacon", "blocks", "--quiet", "--config", cfg,
                                    "--out", prior, initial, *blocks[:slots.index(80)+1]],
                                   check=True, timeout=30, stdout=subprocess.PIPE)
                    with serve("--state-root", trusted, prior) as port:
                        cp = data("beacon/states/head/finality_checkpoints")["finalized"]
                        assert cp == {"epoch": "8", "root": data("beacon/blocks/63/root")["root"]}
                        assert data("beacon/blocks/finalized/root") == {"root": cp["root"]}
                        request("v1/beacon/blocks/64/root", 404)
                        boundary = request("v1/beacon/states/finalized/root")[0]
                        assert boundary["finalized"] and boundary["data"] == data("beacon/states/64/root")
                        assert boundary["data"] != data("beacon/states/63/root")
                    # The first block has no participating sync committee seats.
                    replay_archive(root, cfg, initial, root / "first.ssz", folder, blocks[:1])
                    short = next(item for item in (root / "archive/ranges").iterdir() if item != directory)
                    with serve("--state-root", "0x0f75a76675689301cc6ad31dd9566e9bd9999889e28a1fe2189a9669e8bd52c0",
                               "--archive-state", initial, "--archive-state-root", commitments[fork],
                               "--archive-head-root", "0xd8073ffdd11c559cb3d12141c5a5253b92dcf6d22deb5316704dba72313e1380",
                               "--archive-range", short, "--archive-light", root / "first.ssz") as port:
                        assert request(updates_route + "?start_period=0&count=1")[0] == []
                        for route in latest_routes:
                            request(route, 404)
        print("REST matched 6 upstream archives with 12 best updates, 12 latest updates and 54 bootstraps")
    reward_cases = [
        ("minimal", "empty", 0, "0x0f75a76675689301cc6ad31dd9566e9bd9999889e28a1fe2189a9669e8bd52c0"),
        ("minimal", "half", 16, "0xa3a4adcdb1574f85b1b1547e1b9fd0af191b101d90f41d55ae5085a2a3ad0ba5"),
        ("minimal", "full", 32, "0x250f09bbbf3437b91223df269177a0e3991a66b82a3c44b564936518a7eb4127"),
    ]
    if (args.refs / "vectors/tests/mainnet/altair/sanity/blocks/pyspec_tests").is_dir():
        reward_cases.append(("mainnet", "half", 256,
                             "0x8e47ff6826d5a96ff853af096652f2dedf42d7df65e7fcc33d72b3478ae8cf56"))
    for preset_name, participation, count, post_root in reward_cases:
        case = (args.refs / "vectors/tests" / preset_name / "altair/sanity/blocks/pyspec_tests" /
                ("sync_committee_committee_genesis__" + participation))
        base = [server, "--port", "0", "--config", case / "config.yaml"]
        pre_root = ("0x9d71adec7757bcfd9950882f2dd6f30287519144a99668ac03a01855d0e2ac05"
                    if preset_name == "mainnet" else commitments["altair"])
        with serve("--state-root", pre_root, case / "pre.ssz_snappy") as port:
            original = {r["index"]: int(r["balance"]) for r in data("beacon/states/head/validator_balances")}
        with serve("--state-root", post_root, "--block", case / "blocks_0.ssz_snappy",
                   case / "post.ssz_snappy") as port:
            assert sync_rewards(before=original, mainnet=preset_name == "mainnet") == count
            # Even a full sync aggregate must not mark every seat as live.
            raw = request("v2/debug/beacon/states/head", Accept=binary_type)[0]
            proposal = request("v2/beacon/blocks/head", Accept=binary_type)[0]
            assert len(liveness(raw, "altair", [proposal], mainnet=preset_name == "mainnet")[0]) == 1
            if preset_name == "mainnet":
                bootstrap("altair")
    print("REST matched sync committee rewards to", len(reward_cases), "signed pre/post balance fixtures")
    # Actual slots and blocks include a skipped head, a new epoch, and the
    # Bellatrix distinction between an empty payload and execution enabled.
    scenarios = [
        ("phase0", "slots", "slots_1", 1, False,
         "0xa0a1162af9e95e7ee8c48cdb981c148338adaebf054c85ac97cf1302282e0249"),
        ("phase0", "blocks", "empty_block_transition", 1, False,
         "0xf5c684f8365befb08e55aeda64baa019b662b059d1890d81534a485ff3814a7b"),
        ("phase0", "blocks", "skipped_slots", 4, False,
         "0x5f938f5388c723d13d0c16bd94b606d47816f71ae1018d266011b2e1aa735495"),
        ("phase0", "blocks", "empty_epoch_transition", 8, False,
         "0xde9e27a6eff32559d33e049ec97417d57afce5a29be79a996787f000de4593ce"),
        ("altair", "blocks", "empty_block_transition", 1, False,
         "0x0f75a76675689301cc6ad31dd9566e9bd9999889e28a1fe2189a9669e8bd52c0"),
        ("bellatrix", "blocks", "is_execution_enabled_false", 1, False,
         "0x3988cdaaa033cfcae8f352a0eed547e1514406c2d2ab26d21e19a2cda397f6dd"),
        ("bellatrix", "blocks", "empty_block_transition", 1, True,
         "0xff7c465b5507b264b79b435b9018cbe37cd39964f4e80ea8966ca73a9409dad8"),
    ]
    for fork, group, case, slot, optimistic, root in scenarios:
        path = args.refs / "vectors/tests/minimal" / fork / "sanity" / group / "pyspec_tests" / case
        base = [server, "--port", "0", "--config", path / "config.yaml"]
        with serve("--state-root", root, path / "post.ssz_snappy") as port:
            raw = request("v2/debug/beacon/states/head", Accept=binary_type)[0]
            attestation_data(slot, None if optimistic else raw)
            if fork in ("altair", "bellatrix"):
                bootstrap(fork)
    print("REST verified 7 upstream bootstrap digests and 8 forks of signed light client headers")
    print("REST passed on 10 minimal forks, 10 signed blocks, 7 attestation, 5 queue, 10 builder and 1 sync rotation fixtures")
    mainnet = (args.refs / "vectors/tests/mainnet/altair/operations/sync_aggregate/pyspec_tests" /
               "random_high_participation_with_duplicates")
    if mainnet.is_dir():
        base = [server, "--port", "0", "--config", mainnet / "config.yaml"]
        root = "0xdf515170151609e6ec3c86cff0a8d2fca6f1e9a554d7a0245a416034159aa06f"
        with serve("--state-root", root, mainnet / "pre.ssz_snappy") as port:
            raw = request("v2/debug/beacon/states/head", Accept=binary_type)[0]
            sync_committees(0, raw, mainnet=True)
        print("REST passed 512-seat mainnet preset sync committees with duplicate members")
