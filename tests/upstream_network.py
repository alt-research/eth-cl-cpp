#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check peer messages, RPC names, Snappy checksums and gossip against pinned client tests."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from upstream_extra import pinned, require

TEKU = "teku/networking/eth2/src/test/java/tech/pegasys/teku/networking/eth2/rpc/"
SOURCES = {
    "lambda": ("lambda_ethereum_consensus/test/unit/req_resp_test.exs",
               "170e094acb79f9b4831474c4ac658e0d8b96168239ea4808f371a051ef307777"),
    "nimbus": ("nimbus-eth2/tests/test_honest_validator.nim",
               "899365a139d92fac23848872364fd0d225bf470162d9886c28fe60dd26a231f6"),
    "prysm": ("prysm/beacon-chain/p2p/message_id_test.go",
              "910ee2d302f795ac26325ddeb7d42f54f35b2aae2f2b515f05d9830fa533600c"),
    "topics": ("teku/networking/p2p/src/test/java/tech/pegasys/teku/networking/p2p/libp2p/gossip/"
               "GossipTopicShapeTest.java",
               "41434383390bfc150a07ae402193440065038eefa4660aebbf5afe44833e6a2a"),
    "methods": (TEKU + "beaconchain/BeaconChainMethodsTest.java",
                "123548aa4272e8401eb0656d0c1174ca432f38c2f90079fecfb2443f3c2d7039"),
    "response": (TEKU + "core/RpcResponseEncoderTest.java",
                 "cd9257880e28d188c8187a2005713e3506af50b1433855cde56c17c389bcd21d"),
    "error": (TEKU + "core/RpcResponseEncoderDecoderTest.java",
              "dd34dc5e7f914637e3ceb608c449c078fae8c1c009273f1a1dac7e76b972f2dd"),
    "decoder": (TEKU + "core/RpcDecoderTestBase.java",
                "bf25a76746546ff946f22d26c53a8e09780478d8f31b4244dd6eb49ab2a74ee7"),
    "snappy": (TEKU + "core/encodings/compression/snappy/SnappyUtilTest.java",
               "1d78e3336aac3e2ec4ff035771f11010be3524ef9df0b95fe2a178583950f823"),
}


def match(pattern, text):
    m = re.search(pattern, text, re.S)
    require(m, "missing fixture field " + pattern)
    return m[1]


def rpc(name):
    return "/eth2/beacon_chain/req/" + name + "/ssz_snappy"


def lambda_rpc(src):
    text = src["lambda"]
    ping = rpc("ping/1")
    pings = re.findall(r'assert_u64\("([0-9A-F]+)", (\d+)\)', text)
    for data, value in pings:
        # Lambda's assert_decode_equals checks both directions of the same exchange.
        yield "Ping", dict(op="response", id=ping, data=data), [0, int(value)]
        yield "Ping request", dict(op="request", id=ping, data=data[2:]), int(value)

    error = match(r'test "Ping error" do(.*?)\n  end', text)
    data = match(r'msg =\s+"([0-9A-F]+)"', error)
    code, message = re.search(r'code: (\d+), message: "([^"]+)"', error).groups()
    yield "Ping error", dict(op="response", id=ping, data=data), [int(code), message]

    metadata = re.findall(
        r'assert_metadata\(\s+"([0-9A-F]+)",\s+%Types.Metadata\{\s+seq_number: (\d+),'
        r'\s+attnets: BitVector.new\((\w+), 64\),\s+syncnets: BitVector.new\((\w+), 4\)', text)
    for frame, seq, att, sync in metadata:
        expected = [int(seq), "0x" + int(att, 0).to_bytes(8, "little").hex(), int(sync, 0)]
        yield "Metadata", dict(op="response", id=rpc("metadata/2"), data=frame), [0, expected]

    compressed = dict(op="response", id=rpc("metadata/2"), data=metadata[-1][0])
    bad_crc = bytearray.fromhex(compressed["data"])
    bad_crc[16] ^= 1
    yield "Control", dict(compressed, data=bad_crc.hex()), {"invalid": "bad Snappy chunk"}
    yield "Control", dict(compressed, data=compressed["data"][:-2]), {"invalid": "truncated stream"}
    yield "Control", dict(compressed, id=rpc("metadata/1")), {"invalid": "invalid payload length"}
    yield "Control", dict(compressed, budget=16), {"invalid": "invalid payload length"}
    yield "Control", dict(op="response", id=ping, data=pings[0][0]*2), {"invalid": "too many responses"}
    yield "Control", dict(op="response", id=ping, data=data + pings[0][0]), {"invalid": "data after terminal error"}


def teku_rpc(src):
    methods = {
        "status/1": "StatusV1", "status/2": "StatusV2",
        "beacon_blocks_by_range/2": "BlocksByRange", "beacon_blocks_by_root/2": "BlocksByRoot",
        "blob_sidecars_by_range/1": "BlobsByRange", "blob_sidecars_by_root/1": "BlobsByRoot",
        "execution_payload_envelopes_by_range/1": "PayloadsByRange",
        "execution_payload_envelopes_by_root/1": "PayloadsByRoot",
        "light_client_finality_update/1": "LightFinality",
        "light_client_optimistic_update/1": "LightOptimistic",
        "light_client_updates_by_range/1": "LightUpdates", "light_client_bootstrap/1": "LightBootstrap",
    }
    ids = set(re.findall(r'"(/eth2/beacon_chain/req/[^"]+)"', src["methods"]))
    require(ids == {rpc(key) for key in methods}, "unexpected Teku protocol set")
    for key, name in methods.items():
        yield "Method", dict(op="method", id=rpc(key)), [name, not key.startswith("status/")]
    yield "Control", dict(op="method", id=rpc("beacon_blocks_by_range/3")), {"invalid": "unknown protocol ID"}

    for op, name in (("request", "methods"), ("response", "response")):
        text = src[name]
        data = match(r'RECORDED_STATUS_\w+_BYTES =\s+Bytes.fromHexString\(\s+"(0x\w+)"', text)
        root = match(r'Bytes32.fromHexString\(\s+"0x(\w+)"', text)
        # Both Java constructors use a zero digest, finalized root, finalized epoch and head slot.
        expected = ["0x00000000", "0x" + "00" * 32, 0, "0x" + root.lower(), 0, False]
        row = dict(op=op, id=rpc("status/1"), data=data)
        yield "Status", row, expected if op == "request" else [0, expected]
        if op == "request":
            yield "Control", dict(row, id=rpc("status/2")), {"invalid": "invalid payload length"}
            yield "Control", dict(row, check_peer=True), {"invalid": "wrong peer fork digest"}
            yield "Control", dict(row, data=data + "00"), {"invalid": "trailing request bytes"}

    data = match(r'\.isEqualTo\("(0x\w+)"', src["error"])
    message = match(r'ERROR_MESSAGE = "([^"]+)"', src["decoder"])
    code = int(match(r'ERROR_CODE = Bytes.of\((\d+)\)', src["error"]))
    yield "RPC error", dict(op="response", id=rpc("status/1"), data=data), [code, message]


def teku_crc(src):
    text = src["snappy"]
    check = match(r'wrappedBuffer\("(\d+)".getBytes', text).encode("ascii")
    repeats = int(match(r'new byte\[256 \* (\d+)\]', text))
    for label, data in (("EMPTY", b""), ("CHECK_STRING", check), ("LARGE", bytes(range(256))*repeats)):
        crc = int(match(r'MASKED_' + label + r' = (0x\w+);', text), 0)
        yield "CRC", dict(op="checksum", data=data.hex()), crc
        if label == "CHECK_STRING":
            # Apply Teku's +1 mismatch to a complete uncompressed Snappy frame.
            header = bytes.fromhex("ff060000734e6150705901") + (len(check)+4).to_bytes(3, "little")
            for delta in (0, 1):
                frame = header + (crc+delta).to_bytes(4, "little") + check
                row = dict(op="unframe", data=frame.hex(), size=len(check))
                if delta:
                    yield "CRC mismatch", row, {"invalid": "bad Snappy chunk"}
                else:
                    yield "Control", row, "0x" + check.hex()


def topics(src):
    names = {
        "BeaconBlocks": "Block", "VoluntaryExits": "Exit", "ProposerSlashings": "ProposerSlashing",
        "AttesterSlashings": "AttesterSlashing", "AggregateAndProofs": "Aggregate",
        "BlsToExecutionChange": "Change", "SyncCommitteeContributionAndProof": "Contribution",
        "LightClientFinalityUpdate": "LightFinality", "LightClientOptimisticUpdate": "LightOptimistic",
        "Attestation": "Vote", "SyncCommittee": "SyncMessage",
    }
    # Derive the expected kind and subnet from the Nimbus function call, independently of its string.
    rows = re.findall(r'get(\w+)Topic\(forkDigest(?:, \w+\((\d+)\))?\) ==\s+"([^"]+)"', src["nimbus"])
    for kind, index, topic in rows:
        yield "Nimbus", dict(op="topic", topic=topic), [names[kind], int(index or 0), "0x00000000"]

    text = src["topics"]
    shapes = {"beacon_block": "Block", "beacon_aggregate_and_proof": "Aggregate", "voluntary_exit": "Exit",
              "beacon_attestation": "Vote", "sync_committee": "SyncMessage", "blob_sidecar": "Blob",
              "data_column_sidecar": "Column"}
    for topic, shape in re.findall(r'"(/eth2/[^,"]+), (\w+)"', text):
        suffix = topic.split("/")[3][len(shape):]
        expected = [shapes[shape], int(suffix[1:] or 0), "0xaabbccdd"]
        yield "Teku topic", dict(op="topic", topic=topic), expected
        if suffix == "_0":
            bad = topic.replace("_0/", "_00/")
            yield "Control", dict(op="topic", topic=bad), {"invalid": "noncanonical subnet"}
        elif suffix:
            bound = {"Vote": 64, "SyncMessage": 4, "Blob": 6, "Column": 128}[shapes[shape]]
            bad = topic.replace(suffix + "/", f"_{bound}/")
            epoch = 411392 if shape == "data_column_sidecar" else 269568
            yield "Control", dict(op="topic", topic=topic, epoch=epoch), expected
            yield "Control", dict(op="topic", topic=bad, epoch=epoch), {"invalid": "unavailable topic or subnet"}
    malformed = match(r'strings = \{(.*?)\}', text)
    for topic in re.findall(r'"([^"]*)"', malformed):
        error = "invalid topic"
        if "/nested/" in topic:
            error = "unknown gossip topic"
        if "/eth2//" in topic:
            error = "wrong digest length"
        yield "Teku malformed", dict(op="topic", topic=topic), {"invalid": error}


def prysm(src):
    # Prysm computes expected IDs in each Go test. Reproduce those comparisons
    # with hashlib. BlockSubnetTopicFormat has no encoding suffix.
    genesis = bytes.fromhex("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95")
    tests = [("TestMsgID_HashesCorrectly", 0), ("TestMessageIDFunction_HashesCorrectlyAltair", 74240),
             ("TestMessageIDFunction_HashesCorrectlyBellatrix", 144896)]
    for fork, (name, epoch) in enumerate(tests):
        body = src["prysm"].split("func " + name + "(")[1].split("\n}")[0]
        digest = sha256(bytes([fork]) + bytes(31) + genesis).hexdigest()[:8]
        topic = f"/eth2/{digest}/beacon_block".encode("ascii")
        context = len(topic).to_bytes(8, "little") + topic if fork else b""
        for valid, field in enumerate(("invalidSnappy", "validObj")):
            chars = match(field + r" := \[32\]byte\{([^}]+)\}", body)
            plain = "".join(re.findall(r"'(.)'", chars)).encode("ascii").ljust(32, b"\0")
            data = bytes([32, 31 << 2]) + plain if valid else plain  # one raw Snappy literal
            expected = sha256(valid.to_bytes(4, "little") + context + plain).hexdigest()[:40]
            row = dict(op="gossip_id", epoch=epoch, topic=topic.decode("ascii"), data=data.hex())
            yield "Prysm", row, "0x" + expected
        if fork == 1:
            # Prysm returns an invalid-domain ID here. Our API enforces its wire
            # size limit before hashing. Keep this difference out of the pass count.
            body = src["prysm"].split("func TestMsgID_OverlongSnappy(")[1].split("\n}")[0]
            limit = int(match(r"encoder.MaxPayloadSize = (\d+)", body))
            byte, n = re.search(r"bytes.Repeat\(\[\]byte\{'(.)'\}, (\d+)\)", body).groups()
            n = int(n)
            require(128 <= n < 16384, "expected a two-byte length")
            data = bytes([128 | (n & 127), n >> 7]) + (b"\0" + byte.encode("ascii"))*n
            yield "Prysm difference", dict(row, limit=limit, data=data.hex()), {"invalid": "oversized gossip message"}


def run(binary, refs):
    src = {name: pinned(refs / path, digest) for name, (path, digest) in SOURCES.items()}
    cases = [c for source in (lambda_rpc, teku_rpc, teku_crc, topics, prysm) for c in source(src)]
    counts = Counter(group for group, *_ in cases)
    require(counts == {"Ping": 4, "Ping request": 4, "Ping error": 1, "Metadata": 3,
                       "Method": 12, "Status": 2, "RPC error": 1, "CRC": 3, "CRC mismatch": 1,
                       "Nimbus": 32, "Teku topic": 8, "Teku malformed": 6, "Prysm": 6,
                       "Prysm difference": 1, "Control": 20}, f"incomplete peer fixture inventory {counts}")
    require(len({json.dumps(row, sort_keys=True) for _, row, _ in cases}) == len(cases),
            "duplicate peer fixture input")
    batch = "".join(json.dumps(row) + "\n" for _, row, _ in cases)
    output = subprocess.check_output([binary], input=batch, text=True, timeout=30).splitlines()
    require(len(output) == len(cases), "wrong number of peer results")
    for (group, row, expected), line in zip(cases, output):
        require(json.loads(line) == expected, f"{group} {str(row)[:175]}: {line[:200]} != {expected}")
    print("Matched 8 Lambda exchanges, 32 Nimbus topics, 33 Teku checks and 6 Prysm message IDs.")
    print("Checked 4 Ping requests from the same exchanges and 20 local controls.")
    print("Divergence confirmed for one oversized Prysm case. C++ rejects it before hashing.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-files", action="store_true", help="print relative fixture paths and exit")
    parser.add_argument("binary", type=Path, nargs="?")
    parser.add_argument("refs", type=Path, nargs="?")
    args = parser.parse_args()
    if args.list_files:
        for path, _ in SOURCES.values():
            print(path)
    elif args.binary and args.refs:
        run(args.binary, args.refs)
    else:
        parser.error("supply binary and refs, or use --list-files")
