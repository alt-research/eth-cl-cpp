#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify a proof-selected range against the signed 39-block Fulu/Gloas archive."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile

from follow_finality import GENESIS, HEAD as TIP, FINAL as BLOCK16, POST16, snapshot
from orbit import require
from orbit_siblings import header_root
from range_light import (ENVELOPES, FINAL, HEAD, RANGE, archive, damaged, frame, interval, method,
                         query, scripted_peers, serve, u64, unpack)


STATUS = method("status", 2)
GLOAS = bytes.fromhex("637c25d2")
FULU = bytes.fromhex("b11e37f7")
TARGET = bytes.fromhex(BLOCK16[2:])
# Minimal Gloas LightClientHeader has a fixed BeaconBlockHeader, execution
# block hash and eleven proof nodes. The finality branch has nine nodes.
HEADER = 112 + 32 + 11 * 32
AGGREGATE = 2 * HEADER + 9 * 32


def branch(node, siblings, index):
    for i in range(0, len(siblings), 32):
        other = siblings[i:i + 32]
        node = sha256(other + node if index & 1 else node + other).digest()
        index >>= 1
    require(index == 1, "wrong proof depth")
    return node


def inspect_proof(peer, blocks):
    raw, = unpack(query(peer, FINAL), GLOAS.hex())
    require(len(raw) == AGGREGATE + 4 + 96 + 8 and raw[-8:] == u64(39),
            "unexpected minimal Gloas finality layout")
    for slot, offset in ((38, 0), (16, HEADER)):
        header = raw[offset:offset + HEADER]
        require(header[:8] == u64(slot) and header[:80] == blocks[slot][100:180],
                f"light header does not match block {slot}")
        fields = {"slot": slot, "proposer_index": int.from_bytes(header[8:16], "little"),
                  "parent_root": "0x" + header[16:48].hex(), "state_root": "0x" + header[48:80].hex(),
                  "body_root": "0x" + header[80:112].hex()}
        require(header_root(fields) == "0x" + blocks[slot + 1][116:148].hex(),
                f"child does not commit to header {slot}")
        require(branch(header[112:144], header[144:], 2856) == header[80:112],
                f"bad execution commitment at slot {slot}")
    require(branch(TARGET, raw[2 * HEADER:AGGREGATE], 735) == raw[48:80],
            "finalized block missing from attested state")
    aggregate = raw[AGGREGATE:-8]
    participants = sum(bin(byte).count("1") for byte in aggregate[:4])
    require(participants >= 22 and aggregate in blocks[39], "wrong signed committee participation")
    return raw, participants


def native_split(binary, peer, common, start, out, expected, verified, fault=None, mux="--both",
                 fixed_proof=False):
    # Two independent go-libp2p hosts use different keys.
    # Their backing archive is the same signed test chain. Each also opens
    # reciprocal streams before answering the requester's Status.
    from libp2p_replay import service

    cmd = [binary, peer, "637c25d280000038ffffffffffffffff", "--reciprocal", "--announce-topics"]
    flags = [mux, fault] if fault else [mux]
    data_mux = "--both" if mux == "--mplex" else "--mplex"
    with service([*cmd, *flags]) as (first, proof_log), service([*cmd, data_mux]) as (second, data_log):
        _, proof_id, proof_enr, _ = first.split()
        _, data_id, data_enr, _ = second.split()
        require(proof_id != data_id, "expected different proof and data identities")
        mode = "--peer-finality" if fault and not fixed_proof else "--split-finality"
        args = [*common, mode, "--peer-enr", proof_enr, "--peer-enr", data_enr,
                "--allow-loopback", "--out", out, start]
        checked = subprocess.run(args, text=True, capture_output=True, timeout=90)
        lines = checked.stdout.splitlines()
        if fixed_proof:
            require(checked.returncode == 1 and not checked.stdout and not out.exists() and
                    "no mutual multistream protocol" in checked.stderr, checked)
        elif fault == "--no-finality":
            require(checked.returncode == 0 and verified in lines and
                    "status_requests 2 selected_peer 1" in lines and
                    f"libp2p_peer {data_id}" in lines and "libp2p_finality_peer" not in checked.stdout and
                    "exchanges 6 peak_buffered_bytes " in checked.stdout and out.read_bytes() == expected,
                    checked)
        elif fault == "--partial-range":
            require(checked.returncode == 1 and not checked.stdout and not out.exists() and
                    "peer Goodbye (reason 0)" in checked.stderr and
                    "accepted chunks 0" in checked.stderr, checked)
        else:
            require(checked.returncode == 0 and "Sanitizer" not in checked.stderr and
                    "runtime error:" not in checked.stderr and verified in lines and
                    f"libp2p_finality_peer {proof_id}" in lines and f"libp2p_peer {data_id}" in lines and
                    "libp2p_remote_topics 2 frames 2" in lines and
                    "status_requests 2 selected_peer 1" in lines and out.read_bytes() == expected, checked)
    proof_methods = ["status/2", "light_client_finality_update/1"]
    data_methods = ["status/2", "beacon_blocks_by_range/2", "execution_payload_envelopes_by_root/1"]
    if fault == "--no-finality":
        proof_methods = ["status/2"]
        data_methods.insert(1, "light_client_finality_update/1")
    elif fault:
        proof_methods.append("beacon_blocks_by_range/2")
    if fixed_proof or fault == "--partial-range":
        data_methods = []
    elif fault and fault != "--no-finality":
        require("exchanges 6 peak_buffered_bytes " in checked.stdout, checked)
    for trace, methods in ((proof_log, proof_methods), (data_log, data_methods)):
        require(trace.result() == [f"{i} /eth2/beacon_chain/req/{m}/ssz_snappy 1\n"
                                   for i, m in enumerate(methods, 1)], trace.result())
    print(f"Native {mux} {fault or 'split'} matched the expected peer trace and checkpoint outcome")


def native_pool(binary, peer, common, start, out, expected, verified, mux, fault):
    from libp2p_replay import service

    # Only a refusal or reset before the first response byte can move the
    # proof to host two. Host three is exclusively a data provider.
    partial = fault == "--partial-finality"
    proof = ["status/2", "light_client_finality_update/1"]
    data = ["status/2", "beacon_blocks_by_range/2", "execution_payload_envelopes_by_root/1"]
    protocol = "/eth2/beacon_chain/req/light_client_finality_update/1/ssz_snappy"
    other = "--mplex" if mux == "--both" else "--both"
    cmd = [binary, peer, "637c25d280000038ffffffffffffffff", "--reciprocal"]
    with service([*cmd, mux, fault]) as one, service([*cmd, other]) as two, \
            service([*cmd, mux]) as three:
        hosts = [h.split() for h, _ in (one, two, three)]
        require(len({h[1] for h in hosts}) == 3, "expected three different identities")
        args = [*common, "--split-finality", "--proof-peers", "2", "--allow-loopback"]
        for host in hosts:
            args.extend(["--peer-enr", host[2]])
        result = subprocess.run([*args, "--out", out, start], text=True, capture_output=True,
                                timeout=90)
        lines = result.stdout.splitlines()
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        if fault != "--no-finality":
            transport = "yamux" if mux == "--both" else "mplex"
            require(f"libp2p response {protocol} {transport} stream reset" in result.stderr and
                    "(accepted chunks 0)" in result.stderr, result)
        if partial:
            require(result.returncode == 1 and not result.stdout and not out.exists(), result)
        else:
            require(result.returncode == 0 and verified in lines and out.read_bytes() == expected and
                    "status_requests 3 selected_peer 2" in lines and
                    f"rejected_peer 0 protocol {protocol} " in result.stderr and
                    f"libp2p_finality_peer {hosts[1][1]}" in lines and
                    f"libp2p_peer {hosts[2][1]}" in lines, result)
    first = ["status/2"] if fault == "--no-finality" else proof
    for (_, trace), methods in ((one, first), (two, [] if partial else proof),
                                (three, [] if partial else data)):
        require(trace.result() == [f"{i} /eth2/beacon_chain/req/{m}/ssz_snappy 1\n"
                                   for i, m in enumerate(methods, 1)], trace.result())
    outcome = "stopped before contacting alternatives" if partial else "used a second proof service"
    print(f"Native {mux} {fault} {outcome}")


def interrupt_greeting(listener, mode):
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(10)
        greeting = b"\x13/multistream/1.0.0\n\x07/noise\n"
        with conn.makefile("rb") as stream:
            require(stream.read(len(greeting)) == greeting, "unexpected Noise offer")
        if mode == "reset":
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif mode == "partial":
            conn.sendall(greeting[:1])
        elif mode == "malformed":
            conn.sendall(b"\x04bad\n")
        elif mode == "stall":
            # Keep TCP open until the client abandons Noise negotiation.
            # The stream timeout is longer than this listener's timeout.
            conn.settimeout(5)
            require(conn.recv(1) == b"", "expected the dial deadline to close the connection")
        else:
            require(mode == "eof", mode)


def status_batches(binary, peer, common, start, tmp, expected, verified):
    from libp2p_replay import service

    base = [binary, peer, "637c25d280000038ffffffffffffffff"]
    for mux, transport in (("--both", "yamux"), ("--mplex", "mplex")):
        for partial in (False, True):
            fault = "--partial-status" if partial else "--empty-status"
            directory = tmp / (transport + fault)
            directory.mkdir()
            cache, records, out, log = (directory / n for n in ("cache", "pool.enr", "out.ssz", "attempts"))
            with ExitStack() as stack:
                # The complete fork metadata ranks these eight peers ahead
                # of the three hosts that advertise only the current fork.
                broken = [stack.enter_context(service([*base, mux, "--custody-groups", "4", fault]))
                          for _ in range(8)]
                healthy = [stack.enter_context(service([*base, mux])) for _ in range(3)]
                records.write_text("".join(h.split()[2] + "\n" for h, _ in broken + healthy))
                subprocess.run([common[0].parent / "beacon-peers", "--cache", cache, records],
                               check=True, timeout=30, stdout=subprocess.PIPE)
                result = subprocess.run([*common, "--peer-cache", cache, "--allow-loopback",
                                         "--split-finality", "--proof-peers", "2", "--proof-batches", "2",
                                         "--peer-attempt-log", log, "--out", out, start],
                                        text=True, capture_output=True, timeout=60)
            rows = log.read_text().splitlines()
            require(rows[:8] == sorted("0x" + h.split()[4] for h, _ in broken), rows)
            require(sorted(len(t.result()) for _, t in broken) == [0] * 6 + [1, 1], result)
            rejected = [r for r in result.stderr.splitlines() if r.startswith("rejected_peer ")]
            require(len(rejected) == 2 and all("libp2p response /eth2/beacon_chain/req/status/2/" in r
                                               and "accepted chunks 0" in r for r in rejected), result)
            retries = result.stderr.count("exhausted_proof_batch")
            calls = sorted(len(t.result()) for _, t in healthy)
            if partial:
                require(result.returncode == 1 and not result.stdout and not out.exists()
                        and all(f"truncated {transport} stream" in r for r in rejected)
                        and retries == 0 and len(rows) == 8 and calls == [0, 0, 0], result)
            else:
                require(result.returncode == 0 and verified in result.stdout.splitlines()
                        and out.read_bytes() == expected and retries == 1
                        and len(rows) == len(set(rows)) == 11 and calls == [0, 2, 3], result)
    print("Native Yamux and Mplex rotated on empty Status but stopped on a one-byte response")


def data_batches(binary, peer, common, start, tmp, expected, verified):
    from libp2p_replay import service

    base = [binary, peer, "637c25d280000038ffffffffffffffff"]
    for mux, fault, retry in (("--both", "--reset-range", False),
                              ("--both", "--reset-range", True),
                              ("--mplex", "--goodbye-range", True),
                              ("--both", "--partial-range", True),
                              ("--mplex", "--partial-range", True)):
        directory = tmp / f"data{mux}{fault}-{retry}"
        directory.mkdir()
        cache, records, out, log, history = (directory / n for n in
                                             ("cache", "pool.enr", "out.ssz", "attempts", "history"))
        with ExitStack() as stack:
            # Full fork metadata ranks the first batch ahead of both
            # healthy hosts. Proof works in both batches.
            broken = [stack.enter_context(service([*base, mux, "--custody-groups", "4", fault]))
                      for _ in range(8)]
            healthy = [stack.enter_context(service([*base, mux])) for _ in range(2)]
            records.write_text("".join(h.split()[2] + "\n" for h, _ in broken + healthy))
            subprocess.run([common[0].parent / "beacon-peers", "--cache", cache, records],
                           check=True, timeout=30, stdout=subprocess.PIPE)
            flags = ["--retry-data-batch"] if retry else []
            result = subprocess.run([*common, "--peer-cache", cache, "--allow-loopback",
                                     "--split-finality", "--proof-batches", "2", *flags,
                                     "--peer-attempt-log", log, "--archive-dir", history, "--out", out, start],
                                    text=True, capture_output=True, timeout=60)
        rows = log.read_text().splitlines()
        require(rows[:8] == sorted("0x" + h.split()[4] for h, _ in broken), rows)
        require(sorted(len(t.result()) for _, t in broken) == [0] * 6 + [2, 2], result)
        attempts = result.stderr.count("disconnected_data_batch")
        calls = sorted(len(t.result()) for _, t in healthy)
        published = list((history / "ranges").glob("*/manifest.tsv"))
        if retry and fault != "--partial-range":
            require(result.returncode == 0 and verified in result.stdout.splitlines()
                    and out.read_bytes() == expected and len(published) == attempts == 1
                    and len(rows) == len(set(rows)) == 10 and calls == [2, 3], result)
        else:
            require(result.returncode == 1 and not result.stdout and not out.exists()
                    and not published and attempts == 0 and len(rows) == 8 and calls == [0, 0], result)
    print("Split finality restarted disconnected ranges with a fresh proof and stopped on partial replies")


def proof_batches(binary, peer, common, start, tmp, expected, verified):
    from libp2p_replay import service

    cache, records, out = tmp / "pool-cache", tmp / "pool.enr", tmp / "pool.ssz"
    cmd = [binary, peer, "637c25d280000038ffffffffffffffff", "--both", "--no-finality"]
    with ExitStack() as stack:
        hosts = [stack.enter_context(service(cmd)) for _ in range(10)]
        records.write_text("".join(h.split()[2] + "\n" for h, _ in hosts))
        subprocess.run([common[0].parent / "beacon-peers", "--cache", cache, records],
                       check=True, timeout=30, stdout=subprocess.PIPE)
        args = [*common, "--peer-cache", cache, "--allow-loopback", "--split-finality", "--out", out]
        for limit, total in ((1, 8), (2, 10)):
            log = tmp / f"batch-{limit}.log"
            result = subprocess.run([*args, "--peer-attempt-log", log, "--proof-batches", str(limit), start],
                                    text=True, capture_output=True, timeout=60)
            require(result.returncode == 1 and not result.stdout and not out.exists()
                    and "no mutual multistream protocol" in result.stderr
                    and result.stderr.count("exhausted_proof_batch") == limit - 1, result)
            rows = log.read_text().splitlines()
            require(len(rows) == len(set(rows)) == total and rows == sorted(rows), rows)
        for flags, error in ((["--proof-batches", "2"], "requires --split-finality"),
                             (["--retry-data-batch"], "requires --proof-batches"),
                             (["--proof-batches", "2", "--peer-attempt-log", tmp / "no-engine",
                               "--retry-data-batch", "--execution-endpoint", "http://127.0.0.1:1"],
                              "without an Engine"),
                             (["--proof-batches", "4"], "must be 1..3"),
                             (["--dial-timeout-ms", "0"], "--dial-timeout-ms requires"),
                             (["--dial-timeout-ms", "301", "--timeout-ms", "300"],
                              "--dial-timeout-ms requires")):
            result = subprocess.run([*args, *flags, start], text=True, capture_output=True, timeout=30)
            require(result.returncode == 1 and error in result.stderr and not out.exists(), result)
    require(sorted(len(trace.result()) for _, trace in hosts) == [0] * 8 + [1, 2],
            "unexpected proof batch dials")
    print("Native automatic proof rotation exhausted two disjoint pools without publishing")

    # Rank the eight hosts advertising custody ahead of three healthy peers.
    # Keep the latter listening while the preferred hosts shut down so
    # their ports cannot be reassigned to the second batch.
    cache = tmp / "recovery-cache"
    with ExitStack() as stack, ExitStack() as preferred:
        hosts = [preferred.enter_context(service([*cmd, "--custody-groups", "4"])) for _ in range(8)]
        healthy = [stack.enter_context(service(cmd[:-1])) for _ in range(3)]
        records.write_text("".join(h.split()[2] + "\n" for h, _ in hosts + healthy))
        # Read the genesis validators root from the prefix of the signed test state.
        genesis = "0x" + start.read_bytes()[8:40].hex()
        report = subprocess.check_output([common[0].parent / "beacon-peers", "--cache", cache,
                                          "--config", common[common.index("--config") + 1],
                                          "--role", "consensus", "--epoch", "4",
                                          "--genesis-root", genesis, records], timeout=30)
        ranked = json.loads(report)["peers"]
        require(len(ranked) == 11 and {p["peer_id"] for p in ranked[:8]} ==
                {h.split()[1] for h, _ in hosts}, "unexpected proof ranking")
        listeners = []
        workers = stack.enter_context(ThreadPoolExecutor(max_workers=2))
        for mode, reason in (("unsupported", "no mutual multistream protocol"),
                             ("closed", "libp2p TCP connect /eth2/beacon_chain/req/status/2/"),
                             ("eof", "Noise negotiation"), ("reset", "Noise negotiation"),
                             ("partial", "truncated range stream"),
                             ("malformed", "wrong libp2p multistream version"),
                             ("stall", "range stream timed out")):
            if mode == "closed":
                preferred.close()
            if mode == "eof":
                # Only the first two reserved IDs may be dialed for proof.
                for host in ranked[:2]:
                    address, = host["multiaddrs"]
                    require(address.startswith("/ip4/127.0.0.1/tcp/"), address)
                    port = int(address.split("/")[4])
                    server = stack.enter_context(socket.create_server(("127.0.0.1", port)))
                    server.settimeout(10)
                    listeners.append(server)
            # A partial or invalid greeting on peer one must block rotation
            # even if the final proof peer closes without sending any bytes.
            reject = mode in ("partial", "malformed", "stall")
            replies = [workers.submit(interrupt_greeting, server, fault)
                       for server, fault in zip(listeners, (mode, "eof" if reject else mode))]
            log, out = tmp / f"{mode}.log", tmp / f"{mode}.ssz"
            result = subprocess.run([*common, "--peer-cache", cache, "--allow-loopback", "--split-finality",
                                     "--peer-attempt-log", log, "--proof-peers", "2", "--proof-batches", "2",
                                     "--dial-timeout-ms", "500" if mode == "stall" else "3000",
                                     "--out", out, start],
                                    text=True, capture_output=True, timeout=60)
            for reply in replies:
                reply.result()
            lines = result.stdout.splitlines()
            exhausted = [s for s in result.stderr.splitlines() if s.startswith("exhausted_proof_batch ")]
            rows = log.read_text().splitlines()
            if reject:
                rejected = [s for s in result.stderr.splitlines() if s.startswith("rejected_peer 0 ")]
                require(result.returncode == 1 and not lines and not exhausted and not out.exists()
                        and len(rejected) == 1 and reason in rejected[0]
                        and rows == (tmp / "closed.log").read_text().splitlines()[:8], result)
                continue
            require(result.returncode == 0 and len(exhausted) == 1 and reason in exhausted[0]
                    and "accepted chunks 0" in exhausted[0] and verified in lines
                    and out.read_bytes() == expected, result)
            # IDs are sorted within each fork compatibility tier.
            require(len(rows) == len(set(rows)) == 11 and
                    rows == sorted(rows[:8]) + sorted(rows[8:]), rows)
            if mode != "unsupported":
                require(log.read_bytes() == (tmp / "unsupported.log").read_bytes(), rows)
            selected = {line.split()[1] for line in lines
                        if line.startswith(("libp2p_peer ", "libp2p_finality_peer "))}
            require(selected == {ranked[8]["peer_id"], ranked[10]["peer_id"]}, result)
    require(sum(len(trace.result()) for _, trace in hosts) == 2
            and sorted(len(trace.result()) for _, trace in healthy) == [0, 8, 12],
            "unexpected successful proof batch trace")
    print("Native proof batches recovered from refusal, EOF and reset but stopped on partial, stalled or invalid greetings")


def attested_rounds(args, start, tmp, expected, candidate, verified, attempts):
    directory = tmp / "signed-rounds"
    directory.mkdir()
    out, final, log = (directory / name for name in ("candidate.ssz", "final.ssz", "attempts"))
    next_out, next_final = (p.with_name(p.name + ".2") for p in (out, final))
    common = [*args, "--attested-head", "--finality-rounds", "2", "--proof-batches", "2"]

    # No peer should be reserved if a later publication could overwrite a
    # file or collide with another round, including the attempt ledger.
    def reject(tip, restart, ledger=log):
        before = snapshot(directory)
        cmd = [*common, "--peer-attempt-log", ledger]
        if tip is not None:
            cmd.extend(["--out", tip])
        if restart is not None:
            cmd.extend(["--finalized-out", restart])
        bad = subprocess.run([*cmd, start], text=True, capture_output=True, timeout=30)
        require(bad.returncode == 1 and bad.stderr and not bad.stdout and
                snapshot(directory) == before, bad)

    reject(None, final)
    reject(out, None)
    reject(out, next_out)
    reject(next_final, final)
    reject(out, final, next_final)
    for path in (next_out, next_final):
        path.write_bytes(b"existing checkpoint")
        reject(out, final)
        path.unlink()

    # The second pool is offline. The retry must reopen finalized 16,
    # even though the ordinary --out and reported state are candidate 38.
    cmd = [*common, "--peer-attempt-log", log, "--out", out, "--finalized-out", final, start]
    result = subprocess.run(cmd, text=True, capture_output=True, timeout=90)
    lines = result.stdout.splitlines()
    require(result.returncode == 1 and "does not advance" in result.stderr and
            result.stderr.count("exhausted_proof_batch") == 1 and
            [s for s in lines if s.startswith("verified_finality ")] == [verified] and
            [s for s in lines if s.startswith("finalized_state_root ")] == [f"finalized_state_root {POST16}"] and
            [s for s in lines if s.startswith("slot ")] == ["slot 38"] and
            sum(s.startswith("attested_head 38 ") and s.endswith(" unfinalized") for s in lines) == 1 and
            [s.split()[:3] for s in lines if s.startswith("finality_round ")] ==
            [["finality_round", "1", "cached_signers"]], result)
    saved = {Path(out.name): candidate, Path(final.name): expected, Path(log.name): attempts}
    require(snapshot(directory) == saved,
            "stale attested round changed the first outputs or peer reservations")


def finality_rounds(binary, peer, common, start, tmp, expected, candidate, verified):
    from libp2p_replay import service

    cache, records = tmp / "round-cache", tmp / "rounds.enr"
    log, out = tmp / "rounds.log", tmp / "rounds.ssz"
    cmd = [binary, peer, "637c25d280000038ffffffffffffffff", "--both"]
    with ExitStack() as stack:
        first = [stack.enter_context(service([*cmd, "--custody-groups", "4"])) for _ in range(8)]
        # Close the first eight current-fork-only hosts in directory order.
        # The retry must reopen round one's committed output, not the input.
        second, listeners = [], {}
        for _ in range(10):
            owner = stack.enter_context(ExitStack())
            host = owner.enter_context(service(cmd))
            second.append(host)
            listeners[host[0].split()[2]] = owner
        records.write_text("".join(h.split()[2] + "\n" for h, _ in first + second))
        subprocess.run([common[0].parent / "beacon-peers", "--cache", cache, records],
                       check=True, timeout=30, stdout=subprocess.PIPE)
        current = [listeners[line] for line in (cache / "peers.enr").read_text().splitlines()
                   if line in listeners]
        require(len(current) == 10, "missing current-fork-only peers")
        for owner in current[:8]:
            owner.close()
        shared = [*common, "--peer-cache", cache, "--allow-loopback", "--split-finality"]
        args = [*shared, "--peer-attempt-log", log, "--out", out]
        for count, omit in (("0", None), ("17", None), ("2", "--out"), ("2", "--peer-attempt-log"),
                            ("2", "--split-finality"), ("2", "--allow-loopback")):
            flags = args.copy()
            if omit:
                i = flags.index(omit)
                del flags[i:i + (2 if omit in ("--out", "--peer-attempt-log") else 1)]
            bad = subprocess.run([*flags, "--finality-rounds", count, start],
                                 text=True, capture_output=True, timeout=30)
            error = "--finality-rounds requires" if omit else "--finality-rounds must be 1..16"
            require(bad.returncode == 1 and error in bad.stderr and not bad.stdout and
                    not out.exists() and not log.exists(), bad)

        # Both disjoint pools serve the same valid certificate. Round two
        # must reject it against the committed slot-16 state before block I/O.
        result = subprocess.run([*args, "--finality-rounds", "2", "--proof-batches", "2", start], text=True,
                                capture_output=True, timeout=90)
        lines = result.stdout.splitlines()
        require(result.returncode == 1 and "signed finality does not advance" in result.stderr and
                result.stderr.count("exhausted_proof_batch") == 1 and
                [s for s in lines if s.startswith("verified_finality ")] == [verified] and
                [s for s in lines if s.startswith("slot ")] == ["slot 16"] and
                [s for s in lines if s.startswith("state_root ")] == [f"state_root {POST16}"] and
                out.read_bytes() == expected, result)
        rounds = [s.split() for s in lines if s.startswith("finality_round ")]
        require(len(rounds) == 1 and rounds[0][:3] == ["finality_round", "1", "cached_signers"]
                and len(rounds[0]) == 4 and rounds[0][3].isdigit(), result)
        rows = log.read_text().splitlines()
        require(len(rows) == len(set(rows)) == 18 and
                rows == sorted(rows[:8]) + sorted(rows[8:]), rows)
        attested_rounds(shared, start, tmp, expected, candidate, verified, log.read_bytes())
    # Both runs rotate to the same healthy proof service after the closed
    # batch. A stale certificate must stop before any second-round data.
    def methods(hosts, connection):
        return sorted([s.split()[1].split("/")[-3] for s in trace.result()
                       if s.split()[-1] == str(connection)] for _, trace in hosts)

    proof = ["status", "light_client_finality_update"]
    data = ["status", "beacon_blocks_by_range", "execution_payload_envelopes_by_root"]
    require(methods(first, 1) == [[]] * 6 + [data, proof], "unexpected finalized round requests")
    active = methods(first, 2)
    require(active[:6] == [[]] * 6 and active[-1] == proof and active[-2][:2] == data[:2]
            and "execution_payload_envelopes_by_range" in active[-2] and data[-1] in active[-2],
            "unexpected candidate round requests")
    for connection in (1, 2):
        require(methods(second, connection) == [[]] * 9 + [proof], "unexpected second-round requests")
    print("Native stale second proof preserved both the finalized checkpoint and signed candidate")


def attested_head(build, peer, config, tmp, native, states, trusted, roots, verified):
    # Block 39 signs 38 and proves finality at 16. Neither the Status
    # head (39) nor the finalized checkpoint is the requested candidate.
    def check(label, start, flags, *, save_final=False):
        out = tmp / f"{label}.ssz"
        final = tmp / f"{label}-final.ssz"
        history = tmp / f"{label}-history"
        if save_final:
            flags = [*flags, "--finalized-out", final]
        cmd = [build / "range-sync", "--config", config, "--threads", "2",
               "--current-slot", "39", "--state-root", trusted[start], "--attested-head",
               "--out", out, "--archive-dir", history, *flags, states[start]]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=90)
        root = "0x" + roots[38].hex()
        lines = result.stdout.splitlines()
        reports = [line for line in lines if line.startswith("finalized_state_root ")]
        require(reports == ([f"finalized_state_root {POST16}"] if save_final else []), result)
        require(result.returncode == 0 and [line for line in lines if line not in reports][:5] ==
                [verified, f"attested_head 38 {root} unfinalized", "slot 38",
                 f"block_root {root}", f"state_root {trusted[38]}"], result)
        require(out.read_bytes() == states[38].read_bytes() and out.stat().st_nlink == 1,
                "wrong attested post-state")
        if save_final:
            require(final.read_bytes() == states[16].read_bytes() and final.stat().st_nlink == 1,
                    "wrong finalized restart state")
        saved, = (history / "ranges").iterdir()
        rows = (saved / "manifest.tsv").read_text().splitlines()[2:]
        require([int(line.split()[0]) for line in rows] == list(range(start + 1, 39))
                and rows[-1].split()[1:4] == [root, "0x" + roots[37].hex(), trusted[38]],
                "wrong attested ancestry")

    forward = ["--peer-finality", "--stream-socket", peer]
    check("signed-forward", 15, forward)
    check("signed-both", 15, [*forward, "--max-attested-lag", "1"], save_final=True)
    check("signed-reverse", 16, [*forward, "--by-head"], save_final=True)
    if native:
        from libp2p_replay import service
        cmd = [native, peer, "637c25d280000038ffffffffffffffff", "--reciprocal"]
        with service([*cmd, "--both"]) as proof, service([*cmd, "--mplex"]) as data:
            check("signed-split", 16, ["--split-finality", "--allow-loopback",
                                       "--peer-enr", proof[0].split()[2], "--peer-enr", data[0].split()[2]],
                  save_final=True)
        require(len(proof[1].result()) == 2 and "light_client_finality_update" in proof[1].result()[1]
                and any("beacon_blocks_by_range" in line for line in data[1].result())
                and any("execution_payload_envelopes_by_root" in line for line in data[1].result()),
                "wrong split attested head streams")
    print("Replayed the signed attested head at 38 separately from finalized 16 and advertised 39")


def exercise(build, data, tmp, native=None):
    config = data / "config.yaml"
    states, trusted = {0: data / "states/start.ssz"}, {0: GENESIS}
    files = [data / f"blocks/{slot:08}.ssz" for slot in range(1, 40)]
    blocks = {slot: path.read_bytes() for slot, path in enumerate(files, 1)}
    roots = {slot: blocks[slot + 1][116:148] for slot in range(39)}
    envelope = (data / "envelopes/16.ssz").read_bytes()
    require(roots[16] == TARGET and "0x" + blocks[16][148:180].hex() == POST16,
            "signed block commitments changed")
    # Produce the expected post-state without using the light proof or the
    # requester. Each signed block commits to its own state root.
    for slot in (15, 16, 17, 38):
        states[slot] = tmp / f"post-{slot}.ssz"
        trusted[slot] = "0x" + blocks[slot][148:180].hex()
        subprocess.run([build / "beacon", "blocks", "--quiet", "--config", config,
                        "--threads", "2", "--state-root", GENESIS, "--out", states[slot],
                        "--payload-dir", data / "envelopes", states[0], *files[:slot]],
                       timeout=90, check=True, stdout=subprocess.PIPE)
    cli, source = archive(build, data, states[0], GENESIS, TIP, files, tmp / "served",
                          "--payload-dir", data / "envelopes")
    expected = states[16].read_bytes()

    def status(slot, reply=None, provider=0):
        local = GLOAS + bytes(40) + roots[slot] + u64(slot) + u64(slot + 1)
        return provider, STATUS, frame(local), reply

    def packet(payload, context=GLOAS):
        return b"\0" + context + frame(payload)

    with serve(cli, states[0], source, light=True) as peer:
        proof, participants = inspect_proof(peer, blocks)
        verified = f"verified_finality 16 {BLOCK16} signature_slot 39 participants {participants}"
        attested_head(build, peer, config, tmp, native, states, trusted, roots, verified)
        if native:
            common = [build / "range-sync", "--config", config, "--threads", "2",
                      "--current-slot", "39", "--state-root", trusted[15]]
            native_split(native, peer, common, states[15], tmp / "native.ssz", expected, verified)
            proof_batches(native, peer, common, states[15], tmp, expected, verified)
            status_batches(native, peer, common, states[15], tmp, expected, verified)
            data_batches(native, peer, common, states[15], tmp, expected, verified)
            finality_rounds(native, peer, common, states[15], tmp, expected, states[38].read_bytes(), verified)
            for mux in ("--both", "--mplex"):
                for fault in ("--reset-range", "--goodbye-range", "--partial-range", "--no-finality"):
                    native_split(native, peer, common, states[15], tmp / f"{fault}{mux}.ssz",
                                 expected, verified, fault, mux)
                native_split(native, peer, common, states[15], tmp / f"fixed{mux}.ssz",
                             expected, verified, "--no-finality", mux, fixed_proof=True)
                for fault in ("--no-finality", "--reset-finality", "--partial-finality"):
                    native_pool(native, peer, common, states[15], tmp / f"pool{mux}{fault}.ssz",
                                expected, verified, mux, fault)
        advertised = GLOAS + TARGET + u64(2) + bytes.fromhex(TIP[2:]) + u64(39) + u64(1)
        proof_step = (0, FINAL, b"", None)
        advance = (0, RANGE, interval(16, 1), None)
        payload = (0, ENVELOPES, frame(TARGET), None)

        def run(label, steps, *, slot=15, clock=39, root=None, extra=(), omit=None, alternate=False,
                success=False, error=None, fresh=False, split=False, reuse_primary=False):
            directory = tmp / label
            directory.mkdir()
            out, store = directory / "checkpoint.ssz", directory / "history"
            if not success and not fresh:
                out.write_bytes(states[slot].read_bytes())
                (store / "ranges").mkdir(parents=True)
                (store / "prior").write_bytes(b"existing history")
            previous = snapshot(directory)
            # Match every multistream offer, complete request frame and socket
            # identity, including zero-length LightFinality requests. A None
            # reply forwards that exact request to the real archive listener.
            with scripted_peers(peer, None, int(alternate), steps) as (primary, others):
                mode = "--split-finality" if split else "--peer-finality"
                cmd = [build / "range-sync", "--config", config, "--threads", "2", mode,
                       "--archive-dir", store]
                if omit != "--out":
                    cmd.extend(["--out", out])
                if omit != "--stream-socket":
                    cmd.extend(["--stream-socket", primary])
                if omit != "--state-root":
                    cmd.extend(["--state-root", root or trusted[slot]])
                if omit != "--current-slot":
                    cmd.extend(["--current-slot", str(clock)])
                if reuse_primary:
                    cmd.extend(["--sync-peer", primary])
                for path in others:
                    cmd.extend(["--sync-peer", path])
                result = subprocess.run([*cmd, *extra, states[slot]], capture_output=True,
                                        text=True, timeout=90)
            require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr,
                    f"{label}: {result}")
            require(not list(store.glob(".stage-*")), f"{label} left a staged range")
            if not success:
                require(result.returncode == 1 and not result.stdout and result.stderr and
                        (not error or error in result.stderr), f"{label}: {result}")
                require(snapshot(directory) == previous and not list(store.glob("ranges/*")),
                        f"{label} published a failed range")
                return
            lines = result.stdout.splitlines()
            require(result.returncode == 0 and lines[:5] ==
                    [verified, "slot 16", f"block_root {BLOCK16}", f"state_root {POST16}",
                     f"blocks {16 - slot} envelopes 1 engine unchecked"] and
                    f"exchanges {len(steps)} peak_buffered_bytes " in result.stdout,
                    f"{label}: {result}")
            if alternate:
                attempts = [i for i, proto, _, _ in steps if proto == STATUS]
                require(f"status_requests {len(attempts)} selected_peer {attempts[-1]}" in lines, result)
            require(out.read_bytes() == expected, f"{label} did not reproduce the slot-16 SSZ")
            saved, = (store / "ranges").iterdir()
            manifest = (saved / "manifest.tsv").read_text().splitlines()
            require(len(manifest) == 2 + 16 - slot and
                    manifest[-1].split("\t") == ["16", BLOCK16, "0x" + roots[15].hex(), POST16,
                                                  "verified"], f"{label} wrong archived tip")
            require(snapshot(saved / "blocks") ==
                    {Path(f"{i:020}.ssz"): blocks[i] for i in range(slot + 1, 17)} and
                    snapshot(saved / "envelopes") == {Path("16.ssz"): envelope},
                    f"{label} wrong archived signed data")

        run("from-genesis", [status(0), proof_step, (0, RANGE, interval(1, 16), None), payload],
            slot=0, success=True)
        run("from-fulu", [status(15), proof_step, advance, payload], success=True)
        run("unix-dial-timeout", [], extra=("--dial-timeout-ms", "2000"),
            error="--dial-timeout-ms requires native peers")
        # Only Status failure permits a switch of primary. Fetch proof, reverse
        # ancestry and the selected Gloas envelope from the same second peer.
        run("status-fallback", [status(15, b""), status(15, provider=1), (1, FINAL, b"", None),
                                (1, HEAD, frame(TARGET + u64(1)), None),
                                (1, ENVELOPES, frame(TARGET), None)],
            extra=("--by-head",), alternate=True, success=True)

        # The target must come solely from the proof. Reject partial and
        # complete explicit targets and missing anchors before any exchange.
        for flag in ("--state-root", "--current-slot", "--stream-socket"):
            run("missing" + flag, [], omit=flag)
        for name, flags in (
            ("explicit-slot", ("--target-slot", "16")),
            ("explicit-block", ("--target-root", BLOCK16)),
            ("explicit-state", ("--target-state-root", POST16)),
            ("explicit-target", ("--target-slot", "16", "--target-root", BLOCK16,
                                 "--target-state-root", POST16)),
            ("post-block-state", ("--post-block-state", states[15])),
            ("duplicate", ("--peer-finality",)),
            ("two-sources", ("--finality-source", "http://127.0.0.1:1")),
            ("two-clocks", ("--wall-clock",)),
        ):
            run(name, [], extra=flags)
        run("wrong-anchor", [], root=POST16)
        run("future-head", [status(15)], clock=38)
        # Supply a compatible slot-38 Status but keep the genuine slot-39
        # signature, proving the requester still uses its own trusted clock.
        earlier = advertised[:44] + roots[38] + u64(38) + u64(1)
        run("future-signature", [status(15, b"\0" + frame(earlier)), proof_step], clock=38)
        run("conflicting-status", [status(15, b"\0" + frame(damaged(advertised, 4))), proof_step])
        for slot in (16, 17):
            run(f"nonadvance-{slot}", [status(slot), proof_step], slot=slot)

        # Reframe every altered SSZ object with a correct CRC32C. A bad
        # proof cannot trigger fallback or any block or envelope request.
        for name, offset, reason in (
            ("signature", -9, "bad sync committee signature"),
            ("attested-parent", 16, "bad sync committee signature"),
            ("state-root", HEADER + 48, "invalid finality branch"),
            ("finality-path", 2 * HEADER, "invalid finality branch"),
            ("execution-path", HEADER + 144, "invalid execution block hash proof"),
        ):
            run(name, [status(15), (0, FINAL, b"", packet(damaged(proof, offset)))],
                error=reason, alternate=True, fresh=name == "signature")
        minority = proof[:AGGREGATE] + u64((1 << 21) - 1)[:4] + proof[AGGREGATE + 4:]
        run("minority", [status(15), (0, FINAL, b"", packet(minority))], error="supermajority")
        candidate = ("--attested-head",)
        lag = (*candidate, "--max-attested-lag", "1")
        for label, flags in (("mode", ("--max-attested-lag", "1")),
                             ("zero", (*candidate, "--max-attested-lag", "0"))):
            run("lag-" + label, [], fresh=True, extra=flags, error="--max-attested-lag requires")
        run("lag-stale", [status(15), proof_step], clock=40, fresh=True, extra=lag,
            error="attested head lag 2 exceeds 1 slots")
        run("candidate-clobber", [], extra=candidate, error="new output path")
        # Reject invalid output combinations before any peer I/O. The
        # snapshot check in run() includes both files and any staging links.
        for label, flags, omit in (("no-candidate", (), None), ("no-out", candidate, "--out"),
                                   ("same-path", candidate, None)):
            final = tmp / label / ("checkpoint.ssz" if label == "same-path" else "final.ssz")
            run(label, [], fresh=True, omit=omit, extra=(*flags, "--finalized-out", final))
        existing = tmp / "existing-final.ssz"
        existing.write_bytes(b"prior checkpoint")
        run("final-clobber", [], fresh=True, extra=(*candidate, "--finalized-out", existing))
        require(existing.read_bytes() == b"prior checkpoint", "replaced existing finalized output")
        run("tip-clobber", [], extra=(*candidate, "--finalized-out", tmp / "tip-clobber/final.ssz"))
        # Replay the proven slot in a complete window, then lose the
        # next stream. Neither checkpoint may become visible.
        run("late-failure", [status(15), proof_step, advance, (0, RANGE, interval(17, 1), b"\3\0")],
            fresh=True, extra=(*candidate, "--slots-per-request", "1", "--finalized-out",
                               tmp / "late-failure/final.ssz"))
        for flag in ("--update-forkchoice", "--finality-rounds"):
            run(f"candidate-{flag}", [], fresh=True, error="--attested-head requires",
                extra=(*candidate, flag, "2") if flag == "--finality-rounds" else (*candidate, flag))
        run("candidate-stale", [status(17), proof_step], slot=17, fresh=True, extra=candidate,
            error="stale or conflicting")
        run("candidate-minority", [status(15), (0, FINAL, b"", packet(minority))],
            fresh=True, extra=candidate, error="supermajority")
        run("candidate-altered", [status(15), (0, FINAL, b"", packet(damaged(proof, 16)))],
            fresh=True, extra=candidate, error="bad sync committee signature")
        run("candidate-absent", [status(15), proof_step, (0, RANGE, interval(16, 16), b""),
                                 (0, RANGE, interval(32, 7), b"")],
            fresh=True, extra=candidate, error="range target mismatch")
        for name, reply in (
            ("empty", b""), ("unavailable", b"\3\0"), ("wrong-context", packet(proof, FULU)),
            ("truncated", packet(proof)[:-1]), ("bad-crc", damaged(packet(proof), -1)),
            ("trailing", packet(proof) + b"\0"), ("duplicate-proof", packet(proof) * 2),
        ):
            run(name, [status(15), (0, FINAL, b"", reply)])

        # A genuine proof cannot excuse a different state, bad signature
        # or missing payload during the subsequent signed range replay.
        before = [status(15), proof_step]
        run("different-block", before + [(0, RANGE, advance[2], packet(damaged(blocks[16], 148)))])
        run("block-signature", before + [(0, RANGE, advance[2], packet(damaged(blocks[16], 4))), payload])
        run("missing-envelope", before + [advance, (0, ENVELOPES, payload[2], b"")])
        run("envelope-signature", before + [advance, (0, ENVELOPES, payload[2],
                                                      packet(damaged(envelope, 4)))])

        def split(label, steps, *, providers=1, **options):
            run("split-" + label, steps, split=True, alternate=providers, **options)

        # The primary authenticates the target. Every data provider must
        # negotiate separately, with the original checkpoint in its Status.
        selected = [*before, status(15, provider=1)]
        data_step = (1, RANGE, interval(16, 1), None)
        payload_step = (1, ENVELOPES, frame(TARGET), None)
        # An empty terminal interval from the proof service is recoverable
        # exactly once. Never fetch another proof or hide a malformed reply.
        missing = (0, RANGE, advance[2], b"")
        handoff = [*before, missing, status(15, provider=1)]
        run("handoff", [*handoff, data_step, payload_step], alternate=True, success=True)
        run("handoff-third-peer", [status(15, b""), status(15, provider=1), (1, FINAL, b"", None),
                                  (1, RANGE, advance[2], b""), status(15, provider=2),
                                  (2, RANGE, advance[2], None), (2, ENVELOPES, payload[2], None)],
            alternate=2, success=True)
        run("handoff-once", [*handoff, (1, RANGE, advance[2], b"")], alternate=2)
        for name, value in (("partial", b"\0"), ("bad-crc", damaged(packet(blocks[16]), -1)),
                            ("wrong-block", packet(damaged(blocks[16], 148))),
                            ("trailing", packet(blocks[16]) + b"\0")):
            run("no-handoff-" + name, [*before, (0, RANGE, advance[2], value)], alternate=True)
        run("handoff-no-envelope", [*before, advance, (0, ENVELOPES, payload[2], b"")],
            alternate=True)
        split("advance", [*selected, data_step, payload_step], success=True)
        pool = ("--proof-peers", "2")
        # A valid but old proof can yield to the second proof service.
        # Never ask the data peer, or hide a signature failure as lag.
        split("lag-stale", [*before, status(15, provider=1), (1, FINAL, b"", None)],
              extra=(*pool, *lag), providers=2, clock=40, fresh=True, error="attested head lag 2")
        split("lag-forged", [status(15), (0, FINAL, b"", packet(damaged(proof, -9)))],
              extra=(*pool, *lag), providers=2, clock=40, fresh=True, error="bad sync committee signature")
        data_two = [status(15, provider=2), (2, RANGE, advance[2], None),
                    (2, ENVELOPES, payload[2], None)]
        split("proof-pool-skip", [*before, *data_two], extra=pool, providers=2, success=True)
        split("proof-pool-retry", [status(15, b""), status(15, provider=1),
                                   (1, FINAL, b"", None), *data_two],
              extra=pool, providers=2, success=True)
        split("proof-pool-empty", [status(15, b""), status(15, b"", 1)], extra=pool, providers=2)
        unavailable = (0, FINAL, b"", b"\3\0")
        split("proof-pool-unavailable", [status(15), unavailable, status(15, provider=1),
                                         (1, FINAL, b"", None), *data_two],
              extra=pool, providers=2, success=True)
        split("proof-pool-exhausted", [status(15), unavailable, status(15, provider=1),
                                        (1, FINAL, b"", b"\3\0")],
              extra=pool, providers=2, error="ResourceUnavailable")
        run("unavailable-primary", [status(15), unavailable], alternate=True, error="error 3")
        for name, value in (("truncated", b"\3"), ("trailing", b"\3\0\0"),
                            ("server-error", b"\2\0"), ("after-proof", packet(proof) + b"\3\0")):
            split("proof-pool-" + name, [status(15), (0, FINAL, b"", value)],
                  extra=pool, providers=2)
        split("proof-pool-forged", [status(15), (0, FINAL, b"", packet(damaged(proof, -9)))],
              extra=pool, providers=2, error="bad sync committee signature")
        split("proof-pool-broken", [status(15), (0, FINAL, b"", packet(proof) + b"\0")],
              extra=pool, providers=2)
        split("proof-pool-no-data", [], extra=pool, error="--split-finality requires a separate block")
        for count in ("0", "8"):
            split("proof-count-" + count, [], extra=("--proof-peers", count),
                  error="--proof-peers must be 1..7")
        run("not-split", [], extra=("--proof-peers", "1"), error="requires --split-finality")
        # The light client service need not retain the block range. Its
        # retention floor cannot advance the data provider's replay cursor.
        pruned = b"\0" + frame(advertised[:-8] + u64(37))
        split("pruned-proof-peer", [status(15, pruned), proof_step, status(15, provider=1),
                                    data_step, payload_step], success=True)
        split("pruned-data-peer", [*before, status(15, pruned, 1)], error="history pruned")
        # A valid Status followed by a partial second frame cannot select
        # provider one. Provider two must not be asked for another proof.
        partial = b"\0" + frame(advertised) + b"\0"
        split("status-fallback", [*before, status(15, partial, 1), status(15, provider=2),
                                  (2, HEAD, frame(TARGET + u64(1)), None),
                                  (2, ENVELOPES, frame(TARGET), None)],
              providers=2, extra=("--by-head",), success=True)

        # From genesis a slot-8 checkpoint in either Status can be verified
        # only by replay. The other Status names the proven target at 16.
        # Selecting a data provider must not discard the primary's claim.
        older = GLOAS + roots[8] + u64(1) + advertised[44:]
        correct = b"\0" + frame(older)
        conflict = b"\0" + frame(damaged(older, 4))
        run("handoff-conflict", [status(0, correct), proof_step, (0, RANGE, interval(1, 16), b""),
                                 status(0, conflict, 1)], slot=0, alternate=True,
            error="conflicting peer finality")
        run("handoff-replay-conflict", [status(0, conflict), proof_step,
                                        (0, RANGE, interval(1, 16), b""), status(0, provider=1),
                                        (1, RANGE, interval(1, 16), None), payload_step],
            slot=0, alternate=True, error="advertised finality disagrees with replay")
        floor = b"\0" + frame(advertised[:-8] + u64(15))
        run("handoff-restart-floor", [status(0, floor), proof_step, (0, RANGE, interval(15, 2), b""),
                                      status(0, provider=1), (1, RANGE, interval(1, 16), None),
                                      payload_step], slot=0, alternate=True, success=True)
        split("conflicting-finality", [status(0, correct), proof_step, status(0, conflict, 1)],
              slot=0, error="conflicting peer finality")
        for name, primary_status, data_status, success in (
            ("older-finality", correct, None, True),
            ("primary-branch-conflict", conflict, None, False),
            ("data-branch-conflict", None, conflict, False),
        ):
            split(name, [status(0, primary_status), proof_step, status(0, data_status, 1),
                         (1, RANGE, interval(1, 16), None), payload_step],
                  slot=0, success=success)

        # A proof provider is never chosen by fallback. A failed proof or
        # incomplete primary stream must stop before contacting any alternate.
        split("empty-primary", [status(15, b"")])
        split("partial-primary", [status(15, partial)])
        split("ahead-of-clock", [status(15)], clock=38)
        wrong = b"\0" + frame(damaged(advertised, 4))
        split("primary-target-conflict", [status(15, wrong), proof_step])
        split("forged-proof", [status(15), (0, FINAL, b"", packet(damaged(proof, -9)))],
              error="bad sync committee signature", fresh=True)
        split("missing-proof", [status(15), (0, FINAL, b"", b"\3\0")])
        split("unfinished-proof", [status(15), (0, FINAL, b"", packet(proof) + b"\0")])
        split("conflicting-data-status", [*before, status(15, wrong, 1)])
        split("no-data-provider", [*before, status(15, b"", 1), status(15, partial, 2)],
              providers=2)
        # Once selected, a provider failure cannot be retried against the
        # primary or the still unused second data provider.
        split("missing-block", [*selected, (1, RANGE, data_step[2], b"")], providers=2)
        split("invalid-envelope", [*selected, data_step,
                                   (1, ENVELOPES, payload_step[2], packet(damaged(envelope, 4)))],
              providers=2)

        split("single-peer", [], providers=0)
        split("repeated-primary", [], providers=0, reuse_primary=True)
        for flag in ("--stream-socket", "--state-root", "--current-slot"):
            split("missing" + flag, [], omit=flag)
        for name, flags in (
            ("explicit-slot", ("--target-slot", "16")),
            ("explicit-block", ("--target-root", BLOCK16)),
            ("explicit-state", ("--target-state-root", POST16)),
            ("post-block-state", ("--post-block-state", states[15])),
            ("duplicate", ("--split-finality",)),
            ("peer-proof", ("--peer-finality",)),
            ("http-proof", ("--finality-source", "http://127.0.0.1:1")),
            ("two-clocks", ("--wall-clock",)),
        ):
            split(name, [], extra=flags)
    print("Verified peer finality to slot 16 from genesis and Fulu, including Status failover, "
          "separate proof and data providers, proof checks and publication rollback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("--native", type=Path, help="also run two libp2p-native loopback hosts")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        exercise(args.build, args.devnet, Path(root), args.native)
