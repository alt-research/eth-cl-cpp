#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Fulu, Gloas and optional Orb checkpoints against a disposable loopback Engine."""
import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
import secrets
import subprocess
import tempfile
from threading import Event, Thread

from bogota_engine import authenticate, EXCHANGE, PAYLOAD, ZERO
from branch_devnet import field, fixture, number, root
from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, PAYLOADS, SLOTS, require
from orbit_availability import BLOCKS, ENVELOPES, FINALIZED
from rest_blobs import reject
from rest_block_rewards import serve
from rest_events import events, expect, expect_v2, quiet
from rest_follow import ROOT, STATE, get


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 45

    def log_message(self, *_):
        pass

    def reply(self, data, code=200):
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def mock(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.url = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def request(port, path, status=200):
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("GET", path, headers={"Accept": "application/json"})
        response = conn.getresponse()
        raw = response.read()
        require(response.status == status, f"{path} returned {response.status}, expected {status}")
        return json.loads(raw) if raw else None
    finally:
        conn.close()


@dataclass
class Replay:
    config: Path
    epoch_length: int
    anchors: dict
    heads: dict
    states: dict
    blocks: dict
    envelopes: dict
    payloads: dict


def devnet(build, data, tmp):
    blocks = {i: data / f"blocks/{i:08d}.ssz" for i in range(1, 40)}
    envelopes = {i: data / f"envelopes/{i}.ssz" for i in range(16, 40)}
    heads, states, execution = fixture(data, blocks, envelopes)
    config, start = data / "config.yaml", data / "states/start.ssz"
    # Trust the same Fulu state in a fresh process with no receipt for its EL payload.
    restart = tmp / "15.ssz"
    subprocess.run([build / "beacon", "blocks", "--quiet", "--threads", "2", "--config", config,
                    "--target-root", heads[15], "--out", restart, "--state-root", states[0], start,
                    *(blocks[i] for i in range(1, 16))], stdout=subprocess.PIPE, check=True, timeout=60)
    payloads = {s: (s, execution[s - 1], execution[s], heads[s - 1]) for s in blocks}
    return Replay(config, 8, {0: start, 15: restart}, heads, states, blocks, envelopes, payloads)


def orb(build, cache, tmp):
    from orb_missed_anchor import ROOTS, STATE_130, TARGETS

    config, genesis = cache / "cl/config.yaml", cache / "cl/genesis.ssz"
    require(sha256(config.read_bytes()).hexdigest() == CONFIG_SHA and
            sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb network inputs")
    blocks = {s: cache / f"blocks/{s}.ssz" for s in SLOTS if s <= 135}
    envelopes = {s: cache / f"envelopes/{s}.ssz" for s in (130, 134, 135)}
    anchor = tmp / "130.ssz"
    subprocess.run([build / "beacon", "blocks", "--quiet", "--threads", "2", "--config", config,
                    "--state-root", GENESIS, "--target-root", ROOTS[130], "--payload-dir",
                    cache / "envelopes", "--out", anchor, genesis,
                    *(path for s, path in blocks.items() if s <= 130)],
                   stdout=subprocess.PIPE, check=True, timeout=180)
    heads = dict(ROOTS)
    states = {130: STATE_130, **{s: pair[1] for s, pair in TARGETS.items()}}
    for child in (96, 128, 130):
        heads[child - 1] = root(field(blocks[child].read_bytes())[16:48])
    payloads = {}
    for s, prior in ((130, 129), (134, 133), (135, 134)):
        msg = field(envelopes[s].read_bytes())
        payload = field(msg)
        require(root(msg[16:48]) == heads[s] and root(msg[48:80]) == heads[prior] and
                number(payload[532:540]) == s, f"wrong Orb envelope at {s}")
        payloads[s] = (PAYLOADS.index(s) + 1, root(payload[:32]), root(payload[472:504]), heads[prior])
    require(payloads[134][1] == payloads[130][2], "expected 134 to skip the 133 bid")
    return Replay(config, 32, {130: anchor}, heads, states, blocks, envelopes, payloads)


def run(build, data, tmp, cache):
    fixture_data = devnet(build, data, tmp)
    bogota = number(field(field(fixture_data.envelopes[17].read_bytes()))[428:436])
    jwt = tmp / "test.hex"
    key = secrets.token_bytes(32)
    jwt.write_text(key.hex())
    methods = [PAYLOAD + str(v) for v in range(1, 7)]
    calls, errors = [], []
    reconnecting, release = Event(), Event()

    class Engine(Handler):
        def do_POST(self):
            try:
                require(self.path == "/", "non-root Engine request")
                authenticate(self.headers["Authorization"], key)
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                method, params = req["method"], req["params"]
                fault = self.server.fault
                if method == EXCHANGE:
                    require(params == [methods], "unexpected capabilities or fork-choice request")
                    self.server.negotiations += 1
                    if fault == "offline":
                        reconnecting.set()
                        require(release.wait(30), "retry did not resume")
                    result = methods
                else:
                    require(method in methods, f"unexpected Engine RPC {method}")
                    payload = params[0]
                    slot = int(payload.get("slotNumber", payload["blockNumber"]), 16)
                    version = 4 if slot <= 15 else 5 if slot == 16 else 6
                    require(method == PAYLOAD + str(version) and len(params) == (5 if version == 6 else 4)
                            and (version != 6 or params[4] == []), f"bad Engine version for {slot}")
                    expected = self.server.replay.payloads[slot]
                    actual = (int(payload["blockNumber"], 16), payload["parentHash"],
                              payload["blockHash"], params[2])
                    require(actual == expected, f"wrong execution ancestry at {slot}")
                    calls.append(slot)
                    if self.server.hold:
                        arrived, verdict = self.server.hold
                        arrived.set()
                        require(verdict.wait(30), "late payload verdict did not resume")
                    if fault == "offline":
                        return self.reply(b"", 503)
                    status = fault.upper() if fault in ("invalid", "syncing") else "VALID"
                    latest = {"syncing": None, "invalid": expected[1], "hash": ZERO}.get(fault, expected[2])
                    result = dict(status=status, latestValidHash=latest, validationError=None)
                    if version == 6:
                        satisfied = fault != "inclusion"
                        result["inclusionListSatisfied"] = satisfied if status == "VALID" else None
                rid = req["id"] + int(fault == "handshake")
                self.reply(json.dumps(dict(jsonrpc="2.0", id=rid, result=result)).encode())
            except Exception as error:
                errors.append(str(error))
                self.reply(b"", 400)

    class Source(Handler):
        def do_GET(self):
            require("Authorization" not in self.headers, "credentials leaked to Beacon API")
            replay = self.server.replay
            if self.path == FINALIZED:
                self.server.waiting.put(True)
                step = self.server.advance.get(timeout=45)
                if step is None:
                    self.close_connection = True
                    return
                slot, fault = step
                self.server.hide = slot if fault == "pending" else None
                value = ZERO if fault == "wrong-root" else replay.states[slot]
                header = dict(message=dict(slot=str(slot), state_root=value))
                target = dict(canonical=True, root=replay.heads[slot], header=header)
                raw = json.dumps(dict(data=target, finalized=True, execution_optimistic=False)).encode()
            else:
                slot = self.server.lookup.get(self.path.rsplit("/", 1)[-1])
                if not slot:
                    return self.reply(b"", 404)
                if self.path == BLOCKS + replay.heads[slot]:
                    self.server.blocks.append(slot)
                    raw = replay.blocks[slot].read_bytes()
                elif self.path == ENVELOPES + replay.heads[slot]:
                    self.server.envelopes.append(slot)
                    if slot == self.server.hide or slot not in replay.envelopes:
                        return self.reply(b"", 404)
                    raw = replay.envelopes[slot].read_bytes()
                else:
                    return self.reply(b"", 404)
            self.reply(raw)

    control = [build / "beacon-rest", "--port", "0", "--poll-seconds", "1"]
    base = [*control, "--config", fixture_data.config]
    start = fixture_data.anchors[0]
    anchor = ["--state-root", fixture_data.states[0], start]

    def version(replay, slot):
        if replay is fixture_data:
            return "fulu" if slot < 16 else "gloas"
        return "izar"

    def observe(port, replay, slot, block_opt, head_opt, offline, signed):
        state = request(port, ROOT)
        require(state["data"]["root"] == replay.states[slot] and state["execution_optimistic"] is block_opt,
                f"wrong state verdict at {slot}")
        sync = request(port, "/eth/v1/node/syncing")["data"]
        require(sync["head_slot"] == str(slot) and sync["is_optimistic"] is head_opt
                and sync["el_offline"] is offline, f"wrong syncing flags at {slot}: {sync}")
        request(port, "/eth/v1/node/health", 206)
        if signed:
            for path in ("/eth/v1/beacon/headers/head", "/eth/v1/beacon/blocks/head/root",
                         BLOCKS + "head", BLOCKS + "head/attestations"):
                response = request(port, path)
                require(response["execution_optimistic"] is block_opt, f"bad flag for {path}")
                if path.endswith("/root"):
                    require(response["data"]["root"] == replay.heads[slot], f"changed block at {slot}")
            duties = request(port, "/eth/v2/validator/duties/proposer/" + str(slot // replay.epoch_length))
            require(duties["execution_optimistic"] is head_opt, f"wrong duties optimism at {slot}")
            request(port, "/eth/v1/validator/attestation_data?slot=" + str(slot), 503 if head_opt else 200)

    def envelope(port, replay, slot, pending, optimistic):
        path = ENVELOPES + replay.heads[slot]
        if pending:
            request(port, ENVELOPES + "head", 404)
            request(port, path, 404)
            return
        raw = replay.envelopes[slot].read_bytes()
        require(get(port, path, True) == raw, f"wrong signed envelope at {slot}")
        response = request(port, ENVELOPES + "head")
        msg = response["data"]["message"]
        require(response["version"] == version(replay, slot)
                and response["execution_optimistic"] is optimistic and response["finalized"] is False
                and msg["beacon_block_root"] == replay.heads[slot]
                and msg["payload"]["block_hash"] == replay.payloads[slot][2]
                and msg["payload"]["slot_number"] == str(slot), f"wrong envelope metadata at {slot}")

    with mock(Engine) as engine:
        engine.fault, engine.negotiations, engine.hold = None, 0, None
        endpoint = ["--execution-endpoint", engine.url]
        auth = ["--execution-jwt-secret", jwt]
        options = [*endpoint, *auth, "--bogota-time", str(bogota)]
        source = ["--follow-source", engine.url]
        for args, message in [
                (options, "requires --follow-source"),
                (source + endpoint, "supply both"), (source + auth, "supply both"),
                (source + ["--bogota-time", "0"], "requires an Engine"),
                (source + options + endpoint, "unknown argument"),
                (source + options + ["--update-forkchoice"], "unknown argument"),
                (source + auth + ["--execution-endpoint", engine.url + "/suffix"], "loopback"),
                (source + auth + ["--execution-endpoint", "http://127.0.0.1:65536"], "loopback")]:
            reject([*base, *args, *anchor], message)
        reject([*base, *source, *options, start], "see beacon-rest")
        reject([*base, *source, *options, "--state-root", ZERO, start], "trusted state root mismatch")
        invalid = tmp / "invalid.hex"
        invalid.write_text("00")
        reject([*base, *source, *endpoint, "--execution-jwt-secret", invalid, *anchor], "authentication")
        require(engine.negotiations == 0 and not calls, "Engine contacted before checking input")
        engine.fault = "handshake"
        reject([*base, *source, *options, *anchor], "capability exchange")
        require(engine.negotiations == 1 and not calls, "invalid handshake did not stop startup")

        def check(first, enabled, stages, replay=fixture_data):
            engine.fault = None
            engine.replay = replay
            heads, states, width = replay.heads, replay.states, replay.epoch_length
            # Use the implicit Orb schedule and explicit timestamp on the other devnet.
            validation = options if replay is fixture_data else endpoint + auth
            with mock(Source) as api:
                api.waiting, api.advance = Queue(), Queue()
                api.replay, api.blocks, api.envelopes = replay, [], []
                api.lookup = {value: slot for slot, value in heads.items()}
                cmd = [*control, "--config", replay.config, "--follow-source", api.url,
                       *(validation if enabled else []), "--state-root", states[first], replay.anchors[first]]
                try:
                    topics = "?topics=head,head_v2,finalized_checkpoint"
                    with serve(cmd) as port, events(port, topics) as stream:
                        require(api.waiting.get(timeout=30), "missing first poll")
                        observe(port, replay, first, True, True, not enabled, False)
                        previous = first
                        pending, validated = False, False
                        for slot, fault, published, expected in stages:
                            before = len(calls)
                            api.blocks.clear()
                            api.envelopes.clear()
                            engine.fault = fault
                            late = pending and slot == previous and bool(expected)
                            if late:
                                # Stop after authenticating the late envelope but before
                                # the Engine can return any verdict, including VALID.
                                arrived, verdict = Event(), Event()
                                engine.hold = (arrived, verdict)
                                checkpoint = sha256(get(port, STATE, True)).digest()
                            api.advance.put((slot, fault))
                            if late:
                                try:
                                    require(arrived.wait(30), "no delayed payload submission")
                                    observe(port, replay, slot, not validated, True, False, True)
                                    envelope(port, replay, slot, True, True)
                                    quiet(stream)
                                finally:
                                    verdict.set()
                                    engine.hold = None
                            if fault == "offline":
                                require(reconnecting.wait(30), "no Engine reconnect")
                                observe(port, replay, previous, False, False, True, True)
                                release.set()
                            require(api.waiting.get(timeout=45), "missing next poll")
                            require(not errors and calls[before:] == list(expected),
                                    f"{fault} {slot} unexpected Engine calls {calls[before:]} {errors}")
                            if slot == previous:
                                require(not api.blocks, f"refetched signed tip at {slot}")
                            envelope_slots = [s for s in expected if version(replay, s) != "fulu"]
                            if fault == "pending":
                                envelope_slots.append(slot)
                            require(api.envelopes == envelope_slots,
                                    f"wrong envelope queries {api.envelopes} for {slot}")
                            if late:
                                require(sha256(get(port, STATE, True)).digest() == checkpoint,
                                        f"late envelope changed checkpoint at {slot}")
                            changed = published > previous
                            completed = late and fault is None
                            if changed or completed:
                                pending = fault == "pending"
                                # A successful submission covers the execution parent
                                # on these linear branches, including Orb's skipped bid.
                                validated |= bool(expected)
                            block_opt = not validated
                            head_opt = block_opt or pending
                            observe(port, replay, published, block_opt, head_opt, not enabled,
                                    published != first)
                            fork = version(replay, published)
                            if published != first and fork != "fulu":
                                envelope(port, replay, published, pending, head_opt)
                            if changed or completed:
                                epoch = published // width
                                row = dict(
                                    slot=str(published), block=heads[published], state=states[published],
                                    previous_duty_dependent_root=heads[max(0, (epoch - 1) * width - 1)],
                                    current_duty_dependent_root=heads[max(0, epoch * width - 1)],
                                    epoch_transition=previous // width < epoch,
                                    execution_optimistic=head_opt)
                                if changed:
                                    expect(stream, "head", row)
                                expect_v2(stream, fork, row, "empty" if pending else "full")
                                if changed and published == 39:
                                    expect(stream, "finalized_checkpoint", dict(
                                        block=heads[16], state=states[16], epoch="2",
                                        execution_optimistic=False))
                                    for kind, values in (("blocks", heads), ("states", states)):
                                        old = request(port, f"/eth/v1/beacon/{kind}/genesis/root")
                                        require(old["execution_optimistic"] is True,
                                                "credited an unchecked anchor with Engine validation")
                                        recent = request(port, f"/eth/v1/beacon/{kind}/finalized/root")
                                        require(recent == {"data": {"root": values[16]}, "finalized": True,
                                                           "execution_optimistic": False},
                                                f"wrong historical {kind} verdict")
                                    reference = (data / "states/before.ssz").read_bytes()
                                    require(get(port, STATE, True) == reference,
                                            "wrong terminal SSZ checkpoint")
                            quiet(stream)
                            previous = published
                finally:
                    if reconnecting.is_set():
                        release.set()
                    api.advance.put(None)

        check(0, False, [(1, None, 1, [])])
        require(engine.negotiations == 1 and not calls, "passive control contacted the Engine")
        check(15, True, [
            (16, "pending", 16, []),
            (16, "syncing", 16, [16]),
            (16, "invalid", 16, [16]),
            (16, None, 16, [16]),
            (16, None, 16, []),
            (17, None, 17, [17]),
        ])
        check(0, True, [
            (1, "invalid", 0, [1]),
            (15, None, 15, range(1, 16)),
            (16, "pending", 16, []),
            (17, "hash", 16, [16]),
            (17, "inclusion", 16, [16, 17]),
            (17, None, 17, [16, 17]),
            (19, "wrong-root", 17, [18]),
            # A discarded replay session has to authenticate the anchor
            # envelope again before it can process a child that selects it.
            (18, "offline", 17, [17]),
            (39, None, 39, range(17, 40)),
        ])
        if cache:
            izar = orb(build, cache, tmp)
            check(130, True, [
                (133, "pending", 133, [130]),
                (134, "pending", 134, []),
                (135, "syncing", 134, [134]),
                (135, None, 135, [134, 135]),
            ], izar)
            check(130, True, [
                (134, "pending", 134, [130]),
                (134, "syncing", 134, [134]),
                (134, "invalid", 134, [134]),
                (134, "inclusion", 134, [134]),
                (134, None, 134, [134]),
                (134, None, 134, []),
                (135, None, 135, [135]),
            ], izar)
            print("Verified Orb 130–135 with skipped 133 and delayed 134 at the tip and as a parent.")
    print("Verified authenticated newPayload V4/V5/V6, retained snapshots on failures, "
          "late head_v2 completion, pending bids versus validated parents and the signed slot-39 state.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--devnet", type=Path, default=Path("../eth-cl-refs/devnet"))
    parser.add_argument("--cache", type=Path, help="also replay the public Orb prefix through slot 135")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        run(args.build, args.devnet, Path(work), args.cache)
