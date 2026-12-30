#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Test light --source and --ssz-source with Ethrex's offline Sepolia Beacon API capture."""
import argparse
from dataclasses import dataclass, replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter_ns, sleep
from typing import Optional

from ethrex_light import DIGESTS, change, status
from orbit import require

OCTETS = "application/octet-stream"


@dataclass(frozen=True)
class Reply:
    body: object
    code: int = 200
    mime: Optional[str] = "application/json"
    versions: tuple = ()
    delay: float = 0


def uint64(value):
    return int(value).to_bytes(8, "little")


def raw_hex(value):
    return bytes.fromhex(value[2:])


def gloas_context(spec, genesis):
    version = raw_hex(spec["GLOAS_FORK_VERSION"])
    digest = sha256(version.ljust(32, b"\0") + raw_hex(genesis)).digest()[:4]
    # This pinned spec has no BLOB_SCHEDULE. read_network clears the preset
    # schedule, leaving the Electra epoch and mainnet limit as the last change.
    require("BLOB_SCHEDULE" not in spec, "unexpected Ethrex blob schedule")
    mask = sha256(uint64(spec["ELECTRA_FORK_EPOCH"]) +
                  uint64(spec.get("MAX_BLOBS_PER_BLOCK_ELECTRA", 9))).digest()
    return bytes(a ^ b for a, b in zip(digest, mask))


def binary_reply(wrapper, context=None):
    # Gloas light objects have only fixed-size fields. Encode in SSZ container
    # order independently of JSON key order and the C++ container visitor.
    def vector(items):
        return b"".join(raw_hex(item) for item in items)

    def header(h):
        b = h["beacon"]
        return (uint64(b["slot"]) + uint64(b["proposer_index"]) + raw_hex(b["parent_root"]) +
                raw_hex(b["state_root"]) + raw_hex(b["body_root"]) +
                raw_hex(h["execution_block_hash"]) + vector(h["execution_branch"]))

    def committee(c):
        return vector(c["pubkeys"]) + raw_hex(c["aggregate_pubkey"])

    require(wrapper["version"] == "gloas", "expected Gloas SSZ fixture")
    data = wrapper["data"]
    if "header" in data:
        body = (header(data["header"]) + committee(data["current_sync_committee"]) +
                vector(data["current_sync_committee_branch"]))
    else:
        body = header(data["attested_header"])
        if "next_sync_committee" in data:
            body += committee(data["next_sync_committee"]) + vector(data["next_sync_committee_branch"])
        if "finalized_header" in data:
            body += header(data["finalized_header"]) + vector(data["finality_branch"])
        aggregate = data["sync_aggregate"]
        body += (raw_hex(aggregate["sync_committee_bits"]) +
                 raw_hex(aggregate["sync_committee_signature"]) + uint64(data["signature_slot"]))
    if context is None:
        return Reply(body, mime=OCTETS, versions=("gloas",))
    return Reply(uint64(4 + len(body)) + context + body, mime=OCTETS)


class Beacon(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 10

    def log_message(self, *_):
        pass

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            # The client can reject a header before reading the response body.
            pass

    def parse_request(self):
        if not super().parse_request():
            return False
        self.server.trace.append((self.command, self.path, self.headers.get_all("Accept")))
        self.server.connections.add(self.connection)
        return True

    def do_GET(self):
        reply = self.server.responses.get(self.path, Reply({}, 404))
        if isinstance(reply, list):
            reply = reply.pop(0) if reply else Reply({}, 500)
        if reply.delay:
            sleep(reply.delay)
        payload = reply.body if isinstance(reply.body, bytes) else json.dumps(reply.body).encode()
        self.send_response(reply.code)
        if reply.code == 302:
            self.send_header("Location", "/redirected")
        if reply.mime is not None:
            self.send_header("Content-Type", reply.mime)
        for version in reply.versions:
            self.send_header("Eth-Consensus-Version", version)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def run(args, tmp, server):
    root = args.refs / "ethrex/tooling/partial/testdata/sepolia"
    files = {}
    for name, digest in DIGESTS.items():
        raw = (root / f"{name}.json").read_bytes()
        require(sha256(raw).hexdigest() == digest, f"unexpected Ethrex {name}.json")
        files[name] = json.loads(raw)
    config = tmp / "config.yaml"
    config.write_text(json.dumps({"PRESET_BASE": "mainnet", **files["spec"]["data"]}))
    trusted = files["finalized_header"]["data"]["root"]
    genesis = files["genesis"]["data"]["genesis_validators_root"]
    boot, update = files["bootstrap"], files["updates"][1]
    finality, optimistic = files["finality_update"], files["optimistic"]
    start = boot["data"]["header"]
    newest = finality["data"]["attested_header"]
    older = optimistic["data"]["attested_header"]
    now = int(finality["data"]["signature_slot"]) + 1
    base = "/eth/v1/beacon/light_client/"
    bootstrap = base + "bootstrap/" + trusted
    updates = base + "updates?start_period=1390&count=1"
    finalized = base + "finality_update"
    latest = base + "optimistic_update"
    automatic = (bootstrap, updates, finalized, latest)
    replies = {bootstrap: Reply(boot), updates: Reply([update]),
               finalized: Reply(finality), latest: Reply(optimistic)}
    context = gloas_context(files["spec"]["data"], genesis)
    ssz = {bootstrap: binary_reply(boot), updates: binary_reply(update, context),
           finalized: binary_reply(finality), latest: binary_reply(optimistic)}
    require(tuple(len(ssz[p].body) for p in automatic) == (25472, 26436, 1448, 664),
            "unexpected Gloas SSZ response sizes")
    url = f"http://127.0.0.1:{server.server_port}"
    common = [config, genesis, trusted]
    env = dict(os.environ, no_proxy="127.0.0.1", NO_PROXY="127.0.0.1")

    def invoke(*params):
        result = subprocess.run([args.light, *params], env=env, text=True, capture_output=True, timeout=30)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
        return result

    # Check the exact output against both the file reader and independent beacon roots.
    current = tmp / "current.json"
    current.write_text(json.dumps([update]))
    reference = invoke("--beacon-json", *common, str(now), root / "bootstrap.json", current,
                       root / "finality_update.json", root / "optimistic.json")
    require(reference.returncode == 0, reference.stderr)
    accepted = rejected = 0

    def check(name, paths, *actions, head=None, overrides=None, error="", slot=now, binary=False):
        nonlocal accepted, rejected
        server.trace, server.connections = [], set()
        server.responses = {**(ssz if binary else replies), **(overrides or {})}
        mode, accept = ("--ssz-source", OCTETS) if binary else ("--source", "application/json")
        result = invoke(mode, url, *common, str(slot), *actions)
        problem = f"{name} returned {result.returncode} {result.stdout} {result.stderr} {server.trace}"
        require(server.trace == [("GET", path, [accept]) for path in paths], problem)
        if head is None:
            require(result.returncode == 1 and not result.stdout and result.stderr.startswith("light: ")
                    and error in result.stderr, problem)
            rejected += 1
        else:
            require(result.returncode == 0 and result.stdout.splitlines() ==
                    [status("finalized", start), status("optimistic", head)], problem)
            if not actions:
                require(result.stdout == reference.stdout and len(server.connections) == 1, problem)
            accepted += 1

    check("automatic", automatic, head=newest)
    check("charset and version", automatic, head=newest, overrides={
        bootstrap: Reply(boot, mime="Application/JSON; Charset=UTF-8", versions=("gloas",)),
        finalized: Reply(finality, versions=("gloas",)),
        latest: Reply(optimistic, versions=("gloas",)),
    })
    check("checkpoint only", (bootstrap,), "bootstrap", head=start)
    check("full only", (bootstrap, updates), "updates:1390:1", head=start)
    check("finality only", (bootstrap, finalized), "finality", head=newest)
    check("optimistic only", (bootstrap, latest), "optimistic", head=older)
    check("explicit order", (bootstrap, latest, updates, finalized),
          "optimistic", "updates:1390:1", "finality", head=newest)

    def reject(name, endpoint, reply, error="", binary=False):
        # A failed step must stop the automatic sequence before any later GET.
        prefix = automatic[:automatic.index(endpoint) + 1]
        check(name, prefix, overrides={endpoint: reply}, error=error, binary=binary)

    for endpoint, code in zip(automatic, (404, 503, 404, 503)):
        # Even a fully valid response body must not override a failed HTTP status.
        reject(f"HTTP {code} at {endpoint}", endpoint, Reply(replies[endpoint].body, code))
    reject("redirect", updates, Reply([update], 302))
    reject("no media type", bootstrap, Reply(boot, mime=None))
    reject("wrong media type", updates, Reply([update], mime="application/jsonp"))
    reject("wrong charset", finalized, Reply(finality, mime="application/json; charset=utf-16"))
    reject("inconsistent version", latest, Reply(optimistic, versions=("fulu",)))
    reject("duplicate version", bootstrap, Reply(boot, versions=("gloas", "gloas")))
    reject("array bootstrap", bootstrap, Reply([boot]))
    reject("unwrapped range", updates, Reply(update))
    reject("empty range", updates, Reply([]))
    reject("excess updates", updates, Reply(files["updates"]))
    reject("partial in range", updates, Reply([optimistic]))
    reject("optimistic at finality", finalized, Reply(optimistic))
    reject("finality at optimistic", latest, Reply(finality))
    check("full at finality", (bootstrap, finalized), "finality", overrides={finalized: Reply(update)})
    check("array at optimistic", (bootstrap, latest), "optimistic", overrides={latest: Reply([update])})
    reject("wrong checkpoint", bootstrap, Reply(change(boot, "header", "beacon", "parent_root")),
           "bootstrap differs")
    for endpoint, body in ((updates, update), (finalized, finality), (latest, optimistic)):
        bad = change(body, "sync_aggregate", "sync_committee_signature")
        reject(f"bad signature at {endpoint}", endpoint, Reply([bad] if endpoint == updates else bad),
               "bad sync committee signature")

    # The supplied update is valid in isolation. Test request bounds independently.
    for start_period, count in ((1390, 2), (1389, 1)):
        path = base + f"updates?start_period={start_period}&count={count}"
        action = f"updates:{start_period}:{count}"
        check(action, (bootstrap, path), action, overrides={path: Reply([update])})
    # Automatic mode must continue a short page, then stop on the first missing period.
    first = base + "updates?start_period=1390&count=2"
    remaining = base + "updates?start_period=1391&count=1"
    check("incomplete automatic range", (bootstrap, first, remaining), slot=1391 * 8192,
          overrides={first: Reply([update]), remaining: Reply([])})
    for actions in (("bootstrap", "finality"), ("finality", "bootstrap"), ("unknown",),
                    ("updates:1390",), ("updates:x:1",), ("updates:1390:0",), ("updates:1390:129",),
                    ("updates:18446744073709551616:1",), ("updates:18446744073709551615:2",)):
        check(str(actions), (), *actions)

    check("SSZ automatic", automatic, head=newest, binary=True)
    check("SSZ optimistic only", (bootstrap, latest), "optimistic", head=older, binary=True)
    check("SSZ explicit range", (bootstrap, updates), "updates:1390:1", head=start, binary=True)

    def invalid_ssz(name, endpoint, error="", **fields):
        reject("SSZ " + name, endpoint, replace(ssz[endpoint], **fields), error, binary=True)

    for endpoint in (bootstrap, finalized, latest):
        invalid_ssz(f"missing version at {endpoint}", endpoint, "missing Eth-Consensus-Version", versions=())
    invalid_ssz("duplicate version", bootstrap, versions=("gloas", "gloas"))
    # Heze and Gloas have the same size. The header slot must select the version.
    invalid_ssz("wrong schema", finalized, versions=("heze",))
    invalid_ssz("wrong range version", updates, versions=("fulu",))
    invalid_ssz("wrong media type", bootstrap, mime="application/json")
    invalid_ssz("binary charset", latest, mime=OCTETS + "; charset=utf-8")
    invalid_ssz("redirect", finalized, code=302)
    invalid_ssz("HTTP error", latest, code=503)
    invalid_ssz("wrong finality shape", finalized, body=ssz[latest].body)
    invalid_ssz("trailing optimistic bytes", latest, body=ssz[latest].body + b"\0")
    invalid_ssz("wrong checkpoint", bootstrap, "bootstrap differs",
                body=binary_reply(change(boot, "header", "beacon", "parent_root")).body)
    frame = ssz[updates].body
    for name, bad in (
        ("empty", b""),
        ("unframed", frame[12:]),
        ("truncated length", frame[:7]),
        ("length excluding digest", uint64(len(frame) - 12) + frame[8:]),
        ("reversed length", frame[:8][::-1] + frame[8:]),
        ("truncated body", frame[:-1]),
        ("wrong context", frame[:8] + bytes([frame[8] ^ 1]) + frame[9:]),
        ("partial update", binary_reply(optimistic, context).body),
        ("trailing byte", frame + b"\0"),
        ("extra frame", frame * 2),
    ):
        invalid_ssz(name + " range", updates, body=bad)
    for endpoint, body in ((updates, update), (finalized, finality), (latest, optimistic)):
        bad = change(body, "sync_aggregate", "sync_committee_signature")
        invalid_ssz(f"bad signature at {endpoint}", endpoint, "bad sync committee signature",
                    body=binary_reply(bad, context if endpoint == updates else None).body)
    print(f"Ethrex Sepolia HTTP verified {accepted} accepted and {rejected} rejected sequences.")

    # Shorten the slot duration only for loopback polling. Preserve the pinned
    # slot numbers, fork schedule, committee, signatures and signing domains.
    poll_config = tmp / "poll.yaml"
    poll_config.write_text(json.dumps({"PRESET_BASE": "mainnet", **files["spec"]["data"],
                                       "SLOT_DURATION_MS": "30"}))
    poll_args = [poll_config, genesis, trusted, str(now)]
    for options, actions in ((("0",), ()), (("-1",), ()), (("1x",), ()), (("1000001",), ()),
                             (("1", "--polls", "1"), ()), (("2",), ("finality",)),
                             (("1",), ("bootstrap",))):
        server.trace = []
        result = invoke("--source", url, "--polls", *options, *poll_args, *actions)
        require(result.returncode == 1 and not result.stdout and not server.trace,
                f"bad polling plan contacted peer or succeeded: {options} {actions}")

    # Promote the earlier signed optimistic update into a finality container
    # with no proof. This lets the genuine newer attestation arrive in round 2.
    empty = "0x" + "00" * 32
    absent = dict(beacon=dict(slot="0", proposer_index="0", parent_root=empty,
                              state_root=empty, body_root=empty),
                  execution_block_hash=empty, execution_branch=[empty] * 11)
    early = dict(version="gloas", data=dict(**optimistic["data"], finalized_header=absent,
                                           finality_branch=[empty] * 9))
    early_lines = [status("finalized", start), status("optimistic", older)]
    normal_lines = reference.stdout.splitlines()
    cycle = (finalized, latest)
    for binary in (False, True):
        mode, accept = ("--ssz-source", OCTETS) if binary else ("--source", "application/json")
        responses = ssz if binary else replies
        encode = binary_reply if binary else Reply

        def poll(name, rounds, paths, lines, overrides=None, fail=False, slot=now, error=""):
            server.trace, server.connections = [], set()
            server.responses = {**responses, **(overrides or {})}
            target = tmp / f"{name}-{binary}.ssz"
            output = ["--out", target] if fail else []
            began = perf_counter_ns()
            result = invoke(mode, url, "--polls", str(rounds), *output, *poll_args[:-1], str(slot))
            elapsed = perf_counter_ns() - began
            problem = f"{mode} {name} {result.returncode} {result.stdout} {result.stderr} {server.trace}"
            require(result.returncode == int(fail) and result.stdout.splitlines() == lines, problem)
            require(server.trace == [("GET", path, [accept]) for path in paths] and
                    len(server.connections) == 1, problem)
            require(not target.exists() and (not fail or result.stderr.startswith("light: ")) and
                    error in result.stderr, problem)
            if not fail:
                require(elapsed >= (rounds - 1) * 30_000_000, "polling ran ahead of configured slots")

        poll("single", 1, automatic, normal_lines)
        poll("unchanged", 3, automatic + cycle * 2, normal_lines)
        poll("advance", 3, automatic + cycle * 2, early_lines + normal_lines,
             {finalized: [encode(early), responses[finalized], responses[finalized]]})
        # The valid second finality update would advance the optimistic head.
        # A corrupted optimistic signature must abort that whole round.
        bad = change(optimistic, "sync_aggregate", "sync_committee_signature")
        poll("bad-signature", 3, automatic + cycle, early_lines,
             {finalized: [encode(early), responses[finalized]],
              latest: [responses[latest], encode(bad)]}, fail=True, error="bad sync committee signature")
        # The first range teaches committee 1391. Even on the first slot of
        # that period, use it without asking for an impossible new proof.
        poll("rollover", 2, automatic + cycle, normal_lines, slot=1391 * 8192 - 1)
        poll("boundary", 1, automatic, normal_lines, slot=1391 * 8192)
        # Catch-up still requires the older committee. Reject a replay of
        # period 1390 in place of 1391 after a short first page.
        poll("wrong-period", 2, (bootstrap, first, remaining), [],
             {first: responses[updates], remaining: responses[updates]}, fail=True,
             slot=1392 * 8192, error="wrong light client update period")
        # The signature slot is in the future at startup. The trusted local
        # clock reaches it while the server is holding the response.
        poll("slow-finality", 1, automatic, normal_lines,
             {finalized: replace(responses[finalized], delay=0.08)}, slot=now - 2)
        stale = dict(version="gloas", data={key: update["data"][key] for key in optimistic["data"]})
        poll("stale", 2, automatic + cycle, early_lines,
             {finalized: [encode(early), responses[finalized]],
              latest: [responses[latest], encode(stale)]}, fail=True, error="stale update")
        poll("bad-version", 3, automatic + (finalized,), normal_lines,
             {finalized: [responses[finalized], replace(responses[finalized], versions=("bogus",))]},
             fail=True)
        poll("truncated", 3, automatic + (finalized,), normal_lines,
             {finalized: [responses[finalized], replace(responses[finalized], body=b"{")]}, fail=True)
    print("Ethrex polling verified JSON and SSZ reuse, head changes and failed rounds.")

    if args.bench_pairs or args.bench_polls:
        # Pre-encode both representations with identical fork headers.
        compact = {p: Reply(json.dumps(r.body, separators=(",", ":")).encode(),
                            versions=ssz[p].versions) for p, r in replies.items()}
        modes = {"json": ("--source", compact), "ssz": ("--ssz-source", ssz)}
    if args.bench_polls:
        # Count HTTP work on a stationary head. Payload bytes exclude headers.
        rounds = args.bench_polls
        binary_hash = sha256(args.light.read_bytes()).hexdigest()
        heads_hash = sha256(reference.stdout.encode()).hexdigest()
        for kind, (flag, responses) in modes.items():
            def measure(processes, paths, *options):
                server.trace, server.connections, server.responses = [], set(), responses
                for index in range(processes):
                    result = invoke(flag, url, *options, *poll_args)
                    require(result.returncode == 0 and result.stdout == reference.stdout,
                            f"{kind} unexpected heads for invocation {index} {result.stdout} {result.stderr}")
                expected = [("GET", p, [responses[p].mime]) for p in paths]
                require(server.trace == expected and len(server.connections) == processes,
                        f"{kind} unexpected polling traffic {len(server.connections)} {server.trace}")
                return dict(requests=len(server.trace), connections=len(server.connections),
                            body_bytes=sum(len(responses[p].body) for _, p, _ in server.trace))

            one_shot = measure(rounds, automatic * rounds)
            session = measure(1, automatic + cycle * (rounds - 1), "--polls", str(rounds))
            saved = {key: value - session[key] for key, value in one_shot.items()}
            print(json.dumps(dict(mode=kind, polls=rounds, binary_sha256=binary_hash,
                                  output_sha256=heads_hash, one_shot=one_shot, session=session, saved=saved)))
    if args.bench_pairs:
        samples = {kind: [] for kind in modes}
        for pair in range(args.bench_pairs + 1):
            for kind in (tuple(modes) if pair % 2 else tuple(reversed(modes))):
                flag, responses = modes[kind]
                server.trace, server.connections, server.responses = [], set(), responses
                start_ns = perf_counter_ns()
                result = invoke(flag, url, *common, str(now))
                elapsed = perf_counter_ns() - start_ns
                expected = [("GET", p, [responses[p].mime]) for p in automatic]
                require(result.returncode == 0 and result.stdout == reference.stdout and
                        server.trace == expected and len(server.connections) == 1,
                        f"invalid {kind} timing sample {pair} {result.stderr}")
                if pair:
                    samples[kind].append(elapsed)
        medians = {k: median(v) for k, v in samples.items()}
        sizes = {k: sum(len(r.body) for r in responses.values()) for k, (_, responses) in modes.items()}
        print(json.dumps(dict(system=platform.system(), machine=platform.machine(),
                              binary_sha256=sha256(args.light.read_bytes()).hexdigest(),
                              output_sha256=sha256(reference.stdout.encode()).hexdigest(),
                              pairs=args.bench_pairs, warmup_pairs=1, requests=4, body_bytes=sizes,
                              times_ns=samples, median_ns=medians,
                              json_over_ssz=medians["json"] / medians["ssz"])))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("light", type=Path)
    parser.add_argument("refs", type=Path)
    parser.add_argument("--bench-pairs", type=int, default=0, choices=range(101), metavar="N",
                        help="also time N alternating JSON/SSZ pairs after one warm-up pair")
    parser.add_argument("--bench-polls", type=int, choices=range(2, 33), metavar="N",
                        help="compare HTTP work for N one-shot calls and one N-round session (2..32)")
    with TemporaryDirectory() as folder, ThreadingHTTPServer(("127.0.0.1", 0), Beacon) as peer:
        worker = Thread(target=peer.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            run(parser.parse_args(), Path(folder), peer)
        finally:
            peer.shutdown()
            worker.join()
