#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed Ethrex Sepolia light updates over private Unix req/resp streams."""
import argparse
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
from socketserver import StreamRequestHandler, UnixStreamServer
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
from typing import Optional

from ethrex_http import binary_reply, gloas_context, raw_hex
from ethrex_light import DIGESTS, change, status
from orbit import require
from range_light import BOOT, FINAL, IDENTIFIER, OPT, PERIODS, VERSION, frame, u64
from range_peer import token


@dataclass(frozen=True)
class Exchange:
    method: bytes
    request: bytes
    response: bytes
    selection: Optional[bytes] = None
    stall: bool = False


def invoke(path, command, steps):
    """Check each protocol offer and the complete half-closed request before replying."""
    received, failures = [], []
    finished = Event()

    class Peer(StreamRequestHandler):
        timeout = 5

        def handle(self):
            try:
                index = len(received)
                require(index < len(steps), "unexpected additional stream")
                step = steps[index]
                self.request.sendall(VERSION)
                require(self.rfile.read(len(VERSION)) == VERSION, "wrong multistream greeting")
                lead = self.rfile.read(1)
                require(lead and 0 < lead[0] < 128, "invalid protocol length")
                offered = lead + self.rfile.read(lead[0])
                require(offered == step.method, f"expected {step.method!r}, received {offered!r}")
                received.append(offered)
                if step.selection is not None:
                    self.request.sendall(step.selection)
                    require(not self.rfile.read(1), "sent request despite failed negotiation")
                    return
                self.request.sendall(offered)
                # An extra byte catches trailing data and proves the client
                # also closes its write side for the two bodyless methods.
                payload = self.rfile.read(len(step.request) + 1)
                require(payload == step.request, f"wrong request for {offered!r}: {payload.hex()}")
                self.request.sendall(step.response)
                if step.stall:
                    require(finished.wait(5), "client did not enforce stream deadline")
            except Exception as error:
                failures.append(error)

    with UnixStreamServer(str(path), Peer) as server:
        worker = Thread(target=server.serve_forever, args=(0.005,), daemon=True)
        worker.start()
        try:
            result = subprocess.run(command, text=True, capture_output=True, timeout=15)
        finally:
            finished.set()
            server.shutdown()
            worker.join()
    require(not failures, f"peer failed {failures} {result.stderr}")
    require(received == [step.method for step in steps], f"unexpected exchanges {received} {result.stderr}")
    return result


def run(args, tmp):
    folder = args.refs / "ethrex/tooling/partial/testdata/sepolia"
    files = {}
    for name, digest in DIGESTS.items():
        raw = (folder / f"{name}.json").read_bytes()
        require(sha256(raw).hexdigest() == digest, f"unexpected Ethrex {name}.json")
        files[name] = json.loads(raw)
    spec = files["spec"]["data"]
    config = tmp / "config.yaml"
    config.write_text(json.dumps({"PRESET_BASE": "mainnet", **spec}))
    genesis = files["genesis"]["data"]["genesis_validators_root"]
    trusted = files["finalized_header"]["data"]["root"]
    context = gloas_context(spec, genesis)
    boot, update = files["bootstrap"], files["updates"][1]
    finality, optimistic = files["finality_update"], files["optimistic"]
    start = boot["data"]["header"]
    newest = finality["data"]["attested_header"]
    older = optimistic["data"]["attested_header"]
    now = int(finality["data"]["signature_slot"]) + 1

    def success(wrapper):
        # The context follows the status byte, outside the framed SSZ.
        return b"\0" + context + frame(binary_reply(wrapper).body)

    def periods(first, count):
        return frame(u64(first) + u64(count))

    bootstrap = Exchange(BOOT, frame(raw_hex(trusted)), success(boot))
    updates = Exchange(PERIODS, periods(1390, 1), success(update))
    final = Exchange(FINAL, b"", success(finality))
    latest = Exchange(OPT, b"", success(optimistic))
    automatic = (bootstrap, updates, final, latest)
    accepted = rejected = 0

    def check(name, steps, *actions, head=None, options=(), slot=now, error=""):
        nonlocal accepted, rejected
        path = tmp / f"peer-{accepted + rejected}"
        cmd = [args.light, "--stream-socket", path, *options, config, genesis, trusted, str(slot), *actions]
        result = invoke(path, cmd, steps)
        problem = f"{name} returned {result.returncode} {result.stdout} {result.stderr}"
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, problem)
        if head is None:
            require(result.returncode == 1 and not result.stdout and result.stderr.startswith("light: ")
                    and error in result.stderr, problem)
            rejected += 1
        else:
            expected = status("finalized", start) + "\n" + status("optimistic", head) + "\n"
            require(result.returncode == 0 and result.stdout == expected, problem)
            accepted += 1

    check("automatic", automatic, head=newest)
    check("checkpoint only", (bootstrap,), "bootstrap", head=start, options=("--timeout-ms", "300000"))
    check("period only", (bootstrap, updates), "updates:1390:1", head=start)
    check("finality only", (bootstrap, final), "finality", head=newest)
    check("optimistic only", (bootstrap, latest), "optimistic", head=older)
    check("explicit order", (bootstrap, latest, updates, final), "optimistic", "updates:1390:1",
          "finality", head=newest)

    def reject(name, step, error="", **fields):
        prefix = automatic[:automatic.index(step)]
        check(name, (*prefix, replace(step, **fields)), error=error)

    reject("unsupported protocol", bootstrap, selection=token("na"))
    reject("different protocol", updates, selection=OPT)
    reject("malformed selection", bootstrap, selection=b"\x00")
    check("stalled response", (replace(bootstrap, response=bootstrap.response[:4], stall=True),),
          options=("--timeout-ms", "250"), error="timed out")
    reject("missing bootstrap", bootstrap, response=b"")
    reject("resource unavailable", bootstrap, response=b"\x03\0")
    reject("server error", updates, response=b"\x02" + frame(b"unavailable"))
    reject("missing period", updates, response=b"")
    reject("duplicate period", updates, response=updates.response * 2)
    reject("duplicate finality", final, response=final.response * 2)
    reject("wrong method body", latest, response=final.response)
    reject("truncated context", bootstrap, response=bootstrap.response[:4])
    reject("wrong context", updates, response=b"\0" + bytes(4) + updates.response[5:])
    reject("oversized length", final, response=final.response[:5] + b"\xff" * 9 + b"\x01")
    reject("partial payload", latest, response=latest.response[:-1])
    reject("trailing response", updates, response=updates.response + b"\0")
    # Alter only the checksum. The SSZ object and its aggregate signature are still valid.
    damaged = bytearray(final.response)
    damaged[damaged.index(IDENTIFIER) + len(IDENTIFIER) + 4] ^= 1
    reject("bad Snappy CRC", final, response=bytes(damaged))
    reject("wrong trusted block", bootstrap, response=success(change(boot, "header", "beacon", "parent_root")))
    reject("forged committee", bootstrap, "invalid bootstrap committee proof",
           response=success(change(boot, "current_sync_committee", "pubkeys", 0)))
    reject("forged finality path", final, "invalid finality branch",
           response=success(change(finality, "finality_branch", 3)))
    for step, wrapper in ((updates, update), (final, finality), (latest, optimistic)):
        forged = change(wrapper, "sync_aggregate", "sync_committee_signature")
        reject(f"bad signature for {step.method!r}", step, "bad sync committee signature", response=success(forged))

    # A valid signed answer cannot substitute for a different requested period.
    check("unrequested period", (bootstrap, replace(updates, request=periods(1389, 1))), "updates:1389:1")
    pair = replace(updates, request=periods(1390, 2))
    check("short explicit range", (bootstrap, pair), "updates:1390:2")
    missing = Exchange(PERIODS, periods(1391, 1), b"")
    check("short automatic page", (bootstrap, pair, missing), slot=1391 * 8192)
    check("stale committee", (bootstrap, updates, updates), "updates:1390:1", "updates:1390:1",
          error="stale update")
    for actions in (("bootstrap", "finality"), ("unknown",), ("updates:1390:0",), ("updates:1390:129",)):
        check(str(actions), (), *actions)
    out = tmp / "unsupported.ssz"
    for options in (("--out", out), ("--timeout-ms", "0"), ("--timeout-ms", "300001"),
                    ("--timeout-ms", "50", "--timeout-ms", "50")):
        check(str(options), (), options=options)
    require(not out.exists(), "stream client published a state")
    print(f"Ethrex Sepolia streams verified {accepted} accepted and {rejected} rejected sequences.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("light", type=Path)
    parser.add_argument("refs", type=Path)
    # Keep AF_UNIX paths short on both macOS and Linux.
    with TemporaryDirectory(dir="/tmp") as folder:
        run(parser.parse_args(), Path(folder))
