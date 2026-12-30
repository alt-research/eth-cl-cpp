#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay the two public Orb children of slot 8113 through a loopback Beacon API."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Barrier, BrokenBarrierError, Thread

from orbit import BEACON, CONFIG_SHA, fetch, require

ANCHOR = "0x7bf974f6328f78847a7b68bfd7c380e38caad53207590af64d98e025b6713526"
ANCHOR_SHA = "9a4c4ba8662354391c2fb280e132931bd4e6e48b7c724f2b9e394af05f84abc5"
ANCHOR_BLOCK = "0x7ccb8a582c791a457bcc58c7f88b2d06093e62b4f3ba287b808bb77e3a5db24e"
SIBLING = "0x149a106c7a94972cd602db921c9ec074c3f6534ab7a43fce2399df41dec3022d"
HEAD = "0xfdefaf57c78d09cc2e2f4775c67c3e35a0029f8f51ddde42a45c929ef7cfae28"
STATE = "0x7e414b43741ff3b07ef63ef98216c552b5cab2c03a33f8255ff96878f5c5fdda"
STATE_SHA = "308a20c6479605543ce0a308dc5ce62c2719c24639c02e60eee7dff6bd0ae0a6"
SLOTS = range(8097, 8129)
BRANCH = [slot for slot in SLOTS if slot != 8115]
PAYLOADS = [8096, *BRANCH]
BLOCKS = "/eth/v2/beacon/blocks/"
ENVELOPES = "/eth/v1/beacon/execution_payload_envelopes/"
FINALIZED = "/eth/v1/beacon/headers/finalized"


def header_root(message):
    chunks = [int(message[k]).to_bytes(32, "little") for k in ("slot", "proposer_index")]
    chunks += [bytes.fromhex(message[k][2:]) for k in ("parent_root", "state_root", "body_root")]
    chunks += [bytes(32)] * 3
    while len(chunks) > 1:
        chunks = [sha256(a + b).digest() for a, b in zip(chunks[::2], chunks[1::2])]
    return "0x" + chunks[0].hex()


def capture(cache, online):
    for name, digest in (("config.yaml", CONFIG_SHA), ("check-8096.ssz", ANCHOR_SHA)):
        require(sha256((cache / name).read_bytes()).hexdigest() == digest, f"wrong {name}")
    headers = {s: cache / f"headers/{s}.json" for s in SLOTS}
    if online:
        for sub in ("headers", "blocks", "envelopes"):
            (cache / sub).mkdir(exist_ok=True)
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(fetch, [(f"{BEACON}/v1/beacon/headers/{s}", headers[s]) for s in SLOTS]))
    roots, messages = {8096: ANCHOR_BLOCK}, {}
    for s, path in headers.items():
        header = json.loads(path.read_bytes())
        data = header["data"]
        msg = messages[s] = data["header"]["message"]
        roots[s] = header_root(msg)
        parent = 8113 if s == 8115 else 8114 if s == 8116 else s - 1
        require(header["finalized"] and data["canonical"] and msg["slot"] == str(s) and
                roots[s] == data["root"] and msg["parent_root"] == roots[parent],
                f"unexpected historical header {s}")
        if s == 8128:
            require(header["execution_optimistic"] is False, "optimistic target")
    require(roots[8115] == SIBLING and roots[8128] == HEAD and messages[8128]["state_root"] == STATE,
            "wrong Orb capture")
    blocks = {s: cache / f"blocks/{s}.ssz" for s in SLOTS}
    envelopes = {s: cache / f"envelopes/{s}.ssz" for s in PAYLOADS}
    files = {BLOCKS + roots[s]: path for s, path in blocks.items()}
    files.update({ENVELOPES + roots[s]: path for s, path in envelopes.items()})
    if online:
        # The fork-choice runner also needs the signed checkpoint block.
        fetch((BEACON + "/v2/beacon/blocks/" + ANCHOR_BLOCK, cache / "blocks/8096.ssz"))
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(fetch, [(BEACON + url.removeprefix("/eth"), file)
                                  for url, file in files.items()]))
    require(all(p.is_file() and p.stat().st_size for p in files.values()), "incomplete sibling cache")
    files.update({BLOCKS + str(s): path for s, path in blocks.items()})
    files[FINALIZED] = headers[8128]
    return files, roots, messages


def exercise(args):
    cache = args.cache
    files, roots, messages = capture(cache, args.capture)
    options = ["--state-root", ANCHOR, "--config", cache / "config.yaml", "--quiet",
               "--threads", str(args.jobs)]
    start = cache / "check-8096.ssz"
    # Show that 8115 is a genuine signed alternative. This branch does not
    # need an envelope or a checkpoint output to verify the consensus transition.
    sibling = [files[BLOCKS + str(s)] for s in [*range(8097, 8114), 8115]]
    output = subprocess.check_output([args.beacon, "blocks", *options, "--target-root", SIBLING,
                                      start, *sibling], text=True, timeout=60)
    require("state_root " + messages[8115]["state_root"] in output.splitlines(),
            "wrong sibling state")

    class Server(ThreadingHTTPServer):
        request_queue_size = 16

    def trial(by_root, fault=None, error=None, prefetch=False, hints=0):
        requests = []
        identifier = roots[8114] if by_root else "8114"
        affected = BLOCKS + identifier
        wave = {BLOCKS + str(8128 - i) for i in range(1, hints)}
        if hints > 1:
            wave.add(BLOCKS + HEAD)
        ready = Barrier(len(wave), timeout=10) if wave else None
        # An HTTP error, malformed bytes, another message at the requested
        # slot, a different slot and a missing slot must all fall back.
        bad_hints = {8127, 8125, 8123, 8121, 8119} if fault == "hints" else set()

        class Source(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                requests.append(self.path)
                if self.path in wave:
                    try:
                        ready.wait()
                    except BrokenBarrierError:
                        return self.send_error(504)
                path = files.get(self.path)
                name = self.path[len(BLOCKS):] if self.path.startswith(BLOCKS) else ""
                slot = int(name) if name.isdecimal() else 0
                if slot and fault == "disabled":
                    return self.send_error(404)
                if slot in bad_hints:
                    if slot in (8127, 8119):
                        return self.send_error(503 if slot == 8127 else 404)
                    if slot == 8121:
                        path = files[BLOCKS + "8120"]
                if self.path == affected and fault in ("missing", "substituted"):
                    path = None if fault == "missing" else files[BLOCKS + "8115"]
                if path is None:
                    self.send_error(404)
                    return
                data = path.read_bytes()
                if slot in bad_hints and slot == 8125:
                    data = data[:3]
                if slot in bad_hints and slot == 8123:
                    pos = int.from_bytes(data[:4], "little") + 48
                    data = data[:pos] + bytes([data[pos] ^ 1]) + data[pos + 1:]
                if slot == 8127 and fault == "signature":
                    data = data[:4] + bytes([data[4] ^ 1]) + data[5:]
                if self.path == FINALIZED and fault == "wrong-state":
                    data = data.replace(STATE.encode(), ANCHOR.encode())
                if self.path == FINALIZED and fault == "wrong-head":
                    data = data.replace(HEAD.encode(), SIBLING.encode())
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with tempfile.TemporaryDirectory() as tmp, Server(("127.0.0.1", 0), Source) as server:
            archive, out = Path(tmp) / "archive", Path(tmp) / "checkpoint.ssz"
            modes = ["--by-root"] if by_root else ["--prefetch", "2"] if prefetch else []
            if hints:
                modes.extend(["--prefetch-ancestry", str(hints)])
            if fault == "gap":
                modes.extend(["--max-gap", "1"])
            if fault == "wrong-state":
                out.write_bytes(start.read_bytes())
            cmd = [args.beacon, "follow", *options, *modes, "--archive-dir", archive,
                   "--source", f"http://127.0.0.1:{server.server_port}", "--out", out, start]
            worker = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            worker.start()
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            finally:
                server.shutdown()
                worker.join()
            published = list((archive / "ranges").glob("*"))
            require(requests and requests[0] == FINALIZED, f"missing finality check {result.stderr}")
            require(not ready or not ready.broken, "ancestry downloads did not overlap")
            if fault != "wrong-head":
                require(affected in requests, f"did not exercise slot 8114 {result.stderr}")
            if error:
                require(result.returncode == 1 and error in result.stderr,
                        f"unexpected result for {fault} {result.stderr}")
                unchanged = (sha256(out.read_bytes()).hexdigest() == ANCHOR_SHA
                             if fault == "wrong-state" else not out.exists())
                require(unchanged and not published and
                        "source_finalized " not in result.stdout, f"published after {fault}")
                if fault == "signature":
                    require(BLOCKS + roots[8127] not in requests, "retried a signature failure")
                return
            require(result.returncode == 0, result.stderr)
            lines = result.stdout.splitlines()
            require(f"source_finalized 8128 {HEAD}" in lines and f"block_root {HEAD}" in lines and
                    f"state_root {STATE}" in lines and "blocks 31 envelopes 32 engine unchecked" in lines
                    and sha256(out.read_bytes()).hexdigest() == STATE_SHA, "incorrect checkpoint")
            seen = [u[len(BLOCKS):] for u in requests if u.startswith(BLOCKS)]
            if hints > 1:
                numbers = sorted(int(s) for s in seen if s.isdecimal())
                direct = [s for s in seen if not s.isdecimal()]
                if fault == "disabled":
                    require(numbers == list(range(8128 - (2 * hints - 1), 8128)),
                            f"continued requesting unsupported hints {numbers}")
                    require(direct == [roots[s] for s in reversed(BRANCH)], "skipped root verification")
                    hits, retries = 0, hints
                else:
                    require(numbers == list(range(8097, 8128)), "wrong hint bounds or duplicate hint")
                    expect = [8128, *sorted(bad_hints, reverse=True), 8114]
                    require(direct == [roots[s] for s in expect], "wrong parent root fallbacks")
                    hits, retries = 29 - len(bad_hints), 1 + len(bad_hints)
                require(f"ancestry_hits {hits} ancestry_fallbacks {retries}" in lines,
                        "wrong ancestry counters")
            elif by_root:
                require(seen == [roots[s] for s in reversed(BRANCH)], "wrong descending root walk")
            else:
                require(sorted(seen) == [str(s) for s in SLOTS], "missing numeric request")
            require([u for u in requests if u.startswith(ENVELOPES)] ==
                    [ENVELOPES + roots[s] for s in PAYLOADS], "wrong envelope requests")
            require(len(published) == 1, "expected a single published archive")
            directory = published[0]
            rows = (directory / "manifest.tsv").read_text().splitlines()[2:]
            expected = ["\t".join((str(s), roots[s], messages[s]["parent_root"],
                                   messages[s]["state_root"], "verified")) for s in BRANCH]
            require(rows == expected, "wrong archived ancestry")
            for name, slots in (("blocks", BRANCH), ("envelopes", PAYLOADS)):
                require(sorted(int(p.stem) for p in (directory / name).glob("*.ssz")) == slots,
                        f"wrong archived {name}")

    trial(False, prefetch=True)
    for width in (1, 2, 4, 8):
        trial(True, hints=width)
    trial(True, "hints", hints=3)
    trial(True, "disabled", hints=4)
    trial(True, "signature", "invalid XMSS signature", hints=4)
    trial(True, "missing", "missing block by root", hints=4)
    trial(True, "gap", "invalid finalized ancestry", hints=4)
    trial(True, "wrong-state", "finalized state root mismatch", hints=4)
    for by_root in (False, True):
        trial(by_root)
        trial(by_root, "missing",
              "missing block by root" if by_root else "block does not extend checkpoint")
        trial(by_root, "substituted",
              "fetched block root mismatch" if by_root else "unexpected slot from node")
        trial(by_root, "wrong-state", "finalized state root mismatch")
        trial(by_root, "wrong-head",
              "invalid finalized ancestry" if by_root else "finalized target mismatch")
        trial(by_root, "gap", "invalid finalized ancestry" if by_root else "gap exceeds limit")
    print("Orb 8128 matched in serial, prefetched and by-root replay. Excluded signed sibling 8115.")
    print("Both modes rejected missing and substituted 8114, wrong target roots and a one-slot gap limit.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("build/peer-siblings"))
    parser.add_argument("--jobs", type=int, choices=range(1, 65), default=3)
    parser.add_argument("--capture", action="store_true", help="GET missing public headers and SSZ")
    exercise(parser.parse_args())
