#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay the two public Orb children of slot 8113 through a loopback Beacon API."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread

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

    def trial(by_root, fault=None, error=None, prefetch=False):
        requests = []
        identifier = roots[8114] if by_root else "8114"
        affected = BLOCKS + identifier

        class Source(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                requests.append(self.path)
                path = files.get(self.path)
                if self.path == affected and fault in ("missing", "substituted"):
                    path = None if fault == "missing" else files[BLOCKS + "8115"]
                if path is None:
                    self.send_error(404)
                    return
                data = path.read_bytes()
                if self.path == FINALIZED and fault == "wrong-state":
                    data = data.replace(STATE.encode(), ANCHOR.encode())
                if self.path == FINALIZED and fault == "wrong-head":
                    data = data.replace(HEAD.encode(), SIBLING.encode())
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Source) as server:
            archive, out = Path(tmp) / "archive", Path(tmp) / "checkpoint.ssz"
            modes = ["--by-root"] if by_root else ["--prefetch", "2"] if prefetch else []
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
            if fault != "wrong-head":
                require(affected in requests, f"did not exercise slot 8114 {result.stderr}")
            if fault:
                require(result.returncode == 1 and error in result.stderr,
                        f"unexpected result for {fault} {result.stderr}")
                unchanged = (sha256(out.read_bytes()).hexdigest() == ANCHOR_SHA
                             if fault == "wrong-state" else not out.exists())
                require(unchanged and not published and
                        "source_finalized " not in result.stdout, f"published after {fault}")
                return
            require(result.returncode == 0, result.stderr)
            lines = result.stdout.splitlines()
            require(f"source_finalized 8128 {HEAD}" in lines and f"block_root {HEAD}" in lines and
                    f"state_root {STATE}" in lines and "blocks 31 envelopes 32 engine unchecked" in lines
                    and sha256(out.read_bytes()).hexdigest() == STATE_SHA, "incorrect checkpoint")
            seen = [u[len(BLOCKS):] for u in requests if u.startswith(BLOCKS)]
            if by_root:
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
