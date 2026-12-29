#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Resume a public Orb checkpoint advanced past the pending block at slot 130."""
import argparse
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import subprocess
import tempfile
from threading import Thread

from orbit import GENESIS, capture, require
from orbit_pending import TARGETS
from range_engine import HEAD_130, STATE_130
from range_peer import process

HEAD, STATE = TARGETS[135]
STATE_SHA = "63067c503877ad92c05531c8f46e5c461905b2a11a69f61cee5f5f2e851c07e0"
ADVANCED = {
    131: "0x825449a7d5235ac231596f97652834553333c9bcddc373da5be00a62e46a0f8c",
    132: "0x74e2a9e9db4cf4735a5a8bd79f275033d9b4e3de9efcdb01ea8e44fc7a8ad018",
    # Deliberately skip a real block. This state cannot lead to our target.
    133: "0xde232511a770ad5369c6276d6750ae4c47e6809fa04a3a89f84e16f04a800d99",
}
ROOTS = {130: HEAD_130, **{s: pair[0] for s, pair in TARGETS.items()}}
ENVELOPES = (130, 134, 135)
PREFIX = "/eth/v1/beacon/execution_payload_envelopes/"
BLOCKS = "/eth/v2/beacon/blocks/"
ERRORS = {
    "missing-state": "pending bid after missed slots requires --post-block-state",
    "bad-state": "wrong post-block state",
    "wrong-root": "trusted state root mismatch",
    "altered-anchor": "post-block state does not reproduce checkpoint",
    "missing-envelope": "required payload envelope unavailable",
    "bad-envelope": "invalid XMSS signature",
}
CONFLICTS = {
    "range": "disconnected range response",
    "head": "disconnected head response",
    "follow": "block does not extend checkpoint",
    "root": "invalid finalized ancestry",
}


@contextmanager
def archive_peer(tmp, command):
    path = tmp / "peer"
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(8)
        fd = listener.fileno()
        with process([*command, "--serve-fd", str(fd)], tmp / "peer.log", fd) as (ready, _):
            require(ready == "archive ready", ready)
            listener.close()
            yield path


@contextmanager
def beacon_api(cache):
    message = dict(slot="135", state_root=STATE)
    data = dict(canonical=True, root=HEAD, header=dict(message=message))
    target = json.dumps(dict(finalized=True, execution_optimistic=False, data=data)).encode()
    files = {PREFIX + ROOTS[s]: cache / f"envelopes/{s}.ssz" for s in ENVELOPES}
    for slot in TARGETS:
        files[BLOCKS + str(slot)] = files[BLOCKS + ROOTS[slot]] = cache / f"blocks/{slot}.ssz"

    class Source(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 60

        def log_message(self, *_):
            pass

        def do_GET(self):
            self.server.queries.append(self.path)
            if self.path == "/eth/v1/beacon/headers/finalized":
                raw = target
            elif self.path in files:
                raw = files[self.path].read_bytes()
                if self.path == PREFIX + HEAD_130:
                    if self.server.fault == "missing-envelope":
                        return self.send_error(404)
                    if self.server.fault == "bad-envelope":
                        raw = raw[:4] + bytes([raw[4] ^ 1]) + raw[5:]
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with ThreadingHTTPServer(("127.0.0.1", 0), Source) as server:
        worker = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def check_archive(folder, cache):
    branch, = (folder / "ranges").iterdir()
    header, _, *rows = (branch / "manifest.tsv").read_text().splitlines()
    require(header.split("\t") == ["# eth-cl-cpp-archive-v1", "130", HEAD_130, STATE_130,
                                    "verified", "unchecked"], "incorrect recovered archive anchor")
    expected = []
    for slot, parent in ((133, 130), (134, 133), (135, 134)):
        root, state = TARGETS[slot]
        status = "skipped" if slot == 133 else "verified"
        expected.append("\t".join((str(slot), root, ROOTS[parent], state, status)))
    require(rows == expected, "wrong archived branch or payload decision")
    for name, slots in (("blocks", sorted(TARGETS)), ("envelopes", list(ENVELOPES))):
        files = sorted((branch / name).glob("*.ssz"))
        require([int(f.stem) for f in files] == slots, f"wrong archived {name} slots")
        for slot, path in zip(slots, files):
            require(path.read_bytes() == (cache / name / f"{slot}.ssz").read_bytes(),
                    f"wrong {name} at {slot}")


def run(args, tmp):
    beacon, sync = (args.build / name for name in ("beacon", "range-sync"))
    config, genesis, blocks = capture(args.cache, True)
    network = ["--config", config, "--threads", "3"]
    source = tmp / "source"
    post = tmp / "130.ssz"
    replay = [beacon, "blocks", *network, "--quiet", "--state-root", GENESIS,
              "--payload-dir", args.cache / "envelopes"]
    for end, tip, state in ((130, HEAD_130, STATE_130), (135, HEAD, STATE)):
        paths = [p for p in blocks if int(p.stem) <= end]
        outputs = ["--out", post] if end == 130 else ["--archive-dir", source]
        report = subprocess.check_output([*replay, "--target-root", tip, *outputs, genesis, *paths],
                                         text=True, timeout=120)
        require("state_root " + state in report.splitlines(), f"wrong source state at {end}")
    for slot, root in ADVANCED.items():
        cmd = [beacon, "slots", *network, "--quiet", "--state-root", STATE_130,
               "--out", tmp / f"{slot}.ssz", post, str(slot)]
        report = subprocess.check_output(cmd, text=True, timeout=30).splitlines()
        require("state_root " + root in report and "block_root " + HEAD_130 in report,
                f"wrong advanced state at {slot}")

    # A changed genesis time preserves the latest header. A header-only
    # comparison cannot detect the modified advanced checkpoint.
    def changed(slot):
        raw = (tmp / f"{slot}.ssz").read_bytes()
        path = tmp / f"changed-{slot}.ssz"
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        return path

    bad_post, bad_advanced = changed(130), changed(132)
    report = subprocess.check_output([beacon, "state", *network, "--quiet", bad_advanced],
                                     text=True, timeout=30)
    require("block_root " + HEAD_130 in report.splitlines(), "negative fixture changed block root")
    bad_root = next(row.split()[1] for row in report.splitlines() if row.startswith("state_root "))
    require(bad_root != ADVANCED[132], "negative fixture did not change state root")
    prior = tmp / "previous.ssz"
    prior.write_bytes((tmp / "132.ssz").read_bytes())
    prior_sha = sha256(prior.read_bytes()).digest()
    branch, = (source / "ranges").iterdir()
    serve = [sync, *network, "--state-root", GENESIS, "--target-root", HEAD, genesis, branch]
    with archive_peer(tmp, serve) as path, beacon_api(args.cache) as api:
        remote = [sync, *network, "--stream-socket", path, "--target-slot", "135",
                  "--target-root", HEAD, "--target-state-root", STATE, "--slots-per-request", "2"]
        http = [beacon, "follow", *network, "--quiet", "--trace-payloads",
                "--source", f"http://127.0.0.1:{api.server_port}"]

        def trial(name, command, slot=132, fault=None):
            api.fault, api.queries = fault, []
            stem = f"{name}-{slot}-{fault or 'ok'}"
            archive = tmp / (stem + "-archive")
            out = prior if fault else tmp / (stem + ".ssz")
            anchor = bad_advanced if fault == "altered-anchor" else tmp / f"{slot}.ssz"
            root = {"altered-anchor": bad_root, "wrong-root": STATE_130}.get(fault, ADVANCED[slot])
            cmd = [*command, "--state-root", root, "--archive-dir", archive, "--out", out]
            if fault != "missing-state":
                cmd.extend(["--post-block-state", bad_post if fault == "bad-state" else post])
            result = subprocess.run([*cmd, anchor], text=True, capture_output=True, timeout=60)
            if fault:
                expected = CONFLICTS[name] if fault == "skipped-real-block" else ERRORS[fault]
                require(result.returncode == 1 and expected in result.stderr,
                        f"{stem} unexpected result {result.stderr}")
                require(sha256(prior.read_bytes()).digest() == prior_sha and
                        not list((archive / "ranges").glob("*")) and "source_finalized " not in result.stdout,
                        f"{stem} published a failed branch")
                return
            require(result.returncode == 0, f"{stem} {result.stderr}")
            lines = result.stdout.splitlines()
            require(f"block_root {HEAD}" in lines and f"state_root {STATE}" in lines and
                    "blocks 3 envelopes 3 engine unchecked" in lines and
                    sha256(out.read_bytes()).hexdigest() == STATE_SHA, f"{stem} wrong checkpoint")
            if command[0] == beacon:
                blocks = [p[len(BLOCKS):] for p in api.queries if p.startswith(BLOCKS)]
                expected = ([ROOTS[s] for s in (135, 134, 133)] if name == "root" else
                            [str(s) for s in range(slot + 1, 136)])
                require(blocks == expected, f"{stem} wrong block requests")
                requests = [p for p in api.queries if p.startswith(PREFIX)]
                trace = [int(row.split()[1]) for row in lines if row.startswith("payload ")]
                require(requests == [PREFIX + ROOTS[s] for s in ENVELOPES] and trace == list(ENVELOPES),
                        f"{stem} wrong payload requests or trace")
            check_archive(archive, args.cache)

        for name, command in (("range", remote), ("head", [*remote, "--by-head"]),
                              ("follow", http), ("root", [*http, "--by-root"])):
            trial(name, command)
            trial(name, command, 131)
            for fault in ("missing-state", "bad-state", "wrong-root", "altered-anchor"):
                trial(name, command, fault=fault)
            trial(name, command, 133, "skipped-real-block")
            if command[0] == beacon:
                trial(name, command, fault="missing-envelope")
                trial(name, command, fault="bad-envelope")
            print(name, "verified 130 from missed slots 131 and 132, skipped bid 133, reached 135",
                  flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--cache", type=Path, default=Path("../eth-cl-refs/orb-devnet-1"))
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        run(parser.parse_args(), Path(folder))
