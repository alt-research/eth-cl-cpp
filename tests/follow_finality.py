#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Authenticate a signed Fulu-to-Gloas advance and isolate finality proof failures."""
import argparse
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
from queue import Queue
import selectors
import subprocess
import tempfile
from threading import Event, Thread
from urllib.parse import urlsplit

from ethrex_http import Beacon, OCTETS, Reply, binary_reply
from ethrex_light import change, flip
from light_checkpoint import get
from orbit import require
from orbit_siblings import BLOCKS, ENVELOPES, header_root
from rest_block_rewards import serve


GENESIS = "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"
HEAD = "0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e"
POST39 = "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"
FINAL = "0x7090d01c36bafbe206267be60152c7f3f20d1aced707edc7259916ee346eed1c"
POST16 = "0x0ca44965626c9844a8d64151f42861453050117fbcbf6e5cf259e6bc26e83c7e"
PROOF = "/eth/v1/beacon/light_client/finality_update"
WEAK_PROOF = "finality requires a sync committee supermajority"
EMPTY_PROOF = "empty finality participation"
BLOCK = BLOCKS + FINAL
ENVELOPE = ENVELOPES + FINAL


@contextmanager
def archive(build, data, tmp, blocks, states, roots):
    config = data / "config.yaml"
    start = data / "states/start.ssz"
    common = [build / "beacon", "blocks", "--quiet", "--threads", "2", "--config", config,
              "--state-root", GENESIS, "--payload-dir", data / "envelopes"]
    # Slot 16 is finalized by the sync aggregate in block 39. Produce
    # independent post-states on both sides of the Fulu to Gloas boundary.
    for slot in (15, 16, 17):
        states[slot] = tmp / f"post-{slot}.ssz"
        roots[slot] = "0x" + blocks[slot - 1].read_bytes()[148:180].hex()
        subprocess.run([*common, "--out", states[slot], start, *blocks[:slot]], check=True,
                       capture_output=True, timeout=60)
    require(roots[16] == POST16 and "0x" + blocks[16].read_bytes()[116:148].hex() == FINAL,
            "unexpected signed checkpoint commitments")
    directory = tmp / "served"
    subprocess.run([*common, "--archive-dir", directory, "--target-root", HEAD, start, *blocks],
                   check=True, capture_output=True, timeout=90)
    branch, = (directory / "ranges").iterdir()
    command = [build / "beacon-rest", "--port", "0", "--config", config, "--state-root", POST39,
               "--archive-state", start, "--archive-state-root", GENESIS, "--archive-head-root", HEAD,
               "--archive-range", branch, "--archive-light", data / "states/before.ssz"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                require(selector.select(60), "archive startup timeout")
            url = process.stdout.readline().strip()
            parsed = urlsplit(url)
            require(parsed.hostname == "127.0.0.1" and parsed.port, "unexpected archive endpoint")
            yield url
            require(process.poll() is None, "archive exited during replay")
        finally:
            process.terminate()
            process.wait(10)


def proof(url, blocks):
    document = get(url, PROOF)
    raw = get(url, PROOF, "gloas")
    require(raw == binary_reply(document).body, "JSON and SSZ finality disagree")
    data = document["data"]
    final = data["finalized_header"]["beacon"]
    attested = data["attested_header"]["beacon"]
    require(final["slot"] == "16" and final["state_root"] == POST16 and header_root(final) == FINAL and
            attested["slot"] == "38" and data["signature_slot"] == "39" and
            header_root(attested) == "0x" + blocks[38].read_bytes()[116:148].hex(),
            "unexpected proof target or signer slot")
    # Gloas FINALIZED_ROOT_GINDEX, independently of the light store.
    index, node = 735, bytes.fromhex(FINAL[2:])
    for sibling in data["finality_branch"]:
        other = bytes.fromhex(sibling[2:])
        node = sha256(other + node if index & 1 else node + other).digest()
        index >>= 1
    require(index == 1 and "0x" + node.hex() == attested["state_root"], "wrong finalized branch")
    aggregate = data["sync_aggregate"]
    bits = bytes.fromhex(aggregate["sync_committee_bits"][2:])
    signature = bytes.fromhex(aggregate["sync_committee_signature"][2:])
    participants = sum(bin(b).count("1") for b in bits)
    require(len(bits) == 4 and participants >= 22 and bits + signature in blocks[38].read_bytes(),
            "missing signed supermajority")
    return document, participants


@contextmanager
def replay_server(handler=Beacon):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.url = f"http://127.0.0.1:{server.server_port}"
        server.trace, server.connections, server.responses = [], set(), {}
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def damaged(raw, index):
    data = bytearray(raw)
    data[index] ^= 1
    return bytes(data)


def snapshot(directory):
    return {p.relative_to(directory): p.read_bytes() for p in directory.rglob("*") if p.is_file()}


def watch(build, config, states, roots, weak, empty, valid, corrupt, block_reply, envelope_reply, env, out):
    # Observe the checkpoint and every data fetch before each proof reply.
    # End with a full-quorum bad signature, which must still stop the watch.
    replies = [Reply(b"", 503), weak, empty, valid, empty, Reply(b"", 429), corrupt]
    retained = []

    class ProofServer(Beacon):
        def do_GET(self):
            i = len(self.server.trace) - 1
            retained.append((out.read_bytes(), list(primary.trace)))
            self.server.responses[PROOF] = replies[i] if i < len(replies) else Reply(b"", 400)
            super().do_GET()

    with replay_server() as primary, replay_server(ProofServer) as proof_node:
        primary.responses = {BLOCK: block_reply, ENVELOPE: envelope_reply}
        out.write_bytes(states[15].read_bytes())
        cmd = [build / "beacon", "follow", "--config", config, "--quiet", "--threads", "2",
               "--by-root", "--verify-finality", "--source", primary.url,
               "--finality-source", proof_node.url, "--state-root", roots[15],
               "--out", out, "--watch", "--poll-seconds", "1", states[15]]
        result = subprocess.run(cmd, text=True, capture_output=True, env=env, timeout=30)
        require(result.returncode == 1 and "bad sync committee signature" in result.stderr and
                "Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        retries = [line for line in result.stderr.splitlines() if line.startswith("retry_finality ")]
        require(retries == ["retry_finality 15 after 1s: HTTP 503",
                            f"retry_finality 15 after 1s: {WEAK_PROOF}",
                            f"retry_finality 15 after 1s: {EMPTY_PROOF}",
                            f"retry_finality 16 after 1s: {EMPTY_PROOF}",
                            "retry_finality 16 after 1s: HTTP 429"], result)
        reads = [("GET", path, [OCTETS]) for path in (BLOCK, ENVELOPE)]
        require(proof_node.trace == [("GET", PROOF, [OCTETS])] * len(replies) and primary.trace == reads,
                (primary.trace, proof_node.trace))
        require(retained == [(states[s].read_bytes(), [] if s == 15 else reads)
                             for s in (15, 15, 15, 15, 16, 16, 16)] and out.read_bytes() == states[16].read_bytes(),
                "watch fetched blocks or changed state without verified finality")
        require(result.stdout.count("source_finalized ") == 1 and
                f"source_finalized 16 {FINAL}" in result.stdout.splitlines(), result)
    print("Watch retried outages, weak and empty participation, advanced to 16 and stopped on a bad signature")


def follow_rest(build, config, states, roots, valid, corrupt, block_reply, envelope_reply):
    # Pause before each reply, so every read sees the outcome of the
    # preceding poll. Only one successful proof should trigger a data read.
    requests = Queue()
    gates = [Event() for _ in range(4)]

    class ProofServer(Beacon):
        def do_GET(self):
            i = len(self.server.trace) - 1
            requests.put((i, self.path))
            if i >= len(gates) or not gates[i].wait(20):
                return self.send_error(503)
            self.server.responses[PROOF] = valid if i == 1 else corrupt
            super().do_GET()

    with replay_server() as primary, replay_server(ProofServer) as proof_node:
        primary.responses = {BLOCK: block_reply, ENVELOPE: envelope_reply}
        cmd = [build / "beacon-rest", "--config", config, "--port", "0",
               "--state-root", roots[15], states[15], "--follow-source", primary.url,
               "--verify-finality", "--finality-source", proof_node.url, "--poll-seconds", "1"]
        try:
            with serve(cmd) as port:
                url = f"http://127.0.0.1:{port}"
                for i, slot in enumerate((15, 15, 16, 16)):
                    require(requests.get(timeout=30) == (i, PROOF), "wrong proof request")
                    expected_paths = [] if slot == 15 else [BLOCK, ENVELOPE]
                    require([r[1] for r in primary.trace] == expected_paths, primary.trace)
                    observed = get(url, "/eth/v1/beacon/states/head/root")
                    require(observed["data"]["root"] == roots[slot], "published unverified root")
                    fork = "fulu" if slot == 15 else "gloas"
                    require(get(url, "/eth/v2/debug/beacon/states/head", fork) == states[slot].read_bytes(),
                            "snapshot differs from checked replay")
                    if i + 1 < len(gates):
                        gates[i].set()
        finally:
            for gate in gates:
                gate.set()
    print("REST preserved both sides of a fork across rejected finality proofs")


def range_finality(binary, data, tmp, states, roots, valid, corrupt, verified, env):
    from range_light import (ENVELOPES as by_root, HEAD as by_head, RANGE, frame, interval,
                             method, scripted_peers, serve as range_server, u64)

    # Use the original 39-block archive, not the one-block prefix returned by
    # the HTTP follower. The proof alone supplies the requester's three targets.
    source, = (tmp / "served/ranges").iterdir()
    expected = snapshot(tmp / "published")
    common = [binary, "--config", data / "config.yaml", "--threads", "2"]
    server = [*common, "--state-root", GENESIS, "--target-root", HEAD, "--current-slot", "39"]
    parent = (data / "blocks/00000016.ssz").read_bytes()[116:148]
    target = bytes.fromhex(FINAL[2:])
    local = frame(bytes.fromhex("637c25d2") + bytes(40) + parent + u64(15) + u64(16))
    with range_server(server, data / "states/start.ssz", source, light=False) as peer, \
            replay_server() as proof_node:
        def check(name, *, reply=valid, trusted=roots[15], clock=39, extra=(), reverse=False, handoff=False,
                  error=None, fetch=True):
            proof_node.trace = []
            proof_node.responses = {PROOF: reply}
            # An empty script rejects even a Status exchange on proof failure.
            steps = []
            if error is None:
                block = (by_head, frame(target + u64(1))) if reverse else (RANGE, interval(16, 1))
                steps = [(0, method("status", 2), local, None), (0, *block, None),
                         (0, by_root, frame(target), None)]
                if handoff:
                    steps = [steps[0], (0, *block, b""), (1, method("status", 2), local, None),
                             (1, *block, None), (1, by_root, frame(target), None)]
            with tempfile.TemporaryDirectory(dir=tmp) as folder:
                out, dest = Path(folder) / "out.ssz", Path(folder) / "archive"
                before = states[15].read_bytes()
                out.write_bytes(before)
                with scripted_peers(peer, None, int(handoff), steps) as (primary, others):
                    cmd = [*common, "--state-root", trusted, "--current-slot", str(clock),
                           "--finality-source", proof_node.url, "--stream-socket", primary,
                           "--out", out, "--archive-dir", dest, *extra]
                    if reverse:
                        cmd.append("--by-head")
                    if handoff:
                        cmd.extend(["--sync-peer", others[0]])
                    result = subprocess.run([*cmd, states[15]], text=True, capture_output=True,
                                            env=env, timeout=60)
                require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
                require(proof_node.trace == ([("GET", PROOF, [OCTETS])] if fetch else []),
                        f"{name} unexpected proof requests {proof_node.trace} {result}")
                require(not list(dest.glob(".stage-*")), f"{name} leaked staging directory")
                if error is not None:
                    require(result.returncode == 1 and error in result.stderr and
                            "verified_finality " not in result.stdout, f"{name}: {result}")
                    require(out.read_bytes() == before and not snapshot(dest) and
                            not list(dest.glob("ranges/*")), f"{name} published unverified data")
                    return
                lines = result.stdout.splitlines()
                require(result.returncode == 0 and lines.count(verified) == 1 and
                        f"slot 16\nblock_root {FINAL}\nstate_root {POST16}\n" in result.stdout and
                        "blocks 1 envelopes 1 engine unchecked" in lines and
                        f"exchanges {len(steps)} " in result.stdout, result)
                if handoff:
                    require("status_requests 2 selected_peer 1" in lines, result)
                require(out.read_bytes() == states[16].read_bytes() and snapshot(dest) == expected,
                        f"{name} disagrees with the signed HTTP replay")

        check("forward")
        check("empty first provider", handoff=True)
        check("by head", reverse=True)
        check("bad signature", reply=corrupt, error="bad sync committee signature")
        check("missing version", reply=replace(valid, versions=()), error="missing Eth-Consensus-Version")
        check("wrong anchor", trusted=POST16, error="trusted state root mismatch", fetch=False)
        check("future signature", clock=38, error="within the trusted clock")
        for flag, value in (("--target-slot", "16"), ("--target-root", FINAL),
                            ("--target-state-root", POST16)):
            check(flag, extra=(flag, value), error="--finality-source", fetch=False)
    print("Signed HTTP finality selected slot 16 for forward and by-head sync without explicit targets")


def exercise(build, data, tmp, range_sync=None):
    blocks = [data / f"blocks/{i:08}.ssz" for i in range(1, 40)]
    states, roots = {}, {}
    archive_dir = tmp / "published"
    out = tmp / "checkpoint.ssz"
    config = data / "config.yaml"
    saved = f"source_finalized 16 {FINAL}"
    env = dict(os.environ, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")

    def follow(name, source, *, slot=15, verifier=None, reject=False, error=None, omit=None, cfg=config,
               trusted=None, extra=(), publish=True):
        cmd = [build / "beacon", "follow", "--config", cfg, "--quiet", "--threads", "2",
               "--source", source, "--out", out]
        if publish:
            cmd += ["--archive-dir", archive_dir]
        for option in ("--by-root", "--verify-finality"):
            if option != omit:
                cmd.append(option)
        if omit != "--state-root":
            cmd += ["--state-root", trusted or roots[slot]]
        if verifier:
            cmd += ["--finality-source", verifier]
        previous = out.read_bytes() if out.exists() else None
        history = snapshot(archive_dir)
        result = subprocess.run([*cmd, *extra, states[slot]], text=True, capture_output=True,
                                env=env, timeout=45)
        require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result)
        require(not list(archive_dir.glob(".stage-*")), f"{name} leaked staging directory")
        if reject:
            require(result.returncode == 1 and "source_finalized " not in result.stdout,
                    f"{name} was not rejected: {result}")
            if error:
                require(error in result.stderr, f"{name} failed for the wrong reason: {result}")
            require(out.read_bytes() == previous and snapshot(archive_dir) == history,
                    f"{name} changed published checkpoint or archive")
            return
        lines = result.stdout.splitlines()
        require(result.returncode == 0 and saved in lines and verified in lines,
                f"{name} failed: {result}")
        require(out.read_bytes() == states[16].read_bytes(), f"{name} checkpoint byte mismatch")

    with archive(build, data, tmp, blocks, states, roots) as url:
        document, participants = proof(url, blocks)
        verified = f"verified_finality 16 {FINAL} signature_slot 39 participants {participants}"
        follow("direct verified archive", url)
    branch, = (archive_dir / "ranges").iterdir()
    block = blocks[15].read_bytes()
    envelope = (data / "envelopes/16.ssz").read_bytes()
    require((branch / "blocks" / f"{16:020}.ssz").read_bytes() == block and
            (branch / "envelopes/16.ssz").read_bytes() == envelope, "incorrect published branch")
    valid = binary_reply(document)
    block_reply = Reply(block, mime=OCTETS, versions=("gloas",))
    envelope_reply = Reply(envelope, mime=OCTETS, versions=("gloas",))
    with replay_server() as primary, replay_server() as alternate:
        def run(name, *, update=valid, separate=True, paths=(), reject=True, allow_local=False,
                supplied_block=block_reply, supplied_envelope=envelope_reply, **options):
            primary.trace, alternate.trace = [], []
            primary.responses = {BLOCK: supplied_block, ENVELOPE: supplied_envelope}
            alternate.responses = {}
            (alternate if separate else primary).responses[PROOF] = update
            # An existing but distinct checkpoint must survive failed publication.
            out.write_bytes(states[options.get("slot", 15)].read_bytes())
            follow(name, primary.url, verifier=alternate.url if separate else None,
                   reject=reject, **options)
            requests = [("GET", p, [OCTETS]) for p in paths]
            proof_read = [("GET", PROOF, [OCTETS])]
            if allow_local and not (primary.trace or alternate.trace):
                return
            if options.get("slot") == 16 and primary.trace == [("GET", ENVELOPE, [OCTETS])]:
                # The only permissible data read at an unchanged ePBS tip
                # is its pending signed envelope. No new ancestry is needed.
                requests = primary.trace
            require(primary.trace == (requests if separate else proof_read + requests) and
                    alternate.trace == (proof_read if separate else []),
                    f"{name} unexpected requests: primary={primary.trace}, proof={alternate.trace}")

        run("combined", separate=False, reject=False, paths=(BLOCK, ENVELOPE))
        run("split", reject=False, paths=(BLOCK, ENVELOPE))
        run("unchanged", reject=False, slot=16, publish=False)
        run("stale signed proof", slot=17)
        run("bad block signature", paths=(BLOCK,), supplied_block=replace(block_reply, body=damaged(block, 4)))
        run("bad envelope signature", paths=(BLOCK, ENVELOPE),
            supplied_envelope=replace(envelope_reply, body=damaged(envelope, 4)))
        run("missing proven block", paths=(BLOCK,), supplied_block=replace(block_reply, body=b"", code=404))
        for name, reply in (
            ("truncated", replace(valid, body=valid.body[:-1])),
            ("trailing data", replace(valid, body=valid.body + b"\0")),
            ("missing version", replace(valid, versions=())),
            ("duplicate version", replace(valid, versions=("gloas", "gloas"))),
            ("wrong version", replace(valid, versions=("fulu",))),
            ("unsupported version", replace(valid, versions=("izar",))),
            ("missing content type", replace(valid, mime=None)),
            ("JSON response", Reply(document, versions=("gloas",))),
            ("unavailable", replace(valid, body=b"", code=404)),
            ("redirect", replace(valid, body=valid.body, code=302)),
            ("oversized", replace(valid, body=bytes(65537))),
        ):
            run(name, update=reply)

        def changed(*keys, value=flip):
            return binary_reply(change(document, *keys, value=value))

        run("modified committee signature", update=changed("sync_aggregate", "sync_committee_signature"))
        # 21 of 32 seats is one below the threshold. The participation gate
        # runs before signature verification, so this tests that gate alone.
        weak = changed("sync_aggregate", "sync_committee_bits", value="0xffff1f00")
        run("one-shot weak proof", update=weak, error=WEAK_PROOF)
        empty = changed("sync_aggregate", "sync_committee_bits", value="0x00000000")
        run("one-shot zero participants", update=empty, error=EMPTY_PROOF)
        run("malformed watch proof", update=replace(empty, body=empty.body[:-1]),
            extra=("--watch", "--poll-seconds", "1"))
        run("bad finality branch", update=changed("finality_branch", 0))
        run("modified state root", update=changed("finalized_header", "beacon", "state_root"))
        run("modified execution proof", update=changed("finalized_header", "execution_branch", 0))
        run("modified attestation", update=changed("attested_header", "beacon", "parent_root"))
        run("invalid slot order", update=changed("signature_slot", value="38"))
        # Change only the trusted clock conversion, leaving the genuine proof
        # and genesis untouched. A verifier using the remote slot would advance.
        slow = tmp / "slow.yaml"
        contents = config.read_text().replace("SLOT_DURATION_MS: 6000\n", "SLOT_DURATION_MS: 6000000000000\n")
        require(contents != config.read_text(), "unexpected devnet slot duration")
        slow.write_text(contents)
        run("future signature by local time", cfg=slow, allow_local=True)
        for flag in ("--state-root", "--by-root", "--verify-finality"):
            run(f"missing {flag}", omit=flag, allow_local=True)
        run("wrong anchor", trusted=POST16, allow_local=True)
        run("one-shot unavailable", update=Reply(b"", 503))
        run("missing proof during watch", update=Reply(b"", 404), extra=("--watch",))
        run("unexpected HTTP error during watch", update=Reply(b"", 500), extra=("--watch",))
        run("invalid metadata during watch", update=replace(valid, versions=()), extra=("--watch",))
        run("no watch", extra=("--poll-seconds", "1"), allow_local=True)
        for interval in ("0", "3601", "-1", "3s"):
            run(f"poll {interval}", extra=("--watch", "--poll-seconds", interval), allow_local=True)
        run("repeated interval", extra=("--watch", "--poll-seconds", "1", "--poll-seconds", "2"),
            allow_local=True)
        run("post-block conflict", extra=("--post-block-state", states[15]), allow_local=True)
        run("duplicate flag", extra=("--verify-finality",), allow_local=True)
        run("duplicate proof source", extra=("--finality-source", alternate.url), allow_local=True)
        run("invalid proof URL", separate=False, extra=("--finality-source", alternate.url + "/?x"),
            allow_local=True)
    corrupt = changed("sync_aggregate", "sync_committee_signature")
    if range_sync:
        range_finality(range_sync, data, tmp, states, roots, valid, corrupt, verified, env)
    watch(build, config, states, roots, weak, empty, valid, corrupt, block_reply, envelope_reply, env, out)
    follow_rest(build, config, states, roots, valid, corrupt, block_reply, envelope_reply)
    print("Verified signed finality 15→16 across Fulu/Gloas, separate sources, stale proofs and rollback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("--range-sync", type=Path, help="also test HTTP finality with a range requester")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        exercise(args.build, args.devnet, Path(root), args.range_sync)
