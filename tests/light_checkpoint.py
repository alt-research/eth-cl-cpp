#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Download verified light checkpoints from beacon-rest and reopen them with beacon state."""
import argparse
from contextlib import contextmanager
from dataclasses import replace
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import selectors
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit

from ethrex_http import Beacon, OCTETS, Reply
from ethrex_light import change, flip
from orbit import require
from orbit_siblings import header_root


# Independently pinned roots of the minimal sanity/slots/slots_1 pre-states.
ROOTS = {
    "altair": "0xfc9b7ed1e03e48aedb91aa1372a0969bd408fcaa15003937f59fe54f81b83b3c",
    "bellatrix": "0x1f8b116ee025b53fba6a643de4ba27ca91303489a3623fe00db0688c7da5f955",
    "capella": "0x23438d897d2ef707b0854b5b35dfe9441ff2c2371ec5d9219cf1ffe3de68ff20",
    "deneb": "0xa1ea6175d7dec76dd07f0f5bdc85c8df19288c889416c4c310d3f13b6b8e0b9b",
    "electra": "0xd5da424c03bdafcae37ed9f6506b3024709f626e8dc4414c6c4e861b6936af75",
    "fulu": "0x3b0408f6e87fe0b77962776a90450adaab24e4ed51f4f42d7348dc7833d76b1c",
    "gloas": "0xaffb886e31c3c5ce8717233707041b56a708214a9250bd29c988bd5a018f4d5e",
    "heze": "0xbae56f1f2bf34a5cdedd39b97a31bce61d93bc8726aba5dc375f6a754278f7d5",
}
BOOTSTRAP = "/eth/v1/beacon/light_client/bootstrap/"
STATES = "/eth/v2/debug/beacon/states/"


@contextmanager
def serve(build, config, root, state):
    cmd = [build / "beacon-rest", "--port", "0", "--config", config, "--state-root", root, state]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as server:
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(server.stdout, selectors.EVENT_READ)
                require(ready.select(15), "beacon-rest startup timed out")
            url = server.stdout.readline().strip()
            parsed = urlsplit(url)
            require(parsed.scheme == "http" and parsed.hostname == "127.0.0.1" and parsed.port, url)
            yield url
            require(server.poll() is None, "beacon-rest exited unexpectedly")
        finally:
            server.terminate()
            server.wait(5)


def get(url, path, fork=None):
    conn = HTTPConnection("127.0.0.1", urlsplit(url).port, timeout=10)
    accept = OCTETS if fork else "application/json"
    try:
        conn.request("GET", path, headers={"Accept": accept})
        reply = conn.getresponse()
        require(reply.status == 200 and reply.headers.get_content_type() == accept, path)
        if fork:
            require(reply.getheader("Eth-Consensus-Version") == fork, path)
            return reply.read()
        return json.loads(reply.read())
    finally:
        conn.close()


def download(build, mode, url, output, config, genesis, trusted, slot="0", *, reject=False):
    cmd = [build / "light", mode, url, "--out", output, config, genesis, trusted, slot, "bootstrap"]
    result = subprocess.run(cmd, text=True, capture_output=True, timeout=20,
                            env=dict(os.environ, no_proxy="127.0.0.1", NO_PROXY="127.0.0.1"))
    require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
    if reject:
        require(result.returncode == 1 and not result.stdout and result.stderr.startswith("light: "), result)
    else:
        require(result.returncode == 0, result)
    return result.stdout


def faults(build, config, directory, fork, genesis, boot, raw):
    # Replay the C++ server's own responses. Trace both routes and media types
    # so a failure at the wrong step cannot count as a rejected state.
    state = Reply(raw, mime=OCTETS, versions=(fork,))
    route = STATES + ROOTS[fork]
    with ThreadingHTTPServer(("127.0.0.1", 0), Beacon) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        worker = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        worker.start()

        def check(name, *, seed=boot, reply=state, network=genesis, valid=False, fetch=True):
            header = seed["data"]["header"]["beacon"]
            trusted = header_root(header)
            path = BOOTSTRAP + trusted
            server.trace, server.connections = [], set()
            server.responses = {path: Reply(seed, versions=(fork,)), route: reply}
            output = directory / "test.ssz"
            download(build, "--source", url, output, config, network, trusted, header["slot"], reject=not valid)
            expected = [("GET", path, ["application/json"])]
            if fetch:
                expected.append(("GET", route, [OCTETS]))
            require(server.trace == expected, f"{name}: {server.trace}")
            if valid:
                require(output.read_bytes() == raw, name)
                output.unlink()
            require(not list(directory.iterdir()), f"{name} left a published or temporary file")

        try:
            check("control", valid=True)
            check("invalid bootstrap", seed=change(boot, "current_sync_committee_branch", 0), fetch=False)
            check("wrong genesis", network=flip(genesis))
            check("missing version", reply=replace(state, versions=()))
            check("wrong version", reply=replace(state, versions=("bellatrix",)))
            check("wrong content type", reply=replace(state, mime="application/json"))
            check("unavailable state", reply=replace(state, code=404))
            check("truncated state", reply=replace(state, body=raw[:-1]))
            # Change genesis_time without altering the SSZ layout, slot or genesis validators root.
            check("wrong state root", reply=replace(state, body=bytes([raw[0] ^ 1]) + raw[1:]))
            # Each modified bootstrap still proves the committee against the
            # correct state root. Its recomputed trusted header disagrees with the state.
            check("wrong slot", seed=change(boot, "header", "beacon", "slot", value="1"))
            check("wrong latest header", seed=change(boot, "header", "beacon", "proposer_index", value="1"))
        finally:
            server.shutdown()
            worker.join()


def run(build, refs, tmp):
    schedule = (refs / "consensus-specs/configs/minimal.yaml").read_text()
    config = tmp / "config.yaml"
    directory = tmp / "outputs"
    directory.mkdir()
    for fork, root in ROOTS.items():
        key = f"{fork.upper()}_FORK_EPOCH: "
        require(key + str(2**64 - 1) in schedule, f"unexpected {fork} schedule")
        schedule = schedule.replace(key + str(2**64 - 1), key + "0")
        config.write_text(schedule)
        state = refs / "vectors/tests/minimal" / fork / "sanity/slots/pyspec_tests/slots_1/pre.ssz_snappy"
        with serve(build, config, root, state) as url:
            trusted = get(url, "/eth/v1/beacon/blocks/head/root")["data"]["root"]
            genesis = get(url, "/eth/v1/beacon/genesis")["data"]["genesis_validators_root"]
            raw = get(url, STATES + root, fork)
            require("0x" + raw[8:40].hex() == genesis, f"{fork} genesis mismatch")
            output = directory / f"{fork}.ssz"
            for mode in ("--source", "--ssz-source"):
                result = download(build, mode, url, output, config, genesis, trusted)
                require(f"finalized slot 0 block_root {trusted} state_root {root}" in result, result)
                require(output.read_bytes() == raw, f"{fork} {mode} changed the SSZ")
                if mode == "--source":
                    cmd = [build / "beacon", "state", "--config", config, "--state-root", root, output]
                    lines = subprocess.check_output(cmd, text=True, timeout=20).splitlines()
                    require(lines[0].startswith(f"slot 0 fork {fork} ") and f"state_root {root}" in lines
                            and f"block_root {trusted}" in lines, lines)
                output.unlink()
            if fork == "altair":
                output.write_bytes(b"keep")
                download(build, "--source", url, output, config, genesis, trusted, reject=True)
                require(output.read_bytes() == b"keep", "overwrote existing checkpoint")
                output.unlink()
                download(build, "--ssz-source", url, output.with_suffix(".ssz_snappy"),
                         config, genesis, trusted, reject=True)
                require(not list(directory.iterdir()), "unexpected checkpoint output")
                boot = get(url, BOOTSTRAP + trusted)
                require(header_root(boot["data"]["header"]["beacon"]) == trusted, "wrong header")
                faults(build, config, directory, fork, genesis, boot, raw)
    print(f"Verified JSON and SSZ light checkpoints on {len(ROOTS)} forks and rejected invalid downloads.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("refs", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as folder:
        run(args.build, args.refs, Path(folder))
