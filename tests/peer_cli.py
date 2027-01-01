#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise beacon-peers with public node records and an isolated identity endpoint."""
import argparse
import fcntl
from hashlib import sha256
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from threading import Thread
from unittest.mock import patch


# Signed EIP-778 and Lodestar records. The first two share an identity and
# sequence. See docs/PEER-DIRECTORY.md for the upstream fixture references.
DISCOVERY = (
    "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOo"
    "nrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPK"
    "Y0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8")
CONFLICT = (
    "enr:-JC4QBF-k6ezIoeB4BTMx9sLpFmcTZT4nBGUZLJ0JeYlT_rtfpVIa02sdfJwjUcXCb1h_HwGUtgPwwz2cbJiyAP4wT4B"
    "g2V0aMfGhHpznvGAgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPKY0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN0"
    "Y3CCdl8")
TCP = (
    "enr:-LK4QDiPGwNomqUqNDaM3iHYvtdX7M5qngson6Qb2xGIg1LwC8-Nic0aQwO0rVbJt5xp32sRE3S1YqvVrWO7OgVNv0kB"
    "h2F0dG5ldHOIAAAAAAAAAACEZXRoMpA7CIeVAAAgCf__________gmlkgnY0gmlwhBKNA4qJc2VjcDI1NmsxoQKbBS4ROQ_s"
    "ldJm5tMgi36qm5I5exKJFb4C8dDVS_otAoN0Y3CCIyiDdWRwgiMo")
QUIC = (
    "enr:-MS4QEyTlybz9KMHKN7pXHOvlD8Q1muUXN7mbeUCPjSyKOEYScKDpmkaxxuE8DOC-YlCIqweCQpEw8uLG4s4z0huDAEU"
    "h2F0dG5ldHOIAAAAAAAGAACEZXRoMpBprg6ZBQFwAP__________gmlkgnY0gmlwhIjzqrKEcXVpY4IjKYlzZWNwMjU2azGh"
    "A-tFvPZaDfibme3y3o9xderqssFhY1Pnjw6AwqwreQz7iHN5bmNuZXRzAIN0Y3CCIyiDdWRwgiMo")
PEER = "16Uiu2HAm5rokhpCBU7yBJHhMKXZ1xSVWwUcPMrzGKvU5Y7iBkmuK"
ADDRESS = "/ip4/18.141.3.138/tcp/9000/p2p/" + PEER
HOLESKY = "0x9143aa7c615a7f7115e2b6aac319c03529df8242ae705fba9df39b79c59fa8b1"
MARKER = "UNSIGNED-REMOTE-DATA"


def require(condition, why):
    if not condition:
        raise AssertionError(why)


def run(binary, *args, reject=False, duplicates=0, conflicts=0, quarantined=0):
    env = dict(os.environ, NO_PROXY="*", no_proxy="*")
    result = subprocess.run([binary, *args], text=True, capture_output=True, env=env, timeout=20)
    require(MARKER not in result.stderr and MARKER not in result.stdout, "remote data leaked")
    if reject:
        require(result.returncode == 1 and not result.stdout, result)
        return
    require(result.returncode == 0, result)
    value = json.loads(result.stdout)
    for name, count in (("duplicates", duplicates), ("conflicts", conflicts),
                        ("quarantined", quarantined), ("stale", 0)):
        require(type(value[name]) is int and value[name] == count, (name, value))
    require(type(value["identities"]) is int and isinstance(value["peers"], list), value)
    ids = set()
    for peer in value["peers"]:
        require(re.fullmatch("0x[0-9a-f]{64}", peer["node_id"]) and
                re.fullmatch("0|[1-9][0-9]*", peer["sequence"]) and
                peer["enr"].startswith("enr:") and peer["peer_id"] and
                isinstance(peer["multiaddrs"], list) and
                all(a.endswith("/p2p/" + peer["peer_id"]) for a in peer["multiaddrs"]), peer)
        ids.add(peer["node_id"])
        udp = peer["discovery_addresses"]
        require(isinstance(udp, list) and all(
            re.fullmatch(r"/ip[46]/[^/]+/udp/[1-9][0-9]*/p2p/" + re.escape(peer["peer_id"]), address)
            for address in udp), peer)
        require(udp or value["role"] != "bootnode", "bootnode without a discovery address")
    require(len(ids) == len(value["peers"]) <= value["identities"], "invalid identity count")
    return value


def local(binary, tmp):
    path = tmp / "records"
    path.write_text(f"# local capture\n{DISCOVERY}\n- '{TCP}' # first\n- \"{QUIC}\"\n- {TCP}\n")
    report = run(binary, path, duplicates=1)
    peers = report["peers"]
    require(report["identities"] == 3 and len(peers) == 3 and
            peers == sorted(peers, key=lambda p: p["node_id"]), report)
    records = {p["enr"]: p for p in peers}
    require(records[DISCOVERY]["node_id"] ==
            "0xa448f24c6d18e575453db13171562b71999873db5b286df957af199ec94617f7" and
            records[DISCOVERY]["sequence"] == "1" and records[DISCOVERY]["multiaddrs"] == [], report)
    require(records[TCP]["peer_id"] == PEER and records[TCP]["multiaddrs"] == [ADDRESS], report)
    require(records[DISCOVERY]["discovery_addresses"] ==
            ["/ip4/127.0.0.1/udp/30303/p2p/" + records[DISCOVERY]["peer_id"]], report)
    require(records[QUIC]["discovery_addresses"] ==
            ["/ip4/136.243.170.178/udp/9000/p2p/" + records[QUIC]["peer_id"]], report)
    limited = run(binary, "--limit", "1", path, duplicates=1)
    require(limited["peers"] == peers[:1] and limited["identities"] == 3, limited)
    config = tmp / "holesky.yaml"
    config.write_text("PRESET_BASE: mainnet\nGENESIS_FORK_VERSION: 0x01017000\n"
                      "ALTAIR_FORK_EPOCH: 0\nBELLATRIX_FORK_EPOCH: 0\nCAPELLA_FORK_EPOCH: 256\n"
                      "DENEB_FORK_EPOCH: 29696\nDENEB_FORK_VERSION: 0x05017000\n")
    options = ["--config", config, "--epoch", "29696", "--genesis-root", HOLESKY]
    selected = run(binary, *options, "--role", "consensus", path, duplicates=1)
    require(selected["peers"] == [records[QUIC]] and records[QUIC]["sequence"] == "20", selected)
    require(not run(binary, *options, "--role", "custody", path, duplicates=1)["peers"],
            "selected a pre-Fulu custody peer")
    for bad in ([], ["--epoch", "0", path], ["--genesis-root", HOLESKY, path],
                ["--allow-loopback", path], ["--distances", "0", path],
                ["--timeout-ms", "300", path], ["--discover", "enr:", path],
                ["--role", "custody", path], ["--role", "consensus", "--epoch", "0", path],
                ["--role", "invalid", path], ["--capacity", "0", path],
                ["--capacity", "65537", path], ["--capacity", "2", path]):
        run(binary, *bad, reject=True)
    return records


def cache_checks(binary, tmp):
    source = tmp / "input"
    for i, (left, right) in enumerate(((DISCOVERY, CONFLICT), (CONFLICT, DISCOVERY))):
        directory = tmp / f"cache-{i}"
        args = ["--cache", directory]
        saved = directory / "peers.enr"
        run(binary, *args, reject=True)
        source.write_text(left + "\n")
        require(run(binary, *args, source)["identities"] == 1, "first import")
        original = saved.read_bytes()
        for bad in (DISCOVERY[:-1] + "4", "enr:", "enr:abc=", "x" * 5000):
            source.write_text(f"{TCP}\n{bad}\n")
            run(binary, *args, source, reject=True)
            require(saved.read_bytes() == original, "partial invalid import persisted")
        source.write_text(TCP + "\n")
        run(binary, *args, "--capacity", "1", source, reject=True)
        require(saved.read_bytes() == original, "capacity failure replaced cache")
        source.write_text(f"{right}\n{left}\n")
        report = run(binary, *args, source, conflicts=1, quarantined=1, duplicates=1)
        require(report["identities"] == 1 and not report["peers"], report)
        complete = saved.read_bytes()
        header, body = complete.split(b"\n", 1)
        require(header == b"# eth-cl-cpp peer directory v1 0x" + sha256(body).hexdigest().encode() and
                sorted(body.decode().splitlines()) == sorted([left, right]), "lost conflict witness")
        # Dropping just the second record would otherwise silently restore a
        # quarantined identity. Refuse to overwrite a damaged cache on import.
        damaged = header + b"\n" + left.encode() + b"\n"
        saved.write_bytes(damaged)
        run(binary, *args, source, reject=True)
        require(saved.read_bytes() == damaged, "overwrote truncated conflict witness")
        saved.write_bytes(complete)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            run(binary, *args, source, reject=True)
            require(saved.read_bytes() == complete, "modified a locked cache")
        finally:
            os.close(fd)
        reloaded = run(binary, *args, quarantined=1)
        require(reloaded["identities"] == 1 and not reloaded["peers"], reloaded)


@contextmanager
def identity():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.paths.append(self.path)
            status, body = self.server.reply
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.paths = []
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server, f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def api(binary, tmp, records):
    cache = tmp / "api"
    with identity() as (server, url):
        args = ["--cache", cache, "--beacon", url]
        good = {"enr": TCP, "peer_id": PEER, "p2p_addresses": [MARKER], "discovery_addresses": [MARKER]}
        server.reply = 200, json.dumps({"data": good}).encode()
        report = run(binary, *args)
        require(report["peers"] == [records[TCP]], report)
        saved = cache / "peers.enr"
        original = saved.read_bytes()
        for candidate in ({"enr": TCP}, {"peer_id": PEER}, dict(good, peer_id=records[QUIC]["peer_id"]),
                          dict(good, enr=DISCOVERY[:-1] + "4"), dict(good, enr=MARKER),
                          dict(good, peer_id=MARKER), None):
            server.reply = 200, json.dumps({"data": candidate, "other": MARKER}).encode()
            run(binary, *args, reject=True)
            require(saved.read_bytes() == original, "invalid Beacon identity changed cache")
        for status in (200, 503):
            server.reply = status, MARKER.encode()
            run(binary, *args, reject=True)
            require(saved.read_bytes() == original, "failed HTTP import changed cache")
        require(server.paths == ["/eth/v1/node/identity"] * 10, server.paths)
        run(binary, *(["--beacon", url] * 9), reject=True)
        require(len(server.paths) == 10, "contacted hosts above the source cap")


def connected_peers(binary, tmp):
    import orb2_native

    good = dict(enr=TCP, peer_id=PEER, state="connected")
    wrong = dict(good, peer_id=MARKER)
    disconnected = dict(wrong, state="disconnected")
    cases = [
        ([good, good, disconnected, dict(good, enr=None)], None),
        ([wrong], "signed ENR differs from public peer ID"),
        ([good, wrong], "conflicting public peer IDs"),
        ([disconnected], "no connected peers with signed records"),
        ([dict(good, enr=TCP + "\n" + QUIC)], "invalid public ENR"),
    ]
    with identity() as (server, url), patch.object(orb2_native, "SOURCE", url):
        for items, error in cases:
            server.reply = 200, json.dumps({"data": items}).encode()
            with tempfile.TemporaryDirectory(dir=tmp) as folder:
                try:
                    cache, peers = orb2_native.public_peers(binary, Path(folder))
                except ValueError as exc:
                    require(str(exc) == error, exc)
                    continue
                require(error is None and peers == {PEER}, (error, peers))
                saved = run(binary, "--cache", cache)
                require([p["enr"] for p in saved["peers"]] == [TCP], "wrong signed cache")
        require(server.paths == ["/eth/v1/node/peers?state=connected"] * len(cases), server.paths)


def public_lists(binary, refs):
    paths = [refs / name / "metadata/bootstrap_nodes.yaml" for name in ("mainnet", "hoodi")]
    expected = [line.split("#", 1)[0].strip().removeprefix("- ").strip("'\"")
                for path in paths for line in path.read_text().splitlines() if line.lstrip().startswith("- ")]
    require(expected and all(t.startswith("enr:") for t in expected), "unexpected public lists")
    report = run(binary, "--limit", "1024", *paths)
    require(report["identities"] == len(expected) and
            sorted(p["enr"] for p in report["peers"]) == sorted(expected), "bootstrap list mismatch")
    require(report == run(binary, "--limit", "1024", *reversed(paths)), "input order affected output")
    print(f"Matched {len(expected)} signed mainnet and Hoodi records offline")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--refs", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        peers = local(args.binary, root)
        cache_checks(args.binary, root)
        api(args.binary, root, peers)
        connected_peers(args.binary, root)
        if args.refs:
            public_lists(args.binary, args.refs)
    print("Checked signed peer roles, cache quarantine and loopback Beacon identity binding")
