#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Cross-check C++ discv5 against go-ethereum v1.14.5 on IPv4 loopback only."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import select
import subprocess
import tempfile

EXCHANGE = ["<< UNKNOWN/v5", ">> WHOAREYOU/v5", "<< PING/v5", ">> PONG/v5",
            "<< FINDNODE/v5", ">> NODES/v5"]


def require(ok, why):
    if not ok:
        raise AssertionError(why)


@contextmanager
def fixture(binary, *, silent=False):
    cmd = [binary] + (["--silent"] if silent else [])
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)
    try:
        require(select.select([proc.stdout], [], [], 10)[0], "geth did not announce a record")
        enr = proc.stdout.readline(410).strip()
        require(re.fullmatch(r"enr:[A-Za-z0-9_-]{1,400}", enr), "expected geth's signed ENR")
        summary = {}
        yield enr, summary
        # EOF performs an orderly shutdown and joins the geth packet dispatcher.
        out, _ = proc.communicate(timeout=8)
        require(proc.returncode == 0, "geth did not close cleanly")
        summary.update(json.loads(out))
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        proc.stdin.close()
        proc.stdout.close()


def run(binary, cache, *args, reject=None):
    result = subprocess.run([binary, "--cache", cache, *args], capture_output=True,
                            text=True, timeout=10)
    if reject is not None:
        require(result.returncode == 1 and not result.stdout and result.stderr.startswith("beacon-peers "),
                f"expected a clean rejection for {reject}")
        return
    require(result.returncode == 0, "beacon-peers failed to complete " +
            ("discovery" if "--discover" in args else "cache read"))
    report = json.loads(result.stdout)
    require(report["role"] == "bootnode" and report["quarantined"] == 0, "unexpected peer selection")
    require(report["identities"] == len(report["peers"]), "lost an authenticated discovery record")
    return report


def match_peer(report, enr, summary):
    found = [p for p in report["peers"] if p["enr"] == enr]
    require(len(found) == 1, "missing or duplicate geth ENR")
    peer = found[0]
    require(peer["node_id"] == summary["node_id"] and peer["sequence"] == summary["sequence"],
            "C++ and geth disagree on ENR identity or sequence")
    require(re.fullmatch("0x[0-9a-f]{64}", peer["node_id"]) and re.fullmatch("[1-9][0-9]*", peer["sequence"]),
            "wrong discovery identity encoding")
    addr = f"/ip4/127.0.0.1/udp/{summary['port']}/p2p/{peer['peer_id']}"
    require(peer["discovery_addresses"] == [addr] and not peer["multiaddrs"],
            "UDP-only ENR exposed an unexpected address")


def successful(binary, oracle, cache):
    expected = {}
    for distance in ([], ["--distances", "0"]):
        with fixture(oracle) as (enr, summary):
            report = run(binary, cache, "--discover", enr, "--allow-loopback", "--timeout-ms", "3000",
                         *distance)
            loaded = run(binary, cache)
            require(loaded.get("discovery") is None and loaded["peers"] == report["peers"],
                    "reloading an authenticated cache changed its contents")
        # The independent oracle must actually have decoded both requests.
        # Receiving an ENR from argv alone cannot satisfy this assertion.
        require(summary["events"] == EXCHANGE and summary["received"] == 3,
                "geth did not observe exactly one handshake, PING and FINDNODE")
        info = report["discovery"]
        require(info["node_id"] == summary["node_id"] and info["sequence"] == summary["sequence"],
                "wrong authenticated PONG identity or sequence")
        require(info["packets"] == 1 and info["records"] == 1, "wrong distance-zero NODES result")
        expected[enr] = summary
        require(len(expected) == 1 + bool(distance) and report["identities"] == len(expected),
                "independent geth peer was lost")
        for record, meta in expected.items():
            match_peer(loaded, record, meta)
    return loaded["peers"]


def policy(binary, oracle, work):
    cache = work / "import-only"
    with fixture(oracle, silent=True) as (enr, summary):
        source = work / "local.enr"
        source.write_text(enr + "\n")
        imported = run(binary, cache, source)
        saved = cache / "peers.enr"
        snapshot = saved.read_bytes()
        loaded = run(binary, cache)
        require(imported["peers"] == loaded["peers"] and loaded.get("discovery") is None,
                "plain ENR import triggered discovery")
        target = ["--discover", enr]
        allowed = [*target, "--allow-loopback"]
        invalid = [
            ("loopback without consent", target),
            ("repeated target", [*allowed, *target]),
            ("repeated loopback", [*allowed, "--allow-loopback"]),
            ("repeated timeout", [*allowed, "--timeout-ms", "3000", "--timeout-ms", "3000"]),
            ("repeated distances", [*allowed, "--distances", "0", "--distances", "0"]),
            ("invalid record", ["--discover", "enr:", "--allow-loopback"]),
        ]
        for bad in ("-1", "257", "0,0", "0,,1", "1,", "x"):
            invalid.append(("malformed distances", [*allowed, "--distances", bad]))
        for bad in ("-1", "0", "3s", "10001", "18446744073709551616"):
            invalid.append(("invalid timeout", [*allowed, "--timeout-ms", bad]))
        for name, args in invalid:
            run(binary, cache, *args, reject=name)
            require(saved.read_bytes() == snapshot, f"{name} changed the cache")
    match_peer(loaded, enr, summary)
    require(summary["received"] == 0, "implicit discovery or invalid input sent a UDP datagram")


def timeout(binary, oracle, cache, expected):
    saved = cache / "peers.enr"
    snapshot = saved.read_bytes()
    with fixture(oracle, silent=True) as (enr, summary):
        run(binary, cache, "--discover", enr, "--allow-loopback", "--timeout-ms", "3000",
            reject="silent loopback endpoint")
    require(summary["received"] >= 1 and not summary["events"], "timeout never reached the silent peer")
    require(saved.read_bytes() == snapshot and run(binary, cache)["peers"] == expected,
            "a failed handshake modified the verified cache")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("oracle", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cache = work / "verified"
        peers = successful(args.binary, args.oracle, cache)
        policy(args.binary, args.oracle, work)
        timeout(args.binary, args.oracle, cache, peers)
    print("Verified two geth discv5 handshakes, PING/PONG, distance-zero FINDNODE/NODES, "
          "explicit loopback access, silent timeout and cache retention")
