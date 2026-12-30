#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Cross-check C++ discv5 against go-ethereum v1.14.5 on IPv4 loopback only."""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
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
        return result.stderr.strip()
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


def refill(binary, oracle, work):
    cache, log = work / "refill", work / "refill.log"
    flags = ["--discover-cache", "1", "--discovery-log", log, "--allow-loopback"]
    with fixture(oracle) as (first, x), fixture(oracle) as (second, y):
        source = work / "refill.enr"
        source.write_text(first + "\n" + second + "\n")
        peers = run(binary, cache, source)["peers"]
        ids = sorted(p["node_id"] for p in peers)
        for args in (["--discover-cache", "1"], [*flags, source], [*flags, "--discover", first],
                     ["--discover-cache", "9", "--discovery-log", log]):
            run(binary, cache, *args, reject="bad cache discovery inputs")
        run(binary, cache, *flags[:-1], reject="unapproved loopback")
        skip = work / "refill.skip"
        skip.write_text(ids[0] + "\n")
        for extra, expected in ((["--discovery-skip", skip], ids[1]), ([], ids[0])):
            info = run(binary, cache, *flags, *extra)["discovery"]
            require(info["succeeded"] == 1 and info["failed"] == 0 and
                    [a["node_id"] for a in info["attempts"]] == [expected], info)
        error = run(binary, cache, *flags, reject="exhausted directory")
        require("no eligible cached discovery seeds" in error and
                log.read_text().splitlines() == ids[::-1], error)
    require(x["events"] == y["events"] == EXCHANGE, "cache seed reuse")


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
        skip = work / "skip.txt"
        skip.write_text(imported["peers"][0]["node_id"] + "\n")
        malformed = work / "bad-skip.txt"
        malformed.write_text("0x1234\n")
        log = work / "attempts.log"
        original = "0x" + "de" * 32 + "\n"
        log.write_text(original)
        link = work / "link.log"
        link.symlink_to(log)
        invalid = [
            ("loopback without consent", target),
            ("repeated target", [*allowed, *target]),
            ("invalid later target", [*allowed, "--discover", "enr:"]),
            ("repeated loopback", [*allowed, "--allow-loopback"]),
            ("repeated timeout", [*allowed, "--timeout-ms", "3000", "--timeout-ms", "3000"]),
            ("repeated distances", [*allowed, "--distances", "0", "--distances", "0"]),
            ("invalid record", ["--discover", "enr:", "--allow-loopback"]),
            ("missing discovery seed", ["--discovery-rounds", "2", "--distances", "255"]),
            ("skip without discovery", ["--discovery-skip", skip]),
            ("denied seed", [*allowed, "--discovery-skip", skip]),
            ("bad discovery skip ID", [*allowed, "--discovery-skip", malformed]),
            ("log without discovery", ["--discovery-log", log]),
            ("cache alias", [*allowed, "--discovery-log", saved]),
            ("input alias", [*allowed, "--discovery-log", source, source]),
            ("skip alias", [*allowed, "--discovery-log", log, "--discovery-skip", log]),
            ("log symlink", [*allowed, "--discovery-log", link]),
            ("only self distance", [*allowed, "--discovery-rounds", "2"]),
        ]
        for bad in ("0", "-1", "4", "1x"):
            invalid.append(("invalid rounds", [*allowed, "--distances", "255", "--discovery-rounds", bad]))
        for bad in ("-1", "257", "0,0", "0,,1", "1,", "x"):
            invalid.append(("malformed distances", [*allowed, "--distances", bad]))
        for bad in ("-1", "0", "3s", "10001", "18446744073709551616"):
            invalid.append(("invalid timeout", [*allowed, "--timeout-ms", bad]))
        for name, args in invalid:
            run(binary, cache, *args, reject=name)
            require(saved.read_bytes() == snapshot, f"{name} changed the cache")
        require(log.read_text() == original and source.read_text() == enr + "\n", "changed a log alias")
        contact = [*allowed, "--discovery-log", log, "--timeout-ms", "250"]
        with log.open() as locked:
            fcntl.flock(locked, fcntl.LOCK_EX)
            require("busy" in run(binary, cache, *contact, reject="busy discovery log"),
                    "failed to lock discovery log")
        os.link(log, work / "hardlink")
        run(binary, cache, *contact, reject="hard-linked discovery log")
        (work / "hardlink").unlink()
        require(log.read_text() == original, "modified busy or shared log")
        for text in (original[:-1], original * 2, original.upper(), "0x" + "g" * 64 + "\n"):
            log.write_text(text)
            run(binary, cache, *contact, reject="damaged discovery log")
            require(log.read_text() == text, "overwrote damaged discovery log")
        error = run(binary, cache, *(target * 9), "--allow-loopback", reject="too many seeds")
        require("too many discovery seeds" in error and saved.read_bytes() == snapshot,
                "seed count limit did not apply before lookup")
    match_peer(loaded, enr, summary)
    require(summary["received"] == 0, "implicit discovery or invalid input sent a UDP datagram")


def timeout(binary, oracle, cache, expected):
    saved = cache / "peers.enr"
    snapshot = saved.read_bytes()
    with fixture(oracle, silent=True) as (enr, summary):
        log = cache / "contacted.log"
        target = ["--discover", enr, "--allow-loopback", "--timeout-ms", "1000"]
        run(binary, cache, *target, "--discovery-log", log, reject="silent loopback endpoint")
        error = run(binary, cache, *target, "--discovery-log", log, reject="retry after timeout")
        require("discovery ID already logged" in error, "retried a logged seed")
        run(binary, cache, *target, "--discovery-skip", log, reject="replay log as skip file")
    require(summary["received"] == 1 and not summary["events"] and
            log.read_text() == summary["node_id"] + "\n", "timeout missing from discovery log")
    require(saved.read_bytes() == snapshot and run(binary, cache)["peers"] == expected,
            "a failed handshake modified the verified cache")


def multiple(binary, oracle, work):
    cache = work / "many"
    log = work / "many.log"
    flags = ["--allow-loopback", "--timeout-ms", "1500", "--discovery-log", log]
    # A silent first seed must not prevent either independent exchange.
    # The report order follows the inputs even though the timeout ends last.
    with fixture(oracle, silent=True) as (silent, a), fixture(oracle) as (left, b), \
            fixture(oracle) as (right, c):
        report = run(binary, cache, *flags, "--discover", silent, "--discover", left,
                     "--discover", right)
    require(a["received"] == 1 and not a["events"], "retried the silent seed")
    initial = [s["node_id"] for s in (a, b, c)]
    require(log.read_text().splitlines() == initial, "logged wrong targets or order")
    attempts = [{"node_id": a["node_id"], "error": "discovery timeout"}]
    for record, summary in ((left, b), (right, c)):
        match_peer(report, record, summary)
        require(summary["events"] == EXCHANGE and summary["received"] == 3, "missing geth exchange")
        attempts.append({"node_id": summary["node_id"], "sequence": summary["sequence"],
                         "records": 1, "packets": 1})
    require(report["discovery"] == {"succeeded": 2, "failed": 1, "attempts": attempts}
            and report["identities"] == 2 and report["peers"] == run(binary, cache)["peers"],
            "wrong ordered results or cached a failed seed")

    saved = cache / "peers.enr"
    snapshot = saved.read_bytes()
    with fixture(oracle, silent=True) as (first, x), fixture(oracle, silent=True) as (second, y):
        error = run(binary, cache, "--allow-loopback", "--timeout-ms", "500",
                    "--discover", first, "--discover", second, reject="all seeds silent")
    prefix = "beacon-peers all discovery seeds failed "
    require(error.startswith(prefix) and json.loads(error[len(prefix):]) ==
            [{"node_id": s["node_id"], "error": "discovery timeout"} for s in (x, y)]
            and x["received"] == y["received"] == 1 and saved.read_bytes() == snapshot,
            "lost failures or modified the previous cache")

    # Both replies authenticate but only the first would fit. Capacity
    # exhaustion must fail the import without committing either record.
    with fixture(oracle) as (first, x), fixture(oracle) as (second, y):
        error = run(binary, cache, *flags, "--capacity", "3", "--discover", first,
                    "--discover", second, reject="batch exceeds capacity")
    require("peer directory full" in error and x["events"] == y["events"] == EXCHANGE
            and saved.read_bytes() == snapshot, "published a partial batch on overflow")
    require(log.read_text().splitlines() == initial + [x["node_id"], y["node_id"]],
            "capacity failure lost attempted IDs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("oracle", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cache = work / "verified"
        peers = successful(args.binary, args.oracle, cache)
        refill(args.binary, args.oracle, work)
        policy(args.binary, args.oracle, work)
        timeout(args.binary, args.oracle, cache, peers)
        multiple(args.binary, args.oracle, work)
    print("Verified geth discv5 handshakes, PING/PONG, distance-zero FINDNODE/NODES, "
          "multi-seed deadlines, explicit loopback access and atomic cache updates")
