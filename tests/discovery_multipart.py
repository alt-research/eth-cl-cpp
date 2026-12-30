#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise multipart discovery against geth's v5wire codec on IPv4 loopback."""
import argparse
import json
from pathlib import Path
import select
import subprocess
import tempfile
import time

ERRORS = {
    "overflow": "too many discovery results",
    "duplicate": "duplicate discovery identity",
    "total": "inconsistent NODES total",
    "stale-pong": "stale discovery PONG",
    "stale-self": "stale discovery record",
    "unsolicited": "unrequested NODES distance",
    "missing-self": "missing requested peer identity",
    "wrong-id": "wrong discovery request ID",
    "empty": "empty multipart NODES response",
    "short": "discovery timeout",
}


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def records(report):
    found = {row["node_id"]: (row["enr"], row["sequence"]) for row in report["peers"]}
    require(len(found) == len(report["peers"]) == report["identities"] and not report["quarantined"],
            "missing, duplicated or quarantined identity")
    return found


def check(binary, oracle, work, mode, expected):
    cache = work / "cache"
    saved = cache / "peers.enr"
    base = [binary, "--cache", cache]
    peer = subprocess.Popen([oracle, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        require(select.select([peer.stdout], [], [], 10)[0], f"{mode} oracle start timed out")
        meta = json.loads(peer.stdout.readline(16384))
        seed, nodes = meta["seed"], meta["records"]
        count = {"full": 17, "six": 17, "singletons": 17, "overflow": 18}.get(mode, 3)
        require(seed["ID"] == nodes[0]["ID"] and len(nodes) == count
                and len({row["ID"] for row in nodes}) == count, "wrong geth identity list")
        # Check geth's logarithmic distance calculation independently.
        distances = [(int(row["ID"], 16) ^ int(seed["ID"], 16)).bit_length() for row in nodes]
        require(len(set(distances)) == 3 and distances[0] == 0, "expected three distinct distances")
        if count > 3:
            requested = [0, 255, 256]
            require(sorted(set(distances)) == requested, "unexpected full-bucket distance")
        elif mode == "relays":
            requested = distances[1:]
        elif mode == "unsolicited":
            requested = distances[:2]
        else:
            requested = distances
        require(meta["distances"] == requested, "oracle distance mismatch")
        if mode == "complete":
            # The distance-zero response must update an already cached ENR.
            source = work / "seed.enr"
            source.write_text(seed["ENR"] + "\n")
            initial = json.loads(subprocess.check_output([*base, source], timeout=5))
            require(records(initial) == {seed["ID"]: (seed["ENR"], str(seed["Sequence"]))} and
                    nodes[0]["Sequence"] > seed["Sequence"], "missing seed upgrade")
        snapshot = saved.read_bytes()
        start = time.monotonic()
        result = subprocess.run([*base, "--discover", seed["ENR"], "--allow-loopback",
                                 "--distances", ",".join(map(str, requested)), "--timeout-ms", "1000"],
                                text=True, capture_output=True, timeout=6)
        elapsed = time.monotonic() - start
        peer.communicate(timeout=4)
        require(peer.returncode == 0, f"{mode} did not complete the geth exchange")
    finally:
        if peer.poll() is None:
            peer.kill()
        peer.wait(timeout=5)
        peer.stdin.close()
        peer.stdout.close()

    if mode in ERRORS:
        require(result.returncode == 1 and not result.stdout and
                result.stderr.strip() == "beacon-peers " + ERRORS[mode], f"unexpected {mode} result")
        require(saved.read_bytes() == snapshot, f"{mode} changed the previous cache")
        require(mode != "short" or elapsed >= 0.8, "incomplete reply ended before its deadline")
    elif mode == "conflict":
        require(result.returncode == 0 and seed["ENR"] != nodes[0]["ENR"] and
                seed["Sequence"] == nodes[0]["Sequence"], "unexpected conflict fixture")
        report = json.loads(result.stdout)
        require(report["conflicts"] == 1, "same-sequence conflict was lost")
        expected.update({row["ID"]: (row["ENR"], str(row["Sequence"])) for row in nodes[1:]})
        for view in (report, json.loads(subprocess.check_output(base, timeout=5))):
            found = {row["node_id"]: (row["enr"], row["sequence"]) for row in view["peers"]}
            require(found == expected and view["identities"] == len(expected) + 1 and
                    view["quarantined"] == 1, "conflicting endpoint was not quarantined")
        snapshot = saved.read_bytes()
        for witness in (seed, nodes[0]):
            require(witness["ENR"].encode() in snapshot.splitlines(), "missing conflict witness")
            refused = subprocess.run([*base, "--discover", witness["ENR"], "--allow-loopback"],
                                     text=True, capture_output=True, timeout=5)
            require(refused.returncode == 1 and "stale or conflicting discovery seed" in refused.stderr
                    and saved.read_bytes() == snapshot, "retried a quarantined seed")
        return
    else:
        require(result.returncode == 0, f"{mode} failed to import a valid multipart reply")
        report = json.loads(result.stdout)
        expected.update({row["ID"]: (row["ENR"], str(row["Sequence"])) for row in nodes})
        info = report["discovery"]
        require(info["node_id"] == seed["ID"] and info["sequence"] == str(nodes[0]["Sequence"])
                and info["packets"] == {"full": 4, "six": 6, "singletons": 17}.get(mode, 2)
                and info["records"] == len(nodes) - int(mode == "relays"),
                f"wrong {mode} sequence or counts")
        require(records(report) == expected and report["replaced"] == int(mode != "relays"),
                f"wrong {mode} records or update count")
    loaded = json.loads(subprocess.check_output(base, timeout=5))
    require(records(loaded) == expected, f"{mode} failed cache reload")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("oracle", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        expected = {}
        for mode in ("complete", "relays", "full", "six", "singletons", *ERRORS, "conflict"):
            check(args.binary, args.oracle, Path(tmp), mode, expected)
    print(f"Verified geth multipart NODES, {len(expected)} signed identities, self plus 16 neighbors, "
          f"seed updates, conflict quarantine and {len(ERRORS)} rejections")
