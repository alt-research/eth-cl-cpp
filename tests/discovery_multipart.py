#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise multipart discovery against geth's v5wire codec on IPv4 loopback."""
import argparse
from contextlib import contextmanager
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


@contextmanager
def fixture(oracle, mode):
    peer = subprocess.Popen([oracle, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        require(select.select([peer.stdout], [], [], 10)[0], f"{mode} oracle start timed out")
        yield json.loads(peer.stdout.readline(16384))
        peer.communicate(timeout=4)
        require(peer.returncode == 0, f"{mode} did not complete the geth exchange")
    finally:
        if peer.poll() is None:
            peer.kill()
        peer.wait(timeout=5)
        peer.stdin.close()
        peer.stdout.close()


def check(binary, oracle, work, mode, expected):
    cache = work / "cache"
    saved = cache / "peers.enr"
    base = [binary, "--cache", cache]
    with fixture(oracle, mode) as meta:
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
        if mode == "conflict":
            for other, reason in ((nodes[0], "identity"), (meta["alias"], "endpoint")):
                refused = subprocess.run([*base, "--discover", seed["ENR"], "--discover",
                                          other["ENR"], "--allow-loopback"], text=True,
                                         capture_output=True, timeout=5)
                require(refused.returncode == 1 and not refused.stdout and
                        f"duplicate discovery seed {reason}" in refused.stderr and
                        saved.read_bytes() == snapshot, f"accepted duplicate discovery seed {reason}")
        start = time.monotonic()
        result = subprocess.run([*base, "--discover", seed["ENR"], "--allow-loopback",
                                 "--distances", ",".join(map(str, requested)), "--timeout-ms", "1000"],
                                text=True, capture_output=True, timeout=6)
        elapsed = time.monotonic() - start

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


def multiple(binary, oracle, work):
    # The overflowing peer sends several valid packets before failing.
    # None of its prefix may survive, even between two valid replies.
    base = [binary, "--cache", work / "batch"]
    with fixture(oracle, "full") as first, fixture(oracle, "overflow") as bad, \
            fixture(oracle, "six") as last:
        known = work / "known.enr"
        known.write_text(first["records"][1]["ENR"] + "\n")
        args = [*base, known, "--capacity", "34", "--distances", "0,255,256",
                "--allow-loopback", "--timeout-ms", "3000"]
        for peer in (first, bad, last):
            args += ["--discover", peer["seed"]["ENR"]]
        report = json.loads(subprocess.check_output(args, timeout=6))
    expected = {row["ID"]: (row["ENR"], str(row["Sequence"]))
                for peer in (first, last) for row in peer["records"]}
    require(len(expected) == 34 and report["duplicates"] == 1 and report["replaced"] == 2
            and records(report) == expected, "published partial, stale or duplicate records")
    require(records(json.loads(subprocess.check_output(base, timeout=5))) == expected,
            "batch cache differs on reload")
    attempts = report["discovery"]
    require(attempts["succeeded"] == 2 and attempts["failed"] == 1 and
            [row["node_id"] for row in attempts["attempts"]] ==
            [peer["seed"]["ID"] for peer in (first, bad, last)] and
            attempts["attempts"][1]["error"] == ERRORS["overflow"],
            "wrong multipart batch diagnostics")


def traversal(binary, oracle, work):
    for mode in ("walk-two", "walk-three", "walk-stop", "walk-logged", "walk-stale", "walk-short"):
        base = [binary, "--cache", work / mode]
        log = work / (mode + ".log")
        previous = []
        with fixture(oracle, "walk-stop" if mode == "walk-logged" else mode) as meta:
            seed, alias, second, third, leaf = meta["records"]
            count = 2 if mode == "walk-two" else 3
            args = [*base, "--discover", seed["ENR"], "--allow-loopback", "--timeout-ms", "1000",
                    "--distances", "0,255,256", "--discovery-rounds", str(count), "--discovery-log", log]
            expected = [seed, alias, second]
            targets = [seed]
            if mode == "walk-logged":
                previous.append(second["ID"])
                log.write_text(second["ID"] + "\n")
            elif mode == "walk-stop":
                # A skipped ID remains a valid directory entry. The alias
                # shares the seed's socket and the cache-only third identity
                # was never returned in a complete reply.
                skip = work / "skip.txt"
                skip.write_text(second["ID"][2:] + "\n")
                cached = work / "cached.enr"
                cached.write_text(third["ENR"] + "\n")
                subprocess.check_output([*base, cached], timeout=5)
                args += ["--discovery-skip", skip]
                expected.append(third)
            elif mode == "walk-stale":
                # A stale relay authorizes neither the obsolete address
                # nor the newer endpoint supplied in a local file.
                known = work / "newer.enr"
                known.write_text(meta["newer"]["ENR"] + "\n")
                args.append(known)
                expected[-1] = meta["newer"]
            else:
                targets.append(second)
                if mode != "walk-short":
                    expected.append(third)
                if mode == "walk-three":
                    targets.append(third)
                    expected.append(leaf)
            report = json.loads(subprocess.check_output(args, timeout=6))
        info = report["discovery"]
        require(log.read_text().splitlines() == previous + [r["ID"] for r in targets],
                f"{mode} logged relays that were never queried or lost an attempt")
        failed = int(mode == "walk-short")
        require(info["succeeded"] == len(targets) - failed and info["failed"] == failed and
                info["rounds"] == len(targets) and
                [(r["round"], r["node_id"]) for r in info["attempts"]] ==
                [(i, target["ID"]) for i, target in enumerate(targets, 1)],
                f"{mode} followed a stale, skipped or repeated endpoint")
        if failed:
            require(info["attempts"][-1]["error"] == ERRORS["short"], "lost relay timeout")
        if mode == "walk-stale":
            require(report["stale"] == 1, "missing stale relay")
        found = {r["ID"]: (r["ENR"], str(r["Sequence"])) for r in expected}
        require(records(report) == found and
                records(json.loads(subprocess.check_output(base, timeout=5))) == found,
                f"{mode} missing signed results or retained a partial reply")

    # The seed fits but the second response exceeds capacity. No earlier
    # round can have published its intermediate snapshot.
    base = [binary, "--cache", work / "walk-overflow"]
    with fixture(oracle, "walk-two") as meta:
        seed = meta["seed"]["ENR"]
        known = work / "start.enr"
        known.write_text(seed + "\n")
        subprocess.check_output([*base, known], timeout=5)
        saved = base[-1] / "peers.enr"
        snapshot = saved.read_bytes()
        result = subprocess.run([*base, "--discover", seed, "--allow-loopback", "--capacity", "3",
                                 "--distances", "0,255,256", "--discovery-rounds", "2",
                                 "--discovery-log", work / "overflow.log"],
                                capture_output=True, text=True, timeout=6)
        require(result.returncode == 1 and not result.stdout and "peer directory full" in result.stderr
                and saved.read_bytes() == snapshot, "published incomplete discovery rounds")
        require((work / "overflow.log").read_text().splitlines() ==
                [meta["seed"]["ID"], meta["records"][2]["ID"]], "rolled back discovery log")


def custody(binary, oracle, work):
    from branch_gossip import fork_digest

    genesis = bytes(32)
    digest = fork_digest(bytes.fromhex("06000000"), genesis, 419072, 21)
    fork = digest + "07000000" + (505600).to_bytes(8, "little").hex()
    with fixture(oracle, "walk-custody-" + fork) as meta:
        seed, _, spare, _, _ = meta["records"]
        cache, log, source = work / "custody", work / "contacts", work / "inputs"
        base = [binary, "--cache", cache, "--role", "custody", "--epoch", "500000",
                "--genesis-root", "0x" + genesis.hex()]
        query = [*base, "--allow-loopback", "--discovery-log", log, "--discover-cache", "1",
                 "--discovery-rounds", "2", "--distances", "0,255,256", "--preserve-custody"]
        source.write_text(seed["ENR"] + "\n")
        subprocess.check_output([*base, source], timeout=5)
        reply = json.loads(subprocess.check_output(query, timeout=6))
        detailed = json.loads(subprocess.check_output([*base, "--custody-columns"], timeout=5))
        require(detailed["peers"][0].pop("custody_columns") == list(range(128))
                and detailed["peers"] == reply["peers"], "incorrect signed coverage")
        require(reply["discovery"]["rounds"] == 1 and log.read_text() == seed["ID"] + "\n"
                and [p["node_id"] for p in reply["peers"]] == [spare["ID"]],
                "dialed a newly announced custodian or lost its signed record")
        # The only unused endpoint in this separate cache is a custodian.
        query[2] = work / "protected"
        source.write_text(spare["ENR"] + "\n")
        subprocess.check_output([binary, "--cache", query[2], source], timeout=5)
        before = (query[2] / "peers.enr").read_bytes()
        refused = subprocess.run(query, capture_output=True, timeout=5)
        require(refused.returncode == 1 and b"no eligible cached discovery seeds" in refused.stderr
                and log.read_text() == seed["ID"] + "\n" and (query[2] / "peers.enr").read_bytes() == before,
                "spent a cached custodian or changed the exhausted cache")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("oracle", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        expected = {}
        for mode in ("complete", "relays", "full", "six", "singletons", *ERRORS, "conflict"):
            check(args.binary, args.oracle, Path(tmp), mode, expected)
        multiple(args.binary, args.oracle, Path(tmp))
        traversal(args.binary, args.oracle, Path(tmp))
        custody(args.binary, args.oracle, Path(tmp))
    print(f"Verified geth multipart NODES, {len(expected)} signed identities, self plus 16 neighbors, "
          f"bounded relay traversal, seed updates, conflict quarantine and {len(ERRORS)} rejections")
