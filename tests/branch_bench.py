#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare two beacon-forks executables on the same saved, signed Orb events."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import tempfile
from time import monotonic

from branch_gossip import fork_digest, orb_singles, raw_snappy, topic
from branch_replay import ASSUME, fixture
from orbit import GENESIS, PAYLOADS, SLOTS, capture, require


def workload(cache, directory, case):
    config, genesis, blocks = capture(cache.resolve(), True)
    events, expected, _, commitments = fixture(cache.resolve(), blocks)
    counts = dict(blocks=len(SLOTS), envelopes=len(PAYLOADS), votes=0)
    if case == "singles":
        # Both blocks arrive on time. Queue the signed votes from the next
        # block in the capture. Withhold block 3 to expose their effect.
        initial = genesis.read_bytes()
        digest = fork_digest(initial[52:56], initial[8:40])
        name = topic(digest, "beacon_attestation_0")
        lines = []
        for slot in (1, 2):
            _, singles = orb_singles(initial, blocks[slot].read_bytes(), slot, expected[slot - 1]["head"])
            block, envelope, observe = events[3 * slot - 3:3 * slot]
            lines.extend((block, envelope))
            for index, value in singles.items():
                path = directory / f"{slot}-{index}.snappy"
                path.write_bytes(raw_snappy(value))
                lines.append(f"{slot} 1 gossip {name} {path}")
            lines.append(observe)
        events = [*lines, "3 2 observe"]
        require(len(events) == 458, "unexpected number of votes")
        counts = dict(blocks=2, envelopes=2, votes=451)
        expected = [*expected[:2], dict(expected[1], slot=3, index=1, verified=True)]

    log = directory / "events"
    log.write_text("\n".join(events) + "\n")
    tip = expected[-1]
    cmd = ["--config", config, "--genesis-state-root", GENESIS, "--events", log,
           "--target-block-root", tip["head"], "--target-state-root", tip["state"], *ASSUME, genesis]

    def check(data):
        lines = data.splitlines()
        require(len(lines) == len(expected), "missing observation")
        for line, target in zip(lines, expected):
            row = json.loads(line)
            at, safe = commitments[row["confirmed"]]
            require(target["finalized_epoch"] * 32 <= at <= target["head_slot"], "invalid confirmation")
            want = dict(target, confirmed=row["confirmed"], safe=safe, execution_mode="assumed",
                        availability="assumed")
            require(row == want and all(type(row[k]) is type(v) for k, v in want.items()),
                    f"unexpected observation {row}")
        require(at == (1 if case == "singles" else 190), "wrong terminal confirmation")

    return cmd, counts, check


def sample(binary, cmd):
    with tempfile.TemporaryFile() as output:
        start = monotonic()
        with subprocess.Popen([binary, *cmd], stdout=output) as child:
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, child.args)
        elapsed = monotonic() - start
        output.seek(0)
        scale = 1 if platform.system() == "Darwin" else 1024
        return output.read(), dict(seconds=elapsed, peak_bytes=usage.ru_maxrss * scale)


def run(args, directory):
    binaries = dict(before=args.before.resolve(), after=args.after.resolve())
    cmd, counts, check = workload(args.cache, directory, args.case)
    samples = {key: [] for key in binaries}
    expected = None
    for pair in range(args.pairs + 1):
        row = {}
        for key in list(binaries)[::1 if pair % 2 else -1]:
            data, values = sample(binaries[key], cmd)
            if expected is None:
                check(data)
                expected = data
                print(json.dumps(dict(case=args.case, platform=platform.platform(), **counts,
                                      observations=len(data.splitlines()), trace=sha256(data).hexdigest(),
                                      binaries={k: sha256(v.read_bytes()).hexdigest()
                                                for k, v in binaries.items()})), flush=True)
            require(data == expected, f"{key} observation mismatch in pair {pair}")
            if pair:
                samples[key].append(values)
                row[key] = values
        if pair:
            print(json.dumps(dict(pair=pair, **row)), flush=True)
    print(json.dumps({"medians": {k: {f: median(r[f] for r in rows) for f in rows[0]}
                                  for k, rows in samples.items()}}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("before", "after", "cache"):
        parser.add_argument(option, type=Path)
    parser.add_argument("--pairs", type=int, default=6)
    parser.add_argument("--case", choices=("blocks", "singles"), default="blocks")
    args = parser.parse_args()
    if args.pairs < 1 or platform.system() not in ("Darwin", "Linux"):
        parser.error("need a positive pair count on macOS or Linux")
    with tempfile.TemporaryDirectory() as directory:
        run(args, Path(directory))
