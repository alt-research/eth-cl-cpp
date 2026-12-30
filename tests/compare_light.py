#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check the recorded light-client results against the pinned Ethrex capture."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from ethrex_http import binary_reply
from ethrex_light import DIGESTS
from orbit import require

LOGS = Path(__file__).resolve().parents[1] / "docs/results"


def read(name, digest):
    raw = (LOGS / name).read_bytes()
    require(sha256(raw).hexdigest() == digest, f"changed record {name}")
    return raw


def decoding(name, digest, reference, size, expected):
    rows = list(map(json.loads, read(name, digest).splitlines()))
    times = {"before": [], "after": []}
    require(len(rows) == 16, "expected eight pairs")
    for i, row in enumerate(rows):
        pair, pos = divmod(i, 2)
        version = ("before", "after")[(pair + pos) % 2]
        require(row["version"] == version and row["pair"] == pair + 1, "wrong pair order")
        sample = row["result"]
        require(sample["digest"] == reference and sample["bytes_per_run"] == size, "wrong fixture")
        require(sample["runs"] == 250 and sample["warmups"] == 1, "wrong iteration count")
        parts = [sample[k + "_ns"] for k in ("bootstrap", "range", "finality", "optimistic")]
        require(min(parts) > 0 and sum(parts) == sample["elapsed_ns"], "invalid response timings")
        times[version].append(sum(parts) / sample["runs"] / 1e6)
    a, b = times.values()
    require([round(median(x), 3) for x in (a, b)] == expected, "wrong median")
    require(sum(x > y for x, y in zip(a, b)) == 7, "wrong win count")


def check_cache(binary):
    record = json.loads(read("sccache-gcp-x86_64.json",
                             "9f3c91d14ad4a190144a4934f12e2d88172da33960cffcbddefecd2d16df33c9"))
    samples = record["samples"]
    require([r["phase"] for r in samples] == ["cold", "warm", "repeat", "edit", "restore"],
            "missing compiler cache measurement")
    base = samples[0]["targets"]
    require(base["build/light"] == binary, "different light client build")
    for row, hits, misses in zip(samples, (0, 38, 38, 0, 1), (38, 0, 0, 1, 0)):
        delta = row["sccache_delta"]
        require(delta["Cache hits"] == hits and delta["Cache misses"] == misses and
                delta["Compile requests executed"] == hits + misses and
                delta["Cache read errors"] == delta["Cache write errors"] == 0, "bad cache counts")
        changes = {k for k in base if row["targets"][k] != base[k]}
        require(changes == ({"build/light"} if row["phase"] == "edit" else set()),
                "unexpected compiler cache output")
    require([round(samples[0]["elapsed_ns"] / s["elapsed_ns"]) for s in samples[1:3]] == [120, 122],
            "incorrect clean rebuild speedup")


def check(refs):
    root = refs / "ethrex/tooling/partial/testdata/sepolia"
    data = {}
    size = 0
    for name in ("bootstrap", "updates", "finality_update", "optimistic"):
        raw = (root / (name + ".json")).read_bytes()
        require(sha256(raw).hexdigest() == DIGESTS[name], "wrong Ethrex input")
        size += len(raw)
        data[name] = json.loads(raw)
    inputs = [data["bootstrap"], *data["updates"], data["finality_update"], data["optimistic"]]
    bodies = [binary_reply(w).body for w in inputs]
    reference = "0x" + sha256(b"".join(bodies)).hexdigest()
    decoding("ethrex-json-decode-x86_64.jsonl",
             "2a6d6e3d5b1883173ccacca7647371d6c6e76df47ed7f57385b70eeb0a353036",
             reference, size, [6.017, 4.741])
    decoding("ethrex-json-decode-repeat-x86_64.jsonl",
             "fea8d92f5acf0da018d78d358c10ccc43e3d946320e7df0bb604de5d45064189",
             reference, size, [2.876, 2.300])

    # HTTP serves only the second full update, wrapped in a one-element
    # JSON array or framed with an eight-byte length and four-byte context.
    compact = [json.dumps(w, separators=(",", ":")).encode()
               for w in (inputs[0], [inputs[2]], *inputs[3:])]
    lengths = {"json": list(map(len, compact)),
               "ssz": [len(bodies[0]), len(bodies[2]) + 12, *map(len, bodies[3:])]}
    live = json.loads(read("mainnet-light-poll-15984000.json",
                           "3ae782c83160a5ebbf48633e474143602008d9307d139fe1fe52581c333d2129"))
    rows = list(map(json.loads, read("ethrex-poll-x86_64.jsonl",
                                    "af4ec26df7f47450fc114aa96e1d0eec0f40b8ba34952dbe5a434bd21fcd4948").splitlines()))
    require([r["mode"] for r in rows] == ["json", "ssz"] and
            rows[0]["output_sha256"] == rows[1]["output_sha256"], "different polling outputs")
    for row in rows:
        require(row["polls"] == 8 and row["binary_sha256"] == live["binary_sha256"], "wrong build")
        sizes = lengths[row["mode"]]
        before = dict(requests=32, connections=8, body_bytes=8 * sum(sizes))
        after = dict(requests=18, connections=1, body_bytes=sum(sizes) + 7 * sum(sizes[-2:]))
        require(row["one_shot"] == before and row["session"] == after and
                row["saved"] == {k: before[k] - after[k] for k in before}, "wrong polling traffic")
    final = live["full_follower_finality"]
    slots = {final["slot"]}
    for mode in ("json", "ssz"):
        pairs = live["sessions"][mode]["pairs"]
        require(len(pairs) == live["rounds_per_session"] == 3, "incomplete public polling run")
        for pair in pairs:
            require(all(pair["finalized"][k] == final[k] for k in ("slot", "block_root")),
                    "different finalized checkpoint")
            slots.add(pair["optimistic"]["slot"])
    require(len(slots) == 7 and sorted(slots) == live["canonical_headers_rehashed"], "header mismatch")
    check_cache(live["binary_sha256"])
    print("Verified both decode series, HTTP traffic, public heads and compiler cache records")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("refs", type=Path)
    check(parser.parse_args().refs)
