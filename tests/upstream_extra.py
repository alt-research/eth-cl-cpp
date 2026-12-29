#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay pinned Caplin, Prysm, Lodestar and Lighthouse validator shuffle tests."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
from itertools import product
from pathlib import Path
import re
import subprocess


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pinned(path, expected):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == expected, f"wrong upstream fixture {path}")
    return data.decode("utf8")


def numbers(text, sep=","):
    return [int(x) for x in text.split(sep)] if text else []


def vectors(refs):
    caplin = pinned(refs / "erigon/cl/utils/eth2shuffle/spec/tests.csv",
                    "ae68c6469179edbde3979e88b34989fb756cdd851af02a32cdbca6992265eadd")
    # Caplin and Prysm write input[i] to output[permuted(i)]. C++ reads
    # source[permuted(i)] at position i, so apply it to the expected output.
    for i, (seed, size, source, result) in enumerate(csv.reader(caplin.splitlines()), 1):
        before, after = numbers(source, ":"), numbers(result, ":")
        require(len(before) == len(after) == int(size), f"bad Caplin row {i}")
        group = "Caplin" if before else "Caplin-empty"
        yield group, i, seed, 90, after, before

    prysm = pinned(refs / "prysm/beacon-chain/core/helpers/shuffle_test.go",
                   "c30d609a179cb541841f4b884aa9d02cc0642fa8a674e5ef7258dca1b0a5a8b8")
    ok = prysm.split("func TestShuffleList_OK(")[1].split("\n}")[0]
    seeds = re.findall(r"seed(\d+) := \[32\]byte\{([^}]+)\}", ok)
    answers = re.findall(r"\[\]primitives.ValidatorIndex\{([^}]+)\}, list(\d+),", ok)
    require(len(answers) == len(seeds) == 2, "missing Prysm vectors")
    for (i, seed), (expected, j) in zip(seeds, answers):
        require(i == j, "wrong Prysm list number")
        key = bytes(numbers(seed)).ljust(32, b"\0")
        yield "Prysm", i, key.hex(), 90, numbers(expected), list(range(10))

    lodestar = pinned(refs / "lodestar/bindings/test/shuffle.test.ts",
                      "d69c3d6d499c72d3f74b6891a6cdc8b960c5b9a5b2808e48fde940bffa7b46df")
    forward = lodestar.split('it("should shuffle forwards and backwards correctly"')[1].split("});")[0]
    require(".fill(0)" in forward and "forwards = false" in forward, "unexpected Lodestar direction")
    rounds = int(re.search(r"rounds = (\d+);", forward)[1])
    original, answer, restored = re.findall(r"new Uint32Array\(\[([^\]]+)\]\)", forward)
    require(restored == original, "unexpected Lodestar round trip")
    yield "Lodestar", "fixed", bytes(32).hex(), rounds, numbers(original), numbers(answer)
    noop = lodestar.split('it("should do nothing"')[1].split("});")[0]
    answer, source = re.search(r"expected: new Uint32Array\(\[([^\]]+)\]\), "
                               r"input: new Uint32Array\(\[([^\]]+)\]\), rounds: 0", noop).groups()
    yield "Lodestar", "zero-round", bytes(32).hex(), 0, numbers(source), numbers(answer)

    lighthouse = pinned(refs / "lighthouse/consensus/swap_or_not_shuffle/src/shuffle_list.rs",
                        "971eda87b479bf459226adbc6c40360adff8c3c5bbbc3f7f66f0f60c0d58492d")
    reverse = lighthouse.split("fn reverse_matches_compute_shuffled_index()")[1].split("fn ")[0]
    sizes = numbers(re.search(r"for size in \[([^\]]+)\]", reverse)[1])
    rounds = numbers(re.search(r"for rounds in \[([^\]]+)\]", reverse)[1])
    seed_values = re.search(r"\[\[(\d+); 32\], \[(\d+); 32\], std::array::from_fn", lighthouse)
    keys = [bytes([int(x)]) * 32 for x in seed_values.groups()] + [bytes(range(32))]
    # These upstream tests compare two implementations, with no answer file.
    for i, (size, r, key) in enumerate(product(sizes, rounds, keys), 1):
        yield "Lighthouse", i, key.hex(), r, list(range(size)), None


def run(args):
    cases = list(vectors(args.refs))
    counts = Counter(row[0] for row in cases)
    require(counts == {"Caplin": 210, "Caplin-empty": 30, "Prysm": 2, "Lodestar": 2,
                       "Lighthouse": 60}, f"incomplete case inventory {counts}")
    inputs = []
    for group, i, seed, rounds, source, expected in cases:
        require(len(bytes.fromhex(seed)) == 32 and (expected is None or len(source) == len(expected)),
                f"invalid {group} vector {i}")
        inputs.append(" ".join(map(str, [seed, rounds, len(source), *source])))
    output = subprocess.check_output([args.binary], input="\n".join(inputs) + "\n",
                                     text=True, timeout=60).splitlines()
    require(len(output) == len(cases), "wrong number of C++ shuffle results")
    for (group, i, _, _, source, expected), row in zip(cases, output):
        size, *values = map(int, row.split())
        require(size == len(source) == len(values), f"wrong size in {group} vector {i}")
        if expected is None:
            require(sorted(values) == source, f"lost validator in {group} matrix entry {i}")
        else:
            require(values == expected, f"wrong permutation in {group} vector {i}")
    print("Shuffle outputs matched 210 Caplin, 2 Prysm and 2 Lodestar vectors.")
    print("Also passed 30 Caplin empty-list rows and 60 Lighthouse list/index comparisons.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("refs", type=Path)
    run(parser.parse_args())
