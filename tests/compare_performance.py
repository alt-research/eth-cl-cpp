#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify signed replay records offline and print per-run comparisons as Markdown."""
from hashlib import sha256
import json
import math
from statistics import median

from compare_mainnet import LOG, check, verify_pairs

BEFORE = "071070c1a0675fb7adf77e184b7267c62a13b6dad2a570d4c8fbb2ec2fa0b530"
FIRST = "6d54f497156250a2d27120c2fb6bdb060eecb444fc66dc1ae253287ba60a4e14"
CPP = "a518c7fd2b5af07cdfea58ef87aa463ccdfb96aadf329d0931575a184dc41d1d"
MAINNET_DIGEST = "bd49a4e2181ed5cb7b0bb702ad1c312e79c454fa66c473d1f7b79a68333efccf"
ORB_DIGEST = "89d96db83af49ca7fab3c9015bca29daa254650ed57c5b27181c9aa898b76846"


def load(name, digest, blocks, pairs, threads=8):
    kind = "XMSS" if blocks == 32 else "BLS"
    path = LOG.with_name(f"{name}-{threads}cpu-x86_64.jsonl")
    config, rows = verify_pairs(path, digest, blocks, kind, pairs, threads)
    check(config["cpus"] == list(range(threads)), f"wrong CPU set for {name}")
    # Teku runs in Docker. Its launcher cannot supply JVM CPU or peak RSS.
    resources = "teku" not in config["binaries"]
    for row in rows:
        metrics = {"user_s", "system_s", "cpu_s", "peak_bytes"}
        if resources:
            check(all(math.isfinite(row[k]) and row[k] >= 0 for k in metrics)
                  and row["cpu_s"] > 0 and row["peak_bytes"] > 0, f"invalid metrics in {name}")
        else:
            check(not metrics.intersection(row), "unexpected Docker resource metrics")
    return config, rows


def repeat(baseline, name, build, pairs, digest, threads=8, reference="rattle"):
    config, rows = load(name, digest, baseline["blocks"], pairs, threads)
    # Keep the reference, config, endpoints, pre/post state hashes, envelopes,
    # thread count, affinity and substituted-signature evidence fixed.
    binaries = {"cpp": build, reference: BEFORE if reference == "previous_cpp" else baseline["binaries"][reference]}
    control = {**baseline["signature_control"], "outcomes": dict.fromkeys(binaries, "rejected")}
    check(config == dict(baseline, binaries=binaries, threads=threads, cpus=list(range(threads)),
                         signature_control=control), f"changed comparison inputs for {name}")
    return config, rows


def mainnet_inputs(config):
    keys = ("config", "blocks", "first", "last", "start", "expected", "threads", "cpus",
            "envelopes", "hegota_devnet_0")
    return {**{k: config[k] for k in keys}, "control": config["signature_control"]["sha256"]}


def paired_costs(name, digest, pairs, epoch=False):
    path = LOG.with_name(name + "-8cpu-x86_64.jsonl")
    raw = path.read_bytes()
    check(sha256(raw).hexdigest() == digest, f"changed record {name}")
    cfg, *rows, end = map(json.loads, raw.splitlines())
    if epoch:
        roots = rows.pop(0)
        check(roots == dict(state_root="0x49054f519329aa89cd115059987e77ce35634ba26dfc4fe45e51a229cebdc620",
                            block_root="0x92e3dd5c71fa5db0565a20d582883e13024a6da78bdeb5ee2807fbdb27a680cc"),
              "wrong synthetic epoch roots")
    keys = list(cfg["binaries"])
    check(len(rows) == pairs, f"wrong pair count for {name}")
    for i, row in enumerate(rows, 1):
        check(row["pair"] == i and list(row)[1:] == (keys if i % 2 else keys[::-1]),
              f"incorrect order in {name}")
    results = {}
    for metric in rows[0][keys[0]]:
        samples = [[r[b][metric] for r in rows] for b in keys]
        for b, values in zip(keys, samples):
            check(all(math.isfinite(x) and x > 0 for x in values)
                  and end["medians"][b][metric] == median(values), f"invalid {metric} in {name}")
        before, after = samples[::-1] if epoch else samples
        wins = sum(a < b for a, b in zip(after, before))
        results[metric] = f"{median(before):g} → {median(after):g} ({wins}/{pairs})"
    print(name, results)
    return cfg


def check_components(mainnet):
    candidate, rows = load("mainnet-key-cache-trial",
                           "a8b8fc1ca2c968c32e9231664488a2c024748c702dc2566e5174050277cb2ee7", 64, 4)
    check(mainnet_inputs(candidate) == mainnet_inputs(mainnet) and candidate["binaries"] == {
        "cpp": "ed1063ad138782397fc72985ed8c59489edff1158daf30d3e3406223fca8060f", "previous_cpp": CPP},
        "wrong inputs for key cache trial")
    print("Discarded key cache trial", table_row(candidate, rows))
    for name, build, digest in [
        ("mainnet-read-first", FIRST, "6f917a4750d11fdc909a10de037def84d0e6c73e673387c5ec89ee1d835d8e95"),
        ("mainnet-read", CPP, "9534c875a38b637e2d5423e78bdc6c7904a3f39d10acdc8e46f55fac01afe080"),
    ]:
        cfg = paired_costs(name, digest, 8, epoch=True)
        check(cfg == dict(platform=mainnet["platform"], threads=8, start=15982592, slot=15982624,
                          config=mainnet["config"], state=mainnet["start"],
                          binaries=dict(cpp=build, previous_cpp=BEFORE)), "changed checkpoint input")
    for case, digest in [
        ("blocks", "0c1cdee4cee67caf61126bd74401fdf581d1590df4fa60b7c39324e4169ee9df"),
        ("singles", "2394e8c92ea95076085b7942bf7dee17e87d64a6f8914dca9a98894373914fe6"),
    ]:
        cfg = paired_costs("branch-read-" + case, digest, 6)
        original = json.loads(LOG.with_name(f"branch-{case}-x86_64.jsonl").read_text().splitlines()[0])
        check(cfg == dict(original, binaries=dict(
            before="14d0f80ae8aa2e525dbe6faa33c0db1398f337289e702c599853914d62329cfb",
            after="c3738375d3874c97e7703f58fd3771d7c56d1cde09dafbe20d802ff7e5ceeb4a")), "changed Orb trace")
    cfg = paired_costs("branch-fulu-included",
                       "e54e0dda7c62b07e14a05ce931ce9dc7800e0ce9679b1b496116ad3367ee3793", 4)
    check(cfg["cpus"] == list(range(8)) and cfg["anchor_participants"] == [19953, 1224, 29]
          and cfg["trace"] == "87481ae433e6e60f96c82ad5e0d482698cc950cc14274588f368e165fc355db8",
          "changed Fulu vote workload")
    cfg = paired_costs("branch-fulu-two",
                       "d51eabf0673f7f7fb03f82735dbd564f34bd3598ad9db9b389b838676ed243b6", 5)
    check(cfg["cpus"] == list(range(8)) and
          [row["slot"] for row in cfg["observations"]] == [15982656, 15982657, 15982658] and
          cfg["trace"] == "198dac24982b4a047be30955cc68f604d247b5988b21a45569f776e927bfff0d",
          "changed two-block Fulu workload")


def table_row(config, rows):
    _, other = config["binaries"]
    n = config["blocks"]
    rounds = len(rows) // 2

    def samples(field):
        # verify_pairs checked alternating order and matching run numbers.
        return [[row[field] for row in rows if row["client"] == c] for c in ("cpp", other)]

    def wins(values):
        return f"{sum(a < b for a, b in zip(*values))}/{rounds}"

    times = samples("seconds")
    wall = list(map(median, times))
    fields = [f"{'Orb' if n == 32 else 'Mainnet'} {n}", str(config["threads"]), config["binaries"]["cpp"][:12], other,
              " / ".join(f"{s:.3f}" for s in wall),
              " / ".join(f"{min(t):.3f}–{max(t):.3f}" for t in times),
              " / ".join(f"{n / s:.3f}" for s in wall), f"{wall[1] / wall[0]:.3f}×", wins(times)]
    if "cpu_s" in rows[0]:
        cpu, rss = samples("cpu_s"), samples("peak_bytes")
        fields.extend([" / ".join(f"{median(c):.3f}" for c in cpu),
                       " / ".join(f"{median(c) * 1000 / n:.2f}" for c in cpu), wins(cpu),
                       " / ".join(f"{median(m) / 1e6:.2f}" for m in rss), wins(rss)])
    else:
        fields.extend(["—"] * 5)
    return "| " + " | ".join(fields) + " |"


def main():
    mainnet, _ = load("mainnet-committee-rattle-6pairs",
                      "55abdcdf918f05a2935f8a83f74cb7007db9f32f10a65433f59a4d0e5afaff14", 64, 6)
    orb, _ = load("orb-13441-13472-committee-rattle-8pairs",
                  "e886c9c49fc44e90c2b1b7f8e9261cdd23a2769534bd3eb52b0bfb9cdb556c01", 32, 8)
    prysm = load("mainnet-committee-prysm",
                 "01328248d98a2a486bedd3dd3db24f74b0b9d005492c5eb6b406555ca09f7fc4", 64, 4)
    teku = load("mainnet-15982656-teku",
                "15625b697caf073c6ac36016c3a332fdff9602f159526368f43449f87ced65a5", 64, 4)
    check(mainnet_inputs(mainnet) == mainnet_inputs(prysm[0]) == mainnet_inputs(teku[0]),
          "different mainnet inputs or control")
    print("Each row compares C++ / reference medians within that run. Throughput uses median wall time.")
    print("Wins count pairs with lower C++ cost. The wall range is the observed minimum to maximum.\n")
    print("| Chain and blocks | CPUs | C++ SHA-256 prefix | Reference | Wall s | Wall range s | Blocks/s | "
          "Relative throughput | Wall wins | CPU s | CPU ms/block | CPU wins | Peak MB | Memory wins |")
    print("| --- | ---: | --- | --- |" + " ---: |" * 10)
    comparisons = [
        repeat(mainnet, "mainnet-current-rattle", BEFORE, 4, MAINNET_DIGEST),
        repeat(orb, "orb-current-rattle", BEFORE, 8, ORB_DIGEST),
        repeat(mainnet, "mainnet-read-first-previous", FIRST, 4,
               "4434e9d00301b7c2134e252390c240a5b5fed1c99c3f2b26e9bb6879d2940902", reference="previous_cpp"),
        repeat(mainnet, "mainnet-read-first-rattle", FIRST, 6,
               "f415f70561f10689e1b3c6307e4f36fcf757691ce5b82012e252cf2e01ec3269"),
        repeat(orb, "orb-read-first-rattle", FIRST, 8,
               "fa57a387d105615cf541a456a760f73008f1b9d3050ffdd77a4192939750c889"),
        repeat(mainnet, "mainnet-read-rattle", CPP, 6,
               "332e094d31774e787294bf61601ed100d33a91f322171eb7625aa79fe4c5cc34"),
        repeat(mainnet, "mainnet-read-rattle", CPP, 2,
               "cdaad019791e6de69eeedf38867069aee80644f08ad7df2383199b438b6f495b", threads=1),
        repeat(orb, "orb-read-rattle", CPP, 8,
               "2eeb7b19b0f51455688a1c332106e441f6c5bcd2a0a3deed14e49edb67a1af73"),
        repeat(mainnet, "mainnet-read-previous", CPP, 4,
               "22e27f710606f53db391673021da7c40ae4afc830bb3992edb4335d6285c4c05", reference="previous_cpp"),
        repeat(prysm[0], "mainnet-read-prysm", CPP, 4,
               "1831b5235bee50c4b4841098fbffb9ca33f9d85573c22ae6811cb7e2437d22c4", reference="prysm"),
        repeat(teku[0], "mainnet-read-teku", CPP, 4,
               "d3580f1cc83a2f86d234abfad895ed51a3ce9cc169daf585b1907bcc6b798a68", reference="teku"),
        prysm, teku,
    ]
    for config, rows in comparisons:
        print(table_row(config, rows))
    print("\nC++ component medians before → after (pairs with lower cost)")
    check_components(mainnet)


if __name__ == "__main__":
    main()
