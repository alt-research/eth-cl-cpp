#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify the signed mainnet timing records and the CLI eligibility gate offline."""
import hashlib
import json
import math
from pathlib import Path
import runpy
import statistics

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/compare-mainnet.py"
LOG = ROOT / "docs/results/mainnet-15976033-x86_64.jsonl"
SYNC_CPP = "2ea604543611e23eea0a7d3743c3a913d0239ae4b67000167ee8d9b569c9efa9"
DENSE_CPP = "761d4e84c41305fd84d0a169d20be2a950e4c248ff1f64856c605c431bddfde9"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def verify_native_ranges():
    # Kind, missed slot, lists, cell proofs, native (peer, signature slot),
    # HTTP participants and attributed (peer index, blocks, columns).
    ranges = [
        ("split", None, 29, 16320, (1, 15986023), None, []),
        ("resume", 15985975, 26, 13824, None, 499, [(1, 31, 0), (2, 0, 1664)]),
        ("resume", 15985995, 28, 15104, None, 506, [(0, 31, 1792)]),
        ("native", None, 28, 14208, (0, 15986130), 501, [(5, 32, 1664), (7, 0, 128)]),
        ("automatic", None, 27, 15232, (2, 15986172), 508, [(3, 32, 1216), (4, 0, 512)]),
        ("rotation", 15986092, 29, 15488, (0, 15986192), 506, [(3, 31, 192), (4, 0, 1664)]),
        ("custody", 15986132, 24, 14976, (1, 15986219), 508, [(4, 31, 1536)]),
    ]
    previous = None
    for i, (kind, missed, lists, cells, native, http, roles) in enumerate(ranges):
        slot = 15985952 + 32 * i
        row = json.loads(LOG.with_name(f"mainnet-{slot}-{kind}.json").read_bytes())
        anchor, end, result, peers = (row[k] for k in ("anchor", "end", "result", "peer_order"))
        check(row["network"] == "mainnet" and anchor["slot"] == slot - 32 and end["slot"] == slot
              and (previous is None or previous == anchor), f"broken mainnet link at {slot}")
        previous = end
        check(all(result[k] == [str(end[k])] for k in ("slot", "state_root", "block_root"))
              and row["independent_http_follower_match"] is True and row["sigma_prime_ssz_match"] is True,
              f"unconfirmed checkpoint at {slot}")
        blocks = 31 if missed else 32
        check(row.get("missed", []) == ([missed] if missed else []) and row["engine_synced"] is False
              and result["blocks"] == [str(blocks), "envelopes", "0", "engine", "unchecked"],
              f"incorrect block coverage at {slot}")
        indices = range(64)
        if kind == "custody":
            node = int(row["selected_node_id"], 16)
            check(row["selected_custody_groups"] == 79, "wrong custody count")
            groups = set()
            while len(groups) < 79:
                digest = hashlib.sha256(node.to_bytes(32, "little")).digest()
                groups.add(int.from_bytes(digest[:8], "little") % 128)
                node = (node + 1) % (1 << 256)
            indices = sorted(groups)[:64]
        check((row["lists"], row["columns_per_list"], row["cell_proofs"]) == (lists, 64, cells)
              and result["custody_indices"] == [",".join(map(str, indices))]
              and int(result["verified_columns"][0]) == 64 * lists, f"wrong columns at {slot}")
        target = [str(slot), end["block_root"], "signature_slot"]
        if native:
            index, signature = native
            check(row["proof_candidates"] == 3 and result["libp2p_finality_peer"] == [peers[index]]
                  and result["verified_finality"] == target + [str(signature), "participants", "508"],
                  f"incorrect native proof at {slot}")
        else:
            check("verified_finality" not in result and "libp2p_finality_peer" not in result,
                  "HTTP target counted as native proof")
        if http:
            proof = row["independent_http_proof" if native else "target_proof"].split()
            check(proof == ["verified_finality", *target, str(slot + 65), "participants", str(http)],
                  f"incorrect HTTP proof at {slot}")
        selected = roles[-1][0] if roles else 4
        check(len(set(peers)) == len(peers) and result["libp2p_peer"] == [peers[selected]]
              and result["status_requests"][1:] == ["selected_peer", str(selected)], "wrong final peer")
        if roles:
            providers = {peers[j]: dict(index=j, blocks=b, columns=c) for j, b, c in roles}
            check(row["providers"] == providers and sum(b for _, b, _ in roles) == blocks
                  and sum(c for _, _, c in roles) == lists * 64, f"wrong peer contributions at {slot}")
        else:
            # This older log records a block provider and a replacement, but no column split.
            check(row["initial_block_peer"] == peers[3] and "providers" not in row, "wrong split roles")
        if kind in ("automatic", "rotation", "custody"):
            before = {"automatic": 650, "rotation": 757, "custody": 870}[kind]
            check(row["automatic_cache_selection"] is True and len(peers) == 8
                  and (row["excluded_before"], row["reserved_after"]) == (before, before + 8)
                  and row["initial_log_sha256"] != row["reserved_log_sha256"], "wrong reservation log")
        if kind == "rotation":
            check(len(set(row["prior_reserved_ids"])) == len(row["prior_reserved_ids"]) == 8 and
                  [e.split()[:2] for e in row["previous_batch_failures"][:3]] ==
                  [["rejected_peer", str(j)] for j in range(3)], "missing exhausted proof batch")
    print("Seven linked mainnet ranges checked, 220 blocks, 12,224 columns and 105,152 cell proofs")


def verify_restart_replay():
    """Check the linked signed ranges across two native restarts."""
    raw = LOG.with_name("mainnet-16000064.sha256").read_bytes()
    check(hashlib.sha256(raw).hexdigest() ==
          "bf9e49b35afa289e950deb67a480b43d163a574ed77bb306d9b81b1f5c7ce57f",
          "changed signed block manifest")
    suffix = LOG.with_name("mainnet-16000192.sha256").read_bytes()
    check(hashlib.sha256(suffix).hexdigest() ==
          "1a6eef5e947cd3abca959c54df8599639d145c56dae5a83963bfc3f7b0b78779",
          "changed signed block manifest after second restart")
    files = [line.split()[1] for line in (raw + suffix).decode().splitlines()]
    check(files == [f"{i:020}.ssz" for i in range(15999873, 16000193)
                    if i not in (15999887, 15999934, 16000042)], "wrong missing slots")
    anchor = "15b335e2d93cbd41224500c545d4ec948470ce34cb86a00759ef6bb11eca70d1"
    for end, inputs, digest, expected in (
        (15999936, files[:62], "4c0d57828bfba249c795aa641df76aa36428e63754365e4bc48a0891e6775f24",
         "4a38acd8ba6038759bb93de3edacf21917c2541745a2724881c2147dee5ac671"),
        (16000064, files[62:189], "d3c9a518cb3766ecd0c6ebd13ff3964a98ea60b2f1616dc5bf1c7c1b154ded6f",
         "2a9ec58c37fe26d72fe4ba129bcc3a719e0316d5133c24e0c0fa8a9536e3f813"),
        (16000192, files[189:], "4c435d73b0b9149964b6fe5c9e5b5c1de548646402c87e4d3c29e6c714a8bcb1",
         "4b9f18884ffb0488d7bfd09b2b0f248aae19d6c1c10eadc649b5119e5f9be593"),
    ):
        cfg, rows = verify_pairs(LOG.with_name(f"mainnet-{end}-rattle.jsonl"), digest, len(inputs), "BLS", 4)
        check(cfg["start"] == anchor and cfg["expected"] == expected and
              cfg["first"] == inputs[0] and cfg["last"] == inputs[-1], "disconnected restart replay")
        check(cfg["cpus"] == list(range(8)) and not cfg["envelopes"] and not cfg["hegota_devnet_0"]
              and cfg["config"] == "018d5589e77de9732a03aa82f52ad8a62d19032c4cc7e134fc28b2cd604f3ed5"
              and cfg["binaries"] == {
                  "cpp": "3da26335a0356a667656ac2bb7fee117f09ac7cf2ba425192568ef66fcaefdc2",
                  "rattle": "e249c9a80c130dd0797d652015dcf20c916890060b0df66215315ba6f4e3967c",
              }, "changed restart comparison")
        check(all(r["cpu_s"] > 0 and r["peak_bytes"] > 0 for r in rows), "missing resource measurements")
        anchor = expected
    current, _ = verify_pairs(LOG.with_name("mainnet-16000192-sync-rattle.jsonl"),
                              "f5e1a5ff95dd88a9d8a67f8851a40ac821ea5e66991529fa95a4db80bb51440d",
                              128, "BLS", 4)
    check(current == {**cfg, "binaries": {**cfg["binaries"], "cpp": SYNC_CPP}},
          "changed Rattle reference, control or restart inputs")
    trial = {"cpp": "1a677c977ca90b399a848b3446ae761e09e9c13f0357280a9ab5e26590efb94a",
             "previous_cpp": SYNC_CPP}
    control = {**cfg["signature_control"], "outcomes": dict.fromkeys(trial, "rejected")}
    for count, rounds, digest, post in (
        (2, 4, "07897eeee972d0333cd6a1fcd2e92c938d1b5fcd9cf0f1a0ee0c6aa6bbcc0cdb",
         "c9d1203fe315579c767e2eb3cfee35505e357ea2d6a59060490a48ea776305cc"),
        (128, 4, "b483cbdcecb1aa9bd36a532a24c963911e249804eee8e653b75e746cf04c29a0", anchor),
    ):
        path = LOG.with_name(f"mainnet-{16000064 + count}-committee-lookup.jsonl")
        observed, _ = verify_pairs(path, digest, count, "BLS", rounds)
        check(observed == {**cfg, "blocks": count, "last": inputs[count - 1], "expected": post,
                           "binaries": trial, "signature_control": control},
              "changed committee lookup inputs or control")
        dense = ("bcf7fc1daef2540611e131ff13860444bba2adff791080d89e9511a732dc407c" if count == 2
                 else "68a2c6480e38234a7ec5dd6bf57154bab6b50328a67ef36d82b7ae24def70063")
        path = LOG.with_name(f"mainnet-{16000064 + count}-dense.jsonl")
        updated, _ = verify_pairs(path, dense, count, "BLS", 6)
        check(updated == {**observed, "binaries": {**trial, "cpp": DENSE_CPP}},
              "changed dense attester inputs or control")
    verify_attester_lookup()
    verify_candidate_ranges(cfg)
    verify_signed_restart(cfg)
    verify_attested_rounds()
    print("Verified 317 signed block digests, three connected replay inputs and committee lookup trials")


def verify_attester_lookup():
    raw = LOG.with_name("mainnet-16000095-attesters.jsonl").read_bytes()
    check(hashlib.sha256(raw).hexdigest() ==
          "5503df3ce731346c25401474c756a3a19185c917cdadd7c5917010cc3490620e",
          "changed attester benchmark")
    cfg, *rows, summary = map(json.loads, raw.splitlines())
    check((cfg["slot"], cfg["end"], cfg["votes"], cfg["members"], len(rows)) ==
          (16000064, 16000095, 87, 664715, 12), "wrong attester workload")
    times = {"trial": [], "baseline": []}
    for i, row in enumerate(rows):
        name = "trial" if i % 4 in (0, 3) else "baseline"
        check(row["pair"] == i // 2 + 1 and row["version"] == name and row["seconds"] > 0,
              "wrong attester pair")
        times[name].append(row["seconds"])
    check(all(summary[k] == statistics.median(v) for k, v in times.items()) and
          summary["wins"] == sum(a < b for a, b in zip(times["trial"], times["baseline"])),
          "wrong attester summary")


def verify_candidate_ranges(previous):
    for first, last, missed, digest, columns in (
        (16000193, 16000512, {16000267, 16000416, 16000484},
         "378e764c611a14c993ca21bc79ad7ab73b6bab62849bcfdeb6682704a9f2ac7b", 17216),
        (16000513, 16000625, {16000539, 16000613},
         "905670e4b37f2e2979c9af7766addaae11a6b7f20195d7d5fb09ae890635305d", 5824),
    ):
        raw = LOG.with_name(f"mainnet-{last}.sha256").read_bytes()
        files = [line.split()[1] for line in raw.decode().splitlines()]
        check(hashlib.sha256(raw).hexdigest() == digest and
              files == [f"{i:020}.ssz" for i in range(first, last + 1) if i not in missed],
              "changed signed range")
        lines = LOG.with_name(f"mainnet-{last}-native.txt").read_text().splitlines()
        providers = [line.split() for line in lines if line.startswith("range_provider ")]
        check(f"slot {last}" in lines and f"blocks {len(files)} envelopes 0 engine unchecked" in lines
              and sum(int(p[3]) for p in providers) == len(files)
              and sum(int(p[5]) for p in providers) == columns, "wrong native provider totals")
        if last == 16000512:
            replay, _ = verify_pairs(LOG.with_name("mainnet-16000512-rattle.jsonl"),
                                     "8a7f5c9a615db9730a278ad1da9745ed9e5e719c0854ecd2b0166903dfb2d935",
                                     len(files), "BLS", 4)
            check(replay == {
                **previous, "start": previous["expected"], "blocks": len(files),
                "first": files[0], "last": files[-1],
                "expected": "01bdd6e7197d0549daaa989ac3c9fd107c4dae44d88f4dde364b9cca1e95d607",
                "binaries": {**previous["binaries"], "cpp": DENSE_CPP},
                "signature_control": {
                    **previous["signature_control"],
                    "sha256": "593dc88397c82fc6b65ef18fee752200496f8d69a2f12bb45e8cff07c16fe36b",
                },
            }, "different native replay inputs, Rattle build or control")
        else:
            check("attested_head 16000625 0xbf7a320fa0e6dea6635ecc3242cbace767a35871eb5fa5f79639c7a485e0605f"
                  " unfinalized" in lines and any(l.startswith("verified_finality 16000544 ") for l in lines),
                  "candidate and finalized checkpoint must remain distinct")
    print("Verified native records for 317 finalized blocks and 111 blocks to a signed candidate")


def verify_signed_restart(previous):
    seen = {}
    for first, final, tip, columns, digest in (
        (16000513, 16000640, 16000730, 11264,
         "22668f3df14d150a2274840ac83bb136b3d0d2e999eaae33ede41bbcb3647417"),
        (16000641, 16000672, 16000759, 6272,
         "625dd7b834814f9b344dbbb7775bf1f658799fb5c5dccb655cd27ae3aff3305d"),
        (16000673, 16000800, 16000884, 11264,
         "bd8f49e5e082412b04c838614ce8310cdac3dfcc3f94165a2695415d54fe6416"),
    ):
        raw = LOG.with_name(f"mainnet-{tip}.sha256").read_bytes()
        check(hashlib.sha256(raw).hexdigest() == digest, "changed restart manifest")
        files = {name: h for h, name in map(bytes.split, raw.splitlines())}
        check(list(files) == [f"{i:020}.ssz".encode() for i in range(first, tip + 1)
                              if i not in (16000539, 16000613)], "wrong restart slots")
        check(all(seen[k] == files[k] for k in seen.keys() & files.keys()), "different overlap")
        seen.update(files)
        lines = LOG.with_name(f"mainnet-{tip}-native.txt").read_text().splitlines()
        headers = json.loads(LOG.with_name(f"mainnet-{tip}-headers.json").read_bytes())["headers"]
        _, block, state, finalized = headers[str(final)]
        _, head, post, candidate_final = headers[str(tip)]
        check(finalized and not candidate_final and headers["head"][0] >= tip and
              f"verified_finality {final} {block} signature_slot {tip + 1} participants 511" in lines and
              f"finalized_state_root {state}" in lines and f"attested_head {tip} {head} unfinalized" in lines
              and f"slot {tip}" in lines and f"block_root {head}" in lines and f"state_root {post}" in lines,
              "wrong checkpoint or candidate")
        providers = [line.split() for line in lines if line.startswith("range_provider ")]
        check(f"blocks {len(files)} envelopes 0 engine unchecked" in lines and
              sum(int(p[3]) for p in providers) == len(files) and
              sum(int(p[5]) for p in providers) == columns and
              any(line.startswith(f"verified_columns {columns} ") for line in lines),
              "wrong restart totals")
    check(len(seen) == 370, "wrong unique block count")
    combined = b"".join(seen[k] + b"  " + k + b"\n" for k in sorted(seen))
    check(hashlib.sha256(combined).hexdigest() ==
          "31af5544c8836b51aa26d567326c5e05c340007a521cdea983f9693897b894eb",
          "different combined replay archive")
    verify_custody_restart(seen)
    observed = json.loads(LOG.with_name("mainnet-16000884-finalized.json").read_bytes())["headers"]
    for slot in ("16000800", "16000884"):
        check(observed[slot] == [*headers[slot][:3], True] and observed["finalized"][0] >= int(slot),
              "signed restart no longer matches finalized roots")
    replay, _ = verify_pairs(LOG.with_name("mainnet-16000759-rattle.jsonl"),
                             "cc5288879f7317f6f163053323b2c61198a0f0b6e2859d6d8bd2abd2c20ec13e",
                             119, "BLS", 4)
    check(replay == {
        **previous, "blocks": 119, "first": "00000000000016000641.ssz", "last": "00000000000016000759.ssz",
        "start": "f10f86c95aefa80e4eec2f84eca11ff5810d6d5c67b611d361d749030293980a",
        "expected": "fb51b48c2ce6377aba9065e8d0e33f6ad8c0fdc08c903ae135cd42526bf66b61",
        "binaries": {**previous["binaries"],
                     "cpp": "373af1dcb6951726a94faf0c8258298b6d4d0e818c0014bba278a532d0850b6d"},
        "signature_control": {**previous["signature_control"],
                              "sha256": "e22a9b2c949bffc3c9afbf382f4b7b97999b6aa43f0fd2e4d31d6330f62ed8c9"},
    }, "different signed restart timing inputs")
    first_range = {
        "first": "00000000000016000513.ssz",
        "start": "01bdd6e7197d0549daaa989ac3c9fd107c4dae44d88f4dde364b9cca1e95d607",
        "signature_control": {**replay["signature_control"],
                              "sha256": "0a655cf52faf25bbdbdb14d4de81f7a2b6d7a30e67d1fec4a953c92fe7b85e3f"},
    }
    for workers, suffix, digest in (
        (8, "", "165c7cbdac380603fc8bad6d1fedda0c54e182f30a1f7fa0c66c468cc1184b96"),
        (4, "4", "f255d9679d1450ac1449465ff05e3f4d0de9a8e0c99fb886e3c35236622ec406"),
    ):
        config, _ = verify_pairs(LOG.with_name(f"mainnet-16000730-rattle{suffix}.jsonl"),
                                 digest, 216, "BLS", 4, threads=workers)
        check(config == {
            **replay, **first_range, "threads": workers, "cpus": list(range(workers)), "blocks": 216,
            "last": "00000000000016000730.ssz",
            "expected": "2571140571297b713d689d3c37a1a5595d134170ec0bc40624cc8c8ecbc2360b",
        }, "different thread scaling inputs or clients")
    next_replay, _ = verify_pairs(LOG.with_name("mainnet-16000884-rattle.jsonl"),
                                  "0c1023eca170661e4228d1a573d59eddd214880257aa0c55947650a3de1f2215",
                                  212, "BLS", 4)
    check(next_replay == {
        **replay, "blocks": 212, "first": "00000000000016000673.ssz", "last": "00000000000016000884.ssz",
        "start": "c446d77992a12ca95b04922349f65badf5168f997e4ae3e85013a0ff2247c790",
        "expected": "e02b7db5931c94c239515f58cf9c90d492189043de7681c481a85be89fa8c397",
        "signature_control": {**replay["signature_control"],
                              "sha256": "1ac605c6b2fbbc6e645da683ea894e88df62ea237ac5a7c491e6439e5404a363"},
    }, "different second restart inputs or clients")
    joined, _ = verify_pairs(LOG.with_name("mainnet-16000884-combined.jsonl"),
                             "824cb249586c9dc56b47a553a462549a8c17efc0b5141e227edb28603f3e08f0",
                             len(seen), "BLS", 4)
    check(joined == {**next_replay, **first_range, "blocks": len(seen)},
          "combined replay changed inputs, control or output")
    verify_signer_cache(joined)
    raw = LOG.with_name("mainnet-15999776-stream.jsonl").read_bytes()
    check(hashlib.sha256(raw).hexdigest() == "eaa69da43a547584ecf88faeb2516551e57c1c15b9343568268d1b392bd0f96c",
          "changed requester benchmark")
    config, *rows = map(json.loads, raw.splitlines())
    check((config["start"], config["end"], config["blocks"], config["threads"], len(rows)) ==
          (15999744, 15999776, 32, 8, 8), "different requester benchmark")
    for i, row in enumerate(rows):
        expected = "baseline" if i % 4 in (0, 3) else "candidate"
        check(row["pair"] == i // 2 + 1 and row["requester"] == expected and row["exact"] and
              min(row[k] for k in ("wall_s", "user_s", "system_s", "max_rss_kib")) > 0,
              "bad requester timing or post-state")
    print("Verified signed restart overlap, three public header comparisons and requester pairs")


def verify_signer_cache(joined):
    short, _ = verify_pairs(LOG.with_name("mainnet-15999488-rattle.jsonl"),
                            "5d6f8f1a6f76aa66edf9756f85e0ea07b54262443c79b13cb09d3eecd93202e6",
                            32, "BLS", 4)
    half = "1c7ee07d94d628b4ab423be1d38be9c830056805cea3adbca6f34c6659c4bdf8"
    for base, previous, rattle in (
            (short, "fa9df947907ef9c7f57493be083bab7041a28ba27bddd4c6b968bfc5272a9fed",
             "f1de7464039bd0df364b2da4910713075473e9de803a629353dea879b2da2754"),
            (joined, "5ffcde6bd2394b6f6d205340b7630a6d0467aab2d76c40a3e27433a7ce1ac990",
             "03e8b531d29dd79be57030189b9bafea109a6abacb82354061ffb3f020cf0e97")):
        prefix = f'mainnet-{int(Path(base["last"]).stem)}-half-key'
        for label, suffix, digest, key in (("previous_cpp", "", previous, "cpp"),
                                           ("rattle", "-rattle", rattle, "rattle")):
            cfg, _ = verify_pairs(LOG.with_name(prefix + suffix + ".jsonl"), digest, base["blocks"], "BLS", 4)
            check(cfg == {
                **base, "binaries": {"cpp": half, label: joined["binaries"][key]},
                "signature_control": {**base["signature_control"],
                                      "outcomes": {"cpp": "rejected", label: "rejected"}},
            }, "different signer cache inputs, binaries or control")
    print("Verified 32 paired signer cache outputs against previous C++ and Rattle")
    for trial, binary, digest in (
            ("preload", "4154440d06fed11eae1567ae2ba054f49b78a7b6c24c540e3b618b521e16d1b7",
             "bd6598cf90b524e8da0bc8a9e6d61b72d6e6d9160051b9cc21abf43c2e9a17bf"),
            ("partial", "f630964c88e1f9d482eca95f024320fca2b981ef6fc0714de1635c988ad70e82",
             "42eaa2b0738db6aabf87473e0937abff513d767841d1e9b6a910617cf0c9e6d5")):
        cfg, _ = verify_pairs(LOG.with_name(f"mainnet-15999488-{trial}.jsonl"), digest, 32, "BLS", 4)
        check(cfg == {
            **short, "binaries": {"cpp": binary, "previous_cpp": half},
            "signature_control": {**short["signature_control"],
                                  "outcomes": {"cpp": "rejected", "previous_cpp": "rejected"}},
        }, "cold key trial changed workload or baseline")
    cfg, _ = verify_pairs(LOG.with_name("mainnet-16001507-rattle.jsonl"),
                          "af7d6d51fd1408de5648c8c7fc113c5a4fa93ac213558afe056e15bbaa0222d3", 161, "BLS", 4)
    check(cfg == {
        **joined, "binaries": {**joined["binaries"], "cpp": half}, "blocks": 161,
        "first": "00000000000016001345.ssz", "last": "00000000000016001507.ssz",
        "start": "a9477e8af71f5ce9660f33a21badccb833268d5ee81545245eb92cefd8471dfa",
        "expected": "cb491aa491320acdc0d969e6d8e2ed33906d542a970bd77a2f342ab7c99a9319",
        "signature_control": {**joined["signature_control"],
                              "sha256": "305aafd281b08aa9d11e916439636e8910b7b172f7eae4649a6c5b07f673d9db"},
    }, "different signed restart benchmark")
    second, _ = verify_pairs(LOG.with_name("mainnet-16001666-rattle.jsonl"),
                             "46ab4c0b43c088689bc77ca13093b60f64d0c6f2fbf26ce68a1f58a39192743d",
                             193, "BLS", 4)
    check(second == {
        **cfg, "blocks": 193, "first": "00000000000016001473.ssz", "last": "00000000000016001666.ssz",
        "start": "9749ee0c6d0c8714beb6e44848da91c00fb250ee6ab51b5c69867a0a386a498e",
        "expected": "ebad22e61b8504fa112db7dc58fb8edf68db08d4dd70bd88df63cd034ae7a948",
        "signature_control": {**cfg["signature_control"],
                              "sha256": "9cb3b99fe162c4d7707cf9dacf5905cd334b7ab26abbace880b432c563d5266f"},
    }, "different second signed restart benchmark")
    third, _ = verify_pairs(LOG.with_name("mainnet-16001827-rattle.jsonl"),
                            "faccf3c1a7c008ca9a135c6669d25eabbae0a81062c3db121591fd47960a65f2",
                            99, "BLS", 4)
    check(third == {
        **cfg, "blocks": 99, "first": "00000000000016001729.ssz", "last": "00000000000016001827.ssz",
        "binaries": {**cfg["binaries"], "cpp": "8d3e2f6f6ef870de183694a9d488b2b15b0271d40877be20d73ec324dfcf1987"},
        "start": "121478b288f4b13af2ec6900e2c6a082a217ae9332b13c9073e727f0be5b86cf",
        "expected": "3bf3d7ce5bb6c59af38f7d563b331a1d4b08c299eb3ad9da36d1fbc43914c57e",
        "signature_control": {**cfg["signature_control"],
                              "sha256": "988a0e13edab918549ab98dea20b3a1687611e8d891e10c3500baaf1b7993c09"},
    }, "different shared-page build or signed restart inputs")
    for name, binary, digest in (
            ("prysm", "d232a6b6f3367f4ddf5fd6b5746da53dec549e452d175a07cdccd4c6f7f81834",
             "9e5e4eb4934ed5f21466626c69a708d94097f79f8980930f966e1267f964e8db"),
            ("rattle", third["binaries"]["rattle"],
             "09c60e5a390567d6f51e13ab901d831d698b50ad0dfa99233fae7e3b1af075f0")):
        trial, _ = verify_pairs(LOG.with_name(f"mainnet-16001827-index-{name}.jsonl"), digest, 99, "BLS", 4)
        check(trial == {
            **third,
            "binaries": {"cpp": "be5a9bdd8ad5a7e3aa136a8bdbe000788bb0e7c6792628ed9dd3414e74144ac9",
                         name: binary},
            "signature_control": {**third["signature_control"], "outcomes": {"cpp": "rejected", name: "rejected"}},
        }, "changed 99-block replay inputs or build")
    for name, binary, digest in (
            ("previous_cpp", "1c85f6965ac4d335d6005eebf88ee3c0d4be3f9d232fc7b0edc339427c19a844",
             "876283db5199cb5c524260c992e07d2f2821c3fe3d04af2806945524f22dca4c"),
            ("rattle", third["binaries"]["rattle"],
             "7589498ca1abe3f1c3c249e95d08440b2797914c07ae0d8dc84ab43560206a90")):
        trial, _ = verify_pairs(LOG.with_name(f"mainnet-16001988-header-{name}.jsonl"),
                                digest, 100, "BLS", 4)
        check(trial == {
            **third, "blocks": 100, "first": "00000000000016001889.ssz", "last": "00000000000016001988.ssz",
            "start": "5746886d2b8f8abfc3f91ad12e2e11b37d8acf07849bda0d9cec631288bef6d1",
            "expected": "8b49c190607965dd59e43ffd4bea517d62ba6a1b15d2bd94df135ee547446d56",
            "binaries": {"cpp": "eb5bf3a7657878b391119bf44d9777b0112f0d60cc0aa244290f3c1e3d74e665",
                         name: binary},
            "signature_control": {"kind": "BLS", "outcomes": {"cpp": "rejected", name: "rejected"},
                                  "sha256": "445c9e0de7a7b64669b27a1d1043d6b2bbe23e153f98f667344d4aa552aae8d8"},
        }, "changed payload header comparison inputs or build")
    for name, binary, digest in (
            ("previous_cpp", "da6ab9384323fe91e72024991825af1783041517ccc7ab53f57fbb141ab36d4f",
             "25c763139194d67b53e2e925e1e2b1d8bfbf5b4fb473027d9c0b66d62d755b24"),
            ("rattle", third["binaries"]["rattle"],
             "5b2d89d963e03a0173ea836ce054e992c2ded605e4f00349064c8e5ea50e1b18")):
        trial, _ = verify_pairs(LOG.with_name(f"mainnet-16002171-byte-{name}.jsonl"),
                                digest, 250, "BLS", 4)
        check(trial == {
            **third, "blocks": 250, "first": "00000000000016001921.ssz", "last": "00000000000016002171.ssz",
            "start": "1baa286c0814dc499db89013311ee46e8484f525bd36f53a085bcee440264ce5",
            "expected": "8e23715f4041a7ac5c673b57e1f001cbee1f2403bc9fb9f36471f9a597d57306",
            "binaries": {"cpp": "a6f1a09462684e929b14823be9843aa025b49516347af6e2e692118bfa06d903",
                         name: binary},
            "signature_control": {"kind": "BLS", "outcomes": {"cpp": "rejected", name: "rejected"},
                                  "sha256": "466aeab6d975b3c8e83ebf6b69ebc4cbf18efa8aad802136cc79292581efa5fc"},
        }, "changed cold replay after shuffle optimization")
        if name == "rattle":
            single, _ = verify_pairs(LOG.with_name("mainnet-16002171-byte-1cpu-rattle.jsonl"),
                                     "70399eaec54dfbfc0f1b26fd0f6dab4cbaf299adf55b79f04e55f70acff82fe6",
                                     250, "BLS", 2, threads=1)
            check(single == {**trial, "threads": 1, "cpus": [0]}, "different single CPU inputs")
            dense, _ = verify_pairs(LOG.with_name("mainnet-16002171-density-rattle.jsonl"),
                                    "e1564d521f38dfb10e25baf1cbde9960c0d1ab3eedd36070f106279f0c8a1359",
                                    250, "BLS", 4)
            check(dense == {**trial, "binaries": {
                **trial["binaries"], "cpp": "c60262d51b773cca07ecb49bb8647624fb6bb07e50395ed9394d9bb323004534"
            }}, "different registry density replay inputs")
            reuse, _ = verify_pairs(LOG.with_name("mainnet-16002171-keyreuse-rattle.jsonl"),
                                    "407dbe5bbb6bec1ba63ccb609e55041a9772c3e00391f763ae8573d1126f1e3b",
                                    250, "BLS", 4)
            check(reuse == {**trial, "binaries": {
                **trial["binaries"], "cpp": "87aaae5f2f6dc0421d39f5a407c883232bf4fe1a5740f85c168bbb33b6a48e73"
            }}, "different signer reuse replay inputs")
            paged, _ = verify_pairs(LOG.with_name("mainnet-16002171-balances-paged-rattle.jsonl"),
                                    "de193f20ed02d629cc88b612259f2275206ecd8d80a795ac371290b0e0a2654e",
                                    250, "BLS", 4)
            check(paged == {**trial, "binaries": {
                **trial["binaries"], "cpp": "7efec813c0eba6e625e244d9217966e5468a0967ade72736cf8c793c7bae0aac"
            }}, "different paged balance replay inputs")
            raw = LOG.with_name("mainnet-16002171-profile.txt").read_bytes()
            check(hashlib.sha256(raw).hexdigest() ==
                  "20f5105d19cf4f1d6ceae83b6ccb356e92e56d5f6099f732dcb1751f2859c9aa",
                  "changed single-worker aggregation profile")
            previous = [0] * 8
            lines = raw.decode().splitlines()
            check(len(lines) == 4, "incomplete aggregation profile")
            for line, count in zip(lines, (1, 32, 64, 250)):
                label, *fields = line.split()
                row = list(map(int, fields))
                blocks, total, aggregate, decode, subgroup, fresh, changed, hits = row
                check(label == "profile" and blocks == count and changed == 0 and
                      all(a <= b for a, b in zip(previous, row)) and
                      0 < decode + subgroup <= aggregate <= total and fresh and hits,
                      "inconsistent diagnostic counters")
                previous = row


def verify_custody_restart(seen):
    raw = LOG.with_name("mainnet-16001120.sha256").read_bytes()
    check(hashlib.sha256(raw).hexdigest() ==
          "02106b4306a7e5fec2241b1a7ee1713a46a476c967d5db9780ba68f7fb489054",
          "changed finalized restart manifest")
    files = {name: h for h, name in map(bytes.split, raw.splitlines())}
    overlap = files.keys() & seen.keys()
    check(list(files) == [f"{i:020}.ssz".encode() for i in range(16000801, 16001121) if i != 16000952]
          and len(overlap) == 84 and all(seen[k] == files[k] for k in overlap),
          "wrong finalized restart blocks or changed signed candidate history")
    headers = json.loads(LOG.with_name("mainnet-16001120-headers.json").read_bytes())["headers"]
    slot, block, state, finalized = headers["16001120"]
    log = LOG.with_name("mainnet-16001120-native.txt").read_text().splitlines()
    check(slot == 16001120 and finalized and headers["finalized"] == headers[str(slot)]
          and headers["head"][0] == 16001196 and f"slot {slot}" in log
          and f"verified_finality {slot} {block} signature_slot 16001189 participants 508" in log
          and f"block_root {block}" in log and f"state_root {state}" in log,
          "native proof differs from public checkpoint")
    providers = [line.split() for line in log if line.startswith("range_provider ")]
    check(len(providers) == len({p[7] for p in providers}) == 6
          and sum(int(p[3]) for p in providers) == len(files)
          and sum(int(p[5]) for p in providers) == 17920
          and "blocks 319 envelopes 0 engine unchecked" in log
          and "verified_columns 17920 column_requests 83" in log
          and "column_fallbacks 3 rejected_column_responses 3" in log
          and "range_requests 12 range_fallbacks 2 rejected_range_responses 2" in log,
          "wrong custody restart providers or retries")
    print("Verified 319 blocks, 84 overlapping digests and five native provider changes")
    verify_public_round(headers[str(slot)], 16001204, {16001131}, 511, 4864, 1, 644057,
                        "c73d141618384ad72fbf5d429d386c8323fcfaee6b64b3162983db58cef6eaa3")
    verify_public_round(headers[str(slot)], 16001340, {16001131}, 511, 12864, 1, 644118,
                        "31dc831e6115aa2e6bab3af9ed7aafafd042059314e377584d72e244c94967f3")
    old = LOG.with_name("mainnet-16001204.sha256").read_bytes()
    check(LOG.with_name("mainnet-16001340.sha256").read_bytes().startswith(old),
          "different signed blocks after restart")
    later = json.loads(LOG.with_name("mainnet-16001204-finalized.json").read_bytes())["headers"]
    earlier = json.loads(LOG.with_name("mainnet-16001204-headers.json").read_bytes())["headers"]
    current = json.loads(LOG.with_name("mainnet-16001340-headers.json").read_bytes())["headers"]
    check(later["16001204"] == [*earlier["16001204"][:3], True]
          and later["finalized"] == current["16001248"], "public finalization changed roots")
    confirmed = json.loads(LOG.with_name("mainnet-16001340-finalized.json").read_bytes())["headers"]
    check(confirmed["16001340"] == [*current["16001340"][:3], True]
          and confirmed["16001248"] == current["16001248"], "different finalized candidate")
    restart, first = verify_public_round(
        current["16001248"], 16001378, set(), 511, 7488, 1, 644090,
        "a050cd8b884b55d726bac1e42461a2c00f39a8753ecd5ac646daad834d746dc1")
    final, second = verify_public_round(
        restart, 16001410, {16001383, 16001387}, 511, 5440, 2, 644123,
        "b044eddf7f686a1f99051339e380846597dec37071dc739098830073b6f62867")
    check(restart[0] == 16001312 and final == confirmed["finalized"] and first.isdisjoint(second),
          "wrong public restart or reused proof or data provider")
    prefix = LOG.with_name("mainnet-16001340.sha256").read_bytes().splitlines()[-92:]
    check(prefix == LOG.with_name("mainnet-16001378.sha256").read_bytes().splitlines()[:92],
          "new cache replay changed overlapping signed history")
    overlap = LOG.with_name("mainnet-16001378.sha256").read_bytes().splitlines()[-66:]
    check(overlap == LOG.with_name("mainnet-16001410.sha256").read_bytes().splitlines()[:66],
          "second public round changed signed history")
    for tip in (16001378, 16001410, 16001507, 16001539, 16001666, 16001701,
                16001803, 16001827, 16001893, 16001953, 16001988, 16002171, 16002322, 16002342,
                16002791, 16002907, 16003019, 16003182, 16003284):
        now = json.loads(LOG.with_name(f"mainnet-{tip}-finalized.json").read_bytes())["headers"]
        then = json.loads(LOG.with_name(f"mainnet-{tip}-headers.json").read_bytes())["headers"]
        check(now[str(tip)] == [*then[str(tip)][:3], True], "signed candidate changed at finalization")
    checkpoint, providers = verify_public_round(
        final, 16001507, {16001383, 16001387}, 511, 8896, 1, 644110,
        "e86686aed6975bb060768b60b6ad15ef33d05603e77cb13a4070ba367ef9f087")
    check(checkpoint[0] == 16001440 and providers.isdisjoint(first | second),
          "wrong restart or repeated peer from the previous run")
    check(LOG.with_name("mainnet-16001410.sha256").read_bytes().splitlines()[-64:] ==
          LOG.with_name("mainnet-16001507.sha256").read_bytes().splitlines()[:64],
          "restart changed overlapping blocks")
    resumed, fresh = verify_public_round(
        checkpoint, 16001539, set(), 511, 5248, 2, 644112,
        "8e42635ebf4e2df4595813491cfa0ee328ad64bbbd718b3e57b750457f87a5cc")
    check(resumed[0] == 16001472 and fresh.isdisjoint(providers | first | second),
          "wrong second checkpoint or repeated peer")
    check(LOG.with_name("mainnet-16001507.sha256").read_bytes().splitlines()[-67:] ==
          LOG.with_name("mainnet-16001539.sha256").read_bytes().splitlines()[:67],
          "second restart changed overlapping blocks")
    next_anchor, peers = verify_public_round(
        resumed, 16001666, {16001601}, 509, 10688, 1, 644147,
        "a42387ba25c7ecd3ffbbff331a9e2ef7fd3c3529f17bc97a2ce442a5aa58781c")
    check(next_anchor[0] == 16001600 and peers.isdisjoint(fresh | providers | first | second),
          "wrong checkpoint or reused service after rotating custody")
    check(LOG.with_name("mainnet-16001539.sha256").read_bytes().splitlines()[-67:] ==
          LOG.with_name("mainnet-16001666.sha256").read_bytes().splitlines()[:67],
          "rotating custody changed signed history")
    later, spares = verify_public_round(
        next_anchor, 16001701, {16001601}, 511, 5568, 2, 644149,
        "d31910cbaf95afcd9104a9d4101b324f918ea17b2578e265b29346c8dfc31232")
    check(later[0] == 16001632 and spares.isdisjoint(peers | fresh | providers | first | second),
          "wrong second checkpoint or repeated service")
    check(LOG.with_name("mainnet-16001666.sha256").read_bytes().splitlines()[-65:] ==
          LOG.with_name("mainnet-16001701.sha256").read_bytes().splitlines()[:65],
          "second custody selection changed overlapping blocks")
    recovered, services = verify_public_round(
        later, 16001803, set(), 511, 9600, 1, 644079,
        "0f00b53b5439c025c5fd490f42b927218991ca8ccd731125f478bd353b0a917e")
    previous = spares | peers | fresh | providers | first | second
    check(recovered[0] == 16001728 and len(services) == 5 and services.isdisjoint(previous),
          "unexpected checkpoint or provider after live stream failures")
    check(LOG.with_name("mainnet-16001701.sha256").read_bytes().splitlines()[-69:] ==
          LOG.with_name("mainnet-16001803.sha256").read_bytes().splitlines()[:69],
          "recovery changed previously attested blocks")
    recovery = LOG.with_name("mainnet-16001803-native.txt").read_text().splitlines()
    check("column_fallbacks 2 rejected_column_responses 2" in recovery,
          "unexpected live custody recovery count")
    continued, participants = verify_public_round(
        recovered, 16001827, set(), 511, 5440, 2, 644083,
        "6b64c532ac4057abb97ddc6e4432bdb7b873891345fe84167fbc407623e1041a")
    check(continued[0] == 16001760 and participants.isdisjoint(previous | services),
          "wrong restart or repeated peer following stream recovery")
    check(LOG.with_name("mainnet-16001803.sha256").read_bytes().splitlines()[-75:] ==
          LOG.with_name("mainnet-16001827.sha256").read_bytes().splitlines()[:75],
          "second balanced reservation changed signed history")
    restarted, replacements = verify_public_round(
        continued, 16001893, {16001888}, 509, 7488, 1, None,
        "2fa5a39b7d0fdb4fc5442f29425adfabc397f177c773c2294f63c5bd650306b6")
    check(restarted[0] == 16001824 and len(replacements) == 5 and
          replacements.isdisjoint(previous | services | participants),
          "unexpected restart after exhausted column providers")
    check(LOG.with_name("mainnet-16001827.sha256").read_bytes().splitlines()[-67:] ==
          LOG.with_name("mainnet-16001893.sha256").read_bytes().splitlines()[:67],
          "single round restart changed signed history")
    indexed, fallback = verify_public_round(
        restarted, 16001953, {16001888}, 511, 7424, 1, 644041,
        "b149f4da04244251d4485cf020c139f22ae723c5ffff62c2a7c05b303da82789")
    used = previous | services | participants | replacements
    check(indexed[0] == 16001887 and len(fallback) == 3 and fallback.isdisjoint(used),
          "wrong checkpoint at missed boundary or repeated provider")
    check(LOG.with_name("mainnet-16001893.sha256").read_bytes().splitlines()[-68:] ==
          LOG.with_name("mainnet-16001953.sha256").read_bytes().splitlines()[:68],
          "different signed history across the missed boundary")
    next_checkpoint, next_ids = verify_public_round(
        indexed, 16001988, {16001888}, 501, 5312, 2, 644043,
        "8067428cae7ea772277d255a882e73091e9ac5a4f05dad1550b8ee5750ef8f8e")
    check(next_checkpoint[0] == 16001920 and len(next_ids) == 2 and next_ids.isdisjoint(used | fallback),
          "wrong restart from pre-boundary checkpoint or reused provider")
    check(LOG.with_name("mainnet-16001953.sha256").read_bytes().splitlines()[-65:] ==
          LOG.with_name("mainnet-16001988.sha256").read_bytes().splitlines()[:65],
          "second round changed the signed history after a missed slot")
    smaller, replacements = verify_public_round(
        next_checkpoint, 16002171, {16002012}, 511, 14336, 1, 644039,
        "b886f8c524bea3a2fa035858cc316a5877653f35226500470bc3ff545702e8c1")
    check(smaller[0] == 16002080 and len(replacements) == 7
          and replacements.isdisjoint(used | fallback | next_ids)
          and "column_fallbacks 5 rejected_column_responses 5" in
          LOG.with_name("mainnet-16002171-native.txt").read_text().splitlines(),
          "wrong checkpoint or provider changes in shorter windows")
    check(LOG.with_name("mainnet-16001988.sha256").read_bytes().splitlines()[-68:] ==
          LOG.with_name("mainnet-16002171.sha256").read_bytes().splitlines()[:68],
          "shorter windows changed overlapping signed blocks")
    updated, custodians = verify_public_round(
        smaller, 16002322, {16002191, 16002200}, 511, 13120, 1, 643944,
        "c28ec049b4cd85148901636c151e3800d7a03730f23fa8151bd33534e510c51e")
    prior_ids = used | fallback | next_ids | replacements
    check(updated[0] == 16002240 and len(custodians) == 4 and custodians.isdisjoint(prior_ids)
          and "column_fallbacks 2 rejected_column_responses 2" in
          LOG.with_name("mainnet-16002322-native.txt").read_text().splitlines(),
          "wrong checkpoint or provider changes after custody retry")
    check(LOG.with_name("mainnet-16002171.sha256").read_bytes().splitlines()[-91:] ==
          LOG.with_name("mainnet-16002322.sha256").read_bytes().splitlines()[:91],
          "different signed history after custody retry")
    advanced, fresh_ids = verify_public_round(
        updated, 16002342, set(), 511, 5504, 2, 643944,
        "a77a15e52b9f8f8d1cd3ef86dc7b170767cac1350334d126a63a11567e88856a")
    check(advanced[0] == 16002272 and len(fresh_ids) == 2 and fresh_ids.isdisjoint(prior_ids | custodians),
          "unexpected checkpoint or repeated peer on the second signed range")
    check(LOG.with_name("mainnet-16002322.sha256").read_bytes().splitlines()[-82:] ==
          LOG.with_name("mainnet-16002342.sha256").read_bytes().splitlines()[:82],
          "second signed range changed overlapping history")
    anchored = verify_http_restart(advanced)
    finalized, latest_ids = verify_public_round(
        anchored, 16002791, {16002674}, 511, 10432, 1, None,
        "407699df035f820cc6ea858fb4c2f9ee189f4b8ec96b19ba090d08c85279768c")
    check(finalized[0] == 16002720 and len(latest_ids) == 7 and
          latest_ids.isdisjoint(prior_ids | custodians | fresh_ids) and
          "column_fallbacks 4 rejected_column_responses 4" in
          LOG.with_name("mainnet-16002791-native.txt").read_text().splitlines(),
          "unexpected restart or providers after HTTP checkpoint")
    resumed, dialed = verify_public_round(
        finalized, 16002907, set(), 511, 9856, 1, None,
        "0381f39a2a16d597718cf8b83691459b514fbb3e2b09858de79df6e78563663a")
    check(resumed[0] == 16002816 and len(dialed) == 4 and
          LOG.with_name("mainnet-16002791.sha256").read_bytes().splitlines()[-71:] ==
          LOG.with_name("mainnet-16002907.sha256").read_bytes().splitlines()[:71],
          "different checkpoint or signed overlap after on-demand reservation")
    raw = LOG.with_name("mainnet-16002907-reservations.json").read_bytes()
    check(hashlib.sha256(raw).hexdigest() == "fca714a4d44ae91ac102d3e1747ec7eeff49a09115d661142b92d2772e452685",
          "changed on-demand reservation audit")
    audit = json.loads(raw)
    ids = audit["reserved_peers"]
    log = LOG.with_name("mainnet-16002907-native.txt").read_text().splitlines()
    check(audit["start"] == finalized[0] and audit["tip"] == 16002907 and
          audit["after"] - audit["before"] == len(ids) == len(set(ids)) == 8 and
          audit["unreserved_before"] - audit["unreserved_after"] == 4 and
          set(ids).isdisjoint(prior_ids | custodians | fresh_ids | latest_ids) and
          dialed == set(ids[4:]) and f"libp2p_finality_peer {ids[4]}" in log and
          [line.split()[7] for line in log if line.startswith("range_provider ")] == ids[5:] and
          "status_requests 8 selected_peer 7" in log and
          "column_fallbacks 1 rejected_column_responses 1" in log and
          "range_requests 13 range_fallbacks 1 rejected_range_responses 1" in log,
          "wrong on-demand reservations or fallback counters")
    newer, sources = verify_public_round(
        resumed, 16003019, {16002926}, 511, 10496, 1, None,
        "7b22a16a599e8f75d6d261be80ebaea0a1e44f52fb1103c71ffa40976f5655f7")
    check(newer[0] == 16002944 and len(sources) == 7 and sources.isdisjoint(set(ids)) and
          LOG.with_name("mainnet-16002907.sha256").read_bytes().splitlines()[-91:] ==
          LOG.with_name("mainnet-16003019.sha256").read_bytes().splitlines()[:91],
          "changed signed overlap or providers after the lag-bounded restart")
    rows = LOG.with_name("mainnet-16003019-native.txt").read_text().splitlines()
    check("column_fallbacks 5 rejected_column_responses 5" in rows and
          "status_requests 8 selected_peer 11" in rows and
          "range_requests 13 range_fallbacks 0 rejected_range_responses 0" in rows,
          "unexpected fallback after the lag-bounded restart")
    next_checkpoint, next_sources = verify_public_round(
        newer, 16003182, set(), 511, 11968, 1, None,
        "eea68f22409076a71ee54908762877d6ed39d1df741e2f83edaa97def4b82970")
    check(next_checkpoint[0] == 16003104 and len(next_sources) == 4 and
          next_sources.isdisjoint(sources) and
          LOG.with_name("mainnet-16003019.sha256").read_bytes().splitlines()[-75:] ==
          LOG.with_name("mainnet-16003182.sha256").read_bytes().splitlines()[:75],
          "unexpected providers or signed history after discovery")
    rows = LOG.with_name("mainnet-16003182-native.txt").read_text().splitlines()
    check("column_fallbacks 2 rejected_column_responses 2" in rows and
          "status_requests 8 selected_peer 7" in rows and
          "range_requests 15 range_fallbacks 0 rejected_range_responses 0" in rows,
          "unexpected fallback after discovery")
    resumed_again, restarted_ids = verify_public_round(
        next_checkpoint, 16003284, {16003198}, 511, 9024, 1, 643311,
        "d1f3e7ade34647d7ae56feac782e9a16586202de744b38e4d44a7d118605dbd8")
    check(resumed_again[0] == 16003200 and len(restarted_ids) == 2 and
          restarted_ids.isdisjoint(next_sources) and
          LOG.with_name("mainnet-16003182.sha256").read_bytes().splitlines()[-78:] ==
          LOG.with_name("mainnet-16003284.sha256").read_bytes().splitlines()[:78],
          "unexpected replay after the two-round restart")
    rows = LOG.with_name("mainnet-16003284-native.txt").read_text().splitlines()
    check("status_requests 6 selected_peer 8" in rows and
          "range_requests 13 range_fallbacks 1 rejected_range_responses 1" in rows and
          "column_fallbacks 0 rejected_column_responses 0" in rows,
          "different handoff during first round")
    wide, wide_ids = verify_public_round(
        resumed_again, 16003383, {16003321}, 511, 8960, 1, None,
        "0f473974228dd8f091e9a53a605475aaad500e844b126002369fefece02d7a0f")
    check(wide[0] == 16003296 and len(wide_ids) == 3 and
          wide_ids.isdisjoint(restarted_ids) and
          LOG.with_name("mainnet-16003284.sha256").read_bytes().splitlines()[-84:] ==
          LOG.with_name("mainnet-16003383.sha256").read_bytes().splitlines()[:84],
          "wrong signed history or peer reuse on eight-slot column restart")
    rows = LOG.with_name("mainnet-16003383-native.txt").read_text().splitlines()
    check("verified_columns 8960 column_requests 24" in rows and
          "column_fallbacks 1 rejected_column_responses 1" in rows and
          "range_requests 12 range_fallbacks 0 rejected_range_responses 0" in rows and
          "status_requests 7 selected_peer 7" in rows,
          "different eight-slot column recovery")
    sets = []
    for tip in (16001666, 16001701, 16001803, 16001827, 16001893, 16001953,
                16001988, 16002171, 16002322, 16002342, 16002791, 16002907, 16003019, 16003182,
                16003284, 16003383):
        lines = LOG.with_name(f"mainnet-{tip}-native.txt").read_text().splitlines()
        encoded, = (line.split()[1] for line in lines if line.startswith("custody_indices "))
        indices = list(map(int, encoded.split(",")))
        check(indices == sorted(set(indices)) and len(indices) == 64 and 0 <= indices[0]
              and 63 < indices[-1] < 128, "different custody coverage")
        sets.append(indices)
    check(all(a != b for a, b in zip(sets, sets[1:])), "expected fresh custody indices")
    for tip, source, blocks, observations, columns, control, digest in (
            (16001410, 16001507, 64, 67, 3712, "default_limit_rejected",
             "fa1b103bb7d68280d9dfb4033a281f5fbb67fb50b6116e2edd3c917e1b08da34"),
            (16001504, 16001666, 32, 33, 1792, "wrong_anchor_rejected",
             "dd6e1bdbfe5ba47cd204dba9de15bb1b64c2cd3042000f5d722eebc4242bd113"),
            (16001696, 16001803, 64, 65, 3712, "wrong_anchor_rejected",
             "ed17a4af531c3588ee4d62d3c766aaa4f277d17b4b4f8bf07a22f5a4cedadcd5"),
            (16001889, 16001953, 64, 66, 3840, "wrong_anchor_rejected",
             "5eaea49c622fb62a1bbc6c7a8ac596e5742a9ff1eb60e4be5a1e937ef9f6e90b")):
        raw = LOG.with_name(f"mainnet-{tip}-availability.json").read_bytes()
        check(hashlib.sha256(raw).hexdigest() == digest, "changed fork-choice availability report")
        report = json.loads(raw)
        last = report["final"]
        headers = json.loads(LOG.with_name(f"mainnet-{tip}-finalized.json").read_bytes())["headers"]
        check(headers[str(tip)] == [tip, last["head"], last["state"], True] and
              last["verified"] and last["slot"] == last["head_slot"] == tip and
              last["execution_mode"] == "consensus_only" and last["availability"] == "verified" and
              report[control] and report["blocks"] == blocks and last["verified_columns"] == columns and
              report["observations"] == observations and last["retained"] == blocks + 1 and
              report["manifest"] == hashlib.sha256(LOG.with_name(f"mainnet-{source}.sha256").read_bytes()).hexdigest(),
              "wrong saved-column replay")
        if tip == 16001504:
            check(list(map(int, report["indices"].split(","))) == sets[0],
                  "new branch indices differ from requester")
        if tip in (16001696, 16001889):
            build, anchor = ("pages", 1) if tip == 16001696 else ("index", 4)
            pair = json.loads(LOG.with_name(f"mainnet-16001410-{build}.jsonl").read_bytes().splitlines()[0])
            check(report["binary"] == pair["binaries"]["after"] and
                  list(map(int, report["anchor_indices"].split(","))) == sets[anchor] and
                  list(map(int, report["indices"].split(","))) == sets[anchor + 1],
                  "wrong snapshot build or custody transition")


def verify_http_restart(previous):
    """Link the later HTTP checkpoint to previously verified native roots."""
    from orbit_siblings import header_root

    def load(part, expected):
        raw = LOG.with_name(f"mainnet-16002592-{part}.json").read_bytes()
        check(hashlib.sha256(raw).hexdigest() == expected, f"changed mainnet {part}")
        return json.loads(raw)

    api = load("anchor", "09d457d4c72ab592158b050eab5eb3234410f6ff7d8b0a1783abf36bfb05963b")
    local = load("history", "1697513349a1e33005c8cf7e0d47e02526cdd9b1acc4e3f4fecd37c8c3e943fc")
    message = api["data"]["header"]["message"]
    check(api["finalized"] and api["data"]["canonical"] and not api["execution_optimistic"] and
          int(message["slot"]) == local["slot"] == 16002592 and
          header_root(message) == api["data"]["root"] == local["block_root"] and
          message["state_root"] == local["state_root"] and int(local["number"], 16) == 26761429,
          "mismatched HTTP checkpoint")
    history = local["history"]
    check(len(history) == local["slot"] - previous[0] and history[0] == previous[1] and
          history[-1] == message["parent_root"], "disconnected checkpoint history")
    for tip in (16002322, 16002342):
        confirmed = json.loads(LOG.with_name(f"mainnet-{tip}-finalized.json").read_bytes())
        check(history[tip - previous[0]] == confirmed["headers"][str(tip)][1],
              "HTTP history differs from finalized native candidate")
    audit = load("contacts", "5bf1cf33f363b64f13ea9a465141893449293c65e673d520ce376cb6ce2896bd")
    check(audit["new_udp_contacts"] == 345 and audit["tcp_custodians_among_contacts"] == 26 and
          audit["unreserved_tcp_custodians"] == 25, "different discovery sample")
    sample = load("preserved", "fd9e7b0d3e964637e52db8cd8929615a7a2f40914382e643046c1b26fb107772")
    before, after = sample["windows"]
    check(all(sample[k] == audit[k] for k in ("epoch", "genesis_validators_root", "config_sha256"))
          and not before["preserve_custody"] and after["preserve_custody"]
          and all(w["contacts"] == w["succeeded"] + w["failed"] == 72 for w in (before, after))
          and before["tcp_custodians_among_contacts"] == 7 and after["tcp_custodians_among_contacts"] == 0,
          "different custody reservation sample")
    return [local["slot"], local["block_root"], local["state_root"], True]


def verify_public_round(anchor, tip, missed, participants, columns, round_no, cached, digest):
    raw = LOG.with_name(f"mainnet-{tip}.sha256").read_bytes()
    slots = [int(Path(line.split()[1]).stem) for line in raw.decode().splitlines()]
    check(hashlib.sha256(raw).hexdigest() == digest and
          slots == [n for n in range(anchor[0] + 1, tip + 1) if n not in missed], "different round blocks")
    headers = json.loads(LOG.with_name(f"mainnet-{tip}-headers.json").read_bytes())["headers"]
    log = LOG.with_name(f"mainnet-{tip}-native.txt").read_text().splitlines()
    _, block, post, finalized = headers[str(tip)]
    check(not finalized and headers["head"][0] >= tip and
          f"attested_head {tip} {block} unfinalized" in log and f"block_root {block}" in log
          and f"state_root {post}" in log and f"slot {tip}" in log, "different public candidate")
    proof, = [row.split() for row in log if row.startswith("verified_finality ")]
    final, root, state, done = headers[proof[1]]
    check(done and (final > anchor[0] or (round_no == 1 and headers[proof[1]] == anchor))
          and proof[2:] == [root, "signature_slot", str(tip + 1), "participants", str(participants)]
          and f"finalized_state_root {state}" in log, "different public restart checkpoint")
    providers = [line.split() for line in log if line.startswith("range_provider ")]
    rounds = [line for line in log if line.startswith("finality_round ")]
    expected = [] if cached is None else [f"finality_round {round_no} cached_signers {cached}"]
    check(f"blocks {len(slots)} envelopes 0 engine unchecked" in log and rounds == expected
          and sum(int(p[3]) for p in providers) == len(slots)
          and sum(int(p[5]) for p in providers) == columns
          and any(line.startswith(f"verified_columns {columns} ") for line in log),
          "inconsistent public replay counters")
    signer, = [line.split()[1] for line in log if line.startswith("libp2p_finality_peer ")]
    ids = {p[7] for p in providers}
    check(signer not in ids and len(ids) == len(providers), "repeated proof or data provider")
    return headers[proof[1]], ids | {signer}


def verify_fork_pairs(experiment, digest):
    raw = LOG.with_name(f"mainnet-16001410-{experiment}.jsonl").read_bytes()
    check(hashlib.sha256(raw).hexdigest() == digest,
          "changed fork-choice replay measurements")
    cfg, *rows, summary = map(json.loads, raw.splitlines())
    headers = json.loads(LOG.with_name("mainnet-16001410-finalized.json").read_bytes())["headers"]
    check(cfg["terminal"] == headers["16001410"][1:3] and cfg["cpus"] == list(range(4)) and
          cfg["threads"] == 4 and cfg["blocks"] == 64 and cfg["start"] == 16001344 and
          cfg["end"] == 16001410 and cfg["availability"] == "assumed" and
          cfg["execution"] == "consensus_only" and cfg["snapshot_budget_mib"] == 24576 and
          cfg["manifest"] == hashlib.sha256(LOG.with_name("mainnet-16001507.sha256").read_bytes()).hexdigest(),
          "wrong fork-choice comparison")
    inputs = json.loads(LOG.with_name("mainnet-16001507-rattle.jsonl").read_bytes().splitlines()[0])
    check(cfg["state"] == inputs["start"] and cfg["rejected_by_both"] == inputs["signature_control"]["sha256"]
          and cfg["config"] == inputs["config"] and len(rows) == 8 and len(set(cfg["binaries"].values())) == 2,
          "wrong signed inputs, builds or negative control")
    for i, row in enumerate(rows):
        check(row["client"] == ("before" if i % 4 in (0, 3) else "after") and
              row["pair"] == i // 2 + 1 and row["observations"] == 67 and
              row["trace"] == "7e28c472b78c2f74555e2b525a7080f07bd81a354e9dc7af3fe09251f42d6af2",
              "unexpected signed observation trace or run order")
    for field in ("seconds", "cpu_s", "peak_bytes"):
        samples = {}
        for name in ("before", "after"):
            samples[name] = [r[field] for r in rows if r["client"] == name]
            check(min(samples[name]) > 0 and statistics.median(samples[name]) == summary["medians"][name][field],
                  "incorrect fork-choice comparison median")
        wins = sum(a < b for a, b in zip(samples["after"], samples["before"]))
        check(wins == summary["after_wins"][field], "incorrect fork-choice pair count")
    print(f"Verified four alternating fork-choice pairs for {experiment} with 67 observations per run")
    return cfg["binaries"]


def verify_attested_rounds():
    raw = LOG.with_name("mainnet-16000758-rounds.jsonl").read_bytes()
    check(hashlib.sha256(raw).hexdigest() == "f2a14cf97934b227bed8712878e754bde04a113a7c4d82a5842b0703c979952c",
          "changed candidate round records")
    cfg, *rows = map(json.loads, raw.splitlines())
    check(cfg["threads"] == 8 and cfg["anchors"] == [16000512, 16000640] and
          cfg["ends"] == [16000730, 16000759] and len(rows) == 8, "wrong candidate round inputs")
    expected = rows[0]["outputs"]
    check(len(set(expected)) == 4 and
          expected[0] == "f10f86c95aefa80e4eec2f84eca11ff5810d6d5c67b611d361d749030293980a" and
          expected[2] == "c446d77992a12ca95b04922349f65badf5168f997e4ae3e85013a0ff2247c790",
          "different finalized restart states")
    for i, row in enumerate(rows):
        joined = i % 4 in (1, 2)
        check(row["pair"] == i // 2 + 1 and row["joined"] is joined and
              row["keys"] == ([644328, 644330] if joined else []) and row["outputs"] == expected and
              row["slots"] == [["16000729"], ["16000758"]], "different signed candidate workload")
    for field, medians in (("wall_s", [33.215, 25.745]), ("cpu_s", [148.065, 92.495]),
                           ("peak_kib", [678530, 678610])):
        cold, joined = [[r[field] for r in rows if r["joined"] is value] for value in (False, True)]
        check(all(math.isclose(statistics.median(sample), m) for sample, m in zip((cold, joined), medians)),
              "incorrect signed candidate medians")
        if field != "peak_kib":
            check(all(a > b > 0 for a, b in zip(cold, joined)), "wrong signed candidate pair result")
    print("Verified four paired native candidate restarts and 32 output hashes")


def main():
    verify_native_ranges()
    verify_restart_replay()
    verify_fork_pairs("signers", "63ac86035ba38a2ca32e574e2a71f05972d025d13d4472dd0899b3cb2f98124e")
    verify_fork_pairs("pages", "8ed8c4577c5c0cb6aceb7733cef0eb8066af2357dd11c431c918ad8657928fab")
    verify_fork_pairs("index", "14aeffa40b98f2bc545b8453ec1f8f0e366fd8ae4798fe5f656b43b81a69a169")
    base = verify_fork_pairs("balances", "bd6d6d07c905c88b7fbbec6072522a6a954b40a2a07da640a9b76beeee1dfa0b")
    candidates = set()
    for name, digest in (
        ("density", "d6531a40b1ddefd6ca252c24a0e25ee047feec26e7feb4a120cf4e759cd3f792"),
        ("confirm", "6efce4b8a59e06edfdb97301762e1cd67122bf96484b418c84195a3f6aca2b79"),
        ("combined", "ec42417eee32107024541f3f0cc209fa450cc1665a098d12195fe07b370aa891"),
    ):
        binaries = verify_fork_pairs(name, digest)
        check(binaries["before"] == base["after"] and binaries["after"] not in candidates,
              "changed fork-choice baseline or duplicate candidate")
        candidates.add(binaries["after"])
    reuse = verify_fork_pairs("keyreuse", "6d362cecbceb5ca9aea31f3797f1a640f3f46f90ee6a82f63c11fe7a2f0b2271")
    check(reuse["before"] == binaries["after"] and reuse["after"] not in candidates,
          "key reuse needs the combined baseline and a new build")
    paged = verify_fork_pairs("balances-paged", "a1dd635ecd83bf2fdde95efd8727443c5635a72fa81f109b8e5605b644623f54")
    check(paged["before"] == reuse["after"] and paged["after"] != paged["before"],
          "paged balances need the key reuse baseline and a new build")
    tool = runpy.run_path(str(TOOL))
    reject = tool["rejected_signature"]
    for diagnostic in ("invalid BLS signature", "signature verification failed",
                       "failed to verify proposer signature"):
        check(reject(1, diagnostic, 0), "missed signature rejection")
        for code, size in ((0, 0), (1, 1), (125, 0), (-9, 0)):
            check(not reject(code, diagnostic, size), "accepted inconclusive control")
    for diagnostic in ("invalid path", "Error: could not open file", "BLS verification enabled",
                       "signature enabled\nfailed to bind socket"):
        check(not reject(1, diagnostic, 0), "accepted unrelated error")

    first = verify(tool, LOG, "1d1d4256fc9ca16e613f9cea6e0ebea711a5e4084ceac04659af572ce62323c0")
    repeat = verify(tool, LOG.with_name("mainnet-15976033-repeat-x86_64.jsonl"),
                    "8a375474c06091a0b2254fcd94e3f7827b18b0e709ab4149b9a51ec0773699d3")
    binaries = dict(first["binaries"])
    binaries["cpp"] = repeat["binaries"]["cpp"]
    check(binaries != first["binaries"] and {**first, "binaries": binaries} == repeat,
          "the repeat must change only the C++ executable in the run configuration")
    eight = verify(tool, LOG.with_name("mainnet-15976033-8cpu-x86_64.jsonl"),
                   "567eb4f70116caaaa5e22aaa3b67b08cb2f5ff96f5b9eff2d9513648464ecaea")
    binaries["cpp"] = "415e63ee0a34a2cceb4855b0d1fd6c4015330b64522bec8c07eaa45c061a4b80"
    check({**repeat, "cpus": list(range(8)), "cpp_threads": 8, "binaries": binaries} == eight,
          "changed inputs or other client builds in the eight-CPU comparison")
    streamed = verify(tool, LOG.with_name("mainnet-15976033-read-8cpu-x86_64.jsonl"),
                      "f5c566df73d9873db9c15616ffd4dce947aa55ecb2c2cdf8367854c82f88e2df")
    builds = dict(eight["binaries"], cpp="a518c7fd2b5af07cdfea58ef87aa463ccdfb96aadf329d0931575a184dc41d1d")
    check(streamed == dict(eight, binaries=builds), "changed single-block inputs or reference clients")
    print("Four mainnet runs, twenty controls and 64 timed SSZ results verified")
    manifest = LOG.with_name("mainnet-15982656.sha256").read_bytes()
    check(hashlib.sha256(manifest).hexdigest() ==
          "8404783a439bb6d7b80073e64e5634c5f5c0d0952ea22174701a6f5634d96f17", "changed input manifest")
    check([line.split()[1] for line in manifest.decode().splitlines()] ==
          [f"{slot:020d}.ssz" for slot in range(15982593, 15982657)], "missing mainnet slots")
    verify_save("mainnet-15976032-stream", first["inputs"]["anchor.ssz"],
                "207a44b6ca17108362df3677e009603b3143f18fec9cd6de8b312b7fea1833ea")
    verify_save("mainnet-15976032-pack", first["inputs"]["anchor.ssz"],
                "e3aae451717bf34ae617600382a1150a2541d7f1000405e38e11f02d702268b6")
    pairs = [
        ("fulu-gloas-39", "b16b80e0453a8d3a99f96121c4caa1200fb1294a6669b04144b790117c4c3fb0", 39, "BLS"),
        ("orb-13441-13472", "450c146cece12c0a16dbb3db97818b5862e42e0775e55c7300fe14bf48d4aa7b", 32, "XMSS"),
        ("mainnet-15982656", "3f0d2fc4c292b222ccb207b5f031f99f53b800435cfeff972f706734511b18d9", 64, "BLS"),
        ("mainnet-15982656-prysm", "c30fe08ffda67631ee7773edf21217a1f02eafcec79b5e7cd35b8b00eeb505bb", 64, "BLS"),
        ("mainnet-15982656-sync-prysm", "aec6160372bc9a5644e5a53dc38882dc0e44ede70e5dcd8e9dd37c5f6b9d85e2", 64, "BLS"),
        ("mainnet-15976065-stream", "fded0c7e3130257fc1300b612476819156b9859334e77b69ec49e1bff90c983f", 33, "BLS"),
        ("mainnet-15982656-stream-rattle", "5e97c2ecbc68842a23b92d9ff631ffb5ce5456e8339eff542617c5dc1727d688", 64, "BLS"),
        ("mainnet-15982656-stream", "185d5394f82be1470cec7741867078b47103db077bb88f52c86af16771db8e01", 64, "BLS"),
        ("mainnet-15982656-stream-repeat", "509c8d89c2a92d8f833606333f6a664db1b92040364dde7a7c8f2bde59764444", 64, "BLS"),
        ("mainnet-15982656-teku", "15625b697caf073c6ac36016c3a332fdff9602f159526368f43449f87ced65a5", 64, "BLS"),
        ("mainnet-15982656-pack-rattle", "f7e720b6fd4204e73ec746b6367259f4a1da47284793cb991eaf2ebe14ea7acf", 64, "BLS"),
        ("mainnet-15982656-pack-rattle-8pairs", "d0f3ecb286e089cd5fcdfdf4685f8e5d380eb85ce74a8aca3ec8a67f07280cd4", 64, "BLS"),
        ("orb-13441-13472-pack-rattle-8pairs", "f97df9ef5e3ea38e81b01cd3f537cfccb9b2980249fa20791a23d50da101242b", 32, "XMSS"),
        ("mainnet-committee-previous", "66794f33190bfeca76ce16398de8bf777502063d776d3a77a208fb97277b4353", 64, "BLS"),
        ("mainnet-committee-rattle-6pairs", "55abdcdf918f05a2935f8a83f74cb7007db9f32f10a65433f59a4d0e5afaff14", 64, "BLS"),
        ("mainnet-committee-prysm", "01328248d98a2a486bedd3dd3db24f74b0b9d005492c5eb6b406555ca09f7fc4", 64, "BLS"),
        ("orb-13441-13472-committee-rattle-8pairs", "e886c9c49fc44e90c2b1b7f8e9261cdd23a2769534bd3eb52b0bfb9cdb556c01", 32, "XMSS"),
    ]
    mainnet = None
    outputs = 0
    pooled = []
    packed = None
    configs = {}
    for name, digest, count, kind in pairs:
        rounds = 8 if name.endswith("-8pairs") else 6 if name.endswith("-6pairs") else 4
        cfg, rows = verify_pairs(LOG.with_name(name + "-8cpu-x86_64.jsonl"), digest, count, kind, rounds)
        outputs += rounds * 2
        configs[name] = cfg
        if name.startswith("mainnet-15982656-pack-rattle"):
            if packed is None:
                packed = cfg
            check(packed == cfg, "pooled different machines, arguments, binaries or data")
            pooled.extend(rows)
        if count == 64:
            inputs = {k: cfg[k] for k in ("start", "config", "first", "last", "expected")}
            inputs["control"] = cfg["signature_control"]["sha256"]
            if mainnet is None:
                mainnet = inputs
            check(inputs == mainnet, "different mainnet replay inputs or control")
    prysm = configs["mainnet-15982656-prysm"]
    check(configs["mainnet-15982656-sync-prysm"] ==
          {**prysm, "binaries": {**prysm["binaries"], "cpp": SYNC_CPP}},
          "changed Prysm reference, control or inputs")
    candidate = "a0e263f61e84ca0a94edc55732191d1c34a637307a8db34155f4ae2a8420c6a6"
    check(configs["mainnet-committee-previous"]["binaries"] ==
          {"cpp": candidate, "previous_cpp": packed["binaries"]["cpp"]}, "wrong previous build")
    for new, old in (
            ("mainnet-committee-rattle-6pairs", "mainnet-15982656-pack-rattle"),
            ("mainnet-committee-prysm", "mainnet-15982656-prysm"),
            ("orb-13441-13472-committee-rattle-8pairs", "orb-13441-13472-pack-rattle-8pairs")):
        baseline = configs[old]
        binaries = {**baseline["binaries"], "cpp": candidate}
        check(configs[new] == {**baseline, "binaries": binaries},
              f"changed reference, inputs, control or arguments in {new}")
    verify_save("mainnet-15982656-save", mainnet["expected"],
                "fc307f8183c03c9e2f096a5bd46c42755655018ecb95d20d460f74a9d189499c")
    for field, precision, expected, wins in (
            ("seconds", 3, [12.744, 13.096], 10), ("cpu_s", 2, [64.94, 42.02], 0),
            ("peak_bytes", 0, [876754944, 1152581632], 12)):
        a, b = [[row[field] for row in pooled if row["client"] == c] for c in ("cpp", "rattle")]
        check(len(a) == len(b) == 12 and sum(x < y for x, y in zip(a, b)) == wins,
              f"incorrect pooled pairs for {field}")
        check([round(statistics.median(x), precision) for x in (a, b)] == expected,
              f"incorrect pooled median for {field}")
    print(f"{len(pairs)} signed replay comparisons and {outputs} outputs verified")
    verify_native_replay()


def verify_native_replay():
    """Bind timing inputs to consecutive verified mainnet range reports."""
    builds = None
    for count, names, digest in (
        (32, ("15985952-split",), "ae8437896a5a9439176690ec3b564767cd0f6b0d70d8b1aa462fb9f86a14e718"),
        (64, ("15986048-native", "15986080-automatic"),
         "ee4a17f8f3b35df10adba9f96e8817474269299cfe8997b046ab3b71905dec6c"),
    ):
        path = LOG.with_name(f"mainnet-native-rattle-{count}-x86_64.jsonl")
        cfg, _ = verify_pairs(path, digest, count, "BLS", 4)
        if builds is None:
            builds = cfg["binaries"]
        check(cfg["binaries"] == builds and list(builds) == ["cpp", "rattle"], "changed replay builds")
        prior = None
        for name in names:
            report = json.loads(LOG.with_name(f"mainnet-{name}.json").read_text())
            start, end, result = report["anchor"], report["end"], report["result"]
            if prior is None:
                check(start["ssz_sha256"] == cfg["start"] and start["slot"] + 1 == int(Path(cfg["first"]).stem),
                      "wrong native replay anchor")
            else:
                check(start == prior, "disconnected native replay ranges")
            check(report["config_sha256"] == cfg["config"] and report["sigma_prime_ssz_match"]
                  and report["independent_http_follower_match"], "missing independent state checks")
            check(result["verified_finality"][:2] == [str(end["slot"]), end["block_root"]]
                  and result["state_root"] == [end["state_root"]], "wrong native finality target")
            check(int(result["blocks"][0]) == end["slot"] - start["slot"]
                  and int(result["verified_columns"][0]) == report["lists"] * 64, "wrong range coverage")
            prior = end
        check(prior["ssz_sha256"] == cfg["expected"] and prior["slot"] == int(Path(cfg["last"]).stem)
              and prior["slot"] + 1 - int(Path(cfg["first"]).stem) == count, "wrong terminal checkpoint")
    print("Native 32- and 64-block signed replay records and 16 timed outputs verified")


def verify_save(name, state, digest):
    checkpoint = LOG.with_name(name + "-8cpu-x86_64.jsonl").read_bytes()
    check(hashlib.sha256(checkpoint).hexdigest() == digest, "changed save timings")
    config, *rows, summary = map(json.loads, checkpoint.splitlines())
    check(config["state"] == state and config["threads"] == 8, "unexpected save workload")
    check([row["pair"] for row in rows] == list(range(1, 7)), "missing save pair")
    times = [row["seconds"] for row in rows]
    medians = {c: statistics.median(t[c] for t in times) for c in ("cpp", "previous_cpp")}
    check(medians == summary["median_seconds"] and
          summary["faster_pairs"] == sum(t["cpp"] < t["previous_cpp"] for t in times) and
          summary["speedup"] == medians["previous_cpp"] / medians["cpp"], "incorrect save summary")


def verify_pairs(path, digest, count, kind, rounds, threads=8):
    raw = path.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == digest, f"changed timing log {path.name}")
    cfg, *rows, summary = map(json.loads, raw.splitlines())
    check(cfg["threads"] == threads and cfg["blocks"] == count and len(rows) == 2 * rounds,
          "wrong workload")
    if "cpus" in cfg:
        check(cfg["cpus"] == list(range(threads)), "wrong CPU set")
    clients = list(cfg["binaries"])
    check(len(clients) == 2 and clients[0] == "cpp", "wrong binaries")
    control = cfg["signature_control"]
    check(control["kind"] == kind and control["outcomes"] == dict.fromkeys(clients, "rejected"),
          "missing negative control")
    for i, row in enumerate(rows):
        pair, position = divmod(i, 2)
        order = clients[::-1] if pair % 2 else clients
        check(row["run"] == pair + 1 and row["client"] == order[position],
              "incorrect alternating order")
        check(row["post"] == cfg["expected"], "wrong final state")
        check(math.isfinite(row["seconds"]) and row["seconds"] > 0, "invalid sample")
        if "cpu_s" in row:
            check(row["cpu_s"] == row["user_s"] + row["system_s"], "wrong CPU time")
    for field in set(rows[0]) - {"run", "client", "post"}:
        a, b = [[row[field] for row in rows if row["client"] == c] for c in clients]
        check(summary["median_" + field] == dict(zip(clients, map(statistics.median, (a, b)))),
              f"incorrect median for {field}")
        if "lower_in_pairs" in summary:
            wins = [sum(x < y for x, y in zip(a, b)), sum(x > y for x, y in zip(a, b))]
            check(summary["lower_in_pairs"][field] ==
                  {**dict(zip(clients, wins)), "tied": rounds - sum(wins)}, f"incorrect pairs for {field}")
    times = summary["median_seconds"]
    check(summary["speedup"] == times[clients[1]] / times["cpp"], "incorrect relative throughput")
    return cfg, rows


def verify(tool, path, digest):
    raw = path.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == digest, f"changed timing log {path.name}")
    rows = iter(map(json.loads, raw.splitlines()))
    cfg = next(rows)
    for name, identifier in (("inputs", "INPUTS"), ("state_root", "STATE"), ("block_root", "BLOCK"),
                             ("images", "IMAGES"), ("post_ssz", "POST")):
        check(cfg[name] == tool[identifier], f"changed {name}")
    clients = tool["CLIENTS"]
    for client in clients:
        check(next(rows) == {"client": client, "warmup": "root" if client == "prysm" else "ssz"},
              "missing warmup")
    eligible = []
    for client in clients:
        control = next(rows)
        check(control["client"] == client, "missing signature control")
        if control["signature_control"] == "rejected":
            check(control["exit"] == 1 and control["output_bytes"] == 0, "invalid control")
            eligible.append(client)
        else:
            check(client == "prysm" and control["exit"] == 0 and
                  control["signature_control"] == "returned_expected_state", "unexpected exclusion")
    check(next(rows) == {"timed": eligible, "excluded": ["prysm"]}, "wrong eligibility")
    check(cfg["runs"] == len(eligible) == 4, "incomplete rotation")
    samples = {c: [] for c in eligible}
    for i in range(cfg["runs"]):
        for client in eligible[i:] + eligible[:i]:
            sample = next(rows)
            check(sample["run"] == i + 1 and sample["client"] == client and sample["check"] == "ssz",
                  "wrong client order or output")
            seconds = sample["seconds"]
            check(math.isfinite(seconds) and seconds > 0, "invalid elapsed time")
            samples[client].append(seconds)
    expected = {c: statistics.median(v) for c, v in samples.items()}
    check(next(rows) == {"median_seconds": expected} and not list(rows), "incorrect medians")
    return cfg


if __name__ == "__main__":
    main()
