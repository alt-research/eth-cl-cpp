#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Advance Gloas finality from an earlier attested header in Ethrex's Sepolia capture.

Ethrex bf2962772cfb218d11bd0379dc0b3415a99244d0 supplies the original
responses. They provide no proof of finality for the earlier header.
These offline replays explicitly trust its block root as a test input.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from branch_gossip import raw_snappy
from ethrex_http import binary_reply, raw_hex
from ethrex_light import DIGESTS, change, status
from orbit import require
from orbit_siblings import header_root


CAPTURE = Path("ethrex/tooling/partial/testdata/sepolia")
EARLY = "0x9b0fcd08faadcff377fe5c35bbb34ee6b541f55313d1f9345429424c365806d7"
ZERO = "0x" + "00" * 32


def pair(left, right):
    return "0x" + sha256(raw_hex(left) + raw_hex(right)).hexdigest()


def committee_root(committee):
    def key_root(key):
        raw = raw_hex(key)
        require(len(raw) == 48, "wrong public key width")
        return "0x" + sha256(raw + bytes(16)).hexdigest()

    layer = [key_root(k) for k in committee["pubkeys"]]
    require(len(layer) == 512, "wrong Sepolia committee size")
    while len(layer) != 1:
        layer = [pair(left, right) for left, right in zip(layer[::2], layer[1::2])]
    return pair(layer[0], key_root(committee["aggregate_pubkey"]))


def prove(index, node, branch, root):
    require(index.bit_length() == len(branch) + 1, f"wrong depth at {index}")
    path = index
    for sibling in branch:
        node = pair(sibling, node) if path & 1 else pair(node, sibling)
        path >>= 1
    require(node == root, f"wrong proof at generalized index {index}")


def earlier_bootstrap(files):
    # Gloas generalized indices from Ethrex tooling/partial/src/light_client/sync.rs
    # and consensus-specs/specs/gloas/light-client/sync-protocol.md.
    boot = files["bootstrap"]["data"]
    previous, update = [item["data"] for item in files["updates"]]
    header = update["attested_header"]
    state = header["beacon"]["state_root"]
    require(header_root(header["beacon"]) == EARLY, "unexpected early attested root")
    committee = previous["next_sync_committee"]
    require(committee == boot["current_sync_committee"], "period 1390 committee mismatch")
    current = committee_root(committee)
    following = committee_root(update["next_sync_committee"])
    original = boot["current_sync_committee_branch"]
    witness = update["next_sync_committee_branch"]
    prove(2945, current, original, boot["header"]["beacon"]["state_root"])
    prove(2946, following, witness, state)

    # Nodes 2944..2947 are inactivity scores, current and next committees,
    # and latest_block_hash. Only reuse the later inactivity-scores root if
    # the earlier witness commits to the exact pair at 1472.
    require(pair(original[0], current) == witness[1], "different inactivity-scores root")
    require(witness[0] == header["execution_block_hash"], "wrong execution parent")
    branch = [original[0], pair(following, witness[0]), *witness[2:]]
    prove(2945, current, branch, state)
    for obj in (update, files["finality_update"]["data"]):
        attested = obj["attested_header"]
        prove(735, header_root(obj["finalized_header"]["beacon"]), obj["finality_branch"],
              attested["beacon"]["state_root"])
        prove(2856, attested["execution_block_hash"], attested["execution_branch"],
              attested["beacon"]["body_root"])
    return dict(version="gloas", data=dict(header=header, current_sync_committee=committee,
                                         current_sync_committee_branch=branch))


def full_ssz(wrapper):
    # The local SSZ CLI consumes full updates only. Promote the two shorter
    # responses by inserting zero-valued fields independently of C++.
    body = binary_reply(wrapper).body
    if "header" in wrapper["data"]:
        require(len(body) == 25472, "unexpected bootstrap width")
        return body
    if "next_sync_committee" not in wrapper["data"]:
        header_size = 112 + 32 + 11 * 32
        signed_tail = 64 + 96 + 8  # participation bits, signature and signature slot
        finality = body[header_size:-signed_tail] or bytes(header_size + 9 * 32)
        body = body[:header_size] + bytes(513 * 48 + 11 * 32) + finality + body[-signed_tail:]
    require(len(body) == 26424, "unexpected update width")
    return body


def run(light, refs, tmp):
    files = {}
    for name, digest in DIGESTS.items():
        raw = (refs / CAPTURE / f"{name}.json").read_bytes()
        require(sha256(raw).hexdigest() == digest, f"wrong Ethrex {name}.json")
        files[name] = json.loads(raw)
    config = tmp / "config.yaml"
    config.write_text(json.dumps({"PRESET_BASE": "mainnet", **files["spec"]["data"]}))
    genesis = files["genesis"]["data"]["genesis_validators_root"]
    boot = earlier_bootstrap(files)
    early = boot["data"]["header"]
    published = files["bootstrap"]["data"]["header"]
    previous, update = files["updates"]
    finality, optimistic = files["finality_update"], files["optimistic"]
    newer, older = (u["data"]["attested_header"] for u in (finality, optimistic))
    now = int(finality["data"]["signature_slot"])
    trusted = files["finalized_header"]["data"]["root"]
    require(published == finality["data"]["finalized_header"] and
            header_root(published["beacon"]) == trusted and
            [int(h["beacon"]["slot"]) for h in (early, published, older, newer)] ==
            [11386944, 11393472, 11393546, 11393552], "unexpected Sepolia timeline")
    accepted = rejected = 0

    def check(label, *updates, anchor=boot, root=EARLY, clock=now, final=early, head=early, error=None):
        nonlocal accepted, rejected
        expected = [status("finalized", final), status("optimistic", head)]
        for mode in ("json", "ssz", "ssz_snappy"):
            cmd = [light, *(["--beacon-json"] if mode == "json" else []),
                   config, genesis, root, str(clock)]
            for i, obj in enumerate((anchor, *updates)):
                path = tmp / f"packet-{i}.{mode}"
                if mode == "json":
                    path.write_text(json.dumps(obj))
                    cmd.append(path)
                else:
                    body = full_ssz(obj)
                    path.write_bytes(body if mode == "ssz" else raw_snappy(body))
                    cmd.append(f"gloas:{path}")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            reason = f"{label} {mode} returned {result.returncode}: {result.stdout} {result.stderr}"
            if error is None:
                # Only the JSON file mode prints the execution commitment.
                rows = expected if mode == "json" else [r.split(" execution_hash ")[0] for r in expected]
                require(result.returncode == 0 and not result.stderr and result.stdout.splitlines() == rows,
                        reason)
                accepted += 1
            else:
                require(result.returncode == 1 and not result.stdout and
                        result.stderr == f"light: {error}\n", reason)
                rejected += 1

    # First authenticate the earlier attestation's signature from the original
    # checkpoint. Then explicitly trust its root in a fresh store for each run.
    check("signed source", update, anchor=files["bootstrap"], root=trusted, final=published, head=published)
    check("derived checkpoint", clock=int(early["beacon"]["slot"]))
    check("learn next committee", update, clock=int(update["data"]["signature_slot"]))
    check("optimistic only", optimistic, head=older)
    check("advance without next committee", finality, final=published, head=newer)
    check("advance with next committee", update, optimistic, finality, final=published, head=newer)
    check("late committee and older head", finality, update, optimistic, final=published, head=newer)
    check("repeat finality", update, finality, finality, final=published, head=newer)

    check("wrong anchor", root=trusted, error="bootstrap differs from trusted block")
    for index in (0, 1, 2):
        check(f"corrupt witness {index}", anchor=change(boot, "current_sync_committee_branch", index),
              error="invalid bootstrap committee proof")
    check("original witness at earlier slot",
          anchor=change(boot, "current_sync_committee_branch",
                        value=files["bootstrap"]["data"]["current_sync_committee_branch"]),
          error="invalid bootstrap committee proof")
    check("unknown earlier period", previous, error="unknown signing committee")
    check("premature finality", optimistic, finality, clock=now - 1, error="invalid update slots")
    check("other proven header", update, change(finality, "finalized_header", value=early),
          error="invalid finality branch")
    check("unproved finality", change(finality, "finality_branch", value=[ZERO] * 9),
          error="finalized header without proof")
    check("stale after finalization", update, finality, update, error="stale update")
    check("bad late signature", finality, change(optimistic, "sync_aggregate", "sync_committee_signature"),
          error="bad sync committee signature")
    # Once learned, a different period-1391 committee must be rejected before
    # accepting any newer head, even when the signed finality data is intact.
    wrong = change(finality, "next_sync_committee", value=previous["data"]["next_sync_committee"])
    wrong = change(wrong, "next_sync_committee_branch", value=previous["data"]["next_sync_committee_branch"])
    check("conflicting committee", update, wrong, error="conflicting committee")
    require((accepted, rejected) == (24, 36), "incomplete finality replay matrix")
    print("Ethrex Sepolia Gloas finality advanced from 11386944 to 11393472, optimistic 11393552.")
    print(f"Across JSON, SSZ and Snappy, {accepted} accepted and {rejected} rejected.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-files", action="store_true")
    parser.add_argument("light", type=Path, nargs="?")
    parser.add_argument("refs", type=Path, nargs="?")
    args = parser.parse_args()
    if args.list_files:
        for name in DIGESTS:
            print(CAPTURE / f"{name}.json")
    elif args.light and args.refs:
        with TemporaryDirectory() as directory:
            run(args.light, args.refs, Path(directory))
    else:
        parser.error("supply light and refs, or use --list-files")
