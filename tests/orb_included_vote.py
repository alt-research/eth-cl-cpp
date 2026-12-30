#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Match a public Orb duty against a signed single in the next block, offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from branch_bids_gossip import chunks, tree
from branch_missed import field, number
from inclusion import GENESIS_VALIDATORS
from orb_attester import snapshot
from orb_probe_history import committee, data_root
from orbit import CONFIG_SHA, require
from orbit_siblings import header_root

RECORD = Path(__file__).resolve().parents[1] / "docs/results/orb-included-13441.json"


def expected(post, child, record):
    # Locate the same-slot aggregate among three competing signed views.
    body = field(field(child), 80)
    votes = body[number(body, 1360, 4):number(body, 1364, 4)]
    offsets = [number(votes, i, 4) for i in range(0, number(votes, 0, 4), 4)] + [len(votes)]
    groups = [votes[a:b] for a, b in zip(offsets, offsets[1:])]
    require(len(groups) == 3 and all(number(v, 4) == 13441 for v in groups),
            "unexpected vote list")
    digest = record["unsigned_probe"]["data_root"]
    vote, = [v for v in groups if data_root(v[4:132]) == digest]
    require(number(vote, 136) == 3 and number(vote, 0, 4) == 144 and number(vote, 132, 4) == 177
            and vote[176] == 1, "unexpected committee bits or SSZ offsets")
    seats = committee(post, 13441)
    require(seats.index(45221) == 128 + 50, "wrong duty")
    indices = [i for i in range(256) if vote[144 + i // 8] & (1 << (i % 8))]
    matches = [dict(committee_index=i // 128, position=i % 128, validator_index=seats[i])
               for i in indices]
    # Izar orders signatures by validator index, independently of seat order.
    rank = sorted(seats[i] for i in indices).index(45221)
    require(rank == 230 and len(matches) == record["matching_seats"] == 231
            and len(vote) == 177 + len(matches) * 2264, "wrong signature list")
    prefix = [(1).to_bytes(32, "little"), (45221).to_bytes(32, "little"), bytes.fromhex(digest[2:])]

    def single(index):
        pos = 177 + index * 2264
        return "0x" + tree([*prefix, chunks(vote[pos:pos + 2264])]).hex()

    require(single(rank) == record["single_attestation_root"], "unexpected signed single")
    return matches, single(rank - 1), data_root(next(v for v in groups if v != vote)[4:132])


def run(args, work):
    record = json.loads(RECORD.read_bytes())
    config, anchor = args.config.resolve(), args.anchor.resolve()
    validator = args.build.resolve() / "orb-validator"
    files = [args.range / "blocks" / f"{slot:020d}.ssz" for slot in range(13441, 13444)]
    envelope = args.range / "envelopes/13441.ssz"

    def check(path, digest):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"wrong input {path}")

    require(record["config_sha256"] == CONFIG_SHA, "changed config pin")
    check(config, CONFIG_SHA)
    check(anchor, record["post_states_sha256"]["13440"])
    for slot, path in enumerate(files, 13441):
        check(path, record["blocks_sha256"][str(slot)])
    check(envelope, record["envelope_sha256"])
    parent, voted, tip = (record[name] for name in ("parent", "voted", "tip"))
    for header in (parent, voted, tip):
        require(header_root(header["message"]) == header["root"], "header root mismatch")

    # Reconstruct the public replies recorded at duty time. The fixture has
    # no signed descendants, signing directory, historical results or keys.
    duty = work / "duty"
    duty.mkdir()
    docs = {"genesis": dict(data=dict(genesis_time="1798466460",
                                     genesis_validators_root=GENESIS_VALIDATORS,
                                     genesis_fork_version="0x10882295")),
            "contract": dict(data=dict(chain_id="708091751",
                                       address="0x00000000219ab540356cBB839Cbe05303d7705Fa")),
            "attestation": dict(data=record["duty_response"])}
    for name, sync, header in (("head", "sync", parent), ("child", "child-sync", voted)):
        docs[name] = dict(execution_optimistic=False, finalized=False, data=dict(
            canonical=True, root=header["root"], header=dict(message=header["message"])))
        docs[sync] = dict(data=dict(head_slot=header["message"]["slot"], sync_distance="0",
                                    is_syncing=False, is_optimistic=False, el_offline=False))
    for name, doc in docs.items():
        (duty / (name + ".json")).write_text(json.dumps(doc))
    (duty / "state.ssz").write_bytes(anchor.read_bytes())
    (duty / "block.ssz").write_bytes(files[0].read_bytes())
    before = snapshot(work)
    result = subprocess.check_output([validator, "probe-duty", config, "13441", "45221", "--fixture", duty],
                                     cwd=work, timeout=60)
    require(snapshot(work) == before and json.loads(result) == record["unsigned_probe"],
            "unsigned duty mismatch or side effect")

    # Start the subsequent signed checks from a fresh replay of the duty
    # block. Check its post-state against the separate public SSZ download.
    post = work / "post.ssz"
    subprocess.run([args.build / "beacon", "blocks", "--config", config, "--out", post,
                    "--state-root", parent["message"]["state_root"], "--target-root", voted["root"],
                    anchor, files[0]], check=True, timeout=60, stdout=subprocess.DEVNULL)
    check(post, record["post_states_sha256"]["13441"])
    matches, adjacent, other = expected(post.read_bytes(), files[1].read_bytes(), record)
    history = [validator, "probe-history", config, "13441", voted["message"]["state_root"], post,
               tip["message"]["parent_root"], files[1], envelope, "--expect-data-root"]
    digest = record["unsigned_probe"]["data_root"]
    actual = json.loads(subprocess.check_output([*history, digest], timeout=60))
    require(actual.pop("matches") == matches and actual == record["vote_from_signed_child"]
            and actual["dependent_root"] == record["expected_assignment"]["duty_root"],
            "signed child differs from predicted committee or prepared vote")
    verify = [args.build / "inclusion", config, post, voted["message"]["state_root"], "45221",
              "13441", *files[1:], "--vote-head", voted["root"], "--tip", tip["root"],
              "--pubkey", record["validator_public_key"], "--genesis-root", GENESIS_VALIDATORS,
              "--single-root"]
    single = record["single_attestation_root"]
    evidence = subprocess.check_output([*verify, single], text=True, timeout=60).splitlines()
    first, second = record["inclusion_output"]
    require(evidence == [first + " single_root " + single, second], "inclusion result changed")
    if "finalized_recheck" in record:
        require(record["finalized_recheck"]["output"] == evidence, "finalized evidence differs")
    for cmd, error in (([*history, other], "attestation data root mismatch"),
                       ([*verify, adjacent], "no matching vote"),
                       ([*verify, digest], "no matching vote")):
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        require(res.returncode == 1 and not res.stdout and error in res.stderr,
                "accepted a different signed view, neighboring signature or unsigned root")
    print(*evidence, sep="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--anchor", type=Path, required=True, help="slot 13440 post-block SSZ")
    parser.add_argument("--range", type=Path, required=True, help="archive with blocks 13441–13443")
    with tempfile.TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
