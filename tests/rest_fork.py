#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay signed local archives through the Beacon API debug fork-choice routes."""
import argparse
import re
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from backfill_cli import GLOAS_GENESIS, GLOAS_16, GLOAS_HEAD, GLOAS_STATE
from orbit import CONFIG_SHA, EL_GENESIS, GENESIS, GENESIS_SHA, SLOTS, require
from orbit_pending import TARGETS
from rest_block_rewards import field, request, serve, uint

V1 = "/eth/v1/debug/fork_choice"
V2 = "/eth/v2/debug/fork_choice"
HEADS = "/eth/v2/debug/beacon/heads"
ZERO = "0x" + "00" * 32


def root(raw):
    require(len(raw) == 32, "short root")
    return "0x" + raw.hex()


def replay(build, data, work, izar=False, end=15, anchor=0):
    settings, genesis = ((data / "cl/config.yaml", data / "cl/genesis.ssz") if izar else
                         (data / "config.yaml", data / "states/start.ssz"))
    initial = GENESIS if izar else GLOAS_GENESIS
    if izar:
        require(sha256(settings.read_bytes()).hexdigest() == CONFIG_SHA and
                sha256(genesis.read_bytes()).hexdigest() == GENESIS_SHA, "wrong Orb inputs")
    slots = [s for s in SLOTS if s <= end] if izar else list(range(1, end + 1))
    blocks = {s: data / "blocks" / (f"{s}.ssz" if izar else f"{s:08}.ssz") for s in slots}
    states, roots = {0: initial}, {}
    prior = 0
    for slot, path in blocks.items():
        msg = field(path.read_bytes())
        require(uint(msg, 0) == slot, "wrong signed block slot")
        roots[prior], states[slot] = root(msg[16:48]), root(msg[48:80])
        prior = slot
    if izar:
        roots[end], state = TARGETS[end]
        require(states[end] == state, "wrong Orb terminal state")
    else:
        final = (data / "states/before.ssz").read_bytes()
        require(sha256(final).hexdigest() == "1ea9c602812b892466cf2090aff78146afb260c57aac42005c29f9fc15df957b",
                "wrong independent devnet checkpoint")
        for slot in range(end + 1):
            states_at = GLOAS_STATE if slot == 39 else root(final[2224 + slot * 32:2256 + slot * 32])
            block_at = GLOAS_HEAD if slot == 39 else root(final[176 + slot * 32:208 + slot * 32])
            require(states[slot] == states_at and roots.get(slot, block_at) == block_at, "wrong header history")
            roots[slot] = block_at
    archive = work / "archive"
    post = work / "state.ssz"
    base = [build / "beacon", "blocks", "--config", settings, "--threads", "3", "--quiet",
            "--payload-dir", data / "envelopes"]
    if anchor:
        require(roots[anchor] == GLOAS_16, "wrong Gloas anchor")
        source = work / "boundary.ssz"
        subprocess.check_output([*base, "--state-root", initial, "--target-root", roots[anchor],
                                 "--out", source, genesis, *(blocks[s] for s in slots if s <= anchor)],
                                timeout=90)
        genesis = source
    subprocess.check_output([*base, "--state-root", states[anchor], "--target-root", roots[end],
                             "--archive-dir", archive, "--out", post, genesis,
                             *(blocks[s] for s in slots if s > anchor)], timeout=180)
    path, = (archive / "ranges").iterdir()
    common = [build / "beacon-rest", "--config", settings, "--port", "0", "--state-root", states[end]]
    history = ["--archive-state", genesis, "--archive-state-root", states[anchor],
               "--archive-head-root", roots[end], "--archive-range", path]
    flags = ["--archive-fork-choice"]
    if anchor:
        flags += ["--archive-anchor-block", blocks[anchor],
                  "--archive-anchor-envelope", data / "envelopes" / f"{anchor}.ssz"]
    return common, history, flags, post, roots, blocks, path


def schemas(path):
    # Pin the API revision even where the local implementation exposes optional fields.
    expected = {
        "beacon-node-oapi.yaml": "561cdfde7fdfd6491f0f02970af96df1c12fa8b838b5dfc177c01ed9c66576a5",
        "apis/debug/heads.v2.yaml": "8ff745c16c62525e8e5e7d307b988588432f949d8303662baa6110fa05a981b8",
        "apis/debug/fork_choice.yaml": "c8c3000193925d5cd6bc4f7dd9dd17010dee542ef80a14e32067371b8a3410a5",
        "apis/debug/fork_choice.v2.yaml": "d6faaf64888f6c030aa69f2389efd5ed48b7ffe531e0b7721f39e5746f3d5f4d",
        "types/fork_choice.yaml": "d813f0002d2334344ee3e9a2e6650d8ca173d6bc4dd7ac507dce849788434fa2",
    }
    for name, digest in expected.items():
        require(sha256((path / name).read_bytes()).hexdigest() == digest, f"changed API input {name}")
    api = (path / "beacon-node-oapi.yaml").read_text()
    for route, definition, operation in ((V1, "fork_choice", "getDebugForkChoice"),
                                         (V2, "fork_choice.v2", "getDebugForkChoiceV2"),
                                         (HEADS, "heads.v2", "getDebugChainHeadsV2")):
        source = f"apis/debug/{definition}.yaml"
        require(f"  {route}:\n    $ref: './{source}'" in api and
                (path / source).read_text().startswith(f"get:\n  operationId: {operation}\n"),
                f"wrong method or path for {operation}")
    v1, v2 = re.findall(r"required: \[(.+?)\]", (path / "types/fork_choice.yaml").read_text())
    return set(v1.split(", ")), set(v2.split(", "))


def checkpoint(epoch, block):
    return {"epoch": str(epoch), "root": block}


def parent_and_payload(body, mode):
    if mode == "fulu":
        payload = field(body, 320)
        return root(payload[:32]), root(payload[472:504])
    pos = 324 if mode == "gloas" else 33 * 40 + 32 + 3 * 4
    bid = field(field(body, pos))
    return root(bid[:32]), root(bid[64:96])


def ptc(blocks, roots):
    # Minimal Gloas has 16 PTC positions. Each signed block carries exactly
    # one aggregate for its parent in this capture.
    result = {}
    for slot in range(17, 40):
        body = field(field(blocks[slot].read_bytes()), 80)
        aggregate = body[uint(body, 328, 4):uint(body, 332, 4)]
        require(len(aggregate) == 140 and root(aggregate[2:34]) == roots[slot - 1] and
                uint(aggregate, 34) == slot - 1, "wrong signed PTC aggregate")
        votes = bin(uint(aggregate, 0, 2)).count("1")
        result[slot - 1] = [votes, votes * aggregate[42], votes * aggregate[43]]
    require(sum(x[0] for x in result.values()) == 368, "wrong PTC coverage")
    return result


def check_tree(mode, c, heads, roots, blocks, required):
    anchor, boundary, final, width = {"fulu": (0, 0, 0, 8), "gloas": (16, 24, 16, 8),
                                      "izar": (0, 96, 64, 32)}[mode]
    end = max(roots)
    split = mode != "fulu"
    require(set(c) == {"justified_checkpoint", "finalized_checkpoint", "fork_choice_nodes", "extra_data"}
            and c["justified_checkpoint"] == checkpoint(boundary // width, roots[boundary])
            and c["finalized_checkpoint"] == checkpoint(final // width, roots[final]),
            "wrong global fork-choice context")
    require(c["extra_data"] == {"source": "archive", "arrival": "slot_end", "availability": "assumed",
                               "head_root": roots[end], "head_payload_status": "full"}, "wrong replay metadata")
    expected = []
    if split:
        expected.extend((s, "empty") for s in roots if s >= boundary and s != 133)
    expected.append((end, "full"))
    require(heads == {"data": [dict(slot=str(s), root=roots[s], payload_status=status,
                                    execution_optimistic=True) for s, status in expected]}, "wrong debug heads")
    nodes = c["fork_choice_nodes"]
    lookup = {(int(n["slot"]), n["payload_status"]): n for n in nodes}
    require(len(nodes) == len(lookup) == {"fulu": 16, "gloas": 72, "izar": 370}[mode],
            "lost or duplicated a fork-choice node")
    votes = ptc(blocks, roots) if mode == "gloas" else {}
    prior, previous = None, None
    for slot in sorted(s for s in roots if s >= anchor):
        if slot:
            msg = field(blocks[slot].read_bytes())
            parent = root(msg[16:48])
            parent_el, payload = parent_and_payload(field(msg, 80), mode)
        else:
            parent, parent_el, payload = ZERO, EL_GENESIS if split else ZERO, ZERO
        incoming = None if slot == anchor else ("full" if not split or previous == parent_el else "empty")
        if slot != anchor:
            require(parent == roots[prior], "broken branch fixture")
        statuses = ["pending", "empty"] if split else []
        if not split or slot not in (0, 133):
            statuses.append("full")
        reference = lookup[slot, statuses[0]]
        for status in statuses:
            row = lookup[slot, status]
            child = split and status != "pending"
            require(set(row) == required and row["extra_data"] == {}, "bad NodeV2 schema")
            require(row["slot"] == str(slot) and row["block_root"] == roots[slot] and
                    row["parent_root"] == (roots[slot] if child else parent) and
                    row["parent_payload_status"] == ("pending" if child else incoming),
                    f"wrong parent at {slot}/{status}")
            require(row["execution_block_hash"] == (payload if status == "full" else parent_el),
                    f"wrong payload at {slot}/{status}")
            optimistic = slot != 0 and (mode != "izar" or slot != 1 or status == "full")
            require(row["validity"] == ("optimistic" if optimistic else "valid"),
                    f"wrong execution validity at {slot}/{status}")
            require(row["weight"] == str(int(row["weight"])) and int(row["weight"]) >= 0,
                    "invalid node weight")
            for label in ("finalized_checkpoint", "justified_checkpoint"):
                cp = row[label]
                expected_root = roots[int(cp["epoch"]) * width]
                require(cp == reference[label] and (cp == checkpoint(0, ZERO) or
                        cp == checkpoint(int(cp["epoch"]), expected_root)), "wrong checkpoint")
            counts = [row[k] for k in ("payload_attester_count", "payload_availability_yes_count",
                                        "payload_data_availability_yes_count")]
            require(counts == list(map(str, votes.get(slot, [0, 0, 0]))), f"bad PTC seats at {slot}")
        previous, prior = payload, slot
    kind = "pending" if split else "full"
    require(int(lookup[anchor, kind]["weight"]) > 0 and lookup[end, kind]["weight"] == "0",
            "missing votes or artificial boost")
    if mode != "izar":
        # Last aggregate votes for the preceding block. These devnet validators
        # all have 32 ETH effective balances. Exclude the bitlist delimiter.
        body = field(field(blocks[end].read_bytes()), 80)
        att = field(body[uint(body, 208, 4):uint(body, 212, 4)])
        members = bin(int.from_bytes(field(att), "little")).count("1") - 1
        require(root(att[20:52]) == roots[end - 1] and members == 32 and
                lookup[end - 1, kind]["weight"] == str(members * 32 * 10**9), "wrong vote weight")


def reject(command, reason):
    result = subprocess.run(command, text=True, capture_output=True, timeout=30)
    require(result.returncode == 1 and reason in result.stderr and not result.stdout,
            f"expected startup rejection {reason!r}, received {result}")


def check(build, data, tmp, mode, schema):
    izar, gloas = mode == "izar", mode == "gloas"
    end = 135 if izar else 39 if gloas else 15
    common, history, flags, post, roots, blocks, path = replay(build, data, tmp, izar, end, 16 if gloas else 0)
    command = [*common, *history, *flags, post]
    if mode == "fulu":
        cross = tmp / "upgrade"
        cross.mkdir()
        base, history2, flags2, state, *_ = replay(build, data, cross, end=16)
        reject([*base, *history2, *flags2, state], "one fixed fork")
        with serve([*common, *history, post]) as port:
            for route in (V1, V2, HEADS):
                request(port, route, 503, route="")
        reject([*common, *flags, post], "archive requires")
        reject([*common, *history, *flags, *flags, post], "unknown argument")
        reject([*common, *history, "--archive-anchor-block", blocks[1], post], "archive anchor flags require")
        reject([*common, *history, *flags, "--archive-anchor-block", blocks[1], post], "expected anchor block")
        command.insert(-1, "--archive-light")
    if gloas:
        reject([*common, *history, flags[0], post], "expected anchor block")
        reject([*common, *history, *flags[:-2], post], "missing parent payload")
        reject([*common, *history, *flags[:2], blocks[17], *flags[3:], post], "anchor block mismatch")
        for i in (2, 4):
            bad = bytearray(flags[i].read_bytes())
            bad[4] ^= 1
            temp = tmp / "changed.ssz"
            temp.write_bytes(bad)
            reject([*common, *history, *flags[:i], temp, *flags[i + 1:], post], "signature")
    with serve(command) as port:
        def get(route):
            return request(port, route, route="")[0]
        for route in (V2, HEADS, *([V1] if mode == "fulu" else [])):
            _, size = request(port, route, route="")
            require(request(port, route, route="", method="HEAD") == size, "wrong HEAD length")
            request(port, route + "?q=1", 400, route="")
            request(port, route, 405, method="POST", route="")
            request(port, route, 406, accept="application/octet-stream", route="")
        tree, heads = get(V2), get(HEADS)
        require(set(tree) == {"data"}, "wrong V2 envelope")
        c = tree["data"]
        check_tree(mode, c, heads, roots, blocks, schema[1])
        if mode == "fulu":
            legacy = get(V1)
            expected = []
            for n in c["fork_choice_nodes"]:
                old = {k: n[k] for k in schema[0] if not k.endswith("_epoch")}
                old.update(justified_epoch=n["justified_checkpoint"]["epoch"],
                           finalized_epoch=n["finalized_checkpoint"]["epoch"])
                expected.append(old)
            require(legacy == {**c, "fork_choice_nodes": expected}, "wrong legacy projection")
        else:
            request(port, V1, 400, route="")
        if gloas:
            # Model an anchor already recovered by a range requester. Supply
            # the same signed envelope inside the temporary archive.
            manifest = path / "manifest.tsv"
            original = manifest.read_text()
            changed = original.replace("\tnone\tunchecked\n", "\tverified\tunchecked\n", 1)
            require(original != changed, "expected offline archive without anchor envelope")
            manifest.write_text(changed)
            (path / "envelopes/16.ssz").write_bytes(flags[4].read_bytes())
            reject(command, "duplicate fork-choice anchor envelope")
            command = [*common, *history, *flags[:3], post]
            with serve(command) as recovered:
                require(request(recovered, V2, route="")[0] == tree, "recovered anchor changed tree")
            # A bid by itself does not create a full node. Keep all signed
            # blocks and withhold only the final payload from this archive.
            require(changed.endswith("\tverified\n"), "unexpected terminal marker")
            manifest.write_text(changed[:-len("verified\n")] + "pending\n")
            (path / "envelopes/39.ssz").unlink()
            with serve(command) as pending:
                context = request(pending, V2, route="")[0]["data"]
                require(context["extra_data"]["head_payload_status"] == "empty" and
                        context["fork_choice_nodes"] == c["fork_choice_nodes"][:-1] and
                        request(pending, HEADS, route="")[0]["data"] == heads["data"][:-1],
                        "full branch leaked without a terminal envelope")
        # The snapshot owns the serialized context. Mutation cannot substitute
        # data into a published tree, and a fresh replay must refuse the file.
        if not izar:
            (path / "blocks" / f"{end:020}.ssz").write_bytes(b"changed")
        with ThreadPoolExecutor(max_workers=4) as pool:
            require(list(pool.map(get, [V2, HEADS] * 4)) == [tree, heads] * 4, "unstable debug context")
    if not izar:
        reject(command, "missing SSZ slot")
    print(f"{mode} verified {len(c['fork_choice_nodes'])} nodes and {len(heads['data'])} "
          f"fork-choice head{'s' if len(heads['data']) != 1 else ''}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("devnet", type=Path)
    parser.add_argument("--apis", required=True, type=Path)
    parser.add_argument("--orb", type=Path)
    args = parser.parse_args()
    schema = schemas(args.apis)
    for mode in ("fulu", "gloas"):
        with tempfile.TemporaryDirectory() as folder:
            check(args.build, args.devnet, Path(folder), mode, schema)
    if args.orb:
        with tempfile.TemporaryDirectory() as folder:
            check(args.build, args.orb, Path(folder), "izar", schema)
