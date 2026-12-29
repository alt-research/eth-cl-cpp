#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare production validator selection and committee duties with pinned client tests."""
import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
import subprocess

from upstream_extra import pinned, require

ETH = 10**9
EMPTY = {"error": "there are no active validators"}
OUTSIDE = {"error": "there is no such validator"}


def match(pattern, text):
    found = re.search(pattern, text)
    require(found, f"missing fixture field {pattern}")
    return found[1]


def integers(text):
    return [int(x) for x in re.findall(r"\d+", text)]


def shuffle(seed, count, rounds):
    """Spec compute_shuffled_index for cases that compare two upstream code paths."""
    tags = [seed + bytes([r]) for r in range(rounds)]
    pivots = [int.from_bytes(sha256(tag).digest()[:8], "little") % count for tag in tags]
    sources = {}

    def at(index):
        for r, pivot in enumerate(pivots):
            flip = (pivot - index) % count
            pos = max(index, flip)
            key = r, pos // 256
            if key not in sources:
                sources[key] = sha256(tags[r] + key[1].to_bytes(4, "little")).digest()
            if sources[key][pos // 8 % 32] & (1 << (pos % 8)):
                index = flip
        return index

    return at


def reference(row):
    # Lodestar's equivalence matrix has no literal expected indices. Compute
    # the random draw and lookup separately, including candidate wraparound.
    seed, active = bytes.fromhex(row["seed"]), row["candidates"]
    width, maximum = (2, 2048 * ETH) if row["electra"] else (1, 32 * ETH)
    at = shuffle(seed, len(active), row["rounds"])
    indices, result = {}, []
    for i in range(100000):
        j = i % len(active)
        if j not in indices:
            indices[j] = active[at(j)]
        validator = indices[j]
        chunk, offset = divmod(i * width, 32)
        if offset == 0:
            random = sha256(seed + chunk.to_bytes(8, "little")).digest()
        draw = int.from_bytes(random[offset:offset + width], "little")
        if row["balances"][validator] * (256**width - 1) >= maximum * draw:
            result.append(validator)
            if len(result) == row["size"]:
                return result
    raise ValueError("incomplete reference sample")


def sample(mode, key, balances, candidates, size, electra=True, rounds=90, **options):
    require(len(key) == 32, "wrong duty seed size")
    return dict(mode=mode, seed=key.hex(), balances=balances, candidates=list(candidates),
                size=size, electra=electra, rounds=rounds, **options)


def lodestar(refs):
    source = pinned(refs / "lodestar/src/state_transition/utils/committee_indices_test.zig",
                    "3d85a5fc685b48c69edab32dc84bbc95e8f515954b58f95fe906d952f80c45c0")
    tests = dict(re.findall(r'^test "([^"]+)" \{([\s\S]*?)^\}', source, re.M))

    def array(text, name):
        return integers(match(r"const " + name + r" = \[_\]u\d+\{([^}]*)\}", text))

    def key(text):
        return bytes([int(match(r"@splat\((0x[\da-f]+|\d+)\)", text), 0)]) * 32

    def balances(text):
        n = int(match(r"testBalances\((\d+)\)", text))
        base, scale, cycle = map(int, re.search(r"@intCast\((\d+) \+ (\d+) \* \(i % (\d+)\)\)", source).groups())
        return [(base + scale * (i % cycle)) * ETH for i in range(n)]

    # Fixed proposer, sync committee and unshuffled Gloas payload committee rows.
    p = tests["computeProposerIndex matches reference vectors"]
    s = tests["computeSyncCommitteeIndices matches reference vectors"]
    for fork in ("phase0", "electra"):
        modern = fork == "electra"
        want = int(match(r"@as\(u32, (\d+)\), " + fork + "_index", p))
        stake = balances(p)
        yield "Lodestar", fork + " proposer", sample("proposer", key(p), stake, range(len(stake)), 1, modern), [want]
        stake = balances(s)
        want = array(s, "expected_" + fork)
        row = sample("sync", bytes(array(s, "seed")), stake, range(len(stake)), len(want), modern)
        yield "Lodestar", fork + " sync", row, want
    p = tests["computePtcIndices matches naive reference vector"]
    stake, want = balances(p), array(p, "expected")
    yield "Lodestar", "ptc", sample("ptc", key(p), stake, range(len(stake)), len(want)), want
    p = tests["computePtcIndicesForEpoch matches naive reference vector"]
    stake, want, offsets = balances(p), array(p, "expected"), array(p, "slot_offsets")
    start, slots, size = integers(" ".join(re.findall(r"^        (\d+),$", p, re.M)))
    require(len(want) == slots * size and len(offsets) == slots + 1, "bad PTC epoch")
    for i in range(slots):
        row = sample("ptc", key(p), stake, range(offsets[i], offsets[i+1]), size, slot=start+i)
        yield "Lodestar", f"ptc slot {start+i}", row, want[i*size:(i+1)*size]

    low = tests["computeSyncCommitteeIndicesInto matches getCommitteeIndices on low-balance sets"]
    sizes, rounds = (integers(x) for x in re.findall(r"for \(\[_\]\w+\{([^}]+)\}", low))
    require("2 * i + 1" in low and "32 + 32 * (i % 7)" in low, "changed sparse validator mapping")
    for count, r in product(sizes, rounds):
        stake = [(32 + 32 * (i % 7)) * ETH for i in range(count * 2)]
        row = sample("sync", key(low), stake, range(1, count * 2, 2), 32, rounds=r)
        yield "Lodestar-equivalence", f"{count} active, {r} rounds", row, reference(row)
    for name, case in tests.items():
        if "on random value" in name or "on the largest random value" in name:
            value = int(match(r"seed\[0\.\.8\], (\d+), \.little", case))
            seed = value.to_bytes(32, "little")
            draw = int(match(r"expectEqual\((\d+), firstRandomValue", case))
            require(int.from_bytes(sha256(seed + bytes(8)).digest()[:2], "little") == draw, "wrong draw")
            increment = int(match(r"u16, @splat\((\d+)\)", case))
            ids = array(case, "active_indices")
            row = sample("sync", seed, [increment * ETH] * len(ids), ids, 32)
            yield "Lodestar-equivalence", f"draw {draw}", row, reference(row)
    one = tests["computeSyncCommitteeIndices with one random byte matches getCommitteeIndices"]
    stake = [v * ETH for v in array(one, "effective_balance_increments")]
    row = sample("sync", key(one), stake, array(one, "active_indices"), 32, False)
    yield "Lodestar-equivalence", "single byte", row, reference(row)
    for kind, error in (("empty active indices", EMPTY), ("out-of-bounds candidate index", OUTSIDE)):
        case = tests["getCommitteeIndices rejects " + kind]
        row = sample("sync", key(case), [v * ETH for v in array(case, "increments")],
                     array(case, "active_indices"), 1, False)
        yield "Lodestar-rejection", kind, row, error


def prysm(refs):
    root = refs / "prysm/beacon-chain/core"
    validators = pinned(root / "helpers/validators_test.go",
                        "1aa2659cf693626a4cd3d5ca37fd2a2be8cc7cc291de483ebfcdffabb7ee499e")
    committee = pinned(root / "helpers/beacon_committee_test.go",
                       "c1d7bfe59f56ffae0d6cf5420ac28b06319e8d12265de8dac8eee5ddb0ed9f55")
    lookahead = pinned(root / "gloas/proposer_lookahead_test.go",
                       "7e0036fdb4341542e640c5490d97ffddcd54e651c5b9ffa6df1f61bff911174e")

    def test(source, name):
        return source.split("func Test" + name + "(", 1)[1].split("\n}", 1)[0]

    proposer = test(validators, "ComputeProposerIndex")
    key = match(r'ToBytes32\(\[\]byte\("([^"]+)"\)', proposer).encode().ljust(32, b"\0")
    mapping = {"params.BeaconConfig().MaxEffectiveBalance": 32 * ETH,
               "params.BeaconConfig().MaxEffectiveBalanceElectra": 2048 * ETH, "1": 1}
    cases = proposer.split("for _, tt := range tests")[0]
    for name, body in re.findall(r'name:\s+"([^"]+)",(.*?)(?=\n\t\t\},)', cases, re.S):
        stake = [mapping[v] for v in re.findall(r"EffectiveBalance: ([^}]+)\}", body)]
        ids = integers(match(r"indices: \[\]primitives.ValidatorIndex\{([^}]*)\}", body))
        row = sample("proposer", key, stake, ids, 1, "isElectraOrAbove: true" in body)
        if "wantedErr:" in body:
            error = {"empty active indices list": EMPTY, "active index out of range": OUTSIDE}
            yield "Prysm-rejection", name, row, error[match(r'wantedErr: "([^"]+)"', body)]
        else:
            yield "Prysm", name, row, [int(match(r"want: (\d+)", body))]

    # The Go fixture sets only ExitEpoch. Its zero balances exercise the
    # exact zero draw path in Phase0 selection, also across an epoch boundary.
    proposer = test(validators, "BeaconProposerIndex_OK")
    count = int(match(r"MinGenesisActiveValidatorCount = (\d+)", proposer))
    count //= int(match(r"MinGenesisActiveValidatorCount/(\d+)", proposer))
    for slot, index in re.findall(r"slot:\s+(\d+),\s+index: (\d+)", proposer):
        yield "Prysm", "proposer at " + slot, dict(mode="slot", count=count, slot=int(slot)), int(index)

    fulu = test(validators, "BeaconProposerIndexAtSlotFulu")
    entries = [0] * int(match(r"ValidatorIndex, (\d+)\)", fulu))
    for offset, index in re.findall(r"lookahead\[(\d+)\] = (\d+)", fulu):
        entries[int(offset)] = int(index)
    slots = [int(v) for v in re.findall(r"BeaconProposerIndexAtSlot\(t.Context\(\), st, (\d+)\)", fulu)]
    indices = [int(v) for v in re.findall(r"primitives.ValidatorIndex\((\d+)\), idx", fulu)]
    require(len(slots) == len(indices) == 3, "incomplete Fulu lookahead")
    row = dict(mode="lookahead", entries=entries, slot=int(match(r"Slot:\s+(\d+)", fulu)), slots=slots)
    yield "Prysm", "Fulu lookahead", row, [[s, i] for s, i in zip(slots, indices)]

    votes = test(committee, "CommitteeAssignments_CanRetrieve")
    count = 32 * int(match(r"Validator, (\d+)\*params.BeaconConfig", votes))
    state = 32 * int(match(r"Slot:\s+(\d+) \* params", votes))
    activation = int(match(r"activationEpoch = (\d+)", votes))
    for member, body in re.findall(r"\bindex:\s+(\d+),([\s\S]*?)\n\t\t\}", votes):
        row = dict(mode="assign", slot=state, activation=activation, count=count, member=int(member),
                   at=int(match(r"slot:\s+(\d+)", body)), index=int(match(r"committeeIndex: (\d+)", body)))
        members = integers(match(r"committee:\s+\[\]primitives.ValidatorIndex\{([^}]+)\}", body))
        proposal = int(match(r"proposerSlot:\s+(\d+)", body)) if "proposerSlot:" in body else 0
        yield "Prysm", "assignment " + member, row, dict(committee=members, proposal=proposal)

    # Adapt Prysm's relational EIP-8045 check using zero RANDAO mixes, no
    # genesis keys or signed blocks. The initial proposer is chosen at runtime.
    count = int(match(r"DeterministicGenesisStateGloas\(t, (\d+)\)", lookahead))
    yield "Prysm-invariant", "slash exclusion", dict(mode="slash", slot=0, count=count, balance=32*ETH), None


def grandine(refs):
    source = pinned(refs / "grandine/helper_functions/src/accessors.rs",
                    "4601b70d136330c6836b124ace1cf0457a5b3a2b18eaa53d8f6b4af0122b72ef")
    active = source.split("fn test_get_active_validator_indices()")[1].split("\n    }")[0]
    exits = [int(v) for v in re.findall(r"exit_epoch: (\d+)", active)]
    row = dict(mode="active", slot=int(match(r"slot: (\d+)", active)), count=len(exits), exit=exits, minimal=True)
    yield "Grandine", "active", row, integers(match(r"assert_equal\(indices, \[([^\]]+)\]", active))
    case = source.split("fn test_get_upcoming_proposal_slots_skips_past_and_pre_gloas_slots()")[1]
    case = case.split("\n    }")[0]
    entries = [0] * int(match(r"lookahead = \[0; (\d+)\]", case))
    for at, index in re.findall(r"lookahead\[(\d+)\] = (\d+)", case):
        entries[int(at)] = int(index)
    slot = int(match(r"\n +slot: (\d+)", case))
    first = slot // 8 * 8
    row = dict(mode="lookahead", entries=entries, slot=slot, slots=list(range(first, first+len(entries))),
               minimal=True, gloas=int(match(r"upgrade_once\(Phase::Gloas, (\d+)\)", case)),
               owners=integers(match(r"HashSet::from\(\[([^\]]+)\]", case)))
    yield "Grandine", "Gloas boundary", row, [[int(s), int(i)] for s, i in re.findall(r"\((\d+), (\d+)\)", case)]


def lighthouse(refs):
    source = pinned(refs / "lighthouse/consensus/types/tests/committee_cache.rs",
                    "0f8651de55368df4ecd592c34ae4306634b0971d96bf967689ae67a13a00a5ba")
    case = source.split("fn shuffles_for_the_right_epoch()")[1].split("\n}")[0]
    current = int(match(r"epoch = Epoch::new\((\d+)\)", case))
    # Lighthouse's minimum_validator_count equals slots_per_epoch. The
    # explicit distinct RANDAO vector supersedes all earlier block history.
    require("Hash256::from_low_u64_be" in case and "epoch + 2" in case, "wrong cache test")
    for slots, mixes, rounds in ((32, 65536, 90), (8, 64, 10)):
        count = slots * int(match(r"minimum_validator_count\(\) \* (\d+)", case))
        row = dict(mode="cache", minimal=slots == 8, slot=slots*current, count=count)
        expected = []
        for epoch in range(current + 2):
            mix = ((epoch - 2) % mixes).to_bytes(32, "big")
            seed = sha256(b"\x01\0\0\0" + epoch.to_bytes(8, "little") + mix).digest()
            at = shuffle(seed, count, rounds)
            expected.append([at(i) for i in range(count)])
        yield "Lighthouse-equivalence", f"{slots} slots", row, expected


def run(binary, refs):
    cases = [item for source in (lodestar, prysm, grandine, lighthouse) for item in source(refs)]
    counts = Counter(group for group, *_ in cases)
    require(counts == {"Lodestar": 9, "Lodestar-equivalence": 51, "Lodestar-rejection": 2,
                       "Prysm": 16, "Prysm-rejection": 2, "Prysm-invariant": 1, "Grandine": 2,
                       "Lighthouse-equivalence": 2}, f"incomplete duty inventory {counts}")
    batch = "".join(json.dumps(row) + "\n" for _, _, row, _ in cases)
    results = subprocess.check_output([binary], input=batch, text=True, timeout=120).splitlines()
    require(len(results) == len(cases), "wrong number of responses")
    for (group, case, row, expected), value in zip(cases, results):
        actual = json.loads(value)
        if expected is None:
            require(group == "Prysm-invariant" and len(actual["schedule"]) == 64 and
                    actual["target"] not in actual["schedule"][32:], "slashed proposer in lookahead")
            continue
        if "owners" in row:
            actual = [pair for pair in actual if pair[1] in row["owners"]]
        require(actual == expected, f"{group}: {case}: {str(actual)[:250]} != {str(expected)[:250]}")
    print("Duty outputs matched 9 Lodestar, 16 Prysm and 2 Grandine fixtures, plus 4 expected rejections.")
    print("Compared 51 Lodestar samples and 2 Lighthouse epoch windows to Python and checked Prysm slash exclusion.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("refs", type=Path)
    args = parser.parse_args()
    run(args.binary, args.refs)
