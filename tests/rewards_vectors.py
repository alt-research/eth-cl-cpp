# SPDX-License-Identifier: GPL-3.0-only
"""Check attestation-only rewards against pinned minimal epoch-processing vectors."""
import argparse
import http.client
import json
from math import isqrt
from pathlib import Path
import selectors
from struct import unpack_from
import subprocess
import tempfile
from urllib.parse import urlsplit


# The official pre_epoch precedes justification and inactivity updates. The
# official post includes the rewards step, including Phase 0 proposer income.
CASES = (
    ("phase0", "full_attestation_participation", 1,
     "0xb55aa8396495e4033fc545899a9d322d5384a40a069660f3d34146f0affdb0cf",
     "0x618cd76124e6f04ed25feb22e6d9a872beebdf2a942467f436849b10edbb2e87"),
    ("phase0", "almost_empty_attestations", 1,
     "0xd22d02c3766f88e067dbaf995632efd959b17fbebd4f8d7a2d4130bc6fd89642",
     "0x9082eeaf37572cd06b9a2da72e5e79c2f779f470a9d2e45933e86bc5d2b693d8"),
    ("altair", "almost_empty_attestations_with_leak", 7,
     "0x222ba29157003c9b7e19b03095580b93e27718ecb4b932e7d76a6a42c847f455",
     "0x74d22277183717b5c9ebd4ab61b80c1aed7eaec8694da44cf8c397e2b65eabca"),
)
GWEI = 10**9
TOTAL_ROOT = isqrt(64 * 32 * GWEI)


def offset(state, pos):
    return unpack_from("<I", state, pos)[0]


def balances(state):
    # In both minimal layouts the balances list follows the validator registry.
    return unpack_from("<64Q", state, offset(state, 4364))


def phase0(pre, gains):
    # These snapshots cover all 16 distinct four-member committees exactly once.
    pending = pre[offset(pre, 6928):offset(pre, 6932)]
    starts = unpack_from("<16I", pending)
    assert starts[0] == 64
    included = [0] * 64
    for start, end in zip(starts, (*starts[1:], len(pending))):
        delay, proposer = unpack_from("<QQ", pending, start + 132)
        bits = pending[end - 1]
        assert delay == 1 and end - start == 149 and bits >> 4 == 1
        included[proposer] += bin(bits & 15).count("1")  # strip SSZ bitlist delimiter
    participants = sum(included)
    assert participants in (16, 64) and max(included) * 4 == participants

    def ideal(eth):
        base = eth * GWEI * 64 // TOTAL_ROOT // 4
        share = str(base * participants // 64)
        return dict(source=share, target=share, head=share,
                    inclusion_delay=str(base - base // 8), inactivity="0")

    base = 32 * GWEI * 64 // TOTAL_ROOT // 4
    missed = dict(source=str(-base), target=str(-base), head=str(-base), inclusion_delay="0", inactivity="0")
    # Subtract only the proposer's share. Even an attesting proposer gets its
    # own inclusion reward, while a non-attesting proposer gets none here.
    net = [gain - n * (base // 8) for gain, n in zip(gains, included)]
    assert sum(value > 0 for value in net) == participants
    if participants == 16:
        assert any(n and value < 0 for n, value in zip(included, net))
    return ideal, net, [ideal(32) if value > 0 else missed for value in net]


def altair(pre, gains):
    flags = pre[offset(pre, 6928):offset(pre, 6932)]
    scores = unpack_from("<64Q", pre, offset(pre, 7057))
    assert flags.count(7) == 16 and flags.count(0) == 48 and set(scores) == {8}
    zero = dict(source="0", target="0", head="0", inactivity="0")
    # During the leak, rewards vanish and a missed target raises the score
    # before applying Altair's inactivity penalty. No penalty for a missed head.
    base = 32 * (GWEI * 64 // TOTAL_ROOT)
    missed = dict(source=str(-(base * 14 // 64)), target=str(-(base * 26 // 64)),
                  head="0", inactivity=str(-(32 * GWEI * (8 + 4) // (4 * 50331648))))
    return lambda eth: zero, gains, [zero if bits else missed for bits in flags]


def query(port, epoch, ids, code=200):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST", f"/eth/v1/beacon/rewards/attestations/{epoch}", json.dumps(ids),
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        body = json.loads(response.read())
        assert response.status == code, (response.status, body)
        return body
    finally:
        conn.close()


def check(args, fork, case, epoch, root, post_root):
    folder = (args.refs / "vectors/tests/minimal" / fork /
              "epoch_processing/rewards_and_penalties/pyspec_tests" / case)
    config = folder / "config.yaml"
    with tempfile.TemporaryDirectory() as tmp:
        def snapshot(name, trusted):
            out = Path(tmp) / name
            subprocess.run([args.build / "beacon", "state", "--config", config, "--state-root", trusted,
                            "--out", out, folder / (name + ".ssz_snappy")],
                           check=True, stdout=subprocess.DEVNULL, timeout=10)
            return out.read_bytes()

        pre, post = snapshot("pre_epoch", root), snapshot("post", post_root)
    assert unpack_from("<Q", pre, 40)[0] == (epoch + 2) * 8 - 1
    gains = [b - a for a, b in zip(balances(pre), balances(post))]
    ideal, net, rows = (phase0 if fork == "phase0" else altair)(pre, gains)
    assert [sum(map(int, row.values())) for row in rows] == net
    totals = [dict(validator_index=str(i), **row) for i, row in enumerate(rows)]
    ideals = [dict(effective_balance=str(n * GWEI), **ideal(n)) for n in range(1, 33)]
    with subprocess.Popen([args.build / "beacon-rest", "--port", "0", "--config", config,
                           "--state-root", root, folder / "pre_epoch.ssz_snappy"],
                          stdout=subprocess.PIPE, text=True) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                assert selector.select(10), "server startup timed out"
            url = urlsplit(proc.stdout.readline().strip())
            assert url.hostname == "127.0.0.1" and url.port
            assert query(url.port, epoch, []) == {
                "execution_optimistic": False, "finalized": False,
                "data": {"ideal_rewards": ideals, "total_rewards": totals}}
            selected = query(url.port, epoch, ["37", "0"])["data"]["total_rewards"]
            assert selected == [totals[0], totals[37]]
            query(url.port, epoch + 1, [], 404)
        finally:
            proc.terminate()
            proc.wait(5)
    print(f"{fork} {case} epoch {epoch} passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("refs", type=Path)
    args = parser.parse_args()
    for case in CASES:
        check(args, *case)
