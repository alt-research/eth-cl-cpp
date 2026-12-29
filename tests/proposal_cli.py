#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline proposal CLI checks at genesis, with a full parent and with a skipped parent payload."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from orbit import CONFIG_SHA, GENESIS, GENESIS_SHA, SLOTS, require

ANCHORS = {
    0: GENESIS,
    1: "0xb736526637cea2e7e32d140c51ff4b2b3f59a5ec2637346ce3f512fe7ca8dcce",
    133: "0xfd2a3440d34e48704edd799120f81442530cde4ca72977dfd50055b45c50da3e",
}
DIGESTS = {
    1: "b0ecc2bf180a90071fef7bb919d0d324df9ef5e00f7beaa629befda1ceef0740",
    2: "b2a7913336fafc9974c69956d3352494a058340edfc7292a6bc9ba37fbdcae1e",
    134: "7ddb8c989820f9604a29c82561e55a8830383f30f5aef11374aecfb7179d0dc9",
}


def invoke(*args, error=None):
    result = subprocess.run(args, capture_output=True, text=True, timeout=180)
    require("Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr)
    if error is not None:
        require(result.returncode == 1 and not result.stdout and
                result.stderr.startswith("izar-proposal: ") and error in result.stderr,
                f"expected {error}, got {result.stdout} {result.stderr}")
        return
    require(result.returncode == 0 and not result.stderr, f"{args[:3]} {result.stderr}")
    fields = result.stdout.split()
    return dict(zip(fields[::2], fields[1::2]))


def run(args, tmp):
    cli, cache = args.cli, args.cache
    config, genesis = cache / "cl/config.yaml", cache / "cl/genesis.ssz"
    for path, digest in ((config, CONFIG_SHA), (genesis, GENESIS_SHA)):
        require(sha256(path.read_bytes()).hexdigest() == digest, f"unexpected {path}")
    envelope = cache / "envelopes/1.ssz"

    def block(slot):
        return cache / "blocks" / f"{slot}.ssz"

    def checkpoint(slot):
        if not slot:
            return genesis
        path = tmp / f"state-{slot}.ssz"
        # Slot 133 has a bid but no envelope. Only a signed consensus replay
        # is needed here, with an independently pinned resulting state root.
        invoke(args.beacon, "blocks", "--config", config, "--state-root", GENESIS,
               "--quiet", "--out", path, genesis, *(block(n) for n in SLOTS if n <= slot))
        return path

    def mutate(path, pos):
        bad = tmp / f"bad-{path.name}"
        raw = bytearray(path.read_bytes())
        raw[pos] ^= 1
        bad.write_bytes(raw)
        return bad

    for parent, anchor in ANCHORS.items():
        slot = parent + 1
        signed = block(slot).read_bytes()
        require(sha256(signed).hexdigest() == DIGESTS[slot], f"wrong signed block at {slot}")
        context = [config, checkpoint(parent), anchor]
        parts, out = tmp / f"parts-{slot}", tmp / f"unsigned-{slot}.ssz"
        extract = [cli, "extract", *context]
        expected = invoke(*extract, block(slot), parts)
        files = ("bid", "vrf", "graffiti", "proposer-slashings", "attester-slashings", "singles")
        require(sorted(p.name for p in parts.iterdir()) == sorted(f"{k}.ssz" for k in files),
                "unexpected exported inputs")
        params = [value for key in files for value in (f"--{key}", parts / f"{key}.ssz")]
        base = [cli, "build", *context, str(slot)]
        branch = {0: [], 1: ["--parent-envelope", envelope], 133: ["--empty-parent"]}[parent]
        priority = ["--input-priority"] if parent else []
        cmd = [*base, *params, *branch, *priority, "--out", out]
        got = invoke(*cmd)
        unsigned = signed[int.from_bytes(signed[:4], "little"):]
        require(out.read_bytes() == unsigned, f"unsigned block mismatch at {slot}")
        require(all(got[k] == v for k, v in expected.items()) and int(got["slot"]) == slot and
                int(got["votes"]) > 0 and got["state_root"] == "0x" + unsigned[48:80].hex() and
                got["parent_root"] == "0x" + unsigned[16:48].hex() and
                int(got["proposer"]) == int.from_bytes(unsigned[8:16], "little"),
                f"unexpected report at {slot}: {got}")
        print(f"Orb slot {slot} reproduced {got['votes']} votes and {got['groups']} groups")
        invalid = tmp / "rejected.ssz"

        def reject(arguments, reason):
            invoke(*arguments, "--out", invalid, error=reason)
            require(not invalid.exists(), "rejected build wrote a candidate")

        if not parent:
            invoke(*cmd, error="cannot create new output")
            require(out.read_bytes() == unsigned, "existing result replaced")
            invoke(*extract, block(slot), parts, error="cannot create new parts directory")
            rejected = tmp / "bad-extract"
            invoke(*extract, mutate(block(slot), 4), rejected, error="invalid XMSS signature")
            require(not rejected.exists(), "invalid signature produced parts")
            reject([*base, *params, "--empty-parent"], "choose exactly one parent variant")
            reject([*base, *params, "--unchecked"], "unknown option")
            reject([*base, *params, "--bid", params[1]], "duplicate option")
            reject([*base, *params[2:]], "required --bid")
            reject([*base[:-1], "01", *params], "invalid proposal slot")
            reject([*base[:-1], "2", *params], "wrong bid slot or parent")
            for root, reason in ((anchor[:-1], "expected 32-byte"), (anchor[:-1] + "g", "invalid hex"),
                                 (ANCHORS[1], "trusted state root mismatch")):
                reject([*base[:4], root, str(slot), *params], reason)
            for flag, offset, reason in (("--bid", 4, "own bid"),
                                         ("--bid", 2268 + 32, "wrong bid slot or parent"),
                                         ("--vrf", 0, "invalid RANDAO proof"),
                                         ("--singles", -1, "ineligible or unverified"),
                                         ("--singles", 0, "ineligible or unverified")):
                changed = params.copy()
                i = changed.index(flag) + 1
                changed[i] = mutate(changed[i], offset)
                reject([*base, *changed], reason)
            raw = params[-1].read_bytes()
            duplicate = tmp / "duplicate.ssz"
            duplicate.write_bytes(raw + raw[:len(raw) // int(got["votes"])])
            second = tmp / "duplicate-result.ssz"
            report = invoke(*base, *params[:-1], duplicate, "--out", second)
            require(report["duplicates"] == "1" and second.read_bytes() == unsigned, "duplicate handling")
            changed = params.copy()
            changed[5] = mutate(changed[5], 0)
            changed_out = tmp / "changed.ssz"
            report = invoke(*base, *changed, "--out", changed_out)
            require(all(got[k] != report[k] for k in ("signing_root", "state_root", "block_root")),
                    "graffiti did not change all commitments")
        else:
            reject([*base, *params], "choose exactly one parent variant")
            reject([*base, *params, "--empty-parent", "--parent-envelope", envelope],
                   "choose exactly one parent variant")
            if parent == 1:
                reject([*base, *params, "--empty-parent"], "wrong execution parent")
                reject([*base, *params, "--parent-envelope", mutate(envelope, 4)], "invalid XMSS signature")
            else:
                reject([*base, *params, "--parent-envelope", envelope], "envelope block root mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory:
        run(parser.parse_args(), Path(directory))
