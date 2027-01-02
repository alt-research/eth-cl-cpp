#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the C++ light store against Ethrex's pinned Sepolia Gloas REST capture."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from branch_gossip import raw_snappy
from orbit import require
from orbit_siblings import header_root


DIGESTS = {
    "bootstrap": "9529bba1610aaa79d39ea5d1fb8c25caa57b2ed134d0130ec0fe205b194d1d21",
    "finality_update": "f076963985f1ba45377511f35db3c1392fcf3d235ce99ddf248539d3950f4f79",
    "finalized_header": "ba1a212145f6e1fba7b14a80b9ac80292595d79e3106664e925caf8258577d01",
    "genesis": "3efeaa91f94ac56765c1de372ca65471bfefddcd537246eff597f87e988269c8",
    "optimistic": "ee08cbfa3358d21c1a98c796d106bae970d42acb7ec0970baee6c1060ab1f941",
    "spec": "8271570b007c08223657f334ab8fa844be2637662075f9e219026c542af55069",
    "updates": "0bc041fdb68ce7c058882941308c43b46622bb2152e04a923406bd03c8476362",
}


def status(label, header):
    beacon = header["beacon"]
    return (f"{label} slot {beacon['slot']} block_root {header_root(beacon)} "
            f"state_root {beacon['state_root']} execution_hash {header['execution_block_hash']}")


def flip(text, index=0):
    data = bytearray.fromhex(text[2:])
    data[index] ^= 1
    return "0x" + data.hex()


def change(wrapper, *path, value=flip):
    copy = deepcopy(wrapper)
    item = copy["data"]
    for key in path[:-1]:
        item = item[key]
    key = path[-1]
    if value is None:
        del item[key]
    else:
        item[key] = value(item[key]) if callable(value) else value
    return copy


def run(args, tmp):
    root = args.refs / "ethrex/tooling/partial/testdata/sepolia"
    files = {}
    for name, expected in DIGESTS.items():
        raw = (root / f"{name}.json").read_bytes()
        require(sha256(raw).hexdigest() == expected, f"unexpected Ethrex {name}.json")
        files[name] = json.loads(raw)

    spec = files["spec"]["data"]
    config = tmp / "config.yaml"
    # The API's flat scalar map is valid YAML. Sepolia uses mainnet dimensions.
    config.write_text(json.dumps({"PRESET_BASE": "mainnet", **spec}))
    genesis = files["genesis"]["data"]["genesis_validators_root"]
    trusted = files["finalized_header"]["data"]
    boot = files["bootstrap"]
    start = boot["data"]["header"]
    previous, update = files["updates"]
    finality, optimistic = files["finality_update"], files["optimistic"]
    newest = finality["data"]["attested_header"]
    older = optimistic["data"]["attested_header"]
    now = max(int(u["data"]["signature_slot"]) for u in (finality, optimistic)) + 1
    period = int(spec["SLOTS_PER_EPOCH"]) * int(spec["EPOCHS_PER_SYNC_COMMITTEE_PERIOD"])
    require(start["beacon"] == trusted["header"]["message"] and
            header_root(start["beacon"]) == trusted["root"] and
            finality["data"]["finalized_header"] == start, "inconsistent trusted header")
    require([int(h["beacon"]["slot"]) // period for h in
             (previous["data"]["attested_header"], update["data"]["attested_header"], start)]
            == [1389, 1390, 1390] and
            previous["data"]["next_sync_committee"] == boot["data"]["current_sync_committee"],
            "wrong sync committee transition")
    accepted = rejected = 0
    env = None
    if getattr(args, "without_transports", False):
        # Linux resolves these empty files first. File verification must
        # still work and each unavailable transport must fail explicitly.
        for name in ("libcrypto.so.3", "libcurl.so.4"):
            (tmp / name).touch()
        env = dict(os.environ, LD_LIBRARY_PATH=str(tmp))
        # EIP-778 loopback record. No genesis block root is provided, so
        # the command cannot dial even if the library is unexpectedly found.
        enr = ("enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOo"
               "nrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPK"
               "Y0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8")
        for flags, library in ((["--peer-enr", enr, "--allow-loopback"], "libcrypto.so.3"),
                               (["--source", "http://127.0.0.1:1"], "libcurl.so.4")):
            proc = subprocess.run([args.light, *flags, config, genesis, trusted["root"], str(now),
                                   "bootstrap"], env=env, capture_output=True, text=True, timeout=10)
            require(proc.returncode == 1 and not proc.stdout and f"requires {library}" in proc.stderr,
                    f"unexpected missing library result: {proc}")

    def check(name, *updates, bootstrap=boot, anchor=trusted["root"], validators=genesis,
              slot=now, head=start, error=None):
        nonlocal accepted, rejected
        cmd = [args.light, "--beacon-json", config, validators, anchor, str(slot)]
        for i, obj in enumerate((bootstrap, *updates)):
            path = tmp / f"response-{i}.json"
            path.write_text(obj if isinstance(obj, str) else json.dumps(obj))
            cmd.append(path)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
        problem = f"{name} returned {proc.returncode} {proc.stdout} {proc.stderr}"
        require("Sanitizer" not in proc.stderr and "runtime error:" not in proc.stderr, problem)
        if error is None:
            require(proc.returncode == 0 and proc.stdout.splitlines() ==
                    [status("finalized", start), status("optimistic", head)], problem)
            accepted += 1
        else:
            require(proc.returncode == 1 and not proc.stdout and proc.stderr.startswith("light: ")
                    and error in proc.stderr, problem)
            rejected += 1

    # Ethrex tooling/partial/src/light_client/sync.rs. The second full
    # update predates the bootstrap but teaches us period 1391's committee.
    check("bootstrap")
    check("current committee", update)
    check("single update range", [update])
    check("optimistic", optimistic, head=older)
    check("finality", finality, head=newest)
    check("older optimistic cannot regress", finality, optimistic, head=newest)
    check("committee then both heads", update, optimistic, finality, head=newest)
    check("previous period", previous, error="unknown signing committee")
    check("original range", files["updates"], error="unknown signing committee")
    check("duplicate committee", update, update, error="stale update")
    check("repeat inside range", [update, update], error="nonconsecutive light client updates")
    check("wrong trusted root", anchor="0x" + "01" * 32, error="bootstrap differs")
    check("future bootstrap", slot=int(start["beacon"]["slot"]) - 1, error="bootstrap is in the future")
    check("forged current committee", bootstrap=change(boot, "current_sync_committee", "pubkeys", 0,
          value=lambda key: flip(key, 5)), error="invalid bootstrap committee proof")
    check("forged execution hash", bootstrap=change(boot, "header", "execution_block_hash",
          value="0x" + "09" * 32), error="invalid execution block hash proof")
    check("forged next committee", change(update, "next_sync_committee", "pubkeys", 3,
          value=lambda key: flip(key, 7)), error="invalid next committee proof")
    check("forged body", change(update, "attested_header", "beacon", "body_root"),
          error="invalid execution block hash proof")
    check("forged finality path", change(finality, "finality_branch", 3), error="invalid finality branch")
    check("future signature", finality, slot=int(finality["data"]["signature_slot"]) - 1,
          error="invalid update slots")
    check("empty participation", change(update, "sync_aggregate", "sync_committee_bits",
          value="0x" + "00" * 64), error="invalid sync committee participation")
    signature_error = "bad sync committee signature"
    check("wrong signing domain", update, validators=flip(genesis), error=signature_error)
    check("signature", change(update, "sync_aggregate", "sync_committee_signature",
          value=lambda sig: flip(sig, 10)), error=signature_error)
    check("participation", change(update, "sync_aggregate", "sync_committee_bits"), error=signature_error)
    check("proposer", change(update, "attested_header", "beacon", "proposer_index",
          value=lambda index: str(int(index) + 1)), error=signature_error)

    # Bad REST shapes must fail without printing any partially accepted heads.
    for name, obj in (
        ("missing version", {"data": boot["data"]}),
        ("wrong schema", {**boot, "version": "fulu"}),
        ("null bootstrap", {"version": "gloas", "data": None}),
        ("short committee", change(boot, "current_sync_committee", "pubkeys", value=lambda rows: rows[:-1])),
        ("short execution path", change(boot, "header", "execution_branch", value=lambda rows: rows[:-1])),
        ("duplicate key", '{"version":"gloas",' + json.dumps(boot)[1:]),
    ):
        check(name, bootstrap=obj, error="")
    check("empty range", [], error="invalid light client update count")
    check("oversize range", [{}] * 129, error="invalid light client update count")
    for name, obj in (
        ("partial update in full range", [optimistic]),
        ("missing data", {"version": "gloas"}),
        ("unwrapped update", optimistic["data"]),
        ("missing committee", change(update, "next_sync_committee", value=None)),
        ("missing committee branch", change(update, "next_sync_committee_branch", value=None)),
        ("missing finalized header", change(finality, "finalized_header", value=None)),
        ("missing finality branch", change(finality, "finality_branch", value=None)),
        ("number instead of string", change(optimistic, "signature_slot", value=int)),
        ("uint64 overflow", change(optimistic, "signature_slot", value=str(1 << 64))),
        ("short bitfield", change(optimistic, "sync_aggregate", "sync_committee_bits", value="0xff")),
        ("trailing data", json.dumps(optimistic) + "{}"),
    ):
        check(name, obj, error="")
    # Exercise the file reader separately from the response validation matrix.
    # A compressed config still uses the normal Snappy path. The JSON size
    # bound applies to every update, even after a trusted bootstrap.
    compressed = tmp / "config.ssz_snappy"
    compressed.write_bytes(raw_snappy(config.read_bytes()))
    cmd = [args.light, "--beacon-json", compressed, genesis, trusted["root"], str(now), root / "bootstrap.json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
    require(proc.returncode == 0 and not proc.stderr and
            proc.stdout == status("finalized", start) + "\n" + status("optimistic", start) + "\n",
            "changed heads with compressed configuration")
    extra = tmp / "large.json"
    for size in (0, (16 << 20) + 1):
        with extra.open("wb") as f:
            f.truncate(size)
        proc = subprocess.run([*cmd, extra], capture_output=True, text=True, timeout=30, env=env)
        require(proc.returncode == 1 and not proc.stdout and proc.stderr == "light: invalid light client input size\n",
                f"wrong file limit result for {size} bytes")
    print(f"Ethrex Sepolia Gloas verified {len(files)} fixtures, {accepted} accepted and {rejected} rejected.")
    print(status("finalized", start))
    print(status("optimistic", newest))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("light", type=Path)
    parser.add_argument("refs", type=Path)
    parser.add_argument("--without-transports", action="store_true",
                        help="exercise Linux light-lazy with both transport libraries unavailable")
    with TemporaryDirectory() as folder:
        run(parser.parse_args(), Path(folder))
