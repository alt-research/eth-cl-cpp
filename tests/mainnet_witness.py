#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check a real mainnet Fulu checkpoint and rejection of mismatched execution evidence."""
import argparse
import json
from pathlib import Path
import runpy
from subprocess import CompletedProcess

from orbit import require


def reject(reason, check, *args):
    try:
        check(*args)
    except ValueError as exc:
        require(reason in str(exc), exc)
        return
    raise ValueError(f"accepted {reason}")


def run(args):
    helper = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/mainnet-witness.py"))
    output = helper["run"](args)
    header = output["header"]
    require(output["record_matched"] and not output["engine_synced"] and
            output["witness_replayed"] == bool(args.witness), "incorrect evidence classification")
    block = {key: header[key] for key in helper["FIELDS"]}
    compare = helper["compare"]
    compare(header, {"result": block})
    for key in block:
        wrong = block[key][:-1] + ("1" if block[key][-1] == "0" else "0")
        reject(f"mismatch at {key}", compare, header, {**block, key: wrong})
        reject(f"mismatch at {key}", compare, header, {k: v for k, v in block.items() if k != key})
    reject("RPC error", compare, header, {"result": block, "error": {"code": -1}})
    reject("wrong finalized EL endpoint", compare, header,
           {"selection": {"tag": "latest", "last": int(block["number"], 16), "anchor": block}})
    reject("duplicate JSON key", helper["unique"], [("gasUsed", "0x1"), ("gasUsed", "0x2")])
    wrong = "0x" + f"{int(args.state_root, 16) ^ 1:064x}"
    reject("execution-header failed", helper["beacon_header"], args.beacon, args.state, wrong)
    # Window endpoints are inclusive at the start, exclusive at the tip.
    # Historical SSZ indices wrap, but stale slots must never alias them.
    def history(slot):
        result = helper["beacon_header"](args.beacon, args.state, args.state_root, history_from=slot)
        roots = result.pop("history")
        require(result == header, "historical lookup changed the execution endpoint")
        return roots

    slot = header["slot"]
    full = history(slot - 8192)
    require(len(full) == 8192 and history(slot - 1) == full[-1:], "incorrect historical window")
    for invalid in (slot - 8193, slot, slot + 1):
        reject("execution-header failed", history, invalid)

    # These synthetic lines test the parser only. The evidence above depends
    # on the real CLI invocations, including eth-cpp when a witness is supplied.
    number, gas = int(block["number"], 16), int(block["gasUsed"], 16)
    line = f'{number} {block["hash"]} is valid, with {gas} gas\n'
    stats = f"1 passed, 0 invalid, 0 unchecked, 99 transactions, {gas} gas in 1 s, 1 Mgas/s\n"
    verify = helper["verify_replay"]
    verify(CompletedProcess([], 0, line, stats), header)
    for code, text, summary in ((1, line, stats), (0, line + line, stats), (0, line, "1 unchecked"),
                                (0, line, stats.replace(f"{gas} gas", f"{gas+1} gas")),
                                (0, line.replace(block["hash"], wrong), stats),
                                (0, line.replace(f"{gas} gas", f"{gas+1} gas"), stats),
                                (0, line.replace(str(number), str(number+1), 1), stats)):
        reject("replay mismatch", verify, CompletedProcess([], code, text, summary), header)
    print(json.dumps(output, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("beacon", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("--state-root", required=True)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--execution", type=Path)
    parser.add_argument("--witness", type=Path)
    run(parser.parse_args())
