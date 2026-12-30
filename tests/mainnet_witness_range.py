#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Replay an actual cached range once, then reject broken witnesses and summaries."""
from copy import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
from subprocess import CompletedProcess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch


tool = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/mainnet-witness-range.py"))
require = tool["require"]


def reject(reason, fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        require(reason in str(exc), f"expected {reason!r}, got {exc!r}")
        return
    raise AssertionError(f"accepted {reason}")


def history_controls():
    a, b, c = ["0x" + x * 64 for x in "abc"]
    start = dict(slot=20, number="0x100", block_root=a)
    end = dict(slot=24, number="0x102", block_root=c)
    roots = [a, a, b, b]
    positions, skipped, digest = tool["schedule"](start, dict(end, history=roots.copy()))
    require(positions == [(22, a), (24, b)] and skipped == [21, 23], "incorrect slot mapping")
    require(digest == sha256(bytes.fromhex("aa" * 64 + "bb" * 64 + "cc" * 32)).hexdigest(),
            "wrong history commitment")
    for failed in ([], roots[:-1], [b, *roots[1:]]):
        reject("invalid beacon history", tool["schedule"], start, dict(end, history=failed))
    reject("invalid history root", tool["schedule"], start, dict(end, history=[a, a, "0x1", b]))
    reject("repeated historical block", tool["schedule"], start, dict(end, history=[a, a, b, a]))
    for failed in ([a] * 4, [a, a, b, c]):
        reject("execution count differs", tool["schedule"], start, dict(end, history=failed))


def controls(args, report, cache):
    local = copy(args)
    local.cache = cache
    staged = cache / "staged.json"
    first, tip = report["first"], report["last"]
    start, end = report["start"], report["end"]
    path = cache / f"{tip}.json"
    source = args.cache / path.name
    wrong = "0x" + "00" * 32
    raw = source.read_bytes()
    row = tool["decode"](raw)
    last_position = (end["slot"], row["parentBeaconRoot"])
    first_position = (next(slot for slot in range(start["slot"] + 1, end["slot"] + 1)
                           if slot not in report["skipped_slots"]), start["block_root"])

    def check(expected=end["hash"], endpoint=end, position=last_position):
        return tool["check_block"](local, staged, tip, expected, start, endpoint, position)

    reject("missing or oversized witness", check)
    path.symlink_to(source.resolve())
    reject("missing or oversized witness", check)
    path.unlink()
    path.write_bytes(b'{"block":"0x00","witness":{"state":[],"state":[]}}')
    reject("duplicate JSON key", check)
    path.write_bytes(b'{"block":"0x00","witness":{}}')
    reject("invalid witness object", check)
    reject("truncated RLP payload", tool["read_block"], "0xf8ff00")
    reject("invalid JSON constant", tool["decode"], b'{"block":NaN}')
    if first < tip:
        path.write_bytes((args.cache / f"{first}.json").read_bytes())
        reject("wrong witness height", check)
        path.rename(cache / f"{first}.json")

    path.write_bytes(raw)
    for key in ("parentHash", "stateRoot", "receiptsRoot", "gasUsed"):
        reject("wrong end execution commitment", check, end["hash"],
               dict(end, **{key: "0x0" if key == "gasUsed" else wrong}))
    for key in ("hash", "block_root"):
        reject("wrong start execution or beacon parent", tool["check_block"],
               local, staged, first, wrong, dict(start, **{key: wrong}), end, first_position)
    for position in ((end["slot"] - 1, last_position[1]), (end["slot"], wrong)):
        reject("wrong beacon slot or parent", check, end["hash"], end, position)
    # A coherent block that eth-cpp can execute must still match its child.
    reject("eth-cpp replay mismatch", check, wrong)
    doc = json.loads(raw)
    doc["witness"].update(state=[], codes=[])
    path.write_text(json.dumps(doc), encoding="utf-8")
    reject("eth-cpp replay mismatch", check)

    line = f'{tip} {end["hash"]} is valid, with {row["gas"]} gas\n'
    stats = (f'1 passed, 0 invalid, 0 unchecked, {row["transactions"]} transactions, '
             f'{row["gas"]} gas in 1 s, 1 Mgas/s\n')
    for code, out, err in ((1, line, stats), (0, line + line, stats),
                           (0, line, stats.replace("0 unchecked", "1 unchecked")),
                           (0, line, stats.replace("0 invalid", "1 invalid"))):
        reject("eth-cpp replay mismatch", tool["verify"], CompletedProcess([], code, out, err),
               row, end["hash"])
    reject("invalid eth-cpp replay summary", tool["verify"], CompletedProcess([], 0, line, stats),
           dict(row, transactions=row["transactions"] + 1), end["hash"])


def progress_controls(args, root):
    local = copy(args)
    local.max_blocks = 1
    reject("require --progress", tool["run"], local)
    local.progress = args.cache / "1.json"
    reject("progress overlaps", tool["run"], local)
    path = local.progress = root / "progress.json"
    partial = tool["run"](local)
    raw = path.read_bytes()
    pin = partial.pop("progress_sha256")
    require(sha256(raw).hexdigest() == pin and raw == tool["snapshot"](partial),
            "wrong progress commitment")
    tip = partial["last"]
    complete = tip == int(partial["start"]["number"], 16) + 1
    require(partial["blocks"] == 1 and partial["first"] == tip and
            partial["witness_replayed"] is complete and partial["engine_synced"] is False,
            "incorrect bounded replay status")
    reject("progress already exists", tool["run"], local)
    local.max_blocks = None
    local.resume_sha256 = pin
    path.write_bytes(raw + b" ")
    reject("progress digest mismatch", tool["run"], local)
    path.write_bytes(raw)
    link = root / "link"
    link.symlink_to(path)
    reject("expected regular progress", tool["previous"], link, pin)
    # Even a correctly hashed snapshot from a different backend cannot resume.
    other = tool["snapshot"](dict(partial, execution_sha256="0" * 64))
    path.write_bytes(other)
    local.resume_sha256 = sha256(other).hexdigest()
    reject("incompatible progress", tool["run"], local)
    path.write_bytes(raw)
    local.resume_sha256 = pin
    local.cache = root
    name = f"{tip}.json"
    (root / name).write_bytes((args.cache / name).read_bytes() + b"\n")
    reject("changed witness cache", tool["run"], local)
    require(path.read_bytes() == raw, "failed resume overwrote progress")
    local.cache = args.cache
    with patch("subprocess.run", wraps=tool["subprocess"].run) as calls:
        report = tool["run"](local)
        executed = sum(call.args[0][1] == "replay" for call in calls.call_args_list)
        require(executed == report["blocks"] - 1, "unexpected resumed execution count")
    final = report.pop("progress_sha256")
    require(tool["previous"](path, final) == tool["snapshot"](report), "wrong final progress")
    if not complete:
        reject("progress digest mismatch", tool["publish"], path, pin, raw)
    return report


def comparison_controls(left, left_pin, right, right_pin):
    compare = tool["compare"]
    result = compare(left, left_pin, right, right_pin)
    require(result["reports_matched"] is True and result["engine_synced"] is False and
            "progress_sha256" not in result and "witness_replayed" not in result,
            "comparison claimed a replay")
    reject("distinct execution binaries", compare, left, left_pin, left, left_pin)
    reject("progress digest mismatch", compare, left, right_pin, right, right_pin)
    row = tool["finished"](right, right_pin)
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "copy.json"

        def write(data):
            path.write_bytes(data)
            return sha256(data).hexdigest()

        # A snapshot, a standalone run and a progress run's stdout all
        # describe the same backend when their pins and contents agree.
        snapshot = tool["snapshot"](row)
        with_pin = dict(row, progress_sha256=sha256(snapshot).hexdigest())
        for encoded in (snapshot, json.dumps(row).encode(), json.dumps(with_pin).encode()):
            actual = compare(left, left_pin, path, write(encoded))
            require(actual == dict(result, report_sha256=[left_pin, tool["digest"](path)]),
                    "report normalization differed")
        for error, changed in (
            ("completed offline replay", dict(witness_replayed=False)),
            ("completed offline replay", dict(engine_synced=True)),
            ("invalid slot coverage", dict(blocks=row["blocks"] - 1)),
            ("invalid report count", dict(gas=True)),
            ("invalid execution coverage", dict(first=row["first"] + 1)),
            ("wrong embedded", dict(progress_sha256="0" * 64)),
            ("disagree at transactions", dict(transactions=row["transactions"] + 1)),
            ("disagree at records_sha256", dict(records_sha256="1" * 64)),
            ("disagree at history_sha256", dict(history_sha256="1" * 64)),
            ("disagree at start", dict(start=dict(row["start"], state_root="0x" + "1" * 64))),
        ):
            pin = write(json.dumps(dict(row, **changed)).encode())
            reject(error, compare, left, left_pin, path, pin)
        reject("duplicate JSON key", compare, left, left_pin, path, write(b'{"gas":1,"gas":2}'))
    require(tool["digest"](left) == left_pin and tool["digest"](right) == right_pin,
            "report file changed during comparison")
    return result


def main():
    if sys.argv[1:2] == ["compare"]:
        report = comparison_controls(**vars(tool["comparison_arguments"]()))
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))
        return
    args = tool["arguments"]()
    require(not args.progress and args.max_blocks is None and args.resume_sha256 is None,
            "regression supplies its own temporary progress")
    history_controls()
    with TemporaryDirectory() as tmp:
        report = progress_controls(args, Path(tmp))
    require(report["witness_replayed"] is True and report["engine_synced"] is False,
            "wrong execution status")
    require(report["last"] - report["first"] + 1 == report["blocks"] > 0 and
            report["input_bytes"] > 0, "invalid witness totals")
    require(report["end"]["slot"] - report["start"]["slot"] ==
            report["blocks"] + len(report["skipped_slots"]), "wrong skipped slot count")
    if (report["first"], report["last"]) == (26744570, 26744694):
        # Independent eth-cpp docs/mainnet-rattle-26744694.json reference.
        require((report["blocks"], report["transactions"], report["gas"]) ==
                (125, 40028, 3798040608), "wrong reference totals")
        require(report["start"]["hash"] ==
                "0x26bec1f0e20f15fe465cbfcf0cdc0849699b72760753d9a2618eb0effd7704d3" and
                report["end"]["hash"] ==
                "0x832f3cced33dcac941b06d28422beb25b7423ca0b4930b2c55f7cd839e26e4a0",
                "wrong reference endpoints")
    with TemporaryDirectory() as tmp:
        controls(args, report, Path(tmp))
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
