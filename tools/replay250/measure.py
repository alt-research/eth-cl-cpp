#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Time a mainnet replay command under Linux wait4, with SSZ and signature controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

START = "1baa286c0814dc499db89013311ee46e8484f525bd36f53a085bcee440264ce5"
FINAL = "8e23715f4041a7ac5c673b57e1f001cbee1f2403bc9fb9f36471f9a597d57306"
BAD = "466aeab6d975b3c8e83ebf6b69ebc4cbf18efa8aad802136cc79292581efa5fc"
MANIFEST = "b886f8c524bea3a2fa035858cc316a5877653f35226500470bc3ff545702e8c1"


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def emit(**values):
    print(json.dumps(values), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("name")
    parser.add_argument("anchor", type=Path)
    parser.add_argument("blocks", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("command", nargs="+")
    args = parser.parse_args()
    if args.name in ("lighthouse", "lighthouse_cached"):
        check(("LH_CACHE_KEYS" in os.environ) == (args.name == "lighthouse_cached"),
              "set LH_CACHE_KEYS only for lighthouse_cached")
    files = sorted(args.blocks.glob("*.ssz"))
    cpus = sorted(os.sched_getaffinity(0))
    check(len(cpus) == 8 and args.runs > 0, "expected eight CPUs and a positive run count")
    check(len(files) == 250 and digest(args.anchor) == START, "different input")
    manifest = "".join(f"{digest(f)}  {f.name}\n" for f in files).encode()
    check(digest(args.manifest) == MANIFEST and manifest == args.manifest.read_bytes(), "block digest mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        control = Path(tmp) / "bad" / files[0].name
        control.parent.mkdir()
        first = files[0].read_bytes()
        control.write_bytes(first[:4] + files[1].read_bytes()[4:100] + first[100:])
        check(digest(control) == BAD, "different negative control")

        def command(out, blocks):
            if args.name == "blood":
                binary, config = args.command
                return [binary, "apply", config, args.anchor, blocks[0].parent]
            if args.name == "teku":
                return [*args.command, "transition", "blocks", "--network=mainnet",
                        f"--pre={args.anchor}", f"--post={out}", *blocks]
            return [*args.command, args.anchor, out, *blocks]

        invalid = Path(tmp) / "invalid.ssz"
        result = subprocess.run(command(invalid, [control]), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, errors="replace", timeout=600)
        check(result.returncode == 1 and (not invalid.exists() or invalid.stat().st_size == 0)
              and re.search(r'SpecAssert\(\\?"block signature\\?"\)|'
                            r"(invalid|fail|incorrect|bad|unable to verify|not valid).{0,120}(signature|bls)|"
                            r"(signature|bls).{0,120}(invalid|fail|incorrect|not valid|is wrong)", result.stdout, re.I),
              f"unconfirmed signature rejection ({result.returncode}): {result.stdout[-1800:]}")
        emit(client=args.name, cpus=cpus, command_sha256=[digest(Path(p)) for p in args.command],
             blocks=len(files), start=START, expected=FINAL, manifest=digest(args.manifest),
             signature_control=BAD, rejected=True)
        for run in range(1, args.runs + 1):
            out = Path(tmp) / f"post-{run}.ssz"
            cmd = command(out, files)
            with tempfile.TemporaryFile() as log:
                started = time.monotonic()
                with subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT) as child:
                    _, status, usage = os.wait4(child.pid, 0)
                    seconds = time.monotonic() - started
                    child.returncode = os.waitstatus_to_exitcode(status)
                if child.returncode:
                    log.seek(0)
                    raise RuntimeError(log.read()[-1400:])
                if args.name == "blood":
                    log.seek(0)
                    report = log.read()
                    slots = [int(s) for s in re.findall(rb"^(\d+): ", report, re.M)]
                    check(slots == [int(p.stem) for p in files] and b"250 blocks, all valid," in report,
                          "missing validated blocks")
                    # SignedBeaconBlock has a 100-byte fixed section. Its message
                    # starts with slot, proposer index, parent root, state root.
                    proof = dict(last_block_state_root=files[-1].read_bytes()[148:180].hex())
                else:
                    check(digest(out) == FINAL, "wrong post-state")
                    proof = dict(output=FINAL)
            emit(client=args.name, run=run, seconds=seconds, cpu_s=usage.ru_utime + usage.ru_stime,
                 user_s=usage.ru_utime, system_s=usage.ru_stime, peak_bytes=usage.ru_maxrss * 1024, **proof)


if __name__ == "__main__":
    main()
