#!/usr/bin/env python3
"""Compare standalone Fulu transition commands on the same Linux CPU set.

Inputs come from eth-cl-rattle/tests/speed. Measures elapsed process time
(including startup, container overhead if applicable and I/O). The mock
execution inputs cannot be used to assess EL validation or live sync.
"""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile
import time
import os


def digest(file):
    h = hashlib.sha256()
    with file.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(args, d, suffix):
    block = "block" + suffix + ".ssz"
    expected = args.cases / ("lh_post" + suffix + ".ssz")
    pre = "state_before.ssz"
    expected_hash = digest(expected)
    for name in [pre, block, expected.name]:
        shutil.copyfile(args.cases / name, d / name)
        print(name, digest(d / name), flush=True)
    cpus = args.cpus
    native = ["taskset", "-c", cpus]
    docker = ["docker", "run", "--rm", "--pull=never", "--network=none",
              "--cpuset-cpus", cpus, "--user", f"{os.getuid()}:{os.getgid()}",
              "-v", f"{d}:/d"]
    commands = {
        "cpp": native + [args.cpp, "fulu", pre, block, expected.name],
        "lighthouse": docker + [args.lcli, "lcli", "transition-blocks",
            "--pre-state-path", "/d/" + pre, "--block-path", "/d/" + block,
            "--post-state-output-path", "/d/out.ssz", "--runs", "1"],
        "prysm": native + [args.pcli, "state-transition", "--block-path", block,
            "--pre-state-path", pre, "--expected-post-state-path", expected.name],
        "teku": docker + ["--hostname=localhost", args.teku, "transition", "blocks",
            "--network=mainnet", "--pre=/d/" + pre, "--post=/d/out.ssz", "/d/" + block],
    }
    samples = {name: [] for name in commands}
    root = None
    output = d / "out.ssz"
    for i in range(args.runs):
        order = list(commands)
        order = order[i % len(order):] + order[:i % len(order)]
        for name in order:
            output.unlink(missing_ok=True)
            start = time.perf_counter()
            result = subprocess.run(commands[name], cwd=d, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, timeout=240)
            elapsed = time.perf_counter() - start
            if result.returncode:
                raise RuntimeError(result.stdout[-2000:])
            if name in ("teku", "lighthouse"):
                if digest(output) != expected_hash:
                    raise ValueError(name + " output differs")
            else:
                pattern = "identical states, root " if name == "cpp" else "post state root of "
                match = re.search(pattern + r"(0x[0-9a-f]{64})", result.stdout)
                if not match or (root is not None and match[1] != root):
                    raise ValueError(name + " post-state root mismatch " + result.stdout[-500:])
                root = match[1]
            samples[name].append(elapsed)
            print(f"{block} {i+1} {name} {elapsed:.3f} s verified", flush=True)
    print("post-state root", root)
    for name, times in samples.items():
        print(f"{block} median {name} {statistics.median(times):.3f} s", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path)
    parser.add_argument("pcli", type=Path)
    parser.add_argument("--cpp", default="build/differential", type=Path)
    parser.add_argument("--lcli", default="sigp/lcli:v8.3.3")
    parser.add_argument("--teku", default="consensys/teku:26.12.0")
    parser.add_argument("--cpus", default="0-31")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--partial", action="store_true")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("runs must be positive")
    args.pcli = args.pcli.resolve(strict=True)
    args.cpp = args.cpp.resolve(strict=True)
    print("process wall time, cpus", args.cpus, args.lcli, args.teku, flush=True)
    with tempfile.TemporaryDirectory(dir=args.cpp.parent) as tmp:
        run(args, Path(tmp), "_partial" if args.partial else "")


if __name__ == "__main__":
    main()
