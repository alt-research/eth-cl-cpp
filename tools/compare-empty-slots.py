#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare fresh Linux CLI processes advancing a Fulu checkpoint by 32 empty slots."""
import argparse
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile
import time

from compare import digest


START, COUNT = 15976032, 32
INPUTS = {
    "config.yaml": "018d5589e77de9732a03aa82f52ad8a62d19032c4cc7e134fc28b2cd604f3ed5",
    "anchor.ssz": "5ca9ae13942e033da3d9ccf780306a8f1c0fa5c2e046738cb3a39ad327ae68b2",
}
# Synthetic empty epoch, distinct from the canonical chain at the same slot.
ROOT = "0xf4d414a6b42892f962b7d24843312d900c167cc63add921280c4cb886e4b518a"
POST = "12b5c916324affbf585ebcbb4775d09bc72e4a62379e66b22dbc05e16cc665bd"
NIMBUS = "b768a6186ea9b8af5824ff8048472bcd9f0187581c3cfb2a2f045ea76e7ccd16"
IMAGES = {
    "lighthouse": ("sigp/lcli:v8.3.3", "sha256:26ebcfa658206d882e58111f11a164104c3d12ab0597470ed7e29ae90ba89828"),
    "teku": ("consensys/teku:26.12.0", "sha256:9f9c274f3c28aa5ad10877d2d2394c69bfba55fbc8cf840b66207250930359b2"),
}
CLIENTS = ("cpp", "nimbus", *IMAGES)


def record(**row):
    print(json.dumps(row), flush=True)


def run(args, directory):
    data, results = directory / "data", directory / "results"
    data.mkdir()
    results.mkdir()
    for filename, expected in INPUTS.items():
        if digest(shutil.copyfile(args.input / filename, data / filename)) != expected:
            raise ValueError(f"wrong input {filename}")
    cpus = sorted(os.sched_getaffinity(0))
    cpuset = ",".join(map(str, cpus))
    threads = min(len(cpus), 256)
    target = str(START + COUNT)
    output = results / "post.ssz"
    native = ["taskset", "-c", cpuset]
    docker = ["docker", "run", "--rm", "--pull=never", "--network=none", "--cpuset-cpus", cpuset,
              "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{data}:/data:ro", "-v", f"{results}:/results"]
    commands = {
        "cpp": native + [args.cpp, "slots", "--quiet", "--config", "config.yaml", "--threads", str(threads),
                         "--out", output, "anchor.ssz", target],
        "nimbus": native + [args.nimbus, "slots", "--network=mainnet", "anchor.ssz", str(COUNT), output],
        "lighthouse": docker + [IMAGES["lighthouse"][1], "lcli", "skip-slots", "--pre-state-path",
                                "/data/anchor.ssz", "--slots", str(COUNT), "--runs", "1",
                                "--output-path", "/results/post.ssz"],
        "teku": docker + ["--hostname=localhost", IMAGES["teku"][1], "transition", "slots",
                          "--network=mainnet", "--pre=/data/anchor.ssz", "--post=/results/post.ssz", target],
    }
    binaries = {"cpp": digest(args.cpp)}
    if "nimbus" in args.clients:
        binaries["nimbus"] = digest(args.nimbus)
        if binaries["nimbus"] != NIMBUS:
            raise ValueError("unexpected ncli executable")
    images = {}
    for name in args.clients:
        if name in IMAGES:
            tag, pinned = IMAGES[name]
            actual = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", tag],
                                             text=True).strip()
            if actual != pinned:
                raise ValueError(f"unexpected image for {tag}")
            images[name], binaries[name] = tag, pinned
    record(inputs=INPUTS, start=START, slot=START + COUNT, state_root=ROOT, post_ssz=POST,
           clients=args.clients, binaries=binaries, images=images, cpus=cpus, cpp_threads=threads, runs=args.runs)
    samples = {name: [] for name in args.clients}
    for i in range(args.runs + 1):
        # The first pass checks every client before any timing is reported.
        offset = max(i - 1, 0) % len(args.clients)
        for name in args.clients[offset:] + args.clients[:offset]:
            start = time.monotonic()
            p = subprocess.run(commands[name], cwd=data, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors="replace", timeout=360)
            elapsed = time.monotonic() - start
            if p.returncode:
                raise RuntimeError(f"{name} exited {p.returncode}: {p.stdout[-1500:]}")
            if name == "cpp" and f"state_root {ROOT}" not in p.stdout.splitlines():
                raise ValueError("C++ state root mismatch")
            with output.open("rb") as f:
                f.seek(40)
                slot = int.from_bytes(f.read(8), "little")
            post = digest(output)
            output.unlink()
            if slot != START + COUNT or post != POST:
                raise ValueError(f"{name} produced unexpected state at {slot}, SHA-256 {post}")
            if i:
                samples[name].append(elapsed)
                record(run=i, client=name, seconds=elapsed, post=post)
            else:
                record(client=name, warmup="ssz", post=post)
    for filename, expected in INPUTS.items():
        if digest(data / filename) != expected:
            raise ValueError(f"changed input {filename}")
    record(median_seconds={name: median(times) for name, times in samples.items()})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--cpp", type=Path, default=Path("build/beacon"))
    parser.add_argument("--nimbus", type=Path, help="path to pinned ncli")
    parser.add_argument("--clients", nargs="+", choices=CLIENTS, default=CLIENTS)
    parser.add_argument("--runs", type=int, default=4)
    args = parser.parse_args()
    if (args.runs < 1 or len(set(args.clients)) != len(args.clients) or
            len(args.clients) < 2 or "cpp" not in args.clients):
        parser.error("need positive runs and distinct clients including cpp and at least one reference")
    if "nimbus" in args.clients and not args.nimbus:
        parser.error("supply --nimbus for ncli")
    args.cpp = args.cpp.resolve(strict=True)
    if "nimbus" in args.clients:
        args.nimbus = args.nimbus.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=args.cpp.parent) as tmp:
        run(args, Path(tmp))
