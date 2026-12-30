#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run one pinned signed Fulu transition on five standalone Linux client commands."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

INPUTS = {
    "config.yaml": "018d5589e77de9732a03aa82f52ad8a62d19032c4cc7e134fc28b2cd604f3ed5",
    "anchor.ssz": "5ca9ae13942e033da3d9ccf780306a8f1c0fa5c2e046738cb3a39ad327ae68b2",
    "15976033.ssz": "25b91d5c570f25a7bf1bc019159438090e1c8f8ec72918d3a69deaf5a9052cb5",
    "15976034.ssz": "83f230c06d44066a9fd78ed9c3be69bce9b2dfce95a2001c0d6ba20befcd420b",
}
POST = "a6108c5b5334f065a655a6071302ce7ff8ee0060e668c79ffe07c7a38ea763a9"
STATE = "0xb98ca7e659125ebf153f4740875fe7d0ddf97aac69bf9a52a5ab14719ca4e7d9"
BLOCK = "0x5506d925a0031139fac0efeefa3d4839f535e6701f26e77ac65b80193d7e8d3a"
IMAGES = {"lighthouse": "sigp/lcli:v8.3.3", "teku": "consensys/teku:26.12.0"}
CLIENTS = ("cpp", "lighthouse", "prysm", "teku", "nimbus")


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def inputs(source, dest):
    for name, expected in INPUTS.items():
        shutil.copyfile(source / name, dest / name)
        if digest(dest / name) != expected:
            raise ValueError(f"wrong mainnet input {name}")
    one = (dest / "15976033.ssz").read_bytes()
    two = (dest / "15976034.ssz").read_bytes()
    if ("0x" + one[148:180].hex() != STATE or "0x" + two[116:148].hex() != BLOCK or
            one[:4] != two[:4] or one[:4] != (100).to_bytes(4, "little")):
        raise ValueError("unexpected signed block layout or commitment")
    # Both blocks have genuine, distinct signatures. Change only the 96-byte
    # signature, keeping every state-transition input and expected root fixed.
    control = one[:4] + two[4:100] + one[100:]
    if control == one:
        raise ValueError("identical signatures")
    (dest / "control.ssz").write_bytes(control)


def record(**values):
    print(json.dumps(values), flush=True)


def rejected_signature(returncode, stdout, output_bytes):
    # Some transition tools open the destination before validation. A failed
    # process that wrote any data, or a Docker launcher error, is inconclusive.
    if returncode != 1 or output_bytes:
        return False
    return any(re.search(
        r"(invalid|fail|incorrect|could not verify|not valid).{0,96}(signature|bls)|"
        r"(signature|bls).{0,96}(invalid|fail|incorrect|could not verify|not valid)",
        line, re.I) for line in stdout.splitlines())


def run(args, directory):
    data, results = directory / "data", directory / "results"
    data.mkdir()
    results.mkdir()
    inputs(args.input, data)
    control_hash = digest(data / "control.ssz")
    cpus = sorted(os.sched_getaffinity(0))
    cpuset = ",".join(map(str, cpus))
    ids = {}
    for name in CLIENTS:
        if name in IMAGES:
            image = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}",
                                             IMAGES[name]], text=True).strip()
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
                raise ValueError(f"invalid image ID for {name}")
            ids[name] = image
        else:
            ids[name] = digest(getattr(args, name))
    threads = min(256, len(cpus))
    record(inputs=INPUTS, control=control_hash, state_root=STATE, block_root=BLOCK, post_ssz=POST, cpus=cpus,
           cpp_threads=threads, runs=args.runs, binaries=ids, images=IMAGES)
    output = results / "post.ssz"
    reference = data / "expected.ssz"
    native = ["taskset", "-c", cpuset]
    container = ["docker", "run", "--rm", "--pull=never", "--network=none", "--cpuset-cpus", cpuset,
                 "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{data}:/data:ro",
                 "-v", f"{results}:/results"]

    def execute(name, control=False):
        block = "control.ssz" if control else "15976033.ssz"
        commands = {
            "cpp": native + [args.cpp, "blocks", "--threads", str(threads), "--config", "config.yaml",
                             "--quiet", "--out", output, "anchor.ssz", block],
            "lighthouse": container + [ids[name], "lcli", "transition-blocks",
                                       "--pre-state-path", "/data/anchor.ssz", "--block-path", "/data/" + block,
                                       "--post-state-output-path", "/results/post.ssz", "--runs", "1"],
            "prysm": native + [args.prysm, "state-transition", "--block-path", block,
                               "--pre-state-path", "anchor.ssz", "--expected-post-state-path", "expected.ssz"],
            "teku": container + ["--hostname=localhost", ids[name], "transition", "blocks",
                                 "--network=mainnet", "--pre=/data/anchor.ssz",
                                 "--post=/results/post.ssz", "/data/" + block],
            "nimbus": native + [args.nimbus, "transition", "--network=mainnet", "anchor.ssz", block,
                                output, "true"],
        }
        output.unlink(missing_ok=True)
        start = time.perf_counter()
        p = subprocess.run(commands[name], cwd=data, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, errors="replace", timeout=360)
        seconds = time.perf_counter() - start
        if control and p.returncode:
            size = output.stat().st_size if output.exists() else 0
            rejected = rejected_signature(p.returncode, p.stdout, size)
            record(client=name, signature_control="rejected" if rejected else "unconfirmed",
                   exit=p.returncode, output_bytes=size)
            if not rejected:
                raise RuntimeError(f"{name} inconclusive control: {p.stdout[:1500]}")
            return True
        if p.returncode:
            raise RuntimeError(f"{name} exited {p.returncode}: {p.stdout[-1200:]}")
        if name == "prysm":
            roots = re.findall(r"post state root of (0x[0-9a-f]{64})", p.stdout)
            if roots != [STATE] or digest(reference) != POST or "Derived state differs" in p.stdout:
                raise ValueError("Prysm post-state mismatch")
        else:
            if digest(output) != POST:
                raise ValueError(name + " produced different SSZ")
            if name == "cpp":
                if "state_root " + STATE not in p.stdout or "block_root " + BLOCK not in p.stdout:
                    raise ValueError("C++ commitment mismatch")
                if not reference.exists():
                    output.replace(reference)
        if control:
            record(client=name, signature_control="returned_expected_state", exit=0)
            return False
        return seconds

    # Require both a correct warm-up transition and a diagnostic rejection
    # before timing. A matching root alone cannot establish equivalent work.
    for name in CLIENTS:
        execute(name)
        record(client=name, warmup="root" if name == "prysm" else "ssz")
    controls = {name: execute(name, True) for name in CLIENTS}
    eligible = tuple(name for name in CLIENTS if controls[name])
    if "cpp" not in eligible or len(eligible) < 2:
        raise ValueError("need at least two signature-checking clients including C++")
    record(timed=eligible, excluded=[k for k in CLIENTS if not controls[k]])
    samples = {name: [] for name in eligible}
    for i in range(args.runs):
        order = eligible[i % len(eligible):] + eligible[:i % len(eligible)]
        for name in order:
            seconds = execute(name)
            samples[name].append(seconds)
            record(run=i + 1, client=name, seconds=seconds, check="root" if name == "prysm" else "ssz")
    for name, value in {**INPUTS, "control.ssz": control_hash, "expected.ssz": POST}.items():
        if digest(data / name) != value:
            raise ValueError("changed input " + name)
    record(median_seconds={k: statistics.median(v) for k, v in samples.items()})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--cpp", type=Path, default=Path("build/beacon"))
    parser.add_argument("--prysm", type=Path, required=True, help="path to pcli")
    parser.add_argument("--nimbus", type=Path, required=True, help="path to ncli")
    parser.add_argument("--runs", type=int, default=4)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("runs must be positive")
    for k in ("cpp", "prysm", "nimbus"):
        setattr(args, k, getattr(args, k).resolve(strict=True))
    with tempfile.TemporaryDirectory(dir=args.cpp.parent) as tmp:
        run(args, Path(tmp))
