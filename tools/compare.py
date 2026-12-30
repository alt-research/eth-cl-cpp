#!/usr/bin/env python3
"""Paired full-process replay timing with output verification outside the timing window."""
import argparse
import hashlib
import json
import math
import os
import pathlib
import platform
import re
import shutil
import statistics
import subprocess
import tempfile
import time

TEKU = "consensys/teku:26.12.1"
TEKU_ID = "sha256:b93bd5ec93fe5726034fd76b81838a77ddd19b6cbe94e948b395fa8633c44673"

def digest(file):
    h = hashlib.sha256()
    with open(file, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def replay_command(args, name, binary, blocks, out=None):
    if name == "prysm":
        return [binary, args.state, str(out), *blocks]
    if name == "teku":
        cpus = ",".join(map(str, sorted(os.sched_getaffinity(0))))
        return ["docker", "run", "--rm", "--pull=never", "--network=none",
                "--hostname=localhost", "--cpuset-cpus", cpus,
                "--user", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{args.data}:/data:ro", "-v", f"{args.results}:/results",
                binary, "transition", "blocks", "--network=mainnet",
                "--pre=/data/start.ssz", "--post=/results/" + out.name,
                *["/data/" + pathlib.Path(b).name for b in blocks]]
    cmd = [binary, "blocks", "--config", args.config, "--threads", str(args.threads)]
    if out is not None:
        cmd += ["--out", str(out)]
    if args.hegota_devnet_0 and name in ("cpp", "previous_cpp"):
        cmd.append("--hegota-devnet-0")
    if args.payload_dir:
        cmd += ["--payload-dir", args.payload_dir]
    return [*cmd, args.state, *blocks]

def signature_control(args, binaries, directory):
    # Both SignedBeaconBlock layouts place a fixed-width signature between
    # the initial message offset and the message. Change just that signature.
    first = pathlib.Path(args.blocks[0]).read_bytes()
    second = pathlib.Path(args.blocks[1]).read_bytes()
    offset = int.from_bytes(first[:4], "little")
    if (offset not in (100, 2268) or first[:4] != second[:4] or
            min(len(first), len(second)) < offset + 84):
        raise ValueError("expected two uncompressed signed blocks with the same signature layout")
    if first[4:offset] == second[4:offset]:
        raise ValueError("identical proposer signatures")
    control = directory / "control.ssz"
    control.write_bytes(first[:4] + second[4:offset] + first[offset:])
    checksum = digest(control)
    kind = "BLS" if offset == 100 else "XMSS"
    results = {}
    for name, binary in binaries.items():
        # Rattle may serialize a partially mutated state on error. Only supply
        # an output path for the commands that require one.
        out = args.results / "invalid.ssz" if name in ("prysm", "teku") else None
        cmd = replay_command(args, name, binary, [str(control)], out)
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace", timeout=360)
        if digest(control) != checksum:
            raise ValueError("modified signature control")
        if out is not None and out.exists() and out.stat().st_size:
            raise ValueError("unexpected output after signature control")
        errors = (f": invalid {kind} signature", "isn't valid: a signature is wrong",
                  "isn't valid: a signature is no valid point")
        if name == "prysm":
            errors = (": invalid proposer signature",)
        rejected = any(s.endswith(errors) for s in proc.stdout.splitlines())
        if name == "teku":
            rejected = re.search(r"(?:invalid|fail).{0,96}signature|signature.{0,96}(?:invalid|fail)",
                                 proc.stdout, re.I)
        if proc.returncode != 1 or not rejected:
            raise RuntimeError(f"{name} did not reject the signature control: {proc.stdout[-500:]}")
        results[name] = "rejected"
    return {"kind": kind, "sha256": checksum, "outcomes": results}

def measure(cmd, metrics):
    if not metrics:
        start = time.monotonic()
        subprocess.run(cmd, stdout=subprocess.DEVNULL, check=True)
        return {"seconds": time.monotonic() - start}

    # A replay can print a line per block. A file cannot fill a pipe while
    # wait4 is waiting for this specific child and its own high-water mark.
    with tempfile.TemporaryFile() as output:
        start = time.monotonic()
        with subprocess.Popen(cmd, stdout=output) as child:
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, cmd)
        elapsed = time.monotonic() - start
        scale = 1 if platform.system() == "Darwin" else 1024
        values = {"seconds": elapsed, "peak_bytes": usage.ru_maxrss * scale,
                  "user_s": usage.ru_utime, "system_s": usage.ru_stime,
                  "cpu_s": usage.ru_utime + usage.ru_stime}
        output.seek(0)
        for line in output:
            if not line.startswith(b"load_s "):
                continue
            fields = line.split()
            if len(fields) == 4 and fields[2] == b"process_s":
                load, process = float(fields[1]), float(fields[3])
                if "load_s" in values or not all(math.isfinite(v) and v >= 0 for v in (load, process)):
                    raise ValueError("invalid or duplicate replay timings")
                values.update(load_s=load, process_s=process)
        return values

def run():
    p = argparse.ArgumentParser()
    p.add_argument("client")
    p.add_argument("reference")
    p.add_argument("config")
    p.add_argument("state")
    p.add_argument("blocks", nargs="+")
    p.add_argument("--threads", type=int, default=12)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--reference-label", choices=("rattle", "previous_cpp", "prysm", "teku"),
                   default="rattle", help="Rattle, previous C++, mainnet Fulu Prysm adapter or Teku image.")
    p.add_argument("--payload-dir")
    p.add_argument("--hegota-devnet-0", action="store_true",
                   help="Use the C++ legacy schema and a matching patched Rattle binary.")
    p.add_argument("--expected", help="Saved reference SSZ post-state")
    p.add_argument("--signature-control", action="store_true",
                   help="Require both clients to reject a replaced proposer signature before timing. "
                        "Needs --expected and two uncompressed signed blocks with matching layouts.")
    p.add_argument("--metrics", action="store_true",
                   help="Record child CPU time, peak RSS and paired results on Linux/macOS, "
                        "plus load_s/process_s if both clients report them.")
    args = p.parse_args()
    if args.runs < 1:
        p.error("need a positive number of runs")
    if args.threads < 1:
        p.error("need a positive thread count")
    if args.signature_control and (not args.expected or len(args.blocks) < 2):
        p.error("--signature-control requires --expected and at least two signed blocks")
    if args.reference_label in ("prysm", "teku"):
        # Both use the built-in mainnet preset. Pin the corresponding
        # network config for C++ and require both commands to check the proposer.
        if (not args.signature_control or args.hegota_devnet_0 or args.payload_dir or
                digest(args.config) != "018d5589e77de9732a03aa82f52ad8a62d19032c4cc7e134fc28b2cd604f3ed5"):
            p.error("requires --signature-control and the pinned mainnet config without envelopes")
    if args.reference_label == "prysm":
        os.environ["GOMAXPROCS"] = str(args.threads)
    if args.reference_label == "teku":
        if (args.reference != TEKU or platform.system() != "Linux" or args.metrics or
                args.threads != len(os.sched_getaffinity(0))):
            p.error(f"use {TEKU} on Linux with one thread per allowed CPU and no --metrics")
        image = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}",
                                         TEKU], text=True).strip()
        if image != TEKU_ID:
            p.error("unexpected Teku image digest")
    if args.metrics and platform.system() not in ("Linux", "Darwin"):
        p.error("--metrics supports Linux and macOS only")
    names = ["cpp", args.reference_label]
    # Digest and execute exactly the same file, even when a local binary
    # was named without a slash and the working directory is not in PATH.
    binaries = {name: TEKU_ID if name == "teku" else str(pathlib.Path(path).resolve(strict=True))
                for name, path in zip(names, (args.client, args.reference))}
    samples = {name: [] for name in names}
    expected = digest(args.expected) if args.expected else None
    header = {"platform": platform.platform(), "threads": args.threads,
              "config": digest(args.config), "hegota_devnet_0": args.hegota_devnet_0,
              "envelopes": bool(args.payload_dir), "expected": expected,
              "binaries": {n: path if n == "teku" else digest(path) for n, path in binaries.items()},
              "blocks": len(args.blocks), "first": pathlib.Path(args.blocks[0]).name,
              "last": pathlib.Path(args.blocks[-1]).name, "start": digest(args.state)}
    if hasattr(os, "sched_getaffinity"):
        header["cpus"] = sorted(os.sched_getaffinity(0))
    with tempfile.TemporaryDirectory() as tmp:
        args.data, args.results = pathlib.Path(tmp) / "data", pathlib.Path(tmp) / "results"
        args.data.mkdir()
        args.results.mkdir()
        if args.reference_label == "teku":
            # Share only the selected inputs with the offline container.
            # Both commands read exactly these copies. Stage before timing.
            header["image"] = TEKU
            args.state = shutil.copyfile(args.state, args.data / "start.ssz")
            args.blocks = [shutil.copyfile(b, args.data / f"{i:08d}.ssz")
                           for i, b in enumerate(args.blocks)]
        if args.signature_control:
            header["signature_control"] = signature_control(args, binaries, args.data)
        print(json.dumps(header), flush=True)
        for i in range(args.runs):
            order = names[::(-1 if i % 2 else 1)]
            for n in order:
                out = args.results / (n + ".ssz")
                cmd = replay_command(args, n, binaries[n], args.blocks, out)
                values = measure(cmd, args.metrics)
                actual = digest(out)
                out.unlink()
                if expected is not None and expected != actual:
                    raise RuntimeError("post-states differ")
                expected = actual
                row = {"run": i+1, "client": n, **values, "post": actual}
                samples[n].append(row)
                if not args.metrics:
                    print(json.dumps(row), flush=True)
            if args.metrics:
                pair = [samples[n][-1] for n in order]
                comparable = all("load_s" in row for row in pair)
                for row in pair:
                    if not comparable:
                        row.pop("load_s", None)
                        row.pop("process_s", None)
                    print(json.dumps(row), flush=True)
    summary = {}
    for field in ("seconds", "peak_bytes", "user_s", "system_s", "cpu_s", "load_s", "process_s"):
        if all(field in row for rows in samples.values() for row in rows):
            summary["median_" + field] = {n: statistics.median(row[field] for row in rows)
                                          for n, rows in samples.items()}
            if args.metrics:
                # samples is in run order per client, even when the reference
                # ran first. A tie contributes to neither client's win count.
                pairs = [(a[field], b[field]) for a, b in zip(samples["cpp"], samples[args.reference_label])]
                summary.setdefault("lower_in_pairs", {})[field] = {
                    "cpp": sum(a < b for a, b in pairs),
                    args.reference_label: sum(a > b for a, b in pairs),
                    "tied": sum(a == b for a, b in pairs)}
    result = summary["median_seconds"]
    summary["speedup"] = result[args.reference_label] / result["cpp"]
    print(json.dumps(summary))

if __name__ == "__main__":
    run()
