#!/usr/bin/env python3
"""Paired full-process replay timing with output verification outside the timing window."""
import argparse
import hashlib
import json
import math
import os
import pathlib
import platform
import statistics
import subprocess
import tempfile
import time

def digest(file):
    h = hashlib.sha256()
    with open(file, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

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
    p.add_argument("--reference-label", choices=("rattle", "previous_cpp"), default="rattle",
                   help="Identify the reference executable in the timing records.")
    p.add_argument("--payload-dir")
    p.add_argument("--hegota-devnet-0", action="store_true",
                   help="Use the C++ legacy schema and a matching patched Rattle binary.")
    p.add_argument("--expected", help="Saved reference SSZ post-state")
    p.add_argument("--metrics", action="store_true",
                   help="Record child CPU time, peak RSS and paired results on Linux/macOS, "
                        "plus load_s/process_s if both clients report them.")
    args = p.parse_args()
    if args.runs < 1:
        p.error("need a positive number of runs")
    if args.metrics and platform.system() not in ("Linux", "Darwin"):
        p.error("--metrics supports Linux and macOS only")
    names = ["cpp", args.reference_label]
    # Digest and execute exactly the same file, even when a local binary
    # was named without a slash and the working directory is not in PATH.
    binaries = {name: str(pathlib.Path(path).resolve(strict=True))
                for name, path in zip(names, (args.client, args.reference))}
    samples = {name: [] for name in names}
    expected = digest(args.expected) if args.expected else None
    print(json.dumps({"platform": platform.platform(), "threads": args.threads,
                      "config": digest(args.config), "hegota_devnet_0": args.hegota_devnet_0,
                      "envelopes": bool(args.payload_dir), "expected": expected,
                      "binaries": {n: digest(path) for n, path in binaries.items()},
                      "blocks": len(args.blocks), "first": pathlib.Path(args.blocks[0]).name,
                      "last": pathlib.Path(args.blocks[-1]).name, "start": digest(args.state)}), flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(args.runs):
            order = names[::(-1 if i % 2 else 1)]
            for n in order:
                out = pathlib.Path(tmp) / (n + ".ssz")
                cmd = [binaries[n], "blocks", "--config", args.config, "--threads", str(args.threads),
                       "--out", str(out)]
                if args.hegota_devnet_0 and n in ("cpp", "previous_cpp"):
                    cmd.append("--hegota-devnet-0")
                if args.payload_dir:
                    cmd += ["--payload-dir", args.payload_dir]
                cmd += [args.state, *args.blocks]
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
