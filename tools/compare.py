#!/usr/bin/env python3
"""Paired full-process replay timing with output verification outside the timing window."""
import argparse
import hashlib
import json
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
    args = p.parse_args()
    if args.runs < 1:
        p.error("need a positive number of runs")
    names = ["cpp", args.reference_label]
    binaries = dict(zip(names, [args.client, args.reference]))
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
            for n in names[::(-1 if i % 2 else 1)]:
                out = pathlib.Path(tmp) / (n + ".ssz")
                cmd = [binaries[n], "blocks", "--config", args.config, "--threads", str(args.threads),
                       "--out", str(out)]
                if args.hegota_devnet_0 and n in ("cpp", "previous_cpp"):
                    cmd.append("--hegota-devnet-0")
                if args.payload_dir:
                    cmd += ["--payload-dir", args.payload_dir]
                cmd += [args.state, *args.blocks]
                start = time.monotonic()
                subprocess.run(cmd, stdout=subprocess.DEVNULL, check=True)
                elapsed = time.monotonic() - start
                actual = digest(out)
                out.unlink()
                if expected is not None and expected != actual:
                    raise RuntimeError("post-states differ")
                expected = actual
                samples[n].append(elapsed)
                print(json.dumps({"run": i+1, "client": n, "seconds": elapsed, "post": actual}), flush=True)
    result = {name: statistics.median(values) for name, values in samples.items()}
    print(json.dumps({"median_seconds": result, "speedup": result[args.reference_label]/result["cpp"]}))

if __name__ == "__main__":
    run()
