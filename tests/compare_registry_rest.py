#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare two offline Linux Beacon API servers at mainnet genesis."""
import argparse
from contextlib import ExitStack, contextmanager
import ctypes
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import selectors
import socket
from statistics import median
import subprocess
import tempfile
from time import clock_gettime_ns, perf_counter_ns

from upstream_rest import GENESIS, PINS, STATE_ROOT, MainnetGenesis, pinned, registry_cases, request, require, serve

CONFIG = "018d5589e77de9732a03aa82f52ad8a62d19032c4cc7e134fc28b2cd604f3ed5"


@contextmanager
def rattle_server(binary, config, state):
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory).resolve()
        (folder / "config.yaml").write_bytes(config)
        (folder / "states").mkdir()
        (folder / "states" / "0.ssz").write_bytes(state)
        # The upstream example prints its address argument verbatim, even for
        # port zero. Pick an available loopback port and verify its startup line.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        address = f"127.0.0.1:{port}"
        with subprocess.Popen([binary.resolve(), folder, address], cwd=folder, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, text=True) as proc:
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout, selectors.EVENT_READ)
                    require(sel.select(20), "Rattle folder did not start")
                require(proc.stdout.readline().strip() == f"0 blocks and 1 states at http://{address}",
                        "unexpected Rattle folder address or input count")
                status, _, obj = request(port, {"url": "/eth/v1/beacon/states/head/root"})
                require(status == 200 and obj["data"] == {"root": STATE_ROOT}
                        and obj["execution_optimistic"] is False and obj["finalized"] is True,
                        "Rattle folder did not serve the pinned genesis state")
                yield port, proc.pid
                require(proc.poll() is None, "Rattle folder stopped unexpectedly")
            finally:
                proc.terminate()
                proc.wait(5)


def unique_fields(items):
    fields = dict(items)
    require(len(fields) == len(items), "duplicate registry object field")
    return fields


def reject_number(value):
    # All numbers in these three JSON schemas must be decimal strings.
    raise ValueError(f"unexpected unquoted number: {value}")


def normalized(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def reference(genesis, route):
    return normalized(dict(execution_optimistic=False, finalized=True,
                           data=[genesis.row(route, i) for i in range(genesis.n)]))


def process_clock(pid):
    # The POSIX per-process CPU clock covers all four server workers. Linux's
    # /proc stat ticks are too coarse for the smaller responses.
    clock = ctypes.c_int()
    rc = ctypes.CDLL(None).clock_getcpuclockid(pid, ctypes.byref(clock))
    require(rc == 0, f"clock_getcpuclockid failed: {os.strerror(rc)}")
    return clock.value


def peak_bytes(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            _, size, units = line.split()
            require(units == "kB" and int(size) > 0, "unknown peak RSS")
            return int(size) * 1024
    raise RuntimeError("missing process high-water mark")


def sample(port, clock, query, expected, canonical=None, rattle=False):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    headers = {"Accept": "application/json"}
    if canonical is not None:
        headers["Connection"] = "close"
    body = None
    if "body" in query:
        headers["Content-Type"] = query["body"]["content-type"]
        body = query["body"]["data"].encode()
    method = query.get("method", "GET")
    try:
        cpu = clock_gettime_ns(clock)
        start = perf_counter_ns()
        conn.request(method, query["url"], body, headers)
        response = conn.getresponse()
        data = response.read(24 << 20)
        elapsed = perf_counter_ns() - start
        cpu = clock_gettime_ns(clock) - cpu
        require(response.status == 200 and response.getheader("Content-Type") == "application/json"
                and len(data) < 24 << 20, "expected a bounded JSON response")
        if response.chunked:
            require(not rattle and response.getheader("Content-Length") is None, "unexpected HTTP framing")
        else:
            require(response.getheader("Transfer-Encoding") is None
                    and response.getheader("Content-Length") == str(len(data)), "incomplete JSON response")
    finally:
        conn.close()
    require(elapsed > 0 and cpu > 0, "invalid time sample")
    digest = sha256(data).digest()
    row = dict(seconds=elapsed / 1e9, cpu_s=cpu / 1e9, bytes=len(data), sha256=digest.hex())
    if canonical is None:
        require(digest == expected, "registry bytes differ from the SSZ reference")
    else:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields, parse_int=reject_number,
                         parse_float=reject_number, parse_constant=reject_number)
        body = normalized(obj)
        require(body == canonical, "registry JSON differs from the SSZ reference")
        row["normalized_sha256"] = sha256(body).hexdigest()
    return row


def run(args):
    binaries = dict(before=args.before, after=args.after)
    if args.rattle_folder:
        config = args.rattle_folder.read_bytes()
        require(sha256(config).hexdigest() == CONFIG, "expected the pinned mainnet config")
        binaries = dict(rattle_folder=args.before, cpp=args.after)
    hashes = {key: sha256(path.read_bytes()).hexdigest() for key, path in binaries.items()}
    require(len(set(hashes.values())) == 2, "supply two distinct builds")
    genesis = MainnetGenesis(pinned(args.refs, GENESIS))
    cases = list(registry_cases(genesis))
    warmups = 4
    info = dict(case="mainnet_genesis_registry", validators=genesis.n, genesis=PINS[GENESIS],
                state_root=STATE_ROOT, cpus=sorted(os.sched_getaffinity(0)), binaries=hashes,
                expected={r: d.hex() for r, _, d in cases}, warmups=warmups, pairs=args.pairs)
    canonical = {}
    if args.rattle_folder:
        canonical = {route: reference(genesis, route) for route, _, _ in cases}
        info.update(case="mainnet_genesis_registry_rattle_folder", config=CONFIG,
                    expected={route: sha256(body).hexdigest() for route, body in canonical.items()},
                    validation="normalized_json_sha256")
    print(json.dumps(info), flush=True)
    with ExitStack() as stack:
        servers = {}
        for key, path in binaries.items():
            server = (rattle_server(path, config, genesis.raw) if key == "rattle_folder"
                      else serve(path, args.refs / GENESIS, with_pid=True))
            servers[key] = stack.enter_context(server)
        clocks = {k: process_clock(pid) for k, (_, pid) in servers.items()}
        summary = {}
        for route, query, expected in cases:
            results = {k: [] for k in servers}
            for pair in range(1 - warmups, args.pairs + 1):
                for key in list(servers)[::1 if pair % 2 else -1]:
                    row = sample(servers[key][0], clocks[key], query, expected, canonical.get(route),
                                 rattle=key == "rattle_folder")
                    if pair > 0:
                        results[key].append(row)
                        print(json.dumps(dict(route=route, pair=pair, client=key, **row)), flush=True)
            summary[route] = {}
            for metric in ("seconds", "cpu_s"):
                old, new = [[r[metric] for r in rows] for rows in results.values()]
                summary[route][metric] = dict(zip(servers, (median(old), median(new))),
                                              speedup=median(old) / median(new),
                                              faster_pairs=sum(y < x for x, y in zip(old, new)))
        peaks = {k: peak_bytes(pid) for k, (_, pid) in servers.items()}
    print(json.dumps(dict(medians=summary, server_lifetime_peak_bytes=peaks)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after", "refs"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--pairs", type=int, default=8)
    parser.add_argument("--rattle-folder", type=Path, metavar="MAINNET_YAML",
                        help="first binary is the pinned Rattle folder example, second is beacon-rest")
    args = parser.parse_args()
    if args.pairs < 6 or args.pairs % 2 or not hasattr(os, "sched_getaffinity"):
        parser.error("use Linux and an even number of pairs, at least six")
    run(args)
