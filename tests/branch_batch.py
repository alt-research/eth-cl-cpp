#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run independent, offline beacon-forks commands through one bounded pipe."""
from contextlib import contextmanager
from functools import partial
import json
import os
import re
import subprocess
import tempfile
from threading import Lock, Timer

from orbit import require


def frame(body):
    return f"{len(body)}\n".encode() + body


def check_framing(binary):
    """A valid command can follow a rejection, never a broken frame."""
    def verify(requests, output=b"", error=None):
        cli = subprocess.run([binary, "--batch"], input=requests, capture_output=True, timeout=10)
        diagnostic = f"beacon-forks: {error}\n".encode() if error else b""
        require(cli.returncode == int(bool(error)) and cli.stdout == output and cli.stderr == diagnostic,
                f"bad batch framing at {requests[:40]!r}: {cli.stderr[:300]!r}")

    for bad in (b"0\n", b"65537\n", b"4", b"1\0\n", b"1234567\n"):
        verify(bad, error="invalid batch frame")
    verify(b"6\nshort", error="truncated batch frame")
    too_many = frame(b"\0".join([b"x"] * 65))
    refused = b"1 " + frame(b"beacon-forks: too many batch arguments\n")
    verify(too_many * 1025, refused * 1024, "too many batch commands")
    # No file needs to exist. Parse a well-formed Engine option set, then
    # require rejection before opening any files or connecting anywhere.
    root = "0x" + "00" * 32
    engine = ["--config", "missing", "--events", "missing", "--genesis-state-root", root,
              "--target-state-root", root, "--target-block-root", root, "--assume-available",
              "--engine", "http://127.0.0.1:1", "--jwt", "missing", "missing"]
    disabled = b"1 " + frame(b"beacon-forks: Engine access is disabled in batch mode\n")
    help_bytes = subprocess.check_output([binary, "--help"], timeout=10)
    verify(too_many + frame("\0".join(engine).encode()) + frame(b"--help"),
           refused + disabled + b"0 " + frame(help_bytes))


def execute(cmd, path, lines, error=None, *, send=None, compare=False):
    path.write_text("\n".join(lines) + "\n")
    if send:
        result = send(cmd)
    if not send or compare:
        cli = subprocess.run(cmd, capture_output=True, timeout=45)
        direct = cli.returncode, cli.stdout, cli.stderr
        if send:
            require(result == direct, f"batch and standalone CLI disagree on {lines}")
        result = direct
    code, out, err = result
    if error:
        require(code == 1 and not out and err == f"beacon-forks: {error}\n".encode(),
                f"{lines} expected {error}, got {code}, out={out[:150]!r} err={err[:400]!r}")
        return None
    require(code == 0 and not err, f"{lines}: {err[:400]!r}")
    return [json.loads(line) for line in out.splitlines()]


@contextmanager
def replays(binary, single):
    if single:
        yield execute
        return

    # Jobs may prepare fixtures concurrently. Each exchange must finish
    # before its caller changes a sidecar or deletes its temporary directory.
    lock = Lock()
    with tempfile.TemporaryFile() as errors, subprocess.Popen(
            [binary, "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors) as process:

        def send(cmd):
            body = b"\0".join(map(os.fsencode, cmd[1:]))
            require(cmd[0] == binary and 0 < len(body) <= 65536, "bad replay request")
            with lock:
                timeout = Timer(45, process.kill)
                timeout.start()
                try:
                    process.stdin.write(frame(body))
                    process.stdin.flush()
                    header = process.stdout.readline(32)
                    match = re.fullmatch(rb"([01]) (\d+)\n", header)
                    require(match and int(match[2]) <= 16 << 20, f"bad batch response {header!r}")
                    size = int(match[2])
                    response = process.stdout.read(size)
                    require(len(response) == size, "short batch response")
                    return (0, response, b"") if match[1] == b"0" else (1, b"", response)
                finally:
                    timeout.cancel()

        try:
            yield partial(execute, send=send)
            process.stdin.close()
            status = process.wait(timeout=5)
            require(status == 0 and not errors.tell() and not process.stdout.read(1),
                    f"unexpected batch exit or trailing output (status {status})")
        except BaseException:
            process.kill()
            raise
