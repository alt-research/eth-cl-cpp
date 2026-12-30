#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the paired replay harness with tiny local stand-ins."""
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile

TOOL = Path(__file__).resolve().parents[1] / "tools" / "compare.py"
CHILD = """#!/usr/bin/env python3
from pathlib import Path
import sys
args = sys.argv[1:]
assert args[:2] == ["blocks", "--config"] and args[3:6] == ["--threads", "6", "--out"]
out = Path(args[6])
assert not out.exists()
out.write_bytes(b"".join(Path(p).read_bytes() for p in [args[2], *args[7:]]))
print("x" * 262144)  # Larger than a typical pipe buffer.
"""


def run(tmp):
    def binary(name, report):
        path = tmp / name
        path.write_text(CHILD + report + "\n")
        path.chmod(0o700)
        return path

    client = binary("client", "print('load_s 0.125 process_s 0.5')")
    ref = binary("ref", "print('load_s 0.25 process_s 1')")
    inputs = [tmp / name for name in ("config", "anchor", "first", "last")]
    for path in inputs:
        path.write_bytes(path.name.encode())
    expected = tmp / "expected"
    expected.write_bytes(b"configanchorfirstlast")

    def compare(other, *flags, error=None):
        cmd = [sys.executable, "-B", TOOL, client, other, *inputs, "--threads", "6",
               "--expected", expected, "--runs", "2", *flags]
        # Give both local executables as bare filenames. The checked binary
        # in this directory must be invoked independently of PATH.
        cmd[3:5] = [client.name, other.name]
        result = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, timeout=15)
        if error:
            assert result.returncode and error in result.stderr, result.stderr
            return
        result.check_returncode()
        header, *rows, summary = map(json.loads, result.stdout.splitlines())
        assert len(rows) == 4 and header["expected"] == hashlib.sha256(expected.read_bytes()).hexdigest()
        assert all(row["post"] == header["expected"] for row in rows)
        assert summary["speedup"] > 0
        return rows, summary

    rows, summary = compare(ref)
    assert all(set(r) == {"run", "client", "seconds", "post"} for r in rows)
    assert set(summary) == {"median_seconds", "speedup"}
    rows, summary = compare(ref, "--metrics", "--reference-label", "previous_cpp")
    assert [r["client"] for r in rows] == ["cpp", "previous_cpp", "previous_cpp", "cpp"]
    assert summary["median_load_s"] == {"cpp": 0.125, "previous_cpp": 0.25}
    assert summary["median_process_s"] == {"cpp": 0.5, "previous_cpp": 1}
    assert summary["lower_in_pairs"]["load_s"] == {"cpp": 2, "previous_cpp": 0, "tied": 0}
    assert all(r["cpu_s"] == r["user_s"] + r["system_s"] and min(r["user_s"], r["system_s"]) >= 0
               for r in rows)
    for field in ("user_s", "system_s", "cpu_s", "seconds", "peak_bytes"):
        a, b, d, c = (r[field] for r in rows)
        assert summary["median_" + field] == {"cpp": (a + c) / 2, "previous_cpp": (b + d) / 2}
        assert summary["lower_in_pairs"][field] == {
            "cpp": int(a < b) + int(c < d), "previous_cpp": int(a > b) + int(c > d),
            "tied": int(a == b) + int(c == d)}
    for name, peak in summary["median_peak_bytes"].items():
        values = [r["peak_bytes"] for r in rows if r["client"] == name]
        assert all(v > 0 and v % 1024 == 0 for v in values) and peak == statistics.median(values)
    rows, summary = compare(binary("silent", ""), "--metrics")
    assert all("peak_bytes" in r and "load_s" not in r and "process_s" not in r for r in rows)
    assert set(summary) == {"median_seconds", "median_peak_bytes", "median_cpu_s", "median_user_s",
                            "median_system_s", "lower_in_pairs", "speedup"}
    assert "load_s" not in summary["lower_in_pairs"]
    _, summary = compare(binary("same", "print('load_s 0.125 process_s 0.5')"), "--metrics")
    assert summary["lower_in_pairs"]["process_s"] == {"cpp": 0, "rattle": 0, "tied": 2}
    compare(binary("bad", "print('load_s nan process_s 1')"), "--metrics", error="invalid or duplicate")
    compare(binary("failed", "sys.exit(7)"), "--metrics", error="exit status 7")
    compare(binary("wrong", "out.write_bytes(b'wrong')"), "--metrics", error="post-states differ")
    expected.write_bytes(b"wrong")
    compare(ref, "--metrics", error="post-states differ")


def controls(tmp):
    # Stand-ins verify the exact substituted bytes, separate negative input,
    # and matching configuration of the positive and negative invocations.
    first, second = tmp / "one", tmp / "two"
    expected = tmp / "post"
    expected.write_bytes(b"post")
    candidate = tmp / "candidate"
    reference = tmp / "other"
    program = """#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
assert args[:5] == ["blocks", "--config", "config", "--threads", "3"]
assert args[args.index("--payload-dir")+1] == "envelopes"
if "--out" in args:
    assert args[-3:] == ["anchor", "one", "two"]
    Path(args[args.index("--out")+1]).write_bytes(b"post")
else:
    assert args[-2] == "anchor"
    one, two = Path("one").read_bytes(), Path("two").read_bytes()
    n = int.from_bytes(one[:4], "little")
    assert Path(args[-1]).read_bytes() == one[:4] + two[4:n] + one[n:]
    kind = "BLS" if n == 100 else "XMSS"
    """
    candidate.write_text(program + "print(f'beacon control.ssz: invalid {kind} signature'); sys.exit(1)\n")
    candidate.chmod(0o700)
    command = [sys.executable, "-B", TOOL, candidate, reference, "config", "anchor", "one", "two",
               "--threads", "3", "--runs", "1", "--signature-control", "--payload-dir", "envelopes"]

    def check(action, error=None, pinned=True):
        reference.write_text(program + action + "\n")
        reference.chmod(0o700)
        cmd = [*command, "--expected", "post"] if pinned else command
        proc = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, timeout=15)
        if error:
            assert proc.returncode and not proc.stdout and error in proc.stderr, proc
        else:
            proc.check_returncode()
            header, a, b, _ = map(json.loads, proc.stdout.splitlines())
            assert a["post"] == b["post"] == header["expected"]
            return header["signature_control"]

    reject = """print("123 0x45 isn't valid: a signature is wrong"); sys.exit(1)"""
    check(reject, "requires --expected", pinned=False)
    for flags, diagnostic in ((["--threads", "0"], "positive thread count"),
                              (["--reference-label", "prysm"], "pinned mainnet config"),
                              (["--reference-label", "teku"], "pinned mainnet config")):
        proc = subprocess.run([*command, "--expected", "post", *flags], cwd=tmp,
                              capture_output=True, text=True, timeout=15)
        assert proc.returncode == 2 and diagnostic in proc.stderr, proc
    for n, kind in ((100, "BLS"), (2268, "XMSS")):
        head = n.to_bytes(4, "little")
        first.write_bytes(head + b"a" * (n - 4) + bytes(84))
        second.write_bytes(head + b"b" * (n - 4) + bytes([1]) * 84)
        changed = head + b"b" * (n - 4) + bytes(84)
        assert check(reject) == {"kind": kind, "sha256": hashlib.sha256(changed).hexdigest(),
                                 "outcomes": {"cpp": "rejected", "rattle": "rejected"}}
    for action in ("sys.exit(0)", "print('invalid signature file name'); sys.exit(1)",
                   "print('beacon control.ssz: invalid XMSS signature'); sys.exit(2)"):
        check(action, "rattle did not reject")
    second.write_bytes(first.read_bytes())
    check(reject, "identical proposer signatures")
    for payload in (b"", head + b"a", (100).to_bytes(4, "little") + bytes(200)):
        second.write_bytes(payload)
        check(reject, "same signature layout")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))
        controls(Path(directory))
    print("paired replay metrics smoke checks passed")
