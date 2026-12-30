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


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))
    print("paired replay metrics smoke checks passed")
