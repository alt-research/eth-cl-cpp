#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify release result accounting with stub runners, no downloaded vectors."""
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main(base):
    tools = base / "tools"
    tools.mkdir()
    for name in ("check-all.sh", "check-release.sh", "release-counts.json", "release.py"):
        shutil.copy2(ROOT / "tools" / name, tools / name)
    build = base / "bin"
    build.mkdir()
    extra = build / "extra"
    extra.write_text("#!/bin/sh\necho '1587 passed, 0 failed'\n")
    extra.chmod(0o755)

    def check(name, success):
        result = subprocess.run(["tools/check-all.sh", "bin", "vectors", "extra", name],
                                cwd=base, text=True, capture_output=True, timeout=60)
        if (result.returncode == 0) != success or ("97952 passed, 0 failed" in result.stdout) != success:
            raise RuntimeError(f"bad release status for {name} {result.returncode} {result.stderr}")

    # Even if a wrapper exits zero, every phase must have actually completed.
    wrapper = tools / "check-release.sh"
    original = wrapper.read_text()
    wrapper.write_text('#!/bin/sh\nmkdir "$3"\necho "79738 passed, 0 failed" >"$3/consensus.txt"\n')
    check("partial", False)
    wrapper.write_text(original)
    # Compact shell fixtures for all partitions, including a compensating
    # count change that a pass-total-only test could miss.
    import json
    counts = json.loads((tools / "release-counts.json").read_text())
    for case in ("valid", "wrong-split", "nonzero", "no-output"):
        lines = ["#!/bin/sh", 'case "$2" in']
        for name, n in counts.items():
            if case == "wrong-split":
                n += int(name == "minimal/fulu") - int(name == "minimal/heze")
            if name == "collection":
                name = "minimal/altair/light_client/data_collection"
            action = f"echo '{n} passed, 0 failed'"
            if name == "minimal/izar":
                if case == "nonzero":
                    action += " && exit 1"
                elif case == "no-output":
                    action = "exit 0"
            lines.append(f"{name}) {action} ;;")
        lines.extend(["*) exit 2 ;;", "esac"])
        for binary in ("conformance", "branches"):
            file = build / binary
            file.write_text("\n".join(lines) + "\n")
            file.chmod(0o755)
        check(case, case == "valid")
    print("Release accounting accepted all suites and rejected four incomplete or inconsistent runs")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        main(Path(folder))
