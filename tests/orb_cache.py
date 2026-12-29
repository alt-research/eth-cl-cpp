#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Black-box tests of the development-only Orb runner cache. No network or reference checkout."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "tools"
# The stub drivers leave a trace in the private test tree. Toggle behavior
# outside their declared inputs to exercise failure and mutation handling.
DRIVER = """from pathlib import Path
import sys, time
root = Path(__file__).resolve().parents[1]
name = Path(__file__).stem
with (root / "runs").open("a") as trace:
    print(name, file=trace)
if (root / ("fail-" + name)).exists():
    sys.exit(1)
if (root / "slow").exists():
    time.sleep(20)
if (root / "mutate").exists():
    (root / "devnet" / "config.yaml").write_text("edited")
"""


class OrbCache(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.build = self.root / "bin"
        for directory in ("tools", "tests", "bin", "devnet", "capture/cl", "capture/blocks",
                          "capture/envelopes", "capture/execution"):
            (self.root / directory).mkdir(parents=True)
        for name in ("check-orb.py", "orb_cache.py"):
            shutil.copyfile(SOURCE / name, self.root / "tools" / name)
        for name in ("network", "range_engine", "orbit_engine", "orb_missed_anchor",
                     "build_blob", "range_light", "availability_engine"):
            (self.root / "tests" / (name + ".py")).write_text(DRIVER)
        for name in ("beacon", "range-sync", "eth-cpp", "libp2p-peer", "build-blob-test",
                     "availability-engine-test"):
            binary = self.build / name
            binary.write_text("test")
            binary.chmod(0o755)
        for name in ("devnet/config.yaml", "capture/cl/config.yaml", "capture/cl/genesis.ssz",
                     "capture/blocks/1.ssz", "capture/envelopes/1.ssz", "capture/execution/genesis-spec.json",
                     "setup", "blob"):
            (self.root / name).write_text("data")
        self.command = [sys.executable, "-B", "tools/check-orb.py", "--build", "bin", "--jobs", "2",
                        "--threads", "1", "--cache", "capture", "--devnet", "devnet",
                        "--execution", "bin/eth-cpp", "--libp2p", "bin/libp2p-peer",
                        "--setup", "setup", "--blob-fixture", "blob"]

    def invoke(self, *names, executed=None, changed=True, options=(), code=0):
        flags = ["--changed"] if changed else []
        cmd = [*self.command, *flags, *options, "--only", *names]
        trace = self.root / "runs"
        trace.write_text("")
        proc = subprocess.run(cmd, cwd=self.root, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=10)
        self.assertEqual(proc.returncode, code, proc.stdout)
        if executed is not None:
            self.assertCountEqual(trace.read_text().splitlines(), executed, proc.stdout)
            if code != 2:
                summary = f"executed {len(executed)}  cached {len(names) - len(executed)}"
                self.assertIn(summary, proc.stdout)
        return proc.stdout

    def test_selection(self):
        names = ("network", "orb_missed_anchor")
        self.invoke(*names, executed=names)
        self.invoke(*names, executed=[])
        (self.build / "unrelated").touch()
        self.invoke(*names, executed=[])
        (self.build / "range-sync").write_text("new")
        self.invoke(*names, executed=["orb_missed_anchor"])
        (self.root / "devnet/config.yaml").touch()
        self.invoke(*names, executed=["network"])
        fixture = self.root / "capture/blocks/1.ssz"
        before = fixture.stat()
        fixture.write_text("more")
        os.utime(fixture, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.invoke(*names, executed=["orb_missed_anchor"])
        (self.root / "tests/helper.py").touch()
        self.invoke(*names, executed=names)
        self.invoke(*names, options=["--threads", "2"], executed=names)
        self.invoke(*names, changed=False, executed=names)
        self.invoke(*names, changed=False, executed=names)
        self.invoke(*names, executed=names)
        self.invoke(*names, executed=[])

    def test_indirect_binaries_and_paths(self):
        names = ("head_engine", "orbit_engine", "build_blob", "availability_engine")
        drivers = ("range_engine", "orbit_engine", "build_blob", "availability_engine")
        self.invoke(*names, executed=drivers)
        self.invoke(*names, executed=[])
        (self.build / "availability-engine-test").touch()
        self.invoke(*names, executed=["availability_engine"])
        (self.build / "libp2p-peer").write_text("changed")
        self.invoke(*names, executed=["range_engine"])
        (self.build / "eth-cpp").write_text("new")
        self.invoke(*names, executed=drivers)
        (self.root / "setup").write_text("new")
        self.invoke(*names, executed=["build_blob", "availability_engine"])
        os.link(self.root / "blob", self.root / "alias")
        self.invoke(*names, executed=["build_blob", "availability_engine"])
        self.invoke(*names, options=["--blob-fixture", "alias"], executed=["build_blob", "availability_engine"])
        (self.build / "range-sync").unlink()
        self.invoke(*names, executed=[], code=2)

    def test_failed_and_mutating_runs(self):
        names = ("network", "orb_missed_anchor")
        bad = self.root / "fail-network"
        bad.touch()
        self.invoke(*names, executed=names, code=1)
        bad.unlink()
        self.invoke(*names, executed=names)
        bad.touch()
        self.invoke(*names, executed=names, code=1, changed=False)
        bad.unlink()
        self.invoke(*names, executed=names)
        (self.root / "mutate").touch()
        (self.build / "beacon").touch()
        message = self.invoke("network", executed=["network"], code=2)
        self.assertIn("changed during the run", message)
        (self.root / "mutate").unlink()
        self.invoke("network", executed=["network"])
        (self.root / "slow").touch()
        self.invoke("network", options=["--timeout", "1"], executed=["network"], code=1)
        (self.root / "slow").unlink()
        self.invoke("network", options=["--timeout", "1"], executed=["network"])

    def test_output_and_fixture_overlap(self):
        for options in (["--devnet", "bin"], ["--devnet", "capture"], ["--logs", "devnet/logs"]):
            with self.subTest(options=options):
                self.invoke("network", options=options, executed=[], code=2)

    def test_vector_scope_and_invalid_records(self):
        folder = self.root / "vectors/minimal/fulu/light_client/data_collection/pyspec_tests/light_client_data_collection"
        folder.mkdir(parents=True)
        raw = folder / "update.ssz_snappy"
        raw.write_text("vector")
        flags = ["--vectors", "vectors"]
        self.invoke("range_light", options=flags, executed=["range_light"])
        (self.root / "vectors/unrelated").touch()
        self.invoke("range_light", options=flags, executed=[])
        raw.write_text("edited")
        self.invoke("range_light", options=flags, executed=["range_light"])
        (self.build / "orb-tests/.orb-passes-v1.json").write_text("{")
        self.invoke("range_light", options=flags, executed=["range_light"])
        raw.unlink()
        raw.symlink_to(self.root / "blob")
        self.invoke("range_light", options=flags, executed=[], code=2)


if __name__ == "__main__":
    unittest.main()
