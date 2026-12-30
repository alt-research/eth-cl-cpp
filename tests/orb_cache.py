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
if name == "orbit_availability":
    assert sys.argv[1:] == [str(root / "bin/beacon"), "--cache", str(root / "capture"),
                           "--columns", str(root / "columns"), "--setup", str(root / "setup")]
if name == "orb_probe_history":
    assert sys.argv[1:] == [str(root / "bin/orb-validator"), str(root / "bin/beacon"),
                           "--config", str(root / "capture/cl/config.yaml"), "--fixture", str(root / "missed")]
if name in ("rest_blobs", "rest_follow_data"):
    extra = ["--vectors", str(root / "vectors")] if name == "rest_follow_data" else []
    assert sys.argv[1:] == [str(root / "bin"), "--cache", str(root / "capture"),
                           "--columns", str(root / "columns"), "--setup", str(root / "setup"), *extra]
if name.endswith("_fulu_columns") or name in ("rest_follow", "branch_fork_columns", "follow_peers"):
    extra = ["--jobs", "1"] if name == "follow_fulu_columns" else []
    if name == "branch_fork_columns":
        extra = ["--devnet", str(root / "devnet")]
    if name == "follow_peers":
        extra = ["--cache", str(root / "capture")]
    assert sys.argv[1:] == [str(root / "bin"), "--vectors", str(root / "vectors"),
                           "--setup", str(root / "setup"), *extra]
if name in ("rest_events", "rest_engine"):
    extra = ["--cache", str(root / "capture")] if name == "rest_engine" else []
    assert sys.argv[1:] == [str(root / "bin"), "--devnet", str(root / "devnet"), *extra]
if name == "branch_blob_gossip":
    assert sys.argv[1:] == [str(root / "bin/beacon-forks"), "--vectors", str(root / "vectors"),
                           "--setup", str(root / "setup"), "--jobs", "1"]
if name == "branch_column_gossip":
    assert sys.argv[1:8] == [str(root / "bin/beacon-forks"), "--vectors", str(root / "vectors"),
                            "--setup", str(root / "setup"), "--jobs", "1"]
    assert sys.argv[8:] == (["--orb-fixture", str(root / "missed"),
                            "--orb-config", str(root / "capture/cl/config.yaml")]
                           if (root / "missed/state-8416.ssz").is_file() else [])
if name == "inclusion":
    assert sys.argv[1:] == [str(root / "bin/inclusion"), "--beacon", str(root / "bin/beacon"),
                           "--rest", str(root / "bin/beacon-rest"), "--cache", str(root / "capture")]
if name == "orb_probe_empty":
    assert sys.argv[1:5] == [str(root / "bin/orb-validator"), str(root / "bin/beacon"),
                             "--cache", str(root / "capture")]
if name == "range_columns":
    assert sys.argv[1:9] == [str(root / "bin/beacon"), str(root / "bin/range-sync"),
                            "--cache", str(root / "capture"), "--columns", str(root / "columns"),
                            "--setup", str(root / "setup")]
    (root / "range-args").write_text("\\n".join(sys.argv[9:]))
if name == "range_column_selection":
    assert sys.argv[1:] == ["--beacon", str(root / "bin/beacon"), "--client", str(root / "bin/range-sync"),
                           "--config", str(root / "capture/cl/config.yaml"), "--fixture", str(root / "selection"),
                           "--setup", str(root / "setup")]
if name == "build_columns":
    assert sys.argv[1:] == [str(root / "bin/column-subset-test"), "--vectors", str(root / "vectors"),
                           "--setup", str(root / "setup"), "--threads", "1"]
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
        for name in ("network", "range_engine", "orbit_engine", "orb_missed_anchor", "column_sync",
                     "backfill_cli", "backfill_peer", "branch_missed", "branch_hegota", "branch_payload_gossip",
                     "branch_aggregate_gossip", "branch_slashing_gossip", "orb_probe_history",
                     "orb_probe_empty", "rest_blobs", "branch_operations_gossip", "branch_bids_gossip",
                     "inclusion", "branch_column_gossip", "rest_fulu_columns", "rest_follow_data",
                     "range_fulu_columns", "serve_fulu_columns", "follow_fulu_columns",
                     "rest_follow", "follow_peers", "branch_fork_columns", "rest_events", "rest_engine", "branch_blob_gossip",
                     "deposit_check", "orbit_availability", "build_columns", "build_blob",
                     "range_light", "range_columns", "range_column_selection", "availability_engine"):
            (self.root / "tests" / (name + ".py")).write_text(DRIVER)
        for name in ("beacon", "range-sync", "light", "backfill", "eth-cpp", "libp2p-peer", "build-blob-test",
                     "availability-engine-test", "column-sync", "deposit-check", "column-subset-test",
                     "beacon-forks", "beacon-peers", "orb-validator", "beacon-rest", "inclusion"):
            binary = self.build / name
            binary.write_text("test")
            binary.chmod(0o755)
        for name in ("devnet/config.yaml", "capture/cl/config.yaml", "capture/cl/genesis.ssz",
                     "capture/blocks/1.ssz", "capture/envelopes/1.ssz", "capture/execution/genesis-spec.json",
                     "setup", "blob"):
            (self.root / name).write_text("data")
        self.command = [sys.executable, "-E", "-B", "tools/check-orb.py", "--build", "bin", "--jobs", "2",
                        "--threads", "1", "--cache", "capture", "--devnet", "devnet",
                        "--execution", "bin/eth-cpp", "--libp2p", "bin/libp2p-peer",
                        "--setup", "setup", "--blob-fixture", "blob"]

    def invoke(self, *names, executed=None, changed=True, options=(), code=0, env=None):
        flags = ["--changed"] if changed else []
        cmd = [*self.command, *flags, *options, "--only", *names]
        trace = self.root / "runs"
        trace.write_text("")
        proc = subprocess.run(cmd, cwd=self.root, text=True, env=env, stdout=subprocess.PIPE,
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

    def test_execution_mode(self):
        names = ("orbit_engine", "network")
        for mode, expected in (("0", names), ("1", ["orbit_engine"]), ("1", [])):
            self.invoke(*names, executed=expected, env=dict(os.environ, ETHCPP_NATIVE_BOGOTA=mode))

    def test_hegota(self):
        folder = self.root / "hegota"
        folder.mkdir()
        options = ("--hegota", "hegota")
        names = ("branch_hegota",)
        for sub in ("blocks", "envelopes"):
            (folder / sub).mkdir()
        for name in ("config.yaml", "start.ssz", "expected.ssz", "blocks/60065.ssz", "envelopes/60065.ssz"):
            (folder / name).touch()
        self.invoke(*names, options=options, executed=names)
        (folder / "results").touch()
        self.invoke(*names, options=options, executed=[])
        for path in (folder / "expected.ssz", folder / "envelopes/60065.ssz", self.build / "beacon"):
            path.write_text("updated")
            self.invoke(*names, options=options, executed=names)

    def test_missed_boundary(self):
        folder = self.root / "missed"
        folder.mkdir()
        options = ("--missed", "missed")
        names = ("branch_missed", "orb_probe_history")
        self.assertIn("state-8415.ssz", self.invoke(*names, code=2, options=options))
        for kind in ("blocks", "envelopes", "columns"):
            (folder / kind).mkdir()
            for n in (8415, 8417, 8418):
                (folder / kind / f"{n}.ssz").touch()
        for n in range(8415, 8419):
            (folder / f"header-{n}.json").touch()
        for n in (8415, 8447):
            (folder / f"state-{n}.ssz").touch()
        self.invoke(*names, options=options, executed=names)
        (folder / "irrelevant").touch()
        self.invoke(*names, options=options, executed=[])
        for path in (folder / "header-8416.json", folder / "state-8447.ssz", folder / "envelopes/8417.ssz",
                     self.build / "beacon", self.root / "capture/cl/config.yaml"):
            path.write_text("new")
            self.invoke(*names, options=options, executed=names)
        for path in (folder / "columns/8417.ssz", self.build / "beacon-forks", self.root / "setup"):
            path.write_text("new")
            self.invoke(*names, options=options, executed=["branch_missed"])
        (self.build / "orb-validator").write_text("new")
        self.invoke(*names, options=options, executed=["orb_probe_history"])
        (folder / "columns/8417.ssz").unlink()
        (self.root / "setup").unlink()
        self.invoke("orb_probe_history", options=options, changed=False, executed=["orb_probe_history"])

    def test_blob_archive_and_historical_probe(self):
        folder = self.root / "columns"
        folder.mkdir()
        flags = ("--columns", "columns")
        names = ("rest_blobs", "orb_probe_empty")
        for stem in ("parent", "parent-envelope", "block", "envelope", "columns", "blobs"):
            (folder / (stem + ".ssz")).touch()
        self.invoke(*names, options=flags, executed=names)
        for path in (folder / "parent-columns.ssz", self.build / "unrelated"):
            path.touch()
        self.invoke(*names, options=flags, executed=[])
        for file, affected in (
                ("capture/cl/config.yaml", names), ("capture/cl/genesis.ssz", names),
                ("capture/blocks/1.ssz", names), ("capture/envelopes/1.ssz", names), ("bin/beacon", names),
                ("capture/blocks/134.ssz", ["orb_probe_empty"]), ("bin/orb-validator", ["orb_probe_empty"]),
                ("columns/blobs.ssz", ["rest_blobs"]), ("bin/beacon-rest", ["rest_blobs"]),
                ("columns/columns.ssz", ["rest_blobs"]), ("setup", ["rest_blobs"])):
            (self.root / file).write_text("updated")
            self.invoke(*names, options=flags, executed=affected)
        (folder / "blobs.ssz").unlink()
        self.assertIn("blobs.ssz", self.invoke("rest_blobs", options=flags, code=2))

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

    def test_column_selection(self):
        columns = self.root / "columns"
        columns.mkdir()
        for stem in ("parent", "block", "envelope", "first", "second", "blobs", "columns", "child"):
            (columns / (stem + ".ssz")).write_text("data")
        flags = ["--columns", "columns", "--deposit", "columns"]
        self.invoke("column_sync", options=flags, executed=["column_sync"])
        extended = ("orbit_availability", "range_columns")
        for suite in extended:
            message = self.invoke(suite, options=flags, executed=[], code=2)
            self.assertIn("parent-envelope.ssz", message)
        (columns / "parent-envelope.ssz").touch()
        # A parent envelope opts a full run into the new suite, including strict preflight.
        proc = subprocess.run([*self.command, *flags], cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("orbit_availability needs file", proc.stderr)
        self.assertIn("parent-columns.ssz", proc.stderr)
        (columns / "parent-columns.ssz").touch()
        names = ("column_sync", *extended, "deposit_check")
        self.invoke(*names, options=flags, executed=[*extended, "deposit_check"])
        self.invoke(*names, options=flags, executed=[])
        for file, affected in (
                ("columns/parent-envelope.ssz", extended),
                ("columns/parent-columns.ssz", extended),
                ("capture/blocks/1.ssz", ["orbit_availability"]),
                ("capture/envelopes/1.ssz", ["orbit_availability"]),
                ("columns/child.ssz", ["deposit_check"]),
                ("columns/first.ssz", ["column_sync"]),
                ("columns/columns.ssz", ["column_sync", *extended]),
                ("setup", ["column_sync", *extended]),
                ("bin/beacon", [*extended, "deposit_check"]),
                ("bin/range-sync", ["range_columns"]),
                ("bin/libp2p-peer", ["range_columns"]),
                ("capture/cl/config.yaml", names),
                ("capture/blocks/2.ssz", [])):
            with self.subTest(file=file):
                (self.root / file).write_text("edited")
                self.invoke(*names, options=flags, executed=affected)

        # The availability suite itself needs neither an execution client nor the other column drivers.
        self.command = [sys.executable, "-B", "tools/check-orb.py", "--build", "bin",
                        "--cache", "capture", "--columns", "columns", "--setup", "setup"]
        for name in ("eth-cpp", "column-sync", "deposit-check"):
            (self.build / name).unlink()
        for stem in ("first", "second", "child", "blobs"):
            (columns / (stem + ".ssz")).unlink()
        self.invoke("orbit_availability", executed=["orbit_availability"])
        self.invoke("orbit_availability", executed=[])
        (self.root / "capture/blocks/1.ssz").unlink()
        self.invoke("orbit_availability", executed=[], code=2)

    def test_native_transport_inputs(self):
        names = ("range_engine", "resume_engine", "head_engine", "backfill_peer", "network")
        drivers = ["range_engine"] * 3 + ["backfill_peer", "network"]
        pos = self.command.index("--libp2p")
        self.command[pos] = "--native-libp2p"
        self.invoke(*names, executed=drivers)
        self.invoke(*names, executed=[])
        (self.build / "beacon-peers").write_text("new cache importer")
        self.invoke(*names, executed=["range_engine"] * 2)
        (self.build / "libp2p-peer").write_text("new native listener")
        self.invoke(*names, executed=drivers[:-1])
        self.invoke(*names, options=["--libp2p", "bin/libp2p-peer"], code=2, executed=[])

    def test_range_columns_bridge(self):
        self.command = [sys.executable, "-E", "-B", "tools/check-orb.py", "--build", "bin",
                        "--cache", "capture", "--columns", "columns", "--setup", "setup"]
        columns = self.root / "columns"
        columns.mkdir()
        for stem in ("parent", "block", "envelope", "columns", "parent-envelope", "parent-columns"):
            (columns / (stem + ".ssz")).write_text("data")
        for path in ("bin/eth-cpp", "capture/cl/genesis.ssz", "capture/blocks/1.ssz",
                     "capture/envelopes/1.ssz", "capture/execution/genesis-spec.json"):
            (self.root / path).unlink()
        peer, alias = self.build / "libp2p-peer", self.build / "bridge"
        os.link(peer, alias)
        suite = "range_columns"
        args = self.root / "range-args"
        self.invoke(suite, executed=[suite])
        self.assertEqual(args.read_text(), "")
        self.invoke(suite, executed=[])
        (self.root / "tests/range_peer.py").write_text("# changed transport helper")
        self.invoke(suite, executed=[suite])
        # The same executable at a different path must invalidate the saved command.
        for path in (peer, alias):
            flags = ["--libp2p", path]
            self.invoke(suite, options=flags, executed=[suite])
            self.assertEqual(args.read_text().splitlines(), ["--libp2p", str(path.resolve())])
            self.invoke(suite, options=flags, executed=[])
        flags = ["--native-libp2p", alias]
        self.invoke(suite, options=flags, executed=[suite])
        self.assertEqual(args.read_text().splitlines(), ["--native-libp2p", str(alias.resolve())])
        self.invoke(suite, options=flags, executed=[])
        alias.write_text("updated native listener")
        self.invoke(suite, options=flags, executed=[suite])
        alias.chmod(0o644)
        message = self.invoke(suite, options=["--libp2p", alias], executed=[], code=2)
        self.assertIn("needs executable", message)
        self.invoke(suite, executed=[suite])
        self.assertEqual(args.read_text(), "")
        peer.write_text("unused bridge changed")
        self.invoke(suite, executed=[])
        for name in ("beacon", "range-sync"):
            binary = self.build / name
            binary.chmod(0o644)
            message = self.invoke(suite, executed=[], code=2)
            self.assertIn("needs executable", message)
            binary.chmod(0o755)

    def test_backfill_peer_inputs(self):
        both = ["backfill_cli", "backfill_peer"]
        self.invoke(*both, executed=both)
        self.invoke(*both, executed=[])
        for name in ("libp2p-peer", "range-sync"):
            (self.build / name).write_text("changed")
            self.invoke(*both, executed=["backfill_peer"])
        for path in (self.build / "backfill", self.build / "beacon",
                     self.root / "capture/envelopes/1.ssz", self.root / "devnet/config.yaml"):
            path.write_text("changed")
            self.invoke(*both, executed=both)
        self.command = self.command[:self.command.index("--libp2p")]
        self.invoke(*both, executed=["backfill_peer"])
        (self.build / "libp2p-peer").unlink()
        self.invoke(*both, executed=[])

    def test_range_column_selection(self):
        suite = "range_column_selection"
        self.command = [sys.executable, "-E", "-B", "tools/check-orb.py", "--build", "bin",
                        "--cache", "capture", "--setup", "setup"]
        self.invoke(suite, executed=[], code=2)
        self.command.extend(["--selection", "selection"])
        fixture = self.root / "selection"
        files = [fixture / part for part in ("parent.ssz", "block.ssz", "envelopes/8033.ssz",
                                             "columns/8032.ssz", "columns/8033.ssz")]
        for path in files:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("data")
        self.invoke(suite, executed=[suite])
        self.invoke(suite, executed=[])
        (fixture / "columns/unrelated.ssz").touch()
        (self.root / "capture/blocks/1.ssz").unlink()
        (self.build / "eth-cpp").unlink()
        self.invoke(suite, executed=[])
        helpers = [self.root / "tests" / (name + ".py") for name in
                   ("range_column_selection", "range_columns", "orbit_availability", "range_light")]
        config = self.root / "capture/cl/config.yaml"
        setup = self.root / "setup"
        for path in (*files, config, setup, self.build / "beacon", self.build / "range-sync", *helpers):
            with self.subTest(changed=path.name):
                with path.open("a") as out:
                    out.write("\n# changed\n")
                self.invoke(suite, executed=[suite])
        for path in (*files, config, setup):
            with self.subTest(missing=path.name):
                path.unlink()
                message = self.invoke(suite, executed=[], code=2)
                self.assertIn(str(path.resolve()), message)
                path.write_text("data")
        for name in ("beacon", "range-sync"):
            binary = self.build / name
            binary.chmod(0o644)
            self.invoke(suite, executed=[], code=2)
            binary.chmod(0o755)

    def test_stale_python_bytecode(self):
        def edit(path, old, new):
            path.write_text(old)
            before = path.stat()
            subprocess.run([sys.executable, "-E", "-B", "-c",
                            "import py_compile as p, sys; p.compile(sys.argv[1], doraise=True, "
                            "invalidation_mode=p.PycInvalidationMode.TIMESTAMP)", path],
                           check=True, timeout=10)
            self.assertEqual(len(old), len(new))
            path.write_text(new)
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))

        driver = self.root / "tests/network.py"
        driver.write_text(DRIVER + "\nfrom orbit import OK\nassert OK\n")
        helper = self.root / "tests/orbit.py"
        helper.write_text("OK = 1")
        self.invoke("network", executed=["network"])
        edit(helper, "OK = 1", "OK = 0")
        self.invoke("network", executed=["network"], code=1)
        self.invoke("network", executed=["network"], code=1)

        cache = self.root / "tools/orb_cache.py"
        rules = cache.read_text() + "\nif 0:\n    def selected(*args): raise ValueError('new rules')\n"
        edit(cache, rules, rules.replace("if 0:", "if 1:"))
        self.assertIn("new rules", self.invoke("network", executed=[], code=2))

    def test_follow_events(self):
        self.invoke("rest_events", executed=["rest_events"])
        (self.build / "beacon").write_text("unrelated")
        self.invoke("rest_events", executed=[])
        for file in (self.build / "beacon-rest", self.root / "devnet/config.yaml"):
            file.write_text("edited")
            self.invoke("rest_events", executed=["rest_events"])

    def test_rest_execution(self):
        self.invoke("rest_engine", executed=["rest_engine"])
        (self.build / "eth-cpp").write_text("unrelated")
        self.invoke("rest_engine", executed=[])
        for file in (self.build / "beacon-rest", self.build / "beacon", self.root / "devnet/config.yaml",
                     self.root / "capture/blocks/135.ssz", self.root / "capture/envelopes/134.ssz",
                     self.root / "capture/cl/genesis.ssz", self.root / "capture/cl/config.yaml"):
            file.write_text("edited")
            self.invoke("rest_engine", executed=["rest_engine"])

    def test_follow_peers(self):
        source = self.root / "vectors/minimal/fulu/fork_choice/on_block/pyspec_tests/on_block_peerdas__ok"
        source.mkdir(parents=True)
        flags = ["--vectors", "vectors"]
        self.invoke("follow_peers", options=flags, executed=["follow_peers"])
        (self.build / "eth-cpp").touch()
        self.invoke("follow_peers", options=flags, executed=[])
        for file in (self.build / "beacon", self.build / "beacon-rest", self.root / "setup",
                     self.root / "capture/blocks/133.ssz", self.root / "capture/envelopes/135.ssz",
                     self.root / "capture/cl/config.yaml", source / "steps.yaml"):
            file.write_text("edited")
            self.invoke("follow_peers", options=flags, executed=["follow_peers"])

    def test_rest_follow_data(self):
        name = "rest_follow_data"
        flags = ["--vectors", "vectors", "--columns", "columns"]
        src = self.root / "vectors/minimal/fulu/fork_choice/on_block/pyspec_tests/on_block_peerdas__ok"
        src.mkdir(parents=True)
        (self.root / "columns").mkdir()
        required = [self.root / "columns" / (stem + ".ssz") for stem in
                    ("block", "columns", "envelope", "parent", "parent-envelope", "parent-columns", "blobs")]
        required.extend(self.root / "capture" / rel for rel in
                        ("blocks/2.ssz", "blocks/3.ssz", "envelopes/2.ssz"))
        for path in required:
            path.touch()
        self.invoke(name, options=flags, executed=[name])
        (self.root / "columns/child.ssz").write_text("different")
        (self.root / "capture/blocks/4.ssz").touch()
        self.invoke(name, options=flags, executed=[])
        for path in (*required, self.build / "beacon", self.build / "beacon-rest",
                     self.root / "setup", src / "steps.yaml", self.root / "capture/cl/genesis.ssz"):
            path.write_text("changed")
            self.invoke(name, options=flags, executed=[name])
        required[0].unlink()
        self.assertIn("block.ssz", self.invoke(name, options=flags, code=2))

    def test_blob_sidecar_inputs(self):
        root = self.root / "vectors/minimal"
        groups = [root / fork / part for fork in ("deneb", "electra") for part in
                  ("networking/gossip_blob_sidecar/pyspec_tests",
                   "fork_choice/on_block/pyspec_tests/simple_blob_data",
                   "sanity/blocks/pyspec_tests/one_blob_max_txs",
                   "sanity/blocks/pyspec_tests/empty_epoch_transition")]
        for path in groups:
            path.mkdir(parents=True)
        flags = ["--vectors", "vectors"]
        self.invoke("branch_blob_gossip", options=flags, executed=["branch_blob_gossip"])
        (root / "unrelated").touch()
        self.invoke("branch_blob_gossip", options=flags, executed=[])
        for file in (self.build / "beacon-forks", self.root / "setup", *(p / "new" for p in groups)):
            file.write_text("edited")
            self.invoke("branch_blob_gossip", options=flags, executed=["branch_blob_gossip"])

    def test_branch_and_rest_checkpoint_updates(self):
        root = self.root / "vectors/minimal"
        fulu = root / "fulu/fork_choice/on_block/pyspec_tests/on_block_peerdas__ok"
        extra = [root / fork / path for fork in ("gloas", "heze") for path in
                 ("fork_choice/on_attestation/pyspec_tests/validate_on_attestation_beacon_root_payload_check",
                  "networking/gossip_data_column_sidecar/pyspec_tests/gossip_data_column_sidecar__valid")]
        for group in [fulu, *extra]:
            group.mkdir(parents=True, exist_ok=True)
        flags = ["--vectors", "vectors"]
        names = ("rest_follow", "branch_fork_columns")
        self.invoke(*names, options=flags, executed=names)
        self.invoke(*names, options=flags, executed=[])
        for file in (self.build / "beacon-forks", self.root / "devnet/config.yaml",
                     *(group / "state" for group in extra)):
            file.write_text("edited")
            self.invoke(*names, options=flags, executed=["branch_fork_columns"])
        (self.build / "beacon-rest").write_text("edited")
        self.invoke(*names, options=flags, executed=["rest_follow"])
        for file in (self.build / "beacon", self.root / "setup", fulu / "signed-block"):
            file.write_text("edited")
            self.invoke(*names, options=flags, executed=names)

    def test_column_gossip_and_fulu_archive(self):
        root = self.root / "vectors/minimal"
        groups = [root / fork / "networking/gossip_data_column_sidecar/pyspec_tests"
                  for fork in ("fulu", "izar")]
        fulu = root / "fulu/fork_choice/on_block/pyspec_tests/on_block_peerdas__ok"
        missed = self.root / "missed"
        for group in (*groups, fulu, missed / "blocks", missed / "envelopes", missed / "columns"):
            group.mkdir(parents=True, exist_ok=True)
        names = ("branch_column_gossip", "rest_fulu_columns", "follow_fulu_columns",
                 "serve_fulu_columns", "range_fulu_columns")
        flags = ["--vectors", "vectors", "--missed", "missed"]
        self.invoke(*names, options=flags, executed=names)
        for name in ("state-8415.ssz", "blocks/8415.ssz", "envelopes/8415.ssz", "columns/8415.ssz"):
            (missed / name).write_text("test")
        self.invoke(*names, options=flags, executed=[])
        for file in (missed / "state-8416.ssz", missed / "columns/8415.ssz", groups[0] / "packet",
                     groups[1] / "packet", self.build / "beacon-forks", self.root / "capture/cl/config.yaml"):
            file.write_text("changed")
            self.invoke(*names, options=flags, executed=names[:1])
        for file in (fulu / "steps.yaml", self.build / "beacon"):
            file.write_text("changed")
            self.invoke(*names, options=flags, executed=names[1:])
        (self.build / "beacon-rest").write_text("changed")
        self.invoke(*names, options=flags, executed=["rest_fulu_columns"])
        (self.build / "range-sync").write_text("changed")
        self.invoke(*names, options=flags, executed=names[3:])
        (self.root / "setup").write_text("changed")
        self.invoke(*names, options=flags, executed=names)
        (missed / "columns/8415.ssz").unlink()
        self.assertIn("columns/8415.ssz", self.invoke(*names, options=flags, code=2))

    def test_bids_and_earlier_inclusion(self):
        root = self.root / "vectors/minimal/izar/networking"
        groups = [root / ("gossip_" + topic) / "pyspec_tests"
                  for topic in ("execution_payload_bid", "proposer_preferences")]
        for group in groups:
            group.mkdir(parents=True)
        flags = ["--vectors", "vectors"]
        names = ("inclusion", "branch_bids_gossip")
        self.invoke(*names, options=flags, executed=names)
        (root / "unrelated").touch()
        self.invoke(*names, options=flags, executed=[])
        for changed in (groups[0] / "packet", groups[1] / "packet", self.build / "beacon-forks"):
            changed.write_text("modified")
            self.invoke(*names, options=flags, executed=["branch_bids_gossip"])
        for changed in (self.build / "inclusion", self.build / "beacon", self.build / "beacon-rest",
                        self.root / "capture/blocks/132.ssz"):
            changed.write_text("modified")
            self.invoke(*names, options=flags, executed=["inclusion"])

    def test_branch_payload_gossip(self):
        folder = self.root / "vectors/minimal/izar/fork_choice"
        for group in ("get_head", "payload_boost", "payload_data_availability", "payload_timeliness"):
            (folder / group / "pyspec_tests").mkdir(parents=True)
        names = ("branch_payload_gossip",)
        flags = ["--vectors", "vectors"]
        self.invoke(*names, code=2)
        self.invoke(*names, options=flags, executed=names)
        (folder / "unrelated").touch()
        self.invoke(*names, options=flags, executed=[])
        for file in (folder / "get_head/pyspec_tests/steps.yaml", self.build / "beacon-forks"):
            file.write_text("updated")
            self.invoke(*names, options=flags, executed=names)

    def test_branch_evidence(self):
        root = self.root / "vectors/minimal"
        heads = root / "fulu/fork_choice/get_head/pyspec_tests"
        aggregate = (root / "fulu/networking/gossip_beacon_aggregate_and_proof/pyspec_tests",
                     heads / "shorter_chain_but_heavier_weight")
        slash = (root / "fulu/networking/gossip_attester_slashing/pyspec_tests",
                 root / "izar/networking/gossip_attester_slashing/pyspec_tests",
                 heads / "chain_no_attestations", heads / "discard_equivocations_on_attester_slashing",
                 root / "izar/networking/gossip_execution_payload_envelope/pyspec_tests" /
                 "gossip_execution_payload_envelope__valid")
        operations = (root / "fulu/networking/gossip_proposer_slashing/pyspec_tests",
                      root / "izar/networking/gossip_proposer_slashing/pyspec_tests",
                      root / "fulu/networking/gossip_bls_to_execution_change/pyspec_tests",
                      root / "fulu/networking/gossip_sync_committee_message/pyspec_tests",
                      root / "fulu/networking/gossip_sync_committee_contribution_and_proof/pyspec_tests",
                      heads / "chain_no_attestations", slash[-1])
        names = ("branch_aggregate_gossip", "branch_slashing_gossip", "branch_operations_gossip")
        for path in set(aggregate + slash + operations):
            path.mkdir(parents=True)
        flags = ["--vectors", "vectors"]
        self.invoke(*names, options=flags, executed=names)
        (heads / "unrelated").touch()
        self.invoke(*names, options=flags, executed=[])
        for path in sorted(set(aggregate + slash + operations)):
            (path / "packet.ssz_snappy").touch()
            affected = [name for group, name in zip((aggregate, slash, operations), names) if path in group]
            self.invoke(*names, options=flags, executed=affected)

    def test_column_subset(self):
        fixtures = []
        for fork in ("gloas", "izar"):
            base = self.root / "vectors/minimal" / fork / "networking/gossip_data_column_sidecar/pyspec_tests"
            for case in ("valid", "valid_slot_within_clock_disparity"):
                folder = base / ("gossip_data_column_sidecar__" + case)
                folder.mkdir(parents=True)
                fixture = folder / "state.ssz_snappy"
                fixture.write_text("vector")
                fixtures.append(fixture)
        flags = ["--vectors", "vectors"]
        self.invoke("column_subset", options=flags, executed=["build_columns"])
        self.invoke("column_subset", options=flags, executed=[])
        for path in (*fixtures, self.build / "column-subset-test", self.root / "setup"):
            path.write_text("edited")
            self.invoke("column_subset", options=flags, executed=["build_columns"])
        (self.root / "tests/build_columns.py").touch()
        self.invoke("column_subset", options=flags, executed=["build_columns"])
        fixtures[0].unlink()
        self.invoke("column_subset", options=flags, executed=["build_columns"])
        fixtures[0].parent.rmdir()
        self.invoke("column_subset", options=flags, executed=[], code=2)

    def test_vector_scope_and_invalid_records(self):
        folder = self.root / "vectors/minimal/fulu/light_client/data_collection/pyspec_tests/light_client_data_collection"
        folder.mkdir(parents=True)
        raw = folder / "update.ssz_snappy"
        raw.write_text("vector")
        sync = self.root / "vectors/minimal/fulu/light_client/sync/pyspec_tests/light_client_sync/steps.yaml"
        sync.parent.mkdir(parents=True)
        sync.write_text("periods")
        config = self.root / "vectors/minimal/izar/sanity/slots/pyspec_tests/slots_1/config.yaml"
        config.parent.mkdir(parents=True)
        config.write_text("config")
        flags = ["--vectors", "vectors"]
        self.invoke("range_light", options=flags, executed=["range_light"])
        (self.root / "vectors/unrelated").touch()
        self.invoke("range_light", options=flags, executed=[])
        for path in (raw, sync, config, self.build / "light", self.build / "libp2p-peer"):
            path.write_text("edited")
            self.invoke("range_light", options=flags, executed=["range_light"])
        (self.build / "orb-tests/.orb-passes-v1.json").write_text("{")
        self.invoke("range_light", options=flags, executed=["range_light"])
        raw.unlink()
        raw.symlink_to(self.root / "blob")
        self.invoke("range_light", options=flags, executed=[], code=2)


if __name__ == "__main__":
    unittest.main()
