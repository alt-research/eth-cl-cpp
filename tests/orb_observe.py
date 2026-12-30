#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline observer tests. Exercise the real capture driver with synthetic schedule, HTTP and CLI replies."""
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import importlib.util
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("observe", Path(__file__).resolve().parents[1] /
                                              "tools/orb-observe.py")
observe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observe)

PUBLIC = "0x" + "bc" * 40
INDEX = 45221


def digest(text):
    return "0x" + sha256(text.encode()).hexdigest()


def block(slot, parent, other=False):
    # Only the fixed fields used for parent-root retrieval are materialized.
    stamp, proposer = slot.to_bytes(8, "little"), (17).to_bytes(8, "little")
    body = sha256(f"{slot}/{other}".encode()).digest()
    root = observe.proof.header_root(stamp + bytes(24), proposer + bytes(24), parent,
                                     bytes(32), body)
    message = dict(slot=str(slot), proposer_index="17", parent_root="0x" + parent.hex(),
                   state_root="0x" + "00" * 32, body_root="0x" + body.hex())
    header = dict(execution_optimistic=False, finalized=True, data=dict(
        canonical=True, root="0x" + root.hex(), header=dict(message=message)))
    signed = (2268).to_bytes(4, "little") + bytes(2264) + stamp + proposer + parent
    state = bytes(40) + stamp + bytes(16) + stamp + proposer + parent + bytes(32) + body
    return root, header, signed, state


class Observer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.out, self.config = base / "result", base / "config.yaml"
        self.config.write_bytes(b"synthetic fixture")
        self.head, self.final, self.pubkey = 37, 0, PUBLIC
        self.assign = {1: 35, 2: 90}
        self.headers, self.states, self.blocks, self.missing = {}, {}, {}, set()
        self.forbidden = set()
        parent = bytes(32)
        for slot in range(193):
            if slot in (65, 127):
                continue
            parent, header, raw, state = block(slot, parent)
            root = header["data"]["root"]
            self.headers[str(slot)] = self.headers[root] = header
            self.blocks[root], self.states[str(slot)] = raw, state
        self.votes, self.bad, self.calls, self.urls = {35: 36}, False, [], []
        for attr, obj, value in (
                ("get", observe.proof, self.get),
                ("CONFIG_SHA", observe.proof, sha256(self.config.read_bytes()).hexdigest()),
                ("check_output", subprocess, self.schedule),
                ("run", subprocess, self.verify),
                ("Popen", subprocess, self.forbid)):
            mock = patch.object(obj, attr, value)
            mock.start()
            self.addCleanup(mock.stop)

    def forbid(self, *args, **kwargs):
        self.fail("unexpected subprocess")

    def get(self, route, binary=False, missed=False):
        self.urls.append(route)
        if route in self.forbidden:
            raise ValueError(f"{route} returned b'403'")
        kind, name = route.rsplit("/", 1)
        if kind == "v1/beacon/headers":
            self.assertFalse(binary)
            item = self.headers.get(name, self.headers.get(str(self.final)) if name == "finalized" else None)
            raw = json.dumps(item).encode() if item else None
        elif kind == "v2/debug/beacon/states":
            self.assertTrue(binary)
            raw = self.states.get(name)
        else:
            self.assertEqual(kind, "v2/beacon/blocks")
            self.assertTrue(binary and name.startswith("0x") and not missed)
            raw = self.blocks.get(name)
        if not raw or route in self.missing:
            if missed:
                return None
            raise ValueError("HTTP 404")
        return raw

    def schedule(self, command, timeout):
        self.assertEqual(command, [Path("dummy/orb-validator"), "schedule", self.config, str(INDEX)])
        rows = []
        for epoch in (self.head // 32, self.head // 32 + 1):
            duty = dict(slot=self.assign[epoch]) if epoch in self.assign else None
            rows.append(dict(epoch=epoch, attestation=duty, active=bool(duty),
                             decision_root=digest(str(epoch)),
                             selection={"core_size": 10, "orbit_size": 4, "orbit_candidate_count": 8,
                                        "member": "orbit" if duty else None}))
        return json.dumps(dict(head_slot=self.head, validator_index=INDEX, pubkey=self.pubkey,
                               state_root="0x" + "00" * 32, finalized_epoch=self.final // 32,
                               epochs=rows)).encode()

    def verify(self, command, cwd, **kwargs):
        binary, config, state, _, index, duty, *rest = command
        self.assertEqual((binary.name, config, state, index), ("inclusion", "config.yaml", "state.ssz", str(INDEX)))
        self.assertEqual(rest[rest.index("--pubkey") + 1], PUBLIC)
        self.assertEqual(rest[rest.index("--genesis-root") + 1], observe.proof.GENESIS)
        audit = "--audit-window" in rest
        start = int(rest[rest.index("--anchor-slot") + 1]) if audit else int(duty)
        self.assertEqual((cwd / "state.ssz").read_bytes(), self.states[str(start)])
        paths = [name for name in rest if name.endswith(".ssz")]
        tip, count = rest[rest.index("--tip") + 1], len(paths)
        end = int(Path(paths[-1]).stem)
        self.assertEqual(paths, [f"{s}.ssz" for s in range(start + 1, end + 1) if str(s) in self.states])
        slot = int(duty)
        self.calls.append((slot, start, end, audit))
        common = f"validator {index} vote_slot {slot}"
        tail = f"tip {tip} blocks {count}"
        included = slot in self.votes and self.votes[slot] <= end
        response = ""
        if audit:
            last = slot // 32 * 32 + 63
            self.assertGreaterEqual(end, last)
            self.assertNotIn("--vote-head", rest)
            response = (f"window_included {str(included).lower()} {common} last_eligible_slot {last} "
                        f"through {end} {tail}\n")
        else:
            self.assertIn("--vote-head", rest)
            if not included:
                return subprocess.CompletedProcess(command, 1, "", "inclusion: no matching vote in supplied blocks\n")
        if included:
            response += (f"{common} voted_head {digest('head')} data_root {digest('vote')} committee 0 "
                         f"position 4 signature_index 5\ninclusion_slot {self.votes[slot]} "
                         f"block_root {digest('block')} {tail} envelopes 0\n")
        if self.bad:
            response = response.replace("validator 45221", "validator 45222")
        return subprocess.CompletedProcess(command, 0, response, "")

    def args(self):
        return ["--build", "dummy", "--out", str(self.out), "--config", str(self.config),
                "--index", str(INDEX), "--pubkey", PUBLIC]

    def once(self, *extra):
        self.urls.clear()
        with redirect_stdout(StringIO()) as stream:
            observe.main([*self.args(), "--once", *extra])
        return json.loads(stream.getvalue())

    def data(self):
        return json.loads((self.out / "observer.json").read_bytes())

    def test_pruned_manual_checkpoint(self):
        self.head, self.final = 135, 128
        source = self.config.parent / "saved.ssz"
        source.write_bytes(self.states["64"])
        self.forbidden.add("v2/debug/beacon/states/64")
        options = ("--slot", "65", "--earlier-state", str(source))
        with self.assertRaisesRegex(ValueError, "requires --slot"):
            self.once(*options[2:])
        with self.assertRaisesRegex(ValueError, "one or two slots earlier"):
            self.once("--slot", "70", *options[2:])
        self.assertFalse(self.calls)
        self.assertEqual(self.once(*options)["observation"]["status"], "absent_finalized")
        self.assertEqual(self.calls, [(65, 64, 128, True)])
        self.assertNotIn("v2/debug/beacon/states/64", self.urls)
        self.assertEqual(source.read_bytes(), self.states["64"])
        self.assertFalse(observe.provisional_path(self.out, 65).exists())
        with self.assertRaisesRegex(ValueError, "expected a pending duty"):
            self.once(*options)

    def test_earlier_checkpoint_requires_matching_header(self):
        source = self.config.parent / "wrong.ssz"
        source.write_bytes(self.states["64"][:-1] + b"X")
        with self.assertRaisesRegex(ValueError, "anchor header"):
            self.once("--slot", "65", "--earlier-state", str(source))
        self.assertFalse(self.calls)
        self.assertFalse(observe.provisional_path(self.out, 65).exists())

    def test_positive_refresh_and_restart(self):
        self.assertEqual(self.once()["observation"]["status"], "included_preliminary")
        before = self.data()
        self.assertEqual(set(before["slots"]), {"35", "90"})
        self.assertEqual(self.once()["queued"], 0)
        self.assign[2] = 89
        self.head, self.final = 70, 64
        self.missing.add("v2/debug/beacon/states/35")
        self.assertEqual(self.once()["observation"]["status"], "included_finalized")
        self.assertNotIn("v2/debug/beacon/states/35", self.urls)
        self.assertEqual(self.calls, [(35, 35, 37, False), (35, 35, 64, False)])
        slots = self.data()["slots"]
        self.assertEqual(slots["35"]["preliminary"], before["slots"]["35"]["preliminary"])
        self.assertTrue(slots["90"]["superseded"])
        self.assertIn("89", slots)
        self.assertEqual(self.once("--slot", "35")["queued"], 0)
        self.assertFalse((self.out / "checkpoint-35.ssz").exists())

    def test_prefix_is_never_absence(self):
        self.votes.clear()
        del self.assign[2]
        self.assertEqual(self.once()["observation"]["status"], "pending")
        self.assertEqual(self.once()["queued"], 0)
        self.head, self.final = 135, 128
        # Finalized chain is older than one retrieval batch from the eligible tip.
        self.assertEqual(self.once()["observation"]["status"], "pending")
        self.assertEqual(len(self.urls), 16)
        self.assertIn("cursor", self.data()["slots"]["35"])
        row = self.once()["observation"]
        self.assertEqual(row["status"], "absent_finalized")
        self.assertEqual(self.calls[-1], (35, 35, 99, True))

    def test_missed_duty_and_boundary(self):
        self.head, self.final = 135, 128
        row = self.once("--slot", "65")["observation"]
        self.assertEqual(row["status"], "absent_finalized")
        self.assertEqual(self.calls, [(65, 64, 128, True)])
        self.assertTrue(row["finalized"]["audit_window"])

    def missed(self, at=64):
        self.head, self.final, self.assign = 67, 0, {2: 65}
        row = self.once()["observation"]
        self.assertEqual(row["status"], "pending")
        self.assertNotIn("preliminary", row)
        self.assertNotIn("finalized", row)
        self.assertNotIn("cached_root", row)
        self.assertEqual(self.calls, [])
        header, state = self.headers[str(at)]["data"], self.states[str(at)]
        self.assertEqual(row["provisional_anchor"], dict(
            slot=at, head=header["root"], state_root=header["header"]["message"]["state_root"],
            sha256=sha256(state).hexdigest()))
        cache = self.out / "provisional-anchor-65.ssz"
        self.assertEqual(cache.read_bytes(), state)
        self.assertFalse((self.out / "checkpoint-65.ssz").exists())
        self.assertEqual(self.data()["slots"]["65"], row)
        return cache

    def test_missed_duty_saved_before_pruning(self):
        # Reproduce the Orb 12949 timing: same-slot header 404, previous
        # post-state readable early, then pruned (HTTP 403) at finality.
        self.headers["64"]["finalized"] = False
        self.votes[65] = 66
        cache = self.missed()
        self.forbidden.add("v2/debug/beacon/states/64")
        self.head = 71
        self.assertEqual(self.once()["observation"]["status"], "pending")
        self.assertNotIn("v2/debug/beacon/states/64", self.urls)
        self.head, self.final = 105, 96
        self.assertEqual(self.once()["queued"], 0)
        self.assertFalse(self.calls)
        self.head, self.final = 135, 128
        with self.assertRaisesRegex(ValueError, "not finalized"):
            self.once()
        self.assertEqual(self.data()["slots"]["65"]["status"], "pending")
        self.assertTrue(cache.is_file())
        self.headers["64"]["finalized"] = True
        row = self.once()["observation"]
        self.assertEqual(row["status"], "included_finalized")
        self.assertEqual(row["finalized"]["anchor_slot"], 64)
        self.assertTrue(row["finalized"]["audit_window"])
        self.assertEqual(self.calls, [(65, 64, 128, True)])
        self.assertIn("v1/beacon/headers/64", self.urls)
        self.assertNotIn("v2/debug/beacon/states/64", self.urls)
        self.assertNotIn("provisional_anchor", row)
        self.assertFalse(cache.exists())

    def test_second_previous_checkpoint_and_full_audit(self):
        self.forbidden.add("v2/debug/beacon/states/64")
        cache = self.missed(at=63)
        self.forbidden.add("v2/debug/beacon/states/63")
        self.head, self.final = 135, 128
        blocked = "v2/beacon/blocks/" + self.headers["123"]["data"]["root"]
        self.forbidden.add(blocked)
        with self.assertRaisesRegex(ValueError, "403"):
            self.once()
        self.assertFalse(self.calls)
        self.forbidden.remove(blocked)
        self.bad = True
        with self.assertRaisesRegex(ValueError, "unexpected complete-window"):
            self.once()
        self.assertEqual(self.data()["slots"]["65"]["status"], "pending")
        self.assertTrue(cache.is_file())
        self.bad = False
        row = self.once()["observation"]
        self.assertEqual(row["status"], "absent_finalized")
        self.assertEqual(self.calls, [(65, 63, 128, True)] * 2)
        self.assertFalse(any("debug/beacon/states" in route for route in self.urls))
        self.assertFalse(cache.exists())

    def test_no_unchecked_provisional_state(self):
        self.head, self.assign = 67, {2: 65}
        self.headers["64"]["execution_optimistic"] = True
        with self.assertRaisesRegex(ValueError, "optimistic"):
            self.once()
        self.assertNotIn("v2/debug/beacon/states/64", self.urls)
        self.headers["64"]["execution_optimistic"] = False
        self.head = 71
        self.states["64"] = self.states["63"]
        with self.assertRaisesRegex(ValueError, "expected post-block state"):
            self.once()
        self.head = 75
        self.forbidden.update({"v2/debug/beacon/states/64", "v2/debug/beacon/states/63"})
        with self.assertRaisesRegex(ValueError, "nearby checkpoint unavailable"):
            self.once()
        self.assertEqual([u.rsplit("/", 1)[1] for u in self.urls if "/headers/" in u],
                         ["65", "64", "63"])
        row = self.data()["slots"]["65"]
        self.assertEqual(row["status"], "pending")
        self.assertNotIn("provisional_anchor", row)
        self.assertFalse((self.out / "provisional-anchor-65.ssz").exists())
        self.assertFalse(self.calls)

    def test_corrupt_provisional_bytes_resume_bounded_search(self):
        cache = self.missed()
        # Outside check_anchor's fixed header fields. The saved digest must
        # detect the corruption before a candidate is given to the verifier.
        cache.write_bytes(b"x" + cache.read_bytes()[1:])
        self.head, self.final = 135, 128
        self.forbidden.update({"v2/debug/beacon/states/64", "v2/debug/beacon/states/63"})
        with self.assertRaisesRegex(ValueError, "finalized checkpoint unavailable"):
            self.once()
        row = self.data()["slots"]["65"]
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["lookback"], 3)
        self.assertFalse(self.calls)
        self.assertNotIn("v1/beacon/headers/62", self.urls)
        self.assertEqual(self.once()["observation"]["status"], "absent_finalized")
        self.assertEqual(self.calls, [(65, 62, 128, True)])
        self.assertFalse(cache.exists())

    def test_provisional_header_changed_at_finality(self):
        canonical, state = self.headers["64"], self.states["64"]
        parent = bytes.fromhex(self.headers["63"]["data"]["root"][2:])
        _, other, _, sibling = block(64, parent, True)
        self.headers["64"], self.states["64"] = other, sibling
        self.missed()
        self.headers["64"], self.states["64"] = canonical, state
        self.head, self.final = 135, 128
        row = self.once()["observation"]
        self.assertIn("v2/debug/beacon/states/64", self.urls)
        self.assertEqual(row["finalized"]["anchor"], canonical["data"]["root"])
        self.assertEqual(self.calls, [(65, 64, 128, True)])

    def test_provisional_sibling_not_on_finalized_branch(self):
        parent = bytes.fromhex(self.headers["63"]["data"]["root"][2:])
        _, other, _, sibling = block(64, parent, True)
        self.headers["64"], self.states["64"] = other, sibling
        cache = self.missed()
        self.head, self.final = 135, 128
        # The numeric endpoint still claims a canonical sibling. By-root
        # traversal instead reaches the original slot-64 block.
        with self.assertRaisesRegex(ValueError, "unexpected ancestor slot"):
            self.once()
        self.assertEqual(self.data()["slots"]["65"]["status"], "pending")
        self.assertFalse(self.calls)
        self.assertEqual(self.once()["observation"]["status"], "absent_finalized")
        self.assertEqual(self.calls, [(65, 63, 128, True)])
        self.assertFalse(cache.exists())

    def test_pruned_anchor_or_other_head_vote(self):
        self.head, self.final = 135, 128
        self.votes[70] = 73
        for slot in (70, 69, 68):
            self.missing.add(f"v2/debug/beacon/states/{slot}")
        with self.assertRaisesRegex(ValueError, "checkpoint unavailable"):
            self.once("--slot", "70")
        self.assertEqual(self.data()["slots"]["70"]["status"], "pending")
        self.assertEqual(self.once()["observation"]["status"], "included_finalized")
        self.assertEqual(self.calls, [(70, 67, 128, True)])

    def test_missing_child_invalid_result_and_numeric_sibling(self):
        self.head, self.final = 135, 128
        self.missing.add("v2/beacon/blocks/" + self.headers["123"]["data"]["root"])
        with self.assertRaisesRegex(ValueError, "HTTP 404"):
            self.once("--slot", "70")
        self.assertFalse(self.calls)
        self.missing.clear()
        self.bad = True
        with self.assertRaisesRegex(ValueError, "unexpected complete-window"):
            self.once()
        self.bad = False
        original = self.headers["128"]
        parent = bytes.fromhex(self.headers["126"]["data"]["root"][2:])
        _, other, block_bytes, _ = block(128, parent, True)
        self.headers["128"] = other
        self.headers["finalized"] = original
        self.blocks[other["data"]["root"]] = block_bytes
        with self.assertRaisesRegex(ValueError, "branch changed"):
            self.once()
        self.assertEqual(self.data()["slots"]["70"]["status"], "pending")
        self.headers["128"] = original
        self.assertEqual(self.once()["observation"]["status"], "absent_finalized")

    def test_preliminary_is_never_promoted_without_replay(self):
        del self.assign[2]
        self.once()
        previous = self.data()["slots"]["35"]["preliminary"]
        self.votes.clear()
        self.head, self.final = 70, 64
        # A different finalized branch does not contain the previously seen vote.
        parent = bytes.fromhex(self.headers["35"]["data"]["root"][2:])
        for s in range(36, 130):
            if str(s) not in self.states:
                continue
            parent, header, raw, _ = block(s, parent, True)
            root = header["data"]["root"]
            self.headers[str(s)] = self.headers[root] = header
            self.blocks[root] = raw
        self.assertEqual(self.once()["observation"]["status"], "pending")
        self.assertEqual(self.once()["queued"], 0)
        self.head, self.final = 110, 96
        status = self.once()["observation"]
        self.assertEqual(status["status"], "absent_finalized")
        self.assertEqual(status["preliminary"], previous)
        self.assertTrue(status["finalized"]["audit_window"])
        self.assertEqual(self.calls, [(35, 35, 37, False), (35, 35, 64, False), (35, 35, 96, True)])

    def test_clock_lookahead_and_unassigned_backoff(self):
        self.assign.clear()
        self.assertEqual(self.once()["duties"], [None, None])
        data = self.data()
        self.assertIsNone(data["schedule"]["epochs"][0]["selection"]["member"])
        start = observe.GENESIS_TIME
        # Head 37 is in epoch 1. The next lookahead is slot 65.
        self.assertEqual(observe.next_poll(data, start + 37 * 12), 28 * 12)
        self.assertEqual(observe.next_poll(data, start + 64 * 12), 24)
        self.assign[1] = 39
        self.once()
        self.assertEqual(observe.next_poll(self.data(), start + 37 * 12), 4 * 12)

    def test_missing_finalized_boundary_stays_pending(self):
        self.head, self.final = 135, 128
        self.headers["finalized"] = self.headers["126"]
        row = self.once("--slot", "64")["observation"]
        self.assertEqual(row["status"], "pending")
        self.assertFalse(self.calls)
        self.assertEqual(self.once()["queued"], 0)
        self.head, self.final = 168, 160
        del self.headers["finalized"]
        for _ in range(3):
            row = self.once()["observation"]
        self.assertEqual(row["status"], "absent_finalized")
        self.assertEqual(self.calls, [(64, 64, 128, True)])

    def test_continuous_backoff_and_restart(self):
        self.assign.clear()
        responses = [subprocess.TimeoutExpired("schedule", 90)] * 4
        responses.append(self.schedule([Path("dummy/orb-validator"), "schedule",
                                        self.config, str(INDEX)], 90))
        with patch.object(subprocess, "check_output", side_effect=responses), \
                patch.object(observe.time, "time", return_value=observe.GENESIS_TIME + 37 * 12), \
                patch.object(observe.time, "sleep", side_effect=[None] * 4 + [KeyboardInterrupt]) as sleep, \
                redirect_stderr(StringIO()), redirect_stdout(StringIO()), self.assertRaises(KeyboardInterrupt):
            observe.main(self.args())
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [30, 60, 120, 120, 336])
        self.assertEqual(self.data()["poll"], 1)
        self.once()
        self.assertEqual(self.data()["poll"], 2)

    def test_identity_failure_retains_verified_history(self):
        self.once()
        before = self.data()
        self.pubkey = "0x" + "00" * 40
        with self.assertRaisesRegex(SystemExit, "schedule identity"):
            self.once()
        self.assertEqual(self.data(), before)
        with self.assertRaisesRegex(ValueError, "observer identity"):
            self.once("--pubkey", self.pubkey)
        self.assertEqual(self.data(), before)


if __name__ == "__main__":
    unittest.main()
