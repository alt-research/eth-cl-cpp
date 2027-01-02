#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline controls for the Beacon API inventory. No server or checkout required."""
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TOOL = runpy.run_path(str(ROOT / "tools/api-inventory.py"))
DEFINITIONS = {
    TOOL["INDEX"]: b"""openapi: "3.1.0"
paths:
  /eth/v1/states/{state_id}/validators:
    $ref: "./apis/validators.yaml"
  /eth/v2/states/{state}/validators:
    $ref: './apis/new.yaml'
components:
  ignored:
    $ref: "./types/unused.yaml"
""",
    "apis/validators.yaml": b"get:\n  responses:\n    patch:\npost:\n  operationId: setter\n",
    "apis/new.yaml": b"# get:\n  post:\n    operationId: newSetter\n",
}


class Inventory(unittest.TestCase):
    def test_nested_keys_and_content_pin(self):
        operations, digest = TOOL["definitions"](DEFINITIONS.__getitem__)
        self.assertEqual(operations, [
            ("GET", "/eth/v1/states/{state_id}/validators"),
            ("POST", "/eth/v1/states/{state_id}/validators"),
            ("POST", "/eth/v2/states/{state}/validators")])
        changed = dict(DEFINITIONS)
        changed["apis/new.yaml"] += b"    summary: changed\n"
        same, other_digest = TOOL["definitions"](changed.__getitem__)
        self.assertEqual(operations, same)
        self.assertNotEqual(digest, other_digest)

    def test_reject_unpinned_content(self):
        root = ROOT / "synthetic"
        with patch.object(Path, "read_bytes", lambda p: DEFINITIONS[str(p.relative_to(root))]):
            with self.assertRaisesRegex(ValueError, "unexpected beacon-APIs definitions"):
                TOOL["pinned"](root, set())

    def test_reject_ambiguous_and_nonlocal_definitions(self):
        for before, after in [(b"v2/states/{state}", b"v1/states/{id}"),
                              (b"./apis/new.yaml", b"https://example.invalid/new.yaml"),
                              (b"./apis/new.yaml", b"./apis/../new.yaml"),
                              (b"{state}", b"{broken")]:
            changed = dict(DEFINITIONS)
            changed[TOOL["INDEX"]] = changed[TOOL["INDEX"]].replace(before, after)
            with self.subTest(after=after), self.assertRaises(ValueError):
                TOOL["definitions"](changed.__getitem__)
        for bad in [b"", b"get:\nget:\n", b"bogus:\n"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                TOOL["definitions"]({**DEFINITIONS, "apis/new.yaml": bad}.__getitem__)

    def test_match_entire_template_and_verb(self):
        ops = [(verb, f"/eth/{path}") for verb, path in [
            ("GET", "v1/states/{root}/validators/{index}"),
            ("GET", "v1/states/{id}/validators"), ("POST", "v1/states/{id}/validators"),
            ("GET", "v1/states/{id}/validators/root"), ("GET", "v2/states/{id}/validators")]]
        rows = TOOL["inventory"](ops, {("GET", "/eth/v1/states/{}/validators")})
        self.assertEqual([row["path"] for row in rows if row["routed"]],
                         ["/eth/v1/states/{id}/validators"])
        changed = TOOL["inventory"](ops, {("POST", "/eth/v1/states/{}/validators")})
        self.assertNotEqual(TOOL["baseline"](changed), TOOL["baseline"](rows))

    def test_dispatch_with_decoys(self):
        # Retain the real method gates and introduce synthetic dispatch branches.
        original = (ROOT / "src/rest_main.cpp").read_text()
        anchor = "        auto path = req.path, query = req.query;\n"
        start = original.index(anchor) + len(anchor)
        fixture = '''        if (path == "/eth/v98/node/version")
            return Response::json({});
        if (path == "/eth/v98/node/identity")
            return Response::error(404, "not available");
        // if (path == "/eth/v98/node/peers")
        /*
        if (path == "/eth/v98/node/peers")
            return Response::json({});
        */
        auto example = R"doc(
        if (path == "/eth/v98/node/peer_count")
            return Response::json({});
        )doc";
        if (path.starts_with("/eth/v98/debug/"))
            return Response::json({});
'''
        source = original[:start] + fixture + original[start:]
        source = 'constexpr string_view unused_route = "/eth/v98/node/syncing";\n' + source
        found = TOOL["dispatch"](source)
        self.assertEqual({pair for pair in found if "/v98/" in pair[1]},
                         {("GET", "/eth/v98/node/version")})
        for method in ("GET", "POST"):
            self.assertIn((method, "/eth/v1/beacon/states/{}/validators"), found)
        for pair in [("POST", "/eth/v1/validator/duties/attester/{}"),
                     ("GET", "/eth/v1/beacon/states/{}/validators/{}"),
                     ("GET", "/eth/v2/beacon/blocks/{}/attestations"),
                     ("GET", "/eth/v1/beacon/blocks/{}/root")]:
            self.assertIn(pair, found)
            self.assertNotIn(("GET" if pair[0] == "POST" else "POST", pair[1]), found)

    def test_unused_constant_and_missing_handler(self):
        # The prefix and verb checks survive. Removing the actual handler
        # must still remove this route from the operation inventory.
        source = (ROOT / "src/rest_main.cpp").read_text()
        source = source.replace("return snapshot.liveness(req, body);",
                                'return Response::error(404, "Unavailable");')
        self.assertNotIn(("POST", "/eth/v1/validator/liveness/{}"), TOOL["dispatch"](source))

    def test_validator_submission_requires_exact_path_and_handler(self):
        source = (ROOT / "src/rest_main.cpp").read_text()
        routes = TOOL["dispatch"](source)
        for route, handler, name in (("prepare_route", "preparations.submit", "prepare_beacon_proposer"),
                                     ("beacon_selections_route", "committee_selections", "beacon_committee_selections"),
                                     ("sync_selections_route", "committee_selections", "sync_committee_selections"),
                                     ("beacon_subscriptions_route", "committee_subscriptions",
                                      "beacon_committee_subscriptions"),
                                     ("sync_subscriptions_route", "committee_subscriptions",
                                      "sync_committee_subscriptions"),
                                     ("register_route", "register_validators", "register_validator")):
            path = "/eth/v1/validator/" + name
            self.assertIn(("POST", path), routes)
            self.assertNotIn(("GET", path), routes)
            for changed in [source.replace(f"req.path == {route}", f"req.path.starts_with({route})"),
                            source.replace(f"return {handler}(", "return unavailable(")]:
                self.assertNotIn(("POST", path), TOOL["dispatch"](changed))

    def test_local_envelope_requires_two_parameters(self):
        source = (ROOT / "src/rest_main.cpp").read_text()
        path = "/eth/v1/validator/execution_payload_envelopes/{}"
        routes = TOOL["dispatch"](source)
        self.assertIn(("GET", path + "/{}"), routes)
        self.assertNotIn(("GET", path), routes)
        self.assertNotIn(("POST", path + "/{}"), routes)
        empty = source.replace("return validator_envelope(", "return unavailable(")
        self.assertNotIn(("GET", path + "/{}"), TOOL["dispatch"](empty))

    def test_sync_message_submission(self):
        source = (ROOT / "src/rest_main.cpp").read_text()
        routes = TOOL["dispatch"](source)
        for name, path in [("sync_pool_route", "/eth/v1/beacon/pool/sync_committees"),
                           ("contribution_proofs_route", "/eth/v1/validator/contribution_and_proofs")]:
            self.assertIn(("POST", path), routes)
            self.assertNotIn(("GET", path), routes)
            for changed in [source.replace(f"req.path == {name}", f"req.path.starts_with({name})"),
                            source.replace("return submit_sync_messages(", "return unavailable(")]:
                self.assertNotIn(("POST", path), TOOL["dispatch"](changed))

    def test_pool_submission_requires_a_separate_post_handler(self):
        source = (ROOT / "src/rest_main.cpp").read_text()
        for route, handler, name in (("slashing_route", "submit_proposer_slashing", "proposer_slashings"),
                                     ("evidence_route", "submit_attester_slashing", "attester_slashings"),
                                     ("change_route", "submit_bls_changes", "bls_to_execution_changes"),
                                     ("exit_route", "submit_voluntary_exit", "voluntary_exits")):
            path = ("/eth/v2/" if route == "evidence_route" else "/eth/v1/") + "beacon/pool/" + name
            self.assertIn(("POST", path), TOOL["dispatch"](source))
            for changed in [source.replace(f"req.path == {route}", f"req.path.starts_with({route})"),
                            source.replace(f"return {handler}(", "return unavailable(")]:
                routes = TOOL["dispatch"](changed)
                self.assertIn(("GET", path), routes)
                self.assertNotIn(("POST", path), routes)

    def test_unrecognized_method_gate(self):
        source = (ROOT / "src/rest_main.cpp").read_text()
        for new in [source.replace('method == "POST"', 'method == "PATCH"'),
                    "#if 0\n" + source + "\n#endif\n"]:
            with self.assertRaises(ValueError):
                TOOL["dispatch"](new)

    def test_debug_gate_and_individual_responses(self):
        source = (ROOT / "src/rest_main.cpp").read_text()
        debug = {("GET", "/eth/" + route) for route in
                 ("v2/debug/beacon/heads", "v2/debug/fork_choice", "v1/debug/fork_choice")}
        self.assertTrue(debug.issubset(TOOL["dispatch"](source)))
        self.assertTrue(debug.isdisjoint(TOOL["dispatch"](source.replace(
            "/eth/v1/debug/fork_choice", "/eth/v9/debug/fork_choice"))))
        missing = source.replace("result.cached_json = debug->tree;", "return Response::error(503);")
        self.assertEqual(debug - TOOL["dispatch"](missing), {("GET", "/eth/v2/debug/fork_choice")})


if __name__ == "__main__":
    unittest.main()
