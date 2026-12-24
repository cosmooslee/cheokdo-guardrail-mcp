"""Local contract decisions do not invoke tools or depend on caller identity."""
from dataclasses import asdict, FrozenInstanceError
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nomos_v2 import profile_stdio

from nomos_v2.action_profile import compile_profile


def document(args, **options):
    return json.dumps({"version": 1, "tools": {"lookup": {"args": args, **options}}})


class TestProfile(unittest.TestCase):
    def setUp(self):
        self.rules = {"region": {"enum": ["busan", "부산"]}, "limit": {"min": 1, "max": 50}}
        self.valid = {"region": "busan", "limit": 1}
        self.profile = compile_profile(document(self.rules))

    def test_only_exact_names_and_all_declared_fields(self):
        for name in ("Lookup", "lookup ", "other", 1, None, [], "x" * 129):
            with self.subTest(name=name):
                self.assertEqual(self.profile.check(name, self.valid).reason, "unknown_tool")
        for args, reason in [
            (None, "invalid_arguments"), ([], "invalid_arguments"),
            ({}, "missing_argument"), ({"region": "busan"}, "missing_argument"),
            ({"region": "busan", 5: 1}, "unexpected_argument"),
            ({**self.valid, "other": 0}, "unexpected_argument"),
            ({"Region": "busan", "limit": 3}, "unexpected_argument"),
        ]:
            decision = self.profile.check("lookup", args)
            self.assertEqual((decision.verdict, decision.reason), ("deny", reason))
        empty = compile_profile(document({}))
        self.assertEqual(empty.check("lookup", {}).verdict, "allow")
        self.assertEqual(empty.check("lookup", {"limit": 2}).verdict, "deny")

    def test_integer_limits_and_exact_case_sensitive_enums(self):
        for limit in (1, 50):
            for region in ("busan", "부산"):
                decision = self.profile.check("lookup", dict(region=region, limit=limit))
                self.assertEqual((decision.verdict, decision.reason), ("allow", "permitted"))
        for limit in (True, False, "1", 1.0, None, {}, []):
            self.assertEqual(self.profile.check("lookup", dict(self.valid, limit=limit)).reason,
                             "type_mismatch")
        for limit in (0, -1, 51, 2**60):
            self.assertEqual(self.profile.check("lookup", dict(self.valid, limit=limit)).reason,
                             "out_of_range")
        for region in ("Busan", "busan ", "unknown", "busan\n", "x" * 129):
            self.assertEqual(self.profile.check("lookup", dict(self.valid, region=region)).reason,
                             "not_in_enum")
        self.assertEqual(self.profile.check("lookup", dict(self.valid, region=["busan"])).reason,
                         "type_mismatch")

    def test_review_never_accepts_self_approval(self):
        profile = compile_profile(document(self.rules, approval_required=True))
        valid = profile.check("lookup", self.valid)
        self.assertEqual((valid.verdict, valid.reason), ("review", "approval_required"))
        for changed in (dict(approval_required=False), dict(approved=True), dict(role="admin"),
                        dict(limit=99), dict(region="seoul")):
            self.assertEqual(profile.check("lookup", {**self.valid, **changed}).verdict, "deny")
        self.assertEqual(profile.check("lookup", self.valid), valid)

    def test_stable_identity_and_reason_order(self):
        other = dict(limit={"max": 50, "min": 1}, region={"enum": ["부산", "busan"]})
        profile = compile_profile("  " + document(other, approval_required=False))
        self.assertEqual(self.profile.policy_sha256, profile.policy_sha256)
        self.assertRegex(profile.policy_sha256, "^[0-9a-f]{64}$")
        for changed in (document(self.rules, approval_required=True),
                        document(dict(other, limit={"min": 0, "max": 50}))):
            self.assertNotEqual(compile_profile(changed).policy_sha256, profile.policy_sha256)
        bad = dict(region="private-text", limit=0)
        a = self.profile.check("lookup", bad)
        b = profile.check("lookup", dict(reversed(list(bad.items()))))
        self.assertEqual(a, b)
        self.assertEqual(asdict(a), dict(verdict="deny", reason="out_of_range",
                                         policy_sha256=profile.policy_sha256))

    def test_compiled_profile_and_result_are_immutable(self):
        with self.assertRaises(FrozenInstanceError):
            self.profile.policy_sha256 = "different"
        with self.assertRaises(TypeError):
            self.profile._tools["other"] = self.profile._tools["lookup"]
        with self.assertRaises(TypeError):
            self.profile._tools["lookup"].args["region"] = None
        with self.assertRaises(AttributeError):
            self.profile._tools["lookup"].args["region"].values.add("other")
        decision = self.profile.check("lookup", self.valid)
        with self.assertRaises(FrozenInstanceError):
            decision.verdict = "deny"

    def test_no_partial_profile_on_invalid_json_or_schema(self):
        for raw in [
            None, b"{}", "", "null", "[]", "{}", "{" * 2000, "[" * 2000 + "]" * 2000,
            '{"version":1,"version":1,"tools":{}}',
            '{"version":1,"tools":{"lookup":{"args":{},"\\u0061rgs":{}}}}',
            '{"version":1,"tools":{"lookup":{"args":{"n":{"min":0,"min":1,"max":2}}}}}',
            '{"version":1,"tools":{"lookup":{"args":{}},"bad":{}}}',
            '{"version":true,"tools":{"lookup":{"args":{}}}}',
            '{"version":2,"tools":{"lookup":{"args":{}}}}',
            '{"version":1,"tools":{}}', '{"version":1,"tools":{"bad name":{"args":{}}}}',
            document({}, approval_required=1), document({}, extra=1),
            document({"x" * 129: {"enum": ["v"]}}),
            document({str(i): {"enum": ["v"]} for i in range(33)}),
            json.dumps({"version": 1, "tools": {str(i): {"args": {}} for i in range(129)}}),
            " " * 65536 + document({}),
            json.dumps({"version": 1, "tools": {"lookup": {"args": {
                str(i): {"enum": [str(j) + "가" * 100 for j in range(100)]}
                for i in range(3)}}}}, ensure_ascii=False),
        ]:
            with self.subTest(prefix=str(raw)[:30]):
                self.assertRaises(ValueError, compile_profile, raw)

    def test_malformed_ranges_enums_and_mixed_rules(self):
        for rule in [
            [], None, {"min": 0}, {"min": True, "max": 3}, {"min": 1.0, "max": 3},
            {"min": 0, "max": float("nan")}, {"min": 0, "max": float("inf")},
            {"min": 0, "max": 2**53}, {"min": -2**53, "max": 0}, {"min": 5, "max": 4},
            {"min": 1, "max": 2, "enum": ["v"]}, {"enum": "v"}, {"enum": ["a", "a"]},
            {"enum": []}, {"enum": [""]}, {"enum": [True]}, {"enum": ["한글\n"]},
            {"enum": ["\ud800"]}, {"enum": ["x" * 129]},
            {"enum": [str(i) for i in range(129)]}, {"expr": "unrecognized"},
        ]:
            with self.subTest(rule=rule):
                self.assertRaises(ValueError, compile_profile, document({"a": rule}))


INIT = dict(jsonrpc="2.0", id=0, method="initialize",
            params=dict(protocolVersion="2024-11-05", capabilities={},
                        clientInfo=dict(name="local", version="1")))
READY = dict(jsonrpc="2.0", method="notifications/initialized")


def rpc(rid, name="lookup", **kwargs):
    return dict(jsonrpc="2.0", id=rid, method="tools/call", params={
        "name": "cheokdo_check_profile", "arguments": {"tool_name": name, "arguments": kwargs}})


class TestProfileStdio(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.root / "policy.json"
        self.path.write_text(document({"limit": {"min": 1, "max": 20}}))
        self.path.chmod(0o600)
        self.profile = profile_stdio.load_profile(self.path)

    def exchange(self, *frames):
        wire = b"".join((x if isinstance(x, bytes) else json.dumps(x).encode()) + b"\n"
                        for x in frames)
        return subprocess.run(
            [sys.executable, "-B", "-S", "-m", "nomos_v2.profile_stdio", "--profile", str(self.path)],
            cwd=Path(__file__).resolve().parents[1], input=wire, capture_output=True, timeout=10)

    def test_no_calls_before_initialization_or_without_request_ids(self):
        session = profile_stdio.Session(self.profile)
        self.assertEqual(session(rpc(1, limit=7))["error"]["code"], -32002)
        self.assertIn("result", session(INIT))
        self.assertEqual(session(rpc(2, limit=7))["error"]["code"], -32002)
        self.assertIsNone(session(READY))
        notice = rpc(3, limit=7)
        del notice["id"]
        with patch.object(profile_stdio, "assess") as assess:
            self.assertIsNone(session(notice))
            for rid in (None, False, "", " ", 2, []):
                self.assertIn("error", session(rpc(rid, limit=7)))
            assess.assert_not_called()
        with patch.object(profile_stdio, "MAX_REQUESTS", 3):
            self.assertIn("error", session(rpc(4, limit=7)))

    def test_binary_stdio_single_advisory_tool_fixed_policy_and_frame_recovery(self):
        good = rpc(2, limit=5)
        bad = json.dumps(good).replace('"limit": 5', '"limit": 99, "limit": 5').encode()
        override = rpc(3, limit=5)
        override["params"]["arguments"]["profile"] = {}
        unknown = rpc(4)
        unknown["params"]["name"] = "unknown"
        result = self.exchange(
            INIT, READY, dict(jsonrpc="2.0", id=1, method="tools/list"),
            b"", b"invalid", bad, b" " * 70000 + bad, override, unknown, good, good,
            rpc(5, "confidential_tool_name", internal_note="private_arg"), rpc(6, limit=1))
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(rows), 12)
        tool, = rows[1]["result"]["tools"]
        self.assertEqual(tool["name"], "cheokdo_check_profile")
        self.assertTrue(tool["annotations"]["readOnlyHint"])
        self.assertFalse(tool["annotations"]["openWorldHint"])
        self.assertTrue(all("error" in r for r in rows[2:8]))
        self.assertIn("error", rows[9])
        self.assertNotIn(b"confidential_tool_name", result.stdout)
        self.assertNotIn(b"private_arg", result.stdout)
        for index, verdict in [(8, "allow"), (10, "deny"), (11, "allow")]:
            reply = rows[index]["result"]
            decision = json.loads(reply["content"][0]["text"])
            self.assertEqual(decision["policy_sha256"], self.profile.policy_sha256)
            self.assertEqual(decision["verdict"], verdict)
            self.assertEqual(reply["isError"], verdict != "allow")

    def test_advisory_only_tightens_review_and_never_leaks_details(self):
        policy = compile_profile(document({"amount_usd": {"min": 1, "max": 200}},
                                          approval_required=True))
        session = profile_stdio.Session(policy)
        session(INIT)
        session(READY)
        for rid, amount, verdict in [(1, 5, "review"), (2, 150, "deny")]:
            reply = session(rpc(rid, amount_usd=amount))["result"]
            self.assertTrue(reply["isError"])
            decision = json.loads(reply["content"][0]["text"])
            self.assertEqual(decision["verdict"], verdict)
            if verdict == "deny":
                self.assertEqual(decision["reason"], "advisory_denied")
                self.assertNotIn("spend_limit_exceeded", str(reply))
        with patch.object(profile_stdio, "verify_action", side_effect=RuntimeError("internal")) as check:
            self.assertEqual(profile_stdio.assess(policy, "unknown", {}).verdict, "deny")
            check.assert_not_called()
            failure = session(rpc(3, amount_usd=1))["result"]
            self.assertTrue(failure["isError"])
            self.assertNotIn("internal", str(failure))

    def test_reject_invalid_profile_and_ignore_changes_until_restart(self):
        self.path.write_text("private-invalid-text")
        self.assertEqual(self.profile.check("lookup", {"limit": 8}).verdict, "allow")
        result = self.exchange(INIT)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"private-invalid-text", result.stderr)
        self.assertNotIn(str(self.path).encode(), result.stderr)
        self.path.write_text(document({}))
        self.path.chmod(0o666)
        self.assertRaises(ValueError, profile_stdio.load_profile, self.path)
        self.assertRaises(ValueError, profile_stdio.load_profile, Path("relative.json"))
        self.assertRaises(ValueError, profile_stdio.load_profile, self.root)
