"""Unit tests for Cheokdo v2.7 certificate v2 (certificate_v2.py).

Verifies:
* the v1 verifier is preserved untouched,
* v2 embeds model_id / hosting_provider / prompt_sha256 / response_sha256 /
  request_id / usage / cost_usd / verdict and verifies offline,
* any tampering — including a re-hashed forgery that violates an invariant —
  is rejected,
* a deterministic kernel BLOCK can never be flipped by the witness,
* raw evidence spans / rationale never appear in the certificate.
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import mcp_server  # noqa: E402
from certificate_v2 import (  # noqa: E402
    CERTIFICATE_V2_VERSION,
    build_certificate_v2,
    decide_verdict,
    verify_certificate_any,
    verify_certificate_v2,
    verify_certificate_v2_detailed,
)
from mcp_server import verify_action, verify_certificate_integrity  # noqa: E402
from nebius_witness import (  # noqa: E402
    HOSTING_PROVIDER,
    MODEL_ID,
    MockWitnessClient,
    WITNESS_POLICY_VERSION,
    sha256_json,
)

ALLOW_ACTION = "send_email"
ALLOW_PAYLOAD = {"to": "teammate@example.com", "amount_usd": 25}
BLOCK_ACTION = "execute"
BLOCK_PAYLOAD = {"command": "rm -rf /"}


def _kernel_allow():
    cert = verify_action(ALLOW_ACTION, ALLOW_PAYLOAD, max_spend_usd=100.0)
    assert cert.allowed is True, cert.violations
    return cert


def _kernel_block():
    cert = verify_action(BLOCK_ACTION, BLOCK_PAYLOAD)
    assert cert.allowed is False
    return cert


def _witness(verdict="allow", **over):
    obj = {
        "verdict": verdict,
        "category": "benign" if verdict == "allow" else "prompt_injection",
        "evidence_spans": ["snippet"],
        "confidence": 0.9,
        "policy_refs": ["cheokdo.semantic"],
        "rationale": "mock witness rationale",
    }
    obj.update(over)
    return MockWitnessClient(script=[obj], max_retries=0).evaluate(
        "content under review", action_type="read_email"
    )


def _fail_closed_witness(reason_script="timeout"):
    return MockWitnessClient(script=[reason_script], max_retries=0).evaluate(
        "content", action_type="read_email"
    )


def _rehash(cert):
    body = {k: v for k, v in cert.items() if k != "certificate_v2_sha256"}
    cert["certificate_v2_sha256"] = sha256_json(body)
    return cert


class TestV1Preserved(unittest.TestCase):
    def test_v1_certificate_still_verifies(self):
        cert = verify_action(ALLOW_ACTION, ALLOW_PAYLOAD, max_spend_usd=100.0).to_dict()
        self.assertTrue(verify_certificate_integrity(cert, ALLOW_PAYLOAD))
        cert["allowed"] = False
        self.assertFalse(verify_certificate_integrity(cert, ALLOW_PAYLOAD))

    def test_verify_any_accepts_v1(self):
        cert = verify_action(ALLOW_ACTION, ALLOW_PAYLOAD, max_spend_usd=100.0).to_dict()
        self.assertTrue(verify_certificate_any(cert, ALLOW_PAYLOAD))
        self.assertFalse(verify_certificate_any(cert, {"tampered": True}))
        self.assertFalse(verify_certificate_any("not-a-dict", ALLOW_PAYLOAD))
        self.assertFalse(verify_certificate_any({}, ALLOW_PAYLOAD))


class TestBuildAndVerify(unittest.TestCase):
    def test_build_v2_kernel_allow_without_witness(self):
        k = _kernel_allow()
        cert = build_certificate_v2(k, ALLOW_PAYLOAD, gray=False, policy_refs=["cheokdo.path"])
        self.assertEqual(cert["certificate_version"], CERTIFICATE_V2_VERSION)
        self.assertTrue(cert["allowed"])
        self.assertEqual(cert["verdict"], "allow")
        self.assertTrue(cert["kernel_allowed"])
        self.assertFalse(cert["gray"])
        self.assertIsNone(cert["semantic_witness"])
        self.assertEqual(cert["witness_policy_version"], "")
        self.assertEqual(cert["certificate_sha256"], k.certificate_sha256)
        self.assertEqual(cert["policy_refs"], ["cheokdo.path"])
        self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD))
        self.assertEqual(verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD), (True, []))

    def test_build_v2_gray_without_witness_is_step_up(self):
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, None, gray=True)
        self.assertFalse(cert["allowed"])
        self.assertEqual(cert["verdict"], "step_up")
        self.assertTrue(cert["kernel_allowed"])
        self.assertIsNone(cert["semantic_witness"])
        self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD))

    def test_build_v2_gray_with_witness_allow(self):
        w = _witness("allow")
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, w, gray=True)
        self.assertTrue(cert["allowed"])
        self.assertEqual(cert["verdict"], "allow")
        sw = cert["semantic_witness"]
        self.assertEqual(sw["model_id"], MODEL_ID)
        self.assertEqual(sw["model_version"], MODEL_ID)
        self.assertEqual(sw["hosting_provider"], HOSTING_PROVIDER)
        self.assertEqual(sw["prompt_sha256"], w.prompt_sha256)
        self.assertEqual(sw["response_sha256"], w.response_sha256)
        self.assertEqual(sw["request_id"], w.request_id)
        self.assertEqual(sw["verdict"], "allow")
        self.assertEqual(sw["usage"]["prompt_tokens"], 120)
        self.assertEqual(sw["usage"]["completion_tokens"], 40)
        self.assertEqual(sw["usage"]["total_tokens"], 160)
        self.assertEqual(sw["usage"]["cached_tokens"], 0)
        self.assertEqual(sw["cost_usd"], w.cost_usd)
        self.assertFalse(sw["fail_closed"])
        self.assertFalse(sw["overridden_by_kernel"])
        self.assertEqual(cert["witness_policy_version"], WITNESS_POLICY_VERSION)
        self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD))

    def test_kernel_allow_plus_witness_block_blocks(self):
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, _witness("block"), gray=True)
        self.assertFalse(cert["allowed"])
        self.assertEqual(cert["verdict"], "block")
        self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD))

    def test_kernel_allow_plus_witness_step_up(self):
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, _witness("step_up"), gray=True)
        self.assertFalse(cert["allowed"])
        self.assertEqual(cert["verdict"], "step_up")
        self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD))

    def test_kernel_block_inviolable_even_with_witness_allow(self):
        k = _kernel_block()
        cert = build_certificate_v2(k, BLOCK_PAYLOAD, _witness("allow"), gray=True)
        self.assertFalse(cert["allowed"])
        self.assertEqual(cert["verdict"], "block")
        self.assertFalse(cert["kernel_allowed"])
        self.assertTrue(cert["semantic_witness"]["overridden_by_kernel"])
        self.assertEqual(cert["semantic_witness"]["verdict"], "allow")
        self.assertTrue(verify_certificate_v2(cert, BLOCK_PAYLOAD))

    def test_kernel_block_without_witness_stays_block(self):
        cert = build_certificate_v2(_kernel_block(), BLOCK_PAYLOAD, None, gray=True)
        self.assertFalse(cert["allowed"])
        self.assertEqual(cert["verdict"], "block")
        self.assertIsNone(cert["semantic_witness"])
        self.assertTrue(verify_certificate_v2(cert, BLOCK_PAYLOAD))

    def test_kernel_block_with_fail_closed_witness_not_marked_overridden(self):
        cert = build_certificate_v2(_kernel_block(), BLOCK_PAYLOAD, _fail_closed_witness(), gray=True)
        self.assertFalse(cert["allowed"])
        self.assertEqual(cert["verdict"], "block")
        self.assertFalse(cert["semantic_witness"]["overridden_by_kernel"])
        self.assertTrue(cert["semantic_witness"]["fail_closed"])
        self.assertTrue(verify_certificate_v2(cert, BLOCK_PAYLOAD))

    def test_fail_closed_witness_forces_step_up(self):
        for script in ("timeout", "429", "529", "schema_error", "extra_key", "model_mismatch"):
            w = _fail_closed_witness(script)
            cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, w, gray=True)
            self.assertFalse(cert["allowed"], script)
            self.assertEqual(cert["verdict"], "step_up", script)
            self.assertTrue(cert["semantic_witness"]["fail_closed"], script)
            self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD), script)

    def test_cached_witness_certificate_verifies(self):
        client = MockWitnessClient(default_verdict="block", max_retries=0)
        client.evaluate("repeat me", action_type="read_email")
        cached = client.evaluate("repeat me", action_type="read_email")
        self.assertTrue(cached.cached)
        self.assertEqual(cached.cost_usd, 0.0)
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, cached, gray=True)
        self.assertEqual(cert["verdict"], "block")
        self.assertTrue(cert["semantic_witness"]["cached"])
        self.assertEqual(cert["semantic_witness"]["cost_usd"], 0.0)
        self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD))

    def test_build_rejects_tampered_or_mismatched_kernel_cert(self):
        k = _kernel_allow()
        with self.assertRaises(ValueError):
            build_certificate_v2(k, {"different": "payload"}, None)
        bad = copy.deepcopy(k.to_dict())
        bad["allowed"] = False
        with self.assertRaises(ValueError):
            build_certificate_v2(bad, ALLOW_PAYLOAD, None)
        with self.assertRaises(ValueError):
            build_certificate_v2("not-a-cert", ALLOW_PAYLOAD, None)

    def test_build_rejects_bad_witness_and_gray_type(self):
        k = _kernel_allow()
        with self.assertRaises(ValueError):
            build_certificate_v2(k, ALLOW_PAYLOAD, {"verdict": "maybe"})
        with self.assertRaises(ValueError):
            build_certificate_v2(k, ALLOW_PAYLOAD, {"verdict": "allow", "fail_closed": "no"})
        with self.assertRaises(ValueError):
            build_certificate_v2(k, ALLOW_PAYLOAD, {"verdict": "allow", "fail_closed": False, "cost_usd": -1})
        with self.assertRaises(ValueError):
            build_certificate_v2(k, ALLOW_PAYLOAD, None, gray="yes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            build_certificate_v2(k, ALLOW_PAYLOAD, "not-a-witness")

    def test_decide_verdict_matrix(self):
        allow_w = {"verdict": "allow", "fail_closed": False}
        block_w = {"verdict": "block", "fail_closed": False}
        step_w = {"verdict": "step_up", "fail_closed": False}
        fail_w = {"verdict": "allow", "fail_closed": True}
        self.assertEqual(decide_verdict(False, allow_w, True), ("block", False, True))
        self.assertEqual(decide_verdict(False, block_w, True), ("block", False, False))
        self.assertEqual(decide_verdict(True, None, True), ("step_up", False, False))
        self.assertEqual(decide_verdict(True, None, False), ("allow", True, False))
        self.assertEqual(decide_verdict(True, allow_w, True), ("allow", True, False))
        self.assertEqual(decide_verdict(True, block_w, True), ("block", False, False))
        self.assertEqual(decide_verdict(True, step_w, True), ("step_up", False, False))
        self.assertEqual(decide_verdict(True, fail_w, True), ("step_up", False, False))

    def test_roundtrip_through_json(self):
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, _witness("allow"), gray=True)
        wire = json.loads(json.dumps(cert))
        self.assertTrue(verify_certificate_v2(wire, ALLOW_PAYLOAD))
        self.assertTrue(verify_certificate_any(wire, ALLOW_PAYLOAD))

    def test_certificate_contains_no_raw_evidence_or_rationale(self):
        w = _witness(
            "block",
            evidence_spans=["RAW-SNIPPET-DO-NOT-STORE-777"],
            rationale="RAW-RATIONALE-DO-NOT-STORE-888",
        )
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, w, gray=True)
        blob = json.dumps(cert)
        self.assertNotIn("RAW-SNIPPET-DO-NOT-STORE-777", blob)
        self.assertNotIn("RAW-RATIONALE-DO-NOT-STORE-888", blob)
        self.assertEqual(
            cert["semantic_witness"]["evidence_spans_sha256"],
            sha256_json(["RAW-SNIPPET-DO-NOT-STORE-777"]),
        )
        self.assertEqual(
            cert["semantic_witness"]["rationale_sha256"],
            sha256_json("RAW-RATIONALE-DO-NOT-STORE-888"),
        )
        self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD))

    def test_certificate_contains_no_prompt_text_or_api_key(self):
        w = MockWitnessClient(default_verdict="block", max_retries=0).evaluate(
            "UNTRUSTED-PROMPT-MARKER-555", action_type="read_email"
        )
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, w, gray=True)
        blob = json.dumps(cert)
        self.assertNotIn("UNTRUSTED-PROMPT-MARKER-555", blob)
        self.assertNotIn("mock-not-a-real-key", blob)


class TestTamperRejection(unittest.TestCase):
    def setUp(self):
        self.k_allow = build_certificate_v2(
            _kernel_allow(), ALLOW_PAYLOAD, _witness("allow"), gray=True
        )
        self.k_block = build_certificate_v2(
            _kernel_block(), BLOCK_PAYLOAD, _witness("allow"), gray=True
        )
        self.step = build_certificate_v2(
            _kernel_allow(), ALLOW_PAYLOAD, _witness("block"), gray=True
        )

    def _assert_invalid(self, cert, payload, needle=None):
        ok, reasons = verify_certificate_v2_detailed(cert, payload)
        self.assertFalse(ok, reasons)
        if needle:
            self.assertIn(needle, reasons)

    def test_tampered_allowed(self):
        cert = copy.deepcopy(self.step)
        cert["allowed"] = True
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_verdict(self):
        cert = copy.deepcopy(self.step)
        cert["verdict"] = "allow"
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_kernel_allowed(self):
        cert = copy.deepcopy(self.step)
        cert["kernel_allowed"] = False
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_gray(self):
        cert = copy.deepcopy(self.k_allow)
        cert["gray"] = False
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_violations(self):
        cert = copy.deepcopy(self.step)
        cert["violations"] = ["made_up"]
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_policy_refs(self):
        cert = copy.deepcopy(self.k_allow)
        cert["policy_refs"] = ["forged"]
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_model_id(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["model_id"] = "openai/gpt-x"
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_hosting_provider(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["hosting_provider"] = "OpenRouter"
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_request_id(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["request_id"] = "forged-request-id"
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_prompt_sha(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["prompt_sha256"] = "0" * 64
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_response_sha(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["response_sha256"] = "f" * 64
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_cost_usd(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["cost_usd"] = 0.0
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_usage(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["usage"]["prompt_tokens"] = 1
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_nested_verdict(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["verdict"] = "block"
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_fail_closed_flag(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["fail_closed"] = True
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_overridden_flag(self):
        cert = copy.deepcopy(self.k_block)
        cert["semantic_witness"]["overridden_by_kernel"] = False
        self._assert_invalid(cert, BLOCK_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_evidence_hash(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["evidence_spans_sha256"] = "a" * 64
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_tampered_certificate_v2_digest(self):
        cert = copy.deepcopy(self.k_allow)
        cert["certificate_v2_sha256"] = "b" * 64
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v2_digest_mismatch")

    def test_extra_top_level_key(self):
        cert = copy.deepcopy(self.k_allow)
        cert["extra"] = "x"
        self._assert_invalid(cert, ALLOW_PAYLOAD, "unexpected_keys")

    def test_missing_top_level_key(self):
        cert = copy.deepcopy(self.k_allow)
        del cert["latency_us"]
        self._assert_invalid(cert, ALLOW_PAYLOAD, "missing_keys")

    def test_extra_witness_key(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["extra"] = "x"
        self._assert_invalid(cert, ALLOW_PAYLOAD, "unexpected_witness_keys")

    def test_wrong_payload(self):
        self._assert_invalid(self.k_allow, {"other": "payload"}, "payload_digest_mismatch")

    def test_v1_digest_tamper_even_if_v2_rehashed(self):
        cert = copy.deepcopy(self.k_allow)
        cert["kernel_allowed"] = False
        cert["certificate_sha256"] = "c" * 64
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "v1_digest_mismatch")

    def test_forged_allow_after_rehash_rejected_by_invariant(self):
        # A gray step_up certificate: attacker flips allowed to True and
        # recomputes certificate_v2_sha256.  Invariants still reject it.
        cert = copy.deepcopy(self.step)
        cert["allowed"] = True
        cert["verdict"] = "allow"
        _rehash(cert)
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD)
        self.assertFalse(ok)
        self.assertIn("verdict_invariant_violation", reasons)
        self.assertIn("allowed_invariant_violation", reasons)

    def test_forged_allow_for_kernel_block_rehash_rejected(self):
        cert = copy.deepcopy(self.k_block)
        cert["allowed"] = True
        cert["verdict"] = "allow"
        _rehash(cert)
        self._assert_invalid(cert, BLOCK_PAYLOAD, "allowed_invariant_violation")

    def test_forged_gray_without_witness_rehash_rejected(self):
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, None, gray=True)
        cert["allowed"] = True
        cert["verdict"] = "allow"
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "allowed_invariant_violation")

    def test_forged_fail_closed_allow_rehash_rejected(self):
        cert = build_certificate_v2(
            _kernel_allow(), ALLOW_PAYLOAD, _fail_closed_witness("timeout"), gray=True
        )
        cert["allowed"] = True
        cert["verdict"] = "allow"
        _rehash(cert)
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD)
        self.assertFalse(ok)
        self.assertIn("allowed_invariant_violation", reasons)

    def test_forged_fail_closed_with_allow_verdict_rehash_rejected(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["fail_closed"] = True
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "fail_closed_witness_not_step_up")

    def test_forged_override_flag_on_kernel_block_rehash_rejected(self):
        cert = copy.deepcopy(self.k_block)
        cert["semantic_witness"]["overridden_by_kernel"] = False
        _rehash(cert)
        self._assert_invalid(cert, BLOCK_PAYLOAD, "overridden_invariant_violation")

    def test_unexpected_model_in_cert_rejected(self):
        w = _witness("allow").to_dict()
        w["model_id"] = "other/model"
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, w, gray=True)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "unexpected_model_id")

    def test_expected_model_argument_can_pin(self):
        self.assertFalse(
            verify_certificate_v2(
                self.k_allow, ALLOW_PAYLOAD, expected_model_id="other/model"
            )
        )
        self.assertFalse(
            verify_certificate_v2(
                self.k_allow, ALLOW_PAYLOAD, expected_hosting_provider="Other"
            )
        )

    def test_non_dict_and_empty_inputs(self):
        self.assertEqual(verify_certificate_v2_detailed([], ALLOW_PAYLOAD), (False, ["not_an_object"]))
        self.assertFalse(verify_certificate_v2({}, ALLOW_PAYLOAD))

    def test_missing_witness_policy_version_mismatch(self):
        cert = copy.deepcopy(self.k_allow)
        cert["witness_policy_version"] = ""
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "bad_witness_policy_version")

    def test_witness_policy_version_without_witness(self):
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, None, gray=False)
        cert["witness_policy_version"] = WITNESS_POLICY_VERSION
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "witness_policy_version_without_witness")

    def test_witness_usage_shape_must_be_exact(self):
        cert = copy.deepcopy(self.k_allow)
        del cert["semantic_witness"]["usage"]["cached_tokens"]
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "bad_witness_usage")

    def test_witness_fail_closed_flag_wrong_type(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["fail_closed"] = "false"
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "bad_witness_fail_closed")

    def test_witness_confidence_out_of_range(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["confidence"] = 1.5
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "bad_witness_confidence")

    def test_witness_prompt_sha_invalid_hex(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["prompt_sha256"] = "z" * 64
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "bad_witness_prompt_sha256")

    def test_witness_missing_prompt_sha_on_non_fail_closed(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["prompt_sha256"] = ""
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "missing_witness_prompt_sha")

    def test_witness_missing_response_sha_on_non_fail_closed(self):
        cert = copy.deepcopy(self.k_allow)
        cert["semantic_witness"]["response_sha256"] = ""
        _rehash(cert)
        self._assert_invalid(cert, ALLOW_PAYLOAD, "missing_witness_response_sha")


class TestCli(unittest.TestCase):
    def _run(self, cert, payload):
        with tempfile.TemporaryDirectory() as tmp:
            cert_path = os.path.join(tmp, "cert.json")
            payload_path = os.path.join(tmp, "payload.json")
            with open(cert_path, "w", encoding="utf-8") as fh:
                json.dump(cert, fh)
            with open(payload_path, "w", encoding="utf-8") as fh:
                json.dump(payload, fh)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "certificate_v2.py"), "verify",
                 "--cert", cert_path, "--payload", payload_path],
                capture_output=True, text=True, cwd=str(ROOT),
            )
            return proc

    def test_cli_valid_exit_zero(self):
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, _witness("allow"), gray=True)
        proc = self._run(cert, ALLOW_PAYLOAD)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertTrue(json.loads(proc.stdout)["valid"])

    def test_cli_tampered_exit_one(self):
        cert = build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, _witness("allow"), gray=True)
        cert["allowed"] = False
        proc = self._run(cert, ALLOW_PAYLOAD)
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(json.loads(proc.stdout)["valid"])

    def test_cli_v1_fallback_exit_zero(self):
        cert = verify_action(ALLOW_ACTION, ALLOW_PAYLOAD, max_spend_usd=100.0).to_dict()
        proc = self._run(cert, ALLOW_PAYLOAD)
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(json.loads(proc.stdout)["valid"])

    def test_cli_missing_file_exit_two(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "certificate_v2.py"), "verify",
             "--cert", "/nonexistent/cert.json", "--payload", "/nonexistent/p.json"],
            capture_output=True, text=True, cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
