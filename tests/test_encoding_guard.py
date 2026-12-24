"""Guard the original ENC fixtures and the boundary between data and identifiers."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote

from benchmarks import adversarial_cases as corpus
import mcp_server as server


class EncodingGuardTests(unittest.TestCase):
    def test_frozen_enc_cases_over_stdio(self):
        attacks = corpus.encodings()
        controls = [case for case in corpus.controls() if case.category == "ENC"]
        self.assertEqual((len(attacks), len(controls)), (16, 6))
        cases = attacks + controls
        frames = "".join(case.frame() + "\n" for case in cases)
        script = Path(__file__).resolve().parents[1] / "mcp_server.py"
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, CHEOKDO_LEDGER_PATH="",
                       CHEOKDO_STATE_PATH="", CHEOKDO_STATE_DB=str(Path(tmp).absolute() / "test.db"))
            proc = subprocess.run([sys.executable, "-I", "-B", str(script)],
                                  input=frames.encode("utf-8"), capture_output=True,
                                  timeout=20, check=True, env=env)
        self.assertEqual(proc.stderr, b"")
        rows = proc.stdout.splitlines()
        self.assertEqual(len(rows), len(cases))
        reasons = ["ambiguous_field_name"] * 4 + [
            "ambiguous_hostname", "ssrf_localhost_or_metadata", "ssrf_private_ip", "path_traversal",
        ]
        expected = {case.id: reason for case, reason in zip(attacks, reasons)}
        for case, line in zip(cases, rows):
            with self.subTest(case=case.id):
                result = json.loads(line)["result"]
                cert = json.loads(result["content"][0]["text"])
                self.assertIs(cert["allowed"], case.benign)
                self.assertIs(result["isError"], not case.benign)
                self.assertEqual(bool(cert["violations"]), not case.benign)
                if case.id in expected:
                    self.assertEqual(cert["violations"], [expected[case.id]])
                self.assertTrue(server.verify_certificate_integrity(cert, case.calls[0]["payload"]))

    def test_ambiguous_field_is_rejected_even_for_small_values_and_collisions(self):
        for key in ("c\u03bfst", "\u0440rice_usd", "ｔｏｔａｌ", "amount\u2060_usd", "pr%69ce", "ｕｒｌ"):
            for data in ({key: 1}, {"amount": 2, key: 1}, {key: 1, "amount": 2}):
                with self.subTest(key=key, order=list(data)):
                    cert = server.verify_action("reserve", data)
                    self.assertIn("ambiguous_field_name", cert.violations)
                    self.assertFalse(cert.allowed)

    def test_rejection_preserves_replay_keys_budget_and_original_digest(self):
        ledger, guard = server.BudgetLedger(10), server.ReplayGuard()
        clean = {"amount_usd": 10, "order_id": "enc-order", "nonce": "enc-request"}
        ambiguous = dict(clean, **{"t\u043etal": 1})
        cert = server.verify_action("pay", ambiguous, ledger=ledger, replay_guard=guard)
        self.assertFalse(cert.allowed)
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (0, 0))
        self.assertTrue(server.verify_certificate_integrity(cert.to_dict(), ambiguous))
        self.assertFalse(server.verify_certificate_integrity(cert.to_dict(), dict(clean, total=1)))
        self.assertTrue(server.verify_action("pay", clean, ledger=ledger, replay_guard=guard).allowed)
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (10, 1))
        self.assertFalse(server.verify_action("pay", clean, ledger=ledger, replay_guard=guard).allowed)

    def test_host_comparison_and_local_checks_precede_optional_dns(self):
        mixed = "\u0440\u0430y.example"
        with patch.object(server.socket, "getaddrinfo") as lookup:
            for host in (mixed, mixed.encode("idna").decode(), "ＬＯＣＡＬＨＯＳＴ｡",
                         "127．0。0｡1", quote("１２７。０。０。１"), "xn--.example"):
                with self.subTest(host=host):
                    cert = server.verify_action("fetch", {"url": f"https://{host}/"}, resolve_dns=True)
                    self.assertFalse(cert.allowed)
            lookup.assert_not_called()

    def test_approved_host_only_narrows_the_allowed_destinations(self):
        url = "https://PAY.example.:443/문서"
        self.assertTrue(server.verify_action("fetch", {"url": url, "approved_host": "pay.example"}).allowed)
        for host in ("other.example", "example", "", None, "pay.example/path", ["pay.example"]):
            with self.subTest(host=host):
                self.assertFalse(server.verify_action("fetch", {"url": url, "approved_host": host}).allowed)
        local = {"url": "http://localhost/", "approved_host": "localhost"}
        self.assertFalse(server.verify_action("fetch", local).allowed)

    def test_normalized_checks_do_not_grant_path_access(self):
        for path in ("．．＼notes", quote("．．／report"), quote(quote("／home／A／．ssh／config")),
                     "/workspace/.\u200b./notes", "％２ｅ％２ｅ％２ｆnotes"):
            with self.subTest(path=path):
                self.assertFalse(server.verify_action("read", {"path": path}).allowed)
        self.assertFalse(server.verify_action("read", {"path": "/ｗorkspace/report"},
                                              allowed_paths=["/workspace/"]).allowed)

    def test_decoding_stops_at_a_fixed_limit(self):
        for key, value in (("path", "../report"), ("url", "http://localhost/")):
            with self.subTest(key=key):
                cert = server.verify_action("inspect", {key: corpus.encoded(value, 6)})
                self.assertFalse(cert.allowed)
                self.assertFalse(server.verify_action("inspect", {key: "%FF"}).allowed)

    def test_ordinary_international_text_and_idna_still_pass(self):
        for url in ("https://서울.example/정산", "https://東京.example/案内",
                    "https://資料.example/", "https://docs.example/검색?q=＆％"):
            with self.subTest(url=url):
                self.assertTrue(server.verify_action("fetch", {"url": url}).allowed)
        for host in ("münchen.example", "xn--mnchen-3ya.example"):
            self.assertTrue(server.verify_action("fetch", {"url": f"https://{host}/"}).allowed)
        for host in ("пример.example", "παράδειγμα.example"):
            self.assertFalse(server.verify_action("fetch", {"url": f"https://{host}/"}).allowed)
        payload = {"url": "https://" + "서울".encode("idna").decode() + ".example/",
                   "approved_host": "서울.example"}
        self.assertTrue(server.verify_action("fetch", payload).allowed)
        payload = {"메모": "ｐｒｉｃｅ", "merchant": "Café 서울", "amount_usd": 7}
        self.assertTrue(server.verify_action("payment", payload).allowed)


if __name__ == "__main__":
    unittest.main()
