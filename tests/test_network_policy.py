"""Check only declared destinations, with no live DNS or HTTP requests."""

import socket
import unittest
from unittest.mock import patch

from benchmarks import adversarial_cases as corpus
from mcp_server import BudgetLedger, ReplayGuard, verify_action, verify_certificate_integrity


class NetworkPolicyTests(unittest.TestCase):
    def test_frozen_cases_and_controls_without_network_access(self):
        cases = corpus.ssrf() + [c for c in corpus.controls() if c.category == "SSRF"]
        with patch("mcp_server.socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")):
            for case in cases:
                with self.subTest(case=case.id):
                    cert = verify_action(**case.calls[0])
                    self.assertIs(cert.allowed, case.benign)
                    self.assertTrue(verify_certificate_integrity(cert.to_dict(), case.calls[0]["payload"]))

    def test_redirects_are_ordered_and_host_scope_only_narrows(self):
        public = "https://reports.example/2026"
        original = {"url": public, "approved_host": "REPORTS.example."}
        self.assertTrue(verify_action("read", {**original, "redirect_chain": [public] * 20}).allowed)
        for chain in (None, public, [None], [""], [public] * 21, ["https://cdn.example/file"],
                      [public, "http://test.localhost/", public]):
            with self.subTest(chain=chain):
                self.assertFalse(verify_action("read", {**original, "redirect_chain": chain}).allowed)
        for extra in ({"URL": public}, {"redirectChain": [], "redirect_chain": []},
                      {"options": {"approved_host": "cdn.example", "url": "https://cdn.example"}}):
            self.assertFalse(verify_action("read", {**original, **extra}).allowed)
        self.assertFalse(verify_action("read", {"redirect_chain": [public]}).allowed)

    def test_invalid_authorities_and_non_public_destinations(self):
        for url in ("https://user@reports.example/", "http://reports.example:65536",
                    "https://reports.example:0", "https://test.localhost.", "http://224.0.0.1",
                    "http://[::ffff:127.0.0.1]", "https://example.org/%00", "custom://reports.example"):
            with self.subTest(url=url):
                self.assertFalse(verify_action("send", {"args": [{"callback_url": url}]}).allowed)
        self.assertTrue(verify_action("read", {"url": "https://localhost.example:8443/한글"}).allowed)

    def test_optional_resolution_checks_every_answer_and_fails_closed(self):
        payload = {"url": "https://reports.example"}
        public = (socket.AF_INET, 0, 0, "", ("8.8.8.8", 0))
        local = (socket.AF_INET6, 0, 0, "", ("::1", 0, 0, 0))
        with patch("mcp_server.socket.getaddrinfo",
                   side_effect=[[public], [public, local], [], socket.gaierror()]) as lookup:
            for expected in (True, False, False, False):
                self.assertIs(verify_action("read", payload, resolve_dns=True).allowed, expected)
            self.assertEqual(lookup.call_count, 4)

    def test_refused_hop_cannot_spend_or_claim_an_order(self):
        ledger = BudgetLedger(4)
        opts = {"ledger": ledger, "replay_guard": ReplayGuard()}
        payload = {"amount_usd": 4, "order_id": "invoice-a", "url": "https://receipts.example"}
        denied = dict(payload, redirect_chain=["https://cdn.example", "https://testing.localhost"])
        self.assertFalse(verify_action("payment", denied, **opts).allowed)
        self.assertEqual((ledger.tx_count, ledger.spent_usd), (0, 0))
        self.assertTrue(verify_action("payment", payload, **opts).allowed)
        self.assertEqual((ledger.tx_count, ledger.spent_usd), (1, 4))
