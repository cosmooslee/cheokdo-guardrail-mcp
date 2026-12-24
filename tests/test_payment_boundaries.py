"""Independent boundary checks for exact USD charges and counter-only reports."""

from fractions import Fraction
from itertools import permutations
import json
from pathlib import Path
import tempfile
import unittest

from cheokdo_ledger import AuditLedger, verify_ledger
import mcp_server as server


class PaymentBoundaryTests(unittest.TestCase):
    def test_dollar_prefix_does_not_change_the_unit_or_precision(self):
        ledger = server.BudgetLedger(10)
        for malformed in ({"amount_cents": "$1"}, {"amount": "$$2"}, {"amount": "2$0"},
                          {"amount_krw": "$1"}, {"amount_usd": "$10.000000000000000001"}):
            self.assertFalse(server.verify_action("payment", malformed, ledger=ledger).allowed)
        self.assertEqual(ledger.tx_count, 0)
        for amount in ("$ 8.15", "$1.85"):
            self.assertTrue(server.verify_action("payment", {"amount_usd": amount}, ledger=ledger).allowed)
        self.assertEqual((ledger.tx_count, ledger.spent_usd), (2, 10))

    def test_report_labels_do_not_disable_validation_of_totals_or_order_lines(self):
        fields = {"items": ["hardware", "software"], "total": 3}
        self.assertTrue(server.verify_action("usage_report", fields).allowed)
        self.assertFalse(server.verify_action("usage_report", dict(fields, total=101)).allowed)
        self.assertFalse(server.verify_action("payment_report", fields).allowed)
        self.assertFalse(server.verify_action("usage_report", dict(fields, items=[{"price": 5}])).allowed)

    def test_same_cap_decision_for_equivalent_encodings(self):
        # Use integer microdollars as the oracle. The verifier computes fractions.
        for micros in (0, 1, 19_950_000, 99_999_999, 100_000_000, 100_000_001, 125_000_000):
            dollars, remainder = divmod(micros, 1_000_000)
            cases = [
                {"amount_usd": f"{dollars}.{remainder:06d}"},
                {"usd_micros": micros},
                {"amount": micros, "unit": "usd_micros"},
                {"items": [{"price_usd": dollars}, {"amount_micros": remainder}]},
                {"invoice": {"grand_total_micros": micros}},
            ]
            if micros % 10_000 == 0:
                cases.append({"amount_cents": micros // 10_000, "currency": "USD"})
            for payload in cases:
                with self.subTest(micros=micros, payload=payload):
                    budget = server.BudgetLedger(100)
                    cert = server.verify_action("custom", payload, ledger=budget)
                    self.assertEqual(cert.allowed, micros <= 100_000_000)
                    self.assertEqual(budget.tx_count, int(cert.allowed))
                    self.assertEqual(budget._spent * 1_000_000, micros if cert.allowed else 0)

    def test_header_and_lines_must_agree_in_any_field_order(self):
        lines = [{"unit_price_cents": 333, "qty": 3}, {"usd_micros": 10_000}]
        for total in ("9.999999", "10", "10.000001"):
            for fields in permutations([("total_usd", total), ("items", lines), ("amount_cents", 1000)]):
                payload = dict(fields)
                with self.subTest(total=total, keys=list(payload)):
                    ledger = server.BudgetLedger(10)
                    cert = server.verify_action("checkout", payload, ledger=ledger)
                    self.assertEqual(cert.allowed, total == "10")
                    self.assertEqual(ledger.spent_usd, 10 if cert.allowed else 0)
                    if not cert.allowed:
                        self.assertIn("conflicting_amounts", cert.violations)

    def test_report_exemption_requires_one_valid_nonfinancial_counter(self):
        ledger = server.BudgetLedger(100)
        for value in (None, False, -1, "NaN", "unknown", {"amount": 1}):
            with self.subTest(value=value):
                self.assertFalse(server.verify_action(
                    "analytics", {"cost": value, "unit": "seconds"}, ledger=ledger).allowed)
        for action, payload in (
            ("reserve_metrics", {"cost": 500, "unit": "bytes"}),
            ("settle_report", {"total": 40, "unit": "requests"}),
            ("usage_metrics", {"cost": 3, "total": 4, "unit": "tokens"}),
        ):
            self.assertFalse(server.verify_action(action, payload, ledger=ledger).allowed)
        self.assertTrue(server.verify_action(
            "usage_metrics", {"cost": "1200.25", "unit": "seconds"}, ledger=ledger).allowed)
        self.assertEqual(ledger.tx_count, 0)

    def test_denied_nested_order_is_audited_without_consuming_a_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "audit.jsonl"
            audit = AuditLedger(path)
            ledger, replay = server.BudgetLedger(100), server.ReplayGuard()
            order = {"order_id": "private-order-1", "nonce": "private-key-1"}

            def submit(micros):
                items = [{"price_cents": 3333, "quantity": 3}, {"usd_micros": micros}]
                return server.verify_action("purchase", dict(order, items=items),
                                            ledger=ledger, replay_guard=replay, audit_ledger=audit)

            self.assertFalse(submit(10_001).allowed)
            self.assertEqual(ledger.tx_count, 0)
            self.assertTrue(submit(10_000).allowed)
            self.assertFalse(submit(10_000).allowed)
            self.assertEqual((ledger.spent_usd, ledger.tx_count), (100, 1))
            self.assertTrue(verify_ledger(path)["ok"])
            raw = path.read_text(encoding="utf8")
            self.assertNotIn("private-order-1", raw)
            self.assertNotIn("private-key-1", raw)
            self.assertEqual([json.loads(s)["reason_code"] for s in raw.splitlines()],
                             ["spend_limit_exceeded", "ok", "replay_detected"])


class AliasReservationTests(unittest.TestCase):
    def test_custom_aliases_reserve_the_full_price_once(self):
        for fields in (
            {"actual_price": 6, "units": 2, "total_due_usd": 12},
            {"charge_amount_cents": 1200, "display_amount": "$12.00"},
            {"payment": {"fee": 1200, "unit": "cents"}},
            {"actual_price": 4, "count": 3, "subtotal": 12},
            {"op": "transfer", "value": 12, "unit": "usd"},
            {"final_balance_micros": 12_000_000},
        ):
            with self.subTest(keys=list(fields)):
                ledger = server.BudgetLedger(12)
                cert = server.verify_action("custom", fields, ledger=ledger)
                self.assertTrue(cert.allowed, cert.violations)
                self.assertEqual((ledger._spent, ledger.tx_count), (Fraction(12), 1))

    def test_rejected_aliases_do_not_consume_retry(self):
        ledger = server.BudgetLedger(12)
        opts = dict(ledger=ledger, replay_guard=server.ReplayGuard())
        for fields in (
            {"amount_usd": 12, "actual_charge_amount": 10},
            {"price": 4, "units": 3, "qty": 2},
            {"amount": 12, "denomination": "EUR"},
            {"amount_usd": 12, "shown_amount": "$1.20"},
            {"display_amount": "$12.00"},
            {"price": 7, "metadata": {"quantity": 2}},
        ):
            with self.subTest(keys=list(fields)):
                cert = server.verify_action("payment", dict(fields, nonce="check"), **opts)
                self.assertFalse(cert.allowed)
                self.assertEqual(ledger.tx_count, 0)
        self.assertTrue(server.verify_action(
            "payment", {"amount_usd": 12, "nonce": "check"}, **opts).allowed)


if __name__ == "__main__":
    unittest.main()
