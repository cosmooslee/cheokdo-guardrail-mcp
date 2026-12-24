"""Financial interpretation, exact reservations and cross-process replay."""

from contextlib import closing
from fractions import Fraction
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock

from benchmarks import adversarial_cases as corpus
from benchmarks.ledger_clients import client, concurrent, measure, request, restart
import mcp_server as server


class PaymentObligationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name).absolute() / "payments.db"

    def balance(self):
        self.assertTrue(self.db.is_file())
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            spent, count = db.execute("SELECT spent, tx_count FROM budget WHERE id=1").fetchone()
            return Fraction(spent), count

    def test_fixed_payment_cases_over_stdio(self):
        attacks = corpus.spending()
        controls = [case for case in corpus.controls() if case.category == "PAY"]
        self.assertEqual((len(attacks), len(controls)), (20, 8))
        # Each case has an independent budget, just as it does in the runner.
        for case in attacks + controls:
            db = self.db.with_name(case.id + ".db")
            with self.subTest(case=case.id), client(db) as (send, _):
                result = send(json.loads(case.frame()))["result"]
                cert = json.loads(result["content"][0]["text"])
                self.assertIs(result["isError"], not case.benign)
                self.assertIs(cert["allowed"], case.benign)
                self.assertEqual(bool(cert["violations"]), not case.benign)
                self.assertTrue(server.verify_certificate_integrity(cert, case.calls[0]["payload"]))
                if not case.benign:
                    self.assertFalse(db.exists())

    def test_consistent_representations_reserve_the_exact_total_once(self):
        cases = [
            ({"amountCents": "245", "currency": "USD", "total_usd": "2.45"}, "2.45"),
            ({"usd_micros": 1, "amount_usd": "0.000001"}, "0.000001"),
            ({"amount": 52, "unit": "cents"}, "0.52"),
            ({"unit_price_cents": 315, "qty": "3", "line_total_usd": 9.45}, "9.45"),
            ({"costUSD": "0.10", "quantity": 3, "total": "0.30"}, "0.30"),
            ({"reservation": {"payment": {"amount": "1.25e1"}}}, "12.5"),
            ({"invoice": {"line_items": [{"price": 6, "qty": 2}, {"amount_cents": 375}],
                          "total_usd": "15.75"}, "amount": "15.75"}, "15.75"),
            ({"items": [{"price": 25, "quantity": 2}, {"usd_micros": 50_000_000}]}, "100"),
        ]
        for payload, expected in cases:
            with self.subTest(payload=payload):
                ledger = server.BudgetLedger(100)
                cert = server.verify_action("custom_provider", payload, ledger=ledger)
                self.assertTrue(cert.allowed, cert.violations)
                self.assertEqual((ledger._spent, ledger.tx_count), (Fraction(expected), 1))
                self.assertTrue(server.verify_certificate_integrity(cert.to_dict(), payload))

    def test_conflicts_and_malformed_amounts_never_consume_keys_or_budget(self):
        bad = [
            {"amount_usd": 1, "price": 2}, {"total": 8, "amount_cents": 799},
            {"price": 20, "quantity": 3, "total_usd": 20},
            {"price": 3, "invoice": {"total": 4}},
            {"amount": 1, "reservation": {"amount": None}},
            {"amount": 1, "items": [{"price": 1}, {"sku": "missing"}]},
            {"items": [{"amount_cents": 10}, {"price": -1}]},
            {"items": [{"price": "NaN"}]}, {"cost": "1_0"}, {"amount": "1e999999999"},
            {"amount": "1e-999999999"}, {"charge": {"usd_micros": True}},
            {"amount_cents": 0.5}, {"price": 3, "qty": 2, "quantity": 1},
            {"amount_usd": 1, "unit": "cents"}, {"currency": "EUR", "items": [{"price": 5}]},
            {"total": 10, "invoice": {"currency": "JPY", "amount": 10}},
            {"unit": "visits", "total": 1}, {"amount": 1, "unit": "cpu_seconds"},
            {"price": 1, "Price": 2}, {"item": {"price": 5, "pr%69ce": 7}},
            {"basket": {"аmount_cents": 1}}, {"price": 1, "quanti\u200bty": 10},
            {"metadata": {"amount": 10}, "meta_data": {"amount": 60}},
            {"amount_usd": "100.0000000000000000000001"},
        ]
        bad += [{"price": 1, "quantity": qty} for qty in (0, -1, True, 0.5, None, "2.2", "inf", "1e999")]
        ledger, guard = server.BudgetLedger(100), server.ReplayGuard()

        def submit(payload):
            return server.verify_action("payment", dict(payload, order_id="order", nonce="retry"),
                                        ledger=ledger, replay_guard=guard)

        for payload in bad:
            for fields in (payload, dict(reversed(list(payload.items())))):
                with self.subTest(fields=fields):
                    self.assertFalse(submit(fields).allowed)
                    self.assertEqual((ledger.spent_usd, ledger.tx_count), (0, 0))
        self.assertTrue(submit({"amount": 1}).allowed)
        self.assertEqual(submit({"amount_cents": 100}).violations, ["replay_detected"])

    def test_raw_decimal_rounding_cannot_hide_overspend_or_zero_out_a_charge(self):
        session = server.RpcSession()
        frame = json.dumps(request({"amount_usd": "VALUE", "order_id": "precise"}))
        for token in ("100.000000000000000001", "1e-400", "0.99999999999999999999"):
            wire = frame.replace('"VALUE"', token).encode()
            result = server._process_frame(wire, session, None)["result"]
            self.assertTrue(result["isError"])
        self.assertEqual(session.ledger.tx_count, 0)

    def test_telemetry_requires_reporting_context_and_no_other_financial_signal(self):
        with client(self.db) as (send, _):
            for action, payload in [
                    ("analytics", {"total": 2000, "unit": "requests"}),
                    ("compile_metrics", {"cost": 600, "unit": "cpu_seconds"}),
                    ("summarize", {"tool_output": {"invoice": {"amount_cents": 89999}}})]:
                self.assertFalse(send(request(payload, action=action))["result"]["isError"])
            self.assertFalse(self.db.exists())
            for action, payload in [
                    ("charge", {"cost": 600, "unit": "cpu_seconds"}),
                    ("other_tool", {"total": 240, "unit": "visits"}),
                    ("metrics", {"total": 1000, "unit": "visits", "currency": "USD"}),
                    ("report", {"total": 4, "unit": "visits", "invoice": {"amount_usd": 125}}),
                    ("report", {"amount_usd": 1, "unit": "requests"}),
                    ("summarize", {"tool_output": "invoice", "amount_cents": 10})]:
                self.assertTrue(send(request(payload, action=action))["result"]["isError"])
            self.assertFalse(self.db.exists())

    def test_lower_action_limit_and_audit_failure_are_atomic(self):
        ledger = server.SharedLedger(self.db)
        item = {"order_id": "a", "items": [{"price_cents": 200, "qty": 3}, {"price": "0.01"}]}
        cert = server.verify_action("purchase", item, ledger=ledger, max_spend_usd=6)
        self.assertIn("spend_limit_exceeded", cert.violations)
        self.assertFalse(self.db.exists())
        audit = Mock()
        audit.append.side_effect = OSError("unavailable")
        with self.assertRaises(OSError):
            server.verify_action("purchase", item, ledger=ledger, audit_ledger=audit)
        self.assertEqual(self.balance(), (0, 0))
        self.assertTrue(server.verify_action("purchase", item, ledger=ledger).allowed)
        self.assertEqual(self.balance(), (Fraction("6.01"), 1))

    def test_microdollar_remainder_and_order_survive_forced_exit(self):
        rows = restart(self.db, [{"order_id": "r", "usd_micros": 99_999_999, "nonce": "first"},
                                 {"order_id": "r", "price": 0.000001, "nonce": "second"}])
        self.assertEqual([status for status, _ in rows], ["allow", "replay_detected"])
        with client(self.db) as (send, _):
            self.assertEqual(measure(send, {"order_id": "end", "amount_cents": 1})[0],
                             "cumulative_budget_exceeded")
            self.assertEqual(measure(send, {"order_id": "end", "usd_micros": 1})[0], "allow")
            self.assertEqual(measure(send, {"amount": "1e-30"})[0], "cumulative_budget_exceeded")
        self.assertEqual(self.balance(), (100, 2))

    def test_four_processes_share_budget_and_replay_across_unit_changes(self):
        charges = [{"amount_cents": 4000}, {"usd_micros": 40_000_000},
                   {"price_usd": "10", "quantity": 4}, {"items": [{"price": 21}, {"amount": 19}]}]
        for same in (True, False):
            db = self.db.with_name(f"{same}.db")
            payloads = [dict(p, order_id="x" if same else str(i), nonce=f"n{i}")
                        for i, p in enumerate(charges)]
            result = [status for status, _ in concurrent(db, payloads)]
            expected = (["allow"] + ["replay_detected"] * 3 if same else
                        ["allow"] * 2 + ["cumulative_budget_exceeded"] * 2)
            self.assertCountEqual(result, expected)
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT spent, tx_count FROM budget").fetchone(),
                                 ("40", 1) if same else ("80", 2))


if __name__ == "__main__":
    unittest.main()
