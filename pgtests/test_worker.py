"""Integration tests against an isolated, disposable PostgreSQL database."""
import os
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.ledger import Denied
from nomos_v2.pgworker import PgWorker
from nomos_v2.postgres import PgLedger


@unittest.skipUnless(os.getenv("NOMOS_TEST_DSN"), "requires isolated test PostgreSQL")
class TestPgWorker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["NOMOS_TEST_DSN"]
        PgLedger.install(cls.dsn)

    def setUp(self):
        self.issuer = Ed25519PrivateKey.generate()
        self.public = self.issuer.public_key()
        self.provider = Ed25519PrivateKey.generate()
        self.ledger, self.worker = self.provision()

    def provision(self):
        orders = {name: dict(carrier="fleet", principal="agent", amount=50)
                  for name in ("a", "b")}
        ledger = PgLedger.create(self.dsn, self.public, self.provider.public_key(),
                                 budget=100, ttl=300, orders=orders)
        self.addCleanup(ledger.close)
        return ledger, PgWorker(ledger, self.public, self.provider)

    def reserve(self, order="a"):
        return self.ledger.reserve("agent", order, self.issuer)["operation_id"]

    def check_totals(self, held=0, committed=0):
        self.assertEqual(self.ledger.balances(), dict(
            budget=100, held=held, committed=committed, available=100-held-committed))

    def test_malformed_scalar_inputs_cannot_decide_a_claim(self):
        op = self.reserve()
        grant = self.ledger.claim(op, self.public)
        for invalid in (dict(grant, amount=50.0), dict(grant, revision=True)):
            self.assertRaises(Denied, self.worker.record, invalid)
        self.assertRaises(Denied, self.worker.record, grant, reject="false")
        self.check_totals(held=50)
        self.assertEqual(self.worker.record(grant)["result"], "COMMITTED")
        self.assertEqual(self.worker.reconcile(op), "COMMITTED")
        self.check_totals(committed=50)

    def test_receipt_scope_and_charge_once(self):
        a, b = self.reserve(), self.reserve("b")
        ga = self.ledger.claim(a, self.public)
        self.ledger.claim(b, self.public)
        with self.assertRaises(Denied):
            self.worker.record(dict(ga, amount=51))
        self.assertEqual(self.worker.count(), 0)
        evidence = self.worker.record(ga)
        for op, key, receipt in [(b, self.provider, evidence), (a, self.issuer, evidence),
                                 (a, self.provider, dict(evidence, result="REJECTED"))]:
            with self.assertRaises(Denied):
                self.ledger.settle(op, key.public_key(), receipt)
        self.check_totals(held=100)
        self.assertEqual(self.worker.refuse_if_absent(a), "COMMITTED")
        self.assertEqual(self.worker.reconcile(a), "COMMITTED")
        self.assertEqual(self.worker.record(ga), evidence)
        self.assertEqual(self.worker.count(), 1)
        self.check_totals(held=50, committed=50)

    def test_provider_identity_and_ledger_isolation(self):
        wrong = Ed25519PrivateKey.generate()
        self.assertRaises(Denied, PgWorker, self.ledger, wrong.public_key(), self.provider)
        self.assertRaises(Denied, PgWorker, self.ledger, self.public, wrong)
        other, peer = self.provision()  # identical keys, order and carrier
        op = self.reserve()
        grant = self.ledger.claim(op, self.public)
        self.assertRaises(Denied, peer.record, grant)
        self.assertRaises(Denied, peer.record, dict(grant, ledger_id=other.ledger_id))
        self.assertEqual(self.worker.record(grant)["result"], "COMMITTED")
        self.assertRaises(Denied, peer.reconcile, op)
        self.assertEqual(peer.count(), 0)
        self.assertEqual(peer.run(other.reserve("agent", "a", self.issuer)["operation_id"]),
                         "COMMITTED")
        self.assertEqual(peer.count(), 1)
        self.assertEqual(self.worker.count(), 1)
        self.check_totals(held=50)

    def test_timeout_alone_never_releases_funds(self):
        op = self.reserve()
        self.assertRaises(Denied, self.worker.refuse_if_absent, op)
        with patch.object(self.worker, "record", side_effect=TimeoutError):
            self.assertRaises(TimeoutError, self.worker.run, op)
        self.assertEqual(self.ledger.status("agent", "a")["state"], "UNKNOWN")
        self.assertRaises(Denied, self.worker.run, op)
        self.assertRaises(Denied, self.worker.reconcile, op)
        self.check_totals(held=50)
        self.assertEqual(self.worker.refuse_if_absent(op), "REJECTED")
        self.assertEqual(self.worker.reconcile(op), "REJECTED")
        self.assertEqual(self.worker.count(), 0)
        self.check_totals()

    def test_response_lost_after_ticket_commit(self):
        op = self.reserve()
        with patch.object(self.ledger, "settle", side_effect=ConnectionError):
            self.assertRaises(ConnectionError, self.worker.run, op)
        self.assertEqual(self.worker.count(), 1)
        self.assertRaises(Denied, self.worker.run, op)
        self.check_totals(held=50)
        self.assertEqual(self.worker.reconcile(op), "COMMITTED")
        self.check_totals(committed=50)

    def test_late_delivery_cannot_override_provider_refusal(self):
        op = self.reserve()
        grant = self.ledger.claim(op, self.public)
        self.assertEqual(self.worker.refuse_if_absent(op), "REJECTED")
        self.assertEqual(self.worker.record(grant)["result"], "REJECTED")
        self.assertEqual(self.worker.count(), 0)
        self.check_totals()

    def test_delivery_and_operator_fence_on_separate_connections(self):
        op = self.reserve()
        grant = self.ledger.claim(op, self.public)
        second = PgLedger(self.dsn, self.ledger.ledger_id)
        self.addCleanup(second.close)
        peer = PgWorker(second, self.public, self.provider)
        gate = threading.Barrier(2, timeout=10)

        def deliver():
            gate.wait()
            return self.worker.record(grant)["result"]

        def fence():
            gate.wait()
            return peer.refuse_if_absent(op)

        with ThreadPoolExecutor(2) as pool:
            a, b = pool.submit(deliver), pool.submit(fence)
            outcome = a.result(timeout=15)
            self.assertEqual(outcome, b.result(timeout=15))
        self.assertIn(outcome, ("COMMITTED", "REJECTED"))
        self.assertEqual(self.worker.reconcile(op), outcome)
        self.assertEqual(self.worker.record(grant)["result"], outcome)
        self.assertEqual(self.worker.count(), int(outcome == "COMMITTED"))
        self.check_totals(committed=50 if outcome == "COMMITTED" else 0)
