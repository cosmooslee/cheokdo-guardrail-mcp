"""Offline tests for the optional human approval gate. No DB or provider."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from threading import Barrier
from types import SimpleNamespace
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.keys import public_id, sign
from nomos_v2.ledger import Denied
from nomos_v2.mandate import BoundedSpend, DELEGATION, Mandate, decide, digest


class Book:
    """Expose sealed metadata and observe forwarding. Never simulate settlement."""
    def __init__(self, issuer, provider):
        self._ledger, self._principal, self.scope = "b" * 32, "desk", "c" * 64
        self.rows = [dict(order_id=name, amount=amount, principal="desk", carrier="truck")
                     for name, amount in (("at", 50), ("below", 49), ("first", 51), ("other", 51))]
        engine = SimpleNamespace(_rows={self._ledger: self.rows}, _public=issuer, _verifier=provider)
        self._provider = SimpleNamespace(_frames=engine)
        self.calls = []

    def call(self, action, order_id=None):
        self.calls.append((action, order_id))
        return {"budget": 100} if action == "budget" else (action, order_id)


class MandateTests(unittest.TestCase):
    def setUp(self):
        self.authority, self.issuer, provider, self.reviewer = (
            Ed25519PrivateKey.generate() for _ in range(4))
        self.book = Book(self.issuer.public_key(), provider.public_key())
        self.offer = Mandate(authority=public_id(self.authority.public_key()),
                             issuer=public_id(self.issuer.public_key()),
                             provider=public_id(provider.public_key()),
                             reviewer=public_id(self.reviewer.public_key()),
                             approver="finance", principal="desk", scope=self.book.scope,
                             ledger_id=self.book._ledger, catalog=digest(self.book.rows),
                             budget=100, automatic_limit=50)
        self.gate = self.open_gate(self.offer)
        self.book.calls.clear()

    def open_gate(self, offer):
        proof = sign(self.authority, DELEGATION, asdict(offer))
        return BoundedSpend(self.book, offer, proof, self.authority.public_key())

    def test_automatic_limit_is_inclusive_and_missing_approval_never_forwards(self):
        for job in ("below", "at"):
            self.assertRaises(Denied, self.gate.request, job)
            self.assertEqual(self.gate.call("execute", job), ("execute", job))
        for job in ("first", "other", "unknown", "", None, {}):
            self.assertRaises(Denied, self.gate.call, "execute", job)
        self.assertEqual(self.book.calls, [("execute", "below"), ("execute", "at")])

    def test_only_original_actions_reach_the_book_without_approval(self):
        for action in ("approve", "register", "refuse", "refund", "execute_order", None):
            self.assertRaises(Denied, self.gate.call, action, "first")
        self.assertEqual(self.gate.call("budget"), {"budget": 100})
        for action in ("status", "reconcile"):
            self.assertEqual(self.gate.call(action, "first"), (action, "first"))
        self.assertEqual(self.book.calls, [("budget", None), ("status", "first"), ("reconcile", "first")])

    def test_approval_preserves_idempotency_key_and_restart_begins_locked(self):
        request = self.gate.request("first")
        self.assertEqual(request, self.gate.request("first"))
        record = decide(self.reviewer, request, "approve")
        for _ in range(2):
            self.gate.register("first", record)
            self.gate.call("execute", "first")
        self.assertRaises(Denied, self.gate.call, "execute", "other")
        self.assertEqual(self.book.calls, [("execute", "first")] * 2)
        fresh = self.open_gate(self.offer)
        self.assertRaises(Denied, fresh.call, "execute", "first")
        fresh.register("first", record)
        self.assertEqual(fresh.call("execute", "first"), ("execute", "first"))

    def test_decisions_are_mutually_exclusive_in_either_order(self):
        for job, first, second in (("first", "approve", "refuse"), ("other", "refuse", "approve")):
            request = self.gate.request(job)
            choice = decide(self.reviewer, request, first)
            self.gate.register(job, choice)
            self.assertRaises(Denied, self.gate.register, job, decide(self.reviewer, request, second))
            self.gate.register(job, choice)
        self.assertRaises(Denied, self.gate.call, "execute", "other")
        self.gate.call("execute", "first")
        self.assertEqual(self.book.calls, [("execute", "first")])

    def test_conflicting_concurrent_reviews_produce_one_stable_decision(self):
        request = self.gate.request("first")
        wait = Barrier(2)

        def submit(decision):
            record = decide(self.reviewer, request, decision)
            wait.wait(timeout=5)
            try:
                self.gate.register("first", record)
                return decision
            except Denied:
                return None

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(submit, ["approve", "refuse"]))
        self.assertEqual(results.count(None), 1)
        if "approve" in results:
            self.assertEqual(self.gate.call("execute", "first"), ("execute", "first"))
        else:
            self.assertRaises(Denied, self.gate.call, "execute", "first")
            self.assertFalse(self.book.calls)

    def test_signature_cannot_move_to_different_actor_order_amount_or_mandate(self):
        request = self.gate.request("first")
        record = decide(self.reviewer, request, "approve")
        for field, value in (("approver", "other"), ("principal", "other"), ("amount", 52),
                             ("currency", "USD"), ("carrier", "other"), ("order_id", "other"),
                             ("mandate", "0" * 64)):
            with self.subTest(field=field):
                altered = dict(request, **{field: value})
                self.assertRaises(Denied, self.gate.register, "first", dict(record, request=altered))
                self.assertRaises(Denied, self.gate.register, "first", decide(self.reviewer, altered, "approve"))
        self.assertRaises(Denied, self.gate.register, "other", record)
        self.assertRaises(Denied, self.gate.call, "execute", "first")
        self.assertFalse(self.book.calls)
        changed = self.open_gate(replace(self.offer, automatic_limit=49))
        self.assertRaises(Denied, changed.register, "first", record)

    def test_unauthorized_reviewers_and_malformed_records_cannot_unlock(self):
        request = self.gate.request("first")
        record = decide(self.reviewer, request, "refuse")
        for bad in (None, {}, dict(record, extra=1), dict(record, decision="approve"),
                    dict(record, signature="00" * 64), decide(self.issuer, request, "approve"),
                    decide(self.authority, request, "approve")):
            self.assertRaises(Denied, self.gate.register, "first", bad)
        self.assertRaises(Denied, decide, self.reviewer, request, "pending")
        self.assertRaises(Denied, self.gate.call, "execute", "first")
        self.assertFalse(self.book.calls)

    def test_wrong_book_and_misbound_but_authentic_delegations_are_refused(self):
        other = public_id(Ed25519PrivateKey.generate().public_key())
        for change in (dict(scope="d" * 64), dict(scope=123), dict(ledger_id="a" * 32),
                       dict(principal="other"),
                       dict(catalog="f" * 64), dict(issuer=other), dict(provider=other),
                       dict(reviewer=self.offer.issuer), dict(issuer=self.offer.authority),
                       dict(reviewer=self.offer.provider), dict(currency="USD"), dict(budget=101),
                       dict(automatic_limit=-1), dict(automatic_limit=101)):
            with self.subTest(change=change):
                self.assertRaises(Denied, self.open_gate, replace(self.offer, **change))

    def test_invalid_catalog_is_rejected_even_with_a_matching_signature(self):
        rows = list(self.book.rows)
        for invalid in ([], rows[::-1], [rows[0], rows[0]],
                        [dict(rows[0], amount=True)], [dict(rows[0], amount=50.0)],
                        [dict(rows[0], amount=0)], [dict(rows[0], principal="other")]):
            self.book.rows[:] = invalid
            offer = replace(self.offer, catalog=digest(invalid))
            self.assertRaises(Denied, self.open_gate, offer)
        self.assertFalse(self.book.calls)

    def test_only_the_pinned_authority_can_delegate_unchanged_terms(self):
        authority = self.authority.public_key()
        proof = sign(self.authority, DELEGATION, asdict(self.offer))
        self.assertRaises(Denied, BoundedSpend, self.book, self.offer, proof, self.issuer.public_key())
        self.assertRaises(Denied, BoundedSpend, self.book, replace(self.offer, automatic_limit=51),
                          proof, authority)
        forged = sign(self.issuer, DELEGATION, asdict(self.offer))
        self.assertRaises(Denied, BoundedSpend, self.book, self.offer, forged, authority)
        self.book.rows[0]["amount"] = 49
        self.assertRaises(Denied, self.open_gate, self.offer)
        self.assertFalse(self.book.calls)
