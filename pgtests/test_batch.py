"""P2-E invariants on a disposable PostgreSQL database."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from threading import Barrier
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.keys import sign
from nomos_v2.ledger import Denied, FIELDS
from nomos_v2.pgproof import DOMAIN, PREFIX, verify_receipt
from nomos_v2.pgworker import PgWorker
from nomos_v2.postgres import MANIFEST, PgLedger, _envelope


@unittest.skipUnless(os.getenv("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class BatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["NOMOS_TEST_DSN"]
        PgLedger.install(cls.dsn)

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key()
        self.provider = Ed25519PrivateKey.generate()
        self.orders = {str(i): dict(principal="actor", carrier=f"truck-{i}", amount=i+1)
                       for i in range(129)}
        self.budget = sum(order["amount"] for order in self.orders.values())
        self.db = self.open()
        self.lid = self.db.ledger_id
        self.worker = PgWorker(self.db, self.public, self.provider)

    def open(self, lid=None):
        if lid is None:
            db = PgLedger.create(self.dsn, self.public, self.provider.public_key(),
                                 budget=self.budget, ttl=300, orders=self.orders)
        else:
            db = PgLedger(self.dsn, lid)
        self.addCleanup(db.close)
        return db

    def reserve(self, *jobs, db=None):
        rows = (db or self.db).reserve_many([("actor", str(i)) for i in jobs], self.key)
        return [row["operation_id"] for row in rows]

    def states(self, *expected):
        by_job = {int(row["order_id"]): row["state"] for row in self.db.snapshot()["operations"]}
        self.assertEqual(by_job, dict(enumerate(expected)))
        held = sum(i+1 for i, s in enumerate(expected) if s in ("RESERVED", "CLAIMED", "UNKNOWN"))
        spent = sum(i+1 for i, s in enumerate(expected) if s == "COMMITTED")
        self.assertEqual(self.db.balances(), dict(budget=self.budget, held=held, committed=spent,
                                                  available=self.budget-held-spent))

    def tickets(self):
        with self.db.transaction() as tx:
            rows = tx.execute("""SELECT operation_id, result, signature FROM nomos_pg.tickets
                                 WHERE ledger_id=%s""", (self.lid,)).fetchall()
        return {r["operation_id"]: (r["result"], r["signature"]) for r in rows}

    def race(self, first, second):
        peer = PgWorker(self.open(self.lid), self.public, self.provider)
        gate = Barrier(2, timeout=10)

        def invoke(fn, worker):
            gate.wait()
            try:
                return fn(worker)
            except Denied:
                return "DENIED"

        with ThreadPoolExecutor(2) as pool:
            left = pool.submit(invoke, first, self.worker)
            right = pool.submit(invoke, second, peer)
            return left.result(timeout=20), right.result(timeout=20)

    def test_input_limits_and_singletons(self):
        ids = self.reserve(*range(128)) + self.reserve(128)
        for bad in ([], ids, [ids[0], ids[0]], [ids[0], None], [ids[0], "A"*32],
                    [ids[0], "1"*31], [ids[0], "0"*32], [ids[0], []], ids[0]):
            for fn in (self.worker.claim_many, self.worker.run_many, self.worker.reconcile_many):
                self.assertRaises((Denied, ValueError), fn, bad)
        self.states(*(["RESERVED"] * 129))
        self.assertEqual(self.worker.run_many(ids[:128]), ["COMMITTED"] * 128)
        self.assertEqual(self.worker.run_many(ids[128:]), ["COMMITTED"])
        self.assertEqual(self.worker.count(), 129)
        self.states(*(["COMMITTED"] * 129))

    def test_each_worker_phase_has_a_separate_commit_boundary(self):
        # Count distinct writer transactions from persisted tuples. This does
        # not count read-only transactions, network trips or physical fsyncs.
        def writers(db):
            with db.transaction() as tx:
                rows = tx.execute("""
                    SELECT state AS phase, xmin::text AS writer, operation_id
                    FROM nomos_pg.events WHERE ledger_id=%s AND state IN ('CLAIMED','COMMITTED')
                    UNION ALL SELECT 'TICKET', xmin::text, operation_id FROM nomos_pg.tickets
                    WHERE ledger_id=%s
                """, (db.ledger_id, db.ledger_id)).fetchall()
            self.assertEqual(len(rows), 300)
            phases = {}
            for row in rows:
                phases.setdefault(row["phase"], set()).add(row["writer"])
            self.assertEqual(set(phases), {"CLAIMED", "TICKET", "COMMITTED"})
            self.assertEqual(len(set.union(*phases.values())), sum(map(len, phases.values())))
            return {name: len(ids) for name, ids in phases.items()}

        other = self.open()
        scalar = PgWorker(other, self.public, self.provider)
        for op in self.reserve(*range(100), db=other):
            self.assertEqual(scalar.run(op), "COMMITTED")
        self.assertEqual(self.worker.run_many(self.reserve(*range(100))), ["COMMITTED"] * 100)
        self.assertEqual(writers(other), dict(CLAIMED=100, TICKET=100, COMMITTED=100))
        self.assertEqual(writers(self.db), dict(CLAIMED=1, TICKET=1, COMMITTED=1))
        self.assertEqual(other.balances(), self.db.balances())

    def test_single_invalid_member_aborts_whole_claim(self):
        a, b = self.reserve(0, 1)
        other = self.open()
        foreign = self.reserve(1, db=other)[0]
        self.assertRaises(Denied, self.worker.run_many, [a, foreign])
        self.states("RESERVED", "RESERVED")
        self.assertEqual(self.worker.run(b), "COMMITTED")
        self.assertRaises(Denied, self.worker.run_many, [a, b])
        self.states("RESERVED", "COMMITTED")
        self.assertEqual(list(self.tickets()), [b])

    def test_revocation_and_live_catalog_change_block_claim(self):
        ids = self.reserve(0, 1)
        with self.db.transaction() as tx:
            tx.execute("UPDATE nomos_pg.orders SET amount=10 WHERE ledger_id=%s AND order_id='1'",
                       (self.lid,))
        self.assertRaises(Denied, self.worker.claim_many, ids)
        self.states("RESERVED", "RESERVED")
        self.db.revise(1, budget=self.budget, ttl=300, orders=self.orders)
        self.assertRaises(Denied, self.worker.claim_many, ids)
        self.states("REVOKED", "REVOKED")

    def test_expired_member_cannot_consume_its_neighbor(self):
        # Stagger issuance under the same policy to expire just one reservation.
        live = self.reserve(0)[0]
        with patch("nomos_v2.postgres.time.time", return_value=int(time.time())-298):
            old = self.reserve(1)[0]
        time.sleep(2.05)
        self.assertRaises(Denied, self.worker.claim_many, [live, old])
        self.states("RESERVED", "EXPIRED")
        self.assertEqual(self.worker.run(live), "COMMITTED")

    def test_manifest_signature_and_exact_signed_membership_required(self):
        ids = self.reserve(0, 1)
        with self.db.transaction() as tx:
            row = tx.execute("""SELECT o.*, m.members FROM nomos_pg.operations o
                                JOIN nomos_pg.manifests m USING(ledger_id,manifest_id)
                                WHERE ledger_id=%s AND order_id='1'""", (self.lid,)).fetchone()
            tx.execute("UPDATE nomos_pg.manifests SET signature=%s WHERE ledger_id=%s",
                       ("0"*128, self.lid))
        self.assertRaises(Denied, self.worker.claim_many, ids)
        self.states("RESERVED", "RESERVED")
        # Even a validly signed group cannot authorize an operation omitted
        # from it. Checking the signature once must still verify every member.
        members = json.dumps([m for m in json.loads(row["members"]) if m["job"] == "0"])
        body = _envelope(self.lid, row["revision"], row["issued_at"], row["expires_at"],
                         row["manifest_id"], members)
        with self.db.transaction() as tx:
            tx.execute("UPDATE nomos_pg.manifests SET members=%s, signature=%s WHERE ledger_id=%s",
                       (members, sign(self.key, MANIFEST, body), self.lid))
        self.assertRaises(Denied, self.worker.run_many, ids)
        self.states("RESERVED", "RESERVED")
        self.assertFalse(self.tickets())

    def test_bad_grant_aborts_receipts_even_for_valid_neighbors(self):
        ids = self.reserve(0, 1)
        a, b = self.worker.claim_many(ids)
        self.assertEqual(set(a), set(FIELDS))
        for bad in (a, dict(b, ledger_id=self.open().ledger_id), dict(b, amount=3),
                    dict(b, amount=2.0), dict(b, revision=True),
                    dict(b, order_id="2"), dict(b, extra="field"), dict(b, revision=2)):
            self.assertRaises((Denied, ValueError), self.worker.record_many, [a, bad])
            self.assertFalse(self.tickets())
        self.states("CLAIMED", "CLAIMED")

    def test_cached_receipt_membership_preserves_integer_types(self):
        grants = self.worker.claim_many(self.reserve(0, 1))
        receipt = self.worker.record_many(grants)[0]
        cache = {}
        with self.db.transaction() as tx:
            def matches(grant):
                return verify_receipt(tx, self.provider.public_key(), grant, receipt["result"],
                                      receipt["signature"], cache)
            self.assertTrue(matches(grants[0]))
            for alias in (True, 1.0, "1"):
                self.assertFalse(matches(dict(grants[0], amount=alias)))
            self.assertTrue(matches(grants[0]))

    def test_correctly_signed_group_with_noninteger_cost_is_invalid(self):
        ids = self.reserve(0, 1)
        grants = self.worker.claim_many(ids)
        self.worker.record_many(grants)
        for alias in (True, 1.0):
            members = [[g[k] for k in FIELDS] for g in grants]
            members[0][FIELDS.index("amount")] = alias
            data = json.dumps(members, separators=(",", ":"))
            body = dict(ledger_id=self.lid, result="COMMITTED", members=data)
            signature = PREFIX + sign(self.provider, DOMAIN, body)
            with self.db.transaction() as tx:
                tx.execute("""INSERT INTO nomos_pg.receipt_sets (ledger_id,signature,members)
                              VALUES (%s,%s,%s)""", (self.lid, signature, data))
                tx.execute("UPDATE nomos_pg.tickets SET signature=%s WHERE ledger_id=%s",
                           (signature, self.lid))
            self.assertRaises(Denied, self.worker.reconcile, ids[0])
            self.assertRaises(Denied, self.worker.reconcile_many, ids[::-1])
            self.states("CLAIMED", "CLAIMED")

    def test_missing_or_forged_evidence_never_partially_settles(self):
        ids = self.reserve(0, 1)
        a, b = self.worker.claim_many(ids)
        self.worker.record(a)
        self.assertRaises(Denied, self.worker.reconcile_many, ids)
        self.states("CLAIMED", "CLAIMED")
        self.worker.record(b)
        with self.db.transaction() as tx:
            tx.execute("""UPDATE nomos_pg.tickets SET signature=%s
                          WHERE ledger_id=%s AND operation_id=%s""", ("0"*128, self.lid, ids[1]))
        self.assertRaises(Denied, self.worker.reconcile_many, ids)
        self.states("CLAIMED", "CLAIMED")

    def test_persisted_batch_receipt_corruption_rejected_on_both_paths(self):
        ids = self.reserve(0, 1)
        self.worker.record_many(self.worker.claim_many(ids))
        with self.db.transaction() as tx:
            tx.execute("""UPDATE nomos_pg.tickets SET signature=%s
                          WHERE ledger_id=%s AND operation_id=%s""", ("f"*128, self.lid, ids[1]))
        self.assertRaises(Denied, self.worker.reconcile, ids[1])
        self.assertRaises(Denied, self.worker.reconcile_many, ids)
        self.states("CLAIMED", "CLAIMED")

    def test_valid_other_receipt_set_does_not_authorize_its_nonmembers(self):
        ids = self.reserve(0, 1, 2, 3)
        grants = self.worker.claim_many(ids)
        first = self.worker.record_many(grants[:2])
        self.worker.record_many(grants[2:])
        # Simulate a storage mix-up. The signature is real, but it covers
        # orders 0 and 1 only. Warm the proof cache with a real member first.
        with self.db.transaction() as tx:
            tx.execute("""UPDATE nomos_pg.tickets SET signature=%s
                          WHERE ledger_id=%s AND operation_id=%s""",
                       (first[0]["signature"], self.lid, ids[2]))
        self.assertRaises(Denied, self.worker.reconcile_many, [ids[0], ids[2]])
        self.assertRaises(Denied, self.worker.reconcile, ids[2])
        self.states("CLAIMED", "CLAIMED", "CLAIMED", "CLAIMED")

    def test_mixed_outcomes_order_and_partial_recovery_across_restarts(self):
        a, b = self.reserve(0, 1)
        c, d = self.reserve(2, 3)
        ids = [d, a, c, b]
        grants = self.worker.claim_many(ids)
        self.assertEqual([g["operation_id"] for g in grants], ids)
        self.assertEqual([g["amount"] for g in grants], [4, 1, 3, 2])
        refusal = self.worker.record(grants[1], reject=True)
        prior = self.worker.record(grants[2])
        replies = self.worker.record_many(grants)
        self.assertEqual(replies[1:3], [refusal, prior])
        self.assertEqual([r["result"] for r in replies],
                         ["COMMITTED", "REJECTED", "COMMITTED", "COMMITTED"])
        before = self.tickets()
        self.db.unknown(d)
        self.states("CLAIMED", "CLAIMED", "CLAIMED", "UNKNOWN")
        peer = PgWorker(self.open(self.lid), self.public, self.provider)
        self.assertEqual(peer.reconcile(d), "COMMITTED")
        self.assertEqual(peer.record(grants[0]), replies[0])
        self.assertEqual(peer.reconcile_many([a, c, d]), ["REJECTED", "COMMITTED", "COMMITTED"])
        self.assertEqual(peer.reconcile_many(ids), [r["result"] for r in replies])
        self.assertEqual(peer.record_many(grants[::-1]), replies[::-1])
        self.assertEqual(self.tickets(), before)
        # No signed COMMITTED group can include the refused order, even if
        # the unique ticket constraint prevented a second receipt for it.
        with self.db.transaction() as tx:
            sets = tx.execute("SELECT members FROM nomos_pg.receipt_sets WHERE ledger_id=%s",
                              (self.lid,)).fetchall()
        self.assertTrue(sets)
        for proof in sets:
            self.assertNotIn([grants[1][k] for k in FIELDS], json.loads(proof["members"]))
        self.states("REJECTED", "COMMITTED", "COMMITTED", "COMMITTED")
        self.assertEqual(self.worker.count(), 3)
        for op in ids:
            trail = [row["state"] for row in self.db.history(op)]
            expected = ["RESERVED", "CLAIMED"] + (["UNKNOWN"] if op == d else [])
            self.assertEqual(trail, expected + ["REJECTED" if op == a else "COMMITTED"])

    def test_unknown_hold_requires_authoritative_evidence(self):
        ids = self.reserve(0, 1)
        grants = self.worker.claim_many(ids)
        for op in ids:
            self.db.unknown(op)
        self.assertRaises(Denied, self.worker.run_many, ids)
        self.assertRaises(Denied, self.worker.reconcile_many, ids)
        self.states("UNKNOWN", "UNKNOWN")
        self.assertEqual(self.worker.refuse_if_absent(ids[1]), "REJECTED")
        self.worker.record_many(grants)
        self.assertEqual(self.worker.reconcile_many(ids), ["COMMITTED", "REJECTED"])
        self.states("COMMITTED", "REJECTED")

    def test_provider_timeout_keeps_every_hold_until_recovery(self):
        absent = self.reserve(0, 1)
        recorded = self.reserve(2, 3)
        with patch.object(self.worker, "record_many", side_effect=TimeoutError):
            self.assertRaises(TimeoutError, self.worker.run_many, absent)
        self.assertFalse(self.tickets())
        record = self.worker.record_many

        def lose_response(grants):
            record(grants)
            raise ConnectionError("receipt acknowledgment lost")

        with patch.object(self.worker, "record_many", side_effect=lose_response):
            self.assertRaises(ConnectionError, self.worker.run_many, recorded)
        self.assertEqual(set(self.tickets()), set(recorded))
        self.assertRaises(Denied, self.worker.run_many, absent + recorded)
        self.assertRaises(Denied, self.worker.reconcile_many, recorded + absent)
        self.states("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN")
        self.assertEqual(self.worker.reconcile_many(recorded), ["COMMITTED"] * 2)
        for op in absent:
            self.assertEqual(self.worker.refuse_if_absent(op), "REJECTED")
        self.states("REJECTED", "REJECTED", "COMMITTED", "COMMITTED")

    def test_overlapping_claims_have_one_winner_and_no_partial_loser(self):
        a, b, c = self.reserve(0, 1, 2)
        first, second = self.race(lambda w: w.run_many([a, b]), lambda w: w.run_many([c, b]))
        won = ["COMMITTED", "COMMITTED"]
        self.assertIn((first, second), [(won, "DENIED"), ("DENIED", won)])
        loser = c if first == won else a
        self.assertEqual([x["state"] for x in self.db.history(loser)], ["RESERVED"])
        self.assertEqual(self.worker.run(loser), "COMMITTED")
        self.states("COMMITTED", "COMMITTED", "COMMITTED")
        self.assertEqual(self.worker.count(), 3)

    def test_batch_delivery_racing_scalar_refusal_has_one_durable_winner(self):
        ids = self.reserve(0, 1, 2)
        grants = self.worker.claim_many(ids)
        evidence, outcome = self.race(lambda w: w.record_many(grants),
                                      lambda w: w.refuse_if_absent(ids[1]))
        self.assertIn(outcome, {"COMMITTED", "REJECTED"})
        if evidence == "DENIED":
            # The fence arrived after the batch read but before it inserted.
            # Its entire transaction must have rolled back. Retry with the
            # original claims, never a new claim or a replacement order.
            self.assertEqual(outcome, "REJECTED")
            self.assertEqual(set(self.tickets()), {ids[1]})
            self.states("CLAIMED", "REJECTED", "CLAIMED")
            evidence = self.worker.record_many(grants)
        self.assertEqual([r["result"] for r in evidence], ["COMMITTED", outcome, "COMMITTED"])
        self.assertEqual(self.worker.reconcile_many(ids[::-1]), ["COMMITTED", outcome, "COMMITTED"])
        self.assertEqual(self.worker.reconcile(ids[1]), outcome)
        self.assertEqual(len(self.tickets()), 3)
        self.states("COMMITTED", outcome, "COMMITTED")

    def test_fast_settlement_checks_actual_ticket_and_receipt_set(self):
        # An altered ticket must abort even the optimized full-set SQL path.
        ids = self.reserve(0, 1)
        record = self.worker.record_many

        def corrupt(grants):
            replies = record(grants)
            with self.db.transaction() as tx:
                tx.execute("""UPDATE nomos_pg.tickets SET envelope=jsonb_set(
                          envelope,'{amount}','1.0'::jsonb) WHERE ledger_id=%s AND operation_id=%s""",
                           (self.lid, ids[0]))
            return replies

        with patch.object(self.worker, "record_many", side_effect=corrupt):
            self.assertRaises(Denied, self.worker.run_many, ids)
        self.assertRaises(Denied, self.worker.reconcile_many, ids)
        self.assertRaises(Denied, self.worker.reconcile, ids[0])
        self.states("UNKNOWN", "UNKNOWN")
        self.assertEqual(self.worker.count(), 2)

    def test_lost_settlement_reply_reconciles_without_recharge(self):
        ids = self.reserve(0, 1)
        commit = self.worker._commit_group

        def lose_reply(phase, *args):
            answer = commit(phase, *args)
            if phase == "settle":
                self.assertTrue(answer)
                raise ConnectionError("lost settlement ack")
            return answer

        with patch.object(self.worker, "_commit_group", side_effect=lose_reply):
            self.assertRaises(ConnectionError, self.worker.run_many, ids)
        self.assertRaises(Denied, self.worker.run_many, ids)
        self.assertEqual(self.worker.reconcile_many(ids), ["COMMITTED"] * 2)
        self.states("COMMITTED", "COMMITTED")
        for op in ids:
            self.assertEqual([x["state"] for x in self.db.history(op)],
                             ["RESERVED", "CLAIMED", "COMMITTED"])

    def test_scalar_and_batch_reject_ambiguous_signed_prices(self):
        ids = self.reserve(0, 1)
        for bad in (True, 1.0):
            with self.db.transaction() as tx:
                row = tx.execute("""SELECT o.*,m.members FROM nomos_pg.operations o
                                JOIN nomos_pg.manifests m USING(ledger_id,manifest_id)
                                WHERE ledger_id=%s AND order_id='0'""", (self.lid,)).fetchone()
                proposals = json.loads(row["members"])
                proposals[0]["cost_krw"] = bad
                body = _envelope(self.lid, row["revision"], row["issued_at"], row["expires_at"],
                                 row["manifest_id"], json.dumps(proposals))
                tx.execute("""UPDATE nomos_pg.manifests SET members=%s, signature=%s
                               WHERE ledger_id=%s""", (body["members"], sign(self.key, MANIFEST, body),
                                                       self.lid))
            self.assertRaises(Denied, self.worker.run, ids[0])
            self.assertRaises(Denied, self.worker.run_many, ids)
            self.states("RESERVED", "RESERVED")
