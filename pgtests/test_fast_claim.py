"""A recent signed reservation is a hint. Durable rows still govern every claim."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from threading import Barrier
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg
from psycopg import sql

from nomos_v2 import pgbatch
from nomos_v2.keys import sign
from nomos_v2.ledger import Denied, FIELDS
from nomos_v2.pgworker import PgWorker
from nomos_v2.postgres import MANIFEST, PgLedger, _envelope


@unittest.skipUnless(os.getenv("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class FastClaimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["NOMOS_TEST_DSN"]
        PgLedger.install(cls.dsn)

    def setUp(self):
        self.issuer, self.provider = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.orders = {str(i): dict(principal="user", carrier=f"fleet-{i}", amount=10+i)
                       for i in range(8)}
        self.policy = dict(budget=200, ttl=300, orders=self.orders)
        self.db = PgLedger.create(self.dsn, self.issuer.public_key(), self.provider.public_key(),
                                  **self.policy)
        self.addCleanup(self.db.close)
        self.lid = self.db.ledger_id
        self.hot = PgWorker(self.db, self.issuer.public_key(), self.provider)

    def cold(self):
        db = PgLedger(self.dsn, self.lid)
        self.addCleanup(db.close)
        return PgWorker(db, self.issuer.public_key(), self.provider)

    def reserve(self, *jobs):
        rows = self.db.reserve_many([("user", str(i)) for i in jobs], self.issuer)
        return [row["operation_id"] for row in rows]

    def check_grants(self, ids, grants):
        with self.db.transaction() as tx:
            rows = tx.execute("""SELECT * FROM nomos_pg.operations
                                 WHERE ledger_id=%s AND operation_id=ANY(%s)""",
                              (self.lid, ids)).fetchall()
        self.assertEqual(len(rows), len(ids))
        self.assertTrue(all(r["state"] == "CLAIMED" for r in rows))
        known = {r["operation_id"]: {f: r[f] for f in FIELDS} for r in rows}
        self.assertEqual(grants, [known[op] for op in ids])

    def trail(self, ids, expected):
        for op in ids:
            self.assertEqual([row["state"] for row in self.db.history(op)], expected)

    def test_entire_recent_manifest_claimed_once_in_caller_order(self):
        ids = self.reserve(3, 1, 2, 0)
        self.assertIsInstance(self.db._confirmed_group, tuple)
        with patch.object(pgbatch, "_verify_claims", wraps=pgbatch._verify_claims) as slow:
            grants = self.hot.claim_many(ids)
            slow.assert_not_called()
        self.check_grants(ids, grants)
        self.assertRaises(Denied, self.hot.claim_many, ids)
        self.trail(ids, ["RESERVED", "CLAIMED"])

    def test_subsets_multiple_manifests_and_reopened_pool_use_durable_rows(self):
        a, b = self.reserve(0, 1)
        c, d, e = self.reserve(2, 3, 4)
        with patch.object(pgbatch, "_verify_claims", wraps=pgbatch._verify_claims) as slow:
            for group in ([e, c], [d, b], [a]):
                self.check_grants(group, self.hot.claim_many(group))
            f, g = self.reserve(5, 6)
            self.check_grants([g, f], self.cold().claim_many([g, f]))
            self.assertEqual(slow.call_count, 4)
        self.trail([a, b, c, d, e, f, g], ["RESERVED", "CLAIMED"])

    def test_same_width_wrong_id_cannot_claim_neighbor(self):
        ids = self.reserve(0, 1, 2)
        self.assertRaises(Denied, self.hot.claim_many, ids[:2] + ["0"*32])
        self.assertRaises(Denied, self.hot.claim_many, [ids[0], ids[1], ids[1]])
        self.trail(ids, ["RESERVED"])
        self.check_grants(ids[::-1], self.hot.claim_many(ids[::-1]))

    def test_mismatched_hint_can_only_fall_back_to_real_terms_or_deny(self):
        ids = self.reserve(0, 1, 2)
        mid, issued, expires, rev, members, sig = self.db._confirmed_group
        changed = json.loads(members)
        changed[1]["cost_krw"] += 500
        self.db._confirmed_group = (mid, issued, expires, rev, json.dumps(changed), sig)
        try:
            grants = self.hot.claim_many(ids)
        except Denied:
            self.trail(ids, ["RESERVED"])
            grants = self.cold().claim_many(ids)
        self.check_grants(ids, grants)
        self.assertEqual([g["amount"] for g in grants], [10, 11, 12])

    def test_valid_hint_does_not_override_corrupt_or_replaced_manifest(self):
        ids = self.reserve(0, 1)
        hint = self.db._confirmed_group
        mid, issued, expires, rev, members, sig = hint
        altered = json.loads(members)
        altered[1]["fleet"] = "wrong-fleet"
        body = json.dumps(altered)
        replacement = sign(self.issuer, MANIFEST,
                           _envelope(self.lid, rev, issued, expires, mid, body))
        for data, signature in ((members, "0"*128), (body, sig), (body, replacement)):
            with self.db.transaction() as tx:
                tx.execute("""UPDATE nomos_pg.manifests SET members=%s, signature=%s
                              WHERE ledger_id=%s AND manifest_id=%s""",
                           (data, signature, self.lid, mid))
            self.db._confirmed_group = hint
            self.assertRaises(Denied, self.hot.claim_many, ids)
            self.trail(ids, ["RESERVED"])
        self.assertEqual(self.hot.count(), 0)

    def test_remote_revision_revokes_even_a_whole_cached_manifest(self):
        ids = self.reserve(0, 1)
        self.cold().ledger.revise(1, **self.policy)
        self.assertRaises(Denied, self.hot.run_many, ids)
        self.trail(ids, ["RESERVED", "REVOKED"])
        self.assertEqual(self.db.balances()["available"], self.policy["budget"])

    def test_expired_whole_cached_manifest_cannot_execute(self):
        with patch("nomos_v2.postgres.time.time", return_value=int(time.time())-298):
            ids = self.reserve(0, 1)
        time.sleep(2.05)
        self.assertRaises(Denied, self.hot.run_many, ids)
        self.assertEqual(self.db.balances()["held"], 0)
        self.trail(ids, ["RESERVED", "EXPIRED"])
        self.assertEqual(self.hot.count(), 0)

    def test_cold_verification_cannot_outlive_the_grant(self):
        with patch("nomos_v2.postgres.time.time", return_value=int(time.time())-297):
            ids = self.reserve(0, 1)
        verify = pgbatch._verify_claims

        def delayed(*args):
            verify(*args)
            time.sleep(3.05)

        with patch.object(pgbatch, "_verify_claims", side_effect=delayed) as check:
            self.assertRaisesRegex(Denied, "outside time window", self.cold().run_many, ids)
            check.assert_called_once()
        self.assertEqual(self.db.balances()["held"], 0)
        self.trail(ids, ["RESERVED", "EXPIRED"])
        self.assertEqual(self.hot.count(), 0)

    def test_cached_and_cold_workers_share_one_atomic_claim(self):
        ids = self.reserve(*range(8))
        peer = self.cold()
        gate = Barrier(2, timeout=10)

        def race(worker, group):
            gate.wait()
            try:
                return worker.run_many(group)
            except Denied:
                return None

        with ThreadPoolExecutor(2) as pool:
            hot = pool.submit(race, self.hot, ids)
            cold = pool.submit(race, peer, ids[::-1])
            results = [hot.result(timeout=20), cold.result(timeout=20)]
        self.assertCountEqual(results, [None, ["COMMITTED"]*8])
        self.trail(ids, ["RESERVED", "CLAIMED", "COMMITTED"])
        self.assertEqual(self.hot.count(), 8)
        self.assertEqual(self.db.balances()["committed"], sum(range(10, 18)))

    def test_commit_warning_keeps_claims_and_never_issues_receipts(self):
        ids = self.reserve(0, 1)
        # A deferred constraint trigger emits the warning at commit, after
        # SQL has already matched and updated the complete request group.
        fn = sql.Identifier("nomos_pg", "warn_" + self.lid)
        trigger = sql.Identifier("warn_" + self.lid)
        with self.db.transaction() as tx:
            tx.execute(sql.SQL("""CREATE FUNCTION {}() RETURNS trigger LANGUAGE plpgsql AS $$
                       BEGIN RAISE WARNING 'synthetic commit warning'; RETURN NEW; END $$""")
                       .format(fn))
            tx.execute(sql.SQL("""CREATE CONSTRAINT TRIGGER {} AFTER UPDATE ON nomos_pg.operations
                       DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
                       WHEN (NEW.ledger_id={} AND NEW.state='CLAIMED')
                       EXECUTE FUNCTION {}()""").format(trigger, sql.Literal(self.lid), fn))
        try:
            with self.assertRaisesRegex(psycopg.OperationalError, "uncertain commit"):
                self.hot.run_many(ids)
        finally:
            with self.db.transaction() as tx:
                tx.execute(sql.SQL("DROP TRIGGER {} ON nomos_pg.operations").format(trigger))
                tx.execute(sql.SQL("DROP FUNCTION {}()").format(fn))
        self.trail(ids, ["RESERVED", "CLAIMED"])
        self.assertEqual(self.db.balances()["held"], 21)
        self.assertEqual(self.hot.count(), 0)
        self.assertRaises(Denied, self.cold().claim_many, ids)
