"""Regression coverage on a disposable standalone PostgreSQL 16 instance."""
import os
import unittest
from unittest.mock import patch

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.ledger import Denied
from nomos_v2.postgres import PgLedger, _confirmed


@unittest.skipUnless(os.environ.get("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class LedgerHA(unittest.TestCase):
    def setUp(self):
        self.dsn = os.environ["NOMOS_TEST_DSN"]
        PgLedger.install(self.dsn)
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key()
        self.provider = Ed25519PrivateKey.generate().public_key()
        self.orders = {str(i): dict(principal=f"actor-{i%2}", carrier="demo", amount=1)
                       for i in range(128)}
        self.policy = dict(budget=128, ttl=600, orders=self.orders)
        self.ledger = PgLedger.create(self.dsn, self.public, self.provider, **self.policy)
        self.addCleanup(self.ledger.close)

    def test_missing_sync_cannot_silently_fall_back(self):
        with psycopg.connect(self.dsn) as db:
            if db.execute("SHOW synchronous_standby_names").fetchone()[0]:
                # In an HA lab the outage is tested by benchmarks.pg_failover.
                self.assertTrue(db.execute("SELECT nomos_pg.require_sync('ledger')").fetchone())
                return
        offline = psycopg.errors.ObjectNotInPrerequisiteState
        with self.assertRaises(offline):
            PgLedger.install(self.dsn, require_sync=True)
        with self.assertRaises(offline):
            PgLedger.create(self.dsn, self.public, self.provider, **self.policy, require_sync=True)
        guarded = PgLedger(self.dsn, self.ledger.ledger_id, require_sync=True)
        self.addCleanup(guarded.close)
        self.assertRaises(offline, guarded.reserve, "actor-0", "0", self.key)
        self.assertRaises(offline, guarded.revise, 1, **self.policy)
        self.assertEqual(self.ledger.snapshot()["revision"], 1)
        self.assertEqual(self.ledger.balances()["held"], 0)

    def test_scoped_cache_changes_only_on_revision(self):
        client = PgLedger(self.dsn, self.ledger.ledger_id, catalog_principal="actor-1")
        self.addCleanup(client.close)
        self.assertEqual(len(client._catalog[1]), 64)
        with patch.object(client, "_reload", wraps=client._reload) as reload:
            for _ in range(10):
                self.assertRaises(Denied, client.reserve, "actor-1", "absent", self.key)
            self.assertRaises(Denied, client.reserve, "actor-0", "0", self.key)
            reload.assert_not_called()
            self.orders["absent"] = self.orders["1"]
            self.ledger.revise(1, **self.policy)
            self.assertEqual(client.reserve("actor-1", "absent", self.key)["amount"], 1)
            reload.assert_called_once()
        with self.assertRaises(ValueError):
            PgLedger(self.dsn, self.ledger.ledger_id, catalog_principal="")

    def test_compact_ack_retries_and_fallback_match_the_rows(self):
        pairs = [(spec["principal"], name) for name, spec in self.orders.items()]
        first = self.ledger.reserve_many(pairs[:64] + pairs[:64], self.key)
        self.assertEqual(first[:64], first[64:])
        self.assertIsNot(first[0], first[64])
        mixed = self.ledger.reserve_many(pairs, self.key)
        self.assertEqual(mixed[:64], first[:64])
        self.assertEqual(mixed, self.ledger.reserve_many(pairs, self.key))
        snapshot = self.ledger.snapshot()
        self.assertEqual(sorted(mixed, key=lambda r: r["order_id"]), snapshot["operations"])
        self.assertEqual(snapshot["balances"]["held"], 128)
        for i in (0, 63, 64, 127):
            self.assertEqual(self.ledger.claim(mixed[i]["operation_id"], self.public)["order_id"],
                             str(i))

    def test_update_audit_rejects_mutation_and_counts_each_revocation(self):
        pairs = [(spec["principal"], name) for name, spec in self.orders.items()]
        grants = self.ledger.reserve_many(pairs, self.key)
        with self.assertRaisesRegex(psycopg.errors.RaiseException, "invalid transition"):
            with self.ledger.transaction() as db:
                db.execute("""UPDATE nomos_pg.operations SET state='CLAIMED', carrier='other'
                         WHERE ledger_id=%s""", (self.ledger.ledger_id,))
        self.ledger.revise(1, **self.policy)
        with self.ledger.transaction() as db:
            rows = db.execute("""SELECT operation_id,array_agg(state ORDER BY seq) AS path
                          FROM nomos_pg.events WHERE ledger_id=%s GROUP BY operation_id""",
                              (self.ledger.ledger_id,)).fetchall()
        self.assertEqual({r["operation_id"]: r["path"] for r in rows},
                         {g["operation_id"]: ["RESERVED", "REVOKED"] for g in grants})
        self.assertEqual(self.ledger.balances()["available"], 128)

    def test_warning_is_not_an_authorization_or_permanent_pool_failure(self):
        with self.ledger.pool.connection() as db:
            with self.assertRaisesRegex(psycopg.OperationalError, "uncertain commit"):
                with _confirmed(db):
                    db.execute("DO $$ BEGIN RAISE WARNING 'synthetic warning'; END $$")
            with _confirmed(db):
                self.assertEqual(db.execute("SELECT 1 AS ok").fetchone(), {"ok": 1})
