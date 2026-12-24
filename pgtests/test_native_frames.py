"""Before pgtests.run: cargo build --release --locked --manifest-path native/Cargo.toml

Use a disposable single PostgreSQL database. Replication loss is exercised
separately in benchmarks.pg_native_fault on actual synchronous pairs.
"""
from concurrent.futures import ThreadPoolExecutor
import os
from threading import Barrier
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from nomos_v2.escrow import Escrow, EscrowLedger
from nomos_v2.ledger import Denied
from nomos_v2.native import FrameEngine


@unittest.skipUnless(os.getenv("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class FrameFixture(unittest.TestCase):
    def setUp(self):
        self.dsn = os.environ["NOMOS_TEST_DSN"]
        self.authority, self.issuer, self.provider = (Ed25519PrivateKey.generate() for _ in range(3))
        site = Escrow.initialize(self.dsn, require_sync=False)
        plan = {"a": ("alice", 20000), "b": ("bob", 20000)}
        parts = {node: {f"{node}-{i:03}": dict(principal=actor, carrier=f"truck-{i}",
                                               amount=i+1 if i < 258 else 20001)
                        for i in range(259)} for node, (actor, _) in plan.items()}
        self.root = Escrow.create(self.dsn, self.authority, self.issuer.public_key(),
                                  self.provider.public_key(), root_site=site, root_id=uuid4().hex,
                                  budget=40001, ttl=600, plan=plan, require_sync=False,
                                  orders={**parts["a"], **parts["b"]})
        self.shards = []
        for node, part in parts.items():
            db = self.root.attach(node, self.dsn, part)
            self.addCleanup(db.close)
            self.shards.append(db)
        self.a, self.b = self.shards

    def request(self, i, node="a"):
        db, actor = (self.a, "alice") if node == "a" else (self.b, "bob")
        return db.ledger_id, actor, f"{node}-{i:03}"

    def engine(self, *, atomic=False, reopen=False):
        shards = self.shards
        if reopen:
            shards = []
            for db in self.shards[::-1]:
                peer = EscrowLedger(self.dsn, db.ledger_id, require_sync=False)
                self.addCleanup(peer.close)
                shards.append(peer)
        else:
            FrameEngine.install(shards)
        engine = FrameEngine(shards, self.issuer, self.provider, atomic=atomic)
        self.addCleanup(engine.close)
        return engine


class FrameTests(FrameFixture):
    def test_full_frame_spans_pages_and_reopens_in_reverse_ledger_order(self):
        worker = self.engine()
        indexes = [256, 255, 128, 127, *range(60)]
        group = [self.request(i, n) for i in indexes for n in ("b", "a")]
        rows = worker.run(group)
        self.assertEqual([r["order_id"] for r in rows], [job for _, _, job in group])
        self.assertEqual(len({r["operation_id"] for r in rows}), 128)
        peer = self.engine(atomic=True, reopen=True)
        audit = peer.audit()
        self.assertEqual(len(audit), 128)
        for (lid, who, job), row in zip(group, rows, strict=True):
            durable = audit[lid, job]
            i = int(job[2:])
            self.assertEqual((durable["principal"], durable["carrier"], durable["amount"],
                              durable["state"], durable["operation_id"]),
                             (who, f"truck-{i}", i+1, "COMMITTED", row["operation_id"]))
        self.assertRaises(Denied, peer.run, [self.request(257), self.request(128)])
        self.assertEqual(worker.audit(), audit)
        for db in self.shards:
            self.assertEqual(db.balances()["committed"], sum(i+1 for i in indexes))

    def test_atomic_overspend_rolls_back_every_ledger_then_accepts_exact_topup(self):
        worker = self.engine(atomic=True)
        first, last = sorted("ab", key=lambda n: self.request(0, n)[0])
        group = [self.request(0, first), self.request(258, last)]
        self.assertRaises(Denied, worker.run, group)
        self.assertEqual(worker.audit(), {})
        self.assertEqual([s.balances()["available"] for s in self.shards], [20000]*2)
        token = self.root.grant(last, "credit", 1)
        db = self.a if last == "a" else self.b
        for _ in range(2):
            self.assertEqual(db.apply(token), 20001)
        self.assertEqual([r["state"] for r in worker.run(group)], ["COMMITTED"]*2)
        self.assertEqual(db.balances()["available"], 0)
        self.assertRaises(Denied, worker.run, [self.request(1, last)])
        self.assertEqual(len(worker.audit()), 2)
        self.assertEqual(self.root.snapshot()["allocated"], 40001)

    def test_overlapping_atomic_and_staged_frames_only_one_wins(self):
        workers = [self.engine(), self.engine(atomic=True, reopen=True)]
        gate = Barrier(2, timeout=10)

        def execute(i):
            gate.wait()
            try:
                return workers[i].run([self.request(i), self.request(128, "b")])
            except Denied:
                return None

        with ThreadPoolExecutor(2) as pool:
            winners = list(pool.map(execute, (0, 1)))
        self.assertEqual(winners.count(None), 1)
        self.assertEqual(len(workers[0].audit()), 2)
        self.assertEqual(self.a.balances()["committed"], 2-winners.index(None))
        self.assertEqual(self.b.balances()["committed"], 129)

    def test_recovery_charges_once_and_refusal_consumes_the_key(self):
        worker = self.engine()
        paid = worker.claim([self.request(1)])
        missing = worker.claim([self.request(2)])
        self.assertEqual(worker.record(paid), "COMMITTED")
        peer = self.engine(reopen=True)
        self.assertEqual({r["state"] for r in peer.audit().values()}, {"CLAIMED"})
        self.assertRaises(Denied, peer.reconcile, missing)
        self.assertEqual(self.a.balances()["held"], 5)
        for engine in (peer, worker):
            self.assertEqual(engine.refuse_if_absent(paid), "COMMITTED")
            self.assertEqual(engine.refuse_if_absent(missing), "REJECTED")
            self.assertRaises(Denied, engine.run, [self.request(2)])
        self.assertEqual(peer.reconcile(missing), "REJECTED")
        self.assertEqual(self.a.balances(),
                         dict(budget=20000, committed=2, held=0, available=19998))
        self.assertEqual(len(worker.audit()), 2)

    def test_bad_requests_and_wrong_keys_leave_no_claim(self):
        worker = self.engine()
        lid, actor, job = self.request(0)
        for group in ([], [self.request(i) for i in range(129)], [self.request(0)]*2,
                      [(lid, actor, "bad\njob")], [(lid, "bob", job)],
                      [(self.b.ledger_id, actor, job)], [(lid, actor, "a-259")]):
            self.assertRaises((Denied, ValueError), worker.run, group)
        for issuer, provider in ((self.authority, self.provider), (self.issuer, self.authority)):
            self.assertRaises(Denied, FrameEngine, self.shards, issuer, provider)
        self.assertEqual(worker.audit(), {})

    def test_install_cannot_overwrite_a_live_legacy_reservation(self):
        self.a.reserve("alice", "a-000", self.issuer)
        self.assertRaises(Denied, FrameEngine.install, self.shards)
        self.assertEqual(self.a.balances()["held"], 1)
        self.assertEqual(self.b.reserve("bob", "b-000", self.issuer)["state"], "RESERVED")

    def test_native_compilation_error_preserves_legacy_access(self):
        with patch("nomos_v2.native._compile", side_effect=Denied("compiler unavailable")):
            self.assertRaisesRegex(Denied, "compiler unavailable", FrameEngine.install, self.shards)
        for lid, actor, job in (self.request(0), self.request(0, "b")):
            db = self.a if lid == self.a.ledger_id else self.b
            self.assertEqual(db.reserve(actor, job, self.issuer)["state"], "RESERVED")

    def test_native_reader_cannot_widen_a_principal_restricted_session(self):
        self.engine()
        scoped = EscrowLedger(self.dsn, self.a.ledger_id, catalog_principal="bob",
                              require_sync=False)
        self.addCleanup(scoped.close)
        self.assertRaises(Denied, FrameEngine, [scoped, self.b], self.issuer, self.provider)

    def test_adapter_exceptions_stop_native_execution_and_require_recovery(self):
        worker = self.engine()
        peer = self.engine(atomic=True, reopen=True)
        for i, (action, before) in enumerate((("record", True), ("record", False),
                                               ("finish", False), ("claim", False))):
            # The final case simulates losing an inline commit acknowledgement.
            engine = peer if action == "claim" else worker
            write = engine._write
            calls = []

            def interrupt(db, stage, frame, *args):
                calls.append(stage)
                if stage == action and before:
                    raise ConnectionError("before provider")
                answer = write(db, stage, frame, *args)
                if stage == action:
                    raise ConnectionError("lost acknowledgement")
                return answer

            lid, actor, job = request = self.request(i)
            with self.subTest(stage=action, before=before), patch.object(engine, "_write", interrupt):
                self.assertRaises(ConnectionError, engine.run, [request])
            self.assertEqual(calls, ["claim", "record", "finish"][:calls.index(action)+1])
            row = peer.audit()[lid, job]
            self.assertEqual(row["state"], "CLAIMED" if action == "record" else "COMMITTED")
            self.assertRaises(Denied, peer.run, [request])
            fid = row["operation_id"][:30]
            if before:
                self.assertRaises(Denied, peer.reconcile, fid)
                self.assertEqual(peer.refuse_if_absent(fid), "REJECTED")
            else:
                self.assertEqual(peer.reconcile(fid), "COMMITTED")
        self.assertEqual(len(worker.audit()), 4)
        self.assertEqual(self.a.balances()["committed"], 9)
        self.assertEqual(self.a.balances()["held"], 0)

    def test_reader_authenticates_both_signatures_before_recovery(self):
        worker = self.engine()
        fid = worker.claim([self.request(0)])
        self.assertEqual(worker.record(fid), "COMMITTED")
        # Present modified copies to the real verifier, leaving immutable rows intact.
        verify = worker._verify
        for field in ("sig", "proof"):
            def tamper(row):
                return verify({**row, field: "0"*128})

            with self.subTest(field=field), patch.object(worker, "_verify", tamper):
                self.assertRaises(Denied, worker.reconcile, fid)
                self.assertRaises(Denied, worker.audit)
            self.assertEqual(self.a.balances()["held"], 1)
        self.assertEqual(worker.reconcile(fid), "COMMITTED")

    def test_signed_history_and_bits_are_immutable_and_audit_detects_balance_drift(self):
        worker = self.engine()
        fid = worker.run([self.request(0)])[0]["operation_id"][:30]
        for query, key in (("DELETE FROM nomos_pg.frame_tickets WHERE fid=%s", fid),
                           ("UPDATE nomos_pg.frame_pages SET used=B'0'::bit(128) "
                            "WHERE ledger_id=%s AND page=0", self.a.ledger_id)):
            with (self.assertRaises(psycopg.errors.ObjectNotInPrerequisiteState),
                  self.a.transaction() as db):
                db.execute(query, (key,))
        self.assertEqual(len(worker.audit()), 1)

        def change(held):
            with self.a.transaction() as db:
                db.execute("UPDATE nomos_pg.policy SET held=%s WHERE ledger_id=%s",
                           (held, self.a.ledger_id))

        self.addCleanup(change, 0)
        change(1)
        self.assertRaises(Denied, worker.audit)

    def test_shared_tariff_tail_and_numerically_invalid_claims(self):
        # A 130-order price book is one full page and a two-order tail.
        catalog = {f"order-{i:03}": dict(principal="alice", carrier="fleet", amount=120)
                   for i in range(130)}
        root = Escrow.create(self.dsn,self.authority,self.issuer.public_key(),
                             self.provider.public_key(),root_site=Escrow.initialize(
                                 self.dsn,require_sync=False),root_id=uuid4().hex,
                             budget=20000,ttl=600,plan={"a":("alice",20000)},
                             orders=catalog,require_sync=False)
        db = root.attach("a",self.dsn,catalog)
        self.addCleanup(db.close)
        FrameEngine.install([db])
        worker=FrameEngine([db],self.issuer,self.provider)
        self.addCleanup(worker.close)
        lid=db.ledger_id
        with db.transaction() as tx:
            pages=tx.execute("""SELECT prices,repetitions FROM nomos_pg.frame_pages
                      WHERE ledger_id=%s ORDER BY page""",(lid,)).fetchall()
            self.assertEqual([(p["prices"],p["repetitions"]) for p in pages],
                             [([120],128),([120],2)])
        for charge, indexes in ((120,"130"),(240,"129,129"),(1,"127"),(240,"0,255")):
            # Force an inconsistent native proposal at the SQL boundary.
            frame=worker._sign(f'[["{lid}",{charge},[{indexes}]]]',False)
            with db.pool.connection() as conn:
                self.assertRaises(Denied,worker._write,conn,"claim",frame,None)
            self.assertEqual(worker.audit(),{})
        jobs=[(lid,"alice",job) for job in catalog]
        worker.run(jobs[:128])
        worker.run(jobs[128:])
        self.assertEqual(len(worker.audit()),130)
        self.assertEqual(db.balances()["committed"],15600)
        FrameEngine.install([db])
        self.assertRaises(Denied, worker.run, [jobs[-1]])
