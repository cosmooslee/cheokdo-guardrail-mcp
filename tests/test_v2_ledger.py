"""Integration tests use private temporary stores, real signatures and DB locks."""
import concurrent.futures
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from nomos_v2.admin import init_demo
from nomos_v2.gateway import Gateway, RESERVE
from nomos_v2.keys import load_private
from nomos_v2.ledger import Denied, Ledger, transaction
from nomos_v2.worker import LocalDispatch, Worker


class LedgerTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = root = Path(d.name)
        self.ledger = init_demo(root)
        self.issuer = load_private(root / "issuer.key")
        self.provider = load_private(root / "provider.key")
        self.sink = LocalDispatch(root / "dispatch.db", self.provider)
        self.worker = Worker(self.ledger, self.issuer.public_key(), self.sink)

    def reserve(self, job="job-a"):
        return self.ledger.reserve("agent-a", job, self.issuer)["operation_id"]

    def state(self, job="job-a"):
        return self.ledger.status("agent-a", job)["state"]

    def assertBalance(self, held, committed=0, cap=900000):
        self.assertEqual(self.ledger.balances(), dict(
            held=held, committed=committed, budget=cap, available=cap-held-committed))
        self.assertGreaterEqual(cap-held-committed, 0)

    def count(self):
        with transaction(self.sink.path, False) as db:
            return db.execute("SELECT count(*) FROM tickets WHERE result='COMMITTED'").fetchone()[0]

    def test_boundary_and_final_debit(self):
        a, b = self.reserve(), self.reserve("job-b")
        self.assertBalance(900000)
        self.assertRaises(Denied, self.reserve, "job-c")
        self.assertEqual(self.worker.run(b), "COMMITTED")
        self.assertBalance(550000, 350000)
        self.assertEqual(self.worker.run(a), "COMMITTED")
        self.assertEqual(self.reserve(), a)
        self.assertRaises(Denied, self.worker.run, a)
        self.assertEqual(self.worker.reconcile(a), "COMMITTED")
        self.assertEqual(self.count(), 2)
        self.assertBalance(0, 900000)
        self.assertEqual([e["state"] for e in self.ledger.history(a)],
                         ["RESERVED", "CLAIMED", "COMMITTED"])

    def test_expiry_boundary_and_failed_retry(self):
        self.ledger.clock = lambda: 100
        op = self.reserve()
        self.ledger.clock = lambda: 400
        self.assertRaises(Denied, self.worker.run, op)
        self.assertEqual(self.state(), "EXPIRED")
        self.assertBalance(0)
        gw = Gateway(self.ledger, "agent-a", self.issuer)
        gw.phase = "ready"
        result = gw.handle(dict(jsonrpc="2.0", id=2, method="tools/call",
                                params=dict(name=RESERVE, arguments=dict(order_id="job-a"))))
        self.assertTrue(result["result"]["isError"])
        self.assertEqual(self.count(), 0)

    def test_bad_policy_never_replaces_active_policy(self):
        for x in (None, False, True, 1.0, -1, 0, "10", 10**25):
            for field in ("amount", "budget", "ttl"):
                with self.subTest(x=x, field=field):
                    spec = dict(principal="agent-a", carrier="fleet-a", amount=10)
                    kw = dict(orders={"job-a": spec}, budget=100, ttl=10)
                    (spec if field == "amount" else kw)[field] = x
                    self.assertRaises(ValueError, self.ledger.revise, 1, **kw)
        self.assertEqual(self.ledger.snapshot()["revision"], 1)
        self.assertBalance(0)

    def test_policy_revision_keeps_outstanding_and_forbids_reuse(self):
        a, b = self.reserve(), self.reserve("job-b")
        self.ledger.claim(a, self.issuer.public_key())
        self.assertRaises(Denied, self.ledger.revise, 1, budget=549999, ttl=60, orders={})
        self.assertBalance(900000)
        self.assertEqual(self.state("job-b"), "RESERVED")
        spec = dict(principal="agent-b", carrier="fleet-z", amount=100)
        new = dict(budget=550000, ttl=60, orders={"job-a": spec})
        self.assertEqual(self.ledger.revise(1, **new), 2)
        self.assertRaises(Denied, self.ledger.revise, 1, **new)
        self.assertBalance(550000, cap=550000)
        self.assertRaises(Denied, self.worker.run, b)
        self.assertRaises(Denied, self.ledger.reserve, "agent-b", "job-a", self.issuer)
        self.assertRaises(Denied, self.ledger.status, "agent-a", "job-a")
        self.assertEqual(self.ledger.history(b)[-1]["state"], "REVOKED")

    def test_database_failure_rolls_back_reservation_and_audit(self):
        with transaction(self.ledger.path) as db:
            db.execute("""CREATE TRIGGER fail BEFORE INSERT ON events
                         BEGIN SELECT RAISE(ABORT,'storage fault'); END""")
        self.assertRaises(sqlite3.IntegrityError, self.reserve)
        self.assertEqual(self.ledger.snapshot()["operations"], [])
        self.assertBalance(0)

    def test_unavailable_sink_retains_hold_and_no_retry(self):
        op = self.reserve()
        with patch.object(self.sink, "record", side_effect=TimeoutError):
            self.assertRaises(TimeoutError, self.worker.run, op)
        self.ledger.clock = lambda: 10**10
        self.assertEqual(self.state(), "UNKNOWN")
        self.assertBalance(550000)
        self.assertRaises(Denied, self.worker.reconcile, op)
        self.assertRaises(Denied, self.worker.run, op)
        self.assertRaises(Denied, self.reserve, "job-c")
        self.assertEqual(self.worker.refuse_if_absent(op), "REJECTED")
        self.assertBalance(0)
        self.assertEqual(self.count(), 0)

    def test_receipt_bound_to_exact_operation_and_identity(self):
        a, b = self.reserve(), self.reserve("job-b")
        grant = self.ledger.claim(a, self.issuer.public_key())
        self.ledger.claim(b, self.issuer.public_key())
        receipt = self.sink.record(grant)
        for op, key, evidence in ((a, self.issuer, receipt), (b, self.provider, receipt),
                                  (a, self.provider, dict(receipt, result="REJECTED"))):
            self.assertRaises(Denied, self.ledger.settle, op, key.public_key(), evidence)
        self.assertBalance(900000)
        self.assertEqual(self.worker.refuse_if_absent(a), "COMMITTED")
        self.assertBalance(350000, 550000)

    def test_refusal_fences_delayed_dispatch(self):
        op = self.reserve()
        grant = self.ledger.claim(op, self.issuer.public_key())
        self.assertEqual(self.worker.refuse_if_absent(op), "REJECTED")
        self.assertEqual(self.sink.record(grant)["result"], "REJECTED")
        self.assertEqual(self.count(), 0)
        self.assertBalance(0)

    def test_wrong_issuer_and_sink_fail_closed(self):
        self.assertRaises(Denied, self.ledger.reserve, "agent-a", "job-a", self.provider)
        wrong = LocalDispatch(self.sink.path, self.issuer)
        self.assertRaises(Denied, Worker, self.ledger, self.issuer.public_key(), wrong)
        op = self.reserve()
        self.assertRaises(Denied, self.ledger.claim, op, self.provider.public_key())
        self.assertEqual(self.state(), "RESERVED")
        self.assertEqual(self.count(), 0)

    def test_parallel_duplicate_reservations_and_claims(self):
        n = 12
        gate = threading.Barrier(n, timeout=10)

        def submit(i):
            ledger = Ledger(self.ledger.path)
            gate.wait()
            return ledger.reserve("agent-a", "job-a", self.issuer)["operation_id"]

        def run(i):
            worker = Worker(Ledger(self.ledger.path), self.issuer.public_key(), self.sink)
            gate.wait()
            try:
                return worker.run(op)
            except Denied:
                return "DENIED"

        with concurrent.futures.ThreadPoolExecutor(n) as pool:
            ids = set(pool.map(submit, range(n)))
            self.assertEqual(len(ids), 1)
            op = ids.pop()
            self.assertEqual(list(pool.map(run, range(n))).count("COMMITTED"), 1)
        self.assertBalance(0, 550000)
        self.assertEqual(self.count(), 1)

    def test_competing_orders_cannot_overspend(self):
        n = 24
        specs = {str(i): dict(carrier="one", principal="agent-a", amount=100) for i in range(n)}
        self.ledger.revise(1, budget=500, ttl=600, orders=specs)
        barrier = threading.Barrier(n, timeout=10)

        def reserve(i):
            barrier.wait()
            try:
                self.reserve(str(i))
                return 1
            except Denied:
                return 0
        with concurrent.futures.ThreadPoolExecutor(n) as pool:
            self.assertEqual(sum(pool.map(reserve, range(n))), 5)
        self.assertBalance(500, cap=500)

    def crash(self, step):
        # Deliberate process exit, without interpreter cleanup, after durable transitions.
        code = """
import os,sys
from pathlib import Path
from nomos_v2.ledger import Ledger
from nomos_v2.keys import load_private
from nomos_v2.worker import LocalDispatch
root=Path(sys.argv[1])
key=load_private(root/'issuer.key')
ledger=Ledger(root/'ledger.db')
op=ledger.reserve('agent-a','job-a',key)['operation_id']
if sys.argv[2]=='reserve': os._exit(41)
grant=ledger.claim(op,key.public_key())
if sys.argv[2]=='claim': os._exit(41)
LocalDispatch(root/'dispatch.db',load_private(root/'provider.key')).record(grant)
os._exit(41)
"""
        child = subprocess.run([sys.executable, "-c", code, str(self.root), step],
                               cwd=Path(__file__).resolve().parents[1], timeout=15)
        self.assertEqual(child.returncode, 41)
        return self.ledger.status("agent-a", "job-a")["operation_id"]

    def test_exit_after_reserve(self):
        op = self.crash("reserve")
        self.assertEqual(self.reserve(), op)
        self.assertEqual(self.worker.run(op), "COMMITTED")
        self.assertBalance(0, 550000)

    def test_exit_after_claim(self):
        op = self.crash("claim")
        self.assertRaises(Denied, self.worker.run, op)
        self.assertRaises(Denied, self.worker.reconcile, op)
        self.assertBalance(550000)
        self.assertEqual(self.worker.refuse_if_absent(op), "REJECTED")
        self.assertBalance(0)

    def test_exit_after_effect(self):
        op = self.crash("receipt")
        self.assertBalance(550000)
        self.assertEqual(self.state(), "CLAIMED")
        self.assertRaises(Denied, self.worker.run, op)
        self.assertEqual(self.worker.reconcile(op), "COMMITTED")
        self.assertBalance(0, 550000)
        self.assertEqual(self.count(), 1)


if __name__ == "__main__":
    unittest.main()
