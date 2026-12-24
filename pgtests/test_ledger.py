"""Invariants against a disposable PostgreSQL database, including async groups."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from unittest.mock import patch

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.admission import Admission
from nomos_v2.keys import generate
from nomos_v2.ledger import Denied
from nomos_v2.postgres import PgLedger
from nomos_v2.pgworker import PgWorker


def orders(amounts, actor="user"):
    return {str(i): dict(principal=actor, carrier=f"carrier-{i}", amount=amount)
            for i, amount in enumerate(amounts)}


@unittest.skipUnless(os.getenv("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class LedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["NOMOS_TEST_DSN"]
        PgLedger.install(cls.dsn)

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key()
        self.provider = Ed25519PrivateKey.generate()
        self.db = PgLedger.create(self.dsn, self.public, self.provider.public_key(),
                                  budget=100, ttl=300, orders=orders([70, 50, 30, 100]))
        self.addCleanup(self.db.close)
        self.worker = PgWorker(self.db, self.public, self.provider)

    def peer(self):
        peer = PgLedger(self.dsn, self.db.ledger_id)
        self.addCleanup(peer.close)
        return peer

    def submit(self, job):
        return self.db.reserve("user", str(job), self.key)["operation_id"]

    def check(self):
        data = self.db.snapshot()
        active = ("RESERVED", "CLAIMED", "UNKNOWN")
        held = sum(r["amount"] for r in data["operations"] if r["state"] in active)
        spent = sum(r["amount"] for r in data["operations"] if r["state"] == "COMMITTED")
        b = data["balances"]
        self.assertEqual((held, spent), (b["held"], b["committed"]))
        self.assertEqual(b["budget"], held + spent + b["available"])
        self.assertGreaterEqual(b["available"], 0)

    def test_batch_skips_oversized_order_and_preserves_duplicate_identity(self):
        requests = [("user","0"), ("user","1"), ("x","0"), ("user","2"),
                    ("user","0"), ("user","3"), ("user","missing")]
        a, b, c, d, e, f, g = self.db.reserve_many(requests, self.key)
        self.assertEqual([b,c,f,g], [None]*4)
        self.assertEqual(a, e)
        for row in (a, d):
            self.assertEqual(self.worker.run(row["operation_id"]), "COMMITTED")
        self.assertEqual(self.worker.count(), 2)
        self.check()
        self.assertEqual(self.db.balances()["committed"], 100)

    def test_stale_replica_revocation_and_revision_conflict(self):
        peer = self.peer()
        op = self.submit(0)
        args = dict(budget=50, ttl=60, orders=orders([50, 45], "new-user"))
        self.assertEqual(self.db.revise(1, **args), 2)
        self.assertRaises(Denied, peer.revise, 1, **args)
        self.assertRaises(Denied, peer.claim, op, self.public)
        self.assertRaises(Denied, peer.reserve, "user", "1", self.key)
        self.assertRaises(Denied, peer.reserve, "new-user", "0", self.key)
        self.assertRaises(Denied, peer.status, "user", "0")
        self.assertEqual(peer.reserve("new-user","1", self.key)["amount"], 45)
        self.assertEqual(peer.history(op)[-1]["state"], "REVOKED")
        self.check()

    def test_illegal_reduction_rolls_back_even_after_revocation(self):
        a, b = self.submit(0), self.submit(2)
        self.db.claim(a, self.public)
        self.db.unknown(a)
        self.assertRaises(Denied, self.db.revise, 1, budget=69, ttl=300, orders={})
        self.assertEqual(self.db.snapshot()["revision"], 1)
        self.assertEqual(self.db.history(b)[-1]["state"], "RESERVED")
        self.db.revise(1, budget=70, ttl=300, orders={})
        self.assertEqual(self.db.balances()["held"], 70)
        self.assertEqual(self.worker.refuse_if_absent(a), "REJECTED")
        self.assertEqual(self.db.balances()["held"], 0)
        self.check()

    def test_expiry_releases_only_unclaimed_holds(self):
        self.db.revise(1, budget=100, ttl=2, orders=orders([70,30,30]))
        reserved = self.db.reserve_many([("user","0"),("user","1")], self.key)
        a, b = [r["operation_id"] for r in reserved]
        self.db.claim(a, self.public)
        time.sleep(2.05)
        self.assertRaises(Denied, self.worker.run, b)
        self.assertEqual(self.db.history(b)[-1]["state"], "EXPIRED")
        self.assertEqual(self.db.history(a)[-1]["state"], "CLAIMED")
        self.assertEqual(self.db.balances()["held"], 70)
        self.submit(2)
        self.assertEqual(self.db.balances()["available"], 0)
        self.check()

    def test_missing_issuer_or_invalid_input_never_holds_funds(self):
        self.assertRaises(Denied, self.db.reserve, "user", "1", self.provider)
        for x in (None, True, "", 0, {"a": "0"}):
            self.assertRaises(Denied, self.db.reserve, "user", x, self.key)
        for x in (0, 1.23, True, -1, 10**18):
            self.assertRaises(ValueError, self.db.revise, 1, ttl=30, budget=100,
                              orders=orders([x]))
        self.assertEqual(self.db.snapshot()["operations"], [])

    def test_manifest_must_match_before_claim(self):
        op = self.submit(0)
        with patch("nomos_v2.postgres.verify", return_value=False):
            self.assertRaises(Denied, self.worker.run, op)
        self.assertEqual(self.worker.count(), 0)
        self.assertEqual(self.db.history(op)[-1]["state"], "RESERVED")
        self.assertEqual(self.worker.run(op), "COMMITTED")

    def test_group_error_rolls_back_all_rows(self):
        # Simulate a broken ID generator. Two distinct orders hit one PK.
        with patch("nomos_v2.postgres.uuid4") as uuid:
            uuid.return_value.hex = "0"*32
            with self.assertRaises(psycopg.errors.UniqueViolation):
                self.db.reserve_many([("user","0"),("user","2")], self.key)
        self.assertEqual(self.db.snapshot()["operations"], [])
        self.assertEqual(self.db.history("0"*32), [])
        self.assertEqual(self.db.balances()["held"], 0)

    def test_parallel_async_groups_share_one_cap(self):
        peers = [self.peer() for _ in range(4)]
        self.db.revise(1, budget=390, ttl=120, orders=orders([10]*100))

        async def run():
            queues = [Admission(p, self.key) for p in peers]
            try:
                calls = [queues[i % 4].reserve("user", str(i)) for i in range(100)]
                result = await asyncio.gather(*calls, return_exceptions=True)
                self.assertEqual(sum(isinstance(r, Denied) for r in result), 61)
                self.assertEqual(len({r["operation_id"] for r in result
                                      if isinstance(r, dict)}), 39)
            finally:
                await asyncio.gather(*(q.close() for q in queues))
        asyncio.run(run())
        self.assertEqual(self.db.balances()["held"], 390)
        self.check()

    def test_concurrent_mixed_groups_and_retries(self):
        self.db.revise(1, budget=400, ttl=120, orders=orders([10]*115))
        # Refresh before starting the common barrier.
        peers = [self.peer() for _ in range(8)]
        start = threading.Barrier(8, timeout=15)

        def compete(i):
            group = list(range(3)) + list(range(3+i*14, 3+(i+1)*14))
            if i%2:
                group.reverse()
            start.wait()
            result = peers[i].reserve_many([("user",str(j)) for j in group], self.key)
            return dict(zip(group,result))

        with ThreadPoolExecutor(8) as pool:
            groups = list(pool.map(compete, range(8)))
        for j in range(3):
            self.assertEqual(len({x[j]["operation_id"] for x in groups}),1)
        rows = self.db.snapshot()["operations"]
        self.assertEqual(len(rows),40)
        self.assertEqual(self.db.balances()["held"],400)
        with self.db.transaction() as conn:
            count = conn.execute("SELECT count(*) AS n FROM nomos_pg.events WHERE ledger_id=%s",
                                 (self.db.ledger_id,)).fetchone()["n"]
            self.assertEqual(count,40)
        self.check()

    def test_catalog_change_against_concurrent_funded_group(self):
        self.db.revise(1, budget=100, ttl=120, orders=orders([1]*100))
        peer = self.peer()
        start = threading.Barrier(2,timeout=10)

        def submit():
            start.wait()
            return peer.reserve_many([("user",str(i)) for i in range(100)], self.key)

        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(submit)
            start.wait()
            self.db.revise(2, budget=1, ttl=60, orders={})
            rows = future.result(timeout=20)
        self.assertIn(sum(r is not None for r in rows), (0,100))
        self.assertTrue(all(r["state"]=="REVOKED" for r in self.db.snapshot()["operations"]))
        self.assertEqual(self.db.balances()["available"],1)
        self.check()

    def test_cancelled_caller_can_recover_same_order(self):
        async def exercise():
            queue = Admission(self.db, self.key)
            task = asyncio.create_task(queue.reserve("user", "0"))
            await asyncio.sleep(0)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            await queue.close()
            with self.assertRaises(RuntimeError):
                await queue.reserve("user", "0")
        asyncio.run(exercise())
        self.assertEqual(self.db.status("user", "0")["operation_id"], self.submit(0))
        self.assertEqual(self.db.balances()["held"], 70)

    def test_randomized_reference_accounting_across_replicas(self):
        rnd = random.Random(923)
        amounts = [rnd.randint(5, 99) for _ in range(240)]
        self.db.revise(1, budget=4000, ttl=300, orders=orders(amounts))
        peers = [self.db, self.peer(), self.peer()]
        available, expected = 4000, {}
        for _ in range(24):
            jobs = rnd.choices(range(len(amounts)), k=32)
            results = rnd.choice(peers).reserve_many([("user", str(i)) for i in jobs], self.key)
            for i,r in zip(jobs,results):
                if i in expected:
                    self.assertEqual(r["operation_id"], expected[i])
                elif amounts[i] <= available:
                    self.assertEqual(r["amount"], amounts[i])
                    expected[i] = r["operation_id"]
                    available -= amounts[i]
                else:
                    self.assertIsNone(r)
            self.assertEqual(self.db.balances()["available"], available)
            self.check()
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(self.worker.run, expected.values()))
        self.assertEqual(results, ["COMMITTED"]*len(expected))
        self.assertEqual(self.worker.count(), len(expected))
        self.check()

    def test_mcp_gateway_through_worker_cli(self):
        env = dict(os.environ, NOMOS_PG_DSN=self.dsn)
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for name in ["issuer","provider"]:
                generate(d/(name+".key"), d/(name+".pub"))
            policy = dict(orders=orders([10]), ttl=100, budget=20)
            (d/"policy.json").write_text(json.dumps(policy))

            def cmd(module, *args, data=None):
                return subprocess.run([sys.executable, "-m", "nomos_v2."+module, *args],
                                      check=True, input=data, capture_output=True, timeout=20,
                                      env=env, text=True).stdout.strip()
            lid = cmd("pggateway","create","--policy",d/"policy.json","--issuer-public",
                      d/"issuer.pub","--provider-public",d/"provider.pub")
            frames = [
                dict(id=0,method="initialize",params=dict(protocolVersion="2024-11-05",
                     capabilities={},clientInfo=dict(name="app",version="1"))),
                dict(method="notifications/initialized"),
                dict(id=1,method="tools/call",params=dict(name="nomos_reserve_dispatch",
                     arguments={"order_id":"0"}))]
            answer = cmd("pggateway","serve","--ledger-id",lid,"--signing-key",
                         d/"issuer.key","--principal","user",
                         data="".join(json.dumps(dict(f,jsonrpc="2.0"))+"\n" for f in frames))
            result = json.loads(answer.splitlines()[-1])["result"]
            op = json.loads(result["content"][0]["text"])["operation_id"]
            self.assertEqual(cmd("pgworker","run",op,"--ledger-id",lid,"--issuer-public",
                                 d/"issuer.pub","--provider-key",d/"provider.key"),"COMMITTED")
            info = json.loads(cmd("pggateway","inspect","--ledger-id",lid))
            self.assertEqual(info["balances"]["committed"],10)
