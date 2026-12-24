"""P2-D integration invariants on one disposable PostgreSQL database.

Separate PostgreSQL clusters and real connection loss are exercised in the
failure drill. These cases use multiple pools and independent transactions.
"""
from concurrent.futures import ThreadPoolExecutor
import os
from threading import Barrier
import unittest
from uuid import uuid4

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.escrow import Escrow, EscrowLedger
from nomos_v2.ledger import Denied
from nomos_v2.pgworker import PgWorker
from nomos_v2.postgres import PgLedger


def race(fn, count=8):
    start = Barrier(count, timeout=10)

    def submit(i):
        start.wait()
        return fn(i)

    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(submit, range(count)))


@unittest.skipUnless(os.environ.get("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class EscrowTests(unittest.TestCase):
    def setUp(self):
        self.dsn = os.environ["NOMOS_TEST_DSN"]
        self.authority, self.issuer, self.provider = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.plan = {"A": ("alice", 30), "B": ("bob", 30)}
        self.orders = {node: {f"{node}-{i}": dict(principal=name, amount=10, carrier="test")
                             for i in range(16)} for node, (name, _) in self.plan.items()}
        self.site = Escrow.initialize(self.dsn, require_sync=False)
        self.root = self.create(self.plan)
        self.a, self.b = [self.attach(node) for node in self.plan]

    def create(self, plan, root_id=None):
        return Escrow.create(self.dsn, self.authority, self.issuer.public_key(),
                             self.provider.public_key(), root_id=root_id or uuid4().hex,
                             budget=100, ttl=600, plan=plan, root_site=self.site,
                             orders={**self.orders["A"], **self.orders["B"]}, require_sync=False)

    def attach(self, node, orders=None):
        db = self.root.attach(node, self.dsn, self.orders[node] if orders is None else orders)
        self.addCleanup(db.close)
        return db

    def reopen(self, child):
        db = EscrowLedger(self.dsn, child.ledger_id, require_sync=False)
        self.addCleanup(db.close)
        return db

    def totals(self, allocated):
        central = self.root.snapshot()
        self.assertEqual(central["budget"], 100)
        self.assertEqual(central["allocated"], allocated)
        self.assertEqual(central["available"], 100 - allocated)
        shards = [db.balances() for db in (self.a, self.b)]
        self.assertLessEqual(sum(b["budget"] for b in shards), allocated)
        for b in shards:
            self.assertGreaterEqual(b["available"], 0)
            self.assertEqual(b["held"] + b["committed"] + b["available"], b["budget"])

    def test_provisioning_retry_cannot_refund_or_duplicate_existing_budget(self):
        rid = self.root.root_id
        self.a.reserve("alice", "A-2", self.issuer)
        self.a.apply(self.root.grant("A", "credit", 5))
        same = self.create(self.plan, rid)
        self.assertEqual(same.snapshot(), dict(budget=100, allocated=65, available=35))
        reopen = same.attach("A", self.dsn, self.orders["A"])
        self.addCleanup(reopen.close)
        self.assertEqual(reopen.ledger_id, self.a.ledger_id)
        self.assertEqual(reopen.balances()["held"], 10)
        self.assertRaises(Denied, self.create, dict(self.plan, A=("alice", 35)), rid)
        self.orders["A"]["A-0"]["amount"] = 11
        self.assertRaises(Denied, self.create, self.plan, rid)

    def test_pinned_allocator_rejects_a_different_site(self):
        wrong = Escrow(self.dsn, self.root.root_id, self.authority,
                       root_site="unrelated", require_sync=False)
        self.assertRaises(Denied, wrong.snapshot)
        self.assertRaises(Denied, wrong.attach, "A", self.dsn, self.orders["A"])
        self.assertRaises(Denied, wrong.grant, "A", "credit", 10)
        self.site = "unrelated"
        self.assertRaises(Denied, self.create, self.plan, self.root.root_id)
        self.totals(60)

    def test_same_principal_orders_have_exactly_one_owner(self):
        jobs = self.orders["A"]
        args = dict(root_id=uuid4().hex, root_site=self.site, budget=100, ttl=300,
                    plan={"left": ("alice", 50), "right": ("alice", 50)},
                    orders=jobs, require_sync=False)
        create = lambda routes: Escrow.create(self.dsn, self.authority,
            self.issuer.public_key(), self.provider.public_key(), routes=routes, **args)
        owners = {job: ("left" if i%2 else "right") for i, job in enumerate(jobs)}
        self.assertRaises(ValueError, create, None)
        self.assertRaises(ValueError, create, {})
        root = create(owners)
        for name in ("left","right"):
            local = {job: jobs[job] for job, owner in owners.items() if owner == name}
            child = root.attach(name, self.dsn, local)
            self.addCleanup(child.close)
            answers = child.reserve_many([("alice", job) for job in jobs], self.issuer)
            accepted = {r["order_id"] for r in answers if r}
            self.assertTrue(accepted <= local.keys())
            self.assertEqual(len(accepted), 5)
        self.assertRaises(Denied, create, {**owners, "A-0": "left"})

    def test_plan_and_principal_binding(self):
        for bad in ({"A": ("alice", 71), "B": ("bob", 30)},
                    {"A": ("alice", 30), "B": ("alice", 30)},
                    {"A": ("alice", 30)}, {"A": ("alice", True), "B": ("bob", 30)}):
            with self.assertRaises((ValueError, Denied)):
                self.create(bad)
        for db, principal, order in ((self.a, "bob", "B-0"), (self.b, "alice", "A-0"),
                                     (self.a, "bob", "A-0"), (self.b, "bob", "A-0")):
            self.assertRaises(Denied, db.reserve, principal, order, self.issuer)
        self.assertRaises(Denied, self.a.reserve, "alice", "A-0", self.authority)
        self.assertEqual(self.a.balances()["held"] + self.b.balances()["held"], 0)
        self.totals(60)

    def test_catalog_substitution_and_reattachment(self):
        orders = self.orders["A"]
        for invalid in (self.orders["B"], {**orders, "A-0": dict(orders["A-0"], amount=1)},
                        {**orders, "B-0": dict(orders["A-0"])}, {}):
            self.assertRaises((Denied, ValueError), self.attach, "A", invalid)
        original = self.a.reserve("alice", "A-1", self.issuer)
        peer = self.attach("A", dict(reversed(list(orders.items()))))
        self.assertEqual(peer.ledger_id, self.a.ledger_id)
        self.assertEqual(peer.reserve("alice", "A-1", self.issuer), original)
        self.assertEqual(peer.balances()["held"], 10)
        self.totals(60)

    def test_legacy_client_cannot_open_escrow_as_a_standalone_ledger(self):
        with self.assertRaises(Denied):
            client = PgLedger(self.dsn, self.a.ledger_id)
            self.addCleanup(client.close)

    def test_revision_cannot_bypass_the_escrow_ceiling(self):
        row = self.a.reserve("alice", "A-1", self.issuer)
        with self.assertRaises(Denied):
            self.a.revise(1, budget=100, ttl=600, orders=self.orders["B"])
        # Exercise the inherited method directly. Its transaction must
        # roll back the revocation it stages before updating the policy.
        with self.assertRaises(psycopg.errors.ObjectNotInPrerequisiteState):
            PgLedger.revise(self.a, 1, budget=100, ttl=600, orders=self.orders["B"])
        self.assertEqual(self.a.balances()["budget"], 30)
        self.assertEqual(self.a.status("alice", "A-1"), row)
        self.totals(60)

    def test_database_rejects_unsigned_cap_increase(self):
        with self.assertRaises(psycopg.errors.ObjectNotInPrerequisiteState):
            with self.a.transaction() as db:
                db.execute("UPDATE nomos_pg.policy SET budget=100 WHERE ledger_id=%s",
                           (self.a.ledger_id,))
        self.assertEqual(self.a.balances()["budget"], 30)
        self.totals(60)

    def test_local_catalog_cannot_be_edited_after_binding(self):
        for sql in ("DELETE FROM nomos_pg.orders WHERE ledger_id=%s",
                    "UPDATE nomos_pg.orders SET amount=1 WHERE ledger_id=%s",
                    "INSERT INTO nomos_pg.orders VALUES (%s,'B-0','alice','test',1)"):
            with self.assertRaises(psycopg.errors.ObjectNotInPrerequisiteState):
                with self.a.transaction() as db:
                    db.execute(sql, (self.a.ledger_id,))
        peer = self.reopen(self.a)
        self.assertRaises(Denied, peer.reserve, "alice", "B-0", self.issuer)
        self.assertEqual(peer.reserve("alice", "A-0", self.issuer)["amount"], 10)

    def test_grant_scope_and_authentication(self):
        for amount in (0, -1, True, 1.5, 41):
            self.assertRaises((Denied, ValueError), self.root.grant, "A", "bad", amount)
        self.totals(60)
        token = self.root.grant("A", "credit", 10)
        self.assertRaises((Denied, ValueError), self.b.apply, token)
        self.assertRaises((Denied, ValueError), self.root.grant, "B", "credit", 10)
        self.assertRaises((Denied, ValueError), self.root.grant, "A", "credit", 11)
        for field, value in (("cap", 100), ("node", "B"), ("sequence", 999),
                             ("signature", "0"*128)):
            self.assertRaises((Denied, ValueError), self.a.apply, dict(token, **{field: value}))
        self.assertEqual(self.a.balances()["budget"], 30)
        self.assertEqual(self.b.balances()["budget"], 30)
        self.totals(70)

    def test_grant_is_bound_to_one_root_even_with_shared_authority(self):
        other = self.create(self.plan)
        remote = other.attach("A", self.dsn, self.orders["A"])
        self.addCleanup(remote.close)
        self.assertNotEqual(self.root.root_id, other.root_id)
        self.assertNotEqual(self.a.ledger_id, remote.ledger_id)
        token = other.grant("A", "refill", 10)
        self.assertRaises((Denied, ValueError), self.a.apply, token)
        self.assertEqual(self.a.balances()["budget"], 30)
        self.assertEqual(remote.apply(token), 40)
        self.totals(60)

    def test_lost_delivery_replay_and_reordering_after_restart(self):
        first = self.root.grant("A", "g1", 10)
        latest = self.root.grant("A", "g2", 30)
        self.totals(100)
        # A grant in transit is spent centrally but not yet usable locally.
        self.assertEqual(self.a.balances()["budget"], 30)
        self.assertRaises(Denied, self.root.grant, "B", "no-credit", 1)
        self.assertEqual(self.root.grant("A", "g1", 10), first)
        self.assertEqual(self.a.apply(latest), 70)
        peer = self.reopen(self.a)
        for token in (first, latest, first):
            self.assertEqual(peer.apply(token), 70)
        self.assertEqual(self.a.balances()["budget"], 70)
        self.totals(100)

    def test_parallel_grant_retry_debits_and_credits_once(self):
        copies = race(lambda i: self.root.grant("B", "same-id", 15))
        self.assertTrue(all(token == copies[0] for token in copies))
        peers = [self.b, self.reopen(self.b)]
        self.assertEqual(race(lambda i: peers[i % 2].apply(copies[i])), [45]*8)
        self.assertEqual(self.b.balances()["budget"], 45)
        self.totals(75)

    def test_competing_grants_share_one_central_reserve(self):
        def grant(i):
            node = ("A", "B")[i % 2]
            try:
                return node, self.root.grant(node, f"grant-{i}", 10)
            except Denied:
                return None

        accepted = [r for r in race(grant) if r]
        self.assertEqual(len(accepted), 4)
        self.totals(100)
        for node, db in (("A", self.a), ("B", self.b)):
            tokens = [t for target, t in accepted if target == node]
            for token in reversed(tokens):
                db.apply(token)
            self.assertEqual(db.balances()["budget"], 30 + 10*len(tokens))
        self.totals(100)

    def test_refill_races_reservations_without_releasing_unresolved_holds(self):
        claim = self.a.reserve("alice", "A-0", self.issuer)["operation_id"]
        self.a.claim(claim, self.issuer.public_key())
        self.a.unknown(claim)
        token = self.root.grant("A", "replenish", 40)
        peer = self.reopen(self.a)
        jobs = [("alice", job) for job in self.orders["A"]]

        def compete(i):
            if i % 2:
                self.assertEqual(peer.apply(token), 70)
                return {}
            return {row["order_id"]: row for row in self.a.reserve_many(jobs, self.issuer) if row}

        replies = race(compete)
        final = {row["order_id"]: row for row in peer.reserve_many(jobs, self.issuer) if row}
        self.assertEqual(len(final), 7)
        for reply in replies:
            for job, row in reply.items():
                self.assertEqual(row, final[job])
        self.assertEqual(final["A-0"]["state"], "UNKNOWN")
        self.assertEqual(final["A-0"]["operation_id"], claim)
        self.assertEqual(self.a.balances(), dict(budget=70, held=70, committed=0, available=0))
        self.totals(100)

    def test_competing_orders_and_claims_are_single_use(self):
        peers = [self.a, self.b, self.reopen(self.a), self.reopen(self.b)]

        def reserve(i):
            node = ("A", "B")[i % 2]
            principal = self.plan[node][0]
            jobs = list(self.orders[node])
            if i >= 4:
                jobs.reverse()
            results = peers[i % 4].reserve_many([(principal, job) for job in jobs], self.issuer)
            return {r["order_id"]: r["operation_id"] for r in results if r}

        admitted = race(reserve)
        for i, orders in enumerate(admitted):
            self.assertEqual(orders, admitted[i % 2])
            self.assertEqual(len(orders), 3)
        self.assertEqual(len(set(admitted[0]) | set(admitted[1])), 6)
        self.totals(60)

        def execute(i):
            worker = PgWorker(peers[i % 4], self.issuer.public_key(), self.provider)
            won = []
            for op in admitted[i % 2].values():
                try:
                    self.assertEqual(worker.run(op), "COMMITTED")
                    won.append(op)
                except Denied:
                    pass
            return won

        winners = [op for group in race(execute) for op in group]
        self.assertCountEqual(winners, [*admitted[0].values(), *admitted[1].values()])
        for node, db in enumerate((self.a, self.b)):
            self.assertEqual(db.balances(), dict(budget=30, available=0, held=0, committed=30))
            self.assertEqual(PgWorker(db, self.issuer.public_key(), self.provider).count(), 3)
            for op in admitted[node].values():
                self.assertEqual([row["state"] for row in db.history(op)],
                                 ["RESERVED", "CLAIMED", "COMMITTED"])
        self.totals(60)
