"""Seeded reference model for three native spending ledgers on disposable PG16."""

from collections import Counter
import os
from random import Random
import unittest
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.direct import DirectEngine
from nomos_v2.escrow import Escrow
from nomos_v2.ledger import Denied
from nomos_v2.native import FrameEngine


@unittest.skipUnless(os.getenv("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class NativeModelTests(unittest.TestCase):
    worker = FrameEngine

    def test_seeded_order_and_money_conservation(self):
        rng = Random(260324)
        dsn = os.environ["NOMOS_TEST_DSN"]
        authority, issuer, provider = (Ed25519PrivateKey.generate() for _ in range(3))
        parts, plan = {}, {}
        for node in "abc":
            actor = f"actor-{node}"
            parts[node] = {
                f"{node}-{i}": dict(
                    principal=actor,
                    carrier=f"truck-{rng.randrange(17)}",
                    amount=rng.randint(1, 10000),
                )
                for i in range(600)
            }
            # Leave insufficient capacity for the entire catalog.
            plan[node] = (actor, sum(o["amount"] for o in parts[node].values()) * 7 // 10)
        catalog = {job: row for part in parts.values() for job, row in part.items()}
        budget = sum(cap for _, cap in plan.values())
        root = Escrow.create(
            dsn,
            authority,
            issuer.public_key(),
            provider.public_key(),
            root_site=Escrow.initialize(dsn, require_sync=False),
            root_id=uuid4().hex,
            ttl=600,
            budget=budget,
            plan=plan,
            orders=catalog,
            require_sync=False,
        )
        shards = {}
        for node, part in parts.items():
            shards[node] = root.attach(node, dsn, part)
            self.addCleanup(shards[node].close)
        books = list(shards.values())
        FrameEngine.install(books)
        staged = self.worker(books, issuer, provider)
        atomic = self.worker(books[::-1], issuer, provider, atomic=True)
        self.addCleanup(staged.close)
        self.addCleanup(atomic.close)

        # The oracle uses business keys and original order terms only. No bitmaps,
        # catalog ordinals or native-derived balances participate in decisions.
        states, frames, tickets, pending, identities = {}, {}, {}, [], {}
        counts = Counter()

        def requests(jobs):
            return [(shards[j[0]].ledger_id, catalog[j]["principal"], j) for j in jobs]

        def amount(node, state):
            return sum(catalog[j]["amount"] for j in states if j[0] == node and states[j] == state)

        def available(node):
            return plan[node][1] - amount(node, "CLAIMED") - amount(node, "COMMITTED")

        def check():
            actual = atomic.audit()
            self.assertEqual(set(actual), {(shards[j[0]].ledger_id, j) for j in states})
            for fid, jobs in frames.items():
                for job in jobs:
                    row = actual[shards[job[0]].ledger_id, job]
                    self.assertEqual(row["state"], states[job])
                    self.assertEqual({k: row[k] for k in catalog[job]}, catalog[job])
                    self.assertEqual(row["operation_id"][:30], fid)
                    self.assertEqual(
                        identities.setdefault(job, row["operation_id"]), row["operation_id"]
                    )
            self.assertEqual(len(set(identities.values())), len(states))
            with books[0].transaction() as db:
                rows = db.execute(
                    """SELECT c.fid, t.outcome, s.fid IS NOT NULL AS settled
                    FROM nomos_pg.frame_claims c LEFT JOIN nomos_pg.frame_tickets t USING(fid)
                    LEFT JOIN nomos_pg.frame_settled s USING(fid) WHERE c.scope=%s""",
                    (staged.scope,),
                ).fetchall()
            self.assertEqual(
                {r["fid"]: (r["outcome"], r["settled"]) for r in rows},
                {f: (tickets.get(f), f not in pending) for f in frames},
            )
            for node, shard in shards.items():
                self.assertGreaterEqual(available(node), 0)
                self.assertEqual(
                    shard.balances(),
                    dict(
                        budget=plan[node][1],
                        committed=amount(node, "COMMITTED"),
                        held=amount(node, "CLAIMED"),
                        available=available(node),
                    ),
                )

        def recover():
            fid = pending.pop(rng.randrange(len(pending)))
            if rng.choice((True, False)):
                expected = tickets.setdefault(fid, "REJECTED")
                self.assertEqual(atomic.refuse_if_absent(fid), expected)
            else:
                expected = tickets.setdefault(fid, "COMMITTED")
                self.assertEqual(staged.record(fid), expected)
            self.assertEqual(staged.reconcile(fid), expected)
            self.assertEqual(atomic.record(fid), expected)  # late delivery
            self.assertEqual(atomic.reconcile(fid), expected)
            states.update(dict.fromkeys(frames[fid], expected))
            counts[expected] += 1

        remaining = list(catalog)
        rng.shuffle(remaining)
        step = 0
        while remaining:
            step += 1
            size = rng.randint(9, 35)
            jobs, remaining = remaining[:size], remaining[size:]
            group = requests(jobs)
            mode = rng.choice(("atomic", "staged", "claim", "receipt"))
            submit = {"atomic": atomic.run, "staged": staged.run}.get(mode, staged.claim)
            with self.subTest(step=step, mode=mode):
                if step % 3 == 0:
                    self.assertRaises(Denied, submit, group + [group[0]])
                if states and step % 2 == 0:
                    old = rng.choice(list(states))
                    self.assertRaises(Denied, submit, group + requests([old]))
                if pending and step % 3 == 1:
                    recover()
                cost = Counter()
                for job in jobs:
                    cost[job[0]] += catalog[job]["amount"]
                if any(cost[node] > available(node) for node in shards):
                    self.assertRaises(Denied, submit, group)
                    counts["denied"] += 1
                else:
                    counts[mode] += 1
                    if mode in ("atomic", "staged"):
                        result = submit(group)
                        fid = result[0]["operation_id"][:30]
                        for job, row in zip(jobs, result, strict=True):
                            self.assertEqual((row["order_id"], row["state"]), (job, "COMMITTED"))
                            identities[job] = row["operation_id"]
                        tickets[fid] = "COMMITTED"
                        states.update(dict.fromkeys(jobs, "COMMITTED"))
                    else:
                        fid = submit(group)
                        pending.append(fid)
                        states.update(dict.fromkeys(jobs, "CLAIMED"))
                        if mode == "receipt":
                            self.assertEqual(atomic.record(fid), "COMMITTED")
                            tickets[fid] = "COMMITTED"
                        else:
                            self.assertRaises(Denied, atomic.reconcile, fid)
                    self.assertNotIn(fid, frames)
                    frames[fid] = jobs
                if step % 9 == 0:
                    check()
        check()
        while pending:
            recover()
        check()
        self.assertGreaterEqual(len(states), 1000)
        self.assertTrue(
            {"atomic", "staged", "claim", "receipt", "denied", "COMMITTED", "REJECTED"}
            <= counts.keys(),
            counts,
        )
        self.assertEqual(root.snapshot(), dict(budget=budget, allocated=budget, available=0))


class DirectModelTests(NativeModelTests):
    worker = DirectEngine
