"""Race the multi-book SQL updates with independent sessions on disposable PG16."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import psycopg

from nomos_v2.ledger import Denied
from pgtests import test_native_frames as fixtures


class OrderedUpdateTests(fixtures.FrameFixture):
    def test_disjoint_frames_race_for_the_same_budget(self):
        # Every business key is unique. The sum for either book exceeds
        # its ceiling only when the two independently affordable frames meet.
        workers = [self.engine(), self.engine(atomic=True, reopen=True)]
        groups = [[self.request(i, book) for i in range(start, start+64) for book in order]
                  for start, order in ((120, "ab"), (184, "ba"))]
        gate = Barrier(2, timeout=5)

        def compete(n):
            gate.wait()
            try:
                return workers[n].run(groups[n])
            except Denied:
                return None

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(compete, range(2)))
        self.assertEqual(results.count(None), 1)
        winner = 1 - results.index(None)
        self.assertEqual(len(results[winner]), 128)
        keys = {(lid, job) for lid, _, job in groups[winner]}
        self.assertEqual(workers[0].audit().keys(), keys)
        start = (120, 184)[winner]
        amount = sum(range(start+1, start+65))
        for book in self.shards:
            self.assertEqual(book.balances(),
                             dict(budget=20000, committed=amount, held=0, available=20000-amount))

    def test_concurrent_commits_and_refusals_release_only_their_own_holds(self):
        workers = [self.engine(), self.engine(reopen=True)]
        claims = [worker.claim([self.request(i + 2, book) for book in order])
                  for i, (worker, order) in enumerate(zip(workers, ("ab", "ba"), strict=True))]
        self.assertEqual(workers[0].record(claims[0]), "COMMITTED")
        gate = Barrier(2, timeout=5)

        def settle(i):
            gate.wait()
            action = workers[i].refuse_if_absent if i else workers[i].reconcile
            return action(claims[i])

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(list(pool.map(settle, range(2))), ["COMMITTED", "REJECTED"])
        for book in self.shards:
            self.assertEqual(book.balances(),
                             dict(budget=20000, committed=3, held=0, available=19997))
        self.assertEqual(len(workers[0].audit()), 4)

    def test_page_trigger_rejects_deletion_repricing_and_mask_rewind(self):
        worker = self.engine()
        worker.run([self.request(1)])
        for sql in ("DELETE FROM nomos_pg.frame_pages",
                    "UPDATE nomos_pg.frame_pages SET page=999",
                    "UPDATE nomos_pg.frame_pages SET prices[2]=1",
                    "UPDATE nomos_pg.frame_pages SET prices=ARRAY[1],repetitions=128",
                    "UPDATE nomos_pg.frame_pages SET used=B'0'::bit(128)"):
            with (self.subTest(sql=sql), self.assertRaises(psycopg.errors.ObjectNotInPrerequisiteState),
                  self.a.transaction() as db):
                db.execute(sql + " WHERE ledger_id=%s AND page=0", (self.a.ledger_id,))
        self.assertEqual(len(worker.audit()), 1)
