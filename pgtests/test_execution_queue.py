"""Trusted worker queue contracts and end-to-end single-use checks."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import os
from threading import Event
import unittest
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.execution import ExecutionQueue
from nomos_v2.ledger import Denied
from nomos_v2.pgworker import PgWorker
from nomos_v2.postgres import PgLedger


def op(i):
    return f"{i:032x}"


class QueueTests(unittest.IsolatedAsyncioTestCase):
    async def test_bounds_format_and_duplicates(self):
        worker = Mock()
        for size, backlog in [(0, 1), (129, 129), (2, 1), (True, 1), (1, 1.0)]:
            with self.assertRaises(ValueError):
                ExecutionQueue(worker, size, backlog)
        queue = ExecutionQueue(worker)
        for invalid in (None, [], "A"*32, "a"*31, "a"*33, "0"*31+"g"):
            with self.assertRaises(Denied):
                await queue.execute(invalid)
        worker.run_many.return_value = ["COMMITTED"]
        results = await asyncio.gather(*(queue.execute(op(1)) for _ in range(10)),
                                       return_exceptions=True)
        self.assertEqual(results.count("COMMITTED"), 1)
        self.assertEqual(sum(isinstance(r, Denied) for r in results), 9)
        worker.run_many.assert_called_once_with([op(1)])
        await queue.close()

    async def test_fifo_group_limit_result_order_and_partial_flush(self):
        worker = Mock()
        worker.run_many.side_effect = lambda ids: [
            "COMMITTED" if int(item, 16) % 2 else "REJECTED" for item in ids]
        with ThreadPoolExecutor(1) as executor:
            queue = ExecutionQueue(worker, group_size=3, executor=executor)
            answers = await asyncio.gather(*(queue.execute(op(i)) for i in range(7)))
            self.assertEqual(answers, ["REJECTED", "COMMITTED"]*3 + ["REJECTED"])
            self.assertEqual(await asyncio.wait_for(queue.execute(op(7)), 2), "COMMITTED")
            await queue.close()
            self.assertEqual(executor.submit(int, "5").result(), 5)
        self.assertEqual([call.args[0] for call in worker.run_many.call_args_list],
                         [[op(i) for i in range(3)], [op(i) for i in range(3, 6)], [op(6)], [op(7)]])

    async def test_group_failure_no_split_or_retry(self):
        worker = Mock()
        worker.run_many.side_effect = [Denied("claim rejected"), OSError("connection lost"),
                                       ["COMMITTED"], ["COMMITTED", "bad"], ["COMMITTED"]]
        queue = ExecutionQueue(worker, group_size=2)
        results = await asyncio.gather(*(queue.execute(op(i)) for i in range(9)),
                                       return_exceptions=True)
        self.assertEqual([type(r) for r in results[:8]],
                         [Denied]*2 + [OSError]*2 + [RuntimeError]*4)
        self.assertEqual(results[-1], "COMMITTED")
        self.assertEqual([item for c in worker.run_many.call_args_list for item in c.args[0]],
                         [op(i) for i in range(9)])
        await queue.close()

    async def test_cancel_before_and_after_submission_close_and_backpressure(self):
        loop, started, release = asyncio.get_running_loop(), asyncio.Event(), Event()

        def block(ids):
            loop.call_soon_threadsafe(started.set)
            if not release.wait(5):
                raise TimeoutError("test failed to release worker")
            return ["COMMITTED"] * len(ids)

        worker = Mock()
        worker.run_many.side_effect = block
        queue = ExecutionQueue(worker, group_size=1, backlog=2)
        active = asyncio.create_task(queue.execute(op(0)))
        try:
            await asyncio.wait_for(started.wait(), 2)
            active.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await active
            with self.assertRaises(Denied):
                await queue.execute(op(0))
            waiting = asyncio.create_task(queue.execute(op(1)))
            await asyncio.sleep(0)
            with self.assertRaises(RuntimeError):
                await queue.execute(op(2))
            waiting.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await waiting
            last = asyncio.create_task(queue.execute(op(2)))
            closer = asyncio.create_task(queue.close())
            await asyncio.sleep(0)
            closer.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await closer
            with self.assertRaises(RuntimeError):
                await queue.execute(op(3))
        finally:
            release.set()
        await asyncio.wait_for(queue.close(), 2)
        self.assertEqual(await last, "COMMITTED")
        self.assertEqual([c.args[0] for c in worker.run_many.call_args_list], [[op(0)], [op(2)]])

    async def test_cancelled_executor_does_not_strand_pending_callers(self):
        worker = Mock()
        worker.run_many.side_effect = asyncio.CancelledError()
        queue = ExecutionQueue(worker, group_size=1)
        results = await asyncio.wait_for(asyncio.gather(
            queue.execute(op(0)), queue.execute(op(1)), return_exceptions=True), 2)
        self.assertTrue(all(isinstance(r, RuntimeError) for r in results))
        worker.run_many.assert_called_once_with([op(0)])
        await queue.close()


@unittest.skipUnless(os.environ.get("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class QueueLedgerTests(unittest.TestCase):
    def test_competing_queues_and_claim_denial_keep_single_use(self):
        dsn = os.environ["NOMOS_TEST_DSN"]
        issuer, provider = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        orders = {name: dict(principal="actor", carrier="demo", amount=100) for name in ("a", "b")}
        PgLedger.install(dsn)
        ledger = PgLedger.create(dsn, issuer.public_key(), provider.public_key(),
                                 budget=200, ttl=300, orders=orders)
        self.addCleanup(ledger.close)
        a, b = [r["operation_id"] for r in ledger.reserve_many(
            [("actor", name) for name in orders], issuer)]
        worker = PgWorker(ledger, issuer.public_key(), provider)

        async def exercise():
            left, right = ExecutionQueue(worker), ExecutionQueue(worker)
            try:
                race = await asyncio.gather(left.execute(a), right.execute(a), return_exceptions=True)
                self.assertEqual(race.count("COMMITTED"), 1)
                self.assertEqual(sum(isinstance(r, Denied) for r in race), 1)
                denied = await asyncio.gather(left.execute(b), left.execute(a), return_exceptions=True)
                self.assertTrue(all(isinstance(r, Denied) for r in denied))
                self.assertEqual(ledger.status("actor", "b")["state"], "RESERVED")
                self.assertEqual(await left.execute(b), "COMMITTED")
            finally:
                await left.close()
                await right.close()

        asyncio.run(exercise())
        self.assertEqual(worker.count(), 2)
        self.assertEqual(ledger.balances(), dict(budget=200, available=0, held=0, committed=200))
