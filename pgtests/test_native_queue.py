"""Bounded caller scheduling and lost acknowledgements at the native boundary."""

import asyncio
import threading
import unittest

from nomos_v2.ledger import Denied
from nomos_v2.native import FrameQueue


class Worker:
    def __init__(self):
        self.calls = []
        self.started = threading.Event()
        self.release = threading.Event()
        self.release.set()

    def run(self, requests):
        self.calls.append(requests)
        self.started.set()
        if not self.release.wait(5):
            raise RuntimeError("test timed out")
        return [dict(order_id=r[2], state="COMMITTED") for r in requests]


class QueueTests(unittest.IsolatedAsyncioTestCase):
    async def test_bounded_groups_and_input_order(self):
        worker = Worker()
        queue = FrameQueue(worker)
        jobs = [str(i) for i in range(257)]
        rows = await asyncio.gather(*(queue.execute("lid", "p", job) for job in jobs))
        self.assertEqual([len(group) for group in worker.calls], [128, 128, 1])
        self.assertEqual([r["order_id"] for r in rows], jobs)
        await queue.close()
        with self.assertRaises(RuntimeError):
            await queue.execute("lid", "p", "other")

    async def test_lost_waiter_does_not_resubmit_or_clear_inflight_key(self):
        worker = Worker()
        worker.release.clear()
        queue = FrameQueue(worker)
        first = asyncio.create_task(queue.execute("lid", "a", "one"))
        self.assertTrue(await asyncio.to_thread(worker.started.wait, 3))
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        with self.assertRaises(Denied):
            await queue.execute("lid", "b", "one")
        stopped = asyncio.create_task(queue.close())
        await asyncio.sleep(0)
        stopped.cancel()
        worker.release.set()
        await asyncio.gather(stopped, return_exceptions=True)
        await queue.close()
        self.assertEqual(worker.calls, [[("lid", "a", "one")]])

    async def test_backlog_and_pre_dispatch_cancellation(self):
        worker = Worker()
        queue = FrameQueue(worker, backlog=128)
        worker.release.clear()
        task = asyncio.create_task(queue.execute("lid", "p", "first"))
        self.assertTrue(await asyncio.to_thread(worker.started.wait, 3))
        waiting = [asyncio.create_task(queue.execute("lid", "p", str(i))) for i in range(127)]
        await asyncio.sleep(0)
        with self.assertRaises(RuntimeError):
            await queue.execute("lid", "p", "overflow")
        for t in waiting:
            t.cancel()
        await asyncio.gather(*waiting, return_exceptions=True)
        worker.release.set()
        await task
        await queue.close()
        self.assertEqual(len(worker.calls), 1)

    async def test_ambiguous_or_partial_batch_never_retried(self):
        for result in ([], [dict(order_id="wrong", state="COMMITTED")], None):
            worker = Worker()

            def fail(requests):
                worker.calls.append(requests)
                if result is None:
                    raise ConnectionError("reply lost")
                return result

            worker.run = fail
            queue = FrameQueue(worker)
            with self.assertRaises((ConnectionError, RuntimeError)):
                await queue.execute("lid", "p", "x")
            await queue.close()
            self.assertEqual(len(worker.calls), 1)
