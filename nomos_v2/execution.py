"""Opt-in execution queue for one trusted PostgreSQL worker and event loop."""
from __future__ import annotations

import asyncio
from collections import OrderedDict

from .ledger import Denied
from .pgbatch import _ID, _LIMIT


class ExecutionQueue:
    """Coalesce ready callers without waiting to fill a batch.

    One worker handles one ledger. An ineligible claim denies its entire group.
    The queue never retries or splits failed groups. If execution was handed
    off, cancellation or an error can leave a durable claim or receipt. Check
    the original IDs and reconcile before taking further action.

    Backlog includes work already submitted. The queue rejects duplicate IDs
    until the worker finishes. Later replays and races with other processes
    are adjudicated by the durable ledger. The caller owns the executor.
    """

    def __init__(self, worker, group_size=128, backlog=2048, executor=None):
        if (type(group_size) is not int or type(backlog) is not int
                or not 1 <= group_size <= _LIMIT or backlog < group_size):
            raise ValueError("invalid execution queue bounds")
        self._worker, self._executor = worker, executor
        self._size, self._backlog = group_size, backlog
        self._pending = OrderedDict()
        self._active = {}
        self._running = self._loop = None
        self._closed = False

    def _bind(self):
        loop = asyncio.get_running_loop()
        if self._loop is None:
            self._loop = loop
        if loop is not self._loop:
            raise RuntimeError("execution queue belongs to another event loop")
        return loop

    async def execute(self, operation_id):
        loop = self._bind()
        if self._closed:
            raise RuntimeError("execution queue closed")
        if type(operation_id) is not str or not _ID.fullmatch(operation_id):
            raise Denied("invalid operation ID")
        if operation_id in self._pending or operation_id in self._active:
            raise Denied("operation already queued")
        if len(self._pending) + len(self._active) >= self._backlog:
            raise RuntimeError("execution queue full")
        future = self._pending[operation_id] = loop.create_future()
        if self._running is None:
            self._running = loop.create_task(self._drain())
        try:
            return await future
        except asyncio.CancelledError:
            # Never remove a handed-off ID, even when its caller disappears.
            if self._pending.get(operation_id) is future:
                del self._pending[operation_id]
            raise

    async def _drain(self):
        try:
            while self._pending:
                while self._pending and len(self._active) < self._size:
                    op, future = self._pending.popitem(last=False)
                    if not future.cancelled():
                        self._active[op] = future
                if not self._active:
                    continue
                try:
                    rows = await self._loop.run_in_executor(
                        self._executor, self._worker.run_many, list(self._active))
                    if (type(rows) not in (list, tuple) or len(rows) != len(self._active)
                            or any(type(row) is not str or row not in ("COMMITTED", "REJECTED")
                                   for row in rows)):
                        raise RuntimeError("invalid worker response, check original IDs")
                except asyncio.CancelledError:
                    # An executor may cancel a submitted job. Don't leave its
                    # callers hanging or hand the same work off a second time.
                    self._closed = True
                    for future in (*self._active.values(), *self._pending.values()):
                        if not future.done():
                            future.set_exception(RuntimeError("worker cancelled, check original IDs"))
                    self._pending.clear()
                    raise
                except Exception as exc:
                    for future in self._active.values():
                        if not future.done():
                            future.set_exception(exc)
                else:
                    for future, result in zip(self._active.values(), rows, strict=True):
                        if not future.done():
                            future.set_result(result)
                finally:
                    self._active.clear()
        finally:
            self._running = None

    async def close(self):
        """Stop admission and drain accepted work, even if this waiter cancels."""
        self._bind()
        self._closed = True
        if self._running is not None:
            await asyncio.shield(self._running)
