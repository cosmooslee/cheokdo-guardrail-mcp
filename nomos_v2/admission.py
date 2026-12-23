"""One async admission queue per trusted service/event loop, no cross-node state."""
from __future__ import annotations

import asyncio
from collections import deque

from .ledger import Denied


class Admission:
    """Coalesce independent calls in the same event loop tick, never wait for a full group."""

    def __init__(self, ledger, key, *, group_size=128, backlog=2048):
        if not (1 <= group_size <= 128 and group_size <= backlog):
            raise ValueError("invalid queue bounds")
        self.ledger, self.key = ledger, key
        self.group_size, self.backlog = group_size, backlog
        self._pending = deque()
        self._running = None
        self._closed = False

    async def reserve(self, principal, order_id):
        if self._closed or len(self._pending) >= self.backlog:
            raise RuntimeError("admission unavailable")
        future = asyncio.get_running_loop().create_future()
        self._pending.append(((principal, order_id), future))
        if self._running is None:
            self._running = asyncio.create_task(self._drain())
        # Cancellation is not evidence of rollback. Retry with the same order ID.
        return await future

    async def _drain(self):
        try:
            while self._pending:
                group = [self._pending.popleft()
                         for _ in range(min(self.group_size, len(self._pending)))]
                try:
                    rows = await asyncio.to_thread(
                        self.ledger.reserve_many, [v for v, _ in group], self.key)
                    if len(rows) != len(group):
                        raise RuntimeError("incomplete admission response")
                except Exception as exc:
                    for _, f in group:
                        if not f.done():
                            f.set_exception(exc)
                    continue
                for (_, f), row in zip(group, rows):
                    if f.done():
                        continue
                    if row is None:
                        f.set_exception(Denied("reservation rejected"))
                    else:
                        f.set_result(row)
        finally:
            self._running = None

    async def close(self):
        self._closed = True
        if self._running is not None:
            await asyncio.shield(self._running)
