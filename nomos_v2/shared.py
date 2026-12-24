"""One P2-H external dispatch book for clients sharing a trusted OS principal.

The service, never an MCP caller, owns the book, issuer and provider binding.
An order ID represents one economic effect across all sessions and workers.
"""
from __future__ import annotations

from .escrow import EscrowLedger
from .ledger import Denied, _valid_id
from .provider import ExternalDispatch, Pending


class SharedLedger:
    """The opener owns the EscrowLedger pool. Drain requests before closing."""

    def __init__(self, book, issuer, provider_public, transport, *, allow_non_ha_test=False):
        if not isinstance(book, EscrowLedger) or type(allow_non_ha_test) is not bool:
            raise Denied("expected a sealed book")
        with book.transaction() as db:
            slot = book._slot(db)
            if not allow_non_ha_test and not (book.require_sync and slot["sync_required"]):
                raise Denied("synchronous allocation required")
        self._book = book
        self._sync = book.require_sync
        self._principal = slot["principal"]
        self._ledger = book.ledger_id
        self._provider = ExternalDispatch([book], issuer, provider_public, transport,
                                          allow_non_ha_test=allow_non_ha_test)
        self.scope = self._provider.scope
        self._closed = False

    def close(self):
        if not self._closed:
            self._closed = True
            self._provider.close()

    def _budget(self):
        # Snapshot only. Exclusive spending decisions stay in frame_claim.
        with self._book.transaction() as db:
            row = db.execute(
                """SELECT budget,held,committed,budget-held-committed AS available
                     FROM nomos_pg.policy JOIN nomos_pg.frame_books USING(ledger_id)
                    WHERE ledger_id=%s AND scope=%s FOR SHARE OF policy""",
                (self._ledger, self.scope),
            ).fetchone()
            if row is None or self._book._slot(db)["principal"] != self._principal:
                raise Denied("book unavailable")
        return dict(state="ACTIVE", **row)

    def _status(self, order_id):
        # Derive the exact one-order plan again from the sealed Rust catalog.
        # Check its claim and spent bit in ONE snapshot. A used bit with no
        # corresponding single-order claim can never mean READY.
        engine = self._provider._frames
        key = (self._ledger, self._principal, order_id)
        _, plan, members = engine._plan([key])
        _, pos, _ = members[key]
        with self._book.transaction() as db:
            rows = db.execute(
                """SELECT get_bit(p.used,%s) AS used,c.fid,c.inline,
                          (s.fid IS NOT NULL) AS settled
                     FROM nomos_pg.frame_pages p
                     JOIN nomos_pg.frame_books b USING(ledger_id)
                     LEFT JOIN nomos_pg.frame_claims c ON c.scope=b.scope AND c.plan=%s
                     LEFT JOIN nomos_pg.frame_settled s ON s.fid=c.fid
                    WHERE p.ledger_id=%s AND p.page=%s AND b.scope=%s LIMIT 2""",
                (pos % 128, plan, self._ledger, pos // 128, self.scope),
            ).fetchall()
            if len(rows) != 1:
                raise Denied("ambiguous order history")
            row = rows[0]
            fid = row["fid"]
            if not row["used"] and fid is None:
                return dict(order_id=order_id, state="READY")
            if not row["used"] or not fid or row["inline"]:
                raise Denied("incompatible order history")
            # Verify the original claim and any provider evidence, and force
            # fresh WAL confirmation even if a previous writer lost its ACK.
            frame, result, _ = engine._recover(db, fid)
            if frame["plan"] != plan or (row["settled"] and not result):
                raise Denied("inconsistent order history")
        return dict(order_id=order_id, operation_id=fid + "00",
                    state=result if row["settled"] else "PENDING")

    def call(self, action, order_id=None):
        """Only execute may send a dispatch. Uncertain outcomes remain held.

        READY means no claim was visible in the snapshot. It is neither a
        reservation nor authority to retry an interrupted provider operation.
        """
        if (self._closed or self._book.ledger_id != self._ledger
                or self._book.require_sync is not self._sync or type(action) is not str):
            raise Denied("service unavailable")
        if action == "budget" and order_id is None:
            return self._budget()
        if action not in ("status", "execute", "reconcile") or not _valid_id(order_id):
            raise Denied("expected an order action")
        try:
            if action == "execute":
                try:
                    # PostgreSQL arbitrates duplicates, admission and sufficient
                    # funds inside the same commit. No check-then-spend.
                    return self._provider.dispatch(self._ledger, self._principal, order_id)
                except Denied:
                    previous = self._status(order_id)
                    if previous["state"] == "READY":
                        raise
                    return previous
            current = self._status(order_id)
            if action == "reconcile" and current["state"] == "PENDING":
                return self._provider.recover(current["operation_id"][:30])
            return current
        except Pending as exc:
            return dict(order_id=order_id, operation_id=exc.fid + "00", state="PENDING")
