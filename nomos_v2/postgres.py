"""One writable PostgreSQL primary. The policy row serializes each budget."""
from __future__ import annotations

import json
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg.rows import dict_row, tuple_row
from psycopg_pool import ConnectionPool

from .keys import public_id, sign, verify
from .pgproof import exact_envelope, verify_receipt
from .ledger import (Denied, FIELDS, VISIBLE, _take, _valid_id,
                     _validate)


MANIFEST = "nomos.pg.dispatch.manifest.v1"


def _envelope(lid, revision, issued, expires, mid, members):
    return dict(ledger_id=lid, revision=revision, issued_at=issued, expires_at=expires,
                manifest_id=mid, members=members)


def _signed_member(db, row, issuer):
    record = db.execute("""SELECT * FROM nomos_pg.manifests
                WHERE ledger_id=%s AND manifest_id=%s""",
                        (row["ledger_id"], row["manifest_id"])).fetchone()
    if not record:
        return False
    manifest = _envelope(row["ledger_id"], row["revision"], row["issued_at"],
                         row["expires_at"], row["manifest_id"], record["members"])
    if not verify(issuer, MANIFEST, manifest, record["signature"]):
        return False
    return (row["operation_id"], row["order_id"], row["principal"],
            row["carrier"], row["amount"]) in _members(record["members"])


def _members(raw):
    try:
        items = json.loads(raw)
        if (type(items) is not list or not 1 <= len(items) <= 128
                or any(type(x) is not dict or type(x["cost_krw"]) is not int
                       or any(type(x[field]) is not str for field in ("op", "job", "actor", "fleet"))
                       for x in items)
                or len({x["op"] for x in items}) != len(items)
                or len({x["job"] for x in items}) != len(items)):
            raise Denied("invalid manifest members")
        return {(x["op"], x["job"], x["actor"], x["fleet"], x["cost_krw"]) for x in items}
    except (TypeError, KeyError, ValueError, RecursionError) as exc:
        raise Denied("invalid manifest") from exc


def _install_orders(db, lid, orders):
    with db.cursor().copy(
        "COPY nomos_pg.orders(ledger_id,order_id,principal,carrier,amount) FROM STDIN"
    ) as stream:
        for oid, spec in orders.items():
            stream.write_row((lid, oid, spec["principal"], spec["carrier"], spec["amount"]))


def _configure(db):
    db.execute("SET synchronous_commit = on")
    db.execute("SET client_min_messages = warning")
    db.execute("SET default_transaction_isolation = 'read committed'")
    db.execute("SET lock_timeout = '5s'")
    db.execute("SET statement_timeout = '15s'")
    db.execute("SET idle_in_transaction_session_timeout = '20s'")


@contextmanager
def _confirmed(db):
    # PostgreSQL may return a successful command tag WITH A WARNING when
    # cancellation interrupts a synchronous commit after the local WAL flush.
    # Never turn such an ambiguous commit into an execution authorization.
    warnings = []

    def observe(diag):
        if diag.severity_nonlocalized == "WARNING":
            warnings.append(diag.sqlstate)

    db.add_notice_handler(observe)
    try:
        yield
        if warnings:
            raise psycopg.OperationalError("uncertain commit, check the original order")
    finally:
        db.remove_notice_handler(observe)


class PgLedger:
    _escrow_client = False

    @staticmethod
    def install(dsn, *, require_sync=False):
        """Admin only. Run on a dedicated test database, never during admission."""
        with psycopg.connect(dsn, autocommit=True) as db, _confirmed(db), db.transaction():
            db.execute("SET LOCAL client_min_messages = warning")
            db.execute("SET LOCAL synchronous_commit = on")
            db.execute("SELECT pg_advisory_xact_lock(722433910)")
            db.execute(Path(__file__).with_suffix(".sql").read_text(encoding="utf8"))
            db.execute(Path(__file__).with_name("pgbatch.sql").read_text(encoding="utf8"))
            if require_sync:
                db.execute("SELECT nomos_pg.require_sync('install')")

    @classmethod
    def create(cls, dsn, issuer, provider, *, budget, ttl, orders, require_sync=False):
        _validate(budget, ttl, orders)
        if public_id(issuer) == public_id(provider):
            raise ValueError("separate keys required")
        lid = uuid4().hex
        with psycopg.connect(dsn, autocommit=True) as db, _confirmed(db), db.transaction():
            db.execute("SET LOCAL client_min_messages = warning")
            db.execute("SET LOCAL synchronous_commit = on")
            if require_sync:
                db.execute("SELECT nomos_pg.require_sync(%s)", (lid,))
            db.execute("""INSERT INTO nomos_pg.policy(ledger_id,issuer,provider,budget,ttl)
                        VALUES (%s,%s,%s,%s,%s)""",
                       (lid, public_id(issuer), public_id(provider), budget, ttl))
            _install_orders(db, lid, orders)
        return cls(dsn, lid, require_sync=require_sync)

    def __init__(self, dsn, ledger_id, *, pool_size=4, catalog_principal=None,
                 require_sync=False):
        # A working-set optimization for a principal-bound gateway. SQL still
        # checks each signed proposal against the authoritative catalog.
        if catalog_principal is not None and not _valid_id(catalog_principal):
            raise ValueError("invalid catalog principal")
        self._catalog_principal = catalog_principal
        self.require_sync = require_sync
        self.ledger_id = ledger_id
        self._confirmed_group = None
        self.pool = ConnectionPool(
            dsn, min_size=1, max_size=pool_size, timeout=10, open=False,
            kwargs={"autocommit": True, "row_factory": dict_row, "prepare_threshold": 1},
            configure=self._configure_connection,
        )
        try:
            self.pool.open(wait=True, timeout=10)
            self._reload()
        except BaseException:
            self.close()
            raise

    def _configure_connection(self, db):
        _configure(db)

    def close(self):
        self.pool.close()

    @contextmanager
    def transaction(self):
        with self.pool.connection() as db, _confirmed(db), db.transaction():
            if self.require_sync:
                db.execute("SELECT nomos_pg.require_sync(%s)", (self.ledger_id,))
            yield db

    def _reload(self):
        # Use a short read-only snapshot. Do not repeat keys and policy
        # metadata for every order, or retain one dict per order in memory.
        with self.pool.connection() as db, db.transaction():
            db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            if not self._escrow_client and db.execute(
                    "SELECT to_regclass('nomos_pg.escrow_slots') IS NOT NULL AS installed"
            ).fetchone()["installed"] and db.execute(
                    "SELECT 1 FROM nomos_pg.escrow_slots WHERE ledger_id=%s", (self.ledger_id,)
            ).fetchone():
                raise Denied("open a bound allocation with EscrowLedger")
            policy = db.execute("""SELECT issuer,provider,ttl,revision FROM nomos_pg.policy
                                 WHERE ledger_id=%s""", (self.ledger_id,)).fetchone()
            if not policy:
                raise Denied("unknown ledger")
            with db.cursor(row_factory=tuple_row) as cur:
                cur.execute("""SELECT order_id,principal,carrier,amount FROM nomos_pg.orders
                       WHERE ledger_id=%s AND (%s::text IS NULL OR principal=%s)""",
                            (self.ledger_id, self._catalog_principal, self._catalog_principal))
                catalog = {job: (actor, fleet, cost) for job, actor, fleet, cost in cur}
        self._catalog = (policy, catalog)

    def _stale(self, revision):
        # An unknown order must not turn into a full catalog scan on every
        # denial. Only a revision change can add or reassign a business key.
        with self.pool.connection() as db:
            row = db.execute("SELECT revision FROM nomos_pg.policy WHERE ledger_id=%s",
                             (self.ledger_id,)).fetchone()
        return not row or row["revision"] != revision

    def identity(self):
        p, _ = self._catalog
        return dict(ledger_id=self.ledger_id, issuer=p["issuer"], provider=p["provider"])

    def reserve(self, principal, order_id, key):
        answer = self.reserve_many([(principal, order_id)], key)[0]
        if answer is None:
            raise Denied("reservation rejected")
        return answer

    def _operation_ids(self, count):
        return (uuid4().hex for _ in range(count))

    def reserve_many(self, requests, key):
        """Bounded, ordered group. None denotes policy denial, never a storage error."""
        if not 1 <= len(requests) <= 128:
            raise ValueError("expected 1..128 requests")
        signer = public_id(key.public_key())
        for attempt in range(2):
            p, catalog = self._catalog
            if signer != p["issuer"]:
                raise Denied("issuer mismatch")
            now = int(time.time())
            payload, indexes = [], {}
            ids = self._operation_ids(len(requests))
            missing = False
            for i, (actor, job) in enumerate(requests):
                if not (_valid_id(actor) and _valid_id(job)):
                    continue
                if self._catalog_principal is not None and self._catalog_principal != actor:
                    continue
                spec = catalog.get(job)
                if not spec or spec[0] != actor:
                    missing = True
                    continue
                if job not in indexes:
                    payload.append(dict(i=i, op=next(ids), job=job, actor=actor,
                                        fleet=spec[1], cost_krw=spec[2]))
                    indexes[job] = []
                indexes[job].append(i)
            if missing and attempt == 0 and self._stale(p["revision"]):
                self._reload()
                continue
            answers = [None] * len(requests)
            if not payload:
                return answers
            # Sign a bounded set of proposals, never a blanket capability.
            # Only a committed, unexpired RESERVED row can be claimed.
            mid = uuid4().hex
            members = json.dumps(payload, separators=(",", ":"), sort_keys=True)
            manifest = _envelope(self.ledger_id, p["revision"], now, now+p["ttl"], mid, members)
            signature = sign(key, MANIFEST, manifest)
            # Autocommit waits for the entire function's transaction to finish.
            # Pass the guard as a volatile argument so the check precedes
            # admission without adding a client/server round trip.
            query = ("SELECT * FROM nomos_pg.admit(nomos_pg.require_sync(%s),%s,%s,%s,%s,%s,%s,true)"
                     if self.require_sync else
                     "SELECT * FROM nomos_pg.admit(%s,%s,%s,%s,%s,%s,%s,true)")
            with self.pool.connection() as db, _confirmed(db):
                rows = db.execute(query,
                                  (self.ledger_id, p["revision"], signer, now,
                                   mid, members, signature)).fetchall()
            # A compact acknowledgement is valid only for a completely
            # fresh, fully funded group. The DB supplies the exact expiry.
            if rows and rows[0]["idx"] == -2:
                ack = rows[0]
                if (len(rows) != 1 or ack["operation_id"] != mid
                        or ack["amount"] != len(payload) or ack["state"] != "RESERVED"
                        or ack["expires_at"] != now+p["ttl"]):
                    raise RuntimeError("inconsistent group confirmation")
                # A bounded hint for a co-located worker, never a capability.
                # Store only after a confirmed commit. Losing the hint is safe.
                self._confirmed_group = (mid, now, ack["expires_at"], p["revision"],
                                         members, signature)
                for item in payload:
                    for i in indexes[item["job"]]:
                        answers[i] = dict(operation_id=item["op"], order_id=item["job"],
                                          amount=item["cost_krw"], expires_at=ack["expires_at"],
                                          state="RESERVED")
                return answers
            if rows and rows[0]["idx"] == -1:
                self._reload()
                continue
            for row in rows:
                for i in indexes[row["order_id"]]:
                    answers[i] = _take(row, VISIBLE)
            return answers
        raise Denied("policy changed, check status before retry")

    def _lock(self, db):
        row = db.execute("SELECT * FROM nomos_pg.policy WHERE ledger_id=%s FOR NO KEY UPDATE",
                         (self.ledger_id,)).fetchone()
        if not row:
            raise Denied("unknown ledger")
        return row

    def _expire(self, db):
        db.execute("""UPDATE nomos_pg.policy SET held=held-nomos_pg.expire_locked(
                    %s,floor(extract(epoch FROM clock_timestamp()))::bigint)
                    WHERE ledger_id=%s""", (self.ledger_id, self.ledger_id))

    def _op(self, db, op):
        row = db.execute("""SELECT * FROM nomos_pg.operations
            WHERE ledger_id=%s AND operation_id=%s""", (self.ledger_id, op)).fetchone()
        if not row:
            raise Denied("unknown operation")
        return row

    def revise(self, expected_revision, *, budget, ttl, orders):
        _validate(budget, ttl, orders)
        with self.transaction() as db:
            p = self._lock(db)
            if type(expected_revision) is not int or expected_revision != p["revision"]:
                raise Denied("stale revision")
            result = db.execute("""WITH revoked AS (
                  UPDATE nomos_pg.operations SET state='REVOKED'
                  WHERE ledger_id=%s AND state='RESERVED' RETURNING amount
                ) SELECT coalesce(sum(amount),0)::bigint AS freed FROM revoked""",
                                (self.ledger_id,)).fetchone()
            held = p["held"] - result["freed"]
            if held + p["committed"] > budget:
                raise Denied("outstanding obligations exceed limit")
            db.execute("""UPDATE nomos_pg.policy SET budget=%s,ttl=%s,held=%s,
                          revision=revision+1 WHERE ledger_id=%s""",
                       (budget, ttl, held, self.ledger_id))
            db.execute("DELETE FROM nomos_pg.orders WHERE ledger_id=%s", (self.ledger_id,))
            _install_orders(db, self.ledger_id, orders)
        self._reload()
        return expected_revision + 1

    def status(self, principal, order_id):
        if not (_valid_id(principal) and _valid_id(order_id)):
            raise Denied("not authorized")
        with self.transaction() as db:
            self._lock(db)
            self._expire(db)
            row = db.execute("""SELECT o.* FROM nomos_pg.operations o
                        JOIN nomos_pg.orders c USING(ledger_id,order_id,principal)
                        WHERE o.ledger_id=%s AND o.principal=%s AND o.order_id=%s""",
                             (self.ledger_id, principal, order_id)).fetchone()
            if not row:
                raise Denied("not authorized")
            return _take(row, VISIBLE)

    def claim(self, operation_id, issuer):
        with self.transaction() as db:
            p = self._lock(db)
            row = self._op(db, operation_id)
            grant = _take(row, FIELDS)
            if (row["state"] != "RESERVED" or row["revision"] != p["revision"]
                    or public_id(issuer) != p["issuer"]
                    or not _signed_member(db, row, issuer)):
                raise Denied("claim rejected")
            changed = db.execute("""UPDATE nomos_pg.operations o SET state='CLAIMED'
                    FROM nomos_pg.orders c
                    WHERE o.ledger_id=%s AND o.operation_id=%s AND o.state='RESERVED'
                    AND (o.ledger_id,o.order_id,o.principal,o.carrier,o.amount)=
                        (c.ledger_id,c.order_id,c.principal,c.carrier,c.amount)
                    AND o.issued_at<=floor(extract(epoch FROM clock_timestamp()))+1
                    AND o.expires_at>floor(extract(epoch FROM clock_timestamp()))""",
                                 (self.ledger_id, operation_id)).rowcount
            if changed == 1:
                return grant
            self._expire(db)
        raise Denied("expired or inconsistent order")

    def unknown(self, operation_id):
        with self.transaction() as db:
            self._lock(db)
            db.execute("""UPDATE nomos_pg.operations SET state='UNKNOWN'
                       WHERE ledger_id=%s AND operation_id=%s AND state='CLAIMED'""",
                       (self.ledger_id, operation_id))

    def in_doubt(self, operation_id):
        with self.transaction() as db:
            row = self._op(db, operation_id)
            if row["state"] not in ("CLAIMED", "UNKNOWN"):
                raise Denied("not in doubt")
            return _take(row, FIELDS)

    def settle(self, operation_id, provider, evidence):
        with self.transaction() as db:
            p = self._lock(db)
            row = self._op(db, operation_id)
            if (not isinstance(evidence, dict) or set(evidence) != {"result", "signature"}
                    or evidence["result"] not in ("COMMITTED", "REJECTED")
                    or public_id(provider) != p["provider"]):
                raise Denied("bad evidence")
            state, sig = evidence["result"], evidence["signature"]
            if not verify_receipt(db, provider, _take(row, FIELDS), state, sig):
                raise Denied("receipt mismatch")
            ticket = db.execute("""SELECT envelope FROM nomos_pg.tickets WHERE ledger_id=%s
                        AND operation_id=%s AND order_id=%s AND result=%s AND signature=%s
                        FOR SHARE""", (self.ledger_id, operation_id, row["order_id"], state, sig)).fetchone()
            if not ticket or not exact_envelope(ticket["envelope"], _take(row, FIELDS)):
                raise Denied("missing or inconsistent durable receipt")
            if row["state"] == state and row["receipt"] == sig:
                return state
            if row["state"] not in ("CLAIMED", "UNKNOWN"):
                raise Denied("invalid settlement")
            db.execute("""UPDATE nomos_pg.operations SET state=%s,receipt=%s
                          WHERE ledger_id=%s AND operation_id=%s""",
                       (state, sig, self.ledger_id, operation_id))
            db.execute("""UPDATE nomos_pg.policy SET held=held-%s,committed=committed+%s
                          WHERE ledger_id=%s""", (row["amount"],
                       row["amount"] if state == "COMMITTED" else 0, self.ledger_id))
            return state

    def history(self, operation_id):
        with self.transaction() as db:
            return db.execute("""SELECT * FROM nomos_pg.events
                       WHERE ledger_id=%s AND operation_id=%s ORDER BY seq""",
                              (self.ledger_id, operation_id)).fetchall()

    def balances(self):
        return self.snapshot(include_orders=False)["balances"]

    def snapshot(self, include_orders=True):
        with self.transaction() as db:
            self._lock(db)
            self._expire(db)
            p = db.execute("""SELECT revision,held,committed,budget,
                       budget-held-committed AS available FROM nomos_pg.policy
                       WHERE ledger_id=%s""", (self.ledger_id,)).fetchone()
            result = {"revision": p.pop("revision"), "balances": p}
            if include_orders:
                rows = db.execute("""SELECT * FROM nomos_pg.operations
                         WHERE ledger_id=%s ORDER BY order_id""", (self.ledger_id,))
                result["operations"] = [_take(r, VISIBLE) for r in rows]
            return result
