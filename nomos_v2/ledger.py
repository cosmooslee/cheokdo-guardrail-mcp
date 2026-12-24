"""A single dispatch budget per local DB. All writes serialize before reading."""
from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from contextlib import closing, contextmanager, nullcontext
from pathlib import Path
from uuid import uuid4

from .keys import public_id, sign, verify

GRANT = "nomos.dispatch.grant.v2"
RECEIPT = "nomos.dispatch.receipt.v2"
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
MAX_AMOUNT = 10**15
FIELDS = ("operation_id", "ledger_id", "order_id", "principal", "carrier",
          "amount", "revision", "issued_at", "expires_at")
VISIBLE = ("operation_id", "order_id", "amount", "expires_at", "state")


class Denied(Exception):
    """Expected, fail-closed request rejection."""


SCHEMA = """
CREATE TABLE policy (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    ledger_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    provider TEXT NOT NULL,
    revision INTEGER NOT NULL,
    budget INTEGER NOT NULL CHECK(budget>0),
    ttl INTEGER NOT NULL CHECK(ttl>0)
);
CREATE TABLE orders (
    order_id TEXT PRIMARY KEY NOT NULL,
    principal TEXT NOT NULL,
    carrier TEXT NOT NULL,
    amount INTEGER NOT NULL CHECK(amount>0)
);
CREATE TABLE operations (
    operation_id TEXT PRIMARY KEY NOT NULL, ledger_id TEXT NOT NULL,
    order_id TEXT UNIQUE NOT NULL, principal TEXT NOT NULL,
    carrier TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount>0),
    revision INTEGER NOT NULL, issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at),
    signature TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN
       ('RESERVED','CLAIMED','UNKNOWN','COMMITTED','REJECTED','EXPIRED','REVOKED')),
    receipt TEXT
);
CREATE INDEX pending ON operations(state,expires_at);
CREATE TABLE events (
    seq INTEGER PRIMARY KEY, operation_id TEXT NOT NULL,
    state TEXT NOT NULL, at INTEGER NOT NULL,
    FOREIGN KEY(operation_id) REFERENCES operations(operation_id)
);
CREATE TRIGGER history_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER history_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER created AFTER INSERT ON operations
BEGIN INSERT INTO events(operation_id,state,at)
      VALUES(NEW.operation_id,NEW.state,CAST(strftime('%s','now') AS INTEGER)); END;
CREATE TRIGGER changed AFTER UPDATE OF state ON operations
BEGIN INSERT INTO events(operation_id,state,at)
      VALUES(NEW.operation_id,NEW.state,CAST(strftime('%s','now') AS INTEGER)); END;
CREATE TRIGGER transition BEFORE UPDATE ON operations WHEN NOT (
  (OLD.state='RESERVED' AND NEW.state IN ('EXPIRED','REVOKED','CLAIMED')) OR
  (OLD.state='CLAIMED' AND NEW.state='UNKNOWN') OR
  (OLD.state IN ('CLAIMED','UNKNOWN') AND NEW.state IN ('COMMITTED','REJECTED'))
)
BEGIN SELECT RAISE(ABORT,'illegal transition'); END;
"""


def _valid_id(value):
    return isinstance(value, str) and bool(IDENT.fullmatch(value))


def _positive(value, maximum=MAX_AMOUNT):
    return type(value) is int and 0 < value <= maximum


def _validate(budget, ttl, orders):
    if not _positive(budget) or not _positive(ttl, 86400) or not isinstance(orders, dict):
        raise ValueError("invalid budget, TTL or orders")
    for name, spec in orders.items():
        if (not _valid_id(name) or not isinstance(spec, dict)
                or set(spec) != {"principal", "carrier", "amount"}
                or not _valid_id(spec["principal"]) or not _valid_id(spec["carrier"])
                or not _positive(spec["amount"])):
            raise ValueError("invalid dispatch policy")


def _install(db, orders):
    db.execute("DELETE FROM orders")
    db.executemany("INSERT INTO orders VALUES (?,?,?,?)", (
        (k, v["principal"], v["carrier"], v["amount"]) for k, v in orders.items()))


def _row(db, operation_id):
    row = db.execute("SELECT * FROM operations WHERE operation_id=?", (operation_id,)).fetchone()
    if row is None:
        raise Denied("unknown operation")
    return row


def _policy(db):
    policy = db.execute("SELECT * FROM policy WHERE singleton=1").fetchone()
    if not policy:
        raise Denied("missing policy")
    return policy


def _totals(db):
    row = db.execute("""
        SELECT coalesce(sum(CASE WHEN state='COMMITTED' THEN amount ELSE 0 END),0),
               coalesce(sum(CASE WHEN state IN ('RESERVED','CLAIMED','UNKNOWN')
                             THEN amount ELSE 0 END),0) FROM operations
    """).fetchone()
    budget = _policy(db)["budget"]
    return dict(budget=budget, committed=row[0], held=row[1], available=budget-row[0]-row[1])


def _take(row, fields):
    return {k: row[k] for k in fields}


def _expire(db, now):
    return db.execute("""UPDATE operations SET state='EXPIRED'
                         WHERE state='RESERVED' AND expires_at<=?""", (now,)).rowcount


def create_file(path):
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))


# Queue writers locally instead of making every thread poll SQLite's busy
# handler. SQLite BEGIN IMMEDIATE remains the cross-process authority.
_WRITERS = tuple(threading.Lock() for _ in range(64))


@contextmanager
def transaction(path, write=True):
    # Never silently create an empty ledger when a mount or filename changes.
    uri = Path(path).resolve().as_uri() + "?mode=rw"
    queue = _WRITERS[hash(uri) % len(_WRITERS)] if write else nullcontext()
    with queue, closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=15)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        with db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db


class Ledger:
    def __init__(self, path, clock=time.time):
        self.path = Path(path)
        self.clock = clock

    @classmethod
    def create(cls, path, issuer, provider, *, budget, ttl, orders):
        _validate(budget, ttl, orders)
        if public_id(issuer) == public_id(provider):
            raise ValueError("separate issuer and provider keys required")
        create_file(path)
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
            db.execute("INSERT INTO policy VALUES (1,?,?,?,1,?,?)",
                       (uuid4().hex, public_id(issuer), public_id(provider), budget, ttl))
            _install(db, orders)
        return cls(path)

    def revise(self, expected_revision, *, budget, ttl, orders):
        """Privileged administrative operation. In-flight effects stay charged."""
        _validate(budget, ttl, orders)
        with transaction(self.path) as db:
            p = _policy(db)
            if type(expected_revision) is not int or expected_revision != p["revision"]:
                raise Denied("stale revision")
            db.execute("UPDATE operations SET state='REVOKED' WHERE state='RESERVED'")
            totals = _totals(db)
            if totals["committed"] + totals["held"] > budget:
                raise Denied("outstanding obligations exceed new limit")
            _install(db, orders)
            db.execute("UPDATE policy SET budget=?,ttl=?,revision=revision+1", (budget, ttl))
            return expected_revision + 1

    def reserve(self, principal, order_id, key):
        if not _valid_id(principal) or not _valid_id(order_id):
            raise Denied("not authorized")
        with transaction(self.path) as db:
            p = _policy(db)
            if public_id(key.public_key()) != p["issuer"]:
                raise Denied("wrong issuer")
            spec = db.execute("SELECT * FROM orders WHERE principal=? AND order_id=?",
                              (principal, order_id)).fetchone()
            if not spec:
                raise Denied("not authorized")
            now = int(self.clock())
            _expire(db, now)
            prev = db.execute("SELECT * FROM operations WHERE order_id=?", (order_id,)).fetchone()
            if prev:
                if any(prev[k] != spec[k] for k in spec.keys()):
                    raise Denied("order conflict")
                return _take(prev, VISIBLE)
            if spec["amount"] > _totals(db)["available"]:
                raise Denied("insufficient budget")
            grant = dict(operation_id=uuid4().hex, ledger_id=p["ledger_id"], **dict(spec),
                         revision=p["revision"], issued_at=now, expires_at=now+p["ttl"])
            signature = sign(key, GRANT, grant)
            db.execute("""INSERT INTO operations
                (operation_id,ledger_id,order_id,principal,carrier,amount,revision,
                 issued_at,expires_at,signature,state) VALUES
                (:operation_id,:ledger_id,:order_id,:principal,:carrier,:amount,:revision,
                 :issued_at,:expires_at,:signature,'RESERVED')""",
                       dict(grant, signature=signature))
            return _take(dict(grant, state="RESERVED"), VISIBLE)

    def status(self, principal, order_id):
        if not _valid_id(principal) or not _valid_id(order_id):
            raise Denied("not authorized")
        with transaction(self.path) as db:
            _expire(db, int(self.clock()))
            row = db.execute("""SELECT op.* FROM operations op JOIN orders o
                              ON op.order_id=o.order_id AND op.principal=o.principal
                              WHERE op.principal=? AND op.order_id=?""",
                             (principal, order_id)).fetchone()
            if not row:
                raise Denied("not authorized")
            return _take(row, VISIBLE)

    def balances(self):
        with transaction(self.path) as db:
            _expire(db, int(self.clock()))
            return _totals(db)

    def claim(self, operation_id, issuer):
        """Internal worker call. Commit a single-use claim BEFORE provider I/O."""
        with transaction(self.path) as db:
            now = int(self.clock())
            p, row = _policy(db), _row(db, operation_id)
            grant = _take(row, FIELDS)
            spec = db.execute("SELECT * FROM orders WHERE order_id=?",
                              (row["order_id"],)).fetchone()
            if (row["state"] != "RESERVED" or row["revision"] != p["revision"]
                    or row["ledger_id"] != p["ledger_id"] or now < row["issued_at"]
                    or public_id(issuer) != p["issuer"] or not spec
                    or any(row[k] != spec[k] for k in spec.keys())
                    or not verify(issuer, GRANT, grant, row["signature"])
                    or _totals(db)["available"] < 0):
                raise Denied("claim rejected")
            if now >= row["expires_at"]:
                _expire(db, now)
            else:
                changed = db.execute("""UPDATE operations SET state='CLAIMED'
                    WHERE operation_id=? AND state='RESERVED'""", (operation_id,)).rowcount
                if changed != 1:
                    raise Denied("already claimed")
                return grant
        raise Denied("expired")

    def unknown(self, operation_id):
        with transaction(self.path) as db:
            db.execute("""UPDATE operations SET state='UNKNOWN'
                WHERE operation_id=? AND state='CLAIMED'""", (operation_id,))

    def settle(self, operation_id, provider, evidence):
        with transaction(self.path) as db:
            row = _row(db, operation_id)
            if (not isinstance(evidence, dict)
                    or set(evidence) != {"result", "signature"}
                    or evidence["result"] not in ("COMMITTED", "REJECTED")
                    or public_id(provider) != _policy(db)["provider"]):
                raise Denied("bad provider evidence")
            state = evidence["result"]
            proof = dict(_take(row, FIELDS), result=state)
            if not verify(provider, RECEIPT, proof, evidence["signature"]):
                raise Denied("bad provider evidence")
            if row["state"] == state and row["receipt"] == evidence["signature"]:
                return state
            if row["state"] not in ("CLAIMED", "UNKNOWN"):
                raise Denied("invalid settlement")
            db.execute("UPDATE operations SET state=?,receipt=? WHERE operation_id=?",
                       (state, evidence["signature"], operation_id))
            return state

    def history(self, operation_id):
        with transaction(self.path, False) as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM events WHERE operation_id=? ORDER BY seq", (operation_id,))]

    def snapshot(self):
        with transaction(self.path) as db:
            _expire(db, int(self.clock()))
            return {"revision": _policy(db)["revision"], "balances": _totals(db),
                    "operations": [_take(row, VISIBLE) for row in db.execute(
                        "SELECT * FROM operations ORDER BY rowid")]}
