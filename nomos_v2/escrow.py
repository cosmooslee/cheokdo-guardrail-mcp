"""P2-D. A sealed order catalog and a monotonically increasing local allowance.

One root allocates capacity. A local ledger consumes it without calling the root.
A missing, late or repeated grant can strand capacity but never makes it reusable.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
from pathlib import Path
from uuid import uuid4

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from psycopg.rows import dict_row

from .keys import public_id, sign, verify
from .ledger import Denied, MAX_AMOUNT, _positive, _valid_id, _validate
from .postgres import PgLedger, _confirmed, _install_orders

DOMAIN = "nomos.pg.escrow.ceiling.v1"
BINDING = ("root_id", "node", "ledger_id", "site", "principal", "catalog")
FIELDS = (*BINDING, "cap", "sequence")


def _digest(orders):
    # All identifiers are restricted ASCII without bars or newlines.
    h = hashlib.sha256()
    for job in sorted(orders):
        spec = orders[job]
        h.update(f"{job}|{spec['principal']}|{spec['carrier']}|{spec['amount']}\n".encode("ascii"))
    return h.hexdigest()


@contextmanager
def _admin(dsn, sync):
    with (psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as db,
          _confirmed(db), db.transaction()):
        db.execute("SET LOCAL synchronous_commit = on")
        db.execute("SET LOCAL client_min_messages = warning")
        db.execute("SET LOCAL lock_timeout = '15s'")
        if sync:
            db.execute("SELECT nomos_pg.require_sync('allocation')")
        yield db


def _site(db):
    # Physical replicas retain both the cluster and DB identity. Recreating
    # the database or reinstalling its schema must not reissue an old slice.
    return db.execute("""SELECT installation_id || ':' || system_identifier || ':' || d.oid AS site
             FROM nomos_pg.escrow_installation,pg_control_system(),pg_database d
             WHERE d.datname=current_database()""").fetchone()["site"]


def _install(dsn, sync):
    PgLedger.install(dsn, require_sync=sync)
    with _admin(dsn, sync) as db:
        db.execute("SELECT pg_advisory_xact_lock(722433910)")
        db.execute(Path(__file__).with_suffix(".sql").read_text(encoding="utf8"))
        db.execute("""INSERT INTO nomos_pg.escrow_installation VALUES (true,%s)
                      ON CONFLICT DO NOTHING""", (uuid4().hex,))
        return _site(db)


def _signed(row, key):
    body = {k: row[k] for k in FIELDS}
    return dict(body, signature=sign(key, DOMAIN, body))


def _verify(token, slot):
    if type(token) is not dict or token.keys() != {*FIELDS, "signature"}:
        raise Denied("malformed allocation")
    body = {k: token[k] for k in FIELDS}
    if (not _positive(body["cap"], MAX_AMOUNT) or type(body["sequence"]) is not int
            or not 0 <= body["sequence"] <= MAX_AMOUNT
            or any(body[k] != slot[k] for k in BINDING)
            or not verify(Ed25519PublicKey.from_public_bytes(bytes.fromhex(slot["authority"])),
                          DOMAIN, body, token["signature"])):
        raise Denied("invalid or misrouted allocation")
    return body


class Escrow:
    """Operator-only root. Never put the allocation key on admission workers."""

    def __init__(self, dsn, root_id, authority, *, require_sync=True):
        self.dsn, self.root_id = dsn, root_id
        self._key, self.require_sync = authority, require_sync

    @classmethod
    def create(cls, dsn, authority, issuer, provider, *, budget, ttl, plan, orders,
               require_sync=True):
        """plan maps each node to (exclusive principal, initial positive KRW)."""
        _validate(budget, ttl, orders)
        identities = public_id(authority.public_key()), public_id(issuer), public_id(provider)
        if len(set(identities)) != 3 or not isinstance(plan, dict) or not plan:
            raise ValueError("distinct roles and a nonempty plan required")
        plan = {node: tuple(spec) for node, spec in plan.items()}
        partitions = {}
        total = 0
        for node, (principal, cap) in plan.items():
            if (not _valid_id(node) or not _valid_id(principal) or principal in partitions
                    or not _positive(cap, MAX_AMOUNT)):
                raise ValueError("bad allocation or duplicate principal")
            partitions[principal] = {}
            total += cap
        if total > budget:
            raise ValueError("allocations exceed budget")
        for job, spec in orders.items():
            if spec["principal"] not in partitions:
                raise ValueError("unassigned order")
            partitions[spec["principal"]][job] = spec
        rid = uuid4().hex
        slots = [(rid, node, user, _digest(partitions[user]), uuid4().hex, cap)
                 for node, (user, cap) in plan.items()]
        _install(dsn, require_sync)
        with _admin(dsn, require_sync) as db:
            db.execute("""INSERT INTO nomos_pg.escrow_roots
                (root_id,authority,issuer,provider,ttl,budget,allocated,sync_required)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                       (rid, *identities, ttl, budget, total, require_sync))
            with db.cursor() as cur:
                cur.executemany("""INSERT INTO nomos_pg.escrow_nodes
                    (root_id,node,principal,catalog,ledger_id,cap)
                    VALUES (%s,%s,%s,%s,%s,%s)""", slots)
        return cls(dsn, rid, authority, require_sync=require_sync)

    def _root(self, db):
        row = db.execute("""SELECT * FROM nomos_pg.escrow_roots WHERE root_id=%s FOR UPDATE""",
                         (self.root_id,)).fetchone()
        if (not row or row["authority"] != public_id(self._key.public_key())
                or row["sync_required"] and not self.require_sync):
            raise Denied("unknown authority or weakened durability")
        return row

    def _node(self, db, node):
        row = db.execute("""SELECT * FROM nomos_pg.escrow_nodes WHERE root_id=%s AND node=%s""",
                         (self.root_id, node)).fetchone()
        if not row:
            raise Denied("unknown allocation")
        return row

    def snapshot(self):
        with _admin(self.dsn, self.require_sync) as db:
            root = self._root(db)
            allocated = db.execute("""SELECT sum(cap) AS total FROM nomos_pg.escrow_nodes
                                  WHERE root_id=%s""", (self.root_id,)).fetchone()["total"]
            if allocated != root["allocated"]:
                raise Denied("allocation mismatch")
            return dict(budget=root["budget"], allocated=int(allocated),
                        available=root["budget"]-int(allocated))

    def grant(self, node, request_id, amount):
        """Debit once per root-wide request ID. Return only after commit."""
        if not _valid_id(request_id) or not _valid_id(node) or not _positive(amount, MAX_AMOUNT):
            raise ValueError("invalid grant")
        with _admin(self.dsn, self.require_sync) as db:
            root = self._root(db)
            slot = self._node(db, node)
            if not slot["site"]:
                raise Denied("bind the allocation first")
            old = db.execute("""SELECT * FROM nomos_pg.escrow_grants
                             WHERE root_id=%s AND request_id=%s""",
                             (self.root_id, request_id)).fetchone()
            if old:
                if (old["node"], old["amount"]) != (node, amount):
                    raise Denied("conflicting grant retry")
                # A previous wait may have been cancelled after local commit.
                # Force a fresh WAL flush before handing out a replay.
                db.execute("""UPDATE nomos_pg.escrow_roots SET allocated=allocated
                           WHERE root_id=%s""", (self.root_id,))
                token = _signed(dict(slot, cap=old["cap"], sequence=old["sequence"]), self._key)
                if token["signature"] != old["signature"]:
                    raise Denied("inconsistent allocation history")
            else:
                if root["allocated"] + amount > root["budget"]:
                    raise Denied("insufficient unallocated capacity")
                db.execute("""UPDATE nomos_pg.escrow_roots SET allocated=allocated+%s
                           WHERE root_id=%s""", (amount, self.root_id))
                slot = db.execute("""UPDATE nomos_pg.escrow_nodes SET cap=cap+%s,
                           sequence=sequence+1 WHERE root_id=%s AND node=%s RETURNING *""",
                                  (amount, self.root_id, node)).fetchone()
                token = _signed(slot, self._key)
                db.execute("""INSERT INTO nomos_pg.escrow_grants
                    (root_id,request_id,node,amount,sequence,cap,signature)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                           (self.root_id, request_id, node, amount, token["sequence"],
                            token["cap"], token["signature"]))
        return token

    def attach(self, node, dsn, orders):
        """Commit the destination first. Never undo a binding on delivery failure."""
        if not isinstance(orders, dict):
            raise ValueError("expected node orders")
        _validate(1, 1, orders)
        orders = {job: dict(spec) for job, spec in orders.items()}
        digest = _digest(orders)
        site = _install(dsn, self.require_sync)
        with _admin(self.dsn, self.require_sync) as db:
            root = self._root(db)
            slot = self._node(db, node)
            if slot["catalog"] != digest or slot["site"] not in (None, site):
                raise Denied("wrong catalog or destination already bound")
            db.execute("""UPDATE nomos_pg.escrow_nodes SET site=%s WHERE root_id=%s AND node=%s""",
                       (site, self.root_id, node))
            slot.update(site=site, authority=root["authority"])
            token = _signed(slot, self._key)
        lid = slot["ledger_id"]
        with _admin(dsn, self.require_sync) as db:
            if _site(db) != site:
                raise Denied("destination changed")
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,77422))", (lid,))
            existing = db.execute("""SELECT * FROM nomos_pg.escrow_slots WHERE ledger_id=%s""",
                                  (lid,)).fetchone()
            _verify(token, existing or slot)
            if not existing:
                db.execute("""INSERT INTO nomos_pg.policy (ledger_id,issuer,provider,budget,ttl)
                              VALUES (%s,%s,%s,%s,%s)""",
                           (lid, root["issuer"], root["provider"], slot["cap"], root["ttl"]))
                _install_orders(db, lid, orders)
                db.execute("""INSERT INTO nomos_pg.escrow_slots
                     (ledger_id,root_id,node,site,authority,principal,catalog,sync_required,
                      cap,sequence,signature) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                           (lid, self.root_id, node, site, root["authority"], slot["principal"],
                            digest, root["sync_required"], slot["cap"], slot["sequence"],
                            token["signature"]))
        child = EscrowLedger(dsn, lid, require_sync=self.require_sync)
        try:
            if existing:
                child.apply(token)
            return child
        except BaseException:
            child.close()
            raise


class EscrowLedger(PgLedger):
    """Local execution uses the existing signed PostgreSQL reservation and worker path."""

    _escrow_client = True

    @classmethod
    def create(cls, *args, **kwargs):
        raise Denied("attach an allocation from its root")

    def __init__(self, dsn, ledger_id, *, require_sync=True, **kwargs):
        super().__init__(dsn, ledger_id, require_sync=require_sync, **kwargs)
        try:
            with self.transaction() as db:
                slot = self._slot(db)
                if _site(db) != slot["site"]:
                    raise Denied("misdirected database")
        except BaseException:
            self.close()
            raise

    def _slot(self, db):
        slot = db.execute("""SELECT s.*,p.budget FROM nomos_pg.escrow_slots s
             JOIN nomos_pg.policy p USING(ledger_id) WHERE s.ledger_id=%s""",
                          (self.ledger_id,)).fetchone()
        if (not slot or slot["budget"] != slot["cap"]
                or slot["sync_required"] and not self.require_sync):
            raise Denied("unbound ledger or weakened durability")
        _verify({k: slot[k] for k in (*FIELDS, "signature")}, slot)
        return slot

    def revise(self, *args, **kwargs):
        raise Denied("sealed catalog, use a signed allocation for top-ups")

    def apply(self, token):
        """Set a signed cumulative limit. Delivery order and replay do not add credit."""
        if type(token) is not dict:
            raise Denied("malformed allocation")
        token = token.copy()
        with self.transaction() as db:
            self._lock(db)
            slot = self._slot(db)
            body = _verify(token, slot)
            if body["sequence"] <= slot["sequence"]:
                if body["cap"] > slot["cap"]:
                    raise Denied("inconsistent obsolete allocation")
                return slot["cap"]
            if body["cap"] <= slot["cap"]:
                raise Denied("non-monotonic allocation")
            db.execute("""UPDATE nomos_pg.escrow_slots SET cap=%s,sequence=%s,signature=%s
                        WHERE ledger_id=%s""", (body["cap"], body["sequence"],
                                              token["signature"], self.ledger_id))
            db.execute("UPDATE nomos_pg.policy SET budget=%s WHERE ledger_id=%s",
                       (body["cap"], self.ledger_id))
            return body["cap"]
