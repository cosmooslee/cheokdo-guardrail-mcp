"""Bounded, single-ledger execution. Claim, provider and settlement commit separately."""
from __future__ import annotations

import json
import re

from psycopg.types.json import Jsonb

from .keys import public_id, verify
from .ledger import Denied, FIELDS, _take, _valid_id
from .pgproof import issue, verify_receipt
from .postgres import MANIFEST, _envelope

_ID = re.compile("[0-9a-f]{32}")
_LIMIT = 128


def _ids(values):
    if type(values) not in (list, tuple) or not 1 <= len(values) <= _LIMIT:
        raise Denied("expected 1..128 operation IDs")
    ids = list(values)
    if (any(type(v) is not str or not _ID.fullmatch(v) for v in ids)
            or len(set(ids)) != len(ids)):
        raise Denied("invalid or duplicate operation ID")
    return ids


def _grants(values, lid):
    if type(values) not in (list, tuple) or not 1 <= len(values) <= _LIMIT:
        raise Denied("invalid grant group")
    grants = []
    for value in values:
        if type(value) is not dict:
            raise Denied("invalid dispatch envelope")
        g = value.copy()
        if (g.keys() != set(FIELDS) or g["ledger_id"] != lid
                or any(type(g[k]) is not str or not _valid_id(g[k]) for k in FIELDS[:5])
                or any(type(g[k]) is not int for k in FIELDS[5:])):
            raise Denied("invalid dispatch envelope")
        grants.append(g)
    _ids([g["operation_id"] for g in grants])
    return grants


def _verify_claims(db, lid, issuer, rows):
    # Each issuer signature covers one bounded manifest. Check a manifest
    # once, then check each operation against the exact signed tuple.
    mids = list({r["manifest_id"] for r in rows})
    manifests = db.execute("""SELECT manifest_id,members,signature FROM nomos_pg.manifests
                          WHERE ledger_id=%s AND manifest_id=ANY(%s) FOR SHARE""", (lid, mids))
    records = {r["manifest_id"]: r for r in manifests}
    accepted = {}
    for row in rows:
        mid = row["manifest_id"]
        context = (row["revision"], row["issued_at"], row["expires_at"], mid)
        if context not in accepted:
            doc = records.get(mid)
            if not doc or not verify(issuer, MANIFEST, _envelope(lid, *context, doc["members"]),
                                     doc["signature"]):
                raise Denied("invalid issuer signature")
            try:
                items = json.loads(doc["members"])
                if type(items) is not list or not 1 <= len(items) <= _LIMIT:
                    raise Denied("invalid manifest length")
                if (any(type(x) is not dict or type(x["cost_krw"]) is not int for x in items)
                        or len({x["op"] for x in items}) != len(items)
                        or len({x["job"] for x in items}) != len(items)):
                    raise Denied("invalid manifest members")
                accepted[context] = {(x["op"], x["job"], x["actor"], x["fleet"], x["cost_krw"])
                                     for x in items}
            except (TypeError, KeyError, ValueError, RecursionError) as exc:
                raise Denied("invalid manifest") from exc
        if (row["operation_id"], row["order_id"], row["principal"], row["carrier"],
                row["amount"]) not in accepted[context]:
            raise Denied("operation outside signed manifest")


class BatchExecution:
    """Trusted PgWorker methods. Input order is preserved, including on recovery."""

    def claim_many(self, operation_ids):
        ids = _ids(operation_ids)
        lid = self.ledger.ledger_id
        with self.ledger.transaction() as db:
            p = self.ledger._lock(db)
            if p["issuer"] != public_id(self.issuer):
                raise Denied("wrong issuer")
            changes = db.execute("""UPDATE nomos_pg.operations o SET state='CLAIMED'
                FROM nomos_pg.orders c
                WHERE o.ledger_id=%s AND o.operation_id=ANY(%s) AND o.state='RESERVED'
                  AND o.revision=%s
                  AND (o.ledger_id,o.order_id,o.principal,o.carrier,o.amount)=
                      (c.ledger_id,c.order_id,c.principal,c.carrier,c.amount)
                  AND o.issued_at<=floor(extract(epoch FROM clock_timestamp()))+1
                  AND o.expires_at>floor(extract(epoch FROM clock_timestamp()))
                RETURNING o.*""", (lid, ids, p["revision"])).fetchall()
            if len(changes) != len(ids):
                raise Denied("group contains an ineligible operation")
            _verify_claims(db, lid, self.issuer, changes)
            grants = {r["operation_id"]: _take(r, FIELDS) for r in changes}
        return [grants[op] for op in ids]

    def record_many(self, grants):
        """Simulated sink. Existing receipts always win, including refusals."""
        lid = self.ledger.ledger_id
        grants = _grants(grants, lid)
        ids = [g["operation_id"] for g in grants]
        with self.ledger.transaction() as db:
            # Serialize overlapping provider groups. A racing scalar insertion
            # is arbitrated by the unique ticket indexes below.
            p = self.ledger._lock(db)
            if p["provider"] != public_id(self.key.public_key()):
                raise Denied("wrong provider")
            existing = db.execute("""SELECT operation_id,envelope,result,signature
                FROM nomos_pg.tickets WHERE ledger_id=%s AND operation_id=ANY(%s)
                FOR SHARE""", (lid, ids)).fetchall()
            by_id = {r["operation_id"]: r for r in existing}
            evidence, fresh, cache = {}, [], {}
            for grant in grants:
                op = grant["operation_id"]
                row = by_id.get(op)
                if not row:
                    fresh.append(grant)
                    continue
                if (row["envelope"] != grant or not verify_receipt(
                        db, self.provider, grant, row["result"], row["signature"], cache)):
                    raise Denied("bad previous receipt")
                evidence[op] = _take(row, ("result", "signature"))
            if fresh:
                members, signature = issue(self.key, lid, fresh)
                inserted = db.execute("""INSERT INTO nomos_pg.tickets
                       (ledger_id,operation_id,order_id,envelope,result,signature)
                    SELECT o.ledger_id,o.operation_id,o.order_id,g,'COMMITTED',%s
                    FROM jsonb_array_elements(%s::jsonb) AS x(g)
                    JOIN nomos_pg.operations o ON o.ledger_id=%s
                         AND o.operation_id=g->>'operation_id'
                    WHERE o.state IN ('CLAIMED','UNKNOWN') AND to_jsonb(o) @> g
                    ORDER BY o.operation_id ON CONFLICT DO NOTHING""",
                                      (signature, Jsonb(fresh), lid)).rowcount
                if inserted != len(fresh):
                    # Never publish a signed set containing a losing proposal.
                    raise Denied("missing claim or concurrent provider outcome")
                db.execute("""INSERT INTO nomos_pg.receipt_sets(ledger_id,signature,members)
                              VALUES (%s,%s,%s)""", (lid, signature, members))
                for grant in fresh:
                    evidence[grant["operation_id"]] = dict(result="COMMITTED", signature=signature)
        return [evidence[op] for op in ids]

    def reconcile_many(self, operation_ids):
        """Settle only exact durable evidence. Replaying a final result is free."""
        ids = _ids(operation_ids)
        lid = self.ledger.ledger_id
        with self.ledger.transaction() as db:
            p = self.ledger._lock(db)
            if p["provider"] != public_id(self.provider):
                raise Denied("wrong provider")
            rows = db.execute("""SELECT o.*,t.envelope,t.result,t.signature
                FROM nomos_pg.operations o JOIN nomos_pg.tickets t
                USING (ledger_id,operation_id,order_id)
                WHERE o.ledger_id=%s AND o.operation_id=ANY(%s) FOR SHARE OF t""",
                              (lid, ids)).fetchall()
            if len(rows) != len(ids):
                raise Denied("missing durable evidence")
            results, cache, pending = {}, {}, []
            held = charged = 0
            for row in rows:
                grant = _take(row, FIELDS)
                op, result, sig = row["operation_id"], row["result"], row["signature"]
                if (row["envelope"] != grant or not verify_receipt(
                        db, self.provider, grant, result, sig, cache)):
                    raise Denied("invalid receipt")
                results[op] = result
                if row["state"] == result and row["receipt"] == sig:
                    continue
                if row["state"] not in ("CLAIMED", "UNKNOWN"):
                    raise Denied("invalid settlement")
                pending.append(op)
                held += row["amount"]
                if result == "COMMITTED":
                    charged += row["amount"]
            if pending:
                changed = db.execute("""UPDATE nomos_pg.operations o
                    SET state=t.result,receipt=t.signature FROM nomos_pg.tickets t
                    WHERE o.ledger_id=%s AND o.operation_id=ANY(%s)
                      AND o.state IN ('CLAIMED','UNKNOWN')
                      AND (o.ledger_id,o.operation_id,o.order_id)=
                          (t.ledger_id,t.operation_id,t.order_id)""", (lid, pending)).rowcount
                if changed != len(pending):
                    raise Denied("settlement state changed")
                db.execute("""UPDATE nomos_pg.policy SET held=held-%s,committed=committed+%s
                              WHERE ledger_id=%s""", (held, charged, lid))
        return [results[op] for op in ids]

    def run_many(self, operation_ids):
        ids = _ids(operation_ids)
        grants = self.claim_many(ids)
        try:
            self.record_many(grants)
            return self.reconcile_many(ids)
        except Exception:
            try:
                with self.ledger.transaction() as db:
                    self.ledger._lock(db)
                    db.execute("""UPDATE nomos_pg.operations SET state='UNKNOWN'
                        WHERE ledger_id=%s AND operation_id=ANY(%s) AND state='CLAIMED'""",
                               (self.ledger.ledger_id, ids))
            except Exception:
                # Even without a status update, a claim keeps the entire hold.
                pass
            raise
