"""Bounded, single-ledger execution. Claim, provider and settlement commit separately."""
from __future__ import annotations

import re

import psycopg
from psycopg.types.json import Jsonb

from .keys import public_id, verify
from .ledger import Denied, FIELDS, _take, _valid_id
from .pgproof import authenticated_body, exact_envelope, issue, verify_receipt
from .postgres import MANIFEST, _confirmed, _envelope, _members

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


def _verify_claims(lid, issuer, rows, manifests):
    # Check a manifest once, then verify each operation's exact signed tuple.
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
            accepted[context] = _members(doc["members"])
        if (row["operation_id"], row["order_id"], row["principal"], row["carrier"],
                row["amount"]) not in accepted[context]:
            raise Denied("operation outside signed manifest")


class BatchExecution:
    """Trusted PgWorker methods. Input order is preserved, including on recovery."""

    def _claim_confirmed(self, ids, hint):
        lid = self.ledger.ledger_id
        mid, issued, expires, rev, body, sig = hint
        proof = _envelope(lid, rev, issued, expires, mid, body)
        if not verify(self.issuer, MANIFEST, proof, sig):
            raise Denied("bad manifest hint")
        members = _members(body)
        if len(members) != len(ids) or {row[0] for row in members} != set(ids):
            return None
        grants = {op: dict(operation_id=op, ledger_id=lid, order_id=job, principal=actor,
                           carrier=fleet, amount=cost, revision=rev, issued_at=issued,
                           expires_at=expires) for op, job, actor, fleet, cost in members}
        guard = "nomos_pg.require_sync(%s)" if self.ledger.require_sync else "%s"
        query = "SELECT nomos_pg.claim_manifest(" + guard + ",%s,%s,%s,%s,%s,%s,%s) AS n"
        params = (lid, public_id(self.issuer), mid, issued, expires, rev, body, sig)
        try:
            with self.ledger.pool.connection() as db, _confirmed(db):
                if db.execute(query, params).fetchone()["n"] != len(ids):
                    raise Denied("incomplete claim")
        except psycopg.Error as exc:
            if exc.sqlstate == "N0004":
                raise Denied("manifest is no longer eligible") from exc
            raise
        return [grants[op] for op in ids]

    def claim_many(self, operation_ids):
        ids = _ids(operation_ids)
        lid = self.ledger.ledger_id
        hint = self.ledger._confirmed_group
        if hint:
            grants = self._claim_confirmed(ids, hint)
            if grants is not None:
                return grants
        with self.ledger.transaction() as db:
            # Pipeline ordered statements after the replication guard.
            # Commit only after every member has passed issuer verification.
            with db.pipeline():
                db.execute("""SELECT 1 FROM nomos_pg.policy WHERE ledger_id=%s
                              FOR NO KEY UPDATE""", (lid,))
                changed = db.execute("""UPDATE nomos_pg.operations o SET state='CLAIMED'
                    FROM nomos_pg.orders c, nomos_pg.policy p
                    WHERE o.ledger_id=%s AND o.operation_id=ANY(%s) AND o.state='RESERVED'
                      AND p.ledger_id=o.ledger_id AND p.issuer=%s AND p.revision=o.revision
                      AND (o.ledger_id,o.order_id,o.principal,o.carrier,o.amount)=
                          (c.ledger_id,c.order_id,c.principal,c.carrier,c.amount)
                      AND o.issued_at<=floor(extract(epoch FROM clock_timestamp()))+1
                      AND o.expires_at>floor(extract(epoch FROM clock_timestamp()))
                    RETURNING o.*""", (lid, ids, public_id(self.issuer)))
                manifests = db.execute("""SELECT manifest_id,members,signature
                        FROM nomos_pg.manifests WHERE ledger_id=%s AND manifest_id IN (
                            SELECT manifest_id FROM nomos_pg.operations
                            WHERE ledger_id=%s AND operation_id=ANY(%s)) FOR SHARE""", (lid, lid, ids))
            changes = changed.fetchall()
            if len(changes) != len(ids):
                raise Denied("group contains an ineligible operation")
            _verify_claims(lid, self.issuer, changes, manifests)
            # Row locks and signature checks can span the end of a grant.
            clock = db.execute("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS ts")
            now = clock.fetchone()["ts"]
            if any(r["expires_at"] <= now or r["issued_at"] > now + 1 for r in changes):
                raise Denied("claim outside time window")
            grants = {r["operation_id"]: _take(r, FIELDS) for r in changes}
        return [grants[op] for op in ids]

    def _commit_group(self, action, body, signature):
        # One durable SQL call per phase. The replication preflight is a
        # volatile argument. _confirmed also rejects cancelled SyncRep waits.
        lid = self.ledger.ledger_id
        query = {"record": "SELECT nomos_pg.record_group(",
                 "settle": "SELECT nomos_pg.settle_group("}[action]
        guard = "nomos_pg.require_sync(%s)" if self.ledger.require_sync else "%s"
        query += guard + ",%s,%s,%s) AS ok"
        params = (lid, public_id(self.provider), body, signature)
        try:
            with self.ledger.pool.connection() as db, _confirmed(db):
                return db.execute(query, params).fetchone()["ok"]
        except psycopg.Error as exc:
            if exc.sqlstate == "N0003":
                return False
            raise

    def record_many(self, grants):
        """Simulated sink. Existing receipts always win, including refusals."""
        lid = self.ledger.ledger_id
        grants = _grants(grants, lid)
        ids = [g["operation_id"] for g in grants]
        if public_id(self.key.public_key()) != public_id(self.provider):
            raise Denied("wrong provider")
        members, signature = issue(self.key, lid, grants)
        if self._commit_group("record", members, signature):
            return [dict(result="COMMITTED", signature=signature) for _ in ids]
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
                if (not exact_envelope(row["envelope"], grant) or not verify_receipt(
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
                if (not exact_envelope(row["envelope"], grant) or not verify_receipt(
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
            receipts = self.record_many(grants)
            sig = receipts[0]["signature"]
            if (len(receipts) == len(ids)
                    and all(r["signature"] == sig and r["result"] == "COMMITTED" for r in receipts)):
                body = authenticated_body(self.provider, self.ledger.ledger_id, grants, sig)
                if body and self._commit_group("settle", body, sig):
                    return ["COMMITTED"] * len(ids)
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
