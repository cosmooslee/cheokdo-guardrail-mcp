"""Operator-only P2-H snapshot. No private key, broker, provider or write path."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row

from .escrow import FIELDS, _site, _verify
from .gateway import _number, _unique
from .keys import verify
from .ledger import Denied, MAX_AMOUNT
from .native import CLAIM, FID, TICKET
from .shared_broker import SCOPE
from .shared_service import _private, require

DEFAULT_AGE = 900
REPORTER = "cheokdo_reporter"


def _threshold(value):
    require(type(value) is int and 0 <= value <= 2_147_483_647)


def settings(path):
    _private(path)
    config = json.loads(Path(path).read_text(encoding="utf8"), object_pairs_hook=_unique,
                        parse_float=_number, parse_constant=_number)
    require(type(config) is dict and config.keys() == {"ledger_id", "scope", "dsn"})
    require(re.fullmatch("[0-9a-f]{32}", config["ledger_id"]) and SCOPE.fullmatch(config["scope"]))
    params = conninfo_to_dict(config["dsn"])
    hosts = params.get("host", "").split(",")
    require(params.get("user") == REPORTER and params.get("dbname") and all(hosts)
            and not {"service", "hostaddr", "options", "password"} & params.keys()
            and (all(h.startswith("/") for h in hosts) or params.get("sslmode") == "verify-full"))
    return config


def _check_frame(row, ledger_id, scope, issuer, provider):
    require(row["scope"] == scope and type(row["fid"]) is str and FID.fullmatch(row["fid"])
            and type(row["issued"]) is int and type(row["plan"]) is str and row["inline"] is False)
    claim = dict(scope=scope, fid=row["fid"], issued=row["issued"], plan=row["plan"], inline=0)
    require(verify(issuer, CLAIM, claim, row["sig"]))
    if row["outcome"] is not None:
        require(row["outcome"] in ("COMMITTED", "REJECTED")
                and verify(provider, TICKET, dict(claim, sig=row["sig"], result=row["outcome"]),
                           row["proof"]))
    else:
        require(row["proof"] is None)
    try:
        [[lid, amount, [pos]]] = json.loads(row["plan"])
    except (ValueError, TypeError, RecursionError) as error:
        raise Denied("expected one shared order") from error
    require(lid == ledger_id and type(amount) is int and 0 < amount <= MAX_AMOUNT
            and type(pos) is int and 0 <= pos < 1_000_000
            and json.dumps([[lid, amount, [pos]]], separators=(",", ":")) == row["plan"]
            and row["used"] is True and type(row["price"]) is int and amount == row["price"])
    return pos, amount


def summarize(rows, *, ledger_id, scope, issuer, provider, held, min_age_seconds):
    """Validate all pending charges before returning any subset of the hold."""
    _threshold(min_age_seconds)
    require(type(held) is int and 0 <= held <= MAX_AMOUNT)
    require(re.fullmatch("[0-9a-f]{32}", ledger_id) and SCOPE.fullmatch(scope))
    positions = set()
    total = evidence = count = aged = 0
    oldest = None
    for row in rows:
        pos, amount = _check_frame(row, ledger_id, scope, issuer, provider)
        age = row["age_seconds"]
        require(type(age) is int and age >= 0 and pos not in positions)
        positions.add(pos)
        total += amount
        evidence += int(row["outcome"] is not None)
        oldest = age if oldest is None else max(oldest, age)
        if age >= min_age_seconds:
            count += 1
            aged += amount
    require(total == held)
    return dict(pending_count=len(positions), held_krw=total, oldest_seconds=oldest,
                with_evidence_count=evidence, min_age_seconds=min_age_seconds,
                long_pending_count=count, long_held_krw=aged,
                long_oldest_seconds=oldest if count else None)


# Reject write authority even if the operator accidentally grants it after setup.
_ROLE = """
SELECT clock_timestamp() AS sampled,
  current_user = 'cheokdo_reporter' AND session_user = current_user
  AND current_setting('transaction_read_only')='on'
  AND current_setting('transaction_isolation')='repeatable read'
  AND NOT pg_is_in_recovery()
  AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
  AND NOT pg_has_role(r.oid, 'pg_database_owner', 'MEMBER')
  AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid)
  AND NOT has_schema_privilege('nomos_pg','CREATE')
  AND NOT EXISTS (SELECT FROM pg_class c WHERE c.relnamespace='nomos_pg'::regnamespace
        AND c.relkind IN ('r','p','v','f')
        AND (has_table_privilege(c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
             OR has_any_column_privilege(c.oid,'INSERT,UPDATE')))
  AND NOT EXISTS (SELECT FROM pg_proc p WHERE p.pronamespace='nomos_pg'::regnamespace
        AND p.oid <> 'nomos_pg.shared_sync_observed()'::regprocedure
        AND has_function_privilege(p.oid,'EXECUTE')) AS allowed
FROM pg_roles r WHERE rolname=current_user
"""

# A signed outcome can precede frame_finish. Only frame_settled releases a hold.
# Keep invalid or missing page rows visible to verification. Never silently drop
# one from the outstanding total. Frame age starts at database admission.
_ROWS = """
SELECT c.fid,c.scope,c.sig,c.inline,c.issued,c.plan,t.outcome,t.proof,
       floor(extract(epoch FROM (%s::timestamptz-c.claimed_at)))::bigint AS age_seconds,
       get_bit(p.used,mod(x.pos,128))=1 AS used,
       CASE WHEN p.repetitions IS NULL THEN p.prices[mod(x.pos,128)+1]
            WHEN mod(x.pos,128)<p.repetitions THEN p.prices[1] END AS price
FROM nomos_pg.frame_claims c
LEFT JOIN nomos_pg.frame_tickets t USING(fid)
CROSS JOIN LATERAL (SELECT (c.plan::jsonb #>> '{0,2,0}')::int AS pos) x
LEFT JOIN nomos_pg.frame_pages p ON p.ledger_id=%s AND p.page=x.pos/128
WHERE c.scope=%s AND NOT EXISTS (SELECT FROM nomos_pg.frame_settled s WHERE s.fid=c.fid)
"""


def _binding(db, ledger_id, scope):
    row = db.execute("""
        SELECT s.*,p.held,p.budget,p.issuer,p.provider,p.ttl
        FROM nomos_pg.escrow_slots s JOIN nomos_pg.policy p USING(ledger_id)
        JOIN nomos_pg.frame_books b USING(ledger_id) JOIN nomos_pg.shared_providers v USING(scope)
        WHERE s.ledger_id=%s AND b.scope=%s AND s.sync_required AND p.revision=1
          AND p.budget=s.cap AND (SELECT count(ledger_id) FROM nomos_pg.frame_books)=1
        """, (ledger_id, scope)).fetchone()
    require(row and _site(db) == row["site"])
    _verify({key: row[key] for key in (*FIELDS, "signature")}, row)
    identity = [row[k] for k in ("site", "root_id", "authority", "issuer", "provider",
                                 "ttl", "ledger_id", "catalog")]
    encoded = json.dumps(identity, separators=(",", ":")).encode()
    require(hashlib.sha256(encoded).hexdigest() == scope)
    return row


def report(config, min_age_seconds=DEFAULT_AGE):
    """Run with a parsed operator configuration in one bounded read-only snapshot."""
    _threshold(min_age_seconds)
    lid, scope = config["ledger_id"], config["scope"]
    with psycopg.connect(config["dsn"], row_factory=dict_row, connect_timeout=5,
                         options="-c default_transaction_read_only=on -c search_path=pg_catalog "
                                 "-c statement_timeout=15000 -c lock_timeout=2000 "
                                 "-c idle_in_transaction_session_timeout=30000") as db:
        db.read_only = True
        db.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        require(db.info.server_version // 10000 == 16)
        access = db.execute(_ROLE).fetchone()
        require(access and access["allowed"])
        moment = access["sampled"]
        book = _binding(db, lid, scope)
        key = Ed25519PublicKey.from_public_bytes
        with db.cursor(name="pending_snapshot") as cursor:
            cursor.execute(_ROWS, (moment, lid, scope))
            result = summarize(cursor, ledger_id=lid, scope=scope, held=book["held"],
                               issuer=key(bytes.fromhex(book["issuer"])),
                               provider=key(bytes.fromhex(book["provider"])),
                               min_age_seconds=min_age_seconds)
        observed = db.execute("SELECT nomos_pg.shared_sync_observed() AS sync").fetchone()["sync"]
        return dict(state="OK" if observed else "DEGRADED", as_of=moment.isoformat(), **result)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--min-age-seconds", type=int, default=DEFAULT_AGE)
    args = parser.parse_args()
    try:
        require(os.getuid() == os.geteuid() != 0)
        data = report(settings(args.config), args.min_age_seconds)
    except Exception:
        parser.exit(1, "Snapshot unavailable. Check reporter privileges, primary and binding.\n")
    print(json.dumps(data, sort_keys=True))
    if data["state"] != "OK":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
