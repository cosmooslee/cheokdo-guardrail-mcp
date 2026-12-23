"""Trusted PostgreSQL worker. The shared ticket table models a durable provider.

Claim, issuance of the provider receipt and settlement are separate commits.
No command or network request is sent to an actual carrier.
"""
from __future__ import annotations

import argparse
import json
import os

from psycopg.types.json import Jsonb

from .escrow import EscrowLedger
from .keys import load_private, load_public, public_id, sign
from .ledger import FIELDS, RECEIPT, Denied
from .postgres import PgLedger
from .pgproof import exact_envelope, verify_receipt
from .pgbatch import BatchExecution


class PgWorker(BatchExecution):
    def __init__(self, ledger: PgLedger, issuer, provider):
        self.ledger = ledger
        self.issuer = issuer
        self.key = provider
        self.provider = provider.public_key()
        identity = ledger.identity()
        if (identity["ledger_id"] != ledger.ledger_id
                or identity["issuer"] != public_id(issuer)
                or identity["provider"] != public_id(self.provider)):
            raise Denied("worker identity mismatch")

    def record(self, grant, *, reject=False):
        """Commit one ticket or permanent refusal. A late caller sees the winner."""
        if (type(grant) is not dict or grant.keys() != set(FIELDS)
                or grant["ledger_id"] != self.ledger.ledger_id):
            raise Denied("wrong dispatch envelope")
        result = "REJECTED" if reject else "COMMITTED"
        signature = sign(self.key, RECEIPT, dict(grant, result=result))
        with self.ledger.transaction() as db:
            # The ledger claim must have committed before any effect. Neither an
            # unclaimed reservation nor a change to a signed field is eligible.
            row = db.execute("""
                INSERT INTO nomos_pg.tickets
                    (ledger_id, operation_id, order_id, envelope, result, signature)
                SELECT o.ledger_id, o.operation_id, o.order_id, %s, %s, %s
                FROM nomos_pg.operations AS o
                WHERE o.ledger_id=%s AND o.operation_id=%s
                  AND o.state IN ('CLAIMED','UNKNOWN') AND to_jsonb(o) @> %s
                ON CONFLICT DO NOTHING
                RETURNING envelope, result, signature
            """, (Jsonb(grant), result, signature, self.ledger.ledger_id,
                  grant["operation_id"], Jsonb(grant))).fetchone()
            if not row:
                # Under READ COMMITTED, a new statement sees the other writer's
                # receipt even if its commit occurred during the previous INSERT.
                row = db.execute("""
                    SELECT envelope, result, signature FROM nomos_pg.tickets
                    WHERE ledger_id=%s AND operation_id=%s AND order_id=%s
                """, (self.ledger.ledger_id, grant["operation_id"], grant["order_id"])).fetchone()
                if (not row or not exact_envelope(row["envelope"], grant)
                        or not verify_receipt(db, self.provider, grant, row["result"],
                                              row["signature"])):
                    raise Denied("no matching provider receipt")
            return {"result": row["result"], "signature": row["signature"]}

    def run(self, operation_id):
        grant = self.ledger.claim(operation_id, self.issuer)
        try:
            evidence = self.record(grant)
            return self.ledger.settle(operation_id, self.provider, evidence)
        except Exception:
            try:
                self.ledger.unknown(operation_id)
            except Exception:
                # A failed status write leaves CLAIMED holding the full amount.
                # Do not hide the original provider or settlement exception.
                pass
            raise

    def reconcile(self, operation_id):
        with self.ledger.transaction() as db:
            row = db.execute("""
                SELECT result, signature FROM nomos_pg.tickets
                WHERE ledger_id=%s AND operation_id=%s
            """, (self.ledger.ledger_id, operation_id)).fetchone()
        if not row:
            raise Denied("no conclusive evidence")
        return self.ledger.settle(operation_id, self.provider, row)

    def refuse_if_absent(self, operation_id):
        """Operator-only fence. A missing lookup by itself never releases a hold."""
        grant = self.ledger.in_doubt(operation_id)
        evidence = self.record(grant, reject=True)
        return self.ledger.settle(operation_id, self.provider, evidence)

    def count(self):
        with self.ledger.transaction() as db:
            return db.execute("""
                SELECT count(*) AS n FROM nomos_pg.tickets
                WHERE ledger_id=%s AND result='COMMITTED'
            """, (self.ledger.ledger_id,)).fetchone()["n"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("run", "reconcile", "refuse-if-absent",
                                            "run-many", "reconcile-many"))
    parser.add_argument("operation_id", nargs="+")
    parser.add_argument("--ledger-id", required=True)
    parser.add_argument("--require-sync", action="store_true")
    parser.add_argument("--escrow", action="store_true",
                        help="use a sealed local allocation, always requiring sync")
    parser.add_argument("--issuer-public", required=True)
    parser.add_argument("--provider-key", required=True)
    args = parser.parse_args()
    batch = args.command in ("run-many", "reconcile-many")
    if not batch and len(args.operation_id) != 1:
        parser.error("only one operation ID is allowed for this command")
    if not os.getenv("NOMOS_PG_DSN"):
        parser.error("NOMOS_PG_DSN is required")
    try:
        backend = EscrowLedger if args.escrow else PgLedger
        ledger = backend(os.environ["NOMOS_PG_DSN"], args.ledger_id,
                         require_sync=batch or args.escrow or args.require_sync)
        try:
            worker = PgWorker(ledger, load_public(args.issuer_public), load_private(args.provider_key))
            commands = {"run": worker.run, "reconcile": worker.reconcile,
                        "refuse-if-absent": worker.refuse_if_absent}
            if batch:
                func = worker.run_many if args.command == "run-many" else worker.reconcile_many
                print(json.dumps(func(args.operation_id)))
            else:
                print(commands[args.command](args.operation_id[0]))
        finally:
            ledger.close()
    except Denied as exc:
        parser.exit(2, f"Denied: {exc}\n")


if __name__ == "__main__":
    main()
