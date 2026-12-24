"""Trusted worker and local durable dispatch sink. No shell, network or live orders."""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from .keys import load_private, load_public, public_id, sign
from .ledger import FIELDS, Denied, Ledger, RECEIPT, create_file, transaction


class LocalDispatch:
    """A concrete local effect. Exactly one durable ticket or refusal per order."""

    @classmethod
    def create(cls, path, ledger_id, provider_key):
        create_file(path)
        with transaction(path) as db:
            db.execute("CREATE TABLE identity (ledger_id TEXT NOT NULL, provider TEXT NOT NULL)")
            db.execute("INSERT INTO identity VALUES (?,?)", (ledger_id, public_id(provider_key)))
            db.execute("""CREATE TABLE tickets (
                operation_id TEXT PRIMARY KEY NOT NULL, order_id TEXT NOT NULL UNIQUE,
                envelope TEXT NOT NULL, result TEXT NOT NULL, signature TEXT NOT NULL)""")

    def __init__(self, path, key):
        self.path, self.key = path, key

    def check(self, ledger_id):
        with transaction(self.path, False) as db:
            identity = db.execute("SELECT * FROM identity").fetchone()
            if not identity or tuple(identity) != (ledger_id, public_id(self.key.public_key())):
                raise Denied("wrong dispatch sink")

    def record(self, grant, *, reject=False):
        self.check(grant["ledger_id"])
        encoded = json.dumps(grant, sort_keys=True)
        with transaction(self.path) as db:
            prev = db.execute("SELECT * FROM tickets WHERE order_id=?",
                              (grant["order_id"],)).fetchone()
            if prev:
                if prev["envelope"] != encoded:
                    raise Denied("business key conflict")
                return dict(result=prev["result"], signature=prev["signature"])
            result = "REJECTED" if reject else "COMMITTED"
            signature = sign(self.key, RECEIPT, dict(grant, result=result))
            db.execute("INSERT INTO tickets VALUES (?,?,?,?,?)",
                       (grant["operation_id"], grant["order_id"], encoded, result, signature))
            return dict(result=result, signature=signature)

    def lookup(self, operation_id):
        with transaction(self.path, False) as db:
            row = db.execute("SELECT result, signature FROM tickets WHERE operation_id=?",
                             (operation_id,)).fetchone()
            return dict(row) if row else None


class Worker:
    def __init__(self, ledger, issuer, sink):
        self.ledger, self.issuer, self.sink = ledger, issuer, sink
        self.provider = sink.key.public_key()
        with transaction(ledger.path, False) as db:
            identity = db.execute("SELECT ledger_id,issuer,provider FROM policy").fetchone()
            if (not identity or public_id(issuer) != identity["issuer"]
                    or public_id(self.provider) != identity["provider"]):
                raise Denied("identity mismatch")
            sink.check(identity["ledger_id"])

    def run(self, operation_id):
        grant = self.ledger.claim(operation_id, self.issuer)
        try:
            evidence = self.sink.record(grant)
            return self.ledger.settle(operation_id, self.provider, evidence)
        except Exception:
            # The sink may have completed even when no response was observed.
            # If this update fails, CLAIMED carries the same full hold.
            try:
                self.ledger.unknown(operation_id)
            except sqlite3.Error:
                pass  # preserve the initial error; CLAIMED still holds the funds
            raise

    def reconcile(self, operation_id):
        # Never resend on timeout. Absence alone does not prove non-execution.
        evidence = self.sink.lookup(operation_id)
        if evidence is None:
            raise Denied("no conclusive evidence")
        return self.ledger.settle(operation_id, self.provider, evidence)

    def refuse_if_absent(self, operation_id):
        """Local sink only. A durable tombstone fences a delayed delivery."""
        with transaction(self.ledger.path, False) as db:
            row = db.execute("SELECT * FROM operations WHERE operation_id=?",
                             (operation_id,)).fetchone()
            if not row or row["state"] not in ("CLAIMED", "UNKNOWN"):
                raise Denied("operation not in doubt")
            grant = {k: row[k] for k in FIELDS}
        evidence = self.sink.record(grant, reject=True)
        return self.ledger.settle(operation_id, self.provider, evidence)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("run", "reconcile", "refuse-if-absent"))
    parser.add_argument("operation_id")
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--issuer-public", required=True, type=Path)
    parser.add_argument("--sink", required=True, type=Path)
    parser.add_argument("--provider-key", required=True, type=Path)
    args = parser.parse_args()
    worker = Worker(Ledger(args.db), load_public(args.issuer_public),
                    LocalDispatch(args.sink, load_private(args.provider_key)))
    commands = {"run": worker.run, "reconcile": worker.reconcile,
                "refuse-if-absent": worker.refuse_if_absent}
    try:
        print(commands[args.command](args.operation_id))
    except Denied as exc:
        parser.exit(2, f"Denied: {exc}\n")


if __name__ == "__main__":
    main()
