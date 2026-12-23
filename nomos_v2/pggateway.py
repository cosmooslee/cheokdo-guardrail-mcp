"""PostgreSQL CLI for the trusted host. Untrusted clients get only MCP stdio."""
import argparse
import json
import os
from pathlib import Path
import sys

from .gateway import Gateway
from .keys import load_private, load_public
from .postgres import PgLedger


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install")
    provision = commands.add_parser("create")
    provision.add_argument("--policy", required=True, type=Path)
    provision.add_argument("--issuer-public", required=True)
    provision.add_argument("--provider-public", required=True)
    for name in ("serve", "inspect", "revise"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--ledger-id", required=True)
        if name == "serve":
            cmd.add_argument("--principal", required=True)
            cmd.add_argument("--signing-key", required=True)
        if name == "revise":
            cmd.add_argument("--policy", required=True, type=Path)
            cmd.add_argument("--expected-revision", required=True, type=int)
    args = parser.parse_args()
    dsn = os.getenv("NOMOS_PG_DSN")
    if not dsn:
        parser.error("NOMOS_PG_DSN is required")
    if args.command == "install":
        PgLedger.install(dsn)
        return
    if args.command in ("create", "revise"):
        from .gateway import _unique
        policy = json.loads(args.policy.read_text(encoding="utf8"), object_pairs_hook=_unique)
        if set(policy) != {"budget", "ttl", "orders"}:
            parser.error("policy requires budget, ttl and orders")
    if args.command == "create":
        ledger = PgLedger.create(dsn, load_public(args.issuer_public),
                                 load_public(args.provider_public), **policy)
    else:
        ledger = PgLedger(dsn, args.ledger_id)
    try:
        if args.command == "create":
            print(ledger.ledger_id)
        elif args.command == "serve":
            gateway = Gateway(ledger, args.principal, load_private(args.signing_key))
            gateway.serve(sys.stdin.buffer, sys.stdout)
        elif args.command == "revise":
            print(ledger.revise(args.expected_revision, **policy))
        else:
            print(json.dumps(ledger.snapshot()))
    finally:
        ledger.close()


if __name__ == "__main__":
    main()
