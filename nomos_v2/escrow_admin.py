"""Trusted allocation commands. Never expose these commands or keys over MCP."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path

import psycopg

from .escrow import Escrow, EscrowLedger
from .gateway import _number, _unique
from .keys import load_private, load_public
from .ledger import Denied


def _read(path):
    value = json.loads(path.read_text(encoding="utf8"), object_pairs_hook=_unique,
                       parse_constant=_number, parse_float=_number)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _run(args, root_dsn, local_dsn):
    if args.command == "initialize":
        print(Escrow.initialize(root_dsn))
        return
    # Only a signed cumulative cap crosses the network for a top-up.
    if args.command == "apply":
        token = _read(args.token)
        with closing(EscrowLedger(local_dsn, args.ledger_id, require_sync=True)) as ledger:
            print(ledger.apply(token))
        return

    authority = load_private(args.authority_key)
    if args.command == "provision":
        policy = _read(args.policy)
        required = {"budget", "ttl", "plan", "orders"}
        if not required <= policy.keys() <= required | {"routes"}:
            raise ValueError("invalid allocation policy")
        root = Escrow.create(root_dsn, authority, load_public(args.issuer_public),
                             load_public(args.provider_public), root_id=args.root_id,
                             root_site=args.root_site, require_sync=True, **policy)
    else:
        root = Escrow(root_dsn, args.root_id, authority, root_site=args.root_site, require_sync=True)
    if args.command == "attach":
        with closing(root.attach(args.node, local_dsn, _read(args.orders))) as ledger:
            print(ledger.ledger_id)
    elif args.command == "grant":
        print(json.dumps(root.grant(args.node, args.request_id, args.amount)))
    else:
        print(json.dumps(root.snapshot()))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("initialize", allow_abbrev=False)
    for name in ("provision", "attach", "inspect", "grant"):
        cmd = commands.add_parser(name, allow_abbrev=False)
        cmd.add_argument("--root-id", required=True)
        cmd.add_argument("--root-site", required=True)
        cmd.add_argument("--authority-key", required=True)
        if name == "provision":
            cmd.add_argument("--policy", type=Path, required=True,
                             help="JSON with budget, ttl, plan, orders and optional routes")
            cmd.add_argument("--issuer-public", required=True)
            cmd.add_argument("--provider-public", required=True)
        if name in ("attach", "grant"):
            cmd.add_argument("--node", required=True)
        if name == "attach":
            cmd.add_argument("--orders", type=Path, required=True,
                             help="JSON object of only this node's orders")
        if name == "grant":
            cmd.add_argument("--request-id", required=True)
            cmd.add_argument("--amount", type=int, required=True)
    apply = commands.add_parser("apply", allow_abbrev=False)
    apply.add_argument("--ledger-id", required=True)
    apply.add_argument("--token", type=Path, required=True)
    args = parser.parse_args()
    root_dsn = os.getenv("NOMOS_ROOT_DSN")
    local_dsn = os.getenv("NOMOS_PG_DSN")
    if args.command != "apply" and not root_dsn:
        parser.error("NOMOS_ROOT_DSN is required")
    if args.command in ("attach", "apply") and not local_dsn:
        parser.error("NOMOS_PG_DSN is required")
    try:
        _run(args, root_dsn, local_dsn)
    except Denied as exc:
        parser.exit(2, f"Denied: {exc}\n")
    except (ValueError, TypeError, OSError, RecursionError):
        parser.error("invalid allocation input or key")
    except psycopg.Error:
        parser.exit(1, "Database unavailable or result uncertain. Retry with unchanged IDs.\n")


if __name__ == "__main__":
    main()
