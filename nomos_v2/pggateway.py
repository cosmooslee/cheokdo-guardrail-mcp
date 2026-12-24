"""PostgreSQL CLI for the trusted host. Untrusted clients get only MCP stdio."""
import argparse
import json
import os
from pathlib import Path
import sys

from .escrow import EscrowLedger
from .gateway import Gateway, MAX_FRAME, RESERVE, _error, _number, _unique
from .ledger import Denied
from .keys import load_private, load_public
from .postgres import PgLedger


class PgGateway(Gateway):
    """Batch adjacent reserve calls already available on this trusted MCP stream."""

    def _flush(self, pending, output):
        if not pending:
            return
        try:
            rows = self.ledger.reserve_many(
                [(self.principal, job) for _, _, job in pending], self.key)
            replies = [self.reply(rid, tool, row)
                       for (rid, tool, _), row in zip(pending, rows, strict=True)]
        except Denied:
            replies = [self.reply(rid, tool, None) for rid, tool, _ in pending]
        except Exception:
            replies = [_error(rid, -32603, "Operation unavailable") for rid, _, _ in pending]
        pending.clear()
        for reply in replies:
            output.write(json.dumps(reply) + "\n")

    def serve(self, source, output):
        # read1 returns after one OS read. Never wait for a full group to reply.
        tail, oversized = b"", False
        while chunk := source.read1(MAX_FRAME):
            pending = []
            parts = (tail + chunk).split(b"\n")
            tail = parts.pop()
            for raw in parts:
                if oversized or len(raw) >= MAX_FRAME:
                    prepared = _error(None, -32700, "Invalid frame")
                    oversized = False
                else:
                    try:
                        request = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                                             parse_constant=_number, parse_float=_number)
                        prepared = self.prepare(request)
                    except (ValueError, RecursionError):
                        prepared = _error(None, -32700, "Parse error")
                if isinstance(prepared, tuple) and prepared[1] == RESERVE:
                    pending.append(prepared)
                    if len(pending) == 128:
                        self._flush(pending, output)
                    continue
                self._flush(pending, output)
                if isinstance(prepared, tuple):
                    prepared = self.execute(*prepared)
                if prepared is not None:
                    output.write(json.dumps(prepared) + "\n")
            if len(tail) >= MAX_FRAME or oversized:
                oversized, tail = True, b""
            self._flush(pending, output)
            output.flush()
        if tail or oversized:
            output.write(json.dumps(_error(None, -32700, "Invalid frame")) + "\n")
            output.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install").add_argument("--require-sync", action="store_true")
    provision = commands.add_parser("create")
    provision.add_argument("--require-sync", action="store_true")
    provision.add_argument("--policy", required=True, type=Path)
    provision.add_argument("--issuer-public", required=True)
    provision.add_argument("--provider-public", required=True)
    for name in ("serve", "inspect", "revise"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--ledger-id", required=True)
        cmd.add_argument("--require-sync", action="store_true")
        if name in ("serve", "inspect"):
            cmd.add_argument("--escrow", action="store_true",
                             help="use a sealed local allocation, always requiring sync")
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
        PgLedger.install(dsn, require_sync=args.require_sync)
        return
    if args.command in ("create", "revise"):
        policy = json.loads(args.policy.read_text(encoding="utf8"), object_pairs_hook=_unique)
        if set(policy) != {"budget", "ttl", "orders"}:
            parser.error("policy requires budget, ttl and orders")
    if args.command == "create":
        ledger = PgLedger.create(dsn, load_public(args.issuer_public),
                                 load_public(args.provider_public),
                                 require_sync=args.require_sync, **policy)
    else:
        escrow = getattr(args, "escrow", False)
        backend = EscrowLedger if escrow else PgLedger
        ledger = backend(dsn, args.ledger_id, require_sync=escrow or args.require_sync,
                         catalog_principal=getattr(args, "principal", None))
    try:
        if args.command == "create":
            print(ledger.ledger_id)
        elif args.command == "serve":
            gateway = PgGateway(ledger, args.principal, load_private(args.signing_key))
            gateway.serve(sys.stdin.buffer, sys.stdout)
        elif args.command == "revise":
            print(ledger.revise(args.expected_revision, **policy))
        else:
            print(json.dumps(ledger.snapshot()))
    finally:
        ledger.close()


if __name__ == "__main__":
    main()
