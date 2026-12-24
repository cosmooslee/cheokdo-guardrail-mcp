"""Operator CLI for a dedicated synchronous dispatch budget.

'bind' seals an unused allocation. 'check' never calls the provider. 'serve'
runs as the isolated broker user. Never launch this service from an MCP app.
"""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import threading
from urllib.parse import urlsplit

from psycopg.conninfo import conninfo_to_dict

from .escrow import EscrowLedger
from .gateway import _number, _unique
from .keys import load_private, load_public
from .ledger import Denied
from .native import FrameEngine
from .provider import HttpsProvider
from .shared import SharedLedger
from .shared_broker import SCOPE, serve

BIND = {"dsn", "ledger_id", "provider_url"}
RUN = BIND | {"scope", "socket", "client_uid", "issuer_key", "provider_public"}


def require(ok):
    if not ok:
        raise Denied("invalid service configuration or deployment")


def _private(path):
    path = Path(path)
    parent = path.parent.lstat()
    info = path.lstat()
    require(path.is_absolute() and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid == os.geteuid() and not info.st_mode & 0o077
            and stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
            and not parent.st_mode & 0o077)


def settings(path, *, admin=False):
    _private(path)
    data = json.loads(Path(path).read_text(encoding="utf8"), object_pairs_hook=_unique,
                      parse_float=_number, parse_constant=_number)
    require(type(data) is dict and data.keys() == (BIND if admin else RUN))
    require(re.fullmatch("[0-9a-f]{32}", data["ledger_id"]))
    target = urlsplit(data["provider_url"])
    require(target.scheme == "https" and target.hostname and not target.query
            and not target.fragment and target.username is None and target.port != 0
            and data["provider_url"].isascii()
            and all(32 < ord(c) < 127 for c in data["provider_url"]))
    params = conninfo_to_dict(data["dsn"])
    hosts = params.get("host", "").split(",")
    require(all(hosts) and params.get("user") and params.get("dbname")
            and not {"service", "hostaddr"} & params.keys()
            and (params.get("sslmode") == "verify-full"
                 or all(h.startswith("/") for h in hosts)))
    if not admin:
        uid = data["client_uid"]
        require(type(uid) is int and 0 < uid < 2**32-1 and uid != os.geteuid()
                and SCOPE.fullmatch(data["scope"]) and Path(data["socket"]).is_absolute())
        _private(data["issuer_key"])
        require(Path(data["provider_public"]).is_absolute())
    return data


def _target(url):
    return hashlib.sha256(url.encode("ascii")).hexdigest()


def bind(book, url):
    """Admin-only, re-runnable on the same dedicated, sealed allocation."""
    with book.transaction() as db:
        require(book.require_sync and book._slot(db)["sync_required"]
                and db.info.server_version // 10000 == 16)
    FrameEngine.install([book])
    with book.transaction() as db:
        db.execute("SELECT pg_advisory_xact_lock(722433910)")
        db.execute("""CREATE TABLE IF NOT EXISTS nomos_pg.shared_providers(
                      scope text PRIMARY KEY, endpoint_digest text NOT NULL)""")
        db.execute("""CREATE INDEX IF NOT EXISTS frame_claim_plan
                      ON nomos_pg.frame_claims USING hash(plan)""")
        scope = db.execute("SELECT scope FROM nomos_pg.frame_books WHERE ledger_id=%s",
                           (book.ledger_id,)).fetchone()["scope"]
        row = db.execute("SELECT endpoint_digest FROM nomos_pg.shared_providers WHERE scope=%s",
                         (scope,)).fetchone()
        if row:
            require(row["endpoint_digest"] == _target(url))
        else:
            db.execute("LOCK TABLE nomos_pg.frame_claims IN SHARE MODE")
            require(not db.execute("SELECT 1 FROM nomos_pg.frame_claims WHERE scope=%s LIMIT 1",
                                   (scope,)).fetchone())
            db.execute("INSERT INTO nomos_pg.shared_providers VALUES (%s,%s)", (scope, _target(url)))
    return scope


def verify_binding(book, expected, url):
    with book.transaction() as db:
        row = db.execute("""SELECT p.endpoint_digest,r.rolsuper,r.rolcreaterole,
                            r.rolcreatedb,r.rolreplication,r.rolbypassrls,
                            has_table_privilege('nomos_pg.shared_providers',
                                                'INSERT,UPDATE,DELETE,TRUNCATE') AS can_edit,
                            has_any_column_privilege('nomos_pg.shared_providers','INSERT,UPDATE') AS can_columns,
                            has_schema_privilege('nomos_pg','CREATE') AS can_create
                            FROM nomos_pg.shared_providers p
                            JOIN nomos_pg.frame_books b USING(scope)
                            CROSS JOIN pg_catalog.pg_roles r
                            WHERE r.rolname=current_user AND b.ledger_id=%s AND p.scope=%s""",
                         (book.ledger_id, expected)).fetchone()
        require(db.info.server_version // 10000 == 16 and row
                and row.pop("endpoint_digest") == _target(url) and not any(row.values()))


@contextmanager
def open_service(config):
    with closing(EscrowLedger(config["dsn"], config["ledger_id"], require_sync=True,
                              pool_size=12)) as book:
        verify_binding(book, config["scope"], config["provider_url"])
        with closing(SharedLedger(book, load_private(config["issuer_key"]),
                                  load_public(config["provider_public"]),
                                  HttpsProvider(config["provider_url"]))) as service:
            require(service.scope == config["scope"])
            service._provider.audit()
            service.call("budget")
            yield service


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("bind", "check", "serve"))
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(os.getuid() == os.geteuid() != 0)
        config = settings(args.config, admin=args.action == "bind")
        if args.action == "bind":
            with closing(EscrowLedger(config["dsn"], config["ledger_id"],
                                      require_sync=True)) as book:
                print(json.dumps({"scope": bind(book, config["provider_url"])}))
            return
        with open_service(config) as service:
            if args.action == "check":
                print(json.dumps(dict(state="verified", scope=service.scope, service_uid=os.getuid())))
                return
            stop = threading.Event()
            for signum in (signal.SIGTERM, signal.SIGINT):
                signal.signal(signum, lambda *_: stop.set())
            serve(service, config["socket"], config["client_uid"], stop=stop)
    except Exception:
        parser.exit(1, "Service unavailable. Verify configuration, role, scope, replication and audit.\n")


if __name__ == "__main__":
    main()
