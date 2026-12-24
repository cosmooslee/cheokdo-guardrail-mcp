"""Smoke-test the operator binding and restricted service role on fresh PG16 pairs.

The only network traffic is loopback. The provider uses verified HTTPS.
OpenSSL-capable PG builds also exercise verify-full and settings(). Only
a build without server TLS uses the isolated direct open_service fixture.
That case also proves settings() refuses the fixture's non-TLS TCP DSN.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from unittest.mock import patch

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from benchmarks.pg_escrow_fault import denied
from benchmarks.pg_failover import wait_for
from benchmarks.pg_ha import Cluster
from benchmarks.pg_provider_fault import endpoint
from benchmarks.pg_soak import require
from nomos_v2.escrow import Escrow
from nomos_v2.keys import generate, load_private, load_public
from nomos_v2.shared_service import bind, open_service, settings
from pgtests.test_provider import Fleet


def configure(pair, folder):
    """Install a SCRAM login only inside this disposable cluster."""
    password = secrets.token_hex(32)
    passfile = folder / "worker.pass"
    passfile.write_text(f"127.0.0.1:*:postgres:cheokdo_worker:{password}\n")
    passfile.chmod(0o600)
    grants = Path(__file__).resolve().parents[1] / "deploy/mac/shared_role.sql"
    tls = {}
    with psycopg.connect(pair.primary_dsn, autocommit=True) as db:
        db.execute(sql.SQL("CREATE ROLE cheokdo_worker LOGIN PASSWORD {}").format(
            sql.Literal(password)))
        db.execute(grants.read_text(encoding="utf8"))
        if db.execute("SHOW ssl_library").fetchone()[0]:
            key, cert = folder / "server.key", folder / "server.pem"
            key.chmod(0o600)
            db.execute(sql.SQL("ALTER SYSTEM SET ssl_key_file={}").format(sql.Literal(str(key))))
            db.execute(sql.SQL("ALTER SYSTEM SET ssl_cert_file={}").format(sql.Literal(str(cert))))
            db.execute("ALTER SYSTEM SET ssl=on")
            db.execute("SELECT pg_reload_conf()")
            wait_for(lambda: db.execute("SHOW ssl").fetchone()[0] == "on")
            tls = dict(sslmode="verify-full", sslrootcert=str(cert))
    dsn = make_conninfo(pair.primary_dsn, user="cheokdo_worker", passfile=str(passfile), **tls)
    with psycopg.connect(dsn) as db:
        ok = db.execute("""SELECT current_user='cheokdo_worker'
                AND NOT has_schema_privilege('nomos_pg','CREATE')
                AND NOT has_table_privilege('nomos_pg.shared_providers',
                                            'INSERT,UPDATE,DELETE,TRUNCATE')
                AND NOT has_column_privilege('nomos_pg.policy','budget','UPDATE')
                AND NOT has_table_privilege('nomos_pg.orders','INSERT,UPDATE,DELETE,TRUNCATE')
                AND NOT pg_has_role('pg_read_all_stats','MEMBER')
                AND NOT has_table_privilege('nomos_pg.escrow_grants','INSERT,UPDATE,DELETE')""")
        require(ok.fetchone()[0], "service role too powerful")
        require(db.execute("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone()
                == (bool(tls),), "unexpected PostgreSQL transport")
    return dsn, bool(tls)


def check_start(config):
    with open_service(config):
        pass


def run(center, pair, folder):
    for role in ("authority", "issuer", "provider"):
        generate(folder / role, folder / (role + ".pub"))
    issuer, provider = load_public(folder / "issuer.pub"), load_private(folder / "provider")
    terms = dict(principal="desk", carrier="test-fleet", amount=100)
    orders = {"first": terms, "over": terms}
    root = Escrow.create(center.dsn, load_private(folder / "authority"), issuer,
                         provider.public_key(), root_site=Escrow.initialize(center.dsn),
                         root_id="role-test", budget=100, ttl=600, plan={"desk": ("desk", 100)},
                         orders=orders)
    with (closing(root.attach("desk", pair.dsn, orders)) as book,
          endpoint(folder, lambda key, body: fleet(key, body)) as api,
          patch.dict(os.environ, SSL_CERT_FILE=str(folder / "server.pem"))):
        url = f"https://{api.host}:{api.port}{api.path}"
        scope = bind(book, url)
        fleet = Fleet(folder / "fleet.db", issuer, provider, scope)
        dsn, tls = configure(pair, folder)
        require(bind(book, url) == scope, "binding is not idempotent")
        denied(bind, book, url + "-different")
        config = dict(dsn=dsn, ledger_id=book.ledger_id, provider_url=url, scope=scope,
                      issuer_key=str(folder / "issuer"), provider_public=str(folder / "provider.pub"),
                      socket=str(folder / "broker.sock"), client_uid=os.getuid()+1)
        path = folder / "worker.json"
        path.write_text(json.dumps(config))
        path.chmod(0o600)
        if tls:
            config = settings(path)
        else:
            denied(settings, path)
        denied(check_start, dict(config, provider_url=url + "-different"))
        denied(check_start, dict(config, dsn=pair.primary_dsn))
        with open_service(config) as worker:
            require(worker.call("budget")["available"] == 100 and not fleet.log,
                    "startup called provider or read wrong budget")
            with pair.standby_down(), psycopg.connect(pair.primary_dsn, autocommit=True) as db:
                wait_for(lambda: db.execute(
                    "SELECT NOT EXISTS (SELECT FROM pg_stat_replication)"
                ).fetchone()[0])
                try:
                    worker.call("budget")
                except psycopg.errors.ObjectNotInPrerequisiteState:
                    pass
                else:
                    raise AssertionError("service did not detect loss of the synchronous standby")
                require(worker.call("execute", "over")["state"] == "PENDING" and not fleet.log,
                        "provider contacted without replication")
            require(worker.call("status", "over")["state"] == "READY", "unauthorized claim")
            receipt = worker.call("execute", "first")
            require(receipt["state"] == "COMMITTED", "dispatch was not settled")
        with open_service(config) as fresh:
            require(all(fresh.call(op, "first") == receipt
                        for op in ("status", "execute", "reconcile")), "replay changed receipt")
            denied(fresh.call, "execute", "over")
            balances = fresh.call("budget")
            require(balances == dict(state="ACTIVE", budget=100, committed=100, held=0,
                                     available=0), "balance mismatch")
        require(len(fleet.log) == 1 and fleet.effects() == [
            (book.ledger_id, "first", "test-fleet", 100)], "duplicate or missing provider effect")
        return dict(restricted_role=True, verified_https=True, simulated_provider=True, outages=1,
                    postgres_verify_full=tls, endpoint_mismatch_denied=True, effects=1,
                    superuser_denied=True, balances=balances)


if __name__ == "__main__":
    with Cluster() as center, Cluster() as pair, TemporaryDirectory() as temp:
        print("shared role", json.dumps(run(center, pair, Path(temp))), flush=True)
