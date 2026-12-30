"""Read-only operator diagnostics on a disposable synchronous PostgreSQL 16 pair.

Only loopback fixtures are used. The provider uses verified HTTPS. PG16 builds
without server TLS exercise report() directly after confirming that production
settings reject the fixture's non-TLS TCP connection.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from benchmarks.pg_escrow_fault import denied
from benchmarks.pg_failover import wait_for
from benchmarks.pg_ha import Cluster
from benchmarks.pg_provider_fault import endpoint
from benchmarks.pg_shared_role import configure
from benchmarks.pg_soak import require
from nomos_v2 import shared_pending
from nomos_v2.escrow import Escrow
from nomos_v2.keys import generate, load_private, load_public
from nomos_v2.provider import Pending
from nomos_v2.shared_pending import report, settings
from nomos_v2.shared_service import bind, open_service
from pgtests.test_provider import Fleet


def reporter(pair, folder, dsn):
    password = secrets.token_hex(32)
    passfile = folder / "reporter.pass"
    passfile.write_text(f"127.0.0.1:*:postgres:cheokdo_reporter:{password}\n")
    passfile.chmod(0o600)
    grants = Path(__file__).resolve().parents[1] / "deploy/mac/shared_report.sql"
    with psycopg.connect(pair.primary_dsn, autocommit=True) as db:
        db.execute(sql.SQL("CREATE ROLE cheokdo_reporter LOGIN PASSWORD {}").format(
            sql.Literal(password)))
        db.execute(grants.read_text(encoding="utf8"))
    reader = make_conninfo(dsn, user="cheokdo_reporter", passfile=str(passfile))
    with psycopg.connect(reader, autocommit=True) as db:
        ok = db.execute("""SELECT current_user='cheokdo_reporter'
              AND NOT pg_has_role('cheokdo_worker','MEMBER')
              AND NOT pg_has_role('pg_read_all_stats','MEMBER')
              AND NOT has_schema_privilege('nomos_pg','CREATE')
              AND NOT has_any_column_privilege('nomos_pg.orders','SELECT')
              AND NOT has_column_privilege('nomos_pg.shared_providers','endpoint_digest','SELECT')
              AND NOT EXISTS (SELECT FROM pg_class
                    WHERE relnamespace='nomos_pg'::regnamespace AND relkind IN ('r','p','v')
                      AND (has_table_privilege(oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
                           OR has_any_column_privilege(oid,'INSERT,UPDATE,REFERENCES')))
              AND NOT EXISTS (SELECT FROM pg_proc
                    WHERE pronamespace='nomos_pg'::regnamespace
                      AND proname <> 'shared_sync_observed'
                      AND has_function_privilege(oid,'EXECUTE'))""")
        require(ok.fetchone()[0], "diagnostic login has excess privileges")
        try:
            db.execute("UPDATE nomos_pg.policy SET held=0 WHERE false")
        except (psycopg.errors.InsufficientPrivilege, psycopg.errors.ReadOnlySqlTransaction):
            pass
        else:
            raise AssertionError("reporter can issue balance updates")
    return reader


def snapshot(db, fleet):
    # Compare tuple versions as well as row counts. Even an unchanged-value
    # UPDATE for a WAL fence would create a new row version.
    state = {}
    for table in ("policy", "orders", "frame_books", "frame_pages", "frame_claims",
                  "frame_tickets", "frame_settled", "shared_providers", "escrow_slots"):
        query = sql.SQL("SELECT ctid::text,xmin::text FROM nomos_pg.{} ORDER BY ctid").format(
            sql.Identifier(table))
        state[table] = db.execute(query).fetchall()
    return state, len(fleet.log), fleet.effects()


def interrupt(worker):
    """One unrecorded proof, one recorded success and one recorded refusal."""
    engine = worker._provider._frames
    write = engine._write

    def lose_ticket(db, action, *args):
        if action == "record":
            raise ConnectionResetError
        return write(db, action, *args)

    with patch.object(engine, "_write", lose_ticket):
        lost = worker.call("execute", "lost")
    with patch.object(engine, "reconcile", side_effect=ConnectionResetError):
        stored = worker.call("execute", "stored")
        fid = engine.claim([(engine.db.ledger_id, "desk", "refused")])
        try:
            worker._provider.refuse_if_absent(fid)
        except Pending as exc:
            require(exc.fid == fid, "refusal lost its operation ID")
        else:
            raise AssertionError("refusal unexpectedly settled")
    require(lost["state"] == stored["state"] == "PENDING", "lost hold")


def check(config, state="OK", *, empty=False):
    data = report(config, min_age_seconds=0)
    count, held, proofs = (0, 0, 0) if empty else (3, 600, 2)
    require(data["state"] == state and data["min_age_seconds"] == 0
            and data["pending_count"] == data["long_pending_count"] == count
            and data["held_krw"] == data["long_held_krw"] == held
            and data["with_evidence_count"] == proofs
            and data["oldest_seconds"] == data["long_oldest_seconds"],
            "incorrect pending snapshot")
    if empty:
        require(data["oldest_seconds"] is None, "empty report has an age")
    else:
        require(0 <= data["oldest_seconds"] < 900, "wrong age unit")
    return data


def check_cli(path, state):
    run = subprocess.run([sys.executable, "-B", "-E", "-s", "-m", "nomos_v2.shared_pending",
                          "--config", str(path), "--min-age-seconds", "0"],
                         cwd=Path(__file__).resolve().parents[1], capture_output=True,
                         timeout=20, stdin=subprocess.DEVNULL)
    require(run.returncode == (0 if state == "OK" else 2) and not run.stderr,
            "unexpected operator CLI status")
    data = json.loads(run.stdout)
    require(data["state"] == state and data["long_pending_count"] == 3
            and data["long_held_krw"] == 600 and data["long_oldest_seconds"] >= 0,
            "operator CLI lost outstanding orders")


def check_concurrent_settlement(config, worker, db, fleet):
    # Schedule a real, independent writer transaction before the reader's
    # claims scan but after it has observed the original policy balance.
    binding = shared_pending._binding

    def settle_after_binding(*args):
        book = binding(*args)
        require(book["held"] == 600, "expected the original policy balance")
        require(worker.call("reconcile", "lost")["state"] == "COMMITTED",
                "concurrent settlement failed")
        return book

    with patch.object(shared_pending, "_binding", side_effect=settle_after_binding) as hook:
        check(config)
        hook.assert_called_once()
    before = snapshot(db, fleet)
    fresh = report(config, min_age_seconds=0)
    require(fresh["pending_count"] == fresh["with_evidence_count"] == 2
            and fresh["held_krw"] == fresh["long_held_krw"] == 500
            and len(fleet.log) == 4 and fleet.log[-1][0] == "lookup"
            and before == snapshot(db, fleet), "mixed snapshots or unexpected provider call")


def run(center, pair, folder):
    for role in ("authority", "issuer", "provider"):
        generate(folder / role, folder / (role + ".pub"))
    issuer, provider = load_public(folder / "issuer.pub"), load_private(folder / "provider")
    orders = {job: dict(principal="desk", carrier="fixture", amount=cost)
              for job, cost in (("lost", 100), ("stored", 200), ("refused", 300))}
    root = Escrow.create(center.dsn, load_private(folder / "authority"), issuer,
                         provider.public_key(), root_site=Escrow.initialize(center.dsn),
                         root_id="diagnostic-test", budget=600, ttl=600,
                         plan={"desk": ("desk", 600)}, orders=orders)
    with (closing(root.attach("desk", pair.dsn, orders)) as book,
          endpoint(folder, lambda key, body: fleet(key, body)) as api,
          patch.dict(os.environ, SSL_CERT_FILE=str(folder / "server.pem"))):
        url = f"https://{api.host}:{api.port}{api.path}"
        scope = bind(book, url)
        fleet = Fleet(folder / "fleet.db", issuer, provider, scope)
        dsn, tls = configure(pair, folder)
        writer = dict(dsn=dsn, ledger_id=book.ledger_id, scope=scope, provider_url=url,
                      issuer_key=str(folder / "issuer"), provider_public=str(folder / "provider.pub"),
                      socket=str(folder / "broker.sock"), client_uid=os.getuid()+1)
        config = dict(dsn=reporter(pair, folder, dsn), ledger_id=book.ledger_id, scope=scope)
        path = folder / "report.json"
        path.write_text(json.dumps(config))
        path.chmod(0o600)
        if tls:
            config = settings(path)
        else:
            denied(settings, path)
        with open_service(writer) as worker, psycopg.connect(pair.primary_dsn, autocommit=True) as db:
            check(config, empty=True)
            interrupt(worker)
            before = snapshot(db, fleet)
            require(len(fleet.log) == 3 and len(fleet.effects()) == 2, "unexpected fixture calls")
            denied(report, dict(config, scope=("0" if scope[0] != "0" else "1") + scope[1:]))
            denied(report, dict(config, dsn=dsn))
            # Detect a single new column privilege even after correct deployment.
            db.execute("GRANT UPDATE(held) ON nomos_pg.policy TO cheokdo_reporter")
            try:
                denied(report, config)
            finally:
                db.execute("REVOKE UPDATE(held) ON nomos_pg.policy FROM cheokdo_reporter")
            data = report(config)
            require(data["min_age_seconds"] == 900 and data["pending_count"] == 3
                    and data["long_pending_count"] == data["long_held_krw"] == 0
                    and data["long_oldest_seconds"] is None, "default threshold mismatch")
            check(config)
            wait_for(lambda: db.execute("""SELECT min(claimed_at) <= statement_timestamp()
                - interval '1 second' FROM nomos_pg.frame_claims""").fetchone()[0])
            require(report(config, min_age_seconds=1)["long_pending_count"] >= 1,
                    "age threshold did not advance with the database clock")
            with pair.standby_down():
                wait_for(lambda: db.execute(
                    "SELECT NOT EXISTS (SELECT FROM pg_stat_replication)"
                ).fetchone()[0])
                check(config, "DEGRADED")
                if tls:
                    check_cli(path, "DEGRADED")
            check(config)
            if tls:
                check_cli(path, "OK")
            require(before == snapshot(db, fleet), "diagnostics wrote data or contacted provider")
            check_concurrent_settlement(config, worker, db, fleet)
            for job, expected, remaining in (("stored", "COMMITTED", 300),
                                             ("refused", "REJECTED", 0)):
                require(worker.call("reconcile", job)["state"] == expected, "wrong settlement")
                before = snapshot(db, fleet)
                require(report(config)["held_krw"] == remaining and before == snapshot(db, fleet),
                        "incorrect partial settlement or read with side effects")
            before = snapshot(db, fleet)
            check(config, empty=True)
            require(before == snapshot(db, fleet) and len(fleet.log) == 4
                    and fleet.log[-1][0] == "lookup", "unexpected post-settlement effect")
            balances = worker.call("budget")
            require(balances == dict(state="ACTIVE", budget=600, committed=300,
                                    available=300, held=0), "failed to settle holds")
        return dict(postgres_verify_full=tls, cli_checked=tls, simulated_provider=True,
                    pending=3, held_krw=600,
                    with_evidence=2, outages=1, diagnostic_writes=0, diagnostic_provider_calls=0,
                    privilege_drift_denied=True, concurrent_settlement=True, balances=balances)


if __name__ == "__main__":
    with Cluster() as center, Cluster() as pair, TemporaryDirectory() as temp:
        print("shared pending", json.dumps(run(center, pair, Path(temp))), flush=True)
