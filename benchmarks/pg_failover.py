"""Interrupt live reservations, recover the same IDs and race their execution.

Uses only the temporary loopback clusters owned by benchmarks.pg_ha.
No external DSN, failover manager, live provider or production key is used.
"""
import argparse
import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import require
from nomos_v2.admission import Admission
from nomos_v2.ledger import Denied
from nomos_v2.postgres import PgLedger
from nomos_v2.pgworker import PgWorker

NODES, WIDTH, CAP = 4, 25, 50
PRICE = 100


def wait_for(check):
    end = time.monotonic() + 4
    while time.monotonic() < end:
        if check():
            return
        time.sleep(.005)
    raise TimeoutError("could not establish the interruption point")


def must_deny(action, *args):
    try:
        action(*args)
    except Denied:
        return
    raise AssertionError("expected a definite policy denial")


def replication_outage(cluster, ledger, key, *, group):
    # Quiesce a write AFTER its guard but before commit. Cancelling the
    # synchronous wait must not report success, even if the command tag does.
    with (psycopg.connect(cluster.primary_dsn, autocommit=True) as observer,
          ThreadPoolExecutor(1) as pool, ExitStack() as cleanup):
        lid = ledger.ledger_id
        guard = observer.execute("SELECT hashtextextended(%s,77422)", (lid,)).fetchone()[0]
        orders = [("actor", "settled"), ("actor", "ticket")]
        with ledger.pool.connection() as db:
            pid = db.info.backend_pid

        def write():
            if group:
                return ledger.reserve_many(orders, key)
            with ledger.transaction() as tx:
                require(tx.info.backend_pid == pid, "unexpected pooled backend")
                tx.execute("CREATE TABLE cancel_probe (n int PRIMARY KEY)")
                tx.execute("SELECT pg_advisory_xact_lock(%s)", (guard,))

        def waiting(event):
            return observer.execute("SELECT wait_event FROM pg_stat_activity WHERE pid=%s",
                                    (pid,)).fetchone() == (event,)

        def stop_pending():
            if not pending.done():
                observer.execute("SELECT pg_terminate_backend(%s)", (pid,))

        observer.execute("SELECT pg_advisory_lock(%s)", (guard,))
        cleanup.callback(observer.execute, "SELECT pg_advisory_unlock_all()")
        pending = pool.submit(write)
        cleanup.callback(stop_pending)
        wait_for(lambda: waiting("advisory"))
        with cluster.standby_down():
            wait_for(lambda: observer.execute(
                "SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync'"
            ).fetchone() == (0,))
            observer.execute("SELECT pg_advisory_unlock(%s)", (guard,))
            wait_for(lambda: waiting("SyncRep"))
            require(observer.execute("SELECT pg_cancel_backend(%s)", (pid,)).fetchone()[0],
                    "cancellation failed")
            try:
                pending.result(timeout=4)
            except psycopg.OperationalError as exc:
                require("uncertain commit" in str(exc), "unexpected cancellation error")
            else:
                raise AssertionError("cancellation was reported as success")
            pending = pool.submit(ledger.reserve, "actor", "fresh-0", key)
            try:
                pending.result(timeout=4)
            except psycopg.errors.ObjectNotInPrerequisiteState:
                pass
            else:
                raise AssertionError("guard allowed admission without its synchronous peer")
        if group:
            original = dict(observer.execute("""SELECT order_id,operation_id
                   FROM nomos_pg.operations WHERE ledger_id=%s""", (lid,)).fetchall())
            rows = ledger.reserve_many(orders, key)
            require(len(original) == 2 and
                    {r["order_id"]: r["operation_id"] for r in rows} == original,
                    "retry changed an ambiguous reservation")
        else:
            observer.execute("DROP TABLE cancel_probe")
    require(ledger.balances()["held"] == (2*PRICE if group else 0), "incorrect recovery hold")
    print("sync outage: blocked new admission and detected cancelled commit",
          "autocommit group" if group else "explicit transaction", flush=True)


def exercise(cluster, first, *, provision=None):
    issuer, provider = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    orders = {name: dict(amount=PRICE, principal="actor", carrier="sim")
              for name in ["settled", "ticket", "uncertain", "existing"] +
              [f"fresh-{i}" for i in range(NODES*WIDTH)]}
    with ExitStack() as stack:
        if provision is None:
            setup = PgLedger.create(cluster.dsn, issuer.public_key(), provider.public_key(),
                                    budget=CAP*PRICE, ttl=600, orders=orders, require_sync=True)
        else:
            setup = provision(issuer.public_key(), provider.public_key(), orders, CAP*PRICE)
        backend, lid = type(setup), setup.ledger_id
        setup.close()
        clients = [stack.enter_context(closing(backend(cluster.dsn, lid,
                         require_sync=True, pool_size=1))) for _ in range(NODES)]
        workers = [PgWorker(db, issuer.public_key(), provider) for db in clients]
        ledger, worker = clients[0], workers[0]
        if first:
            replication_outage(cluster, ledger, issuer, group=False)
            replication_outage(cluster, ledger, issuer, group=True)

        # Four distinct cut points, all of which must survive promotion.
        acknowledged = ledger.reserve_many([("actor", name) for name in list(orders)[:4]], issuer)
        paid, ticket, uncertain, existing = [row["operation_id"] for row in acknowledged]
        require(worker.run(paid) == "COMMITTED", "initial settlement")
        worker.record(ledger.claim(ticket, issuer.public_key()))
        ledger.claim(uncertain, issuer.public_key())
        ledger.unknown(uncertain)
        require(ledger.balances() == dict(budget=5000, held=300, committed=100, available=4600),
                "pre-crash accounting")

        # Hold the common advisory lock on the old primary until it crashes.
        # All four signed groups must be inside PostgreSQL before the injection.
        pool = stack.enter_context(ThreadPoolExecutor(NODES))
        blocker = stack.enter_context(closing(psycopg.connect(cluster.primary_dsn, autocommit=True)))
        blocker.execute("SELECT pg_advisory_lock(hashtextextended(%s,77422))", (lid,))

        async def interrupted(i):
            queue = Admission(clients[i], issuer)
            jobs = [f"fresh-{i*WIDTH+j}" for j in range(WIDTH)]
            try:
                return await asyncio.gather(*(queue.reserve("actor", job) for job in jobs),
                                            return_exceptions=True)
            finally:
                await queue.close()

        pending = [pool.submit(asyncio.run, interrupted(i)) for i in range(NODES)]
        wait_for(lambda: blocker.execute("""SELECT count(*) FROM pg_locks
                 WHERE locktype='advisory' AND NOT granted""").fetchone() == (NODES,))
        start = time.monotonic()
        timings = cluster.failover()
        failed = [v for future in pending for v in future.result(timeout=10)]
        require(len(failed) == NODES*WIDTH and
                all(isinstance(v, psycopg.OperationalError) for v in failed),
                "unexpected response to interrupted requests")

        # Same pools and multi-host DSN, no swapping in a new application.
        # Each retry uses the original order ID. Never retry a provider call.
        def replay(i):
            group = [("actor", f"fresh-{i*WIDTH+j}") for j in range(WIDTH)]
            grants = clients[i].reserve_many(group, issuer)
            return time.monotonic(), {job: row["operation_id"] if row else None
                                      for (_, job), row in zip(group, grants, strict=True)}

        replies = list(pool.map(replay, range(NODES)))
        elapsed = [round((t-start)*1000, 3) for t, _ in replies]
        grants = {name: op for _, group in replies for name, op in group.items() if op}
        require(len(set(grants.values())) == len(grants) == CAP-4, "lost or excess holds")
        for row, state in zip(acknowledged, ["COMMITTED", "CLAIMED", "UNKNOWN", "RESERVED"]):
            require(ledger.status("actor", row["order_id"]) == dict(row, state=state),
                    "acknowledged operation changed")
        require(ledger.balances() == dict(budget=5000, held=4900, committed=100, available=0),
                "promotion lost an obligation")
        for op in (paid, ticket, uncertain):
            must_deny(worker.run, op)
        must_deny(worker.reconcile, uncertain)
        for _ in range(2):
            require(worker.reconcile(ticket) == "COMMITTED", "lost signed ticket")

        # All workers compete for every executable hold.
        grants["existing"] = existing

        def execute(i):
            results = {}
            for op in sorted(grants.values()):
                try:
                    results[op] = workers[i].run(op)
                except Denied:
                    results[op] = "DENIED"
            return results

        races = list(pool.map(execute, range(NODES)))
        for op in grants.values():
            require(Counter(r[op] for r in races) == {"COMMITTED": 1, "DENIED": NODES-1},
                    "claim was not single use")
        require(ledger.balances() == dict(budget=5000, held=100, committed=4900, available=0),
                "unknown hold was lost or double charged")
        # The test sink can durably refuse an unresolved order. Only then
        # is its capacity available for a previously denied business ID.
        require(worker.refuse_if_absent(uncertain) == "REJECTED", "fence failed")
        extra = next(k for _, group in replies for k, v in group.items() if v is None)
        op = ledger.reserve("actor", extra, issuer)["operation_id"]
        require(worker.run(op) == "COMMITTED", "released capacity unusable")
        grants.update({extra: op, "ticket": ticket, "settled": paid})
        require(ledger.balances() == dict(budget=5000, held=0, committed=5000, available=0),
                "incorrect final balance")
        with ledger.transaction() as db:
            tickets = db.execute("""SELECT order_id,operation_id,result FROM nomos_pg.tickets
                                   WHERE ledger_id=%s""", (lid,)).fetchall()
            require(len(tickets) == CAP+1 and {r["order_id"]: r["operation_id"] for r in tickets
                    if r["result"] == "COMMITTED"} == grants, "receipt mismatch")
            history = db.execute("""SELECT operation_id,array_agg(state ORDER BY seq) AS path
                    FROM nomos_pg.events WHERE ledger_id=%s GROUP BY operation_id""",
                                 (lid,)).fetchall()
            expected = {v: ["RESERVED","CLAIMED","COMMITTED"] for v in grants.values()}
            expected[uncertain] = ["RESERVED","CLAIMED","UNKNOWN","REJECTED"]
            require({r["operation_id"]: r["path"] for r in history} == expected,
                    "bad event history")
        return dict(**timings, interrupted=len(failed), retried=len(failed),
                    first_retry_ms=min(elapsed), all_retries_ms=max(elapsed),
                    original_acks_preserved=len(acknowledged), competing_claims=len(races)*(CAP-3),
                    duplicate_claims_denied=(CAP-3)*(NODES-1), committed_tickets=worker.count(),
                    refused=1, balances=ledger.balances())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=3, choices=range(1, 11))
    args = parser.parse_args()
    with Cluster() as cluster:
        PgLedger.install(cluster.dsn, require_sync=True)
        for cycle in range(args.cycles):
            print("failover", json.dumps(exercise(cluster, cycle == 0)), flush=True)
