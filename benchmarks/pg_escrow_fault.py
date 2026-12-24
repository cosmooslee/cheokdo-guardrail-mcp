"""Disconnect the escrow authority and crash shard and central writers.

The only targets are three locally created, synchronously replicated PostgreSQL
pairs. Closing the control-plane listener cuts new allocation connections while
an independent observer verifies the central writer remains healthy.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
import json
from threading import Barrier

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from benchmarks.pg_delay import delay_feedback
from benchmarks.pg_failover import exercise as interrupt_admissions, replication_outage, wait_for
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import require
from nomos_v2.escrow import Escrow, EscrowLedger
from nomos_v2.ledger import Denied
from nomos_v2.pgworker import PgWorker

PRICE = 100
PLAN = {"A": ("alice", 3000), "B": ("bob", 4000)}
TOTAL = 10_000


@contextmanager
def control_link(cluster):
    port = int(conninfo_to_dict(cluster.primary_dsn)["port"])
    with delay_feedback(port, 0) as endpoint:
        yield make_conninfo(cluster.primary_dsn, port=endpoint)


def denied(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except Denied:
        return
    raise AssertionError("operation unexpectedly authorized")


def reserve_wave(shards, issuer, catalogs):
    # Two disjoint groups of 25 race on each shard. Reissuing the whole
    # wave must preserve all earlier IDs, even after a writer changes.
    groups = [(node, list(catalogs[node])[start:start+25])
              for node in PLAN for start in (0, 25)]
    gate = Barrier(len(groups), timeout=15)

    def submit(group):
        node, jobs = group
        requests = [(PLAN[node][0], job) for job in jobs]
        gate.wait()
        rows = shards[node].reserve_many(requests, issuer)
        return {job: row["operation_id"] for job, row in zip(jobs, rows, strict=True) if row}

    with ThreadPoolExecutor(len(groups)) as pool:
        return {job: op for result in pool.map(submit, groups) for job, op in result.items()}


def race_workers(shard, dsn, issuer, provider, jobs):
    with ExitStack() as stack:
        replicas = [stack.enter_context(closing(
            EscrowLedger(dsn, shard.ledger_id, require_sync=True))) for _ in range(4)]
        gate = Barrier(len(replicas), timeout=15)

        def compete(client):
            worker = PgWorker(client, issuer, provider)
            wins = []
            gate.wait()
            for job, op in jobs.items():
                try:
                    outcome = worker.run(op)
                except Denied:
                    continue
                require(outcome == "COMMITTED", "unexpected worker outcome")
                wins.append(job)
            return wins

        with ThreadPoolExecutor(len(replicas)) as pool:
            winners = [job for won in pool.map(compete, replicas) for job in won]
        require(sorted(winners) == sorted(jobs), "duplicate or missing execution")
        return len(jobs) * (len(replicas) - 1)


def cancel_top_up(center, root):
    """Interrupt a top-up after the primary flush but before the standby flush."""
    with (psycopg.connect(center.primary_dsn, autocommit=True) as monitor,
          psycopg.connect(center.primary_dsn, autocommit=True) as blocker,
          ThreadPoolExecutor(1) as pool, ExitStack() as cleanup):
        blocker.execute("BEGIN")
        cleanup.callback(blocker.execute, "ROLLBACK")
        blocker.execute("""SELECT 1 FROM nomos_pg.escrow_roots
                         WHERE root_id=%s FOR UPDATE""", (root.root_id,))
        pending = pool.submit(root.grant, "only", "replay", 100)

        def blocked():
            return monitor.execute("""SELECT pid FROM pg_stat_activity
                 WHERE %s = ANY(pg_blocking_pids(pid))""", (blocker.info.backend_pid,)).fetchone()

        wait_for(blocked)
        pid = blocked()[0]
        with center.standby_down():
            wait_for(lambda: not monitor.execute("""SELECT 1 FROM pg_stat_replication
                                      WHERE sync_state='sync'""").fetchone())
            blocker.execute("ROLLBACK")
            wait_for(lambda: monitor.execute("SELECT wait_event FROM pg_stat_activity WHERE pid=%s",
                                             (pid,)).fetchone() == ("SyncRep",))
            require(monitor.execute("SELECT pg_cancel_backend(%s)", (pid,)).fetchone()[0],
                    "top-up cancel failed")
            try:
                pending.result(timeout=4)
            except psycopg.OperationalError as exc:
                require("uncertain commit" in str(exc), "unexpected allocation failure")
            else:
                raise AssertionError("unconfirmed grant left the allocator")
        cleanup.pop_all()
    token = root.grant("only", "replay", 100)
    require(root.snapshot() == dict(budget=400, allocated=400, available=0)
            and token["sequence"] == 1 and token["cap"] == 400,
            "uncertain credit lost or reissued")
    return token


def binding_race(center, clusters):
    authority, issuer, provider = (Ed25519PrivateKey.generate() for _ in range(3))
    site = Escrow.initialize(center.dsn)
    catalog = {name: dict(principal="actor", amount=PRICE, carrier="demo")
               for name in ("settled", "ticket", "fresh-0")}
    plan = dict(root_site=site, root_id="race", budget=400, ttl=600,
                plan={"only": ("actor", 300)}, orders=catalog)
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(), **plan)
    for pair in clusters:
        Escrow.initialize(pair.dsn)
    gate = Barrier(2, timeout=10)

    def mount(pair):
        gate.wait()
        try:
            with closing(root.attach("only", pair.dsn, catalog)) as ledger:
                return ledger.ledger_id
        except Denied:
            return None

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(mount, clusters))
    require(results.count(None) == 1, "an allocation mounted twice")
    index = 0 if results[0] else 1
    for i, pair in enumerate(clusters):
        # Even the same key, plan and ID cannot re-provision a second root.
        denied(Escrow.create, pair.dsn, authority, issuer.public_key(), provider.public_key(), **plan)
        with psycopg.connect(pair.dsn) as db:
            rows = db.execute("""SELECT ledger_id FROM nomos_pg.escrow_slots
                               WHERE root_id='race'""").fetchall()
            require(rows == ([(results[index],)] if i == index else []), "unexpected binding")
    pair = clusters[index]
    with closing(EscrowLedger(pair.dsn, results[index], pool_size=1)) as ledger:
        replication_outage(pair, ledger, issuer, group=True)
        token = cancel_top_up(center, root)
        require(ledger.apply(token) == ledger.apply(token) == 400, "wrong replay amount")
        require(ledger.balances() == dict(budget=400, available=200, held=200, committed=0),
                "uncertain reservation or credit repeated")
    print("escrow binding: one winner, two wrong sites denied, cancelled admission and "
          "allocation recovered once", flush=True)


def exercise(center, clusters):
    authority, issuer, provider = (Ed25519PrivateKey.generate() for _ in range(3))
    catalogs = {node: {f"{node}-{i}": dict(principal=actor, amount=PRICE, carrier="demo")
                       for i in range(50)} for node, (actor, _) in PLAN.items()}
    with ExitStack() as stack:
        def keep(ledger):
            return stack.enter_context(closing(ledger))

        with control_link(center) as route:
            site = Escrow.initialize(route)
            root = Escrow.create(route, authority, issuer.public_key(), provider.public_key(),
                                 budget=TOTAL, ttl=600, plan=PLAN, root_site=site,
                                 root_id="failure-drill",
                                 orders={**catalogs["A"], **catalogs["B"]}, require_sync=True)
            shards = {n: keep(root.attach(n, clusters[n].dsn, catalogs[n])) for n in PLAN}
            # Lose the reply to an allocation before it reaches the shard.
            outstanding = root.grant("B", "buffer", 500)
            before = root.snapshot()
            require(before["allocated"] == 7500 and before["available"] == 2500,
                    "undelivered allocation must remain debited")

        try:
            root.grant("A", "tail-a", 2000)
        except psycopg.OperationalError:
            pass
        else:
            raise AssertionError("allocation succeeded over the closed route")
        observer = Escrow(center.primary_dsn, root.root_id, authority, root_site=site, require_sync=True)
        require(observer.snapshot() == before, "central balance changed on link loss")
        # An operator who can still see the root must not provision a
        # second live copy of A on B merely because A looks disconnected.
        denied(observer.attach, "A", clusters["B"].dsn, catalogs["A"])
        denied(EscrowLedger, clusters["A"].dsn, shards["A"].ledger_id, require_sync=False)

        # Both shards still have funds, so these denials must depend on
        # routing or identity, not on the later exhaustion of local limits.
        for node, (actor, _) in PLAN.items():
            other = "B" if node == "A" else "A"
            foreign = next(iter(catalogs[other]))
            denied(shards[node].reserve, actor, foreign, issuer)
            denied(shards[node].reserve, PLAN[other][0], foreign, issuer)
        isolated = reserve_wave(shards, issuer, catalogs)
        for node, (actor, limit) in PLAN.items():
            db = shards[node]
            require(db.balances() == dict(budget=limit, held=limit, committed=0, available=0),
                    "disconnected shard exceeded or failed to use its own capacity")
            missing = next(job for job in catalogs[node] if job not in isolated)
            denied(db.reserve, actor, missing, issuer)
            other = "B" if node == "A" else "A"
            foreign = next(job for job in catalogs[other] if job in isolated)
            denied(db.claim, isolated[foreign], issuer.public_key())
        require(len(set(isolated.values())) == len(isolated) == 70, "wrong isolated grant count")

        # Crash A between issuance and settlement. B can complete local work
        # while the allocator is still disconnected.
        job = next(k for k in catalogs["A"] if k in isolated)
        op = isolated[job]
        old = shards["A"]
        PgWorker(old, issuer.public_key(), provider).record(old.claim(op, issuer.public_key()))
        lid = old.ledger_id
        old.close()
        with ThreadPoolExecutor(1) as pool:
            promotion = pool.submit(clusters["A"].failover)
            jobs_b = {k: isolated[k] for k in catalogs["B"] if k in isolated}
            blocked = race_workers(shards["B"], clusters["B"].dsn, issuer.public_key(),
                                   provider, jobs_b)
            timing = promotion.result()
        a = shards["A"] = keep(EscrowLedger(clusters["A"].dsn, lid, require_sync=True))
        worker = PgWorker(a, issuer.public_key(), provider)
        require(a.status("alice", job)["state"] == "CLAIMED" and
                a.balances()["held"] == 3000 and worker.count() == 1, "receipt or hold lost")
        denied(worker.run, op)
        for _ in range(2):
            require(worker.reconcile(op) == "COMMITTED", "could not recover the ticket")
        require(reserve_wave(shards, issuer, catalogs) == isolated, "partition replay changed IDs")
        require(observer.snapshot() == before, "local traffic mutated central escrow")

        # A central crash must not make the debit for the lost reply
        # available to a second allocator after the route comes back.
        central_timing = center.failover()
        with control_link(center) as recovered:
            root = Escrow(recovered, root.root_id, authority, root_site=site, require_sync=True)
            token = root.grant("B", "buffer", 500)
            require(token == outstanding and root.snapshot() == before, "grant retry debited twice")
            denied(root.grant, "B", "buffer", 501)
            denied(a.apply, token)
            b = shards["B"]
            for _ in range(2):
                require(b.apply(token) == 4500, "grant applied more than once")
            require(a.apply(root.grant("A", "tail-a", 2000)) == 5000, "A refill failed")
            require(b.apply(root.grant("B", "tail-b", 500)) == 5000, "B refill failed")
            denied(root.grant, "A", "overflow", 1)
            snapshot = root.snapshot()
            require(snapshot["allocated"] == TOTAL and snapshot["available"] == 0,
                    "central allocation mismatch")

        final = reserve_wave(shards, issuer, catalogs)
        require(len(final) == len(set(final.values())) == 100 and isolated.items() <= final.items(),
                "missing order or retry identity changed")
        tickets = {}
        for node, db in shards.items():
            remaining = {k: final[k] for k in catalogs[node] if k != job and k not in jobs_b}
            blocked += race_workers(db, clusters[node].dsn, issuer.public_key(), provider, remaining)
            require(db.balances() == dict(budget=5000, held=0, committed=5000, available=0),
                    "wrong final accounting")
            with db.transaction() as tx:
                rows = tx.execute("""SELECT order_id,operation_id FROM nomos_pg.tickets
                    WHERE ledger_id=%s AND result='COMMITTED'""", (db.ledger_id,)).fetchall()
                history = tx.execute("""SELECT operation_id,array_agg(state ORDER BY seq) AS path
                    FROM nomos_pg.events WHERE ledger_id=%s GROUP BY operation_id""",
                                     (db.ledger_id,)).fetchall()
            require({r["operation_id"]: r["path"] for r in history} ==
                    {final[k]: ["RESERVED", "CLAIMED", "COMMITTED"] for k in catalogs[node]},
                    "missing or duplicate transition")
            for row in rows:
                name = row["order_id"]
                require(name in catalogs[node] and name not in tickets, "duplicate economic effect")
                tickets[name] = row["operation_id"]
        require(tickets == final, "ticket mismatch")
        return dict(isolated_orders=len(isolated), isolated_denials=100-len(isolated),
                    undelivered_grant=500, shard_promotion_ms=timing["total_ms"],
                    central_promotion_ms=central_timing["total_ms"],
                    duplicate_race_denials=blocked, committed_tickets=len(tickets),
                    committed=sum(db.balances()["committed"] for db in shards.values()),
                    budget=TOTAL, held=0, available=0)


def interrupt_offline(center, pair):
    """Crash a hot spending primary with 100 signed calls waiting inside SQL."""
    authority = Ed25519PrivateKey.generate()
    site = Escrow.initialize(center.dsn)

    def provision(issuer, provider, orders, budget):
        with control_link(center) as route:
            root = Escrow.create(route, authority, issuer, provider, root_id="interrupt",
                                 root_site=site, budget=budget, ttl=600,
                                 plan={"hot": ("actor", budget)}, orders=orders)
            ledger = root.attach("hot", pair.dsn, orders)
        try:
            root.snapshot()
        except psycopg.OperationalError:
            return ledger
        ledger.close()
        raise AssertionError("control plane reachable during interrupted load")

    report = interrupt_admissions(pair, False, provision=provision)
    root = Escrow(center.dsn, "interrupt", authority, root_site=site)
    balance = root.snapshot()
    require(balance["available"] == 0 and balance["allocated"] == report["balances"]["committed"],
            "allocator balance changed during disconnected recovery")
    print("escrow interrupted", json.dumps(report), flush=True)


if __name__ == "__main__":
    with Cluster() as center, Cluster() as left, Cluster() as right:
        binding_race(center, [left, right])
        print("escrow fault", json.dumps(exercise(center, {"A": left, "B": right})))
        interrupt_offline(center, right)
