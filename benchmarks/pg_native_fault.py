"""Race native workers and promote real PG16 standbys across dispatch boundaries.

Uses two disposable loopback pairs, two sealed ledgers and a simulated provider.
No external connection parameters or real orders are accepted.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
import json
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from benchmarks.pg_batch_fault import lose_standby
from benchmarks.pg_escrow_fault import control_link, denied
from benchmarks.pg_failover import wait_for
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import require
from nomos_v2.escrow import Escrow, EscrowLedger
from nomos_v2.ledger import Denied
from nomos_v2.native import FrameEngine

CLIENTS = 4
WIDTH = 100
NODES = ("A", "B")


def fixture():
    orders, plan = {}, {}
    for n, node in enumerate(NODES):
        actor = f"user-{node}"
        part = {}
        cap = 0
        for group, size in (("race", WIDTH), ("lost", 4), ("paid", WIDTH), ("extra", 4)):
            for i in range(n, size, len(NODES)):
                cost = 100+i
                part[f"{group}-{i}"] = dict(principal=actor, carrier=f"fleet-{i}", amount=cost)
                if group != "extra":
                    cap += cost
        # Lexicographic ordinals place the paid group across the 128-key boundary.
        for j in range(90):
            part[f"pad-{n}-{j}"] = dict(principal=actor, carrier="demo", amount=1)
        part[f"over-{n}"] = dict(principal=actor, carrier="demo", amount=1)
        part[f"large-{n}"] = dict(principal=actor, carrier="demo", amount=cap+1)
        orders[node], plan[node] = part, (actor, cap)
    return orders, plan


@contextmanager
def client(pair, lids, issuer, provider, *, atomic=False, worker=FrameEngine):
    # Reopen from durable IDs with independent pools and no in-process caches.
    with ExitStack() as stack:
        shards = [stack.enter_context(closing(EscrowLedger(pair.dsn, lid))) for lid in lids]
        with closing(worker(shards, issuer, provider, atomic=atomic)) as engine:
            yield engine, shards


def compete(pair, lids, issuer, provider, requests, worker=FrameEngine):
    barrier = Barrier(CLIENTS, timeout=15)
    with ExitStack() as stack:
        workers = [stack.enter_context(client(pair, lids, issuer, provider, atomic=i >= 2, worker=worker))[0]
                   for i in range(CLIENTS)]

        def execute(i):
            batch = requests if i % 2 else requests[::-1]
            barrier.wait()
            try:
                rows = workers[i].run(batch)
            except Denied:
                return None
            require(len(rows) == len(batch) and all(
                r["order_id"] == job and r["state"] == "COMMITTED"
                for (_, _, job), r in zip(batch, rows, strict=True)), "partial or reordered result")
            return {(lid, job): row["operation_id"]
                    for (lid, _, job), row in zip(batch, rows, strict=True)}

        with ThreadPoolExecutor(CLIENTS) as pool:
            results = list(pool.map(execute, range(CLIENTS)))
    winners = [r for r in results if r is not None]
    require(len(winners) == 1, "mixed worker race must have exactly one winner")
    return winners[0]


def interrupt_commit(pair, engine, requests, *, replay=None):
    """Interrupt a real dispatch after local WAL flush but before remote acknowledgement."""
    def submit():
        if replay is None:
            return engine.run(requests)
        # Bypass the recovery read's own WAL fence to isolate the duplicate
        # settlement branch, exactly as when two settlers see the same ticket.
        with engine.db.pool.connection() as conn:
            return engine._write(conn, "finish", *replay)

    with (psycopg.connect(pair.primary_dsn, autocommit=True) as monitor,
          psycopg.connect(pair.primary_dsn, autocommit=True) as blocker,
          ThreadPoolExecutor(1) as pool, ExitStack() as cleanup):
        # Hold the first balance row until the dispatch passes its sync preflight.
        blocker.execute("BEGIN")
        cleanup.callback(blocker.execute, "ROLLBACK")
        blocker.execute("SELECT 1 FROM nomos_pg.policy WHERE ledger_id=%s FOR UPDATE",
                        (min(r[0] for r in requests),))
        pending = pool.submit(submit)

        def blocked():
            return monitor.execute("""SELECT pid FROM pg_stat_activity
                 WHERE %s = ANY(pg_blocking_pids(pid))""", (blocker.info.backend_pid,)).fetchone()

        wait_for(blocked)
        pid = blocked()[0]
        with pair.standby_down():
            wait_for(lambda: not monitor.execute("""SELECT 1 FROM pg_stat_replication
                                   WHERE sync_state='sync'""").fetchone())
            blocker.execute("ROLLBACK")
            wait_for(lambda: monitor.execute("SELECT wait_event FROM pg_stat_activity WHERE pid=%s",
                                             (pid,)).fetchone() == ("SyncRep",))
            require(monitor.execute("SELECT pg_cancel_backend(%s)", (pid,)).fetchone()[0],
                    "commit cancellation failed")
            try:
                pending.result(timeout=4)
            except psycopg.OperationalError as exc:
                require("uncertain commit" in str(exc), "unexpected commit cancellation")
            else:
                raise AssertionError("unconfirmed commit returned success")
        cleanup.pop_all()
    lid, _, job = requests[0]
    return engine.audit()[lid, job]["operation_id"][:30]


def exercise(center, pair, worker=FrameEngine):
    authority, issuer, provider = (Ed25519PrivateKey.generate() for _ in range(3))
    catalogs, plan = fixture()
    budget = sum(cap for _, cap in plan.values())
    with control_link(center) as route, ExitStack() as stack:
        site = Escrow.initialize(route)
        root = Escrow.create(route, authority, issuer.public_key(), provider.public_key(),
                             root_site=site, root_id="native-cut", ttl=600, budget=budget, plan=plan,
                             orders={k: spec for part in catalogs.values() for k, spec in part.items()})
        shards = [stack.enter_context(closing(root.attach(n, pair.dsn, catalogs[n]))) for n in NODES]
        lids = [s.ledger_id for s in shards]
        FrameEngine.install(shards)
        # An old process with an already-open pool must not bypass a native binding.
        for i, shard in enumerate(shards):
            try:
                shard.reserve(plan[NODES[i]][0], f"race-{i}", issuer)
            except (Denied, psycopg.errors.ObjectNotInPrerequisiteState):
                continue
            raise AssertionError("legacy reservation accepted after native binding")

    try:
        root.snapshot()
    except psycopg.OperationalError:
        pass
    else:
        raise AssertionError("allocator link remained reachable")
    observer = Escrow(center.primary_dsn, root.root_id, authority, root_site=site)
    allocation = dict(budget=budget, allocated=budget, available=0)
    require(observer.snapshot() == allocation, "unexpected allocation before dispatch")
    catalog = {(lid, job): spec for lid, n in zip(lids, NODES, strict=True)
               for job, spec in catalogs[n].items()}
    caps = {lid: plan[n][1] for lid, n in zip(lids, NODES, strict=True)}
    expected, identities, promotions, issued = {}, {}, [], set()

    def batch(name, size):
        return [(lids[i % 2], plan[NODES[i % 2]][0], f"{name}-{i}") for i in range(size)]

    def expect(group, frame, state):
        for lid, _, job in group:
            expected[lid, job] = frame, state

    def check(engine, shards):
        rows = engine.audit()
        require(rows.keys() == expected.keys(), "lost or unexpected business key")
        for key, (frame, state) in expected.items():
            row = rows[key]
            op = row["operation_id"]
            require(row["state"] == state and op[:30] == frame and
                    identities.setdefault(key, op) == op and
                    all(type(row[k]) is type(v) and row[k] == v for k, v in catalog[key].items()),
                    "changed operation or terms")
        require(len(set(identities.values())) == len(expected), "duplicate operation ID")
        # Check durable boundaries independently of the reader. In particular,
        # a paid but unsettled frame has a ticket and must retain its full hold.
        with shards[0].transaction() as db:
            stages = db.execute("""SELECT c.fid,t.outcome,s.fid IS NOT NULL AS settled
                FROM nomos_pg.frame_claims c LEFT JOIN nomos_pg.frame_tickets t USING(fid)
                LEFT JOIN nomos_pg.frame_settled s USING(fid)""").fetchall()
            actual = {r["fid"]: (r["outcome"], r["settled"]) for r in stages}
            wanted = {fid: (("COMMITTED" if fid in issued else None, False)
                             if state == "CLAIMED" else (state, True))
                      for fid, state in expected.values()}
            require(len(stages) == len(wanted) and actual == wanted, "wrong durable frame stages")
        for shard in shards:
            lid = shard.ledger_id
            cap = caps[lid]
            costs = [(catalog[k]["amount"], state) for k, (_, state) in expected.items()
                     if k[0] == lid]
            spent = sum(cost for cost, state in costs if state == "COMMITTED")
            held = sum(cost for cost, state in costs if state == "CLAIMED")
            require(spent+held <= cap and shard.balances() == dict(
                budget=cap, committed=spent, held=held, available=cap-spent-held),
                "ledger balance diverged from independent catalog")
        require(observer.snapshot() == allocation, "allocator changed during isolation")

    race, paid = batch("race", WIDTH), batch("paid", WIDTH)
    lost, extra, overflow = batch("lost", 4), batch("extra", 4), batch("over", 2)
    args = pair, lids, issuer, provider
    with client(*args, worker=worker) as (engine, shards), client(*args, atomic=True, worker=worker) as (atomic, _):
        # One bad member must cancel debits on the other ledger as well.
        for candidate in (engine, atomic):
            for i in range(2):
                denied(candidate.run, [race[i], batch("large", 2)[1-i]])
            denied(candidate.run, [race[0], race[0]])
            denied(candidate.run, [race[0], (lids[0], race[0][1], race[1][2])])
        lose_standby(pair, engine.claim, race)
        lose_standby(pair, atomic.run, race)
        check(engine, shards)
        identities.update(compete(*args, race, worker))
        winning_frame = next(iter(identities.values()))[:30]
        expect(race, winning_frame, "COMMITTED")
        replay = engine._read(winning_frame)
        require(interrupt_commit(pair, engine, race, replay=replay) == winning_frame,
                "duplicate settlement lost its identity")
        check(engine, shards)
        missing = interrupt_commit(pair, engine, lost)
        expect(lost, missing, "CLAIMED")
        check(engine, shards)

    promotions.append(pair.failover()["total_ms"])
    with client(*args, worker=worker) as (engine, shards):
        check(engine, shards)
        denied(engine.run, lost)
        denied(engine.reconcile, missing)
        receipt = engine.claim(paid)
        expect(paid, receipt, "CLAIMED")
        lose_standby(pair, engine.record, receipt)
        denied(engine.reconcile, receipt)
        denied(engine.run, overflow)
        check(engine, shards)
        require(engine.record(receipt) == "COMMITTED", "provider outcome missing")
        issued.add(receipt)
        check(engine, shards)

    promotions.append(pair.failover()["total_ms"])
    with client(*args, worker=worker) as (engine, shards), client(*args, atomic=True, worker=worker) as (atomic, _):
        check(engine, shards)
        denied(atomic.run, paid)
        denied(atomic.run, overflow)
        lose_standby(pair, engine.reconcile, receipt)
        check(engine, shards)
        require(engine.reconcile(receipt) == "COMMITTED", "receipt lost at promotion")
        expect(paid, receipt, "COMMITTED")
        denied(engine.run, overflow)
        check(engine, shards)
        # A missing receipt alone released nothing. A permanent provider refusal
        # frees exactly enough capacity for the four replacement orders.
        require(engine.refuse_if_absent(missing) == "REJECTED", "operator fence failed")
        expect(lost, missing, "REJECTED")
        check(engine, shards)
        denied(engine.run, lost)
        require(engine.record(missing) == "REJECTED", "late delivery replaced refusal")
        # At the same interruption point an atomic provider has already committed
        # the effect with its receipt. Resolve the unknown response by order key.
        replacement = interrupt_commit(pair, atomic, extra)
        expect(extra, replacement, "COMMITTED")
        denied(engine.run, extra)
        check(engine, shards)

    promotions.append(pair.failover()["total_ms"])
    with client(*args, worker=worker) as (engine, shards):
        check(engine, shards)
        denied(engine.run, race)
        denied(engine.run, overflow)
        for frame, state in set(expected.values()):
            require(engine.reconcile(frame) == state, "recovery changed a terminal result")
        check(engine, shards)
        return dict(worker=worker.__name__, promotions_ms=promotions, standby_outages=7, clients=CLIENTS,
                    cancelled_sync_waits=3, uncertain_claims=len(lost),
                    competing_orders=len(race), losing_batches=CLIENTS-1, ledgers=len(lids),
                    receipt_recoveries=len(paid), refused=len(lost), operations=len(expected),
                    committed_orders=len(expected)-len(lost), budget=budget,
                    committed=sum(shard.balances()["committed"] for shard in shards),
                    held=sum(shard.balances()["held"] for shard in shards))


if __name__ == "__main__":
    from nomos_v2.direct import DirectEngine

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--direct", action="store_true")
    args = parser.parse_args()
    with Cluster() as center, Cluster() as spending:
        print("native fault", json.dumps(exercise(center, spending, DirectEngine if args.direct else FrameEngine)))
