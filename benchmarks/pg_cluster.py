"""Four-container correctness exercise against one disposable PostgreSQL primary.

Only synthetic data. Each node independently connects, signs and runs work.
A separate warm admission workload uses 25 requests per replica per burst.
"""
import asyncio
import json
import os
import sys
import time
from collections import Counter

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg.types.json import Jsonb

from nomos_v2.ledger import Denied
from nomos_v2.admission import Admission
from pg_latency import burst, group_orders, report, percentiles
from nomos_v2.pgworker import PgWorker
from nomos_v2.postgres import PgLedger

NODES, SHARED, INDIVIDUAL, CAP, PRICE = 4, 5, 20, 50, 100


WARM, WAVES = 3, 100


def require(ok, detail):
    if not ok:
        raise AssertionError(detail)


def jobs(node):
    return [f"shared-{i}" for i in range(SHARED)] + [
        f"node-{node}-{i}" for i in range(INDIVIDUAL)]


def seed(db, dsn, issuer, provider):
    durable = db.execute("""SELECT current_setting('fsync'),current_setting('synchronous_commit'),
                           current_setting('full_page_writes')""").fetchone()
    require(durable == ("on","on","on"), "durability settings required")
    print("fsync, synchronous_commit, full_page_writes", durable)
    PgLedger.install(dsn)
    orders = {k: dict(principal="agent", carrier="demo", amount=PRICE)
              for i in range(NODES) for k in jobs(i)}
    ledger = PgLedger.create(dsn, issuer.public_key(), provider.public_key(),
                             budget=CAP * PRICE, ttl=300, orders=orders)
    try:
        db.execute("CREATE TABLE run_config (ledger_id text NOT NULL, perf_id text NOT NULL)")
        perf_orders = {order: dict(principal="agent", carrier="demo", amount=PRICE)
                       for w in range(WARM+WAVES) for order in group_orders(0, 100, w)}
        perf = PgLedger.create(dsn, issuer.public_key(), provider.public_key(),
                               budget=len(perf_orders)*PRICE, ttl=600, orders=perf_orders)
        db.execute("INSERT INTO run_config VALUES (%s,%s)", (ledger.ledger_id, perf.ledger_id))
        perf.close()
        db.execute("""CREATE TABLE phases (
            node int, phase text, peer inet NOT NULL DEFAULT inet_client_addr(),
            report jsonb NOT NULL, PRIMARY KEY (node,phase))""")
    finally:
        ledger.close()


def barrier(db, node, phase, report=None):
    db.execute("INSERT INTO phases(node,phase,report) VALUES (%s,%s,%s)",
               (node, phase, Jsonb(report or {})))
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        rows = db.execute("SELECT report FROM phases WHERE phase=%s", (phase,)).fetchall()
        if len(rows) == NODES:
            return [r[0] for r in rows]
        time.sleep(0.01)
    raise TimeoutError(f"node {node}: incomplete phase {phase}")


async def latency(db, perf, issuer, node):
    # Linux containers share the host monotonic clock. The common release
    # includes wakeup skew and event-loop queue time, not fixture setup.
    queue = Admission(perf, issuer)
    samples = []
    try:
        # Avoid using the measured primary as a barrier and results store
        # on every burst. A fixed clock includes backlogs from earlier bursts.
        ready = barrier(db, node, "perf-ready", {"at": time.perf_counter_ns()})
        origin = max(x["at"] for x in ready) + 500_000_000
        for wave in range(WARM+WAVES):
            jobs = group_orders(node, 100//NODES, wave)
            start = origin + wave * 100_000_000
            time.sleep(max(0, (start-time.perf_counter_ns())/1e9))
            late = time.perf_counter_ns() - start
            values = await burst(queue, jobs, start)
            samples.append((node,f"latency-{wave}",Jsonb({"answers": values,"late": late})))
        with db.transaction(), db.cursor() as cur:
            cur.executemany("INSERT INTO phases(node,phase,report) VALUES (%s,%s,%s)", samples)
    finally:
        await queue.close()


def verify_latency(db, perf):
    runs, wake, after_wakeup = [], [], []
    for wave in range(WARM+WAVES):
        rows = db.execute("SELECT report FROM phases WHERE phase=%s",
                          (f"latency-{wave}",)).fetchall()
        require(len(rows) == NODES, "missing replica")
        require(all(len(r[0]["answers"]) == 25 for r in rows), "missing requests")
        runs.append([answer for r in rows for answer in r[0]["answers"]])
        if wave >= WARM:
            for row, in rows:
                wake.append(row["late"])
                after_wakeup.extend(t-row["late"] for t,_ in row["answers"])
    print("network-4-replicas", json.dumps(report(perf, runs, WARM)))
    print("diagnostic: wakeup skew", percentiles(wake))
    print("diagnostic: post-wakeup only", percentiles(after_wakeup))


def race(db, ledger, worker, issuer, node):
    with ledger.transaction() as conn:
        addr = conn.execute("SELECT host(inet_client_addr()) AS ip").fetchone()["ip"]
    barrier(db, node, "start", {"ip": addr})
    reserved = {}
    for batch in (jobs(node)[:SHARED], jobs(node)[SHARED:]):
        # Four replicas race on identical signed groups, then compete for the
        # remaining capacity with different orders (including a partial fit).
        rows = ledger.reserve_many([("agent", order) for order in batch], issuer)
        for order, row in zip(batch, rows, strict=True):
            reserved[order] = row["operation_id"] if row else None
        if len(reserved) == SHARED:
            barrier(db, node, "shared")
    reports = barrier(db, node, "reserved", reserved)
    ids = sorted({op for report in reports for op in report.values() if op})
    require(len(ids) == CAP, "incorrect number of distinct reservations")
    require(ledger.balances() == dict(budget=CAP*PRICE, held=CAP*PRICE, committed=0, available=0),
            "hold mismatch before dispatch")
    barrier(db, node, "dispatch")
    outcomes = {}
    for op in ids:
        try:
            outcomes[op] = worker.run(op)
        except Denied:
            outcomes[op] = "DENIED"
    barrier(db, node, "done", outcomes)
    print(json.dumps(dict(node=node, ip=addr, attempts=len(ids),
                          wins=list(outcomes.values()).count("COMMITTED"))))


def verify(db, ledger, worker):
    def reports(phase):
        rows = db.execute("SELECT node,report FROM phases WHERE phase=%s ORDER BY node",
                          (phase,)).fetchall()
        require([r[0] for r in rows] == list(range(NODES)), f"incomplete {phase}")
        return [r[1] for r in rows]

    peers = {r["ip"] for r in reports("start")}
    require(len(peers) == NODES, "expected four independent client addresses")
    reserved = {}
    for node, report in enumerate(reports("reserved")):
        require(set(report) == set(jobs(node)), "missing reservation attempt")
        for order, op in report.items():
            if order.startswith("shared-"):
                require(op, "shared order denied")
            require(reserved.setdefault(order, op) == op, "conflicting duplicate ID")
    admitted = {order: op for order, op in reserved.items() if op}
    ids = set(admitted.values())
    require(len(ids) == len(admitted) == CAP, "wrong admission count or ID aliasing")
    outcomes = reports("done")
    require(all(set(row) == ids for row in outcomes), "incomplete execution attempts")
    for op in ids:
        require(Counter(row[op] for row in outcomes) == {"COMMITTED": 1, "DENIED": NODES-1},
                "worker claim count mismatch")
        require([e["state"] for e in ledger.history(op)] == ["RESERVED", "CLAIMED", "COMMITTED"],
                "wrong history")
    require(worker.count() == CAP, "wrong ticket count")
    tickets = db.execute("""SELECT order_id,operation_id FROM nomos_pg.tickets
                            WHERE ledger_id=%s""", (ledger.ledger_id,)).fetchall()
    require(dict(tickets) == admitted, "ticket identity mismatch")
    balances = ledger.balances()
    require(balances == dict(budget=CAP*PRICE, committed=CAP*PRICE, held=0, available=0),
            "final balance mismatch")
    print(json.dumps(dict(servers=sorted(peers), reservation_requests=NODES*(SHARED+INDIVIDUAL),
                          unique_orders=len(reserved), unique_grants=len(ids),
                          claim_attempts=len(ids)*NODES, duplicate_claims_denied=len(ids)*(NODES-1),
                          committed_tickets=len(tickets), balances=balances)))


def restart_case(db, dsn, issuer, provider, *, prepare):
    if prepare:
        demo = PgLedger.create(dsn, issuer.public_key(), provider.public_key(),
                               budget=100, ttl=300,
                               orders={k: dict(principal="agent", carrier="demo", amount=100)
                                       for k in ("one", "two")})
        db.execute("CREATE TABLE restart_probe (lid text)")
        db.execute("INSERT INTO restart_probe VALUES (%s)", (demo.ledger_id,))
    else:
        demo = PgLedger(dsn, db.execute("SELECT lid FROM restart_probe").fetchone()[0])
    try:
        worker = PgWorker(demo, issuer.public_key(), provider)
        if prepare:
            op = demo.reserve("agent","one",issuer)["operation_id"]
            worker.record(demo.claim(op, issuer.public_key()))
            return
        row = demo.status("agent","one")
        require(row["state"] == "CLAIMED" and demo.balances()["held"] == 100, "lost hold")
        op = row["operation_id"]
        for action in (lambda: demo.reserve("agent","two",issuer), lambda: worker.run(op)):
            try:
                action()
            except Denied:
                continue
            raise AssertionError("unexpected admission after restart")
        require(worker.reconcile(op) == worker.reconcile(op) == "COMMITTED", "lost receipt")
        require(worker.count() == 1 and demo.balances() ==
                dict(held=0,committed=100,available=0,budget=100), "double settlement")
        print("WAL recovery: 1 receipt, no duplicate effect, correct balances")
    finally:
        demo.close()


def main(command):
    dsn = os.environ["NOMOS_CLUSTER_DSN"]
    issuer, provider = [Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.environ[key]))
                        for key in ("TEST_ISSUER", "TEST_PROVIDER")]
    with psycopg.connect(dsn, autocommit=True) as db:
        if command == "seed":
            return seed(db, dsn, issuer, provider)
        if command == "prepare-restart":
            return restart_case(db, dsn, issuer, provider, prepare=True)
        lid, perf_id = db.execute("SELECT ledger_id,perf_id FROM run_config").fetchone()
        ledger = PgLedger(dsn, lid)
        perf = PgLedger(dsn, perf_id)
        try:
            worker = PgWorker(ledger, issuer.public_key(), provider)
            if command == "verify":
                verify(db, ledger, worker)
                verify_latency(db, perf)
                restart_case(db, dsn, issuer, provider, prepare=False)
            else:
                race(db, ledger, worker, issuer, int(command))
                asyncio.run(latency(db, perf, issuer, int(command)))
        finally:
            perf.close()
            ledger.close()


if __name__ == "__main__":
    main(sys.argv[1])
