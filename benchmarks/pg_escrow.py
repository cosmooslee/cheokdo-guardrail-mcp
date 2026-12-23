"""Fixed-rate admission across independently funded PostgreSQL ledgers.

Each spawned process receives one local database address, one issuer key
and one ledger ID. Setup, verification and failover are outside the timer.
A late wave retains its original scheduled time, including queue backlog.
"""
import asyncio
import json
import multiprocessing as mp
import os
import time
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from benchmarks.pg_soak import NODES, WIDTH, PRICE, actor, measure, require, _rank
from nomos_v2.escrow import Escrow, EscrowLedger

LIMIT_NS = 5_000_000
MIN_RPS = 2_000


def summary(shards, period_ms):
    """Use exact integer comparisons for p95 and completed throughput."""
    require(len(shards) == NODES, "missing client")
    samples = [times for times, _ in shards]
    waves = len(samples[0]) // WIDTH
    require(waves > 0 and all(len(row) == waves*WIDTH for row in samples),
            "missing measurements")
    node_p95 = [_rank(sorted(row)) for row in samples]
    group_p95, minute_p95, window = [], [], []
    for wave in range(waves):
        group = [v for row in samples for v in row[wave*WIDTH:(wave+1)*WIDTH]]
        group_p95.append(_rank(sorted(group)))
        window.extend(group)
        if wave + 1 == waves or wave*period_ms//60000 != (wave+1)*period_ms//60000:
            minute_p95.append(_rank(sorted(window)))
            window.clear()

    ordered = sorted(v for row in samples for v in row)
    p95 = _rank(ordered)
    period_ns = period_ms * 1_000_000
    last = (waves-1)*period_ns + max(max(row[-WIDTH:]) for row in samples)
    elapsed = max(waves*period_ns, last)
    throughput_ok = len(ordered)*1_000_000_000 >= MIN_RPS*elapsed
    return dict(samples=len(ordered), waves=waves, concurrency=WIDTH*NODES,
                period_ms=period_ms, elapsed_s=elapsed/1e9,
                rps=len(ordered)*1_000_000_000/elapsed, at_least_2000_rps=throughput_ok,
                p50_ms=_rank(ordered, 50)/1e6, p95_ms=p95/1e6,
                p99_ms=_rank(ordered, 99)/1e6, max_ms=ordered[-1]/1e6,
                over_5ms=sum(t > LIMIT_NS for t in ordered),
                bursts_p95_over_5ms=sum(t > LIMIT_NS for t in group_p95),
                worst_burst_p95_ms=max(group_p95)/1e6,
                node_p95_ms=[t/1e6 for t in node_p95],
                minute_p95_ms=[t/1e6 for t in minute_p95],
                worst_minute_p95_ms=max(minute_p95)/1e6,
                within_5ms=p95 <= LIMIT_NS,
                target_pass=throughput_ok and p95 <= LIMIT_NS,
                strict_pass=throughput_ok and max(p95, *node_p95, *minute_p95) <= LIMIT_NS)


def _replica(dsn, lid, node, secret, waves, period_ms, require_sync, pipe, cpu):
    if cpu is not None:
        os.sched_setaffinity(0, {cpu})
    key = Ed25519PrivateKey.from_private_bytes(secret)
    ledger = EscrowLedger(dsn, lid, require_sync=require_sync)
    try:
        pipe.send("ready")
        start = pipe.recv()
        pipe.send(asyncio.run(measure(ledger, key, node, waves, period_ms, start)))
    finally:
        ledger.close()
        pipe.close()


def _spawn(dsns, lids, issuer, waves, period_ms, seconds, require_sync, cpus):
    ctx = mp.get_context("spawn")
    children, readers = [], []
    try:
        for node, dsn in enumerate(dsns):
            parent, child = ctx.Pipe()
            args = (dsn, lids[node], node, issuer.private_bytes_raw(),
                    waves, period_ms, require_sync,
                    child, cpus[node] if cpus else None)
            process = ctx.Process(target=_replica, args=args)
            readers.append(parent)
            try:
                process.start()
            finally:
                child.close()
            children.append(process)
        for pipe in readers:
            require(pipe.poll(120) and pipe.recv() == "ready", "replica startup timeout")
        start_ns = time.perf_counter_ns() + 500_000_000
        for pipe in readers:
            pipe.send(start_ns)
        print(f"escrow: {waves} waves of {WIDTH*NODES} every {period_ms} ms", flush=True)
        shards = []
        for pipe in readers:
            require(pipe.poll(seconds+120), "replica completion timeout")
            shards.append(pipe.recv())
        for process in children:
            process.join(timeout=10)
            require(process.exitcode == 0, "replica failed")
        return shards
    finally:
        for process in children:
            if process.is_alive():
                process.kill()
            process.join(timeout=5)
        for pipe in readers:
            pipe.close()


def _verify_local(dsn, lid, node, shard, count):
    """Compare every returned ID with exactly one order and its only event."""
    times, ids = shard
    require(len(times) == count and len(ids) == count*32, "incomplete responses")
    seen = bytearray(count)
    with psycopg.connect(dsn) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        balances = db.execute("""SELECT budget,held,committed FROM nomos_pg.policy
                                WHERE ledger_id=%s""", (lid,)).fetchone()
        require(balances == (count*PRICE, count*PRICE, 0), "incorrect shard balance")
        events = db.execute("SELECT count(*) FROM nomos_pg.events WHERE ledger_id=%s",
                            (lid,)).fetchone()[0]
        require(events == count, "incorrect event count")
        with db.cursor(name="audit") as cursor:
            cursor.execute("""SELECT o.order_id,o.operation_id,o.principal,o.carrier,
                              o.amount,o.state,e.state FROM nomos_pg.operations o
                              LEFT JOIN nomos_pg.events e USING(ledger_id,operation_id)
                              WHERE o.ledger_id=%s""", (lid,))
            for job, op, principal, carrier, amount, state, event in cursor:
                index = int(job.split("-")[1])
                require(0 <= index < count and job == f"{node}-{index}" and
                        principal == actor(node) and carrier == "demo" and amount == PRICE
                        and state == event == "RESERVED", "incorrect operation or event")
                require(not seen[index] and ids[index*32:(index+1)*32] == op.encode("ascii"),
                        "duplicate order or operation mismatch")
                seen[index] = 1
        require(all(seen), "missing reservation")
    return balances[1]


def _provision(root_dsn, dsns, count, issuer, require_sync):
    for dsn in (root_dsn, *dsns):
        with psycopg.connect(dsn) as db:
            settings = db.execute("""SELECT current_setting('fsync'),
                      current_setting('synchronous_commit'), current_setting('full_page_writes'),
                      pg_is_in_recovery()""").fetchone()
            require(settings == ("on", "on", "on", False), "durable writer required")

    plan = {f"n{i}": (actor(i), count*PRICE) for i in range(NODES)}
    specs = [dict(principal=actor(i), carrier="demo", amount=PRICE) for i in range(NODES)]
    orders = {f"{node}-{index}": spec for node, spec in enumerate(specs)
              for index in range(count)}
    root = Escrow.create(root_dsn, Ed25519PrivateKey.generate(), issuer.public_key(),
                         Ed25519PrivateKey.generate().public_key(), budget=NODES*count*PRICE,
                         ttl=86400, plan=plan, orders=orders, root_id=uuid4().hex,
                         root_site=Escrow.initialize(root_dsn, require_sync=require_sync),
                         require_sync=require_sync)
    del orders
    lids = []
    for node, dsn in enumerate(dsns):
        own = {f"{node}-{index}": specs[node] for index in range(count)}
        ledger = root.attach(f"n{node}", dsn, own)
        try:
            lids.append(ledger.ledger_id)
        finally:
            ledger.close()
        del own
    require(len(set(lids)) == NODES, "expected distinct local ledger IDs")
    return root, lids


def run(root_dsn, dsns, *, seconds, period_ms, require_sync,
        strict_slo=False, after_audit=None, cpus=None):
    """Measure fresh, fully funded orders on disposable clusters only."""
    if (len(dsns) != NODES or type(seconds) is not int or type(period_ms) is not int or
            not 1 <= seconds <= 3600 or not 10 <= period_ms <= 1000 or 1000 % period_ms):
        raise ValueError("use four shard DSNs, 1..3600 seconds and 10..1000 ms dividing 1000")
    waves = seconds * 1000 // period_ms
    count = waves*WIDTH
    if NODES*count > 2_000_000:
        raise ValueError("exceeds two million synthetic orders")
    issuer = Ed25519PrivateKey.generate()
    root, lids = _provision(root_dsn, dsns, count, issuer, require_sync)
    budget = NODES*count*PRICE

    def check_allocation():
        policy = root.snapshot()
        require((policy["budget"], policy["allocated"], policy["available"]) ==
                (budget, budget, 0), "unexpected allocation at root")

    check_allocation()
    shards = _spawn(dsns, lids, issuer, waves, period_ms, seconds, require_sync, cpus)

    def verify():
        held = [_verify_local(dsn, lids[i], i, shards[i], count)
                for i, dsn in enumerate(dsns)]
        require(sum(held) == budget, "budget mismatch across shards")
        check_allocation()
        return held

    held = verify()
    result = dict(require_sync=require_sync, app_cpus=cpus, app_processes=NODES, budget=budget,
                  reservations=NODES*count, events=NODES*count, held=sum(held),
                  held_by_shard=held, committed=0, available=0, **summary(shards, period_ms))
    if after_audit is not None:
        after_audit()
        require(verify() == held, "ledger mismatch after promotion")
        result["post_promotion_verified"] = NODES*count
    print("escrow", json.dumps(result), flush=True)
    if strict_slo:
        require(result["strict_pass"], "missed 2000 rps or global, minute or shard p95 > 5 ms")
    return result
