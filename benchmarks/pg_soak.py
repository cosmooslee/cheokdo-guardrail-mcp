"""Sustained signed admission on one budget. Only use a disposable database.

The local driver uses four spawned processes on a common monotonic clock.
--shared-writer groups the same four channels on a single application process.
Each burst is charged from its original deadline, including any earlier backlog.
Catalog creation, pool startup and verification are outside the measurement.
No warm-up samples are discarded.
"""
import argparse
from array import array
import asyncio
import json
import multiprocessing as mp
import os
from pathlib import Path
import sys
import time
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nomos_v2.admission import Admission
from nomos_v2.keys import public_id
from nomos_v2.postgres import PgLedger, _confirmed

NODES, WIDTH, PRICE = 4, 25, 100
LIMIT_NS = 10_000_000


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def actor(node):
    return f"agent-{node}"


def seed(dsn, waves, issuer_public, provider_public, *, require_sync=False):
    """Bulk synthetic fixture without building a second full in-memory catalog."""
    lid = uuid4().hex
    require(1 <= waves <= 2_000_000 // (WIDTH * NODES), "invalid fixture size")
    with psycopg.connect(dsn) as db:
        settings = db.execute("""SELECT current_setting('fsync'),
             current_setting('synchronous_commit'), current_setting('full_page_writes'),
             pg_is_in_recovery()""").fetchone()
        require(settings == ("on", "on", "on", False), "writable durable primary required")
        if require_sync:
            ready = db.execute("""SELECT current_setting('synchronous_standby_names') <> ''
                        AND EXISTS (SELECT FROM pg_stat_replication
                                    WHERE state='streaming' AND sync_state='sync'
                                    AND flush_lsn IS NOT NULL)""").fetchone()[0]
            require(ready, "synchronous streaming peer required")
    PgLedger.install(dsn, require_sync=require_sync)
    with psycopg.connect(dsn, autocommit=True) as db, _confirmed(db), db.transaction():
        db.execute("SET LOCAL client_min_messages = warning")
        db.execute("SET LOCAL synchronous_commit = on")
        if require_sync:
            db.execute("SELECT nomos_pg.require_sync(%s)", (lid,))
        db.execute("""INSERT INTO nomos_pg.policy(ledger_id,issuer,provider,budget,ttl)
                      VALUES (%s,%s,%s,%s,86400)""",
                   (lid, public_id(issuer_public), public_id(provider_public),
                    waves * WIDTH * NODES * PRICE))
        for node in range(NODES):
            db.execute("""INSERT INTO nomos_pg.orders
                       SELECT %s, %s || i::text, %s, 'demo', %s
                       FROM generate_series(0,%s::int) i""",
                       (lid, f"{node}-", actor(node), PRICE, waves * WIDTH - 1))
    return lid


async def measure(ledger, issuer, node, waves, period_ms, start_ns):
    """Use a preloaded process-local pool. start_ns is a local perf_counter deadline."""
    shards = await _measure_channels(ledger, issuer, [node], waves, period_ms, start_ns)
    return shards[0]


async def _measure_channels(ledger, issuer, nodes, waves, period_ms, start_ns):
    queue = Admission(ledger, issuer)
    channels = [(node, actor(node)) for node in nodes]
    shards = [(array("Q"), bytearray()) for _ in channels]

    async def submit(principal, order, deadline):
        row = await queue.reserve(principal, order)
        latency = time.perf_counter_ns() - deadline
        require(row["state"] == "RESERVED" and row["amount"] == PRICE and
                row["order_id"] == order and len(row["operation_id"]) == 32,
                "incorrect response")
        return latency, row["operation_id"]

    try:
        for wave in range(waves):
            deadline = start_ns + wave * period_ms * 1_000_000
            jobs = [(principal, f"{node}-{wave*WIDTH + i}")
                    for node, principal in channels for i in range(WIDTH)]
            delay = deadline - time.perf_counter_ns()
            if delay > 0:
                # Dedicated load generator. No pending work between bursts.
                time.sleep(delay / 1e9)
            answers = await asyncio.gather(*(submit(p, job, deadline) for p, job in jobs))
            # gather preserves submission order, including across principals.
            for index, (duration, op) in enumerate(answers):
                samples, operations = shards[index // WIDTH]
                samples.append(duration)
                operations.extend(op.encode("ascii"))
    finally:
        await queue.close()
    return shards


def verify(dsn, lid, shards):
    """Match every response to a unique, funded reservation and exactly one event."""
    count = len(shards[0][0])
    require(len(shards) == NODES and count and count % WIDTH == 0 and
            all(len(times) == count and len(ops) == count * 32 for times, ops in shards),
            "incomplete shards")
    expected = NODES * count
    seen = bytearray(expected)
    with psycopg.connect(dsn) as db:
        balances = db.execute("""SELECT budget,held,committed FROM nomos_pg.policy
                                WHERE ledger_id=%s""", (lid,)).fetchone()
        require(balances == (expected*PRICE, expected*PRICE, 0), "budget mismatch")
        events = db.execute("SELECT count(*) FROM nomos_pg.events WHERE ledger_id=%s",
                            (lid,)).fetchone()[0]
        require(events == expected, "event count mismatch")
        with db.cursor(name="audit") as cursor:
            cursor.execute("""SELECT o.order_id,o.operation_id,o.principal,o.amount,o.state,e.state
                     FROM nomos_pg.operations o LEFT JOIN nomos_pg.events e
                     USING(ledger_id,operation_id) WHERE o.ledger_id=%s""", (lid,))
            for job, op, principal, amount, state, event in cursor:
                node, index = map(int, job.split("-"))
                require(0 <= node < NODES and 0 <= index < count and job == f"{node}-{index}"
                        and principal == actor(node) and amount == PRICE
                        and state == event == "RESERVED", "invalid operation or event")
                position = node * count + index
                require(not seen[position] and
                        shards[node][1][32*index:32*(index+1)] == op.encode("ascii"),
                        "duplicate or mismatched operation ID")
                seen[position] = 1
        require(all(seen), "missing operation")
    return dict(reservations=expected, events=events, held=balances[1], committed=0, available=0)


def _rank(ordered, percentile=95):
    return ordered[(percentile * len(ordered) + 99) // 100 - 1]


def summary(shards, period_ms):
    samples = [times for times, _ in shards]
    waves = len(samples[0]) // WIDTH
    require(len(samples) == NODES and waves > 0 and
            all(len(row) == waves*WIDTH for row in samples), "missing measurements")
    node_p95 = [_rank(sorted(row)) for row in samples]
    minute_p95 = []
    late_bursts = 0
    window = []
    for wave in range(waves):
        group = [v for row in samples for v in row[wave*WIDTH:(wave+1)*WIDTH]]
        late_bursts += _rank(sorted(group)) > LIMIT_NS
        window.extend(group)
        if wave + 1 == waves or wave*period_ms//60000 != (wave+1)*period_ms//60000:
            minute_p95.append(_rank(sorted(window)))
            window.clear()
    ordered = sorted(v for row in samples for v in row)
    elapsed = max(waves*period_ms/1000, (waves-1)*period_ms/1000 +
                  max(max(row[-WIDTH:]) for row in samples)/1e9)
    return dict(samples=len(ordered), waves=waves, concurrency=NODES*WIDTH, period_ms=period_ms,
                elapsed_s=round(elapsed, 6), rps=round(len(ordered)/elapsed, 2),
                p50_ms=_rank(ordered, 50)/1e6, p95_ms=_rank(ordered)/1e6,
                p99_ms=_rank(ordered, 99)/1e6, max_ms=ordered[-1]/1e6,
                over_10ms=sum(v > LIMIT_NS for v in ordered),
                bursts_p95_over_10ms=late_bursts,
                node_p95_ms=[v/1e6 for v in node_p95],
                minute_p95_ms=[v/1e6 for v in minute_p95],
                worst_minute_p95_ms=max(minute_p95)/1e6,
                within_10ms=_rank(ordered) <= LIMIT_NS,
                strict_pass=max(*minute_p95, *node_p95, _rank(ordered)) <= LIMIT_NS)


class _RetryReservations:
    """Fault drill only. Retry the exact business keys on transient loss.

    The issuer and policy are fixed throughout this synthetic trial. This
    wrapper cannot execute a provider action or retry a worker claim.
    """
    def __init__(self, ledger):
        self.ledger = ledger
        self.interruptions = []

    def reserve_many(self, requests, key):
        first = time.perf_counter_ns()
        attempts = 0
        while True:
            try:
                rows = self.ledger.reserve_many(requests, key)
            except (psycopg.OperationalError, psycopg.errors.ObjectNotInPrerequisiteState):
                if time.perf_counter_ns() - first >= 60_000_000_000:
                    raise
                attempts += 1
                time.sleep(.025)
                continue
            if attempts:
                self.interruptions.append(dict(requests=len(requests), retries=attempts,
                                               first_ns=first, returned_ns=time.perf_counter_ns()))
            return rows


def _replica(dsn, lid, node, secret, waves, period_ms, pipe, require_sync, recovery):
    issuer = Ed25519PrivateKey.from_private_bytes(secret)
    ledger = PgLedger(dsn, lid, catalog_principal=actor(node), require_sync=require_sync)
    try:
        pipe.send("ready")
        start_ns = pipe.recv()
        target = _RetryReservations(ledger) if recovery else ledger
        shard = asyncio.run(measure(target, issuer, node, waves, period_ms, start_ns))
        pipe.send((shard, target.interruptions if recovery else []))
    finally:
        ledger.close()
        pipe.close()


def _spawned(dsn, lid, issuer, waves, period_ms, seconds, require_sync, interrupt):
    ctx = mp.get_context("spawn")
    processes, readers = [], []
    try:
        for node in range(NODES):
            parent, child = ctx.Pipe()
            proc = ctx.Process(target=_replica, args=(dsn, lid, node, issuer.private_bytes_raw(),
                                                      waves, period_ms, child, require_sync,
                                                      interrupt is not None))
            proc.start()
            child.close()
            processes.append(proc)
            readers.append(parent)
        for pipe in readers:
            require(pipe.poll(120) and pipe.recv() == "ready", "replica startup timeout")
        start_ns = time.perf_counter_ns() + 500_000_000
        for pipe in readers:
            pipe.send(start_ns)
        print(f"started {waves} bursts of {NODES*WIDTH} every {period_ms} ms", flush=True)
        if interrupt is not None:
            halfway = start_ns + (waves//2) * period_ms * 1_000_000
            time.sleep(max(0, (halfway-time.perf_counter_ns())/1e9))
            injected = time.perf_counter_ns()
            timing = interrupt()
        shards = []
        interruptions = []
        for pipe in readers:
            require(pipe.poll(seconds + 120), "replica completion timeout")
            shard, incidents = pipe.recv()
            shards.append(shard)
            interruptions.append(incidents)
        if interrupt is not None:
            require(all(any(x["returned_ns"] >= injected for x in events)
                        for events in interruptions), "a replica missed the interruption")
            resumed = [min(x["returned_ns"] for x in events if x["returned_ns"] >= injected)
                       for events in interruptions]
            print("mid-load recovery", json.dumps(dict(
                **timing, app_processes=len(resumed),
                retry_groups=sum(len(items) for items in interruptions),
                retried_orders=sum(x["requests"] for items in interruptions for x in items),
                failed_group_attempts=sum(x["retries"] for items in interruptions for x in items),
                replica_recovery_ms=[(end-injected)/1e6 for end in resumed])), flush=True)
        for proc in processes:
            proc.join(timeout=10)
            require(proc.exitcode == 0, "replica failed")
    finally:
        for proc in processes:
            if proc.is_alive():
                proc.kill()
            proc.join(timeout=5)
        for pipe in readers:
            pipe.close()
    return shards


def run(dsn, *, seconds=600, period_ms=100, strict_slo=False, require_sync=False,
        after_audit=None, shared_writer=False, interrupt=None):
    if interrupt is not None and (shared_writer or not require_sync or seconds < 4):
        raise ValueError("mid-load fault requires four processes, sync and >=4 seconds")
    if not 1 <= seconds <= 3600 or not 10 <= period_ms <= 1000 or 1000 % period_ms:
        raise ValueError("use 1..3600 seconds and a 10..1000 ms period dividing 1000")
    waves = seconds * 1000 // period_ms
    if waves * NODES * WIDTH > 2_000_000:
        raise ValueError("exceeds two million synthetic orders")
    issuer = Ed25519PrivateKey.generate()
    lid = seed(dsn, waves, issuer.public_key(), Ed25519PrivateKey.generate().public_key(),
               require_sync=require_sync)
    if shared_writer:
        ledger = PgLedger(dsn, lid, require_sync=require_sync)
        try:
            print(f"shared writer: {waves} bursts of {NODES*WIDTH} every {period_ms} ms", flush=True)
            start_ns = time.perf_counter_ns() + 500_000_000
            shards = asyncio.run(_measure_channels(ledger, issuer, range(NODES), waves,
                                                   period_ms, start_ns))
        finally:
            ledger.close()
    else:
        shards = _spawned(dsn, lid, issuer, waves, period_ms, seconds, require_sync, interrupt)
    require(all(len(t) == waves*WIDTH for t, _ in shards), "missing waves")
    audit = verify(dsn, lid, shards)
    result = dict(require_sync=require_sync, shared_writer=shared_writer,
                  app_processes=1 if shared_writer else NODES, channels=NODES,
                  **summary(shards, period_ms), **audit)
    if shared_writer:
        result["channel_p95_ms"] = result.pop("node_p95_ms")
    print("soak", json.dumps(result), flush=True)
    if not result["strict_pass"] and os.environ.get("GITHUB_ACTIONS") == "true":
        print("::warning::Admission exceeded 10 ms p95 globally, by minute or by channel. "
              "Inspect the soak report before rollout.", flush=True)
    if after_audit is not None:
        after_audit()
        require(verify(dsn, lid, shards) == audit,
                "ledger mismatch after failover")
        print("promoted writer verified all", len(shards) * waves * WIDTH, "reservations", flush=True)
    if strict_slo:
        require(result["strict_pass"], "global, minute or channel p95 exceeded 10 ms")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--period-ms", type=int, default=100)
    parser.add_argument("--strict-slo", action="store_true")
    parser.add_argument("--require-sync", action="store_true")
    parser.add_argument("--shared-writer", action="store_true")
    args = parser.parse_args()
    run(os.environ["NOMOS_TEST_DSN"], **vars(args))
