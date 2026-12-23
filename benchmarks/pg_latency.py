"""100 simultaneous requests, common start including scheduling and commit confirmation."""
import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import math
import multiprocessing as mp
import os
from pathlib import Path
import sys
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nomos_v2.postgres import PgLedger
from nomos_v2.admission import Admission

N = 100
PRICE = 100


def percentiles(values):
    ordered = sorted(values)
    return {f"p{x}_ms": round(ordered[math.ceil(x*len(values)/100)-1]/1e6, 3)
            for x in (50, 95, 99)}


def require(value, msg):
    if not value:
        raise AssertionError(msg)


def group_orders(node, size, wave):
    return [f"w{wave}-{node*size+i}" for i in range(size)]


async def burst(queue, jobs, start):
    async def submit(order):
        row = await queue.reserve("agent", order)
        completed = time.perf_counter_ns()
        require(row["order_id"] == order and row["state"] == "RESERVED", "bad reservation")
        return completed-start, row["operation_id"]
    return await asyncio.gather(*(submit(o) for o in jobs))


async def serve(lid, secret, node, nodes, waves, gate, out):
    ledger = PgLedger(os.environ["NOMOS_TEST_DSN"], lid)
    queue = Admission(ledger, Ed25519PrivateKey.from_private_bytes(secret))
    try:
        results = []
        for wave in range(waves):
            jobs = group_orders(node, N//nodes, wave)
            gate.wait(timeout=30)
            start = time.perf_counter_ns()
            answers = await burst(queue, jobs, start)
            results.append((start, answers))
        out.send(results)
    finally:
        await queue.close()
        ledger.close()
        out.close()


def replica(*args):
    asyncio.run(serve(*args))


def fixture(repeat):
    dsn = os.environ["NOMOS_TEST_DSN"]
    issuer = Ed25519PrivateKey.generate()
    orders = {o: dict(amount=PRICE, principal="agent", carrier="demo")
              for w in range(repeat) for o in group_orders(0, N, w)}
    ledger = PgLedger.create(dsn, issuer.public_key(), Ed25519PrivateKey.generate().public_key(),
                             budget=PRICE*N*repeat, ttl=600, orders=orders)
    return ledger, issuer


def report(ledger, runs, warmup):
    expected = N * len(runs)
    unique = {op for wave in runs for _, op in wave}
    require(len(unique) == expected and all(len(w) == N for w in runs), "missing/duplicate grant")
    require(ledger.balances() == dict(budget=expected*PRICE, held=expected*PRICE,
                                     available=0, committed=0), "reservation balance mismatch")
    samples = [duration for wave in runs[warmup:] for duration, _ in wave]
    return dict(samples=len(samples), **percentiles(samples),
                over_10ms=sum(t>10_000_000 for t in samples),
                p95_with_warmup_ms=percentiles([t for w in runs for t,_ in w])["p95_ms"],
                wave_p95_ms=[percentiles([t for t, _ in wave])["p95_ms"] for wave in runs[warmup:]],
                warmup_p95_ms=[percentiles([t for t, _ in wave])["p95_ms"] for wave in runs[:warmup]],
                within_10ms=sorted(samples)[math.ceil(.95*len(samples))-1] <= 10_000_000)


def grouped(nodes, repeat, warmup):
    ctx = mp.get_context("spawn")
    total = repeat+warmup
    ledger, key = fixture(total)
    gate = ctx.Barrier(nodes)
    procs, readers = [], []
    try:
        for node in range(nodes):
            rx, tx = ctx.Pipe(duplex=False)
            proc = ctx.Process(target=replica, args=(ledger.ledger_id, key.private_bytes_raw(),
                               node, nodes, total, gate, tx))
            proc.start()
            tx.close()
            procs.append(proc)
            readers.append(rx)
        shards = []
        for rx in readers:
            require(rx.poll(60), "server timeout")
            shards.append(rx.recv())
        for proc in procs:
            proc.join(10)
            require(proc.exitcode == 0, "server failed")
        runs = []
        for wave in range(total):
            # Same host monotonic clock; charge wake-up skew to the slower nodes.
            origin = min(shard[wave][0] for shard in shards)
            runs.append([(t+shard[wave][0]-origin, oid)
                         for shard in shards for t, oid in shard[wave][1]])
        return report(ledger, runs, warmup)
    finally:
        for proc in procs:
            if proc.is_alive():
                proc.kill()
            proc.join(timeout=5)
        for rx in readers:
            rx.close()
        ledger.close()


def direct(repeat, warmup):
    ledger, key = fixture(repeat+warmup)
    try:
        runs = []
        start = [0]
        gate = threading.Barrier(N, action=lambda: start.__setitem__(0, time.perf_counter_ns()),
                                 timeout=20)

        def submit(order):
            gate.wait()
            row = ledger.reserve("agent", order, key)
            return time.perf_counter_ns()-start[0], row["operation_id"]

        with ThreadPoolExecutor(N) as pool:
            for wave in range(repeat+warmup):
                runs.append(list(pool.map(submit, group_orders(0,N,wave))))
        return report(ledger, runs, warmup)
    finally:
        ledger.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=3)
    args = parser.parse_args()
    if not 1 <= args.repeat <= 100 or not 0 <= args.warmup <= 10:
        parser.error("use 1..100 measured bursts, 0..10 warmups")
    dsn = os.environ["NOMOS_TEST_DSN"]
    PgLedger.install(dsn)
    with psycopg.connect(dsn) as db:
        facts = db.execute("""SELECT current_setting('server_version'),
             current_setting('fsync'), current_setting('synchronous_commit')""").fetchone()
        require(facts[1:] == ("on","on"), "synchronous persistence required")
        print("PostgreSQL, fsync, synchronous_commit", facts, flush=True)
    for name, fn in (("direct-100-threads", direct),
                     ("async-1-replica", lambda r,w: grouped(1,r,w)),
                     ("async-4-replicas", lambda r,w: grouped(4,r,w))):
        print(name, json.dumps(fn(args.repeat,args.warmup)), flush=True)
