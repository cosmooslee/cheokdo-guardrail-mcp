"""Separate closed-loop timing through a simulated receipt and settlement."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import json
from time import perf_counter_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from benchmarks.pg_escrow_lab import DsyncCluster
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import NODES, PRICE, WIDTH, _rank, actor, require
from nomos_v2.admission import Admission
from nomos_v2.escrow import Escrow
from nomos_v2.pgworker import PgWorker

WAVES = 20


async def measure(queues, workers):
    times, operations = [], {}
    loop = asyncio.get_running_loop()

    async def execute(node, job, start):
        row = await queues[node].reserve(actor(node), job)
        require(row["order_id"] == job and row["state"] == "RESERVED", "bad reservation")
        op = row["operation_id"]
        result = await loop.run_in_executor(pool, workers[node].run, op)
        times.append(perf_counter_ns() - start)
        require(result == "COMMITTED", "incomplete settlement")
        operations[job] = op

    with ThreadPoolExecutor(16) as pool:
        try:
            begin = perf_counter_ns()
            for wave in range(WAVES):
                start = perf_counter_ns()
                await asyncio.gather(*(execute(i, f"{i}-{wave*WIDTH+j}", start)
                                       for j in range(WIDTH) for i in range(NODES)))
            elapsed = (perf_counter_ns() - begin) / 1e9
        finally:
            for queue in queues:
                await queue.close()
    return elapsed, sorted(times), operations


def run(center, spending):
    authority, issuer, provider = (Ed25519PrivateKey.generate() for _ in range(3))
    count = WIDTH * WAVES
    amount = PRICE * count
    parts = [{f"{i}-{j}": dict(principal=actor(i), carrier="demo", amount=PRICE)
              for j in range(count)} for i in range(NODES)]
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(),
                         root_site=Escrow.initialize(center.dsn), root_id="settlements",
                         ttl=600, budget=NODES*amount,
                         plan={str(i): (actor(i), amount) for i in range(NODES)},
                         orders={k: v for part in parts for k, v in part.items()})
    with ExitStack() as stack:
        shards = [stack.enter_context(closing(root.attach(str(i), spending.dsn, part)))
                  for i, part in enumerate(parts)]
        workers = [PgWorker(db, issuer.public_key(), provider) for db in shards]
        queues = [Admission(db, issuer) for db in shards]
        duration, samples, ops = asyncio.run(measure(queues, workers))
        require(len(samples) == len(ops) == len(set(ops.values())) == count*NODES,
                "duplicate or missing execution")
        for i, shard in enumerate(shards):
            require(shard.balances() == dict(budget=amount, held=0, committed=amount, available=0),
                    "bad settlement totals")
            with shard.transaction() as db:
                tickets = db.execute("""SELECT t.order_id,t.operation_id FROM nomos_pg.tickets t
                    JOIN nomos_pg.operations o USING(ledger_id,operation_id,order_id)
                    WHERE ledger_id=%s AND t.result=o.state AND t.result='COMMITTED'
                    AND o.receipt=t.signature""", (shard.ledger_id,)).fetchall()
            require({r["order_id"]: r["operation_id"] for r in tickets}
                    == {job: ops[job] for job in parts[i]}, "receipt mismatch")
        require(root.snapshot()["allocated"] == amount*NODES, "bad total allocation")
        return dict(concurrency=NODES*WIDTH, waves=WAVES, receipts=len(samples),
                    committed=amount*NODES, elapsed_s=duration, rps=len(samples)/duration,
                    p50_ms=_rank(samples, 50)/1e6, p95_ms=_rank(samples)/1e6,
                    p99_ms=_rank(samples, 99)/1e6)


if __name__ == "__main__":
    with Cluster() as center, DsyncCluster() as spending:
        print("escrow execution", json.dumps(run(center, spending)))
