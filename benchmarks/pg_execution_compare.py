"""Paired end-to-end P2-D and P2-E trials on disposable synchronous PG16 pairs.

One event loop starts 100 coroutines at each closed-loop wave. The wave clock
includes admission, collecting each group, simulated execution and settlement.
Every trial has a fresh budget, ledger IDs, clients and executor. The keys, host,
database pairs and business inputs are shared. No warm-up waves are excluded.
"""
import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import json
from time import perf_counter_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from benchmarks.pg_escrow_execution import WAVES
from benchmarks.pg_escrow_lab import DsyncCluster
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import NODES, PRICE, WIDTH, _rank, actor, require
from nomos_v2.admission import Admission
from nomos_v2.escrow import Escrow
from nomos_v2.ledger import FIELDS
from nomos_v2.pgproof import verify_receipt
from nomos_v2.pgworker import PgWorker

CONCURRENCY = NODES * WIDTH


async def measure(queues, workers, waves, grouped):
    """Keep the P2-D scalar schedule, replacing only the worker dispatch."""
    nodes = len(queues)
    width = CONCURRENCY // nodes
    times, operations = [], {}
    loop = asyncio.get_running_loop()

    async def execute(node, job, start):
        row = await queues[node].reserve(actor(node), job)
        require(row["order_id"] == job and row["state"] == "RESERVED", "bad reservation")
        op = row["operation_id"]
        if grouped:
            # All arrivals for this node belong to one wave. Retain every
            # caller's position and include waiting for its last peer.
            ids, completed = groups[node]
            index = len(ids)
            ids.append(op)
            if len(ids) == width:
                results = await loop.run_in_executor(pool, workers[node].run_many, ids)
                require(len(results) == width, "missing worker results")
                completed.set_result(results)
            result = (await completed)[index]
        else:
            result = await loop.run_in_executor(pool, workers[node].run, op)
        times.append(perf_counter_ns() - start)
        require(result == "COMMITTED", "incomplete settlement")
        operations[job] = op

    with ThreadPoolExecutor(16) as pool:
        try:
            begin = perf_counter_ns()
            for wave in range(waves):
                start = perf_counter_ns()
                if grouped:
                    groups = [([], loop.create_future()) for _ in queues]
                await asyncio.gather(*(execute(i, f"{i}-{wave*width+j}", start)
                                       for j in range(width) for i in range(nodes)))
            elapsed = perf_counter_ns() - begin
        finally:
            for queue in queues:
                await queue.close()
    return elapsed, times, operations


def audit(shard, orders, ops, provider):
    lid = shard.ledger_id
    amount = PRICE * len(orders)
    require(shard.balances() == dict(budget=amount, committed=amount, held=0, available=0),
            "bad settlement totals")
    with shard.transaction() as db:
        rows = db.execute("""SELECT o.*, t.envelope, t.result, t.signature
            FROM nomos_pg.operations o FULL JOIN nomos_pg.tickets t
            USING (ledger_id,operation_id,order_id) WHERE ledger_id=%s""", (lid,)).fetchall()
        events = db.execute("""SELECT operation_id,array_agg(state ORDER BY seq) AS states
            FROM nomos_pg.events WHERE ledger_id=%s GROUP BY operation_id""", (lid,)).fetchall()
        cache = {}
        require(len(rows) == len(orders) and {r["order_id"] for r in rows} == orders.keys(),
                "missing or extra order")
        for row in rows:
            job = row["order_id"]
            grant = {k: row[k] for k in FIELDS}
            require(row["operation_id"] == ops[job] and row["ledger_id"] == lid
                    and all(row[k] == v for k, v in orders[job].items())
                    and row["state"] == row["result"] == "COMMITTED"
                    and row["envelope"] == grant and row["receipt"] == row["signature"]
                    and verify_receipt(db, provider, grant, row["result"], row["signature"], cache),
                    "operation or signed receipt mismatch")
    require({r["operation_id"]: r["states"] for r in events} ==
            {ops[job]: ["RESERVED", "CLAIMED", "COMMITTED"] for job in orders},
            "missing or duplicate state transition")


def trial(center, site, spending, keys, parts, waves, label, grouped):
    authority, issuer, provider = keys
    budget = PRICE * CONCURRENCY * waves
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(),
                         root_site=site, root_id=label, ttl=600, budget=budget,
                         plan={str(i): (actor(i), PRICE*len(p)) for i, p in enumerate(parts)},
                         orders={k: v for part in parts for k, v in part.items()})
    with ExitStack() as stack:
        shards = [stack.enter_context(closing(root.attach(str(i), spending.dsn, part)))
                  for i, part in enumerate(parts)]
        workers = [PgWorker(db, issuer.public_key(), provider) for db in shards]
        queues = [Admission(db, issuer) for db in shards]
        elapsed, samples, ops = asyncio.run(measure(queues, workers, waves, grouped))
        require(len(samples) == len(ops) == len(set(ops.values())) == waves*CONCURRENCY,
                "duplicate or missing operation")
        for shard, part in zip(shards, parts, strict=True):
            audit(shard, part, ops, provider.public_key())
        # Count persisted worker transaction IDs on the shared spending
        # database. This excludes admission writes, reads and physical flushes.
        lids = [shard.ledger_id for shard in shards]
        with shards[0].transaction() as db:
            xids = db.execute("""SELECT count(DISTINCT xid) AS n FROM (
                    SELECT xmin::text AS xid FROM nomos_pg.events
                    WHERE ledger_id = ANY(%s) AND state IN ('CLAIMED','COMMITTED')
                    UNION ALL
                    SELECT xmin::text FROM nomos_pg.tickets WHERE ledger_id = ANY(%s)
                ) writers""", (lids, lids)).fetchone()["n"]
        require(xids == 3*waves*(len(parts) if grouped else CONCURRENCY),
                "unexpected number of worker write transactions")
        # Check already-settled receipts through the scalar recovery path on
        # both sides after auditing all rows. One per node per wave.
        width = CONCURRENCY // len(parts)
        for i, worker in enumerate(workers):
            for wave in range(waves):
                require(worker.reconcile(ops[f"{i}-{wave*width}"]) == "COMMITTED",
                        "scalar reconciliation failed")
        require(root.snapshot() == dict(budget=budget, allocated=budget, available=0),
                "incorrect central allocation")
    return elapsed, samples, xids


def stats(elapsed, samples, xids):
    ordered = sorted(samples)
    return dict(receipts=len(ordered), committed=len(ordered)*PRICE, worker_write_xids=xids,
                elapsed_s=elapsed/1e9,
                rps=len(ordered)*1e9/elapsed, p50_ms=_rank(ordered, 50)/1e6,
                p95_ns=_rank(ordered), p95_ms=_rank(ordered)/1e6, p99_ms=_rank(ordered, 99)/1e6,
                max_ms=ordered[-1]/1e6)


def comparison(results):
    before, after = (stats(*results[name]) for name in ("scalar", "grouped"))
    require(before["receipts"] == after["receipts"], "unpaired workload")
    # Use integer deadlines for targets even if the displayed numbers round up.
    old_ns, new_ns = results["scalar"][0], results["grouped"][0]
    return dict(scalar=before, grouped=after, throughput_speedup=old_ns/new_ns,
                p95_speedup=before["p95_ns"]/after["p95_ns"],
                worker_write_xid_ratio=before["worker_write_xids"]/after["worker_write_xids"],
                throughput_100x=old_ns >= 100*new_ns,
                p95_100x=before["p95_ns"] >= 100*after["p95_ns"],
                grouped_2000_rps_5ms=(after["receipts"]*1_000_000_000 >= 2000*new_ns
                                      and after["p95_ns"] <= 5_000_000))


def run(center, spending, waves, rounds, nodes, require_100x=False):
    keys = tuple(Ed25519PrivateKey.generate() for _ in range(3))
    site = Escrow.initialize(center.dsn)
    count = waves * CONCURRENCY // nodes
    parts = [{f"{i}-{j}": dict(principal=actor(i), carrier="demo", amount=PRICE)
              for j in range(count)} for i in range(nodes)]
    config = dict(nodes=nodes, waves_per_trial=waves, concurrency=CONCURRENCY, rounds=rounds)
    totals = {"scalar": [0, [], 0], "grouped": [0, [], 0]}
    passes = []
    for i in range(rounds):
        order = ["scalar", "grouped"] if i % 2 == 0 else ["grouped", "scalar"]
        pair = {}
        for mode in order:
            t, samples, xids = trial(center, site, spending, keys, parts, waves,
                                     f"{mode}-{i}", mode == "grouped")
            pair[mode] = t, samples, xids
            totals[mode][0] += t
            totals[mode][1].extend(samples)
            totals[mode][2] += xids
        result = comparison(pair)
        passes.append(result["throughput_100x"])
        print("execution pair", json.dumps(dict(**config, round=i+1, order=order, **result)),
              flush=True)
    # Combine all raw latencies and sum elapsed trial times, ignoring setup and audits.
    pooled = comparison(totals)
    print("execution pooled", json.dumps(dict(**config, all_rounds_throughput_100x=all(passes),
                                              **pooled)), flush=True)
    if require_100x and not (all(passes) and pooled["throughput_100x"]):
        raise SystemExit("Merge threshold missed: full settlement throughput below 100x")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-100x", action="store_true")
    parser.add_argument("--waves", type=int, default=WAVES)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--nodes", type=int, default=NODES, choices=(1, NODES))
    args = parser.parse_args()
    if not 1 <= args.waves <= 200 or not 1 <= args.rounds <= 10:
        parser.error("expected 1..200 waves and 1..10 rounds")
    with Cluster() as allocator, DsyncCluster() as local:
        run(allocator, local, **vars(args))
