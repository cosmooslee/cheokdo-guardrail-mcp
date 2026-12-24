"""Paired end-to-end P2-D and P2-E trials on disposable synchronous PG16 pairs.

One event loop starts 100 coroutines at each closed-loop wave. The wave clock
includes admission, collecting each group, simulated execution and settlement.
Every trial has a fresh budget, ledger IDs, clients and executor. The keys, host,
database pairs and business inputs are shared. No warm-up waves are excluded.
"""
import argparse
import asyncio
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
import hashlib
from importlib import import_module, util
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from benchmarks.pg_escrow_execution import WAVES
from benchmarks.pg_escrow_lab import DsyncCluster
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import NODES, PRICE, WIDTH, _rank, actor, require
from nomos_v2.admission import Admission
from nomos_v2.escrow import Escrow
from nomos_v2.execution import ExecutionQueue
from nomos_v2.ledger import FIELDS
from nomos_v2.pgproof import exact_envelope, verify_receipt
from nomos_v2.pgworker import PgWorker

CONCURRENCY = NODES * WIDTH
RELEASE = "2cd7dd8d512bcd9d95adba85255f2258fe723a4f"
RELEASE_TREE = "23d02d2fe301decaca0993cfb335de67f6df1d6e"
Engine = namedtuple("Engine", "Escrow PgWorker Admission")
CURRENT = Engine(Escrow, PgWorker, Admission)


def _git_id(kind, data):
    # Match Git's object encoding for the pinned, flat P2-D package.
    header = f"{kind} {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data, usedforsecurity=False).digest()


@contextmanager
def baseline_engine(directory):
    if directory is None:
        yield CURRENT
        return
    # Snapshot the exact files we verify. Never add a checkout to sys.path
    # or import its unverified bytecode, dependencies or benchmark driver.
    files, entries = {}, []
    for path in sorted((Path(directory) / "nomos_v2").iterdir()):
        if path.name == "__pycache__":
            continue
        require(path.is_file() and not path.is_symlink() and not path.stat().st_mode & 0o111,
                "unexpected baseline package entry")
        data = files[path.name] = path.read_bytes()
        entries.append(b"100644 " + path.name.encode() + b"\0" + _git_id("blob", data))
    require(_git_id("tree", b"".join(entries)).hex() == RELEASE_TREE,
            f"baseline must contain unchanged nomos_v2 from {RELEASE}")
    alias = "_nomos_p2d_" + RELEASE
    require(not any(k == alias or k.startswith(alias + ".") for k in sys.modules),
            "baseline package already loaded")
    with TemporaryDirectory() as tmp:
        for name, data in files.items():
            (Path(tmp) / name).write_bytes(data)
        spec = util.spec_from_file_location(alias, Path(tmp) / "__init__.py")
        package = util.module_from_spec(spec)
        sys.modules[alias] = package
        try:
            spec.loader.exec_module(package)
            yield Engine(import_module(alias + ".escrow").Escrow,
                         import_module(alias + ".pgworker").PgWorker,
                         import_module(alias + ".admission").Admission)
        finally:
            for name in list(sys.modules):
                if name == alias or name.startswith(alias + "."):
                    del sys.modules[name]


async def measure(queues, workers, waves, grouped):
    """Keep the P2-D scalar schedule, replacing only the worker dispatch."""
    nodes = len(queues)
    width = CONCURRENCY // nodes
    times, operations, last_admitted = [], {}, []
    loop = asyncio.get_running_loop()

    async def execute(node, job, start):
        row = await queues[node].reserve(actor(node), job)
        require(row["order_id"] == job and row["state"] == "RESERVED", "bad reservation")
        op = row["operation_id"]
        last_admitted[-1] = perf_counter_ns() - start
        if grouped:
            result = await groups[node].execute(op)
        else:
            result = await loop.run_in_executor(pool, workers[node].run, op)
        times.append(perf_counter_ns() - start)
        require(result == "COMMITTED", "incomplete settlement")
        operations[job] = op

    with ThreadPoolExecutor(16) as pool:
        groups = [ExecutionQueue(worker, executor=pool) for worker in workers] if grouped else []
        try:
            begin = perf_counter_ns()
            for wave in range(waves):
                start = perf_counter_ns()
                last_admitted.append(0)
                await asyncio.gather(*(execute(i, f"{i}-{wave*width+j}", start)
                                       for j in range(width) for i in range(nodes)))
            elapsed = perf_counter_ns() - begin
        finally:
            for queue in [*queues, *groups]:
                await queue.close()
    return elapsed, times, operations, last_admitted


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
                    and exact_envelope(row["envelope"], grant) and row["receipt"] == row["signature"]
                    and verify_receipt(db, provider, grant, row["result"], row["signature"], cache),
                    "operation or signed receipt mismatch")
    require({r["operation_id"]: r["states"] for r in events} ==
            {ops[job]: ["RESERVED", "CLAIMED", "COMMITTED"] for job in orders},
            "missing or duplicate state transition")


def trial(center, site, spending, keys, parts, waves, label, grouped, engine):
    authority, issuer, provider = keys
    budget = PRICE * CONCURRENCY * waves
    # Each fresh attach calls that engine's PgLedger.install on the spending
    # pair. This restores the candidate functions after a P2-D trial.
    root = engine.Escrow.create(
        center.dsn, authority, issuer.public_key(), provider.public_key(),
        root_site=site, root_id=label, ttl=600, budget=budget,
        plan={str(i): (actor(i), PRICE*len(p)) for i, p in enumerate(parts)},
        orders={k: v for part in parts for k, v in part.items()})
    with ExitStack() as stack:
        shards = [stack.enter_context(closing(root.attach(str(i), spending.dsn, part)))
                  for i, part in enumerate(parts)]
        workers = [engine.PgWorker(db, issuer.public_key(), provider) for db in shards]
        queues = [engine.Admission(db, issuer) for db in shards]
        elapsed, samples, ops, admitted = asyncio.run(measure(queues, workers, waves, grouped))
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
    return elapsed, samples, xids, admitted


def stats(elapsed, samples, xids, admitted):
    ordered = sorted(samples)
    return dict(mean_last_reservation_ms=sum(admitted)/len(admitted)/1e6,
                mean_wave_ms=elapsed/len(admitted)/1e6,
                receipts=len(ordered), committed=len(ordered)*PRICE, worker_write_xids=xids,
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
                target_mean_wave_ms=before["mean_wave_ms"]/100,
                p95_speedup=before["p95_ns"]/after["p95_ns"],
                worker_write_xid_ratio=before["worker_write_xids"]/after["worker_write_xids"],
                throughput_100x=old_ns >= 100*new_ns,
                p95_100x=before["p95_ns"] >= 100*after["p95_ns"],
                grouped_2000_rps_5ms=(after["receipts"]*1_000_000_000 >= 2000*new_ns
                                      and after["p95_ns"] <= 5_000_000))


def run(center, spending, waves, rounds, nodes, require_100x=False, baseline=None):
    if require_100x and baseline is None:
        raise ValueError("--require-100x requires --baseline")
    if require_100x:
        require(CONCURRENCY == 100, "merge comparison requires exactly 100 concurrent requests")
    with baseline_engine(baseline) as scalar:
        compare(center, spending, waves, rounds, nodes, require_100x, scalar)


def compare(center, spending, waves, rounds, nodes, require_100x, scalar):
    keys = tuple(Ed25519PrivateKey.generate() for _ in range(3))
    count = waves * CONCURRENCY // nodes
    parts = [{f"{i}-{j}": dict(principal=actor(i), carrier="demo", amount=PRICE)
              for j in range(count)} for i in range(nodes)]
    config = dict(nodes=nodes, waves_per_trial=waves, concurrency=CONCURRENCY, rounds=rounds,
                  baseline_release=RELEASE if scalar is not CURRENT else "same-checkout-scalar")
    totals = {"scalar": [0, [], 0, []], "grouped": [0, [], 0, []]}
    passes = []
    for i in range(rounds):
        order = ["scalar", "grouped"] if i % 2 == 0 else ["grouped", "scalar"]
        pair = {}
        for mode in order:
            engine = CURRENT if mode == "grouped" else scalar
            site = engine.Escrow.initialize(center.dsn)
            t, samples, xids, admitted = trial(center, site, spending, keys, parts, waves,
                                     f"{mode}-{i}", mode == "grouped", engine)
            pair[mode] = t, samples, xids, admitted
            totals[mode][0] += t
            totals[mode][1].extend(samples)
            totals[mode][2] += xids
            totals[mode][3].extend(admitted)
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
    parser.add_argument("--baseline", type=Path, metavar="DIR",
                        help=f"checkout containing the nomos_v2 package at {RELEASE}")
    parser.add_argument("--require-100x", action="store_true")
    parser.add_argument("--waves", type=int, default=WAVES)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--nodes", type=int, default=NODES, choices=(1, NODES))
    args = parser.parse_args()
    if args.require_100x and args.baseline is None:
        parser.error("--require-100x requires --baseline")
    if not 1 <= args.waves <= 200 or not 1 <= args.rounds <= 10:
        parser.error("expected 1..200 waves and 1..10 rounds")
    with Cluster() as allocator, DsyncCluster() as local:
        run(allocator, local, **vars(args))
