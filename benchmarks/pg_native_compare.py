"""Compare a native candidate and pinned P2-D through final settlement on synchronous PG16.

Each trial gets fresh databases on the same two disposable primary/standby
pairs. This keeps the native storage schema off the baseline's write path.
Provisioning and audits are outside the clock. Every wave includes scheduling,
queueing, admission, simulated execution, settlement and caller notification.
"""
import argparse
import asyncio
from contextlib import ExitStack, closing
import json
from pathlib import Path
from time import perf_counter_ns
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from benchmarks.pg_escrow_lab import DsyncCluster, counters
from benchmarks.pg_execution_compare import CONCURRENCY, RELEASE, baseline_engine, trial
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import NODES, PRICE, _rank, actor, require
from nomos_v2.escrow import Escrow


class DirectCluster(DsyncCluster):
    """Enforce the disk profile on both members, including after promotion."""

    def inspect(self):
        for role, dsn in (("primary", self.primary_dsn), ("standby", self.standby_dsn)):
            with psycopg.connect(dsn) as conn:
                row = conn.execute("""SELECT current_setting('wal_segment_size'),
                    current_setting('wal_sync_method'), current_setting('wal_init_zero'),
                    current_setting('fsync'), current_setting('full_page_writes'),
                    current_setting('synchronous_commit'), pg_is_in_recovery()""").fetchone()
                require(row == ("16MB", "open_datasync", "on", "on", "on", "on", role == "standby"),
                        "unsafe or unexpected WAL profile")
                print("direct storage", role, json.dumps(row), flush=True)


def database(pair, name):
    # Both clusters (including every test database) are destroyed on exit.
    with psycopg.connect(pair.dsn, autocommit=True) as db:
        db.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    return SimpleNamespace(dsn=make_conninfo(pair.dsn, dbname=name))


async def measure(engine, shards, waves, phases=None):
    from nomos_v2.native import FrameQueue

    queue = FrameQueue(engine)
    width = CONCURRENCY // len(shards)
    samples, operations = [], {}

    async def execute(i, job, start):
        row = await queue.execute(shards[i].ledger_id, actor(i), job)
        samples.append(perf_counter_ns() - start)
        require(row["order_id"] == job and row["state"] == "COMMITTED", "bad settlement")
        operations[job] = row["operation_id"]

    try:
        begin = perf_counter_ns()
        for wave in range(waves):
            start = perf_counter_ns()
            await asyncio.gather(*(execute(i, f"{i}-{wave*width+j}", start)
                                   for j in range(width) for i in range(len(shards))))
            if phases is not None:
                duration = perf_counter_ns() - start
                phases.append((*engine.last_phase_ns, duration, duration - sum(engine.last_phase_ns)))
        elapsed = perf_counter_ns() - begin
    finally:
        await queue.close()
    return elapsed, samples, operations


def native_trial(center, spending, keys, parts, waves, label, atomic, direct=False):
    from nomos_v2.native import FrameEngine
    from nomos_v2.direct import DirectEngine

    worker = DirectEngine if direct else FrameEngine
    phases = [] if direct else None

    authority, issuer, provider = keys
    budget = PRICE * CONCURRENCY * waves
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(),
                         root_site=Escrow.initialize(center.dsn), root_id=label,
                         ttl=600, budget=budget,
                         plan={str(i): (actor(i), PRICE*len(p)) for i, p in enumerate(parts)},
                         orders={k: v for part in parts for k, v in part.items()})
    with ExitStack() as stack:
        shards = [stack.enter_context(closing(root.attach(str(i), spending.dsn, part)))
                  for i, part in enumerate(parts)]
        FrameEngine.install(shards)
        engine = stack.enter_context(closing(worker(shards, issuer, provider, atomic=atomic)))
        elapsed, samples, ops = asyncio.run(measure(engine, shards, waves, phases))
        if direct:
            breakdown = {}
            for name, values in zip(("plan_sign", "claim", "sign_record", "finish", "wave", "outside_phases"),
                                    zip(*phases, strict=True), strict=True):
                ordered = sorted(values)
                breakdown[name] = dict(p50_us=_rank(ordered, 50)/1e3, p95_us=_rank(ordered)/1e3,
                                       max_us=max(ordered)/1e3)
            print("direct phase", label, json.dumps(breakdown), flush=True)
        require(len(samples) == len(ops) == len(set(ops.values())) == waves*CONCURRENCY,
                "duplicate or missing operation")
        rows = engine.audit()
        require(len(rows) == len(ops), "wrong receipt count")
        # Verify the selected commit mode and durable coverage independently.
        with shards[0].transaction() as db:
            frames = db.execute("""SELECT c.fid, c.inline, t.outcome, s.fid AS settled,
                     c.xmin::text AS claim_xid, t.xmin::text AS ticket_xid, s.xmin::text AS settle_xid
                     FROM nomos_pg.frame_claims c LEFT JOIN nomos_pg.frame_tickets t USING(fid)
                     LEFT JOIN nomos_pg.frame_settled s USING(fid)""").fetchall()
        require({r["fid"] for r in frames} == {op[:30] for op in ops.values()} and
                all(r["inline"] is atomic and r["outcome"] == "COMMITTED"
                    and r["settled"] == r["fid"] for r in frames),
                "wrong execution mode or incomplete frame settlement")
        xids = {r[field] for r in frames for field in ("claim_xid", "ticket_xid", "settle_xid")}
        require(len(frames) == waves and len(xids) == waves * (1 if atomic else 3),
                "unexpected number of commits or frames")
        require(engine.reconcile(ops["0-0"][:30]) == "COMMITTED", "frame recovery failed")
        for shard, part in zip(shards, parts, strict=True):
            for job, spec in part.items():
                row = rows[shard.ledger_id, job]
                require(row["state"] == "COMMITTED" and row["operation_id"] == ops[job]
                        and all(type(row[k]) is type(v) and row[k] == v for k, v in spec.items()),
                        "signed frame differs from request or response")
            amount = PRICE * len(part)
            require(shard.balances() == dict(budget=amount, committed=amount, held=0, available=0),
                    "incorrect ledger totals")
        require(root.snapshot() == dict(budget=budget, allocated=budget, available=0),
                "incorrect central allocation")
    return elapsed, samples


def timed_trial(center, spending, keys, parts, waves, label, atomic, scalar, *, direct=False):
    center, spending = database(center, label), database(spending, label)
    if scalar is None:
        return native_trial(center, spending, keys, parts, waves, label, atomic, direct)
    site = scalar.Escrow.initialize(center.dsn)
    elapsed, samples, _, _ = trial(center, site, spending, keys, parts, waves, label, False, scalar)
    return elapsed, samples


def stats(elapsed, samples):
    ordered = sorted(samples)
    n = len(ordered)
    require(elapsed > 0 and n and n % CONCURRENCY == 0 and 0 < ordered[0] <= ordered[-1] <= elapsed,
            "invalid trial timing or sample count")
    return dict(receipts=n, committed=n*PRICE, elapsed_ns=elapsed, elapsed_s=elapsed/1e9,
                mean_wave_ms=elapsed/(n//CONCURRENCY)/1e6, rps=n*1e9/elapsed,
                p50_ms=_rank(ordered, 50)/1e6, p95_ns=_rank(ordered), p95_ms=_rank(ordered)/1e6,
                p99_ns=_rank(ordered, 99), p99_ms=_rank(ordered, 99)/1e6, max_ms=ordered[-1]/1e6)


def comparison(pair):
    old, new = (stats(*pair[name]) for name in ("scalar", "native"))
    require(old["receipts"] == new["receipts"], "unpaired workload")
    speed = old["elapsed_ns"] >= 100*new["elapsed_ns"]
    latency = new["p95_ns"] <= 5_000_000
    p95, p99 = new["p95_ns"] <= 3_000_000, new["p99_ns"] <= 5_000_000
    return dict(p95_3ms=p95, p99_5ms=p99, passed_h=speed and p95 and p99,
                scalar=old, native=new, throughput_speedup=old["elapsed_ns"]/new["elapsed_ns"],
                target_mean_wave_ms=old["mean_wave_ms"]/100, throughput_100x=speed,
                p95_5ms=latency, passed=speed and latency)


def run(center, spending, baseline, waves=20, rounds=2, nodes=NODES, atomic=False, direct=False,
        strict_h=False):
    if baseline is None:
        raise ValueError("--baseline is required")
    require(CONCURRENCY == 100 and nodes in (1, 4) and 1 <= waves <= 200 and 1 <= rounds <= 10,
            "expected 100 callers, 1 or 4 ledgers, 1..200 waves and 1..10 rounds")
    keys = tuple(Ed25519PrivateKey.generate() for _ in range(3))
    count = waves * CONCURRENCY // nodes
    parts = [{f"{i}-{j}": dict(principal=actor(i), carrier="demo", amount=PRICE)
              for j in range(count)} for i in range(nodes)]
    config = dict(nodes=nodes, waves_per_trial=waves, concurrency=CONCURRENCY, rounds=rounds,
                  baseline_release=RELEASE, atomic=atomic, direct=direct)
    totals = {"scalar": [0, []], "native": [0, []]}
    passes, passes_h = [], []
    with baseline_engine(baseline) as scalar:
        for i in range(rounds):
            order = ["scalar", "native"] if i % 2 == 0 else ["native", "scalar"]
            pair = {}
            for mode in order:
                t, samples = timed_trial(center, spending, keys, parts, waves, f"{mode}_{i}",
                                         atomic, scalar if mode == "scalar" else None, direct=direct)
                if direct and isinstance(spending, DirectCluster):
                    counters(spending, f"{mode}_{i}")
                require(len(samples) == waves*CONCURRENCY, "incomplete wave")
                pair[mode] = t, samples
                totals[mode][0] += t
                totals[mode][1].extend(samples)
            result = comparison(pair)
            passes.append(result["passed"])
            passes_h.append(result["passed_h"])
            print("native pair", json.dumps(dict(**config, round=i+1, order=order, **result)),
                  flush=True)
    pooled = comparison(totals)
    pooled["all_rounds_passed"] = all(passes)
    pooled["passed"] &= all(passes)
    pooled["all_rounds_passed_h"] = all(passes_h)
    pooled["passed_h"] &= all(passes_h)
    print("native pooled", json.dumps(dict(**config, **pooled)), flush=True)
    if not pooled["passed"]:
        raise SystemExit("Merge threshold missed: require 100x throughput and P95 <= 5 ms")

    if strict_h and not pooled["passed_h"]:
        raise SystemExit("P2-H threshold missed: require 100x throughput, P95 <= 3 ms, P99 <= 5 ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path, metavar="DIR")
    parser.add_argument("--waves", type=int, default=20)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--nodes", type=int, default=NODES, choices=(1, NODES))
    parser.add_argument("--atomic", action="store_true")
    parser.add_argument("--direct", action="store_true", help="use the Rust PostgreSQL worker")
    parser.add_argument("--strict-h", action="store_true", help="also enforce P2-H tails in every round")
    args = parser.parse_args()
    profile = DirectCluster if args.direct else DsyncCluster
    with Cluster() as allocator, profile() as local:
        if args.direct:
            local.inspect()
        run(allocator, local, **vars(args))
