"""Exercise staged P2-G on disposable, synchronously replicated PG16 pairs.

Use four sealed ledgers per catalog on the same spending pair throughout.
Each cycle additionally interrupts 100 orders after the provider ticket and
before settlement. Reopen by durable ID only. The application signs simulated
effects and all servers share one host. No external DSN or key is accepted.
"""
import argparse
from array import array
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from dataclasses import dataclass
import hashlib
import json
from time import perf_counter

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from benchmarks.pg_escrow_fault import denied
from benchmarks.pg_escrow_lab import counters
from benchmarks.pg_failover import wait_for
from benchmarks.pg_ha import Cluster
from benchmarks.pg_native_compare import CONCURRENCY, DirectCluster, measure
from benchmarks.pg_soak import NODES, WIDTH, _rank, actor, require
from nomos_v2.direct import DirectEngine
from nomos_v2.escrow import Escrow, EscrowLedger

# Bound the live Python catalog, Rust catalog, audit and response map.
MAX_WAVES = 500


@dataclass
class Batch:
    root: Escrow
    lids: list[str]
    waves: int
    responses: bytes
    frame: str | None


def fixture(waves, interrupt):
    parts, plan = [], {}
    for i in range(NODES):
        part = {f"{i}-{j}": dict(principal=actor(i), carrier=f"truck-{j%13}", amount=90+j%23)
                for j in range(WIDTH * waves)}
        if interrupt:
            for j in range(WIDTH):
                part[f"cut-{i}-{j}"] = dict(principal=actor(i), carrier="urgent", amount=120+j)
        plan[str(i)] = actor(i), sum(spec["amount"] for spec in part.values())
        part[f"over-{i}"] = dict(principal=actor(i), carrier="over", amount=1)
        parts.append(part)
    return parts, plan


def cut_orders(lids):
    return [(lid, actor(i), f"cut-{i}-{j}") for j in range(WIDTH) for i, lid in enumerate(lids)]


def response_digest(ops, waves):
    """Bind every acknowledged operation ID to a deterministic request position."""
    require(len(ops) == len(set(ops.values())) == waves * CONCURRENCY, "bad response count")
    digest = hashlib.sha256()
    for i in range(NODES):
        for j in range(WIDTH * waves):
            op = ops[f"{i}-{j}"]
            require(len(op) == 32, "invalid operation ID")
            digest.update(op.encode("ascii"))
    return digest.digest()


def pending(db, scope):
    row = db.execute("""SELECT c.fid,t.outcome,c.inline
        FROM nomos_pg.frame_claims c LEFT JOIN nomos_pg.frame_tickets t USING(fid)
        LEFT JOIN nomos_pg.frame_settled s USING(fid)
        WHERE c.scope=%s AND s.fid IS NULL""", (scope,)).fetchall()
    require(len(row) == 1 and row[0][1:] == ("COMMITTED", False),
            "expected one paid and unsettled frame")
    return row[0][0]


def crash(pair, engine, lids):
    # SHARE blocks only the final INSERT. Read the durable provider evidence
    # independently before killing the writer while its dispatch is in flight.
    with (ThreadPoolExecutor(1) as pool,
          closing(psycopg.connect(pair.primary_dsn)) as lock):
        lock.execute("LOCK TABLE nomos_pg.frame_settled IN SHARE MODE")
        task = pool.submit(engine.run, cut_orders(lids))
        wait_for(lambda: lock.execute("""SELECT EXISTS (SELECT FROM pg_locks
            WHERE relation='nomos_pg.frame_settled'::regclass AND NOT granted
            AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))""").fetchone()[0])
        fid = pending(lock, engine.scope)
        require(not task.done(), "dispatch returned before settlement")
        promotion = pair.failover()
        try:
            task.result(timeout=10)
        except psycopg.OperationalError:
            return fid, promotion
        raise AssertionError("unconfirmed dispatch reported success")


def dispatch(center, pair, site, keys, label, waves, interrupt):
    authority, issuer, provider = keys
    parts, plan = fixture(waves, interrupt)
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(),
                         root_id=label, root_site=site, ttl=600, plan=plan,
                         budget=sum(cap for _, cap in plan.values()),
                         orders={k: v for part in parts for k, v in part.items()})
    with ExitStack() as stack:
        shards = [stack.enter_context(closing(root.attach(str(i), pair.dsn, part)))
                  for i, part in enumerate(parts)]
        lids = [s.ledger_id for s in shards]
        DirectEngine.install(shards)
        engine = stack.enter_context(closing(DirectEngine(shards, issuer, provider)))
        elapsed, samples, ops = asyncio.run(measure(engine, shards, waves))
        require(len(samples) == waves * CONCURRENCY, "missing caller samples")
        digest = response_digest(ops, waves)
        frame = promotion = None
        if interrupt:
            # Still enough money for this order, but its bit must prevent replay.
            denied(engine.run, [(lids[0], actor(0), "0-0")])
            counters(pair, label)
            frame, promotion = crash(pair, engine, lids)
        return Batch(root, lids, waves, digest, frame), elapsed, samples, promotion


def verify(pair, keys, batch, *, recover=False):
    _, issuer, provider = keys
    parts, plan = fixture(batch.waves, batch.frame is not None)
    budget = sum(cap for _, cap in plan.values())
    require(batch.root.snapshot() == dict(budget=budget, allocated=budget, available=0),
            "allocator mismatch")
    with ExitStack() as stack:
        shards = [stack.enter_context(closing(EscrowLedger(pair.dsn, lid))) for lid in batch.lids]
        engine = stack.enter_context(closing(DirectEngine(shards, issuer, provider)))
        if batch.frame:
            group = cut_orders(batch.lids)
            if recover:
                with psycopg.connect(pair.primary_dsn) as db:
                    require(pending(db, engine.scope) == batch.frame, "ticket missing at promotion")
                rows = engine.audit()
                for lid, _, job in group:
                    row = rows[lid, job]
                    require(row["state"] == "CLAIMED" and row["operation_id"][:30] == batch.frame,
                            "unsettled frame mismatch")
                del rows
                for i, shard in enumerate(shards):
                    cap = plan[str(i)][1]
                    hold = sum(120+j for j in range(WIDTH))
                    require(shard.balances() == dict(budget=cap, committed=cap-hold,
                                                     held=hold, available=0), "lost hold")
                denied(engine.run, group)
                for _ in range(2):
                    require(engine.reconcile(batch.frame) == "COMMITTED", "recovery failed")
            denied(engine.run, group)
        ops = {}
        for i, lid in enumerate(batch.lids):
            denied(engine.run, [(lid, actor(i), f"over-{i}")])
        rows = engine.audit()
        count = batch.waves * CONCURRENCY + (CONCURRENCY if batch.frame else 0)
        require(len(rows) == len({r["operation_id"] for r in rows.values()}) == count,
                "lost or duplicate operation")
        for i, shard in enumerate(shards):
            cap = plan[str(i)][1]
            require(shard.balances() == dict(budget=cap, committed=cap, held=0, available=0),
                    "wrong settled balance")
            for job, spec in parts[i].items():
                if job == f"over-{i}":
                    continue
                row = rows[shard.ledger_id, job]
                require(row["state"] == "COMMITTED" and all(row[k] == v for k, v in spec.items()),
                        "original terms changed")
                if job.startswith("cut-"):
                    require(row["operation_id"][:30] == batch.frame, "reissued after crash")
                else:
                    ops[job] = row["operation_id"]
        require(response_digest(ops, batch.waves) == batch.responses, "response identity changed")
    return budget


def latency(samples, elapsed):
    ordered = sorted(samples)
    return dict(dispatch_seconds=elapsed/1e9, dispatch_rps=len(samples)*1e9/elapsed,
                dispatch_p95_ms=_rank(ordered)/1e6, dispatch_p99_ms=_rank(ordered, 99)/1e6,
                dispatch_max_ms=ordered[-1]/1e6, over_5ms=sum(t > 5_000_000 for t in samples))


def run(center, pair, orders, cycles, *, observe=None):
    require(NODES == 4 and CONCURRENCY == NODES * WIDTH == 100 and orders % CONCURRENCY == 0
            and 1 <= cycles <= orders // CONCURRENCY, "need at least 100 orders per cycle")
    keys = tuple(Ed25519PrivateKey.generate() for _ in range(3))
    site = Escrow.initialize(center.dsn)
    batches, samples, promotions, p95s = [], array("Q"), [], []
    elapsed = 0
    started = perf_counter()
    waves, remainder = divmod(orders // CONCURRENCY, cycles)
    for cycle in range(cycles):
        first, start, previous = len(batches), len(samples), elapsed
        remaining = waves + int(cycle < remainder)
        while remaining:
            n = min(MAX_WAVES, remaining)
            remaining -= n
            batch, duration, timings, promotion = dispatch(
                center, pair, site, keys, f"soak-{len(batches)}", n, not remaining)
            batches.append(batch)
            samples.extend(timings)
            elapsed += duration
        pair.inspect()
        promotions.append(promotion)
        # Every batch in this cycle must survive promotion, including catalogs
        # that finished long before the interrupted dispatch.
        for batch in reversed(batches[first:]):
            verify(pair, keys, batch, recover=True)
        stats = latency(samples[start:], elapsed-previous)
        p95s.append(stats["dispatch_p95_ms"])
        print("direct cycle", json.dumps(dict(cycle=cycle+1, cumulative_orders=len(samples),
                                              **stats,
                                              **promotion)), flush=True)
    budget = sum(verify(pair, keys, batch) for batch in batches)
    with psycopg.connect(pair.primary_dsn) as db:
        actual = db.execute("""SELECT count(*),count(*) FILTER
            (WHERE c.inline IS FALSE AND t.outcome='COMMITTED' AND s.fid IS NOT NULL)
            FROM nomos_pg.frame_claims c FULL JOIN nomos_pg.frame_tickets t USING(fid)
            FULL JOIN nomos_pg.frame_settled s USING(fid)""").fetchone()
    frames = orders // CONCURRENCY + cycles
    require(actual == (frames, frames) and len(samples) == orders, "incomplete staged coverage")
    if observe is not None:
        observe(samples)
    return dict(single_host=True, staged=True, simulated_provider=True, concurrency=CONCURRENCY,
                ledgers_per_catalog=NODES, catalogs=len(batches), orders=orders,
                recovered_orders=cycles*CONCURRENCY, verified_orders=frames*CONCURRENCY,
                committed=budget, held=0, promotions=len(promotions),
                max_promotion_ms=max(p["total_ms"] for p in promotions),
                worst_cycle_p95_ms=max(p95s), all_cycles_within_5ms=max(p95s) <= 5,
                wall_seconds=round(perf_counter()-started, 3), **latency(samples, elapsed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--orders", type=int, default=1_000_000)
    parser.add_argument("--cycles", type=int, default=5)
    parser.add_argument("--strict-slo", action="store_true",
                        help="also fail if any complete cycle exceeds the P95 target")
    args = parser.parse_args()
    with Cluster() as allocator, DirectCluster() as spending:
        spending.inspect()
        result = run(allocator, spending, args.orders, args.cycles)
        print("direct soak", json.dumps(result), flush=True)
        if args.strict_slo and not result["all_cycles_within_5ms"]:
            raise SystemExit("A cycle exceeded 5 ms at P95")
