"""Run P2-D only on ephemeral loopback PostgreSQL 16 clusters. No external DSN."""
import argparse
from contextlib import ExitStack
import json
import os

import psycopg

from benchmarks.pg_escrow import run
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import NODES, run as central_run


class DsyncCluster(Cluster):
    """Linux comparison profile. Keep both durable writes per commit."""

    def __init__(self):
        super().__init__(tuned=True)

    def _options(self, slot):
        return super()._options(slot) + " -c wal_sync_method=open_datasync"


def counters(pair, label):
    # Includes seeding, setup and audit. Record each primary before replacing it.
    with psycopg.connect(pair.primary_dsn) as db:
        stats = db.execute("""SELECT current_setting('wal_sync_method') AS method,
            wal_bytes::bigint,wal_fpi,wal_sync,wal_sync_time,wal_write_time,
            checkpoints_timed,checkpoints_req, replays.flush_lag_ms
            FROM pg_stat_wal CROSS JOIN pg_stat_bgwriter CROSS JOIN LATERAL
            (SELECT (extract(epoch FROM flush_lag)*1000)::float AS flush_lag_ms
             FROM pg_stat_replication WHERE sync_state='sync') replays""")
        print("cumulative WAL and latest standby lag", label,
              json.dumps(dict(zip([c.name for c in stats.description], stats.fetchone()))),
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--period-ms", type=int, default=50)
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("--pin", action="store_true", help="Linux, four dedicated logical CPUs")
    parser.add_argument("--wal-dsync", action="store_true")
    parser.add_argument("--strict-slo", action="store_true")
    parser.add_argument("--shared-db", action="store_true")
    args = parser.parse_args()
    cpus = None
    if args.pin:
        if args.compare or not hasattr(os, "sched_getaffinity"):
            parser.error("--pin needs Linux and a standalone escrow profile")
        allowed = os.sched_getaffinity(0)
        cpus = sorted(allowed)[:NODES]
        if len(cpus) < NODES:
            parser.error("need at least four logical CPUs")
    kwargs = dict(seconds=args.seconds, period_ms=args.period_ms, require_sync=True)

    def spending_pair():
        return DsyncCluster() if args.wal_dsync else Cluster(tuned=True)

    if args.compare:
        with spending_pair() as control:
            print("P2-C single budget control", flush=True)
            central_run(control.dsn, **kwargs)
            counters(control, "control")
    with ExitStack() as stack:
        root = stack.enter_context(Cluster())
        pairs = []
        for i in range(1 if args.shared_db else NODES):
            # A private writer and its receiver inherit their application's
            # CPU mask. A shared spending pair must serve all four CPUs.
            pin = cpus is not None and not args.shared_db
            try:
                if pin:
                    os.sched_setaffinity(0, {cpus[i]})
                pairs.append(stack.enter_context(spending_pair()))
            finally:
                if pin:
                    os.sched_setaffinity(0, allowed)
        print("P2-D escrow, allocation pair plus", len(pairs), "spending pairs", flush=True)
        dsns = [pair.dsn for pair in pairs]
        if args.shared_db:
            dsns *= NODES

        def promote():
            for i, pair in enumerate([root] + pairs):
                if i:
                    counters(pair, i)
                print("promotion", i, json.dumps(pair.failover()), flush=True)

        result = run(root.dsn, dsns, **kwargs, cpus=cpus, after_audit=promote,
                     strict_slo=args.strict_slo)
        if not result["strict_pass"] and os.getenv("GITHUB_ACTIONS") == "true":
            print("::warning::Escrow missed 2,000/s or 5 ms p95 globally, by minute or by node.")


if __name__ == "__main__":
    main()
