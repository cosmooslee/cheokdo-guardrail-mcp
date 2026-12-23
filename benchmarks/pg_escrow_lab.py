"""Run P2-D only on ephemeral loopback PostgreSQL 16 clusters. No external DSN."""
import argparse
from contextlib import ExitStack
import json
import os

from benchmarks.pg_escrow import run
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import NODES, run as central_run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--period-ms", type=int, default=50)
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("--strict-slo", action="store_true")
    parser.add_argument("--shared-db", action="store_true")
    args = parser.parse_args()
    kwargs = dict(seconds=args.seconds, period_ms=args.period_ms, require_sync=True)
    if args.compare:
        with Cluster(tuned=True) as control:
            print("P2-C single budget control", flush=True)
            central_run(control.dsn, **kwargs)
    with ExitStack() as stack:
        root = stack.enter_context(Cluster())
        pairs = [stack.enter_context(Cluster(tuned=True))
                 for _ in range(1 if args.shared_db else NODES)]
        print("P2-D escrow, allocation pair plus", len(pairs), "spending pairs", flush=True)
        dsns = [pair.dsn for pair in pairs]
        if args.shared_db:
            dsns *= NODES

        def promote():
            for i, pair in enumerate([root] + pairs):
                print("promotion", i, json.dumps(pair.failover()), flush=True)

        result = run(root.dsn, dsns, **kwargs, after_audit=promote, strict_slo=args.strict_slo)
        if not result["strict_pass"] and os.getenv("GITHUB_ACTIONS") == "true":
            print("::warning::Escrow missed 2,000/s or 5 ms p95 globally, by minute or by node.")


if __name__ == "__main__":
    main()
