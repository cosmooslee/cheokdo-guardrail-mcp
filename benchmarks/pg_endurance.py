"""Rolling, bounded P2-H endurance test on disposable loopback PG16 pairs.

Each window uses the P2-G verifier and one real in-flight crash. It closes
both pairs before starting the next window. This tests repeated deployments,
not the uninterrupted uptime of a single cluster or a real provider.

A single worker may require a minimum amount of timed dispatch. Ordinary
order count is exact unless reaching that time floor needs more full windows.
Combining independent shards reports aggregate work, never continuous duration.
Reports are for trusted test runners. They are not cryptographic attestations.
"""
import argparse
from collections import Counter
from contextlib import nullcontext
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from time import perf_counter_ns

from benchmarks.pg_direct_soak import CONCURRENCY, Cluster, DirectCluster, run
from benchmarks.pg_soak import require

SECOND = 1_000_000_000
MAX_WINDOW = 1_000_000
MAX_SHARDS = 10_000
P95_NS = 3_000_000
P99_NS = 5_000_000
PROFILE = "direct-staged-pg16-c100-books4-v1"


def bucket(ns):
    # Round up to 10 microseconds through 10 ms, then powers of two.
    # Both SLO boundaries land on bucket edges. At most 1,041 bins.
    if ns <= 10_000_000:
        return (ns + 9_999) // 10_000 * 10_000
    return 1 << (ns - 1).bit_length()


def percentile(counts, rank, maximum):
    remaining = (sum(counts.values()) * rank + 99) // 100
    for upper, count in sorted(counts.items()):
        remaining -= count
        if remaining <= 0:
            return min(upper, maximum)
    raise AssertionError("empty histogram")


@dataclass(frozen=True)
class Plan:
    orders: int
    window_orders: int
    min_dispatch_seconds: int
    shards: int
    campaign: str

    def __post_init__(self):
        require(CONCURRENCY == 100 and 1 <= self.shards <= MAX_SHARDS
                and self.orders >= self.shards * CONCURRENCY and not self.orders % CONCURRENCY,
                "need a multiple of 100 orders and at least one wave per shard")
        require(CONCURRENCY <= self.window_orders <= MAX_WINDOW
                and not self.window_orders % CONCURRENCY, "window must be 100..1000000 in waves")
        require(self.min_dispatch_seconds >= 0 and
                (not self.min_dispatch_seconds or self.shards == 1),
                "a dispatch time floor requires a single worker")
        require(self.shards == 1 or self.campaign.strip(), "give the shards a shared campaign ID")

    def target(self, index):
        require(type(index) is int and 1 <= index <= self.shards, "invalid shard number")
        waves, extra = divmod(self.orders // CONCURRENCY, self.shards)
        return (waves + int(index <= extra)) * CONCURRENCY


@dataclass
class Evidence:
    histogram: Counter = field(default_factory=Counter)
    orders: int = 0
    committed: int = 0
    promotions: int = 0
    dispatch_ns: int = 0
    worker_ns: int = 0
    max_ns: int = 0
    worst_p95_ns: int = 0
    worst_p99_ns: int = 0
    max_failover_us: int = 0

    def validate(self):
        require(all(type(v) is int and v > 0 for k, v in vars(self).items() if k != "histogram"),
                "missing or invalid metric")
        require(self.worst_p95_ns <= self.worst_p99_ns <= self.max_ns <= self.dispatch_ns
                <= self.worker_ns and self.max_ns < 2**63, "invalid timing evidence")
        require(all(type(k) is int and 0 < k <= 2**63 and bucket(k) == k
                    and type(v) is int and v > 0 for k, v in self.histogram.items())
                and sum(self.histogram.values()) == self.orders and not self.orders % CONCURRENCY
                and max(self.histogram) == bucket(self.max_ns), "invalid histogram")
        for rank, worst in ((95, self.worst_p95_ns), (99, self.worst_p99_ns)):
            require(bucket(worst) in self.histogram and
                    percentile(self.histogram, rank, self.max_ns) <= bucket(worst),
                    "inconsistent worst window")

    def add(self, other):
        other.validate()
        self.histogram.update(other.histogram)
        self.orders += other.orders
        self.committed += other.committed
        self.promotions += other.promotions
        self.dispatch_ns += other.dispatch_ns
        self.worker_ns += other.worker_ns
        self.max_ns = max(self.max_ns, other.max_ns)
        self.worst_p95_ns = max(self.worst_p95_ns, other.worst_p95_ns)
        self.worst_p99_ns = max(self.worst_p99_ns, other.worst_p99_ns)
        self.max_failover_us = max(self.max_failover_us, other.max_failover_us)

    def summary(self):
        self.validate()
        recovered = self.promotions * CONCURRENCY
        p95 = percentile(self.histogram, 95, self.max_ns)
        p99 = percentile(self.histogram, 99, self.max_ns)
        return dict(orders=self.orders, recovered_orders=recovered, verified_orders=self.orders+recovered,
                    held=0, committed=self.committed, promotions=self.promotions,
                    worker_seconds_sum=self.worker_ns/SECOND, dispatch_seconds_sum=self.dispatch_ns/SECOND,
                    dispatch_rps=self.orders*SECOND/self.dispatch_ns,
                    p95_upper_ms=p95/1e6, p99_upper_ms=p99/1e6, max_ms=self.max_ns/1e6,
                    worst_window_p95_ms=self.worst_p95_ns/1e6, worst_window_p99_ms=self.worst_p99_ns/1e6,
                    max_failover_ms=self.max_failover_us/1000,
                    p95_pass=p95 <= P95_NS and self.worst_p95_ns <= P95_NS,
                    p99_pass=p99 <= P99_NS and self.worst_p99_ns <= P99_NS)


def window(orders):
    started = perf_counter_ns()
    hist = Counter()

    def observe(samples):
        require(len(samples) == orders and min(samples) > 0, "bad dispatch samples")
        hist.update(map(bucket, samples))

    with Cluster() as allocator, DirectCluster() as spending:
        spending.inspect()
        row = run(allocator, spending, orders, 1, observe=observe)
    require(row["orders"] == orders and row["promotions"] == 1
            and row["verified_orders"] == orders+CONCURRENCY
            and row["recovered_orders"] == CONCURRENCY and row["held"] == 0
            and row["staged"] and row["concurrency"] == 100 and row["ledgers_per_catalog"] == 4,
            "incomplete recovery or wrong workload")
    return Evidence(histogram=hist, orders=orders, committed=row["committed"], promotions=1,
                    worker_ns=perf_counter_ns()-started, dispatch_ns=round(row["dispatch_seconds"]*SECOND),
                    max_ns=round(row["dispatch_max_ms"]*1e6),
                    worst_p95_ns=round(row["dispatch_p95_ms"]*1e6),
                    worst_p99_ns=round(row["dispatch_p99_ms"]*1e6),
                    max_failover_us=round(row["max_promotion_ms"]*1000))


def exercise(plan, index, progress):
    target = plan.target(index)
    total = Evidence()
    while total.orders < target or total.dispatch_ns < plan.min_dispatch_seconds * SECOND:
        remaining = target - total.orders
        size = min(plan.window_orders, remaining) if remaining > 0 else plan.window_orders
        current = window(size)
        require(current.orders == size and current.promotions == 1, "incomplete window")
        total.add(current)
        progress(total)
    return total


def report(plan, index, evidence):
    raw = dict(vars(evidence), histogram=sorted(map(list, evidence.histogram.items())))
    return dict(profile=PROFILE, plan=vars(plan), shard=index, metrics=raw, summary=evidence.summary())


def combine(plan, paths):
    require(not plan.min_dispatch_seconds and len(paths) == plan.shards, "missing reports or time floor")
    seen, total = set(), Evidence()
    for path in paths:
        with path.open(encoding="utf8") as stream:
            row = json.load(stream)
        index = row["shard"]
        target = plan.target(index)
        require(index not in seen, "duplicate shard")
        seen.add(index)
        raw = row["metrics"]
        item = Evidence(**dict(raw, histogram=Counter(dict(raw["histogram"]))))
        expected = (target + plan.window_orders - 1) // plan.window_orders
        require(item.orders == target and item.promotions == expected and report(plan, index, item) == row,
                "inconsistent report, campaign or workload")
        total.add(item)
    require(total.orders == plan.orders, "wrong merged count")
    return total


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--orders", type=int, default=1_000_000, help="normal orders across all shards")
    parser.add_argument("--window-orders", type=int, default=200_000)
    parser.add_argument("--min-dispatch-seconds", type=int, default=0)
    parser.add_argument("--shards", type=int, default=1)
    parser.add_argument("--campaign", default="")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--shard", type=int, help="1-based shard number")
    mode.add_argument("--combine", type=Path, nargs="+", help="verify and sum completed shard reports")
    parser.add_argument("--strict-slo", action="store_true", help="fail any window over 3/5 ms P95/P99")
    parser.add_argument("--report", type=Path, help="create an exclusive JSON file on completion")
    args = parser.parse_args()
    plan = Plan(args.orders, args.window_orders, args.min_dispatch_seconds, args.shards, args.campaign)
    if args.shards > 1 and args.shard is None and not args.combine:
        parser.error("choose a shard or supply reports")
    index = args.shard if args.shard is not None else 1

    def progress(total):
        print("endurance progress", json.dumps(dict(shard=index, **total.summary())), flush=True)

    # A partial or failed run never writes a success report. The file is
    # exclusively reserved up front so an existing result cannot be clobbered.
    with (args.report.open("x", encoding="utf8") if args.report else nullcontext()) as stream:
        if args.combine:
            total = combine(plan, args.combine)
            index = None
        else:
            total = exercise(plan, index, progress)
        result = report(plan, index, total)
        if stream:
            json.dump(result, stream)
            stream.flush()
            os.fsync(stream.fileno())
    summary = result["summary"]
    print("endurance complete", json.dumps(dict(shard=index, **summary)), flush=True)
    if args.strict_slo and not (summary["p95_pass"] and summary["p99_pass"]):
        raise SystemExit("P2-H window latency threshold missed")


if __name__ == "__main__":
    main()
