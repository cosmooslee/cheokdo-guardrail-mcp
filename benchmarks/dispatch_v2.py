"""Repeatable correctness checks with real SQLite connections and signed tickets."""
import argparse
import concurrent.futures
import json
import math
import platform
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nomos_v2.admin import init_demo
from nomos_v2.keys import load_private
from nomos_v2.ledger import Denied, Ledger, transaction
from nomos_v2.worker import LocalDispatch, Worker


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def race(n, job):
    barrier = threading.Barrier(n, timeout=30)

    def run(i):
        barrier.wait()
        start = time.perf_counter_ns()
        result = job(i)
        return result, (time.perf_counter_ns() - start) / 1e6

    with concurrent.futures.ThreadPoolExecutor(n) as pool:
        rows = list(pool.map(run, range(n)))
    times = sorted(ms for _, ms in rows)
    stats = {f"p{x}_ms": round(times[math.ceil(n*x/100)-1], 3) for x in (50, 95, 99)}
    return [val for val, _ in rows], stats


def trial(n):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        db = init_demo(root)
        issuer = load_private(root / "issuer.key")
        provider = load_private(root / "provider.key")
        slots = max(1, n // 2)
        orders = {f"o{i}": dict(amount=100, principal="agent-a", carrier="demo")
                  for i in range(n)}
        db.revise(1, budget=slots*100, ttl=600, orders=orders)

        def reserve(i):
            ledger = Ledger(db.path)
            try:
                return ledger.reserve("agent-a", f"o{i}", issuer)["operation_id"]
            except Denied:
                return None

        ids, t1 = race(n, reserve)
        active = [x for x in ids if x]
        require(len(set(active)) == len(active) == slots, "incorrect reservation count")
        require(db.balances()["held"] == slots*100, "incorrect hold total")
        retries, t2 = race(n, lambda i: reserve(ids.index(active[0])))
        require(set(retries) == {active[0]}, "retries did not converge")

        def dispatch(i):
            worker = Worker(Ledger(db.path), issuer.public_key(),
                            LocalDispatch(root / "dispatch.db", provider))
            try:
                return worker.run(active[i % slots])
            except Denied:
                return "DENIED"

        outcomes, t3 = race(n, dispatch)
        require(outcomes.count("COMMITTED") == slots, "duplicate or missed ticket")
        require(outcomes.count("DENIED") == n - slots, "unexpected outcome")
        with transaction(root / "dispatch.db", False) as sink:
            delivered = {r[0] for r in sink.execute(
                "SELECT operation_id FROM tickets WHERE result='COMMITTED'")}
        require(delivered == set(active), "sink and ledger disagree")
        require(db.balances() == dict(budget=slots*100, committed=slots*100, held=0,
                                      available=0), "incorrect settlement")
        require(all([e["state"] for e in db.history(op)] ==
                    ["RESERVED", "CLAIMED", "COMMITTED"] for op in active),
                "event sequence mismatch")
        return dict(concurrency=n, accepted=slots, denied=n-slots,
                    retry_ids=len(set(retries)), tickets=len(delivered),
                    duplicate_claims_denied=n-slots, balances=db.balances(),
                    timings=dict(reserve=t1, retry=t2, worker=t3))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--concurrency", nargs="+", type=int, default=[1, 10, 100])
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if not (1 <= args.repeat <= 100 and all(1 <= n <= 200 for n in args.concurrency)):
        parser.error("use 1..200 workers, 1..100 repetitions")
    print(json.dumps(dict(python=platform.python_version(), sqlite=sqlite3.sqlite_version,
                          platform=platform.system(), trials=[
                              trial(n) for n in args.concurrency for _ in range(args.repeat)
                          ]), indent=2))
