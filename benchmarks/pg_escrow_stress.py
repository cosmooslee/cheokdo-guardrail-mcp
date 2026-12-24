"""Seeded delivery faults with repeated, variable-cost orders from one principal.

Only the grant message channel is simulated. Reservations, receipts, replication
and the mid-run spending database promotion use disposable PostgreSQL pairs.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import json
from random import Random
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from benchmarks.pg_escrow_fault import denied, race_workers
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import require
from nomos_v2.escrow import Escrow, EscrowLedger

SEED = 20704
SITES = ("A", "B")
ACTOR = "dispatcher"


def audit(root, shards, issued, delivered, orders, routes, accepted, settled):
    """Rebuild obligations from acknowledged jobs, independent of the ledger counters."""
    central = root.snapshot()
    require(sum(issued.values()) == central["allocated"] <= central["budget"],
            "central issue diverged")
    require(len(set(accepted.values())) == len(accepted), "operation shared across orders")
    for node, shard in shards.items():
        local = {job: op for job, op in accepted.items() if routes[job] == node}
        spent = sum(orders[job]["amount"] for job in local if job in settled)
        held = sum(orders[job]["amount"] for job in local if job not in settled)
        require(held + spent <= delivered[node] <= issued[node], "unfunded execution")
        state = shard.snapshot()
        require(state["balances"] == dict(budget=delivered[node], committed=spent, held=held,
                available=delivered[node] - spent - held), "local accounting mismatch")
        expected = {job: (op, orders[job]["amount"], "COMMITTED" if job in settled else "RESERVED")
                    for job, op in local.items()}
        require({r["order_id"]: (r["operation_id"], r["amount"], r["state"])
                 for r in state["operations"]} == expected, "lost or extra operation")
        with shard.transaction() as db:
            tickets = db.execute("""SELECT order_id,operation_id,result FROM nomos_pg.tickets
                                 WHERE ledger_id=%s""", (shard.ledger_id,)).fetchall()
        require(sorted((r["order_id"], r["operation_id"], r["result"]) for r in tickets)
                == sorted((job, local[job], "COMMITTED") for job in local if job in settled),
                "missing or duplicate receipt")


def wave(pool, shards, issuer, batches, messages, accepted, routes, orders):
    gate = Barrier(len(batches) + len(messages), timeout=10)

    def submit(node, jobs):
        gate.wait()
        return shards[node].reserve_many([(ACTOR, job) for job in jobs], issuer)

    def deliver(token):
        gate.wait()
        return shards[token["node"]].apply(token)

    replies = [pool.submit(submit, node, jobs) for node, jobs in batches]
    updates = [pool.submit(deliver, token) for token in messages]
    previous = set(accepted)
    for reply, (node, jobs) in zip(replies, batches, strict=True):
        for job, row in zip(jobs, reply.result(timeout=30), strict=True):
            if row is None:
                require(routes[job] != node or job not in previous, "lost previous reservation")
            else:
                require(routes[job] == node and row["order_id"] == job and
                        row["amount"] == orders[job]["amount"], "misrouted or repriced order")
                require(accepted.setdefault(job, row["operation_id"]) == row["operation_id"],
                        "duplicate reservation")
    for update in updates:
        update.result(timeout=30)


def exercise(center, sites):
    rng = Random(SEED)
    authority, issuer, provider = (Ed25519PrivateKey.generate() for _ in range(3))
    orders = {f"j{i}": dict(principal=ACTOR, amount=rng.randint(11, 997), carrier="demo")
              for i in range(100)}
    routes = {job: SITES[i % 2] for i, job in enumerate(rng.sample(list(orders), len(orders)))}
    parts = {n: {j: orders[j] for j in orders if routes[j] == n} for n in SITES}
    totals = {n: sum(v["amount"] for v in part.values()) for n, part in parts.items()}
    issued = {n: total // 5 for n, total in totals.items()}
    delivered = issued.copy()
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(),
                         root_site=Escrow.initialize(center.dsn), root_id="mixed", ttl=600,
                         budget=sum(totals.values()), plan={n: (ACTOR, issued[n]) for n in SITES},
                         orders=orders, routes=routes)
    accepted, settled = {}, set()
    history = {n: [] for n in SITES}
    with ExitStack() as stack, ThreadPoolExecutor(10) as pool:
        shards = {n: stack.enter_context(closing(root.attach(n, sites[n].dsn, parts[n])))
                  for n in SITES}
        for i in range(42):
            messages, batches = [], []
            for node, other in (("A", "B"), ("B", "A")):
                if i < 40:
                    # Duplicate the same group in reverse order, including five
                    # orders owned by the peer despite the identical principal.
                    jobs = rng.sample(list(parts[node]), 20) + rng.sample(list(parts[other]), 5)
                    rng.shuffle(jobs)
                    batches.extend([(node, jobs), (node, jobs[::-1])])
                else:
                    jobs = list(parts[node])
                    batches.extend([(node, jobs[:25]), (node, jobs[25:])])
                if i < 40 and i % 5 == 0:
                    amount = (totals[node] - issued[node]) // (8 - i // 5)
                    request = f"{node}-{i}"
                    token = root.grant(node, request, amount)
                    issued[node] += amount
                    require(token["cap"] == issued[node], "incorrect cumulative grant")
                    history[node].append((request, amount, token))
                # Drop A's deliveries for 20 waves. Recover via same-ID retry,
                # send the newest ceiling twice, then replay older grants.
                if i < 40 and i % 5 == 0 and not (node == "A" and i < 20):
                    request, amount, token = history[node][-1]
                    retry = root.grant(node, request, amount)
                    require(retry == token, "grant replay changed")
                    messages.extend([token, retry])
                elif i % 5 == 1 and (node == "B" or i > 20):
                    messages.append(rng.choice(history[node][:-1] or history[node])[2])
                if i == 22 and node == "A":
                    for request, amount, lost in reversed(history[node][:4]):
                        replay = root.grant(node, request, amount)
                        require(replay == lost, "lost grant was charged twice")
                        messages.append(replay)
            for token in messages:
                n = token["node"]
                delivered[n] = max(delivered[n], token["cap"])
            wave(pool, shards, issuer, batches, messages, accepted, routes, orders)
            audit(root, shards, issued, delivered, orders, routes, accepted, settled)
            if i in (19, 41):
                for node in SITES:
                    jobs = {j: op for j, op in accepted.items() if routes[j] == node
                            and j not in settled}
                    race_workers(shards[node], sites[node].dsn, issuer.public_key(), provider, jobs)
                settled.update(accepted)
                if i == 19:
                    require(delivered["A"] < issued["A"], "missing simulated partition")
                    old = shards["A"]
                    old.close()
                    sites["A"].failover()
                    shards["A"] = stack.enter_context(closing(
                        EscrowLedger(sites["A"].dsn, old.ledger_id)))
                audit(root, shards, issued, delivered, orders, routes, accepted, settled)
        denied(root.grant, "A", "extra", 1)
        require(issued == delivered == totals and settled == orders.keys(), "incomplete recovery")
        return dict(seed=SEED, waves=42, requests=4200, wrong_site_requests=800, grants=16,
                    partition_waves=20, promotions=1, receipts=len(settled), budget=sum(totals.values()),
                    committed=sum(shard.balances()["committed"] for shard in shards.values()))


if __name__ == "__main__":
    with Cluster() as allocator, Cluster() as a, Cluster() as b:
        print("escrow stress", json.dumps(exercise(allocator, {"A": a, "B": b})))
