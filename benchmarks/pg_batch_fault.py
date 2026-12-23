"""Force PostgreSQL crashes at the three durable boundaries of batch dispatch.

Only disposable, local primary/standby pairs and a simulated provider are used.
Re-open by original ledger ID and recover from durable evidence after each cut.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from benchmarks.pg_escrow_cli import invoke
from benchmarks.pg_escrow_fault import denied
from benchmarks.pg_failover import wait_for
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import require
from nomos_v2.escrow import Escrow, EscrowLedger
from nomos_v2.keys import generate, load_private
from nomos_v2.ledger import Denied, FIELDS
from nomos_v2.pgproof import authenticated_body, exact_envelope, verify_receipt
from nomos_v2.pgworker import PgWorker

WIDTH = 100
CLIENTS = 4


def lose_standby(pair, action, requests):
    """An unavailable synchronous receiver must block every batch phase."""
    # Restart the receiver before joining an accidentally blocked client.
    with (psycopg.connect(pair.primary_dsn, autocommit=True) as observer,
          ThreadPoolExecutor(1) as pool, pair.standby_down()):
        wait_for(lambda: not observer.execute("""SELECT 1 FROM pg_stat_replication
                                   WHERE sync_state='sync'""").fetchone())
        try:
            pool.submit(action, requests).result(timeout=5)
        except psycopg.errors.ObjectNotInPrerequisiteState:
            return
        raise AssertionError(f"{action.__name__} succeeded without synchronous replication")


def compete(pair, lid, issuer, provider, ids):
    """Race four independent pools on the same batch, in opposite orders."""
    start = Barrier(CLIENTS, timeout=15)
    with ExitStack() as stack:
        workers = [PgWorker(stack.enter_context(closing(EscrowLedger(pair.dsn, lid))),
                            issuer, provider) for _ in range(CLIENTS)]

        def execute(i):
            start.wait()
            try:
                return workers[i].run_many(ids if i % 2 else ids[::-1])
            except Denied:
                return None

        with ThreadPoolExecutor(CLIENTS) as pool:
            results = list(pool.map(execute, range(CLIENTS)))
    require(results.count(None) == CLIENTS - 1 and results.count(["COMMITTED"]*WIDTH) == 1,
            "execution must have exactly one winner")


def audit(ledger, provider, catalog, budget, ids, paths, outcomes):
    """Reconstruct operation histories, ticket ownership and money from expectations."""
    require(len(set(ids.values())) == len(ids) == len(paths), "duplicate or missing ID")
    with ledger.transaction() as db:
        lid = (ledger.ledger_id,)
        operations = db.execute("SELECT * FROM nomos_pg.operations WHERE ledger_id=%s", lid).fetchall()
        events = db.execute("""SELECT operation_id,array_agg(state ORDER BY seq) AS states
                               FROM nomos_pg.events WHERE ledger_id=%s GROUP BY operation_id""",
                            lid).fetchall()
        require({e["operation_id"]: e["states"] for e in events} ==
                {ids[j]: states for j, states in paths.items()}, "transition log diverged")
        require({op["order_id"]: op["operation_id"] for op in operations} == ids,
                "business key changed or reservation lost")
        tickets = db.execute("SELECT * FROM nomos_pg.tickets WHERE ledger_id=%s", lid).fetchall()
        require(len(tickets) == len(outcomes) and
                {t["order_id"]: t["result"] for t in tickets} == outcomes,
                "missing, duplicate or unexpected provider result")
        by_job = {t["order_id"]: t for t in tickets}
        cache = {}
        for op in operations:
            job = op["order_id"]
            state = paths[job][-1]
            require(state == op["state"] and all(op[k] == v for k, v in catalog[job].items()),
                    "unexpected order terms or state")
            ticket = by_job.get(job)
            if ticket:
                grant = {k: op[k] for k in FIELDS}
                require(ticket["operation_id"] == ids[job] and exact_envelope(ticket["envelope"], grant)
                        and verify_receipt(db, provider, grant, ticket["result"],
                                           ticket["signature"], cache),
                        "misrouted or invalid provider proof")
            terminal = state in ("COMMITTED", "REJECTED")
            require(op["receipt"] == (ticket["signature"] if terminal else None),
                    "settlement proof mismatch")
    spent = sum(catalog[j]["amount"] for j in ids if paths[j][-1] == "COMMITTED")
    held = sum(catalog[j]["amount"] for j in ids if paths[j][-1] not in ("COMMITTED", "REJECTED"))
    require(held + spent <= budget and ledger.balances() == dict(
        budget=budget, held=held, committed=spent, available=budget-held-spent), "balance mismatch")


def exercise(center, pair, directory):
    authority = Ed25519PrivateKey.generate()
    for role in ("issuer", "provider"):
        generate(directory / role, directory / (role + ".pub"))
    issuer, provider = (load_private(directory / role) for role in ("issuer", "provider"))
    race, stranded, recorded, extra = [[f"{name}-{i}" for i in range(size)] for name, size in
                                      (("race", WIDTH), ("lost", 4), ("paid", WIDTH), ("extra", 4))]
    catalog = {job: dict(principal="actor", carrier="demo", amount=100+i)
               for group in (race, stranded, recorded, extra) for i, job in enumerate(group)}
    catalog["overflow"] = dict(principal="actor", carrier="demo", amount=1)
    budget = sum(catalog[j]["amount"] for j in race + stranded + recorded)
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(),
                         root_site=Escrow.initialize(center.dsn), root_id="batch-cut",
                         ttl=600, budget=budget, plan={"A": ("actor", budget)}, orders=catalog)
    ids, paths, outcomes, promotions = {}, {}, {}, []

    def reserve(ledger, jobs):
        rows = ledger.reserve_many([("actor", job) for job in jobs], issuer)
        for job, row in zip(jobs, rows, strict=True):
            require(row and row["order_id"] == job and row["state"] == "RESERVED", "bad admission")
            ids[job] = row["operation_id"]
            paths[job] = ["RESERVED"]
        return [ids[job] for job in jobs]

    def cli(action, group):
        raw = invoke("pgworker", action, *group, "--ledger-id", lid, "--escrow",
                     "--issuer-public", directory / "issuer.pub",
                     "--provider-key", directory / "provider", local=pair)
        require(json.loads(raw) == ["COMMITTED"]*len(group), "unexpected worker CLI result")

    def check(ledger):
        audit(ledger, provider.public_key(), catalog, budget, ids, paths, outcomes)
        denied(ledger.reserve, "actor", "overflow", issuer)

    with closing(root.attach("A", pair.dsn, catalog)) as ledger:
        lid = ledger.ledger_id
        pending = reserve(ledger, race)
        missing = reserve(ledger, stranded)
        paid = reserve(ledger, recorded)
        worker = PgWorker(ledger, issuer.public_key(), provider)
        # Exercise both a live local manifest and the uncached claim path.
        require(ledger._confirmed_group is not None, "missing admission hint")
        lose_standby(pair, worker.claim_many, paid)
        lose_standby(pair, worker.claim_many, pending)
        check(ledger)
        compete(pair, lid, issuer.public_key(), provider, pending)
        for job in race:
            paths[job].extend(["CLAIMED", "COMMITTED"])
            outcomes[job] = "COMMITTED"
        worker.claim_many(missing)
        for job in stranded:
            paths[job].append("CLAIMED")
        check(ledger)

    promotions.append(pair.failover()["total_ms"])
    with closing(EscrowLedger(pair.dsn, lid)) as ledger:
        check(ledger)
        worker = PgWorker(ledger, issuer.public_key(), provider)
        denied(worker.run_many, missing)
        denied(worker.reconcile_many, missing)
        ledger.unknown(missing[0])
        paths[stranded[0]].append("UNKNOWN")
        grants = worker.claim_many(paid)
        for job in recorded:
            paths[job].append("CLAIMED")
        lose_standby(pair, worker.record_many, grants)
        check(ledger)
        receipts = worker.record_many(grants)
        signature = receipts[0]["signature"]
        body = authenticated_body(provider.public_key(), lid, grants, signature)
        require(body, "missing signed provider group")
        # Exercise the direct settlement statement before the crash. The
        # recovery path below goes through a different transaction guard.
        lose_standby(pair, lambda signed: worker._commit_group("settle", signed, signature), body)
        for job in recorded:
            outcomes[job] = "COMMITTED"
        check(ledger)

    promotions.append(pair.failover()["total_ms"])
    with closing(EscrowLedger(pair.dsn, lid)) as ledger:
        check(ledger)
        worker = PgWorker(ledger, issuer.public_key(), provider)
        lose_standby(pair, worker.reconcile_many, paid)
        denied(worker.run_many, paid)
        # One absent receipt must abort the whole settlement, including valid members.
        denied(worker.reconcile_many, paid + missing)
        check(ledger)
        cli("reconcile-many", paid)
        require(worker.reconcile_many(paid[::-1]) == ["COMMITTED"]*WIDTH, "lost issued receipts")
        for job in recorded:
            paths[job].append("COMMITTED")
        check(ledger)
        for job in stranded:
            require(worker.refuse_if_absent(ids[job]) == "REJECTED", "missing permanent fence")
            outcomes[job] = "REJECTED"
            paths[job].append("REJECTED")
        replacements = reserve(ledger, extra)
        cli("run-many", replacements)
        for job in extra:
            paths[job].extend(["CLAIMED", "COMMITTED"])
            outcomes[job] = "COMMITTED"
        check(ledger)

    promotions.append(pair.failover()["total_ms"])
    with closing(EscrowLedger(pair.dsn, lid)) as ledger:
        worker = PgWorker(ledger, issuer.public_key(), provider)
        denied(worker.run_many, pending)
        require(worker.reconcile_many(missing) == ["REJECTED"]*len(missing), "refusal lost")
        require(worker.reconcile_many(pending) == ["COMMITTED"]*WIDTH, "terminal retry changed")
        check(ledger)
        require(root.snapshot() == dict(budget=budget, allocated=budget, available=0),
                "allocator changed after promotion")
        return dict(promotions_ms=promotions, standby_outages=5, clients=CLIENTS,
                    competing_orders=WIDTH,
                    losing_batches=CLIENTS-1, receipt_recoveries=len(paid),
                    refused=len(missing), committed_tickets=worker.count(),
                    operations=len(ids), events=sum(map(len, paths.values())),
                    balances=ledger.balances())


if __name__ == "__main__":
    with Cluster() as center, Cluster() as spending, TemporaryDirectory() as keys:
        print("batch fault", json.dumps(exercise(center, spending, Path(keys))))
