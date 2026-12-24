"""Four synthetic MCP workloads on a disposable synchronous P2-H ledger.

Run with python -m benchmarks.pg_trust_rehearsal. No production settings,
DSN, application, or external provider are used. Workload labels identify
in-process test clients using real socket pairs under one operating system UID.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from itertools import count
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, BoundedSemaphore
from time import perf_counter_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from benchmarks.pg_failover import wait_for
from benchmarks.pg_ha import Cluster
from benchmarks.pg_provider_fault import endpoint
from benchmarks.pg_soak import require
from nomos_v2.escrow import Escrow, EscrowLedger
from nomos_v2.native import FrameEngine
from nomos_v2.provider import ExternalDispatch
from nomos_v2.shared import SharedLedger
from pgtests.test_provider import Fleet
from pgtests.test_shared_broker import exchange

CLIENTS = ("codex", "claude", "cursor", "werk")
BUDGET = 120_000
PRICES = {"lost": 30_000, "offline": 10_000, "race": 60_000,
          "over": 50_000, "refused": 55_000, "last": 30_000}
WIDTH = 100


class Client:
    def __init__(self, label, service, scope):
        self.label = label
        self.service = service
        self.scope = scope
        self.serial = count(1)

    def call(self, tool, job=None):
        rid = f"{self.label}-{next(self.serial)}"
        args = {} if job is None else {"order_id": job}
        request = dict(jsonrpc="2.0", id=rid, method="tools/call",
                       params=dict(name="cheokdo_" + tool, arguments=args))
        reply = exchange(self.service, request, scope=self.scope)
        require(reply and reply["jsonrpc"] == "2.0" and reply["id"] == rid,
                "missing or mismatched response")
        result = reply["result"]
        data = json.loads(result["content"][0]["text"])
        if result["isError"]:
            require(data == {"error": "denied"}, "unexpected broker error")
            return None
        require(job is None or data["order_id"] == job, "misrouted result")
        return data


def _race(clients):
    # Match the broker's 24-worker bound even though the test uses socket pairs.
    gate, slots = Barrier(WIDTH), BoundedSemaphore(24)

    def compete(index):
        gate.wait(timeout=30)
        with slots:
            return clients[CLIENTS[index % len(CLIENTS)]].call("execute_order", "race")

    with ThreadPoolExecutor(WIDTH) as pool:
        replies = list(pool.map(compete, range(WIDTH)))
    original = clients["werk"].call("order_status", "race")
    require(original["state"] == "COMMITTED" and all(
        row and row["operation_id"] == original["operation_id"]
        and row["state"] in ("PENDING", "COMMITTED") for row in replies
    ), "duplicate requests did not converge on one operation")
    return original


def run_rehearsal(emit, *, exercise=None):
    """Emit validated stage snapshots. Timing includes stage checks and setup.

    Call counts cover execute and reconcile requests, excluding observations.
    Outage is an unconfirmed request, distinct from a definitive budget denial.
    Optional trusted test code can interpose an approval gate and capture proof
    from this disposable book. It receives only synthetic fixture credentials.
    """
    with Cluster() as center, Cluster() as pair, TemporaryDirectory() as folder:
        _run(center, pair, Path(folder), emit, exercise)


def _run(center, pair, folder, emit, exercise):
    start = perf_counter_ns()
    authority, issuer, provider = (Ed25519PrivateKey.generate() for _ in range(3))
    orders = {job: dict(principal="desk", carrier="fixture", amount=amount)
              for job, amount in PRICES.items()}
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(),
                         root_site=Escrow.initialize(center.dsn), root_id="rehearsal",
                         budget=BUDGET, ttl=600, plan={"desk": ("desk", BUDGET)}, orders=orders)
    path = folder / "fleet.db"

    def publish(kind, actor, calls, committed, held, jobs, *, denied=0):
        nonlocal start
        # Compare actual balances seen by all four clients, the writer and the
        # independent provider before emitting only aggregate, public fields.
        balance = book.balances()
        require(balance == dict(budget=BUDGET, held=held, committed=committed,
                                available=BUDGET-committed-held), "incorrect balance")
        require(all(client.call("budget") == dict(state="ACTIVE", **balance)
                    for client in clients.values()), "clients disagree on budget")
        effects = fleet.effects()
        require(effects == sorted((lid, job, "fixture", PRICES[job]) for job in jobs),
                "unexpected provider effects")
        elapsed = (perf_counter_ns() - start) / 1_000_000
        emit(dict(kind=kind, actor=actor, calls=calls, denied=denied, effects=len(effects),
                  elapsed_ms=round(elapsed, 3), **balance))
        start = perf_counter_ns()

    with closing(root.attach("desk", pair.dsn, orders)) as book:
        lid = book.ledger_id
        FrameEngine.install([book])
        with book.transaction() as db:
            scope = db.execute("SELECT scope FROM nomos_pg.frame_books WHERE ledger_id=%s",
                               (lid,)).fetchone()["scope"]
        fleet = Fleet(path, issuer.public_key(), provider, scope)
        with (endpoint(folder, fleet, drop_reply=True) as api,
              closing(SharedLedger(book, issuer, provider.public_key(), api)) as service):
            gateway = service
            if exercise is not None:
                exercise.begin(service, book, authority, issuer, provider.public_key())
                gateway = exercise.guarded
            clients = {name: Client(name, gateway, scope) for name in CLIENTS}
            publish("open", "system", 0, 0, 0, [])
            lost = clients["codex"].call("execute_order", "lost")
            require(lost["state"] == "PENDING", "missing reply was acknowledged")
            publish("hold", "codex", 1, 0, 30_000, ["lost"])
            require(clients["claude"].call("execute_order", "lost") == lost
                    and len(fleet.log) == 1, "uncertain dispatch was resubmitted")
            publish("replay", "claude", 1, 0, 30_000, ["lost"])
            with pair.standby_down(), psycopg.connect(pair.primary_dsn, autocommit=True) as db:
                wait_for(lambda: db.execute(
                    "SELECT NOT EXISTS (SELECT FROM pg_stat_replication)").fetchone()[0])
                blocked = clients["cursor"].call("execute_order", "offline")
                require(blocked is None or blocked["state"] == "PENDING",
                        "execution acknowledged without a synchronous peer")
            require(clients["cursor"].call("order_status", "offline")["state"] == "READY"
                    and len(fleet.log) == 1, "outage consumed an order or reached provider")
        previous = fleet.log

    # Reopen the book and the independent provider after a fenced promotion.
    pair.failover()
    fleet = Fleet(path, issuer.public_key(), provider, scope)
    with (closing(EscrowLedger(pair.dsn, lid)) as book, endpoint(folder, fleet) as api,
          closing(SharedLedger(book, issuer, provider.public_key(), api)) as service):
        clients = {name: Client(name, service, scope) for name in CLIENTS}
        require(clients["werk"].call("order_status", "lost") == lost,
                "pending operation disappeared after promotion")
        publish("outage", "cursor", 1, 0, 30_000, ["lost"])
        restored = clients["werk"].call("reconcile_order", "lost")
        require(restored == dict(lost, state="COMMITTED")
                and [op for op, _, _ in fleet.log] == ["lookup"],
                "recovery must settle the original order by lookup only")
        publish("recover", "werk", 1, 30_000, 0, ["lost"])
        if exercise is not None:
            prior = book.balances(), fleet.effects(), len(fleet.log)
            exercise.review(service, book, issuer, provider.public_key(), fleet, "race", "refused", "over")
            require(prior == (book.balances(), fleet.effects(), len(fleet.log)),
                    "approval review consumed budget or reached the provider")
            clients = {name: Client(name, exercise.guarded, scope) for name in CLIENTS}
            start = perf_counter_ns()
        winner = _race(clients)
        publish("race", "system", WIDTH, 90_000, 0, ["lost", "race"])
        require(clients["claude"].call("execute_order", "over") is None
                and clients["werk"].call("order_status", "over")["state"] == "READY"
                and len(fleet.log) == 2, "budget denial reached the provider or consumed a key")
        publish("deny", "claude", 1, 90_000, 0, ["lost", "race"], denied=1)
        last = clients["cursor"].call("execute_order", "last")
        require(last["state"] == "COMMITTED", "exact remaining balance was not spendable")
        records = [restored, winner, last]
        jobs = [row["order_id"] for row in records]
        publish("commit", "cursor", 1, BUDGET, 0, jobs)
        with closing(ExternalDispatch([book], issuer, provider.public_key(), api)) as verifier:
            audit = verifier.audit()
        require(len(audit) == len(records) and all(
            audit[lid, row["order_id"]]["operation_id"] == row["operation_id"]
            and audit[lid, row["order_id"]]["state"] == "COMMITTED" for row in records),
            "signed audit disagrees with MCP receipt")
        keys = [scope + "." + row["operation_id"][:30] for row in records]
        require(len(set(keys)) == 3 and [(op, key) for op, key, _ in previous + fleet.log] == [
            ("dispatch", keys[0]), ("lookup", keys[0]), ("dispatch", keys[1]),
            ("dispatch", keys[2])], "provider action repeated or wrong key")
        require(root.snapshot() == dict(budget=BUDGET, allocated=BUDGET, available=0),
                "allocator changed")
        if exercise is not None:
            exercise.finish(book)
        publish("audit", "system", 0, BUDGET, 0, jobs)


if __name__ == "__main__":
    run_rehearsal(lambda event: print(json.dumps(event, allow_nan=False), flush=True))
