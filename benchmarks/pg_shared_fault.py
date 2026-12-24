"""Three independent MCP client processes on one synthetic P2-H budget.

Run with python -m benchmarks.pg_shared_fault. Uses only disposable loopback
PG16 pairs and an independent test fleet. The client names identify workloads,
not installed GUI applications or security principals.
"""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
import json
import multiprocessing as mp
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

from benchmarks.pg_failover import wait_for
from benchmarks.pg_ha import Cluster
from benchmarks.pg_provider_fault import endpoint
from benchmarks.pg_soak import require
from deploy.mac.shared_client import health, relay
from nomos_v2.escrow import Escrow, EscrowLedger
from nomos_v2.native import FrameEngine
from nomos_v2.provider import ExternalDispatch
from nomos_v2.shared import SharedLedger
from nomos_v2.shared_broker import serve
from pgtests.test_provider import Fleet

APPS = ("codex", "claude", "cursor")
WIDTH, CAP, PRICE = 100, 24, 30000
EXECUTE = "cheokdo_execute_order"
STATUS = "cheokdo_order_status"
RECONCILE = "cheokdo_reconcile_order"


@dataclass(frozen=True)
class Channel:
    path: str
    scope: str

    def call(self, name, order=None, *, request_id=1):
        args = {} if order is None else {"order_id": order}
        request = dict(jsonrpc="2.0", id=request_id, method="tools/call",
                       params=dict(name=name, arguments=args))
        wire = (json.dumps(request) + "\n").encode("ascii")
        reply = json.loads(relay(self.path, os.getuid(), self.scope, wire))
        require(reply["jsonrpc"] == "2.0" and reply["id"] == request_id, "wrong RPC identity")
        result = reply["result"]
        data = json.loads(result["content"][0]["text"])
        if result["isError"]:
            require(data == {"error": "denied"}, "unexpected broker failure")
            return None
        if order is not None:
            require(data["order_id"] == order, "misrouted result")
        return data

    def budget(self, committed, held):
        want = dict(budget=CAP*PRICE, committed=committed*PRICE, held=held*PRICE,
                    available=(CAP-committed-held)*PRICE)
        view = self.call("cheokdo_budget")
        require(all(view[k] == v for k, v in want.items()), "wrong shared balance")
        return want


@contextmanager
def broker(folder, book, issuer, provider, transport):
    stop, ready = Event(), Event()
    path = folder / "broker.sock"
    with (closing(SharedLedger(book, issuer, provider.public_key(), transport)) as service,
          ThreadPoolExecutor(1) as listener):
        task = listener.submit(serve, service, path, os.getuid(), stop=stop, ready=ready)
        task.add_done_callback(lambda _: ready.set())
        try:
            require(ready.wait(10) and not task.done(), "broker did not start")
            health(str(path), os.getuid(), service.scope)
            yield Channel(str(path), service.scope)
        finally:
            stop.set()
            task.result(timeout=20)


def _start(gate):
    global _gate
    _gate = gate


def _app(channel, app, orders):
    def execute(item):
        index, order = item
        _gate.wait(timeout=30)
        return order, channel.call(EXECUTE, order, request_id=f"{app}-{index}")

    with ThreadPoolExecutor(len(orders)) as workers:
        return os.getpid(), list(workers.map(execute, enumerate(orders)))


def wave(channel, orders):
    # Spawn instead of fork. None of the three clients inherits the issuer,
    # database pool, provider key or open broker descriptors.
    context = mp.get_context("spawn")
    with ProcessPoolExecutor(len(APPS), mp_context=context, initializer=_start,
                             initargs=(context.Barrier(WIDTH),)) as pool:
        apps = [pool.submit(_app, channel, app, orders[i::len(APPS)])
                for i, app in enumerate(APPS)]
        results = [app.result(timeout=75) for app in apps]
    require(len({pid for pid, _ in results}) == len(APPS), "missing client process")
    return [row for _, batch in results for row in batch]


def run(center, pair, folder):
    authority, issuer, provider = (Ed25519PrivateKey.generate() for _ in range(3))
    jobs = [f"order-{n:03}" for n in range(WIDTH)]
    orders = {job: dict(principal="desk", carrier="fixture", amount=PRICE)
              for job in ["no-peer", "lost", "duplicate", *jobs]}
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(),
                         root_site=Escrow.initialize(center.dsn), root_id="shared-drill",
                         budget=CAP*PRICE, ttl=600, plan={"desk": ("desk", CAP*PRICE)},
                         orders=orders)
    path = folder / "fleet.db"
    with closing(root.attach("desk", pair.dsn, orders)) as book:
        lid = book.ledger_id
        FrameEngine.install([book])
        with book.transaction() as db:
            scope = db.execute("SELECT scope FROM nomos_pg.frame_books WHERE ledger_id=%s",
                               (lid,)).fetchone()["scope"]
        fleet = Fleet(path, issuer.public_key(), provider, scope)
        with (endpoint(folder, fleet, drop_reply=True) as api,
              broker(folder, book, issuer, provider, api) as client):
            client.budget(0, 0)
            # Confirm the standby is absent before sending. An unacknowledged
            # claim must never supply authority for a provider call.
            with (pair.standby_down(), psycopg.connect(pair.primary_dsn, autocommit=True) as db):
                wait_for(lambda: db.execute(
                    "SELECT NOT EXISTS (SELECT FROM pg_stat_replication)"
                ).fetchone()[0])
                outage = client.call(EXECUTE, "no-peer")
                require(outage is None or outage["state"] == "PENDING",
                        "dispatch acknowledged without a replica")
            require(not fleet.log and client.call(STATUS, "no-peer")["state"] == "READY",
                    "dispatch or budget claim without replication")
            client.budget(0, 0)
            lost = client.call(EXECUTE, "lost")
            require(lost["state"] == "PENDING", "reported execution on lost reply")
            require(fleet.effects() == [(lid, "lost", "fixture", PRICE)], "missing effect")
            client.budget(0, 1)

        # Keep the pending hold across both bursts. Use the same independent
        # SQLite effect store without a serial HTTPS server in the load path.
        with broker(folder, book, issuer, provider, fleet) as client:
            require(client.call(EXECUTE, "lost") == lost, "uncertain command repeated")
            duplicates = wave(client, ["duplicate"] * WIDTH)
            original = client.call(STATUS, "duplicate")
            require(original["state"] == "COMMITTED" and all(
                row["operation_id"] == original["operation_id"]
                and row["state"] in ("PENDING", "COMMITTED") for _, row in duplicates
            ), "duplicate orders produced different effects")
            client.budget(1, 1)
            competing = wave(client, jobs)
            winners = {job: row for job, row in competing if row is not None}
            require(len(winners) == CAP-2 and all(
                row["state"] == "COMMITTED" for row in winners.values()
            ), "budget exhausted at wrong count")
            require(client.budget(CAP-1, 1) == book.balances(), "held funds reused")
            denied = next(job for job, row in competing if row is None)
            require(client.call(EXECUTE, denied) is None, "over-budget retry allowed")

    promotion = pair.failover()
    restored = Fleet(path, issuer.public_key(), provider, scope)
    with (closing(EscrowLedger(pair.dsn, lid)) as book, endpoint(folder, restored) as api,
          broker(folder, book, issuer, provider, api) as client):
        require(client.scope == scope and client.call(STATUS, "lost") == lost,
                "pending operation lost after promotion")
        client.budget(CAP-1, 1)
        recovered = client.call(RECONCILE, "lost")
        require(recovered == dict(lost, state="COMMITTED"), "wrong recovered outcome")
        require(client.call(RECONCILE, "lost") == recovered and
                client.call(EXECUTE, "duplicate") == original and
                client.call(EXECUTE, denied) is None, "replay changed the result")
        balances = client.budget(CAP, 0)
        require(book.balances() == balances, "wrong post-recovery balance")
        with closing(ExternalDispatch([book], issuer, provider.public_key(), api)) as verifier:
            audit = verifier.audit()
        expected = dict(winners, lost=recovered, duplicate=original)
        require(len(audit) == len(expected) == CAP and all(
            audit[lid, job]["operation_id"] == row["operation_id"]
            and audit[lid, job]["state"] == "COMMITTED" for job, row in expected.items()
        ), "audited operation mismatch")
    require(root.snapshot() == dict(budget=CAP*PRICE, allocated=CAP*PRICE, available=0),
            "unexpected allocation")
    require(restored.effects() == sorted((lid, job, "fixture", PRICE) for job in expected),
            "incorrect provider effects")
    calls = Counter((action, key) for action, key, _ in fleet.log + restored.log)
    keys = [scope+"."+row["operation_id"][:30] for row in expected.values()]
    require(len(set(keys)) == CAP and calls == Counter(
        [("dispatch", key) for key in keys] + [("lookup", scope+"."+lost["operation_id"][:30])]
    ), "provider dispatch replay or unexpected lookup")
    return dict(single_host=True, simulated_provider=True, client_processes=len(APPS),
                simultaneous_callers=WIDTH, duplicate_wave=len(duplicates),
                competing_wave=len(competing), budget_denials=WIDTH-len(winners),
                standby_outages=1, lost_https_replies=1, lookups=1, effects=len(expected),
                promotion_ms=promotion["total_ms"], balances=balances)


if __name__ == "__main__":
    with Cluster() as center, Cluster() as pair, TemporaryDirectory(dir="/tmp") as temp:
        print("shared fault", json.dumps(run(center, pair, Path(temp))), flush=True)
