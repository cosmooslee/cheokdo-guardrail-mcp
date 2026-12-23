"""PostgreSQL integration: independent server processes and interrupted workers.

The DSN must belong to a disposable test database. Each case provisions its
own ledger and synthetic keys. No process inherits the parent's connection.
"""
import multiprocessing
import os
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.ledger import Denied
from nomos_v2.postgres import PgLedger
from nomos_v2.pgworker import PgWorker

SPAWN = multiprocessing.get_context("spawn")
CRASH = 41
NODES = 8


def _serve(identity, action, work, gate, output):
    ledger_id, issuer_raw, provider_raw = identity
    ledger = PgLedger(os.environ["NOMOS_TEST_DSN"], ledger_id)
    issuer = Ed25519PrivateKey.from_private_bytes(issuer_raw)
    provider = Ed25519PrivateKey.from_private_bytes(provider_raw)
    try:
        worker = PgWorker(ledger, issuer.public_key(), provider)
        if action in ("after_claim", "after_effect"):
            grant = ledger.claim(work, issuer.public_key())
            if action == "after_effect":
                worker.record(grant)
            os._exit(CRASH)  # Bypass cleanup and leave settlement to another node.

        gate.wait(timeout=25)
        results = []
        for item in work:
            try:
                if action == "reserve":
                    record = ledger.reserve("agent-a", item, issuer)
                    result = record["operation_id"]
                else:
                    result = worker.run(item)
            except Denied:
                result = "DENIED"
            results.append((item, result))
        output.send((os.getpid(), results))
    finally:
        ledger.close()


@unittest.skipUnless(os.environ.get("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class PostgresProcesses(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["NOMOS_TEST_DSN"]
        PgLedger.install(cls.dsn)

    def setUp(self):
        self.issuer = Ed25519PrivateKey.generate()
        provider = Ed25519PrivateKey.generate()
        orders = {f"job-{i}": dict(amount=100, principal="agent-a", carrier="local")
                  for i in range(100)}
        self.ledger = PgLedger.create(self.dsn, self.issuer.public_key(),
                                      provider.public_key(), budget=5000,
                                      ttl=600, orders=orders)
        self.addCleanup(self.ledger.close)
        self.worker = PgWorker(self.ledger, self.issuer.public_key(), provider)
        self.identity = (self.ledger.ledger_id, self.issuer.private_bytes_raw(),
                         provider.private_bytes_raw())

    def _wave(self, action, items):
        """Two or more nodes submit every item, sharing only a start barrier."""
        gate = SPAWN.Barrier(NODES)
        nodes, readers = [], []
        try:
            for i in range(NODES):
                # Every node starts with one common item, then a rotating slice.
                work = [items[0]] + [items[(25*i+j) % len(items)] for j in range(25)]
                reader, writer = SPAWN.Pipe(duplex=False)
                readers.append(reader)
                proc = SPAWN.Process(target=_serve,
                                     args=(self.identity, action, work, gate, writer))
                proc.start()
                writer.close()
                nodes.append(proc)
            deadline = time.monotonic() + 55
            replies = {}
            for reader in readers:
                self.assertTrue(reader.poll(max(0, deadline - time.monotonic())), "worker timeout")
                pid, records = reader.recv()
                replies[pid] = records
            for node in nodes:
                node.join(timeout=max(0, deadline - time.monotonic()))
                self.assertEqual(node.exitcode, 0)
            self.assertEqual(len(replies), NODES)
            grouped = {item: [] for item in items}
            for records in replies.values():
                for item, result in records:
                    grouped[item].append(result)
            return grouped
        finally:
            for node in nodes:
                if node.is_alive():
                    node.kill()
                node.join(timeout=5)
            for reader in readers:
                reader.close()

    def test_budget_retries_and_single_execution_across_processes(self):
        reservations = self._wave("reserve", [f"job-{i}" for i in range(100)])
        admitted = []
        for job, replies in reservations.items():
            self.assertGreaterEqual(len(replies), 2)
            self.assertEqual(len(set(replies)), 1, job)
            if replies[0] != "DENIED":
                admitted.append(replies[0])
        self.assertEqual(len(admitted), 50)
        self.assertEqual(len(set(admitted)), 50)
        self.assertEqual(self.ledger.balances(),
                         dict(budget=5000, available=0, held=5000, committed=0))

        outcomes = self._wave("dispatch", admitted)
        for operation_id, replies in outcomes.items():
            self.assertGreaterEqual(len(replies), 4)
            self.assertEqual(replies.count("COMMITTED"), 1, operation_id)
            self.assertEqual(replies.count("DENIED"), len(replies)-1)
            self.assertEqual([e["state"] for e in self.ledger.history(operation_id)],
                             ["RESERVED", "CLAIMED", "COMMITTED"])
        self.assertEqual(self.worker.count(), 50)
        self.assertEqual(self.ledger.balances(),
                         dict(budget=5000, available=0, held=0, committed=5000))

    def _interrupt(self, stage):
        op = self.ledger.reserve("agent-a", "job-0", self.issuer)["operation_id"]
        node = SPAWN.Process(target=_serve, args=(self.identity, stage, op, None, None))
        node.start()
        node.join(timeout=25)
        if node.is_alive():
            node.kill()
            node.join(timeout=5)
        self.assertEqual(node.exitcode, CRASH)
        self.assertEqual(self.ledger.status("agent-a", "job-0")["state"], "CLAIMED")
        self.assertEqual(self.ledger.balances()["held"], 100)
        self.assertRaises(Denied, self.worker.run, op)
        return op

    def test_crash_after_claim_no_automatic_release(self):
        op = self._interrupt("after_claim")
        self.assertRaises(Denied, self.worker.reconcile, op)
        self.assertEqual(self.ledger.balances()["held"], 100)
        self.assertEqual(self.worker.refuse_if_absent(op), "REJECTED")
        self.assertEqual(self.worker.count(), 0)
        self.assertEqual(self.ledger.balances(),
                         dict(budget=5000, available=5000, held=0, committed=0))

    def test_crash_after_effect_reconcile_twice(self):
        op = self._interrupt("after_effect")
        self.assertEqual(self.worker.count(), 1)
        for _ in range(2):
            self.assertEqual(self.worker.reconcile(op), "COMMITTED")
        self.assertEqual(self.worker.count(), 1)
        self.assertEqual(self.ledger.balances(),
                         dict(budget=5000, available=4900, held=0, committed=100))


if __name__ == "__main__":
    unittest.main()
