"""Process-level integration of the gateway, broker-independent ledger and worker."""
import concurrent.futures
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from nomos_v2.admin import init_demo
from nomos_v2.ledger import transaction

ROOT = Path(__file__).resolve().parents[1]


class Processes(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.ledger = init_demo(self.root)

    def command(self, module, *args, stdin=None):
        return subprocess.run([sys.executable, "-m", "nomos_v2." + module, *args],
                              input=stdin, cwd=ROOT, timeout=25, text=True,
                              capture_output=True)

    def submit(self, order_id):
        frames = [
            {"jsonrpc": "2.0", "method": "initialize", "id": 0, "params": {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "nomos-test", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "method": "tools/call", "id": 1, "params": {
                "name": "nomos_reserve_dispatch", "arguments": {"order_id": order_id}}}]
        r = self.command("gateway", "--principal", "agent-a",
                         "--db", self.root / "ledger.db",
                         "--signing-key", self.root / "issuer.key",
                         stdin="".join(json.dumps(x) + "\n" for x in frames))
        self.assertEqual(r.returncode, 0, r.stderr)
        result = json.loads(r.stdout.splitlines()[-1])["result"]
        return json.loads(result["content"][0]["text"])

    def work(self, op_id):
        return self.command("worker", "run", op_id, "--db", self.root / "ledger.db",
                            "--issuer-public", self.root / "issuer.pub",
                            "--provider-key", self.root / "provider.key",
                            "--sink", self.root / "dispatch.db")

    def test_independent_processes_cannot_double_charge(self):
        start = threading.Barrier(8, timeout=10)

        def submit(i):
            start.wait()
            return self.submit("job-a" if i % 2 else "job-c")

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            results = list(pool.map(submit, range(8)))
            self.assertEqual(results.count({"error": "denied"}), 4)
            ids = {r["operation_id"] for r in results if "operation_id" in r}
            self.assertEqual(len(ids), 1)
            op = ids.pop()

            def send(i):
                start.wait()
                return self.work(op)

            workers = list(pool.map(send, range(8)))
        self.assertEqual(sum(w.returncode == 0 and w.stdout.strip() == "COMMITTED"
                             for w in workers), 1)
        self.assertEqual(sum(w.returncode == 2 and "claim rejected" in w.stderr
                             for w in workers), 7)
        with transaction(self.root / "dispatch.db", False) as db:
            ticket, = db.execute("SELECT * FROM tickets").fetchall()
            grant = json.loads(ticket["envelope"])
            self.assertEqual(grant["operation_id"], op)
            self.assertEqual(grant["amount"], {"job-a": 550000, "job-c": 450000}[grant["order_id"]])
        status = self.command("admin", "inspect", self.root)
        summary = json.loads(status.stdout)
        self.assertEqual(summary["balances"]["held"], 0)
        self.assertEqual(summary["balances"]["committed"], grant["amount"])
        self.assertEqual(summary["operations"][0]["state"], "COMMITTED")
        self.assertEqual(self.submit(grant["order_id"])["operation_id"], op)


if __name__ == "__main__":
    unittest.main()
