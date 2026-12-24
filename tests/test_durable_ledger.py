"""Real MCP processes, abrupt exits, rollback and shared USD budget invariants."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, ExitStack
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from benchmarks.ledger_clients import client, concurrent, measure, payment, request, restart
from mcp_server import RpcSession, SharedLedger, handle_rpc, verify_action


class DurableLedgerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).absolute()
        self.db = self.home / "결제 원장 #1 %.db"

    def balance(self, path=None):
        path = path or self.db
        self.assertTrue(path.is_file())
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            spent, count = db.execute("SELECT spent, tx_count FROM budget").fetchone()
            return Fraction(spent), count

    def test_stripped_installer_environment_cannot_charge_account_home(self):
        with patch.dict(os.environ, {"LANG": "en_US.UTF-8", "PATH": "/usr/bin:/bin"}, clear=True), \
                patch("mcp_server.Path.home", return_value=self.home):
            session = RpcSession.persistent()
            reply = handle_rpc(request(payment("smoke", 1)), session=session)
            self.assertEqual(reply["error"]["code"], -32603)
            self.assertEqual(handle_rpc({"id": 2, "method": "ping"}, session=session)["result"], {})
        self.assertEqual(list(self.home.iterdir()), [])

    def test_ambiguous_state_configuration_cannot_split_the_budget(self):
        env = {"CHEOKDO_STATE_PATH": str(self.db), "CHEOKDO_STATE_DB": str(self.home / "alternate.db")}
        with patch.dict(os.environ, env):
            reply = handle_rpc(request(payment("ambiguous", 5)))
        self.assertEqual(reply["error"]["code"], -32603)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_exact_remainder_in_compatible_state_and_replay_in_embedded_record(self):
        opts = {"state_path": self.db}
        fields = {"amount_usd": "99.999999999999999999999", "order_id": "first"}
        first = {"envelope": json.dumps(fields), "nonce": "a"}
        self.assertTrue(verify_action("payment", first, **opts).allowed)
        replay = verify_action("payment", dict(first, nonce="b"), **opts)
        self.assertFalse(replay.allowed)
        self.assertIn("replay_detected:order:first", replay.violations)
        self.assertFalse(verify_action("payment", payment("second", "2e-21", nonce="b"), **opts).allowed)
        self.assertTrue(verify_action("payment", payment("second", "1e-21", nonce="b"), **opts).allowed)
        self.assertFalse(verify_action("payment", payment("third", "1e-21"), **opts).allowed)
        from mcp_server import durable_snapshot
        saved = durable_snapshot(self.db)
        self.assertEqual((saved["spent_usd"], saved["tx_count"]), (100, 2))

    def test_configured_path_survives_restart(self):
        payload = payment("same-order", 60, nonce="private-nonce")
        with client(self.db, home=self.home) as (send, _):
            self.assertEqual(measure(send, payload)[0], "allow")
        default = self.db
        self.assertEqual(self.balance(default), (60, 1))
        with client(self.db, home=self.home) as (send, _):
            self.assertEqual(measure(send, payment("same-order", 10, nonce="fresh"))[0], "replay_detected")
            self.assertEqual(measure(send, payment("b", 41))[0], "cumulative_budget_exceeded")
            self.assertEqual(measure(send, payment("b", 40, nonce="fresh"))[0], "allow")
        self.assertEqual(self.balance(default), (100, 2))
        self.assertNotIn(b"private-nonce", default.read_bytes())
        self.assertNotIn(b"same-order", default.read_bytes())

    def test_acknowledged_payment_survives_forced_exit(self):
        rows = restart(self.db, [payment("one", 70, nonce="ref"),
                                 payment("two", 10, idempotency_key=" ref ")])
        self.assertEqual([status for status, _ in rows], ["allow", "replay_detected"])
        with client(self.db) as (send, _):
            self.assertEqual(measure(send, payment("new", 31))[0], "cumulative_budget_exceeded")
            self.assertEqual(measure(send, payment("one", 1))[0], "replay_detected")
            self.assertEqual(measure(send, payment("two", 30))[0], "allow")
        self.assertEqual(self.balance(), (100, 2))

    def test_processes_race_to_initialize_and_claim_the_same_order(self):
        rows = concurrent(self.db, [payment("seat", 12, nonce=str(i)) for i in range(5)])
        self.assertCountEqual([status for status, _ in rows], ["allow"] + ["replay_detected"] * 4)
        self.assertEqual(self.balance(), (12, 1))
        with client(self.db) as (send, _):
            self.assertEqual(measure(send, payment("seat", 12))[0], "replay_detected")

    def test_independent_processes_share_one_budget_and_exact_remainder(self):
        rows = concurrent(self.db, [payment(str(i), 30) for i in range(5)])
        self.assertCountEqual([status for status, _ in rows], ["allow"] * 3 + ["cumulative_budget_exceeded"] * 2)
        self.assertEqual(self.balance(), (90, 3))
        for index, value in enumerate((9.7, 0.1, 0.2)):
            with client(self.db) as (send, _):
                self.assertEqual(measure(send, payment(f"last-{index}", value))[0], "allow")
        self.assertEqual(self.balance(), (100, 6))

    def test_nonfinancial_nonce_and_unkeyed_payment_survive_restarts(self):
        for expected in ("allow", "replay_detected"):
            with client(self.db) as (send, _):
                reply = send(request({"nonce": "report"}, action="read"))
                self.assertEqual(reply["result"]["isError"], expected != "allow")
                self.assertEqual(measure(send, {"amount_usd": 3, "merchant": "shop"})[0], expected)
        self.assertEqual(self.balance(), (3, 1))

    def test_exit_inside_transaction_rolls_back_but_preserves_earlier_commit(self):
        ledger = SharedLedger(self.db)
        self.assertTrue(verify_action("payment", payment("first", 10), ledger=ledger).allowed)
        code = """
import os, sys
from mcp_server import SharedLedger, verify_action
class Crash:
    def append(self, **row):
        os._exit(37)
verify_action('payment', {'order_id': 'retry', 'amount_usd': 20},
              ledger=SharedLedger(sys.argv[1]), audit_ledger=Crash())
"""
        result = subprocess.run([sys.executable, "-c", code, str(self.db)],
                                cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 37, result.stderr)
        with client(self.db) as (send, _):
            self.assertEqual(measure(send, payment("first", 10))[0], "replay_detected")
            self.assertEqual(measure(send, payment("retry", 20))[0], "allow")
        self.assertEqual(self.balance(), (30, 2))

    def test_denied_or_unaudited_decision_does_not_reserve(self):
        args = payment("a", 30, idempotency_key="token", nonce="receipt")
        audit = Mock()
        audit.append.side_effect = OSError("full")
        with patch.dict(os.environ, {"CHEOKDO_STATE_PATH": "", "CHEOKDO_STATE_DB": str(self.db)}):
            denied = handle_rpc(request(dict(args, path="../private")))
            self.assertTrue(denied["result"]["isError"])
            failed = handle_rpc(request(args), audit_ledger=audit)
            self.assertEqual(failed["error"]["code"], -32603)
        self.assertEqual(self.balance(), (0, 0))
        with client(self.db) as (send, _):
            self.assertEqual(measure(send, args)[0], "allow")
        self.assertEqual(self.balance(), (30, 1))

    def test_invalid_or_damaged_ledger_fails_closed(self):
        for content in (b"", b"not a database"):
            self.db.write_bytes(content)
            with client(self.db) as (send, _):
                reply = send(request(payment("a", 1)))
                self.assertEqual(reply["error"]["code"], -32603)
                self.assertNotIn("result", reply)
            self.assertEqual(self.db.read_bytes(), content)
        for invalid in ("", ":memory:", "relative.db", str(self.home)):
            with patch.dict(os.environ, {"CHEOKDO_STATE_PATH": "", "CHEOKDO_STATE_DB": invalid}):
                self.assertEqual(handle_rpc(request(payment("a", 1)))["error"]["code"], -32603)

    def test_busy_writer_cannot_trigger_in_memory_fallback(self):
        with client(self.db) as (send, _):
            self.assertEqual(measure(send, payment("a", 10))[0], "allow")
            with closing(sqlite3.connect(self.db)) as db:
                db.execute("BEGIN IMMEDIATE")
                self.assertEqual(send(request(payment("b", 10), 2))["error"]["code"], -32603)
                db.rollback()
            self.assertFalse(send(request(payment("b", 10), 3))["result"]["isError"])
        self.assertEqual(self.balance(), (20, 2))

    def test_old_rollback_database_preserves_identifiers_and_spend(self):
        # Populate the original v1 format independently of the new initializer.
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("PRAGMA user_version=1")
            db.execute("CREATE TABLE budget(id INTEGER PRIMARY KEY, spent TEXT, tx_count INTEGER)")
            db.execute("INSERT INTO budget VALUES(1, '199/2', 1)")
            db.execute("CREATE TABLE seen(identity BLOB PRIMARY KEY) WITHOUT ROWID")
            db.execute("INSERT INTO seen VALUES(?)", (hashlib.sha256(b"order\0old").digest(),))
        with client(self.db) as (send, _):
            self.assertEqual(measure(send, payment("old", 0.1))[0], "replay_detected")
            self.assertEqual(measure(send, payment("new", 0.51))[0], "cumulative_budget_exceeded")
            self.assertEqual(measure(send, payment("new", 0.50))[0], "allow")
        self.assertEqual(self.balance(), (100, 2))

    def test_four_warm_connections_observe_each_commit_and_crash(self):
        with ExitStack() as stack:
            peers = [stack.enter_context(client(self.db)) for _ in range(4)]
            for i, (send, _) in enumerate(peers):
                self.assertEqual(measure(send, payment(f"prime-{i}", 1))[0], "allow")
            pool = stack.enter_context(ThreadPoolExecutor(4))

            def race(payloads):
                gate = threading.Barrier(4, timeout=10)
                futures = [pool.submit(measure, send, p, gate) for (send, _), p in zip(peers, payloads)]
                return [f.result()[0] for f in futures]

            winners = race([payment("seat", 16, nonce=f"try-{i}") for i in range(4)])
            self.assertCountEqual(winners, ["allow"] + ["replay_detected"] * 3)
            statuses = race([payment(f"order-{i}", 30) for i in range(4)])
            self.assertCountEqual(statuses, ["allow"] * 2 + ["cumulative_budget_exceeded"] * 2)
            winner = statuses.index("allow")
            peer = peers[winner][1]
            peer.kill()
            peer.wait(timeout=10)
            send = peers[(winner + 1) % 4][0]
            self.assertEqual(measure(send, payment(f"order-{winner}", 1))[0], "replay_detected")
            self.assertEqual(measure(send, payment("last", 21))[0], "cumulative_budget_exceeded")
            self.assertEqual(measure(send, payment("last", 20))[0], "allow")
        self.assertEqual(self.balance(), (100, 8))

    def test_stdio_connection_is_lazy_durable_reused_and_closed(self):
        ledger = SharedLedger(self.db)
        with patch.object(ledger, "_open", wraps=ledger._open) as connect, ledger.stdio_session():
            self.assertTrue(verify_action("read", {}, ledger=ledger).allowed)
            self.assertFalse(self.db.exists())
            for name in ("first", "second"):
                self.assertTrue(verify_action("payment", payment(name, 10), ledger=ledger).allowed)
                db = ledger._db
                self.assertFalse(db.in_transaction)
                self.assertEqual(db.execute("PRAGMA synchronous").fetchone(), (3,))
                self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("delete",))
            connect.assert_called_once_with()
        with self.assertRaises(sqlite3.ProgrammingError):
            db.execute("SELECT 1")
        self.assertEqual(self.balance(), (20, 2))

    def test_commit_failure_discards_connection_and_never_acknowledges(self):
        ledger = SharedLedger(self.db)
        session = RpcSession(ledger=ledger, replay_guard=None)
        msg = request(payment("retry", 50, nonce="same"))

        def deny_commit(op, statement, *_):
            if op == sqlite3.SQLITE_TRANSACTION and statement == "COMMIT":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        with ledger.stdio_session():
            self.assertTrue(verify_action("payment", payment("first", 25), ledger=ledger).allowed)
            ledger._db.set_authorizer(deny_commit)
            failed = handle_rpc(msg, session=session)
            self.assertEqual(failed["error"]["code"], -32603)
            self.assertNotIn("result", failed)
            self.assertIsNone(ledger._db)
            self.assertEqual(self.balance(), (25, 1))
            self.assertFalse(handle_rpc(msg, session=session)["result"]["isError"])
            self.assertTrue(handle_rpc(msg, session=session)["result"]["isError"])
        self.assertEqual(self.balance(), (75, 2))

    def test_writer_queue_timeout_never_bypasses_sqlite(self):
        msg = request(payment("pending", 10))
        failure = (patch("mcp_server._kernel.WaitForSingleObject", return_value=258)  # WAIT_TIMEOUT
                   if os.name == "nt" else
                   patch("mcp_server._writer_turn", side_effect=OSError("writer unavailable")))
        with patch.dict(os.environ, {"CHEOKDO_STATE_PATH": "", "CHEOKDO_STATE_DB": str(self.db)}):
            with failure:
                response = handle_rpc(msg)
            self.assertEqual(response["error"]["code"], -32603)
            self.assertNotIn("result", response)
            self.assertFalse(self.db.exists())
            self.assertFalse(handle_rpc(msg)["result"]["isError"])
        self.assertEqual(self.balance(), (10, 1))

    def test_failed_schema_sync_never_publishes_a_database(self):
        failure = (patch("mcp_server.os.fsync", side_effect=OSError("disk error"))
                   if hasattr(sqlite3.Connection, "serialize") else
                   patch("mcp_server.sqlite3.connect", side_effect=sqlite3.OperationalError("disk error")))
        with patch.dict(os.environ, {"CHEOKDO_STATE_PATH": "", "CHEOKDO_STATE_DB": str(self.db)}), failure:
            reply = handle_rpc(request(payment("a", 10)))
        self.assertEqual(reply["error"]["code"], -32603)
        self.assertFalse(self.db.exists())
        self.assertEqual(list(self.home.iterdir()), [])

    def test_sqlite_without_serialize_still_builds_the_same_schema(self):
        with patch("mcp_server.sqlite3.Connection", object):
            self.assertTrue(verify_action("payment", payment("first", 80),
                                          ledger=SharedLedger(self.db)).allowed)
        with client(self.db) as (send, _):
            self.assertEqual(measure(send, payment("first", 10))[0], "replay_detected")
            self.assertEqual(measure(send, payment("next", 21))[0], "cumulative_budget_exceeded")
        self.assertEqual(self.balance(), (80, 1))


if __name__ == "__main__":
    unittest.main()
