"""Regression tests for the v1 transport and embedded in-memory sessions."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock

import mcp_server as server


def call(rid, payload, **options):
    args = {"action_type": "payment", "payload": payload, **options}
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": "cheokdo_verify_action", "arguments": args}}


def wire(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def decision(reply):
    cert = json.loads(reply["result"]["content"][0]["text"])
    if reply["result"]["isError"] == cert["allowed"]:
        raise AssertionError("inconsistent certificate and tool status")
    return cert


def serve(*frames):
    # Exercise the isolated single-file deployment with real binary pipes.
    path = Path(__file__).resolve().parents[1] / "mcp_server.py"
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CHEOKDO_LEDGER_PATH="", CHEOKDO_STATE_PATH="", CHEOKDO_STATE_DB=str(Path(tmp).absolute() / "test.db"))
        proc = subprocess.run([sys.executable, "-I", "-B", str(path)],
                              input=b"\n".join(frames) + b"\n", capture_output=True,
                              env=env, timeout=15, check=True)
    if proc.stderr:
        raise AssertionError(proc.stderr)
    return [json.loads(line) for line in proc.stdout.splitlines()]


class RpcBoundaryTests(unittest.TestCase):
    def test_reject_bad_frames_and_serve_following_requests(self):
        malformed = [
            (b'{"jsonrpc":', -32700), (b'"\xff"', -32700),
            (br'{"id":"\ud800","jsonrpc":"2.0","method":"ping"}', -32700),
            (b'null', -32600), (b'[]', -32600), (b'"text"', -32600),
            (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}', -32602),
            (b'{"jsonrpc":"2.0","id":2,"method":"ping","method":"tools/list"}', -32600),
            (wire(call(3, {"amount": 1})).replace(b'"amount":1', b'"amount":1,"amount":2'), -32600),
        ]
        frames = []
        for i, (bad, _) in enumerate(malformed):
            frames.extend([bad, wire({"jsonrpc": "2.0", "id": f"ok-{i}", "method": "ping"})])
        rows = serve(*frames)
        self.assertEqual(len(rows), len(frames))
        for i, (_, code) in enumerate(malformed):
            self.assertEqual(rows[2*i]["error"]["code"], code)
            self.assertNotIn("result", rows[2*i])
            self.assertEqual(rows[2*i+1], {"jsonrpc": "2.0", "id": f"ok-{i}", "result": {}})

    def test_limit_in_utf8_bytes_and_drain_entire_frame(self):
        base = wire(call("size", {"text": "한글"}, action_type="summarize"))
        exact = base + b" " * (65536 - len(base))
        ping = wire({"jsonrpc": "2.0", "id": 42, "method": "ping"})
        huge = b" " * ((65536 + 2) * 4) + ping
        good, one_over, too_large, final = serve(exact + b"\r", exact + b" ", huge, ping)
        self.assertTrue(decision(good)["allowed"])
        for row in (one_over, too_large):
            self.assertEqual(row["error"]["code"], -32600)
        self.assertEqual(final["id"], 42)
        self.assertEqual(final["result"], {})

    def test_depth_counts_real_containers_and_ignores_escaped_text(self):
        # The request, params, arguments and payload contribute four levels.
        value = 'quoted " text ' + "\\\\" + "[{" * 100
        for _ in range(60):
            value = [value]
        exact = call(1, {"item": value}, action_type="read")
        deep = call(2, {"item": [value]}, action_type="read")
        huge = b"[" * 30000 + b"0" + b"]" * 30000
        good, over, extreme, again = serve(wire(exact), wire(deep), huge, wire(dict(exact, id=3)))
        self.assertTrue(decision(good)["allowed"])
        self.assertTrue(decision(again)["allowed"])
        self.assertEqual([r["error"]["code"] for r in (over, extreme)], [-32602, -32600])
        self.assertIn("error", server.handle_rpc(deep))

    def test_invalid_envelopes_arguments_and_limits_never_consume_state(self):
        session = server.RpcSession()
        valid = call(5, {"order_id": "one", "amount": 2})
        params = valid["params"]
        bad = [None, [], {}, dict(valid, jsonrpc="1.0"), dict(valid, method=None),
               {k: v for k, v in valid.items() if k != "jsonrpc"}]
        bad.extend(dict(valid, id=rid) for rid in (None, True, 2.5, [], {}))
        bad.extend(dict(valid, params=p) for p in (None, [], "invalid"))
        bad.extend(dict(valid, params=dict(params, arguments=a)) for a in (
            None, [], "{}", {}, {"payload": {}}, {"action_type": "read"},
            {"action_type": None, "payload": {}}, {"action_type": "  ", "payload": {}},
            {"action_type": "pay", "payload": {"amount": 2}, "ignore_budget": True},
        ))
        bad.extend(call(5, {"amount": 2}, max_spend_usd=v) for v in (
            None, True, -1, 101, "NaN", "100", float("nan"), float("inf"), 10**600,
        ))
        for request in bad:
            with self.subTest(request=request):
                result = server.handle_rpc(request, session=session)
                self.assertIn(result["error"]["code"], (-32600, -32602))
                self.assertNotIn("result", result)
        self.assertEqual(session.ledger.tx_count, 0)
        self.assertTrue(decision(server.handle_rpc(valid, session=session))["allowed"])

    def test_stdio_session_survives_init_errors_and_ignores_notifications(self):
        first = call(1, {"order_id": "a", "amount": 60, "nonce": "n"})
        notification = {k: v for k, v in first.items() if k != "id"}
        rows = serve(
            wire(notification), wire(first),
            wire({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            wire({"jsonrpc": "2.0", "method": "initialize", "id": 2}), b'{"method":',
            wire(call(3, {"order_id": "a", "amount": 15, "nonce": "new"})),
            wire(call(4, {"order_id": "b", "amount": 41})),
            wire(call(5, {"order_id": "b", "amount": 40})),
        )
        self.assertEqual([r["id"] for r in rows], [1, 2, None, 3, 4, 5])
        self.assertTrue(decision(rows[0])["allowed"])
        self.assertIn("replay_detected", decision(rows[3])["violations"])
        self.assertIn("cumulative_budget_exceeded", decision(rows[4])["violations"][0])
        self.assertTrue(decision(rows[5])["allowed"])
        # serve() gives this independent test a different temporary ledger.
        self.assertTrue(decision(serve(wire(first))[0])["allowed"])


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.session = server.RpcSession()

    def submit(self, payload, **kwargs):
        return server.verify_action("payment", payload, ledger=self.session.ledger,
                                    replay_guard=self.session.replay_guard, **kwargs)

    def test_independent_identities_and_no_partial_reservations(self):
        first = {"amount": 12, "nonce": "n", "idempotency_key": "k", "order_id": 0}
        self.assertTrue(self.submit(first).allowed)
        for replay in ({"order_id": " 0 ", "nonce": "fresh"}, {"idempotency_key": "n"},
                       {"nonce": " k "}, {"idempotency_key": "other", "nonce": "n"}):
            self.assertIn("replay_detected", self.submit({"amount": 4, **replay}).violations)
        for invalid in (" ", None, True, [], {}):
            self.assertFalse(self.submit({"amount": 2, "order_id": invalid}).allowed)
        self.assertTrue(self.submit({"amount": 12, "order_id": "n", "nonce": "fresh",
                                     "idempotency_key": "other"}).allowed)
        self.assertEqual((self.session.ledger.tx_count, self.session.ledger.spent_usd), (2, 24))

    def test_exact_unidentified_retry_and_distinct_orders(self):
        self.assertTrue(self.submit({"merchant": "A", "amount": 3}).allowed)
        self.assertFalse(self.submit({"amount": 3, "merchant": "A"}).allowed)
        for order in ("a", "b"):
            self.assertTrue(self.submit({"amount": 3, "order_id": order}).allowed)
            self.assertFalse(self.submit({"amount": 4, "order_id": order}).allowed)

    def test_failed_audit_or_tighter_limit_allows_a_valid_retry(self):
        payload = {"amount": 12, "order_id": "order", "nonce": "receipt"}
        session = self.session
        audit = Mock()
        audit.append.side_effect = OSError("audit unavailable")
        self.assertEqual(server.handle_rpc(call(1, payload), session=session,
                                           audit_ledger=audit)["error"]["code"], -32603)
        low = server.handle_rpc(call(2, payload, max_spend_usd=10), session=session)
        self.assertFalse(decision(low)["allowed"])
        self.assertEqual(session.ledger.tx_count, 0)
        self.assertTrue(decision(server.handle_rpc(call(3, payload), session=session))["allowed"])
        self.assertFalse(decision(server.handle_rpc(call(4, payload), session=session))["allowed"])
        self.assertEqual(session.ledger.spent_usd, 12)

    def test_parallel_rotated_keys_and_competing_orders(self):
        workers = 12
        gate = threading.Barrier(workers, timeout=10)

        def attempt(i):
            order = str(i % 5)
            request = call(i, {"order_id": order, "amount": 30, "nonce": f"retry-{i}"})
            gate.wait()
            return order, decision(server.handle_rpc(request, session=self.session))["allowed"]

        with ThreadPoolExecutor(workers) as pool:
            approved = [order for order, ok in pool.map(attempt, range(workers)) if ok]
        self.assertEqual(len(approved), 3)
        self.assertEqual(len(set(approved)), 3)
        self.assertEqual((self.session.ledger.tx_count, self.session.ledger.spent_usd), (3, 90))

    def test_decimal_boundary_and_invalid_direct_charges(self):
        budget = server.BudgetLedger(0.30)
        for invalid in (True, -1, None, "10", 10**600, float("nan"), float("inf")):
            self.assertIsNotNone(budget.check_and_record(invalid))
            self.assertFalse(self.submit({"amount": 1}, max_spend_usd=invalid).allowed)
        self.assertIsNone(budget.check_and_record(0.1))
        self.assertIsNone(budget.check_and_record(0.2))
        self.assertIsNotNone(budget.check_and_record(1e-30))
        self.assertIsNotNone(budget.check_and_record(0.01))
        self.assertEqual((budget.tx_count, budget.spent_usd), (2, 0.3))


if __name__ == "__main__":
    unittest.main()
