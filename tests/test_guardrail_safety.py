"""Offline regression checks for advisory decisions and the stdio boundary."""
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
import json
from pathlib import Path
import socket
import subprocess
import sys
from threading import Barrier
import unittest
from unittest.mock import patch

from mcp_server import (
    BudgetLedger, MAX_FRAME, ReplayGuard, handle_rpc, serve, verify_action,
    verify_certificate_integrity,
)


def request(**options):
    args = dict(action_type="payment", payload={"amount": 1})
    args.update(options)
    params = dict(name="cheokdo_verify_action", arguments=args)
    return dict(jsonrpc="2.0", id=1, method="tools/call", params=params)


class Decisions(unittest.TestCase):
    def test_unambiguous_amount_and_normalized_names(self):
        self.assertFalse(verify_action("ＰＡＹ", {"Unit": 1}).allowed)
        self.assertFalse(verify_action("pay", {"amount": 1, "currency": "EUR"}).allowed)
        self.assertTrue(verify_action("pay", {"amount": 1, "currency": "usd"}).allowed)
        for name in ("Amount_USD", "Ｃｏｓｔ　ＵＳＤ", "total-USD", "PriceUsd"):
            with self.subTest(name=name):
                self.assertFalse(verify_action("custom", {name: 101}).allowed)
                payload = {name: "99.999999"}
                cert = verify_action("payment", payload)
                self.assertTrue(cert.allowed)
                self.assertTrue(verify_certificate_integrity(cert.to_dict(), payload))
        for payload in ({"amount": 1, "AMOUNT": 1}, {"amount": 1, "total": 2},
                        {"details": [{"price": 1}]}, {"amount": True}, {"amount": None}):
            self.assertFalse(verify_action("custom", payload).allowed)

    def test_exact_threshold_and_unrepresentable_amounts(self):
        ledger = BudgetLedger(0.3)
        for amount in (0.1, "0.200000"):
            self.assertTrue(verify_action("order", {"amount": amount}, ledger=ledger).allowed)
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (0.3, 2))
        for amount in (0.000001, 0.0000001, "1e-999999", "100.000000000000001", "1_0", -0.1,
                       True, None, [], {}, float("inf"), float("nan"), "1e999999"):
            with self.subTest(amount=amount):
                self.assertFalse(verify_action("pay", {"amount": amount}, ledger=ledger).allowed)
                self.assertIsNotNone(ledger.check_and_record(amount))
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (0.3, 2))
        self.assertFalse(verify_action("pay", {"amount": "100.000000000000001"}).allowed)
        self.assertTrue(verify_action("pay", {"amount": 0}, max_spend_usd=0).allowed)

    def test_bad_limit_cannot_debit(self):
        ledger = BudgetLedger()
        for limit in (False, None, "", "1e-7", float("inf"), float("nan"), -1, {}, []):
            with self.subTest(limit=limit):
                self.assertRaises(ValueError, BudgetLedger, limit)
                self.assertFalse(verify_action("pay", {"amount": 1}, max_spend_usd=limit,
                                               ledger=ledger).allowed)
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (0, 0))

    def test_reject_does_not_consume_nonce_or_spending_capacity(self):
        ledger, guard = BudgetLedger(2), ReplayGuard()

        def check(**data):
            return verify_action("payment", data, replay_guard=guard, ledger=ledger)

        self.assertFalse(check(nonce="a", amount=1, path=None).allowed)
        self.assertFalse(check(nonce="a", amount=3).allowed)
        self.assertFalse(check(nonce="a", amount=1, idempotency_key="b").allowed)
        self.assertFalse(check(nonce=[], amount=1).allowed)
        self.assertFalse(check(amount=1).allowed)
        self.assertTrue(check(nonce="a", amount=1).allowed)
        self.assertFalse(check(idempotency_key=" a ", amount=1).allowed)
        self.assertTrue(check(nonce="b", amount=1).allowed)
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (2, 2))

    def test_concurrent_duplicate_and_competing_charges(self):
        ledger, guard = BudgetLedger(1), ReplayGuard()
        gate = Barrier(32, timeout=10)

        def run(key):
            gate.wait()
            return verify_action("pay", dict(nonce=key, amount=0.1),
                                 ledger=ledger, replay_guard=guard).allowed

        with ThreadPoolExecutor(32) as pool:
            self.assertEqual(sum(pool.map(run, ["shared"] * 32)), 1)
            self.assertEqual(sum(pool.map(run, range(32))), 9)
        self.assertEqual((ledger.tx_count, ledger.spent_usd), (10, 1))

    def test_path_is_confined_by_components(self):
        for path, want in (("/cases", True), ("/cases/box", True), ("/cases.a", False),
                           ("/cases-old/box", False), ("/cases/..", False), ("", False),
                           ("/cases\x00", False), ("cases/box", False)):
            with self.subTest(path=path):
                result = verify_action("read", {"Path": path}, allowed_paths=["/cases"])
                self.assertIs(result.allowed, want)
        self.assertFalse(verify_action("read", {"path": "/x"}, allowed_paths=[]).allowed)
        self.assertFalse(verify_action("read", {"path": "/x"}, allowed_paths="/cases").allowed)

    def test_dns_opt_in_rejects_unknown_results_offline(self):
        with patch("socket.getaddrinfo", side_effect=socket.gaierror):
            payload = dict(url="https://fixture.invalid/data")
            self.assertTrue(verify_action("fetch", payload).allowed)
            self.assertFalse(verify_action("fetch", payload, resolve_dns=True).allowed)
        for value in ("https://", None, 42, "https://fixture.invalid:invalid/"):
            self.assertFalse(verify_action("fetch", dict(url=value)).allowed)


class Wire(unittest.TestCase):
    def test_only_single_advisory_tool_is_advertised(self):
        reply = handle_rpc(dict(jsonrpc="2.0", id=1, method="tools/list"))
        tools = reply["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["cheokdo_verify_action"])
        self.assertEqual(tools[0]["inputSchema"]["properties"]["max_spend_usd"]["maximum"], 100)

    def test_bounded_limits_and_parameter_shape(self):
        for limit in (None, True, "10", 101, -1, float("inf"), float("nan")):
            self.assertEqual(handle_rpc(request(max_spend_usd=limit))["error"]["code"], -32602)
        self.assertTrue(handle_rpc(request(max_spend_usd=0))["result"]["isError"])
        self.assertFalse(handle_rpc(request(max_spend_usd=1))["result"]["isError"])
        for invalid in (request(payload=[]), request(action_type=""), request(extra=True),
                        dict(request(), params=None), dict(request(), params={"arguments": []})):
            self.assertEqual(handle_rpc(invalid)["error"]["code"], -32602)
        for invalid in (None, [], dict(request(), id=False), dict(request(), jsonrpc="1.0")):
            self.assertEqual(handle_rpc(invalid)["error"]["code"], -32600)
        message = request()
        del message["id"]
        self.assertIsNone(handle_rpc(message))

    def test_bad_frames_do_not_kill_stdio_or_echo_inputs(self):
        call = json.dumps(request()).encode()
        frames = [b"\xff", b"{", b'{"sample":"\\ud800"}', b'{"private_label":0,"private_label":1}',
                  call.replace(b'"amount": 1', b'"amount": 1, "amount": 2'),
                  call.replace(b'"amount": 1', b'"amount": 100.0000000000000001'),
                  call.replace(b'"amount": 1', b'"amount": NaN'), b"[" * 2000 + b"]" * 2000,
                  b" " * (MAX_FRAME * 2) + call]
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(Path(__file__).resolve().parents[1] / "mcp_server.py")],
            input=b"\n".join([*frames, call]) + b"\n", capture_output=True, check=True, timeout=10)
        self.assertFalse(result.stderr)
        self.assertNotIn(b"private_label", result.stdout)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(rows), len(frames) + 1)
        for row in rows[:-1]:
            self.assertIsNone(row["id"])
            self.assertIn(row["error"]["code"], (-32600, -32700))
        self.assertFalse(rows[-1]["result"]["isError"])

    def test_exact_frame_limit_and_unterminated_line(self):
        call = json.dumps(request()).encode()
        source = BytesIO(call.ljust(MAX_FRAME - 1) + b"\n" + call)
        sink = BytesIO()
        serve(source, sink, handle_rpc)
        first, last = map(json.loads, sink.getvalue().splitlines())
        self.assertFalse(first["result"]["isError"])
        self.assertEqual(last["error"]["code"], -32600)


if __name__ == "__main__":
    unittest.main()
