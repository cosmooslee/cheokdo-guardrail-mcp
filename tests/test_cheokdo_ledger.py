"""Exercise the public writer, the independent verifier and the stdio boundary."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cheokdo_ledger import AuditLedger, LedgerError, verify_ledger
from mcp_server import BudgetLedger, ReplayGuard, verify_action, verify_certificate_integrity

ROOT = Path(__file__).resolve().parents[1]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "audit.jsonl"
        self.log = AuditLedger(self.path)

    def write(self, n=3):
        for i in range(n):
            verify_action("read", {"item": i}, audit_ledger=self.log)
        return self.path.read_bytes().splitlines(keepends=True)

    def assert_broken(self, sequence):
        result = verify_ledger(self.path)
        self.assertFalse(result["ok"])
        self.assertEqual(result["broken_seq"], sequence)
        self.assertEqual(result["count"], sequence - 1)
        self.assertTrue(result["error"])

    def test_canonical_format_and_chain_across_reopen(self):
        payload = {"text": "한글", "b": 2, "a": 1}
        cert = verify_action("read", payload, audit_ledger=self.log)
        first = self.path.read_bytes()
        verify_action("read", dict(reversed(list(payload.items()))), audit_ledger=AuditLedger(self.path))
        self.assertTrue(self.path.read_bytes().startswith(first))
        previous = "0" * 64
        for i, line in enumerate(self.path.read_bytes().splitlines(keepends=True), 1):
            row = json.loads(line)
            self.assertEqual(set(row), {"seq", "ts_utc", "prev_hash", "policy_version", "action_sha256",
                                        "decision", "reason_code", "risk_score", "latency_us", "entry_hash"})
            self.assertEqual(canonical(row) + b"\n", line)
            self.assertEqual(row["seq"], i)
            self.assertEqual(row["prev_hash"], previous)
            self.assertEqual(row["policy_version"], cert.policy_version)
            self.assertEqual(row["action_sha256"], digest({"action_type": "read", "payload": payload}))
            previous = row.pop("entry_hash")
            self.assertEqual(previous, digest(row))
        self.assertEqual(verify_ledger(self.path), dict(ok=True, count=2, broken_seq=None, error=None))

    def test_single_byte_flip(self):
        lines = self.write()
        lines[1] = lines[1].replace(b'"risk_score":0', b'"risk_score":1')
        self.path.write_bytes(b"".join(lines))
        self.assert_broken(2)

    def test_deleted_middle_line(self):
        a, _, c = self.write()
        self.path.write_bytes(a + c)
        self.assert_broken(2)

    def test_swapped_lines(self):
        a, b, c = self.write()
        self.path.write_bytes(a + c + b)
        self.assert_broken(2)

    def test_forged_entry_hash(self):
        a, b, c = self.write()
        forged = dict(json.loads(b), entry_hash="a" * 64)
        self.path.write_bytes(a + canonical(forged) + b"\n" + c)
        self.assert_broken(2)

    def test_rehashed_row_still_breaks_next_link(self):
        a, b, c = self.write()
        row = json.loads(b)
        del row["entry_hash"]
        row["reason_code"] = "changed"
        row["entry_hash"] = digest(row)
        self.path.write_bytes(a + canonical(row) + b"\n" + c)
        self.assert_broken(3)

    def test_rehashed_final_record_disagrees_with_checkpoint(self):
        a, b, c = self.write()
        row = dict(json.loads(c), reason_code="no")
        del row["entry_hash"]
        row["entry_hash"] = digest(row)
        self.path.write_bytes(a + b + canonical(row) + b"\n")
        self.assert_broken(3)

    def test_whole_record_truncation_cannot_be_resealed_by_writer(self):
        a, b, _ = self.write()
        self.path.write_bytes(a + b)
        self.assert_broken(3)
        with self.assertRaises(LedgerError):
            self.write(1)
        self.assertEqual(self.path.read_bytes(), a + b)

    def test_trusted_checkpoint_detects_rollback_of_both_files(self):
        self.write(2)
        prefix, old_head = self.path.read_bytes(), self.log.head.read_bytes()
        self.write(1)
        trusted = self.path.with_name("archived.head")
        trusted.write_bytes(self.log.head.read_bytes())
        self.assertTrue(verify_ledger(self.path, checkpoint=trusted)["ok"])
        self.path.write_bytes(prefix)
        self.log.head.write_bytes(old_head)
        self.assertTrue(verify_ledger(self.path)["ok"])
        result = verify_ledger(self.path, checkpoint=trusted)
        self.assertFalse(result["ok"])
        self.assertEqual((result["count"], result["broken_seq"]), (2, 3))
        self.assertIn("trusted snapshot", result["error"])
        cli = subprocess.run([sys.executable, "-m", "cheokdo_ledger", "verify",
                              str(self.path), "--checkpoint", str(trusted)],
                             cwd=ROOT, capture_output=True, timeout=15)
        self.assertEqual(cli.returncode, 2, cli.stderr)
        self.assertEqual(json.loads(cli.stdout), result)
        self.assertEqual(self.log.head.read_bytes(), old_head)

    def test_trusted_checkpoint_is_additional_and_snapshot_specific(self):
        self.write(1)
        trusted = self.path.with_name("archived.head")
        self.assertFalse(verify_ledger(self.path, checkpoint=trusted)["ok"])
        trusted.write_bytes(self.log.head.read_bytes())
        self.write(1)
        self.assertFalse(verify_ledger(self.path, checkpoint=trusted)["ok"])
        trusted.write_bytes(self.log.head.read_bytes())
        self.log.head.unlink()
        self.assertFalse(verify_ledger(self.path, checkpoint=trusted)["ok"])

    def test_partial_tail_and_missing_final_newline(self):
        data = b"".join(self.write())
        for cut in (1, 12):
            self.path.write_bytes(data[:-cut])
            self.assert_broken(3)

    def test_empty_and_missing_log_fail_without_reinitializing(self):
        self.assert_broken(1)
        self.assertFalse(self.path.exists())
        self.write()
        self.path.write_bytes(b"")
        self.assert_broken(1)
        with self.assertRaises(LedgerError):
            self.write(1)

    def test_missing_or_corrupt_checkpoint_fails_closed(self):
        self.write()
        self.log.head.write_bytes(b"{}\n")
        self.assertFalse(verify_ledger(self.path)["ok"])
        self.log.head.unlink()
        self.assertFalse(verify_ledger(self.path)["ok"])
        with self.assertRaises(LedgerError):
            self.write(1)
        self.assertFalse(self.log.head.exists())

    def test_writer_refuses_a_second_name_for_the_same_log(self):
        original = b"".join(self.write())
        alias = self.path.with_name("alias.jsonl")
        os.link(self.path, alias)
        with self.assertRaises(LedgerError):
            self.write(1)
        self.assertEqual(alias.read_bytes(), original)

    def test_invalid_json_types_and_noncanonical_encoding(self):
        line, = self.write(1)
        for invalid in (b"null\n", b"\xff\n", b"\n", line + b"\n", b" " + line,
                        b'{"seq":1,' + line[1:], b"[" * 3000 + b"\n", b"a" * 5000):
            with self.subTest(prefix=invalid[:16]):
                self.path.write_bytes(invalid)
                self.assertFalse(verify_ledger(self.path)["ok"])

    def test_invalid_numeric_fields_even_if_rehashed(self):
        line, = self.write(1)
        for value in (True, None, float("nan"), float("inf"), -1):
            row = dict(json.loads(line), latency_us=value)
            del row["entry_hash"]
            row["entry_hash"] = digest(row)
            self.path.write_bytes(canonical(row) + b"\n")
            self.assert_broken(1)

    def test_null_and_nan_payloads_are_denied_and_audited_as_strict_json(self):
        for payload in (None, {"amount_usd": float("nan")}, {"nested": [float("inf")]}):
            cert = verify_action("read", payload, audit_ledger=self.log)
            self.assertFalse(cert.allowed)
            self.assertTrue(verify_certificate_integrity(cert.to_dict(), payload))
        rows = [json.loads(line, parse_constant=self.fail) for line in self.path.read_bytes().splitlines()]
        self.assertEqual([row["decision"] for row in rows], ["deny"] * 3)
        self.assertTrue(verify_ledger(self.path)["ok"])

    def test_concurrent_threads_share_reservations(self):
        budget, replay = BudgetLedger(100), ReplayGuard()

        def submit(_):
            return verify_action("payment", {"amount": 10, "nonce": "private-nonce"},
                                 ledger=budget, replay_guard=replay, audit_ledger=self.log).allowed

        with ThreadPoolExecutor(6) as pool:
            self.assertEqual(sum(pool.map(submit, range(12))), 1)
        self.assertEqual((budget.tx_count, budget.spent_usd), (1, 10))
        self.assertNotIn(b"private-nonce", self.path.read_bytes())
        self.assertEqual(verify_ledger(self.path)["count"], 12)
        self.assertTrue(verify_ledger(self.path)["ok"])

    def test_concurrent_process_appends(self):
        code = """
import sys
from cheokdo_ledger import AuditLedger
from mcp_server import verify_action
log = AuditLedger(sys.argv[1])
for i in range(8):
    verify_action("read", {"writer": sys.argv[2], "i": i}, audit_ledger=log)
"""

        def run(i):
            subprocess.run([sys.executable, "-c", code, str(self.path), str(i)],
                           cwd=ROOT, check=True, timeout=30)

        with ThreadPoolExecutor(3) as pool:
            list(pool.map(run, range(3)))
        self.assertEqual(verify_ledger(self.path), dict(ok=True, count=24, broken_seq=None, error=None))
        self.assertEqual(len({json.loads(line)["action_sha256"]
                              for line in self.path.read_bytes().splitlines()}), 24)

    def test_denials_reserve_neither_budget_nor_nonce(self):
        budget = BudgetLedger(10)
        guards = dict(ledger=budget, replay_guard=ReplayGuard(), audit_ledger=self.log)
        payload = {"amount": 5, "nonce": "same"}
        for bad in (dict(payload, path="../secret"), dict(payload, amount=11)):
            self.assertFalse(verify_action("payment", bad, **guards).allowed)
        self.assertEqual((budget.spent_usd, budget.tx_count), (0, 0))
        self.assertTrue(verify_action("payment", payload, **guards).allowed)
        self.assertFalse(verify_action("payment", payload, **guards).allowed)
        self.assertEqual((budget.spent_usd, budget.tx_count), (5, 1))
        reasons = [json.loads(line)["reason_code"] for line in self.path.read_bytes().splitlines()]
        self.assertEqual(reasons, ["path_traversal", "cumulative_budget_exceeded", "ok", "replay_detected"])

    def test_interrupted_checkpoint_update_never_commits_reservations(self):
        budget, replay = BudgetLedger(), ReplayGuard()
        payload = {"amount": 5, "nonce": "retry"}
        self.write(1)
        with patch("cheokdo_ledger.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                verify_action("payment", payload, ledger=budget, replay_guard=replay, audit_ledger=self.log)
        self.assertFalse(verify_ledger(self.path)["ok"])
        self.assertEqual(budget.tx_count, 0)
        fresh = AuditLedger(self.path.with_name("replacement.jsonl"))
        self.assertTrue(verify_action("payment", payload, ledger=budget,
                                      replay_guard=replay, audit_ledger=fresh).allowed)

    def test_cli_exit_codes_and_machine_readable_output(self):
        self.write()
        for expected in (0, 2):
            result = subprocess.run([sys.executable, "-m", "cheokdo_ledger", "verify", str(self.path)],
                                    cwd=ROOT, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertEqual(json.loads(result.stdout), verify_ledger(self.path))
            self.assertFalse(result.stderr)
            self.path.write_bytes(self.path.read_bytes()[:-1])

    def test_stdio_malformed_payloads_do_not_break_next_request(self):
        args = [{"payload": None}, {"payload": {"amount": float("nan")}},
                {"max_spend_usd": None}, {"max_spend_usd": "NaN"}, {"payload": {"amount": 1}}]
        frames = [dict(jsonrpc="2.0", method="tools/call", id=i, params=dict(
            name="cheokdo_verify_action", arguments=dict(action_type="payment", **arg)))
            for i, arg in enumerate(args)]
        result = subprocess.run([sys.executable, "mcp_server.py"], cwd=ROOT, text=True,
                                input="".join(json.dumps(frame) + "\n" for frame in frames),
                                env=dict(os.environ, CHEOKDO_LEDGER_PATH=str(self.path),
                                         CHEOKDO_STATE_PATH="", CHEOKDO_STATE_DB=str(self.path.with_suffix(".db"))),
                                capture_output=True, timeout=15, check=True)
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], list(range(5)))
        self.assertTrue(all(r["result"]["isError"] for r in replies[:2]))
        self.assertEqual([r["error"]["code"] for r in replies[2:4]], [-32602, -32602])
        self.assertFalse(replies[-1]["result"]["isError"])
        self.assertEqual(verify_ledger(self.path), dict(ok=True, count=3, broken_seq=None, error=None))

    def test_stdio_only_emits_original_rpc_responses_and_fails_closed_on_bad_log(self):
        payload = {"amount_usd": 2}
        request = dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(
            name="cheokdo_verify_action", arguments=dict(action_type="payment", payload=payload)))
        frames = [dict(method="notifications/initialized"), request, dict(id=2, method="ping")]
        wire = "".join(json.dumps(frame) + "\n" for frame in frames)

        def call():
            result = subprocess.run([sys.executable, "mcp_server.py"], cwd=ROOT, input=wire, text=True,
                                    env=dict(os.environ, CHEOKDO_LEDGER_PATH=str(self.path),
                                             CHEOKDO_STATE_PATH="", CHEOKDO_STATE_DB=str(self.path.with_suffix(".db"))),
                                    capture_output=True, timeout=15, check=True)
            first, ping = map(json.loads, result.stdout.splitlines())
            self.assertEqual(ping, {"jsonrpc": "2.0", "id": 2, "result": {}})
            return first

        cert = json.loads(call()["result"]["content"][0]["text"])
        self.assertTrue(cert["allowed"])
        self.assertTrue(verify_certificate_integrity(cert, payload))
        self.assertEqual(verify_ledger(self.path)["count"], 1)
        self.log.head.unlink()
        self.assertEqual(call()["error"]["code"], -32603)
        self.assertEqual(len(self.path.read_bytes().splitlines()), 1)
