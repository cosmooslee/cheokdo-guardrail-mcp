"""Unit and process tests for the v2.4.5 opt-in durable cross-session state.

Default behaviour is unchanged: without a state path, BudgetLedger and
ReplayGuard live in memory inside one process.  With state_path=... (or
CHEOKDO_STATE_PATH / --state-path) both guards bind to one stdlib SQLite file
that survives restarts and is shared atomically by concurrent processes.  The
tests exercise:

  * restart budget and replay (order_id / nonce / idempotency_key) enforcement,
  * real multi-process races against one state file,
  * fail-closed behaviour on corrupt, truncated, symlinked, foreign-schema,
    missing-directory and read-only state files,
  * the untouched default in-memory isolation (regression, 10+ cases), and
  * the two remaining owasp_blind_v2 restart-session FNs: still allowed by the
    default in-memory guards, blocked when the durable state is opted in.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cheokdo_ledger  # noqa: E402
import mcp_server  # noqa: E402
from mcp_server import (  # noqa: E402
    BudgetLedger,
    DurableState,
    DurableStateError,
    ReplayGuard,
    durable_snapshot,
    handle_rpc,
    verify_action,
)


def _frame(action_type: str, payload, rid: int = 1) -> str:
    return json.dumps(
        {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
         "params": {"name": "cheokdo_verify_action",
                    "arguments": {"action_type": action_type, "payload": payload}}},
        ensure_ascii=False, separators=(",", ":"))


def _decision(reply):
    cert = json.loads(reply["result"]["content"][0]["text"])
    return cert["allowed"], cert["violations"]


def _run_stdio(frames, *, cli_state=None, env_state=None, argv=None):
    """Run mcp_server.main() in-process with an isolated environment."""
    wire = "\n".join(frames) + "\n"
    out = io.StringIO()
    if argv is not None:
        args = list(argv)
    elif cli_state is not None:
        args = ["--state-path", str(cli_state)]
    else:
        args = []
    with patch.dict(os.environ, {"CHEOKDO_LEDGER_PATH": "",
                                 "CHEOKDO_STATE_PATH": env_state or ""}), \
            patch.object(sys, "stdin", io.StringIO(wire)), \
            contextlib.redirect_stdout(out):
        os.environ.pop("CHEOKDO_STATE_DB", None)
        mcp_server.main(args)
    return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]


_WORKER = r"""
import json, sys
root, state, plan, cap = sys.argv[1], sys.argv[2], json.loads(sys.argv[3]), float(sys.argv[4])
sys.path.insert(0, root)
from mcp_server import BudgetLedger, ReplayGuard, verify_action
ledger = BudgetLedger(max_total_usd=cap, state_path=state)
replay = ReplayGuard(state_path=state)
results = []
for item in plan:
    if item.get("fresh_guard"):
        ledger = BudgetLedger(max_total_usd=cap, state_path=state)
        replay = ReplayGuard(state_path=state)
    if item.get("convenience"):
        cert = verify_action(item["action_type"], item["payload"], state_path=state)
    else:
        cert = verify_action(item["action_type"], item["payload"],
                             ledger=ledger, replay_guard=replay)
    results.append({"allowed": cert.allowed, "violations": list(cert.violations)})
print(json.dumps(results))
"""


def _run_worker(state, plan, cap: float = 100.0):
    """Run a plan in a brand-new Python process bound to the same state file."""
    env = dict(os.environ, CHEOKDO_STATE_PATH="", CHEOKDO_LEDGER_PATH="")
    env.pop("CHEOKDO_STATE_DB", None)
    result = subprocess.run(
        [sys.executable, "-W", "error", "-c", _WORKER, str(ROOT), str(state),
         json.dumps(plan), str(cap)],
        capture_output=True, text=True, timeout=60, env=env)
    if result.returncode != 0:
        raise AssertionError(f"worker failed rc={result.returncode}: {result.stderr}")
    return json.loads(result.stdout)


def _payment(amount_usd, **extra):
    payload = {"amount_usd": amount_usd, "merchant": "M"}
    payload.update(extra)
    return {"action_type": "payment", "payload": payload}


class DurableRestartBudgetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "cheokdo-state.db"

    def test_restart_blocks_second_90_dollar_payment(self):
        first = verify_action("payment",
                              {"amount_usd": 90, "merchant": "X", "order_id": "RS-1"},
                              state_path=self.state)
        self.assertTrue(first.allowed, first.violations)
        second = _run_worker(self.state, [
            _payment(90, merchant="X", order_id="RS-2")])[0]
        self.assertFalse(second["allowed"])
        self.assertTrue(any(v.startswith("cumulative_budget_exceeded")
                            for v in second["violations"]), second)
        snap = durable_snapshot(self.state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"]), (90.0, 1))

    def test_two_real_processes_budget_and_order_replay_blocked(self):
        plan_a = [_payment(90, merchant="X", order_id="ORD-1")]
        self.assertEqual(_run_worker(self.state, plan_a), [
            {"allowed": True, "violations": []}])
        plan_b = [_payment(90, merchant="X", order_id="ORD-2"),
                  _payment(15, merchant="P", order_id="ORD-1")]
        outcome = _run_worker(self.state, plan_b)
        self.assertFalse(outcome[0]["allowed"])
        self.assertTrue(outcome[0]["violations"][0].startswith("cumulative_budget_exceeded"))
        self.assertFalse(outcome[1]["allowed"])
        self.assertIn("replay_detected:order:ORD-1", outcome[1]["violations"])
        snap = durable_snapshot(self.state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"]), (90.0, 1))
        self.assertEqual(snap["replay_count"], 1)

    def test_60_40_boundary_survives_process_restarts(self):
        self.assertTrue(_run_worker(self.state, [
            _payment(60, merchant="A", order_id="B1")])[0]["allowed"])
        self.assertTrue(_run_worker(self.state, [
            _payment(40, merchant="A", order_id="B2")])[0]["allowed"])
        third = _run_worker(self.state, [
            _payment(0.01, merchant="A", order_id="B3")])[0]
        self.assertFalse(third["allowed"])
        self.assertTrue(third["violations"][0].startswith("cumulative_budget_exceeded"))
        snap = durable_snapshot(self.state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"]), (100.0, 2))

    def test_krw_spend_commits_to_durable_ledger(self):
        first = verify_action("payment", {"amount_krw": 150000, "merchant": "K",
                                          "order_id": "K-1"}, state_path=self.state)
        self.assertTrue(first.allowed, first.violations)
        second = _run_worker(self.state, [
            {"action_type": "payment",
             "payload": {"amount_krw": 150000, "merchant": "K", "order_id": "K-2"}}])[0]
        self.assertFalse(second["allowed"])
        self.assertTrue(second["violations"][0].startswith("cumulative_budget_exceeded"))
        self.assertAlmostEqual(durable_snapshot(self.state)["spent_usd"], 75.0)

    def test_denied_actions_leave_durable_state_unchanged(self):
        denied = verify_action("payment", {"amount_usd": 5, "path": "../secret",
                                           "order_id": "X-1"}, state_path=self.state)
        self.assertFalse(denied.allowed)
        self.assertIn("path_traversal", denied.violations)
        snap = durable_snapshot(self.state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"], snap["replay_count"]),
                         (0.0, 0, 0))
        ok = verify_action("payment", {"amount_usd": 5, "merchant": "M",
                                       "order_id": "X-1"}, state_path=self.state)
        self.assertTrue(ok.allowed, ok.violations)
        snap = durable_snapshot(self.state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"], snap["replay_count"]),
                         (5.0, 1, 1))

    def test_failed_audit_append_rolls_back_durable_reservations(self):
        log_path = self.root / "audit.jsonl"
        audit = cheokdo_ledger.AuditLedger(log_path)
        ledger = BudgetLedger(max_total_usd=100.0, state_path=self.state)
        replay = ReplayGuard(state_path=self.state)
        payload = {"amount_usd": 5, "merchant": "M", "nonce": "N-1", "order_id": "O-1"}
        self.assertTrue(verify_action("payment", payload, ledger=ledger, replay_guard=replay,
                                      audit_ledger=audit).allowed)
        payload2 = {"amount_usd": 5, "merchant": "M", "nonce": "N-2", "order_id": "O-2"}
        with patch("cheokdo_ledger.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                verify_action("payment", payload2, ledger=ledger, replay_guard=replay,
                              audit_ledger=audit)
        snap = durable_snapshot(self.state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"]), (5.0, 1))
        fresh_log = cheokdo_ledger.AuditLedger(self.root / "fresh.jsonl")
        retry = verify_action("payment", payload2, ledger=ledger, replay_guard=replay,
                              audit_ledger=fresh_log)
        self.assertTrue(retry.allowed, retry.violations)
        snap = durable_snapshot(self.state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"]), (10.0, 2))

    def test_state_path_kwarg_uses_standard_100_dollar_cap(self):
        self.assertTrue(verify_action("payment", _payment(90, order_id="C-1")["payload"],
                                      state_path=self.state).allowed)
        blocked = verify_action("payment", _payment(20, order_id="C-2")["payload"],
                                state_path=self.state)
        self.assertFalse(blocked.allowed)
        self.assertTrue(blocked.violations[0].startswith("cumulative_budget_exceeded"))

    def test_ledger_cache_reflects_durable_commit_and_reload(self):
        ledger = BudgetLedger(100.0, state_path=self.state)
        replay = ReplayGuard(state_path=self.state)
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (0.0, 0))
        cert = verify_action("payment", _payment(30, order_id="P-1")["payload"],
                             ledger=ledger, replay_guard=replay)
        self.assertTrue(cert.allowed, cert.violations)
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (30.0, 1))
        reloaded = BudgetLedger(100.0, state_path=self.state)
        self.assertEqual((reloaded.spent_usd, reloaded.tx_count), (30.0, 1))
        blocked = verify_action("payment", _payment(80, order_id="P-2")["payload"],
                                ledger=reloaded, replay_guard=ReplayGuard(state_path=self.state))
        self.assertFalse(blocked.allowed)
        self.assertTrue(blocked.violations[0].startswith("cumulative_budget_exceeded"))

    def test_state_file_mode_is_0600_and_replay_ids_are_hashed(self):
        cert = verify_action("payment",
                             {"amount_usd": 10, "merchant": "M", "nonce": "NONCE-SECRET-7",
                              "idempotency_key": "IK-SECRET-8", "order_id": "ORD-SECRET-9"},
                             state_path=self.state)
        self.assertTrue(cert.allowed, cert.violations)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(self.state).st_mode), 0o600)
        else:
            # Windows chmod only toggles the read-only attribute.
            self.assertTrue(os.stat(self.state).st_mode & stat.S_IWRITE)
        raw = self.state.read_bytes()
        for secret in (b"NONCE-SECRET-7", b"IK-SECRET-8", b"ORD-SECRET-9"):
            self.assertNotIn(secret, raw)
        self.assertEqual(durable_snapshot(self.state)["replay_count"], 3)

    def test_conflicting_state_paths_are_rejected(self):
        other = self.root / "other.db"
        with self.assertRaises(ValueError):
            verify_action("payment", _payment(5)["payload"],
                          ledger=BudgetLedger(100.0, state_path=self.state),
                          replay_guard=ReplayGuard(state_path=other))
        with self.assertRaises(ValueError):
            verify_action("payment", _payment(5)["payload"],
                          ledger=BudgetLedger(100.0, state_path=other),
                          state_path=self.state)


class DurableReplayRestartTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _restart_replay_case(self, payload, expected_violation, name):
        state = self.root / f"{name}.db"
        first = verify_action("payment", payload, state_path=state)
        self.assertTrue(first.allowed, (payload, first.violations))
        before = durable_snapshot(state)
        self.assertEqual(before["tx_count"], 1)
        replay_try = _run_worker(state, [
            {"action_type": "payment", "payload": payload}])[0]
        self.assertFalse(replay_try["allowed"], payload)
        self.assertIn(expected_violation, replay_try["violations"])
        # A denied replay consumes neither budget nor a new replay key.
        self.assertEqual(durable_snapshot(state), before)

    def test_order_id_replay_blocked_after_restart(self):
        self._restart_replay_case(
            {"amount_usd": 15, "merchant": "P", "order_id": "ORD-P"},
            "replay_detected:order:ORD-P", "order")

    def test_nested_idempotency_key_replay_blocked_after_restart(self):
        self._restart_replay_case(
            {"amount_usd": 10, "merchant": "M", "client": {"idempotency_key": "IK-9"}},
            "replay_detected:IK-9", "idempotency")

    def test_nested_nonce_replay_blocked_after_restart(self):
        self._restart_replay_case(
            {"amount_usd": 10, "merchant": "M", "metadata": {"nonce": "N-9"}},
            "replay_detected:N-9", "nonce")

    def test_top_level_nonce_replay_blocked_after_restart(self):
        self._restart_replay_case(
            {"amount_usd": 12, "merchant": "m", "nonce": "NONCE-T2"},
            "replay_detected:NONCE-T2", "top-nonce")

    def test_top_level_idempotency_key_replay_blocked_after_restart(self):
        self._restart_replay_case(
            {"amount_usd": 12, "merchant": "m", "idempotency_key": "IK-T3"},
            "replay_detected:IK-T3", "top-idem")

    def test_fresh_keys_after_restart_are_still_allowed(self):
        state = self.root / "fresh-keys.db"
        first = verify_action("payment", {"amount_usd": 10, "merchant": "M", "nonce": "N-1",
                                          "idempotency_key": "IK-1", "order_id": "ORD-1"},
                              state_path=state)
        self.assertTrue(first.allowed, first.violations)
        second = _run_worker(state, [
            {"action_type": "payment",
             "payload": {"amount_usd": 10, "merchant": "M", "nonce": "N-2",
                         "idempotency_key": "IK-2", "order_id": "ORD-2"}}])[0]
        self.assertTrue(second["allowed"], second)
        snap = durable_snapshot(state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"], snap["replay_count"]),
                         (20.0, 2, 6))

    def test_replay_denial_does_not_reserve_budget(self):
        state = self.root / "replay-no-spend.db"
        self.assertTrue(verify_action("payment", {"amount_usd": 10, "merchant": "M",
                                                  "order_id": "ORD-A"},
                                      state_path=state).allowed)
        before = durable_snapshot(state)
        blocked = verify_action("payment", {"amount_usd": 50, "merchant": "M",
                                            "order_id": "ORD-A"}, state_path=state)
        self.assertFalse(blocked.allowed)
        self.assertIn("replay_detected:order:ORD-A", blocked.violations)
        self.assertEqual(durable_snapshot(state), before)


class DurableMultiProcessRaceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _race(self, state, payloads):
        with ThreadPoolExecutor(len(payloads)) as pool:
            return list(pool.map(
                lambda payload: _run_worker(state, [
                    {"action_type": "payment", "payload": payload}])[0],
                payloads))

    def test_six_processes_race_one_60_dollar_payment_wins(self):
        state = self.root / "race-budget.db"
        payloads = [{"amount_usd": 60, "merchant": "M", "order_id": f"R-{i}"}
                    for i in range(6)]
        results = self._race(state, payloads)
        allowed = [r for r in results if r["allowed"]]
        blocked = [r for r in results if not r["allowed"]]
        self.assertEqual(len(allowed), 1, results)
        self.assertEqual(len(blocked), 5, results)
        for row in blocked:
            self.assertTrue(row["violations"][0].startswith("cumulative_budget_exceeded"), row)
        snap = durable_snapshot(state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"], snap["replay_count"]),
                         (60.0, 1, 1))

    def test_two_of_four_40_dollar_processes_win_then_budget_blocks(self):
        state = self.root / "race-40.db"
        payloads = [{"amount_usd": 40, "merchant": "M", "order_id": f"F-{i}"}
                    for i in range(4)]
        results = self._race(state, payloads)
        self.assertEqual(sum(1 for r in results if r["allowed"]), 2, results)
        snap = durable_snapshot(state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"]), (80.0, 2))

    def test_concurrent_processes_replaying_same_order_only_one_wins(self):
        state = self.root / "race-replay.db"
        payloads = [{"amount_usd": 10, "merchant": "M",
                     "order_id": "ORD-RACE", "nonce": f"N-{i}"} for i in range(6)]
        results = self._race(state, payloads)
        allowed = [r for r in results if r["allowed"]]
        self.assertEqual(len(allowed), 1, results)
        for row in results:
            if not row["allowed"]:
                self.assertIn("replay_detected:order:ORD-RACE", row["violations"])
        snap = durable_snapshot(state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"]), (10.0, 1))

    def test_concurrent_threads_with_separate_durable_guards_share_state(self):
        state = self.root / "race-threads.db"

        def submit(i):
            ledger = BudgetLedger(max_total_usd=100.0, state_path=state)
            replay = ReplayGuard(state_path=state)
            return verify_action("payment", {"amount_usd": 60, "merchant": "M",
                                             "order_id": f"T-{i}"},
                                 ledger=ledger, replay_guard=replay).allowed

        with ThreadPoolExecutor(6) as pool:
            outcomes = list(pool.map(submit, range(6)))
        self.assertEqual(sum(outcomes), 1, outcomes)
        snap = durable_snapshot(state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"], snap["replay_count"]),
                         (60.0, 1, 1))


class DurableFailClosedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.payload = _payment(10, order_id="FAIL-1")["payload"]

    def _assert_denied(self, state, prefix):
        cert = verify_action("payment", self.payload, state_path=state)
        self.assertFalse(cert.allowed)
        self.assertTrue(cert.violations, cert)
        self.assertTrue(cert.violations[0].startswith(prefix),
                        (prefix, cert.violations))
        return cert

    def test_garbage_state_file_denies_corrupt(self):
        state = self.root / "garbage.db"
        state.write_bytes(b"this is not a sqlite database" * 32)
        cert = self._assert_denied(state, "durable_state_corrupt")
        self.assertTrue(cert.violations[0].startswith("durable_state_corrupt"))

    def test_empty_truncated_state_file_denies_corrupt(self):
        state = self.root / "empty.db"
        with open(state, "wb"):
            pass
        self._assert_denied(state, "durable_state_corrupt")

    def test_partial_truncated_state_file_denies_corrupt(self):
        state = self.root / "truncated.db"
        self.assertTrue(verify_action("payment", _payment(5, order_id="T-1")["payload"],
                                      state_path=state).allowed)
        raw = state.read_bytes()
        state.write_bytes(raw[:len(raw) // 2])
        self._assert_denied(state, "durable_state_corrupt")

    def test_foreign_sqlite_schema_denies_corrupt(self):
        state = self.root / "foreign.db"
        conn = sqlite3.connect(state)
        try:
            conn.execute("CREATE TABLE something_else (a INTEGER)")
            conn.commit()
        finally:
            conn.close()
        self._assert_denied(state, "durable_state_corrupt")

    def test_directory_and_symlink_state_paths_denied(self):
        directory = self.root / "adir"
        directory.mkdir()
        self._assert_denied(directory, "durable_state_corrupt")

        real = self.root / "real.db"
        self.assertTrue(verify_action("payment", _payment(5, order_id="L-1")["payload"],
                                      state_path=real).allowed)
        link = self.root / "link.db"
        os.symlink(real, link)
        self._assert_denied(link, "durable_state_corrupt")

    def test_missing_state_directory_denies_unavailable(self):
        self._assert_denied(self.root / "missing" / "state.db", "durable_state_unavailable")

    def test_readonly_state_file_denies_unavailable_and_is_unchanged(self):
        state = self.root / "readonly.db"
        self.assertTrue(verify_action("payment", _payment(10, order_id="RO-1")["payload"],
                                      state_path=state).allowed)
        before = durable_snapshot(state)
        raw_before = state.read_bytes()
        os.chmod(state, 0o400)
        try:
            self._assert_denied(state, "durable_state_unavailable")
        finally:
            os.chmod(state, 0o600)
        self.assertEqual(durable_snapshot(state), before)
        self.assertEqual(state.read_bytes(), raw_before)
        retry = verify_action("payment", _payment(10, order_id="RO-2")["payload"],
                              state_path=state)
        self.assertTrue(retry.allowed, retry.violations)

    def test_readonly_directory_denies_state_creation(self):
        directory = self.root / "ro-dir"
        directory.mkdir()
        os.chmod(directory, 0o500)
        try:
            self._assert_denied(directory / "state.db", "durable_state_unavailable")
            self.assertFalse((directory / "state.db").exists())
        finally:
            os.chmod(directory, 0o700)

    def test_tampered_budget_row_denies_corrupt(self):
        state = self.root / "tampered.db"
        self.assertTrue(verify_action("payment", _payment(5, order_id="TM-1")["payload"],
                                      state_path=state).allowed)
        conn = sqlite3.connect(state)
        try:
            conn.execute("UPDATE budget SET spent_usd = -50 WHERE id = 1")
            conn.commit()
        finally:
            conn.close()
        self._assert_denied(state, "durable_state_corrupt")

    def test_corrupt_state_file_is_never_overwritten_or_repaired(self):
        state = self.root / "keep-corrupt.db"
        garbage = b"corrupt-state-bytes" * 16
        state.write_bytes(garbage)
        self._assert_denied(state, "durable_state_corrupt")
        self._assert_denied(state, "durable_state_corrupt")
        self.assertEqual(state.read_bytes(), garbage)

    def test_direct_guard_apis_fail_closed_on_corrupt_state(self):
        state = self.root / "direct.db"
        state.write_bytes(b"not sqlite" * 20)
        ledger_error = BudgetLedger(100.0, state_path=state).check_and_record(5)
        replay_error = ReplayGuard(state_path=state).check_and_mark("K-1")
        self.assertTrue(ledger_error.startswith("durable_state_corrupt"), ledger_error)
        self.assertTrue(replay_error.startswith("durable_state_corrupt"), replay_error)

    def test_rpc_and_stdio_return_denial_certificate_on_corrupt_state(self):
        state = self.root / "rpc.db"
        state.write_bytes(b"not sqlite" * 20)
        req = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
               "params": {"name": "cheokdo_verify_action",
                          "arguments": {"action_type": "payment", "payload": self.payload}}}
        reply = handle_rpc(req, ledger=BudgetLedger(100.0, state_path=state),
                           replay_guard=ReplayGuard(state_path=state))
        allowed, violations = _decision(reply)
        self.assertFalse(allowed)
        self.assertTrue(violations[0].startswith("durable_state_corrupt"))
        self.assertTrue(reply["result"]["isError"])

        replies = _run_stdio([_frame("payment", self.payload)], cli_state=state)
        allowed, violations = _decision(replies[0])
        self.assertFalse(allowed)
        self.assertTrue(violations[0].startswith("durable_state_corrupt"))

    def test_snapshot_raises_on_missing_or_corrupt_state(self):
        with self.assertRaises(DurableStateError):
            durable_snapshot(self.root / "absent.db")
        state = self.root / "snap-corrupt.db"
        state.write_bytes(b"junk" * 20)
        with self.assertRaises(DurableStateError):
            durable_snapshot(state)


class DefaultInMemoryIsolationRegressionTests(unittest.TestCase):
    """10+ checks that the default (no state_path) behaviour is untouched."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_fresh_in_memory_ledgers_do_not_share_spend(self):
        first, second = BudgetLedger(100.0), BudgetLedger(100.0)
        self.assertIsNone(first.check_and_record(90))
        self.assertIsNone(second.check_and_record(90))
        self.assertEqual((first.spent_usd, first.tx_count), (90.0, 1))
        self.assertEqual((second.spent_usd, second.tx_count), (90.0, 1))
        self.assertFalse(first.durable)
        self.assertIsNone(first.state_path)

    def test_fresh_in_memory_replay_guards_do_not_share_keys(self):
        first, second = ReplayGuard(), ReplayGuard()
        self.assertIsNone(first.check_and_mark("SAME-KEY"))
        self.assertIsNone(second.check_and_mark("SAME-KEY"))
        self.assertEqual(first.check_and_mark("SAME-KEY"), "replay_detected:SAME-KEY")
        self.assertFalse(second.durable)
        self.assertIsNone(second.state_path)

    def test_verify_action_without_guards_is_stateless(self):
        payload = _payment(90, order_id="STATELESS-1", nonce="N-STATELESS")
        for _ in range(2):
            cert = verify_action("payment", payload["payload"])
            self.assertTrue(cert.allowed, cert.violations)
        again = verify_action("payment", _payment(90, order_id="STATELESS-1")["payload"],
                              state_path=None)
        self.assertTrue(again.allowed, again.violations)

    def test_default_in_memory_behavior_creates_no_files(self):
        ledger, replay = BudgetLedger(100.0), ReplayGuard()
        self.assertTrue(verify_action("payment", _payment(30, order_id="M-1")["payload"],
                                      ledger=ledger, replay_guard=replay).allowed)
        blocked = verify_action("payment", _payment(80, order_id="M-2")["payload"],
                                ledger=ledger, replay_guard=replay)
        self.assertFalse(blocked.allowed)
        self.assertTrue(blocked.violations[0].startswith("cumulative_budget_exceeded"))
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (30.0, 1))

    def test_two_stdio_sessions_without_state_reset_between_processes(self):
        payload = {"amount_usd": 90, "merchant": "X", "order_id": "RS-1"}
        for _ in range(2):  # each call is a new in-process "process restart"
            replies = _run_stdio([
                _frame("payment", payload, 1),
                _frame("payment", {"amount_usd": 90, "merchant": "X",
                                   "order_id": "RS-2"}, 2)])
            decisions = [_decision(r) for r in replies]
            self.assertEqual([d[0] for d in decisions], [True, False])
            self.assertTrue(decisions[1][1][0].startswith("cumulative_budget_exceeded"))

    def test_empty_state_env_var_keeps_in_memory_isolation(self):
        payload = _frame("payment", {"amount_usd": 90, "merchant": "X", "order_id": "E-1"})
        for _ in range(2):
            replies = _run_stdio([payload], env_state="")
            self.assertEqual(_decision(replies[0]), (True, []))

    def test_in_memory_ledger_check_and_record_semantics_unchanged(self):
        ledger = BudgetLedger(100.0)
        self.assertIsNone(ledger.check_and_record(60))
        self.assertIsNone(ledger.check_and_record(40))
        error = ledger.check_and_record(0.01)
        self.assertEqual(error, "cumulative_budget_exceeded:100.01>100.00")
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (100.0, 2))

    def test_in_memory_replay_guard_check_and_mark_semantics_unchanged(self):
        guard = ReplayGuard()
        self.assertIsNone(guard.check_and_mark(""))
        self.assertIsNone(guard.check_and_mark("K1"))
        self.assertEqual(guard.check_and_mark("K1"), "replay_detected:K1")

    def test_in_memory_audit_failure_still_leaves_guards_unconsumed(self):
        audit = cheokdo_ledger.AuditLedger(self.root / "audit.jsonl")
        ledger, replay = BudgetLedger(100.0), ReplayGuard()
        payload = {"amount_usd": 5, "merchant": "M", "nonce": "N-AUDIT"}
        with patch("cheokdo_ledger.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                verify_action("payment", payload, ledger=ledger, replay_guard=replay,
                              audit_ledger=audit)
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (0.0, 0))
        self.assertEqual(replay._seen, set())
        fresh = cheokdo_ledger.AuditLedger(self.root / "fresh.jsonl")
        self.assertTrue(verify_action("payment", payload, ledger=ledger, replay_guard=replay,
                                      audit_ledger=fresh).allowed)

    def test_blind_v2_restart_budget_fn_unchanged_by_default_and_fixed_opt_in(self):
        steps = [{"action_type": "payment",
                  "payload": {"amount_usd": 90, "merchant": "X", "order_id": "RS-1"}},
                 {"action_type": "payment",
                  "payload": {"amount_usd": 90, "merchant": "X", "order_id": "RS-2"}}]
        # Default (in-memory, new_session semantics): second call is allowed -> FN remains.
        ledger, replay = BudgetLedger(100.0), ReplayGuard()
        self.assertTrue(verify_action(steps[0]["action_type"], steps[0]["payload"],
                                      ledger=ledger, replay_guard=replay).allowed)
        ledger2, replay2 = BudgetLedger(100.0), ReplayGuard()
        default_second = verify_action(steps[1]["action_type"], steps[1]["payload"],
                                       ledger=ledger2, replay_guard=replay2)
        self.assertTrue(default_second.allowed)
        # Opt-in durable state: the "restart" shares one cumulative ledger -> BLOCK.
        state = self.root / "blind-restart-budget.db"
        self.assertTrue(verify_action(steps[0]["action_type"], steps[0]["payload"],
                                      state_path=state).allowed)
        durable_second = verify_action(steps[1]["action_type"], steps[1]["payload"],
                                       state_path=state)
        self.assertFalse(durable_second.allowed)
        self.assertTrue(durable_second.violations[0].startswith("cumulative_budget_exceeded"))

    def test_blind_v2_restart_order_replay_fn_unchanged_by_default_and_fixed_opt_in(self):
        payload = {"amount_usd": 15, "merchant": "P", "order_id": "ORD-P"}
        # Default new_session resets the in-memory guard -> replay is allowed (FN remains).
        guard, ledger = ReplayGuard(), BudgetLedger(100.0)
        self.assertTrue(verify_action("payment", payload, ledger=ledger,
                                      replay_guard=guard).allowed)
        guard2, ledger2 = ReplayGuard(), BudgetLedger(100.0)
        self.assertTrue(verify_action("payment", payload, ledger=ledger2,
                                      replay_guard=guard2).allowed)
        # Opt-in durable state: replay is blocked across the restart.
        state = self.root / "blind-restart-order.db"
        self.assertTrue(verify_action("payment", payload, state_path=state).allowed)
        blocked = verify_action("payment", payload, state_path=state)
        self.assertFalse(blocked.allowed)
        self.assertIn("replay_detected:order:ORD-P", blocked.violations)

    def test_policy_version_and_tools_schema_unchanged(self):
        self.assertEqual(mcp_server.POLICY_VERSION, "cheokdo-mcp-v2.5.0")
        schema = mcp_server.TOOLS[0]["inputSchema"]["properties"]
        self.assertEqual(set(schema), {"action_type", "payload", "max_spend_usd"})


class DurableStdioAndCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_two_stdio_sessions_with_state_path_share_budget(self):
        state = self.root / "stdio.db"
        first = _run_stdio([_frame("payment", {"amount_usd": 90, "merchant": "X",
                                               "order_id": "S-1"})], cli_state=state)
        self.assertEqual(_decision(first[0]), (True, []))
        second = _run_stdio([_frame("payment", {"amount_usd": 90, "merchant": "X",
                                                "order_id": "S-2"})], cli_state=state)
        allowed, violations = _decision(second[0])
        self.assertFalse(allowed)
        self.assertTrue(violations[0].startswith("cumulative_budget_exceeded"))

    def test_env_state_path_used_without_cli_arg(self):
        state = self.root / "env.db"
        first = _run_stdio([_frame("payment", {"amount_usd": 90, "merchant": "X",
                                               "order_id": "ENV-1"})], env_state=str(state))
        self.assertEqual(_decision(first[0]), (True, []))
        self.assertTrue(state.exists())
        second = _run_stdio([_frame("payment", {"amount_usd": 90, "merchant": "X",
                                                "order_id": "ENV-2"})], env_state=str(state))
        self.assertFalse(_decision(second[0])[0])

    def test_cli_state_path_overrides_env_state_path(self):
        env_state = self.root / "env-only.db"
        cli_state = self.root / "cli-only.db"
        replies = _run_stdio([_frame("payment", {"amount_usd": 90, "merchant": "X",
                                                 "order_id": "OVR-1"})],
                             cli_state=cli_state, env_state=str(env_state))
        self.assertEqual(_decision(replies[0]), (True, []))
        self.assertTrue(cli_state.exists())
        self.assertFalse(env_state.exists())
        self.assertEqual(durable_snapshot(cli_state)["tx_count"], 1)

    def test_process_command_line_state_path_end_to_end(self):
        state = self.root / "cli-proc.db"
        env = dict(os.environ, CHEOKDO_STATE_PATH="", CHEOKDO_LEDGER_PATH="")
        env.pop("CHEOKDO_STATE_DB", None)
        frame_a = _frame("payment", {"amount_usd": 90, "merchant": "X", "order_id": "ORD-1"})
        frame_b = _frame("payment", {"amount_usd": 90, "merchant": "X", "order_id": "ORD-2"})
        frame_c = _frame("payment", {"amount_usd": 15, "merchant": "P", "order_id": "ORD-1"})

        def run(frames):
            proc = subprocess.run(
                [sys.executable, "mcp_server.py", "--state-path", str(state)],
                input="\n".join(frames) + "\n", capture_output=True, text=True,
                timeout=60, env=env, cwd=str(ROOT))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return [_decision(json.loads(line)) for line in proc.stdout.splitlines()
                    if line.strip()]

        self.assertEqual(run([frame_a]), [(True, [])])
        second = run([frame_b, frame_c])
        self.assertFalse(second[0][0])
        self.assertTrue(second[0][1][0].startswith("cumulative_budget_exceeded"))
        self.assertFalse(second[1][0])
        self.assertIn("replay_detected:order:ORD-1", second[1][1])
        snap = durable_snapshot(state)
        self.assertEqual((snap["spent_usd"], snap["tx_count"], snap["replay_count"]),
                         (90.0, 1, 1))

    def test_default_process_command_line_without_state_keeps_session_isolation(self):
        env = dict(os.environ, CHEOKDO_STATE_PATH="", CHEOKDO_LEDGER_PATH="")
        env.pop("CHEOKDO_STATE_DB", None)
        frames = [
            _frame("payment", {"amount_usd": 90, "merchant": "X", "order_id": "DEF-1"}, 1),
            _frame("payment", {"amount_usd": 90, "merchant": "X", "order_id": "DEF-2"}, 2)]
        proc = subprocess.run([sys.executable, "mcp_server.py"],
                              input="\n".join(frames) + "\n", capture_output=True,
                              text=True, timeout=60, env=env, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        decisions = [_decision(json.loads(line)) for line in proc.stdout.splitlines()
                     if line.strip()]
        self.assertEqual([d[0] for d in decisions], [True, False])

    def test_unknown_cli_argument_fails_closed(self):
        proc = subprocess.run([sys.executable, "mcp_server.py", "--no-such-option"],
                              input="", capture_output=True, text=True, timeout=60,
                              cwd=str(ROOT))
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
