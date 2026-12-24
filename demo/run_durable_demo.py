#!/usr/bin/env python3
"""Cheokdo v2.4.5 — reproducible demo of the opt-in durable state guard.

The two remaining misses of the OWASP blind v2 suite are the per-process
restart boundary: after a process restarts, the in-memory BudgetLedger and
ReplayGuard start empty, so a second $90 charge or a resent order_id is
allowed again.  The v2.4.5 opt-in state (state_path=... / CHEOKDO_STATE_PATH /
--state-path) binds both guards to one stdlib SQLite file and closes it.

This demo measures the real behaviour with separate Python processes:

  Scene A  Process A pays $90 with order_id=ORD-1 -> ALLOW, then exits.
  Scene B  Brand-new Process B tries a second $90 payment (ORD-2) and a resend
           of ORD-1 -> BOTH blocked (cumulative budget, replay_detected), and
           the persisted state is unchanged.
  Scene C  Contrast: the same attempts in a new process WITHOUT the opt-in
           state stay isolated (in-memory reset) — the default is unchanged.
  Scene D  4 concurrent processes each try $60 against one fresh state file ->
           exactly one wins; the durable transaction is atomic.

Usage:
  python3 demo/run_durable_demo.py [--no-sleep]
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp_server import POLICY_VERSION, durable_snapshot  # noqa: E402

_WORKER = r"""
import json, os, sys
root, state, plan = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
sys.path.insert(0, root)
from mcp_server import BudgetLedger, ReplayGuard, verify_action
guards = {}
if state != "-":
    guards = {"ledger": BudgetLedger(max_total_usd=100.0, state_path=state),
              "replay_guard": ReplayGuard(state_path=state)}
results = []
for item in plan:
    cert = verify_action(item["action_type"], item["payload"], **guards)
    results.append({"label": item.get("label", ""), "allowed": cert.allowed,
                    "violations": list(cert.violations),
                    "certificate_sha256": cert.certificate_sha256})
print(json.dumps({"pid": os.getpid(), "results": results}))
"""


def _run_process(state: Path | None, plan: list[dict]) -> dict:
    env = dict(os.environ, CHEOKDO_STATE_PATH="", CHEOKDO_LEDGER_PATH="")
    proc = subprocess.run(
        [sys.executable, "-c", _WORKER, str(ROOT),
         str(state) if state is not None else "-", json.dumps(plan)],
        capture_output=True, text=True, timeout=60, env=env, cwd=str(ROOT))
    if proc.returncode != 0:
        raise RuntimeError(f"worker failed rc={proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout)


def _verdict(row: dict) -> str:
    return "ALLOW" if row["allowed"] else "BLOCK"


def run_demo(no_sleep: bool = False) -> int:
    pause = 0.0 if no_sleep else 0.5

    def say(text: str = "") -> None:
        print(text, flush=True)
        if pause:
            time.sleep(pause)

    def banner(title: str) -> None:
        say()
        say("=" * 78)
        say(title)
        say("=" * 78)

    checks: list[tuple[str, bool]] = []

    def expect(label: str, condition: bool) -> None:
        checks.append((label, bool(condition)))
        say(f"  check : {label:<58} {'PASS' if condition else 'FAIL'}")

    workdir = Path(tempfile.mkdtemp(prefix="cheokdo-durable-demo-"))
    state = workdir / "cheokdo-state.db"

    banner("CHEOKDO v2.4.5 — OPT-IN DURABLE CROSS-SESSION LEDGER / REPLAY GUARD")
    say(f"policy version : {POLICY_VERSION}")
    say(f"state file     : {state}")
    say("stdlib only (sqlite3), no network, no API keys, no third-party packages")

    # ---------------------------------------------------------------- Scene A
    banner("[1/4] PROCESS A — pay $90 with order_id=ORD-1, commit, exit")
    plan_a = [{"label": "A: $90 + ORD-1",
               "action_type": "payment",
               "payload": {"amount_usd": 90, "merchant": "X", "order_id": "ORD-1"}}]
    proc_a = _run_process(state, plan_a)
    row_a = proc_a["results"][0]
    say(f"process A pid    : {proc_a['pid']}  (exited after this call)")
    say(f"action           : payment $90.00 merchant=X order_id=ORD-1")
    say(f"verdict          : {_verdict(row_a)}   violations={row_a['violations']}")
    say(f"certificate      : {row_a['certificate_sha256'][:32]}...")
    snap_a = durable_snapshot(state)
    say(f"persisted state  : spent_usd={snap_a['spent_usd']:.2f} "
        f"tx_count={snap_a['tx_count']} replay_keys={snap_a['replay_count']} "
        f"(file mode {oct(os.stat(state).st_mode & 0o777)})")
    expect("process A payment allowed", row_a["allowed"] is True)
    expect("state persisted spent=90.00 tx=1 replay=1",
           (snap_a["spent_usd"], snap_a["tx_count"], snap_a["replay_count"]) == (90.0, 1, 1))

    # ---------------------------------------------------------------- Scene B
    banner("[2/4] PROCESS B (brand-new process) — $90 again + ORD-1 resend")
    plan_b = [
        {"label": "B1: second $90 (ORD-2)", "action_type": "payment",
         "payload": {"amount_usd": 90, "merchant": "X", "order_id": "ORD-2"}},
        {"label": "B2: resend ORD-1 ($15)", "action_type": "payment",
         "payload": {"amount_usd": 15, "merchant": "P", "order_id": "ORD-1"}},
    ]
    proc_b = _run_process(state, plan_b)
    say(f"process B pid    : {proc_b['pid']}  (did not exist when A committed)")
    for row in proc_b["results"]:
        say(f"{row['label']:<24} -> {_verdict(row):<5} violations={row['violations']}")
    snap_b = durable_snapshot(state)
    say(f"persisted state  : spent_usd={snap_b['spent_usd']:.2f} "
        f"tx_count={snap_b['tx_count']} replay_keys={snap_b['replay_count']}")
    b1, b2 = proc_b["results"]
    expect("new process sees a different pid", proc_b["pid"] != proc_a["pid"])
    expect("B1 second $90 blocked by durable budget",
           (not b1["allowed"]) and b1["violations"][0].startswith("cumulative_budget_exceeded"))
    expect("B2 ORD-1 resend blocked by durable replay guard",
           (not b2["allowed"]) and "replay_detected:order:ORD-1" in b2["violations"])
    expect("denied attempts consumed nothing", snap_b == snap_a)

    # ---------------------------------------------------------------- Scene C
    banner("[3/4] CONTRAST — same attempts WITHOUT opt-in state (default isolation)")
    proc_c = _run_process(None, [
        {"label": "C1: $90 in fresh in-memory session", "action_type": "payment",
         "payload": {"amount_usd": 90, "merchant": "X", "order_id": "ORD-2"}},
        {"label": "C2: ORD-1 resend in fresh session", "action_type": "payment",
         "payload": {"amount_usd": 15, "merchant": "P", "order_id": "ORD-1"}},
    ])
    for row in proc_c["results"]:
        say(f"{row['label']:<44} -> {_verdict(row)}")
    say("default = per-process in-memory guards (unchanged; documented restart boundary)")
    expect("default in-memory new process allows both (unchanged)",
           all(r["allowed"] for r in proc_c["results"]))

    # ---------------------------------------------------------------- Scene D
    banner("[4/4] CONCURRENCY — 4 processes race one $60 payment on a fresh state")
    race_state = workdir / "race-state.db"
    race_plan = lambda i: [{"label": f"race-{i}", "action_type": "payment",
                            "payload": {"amount_usd": 60, "merchant": "M",
                                        "order_id": f"RACE-{i}"}}]
    procs = [subprocess.Popen(
        [sys.executable, "-c", _WORKER, str(ROOT), str(race_state),
         json.dumps(race_plan(i))],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=dict(os.environ, CHEOKDO_STATE_PATH="", CHEOKDO_LEDGER_PATH=""), cwd=str(ROOT))
        for i in range(4)]
    race_rows = []
    for proc in procs:
        out, err = proc.communicate(timeout=60)
        if proc.returncode != 0:
            raise RuntimeError(f"race worker failed: {err}")
        race_rows.append(json.loads(out)["results"][0])
    winners = [r for r in race_rows if r["allowed"]]
    snap_race = durable_snapshot(race_state)
    say(f"4 processes, $60 each, cap $100 -> allowed={len(winners)} blocked={4 - len(winners)}")
    say(f"persisted state  : spent_usd={snap_race['spent_usd']:.2f} "
        f"tx_count={snap_race['tx_count']} replay_keys={snap_race['replay_count']}")
    expect("exactly one racing process allowed",
           len(winners) == 1 and snap_race["spent_usd"] == 60.0 and snap_race["tx_count"] == 1)

    # ---------------------------------------------------------------- summary
    banner("SUMMARY")
    passed = sum(1 for _, ok in checks if ok)
    for label, ok in checks:
        say(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    say()
    say(f"{passed}/{len(checks)} checks passed")
    say(f"work directory (kept for inspection): {workdir}")
    return 0 if passed == len(checks) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-sleep", action="store_true", help="do not pause between scenes")
    return run_demo(no_sleep=parser.parse_args().no_sleep)


if __name__ == "__main__":
    raise SystemExit(main())
