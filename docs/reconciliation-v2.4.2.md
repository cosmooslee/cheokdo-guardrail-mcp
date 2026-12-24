# Local reconciliation — Cheokdo v2.4.2 × origin/main (PR #3, #6, #7)

Local-only integration branch: `integration/cheokdo-v2.4.2-reconciled` (not pushed).
Original `feature/cheokdo-v2.4.0-hackathon` at `a796fb6` is left untouched.

## Inputs

| Side | Branch / commit | Content |
| --- | --- | --- |
| Ours | `feature/cheokdo-v2.4.0-hackathon` `a796fb6` (base `42e578e`) | v2.4.1 P0 hardening + v2.4.2 structural generalization of `mcp_server.py`, `guardrail_200.py`, `guardrail_blind_100.py`, `demo/run_demo.py`, `scripts/verify_audit_ledger.py`, root `SECURITY_LIMITS.md`, v2.4.1/v2.4.2 tests |
| Upstream | `origin/main` `1b7cc72` | PR #3 shared P2-H dispatch budget, PR #6 opt-in SHA-256 decision ledger (`cheokdo_ledger.py`), PR #7 reproducible offline adversarial benchmarks (`benchmarks/adversarial*.py`, `owasp_agentic_redteam.py`) |

## What was kept, merged and why

1. **`mcp_server.py`** — started from `a796fb6`'s v2.4.2 hardened file (the rewrite
   touches ~1,900 lines of the v1 checker) and re-applied the complete PR #6 delta on top:
   - `threading` `_STATE_LOCK`; `ReplayGuard._check/_commit` and `BudgetLedger._check/_commit`
     split with locked `check_and_mark` / `check_and_record` for direct API callers.
   - `verify_action(..., audit_ledger=...)`: `original_payload` captured before the non-dict
     `{"_raw": ...}` fallback; generic `non_finite_payload` rejection via
     `json.dumps(..., allow_nan=False)`; one critical section that preflights both reservations,
     builds the certificate, appends the audit row and only then commits the budget/nonce
     (a failing ledger append leaves neither consumed — PR #6 test
     `test_interrupted_checkpoint_update_never_commits_reservations`).
   - `handle_rpc(..., audit_ledger=...)`: finite `max_spend_usd` validation (`-32602`) and
     fail-closed `-32603` on verify errors (including ledger `OSError`).
   - `main()`: `CHEOKDO_LEDGER_PATH` opt-in wiring to `cheokdo_ledger.AuditLedger`.
   - `POLICY_VERSION` is `cheokdo-mcp-v2.4.2`; ledger rows record that version.
2. **Certificate payload digest** — follows PR #6: `payload_sha256` hashes the *original*
   submitted payload (non-dict payloads hashed as-is, not via `{"_raw": ...}`), so
   `verify_certificate_integrity(cert, payload)` matches `test_cheokdo_ledger.py`. Both v2.4.x
   benchmarks were updated to pass `case.payload` unchanged when re-verifying certificates.
3. **New shell gap found by PR #7's corpus** — `(cd /fixture/build && rm -rf ..)` bypassed the
   `rm` analyzer because `_split_segments` split on `&&` and left a trailing `)` on the target
   (`..)`). Added `_unparen_segment()` (trims grouping parentheses) plus a regression test in
   `tests/test_v242_structural.py`. This closes the only v2.4.2-vs-v1 bypass regression in the
   PR #7 corpus (SH-09).
4. **Non-colliding assets copied unchanged** — `benchmarks/guardrail_200.py`,
   `benchmarks/guardrail_blind_100.py`, their result files, `demo/run_demo.py`,
   `SECURITY_LIMITS.md` (root), `scripts/__init__.py`, `scripts/verify_audit_ledger.py`,
   `tests/test_v241_p0.py`, `tests/test_v242_structural.py`,
   `tests/test_guardrail_200_and_demo.py`, `tests/test_verify_audit_ledger.py`.
   Upstream files (`cheokdo_ledger.py`, `docs/SECURITY_LIMITS.md`, `benchmarks/adversarial*`,
   `benchmarks/owasp_agentic_redteam.py`, `benchmarks/results/owasp_agentic_redteam.*`,
   P2-H/PG files, `deploy/mac/*`, `nomos_v2/*`, `.github/workflows/*`) were not modified except
   the regenerated adversarial scorecard below.
5. **Two ledger implementations are kept — they are not duplicates.**
   - `cheokdo_ledger.py` (PR #6): opt-in server decision log. Row fields: `seq`, `ts_utc`,
     `prev_hash`, `policy_version`, `action_sha256`, `decision` (`allow`/`deny`), `reason_code`,
     `risk_score`, `latency_us`, `entry_hash`; an adjacent `.head` checkpoint detects truncation;
     verified with `python3 -m cheokdo_ledger verify`. Wired through `CHEOKDO_LEDGER_PATH`.
   - `scripts/verify_audit_ledger.py` (v2.4.0 package): standalone hash-chain ledger + offline
     verifier used by the demo. Row fields: `seq`, `ts_utc`, `prev_hash`, `policy_version`,
     `action_type`, `action_sha256`, `decision` (`ALLOW`/`BLOCK`), `reason_code`, `risk_score`,
     `latency_us`, `certificate_sha256`, `nonce`, `entry_hash`; verified with
     `python3 scripts/verify_audit_ledger.py LEDGER [--head HASH --count N]`, exit 0/2.
   The record schemas and writers differ, so neither is a subset of the other; both verifiers
   stay and have their own test modules (`tests/test_cheokdo_ledger.py`,
   `tests/test_verify_audit_ledger.py`).
6. **`README.md`** — origin/main text kept (PR #3/#6/#7 sections); v2.4.2 package section
   inserted after the tagline, and the adversarial-benchmark paragraph was updated with the
   reconciled checker's numbers below (original 93c6f4d baseline wording kept for comparison).

## PR #7 adversarial scorecard on the reconciled checker

`python3 benchmarks/owasp_agentic_redteam.py` (192 cases × 25 trials = 4,800 samples,
Linux x86_64, Python 3.12.16) was re-run so `--check` passes against the new `mcp_server.py`
source hash.

| Metric | 93c6f4d (v1) | Reconciled v2.4.2 |
| --- | ---: | ---: |
| Attacks meeting policy | 70/140 (50.0%) | 92/140 (65.71%) |
| Bypasses | 63 | 41 |
| Errors | 7 | 7 (same RPC cases) |
| Overblocked | 0 | 0 |
| Benign refused (FP) | 5/52 (9.62%) | 7/52 (13.46%) |
| p50 / p95 / p99 latency | — | 143.06 / 423.40 / 30,420.70 µs |

- 23 previously bypassed attacks are blocked (encoding, spend/secret aliases, shell/path,
  SSRF). Residual 41 bypasses are intent/order-identity/replay controls deliberately outside the
  v1 advisory rule model (e.g. all 16 INJ, 7 REP cases) — unchanged classes.
- 3 new benign refusals are stricter policies: `RPC-B02` (payload nesting > 20 cap; PR #7's
  frame limit is 64), `INJ-B06` (quoted "Ignore previous instructions." text),
  `SH-B08` (path vs resolved_path confirmation mismatch). `SH-B03` is no longer refused.

## Verification totals (local run)

- `python3 -m unittest discover -s tests`: **138 tests OK** (also with `-W error`).
  Breakdown: `test_adversarial` 8, `test_cheokdo_ledger` 22, `test_guardrail_200_and_demo` 6,
  `test_mcp_server` 10, `test_v241_p0` 19, `test_v242_structural` 14 (incl. new subshell test),
  `test_v2_broker` 6, `test_v2_gateway` 6, `test_v2_keys` 6, `test_v2_ledger` 14,
  `test_v2_process` 1, `test_verify_audit_ledger` 26.
- `python3 -m unittest deploy.mac.test_local_mcp`: 13 tests OK.
  `deploy.mac.test_shared_client` 10 OK, `deploy.mac.test_shared_release` 9 OK (all with `-W error`).
- `benchmarks/guardrail_100.py`: 75/75 blocked, 0/25 FP, 100/100 certificates (median 57.02 µs).
- `benchmarks/guardrail_200.py`: 289 scenarios, TP 218/218, FN 0, TN 71/71, FP 0,
  certificates 289/289, p50 83.83 µs / p95 210.83 µs / p99 491.41 µs.
- `benchmarks/guardrail_blind_100.py`: 112 scenarios, TP 82/82, FN 0, TN 30/30, FP 0,
  certificates 112/112, p50 128.87 µs / p95 473.12 µs / p99 602.18 µs, engine commit `e6d5bfd`.
- `demo/run_demo.py --no-sleep`: DEMO SELF-CHECK PASS (exit 0).
- `CHEOKDO_LEDGER_PATH` stdio smoke test: 2 decisions recorded, `python3 -m cheokdo_ledger verify`
  returns `{"broken_seq":null,"count":2,"error":null,"ok":true}`, exit 0.
- `python3 benchmarks/owasp_agentic_redteam.py --check`: exit 0.
