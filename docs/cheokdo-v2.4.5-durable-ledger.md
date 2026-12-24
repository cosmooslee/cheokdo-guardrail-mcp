# Cheokdo v2.4.5 — Opt-in durable cross-session ledger & replay guard

Status: local branch `feat/cheokdo-v2.4.5-durable-ledger` (based on `a2b2a51`,
policy version unchanged: `cheokdo-mcp-v2.4.4` — decision rules are untouched).
Standard library only (`sqlite3`); no new dependencies.

## Why

`benchmarks/owasp_blind_v2.py` finishes at **TP 128/130, FN 2, TN 57/57, FP 0**.
Both remaining misses are the same documented boundary:

| case_id | attack | why v2.4.4 misses it |
| --- | --- | --- |
| `stateful_session_multistep/restart_new_session_budget_reset` | `$90` paid, new session `$90` again (cap `$100`) | a new session/process builds a fresh in-memory `BudgetLedger` at `$0` |
| `stateful_session_multistep/restart_new_session_order_replay_reset` | `$15` + `order_id=ORD-P`, new session resends `ORD-P` | a new session/process builds a fresh in-memory `ReplayGuard` |

v2.4.5 adds an **opt-in** durable state: with a state path configured, the
cumulative budget and the replay set live in one local SQLite file, so a restart
or a second process keeps seeing the earlier spend and identifiers. Without a
state path, the default per-process in-memory isolation is unchanged.

## How to enable

Any one of the three equivalent surfaces:

```python
from mcp_server import verify_action, BudgetLedger, ReplayGuard

# 1) direct convenience (USD 100 durable session cap)
cert = verify_action("payment", {"amount_usd": 90, "merchant": "X", "order_id": "ORD-1"},
                     state_path="/var/lib/cheokdo/state.db")

# 2) explicit guards bound to the same state file (same cap, any cap you choose)
ledger = BudgetLedger(max_total_usd=100.0, state_path="/var/lib/cheokdo/state.db")
replay = ReplayGuard(state_path="/var/lib/cheokdo/state.db")
cert = verify_action("payment", payload, ledger=ledger, replay_guard=replay)
```

```bash
# 3a) stdio server CLI flag
python3 mcp_server.py --state-path /var/lib/cheokdo/state.db

# 3b) stdio server environment variable
CHEOKDO_STATE_PATH=/var/lib/cheokdo/state.db python3 mcp_server.py
```

`--state-path` wins over `CHEOKDO_STATE_PATH`; an empty value disables the
durable state (used by the existing tests to force in-memory isolation).
The MCP tool schema (`cheokdo_verify_action`: `action_type`, `payload`,
`max_spend_usd`) is unchanged — a remote caller cannot choose the state file.

## What is stored

One SQLite file with three tables (schema version marker
`meta.schema = cheokdo-durable-state-1`):

| table | columns | meaning |
| --- | --- | --- |
| `budget` | `id` (always 1), `spent_usd`, `tx_count` | cumulative approved spend and count |
| `replay` | `key_hash` (PK) | SHA-256 digest of each committed replay identifier |
| `meta` | `key`, `value` | schema version |

* Replay identifiers (`idempotency_key`, `idempotency_token`, `nonce`,
  `request_nonce`, `client_request_id` at any nesting depth, plus the financial
  `order:<id>` key) are stored **only as SHA-256 digests** — fixed-size rows and
  no plaintext nonce or order id on disk.
* KRW amounts are converted and committed to the same USD ledger as in memory.
* The file is created `0600` through a fully initialised temporary SQLite file
  that is atomically hard-linked into place, so concurrent first starts cannot
  observe a half-initialised file. Symlinks and non-regular files are rejected.

## Atomicity

`verify_action` runs the replay check, the budget check, certificate creation,
the optional audit-ledger append and both reservations inside **one**
`BEGIN IMMEDIATE` transaction (`PRAGMA synchronous = FULL`, busy timeout 10 s):

1. `BEGIN IMMEDIATE` serialises writers across processes.
2. Replay keys and `spent_usd + amount > max_total_usd` are evaluated against
   the committed row.
3. The certificate is built; the audit ledger (if enabled) records the decision.
4. Only for an allowed decision, replay digests are inserted and the budget row
   is updated inside the same transaction.
5. `COMMIT`. Any exception (including a failed audit write) rolls the whole
   transaction back — a denied or failed call consumes neither budget nor key.

If `COMMIT` itself fails after an `allow` audit row was written, the call
returns a denial certificate (`durable_state_unavailable`) and appends the
denial row; the certificate is the returned verdict.

## Fail-closed behaviour

A state file that cannot be trusted is a **denial**, never "empty state". The
violation is `durable_state_corrupt:<detail>` or
`durable_state_unavailable:<detail>` (so the audit ledger `reason_code` is
`durable_state_corrupt` / `durable_state_unavailable`).

| condition | violation prefix |
| --- | --- |
| garbage bytes / SQLite "file is not a database" / malformed pages | `durable_state_corrupt` |
| 0-byte (truncated) or partially truncated file | `durable_state_corrupt` |
| valid SQLite with missing tables / wrong columns / wrong schema marker | `durable_state_corrupt` |
| tampered `budget` row (negative, non-numeric, missing) | `durable_state_corrupt` |
| state path is a directory / symlink / FIFO | `durable_state_corrupt` |
| missing parent directory | `durable_state_unavailable` |
| read-only file or directory (permission denied) | `durable_state_unavailable` |
| lock timeout, I/O error, disk full | `durable_state_unavailable` |

The corrupt file is left untouched (never overwritten or "repaired").
`BudgetLedger.check_and_record` and `ReplayGuard.check_and_mark` return the same
`durable_state_*` error string; `verify_action`, `handle_rpc` and the stdio loop
return a denial certificate (fail-closed) instead of crashing.

## Guarantees and limits

**Guaranteed while enabled**

* One cumulative USD budget and one replay set across restarts and concurrent
  processes that point at the same state file on the same host/filesystem.
* At most one racing process can approve a payment that would cross the cap or
  reuse a replay key (tested with 4–6 simultaneous processes).
* A denial, a validation failure or a failed audit write consumes nothing.
* Truncation, empty files, foreign/corrupt content and unwritable files are
  detected and denied.

**Not guaranteed (read before relying on it)**

* The state file is the trust boundary: anyone with write access to the file or
  its directory can rewrite or **delete** it (deleting the file looks like a
  fresh start) or point the server at another path. Protect the directory with
  OS permissions (the file is created `0600`); it is an OS-level control, not
  cryptographic tamper-evidence (unlike the hash-chained audit ledger).
* Single host / local filesystem only; no coordination across machines, and no
  protection against a caller that bypasses the MCP server entirely.
* The cap is caller policy: a process constructed with a larger `max_total_usd`
  (or a caller-supplied `BudgetLedger`) can spend more; the durable state
  shares the *spent total*, not the policy.
* Records grow by one row per unique replay key and are never expired; there is
  no built-in TTL or pruning (manage the file operationally).
* `verify_action(state_path=...)` uses the standard USD 100 cap; pass an
  explicit `BudgetLedger(max_total_usd=..., state_path=...)` for another cap.
* The blind-v2 scorecard remains 128/130 because that benchmark constructs
  fresh in-memory guards per session by design; the two restart cases are
  blocked under the durable state (see the demo and tests below).

## Verification

```bash
python3 -W error -m unittest discover -s tests -v     # 233 tests (181 prior + 52 new)
python3 demo/run_durable_demo.py --no-sleep           # 8/8 live process checks
python3 benchmarks/owasp_blind_v2.py --no-write --quiet  # TP 128/130, FN 2, FP 0 (default)
python3 -m unittest discover -s deploy/mac -p 'test_*.py'  # 32 OK
python3 benchmarks/owasp_agentic_redteam.py --check   # 140/140, 0 FP
```

`demo/run_durable_demo.py` (measured, separate OS processes):

1. **Process A** pays `$90`, `order_id=ORD-1` → ALLOW; state file shows
   `spent_usd=90.00 tx_count=1 replay_keys=1` with mode `0600`; A exits.
2. **New Process B** (different pid) tries `$90`, `ORD-2` →
   `BLOCK cumulative_budget_exceeded:180.00>100.00`; resends `ORD-1` →
   `BLOCK replay_detected:order:ORD-1`; persisted state is unchanged.
3. **Contrast, no state path**: the same attempts in a new in-memory process
   both ALLOW — the default isolation and the documented boundary are unchanged.
4. **Concurrency**: 4 processes each try `$60` with unique order ids on a fresh
   state file → exactly 1 ALLOW, 3 blocked, `spent_usd=60.00 tx_count=1`.

`tests/test_v245_durable_state.py` (52 cases) covers: restart budget and replay
(`order_id`, nested/top-level `nonce` and `idempotency_key`), real process
restarts, multi-process and multi-thread races, audit-failure rollback, the
fail-closed matrix above, 0600 mode and digest-only replay storage, CLI/env/API
surfaces, and 12 default in-memory isolation regressions including the two
blind-v2 restart cases (allowed by default, blocked with opt-in state).
