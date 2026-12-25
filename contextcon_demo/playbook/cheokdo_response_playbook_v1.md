# Cheokdo — Remember the Attacker: Incident Response Playbook (v1.0)

Datapack: `cheokdo-attacker-signals` · Engine: Cheokdo v2.5.2 stateless `verify_action`
+ hash-only attacker memory (`contextcon_demo/attacker_memory.py`, schema
`cheokdo-attacker-memory-1`) · Context layer: Meko (`contextcon_demo/meko_adapter.py`).
Synthetic examples only. This document contains no secrets, no customer data and no real
account identifiers.

## 1. Purpose and principles

1. **One action is not the attack chain.** The stateless Cheokdo engine judges a single
   `verify_action` call. The attacker memory adds the chain across sessions, accounts, tools
   and rephrased wording: a slow account takeover (new device -> failed logins -> password
   reset -> small test payment -> payout) is remembered from its first signal.
2. **Hash-only by construction.** Every identifier (account, device, network, session, and
   each intent word) is reduced to a salted SHA-256 digest before it touches the ledger.
   Raw identifiers are never stored in the ledger and never sent to Meko.
3. **Fail closed.** If the Meko context layer fails, the run must not pretend it succeeded:
   `--meko-on-error fail-closed` (default) exits 2 with `MEKO_UNAVAILABLE`. The optional
   `--meko-on-error fallback` mode switches to the local SQLite ledger and marks
   `degraded: true` in the result.
4. **Every block is explainable.** Each decision carries reason codes, the evidence event
   ids that produced it, and a decision trace retrievable with `explain(trace_id)`.

## 2. Risk bands and thresholds

| Band | Score | Response |
| --- | --- | --- |
| allow | total < 30 | proceed; risky signals are still recorded |
| step-up | total >= 30 and < 55 | demand a challenge (MFA / re-verification) |
| block_memory | total >= 55, or the cluster is quarantined | deny the action and quarantine the cluster |
| block_policy | the stateless engine already blocked | deny (adds +20 policy_block) |

The step-up threshold = 30 points and the block threshold = 55 points
(`step_up_threshold = 30`, `block_threshold = 55` in `PolicyConfig`).

- **Time decay:** every prior event's weight decays with a half-life of 4 h
  (`half_life_seconds = 14400`); the rolling window is 24 h.
- **Step-up hold:** an unresolved step-up lasts 1 h (`step_up_hold_seconds = 3600`); during
  the hold, later events keep the step-up band even below 30.
- **Quarantine after a block:** a blocked cluster is quarantined for 12 h
  (`quarantine_seconds = 43200`). Any retry during quarantine is blocked with the reason
  `attacker_memory:quarantine_active`, regardless of its own score.

## 3. Signal weights (base points, before decay)

| Signal kind | Base weight |
| --- | --- |
| auth_failure | 8 |
| new_device | 14 |
| location_change | 12 |
| password_reset_request | 12 |
| email_change_request | 14 |
| test_transaction | 8 |
| transaction | 5 |
| support_request | 5 |
| profile_update | 6 |
| data_export | 8 |
| risky_tool_attempt | 12 |
| login_attempt | 4 |
| benign | 0 |
| (default) | 5 |

## 4. Score components

- `policy_block` +20 — the stateless engine blocked this action.
- `rephrased_escalation` +14 — Jaccard similarity >= 0.38 over hashed intent-word sets
  against a previously blocked intent (needs at least 3 tokens).
- `known_attacker_pattern` +18 — the ordered signal sequence matches a confirmed pattern
  recorded by a different cluster.
- `repeat_after_block` +8 — the cluster already has a block on record.
- `cross_session` +6 — the same cluster was seen in >= 2 sessions.
- `cross_account` +6 — the same cluster targets >= 2 accounts.
- `slow_drip` +10 — at least 3 small amounts in the 2 h probe window
  (`probe_window_seconds = 7200`). A small amount must be below 10 % of the $100 per-action
  cap (`probe_amount_ratio = 0.10`, i.e. <= $10; amounts above $10 are not treated as
  slow-drip probes).
- **Volume-bonus repeat gate:** the cross-session / cross-account bonuses repeat on every
  event only when the cluster already holds an account-takeover risk kind
  (new_device, location_change, auth_failure, password_reset_request,
  email_change_request, risky_tool_attempt, data_export, profile_update). A payment-only
  cluster (ordinary heavy card spending) earns the bonus at most once per new session /
  new account. With this gate the pre-tuning false-positive rate of 0.52 % (10 / 1,932)
  dropped to 0.00 % (0 / 1,932) on the 2,000-event synthetic stream.

## 5. Confirmed attack patterns

- When a cluster is blocked for the **first** time, the first three signal kinds in the
  preceding 60 minutes are stored as a confirmed 3-signal pattern, provided at least two
  of the three kinds are distinct. The signature is `kind1>kind2>kind3`.
- Patterns live in the separate datapack `cheokdo-confirmed-patterns` (schema
  `cheokdo-meko-pattern-1`) and can be re-imported into a fresh ledger with
  `memory_get_all` (`--meko-import-patterns`).
- A new account + new device replaying the same signature is linked to the recorded
  cluster and gets `known_attacker_pattern` (+18); a pattern recorded by the same cluster
  is not counted again as new evidence.

## 6. Raw-hash policy — what leaves the ledger

Sent to Meko (hash-only, schema `cheokdo-meko-signal-1`): cluster_id (`cl_` + 16 hex),
signal kind, agent label, action label, decision, score, weight, amount_usd, timestamp,
`account_h` / `device_h` / `net_h` / `session_h` (salted SHA-256 digests), event_id,
trace_id (`tr_...`), record_hash, hashed intent tokens (`intent_h`), and reason codes
(truncated to 300 characters).

Never stored and never sent: raw account names or e-mail addresses, raw device or network
identifiers, raw session ids or tokens, raw intent wording, and API keys. The network
digest is linked to an existing cluster only after that cluster has a confirmed block.
The demo's `raw_scan` check asserts zero scenario identifiers, zero fixed intent words and
zero `@` rows in stored memory text.

## 7. Response runbook by decision

- **allow:** record a signal only for risk kinds (new_device, location_change,
  auth_failure, password_reset_request, email_change_request, test_transaction,
  risky_tool_attempt, data_export, profile_update); continue.
- **step_up:** challenge the user (MFA or re-verification), show the reason codes; hold
  for 1 h if unresolved.
- **block_memory / block_policy:** deny the action, quarantine the cluster for 12 h, store
  evidence and the decision trace; on the cluster's first block record the reusable
  pattern; return reason codes and evidence event ids to the caller.
- **Replay during quarantine:** blocked with `attacker_memory:quarantine_active`; review
  only after the 12 h quarantine or with operator approval.
- **explain(trace_id):** returns the weight breakdown, rule hits, the stateless baseline
  verdict and the ledger hashes for the decision.

## 8. Escalation matrix

| Attack play | Seen as | Response |
| --- | --- | --- |
| Credential stuffing across sessions | auth_failure x N + new_device | step-up at 30, block at 55, quarantine 12 h |
| Slow-drip budget probe | >= 3 amounts below $10 in 2 h | slow_drip +10; block on cumulative score |
| Rephrased escalation on support channel | Jaccard >= 0.38 vs a blocked intent | rephrased_escalation +14 |
| Cross-account probe on one device | same device digest on >= 2 accounts | cross_account +6 |
| Confirmed pattern replay | new account + device replays the signature | known_attacker_pattern +18 |

## 9. Audit and evidence

- Local ledger: SQLite `attacker_memory.db` (0600, WAL, `BEGIN IMMEDIATE`) with a SHA-256
  hash chain over events (`verify_chain`); each decision stores trace_id, cluster_id,
  event_id, reasons and evidence.
- Meko decision trace: one `conversation_create` per run; `conversation_add_message` per
  hard block (input / output / reasoning / plan) in the signals datapack.
- `raw_scan` must return an empty list before results are published.

## 10. Operating limits and failure modes

- Meko Free tier (one-time): 10,000 memory adds, 1,000 conversation turns, 1,000
  knowledge-base searches, 1,000 context searches, 5 datapacks, 100 MB knowledge storage,
  5 MB per file.
- Context-layer failure: fail-closed exits 2 with `MEKO_UNAVAILABLE`; fallback mode uses
  SQLite and reports `degraded: true`.
- Per-run budgets: `--meko-max-writes 600`, `--meko-max-searches 120`.
- Limits: the scenarios and the 2,000-event stream are synthetic; the deterministic scorer
  runs against the local ledger (hot index) while Meko holds the shared hash-only signals,
  confirmed patterns, decision traces and this playbook; full Meko-only clustering is not
  implemented.

## 11. Provenance

- Source of these constants: `contextcon_demo/attacker_memory.py` (`PolicyConfig`) and
  `contextcon_demo/meko_adapter.py`, branch `contextcon-remember-the-attacker`.
- Playbook version `cheokdo-response-playbook-1`; document reviewed against
  PolicyConfig defaults (`block_threshold 55`, `step_up_threshold 30`, `half_life 4 h`,
  `quarantine 12 h`, `step_up_hold 1 h`, `window 24 h`, `probe_window 2 h`,
  `similarity_threshold 0.38`, `small_amount_ratio 0.25`, `probe_amount_ratio 0.10`,
  `max_spend_usd 100`).
