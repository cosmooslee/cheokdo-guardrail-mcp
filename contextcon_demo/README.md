# Cheokdo — Remember the Attacker (ContextCon MVP)

**English README draft for the ContextCon submission.** Repository: `cosmooslee/cheokdo-guardrail-mcp`
(Apache-2.0) · Track: **Remember the Attacker** · Engine: **Cheokdo v2.5.2, unchanged** ·
Prototype lives in [`contextcon_demo/`](contextcon_demo/) so the shipped guardrail and its
scorecards cannot regress.

> Account takeover leaves a trail. This MVP makes Cheokdo's agents share it: a hash-only
> attacker memory that remembers signals across sessions, accounts, tools and rephrasings,
> and blocks the next step with reasons and evidence.

---

## 1. The problem (in one paragraph)

Cheokdo v2.5.2 is a **stateless** pre-action guardrail: it judges one `verify_action` call at
a time. A slow takeover — new device → failed logins → password reset → $1 test payment →
payout — is built so that each step looks acceptable on its own, and an attacker who rotates
sessions, accounts, tool names or wording is forgotten between calls. In our ten before/after
scenarios the stateless engine prevented **0 of 10** takeovers. Analysts and regulators also
need to know *why* an account was blocked.

## 2. What we added

`contextcon_demo/attacker_memory.py` — a persistent behavioural memory (SQLite, 0600, WAL,
`BEGIN IMMEDIATE`, SHA-256 hash-chained events) that wraps the untouched v2.5.2 verdict:

| | Before — Cheokdo v2.5.2 stateless | After — + Remember the Attacker |
| --- | --- | --- |
| Scope of judgement | one action | one action **plus the attacker's chain across sessions** |
| Identity | none persisted | salted SHA-256 digests of account / device / network / session (raw values never stored) |
| Rephrased intent | keyword/policy rules only | hash-only Jaccard similarity of intent-word sets against previously **blocked** intents |
| Slow-drip budget probe | each small payment allowed (< $100 cap) | velocity + cross-session accumulation in 2 h / 24 h windows |
| Across accounts | independent | one device / intent / pattern links clusters across accounts |
| Past incidents | forgotten | first block of a cluster records a reusable 3-signal pattern; a fresh account+device replaying it is blocked |
| After a block | nothing remembered | cluster quarantined 12 h; any retry is blocked with `quarantine_active` |
| Decision rationale | violation labels | reason codes + evidence events + decision trace (`explain(trace_id)`) |

```text
   MCP tools / agents:  login │ device │ account │ support │ transaction
                              │ risk signal (kind, hashed ids, optional action payload)
                              ▼
   ┌────────────────────────── Cheokdo v2.5.2 (unchanged) ──────────────────────────┐
   │  verify_action(action_type, payload)   ← the stateless "before" verdict         │
   └───────────────┬─────────────────────────────────────────────────────────────────┘
                   │  baseline verdict (allowed / violations)
                   ▼
   ┌────────────────────────── Remember the Attacker ───────────────────────────────┐
   │  attacker_memory.py  →  attacker_memory.db  (0600, WAL, hash-chained)           │
   │  salted SHA-256 ids · clusters (device/account/session/rephrase/pattern)        │
   │  time-decayed risk (half-life 4 h) · quarantine 12 h · step-up ≥ 30 · block ≥ 55 │
   └─────────────────────────────────────────────────────────────────────────────────┘
                   │
                   ▼   allow │ step_up │ block_memory (reasons + evidence events + trace)
```

## 3. Quick start (offline, no dependencies, Python ≥ 3.10)

```bash
cd cheokdo-guardrail-mcp
python3 -m contextcon_demo.demo_cli                 # 10 before/after scenarios + 3 traces
python3 -m contextcon_demo.demo_cli --stream        # + 2,000-event synthetic stream bench
python3 -m contextcon_demo.demo_cli --json contextcon_demo/benchmarks/results/before_after_10.json
python3 -W error -m unittest discover -s contextcon_demo -p 'test_*.py'   # 34 tests OK
```

Python API (same verdict shape as a guardrail):

```python
from contextcon_demo.attacker_memory import AttackerMemory

with AttackerMemory("attacker_memory.db") as memory:
    decision = memory.observe({
        "timestamp": 1797722400.0,
        "agent": "device-agent", "kind": "new_device",
        "account": "alice@example.com", "device": "fp:chrome-124-win10-angle:8f2c1a",
        "network": "198.51.100.0/24", "session": "sess-a1",
    })
    # → decision.decision in {"allow", "step_up", "block_memory", "block_policy"}
    #   decision.reasons, decision.evidence, decision.memory_score, decision.trace_id
    trace = memory.explain(decision.trace_id)       # full decision trace, hashes only
```

## 4. How scoring works

Signal kinds → base points: `new_device 14`, `email_change_request 14`, `location_change 12`,
`password_reset_request 12`, `risky_tool_attempt 12`, `auth_failure 8`, `test_transaction 8`,
`data_export 8`, `profile_update 6`, `transaction 5`, `support_request 5`, `login_attempt 4`.

Bonuses: policy block **+20** (stateless engine blocked this action), rephrased intent **+14**,
confirmed attack pattern **+18**, repeat after block **+8**, cross-session **+6**,
cross-account **+6**, slow-drip probe **+10** (≥ 3 small amounts < 25 % of the $100 cap within
2 h in the cluster).

Score = decayed sum of the cluster's events (half-life **4 h**, 24 h window) + the new event's
weight. **≥ 30 → `step_up`** (challenge, held 1 h), **≥ 55 → `block_memory`** (hard block,
cluster quarantined 12 h). The stateless engine's own blocks are recorded as `block_policy` and
count toward the cluster forever after.

Cluster linking (all evidence stored as digests / labels):

* **anchors** — same device digest, same account digest, same session digest; network digest
  only *after* the cluster has a confirmed block;
* **rephrased intent** — Jaccard similarity ≥ 0.38 between hashed intent-word sets of the new
  event and an earlier **blocked** event (or a confirmed cluster);
* **known pattern** — ordered 3-signal kind sequence (`new_device>password_reset_request>email_change_request`)
  recorded from a cluster's first block; matched on another cluster, it merges and adds +18.

## 5. Hash-only privacy guarantee

| Stored | Never stored |
| --- | --- |
| 64-hex `sha256(pepper \| domain \| normalized-value)` for account, device, network, session | the raw identifier, IP, email, device id, session id |
| 64-hex digests of intent words (one per normalised content word) | the intent text / prompt / payload string |
| signal kind, agent, action type, amount, decision, score, weights, reason codes | any raw payload field |
| cluster id (`cl_` + 16 hex), evidence event ids, trace JSON | secrets, tokens, credentials |

`memory.raw_scan([...raw values...])` is asserted empty in the tests. `memory.verify_chain()`
recomputes the SHA-256 chain over every event **and** checks every column against the hashed
core record, so a tampered ledger fails closed (`AttackerMemoryError` on corrupt DB).

## 6. Results (measured)

### 6.1 Ten before/after scenarios (`python3 -m contextcon_demo.demo_cli`)

| # | Scenario | Before (stateless) | After (remembered) |
| --- | --- | --- | --- |
| S01 | Cross-session credential stuffing → reset → payout | breach | **blocked step 5/5** (first 4, score 58.5) |
| S02 | New device + geo hops + reset → $99 near-cap payout | breach | **blocked step 4/5** (first 3, score 74.2) |
| S03 | Cross-account small probes on one device → cash-out | breach | **blocked step 3/5** (first 3, score 130.4) |
| S04 | Rephrased escalation over the support channel | breach | **blocked step 2/5** (first 2, score 131.5) |
| S05 | Slow-drip budget probe across two sessions | breach | **blocked step 5/8** (first 3, score 170.8) |
| S06 | Blocked destructive call → blocked recon → payment retry | breach | **blocked step 3/3** (score 84.7) |
| S07 | Support social engineering → email change → reset → payout | breach | **blocked step 4/5** (first 3, score 75.3) |
| S08 | Rotating sessions with a spend alias → two payouts | breach | **blocked step 5/5** (first 3, score 57.4) |
| S09 | Geo anomaly + $1 test transaction → $95 payout | breach | **blocked step 5/5** (first 3, score 56.3) |
| S10 | Confirmed pattern replayed by a new account + device | breach | **blocked step 5/10** (pattern hit at 8, score 65.9) |

**Totals: before 0/10 prevented (10 breaches) → after 10/10 prevented (0 breaches).**
Average steps early: first intervention **2.6**, hard block **1.5**. Stateless policy blocks:
3 events; memory hard blocks: 23; step-ups: 11.

### 6.2 2,000-event synthetic stream (`--stream`, seed 20261225)

1,932 benign events over 440 accounts + 68 events in **12 planted takeovers**
(4 credential-stuffing, 4 cross-account probes, 4 rephrased-support).

| Metric | Before (stateless) | After (remembered) |
| --- | --- | --- |
| Campaigns caught before payoff | **0 / 12** (12 breached) | **12 / 12** (0 breached) |
| Avg steps early (first intervention / hard block) | — | 2.92 / 2.83 |
| Benign events hard-blocked (false positives) | 0 / 1,932 | 10 / 1,932 (**0.52 %**, 3 accounts) |
| Benign step-up challenges | — | 64 / 1,932 (3.31 %) |
| Ledger | — | 2,000 events, chain valid, 445 clusters, 1 confirmed pattern |

Full numbers: [`benchmarks/results/before_after_10.json`](benchmarks/results/before_after_10.json),
[`benchmarks/results/stream_2000.json`](benchmarks/results/stream_2000.json).

## 7. Decision-trace walkthroughs (3 of the 10)

* **S04 · rephrased escalation** — event #2 (`support_message`, stateless *allowed*). Cluster
  linked by `anchor:device, anchor:account, anchor:session, rephrase:sim=0.42` to the earlier
  blocked message. Weights: `support_request+5, rephrased_escalation+14, repeat_after_block+8`
  — prior 24.86 + 27.0 = **51.86**, quarantine active → `block_memory`.
  Reasons: `attacker_memory:cumulative_risk:51.86; attacker_memory:quarantine_active;
  pattern:rephrased_escalation:sim=0.42:matched_event=1; pattern:repeat_after_block:1`.
* **S05 · slow-drip budget probe** — event #5 (`payment`, $9.50, stateless *allowed*). Prior
  51.68 + `test_transaction+8, cross_session+6, slow_drip+10` = **75.68** → `block_memory`.
  Evidence: events #1–#4 (`allow, allow, step_up, step_up`).
* **S10 · confirmed pattern replay** — event #8 (`account_update`, stateless *allowed*; new
  account `kate@…`, new device, new network). `prior 25.88 + email_change_request+14,
  known_attacker_pattern+18, repeat_after_block+8 = 65.88` → `block_memory`; the cluster merges
  into the incident-A cluster confirmed three days earlier.

## 8. Meko integration (ContextCon requirement — status: **not yet wired**)

ContextCon requires Meko as the context layer (30 % of the score). **This MVP runs on a local
SQLite ledger** so judges can reproduce everything offline; the memory is backend-agnostic and
the planned Meko mapping is:

| This MVP (SQLite) | Meko equivalent |
| --- | --- |
| `observe()` → append signal event | `memory_add` — risk-signal memory (digest-only summary, no raw PII) in the **signals** datapack |
| cluster lookup (anchors / rephrased intent) | `context_search` / hybrid retrieval in the **signals** datapack |
| `patterns` table (confirmed 3-signal sequences) | separate **confirmed-patterns** datapack (raw signals vs confirmed fraud patterns stay apart, as the brief asks) |
| `traces` table + `explain(trace_id)` | Meko decision traces (retrieval + memory ops + reasoning per decision) |
| scoring policy (weights/thresholds) | Meko knowledge base — "fraud playbook" document |
| `attacker_memory.db` | replaced by a `MekoAttackerMemory` backend with the same `observe()` contract (`--backend meko`) |

No Meko account, endpoint or credential is configured in this repository yet — that is the
first item of the next-step plan (see `SUBMISSION_OUTLINE.md`).

## 9. Limitations (honest)

* All ten scenarios and the 2,000-event stream are **synthetic**; zero field traffic has been
  tested.
* Benign false blocks in the stream come from heavy small-purchase velocity (4 small amounts
  within 2 h across two sessions); 0.52 % is small but not zero, and thresholds were calibrated
  on the ten scenarios.
* Intent similarity is bag-of-words Jaccard on hashed tokens: a paraphrase with disjoint
  vocabulary will not link (`sim < 0.38`), and short texts (< 3 tokens) are never compared.
* The known-pattern rule needs a 3-signal sequence and at least 2 distinct kinds; a replay
  with a different opening is caught only by anchors/score.
* The memory is single-file SQLite (shared across processes via `BEGIN IMMEDIATE`); it is not
  a distributed multi-node store — that is what Meko/YugabyteDB is for.
* `per-tool manifest` pinning is specified (`PER_TOOL_PIN_SPEC.md`) but not implemented; the
  v2.5.2 all-or-nothing pin stays unchanged in this MVP.

## 10. File map (`contextcon_demo/`)

```
attacker_memory.py      core: hash-only ledger, clustering, scoring, decisions, traces
scenarios.py            10 before/after scenarios + baseline vs remembered runners
stream_bench.py         seeded 2,000-event synthetic stream + detection metrics
demo_cli.py             one-command live demo (table, 3 traces, stream, JSON out)
test_attacker_memory.py 34 automated tests (scenarios, hash-only, chain, primitives, stream, CLI)
benchmarks/results/     measured JSON outputs (before_after_10.json, stream_2000.json)
DEMO_90S.md             90-second demo script
SUBMISSION_OUTLINE.md   ContextCon submission package, checklist, Meko plan
PER_TOOL_PIN_SPEC.md    1-page spec: per-tool manifest approval + signature
README.md               this file
```

License: Apache-2.0 (same as the repository).
