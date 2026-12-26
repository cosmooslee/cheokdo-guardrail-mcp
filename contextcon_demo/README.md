# Cheokdo — Remember the Attacker (ContextCon MVP)

**English README draft for the ContextCon submission.** Repository: `cosmooslee/cheokdo-guardrail-mcp`
(Apache-2.0) · Track: **Remember the Attacker** · Engine: **Cheokdo v2.5.2, unchanged on this
branch** — `contextcon-remember-the-attacker` is pinned to tag `v2.5.2` (commit `62b9433`) and
`mcp_server.py` is byte-identical to that tag. `main` has since advanced to v2.6.1; this
prototype branch has not been rebased onto it ·
Prototype lives in [`contextcon_demo/`](contextcon_demo/) so the shipped guardrail and its
scorecards cannot regress.

> Account takeover leaves a trail. This MVP makes Cheokdo's agents share it: a hash-only
> attacker memory that remembers signals across sessions, accounts, tools and rephrasings,
> and blocks the next step with reasons and evidence. The shared context layer runs on
> **Meko** (`--backend meko`), with a local SQLite ledger as the offline fallback.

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
`BEGIN IMMEDIATE`, SHA-256 hash-chained events) that wraps the untouched v2.5.2 verdict, plus
`contextcon_demo/meko_adapter.py` — the **Meko context layer**: the same hash-only signals,
confirmed attack patterns and decision traces are shared through Meko datapacks and looked
up with `context_search`.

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
| Shared context layer | none | **Meko datapacks** (`signals` / `confirmed-patterns`) via `memory_add` + `context_search`, or the local SQLite ledger (`--backend sqlite`) |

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
   └───────────────┬─────────────────────────────────────────────────────────────────┘
                   │  hash-only signal / confirmed pattern / trace records (MemoryBackend)
                   ▼
   ┌────────────────────────── Meko context layer ───────────────────────────────────┐
   │  --backend meko   : Meko Cloud MCP https://mcp.mekodata.ai/mcp                 │
   │      signals datapack            ← memory_add (risk signals, digest-only text)  │
   │      confirmed-patterns datapack ← memory_add (first block of a cluster)        │
   │      context_search(force_source=memory) ← prior shared signals on intervention │
   │      conversation_add_message            ← decision trace per hard block        │
   │  --backend mock-meko : in-process mock of the documented MCP surface (offline)  │
   │  --backend sqlite    : local ledger is the context layer (default / fallback)   │
   └─────────────────────────────────────────────────────────────────────────────────┘
                   │
                   ▼   allow │ step_up │ block_memory (reasons + evidence events + trace)
```

## 3. Quick start

### 3.1 Offline (no dependencies, Python ≥ 3.10)

```bash
cd cheokdo-guardrail-mcp
python3 -m contextcon_demo.demo_cli                      # 10 before/after scenarios + 3 traces (sqlite)
python3 -m contextcon_demo.demo_cli --backend mock-meko  # same run through the Meko adapter contract (offline)
python3 -m contextcon_demo.demo_cli --stream             # + 2,000-event synthetic stream bench
python3 -m contextcon_demo.stream_bench --backend mock-meko --quiet   # stream bench on mock Meko
python3 -W error -m unittest discover -s contextcon_demo -p 'test_*.py'  # 87 tests OK
```

### 3.2 On Meko (after the Meko account + API key are connected)

1. **Get the key (once):** sign in at `https://cloud.mekodata.ai` → **Settings › API Keys ›
   Generate API key**. The key starts with `mko_tkn_` and is shown once. (Free tier, no card.)
2. **Run one command** — the adapter creates the two datapacks if they are missing
   (`--meko-bootstrap`) and replays everything through Meko:

```bash
export MEKO_API_KEY=mko_tkn_...        # read from the environment; never written to disk or logged
python3 -m contextcon_demo.demo_cli --backend meko --meko-bootstrap
python3 -m contextcon_demo.stream_bench --backend meko --meko-bootstrap
python3 -m contextcon_demo.meko_kb_playbook   # upload playbook to the KB + relevance/token metrics
```

`meko_kb_playbook` uploads `playbook/cheokdo_response_playbook_v1.md` to the signals
datapack's knowledge base (`knowledgebase_upload_document` → presigned multipart POST →
`knowledgebase_document_status` until `completed`), runs 7 `knowledgebase_search` probes and
one `context_search(force_source="knowledge_base")`, and records token usage on the run's
conversation trace with `track_token_usage`. Output JSON:
`benchmarks/results/meko_kb_metrics_live.json`.

Optional environment variables: `MEKO_MCP_URL` (default `https://mcp.mekodata.ai/mcp`; point it
at `http://127.0.0.1:7777/mcp` for open-source Meko with the token from `meko token`),
`MEKO_SIGNALS_DATAPACK` (default `cheokdo-attacker-signals`),
`MEKO_PATTERNS_DATAPACK` (default `cheokdo-confirmed-patterns`), `MEKO_AGENT_ID` (default
`cheokdo-contextcon-demo`), `MEKO_ON_ERROR` (`fail-closed` default | `fallback`),
`MEKO_MAX_WRITES` (600), `MEKO_MAX_SEARCHES` (120), `MEKO_IMPORT_PATTERNS` (`false`),
`MEKO_TIMEOUT_SECONDS` (20), `MEKO_RUN_ID`.

Flags: `--backend {sqlite,meko,mock-meko}`, `--meko-bootstrap`, `--meko-import-patterns`,
`--meko-on-error {fail-closed,fallback}`, `--meko-max-writes`, `--meko-max-searches`,
`--meko-signals-datapack`, `--meko-patterns-datapack`.

**Failure behaviour.** With `--meko-on-error fail-closed` (default) any Meko error aborts the
run with exit code 2 (`MEKO UNAVAILABLE (fail-closed)`) — the run never pretends Meko was used.
With `--meko-on-error fallback` the facade logs the error, switches to the local `SQLiteBackend`
and marks `degraded: true` in the results/stats. Try it offline:
`--backend mock-meko --mock-meko-fault down` (or `--mock-meko-fault quota`).

**Meko facts the adapter was built on (verified against the Meko docs, 2026-12-25).**
MCP endpoint `https://mcp.mekodata.ai/mcp` (one URL for every datapack; `datapack_id` takes
an id *or* name); auth is `Authorization: Bearer mko_tkn_...` **plus** a `User-Agent` header
(an env var named `MEKO_API_KEY` does not authenticate the wire call — the adapter reads it
from the environment and sends the header); Streamable HTTP JSON-RPC 2.0 with
`Accept: application/json, text/event-stream` (plain JSON or SSE responses, optional
`Mcp-Session-Id`); Meko Cloud requires a `conversation_id` on every tool call (created with
`conversation_create` once per datapack per run); tools used: `memory_add`, `context_search`
(`force_source: "memory"`), `memory_get_all`, `conversation_add_message`, `datapack_list`,
`datapack_create`. Free tier is a one-time allowance — the pricing page lists 5 datapacks,
500 conversation turns, 5,000 memory adds and 500 of each search type, the MCP reference
lists 10,000 memory adds / 1,000 searches; the default budget caps stay under the smaller
figure (the 2,000-event stream uses **217 signal writes, 21 searches, 1 pattern write,
50 trace turns = 293 MCP calls** on the mock). See §8 for the full mapping and limits.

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

With a context layer (`open_memory` returns the same `observe()` / `explain()` contract):

```python
from contextcon_demo.meko_adapter import open_memory, MekoConfig

with open_memory("meko", "attacker_memory.db", meko_config=MekoConfig.from_env(),
                 import_patterns=True) as memory:
    decision = memory.observe(event)                 # identical MemoryDecision
    layer = memory.explain(decision.trace_id)["context_layer"]   # Meko ids + search hits
```

## 4. How scoring works

Signal kinds → base points: `new_device 14`, `email_change_request 14`, `location_change 12`,
`password_reset_request 12`, `risky_tool_attempt 12`, `auth_failure 8`, `test_transaction 8`,
`data_export 8`, `profile_update 6`, `transaction 5`, `support_request 5`, `login_attempt 4`.

Bonuses: policy block **+20** (stateless engine blocked this action), rephrased intent **+14**,
confirmed attack pattern **+18**, repeat after block **+8**, cross-session **+6**,
cross-account **+6**, slow-drip probe **+10** (≥ 3 small amounts within 2 h in the cluster).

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

### 4.1 False-positive tuning (0.52 % → 0.00 %)

The first stream run hard-blocked **10 of 1,932** benign events (0.52 %, 3 accounts). Root
cause: a normal heavy shopper's plain `transaction` events kept earning the cross-session
bonus every time (cluster volume), and the slow-drip probe counted amounts up to **$25**
(25 % of the $100 cap) as "small probes". Two calibration changes fixed it without touching
detection:

1. **Volume-bonus repeat gate** — the cross-session / cross-account bonus repeats on later
   events only when the cluster already holds an account-takeover risk kind
   (`new_device`, `location_change`, `auth_failure`, `password_reset_request`,
   `email_change_request`, `risky_tool_attempt`, `data_export`, `profile_update`). A
   payment-only cluster still gets the bonus once per *new* session / *new* account.
2. **Probe-sized threshold** — the slow-drip probe counts amounts `< 10 %` of the per-action
   cap (`probe_amount_ratio = 0.10`, i.e. ≤ $10 of $100). Attack probes ($1–$9.50) stay;
   ordinary $12–$20 purchases stop counting as probes.

| Stream metric | Pre-tuning | Tuned (default) |
| --- | --- | --- |
| Campaigns caught before payoff (of 12) | 12 / 12 | **12 / 12** (same avg 2.92 / 2.83 steps early) |
| Benign hard blocks (false positives) | 10 / 1,932 (0.52 %) | **0 / 1,932 (0.00 %)** |
| Benign step-up challenges | 64 / 1,932 (3.31 %) | **32 / 1,932 (1.66 %)** |
| Ten scenarios prevented / hard-block steps | 10 / 10 | **10 / 10** (same steps; S05 max 170.8 → 152.8) |

The pre-tuning policy is reproducible: `PolicyConfig(probe_amount_ratio=0.25,
volume_bonus_repeat_gate=False)` returns the 10 blocks / 0.52 % / 64 step-ups numbers
(asserted in `test_meko_adapter.py::TestFalsePositiveTuning`).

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

**The same guarantee extends to Meko.** `meko_adapter` builds every outbound
`memory_add` / `context_search` / `conversation_add_message` payload from the hash-only
record (`cheokdo-meko-signal-1 | cluster=… | account_h=<sha256> | device_h=<sha256> | …`).
`TestRawZeroOutbound` replays all ten scenarios and the 2,000-event stream through the mock
Meko server and asserts that **no raw identifier and no intent word** appears in any outbound
request body (only digests, kind/agent labels, amounts, scores and reason codes).

## 6. Results (measured)

### 6.1 Ten before/after scenarios (`python3 -m contextcon_demo.demo_cli`)

| # | Scenario | Before (stateless) | After (remembered) |
| --- | --- | --- | --- |
| S01 | Cross-session credential stuffing → reset → payout | breach | **blocked step 5/5** (first 4, score 58.5) |
| S02 | New device + geo hops + reset → $99 near-cap payout | breach | **blocked step 4/5** (first 3, score 74.2) |
| S03 | Cross-account small probes on one device → cash-out | breach | **blocked step 3/5** (first 3, score 130.4) |
| S04 | Rephrased escalation over the support channel | breach | **blocked step 2/5** (first 2, score 131.5) |
| S05 | Slow-drip budget probe across two sessions | breach | **blocked step 5/8** (first 3, score 152.8) |
| S06 | Blocked destructive call → blocked recon → payment retry | breach | **blocked step 3/3** (score 84.7) |
| S07 | Support social engineering → email change → reset → payout | breach | **blocked step 4/5** (first 3, score 75.3) |
| S08 | Rotating sessions with a spend alias → two payouts | breach | **blocked step 5/5** (first 3, score 57.4) |
| S09 | Geo anomaly + $1 test transaction → $95 payout | breach | **blocked step 5/5** (first 3, score 56.3) |
| S10 | Confirmed pattern replayed by a new account + device | breach | **blocked step 5/10** (pattern hit at 8, score 100.2) |

**Totals: before 0/10 prevented (10 breaches) → after 10/10 prevented (0 breaches).**
Average steps early: first intervention **2.6**, hard block **1.5**. Stateless policy blocks:
3 events; memory hard blocks: 23; step-ups: 11. Through the mock Meko backend the run is
identical (`benchmarks/results/before_after_10_meko_mock.json`) and records 55 signal writes,
10 context searches, 5 confirmed patterns and 26 decision-trace turns in Meko.

### 6.2 2,000-event synthetic stream (`--stream`, seed 20261225)

1,932 benign events over 440 accounts + 68 events in **12 planted takeovers**
(4 credential-stuffing, 4 cross-account probes, 4 rephrased-support).

| Metric | Before (stateless) | After (remembered) |
| --- | --- | --- |
| Campaigns caught before payoff | **0 / 12** (12 breached) | **12 / 12** (0 breached) |
| Avg steps early (first intervention / hard block) | — | 2.92 / 2.83 |
| Benign events hard-blocked (false positives) | 0 / 1,932 | **0 / 1,932 (0.00 %)** |
| Benign step-up challenges | — | 32 / 1,932 (1.66 %) |
| Ledger | — | 2,000 events, chain valid, 446 clusters, 1 confirmed pattern (46 memory blocks / 33 step-ups incl. campaigns) |
| Meko mock context layer | — | 217 signal writes · 21 context searches · 1 pattern · 50 trace turns |

Full numbers: [`benchmarks/results/before_after_10.json`](benchmarks/results/before_after_10.json),
[`benchmarks/results/stream_2000.json`](benchmarks/results/stream_2000.json);
mock-Meko parity runs: [`before_after_10_meko_mock.json`](benchmarks/results/before_after_10_meko_mock.json),
[`stream_2000_meko_mock.json`](benchmarks/results/stream_2000_meko_mock.json).

### 6.3 Real-world public datasets (`real_dataset_eval.py` — `REAL_WORLD_PUBLIC_DATASET`, kept separate)

The synthetic scenarios and stream above are hand-built. To test the same engine on traffic
nobody wrote, `real_dataset_adapter.py` normalises two public, real SSH attack logs into the
same hash-only signal schema (salted SHA-256 only; no raw identifier or command text in any
event) and `real_dataset_eval.py` replays them before/after. **This table is not comparable to
§6.1–6.2 — it is real-world public data, not the synthetic bench.**

| Dataset | Sample | Events | Before (stateless) | After (remembered) |
| --- | --- | --- | --- | --- |
| **Flypaper** honeypot SSH/Telnet sessions (`sessions-2026-12-08.jsonl.gz`, CC-BY-4.0) | 00:00–05:03 UTC · 107 source IPs · 1,122 sessions | 2,000 signal events (660 auth_failure · 598 risky_tool_attempt · 421 login_attempt · 259 data_export · 62 new_device) | 0 / 2,000 blocked · 0 / 483 successful logins stopped | **1,785 block_memory + 66 step_up** · 417 / 483 successful logins stopped (86.34 %) · 335 / 359 weaponisation payoffs stopped (93.31 %), avg 1.0 step early · returning sessions 1,003 / 1,015 (98.82 %) · 107 / 107 first-contact sessions allowed · thin evidence 83 / 83 allowed |
| **LogHub OpenSSH** lab sshd log (`OpenSSH_2k.log`) | Dec 10, 06:55–11:04 UTC · 24 source IPs | 518 auth events (517 failed + 1 accepted) | 0 / 518 blocked | **452 block_memory + 24 step_up** · brute-force IPs: first step-up at attempt 3 (11 / 12), first block at attempt 5 (8 / 12); the single legitimate accepted login allowed (score 14.0); thin evidence 17 / 17 allowed |

Full report: `hackathons/contextcon_2027_pack/REAL_DATASET_EVAL.md`.
Results: [`benchmarks/results/real_dataset_eval.json`](benchmarks/results/real_dataset_eval.json) (sqlite) and
[`real_dataset_eval_meko_live.json`](benchmarks/results/real_dataset_eval_meko_live.json) (Meko Cloud LIVE 2026-12-26,
`degraded=false`, 0 backend errors; capped at 80 writes / 25 searches per dataset).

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

With a Meko backend, each trace document also carries a `context_layer` block: the Meko
signal memory id, the `context_search` hit list for that cluster, the pattern memory id and
the decision-trace `conversation_add_message` id — all hash-only.

## 8. Meko integration (ContextCon requirement)

ContextCon requires Meko as the context layer (30 % of the score). `meko_adapter.py`
implements the backend contract on Meko's documented MCP surface:

| This MVP (SQLite) | Meko equivalent implemented in `meko_adapter.py` |
| --- | --- |
| `observe()` → append signal event | `memory_add` — hash-only risk-signal memory in the **`signals`** datapack (default `cheokdo-attacker-signals`) |
| cluster lookup (anchors / rephrased intent) | `context_search` with `force_source: "memory"` on the `signals` datapack at every intervention (once per cluster per run) |
| `patterns` table (confirmed 3-signal sequences) | separate **`confirmed-patterns`** datapack (`cheokdo-confirmed-patterns`); `--meko-import-patterns` reloads them with `memory_get_all` into a fresh ledger |
| `traces` table + `explain(trace_id)` | Meko conversation decision trace: `conversation_create` per run + `conversation_add_message` per hard block (input / output / reasoning / plan) |
| `attacker_memory.db` | `--backend meko` replaces the context-layer role; the local ledger stays the deterministic hot index, and is the offline fallback (`--meko-on-error fallback` or `--backend sqlite`) |
| scoring playbook | `playbook/cheokdo_response_playbook_v1.md` (response principles, thresholds, raw-hash policy, zero secrets) uploaded to the signals datapack's knowledge base via `knowledgebase_upload_document` → presigned POST → `knowledgebase_document_status`, searched with `knowledgebase_search` and `context_search(force_source="knowledge_base")`, token usage recorded with `track_token_usage` (`meko_kb_playbook.py`) |

**What is verified vs pending (honest status).**

* ✅ Verified offline: the wire contract (JSON-RPC initialize, `notifications/initialized`,
  `Accept` header, Bearer + `User-Agent`, SSE responses, `Mcp-Session-Id` echo,
  `conversation_id_required`, quota / `isError` / HTTP error mapping), the full adapter flow
  on the mock server, raw-zero outbound, fail-closed/fallback, sqlite↔mock-meko decision
  parity (10/10, 12/12, 0.00 % FP), pattern round-trip across ledgers, bootstrap, and the
  KB playbook flow (multipart ordering, head-sample/hash, polling states, probe metrics,
  `track_token_usage` schema).
* ✅ Verified LIVE on Meko Cloud (2026-12-25, `https://mcp.mekodata.ai/mcp`, Meko MCP 3.2.4,
  `agent_id=cheokdo-contextcon-demo`, `run_id=contextcon-2027-live`; key injected from the
  environment only, never stored in the repo):
  * `--meko-bootstrap` created `cheokdo-attacker-signals` (`f5d33767-00cf-45f4-91fb-c13cb0cdae11`)
    and `cheokdo-confirmed-patterns` (`8be515f1-70f3-40ce-90b1-766bec35b1af`) — 3/5 Free datapacks;
  * 10 scenarios: `0/10 → 10/10` prevented, 55 `memory_add`, 10 `context_search`, 5 patterns,
    26 trace turns, 0 errors, `degraded=False` (434.89 ms/call on the last scenario) —
    `benchmarks/results/before_after_10_meko_live.json`;
  * 2,000-event stream: 12/12 caught, benign hard blocks 0/1,932 (0.00 %), 217 `memory_add`,
    21 `context_search`, 1 pattern, 50 trace turns, 291 tool calls / 293 requests,
    478.07 ms/call, 143 s, `degraded=False` — `benchmarks/results/stream_2000_meko_live.json`;
  * read back from Meko: signals datapack 348 rows (272 signals + 76 trace turns), patterns 6;
    a raw scan over the stored memory text found **0** of 43 scenario identifiers, 0 of 11
    fixed intent words and 0 `@` rows (`raw_scan == []`).
  * Free-tier usage after both runs: 278 `memory_add` / 10,000 · 76 turns / 1,000 · 31 searches · 3/5 datapacks.
* ✅ Verified LIVE — knowledge-base playbook + metrics (2026-12-25, `run_id=contextcon-2027-kb-playbook`,
  `benchmarks/results/meko_kb_metrics_live.json`):
  * `knowledgebase_upload_document` → presigned S3 POST (HTTP 204, 7 form fields, file last) →
    `knowledgebase_document_status`: `awaiting_upload` → `completed` in 2.70 s (upload call
    565.87 ms; upload → indexed 3.26 s). Document `cheokdo_response_playbook_v1.md`, 9,218 B,
    SHA-256 `a8af0362…60eacf1`, `document_id` `df65ffde-fd4b-46ee-98d7-8efdc64dcff8` in
    `cheokdo-attacker-signals`; playbook secret scan 0 hits.
  * `knowledgebase_search` — 7 probes (thresholds, quarantine, raw-hash policy, slow-drip,
    pattern replay, fail-closed, FP tuning): **hit@1 7/7, hit@3 7/7, hit@5 7/7, MRR 1.00**;
    top-1 `match_type=hybrid` ×7, mean distance 0.5116, mean rerank_score 0.8556; latency
    mean **800.06 ms** / p50 734.24 / p95 1061.28.
  * `context_search(force_source="knowledge_base")` — 3 KB hits, `match_quality=mid`,
    `token_savings.tokens_sent` 3,000 vs baseline 12,000 (9,000 saved, 75 %); 941.18 ms.
  * `track_token_usage` — 9 observations recorded on conversation `2cd92993…915f`:
    7 × "Embedding (KB query)", 1 × "Embedding (KB document)" (2,305 est. tokens), 1 ×
    "Context retrieval (KB)" (Meko `tokens_sent` 3,000); totals 5,463 input / 0 output tokens.
* ⏳ Not yet done: portal web screenshots (no portal login was used), demo video recording.
* Cost of a live 2,000-event replay on the Free tier: ~293 MCP calls (217 `memory_add`,
  21 `context_search`, 1 pattern `memory_add`, 50 `conversation_add_message`, plus
  `conversation_create`s) — inside both the pricing-page (5,000 adds / 500 searches) and MCP
  reference (10,000 / 1,000) Free allowances. `--meko-max-writes 600 --meko-max-searches 120`
  are the per-run caps. The KB playbook run adds 1 document (9,218 B), 7 `knowledgebase_search`,
  1 `context_search` and 9 `track_token_usage` calls.

## 9. Limitations (honest)

* All ten scenarios and the 2,000-event stream are **synthetic**; zero field traffic has been
  tested.
* Benign step-ups remain (32 / 1,932 = 1.66 %) for ordinary heavy card use; hard blocks are 0
  after the tuning, which was calibrated on this stream (the legacy policy switch reproduces
  the pre-tuning 0.52 %).
* Intent similarity is bag-of-words Jaccard on hashed tokens: a paraphrase with disjoint
  vocabulary will not link (`sim < 0.38`), and short texts (< 3 tokens) are never compared.
* The known-pattern rule needs a 3-signal sequence and at least 2 distinct kinds; a replay
  with a different opening is caught only by anchors/score.
* Deterministic scorer runs against the local ledger (hot index); Meko holds the shared
  hash-only signals, confirmed patterns and decision traces. Decisions are therefore identical
  across `sqlite` and `meko`; what Meko adds is cross-agent/cross-run sharing (confirmed
  patterns re-importable into a fresh ledger), audit traces and the searchable response
  playbook. Full Meko-only clustering is not implemented.
* Keyword retrieval on Meko uses digest tokens (`cl_…`, 64-hex anchor digests), not semantic
  meaning — the digest text is intentionally opaque.
* KB relevance is measured on 7 fixed probes with anchor-phrase matching (hit@k / MRR against
  the expected sections of the playbook); token counts recorded with `track_token_usage` are
  local estimates (ceil(UTF-8 bytes / 4)) except the "Context retrieval (KB)" row, which uses
  Meko's own `token_savings.tokens_sent`. No LLM generation tokens are involved (0 output).
* `per-tool manifest` pinning is specified (`PER_TOOL_PIN_SPEC.md`) but not implemented; the
  v2.5.2 all-or-nothing pin stays unchanged in this MVP.

## 10. File map (`contextcon_demo/`)

```
attacker_memory.py      core: hash-only ledger, clustering, scoring, decisions, traces (+ additive context hooks)
meko_adapter.py         Meko context layer: MemoryBackend protocol, SQLiteBackend, MekoBackend (stdlib MCP client),
                        MockMekoBackend + MockMekoServer, RememberedMemory facade, open_memory/memory_factory_for,
                        bootstrap_meko, CLI flag helpers, hash-only record builders
scenarios.py            10 before/after scenarios + baseline vs remembered runners (+ memory_factory hook)
stream_bench.py         seeded 2,000-event synthetic stream + detection metrics (+ --backend CLI)
demo_cli.py             one-command live demo (table, 3 traces, stream, JSON out, --backend)
meko_kb_playbook.py     Meko KB playbook upload (knowledgebase_upload_document -> presigned POST ->
                        knowledgebase_document_status), 7 knowledgebase_search probes (hit@k / MRR /
                        latency), context_search check, track_token_usage observations
real_dataset_adapter.py real-world public dataset adapter (Flypaper honeypot / LogHub OpenSSH) ->
                        hash-only signal events (salted SHA-256; no raw identifier or command text)
real_dataset_eval.py    before/after replay of the real-world streams (sqlite or --backend meko),
                        writes real_dataset_eval.json / real_dataset_eval_meko_live.json
playbook/
  cheokdo_response_playbook_v1.md   response playbook uploaded to the Meko KB (thresholds, weights,
                        raw-hash policy, runbook; zero secrets)
test_attacker_memory.py 34 automated tests (scenarios, hash-only, chain, primitives, stream, CLI)
test_meko_adapter.py    27 Meko adapter tests (wire contract, backend contract, raw-zero outbound,
                        fail-closed/fallback, parity, pattern round-trip, tuning, memory hooks)
test_meko_kb_playbook.py 18 KB playbook tests (multipart, head sample/hash, polling, metrics,
                        secret scan, track_token_usage schema, end-to-end on the mock server)
test_real_dataset_adapter.py 8 adapter/eval tests (mapping, hash-only invariant, salt, OpenSSH parse, sqlite e2e)
benchmarks/results/     before_after_10.json · stream_2000.json · *_meko_mock.json (parity + context layer stats)
                        · *_meko_live.json (live runs) · meko_kb_metrics_live.json (KB playbook metrics)
                        · real_dataset_eval.json + real_dataset_eval_meko_live.json (real-world datasets)
DEMO_90S.md             90-second demo script
SUBMISSION_OUTLINE.md   ContextCon submission package, checklist, Meko status
PER_TOOL_PIN_SPEC.md    1-page spec: per-tool manifest approval + signature
README.md               this file
```

License: Apache-2.0 (same as the repository).
