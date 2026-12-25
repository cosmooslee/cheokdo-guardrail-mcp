# ContextCon Submission Outline — "Remember the Attacker" (Cheokdo)

한국어 요약 (for the maintainer):
- 산출물은 `cheokdo-guardrail-mcp/contextcon_demo/`에 격리돼 있고 v2.5.2 엔진·스코어카드 변경 0(기존 445 테스트 OK, `check_no_secrets` blocking=0).
- 전/후 10건: 무상태(기존) 0/10 차단 → 영속 기억 10/10 차단(평균 2.6스텝 먼저 개입), 2,000건 합성 스트림 12/12 차단 · 정상 트래픽 하드 차단 **0.00 %**(0/1,932, 튜닝 전 0.52 % → 0.00 %).
- **Meko 어댑터 완성:** `meko_adapter.py` + `--backend sqlite|meko|mock-meko`. Meko 공식 문서 기준 스펙(MCP `https://mcp.mekodata.ai/mcp`, `Authorization: Bearer mko_tkn_…` + `User-Agent`, `memory_add`/`context_search`/`conversation_add_message`)으로 구현했고 **오프라인 mock 계약 테스트 27건**으로 검증(원문 0 전송, fail-closed/fallback, sqlite↔mock-meko 결정 동일성). **실 Meko Cloud 호출만 키가 없어 미검증** — 키를 주면 `MEKO_API_KEY=… python3 -m contextcon_demo.demo_cli --backend meko --meko-bootstrap` 한 줄로 끝.

---

## 1. Submission facts (from the official ContextCon page, checked 2026-12-25)

| Item | Value |
| --- | --- |
| Event | ContextCon — HackerEarth / Yugabyte (Meko) |
| Track | **Remember the Attacker** — "Account takeover leaves a trail. Make sure your agents share it." |
| Prize pool | $10,000 (Grand $4,000 · Runner-up $2,500 · 2nd runner-up $1,500 · Best use of shared memory $1,000 · People's choice $1,000) |
| Deadline | **Jan 17, 2027, 11:59 PM PT** = **2027-01-18 16:59 KST** (24 days from 2026-12-25) |
| Deliverables | ① demo video **< 5 min** ② **public GitHub repo** with setup instructions ③ docs (optional: architecture, how Meko is used, token/relevance metrics) |
| Team | 1–4 · free · online |
| Hard requirement | **"Must use Meko as the context layer"** (yes, mandatory) |
| Judging | Use of Meko **30 %** · Impact & usefulness **25 %** · Technical execution **20 %** · Innovation **15 %** · Presentation **10 %** |

Track objectives → where this MVP stands:

| Objective | Status in this MVP |
| --- | --- |
| 1. Share signals — several detection agents write/read shared memory | ✅ one shared context layer fed by login / device / account / support / transaction agents; `--backend meko` writes hash-only risk signals to a Meko **signals** datapack (`memory_add`), `--backend sqlite` uses the local ledger |
| 2. Connect the dots — spot takeover before it completes | ✅ anchors + rephrased-intent similarity + velocity → cluster risk; 10/10 scenarios, 12/12 stream campaigns caught before payoff (avg 2.9 steps early) |
| 3. Remember past attacks — reuse known attacker patterns | ✅ confirmed 3-signal pattern from a cluster's first block → separate Meko **confirmed-patterns** datapack; `--meko-import-patterns` reloads them into a fresh ledger; replayed by a new account+device in S10 → blocked (+18, merged cluster) |
| 4. Explain every decision — traces | ✅ every call stores a decision trace (`explain(trace_id)`), hard blocks also go to Meko as `conversation_add_message` turns; each trace carries a `context_layer` block (Meko ids + `context_search` hits) |

Brief's expected outcomes:

| Expected outcome | Status |
| --- | --- |
| Synthetic event stream (up to ~2,000 events) of logins, devices, transactions, resets with planted takeovers; only risk signals + confirmed patterns saved | ✅ 2,000 events (1,932 benign / 68 in 12 campaigns), seeded `stream_bench.py`, JSON in `benchmarks/results/stream_2000.json`; 217 signal writes + 1 confirmed pattern on Meko (mock) |
| Multi-agent detection system sharing memory through Meko | ✅ `meko_adapter.py` (`MekoBackend` on the documented MCP surface, `MockMekoBackend` offline contract, `SQLiteBackend` fallback) — **live Meko key still pending** |
| Detection results: attacks caught before takeover, false positives, steps early | ✅ before 0/12 → after 12/12; false positives **0/1,932 = 0.00 %** (tuned from 0.52 %); avg 2.92 steps early |
| Trace walkthroughs for ≥ 3 decisions | ✅ S04 (rephrased), S05 (slow-drip), S10 (known pattern) — printed by `demo_cli`, stored in `traces`, Meko `context_layer` evidence attached |
| Encouraged: comparison against same agents without shared memory | ✅ every scenario/stream runs the unchanged v2.5.2 engine as the "before" arm |

## 2. Deliverables checklist

| # | Deliverable | Status / path |
| --- | --- | --- |
| 1 | **Demo video < 5 min** | script ready: `contextcon_demo/DEMO_90S.md` (90 s cut; can be extended to 3–4 min with the stream bench + Meko portal walkthrough). **Not recorded yet** |
| 2 | **Public GitHub repo + setup** | `cosmooslee/cheokdo-guardrail-mcp` (Apache-2.0, public). MVP in `contextcon_demo/` on branch `contextcon-remember-the-attacker` (`main` stays at v2.5.2+). README: `contextcon_demo/README.md` |
| 3 | **Docs** | `contextcon_demo/README.md`, `SUBMISSION_OUTLINE.md` (this file), `DEMO_90S.md`, `PER_TOOL_PIN_SPEC.md`, JSON results `benchmarks/results/*.json` |

## 3. Verified numbers (reproducible offline)

```bash
cd cheokdo-guardrail-mcp
python3 -W error -m unittest discover -s contextcon_demo -p 'test_*.py'   # 61 tests OK (34 MVP + 27 Meko adapter)
python3 -m contextcon_demo.demo_cli --json contextcon_demo/benchmarks/results/before_after_10.json
python3 -m contextcon_demo.demo_cli --backend mock-meko --json contextcon_demo/benchmarks/results/before_after_10_meko_mock.json
python3 -m contextcon_demo.stream_bench --backend sqlite --json contextcon_demo/benchmarks/results/stream_2000.json
python3 -m contextcon_demo.stream_bench --backend mock-meko --json contextcon_demo/benchmarks/results/stream_2000_meko_mock.json
python3 -W error -m unittest discover -s tests                            # existing v2.5.2 suite: 445 OK
python3 scripts/check_no_secrets.py                                       # blocking=0 (211 files)
```

| Metric | Before (stateless v2.5.2) | After (Remember the Attacker) |
| --- | --- | --- |
| 10 before/after scenarios — payoff allowed (breach) | 10 / 10 | **0 / 10** |
| Average steps early (first intervention / hard block) | — | 2.6 / 1.5 |
| Scenario memory hard blocks / step-ups | 3 policy blocks | 23 / 11 |
| 2,000-event stream — campaigns caught before payoff | 0 / 12 | **12 / 12** |
| Stream avg steps early (first intervention / block) | — | 2.92 / 2.83 |
| Stream benign hard blocks (false positives) | 0 / 1,932 | **0 / 1,932 (0.00 %)** — pre-tuning 10 / 1,932 (0.52 %) |
| Stream benign step-ups | — | 32 / 1,932 (1.66 %) — pre-tuning 64 (3.31 %) |
| Hash-only check (`raw_scan` of every raw identifier/intent word) | — | **0 hits** (ledger **and** every outbound Meko request body); SHA-256 chain valid |
| sqlite ↔ mock-meko decision parity | — | identical 10-scenario aggregate & stream metrics |
| Existing guardrail regression | 445 OK | **445 OK** (engine/scorecards untouched) |

Scenario detail (from `benchmarks/results/before_after_10.json`):

| # | Pattern | Steps | First intervention | Hard block | Max score | Before | After |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S01 | cross-session credential stuffing → reset → payout | 5 | 4 | 5 | 58.45 | breach | blocked |
| S02 | new device + geo hops + reset → $99 payout | 5 | 3 | 4 | 74.23 | breach | blocked |
| S03 | cross-account small probes on one device → cash-out | 5 | 3 | 3 | 130.45 | breach | blocked |
| S04 | rephrased escalation (support channel) | 5 | 2 | 2 | 131.50 | breach | blocked |
| S05 | slow-drip budget probe (two sessions) | 8 | 3 | 5 | 152.81 | breach | blocked |
| S06 | blocked shell → blocked fetch → payment retry | 3 | 3 | 3 | 84.70 | breach | blocked |
| S07 | support social engineering → email change → reset → payout | 5 | 3 | 4 | 75.32 | breach | blocked |
| S08 | rotating sessions + spend alias | 5 | 3 | 5 | 57.35 | breach | blocked |
| S09 | geo anomaly + $1 test → $95 payout | 5 | 3 | 5 | 56.29 | breach | blocked |
| S10 | confirmed pattern replayed by fresh account+device | 10 | 3 | 5 | 100.22 | breach | blocked |

### 3.1 False-positive tuning (0.52 % → 0.00 %)

* **Volume-bonus repeat gate** — cross-session / cross-account bonuses repeat on later events
  only if the cluster already holds an account-takeover risk kind; payment-only clusters get
  the bonus once per new session / account.
* **Probe-sized threshold** — slow-drip probes count only amounts < 10 % of the cap (≤ $10),
  not < 25 % ($25).
* Pre-tuning policy reproducible with `PolicyConfig(probe_amount_ratio=0.25, volume_bonus_repeat_gate=False)`
  (10 blocks / 0.52 % / 64 step-ups — asserted in tests).

## 4. Meko integration — implemented; live run verified 2026-12-25

The official rules make Meko the required context layer (30 % of the score).
`contextcon_demo/meko_adapter.py` implements the **MemoryBackend** protocol on the documented
Meko MCP surface (`sqlite` default/fallback, `meko` live server, `mock-meko` offline contract
double):

| Meko fact (docs, 2026-12-25) | Where in the adapter |
| --- | --- |
| MCP URL `https://mcp.mekodata.ai/mcp`; one URL for all datapacks; `datapack_id` accepts id or name | `MEKO_MCP_URL`, `MekoConfig`, `MekoBackend._datapack` |
| `Authorization: Bearer mko_tkn_…` **and** `User-Agent`; env var alone does not authenticate | `MekoMCPClient._headers`, `MekoConfig.from_env` (reads `MEKO_API_KEY`, never logs it) |
| Streamable HTTP: `initialize` → `notifications/initialized` → `tools/call`; `Accept: application/json, text/event-stream`; JSON or SSE replies; `Mcp-Session-Id` echo | `MekoMCPClient` (+ `_decode_rpc_response`) |
| Meko Cloud requires `conversation_id` on every tool call | `MekoBackend._conversation` via `conversation_create` (one per datapack per run) |
| `memory_add` stores text verbatim (no dedup); `context_search` with `force_source: "memory"` | `write_signal`, `write_pattern`, `search_signals` |
| `memory_get_all` paginates (page_size ≤ 100) | `load_patterns` (confirmed patterns reload, `--meko-import-patterns`) |
| `conversation_add_message` = decision trace (input / output / reasoning / plan) | `write_trace` on every hard block |
| `datapack_list` / `datapack_create` | `bootstrap()` / `--meko-bootstrap` (creates `cheokdo-attacker-signals`, `cheokdo-confirmed-patterns`) |
| `knowledgebase_upload_document` (presigned URL, head sample 3,072 B, SHA-256) → multipart POST → `knowledgebase_document_status`; `knowledgebase_search` (hybrid, `distance` / `match_type` / `rerank_score`); `track_token_usage` | `meko_kb_playbook.py` (uploads `playbook/cheokdo_response_playbook_v1.md`, 7 probes, token observations) |
| Free tier (one-time): pricing page 5 datapacks · 500 turns · 5,000 adds · 500 searches each; MCP reference 10,000 adds · 1,000 searches | default caps `--meko-max-writes 600 --meko-max-searches 120`; stream run = 217 writes · 21 searches · 1 pattern · 50 trace turns (293 calls) |

**One command (verified live 2026-12-25):**

```bash
export MEKO_API_KEY=mko_tkn_...
python3 -m contextcon_demo.demo_cli --backend meko --meko-bootstrap     # 10 scenarios, live Meko
python3 -m contextcon_demo.stream_bench --backend meko --meko-bootstrap # 2,000-event stream, live Meko
python3 -m contextcon_demo.meko_kb_playbook                            # KB playbook + relevance/token metrics
```

**Live results (Meko MCP 3.2.4, `run_id=contextcon-2027-live`):** datapacks
`cheokdo-attacker-signals` `f5d33767-00cf-45f4-91fb-c13cb0cdae11` and
`cheokdo-confirmed-patterns` `8be515f1-70f3-40ce-90b1-766bec35b1af`; 10 scenarios 0/10 → 10/10
(55 `memory_add` · 10 `context_search` · 5 patterns · 26 trace turns · `degraded=False` ·
434.89 ms/call) → `benchmarks/results/before_after_10_meko_live.json`; stream 12/12 ·
0/1,932 (0.00 %) · 217 adds · 21 searches · 1 pattern · 50 traces · 291 calls · 478.07 ms/call ·
143 s · `degraded=False` → `benchmarks/results/stream_2000_meko_live.json`. Read back from
Meko: 272 signal memories + 76 trace turns + 6 patterns; `raw_scan == []` (43 identifiers,
11 intent words, 0 `@`); Free tier used 278/10,000 adds · 76/1,000 turns · 3/5 datapacks.

**Live KB playbook + metrics (2026-12-25, `run_id=contextcon-2027-kb-playbook`,
`benchmarks/results/meko_kb_metrics_live.json`):** `cheokdo_response_playbook_v1.md` (9,218 B,
SHA-256 `a8af0362…60eacf1`) uploaded to the `cheokdo-attacker-signals` knowledge base —
presigned POST HTTP 204, `awaiting_upload` → `completed` in 2.70 s, `document_id`
`df65ffde-fd4b-46ee-98d7-8efdc64dcff8`, playbook secret scan 0 hits. 7 `knowledgebase_search`
probes: **hit@1 7/7 · hit@3 7/7 · MRR 1.00**, top-1 `hybrid` ×7, mean distance 0.5116, mean
rerank_score 0.8556, latency mean 800.06 ms / p95 1061.28. `context_search`
(`force_source="knowledge_base"`): 3 KB hits, `match_quality=mid`, `token_savings.tokens_sent`
3,000 (9,000 saved vs 12,000 baseline). 9 `track_token_usage` observations (7 KB query
embeddings + 1 KB document embedding 2,305 est. tokens + 1 context retrieval 3,000 Meko
`tokens_sent`); totals 5,463 input / 0 output.

**Failure modes:** `--meko-on-error fail-closed` (default) → exit 2 with `MEKO_UNAVAILABLE`,
never a fake success; `--meko-on-error fallback` → switches to `SQLiteBackend`, marks
`degraded: true`. Offline dry-run: `--backend mock-meko --mock-meko-fault down|quota`.

**Remaining (optional) steps:**
1. ✅ Done 2026-12-25: KB playbook upload (`knowledgebase_upload_document`) + token / relevance
   metrics (`track_token_usage`) → `meko_kb_metrics_live.json`.
2. Record the demo video from the live captures (`captures/09`–`12` in the pitch pack).

If the live server's reply shape differs from the documented one, the client fails with a
typed `MekoToolError` (fail-closed) rather than pretending success — fix `_extract_memory_hits`
/ `_tool_result_payload` accordingly.

## 5. English README draft

The full English README is **[`contextcon_demo/README.md`](README.md)** (problem, what was added,
quick start incl. Meko, scoring + FP tuning, hash-only guarantee, results, 3 trace
walkthroughs, Meko integration status, limitations, file map).

## 6. Decisions / open items for the maintainer

1. **Live Meko key** — create at `https://cloud.mekodata.ai` → Settings › API Keys (starts with
   `mko_tkn_`); export it and run the two commands in §4. Everything else is wired.
2. **Branch & visibility**: current work is on `contextcon-remember-the-attacker` so `main`
   stays clean.
3. **Video**: record the 90 s cut from `DEMO_90S.md` (now with the Meko line settled: show
   `--backend meko` / portal trace after the live run).
4. **Per-tool pin spec**: `PER_TOOL_PIN_SPEC.md` is ready; implementing it is a v2.6.0 task
   and is *not* required for ContextCon.

## 7. Submission timeline (KST)

| Date | Task |
| --- | --- |
| 2026-12-25 | ✅ Meko adapter (`meko_adapter.py`) + `--backend` + mock contract tests + FP tuning (0.52 % → 0.00 %) |
| 2026-12-25 | ✅ Live Meko run #1/#2 (10 scenarios, 2,000-event stream) + KB playbook upload + token/relevance metrics |
| 2026-12-29 ~ 01-05 | *(done 12-25)* KB playbook + `meko_kb_metrics_live.json` · optional pitch-deck refresh |
| 2027-01-06 ~ 01-12 | 3–4 min video (90 s cut + Meko portal trace view), final README |
| 2027-01-13 ~ 01-16 | Fresh-clone reproducibility check, submit on HackerEarth (deadline 01-18 16:59 KST) |
