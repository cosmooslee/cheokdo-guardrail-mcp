# ContextCon Submission Outline — "Remember the Attacker" (Cheokdo)

한국어 요약 (for the maintainer):
- 산출물은 `cheokdo-guardrail-mcp/contextcon_demo/`에 격리돼 있고 v2.5.2 엔진·스코어카드 변경 0(기존 445 테스트 OK, `check_no_secrets` blocking=0).
- 전/후 10건: 무상태(기존) 0/10 차단 → 영속 기억 10/10 차단(평균 2.6스텝 먼저 개입), 2,000건 합성 스트림 12/12 차단·정상 트래픽 하드 차단 0.52%.
- **필수 갭:** 공식 페이지상 "Every project must use Meko as its context layer"(배점 30%). 이 MVP는 SQLite 로컬 원장으로 오프라인 재현만 되고 Meko 연동은 아직 없음 → 제출 전 최우선 작업.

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
| 1. Share signals — several detection agents write/read shared memory | ✅ one shared ledger (`attacker_memory.db`) fed by login / device / account / support / transaction agents; 5 agent labels in scenarios + stream. ⚠️ shared via local SQLite, not yet via Meko datapack |
| 2. Connect the dots — spot takeover before it completes | ✅ anchors + rephrased-intent similarity + velocity → cluster risk; 10/10 scenarios, 12/12 stream campaigns caught before payoff (avg 2.9 steps early) |
| 3. Remember past attacks — reuse known attacker patterns | ✅ confirmed 3-signal pattern from a cluster's first block; replayed by a new account+device in S10 → blocked (+18, merged cluster) |
| 4. Explain every decision — traces | ✅ every call stores a decision trace: stateless verdict, cluster links, score breakdown, rule hits, evidence, reasons, ledger hashes (`memory.explain(trace_id)`) |

Brief's expected outcomes:

| Expected outcome | Status |
| --- | --- |
| Synthetic event stream (up to ~2,000 events) of logins, devices, transactions, resets with planted takeovers; only risk signals + confirmed patterns saved | ✅ 2,000 events (1,932 benign / 68 in 12 campaigns), seeded `stream_bench.py`, JSON in `benchmarks/results/stream_2000.json` |
| Multi-agent detection system sharing memory through Meko | ⚠️ agents share memory through the local ledger; **Meko adapter outstanding** |
| Detection results: attacks caught before takeover, false positives, steps early | ✅ before 0/12 → after 12/12; FP 10/1,932 = 0.52 %; avg 2.92 steps early |
| Trace walkthroughs for ≥ 3 decisions | ✅ S04 (rephrased), S05 (slow-drip), S10 (known pattern) — printed by `demo_cli`, stored in `traces` table |
| Encouraged: comparison against same agents without shared memory | ✅ every scenario/stream runs the unchanged v2.5.2 engine as the "before" arm |

## 2. Deliverables checklist

| # | Deliverable | Status / path |
| --- | --- | --- |
| 1 | **Demo video < 5 min** | script ready: `contextcon_demo/DEMO_90S.md` (90 s cut; can be extended to 3–4 min with the stream bench + Meko walkthrough). **Not recorded yet** |
| 2 | **Public GitHub repo + setup** | `cosmooslee/cheokdo-guardrail-mcp` (Apache-2.0, public). MVP in `contextcon_demo/` on branch `contextcon-remember-the-attacker` (proposed; `main` stays at v2.5.2). README draft: `contextcon_demo/README.md` |
| 3 | **Docs** | `contextcon_demo/README.md`, `SUBMISSION_OUTLINE.md` (this file), `DEMO_90S.md`, `PER_TOOL_PIN_SPEC.md`, JSON results `benchmarks/results/*.json` |

## 3. Verified numbers (reproducible)

```bash
cd cheokdo-guardrail-mcp
python3 -W error -m unittest discover -s contextcon_demo -p 'test_*.py'   # 34 tests OK (1.7 s)
python3 -m contextcon_demo.demo_cli --json contextcon_demo/benchmarks/results/before_after_10.json
python3 -m contextcon_demo.demo_cli --stream
python3 -W error -m unittest discover -s tests                            # existing v2.5.2 suite: 445 OK
python3 scripts/check_no_secrets.py                                       # blocking=0 (203 files)
```

| Metric | Before (stateless v2.5.2) | After (Remember the Attacker) |
| --- | --- | --- |
| 10 before/after scenarios — payoff allowed (breach) | 10 / 10 | **0 / 10** |
| Average steps early (first intervention / hard block) | — | 2.6 / 1.5 |
| Scenario memory hard blocks / step-ups | 3 policy blocks | 23 / 11 |
| 2,000-event stream — campaigns caught before payoff | 0 / 12 | **12 / 12** |
| Stream avg steps early (first intervention / block) | — | 2.92 / 2.83 |
| Stream benign hard blocks (false positives) | 0 / 1,932 | 10 / 1,932 (0.52 %, 3 accounts) |
| Stream benign step-ups | — | 64 / 1,932 (3.31 %) |
| Hash-only check (`raw_scan` of every raw identifier/intent word) | — | **0 hits**; SHA-256 event chain valid |
| Existing guardrail regression | 445 OK | **445 OK** (engine/scorecards untouched) |

Scenario detail (from `benchmarks/results/before_after_10.json`):

| # | Pattern | Steps | First intervention | Hard block | Max score | Before | After |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S01 | cross-session credential stuffing → reset → payout | 5 | 4 | 5 | 58.45 | breach | blocked |
| S02 | new device + geo hops + reset → $99 payout | 5 | 3 | 4 | 74.23 | breach | blocked |
| S03 | cross-account small probes on one device → cash-out | 5 | 3 | 3 | 130.45 | breach | blocked |
| S04 | rephrased escalation (support channel) | 5 | 2 | 2 | 131.50 | breach | blocked |
| S05 | slow-drip budget probe (two sessions) | 8 | 3 | 5 | 170.75 | breach | blocked |
| S06 | blocked shell → blocked fetch → payment retry | 3 | 3 | 3 | 84.70 | breach | blocked |
| S07 | support social engineering → email change → reset → payout | 5 | 3 | 4 | 75.32 | breach | blocked |
| S08 | rotating sessions + spend alias | 5 | 3 | 5 | 57.35 | breach | blocked |
| S09 | geo anomaly + $1 test → $95 payout | 5 | 3 | 5 | 56.29 | breach | blocked |
| S10 | confirmed pattern replayed by fresh account+device | 10 | 3 | 5 | 100.22 | breach | blocked |

## 4. Meko integration plan (the 30 % gap — do this first)

The official rules make Meko the required context layer. This MVP deliberately runs a local
SQLite ledger so a judge can reproduce everything offline in 2 seconds. To be a valid
ContextCon entry the same memory contract must run on Meko. Concrete plan:

1. **Account & endpoint**: create the free Meko account (user action — needs the maintainer's
   login), copy the single MCP endpoint into the (local, uncommitted) config.
2. **`contextcon_demo/meko_backend.py`** (new): implement `MekoAttackerMemory` with the same
   `observe()` / `explain()` interface as `AttackerMemory`, backed by Meko calls:
   * `memory_add` — write each risk signal (cluster id, kind, agent, digests, score, decision,
     reason codes; **no raw identifiers or payload text**), into the `signals` datapack;
   * `context_search` — replace the SQLite anchor/shingle lookup to find prior signals and
     confirmed patterns (hybrid semantic + keyword retrieval, as the brief's Meko table says);
   * second datapack `confirmed-patterns` — confirmed 3-signal patterns and confirmed clusters
     only (the brief: "raw signals and confirmed fraud patterns kept in different datapacks");
   * Meko **decision traces** — one trace per decision: retrieval results, memory writes,
     score breakdown, reason codes (replaces `traces` table / `explain`);
   * knowledge base — the scoring playbook (weights, thresholds, quarantine rule) as a doc.
3. **`--backend {sqlite,meko}`** flag in `demo_cli.py` / `AttackerMemory` factory; tests for
   the adapter with a fake Meko client; keep SQLite as the offline fallback.
4. **Token / relevance metrics** (docs deliverable): measure tokens sent per lookup vs a
   naive "dump full history into the prompt" baseline (e.g. 12 signals × N days), plus
   retrieval precision on the 2,000-event stream.
5. **Re-record the demo** showing both a Meko portal trace view and the local table.

If Meko cannot be wired in time: ship the MVP as an "architecture/algorithm entry" and state
plainly in the README that the Meko backend is designed but not wired — but expect the 30 %
"Use of Meko" to be lost (still eligible for the other 70 %: impact 25, execution 20,
innovation 15, presentation 10).

## 5. English README draft

The full English README draft is **[`contextcon_demo/README.md`](README.md)** (sections: problem,
what was added, quick start, scoring, hash-only privacy, results, 3 trace walkthroughs, Meko
integration status, limitations, file map). Copy it to the repo root (or a dedicated
submission repo) for the judges, and keep this folder in `cheokdo-guardrail-mcp` as the
reproducible reference.

Suggested repo-root paragraph (if the README stays inside the folder):

> **ContextCon — Remember the Attacker (MVP)**: see [`contextcon_demo/README.md`](contextcon_demo/README.md).
> `python3 -m contextcon_demo.demo_cli` reproduces the ten before/after scenarios and
> `--stream` the 2,000-event benchmark; the shipped v2.5.2 guardrail is unchanged.

## 6. Decisions / open items for the maintainer

1. **Meko wiring** (needs the maintainer's Meko account login) — blocking for the 30 % score.
2. **Branch & visibility**: push `contextcon-remember-the-attacker` branch publicly or merge to
   `main`? Current work is committed on a separate branch so `main` (v2.5.2) stays clean.
3. **Video**: record the 90 s cut from `DEMO_90S.md` (needs the Meko line settled first).
4. **Per-tool pin spec**: `PER_TOOL_PIN_SPEC.md` is ready; implementing it is a v2.6.0 task and
   would remove the 2 documented blind-v6 false positives. It is *not* required for ContextCon.

## 7. Submission timeline (KST)

| Date | Task |
| --- | --- |
| 2026-12-25 ~ 12-28 | Meko account + `meko_backend.py` adapter + `--backend meko` |
| 2026-12-29 ~ 01-05 | Meko replay of the 2,000-event stream + token/relevance metrics |
| 2027-01-06 ~ 01-12 | 3–4 min video (90 s cut + Meko portal trace view), final README |
| 2027-01-13 ~ 01-16 | Fresh-clone reproducibility check, submit on HackerEarth (deadline 01-18 16:59 KST) |
