# 90-Second Demo Script — Cheokdo: Remember the Attacker (ContextCon)

Target: **90 s** (hard cap 95 s). 1080p, terminal font ≥ 16 pt, one take.
The live command runs in ~2 s, so the recording does not need cuts.

| Time | Screen | Voice-over (EN) |
| --- | --- | --- |
| 0:00–0:09 | Title card → terminal: `python3 -m contextcon_demo.demo_cli` | "Account takeover never happens in one step. A new device, two failed logins, a password reset, a tiny test payment. Each signal looks harmless — and each one reaches a different agent. A stateless guardrail checks one action at a time, so it forgets." |
| 0:09–0:22 | Architecture slide (below) | "Cheokdo v2.5.2 is unchanged. In front of it sits a hash-only attacker memory: every account, device, network, session and intent word is reduced to a salted SHA-256 digest in a SQLite ledger. Signals that share an anchor — or a rephrased intent — join one attacker cluster with a time-decayed risk score." |
| 0:22–0:36 | The ten-row before/after table scrolls on screen | "Ten before-and-after scenarios. *Before*: the stateless engine blocks only the three obvious policy violations — every payout goes through. *After*: ten out of ten blocked, on average two point six steps before the payout." |
| 0:36–0:54 | Same table; highlight rows S04, S05, S10 | "Rephrased escalation: five wordings of the same exfiltration ask — only the first trips the keyword rule; memory matches the intent by hash similarity. Slow-drip probe: eight nine-dollar-fifty payments — memory sees velocity and the cross-session chain. And a confirmed pattern from an earlier incident, replayed three days later from a new account and device — caught by its three-signal opening." |
| 0:54–1:08 | `python3 -m contextcon_demo.demo_cli --trace S10` (trace block on screen) | "Every decision ships with a trace: the stateless verdict, the cluster link, the score breakdown, the evidence events, the reason codes. No raw identifiers, no payload text — hashes only, in a SHA-256 hash-chained ledger." |
| 1:08–1:22 | `python3 -m contextcon_demo.demo_cli --stream` (or `--backend meko` when the key is live) → stream-bench block | "On a seeded two-thousand-event stream with twelve planted takeovers: stateless catches zero. With memory, twelve of twelve caught, about three steps early, with zero false blocks on the one thousand nine hundred thirty-two benign events. Risk signals and confirmed patterns live in two Meko datapacks — and nothing raw ever leaves the ledger." |
| 1:22–1:30 | Repo URL + one-line tagline | "Hash-only, cross-session, explainable. Cheokdo — Remember the Attacker. Everything is in the repository, under `contextcon_demo/`." |

Word count ≈ 215 → ≈ 150 wpm, fits 90 s with room to breathe.

## Architecture slide (put this on screen at 0:09)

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
                   │  hash-only signal / pattern / trace records (MemoryBackend)
                   ▼
   ┌────────────────────────── Meko context layer ───────────────────────────────────┐
   │  --backend meko │ mock-meko │ sqlite (default / fallback)                      │
   │  signals datapack (memory_add) · confirmed-patterns datapack (memory_add)       │
   │  context_search (force_source=memory) · conversation_add_message (traces)      │
   └─────────────────────────────────────────────────────────────────────────────────┘
                   │
                   ▼   allow │ step_up │ block_memory (reasons + evidence events + trace)
```

## Exact commands for the recording

```bash
cd cheokdo-guardrail-mcp
python3 -m contextcon_demo.demo_cli                       # 10-row before/after + 3 traces (~2 s)
python3 -m contextcon_demo.demo_cli --trace S10            # the confirmed-pattern trace
python3 -m contextcon_demo.demo_cli --stream               # + 2,000-event stream bench
python3 -m contextcon_demo.demo_cli --backend mock-meko    # same run through the Meko adapter (offline mock)
python3 -m contextcon_demo.stream_bench --backend mock-meko --quiet
MEKO_API_KEY=mko_tkn_... python3 -m contextcon_demo.demo_cli --backend meko --meko-bootstrap  # live Meko
python3 -W error -m unittest discover -s contextcon_demo -p 'test_*.py'   # 61 tests OK
```

## Numbers to keep on a lower-third / caption card

| Metric | Before (stateless v2.5.2) | After (Remember the Attacker) |
| --- | --- | --- |
| 10 before/after scenarios — takeover prevented | 0 / 10 | **10 / 10** |
| Avg steps early (first intervention / hard block) | — | 2.6 / 1.5 |
| 2,000-event stream — campaigns caught before payoff | 0 / 12 | **12 / 12** (avg 2.9 steps early) |
| Stream benign traffic — hard blocks (false positives) | 0 / 1,932 | **0 / 1,932 (0.00 %)** (pre-tuning 0.52 %) |
| Stream benign — step-up challenges | — | 32 / 1,932 (1.66 %) |
| Ledger | — | hash-only, SHA-256 chain valid, 0 raw identifiers |

## Production notes

* **Meko line (must be honest on camera).** ContextCon requires Meko as the context layer
  (30 % of the score). The adapter (`meko_adapter.py`, `--backend meko`) is in the repo and
  is contract-tested offline against the documented Meko Cloud MCP surface (`--backend
  mock-meko`: `memory_add`, `context_search`, `conversation_add_message`, two datapacks,
  hash-only payloads). Once a Meko key is connected, record the `--backend meko` run and say
  *"risk signals and confirmed attack patterns live in two Meko datapacks; context_search
  is what the guardrail asks before it blocks."* Until then, show `--backend mock-meko` and
  say *"this is the Meko MCP contract replayed offline — the same code path switches to the
  live endpoint with one API key."* Never claim the live cloud run before it happened.
* Show the real terminal output — do not edit the numbers; they are regenerated by
  `--json contextcon_demo/benchmarks/results/before_after_10.json`.
* If the table is hard to read on video, zoom the terminal to 120 % and scroll slowly
  over rows S01 → S10 during 0:22–0:36.
