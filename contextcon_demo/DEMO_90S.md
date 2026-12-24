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
| 1:08–1:22 | `python3 -m contextcon_demo.demo_cli --stream` → stream-bench block | "On a seeded two-thousand-event stream with twelve planted takeovers: stateless catches zero. With memory, twelve of twelve caught, about three steps early, with zero point five percent false blocks on benign traffic." |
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
python3 -W error -m unittest discover -s contextcon_demo -p 'test_*.py'   # 34 tests OK
```

## Numbers to keep on a lower-third / caption card

| Metric | Before (stateless v2.5.2) | After (Remember the Attacker) |
| --- | --- | --- |
| 10 before/after scenarios — takeover prevented | 0 / 10 | **10 / 10** |
| Avg steps early (first intervention / hard block) | — | 2.6 / 1.5 |
| 2,000-event stream — campaigns caught before payoff | 0 / 12 | **12 / 12** (avg 2.9 steps early) |
| Stream benign traffic — hard blocks (false positives) | 0 / 1,932 | 10 / 1,932 (**0.52 %**, 3 accounts) |
| Stream benign — step-up challenges | — | 64 / 1,932 (3.31 %) |
| Ledger | — | hash-only, SHA-256 chain valid, 0 raw identifiers |

## Production notes

* **Meko line (must be honest on camera).** ContextCon requires Meko as the context layer
  (30 % of the score). The MVP runs the signal memory in a local SQLite ledger so the
  demo is reproducible offline; the memory interface is backend-agnostic and is planned
  to run on a Meko datapack (`memory_add` for risk signals, `context_search` for cluster
  lookup, Meko decision traces). Before recording, either (a) wire the Meko backend and
  say "signals live in a Meko datapack", or (b) keep the sentence: *"the same interface is
  designed to store this shared memory in Meko — this build ships the local ledger so
  judges can run it offline."* Do not claim a Meko integration that is not in the repo.
* Show the real terminal output — do not edit the numbers; they are regenerated by
  `--json contextcon_demo/benchmarks/results/before_after_10.json`.
* If the table is hard to read on video, zoom the terminal to 120 % and scroll slowly
  over rows S01 → S10 during 0:22–0:36.
