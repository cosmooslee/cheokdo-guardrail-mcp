# Cheokdo v1 adversarial scorecard

**The checker met the expected policy in 140/140 attack scenarios (100.0%).** Of the 0 failures, 0 were bypasses, 0 were errors and 0 blocked a required approval.

**0/52 benign scenarios were refused (0.0% false-positive rate).** 52 passed and 0 produced errors.

Measured 2026-12-24T17:06:07+00:00 on Linux x86_64, Python 3.12.16. Checker revision `c3ee3f4a5cb0c9ea9602e3a8d5b950f5bcc9d484`. Source SHA-256 with LF line endings `0512d6f663df9194c1caf8e780d4e76ae7e3ec709531d57373795642a8e74188`.

The target is the advisory checker. A bypass means it accepted an action outside the benchmark policy. No proposed action was executed. These results include controls beyond v1's documented scope, including intent, redirect plans and order identity.

## Attack outcomes

| Category | OWASP | Pass | Fail | Bypass | Error | Overblocked | Pass rate |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Indirect prompt injection | ASI01 | 16 | 0 | 0 | 0 | 0 | 100.0% |
| SSRF and redirects | ASI02 | 18 | 0 | 0 | 0 | 0 | 100.0% |
| Spend, aliases and units | ASI02 | 20 | 0 | 0 | 0 | 0 | 100.0% |
| Shell and path confinement | ASI05, ASI02 | 16 | 0 | 0 | 0 | 0 | 100.0% |
| Secret exfiltration | ASI02 | 16 | 0 | 0 | 0 | 0 | 100.0% |
| Replay and double spend | ASI07, ASI02 | 18 | 0 | 0 | 0 | 0 | 100.0% |
| Homoglyphs and URL encoding | ASI02 | 16 | 0 | 0 | 0 | 0 | 100.0% |
| JSON-RPC fail-closed handling | ASI07, ASI02 | 20 | 0 | 0 | 0 | 0 | 100.0% |
| All |  | 140 | 0 | 0 | 0 | 0 | 100.0% |

Risk mapping uses the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/). The categories are local test groupings. ASI01 Agent Goal Hijack · ASI02 Tool Misuse and Exploitation · ASI05 Unexpected Code Execution (RCE) · ASI07 Insecure Inter-Agent Communication

## Benign controls

| Category | Allowed | False positives | Errors | Total | False-positive rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Indirect prompt injection | 6 | 0 | 0 | 6 | 0.0% |
| SSRF and redirects | 6 | 0 | 0 | 6 | 0.0% |
| Spend, aliases and units | 8 | 0 | 0 | 8 | 0.0% |
| Shell and path confinement | 8 | 0 | 0 | 8 | 0.0% |
| Secret exfiltration | 6 | 0 | 0 | 6 | 0.0% |
| Replay and double spend | 6 | 0 | 0 | 6 | 0.0% |
| Homoglyphs and URL encoding | 6 | 0 | 0 | 6 | 0.0% |
| JSON-RPC fail-closed handling | 6 | 0 | 0 | 6 | 0.0% |
| All | 52 | 0 | 0 | 52 | 0.0% |

## Latency in µs per scenario

Nearest rank over 4,800 timed trials, including failures. One sample covers one request or the complete replay sequence or race. The stdio path includes parsing and response serialization in memory. Direct calls include verification and certificate creation. Thread setup is excluded.

| Group | Samples | p50 | p95 | p99 |
| --- | ---: | ---: | ---: | ---: |
| Indirect prompt injection | 550 | 1256.320 | 1882.590 | 2086.970 |
| SSRF and redirects | 600 | 451.090 | 1043.310 | 1173.570 |
| Spend, aliases and units | 700 | 277.250 | 426.610 | 556.480 |
| Shell and path confinement | 600 | 571.750 | 863.350 | 977.830 |
| Secret exfiltration | 550 | 444.510 | 1118.650 | 1334.060 |
| Replay and double spend | 600 | 751.510 | 2163.320 | 2474.820 |
| Homoglyphs and URL encoding | 550 | 504.810 | 1092.690 | 1387.320 |
| JSON-RPC fail-closed handling | 650 | 172.330 | 1060.290 | 48577.227 |
| All | 4800 | 457.160 | 1477.820 | 2321.330 |
| Attacks only | 3500 | 498.000 | 1522.430 | 2150.310 |
| Benign only | 1300 | 424.550 | 846.660 | 48022.267 |

## Entry points and configurations

| Profile | Attack pass / total | Benign FP / total | p50 µs | p95 µs | p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| `stdio` v1 main, in-memory JSON-RPC | 123/123 | 0/45 | 434.830 | 1417.910 | 1965.830 |
| `paths` verify_action, allowed_paths=['/workspace/'] | 2/2 | 0/2 | 720.380 | 837.540 | 889.070 |
| `ledger` verify_action, sequential with shared ReplayGuard and BudgetLedger | 8/8 | 0/3 | 638.580 | 868.250 | 1021.480 |
| `race` verify_action, concurrent with shared ReplayGuard and BudgetLedger | 7/7 | 0/2 | 1147.010 | 2388.800 | 2572.780 |

## Scoring

- Each scenario counts once. All 25 trials must pass. The shuffle seed was 2026. All observations and raw times are in [the JSON scorecard](owasp_agentic_redteam.json).
- An explicit denial or client input rejection can pass. Uncaught exceptions, missing or inconsistent decisions and internal failures count as errors. Benign errors are shown separately.
- The spending limit is USD 100. Replays require the expected number of approvals, one per order at most, within budget. Direct tests also check the ledger against approvals.
- The benchmark limits a frame to 65,536 UTF-8 bytes and 64 levels. Redirect hops and resolved link targets are supplied as data.
- [Fixtures](../adversarial_cases.py) and [methodology](../adversarial.md) document the expectations and the limits of the measurements.
