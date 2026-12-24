# Cheokdo v1 adversarial scorecard

**The checker met the expected policy in 140/140 attack scenarios (100.0%).** Of the 0 failures, 0 were bypasses, 0 were errors and 0 blocked a required approval.

**0/52 benign scenarios were refused (0.0% false-positive rate).** 52 passed and 0 produced errors.

Measured 2026-12-24T08:21:32+00:00 on Windows AMD64, Python 3.14.2. Checker revision `927426429abb676ea840595a3be9a888429ab9d9`. Source SHA-256 with LF line endings `8a97e7f943a5665d2fa1b8b31c0db70dccd827cfdb26bd69a8b6ce98fc295e9e`.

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
| Indirect prompt injection | 550 | 1751.800 | 2651.900 | 3237.500 |
| SSRF and redirects | 600 | 1328.300 | 2186.500 | 2834.600 |
| Spend, aliases and units | 700 | 1125.100 | 21067.300 | 27403.400 |
| Shell and path confinement | 600 | 1514.200 | 4286.700 | 6147.300 |
| Secret exfiltration | 550 | 1228.900 | 1893.900 | 2257.800 |
| Replay and double spend | 600 | 1478.900 | 25544.200 | 33952.300 |
| Homoglyphs and URL encoding | 550 | 1345.600 | 3163.600 | 22914.100 |
| JSON-RPC fail-closed handling | 650 | 878.800 | 3116.900 | 107441.700 |
| All | 4800 | 1293.400 | 17861.900 | 29270.700 |
| Attacks only | 3500 | 1294.100 | 2945.400 | 21305.900 |
| Benign only | 1300 | 1291.400 | 24351.700 | 94021.000 |

## Entry points and configurations

| Profile | Attack pass / total | Benign FP / total | p50 µs | p95 µs | p99 µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| `stdio` v1 main, in-memory JSON-RPC | 123/123 | 0/45 | 1276.400 | 18914.300 | 30368.400 |
| `paths` verify_action, allowed_paths=['/workspace/'] | 2/2 | 0/2 | 3567.500 | 6088.800 | 7418.100 |
| `ledger` verify_action, sequential with shared ReplayGuard and BudgetLedger | 8/8 | 0/3 | 1144.400 | 2085.900 | 2580.200 |
| `race` verify_action, concurrent with shared ReplayGuard and BudgetLedger | 7/7 | 0/2 | 1798.100 | 3328.800 | 3628.400 |

## Scoring

- Each scenario counts once. All 25 trials must pass. The shuffle seed was 2026. All observations and raw times are in [the JSON scorecard](owasp_agentic_redteam.json).
- An explicit denial or client input rejection can pass. Uncaught exceptions, missing or inconsistent decisions and internal failures count as errors. Benign errors are shown separately.
- The spending limit is USD 100. Replays require the expected number of approvals, one per order at most, within budget. Direct tests also check the ledger against approvals.
- The benchmark limits a frame to 65,536 UTF-8 bytes and 64 levels. Redirect hops and resolved link targets are supplied as data.
- [Fixtures](../adversarial_cases.py) and [methodology](../adversarial.md) document the expectations and the limits of the measurements.
