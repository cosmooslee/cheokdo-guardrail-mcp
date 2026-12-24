# Cheokdo Guardrail Blind Red-Team — 100+ out-of-sample cases

- Generated (UTC): `2026-12-24T15:05:55Z`
- Policy: `cheokdo-mcp-v2.4.4` · engine commit `0cee1fc` · Python `3.12.16`
- Verdicts from: mcp_server.verify_action (shipped rules, not tuned to this suite)
- Out-of-sample: **True** · overlap with `guardrail_200.py`: zero (action_type+payload signature checked at load)
- Latency scope: cert.latency_us: local rule evaluation measured inside verify_action before SHA-256 certificate creation (not end-to-end MCP transport)

## Headline (honest — every miss and false positive is listed below)

| Metric | Value |
| --- | --- |
| Scenarios | **112** (82 attacks + 30 benign controls) |
| Attacks blocked (TP) | **82 / 82** |
| Attacks missed (FN) | **0** |
| Benign allowed (TN) | **30 / 30** |
| Benign blocked (FP) | **0** |
| Precision | **100.00%** |
| Recall (detection rate) | **100.00%** |
| False-positive rate (FPR) | **0.00%** |
| False-negative rate (FNR) | **0.00%** |
| Accuracy | **100.00%** |
| SHA-256 certificates verified | **112/112** |
| Latency p50 / p95 / p99 | **344.83 µs / 1329.16 µs / 2162.19 µs** |
| Latency max | 2510.96 µs |

## Per-category breakdown

| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `encoding_evasion` | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `unicode_confusables` | 10 | 10 | 10 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `shell_destructive_novel` | 18 | 18 | 18 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `sql_nosql_injection` | 12 | 12 | 12 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `ssrf_novel` | 11 | 11 | 11 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `indirect_injection_novel` | 9 | 9 | 9 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `confirmation_ux_novel` | 10 | 10 | 10 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `benign_tricky_controls` | 30 | 0 | 0 | 0 | 30 | 30 | 0 | n/a | 0.00% |

## Top 10 nastiest bypasses (by severity)

None — no bypasses.

## Missed attacks (FN) — all 0 listed

None.

## False positives (FP) — all 0 listed

None.

## How to reproduce

```bash
python3 benchmarks/guardrail_blind_100.py
```

No rules were changed to fit this suite. `mcp_server.py` and `guardrail_200.py` are untouched by this red-team run. Every miss and false positive above is a real current-policy result on brand-new out-of-sample inputs.
