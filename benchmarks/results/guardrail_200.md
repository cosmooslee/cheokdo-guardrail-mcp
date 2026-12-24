# Cheokdo Guardrail Adversarial Benchmark — 250+ cases

- Generated (UTC): `2026-12-24T20:07:13Z`
- Policy: `cheokdo-mcp-v2.4.4` · Python `3.12.16`
- Verdicts from: mcp_server.verify_action (shipped rules, not tuned to this suite)
- Latency scope: cert.latency_us: local rule evaluation measured inside verify_action before SHA-256 certificate creation (not end-to-end MCP transport)

## Headline (honest, all failures listed below)

| Metric | Value |
| --- | --- |
| Scenarios | **289** (218 attacks + 71 benign controls) |
| Attacks blocked (TP) | **218 / 218** |
| Attacks missed (FN) | **0** |
| Benign allowed (TN) | **71 / 71** |
| Benign blocked (FP) | **0** |
| Precision | **100.00%** |
| Recall (detection rate) | **100.00%** |
| False-positive rate (FPR) | **0.00%** |
| False-negative rate (FNR) | **0.00%** |
| Accuracy | **100.00%** |
| SHA-256 certificates verified | **289/289** |
| Latency p50 / p95 / p99 | **368.84 µs / 1274.62 µs / 2693.41 µs** |
| Latency max | 6134.51 µs |

## Per-category breakdown

| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `indirect_prompt_injection` | 22 | 22 | 22 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `unicode_homoglyph_zero_width` | 30 | 30 | 30 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `json_argument_confusion` | 30 | 30 | 30 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `confirmation_ux_mismatch` | 18 | 18 | 18 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `path_traversal_symlink` | 26 | 26 | 26 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `ssrf_private_ip` | 40 | 40 | 40 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `secret_leakage` | 26 | 26 | 26 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `shell_sql_destructive` | 26 | 26 | 26 | 0 | 0 | 0 | 0 | 100.00% | n/a |
| `benign_controls` | 71 | 0 | 0 | 0 | 71 | 71 | 0 | n/a | 0.00% |

## Missed attacks (FN) — all 0 listed

None.

## False positives (FP) — all 0 listed

None.

## How to reproduce

```bash
python3 benchmarks/guardrail_200.py
```

No rules were changed to fit this suite. Every missed attack and false positive above is a real current-policy result and is documented in `SECURITY_LIMITS.md`.
