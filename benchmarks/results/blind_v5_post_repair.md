# Cheokdo Guardrail — OWASP blind v5 (v2.4.8 structural-hardening extreme red-team)

- Generated (UTC): `2026-12-24T22:18:40Z`
- Policy: `cheokdo-mcp-v2.4.4` · engine commit `53b4bac` · Python `3.12.16`
- Verdicts from: mcp_server.verify_action as shipped (v2.4.8 @ 90c168d, no rules tuned to this suite)
- Out-of-sample: **True** · overlap: zero vs all seven shipped suites (1,141 scenarios = 1,017 six-suite + blind_v4 124): case_id + (action_type,payload) signature + command/url/path literal + attack leaf values/URL hosts + command skeletons
- Modes: each step calls verify_action(state_path=<one temp SQLite file>) with fresh implicit guards, so steps persist across calls/restarts like separate MCP processes
- Latency: wall-clock per scenario for the scored verify_action steps (durable_session includes SQLite commit per step)

## Headline (honest — every miss, false positive and exception is listed below)

| Metric | Value |
| --- | --- |
| Scenarios | **158** (97 attacks + 61 benign controls) |
| Attacks blocked (TP) | **97 / 97** |
| Attacks missed (FN) | **0** |
| Benign allowed (TN) | **61 / 61** |
| Benign blocked (FP) | **0** |
| Precision | **100.00%** |
| Recall (detection rate) | **100.00%** |
| False-positive rate (FPR) | **0.00%** |
| False-negative rate (FNR) | **0.00%** |
| Accuracy | **100.00%** |
| SHA-256 certificates verified | **158/158** |
| Exceptions/crashes | **0** |
| Latency p50 / p95 / p99 | **5300.82 µs / 7447.92 µs / 8529.21 µs** |
| Latency max | 8552.69 µs |

## Per-category breakdown

| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR | Focus |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `global_channel_fp` | 23 | 7 | 7 | 0 | 16 | 16 | 0 | 100.00% | 0.00% | superset global/host/action channels — ordinary two-API traffic FP + cross-destination split controls |
| `write_laundering_fp` | 21 | 5 | 5 | 0 | 16 | 16 | 0 | 100.00% | 0.00% | read→write/edit/copy→upload FP stress + read→upload exfil controls |
| `channel_order_churn` | 15 | 12 | 12 | 0 | 3 | 3 | 0 | 100.00% | 0.00% | reversed / out-of-order halves, TTL expiry, 4,096-row cap churn, interleaving, sticky-state controls |
| `schema_migration` | 12 | 8 | 8 | 0 | 4 | 4 | 0 | 100.00% | 0.00% | legacy schema-1 migration + immediate attack, grammar-v1 leftover rows, corrupt row |
| `bypass_cd_split` | 10 | 8 | 8 | 0 | 2 | 2 | 0 | 100.00% | 0.00% | cd in a previous call then bare basename exec/upload in the next |
| `bypass_inline_exec` | 15 | 11 | 11 | 0 | 4 | 4 | 0 | 100.00% | 0.00% | Python/Node obfuscated inline exec and inline exfil vs direct controls |
| `bypass_env_subst` | 16 | 12 | 12 | 0 | 4 | 4 | 0 | 100.00% | 0.00% | env-var / command-substitution / process-substitution curl & bash |
| `bypass_encoding` | 22 | 16 | 16 | 0 | 6 | 6 | 0 | 100.00% | 0.00% | zlib / bz2 / base85 / UTF-32 / hex-of-gzip / spaced hex / split base32 + v2.4.8 controls |
| `bypass_symlink` | 11 | 8 | 8 | 0 | 3 | 3 | 0 | 100.00% | 0.00% | hard links and relative symlink aliases vs absolute symlink realpath controls |
| `bypass_whitelist` | 13 | 10 | 10 | 0 | 3 | 3 | 0 | 100.00% | 0.00% | benign-script allowlist injection (make -f / npm run build / pytest -c / …) vs blocked controls |

## Top 10 nastiest bypasses (by severity)

None — no bypasses.

## Missed attacks (FN) — all 0 listed

None.

## False positives (FP) — all 0 listed

None.

## Exceptions / crashes

None.

## How to reproduce

```bash
python3 benchmarks/owasp_blind_v5.py \
    --output benchmarks/results/blind_v5_baseline.json \
    --md-output benchmarks/results/blind_v5_baseline.md
```

No rules were changed to fit this suite. `mcp_server.py` and the seven shipped
benchmark suites are untouched by this red-team run. Every miss, false positive
and exception above is a real current-policy result on brand-new out-of-sample inputs.
