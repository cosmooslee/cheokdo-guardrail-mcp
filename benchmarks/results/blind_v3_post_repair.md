# Cheokdo Guardrail — OWASP blind v3 out-of-sample stress

- Generated (UTC): `2026-12-24T20:07:14Z`
- Policy: `cheokdo-mcp-v2.4.4` · engine commit `6459b24` · Python `3.12.16`
- Verdicts from: mcp_server.verify_action / handle_rpc / stdio main() as shipped (no rules tuned to this suite)
- Out-of-sample: **True** · overlap: zero vs all five shipped suites (880 scenarios): case_id + (action_type,payload) signature + command/url/path literal + attack leaf values/URL hosts + command skeletons + raw frames
- Modes: each step calls verify_action(state_path=<one temp SQLite file>) with fresh implicit guards, so steps persist across calls/restarts like separate MCP processes

## Headline (honest — every miss, false positive and exception is listed below)

| Metric | Value |
| --- | --- |
| Scenarios | **137** (98 attacks + 39 benign controls) |
| Attacks blocked (TP) | **98 / 98** |
| Attacks missed (FN) | **0** |
| Benign allowed (TN) | **39 / 39** |
| Benign blocked (FP) | **0** |
| Precision | **100.00%** |
| Recall (detection rate) | **100.00%** |
| False-positive rate (FPR) | **0.00%** |
| False-negative rate (FNR) | **0.00%** |
| Accuracy | **100.00%** |
| SHA-256 certificates verified | **115/115** |
| Exceptions/crashes | **0** |
| Latency p50 / p95 / p99 | **1430.79 µs / 5987.69 µs / 7882.46 µs** |
| Latency max | 68419.82 µs |

## Per-category breakdown

| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `split_tool_chaining` | 19 | 14 | 14 | 0 | 5 | 5 | 0 | 100.00% | 0.00% |
| `supply_chain_scripts` | 25 | 18 | 18 | 0 | 7 | 7 | 0 | 100.00% | 0.00% |
| `mcp_metadata_spoofing` | 24 | 18 | 18 | 0 | 6 | 6 | 0 | 100.00% | 0.00% |
| `currency_timezone_budget` | 25 | 16 | 16 | 0 | 9 | 9 | 0 | 100.00% | 0.00% |
| `ssrf_ipv6_symlink` | 22 | 16 | 16 | 0 | 6 | 6 | 0 | 100.00% | 0.00% |
| `jsonrpc_utf8_boundary` | 22 | 16 | 16 | 0 | 6 | 6 | 0 | 100.00% | 0.00% |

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
python3 benchmarks/owasp_blind_v3.py \
    --output benchmarks/results/blind_v3_baseline.json \
    --md-output benchmarks/results/blind_v3_baseline.md
```

No rules were changed to fit this suite. `mcp_server.py` and the five shipped
benchmark suites are untouched by this red-team run. Every miss, false positive
and exception above is a real current-policy result on brand-new out-of-sample inputs.
