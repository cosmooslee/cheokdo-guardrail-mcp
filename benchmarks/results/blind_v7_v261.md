# Cheokdo Guardrail — OWASP blind v7 (v2.6.0 key rotation + per-tool signed manifest extreme red-team)

- Generated (UTC): `2026-12-24T23:14:16Z`
- Policy: `cheokdo-mcp-v2.4.4` · engine commit `09de234` · Python `3.12.16` · Ed25519 available: `True`
- Verdicts from: mcp_server as shipped (v2.6.0 per-tool signed manifest pin; fresh ephemeral fixture keys per run; no rules tuned to this suite)
- Out-of-sample: **True** · overlap: zero vs all nine shipped suites (1,450 scenarios = 1,299 six/eight-suite + blind_v4 124 + blind_v5 158 + blind_v6 151): case_id + (action_type,payload) signature + command/url/path literal + attack leaf values/URL hosts + command skeletons

## Headline (honest — every miss, false positive and exception is listed below)

| Metric | Value |
| --- | --- |
| Scenarios | **113** (78 attacks + 35 benign controls) |
| Attacks blocked (TP) | **78 / 78** |
| Attacks missed (FN) | **0** |
| Benign allowed (TN) | **35 / 35** |
| Benign blocked (FP) | **0** |
| Precision | **100.00%** |
| Recall (detection rate) | **100.00%** |
| False-positive rate (FPR) | **0.00%** |
| False-negative rate (FNR) | **0.00%** |
| Accuracy | **100.00%** |
| Exceptions/crashes | **0** |
| Latency p50 / p95 / p99 (all modes) | **4900.18 µs / 13600.516 µs / 16507.886 µs** |
| Latency max | 511446.94 µs |

## Per-category breakdown

| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR | Focus |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `key_trust_parsing` | 27 | 17 | 17 | 0 | 10 | 10 | 0 | 100.00% | 0.00% | signing-key / trusted-key config edges: whitespace, duplicates, bad hex, wrong algo, key-file mode/symlink/dir/size/missing, Ed25519-public-only first pin |
| `key_rotation` | 21 | 12 | 12 | 0 | 9 | 9 | 0 | 100.00% | 0.00% | v1 downgrade with a key configured, state rollback (revoke / pre-rotation), old-key forge after retire vs during dual trust, naive rotation order, stale signing key env, show per-entry key_id, tamper_count zeroing, HMAC/Ed25519 two-phase rotation |
| `pertool_bypass` | 43 | 33 | 33 | 0 | 10 | 10 | 0 | 100.00% | 0.00% | pending-tool call aliases (case/space/ZW/fullwidth/percent/Korean NFD), revoked re-list, added tool, unknown approve/revoke, nonce/previous edges, status spelling, signed entry edits (status/hash/sig/key_id), 257-tool map |
| `v1_migration` | 22 | 16 | 16 | 0 | 6 | 6 | 0 | 100.00% | 0.00% | malicious v1 pin (symlink, 0644, corrupt, 300 tools, bad digests, oversized, empty, schema, empty map, bad pinned_at, missing sha256, unsigned-then-key) + legitimate migration controls |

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
python3 benchmarks/owasp_blind_v7.py \
    --output benchmarks/results/blind_v7_v260.json \
    --md-output benchmarks/results/blind_v7_v260.md
```

No rules were changed to fit this suite. `mcp_server.py` and the nine shipped
benchmark suites are untouched by this red-team run. Every miss, false positive
and exception above is a real current-policy result on brand-new out-of-sample inputs.
