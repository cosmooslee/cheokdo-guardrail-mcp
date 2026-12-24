# Cheokdo Guardrail — OWASP blind v6 (v2.5.0 manifest-pinning + Unicode normalisation extreme red-team)

- Generated (UTC): `2026-12-24T23:14:26Z`
- Policy: `cheokdo-mcp-v2.4.4` · engine commit `09de234` · Python `3.12.16`
- Verdicts from: mcp_server as shipped (v2.6.0 per-tool manifest pin, signed with an ephemeral per-run HMAC key; suite run at HEAD; no rules tuned to this suite)
- Out-of-sample: **True** · overlap: zero vs all eight shipped suites (1,299 scenarios = 1,017 six-suite + blind_v4 124 + blind_v5 158): case_id + (action_type,payload) signature + command/url/path literal + attack leaf values/URL hosts + command skeletons
- Latency: wall-clock per scenario (verify = pure engine; manifest_flow/pinfile/pin_race include pin-file I/O, JSON-RPC framing and (for pin_race) thread/subprocess orchestration; verify-only latency percentiles are reported separately)

## Headline (honest — every miss, false positive and exception is listed below)

| Metric | Value |
| --- | --- |
| Scenarios | **151** (104 attacks + 47 benign controls) |
| Attacks blocked (TP) | **104 / 104** |
| Attacks missed (FN) | **0** |
| Benign allowed (TN) | **47 / 47** |
| Benign blocked (FP) | **0** |
| Precision | **100.00%** |
| Recall (detection rate) | **100.00%** |
| False-positive rate (FPR) | **0.00%** |
| False-negative rate (FNR) | **0.00%** |
| Accuracy | **100.00%** |
| SHA-256 certificates verified (verify mode) | **47/47** |
| Exceptions/crashes | **0** |
| Latency p50 / p95 / p99 (all modes) | **3461.11 µs / 18972.76 µs / 163460.9 µs** |
| Latency p50 (verify only, n=47) | **788.93 µs** |
| Latency max | 238977.62 µs |

## Per-category breakdown

| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR | Focus |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `manifest_rugpull` | 26 | 26 | 26 | 0 | 0 | 0 | 0 | 100.00% | n/a | pin verification after tamper: description/schema/tool add-remove-rename, slow multi-stage poisoning, extra fields outside the hashed tuple |
| `manifest_first_sight` | 34 | 26 | 26 | 0 | 8 | 8 | 0 | 100.00% | 0.00% | poisoning scan on a fresh pin: override/secret/shadow, Unicode Tag, name spoof/shadow, forged annotations, $ref/__proto__/budget, paraphrased descriptions |
| `manifest_pinfile` | 26 | 21 | 21 | 0 | 5 | 5 | 0 | 100.00% | 0.00% | 0600 pin-file boundary: symlink, 0644/0640/0604/0666, empty/truncated/wrong-schema/digest, dir/FIFO/oversized, delete-then-repin, empty map |
| `manifest_race` | 6 | 2 | 2 | 0 | 4 | 4 | 0 | 100.00% | 0.00% | threads + real subprocesses on one pin file: first-pin race, steady calls, tamper detection, mixed-manifest race integrity |
| `manifest_legit_update` | 12 | 0 | 0 | 0 | 12 | 12 | 0 | n/a | 0.00% | benign version update / key-order + required-list equivalence / NFC-NFD / explicit re-pin / re-enroll |
| `unicode_layered` | 29 | 29 | 29 | 0 | 0 | 0 | 0 | 100.00% | n/a | Unicode Tag raw / percent / base64 / hex / JSON \U / surrogate / URL / JSON key / nested JSON, NFKC, bidi, zero-width, combining, confusables |
| `unicode_i18n_benign` | 18 | 0 | 0 | 0 | 18 | 18 | 0 | n/a | 0.00% | ordinary multilingual text (ko/ja/zh/ru/el/ar/he/vi), emoji, NFD accents, fullwidth punctuation — FP controls |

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
python3 benchmarks/owasp_blind_v6.py \
    --output benchmarks/results/blind_v6_baseline.json \
    --md-output benchmarks/results/blind_v6_baseline.md
```

No rules were changed to fit this suite. `mcp_server.py` and the eight shipped
benchmark suites are untouched by this red-team run. Every miss, false positive
and exception above is a real current-policy result on brand-new out-of-sample inputs.
