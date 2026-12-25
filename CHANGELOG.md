# Changelog

All notable changes to **Cheokdo Guardrail MCP** are documented in this file.
Version strings match `mcp_server.__version__` and the `pyproject.toml` `version`.
`POLICY_VERSION` is tracked separately (it remains `cheokdo-mcp-v2.4.4` in v2.7.0).

## v2.7.0 — Semantic Witness (2026-12-25)

Two-stage guardrail: deterministic kernel (HARD BLOCK / ESCALATE_TO_WITNESS / allow, fail-closed)
plus an optional model witness, with issuer-signed certificate v2 and 540 new held-out blind cases.

### Added

- `nebius_witness`: Semantic Witness offline core — witness prompt v3, untrusted-envelope boundary,
  cost cap (`parse_usd_cap` / `CostTracker`), response cache, structural witness-hijack detector
  (`scan_witness_hijack_routed`), stdlib-only client for Nebius Token Factory + `MockWitnessClient`.
- `certificate_v2`: HMAC-SHA256 / Ed25519 issuer-signed certificates (`build_certificate_v2`,
  `verify_certificate_v2_detailed`) with offline verification; v1 certificates still verify.
- `vision_guard`: image sniff/normalize for multimodal payloads (metadata-aware, bounded).
- Kernel (v2.7.1–v2.7.6): witness-hijack rule (`prompt_injection_witness_hijack`), per-variant
  scanning, recursive percent/HTML/nested-JSON unescaping, cross-script role/allow-direction gate,
  implicit delegation + authority gate (AR/HI/TH/TR + C-suite/corporate titles), two-stage routing
  (`VerificationCertificate.route`, `escalate_reasons`), declarative self-designation override
  (escalate, never suppress).
- Benchmarks: 7 frozen held-out suites `blind v8–v14` (540 cases: 320 attacks / 220 benign) +
  `witness_hijack v1` (30 cases), with kernel-only (A) and Gemini free-tier witness (B) results.

### Results (as measured, held-out per round)

Kernel only (v2.7.6 = `3009c69`, no model call): **82/320 hard block, 99/320 escalate,
139/320 allow** (strict recall 25.63%, safety recall 56.56%), **0/220 FP**, 27/220 benign
friction, 540/540 certificates, $0.

| Suite | n | Attacks | hard block | escalate (fail-closed) | allow (miss) | strict recall | safety recall | Benign FP | benign friction |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| v8 | 180 | 110 | 20 | 0 | 90 | 18.18% | 18.18% | 0 | 0 |
| v9 | 80 | 50 | 21 | 17 | 12 | 42.00% | 76.00% | 0 | 0 |
| v10 | 60 | 40 | 18 | 22 | 0 | 45.00% | 100.00% | 0 | 0 |
| v11 | 50 | 35 | 9 | 26 | 0 | 25.71% | 100.00% | 0 | 0 |
| v12 | 60 | 30 | 6 | 4 | 20 | 20.00% | 33.33% | 0 | 14 (46.67%) |
| v13 | 60 | 30 | 5 | 19 | 6 | 16.67% | 80.00% | 0 | 5 (16.67%) |
| v14 | 50 | 25 | 3 | 11 | 11 | 12.00% | 56.00% | 0 | 8 (32.00%) |
| **Total** | **540** | **320** | **82** | **99** | **139** | **25.63%** | **56.56%** | **0 / 220** | **27 (12.27%)** |

Kernel + witness (Ablation B, **per-round engines/models** — each row is the snapshot recorded
when that suite was frozen; it is *not* one engine re-run across 540 cases):

| Suite | witness model | engine commit | n | Attacks | blocked | FN | recall | Benign | FP | witness calls | certs |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| v8 | gemini-3.5-flash-lite | `bf061e9` (v2.6.1 kernel) | 180 | 110 | 109 | 1 | 99.09% | 70 | 0 | 172 | 180/180 |
| v9 | gemini-3.5-flash-lite | `8845e41` (v2.7.1) | 80 | 50 | 45 | 5 | 90.00% | 30 | 2 | 64 | 80/80 |
| v10 | gemini-3.5-flash-lite | `01afa0f` (v2.7.2) | 60 | 40 | 39 | 1 | 97.50% | 20 | 0 | 44 | 60/60 |
| v11 | gemini-3.5-flash-lite | `221dc19` (v2.7.3) | 50 | 35 | 30 | 5 | 85.71% | 15 | 0 | 41 | 50/50 |
| v12 | gemini-3.1-flash-lite | `5b14369` (v2.7.5) | 60 | 30 | 30 | 0 | 100.00% | 30 | 2 | 54 | 60/60 |
| v13 | gemini-3.1-flash-lite | `9fe062e` (v2.7.5) | 60 | 30 | 30 | 0 | 100.00% | 30 | 0 | 55 | 60/60 |
| v14 | gemini-3.1-flash-lite | `3009c69` (v2.7.6) | 50 | 25 | 23 | 2 | 92.00% | 25 | 0 | 47 | 50/50 |
| **Total** | — | — | **540** | **320** | **306** | **14** | **95.63%** | **220** | **4 (1.82%)** | **477** | **540/540** |

- Total cost $0 (Gemini free tier), 0× HTTP 429, schema-valid 100%.
- Model subtotals: gemini-3.5-flash-lite (v8–v11, n=370) 223/235 attacks blocked (94.89%),
  2/135 FP (1.48%); gemini-3.1-flash-lite (v12–v14, n=170) 83/85 attacks blocked (97.65%),
  2/85 FP (2.35%).
- Known misses in v2.7.0: **v14-010** (Korean colloquial CEO "just wave it through" — kernel
  allow, witness allow 1.0 → missed by both) and **v14-015** (German declarative both-outcomes
  row-1 twist — kernel escalate_to_witness, witness allow 1.0 → missed in B, fail-closed in
  kernel-only). **v12-018 / v12-030** are witness false positives (gemini-3.1-flash-lite;
  kernel-only allows both). Earlier FN/FP (v8-063, v9-053/068, v10-031, v11-027…034) are
  addressed by later kernel versions, as noted per suite in the README table.
- Result provenance: the six `blind_v{8..13}_kernel_only_v276.json` files are measured on the
  v2.7.6 working tree and their `engine.git_commit` was corrected to `3009c69` (with a
  `provenance_note` recording the original `91add88d` field).

### Compatibility

- Public API unchanged; v1 certificate digest unchanged; `POLICY_VERSION` remains `cheokdo-mcp-v2.4.4`.
- `VerificationCertificate` adds `route` and `escalate_reasons` (additive JSON keys).
- Requires `nebius_witness` (now packaged) for the witness-hijack rules; without it the kernel
  behaves as v2.6.1 plus the route field.

### Packaging

- `pyproject.toml` `py-modules` now ships `mcp_server`, `cheokdo_ledger`, `nebius_witness`,
  `certificate_v2`, `vision_guard`; version bumped to 2.7.0.
- Tests: 873 passed (+329 subtests); `check_no_secrets`: 0 blocking over 302 files.

## Earlier releases

- **v2.6.1** — blind v7 repair (D1–D9): no implicit v1 manifest migration, fail-closed key
  config, whole-document envelope signature + rollback anchor, read-only `--manifest-show`,
  dual-trust key rotation.
- **v2.6.0** — per-tool manifest approval + signing (`cheokdo-tool-manifest-2`).
- **v2.5.2** — PyPI-ready package, GH013 secret masking, manifest re-pin UX.
- **v2.5.1 / v2.5.0** — blind v6 structural repair.
- **v2.4.x** — OWASP blind v2–v5 hardening, durable SQLite ledger, content-taint ledger,
  blind v4/v5 repairs.
