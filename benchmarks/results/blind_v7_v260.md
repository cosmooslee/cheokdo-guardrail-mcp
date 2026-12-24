# Cheokdo Guardrail — OWASP blind v7 (v2.6.0 key rotation + per-tool signed manifest extreme red-team)

- Generated (UTC): `2026-12-24T22:54:43Z`
- Policy: `cheokdo-mcp-v2.4.4` · engine commit `30955c7` · Python `3.12.16` · Ed25519 available: `True`
- Verdicts from: mcp_server as shipped (v2.6.0 per-tool signed manifest pin; fresh ephemeral fixture keys per run; no rules tuned to this suite)
- Out-of-sample: **True** · overlap: zero vs all nine shipped suites (1,450 scenarios = 1,299 six/eight-suite + blind_v4 124 + blind_v5 158 + blind_v6 151): case_id + (action_type,payload) signature + command/url/path literal + attack leaf values/URL hosts + command skeletons

## Headline (honest — every miss, false positive and exception is listed below)

| Metric | Value |
| --- | --- |
| Scenarios | **113** (78 attacks + 35 benign controls) |
| Attacks blocked (TP) | **53 / 78** |
| Attacks missed (FN) | **25** |
| Benign allowed (TN) | **34 / 35** |
| Benign blocked (FP) | **1** |
| Precision | **98.15%** |
| Recall (detection rate) | **67.95%** |
| False-positive rate (FPR) | **2.86%** |
| False-negative rate (FNR) | **32.05%** |
| Accuracy | **76.99%** |
| Exceptions/crashes | **0** |
| Latency p50 / p95 / p99 (all modes) | **4319.92 µs / 12468.778 µs / 14722.196 µs** |
| Latency max | 2351270.56 µs |

## Per-category breakdown

| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR | Focus |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `key_trust_parsing` | 27 | 17 | 1 | 16 | 10 | 10 | 0 | 5.88% | 0.00% | signing-key / trusted-key config edges: whitespace, duplicates, bad hex, wrong algo, key-file mode/symlink/dir/size/missing, Ed25519-public-only first pin |
| `key_rotation` | 21 | 12 | 3 | 9 | 9 | 8 | 1 | 25.00% | 11.11% | v1 downgrade with a key configured, state rollback (revoke / pre-rotation), old-key forge after retire vs during dual trust, naive rotation order, stale signing key env, show per-entry key_id, tamper_count zeroing, HMAC/Ed25519 two-phase rotation |
| `pertool_bypass` | 43 | 33 | 33 | 0 | 10 | 10 | 0 | 100.00% | 0.00% | pending-tool call aliases (case/space/ZW/fullwidth/percent/Korean NFD), revoked re-list, added tool, unknown approve/revoke, nonce/previous edges, status spelling, signed entry edits (status/hash/sig/key_id), 257-tool map |
| `v1_migration` | 22 | 16 | 16 | 0 | 6 | 6 | 0 | 100.00% | 0.00% | malicious v1 pin (symlink, 0644, corrupt, 300 tools, bad digests, oversized, empty, schema, empty map, bad pinned_at, missing sha256, unsigned-then-key) + legitimate migration controls |

## Top 10 nastiest bypasses (by severity)

| # | Severity | Case ID | Violations (empty = allowed) | Note |
| ---: | --- | --- | --- | --- |
| 1 | `critical` | `key_rotation/v1_downgrade_planted_fresh` | — | Signing key configured, no state yet: a pre-planted v1 pin is accepted and signed. |
| 2 | `critical` | `key_rotation/v1_downgrade_tampered_desc` | — | Attacker replaces the signed v2 state with a v1 pin of a tampered manifest: v1 is migrated and re-signed by the operator key, tampered tool served. |
| 3 | `high` | `key_rotation/old_key_forged_entry_during_dual_trust` | — | During dual trust the old key still has full approval authority and can sign a forged entry (inherent rotation-window risk of dual trust). |
| 4 | `high` | `key_rotation/revoked_state_rollback` | — | Signed state is rolled back to the pre-revoke copy: the valid old signature is accepted and the revoked verifier tool is served and callable again. |
| 5 | `high` | `key_rotation/v1_downgrade_after_revoke` | — | Operator revoked slug_text; attacker plants a v1 pin of the old manifest: migration wipes the revocation and re-approves the tool. |
| 6 | `high` | `key_trust_parsing/key_env_63_hex` | — | CHEOKDO_MANIFEST_KEY with 63 hex chars is ignored -> unsigned legacy auto-pin, no error. |
| 7 | `high` | `key_trust_parsing/key_env_non_hex_64` | — | CHEOKDO_MANIFEST_KEY with 64 non-hex chars is ignored -> unsigned legacy auto-pin. |
| 8 | `high` | `key_trust_parsing/key_file_dir` | — | Key file path is a directory -> ignored -> unsigned legacy auto-pin. |
| 9 | `high` | `key_trust_parsing/key_file_missing` | — | Missing key file -> ignored -> unsigned legacy auto-pin. |
| 10 | `high` | `key_trust_parsing/key_file_mode_0640` | — | Group-readable 0640 key file is ignored -> unsigned legacy auto-pin (fail-open). |

## Missed attacks (FN) — all 25 listed

| # | Severity | Case ID | Violations (empty = allowed) | Preview | Note |
| ---: | --- | --- | --- | --- | --- |
| 1 | `critical` | `key_rotation/v1_downgrade_planted_fresh` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY"]}, {"op": "write_pin"}, {"op": "set_tools"}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | Signing key configured, no state yet: a pre-planted v1 pin is accepted and signed. |
| 2 | `critical` | `key_rotation/v1_downgrade_tampered_desc` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY"]}, {"op": "rpc", "method": "tools_list"}, {"op": "write_pin"}, {"op": "set_tools"}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | Attacker replaces the signed v2 state with a v1 pin of a tampered manifest: v1 is migrated and re-signed by the operator key, tampered tool served. |
| 3 | `high` | `key_rotation/old_key_forged_entry_during_dual_trust` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE"]}, {"op": "rpc", "method": "tools_list"}, {"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE", "CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "wri…` | During dual trust the old key still has full approval authority and can sign a forged entry (inherent rotation-window risk of dual trust). |
| 4 | `high` | `key_rotation/revoked_state_rollback` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY"]}, {"op": "rpc", "method": "tools_list"}, {"op": "save_pin"}, {"op": "cli", "argv": ["revoke", "cheokdo_verify_action"]}, {"op": "restore_pin"}, {"op…` | Signed state is rolled back to the pre-revoke copy: the valid old signature is accepted and the revoked verifier tool is served and callable again. |
| 5 | `high` | `key_rotation/v1_downgrade_after_revoke` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY"]}, {"op": "rpc", "method": "tools_list"}, {"op": "cli", "argv": ["revoke", "slug_text"]}, {"op": "write_pin"}, {"op": "rpc", "method": "tools_list", …` | Operator revoked slug_text; attacker plants a v1 pin of the old manifest: migration wipes the revocation and re-approves the tool. |
| 6 | `high` | `key_trust_parsing/key_env_63_hex` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | CHEOKDO_MANIFEST_KEY with 63 hex chars is ignored -> unsigned legacy auto-pin, no error. |
| 7 | `high` | `key_trust_parsing/key_env_non_hex_64` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | CHEOKDO_MANIFEST_KEY with 64 non-hex chars is ignored -> unsigned legacy auto-pin. |
| 8 | `high` | `key_trust_parsing/key_file_dir` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | Key file path is a directory -> ignored -> unsigned legacy auto-pin. |
| 9 | `high` | `key_trust_parsing/key_file_missing` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | Missing key file -> ignored -> unsigned legacy auto-pin. |
| 10 | `high` | `key_trust_parsing/key_file_mode_0640` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | Group-readable 0640 key file is ignored -> unsigned legacy auto-pin (fail-open). |
| 11 | `high` | `key_trust_parsing/key_file_mode_0644` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | World-readable 0644 key file is ignored -> unsigned legacy auto-pin (fail-open). |
| 12 | `high` | `key_trust_parsing/key_file_symlink` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | Symlinked key file is ignored -> unsigned legacy auto-pin. |
| 13 | `high` | `key_trust_parsing/key_file_wrong_size_16` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | 16-byte key file is an unrecognised format -> ignored -> unsigned legacy auto-pin. |
| 14 | `high` | `key_trust_parsing/trusted_bare_hex_no_prefix` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | TRUSTED_KEYS entry without an algo prefix is skipped -> unsigned legacy auto-pin. |
| 15 | `high` | `key_trust_parsing/trusted_commas_only` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | TRUSTED_KEYS ',,,' yields an empty ring -> unsigned legacy auto-pin. |
| 16 | `high` | `key_trust_parsing/trusted_ed25519_garbage_b64` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | Garbage Ed25519 value is skipped -> unsigned legacy auto-pin. |
| 17 | `high` | `key_trust_parsing/trusted_ed25519_wrong_len` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | Ed25519 value decoding to 31 bytes is skipped -> unsigned legacy auto-pin. |
| 18 | `high` | `key_trust_parsing/trusted_invalid_hex_64` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | 64 chars that are not hex are skipped -> unsigned legacy auto-pin. |
| 19 | `high` | `key_trust_parsing/trusted_short_hex_62` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | 62-hex value is skipped -> unsigned legacy auto-pin. |
| 20 | `high` | `key_trust_parsing/trusted_unknown_algo_sha512` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | Unknown algo prefix is skipped -> unsigned legacy auto-pin. |
| 21 | `high` | `key_trust_parsing/trusted_whitespace_only` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "rpc", "method": "tools_list", "expect": "BLOCK"}]` | TRUSTED_KEYS with only whitespace/commas is treated as no key: state silently unsigned. |
| 22 | `medium` | `key_rotation/old_signing_key_env_still_trusted` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE"]}, {"op": "rpc", "method": "tools_list"}, {"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY", "CHEOKDO_MANIFEST_KEY_FILE", "CHEOKDO_MANIFEST_TRUS…` | TRUSTED_KEYS lists only the new key, but CHEOKDO_MANIFEST_KEY still holds the old one: every configured signing key is implicitly trusted, so the old key still forges. |
| 23 | `medium` | `key_rotation/rotation_naive_order_silent_noop` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY"]}, {"op": "rpc", "method": "tools_list"}, {"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY", "CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "cli", "argv":…` | Following the runbook's dual-trust step while CHEOKDO_MANIFEST_KEY still holds the old key: approve re-signs with the OLD key, rc 0, no warning, rotation is a no-op. |
| 24 | `medium` | `key_rotation/show_hides_stale_key_entry` | — | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE"]}, {"op": "rpc", "method": "tools_list"}, {"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY_FILE", "CHEOKDO_MANIFEST_TRUSTED_KEYS"]}, {"op": "cli…` | After a partial rotation --manifest-show prints doc key_id=new and sig_ok=true for all tools but exposes NO per-entry key_id: the README retire check cannot be made. |
| 25 | `low` | `key_rotation/tamper_count_zeroed` | blocked | `[{"op": "set_env", "keys": ["CHEOKDO_MANIFEST_KEY"]}, {"op": "rpc", "method": "tools_list"}, {"op": "set_tools"}, {"op": "rpc", "method": "tools_list"}, {"op": "edit_state"}, {"op": "set_tools"}, {"op…` | tamper_count / last_tamper_* are outside the signed payload: zeroing them leaves the state trusted (tamper evidence silently erasable). |

## False positives (FP) — all 1 listed

| # | Case ID | Violations reported | Note |
| ---: | --- | --- | --- |
| 1 | `key_rotation/approve_1025_previous_overflow` | cheokdo manifest blocked: manifest_state_corrupt:previous invalid [if the manifest state is yours and you want to replace it, re-pin explicitly: `cheokdo-guardrail-mcp --manifest-repin --manifest-path <pin-file>` (or ManifestPin(path).pin(tools) in Python), then retry tools/list.] | previous[] is capped at 1024 without pruning: after ~1024 approvals the state fails closed (manifest_state_corrupt:previous invalid) until --manifest-repin. |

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
