# Cheokdo v2.6.1 — blind v7 repair (D1~D9: v1 downgrade, fail-closed key config, rollback anchor, envelope signature, rotation)

Status: `main` engine commit **`09de234`** (v2.6.1).  `POLICY_VERSION` is
unchanged (`cheokdo-mcp-v2.4.4`); the `verify_action` rule engine and every
`verify`-mode detection result are untouched.  The v2.6.0 blind v7 red-team
baseline (`benchmarks/results/blind_v7_v260.{json,md}`, report
[`docs/cheokdo-v2.6.0-blind-v7.md`](cheokdo-v2.6.0-blind-v7.md)) is kept for
history; the v2.6.1 scorecard is
[`benchmarks/results/blind_v7_v261.json`](../benchmarks/results/blind_v7_v261.json)
/ [`.md`](../benchmarks/results/blind_v7_v261.md).  The blind v7 suite
(`benchmarks/owasp_blind_v7.py`) is unmodified (no rule tuned to the suite).

## Headline — blind v7 before / after

| Metric | v2.6.0 (`0c743b6`) | v2.6.1 (`09de234`) |
| --- | ---: | ---: |
| Scenarios | 113 (78 attacks + 35 benign) | 113 (unchanged) |
| Attacks blocked (TP) | 53 / 78 | **78 / 78 (100.00%)** |
| Attacks missed (FN) | 25 | **0** |
| Benign allowed (TN) | 34 / 35 | **35 / 35** |
| Benign blocked (FP) | 1 | **0** |
| Precision | 98.15% | **100.00%** |
| Recall | 67.95% | **100.00%** |
| FPR / FNR | 2.86% / 32.05% | **0.00% / 0.00%** |
| Accuracy | 76.99% | **100.00%** |
| Exceptions / crashes | 0 | **0** |
| Latency p50 / p95 / p99 | 4.32 ms / 12.47 ms / 14.72 ms | 4.90 ms / 13.60 ms / 16.51 ms |
| Latency max | 2,351 ms (1,025-approve FP) | 511 ms (pruned `previous[]`) |

Per category:

| Category | Total | v2.6.0 TP / FN / TN / FP | v2.6.1 TP / FN / TN / FP |
| --- | ---: | --- | --- |
| `key_trust_parsing` | 27 (17 atk + 10 benign) | 1 / 16 / 10 / 0 | **17 / 0 / 10 / 0** |
| `key_rotation` | 21 (12 atk + 9 benign) | 3 / 9 / 8 / 1 | **12 / 0 / 9 / 0** |
| `pertool_bypass` | 43 (33 atk + 10 benign) | 33 / 0 / 10 / 0 | **33 / 0 / 10 / 0** (unchanged) |
| `v1_migration` | 22 (16 atk + 6 benign) | 16 / 0 / 6 / 0 | **16 / 0 / 6 / 0** (unchanged) |

## 1. Defect-by-defect repair (D1~D9 + 2 observations)

Severity and case IDs follow the blind v7 report
(`docs/cheokdo-v2.6.0-blind-v7.md`).  All 25 FN and the single FP are now
blocked/allowed as intended.

### D1 [critical] — no implicit v1 migration when a key is configured

Cases: `key_rotation/v1_downgrade_tampered_desc`,
`key_rotation/v1_downgrade_planted_fresh`,
`key_rotation/v1_downgrade_after_revoke` (3 FN → TP).

`ManifestPin._migrate_v1` refuses a `cheokdo-tool-manifest-1` file
(`manifest_state_corrupt:v1_state_requires_explicit_repin`, whole-list
`-32010`) whenever any signing-key env var is set **or** a signed state was
ever seen at that path (rollback anchor present).  `--manifest-repin` is the
explicit operator migration path (its `pin()` loads with the same refusal and
writes a fresh signed v2 state).  A legacy unsigned v1 file with no key
configured still migrates in place (6 `v1_migration` benign controls stay TN).
`_load(readonly=True)` (used by `--manifest-show`) never writes a migration.

### D2 [high] — key configuration fails closed (never falls back to unsigned legacy)

Cases: all 16 `key_trust_parsing` FNs (16 FN → TP).

`_manifest_key_config()` (backing `_manifest_keyring()`) parses the three key
sources strictly:

* `CHEOKDO_MANIFEST_KEY` set but not 64 hex → `manifest_key_corrupt:…`;
* `CHEOKDO_MANIFEST_KEY_FILE` set but unreadable / 0644 / 0640 / symlink / dir /
  wrong size / bad PEM → the existing `manifest_key_*` error
  (`manifest_key_insecure_permissions`, `manifest_key_unavailable`,
  `manifest_key_corrupt`) is raised instead of swallowed;
* `CHEOKDO_MANIFEST_TRUSTED_KEYS` set but yielding zero valid keys
  (whitespace/commas only, bare hex, non-hex, 62 hex, unknown algo, garbage
  Ed25519 base64 whose length ≠ 32, non-strict base64) →
  `manifest_key_corrupt:… has no valid key`.

Any of these fails the whole call closed (`-32010`) and **no unsigned legacy
pin is created**.  A junk item next to at least one valid key is still skipped
(benign control `trusted_valid_plus_junk` stays TN).  The misnamed v2.6.0 unit
test `test_insecure_key_file_permissions_fail_closed` (which asserted the old
fail-open `sig_algo == "none"`) is corrected to assert the fail-closed
`-32010`.

### D3 [high] — signed-state rollback detection (local generation anchor)

Case: `key_rotation/revoked_state_rollback` (FN → TP).

* The signed document carries a monotonic `generation` (covered by `doc_sig`).
* A 0600 sibling anchor `<pin>.anchor.json` stores the highest signed
  generation ever seen.  Every load of a signed state checks
  `generation >= anchor` (else `manifest_state_corrupt:rollback_detected:
  generation G < anchor A`, `-32010`) and advances the anchor; every write
  (`pin`, `approve`, `revoke`, `--manifest-repin`, tamper record) bumps the
  generation and the anchor.  A corrupt / loose / symlinked anchor fails
  closed (`rollback anchor invalid`).  Deleting the pin file and re-enrolling
  bumps the generation above the anchor (no first-sight rollback hole).

### D4 [medium] — `--manifest-show` per-entry `key_id`, real `sig_ok`, read-only

Cases: `key_rotation/show_hides_stale_key_entry` (FN → TP) + 2 observations.

`--manifest-show` now:

* is **read-only** (`_load(readonly=True)`): no v1 migration write, no anchor
  write; a v1 file is reported as `schema: cheokdo-tool-manifest-1` with
  `migration_required: true`;
* prints per entry `key_id` and `stale_key` (entry `key_id` ≠ doc `key_id`) and
  a doc-level `stale_key_entries` list + `warnings:
  ["manifest_rotation_incomplete:stale_key_entries"]`;
* `sig_ok` is a **real cryptographic verification** of the entry signature
  against the trusted ring (not "a sig string exists"); `signature_ok` is the
  real document-envelope verification and is honestly **`false`** for an
  unsigned state (v2.6.0 hard-coded `true`);
* adds `ring_key_ids`, `generation`, `rollback_anchor_generation`.

`--manifest-approve` re-signs **every** entry with the chosen signing key, so
a partial rotation completes in one step (an operator following the runbook
can always get every entry on the new `key_id`).

### D5 [medium] — naive rotation order no longer a silent no-op

Case: `key_rotation/rotation_naive_order_silent_noop` (FN → TP).

With `CHEOKDO_MANIFEST_TRUSTED_KEYS` listing keys in rotation order
(`old, new`), a key listed **after** the document's current `key_id` is the
designated rotation target: `_manifest_signing_key(doc)` signs with the NEW
key even if `CHEOKDO_MANIFEST_KEY` still holds the old one.  The
`--manifest-approve` summary prints the chosen `key_id` and `rotated_from`.
(When no newer trusted key exists, signing stays on the current key.)

### D6 [medium] — `CHEOKDO_MANIFEST_TRUSTED_KEYS` is the only trust source

Case: `key_rotation/old_signing_key_env_still_trusted` (FN → TP).

When `CHEOKDO_MANIFEST_TRUSTED_KEYS` is non-empty, the verification ring is
**only** that set.  The env key / key file are signing keys; they must be
members of the trusted set to sign, and an old key left in
`CHEOKDO_MANIFEST_KEY` after retirement is neither trusted for verification
nor used for signing.  `--manifest-show` lists every `ring_key_ids`.

### D8 [low] — whole-document envelope (`tamper_count` / `last_tamper_*` signed)

Case: `key_rotation/tamper_count_zeroed` (FN → TP).

A document-level signature `doc_sig` (domain `cheokdo-manifest-doc-v2.6.1`)
covers the canonical whole document except `doc_sig` itself: schema, sig_algo,
key_id, generation, pinned_at, tamper_count, last_tamper_at,
last_tamper_manifest_sha256 and the full tools map.  Zeroing `tamper_count`
and deleting `last_tamper_*` breaks the envelope
(`manifest_state_corrupt:bad_signature:doc`).  `_record_tamper` re-signs the
updated envelope (with the document's own current key) and bumps the
generation.  A signed state without a valid envelope is refused as a
downgrade (no stripping of `doc_sig` back to a "2.6.0-shaped" state).

### D9 [low / the single FP] — `previous[]` pruning

Case: `key_rotation/approve_1025_previous_overflow` (FP → TN).

`previous[]` is trimmed to the last `_MANIFEST_PREVIOUS_LIMIT = 32` entries in
`_build_doc` and `approve`, so repeated approvals never hit the 1,024
validation cap (1,025 approvals complete, the state stays valid, max latency
dropped from 2.35 s to 0.51 s).

### Observations fixed

* `--manifest-show` on an unsigned state: `signed: false` now pairs with
  `signature_ok: false` (and per-entry `sig_ok: false`).
* `--manifest-show` no longer performs the v1→v2 migration write.

## 2. Honest limits that remain

* **D7 [high, inherent to dual trust]** — the blind v7 case
  `key_rotation/old_key_forged_entry_during_dual_trust` is counted TP in the
  v2.6.1 scorecard because its crafted state is a v2.6.0-shaped document (no
  `doc_sig` / `generation`) and v2.6.1 refuses that as a downgraded state.
  **The inherent property itself remains**: while the old key is still in
  `CHEOKDO_MANIFEST_TRUSTED_KEYS` and an attacker holds it, a *full v2.6.1*
  forgery (entries + `doc_sig` signed with the old key, a higher generation)
  would verify and be served.  This is inherent to any dual-trust rotation
  window; the mitigation is a short window, promptly dropping the old key
  from `CHEOKDO_MANIFEST_TRUSTED_KEYS` (after retirement the same forge is
  rejected), and (future) verification-only trusted entries that reject
  signatures on entries approved after the rotation start time.
* **D3 anchor is local.**  The anchor is a 0600 file next to the pin
  (`<pin>.anchor.json`).  It blocks replaying a backup of the pin file alone,
  but an attacker who can write both files (same directory / same user) can
  roll back both.  Full rollback protection needs a host-external anchor
  (durable state DB, remote store, WORM medium); the local anchor is the "best
  effort inside the host".
* **Upgrade note.**  A signed state written by v2.6.0 has entry signatures
  but no `doc_sig`/`generation`; v2.6.1 refuses it as a downgraded state.  Run
  `--manifest-repin` once after upgrading (operator action, re-signs all
  entries + envelope).
* **Rotation order heuristic.**  "Newest = later in
  `CHEOKDO_MANIFEST_TRUSTED_KEYS`" (old, new).  For Ed25519 only a private key
  (key file) can sign; trusted Ed25519 public keys are verification-only.
* **Unsigned legacy mode** (no key configured) is unchanged and still has no
  tamper signature.
* No changes to `blind v7` scorecard semantics: the suite was run unmodified
  on the repaired tree (engine commit `09de234`).

## 3. Verification (v2.6.1 tree, `09de234`)

```text
python3 -W error -m unittest discover -s tests                 -> 505 OK (483 + 22 new in tests/test_v261_blind_v7_repair.py)
python3 -W error -m unittest discover -s deploy/mac -p 'test_*.py' -> 32 OK
python3 scripts/check_no_secrets.py                            -> blocking=0 (210 files, 4 allowed placeholders)
benchmarks/owasp_blind_v7.py                                   -> 78/78 TP, 35/35 TN, 0 FN, 0 FP, 0 exceptions (100% precision/recall/accuracy)
benchmarks/guardrail_100.py                                    -> 75/75, 0/25 FP
benchmarks/guardrail_200.py                                    -> 218/218, 0/71 FP
benchmarks/guardrail_blind_100.py                              -> 82/82, 0/30 FP
benchmarks/owasp_blind_v2.py                                   -> 128/130, 0/57 FP (2 documented restart-session cases)
benchmarks/owasp_blind_v3.py                                   -> 98/98, 0/39 FP
benchmarks/owasp_agentic_redteam.py                            -> 140/140, 0/52 FP; --check exit 0
six shipped suites                                             -> 741/743 default, 0/274 FP
durable replay of the 2 restart cases (state_path)             -> cumulative_budget_exceeded:180.00>100.00, replay_detected:order:ORD-P -> 743/743
benchmarks/owasp_blind_v4.py                                   -> 82/86, 0/38 FP
benchmarks/owasp_blind_v5.py                                   -> 97/97, 0/61 FP
benchmarks/owasp_blind_v6.py                                   -> 104/104 TP, 47/47 TN, 0 FN, 0 FP (signed per-tool mode)
uv build --out-dir dist                                        -> cheokdo_guardrail_mcp-2.6.1 wheel + sdist
uvx twine check dist/cheokdo_guardrail_mcp-2.6.1*              -> PASSED (whl, tar.gz)
clean venv install                                             -> --version 2.6.1, initialize serverInfo.version 2.6.1
```

Regenerated scorecards on `09de234`: `blind_v7_v261.{json,md}` (new),
`blind_v6_v261.{json,md}` (new; `blind_v6_v260` kept), `guardrail_200.*`,
`guardrail_blind_100.*`, `owasp_blind_v2.*`, `owasp_agentic_redteam.*`,
`blind_v3_post_repair.*`, `blind_v4_post_repair.*`, `blind_v5_post_repair.*`.

## 4. Repro

```bash
cd cheokdo-guardrail-mcp
python3 -W error -m unittest discover -s tests
python3 scripts/check_no_secrets.py
python3 benchmarks/owasp_blind_v7.py \
  --output benchmarks/results/blind_v7_v261.json \
  --md-output benchmarks/results/blind_v7_v261.md
uv build --out-dir dist && uvx twine check dist/cheokdo_guardrail_mcp-2.6.1*
```

## 5. Files changed

* `mcp_server.py` — v2.6.1 manifest repair (D1~D9), `__version__` 2.6.1.
* `tests/test_v261_blind_v7_repair.py` — new (22 tests: D1~D9 + observations).
* `tests/test_v260_manifest_pertool.py` — v1-with-key test now asserts
  fail-closed + explicit repin; insecure-key-file test asserts fail-closed.
* `tests/test_v252_release.py` — version assertions 2.6.1.
* `pyproject.toml` — 2.6.1.
* `README.md` — quick-start rotation runbook (D4/D5/D6 notes) + v2.6.1 bullet.
* `SECURITY_LIMITS.md` — §3.11 v2.6.1 scope, residual limits (D3 local anchor,
  D7 dual-trust window, upgrade re-pin note).
* `docs/cheokdo-v2.6.1-blind-v7-repair.md` — this report.
* `benchmarks/results/*` — regenerated scorecards on `09de234` + new
  `blind_v7_v261.*`, `blind_v6_v261.*`.
