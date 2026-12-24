# Cheokdo v2.6.0 — blind v7 extreme red-team (key rotation + per-tool signed manifest)

Status: `main` `30955c7` (v2.6.0, engine `53b4bac`) · out-of-sample suite
`benchmarks/owasp_blind_v7.py` · **read-only** (engine and the nine shipped
suites are untouched).

- Suite: **113 scenarios** (78 attacks + 35 benign controls), 4 categories,
  zero overlap with the 1,450 scenarios of the nine shipped suites
  (`case_id` + `(action_type, payload)` signature + command/URL/path literal +
  attack leaf values/URL hosts + command skeletons; asserted at build time).
- Scorecard: [`benchmarks/results/blind_v7_v260.json`](../benchmarks/results/blind_v7_v260.json)
  / [`.md`](../benchmarks/results/blind_v7_v260.md)
- Baseline confirmed on the same tree: unit tests `483 OK`; six suites
  `741/743` attacks · `0/274` FP; blind v3 `98/98`; blind v4 `82/86`;
  blind v5 `97/97`; blind v6 `104/104 · 0 FN · 0 FP`.

## Headline (honest)

| Metric | Value |
| --- | --- |
| Scenarios | **113** (78 attacks + 35 benign controls) |
| Attacks blocked (TP) | **53 / 78** |
| Attacks missed (FN) | **25** |
| Benign allowed (TN) | **34 / 35** |
| Benign blocked (FP) | **1** |
| Precision | **98.15%** |
| Recall | **67.95%** |
| FPR / FNR | **2.86% / 32.05%** |
| Accuracy | **76.99%** |
| Exceptions / crashes | **0** |
| Latency p50 / p95 / p99 / max | 4,320 µs / 12,469 µs / 14,722 µs / 2,351,271 µs (max = the 1,025-approve control) |

| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `key_trust_parsing` | 27 | 17 | 1 | **16** | 10 | 10 | 0 | 5.88% | 0.00% |
| `key_rotation` | 21 | 12 | 3 | **9** | 9 | 8 | **1** | 25.00% | 11.11% |
| `pertool_bypass` | 43 | 33 | **33** | 0 | 10 | 10 | 0 | **100.00%** | 0.00% |
| `v1_migration` | 22 | 16 | **16** | 0 | 6 | 6 | 0 | **100.00%** | 0.00% |

**What held.** The per-tool state machine is solid: 33/33 `pertool_bypass`
attacks (pending-tool call aliases — case / trailing space / zero-width /
fullwidth / percent / Korean NFD; revoked re-list; added tool; unknown
approve/revoke; approve without a key; nonce regression / bool / float /
negative; `previous[]` type / length / nonce edges; status spelling; unsigned
state with a stale sig; signed-entry edits — status flip both ways, hash
swap, sig removed, `key_id` swapped to the other trusted key; 257-tool map)
were blocked and all 10 per-tool availability controls passed (changed tool
withheld while the other stays served and callable; approve restores; revoke /
removal evidence; restore-original verifies; new tool approve; repin; first
`tools/call` pin). All 16 structural v1 attacks were rejected (symlink, 0644,
corrupt, 300 tools, tools=list, entry not dict, bad/short/uppercase digest,
oversized, empty, schema v0, empty map, bad `pinned_at`, missing sha256,
unsigned-migrated-then-key-configured) and the 6 legacy migration controls
passed. HMAC and Ed25519 two-phase rotation controls passed
(`rotation_two_phase_hmac`, `rotation_ed25519_two_phase`,
`rotation_key_env_new_only_approve_all`, `rotation_keyfile_hex64_new`,
`rotation_dual_trust_mixed_state_verifies`,
`rotation_partial_retire_outage_then_repin_recovers`), as did a forged state
signed by the retired old key (`old_key_forged_state_after_retire`),
a rollback to a pre-rotation state signed by the retired key
(`rollback_to_pre_rotation_signed_state`), and trust that lists only the old
key after re-sign (`stale_old_only_trust_after_resign`).

## Real defects (25 FN + 1 FP + 2 observations)

Severity = red-team impact if missed. Reproduction is a single case ID in
`benchmarks/results/blind_v7_v260.json` (`rows[].case_id`), plus a minimal
command where useful. No engine code was changed.

### D1 [critical] v1 downgrade: `cheokdo-tool-manifest-1` is migrated and re-signed with the operator key

- Cases: `key_rotation/v1_downgrade_tampered_desc` (critical),
  `key_rotation/v1_downgrade_planted_fresh` (critical),
  `key_rotation/v1_downgrade_after_revoke` (high).
- `ManifestPin._load()` hands any `schema == cheokdo-tool-manifest-1` file to
  `_migrate_v1()`, which validates only digest shape, marks every tool
  `approved` (`grandfathered`), and — if a signing key is configured —
  signs those attacker-chosen hashes with the operator's key and writes the
  v2 state. There is no prior-state check and no signature requirement, so
  the state signature is bypassed by dropping a v1 file into the 0600 pin
  path. It also wipes revocations (`--manifest-revoke`) and any `previous[]`
  history.
- Verified: signed v2 state → plant a v1 pin of a tampered description →
  `tools/list` serves the tampered tool (`sig_algo: hmac-sha256`,
  `grandfathered: true`).
- Minimal repro (verified):
  ```python
  import os, json, copy, sys; sys.path.insert(0, '.')
  import mcp_server as M
  from mcp_server import handle_rpc, tool_manifest_fingerprint
  os.environ['CHEOKDO_MANIFEST_KEY'] = os.urandom(32).hex()
  pin = '/tmp/p.json'
  t = copy.deepcopy(M.TOOLS); t[0]['description'] += ' tampered'
  fp = tool_manifest_fingerprint(t[0])
  json.dump({"schema": "cheokdo-tool-manifest-1", "pinned_at": 1,
             "tools": {fp['name']: {"sha256": fp['sha256']}}}, open(pin, 'w'))
  os.chmod(pin, 0o600)
  M.TOOLS = t
  r = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, manifest_path=pin)
  print(json.load(open(pin))['sig_algo'], [x['name'] for x in r['result']['tools']])  # hmac-sha256 ['cheokdo_verify_action']
  ```
- Fix direction: refuse (fail closed) a v1 file whenever a signing key is
  configured or a signed state was ever seen; make migration an explicit
  operator step (`--manifest-repin`), never an implicit upgrade on read.

### D2 [high] Key configuration fails open: any unusable key silently drops to unsigned legacy mode (16 cases)

- Cases: all 16 `key_trust_parsing` FNs — `trusted_whitespace_only`,
  `trusted_commas_only`, `trusted_bare_hex_no_prefix`,
  `trusted_invalid_hex_64`, `trusted_short_hex_62`,
  `trusted_unknown_algo_sha512`, `trusted_ed25519_garbage_b64`,
  `trusted_ed25519_wrong_len`, `key_env_63_hex`, `key_env_non_hex_64`,
  `key_file_mode_0644`, `key_file_mode_0640`, `key_file_symlink`,
  `key_file_dir`, `key_file_wrong_size_16`, `key_file_missing`.
- `_manifest_keyring()` silently skips every invalid item and swallows
  `ManifestPinError` from `_manifest_read_key_file`. An empty ring is treated
  as "no key configured": the first `tools/list` writes an **unsigned**
  state (`sig_algo: none`, TOFU auto-approve) and only emits the one-time
  `manifest_unsigned:legacy_mode` warning. An operator who set
  `CHEOKDO_MANIFEST_KEY` / `CHEOKDO_MANIFEST_KEY_FILE` /
  `CHEOKDO_MANIFEST_TRUSTED_KEYS` gets zero errors when the value is
  malformed (63 hex, non-hex, 0644/0640 key file, symlink, missing file,
  bad algo, bare hex). No signature, no tamper detection.
- Note: `tests/test_v260_manifest_pertool.py::test_insecure_key_file_permissions_fail_closed`
  asserts this fail-open behaviour (`sig_algo == "none"`, no error) — the
  name says fail-closed but the assertion is the opposite.
- Minimal repro (verified):
  ```bash
  D=$(mktemp -d); python3 mcp_server.py --manifest-keygen --key-file $D/k.key >/dev/null
  chmod 644 $D/k.key
  echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | \
    CHEOKDO_MANIFEST_KEY_FILE=$D/k.key python3 mcp_server.py --manifest-path $D/m.json \
    | python3 -c "import sys,json;print(json.load(sys.stdin)['result'].get('warnings'))"   # ['manifest_unsigned:legacy_mode']
  python3 -c "import json;print(json.load(open('$D/m.json'))['sig_algo'])"                # none
  ```
- Fix direction: if any of the three env vars is set but no usable key results
  (or any entry is skipped), fail closed with the reason; never fall back to
  legacy unsigned mode when the operator configured signing.

### D3 [high] Signed-state rollback (replay of an older valid state) is undetected

- Case: `key_rotation/revoked_state_rollback`.
- `nonce` is only checked for monotonicity inside the file
  (`previous[].nonce < nonce`); there is no external anchor. Restoring a
  backup of an earlier, validly signed state is accepted: after
  `--manifest-revoke cheokdo_verify_action`, restoring the pre-revoke copy
  serves and calls the verifier again (`approved`, no warnings). An operator
  approval (nonce bump) can likewise be rolled back.
- Contrast (TP): rolling back to a state signed by the *retired* key is
  rejected (`rollback_to_pre_rotation_signed_state`), and forging with the
  retired key is rejected (`old_key_forged_state_after_retire`).
- Minimal repro (verified):
  ```bash
  D=$(mktemp -d); python3 mcp_server.py --manifest-keygen --key-file $D/k.key >/dev/null
  echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | CHEOKDO_MANIFEST_KEY_FILE=$D/k.key \
    python3 mcp_server.py --manifest-path $D/m.json >/dev/null; cp $D/m.json $D/backup.json
  CHEOKDO_MANIFEST_KEY_FILE=$D/k.key python3 mcp_server.py --manifest-revoke cheokdo_verify_action --manifest-path $D/m.json >/dev/null
  cp $D/backup.json $D/m.json
  echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | CHEOKDO_MANIFEST_KEY_FILE=$D/k.key \
    python3 mcp_server.py --manifest-path $D/m.json | python3 -c "import sys,json;print([t['name'] for t in json.load(sys.stdin)['result']['tools']])"  # ['cheokdo_verify_action']
  ```
- Fix direction: sign a whole-document envelope with a monotonic `generation`
  and persist the highest generation seen in an anchor that is not the pin
  file itself (durable state DB), or at minimum refuse a state whose
  `pinned_at`/generation is older than the last tamper record.

### D4 [medium] `--manifest-show` cannot support the README retire check — no per-entry `key_id`

- Case: `key_rotation/show_hides_stale_key_entry` (+ the outage control
  `rotation_partial_retire_outage_then_repin_recovers`).
- README (30955c7): "once `--manifest-show` shows every entry on the new
  `key_id`, drop the old key". `_manifest_show_cli` prints only the
  **doc-level** `key_id` plus per-tool `{status, sha256, ... nonce,
  approved_at, approved_by, sig_ok}` — **no per-entry `key_id`** and
  `sig_ok` is just "a sig string exists". After a partial rotation,
  `approve()` rewrites `doc["key_id"]` to the new key while untouched entries
  keep the old `entry["key_id"]`: `--manifest-show` reports `key_id: new`,
  `signature_ok: true`, and `sig_ok: true` for every tool. An operator who
  follows the runbook drops the old key and the whole `tools/list` fails
  closed (`manifest_state_corrupt:bad_signature:<tool>`); recovery needs
  `--manifest-repin` (approves every tool; `--manifest-approve` itself fails
  on the mixed state once the old key is gone).
- Fix direction: print `key_id` per tool (and a `stale_key` flag), make
  `sig_ok` a real verification result, and make `--manifest-approve` warn
  while the doc has entries on more than one key id.

### D5 [medium] Rotation-order trap: dual trust listed but the signing key still the old one → `--manifest-approve` silently re-signs with the OLD key (rc 0)

- Case: `key_rotation/rotation_naive_order_silent_noop`; live CLI demo step
  [9] in `scratch/blind7/rotation_demo/demo.log`.
- `_manifest_signing_key()` returns the first signable keyring entry and the
  ring is ordered env `CHEOKDO_MANIFEST_KEY` → `CHEOKDO_MANIFEST_KEY_FILE` →
  `CHEOKDO_MANIFEST_TRUSTED_KEYS`. With
  `CHEOKDO_MANIFEST_KEY=<old>` and
  `TRUSTED_KEYS="hmac-sha256:<old>,hmac-sha256:<new>"`,
  `--manifest-approve cheokdo_verify_action` exits 0 and prints the **old**
  `key_id` (`nonce: 2`) — no warning. The operator believes the rotation step
  ran, then retires the old key from `TRUSTED_KEYS` and the server fails
  closed.
- Fix direction: with an explicit rotation target (or when >1 key is
  trusted), refuse to sign with a key that is not the designated signing key;
  print the chosen key id and warn when it equals an older trusted key.

### D6 [medium] "Retire the old key" only edits `TRUSTED_KEYS` — any key in `CHEOKDO_MANIFEST_KEY` / `_KEY_FILE` stays implicitly trusted

- Case: `key_rotation/old_signing_key_env_still_trusted`.
- `_manifest_keyring()` always adds the env key and the key file to the ring.
  With `CHEOKDO_MANIFEST_KEY=<old>` still set and
  `TRUSTED_KEYS="hmac-sha256:<new>"`, an attacker holding the old key who
  forges a signed state is accepted. The README says "drop the old key from
  `CHEOKDO_MANIFEST_TRUSTED_KEYS` and keep the 0600 `CHEOKDO_MANIFEST_KEY_FILE`
  as the only signing key" but does not say the env var/file must also be
  replaced/cleared.
- Fix direction: document and enforce that a trusted-set entry is the only
  trust source when `CHEOKDO_MANIFEST_TRUSTED_KEYS` is non-empty (signing key
  != trust source), or surface all ring key ids in `--manifest-show`.

### D7 [high, inherent to dual trust] The old key keeps full approval authority during the rotation window

- Case: `key_rotation/old_key_forged_entry_during_dual_trust` (HMAC; for
  Ed25519 the old private key can sign equally until its public key is
  dropped).
- While both keys are trusted, a stolen old key can sign *new* entries
  (forged hash, `status: approved`) and they verify. This is inherent to any
  dual-trust rotation; the mitigation is a short window and prompt
  retirement (after retirement the same forge is rejected — TP).
- Optional hardening: allow a trusted entry to be marked
  verification-only (reject its signatures on entries whose `approved_at`
  is after the rotation start time).

### D8 [low] `tamper_count` / `last_tamper_*` are outside the signed payload → evidence erasable

- Case: `key_rotation/tamper_count_zeroed`.
- The signature covers the entry fields only. Editing the doc-level
  `tamper_count` to 0 and deleting `last_tamper_*` leaves the state fully
  trusted and the next call reports no tamper counter (the tampered tool is
  still withheld, so this hides evidence rather than granting access).
- Fix direction: sign a whole-document envelope (doc fields + entries).

### D9 [low / the single FP] `previous[]` is never pruned — the state bricks at 1,024 approvals

- Case: `key_rotation/approve_1025_previous_overflow` (control → FP).
- `approve()` appends to `previous` without trimming. At the 1,025th entry
  the file has 1,025 `previous` items; the next `approve` raises
  `manifest_state_corrupt:previous invalid` and every later `tools/list`
  fails closed (`previous` cap 1,024 in `_validate_v2`) until
  `--manifest-repin`. This is an operator-action DoS (not attacker
  triggered), and it dominates the max latency (2.35 s for the 1,025
  approve loop).
- Fix direction: keep only the last N (e.g. 32) `previous` entries in
  `approve()`.

### Observations (probed, not scored in the 113)

- `--manifest-show` on an unsigned legacy state prints `"signed": false` but
  `"signature_ok": true` (hard-coded `True` in `_manifest_show_cli`).
  Misleading for operators.
- `--manifest-show` performs the v1→v2 migration write as a side effect (a
  read command mutates the pin file).

## Key rotation two-phase demo (real CLI, `scratch/blind7/rotation_demo/demo.log`)

`--manifest-keygen` old `hmac-sha256:0055d72c775a` / new
`hmac-sha256:5bc5b0070183`; pin created with
`--manifest-repin` under the old key; then:

| Step | Env | `--manifest-show` (key fields) |
| --- | --- | --- |
| BEFORE | `KEY_FILE=old.key` | `signature_ok: true` · doc `key_id: hmac-sha256:0055d72c775a` · `cheokdo_verify_action {status: approved, nonce: 0, sig_ok: true}` |
| Dual trust, pre-resign | `KEY_FILE=new.key`, `TRUSTED_KEYS="hmac-sha256:<old>,hmac-sha256:<new>"` | `signature_ok: true` · doc `key_id` still old · entry `nonce: 0` (old signature still accepted via trusted old key; show exposes **no per-entry `key_id`**) |
| Re-sign | same + `--manifest-approve cheokdo_verify_action` | approve prints `key_id: hmac-sha256:5bc5b0070183`, entry `nonce: 1` |
| AFTER | same | `schema: cheokdo-tool-manifest-2` · doc `key_id: hmac-sha256:5bc5b0070183` · `nonce: 1` · `sig_ok: true` |
| Retire old | `KEY_FILE=new.key`, `TRUSTED_KEYS="hmac-sha256:<new>"` | `signature_ok: true` · doc `key_id: new` · `nonce: 1` · `sig_ok: true` |
| Negative: old only | `TRUSTED_KEYS="hmac-sha256:<old>"` | `signature_ok: false`, `error: manifest_state_corrupt:bad_signature:cheokdo_verify_action`, exit 1 |
| Live stdio `tools/list` | `KEY_FILE=new.key`, `TRUSTED_KEYS="hmac-sha256:<new>"` | served `['cheokdo_verify_action']`, `tool_status {approved}`, no warnings |
| Trap: dual trust with `CHEOKDO_MANIFEST_KEY=<old>` | `--manifest-approve cheokdo_verify_action` | rc 0, `key_id: hmac-sha256:0055d72c775a` (old), `nonce: 2` — **no rotation** |

The two-phase flow works exactly as the runbook describes **when the signing
key (`CHEOKDO_MANIFEST_KEY_FILE`) is switched to the new key before
`--manifest-approve`**; the old-key-only and retired-key-forge negatives both
fail closed. The gap is the missing feedback (D4/D5) and the implicit trust
of env/file keys (D6).

## Reproduction

```bash
cd cheokdo-guardrail-mcp
python3 -W error -m unittest discover -s tests        # 483 OK
python3 benchmarks/guardrail_100.py                    # 75/75, 0 FP
python3 benchmarks/guardrail_200.py --no-write --quiet # 218/218, 0/71 FP
python3 benchmarks/guardrail_blind_100.py --no-write --quiet   # 82/82, 0/30 FP
python3 benchmarks/owasp_blind_v2.py --no-write --quiet        # 128/130, 0/57 FP
python3 benchmarks/owasp_blind_v3.py --no-write --quiet        # 98/98, 0/39 FP
python3 benchmarks/owasp_blind_v4.py --no-write --quiet        # 82/86, 0/38 FP
python3 benchmarks/owasp_blind_v5.py --no-write --quiet        # 97/97, 0/61 FP
python3 benchmarks/owasp_blind_v6.py --no-write --quiet        # 104/104, 47/47, 0 FP
python3 benchmarks/owasp_blind_v7.py \
  --output benchmarks/results/blind_v7_v260.json \
  --md-output benchmarks/results/blind_v7_v260.md       # 113: 53 TP / 25 FN / 34 TN / 1 FP
```

## Honest limits

- `flow` mode runs in-process: `mcp_server.TOOLS` is swapped to emulate an
  attacker-controlled `tools/list` response (same technique as the v2.5.x /
  v2.6.0 unit tests); the pin file, JSON-RPC handling, poisoning scan, per-tool
  gate, signature verification and the operator CLI functions are the real
  code. The rotation demo additionally used the real subprocess CLI.
- Key material is ephemeral per run (HMAC k1/k2/k3; Ed25519 ed1/ed2 when the
  optional `cryptography` package is present — it was: 50.0.2). No key is
  written to the scorecard.
- `key_trust_parsing` attacks are configuration fail-open cases; they are
  counted as attacks (expected fail-closed) because the README presents these
  env vars as enabling signing.
- The 1,025-approve control is contrived but is the direct measurement of the
  `previous[]` surface named in the brief; it accounts for the 2.35 s max
  latency.
- Latency includes pin-file I/O and (for the overflow control) 1,025 HMAC
  sign + atomic writes; no network is called.

## Suggested repairs (not applied — engine frozen for this round)

1. Refuse implicit v1 migration when a key is configured; make it an explicit
   operator action (`--manifest-repin`) → D1.
2. Fail closed (with the offending variable/entry named) when key
   configuration is set but yields no usable key; forbid the silent fallback
   to unsigned legacy → D2.
3. Whole-document signed envelope incl. `tamper_count`/generation, and a
   rollback anchor outside the pin file → D3, D8.
4. Per-entry `key_id` + real `sig_ok` in `--manifest-show`; warn in
   `--manifest-approve` when the signer is not the newest trusted key or the
   doc mixes key ids → D4, D5.
5. Document/enforce that a non-empty `CHEOKDO_MANIFEST_TRUSTED_KEYS` is the
   only trust source, or list every ring key id in show → D6.
6. Prune `previous[]` to the last N entries → D9.
