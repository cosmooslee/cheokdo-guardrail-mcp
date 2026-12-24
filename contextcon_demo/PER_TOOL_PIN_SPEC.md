# Per-Tool Manifest Approval & Signing — 1-page spec (Cheokdo v2.6.0 target)

Status: **spec only** (not implemented; v2.5.2's whole-manifest pin stays unchanged).
Scope: replace the all-or-nothing `ManifestPin` verdict with **per-tool** status + an
operator **signature** over each pinned tool entry. No change to the guardrail policy
(`POLICY_VERSION = cheokdo-mcp-v2.4.4`) or to `verify_action`.

## 1. Why

* v2.5.x pins one SHA-256 per tool in `cheokdo-tool-manifest-1` and fails **the whole
  `tools/list`** call when *any* tool changes. The 2 documented blind-v6 FPs
  (`manifest_legit_update/update_without_repin_desc`, `..._new_property`) are legitimate
  manifest changes with no explicit re-pin — a per-tool "pending" state turns them into TNs
  while a swapped description stays blocked.
* One changed tool currently takes every healthy tool offline (availability problem).
* The pin file is protected only by 0600; a local tamper is not cryptographically detected.

## 2. State file `cheokdo-tool-manifest-2` (0600, atomic tmp + `os.replace`)

```json
{
  "schema": "cheokdo-tool-manifest-2",
  "key_id": "hmac-sha256:3f9a1c2b7d4e",
  "sig_algo": "hmac-sha256",
  "pinned_at": 1797722400,
  "tamper_count": 0,
  "tools": {
    "cheokdo_verify_action": {
      "sha256": "…64 hex…", "description_sha256": "…", "input_schema_sha256": "…",
      "status": "approved",                 // approved | pending_approval | revoked
      "approved_at": 1797722400, "approved_by": "operator",
      "nonce": 7,
      "sig": "hmac-sha256:base64…",
      "previous": [{"sha256": "…", "replaced_at": 1797722390}]
    }
  }
}
```

`status` is per tool: `approved` (callable), `pending_approval` (new or changed tool — call
refused with `-32010`, hidden from `tools/list`), `revoked` (was pinned, now absent).

## 3. Signature

Canonical payload (UTF-8, `\n`-joined, domain-separated):

```
"cheokdo-manifest-entry-v2\n" + key_id + "\n" + tool_name + "\n" + sha256 + "\n"
+ description_sha256 + "\n" + input_schema_sha256 + "\n" + status + "\n"
+ str(nonce) + "\n" + str(approved_at)
```

* **HMAC-SHA256 (default, stdlib, single host)** — key: 32 random bytes from
  `CHEOKDO_MANIFEST_KEY_FILE` (0600) or env `CHEOKDO_MANIFEST_KEY` (hex). Never stored in the
  state file. `key_id = "hmac-sha256:" + sha256(key)[:12]`. Verify with `hmac.compare_digest`.
* **Ed25519 (multi-host / CI, optional `cryptography` extra)** — `key_id = "ed25519:" + pub[:12]`;
  public key in the state file or a trusted-keys file; private key off-host. `sig = "ed25519:" + b64`.
* Key rotation: verification accepts any key in the trusted set; a new key re-signs entries
  (`--manifest-approve` after key rotation) and bumps `nonce`.

## 4. Verification algorithm (`ManifestPin.verify(tools)` → per-tool result)

1. Poisoning scan **unchanged** (`_scan_manifest_poisoning`): any hit → fail closed all
   (`manifest_poisoning:*`); no re-pin hint.
2. Load state (symlink/regular/≤ 256 KiB/0600 checked as today). Any signature failure, schema
   mismatch, nonce regression, or `key_id` unknown → **fail closed all**
   (`manifest_state_corrupt:bad_signature:<tool>`).
3. Missing state → first sight: write entries `approved` (TOFU) signed with the operator key
   (exclusive first-pin via hard link, as v2.5.1). No key configured → legacy unsigned
   auto-pin + one-time warning `manifest_unsigned:legacy_mode`.
4. For each tool in the incoming `tools/list`:
   * **new name** → entry `pending_approval`; violation `manifest_tamper:tool_added:<name>`.
   * **same hashes, status approved** → verified (callable).
   * **hashes differ** → keep the old hash in `previous`, set `pending_approval`, violation
     `manifest_tamper:unapproved_change:<name>` (`…:description_changed:<name>` /
     `…:schema_changed:<name>` as today).
   * **pinned but absent** → `revoked`, evidence `manifest_tamper:tool_removed:<name>`
     (no refusal for the remaining tools).
5. Response: `tools/list` serves **only verified tools** + `warnings`; `tools/call` to a
   non-approved tool → JSON-RPC `-32010` `cheokdo manifest blocked: <code>:<tool>` with the
   remediation hint naming the single tool (`--manifest-approve <tool>`). Verified tools keep
   working. `tamper_count` / `last_tamper_*` are still appended.

## 5. Operator CLI (no in-band RPC approval — an RPC re-pin would defeat the pin)

```
cheokdo-guardrail-mcp --manifest-approve <tool> [--tool <tool>…] [--manifest-path P]   # recompute hash, status=approved, sign
cheokdo-guardrail-mcp --manifest-repin [--manifest-path P]                            # back-compat: approve ALL current tools
cheokdo-guardrail-mcp --manifest-revoke <tool> [--manifest-path P]
cheokdo-guardrail-mcp --manifest-show [--manifest-path P]                             # per-tool status, hashes, sig verify
cheokdo-guardrail-mcp --manifest-keygen [--key-file P] [--algo hmac-sha256|ed25519]
```

`--manifest-approve` refuses a manifest the poisoning scan rejects (exit 1, nothing written)
and requires a key (exit 2 if none configured); it prints a JSON summary.

## 6. Migration & compatibility

* On load, `cheokdo-tool-manifest-1` is converted in place to v2: every tool becomes
  `approved`, `approved_at = pinned_at`, `nonce = 0`, `grandfathered: true`; if a key is
  configured the entries are signed immediately. `--manifest-show` reports the schema.
* v2.5.x canonical hashing stays: `required` array reorder and NFC↔NFD reserialisation are
  still accepted; any real text change still trips the pin.
* `verify(tools)` returns `(violations, doc)` as today plus `doc["per_tool"]`; the `-32010`
  message text keeps the v2.5.2 prefix `cheokdo manifest blocked:`.

## 7. Test plan (`tests/test_v260_manifest_pertool.py`, existing v2.5.x tests stay green)

| # | Case | Expect |
| --- | --- | --- |
| 1 | blind-v6 FP `update_without_repin_desc` (tool A description legit change, tool B unchanged) | A `pending_approval`, B verified & callable; after `--manifest-approve A` both verified (TN) |
| 2 | blind-v6 FP `update_without_repin_new_property` | same (TN) |
| 3 | description swap / schema swap on approved tool | that tool `-32010 unapproved_change`, other tool callable |
| 4 | new shadow tool added | `tool_added`, other tools callable |
| 5 | pinned tool removed | `revoked` evidence, other tools callable |
| 6 | HMAC: wrong key / edited entry / stale nonce | fail closed all (`bad_signature`) |
| 7 | Ed25519 sign/verify + rotation via trusted-key set | verified |
| 8 | v1 → v2 migration, grandfathered entries, `--manifest-show` | schema 2, verdicts unchanged |
| 9 | canonical hashing: `required` reorder, NFC↔NFD | still verified (no change) |
| 10 | exclusive first-pin race; poisoned manifest refused by approve/repin | unchanged v2.5.1/v2.5.2 behaviour |

## 8. Non-goals

* No automatic acceptance of a changed tool hash (the manifest server is the attacker's party).
* No JSON-RPC / in-band approval, no auto-approve of new tools.
* No change to scoring, policy version, or the `verify_action` rule engine.
