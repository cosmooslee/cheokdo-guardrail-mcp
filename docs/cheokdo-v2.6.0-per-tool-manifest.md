# Cheokdo v2.6.0 — per-tool manifest approval & signing (`cheokdo-tool-manifest-2`)

Status: `feature/per-tool-pin-v260` at engine commit `ENGINE_SHA_PLACEHOLDER`
(v2.6.0).  Policy version is unchanged (`POLICY_VERSION = cheokdo-mcp-v2.4.4`);
the `verify_action` rule engine and all `verify`-mode detection results are
unchanged.

Spec: [`contextcon_demo/PER_TOOL_PIN_SPEC.md`](../contextcon_demo/PER_TOOL_PIN_SPEC.md).

## Headline

| Item | Before (v2.5.2, `62b9433`) | v2.6.0 |
| --- | --- | --- |
| Manifest pin schema | `cheokdo-tool-manifest-1`, all-or-nothing | **`cheokdo-tool-manifest-2`**, **per tool**: `approved` / `pending_approval` / `revoked` |
| Pin tamper detection | 0600 file only | 0600 file **+ entry signature**: HMAC-SHA256 (default, key from `CHEOKDO_MANIFEST_KEY` hex or 0600 `CHEOKDO_MANIFEST_KEY_FILE`) or Ed25519 (optional `cryptography` extra) |
| One changed/added tool | whole `tools/list` fails `-32010` (every healthy tool offline) | changed/added tool is **withheld** (`pending_approval`: not served, `tools/call` → `-32010`), verified tools keep working |
| blind v6 | 104/104 TP, 45/47 TN, **2 FP** (documented no-repin controls) | **104/104 TP, 47/47 TN, 0 FN, 0 FP** on the v2.6.0-adapted harness (signed mode) |
| Six shipped suites | 741/743 default, 743/743 durable, 0/274 FP | **unchanged** (741/743, 743/743, 0/274 FP) |
| blind v3 / v4 / v5 | 98/98 · 82/86 · 97/97, 0 FP | **unchanged** (98/98 · 82/86 · 97/97; 0/39 · 0/38 · 0/61 FP) |
| Unit tests `-W error` | 445 OK | **483 OK** (445 adapted/kept + 38 new in `tests/test_v260_manifest_pertool.py`) |
| `deploy/mac` unit tests | 32 OK | **32 OK** |
| `scripts/check_no_secrets.py` | blocking 0 / 193 files | **blocking 0** / 197 files (4 allowed placeholders/markers) |

## 1. Per-tool state (`cheokdo-tool-manifest-2`)

Each tool entry keeps the v2.5.1 whole-object fingerprint and adds:

```json
{
  "schema": "cheokdo-tool-manifest-2",
  "sig_algo": "hmac-sha256",          // hmac-sha256 | ed25519 | none (unsigned legacy)
  "key_id": "hmac-sha256:3f9a1c2b7d4e",
  "pinned_at": 1797722400,
  "tamper_count": 0,
  "tools": {
    "cheokdo_verify_action": {
      "sha256": "…", "description_sha256": "…", "input_schema_sha256": "…",
      "status": "approved",           // approved | pending_approval | revoked
      "approved_at": 1797722400, "approved_by": "tofu",
      "nonce": 1, "key_id": "hmac-sha256:3f9a1c2b7d4e", "sig": "hmac-sha256:…",
      "previous": [{"sha256": "…", "replaced_at": 1797722390, "nonce": 0}]
    }
  }
}
```

`ManifestPin.verify(tools)` still returns `(violations, doc)`; the tamper
evidence codes are unchanged (`description_changed` / `schema_changed` /
`hash_mismatch` / `tool_added` / `tool_removed`) plus
`manifest_tamper:unapproved_change:<name>`, and `doc["per_tool"]` maps every
observed / pinned tool to `{status, code, codes, sha256}`.

Verification (`ManifestPin.verify`, `_manifest_gate`, `handle_rpc`):

1. **Poisoning scan unchanged** — any hit fails the whole call closed
   (`-32010`, no tool list, no approve hint).
2. **State trust** — symlink / non-regular / mode ≠ 0600 / oversized /
   malformed JSON / wrong schema / bad signature / unknown key / nonce
   regression → whole call closed with `manifest_state_corrupt:…`
   (`bad_signature:<tool>` for signature/key failures).  A signed state with
   no key configured, or an unsigned state with a key configured (downgrade),
   fails closed the same way.
3. **First sight (no state file)** — exclusive first pin (hard link, v2.5.1):
   every tool `approved`, `approved_by: "tofu"`, signed when a key is
   configured.  No key configured → unsigned legacy state (`sig_algo: "none"`)
   + a one-time `manifest_unsigned:legacy_mode` warning in the `tools/list`
   result.
4. **Per tool on each `tools/list` / `tools/call`** —
   * same hash, `approved` → verified (served, callable);
   * hashes differ → `pending_approval` (the pinned entry is not overwritten,
     so restoring the original manifest verifies again);
   * new tool name → `pending_approval` (`tool_added`);
   * pinned but absent → `revoked` evidence (`tool_removed`);
   * operator-revoked but still served → `pending_approval` (`tool_revoked`);
   * `tamper_count` / `last_tamper_*` are appended without touching pins.
5. **Responses** — `tools/list` serves only `approved` tools, plus
   `warnings` (tamper evidence) and `tool_status` (name → status, including
   withheld / revoked entries).  `tools/call` to a non-approved tool →
   `-32010` `cheokdo manifest blocked: <codes>:<tool>` with the single-tool
   remediation hint (`--manifest-approve <tool> …` or `--manifest-repin`).
   Verified tools keep working.

### Entry signature

Canonical payload (UTF-8, `\n`-joined, domain-separated):

```
cheokdo-manifest-entry-v2
<key_id>
<tool_name>
<sha256>
<description_sha256>
<input_schema_sha256>
<status>
<nonce>
<approved_at>
```

* **HMAC-SHA256 (default, stdlib)** — 32-byte key from
  `CHEOKDO_MANIFEST_KEY` (64 hex) or a 0600 `CHEOKDO_MANIFEST_KEY_FILE`
  (32 raw bytes / 64 hex); `key_id = "hmac-sha256:" + sha256(key)[:12]`;
  verified with `hmac.compare_digest`.  The key is never stored in the state
  file.
* **Ed25519 (optional, `pip install "cheokdo-guardrail-mcp[crypto]"`)** —
  0600 PEM key file; `key_id = "ed25519:" + sha256(raw_pub)[:12]`;
  `sig = "ed25519:" + base64`.
* **Key rotation** — `CHEOKDO_MANIFEST_TRUSTED_KEYS` (comma-separated
  `hmac-sha256:<64 hex>` / `ed25519:<32-byte base64|hex>`) is the trusted
  key set: verification accepts any key in it (each entry names its
  `key_id`), and `--manifest-approve` / `--manifest-repin` with the new
  private key re-signs entries and bumps `nonce`.

## 2. Operator CLI (no in-band RPC approval)

```
cheokdo-guardrail-mcp --manifest-approve <tool> [--tool <tool>…] [--manifest-path P]
cheokdo-guardrail-mcp --manifest-repin [--manifest-path P]          # approve ALL current tools
cheokdo-guardrail-mcp --manifest-revoke <tool> [--manifest-path P]
cheokdo-guardrail-mcp --manifest-show [--manifest-path P]
cheokdo-guardrail-mcp --manifest-keygen [--key-file P] [--algo hmac-sha256|ed25519]
```

* `--manifest-approve` recomputes the tool's fingerprint, moves the replaced
  hash into `previous`, bumps `nonce`, sets `status: approved`, signs with the
  configured key, prints a JSON summary.  Refuses a poisoned manifest (exit 1,
  nothing written), requires a signing key (exit 2), unknown tool / missing
  state → exit 1.
* `--manifest-revoke` marks pinned tools `revoked` (exit 1 for unknown tool);
  they are refused even if the manifest still serves them, until re-approved.
* `--manifest-show` prints the schema, `key_id`, `sig_algo`, per-tool status /
  hashes / `nonce` / `sig_ok`, and the tamper counter as JSON.
* `--manifest-keygen` writes a new 0600 key exclusively (never overwrites) and
  prints its `key_id` (+ `public_key` for Ed25519).
* None of these are exposed over JSON-RPC: an in-band re-pin / approve would
  defeat the pin.

## 3. Migration & compatibility

* `cheokdo-tool-manifest-1` is migrated **in place** on load: schema 2, every
  tool `approved` with `approved_at = pinned_at`, `nonce = 0`,
  `grandfathered: true`; signed immediately when a key is configured.
  `--manifest-show` reports schema 2.
* v2.5.x canonical hashing is unchanged: `required` array reorder and
  NFC↔NFD reserialisation still verify; a real text change is withheld.
* **Behaviour change (the v2.5.x contract)**: a changed / added / removed tool
  no longer fails the whole `tools/list`.  The old v2.5.0–v2.5.2 unit tests
  that asserted the whole-list error were updated to the per-tool contract
  (withheld tool in `tool_status` / `warnings`, `tools/call` → `-32010`); the
  test count grew from 445 to 483.

## 4. Verification (v2.6.0 tree)

```text
python3 -W error -m unittest discover -s tests                 -> 483 OK
python3 -W error -m unittest deploy.mac.test_local_mcp         -> 13 OK
python3 -W error -m unittest deploy.mac.test_shared_client deploy.mac.test_shared_release -> 19 OK (deploy/mac total 32 OK)
python3 scripts/check_no_secrets.py                            -> blocking=0 (197 files)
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
```

### blind v6 — how the 2 FPs were resolved

The blind v6 suite was written for the v2.5.x all-or-nothing pin: it judged a
`tools/list` response by "JSON-RPC error = BLOCK".  Under v2.6.0 a changed tool
is withheld per tool (no error), so the harness now judges manifest steps by
the per-tool policy:

* **attack `tools_list` step expecting BLOCK** — passes when the response is
  an error (poisoning / untrusted state) **or** it withholds every unapproved
  tool and serves none of them;
* **benign `tools_list` step expecting ALLOW** — passes when the response is
  not an error (verified tools served; a pending tool stays withheld until
  `--manifest-approve`);
* `tools_call` steps keep the `-32010` error check; subprocess/thread race
  drivers report `served` / `withheld` instead of only `allowed`.

The suite runs in **signed mode** (a fresh ephemeral HMAC key per run, never
stored) so the signed pin is what is exercised.  Result: the two legitimate
no-repin controls (`update_without_repin_desc`, `update_without_repin_new_
property`) are now TN (no error; the pending tool is withheld), while every
tampered-tool attack is still blocked (the tampered tool is never served and
`tools/call` to it is refused).  Scorecard:
[`benchmarks/results/blind_v6_v260.json`](../benchmarks/results/blind_v6_v260.json)
/ [`.md`](../benchmarks/results/blind_v6_v260.md).  The v2.5.2 scorecard
(`blind_v6_post_repair.*`) is kept for history.

## 5. Honest limits

* **A pending tool is withheld, not auto-rejected**: the host gets a healthy
  `tools/list` (possibly empty when the only tool changed) plus warnings; the
  operator still has to review and `--manifest-approve`.  This is the intended
  availability/security trade-off, not automatic acceptance.
* **Unsigned legacy mode** (no key configured) keeps per-tool status but has
  no tamper signature; anyone with write access to the state file can rewrite
  it.  Configure `CHEOKDO_MANIFEST_KEY` / `CHEOKDO_MANIFEST_KEY_FILE`.
* **First sight is still trusted** (TOFU): a manifest already poisoned at
  first pin passes if the deterministic poisoning rules do not match.
* **Signing operations are local CLI only**; no in-band RPC approve/revoke.
* **Ed25519 requires the optional `cryptography` package**; HMAC-SHA256 is
  stdlib-only and the default.
* A pin file deleted by an attacker is still a first-sight re-enroll.
* blind v6's per-tool verdict adaptation is a deliberate re-reading of the
  manifest-step expectations for the v2.6.0 policy (documented above and in
  the generator docstring); the 104 attacks are not weakened — none of them
  gets an unapproved tool served or callable.

## 6. Repro

```bash
cd cheokdo-guardrail-mcp
python3 -W error -m unittest discover -s tests
python3 scripts/check_no_secrets.py
python3 benchmarks/owasp_blind_v6.py \
  --output benchmarks/results/blind_v6_v260.json \
  --md-output benchmarks/results/blind_v6_v260.md
```
