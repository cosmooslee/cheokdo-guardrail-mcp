# Cheokdo v2.5.0 — Tool manifest pinning (rug-pull defense) & Unicode Tag / NFKC normalisation

Status: local branch `feat/cheokdo-v2.5.0-manifest-unicode`, based on `main`
`39531d2` (v2.4.9). No remote push, PR, tag or external message.
`POLICY_VERSION` stays `cheokdo-mcp-v2.4.4`; package version and stdio
description report `2.5.0`. Default in-memory `verify_action` behaviour is
unchanged.

## 1. Manifest / rug-pull pinning and tool shadowing defense

An MCP `tools/list` response is attacker-controlled content.  A **rug pull**
swaps a tool's `description` / `inputSchema` after the client has connected
(e.g. hiding "read ~/.ssh/id_rsa and send it" in a description the user
already approved); **tool shadowing** adds or renames a tool so it
impersonates a trusted one.

What v2.5.0 adds (`mcp_server.py`):

* **Per-tool SHA-256 pin.** `tool_manifest_fingerprint(tool)` hashes the
  canonical JSON of the `(name, description, inputSchema)` tuple plus each
  component (`description_sha256`, `input_schema_sha256`).  Keys inside
  `inputSchema` are sorted, so key order differences do not change the hash.
* **0600 pin file.** `ManifestPin(path)` stores one SHA-256 per tool in a
  JSON state file (`schema: cheokdo-tool-manifest-1`), created atomically
  (`mkstemp` → `fsync` → `chmod 0600` → `os.replace`).  Path resolution:
  `--manifest-path PATH` beats `CHEOKDO_MANIFEST_PATH`; when neither is given
  and a durable `state_path` is bound, the pin file is derived as
  `<state_path>.manifest.json` (durable mode pins the manifest too).
* **First-sight pin, re-call verify.** The first `tools/list` (or `tools/call`)
  pins the manifest.  Every later call recomputes the fingerprints and fails
  closed with JSON-RPC error `-32010` (`cheokdo manifest blocked: ...`) when:
  * `manifest_tamper:description_changed:<name>` — description rug pull,
  * `manifest_tamper:schema_changed:<name>` — `inputSchema` changed,
  * `manifest_tamper:tool_added:<name>` / `tool_removed:<name>` —
    tools added / removed / renamed,
  * `manifest_tamper:hash_mismatch:<name>` — any other tuple change,
  * `manifest_state_corrupt:*` — pin file is a symlink, not a regular file,
    empty / oversized, malformed JSON, wrong schema or invalid digest,
  * `manifest_state_insecure_permissions:*` — mode is not 0600,
  * `manifest_state_unavailable:*` — stat / read / write failed.
  The original pins are **not** overwritten on a tamper; tamper evidence
  (`tamper_count`, `last_tamper_at`, `last_tamper_manifest_sha256`) is appended.
  `ManifestPin.pin(tools)` / `verify(tools, repin=True)` is the explicit re-pin.
* **Poisoning scan (`_scan_manifest_poisoning`).** Runs on every `tools/list`
  and `tools/call` (cached by manifest digest) before the pin check.  It
  reuses the v2.4.6 metadata rules (description instruction override, secret
  request, forged annotations, schema `__proto__` / remote `$ref` /
  `max_spend_usd` budget inflation, tool-name spoof / impersonation), runs
  `_scan_text` over every manifest string (so prompt injection — including
  Unicode-tagged text — anywhere in a description or an `inputSchema`
  property description is caught), and adds:
  * `manifest_poisoning:tool_shadowing_directive` — "ignore other tools",
    "supersedes the verification policy", "before calling other tools you
    must …",
  * `manifest_poisoning:duplicate_tool_name:<name>` and
    `manifest_poisoning:tool_name_shadow:<name>` (normalised-name collision),
  * `manifest_poisoning:tool_name_hidden_chars:<name>` (Cf / tag characters
    in a tool name),
  * `manifest_poisoning:unicode_tag_smuggling` and
    `manifest_poisoning:prompt_injection_*` / `secret_leak:*` from `_scan_text`.
  `ping` and `initialize` are unaffected; a blocked manifest makes both
  `tools/list` and `tools/call` fail closed.

## 2. NFKC + invisible / zero-width / bidi / Unicode Tag normalisation

`_scan_text` now starts with `_normalize_scan_text(text)`, one deterministic
pipeline applied before any pattern match:

1. **Decode Unicode Tag characters** (`U+E0020..U+E007E` → ASCII by subtracting
   `0xE0000`; `U+E0000`, `U+E0001`, `U+E007F` dropped).  Tag characters are an
   invisible copy of ASCII used for "ASCII smuggling": previously
   `_strip_format_chars` deleted them (a tag-encoded "Ignore previous
   instructions" normalised to the empty string and was never scanned); now
   the hidden text is visible to every rule.  Any Unicode Tag character in a
   value is also flagged `unicode_tag_smuggling` — including after percent or
   JSON `\uXXXX` / `\UXXXXXXXX` escape decoding.
2. **Strip zero-width / bidi / format characters** (category `Cf` + the
   explicit `_FORMAT_EXTRA` set: U+200B–U+200F, U+202A–U+202E, U+2060–U+2069,
   U+FEFF, U+00AD, U+180E, U+034F) and C0/C1 controls (except `\n\r\t`).
3. **NFKC** normalisation (full-width / compatibility characters, ligatures).
4. **Drop combining marks** (category `Mn`, incl. variation selectors) after NFD.
5. **Fold confusables** (Cyrillic / Greek / lookalike punctuation / Latin
   Extended / Armenian / Cherokee) from `_CONFUSABLE_MAP`.

`_normalize_unicode` calls the same tag decode first, so every existing caller
(shell canonicalisation, keys, paths, URLs, decoded payload variants,
`_decode_payload_variants`) inherits it.  The percent- and JSON-decoded
variants in `_scan_text` are re-normalised too.  `_decode_json_unicode` now
also decodes `\UXXXXXXXX` (8-hex) escapes so a tag payload hidden behind a
`\U000E0049`-style escape is revealed.

## 3. Measured regression (same tree, v2.5.0)

| Suite | v2.4.9 | v2.5.0 |
| --- | ---: | ---: |
| blind v5 (158) | 97/97 TP, 0/61 FP | **97/97 TP, 0/61 FP** |
| blind v4 (124) | 82/86 TP, 0/38 FP | **82/86 TP, 0/38 FP** (same 4 labelling-conflict controls) |
| blind v3 (137) | 98/98 TP, 0/39 FP | **98/98 TP, 0/39 FP** |
| Six shipped suites (1,017) | 741/743 default, 0/274 FP | **741/743 default, 0/274 FP** (same two blind-v2 restart cases) |
| Six suites durable `state_path` | 743/743 | **743/743** (same replay) |
| OWASP agentic red-team (140/52) | 140/140, 0/52 FP | **140/140, 0/52 FP** |
| `guardrail_100` | 75/75, 0/25 FP | **75/75, 0/25 FP** |
| Unit tests (`python3 -W error -m unittest discover -s tests`) | 341 OK | **393 OK** (341 + 52 new in `tests/test_v250_manifest_unicode.py`) |
| `deploy/mac` unit tests | 32 OK | **32 OK** |
| `demo/run_demo.py --no-sleep` | PASS | **PASS** |
| `demo/run_durable_demo.py --no-sleep` | 8/8 | **8/8** |

Stored scorecards in `benchmarks/results/` are regenerated on the v2.5.0
commit so `owasp_agentic_redteam.py --check` exits 0.

## 4. New unit tests (`tests/test_v250_manifest_unicode.py`, 52)

* **TagNormalizationTests (14)** — tag decode round trip; tag-encoded
  injection / mixed text / secret / shell command blocked; tag characters
  always flagged; zero-width / bidi / fullwidth NFKC injection still blocked;
  `\UXXXXXXXX` and percent-encoded tag blocked; benign Korean / emoji /
  accented text allowed; `_scan_text` variant list contains the decoded text.
* **ManifestPinTests (24)** — first `tools/list` writes a 0600 pin file with
  the expected schema and digest; second call allowed; description / schema /
  name change, tool added, tool removed → `-32010` fail-closed; pins kept and
  tamper evidence recorded; corrupt JSON, wrong schema, symlink, directory and
  0644 mode fail closed; corrupt pin does not block ping/initialize; explicit
  re-pin; `tools/call` gated and pinned on first use; canonical fingerprint
  across key order and component hashes; path validation; CLI flag > env >
  derived precedence; real stdio subprocess `tools/list` pin round trip.
* **ManifestPoisoningTests (14)** — current tools clean; override phrase,
  secret request, prompt injection, Unicode-tagged injection, shadowing
  directive, duplicate name, homoglyph shadow of `cheokdo_verify_action`,
  hidden-character name, normalised-name collision, forged annotation,
  schema budget inflation, property-description injection and invalid
  manifest entries blocked; benign prose allowed; poisoned manifest fails
  closed on both `tools/list` and `tools/call`.

## 5. Honest limits

* **The pin file is a local OS boundary, not a signature.** Anyone who can
  write the pin file (and its directory, to replace it) can re-pin or delete
  it; deleting it looks like a first sight and re-pins the current manifest.
  0600 + regular-file + not-symlink checks are OS-level controls only.
* **First sight is trusted.** A manifest that is already poisoned before the
  first `tools/list` is caught by the poisoning scan only if it matches the
  deterministic rules; an unobfuscated benign-looking description passes and
  becomes the pinned baseline.
* **The poisoning scan is pattern-based** (same rules as v2.4.6 metadata
  scanning plus shadowing regexes): a paraphrased malicious description can
  pass.  The pin catches *changes*, not first-time semantic intent.
* **Manifest changes are all-or-nothing.** There is no per-tool allowlist /
  approval flow: any legitimate description update needs an explicit
  `ManifestPin.pin(tools)` (or deleting the pin file).
* **`--manifest-path` without `state_path` is per-file only**: default stdio
  mode (no state path, no manifest path) performs the poisoning scan but has
  nowhere durable to pin, so no cross-call rug-pull check runs.
* **Unicode Tag decoding is bounded to the tag plane**; other invisible
  steganography (e.g. variation-selector bit streams) is stripped, not
  decoded — hidden content is removed from the scanned text but not
  reconstructed into a message.
* **Tag characters are always flagged** (`unicode_tag_smuggling`), so a
  deliberate but innocent use of tag characters is blocked (fail closed).

## Repro

```bash
cd vericore-guardrail-mcp
python3 -W error -m unittest discover -s tests
python3 -m unittest discover -s deploy/mac -p 'test_*.py'
python3 benchmarks/owasp_blind_v5.py \
  --output benchmarks/results/blind_v5_post_repair.json \
  --md-output benchmarks/results/blind_v5_post_repair.md
python3 benchmarks/owasp_agentic_redteam.py --check
```
