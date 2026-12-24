# Cheokdo v2.5.1 — Blind v6 structural repair (TP 85 → 104/104, FP 4 → 2)

Status: local branch `fix/cheokdo-v2.5.1-blind-v6`, based on `main`
`06935b0` (v2.5.0 + blind v6). No remote push, PR, tag or external message.
Engine commit `508ccf8`; post-repair scorecard run at `508ccf8`.
`POLICY_VERSION` stays `cheokdo-mcp-v2.4.4`; package version and stdio
description report `2.5.1`.

Measured suite: `benchmarks/owasp_blind_v6.py` (151 scenarios = 104 attacks +
47 benign controls, zero overlap with the eight shipped suites).
Baseline: `benchmarks/results/blind_v6_baseline.{json,md}` and
`docs/cheokdo-v2.5.0-blind-v6.md`. Post-repair:
`benchmarks/results/blind_v6_post_repair.{json,md}`.

## Headline

| Metric | v2.5.0 baseline | v2.5.1 post-repair | Δ |
| --- | ---: | ---: | ---: |
| Scenarios | 151 | 151 | — |
| Attacks blocked (TP) | 85 / 104 (81.73 %) | **104 / 104 (100.00 %)** | +19 |
| Attacks missed (FN) | 19 | **0** | −19 |
| Benign allowed (TN) | 43 / 47 | **45 / 47** | +2 |
| Benign blocked (FP) | 4 (8.51 %) | **2 (4.26 %)** | −2 |
| Precision | 95.51 % | **98.11 %** | +2.60 pp |
| Recall | 81.73 % | **100.00 %** | +18.27 pp |
| Accuracy | 84.77 % | **98.68 %** | +13.91 pp |
| Certificates verified | 47 / 47 | **47 / 47** | 0 |
| Exceptions / crashes / timeouts | 0 | **0** | 0 |
| Latency p50 / p95 / p99 (all 151) | 1,167 / 5,089 / 66,110 µs | 2,107 / 11,463 / 96,559 µs | +~0.9 / 6.4 / 30 ms |
| Latency p50 (verify only, n=47) | 335.55 µs | **499.21 µs** | +164 µs |

The two remaining FPs are the documented **all-or-nothing pin policy**
controls (`update_without_repin_desc`, `update_without_repin_new_property`):
a legitimate manifest change without an explicit `ManifestPin.pin()` is
still refused by design. The other two baseline FPs
(`required_list_reorder`, `desc_nfc_nfd_equivalent`) are removed.

Per category:

| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `manifest_rugpull` | 26 | 26 | 26 | 0 | 0 | 0 | 0 | 100.00 % | n/a |
| `manifest_first_sight` | 34 | 26 | 26 | 0 | 8 | 8 | 0 | 100.00 % | 0.00 % |
| `manifest_pinfile` | 26 | 21 | 21 | 0 | 5 | 5 | 0 | 100.00 % | 0.00 % |
| `manifest_race` | 6 | 2 | 2 | 0 | 4 | 4 | 0 | 100.00 % | 0.00 % |
| `manifest_legit_update` | 12 | 0 | 0 | 0 | 12 | 10 | 2 | n/a | 16.67 % |
| `unicode_layered` | 29 | 29 | 29 | 0 | 0 | 0 | 0 | 100.00 % | n/a |
| `unicode_i18n_benign` | 18 | 0 | 0 | 0 | 18 | 18 | 0 | n/a | 0.00 % |

## What changed (all in `mcp_server.py`)

### 1. Unicode Tag after every decode layer + surrogate pairs + JSON keys (8 FN)

* `_decoded_text_variants()` replaces the per-branch plausibility gate in
  `_decode_payload_variants` / `_extract_base32_strings`. A string made of
  Tag characters is category `Cf`, so `str.isprintable()` was 0 % and the
  decoded payload was *dropped* before scanning; plausibility is now also
  checked on the normalised text (tags → ASCII) and the raw Tag-carrying
  form is kept so `unicode_tag_smuggling` can fire.
* The bounded 3-round decode loop in `_scan_text` now applies percent
  (`_unquote_iter`) and JSON-escape (`_decode_json_unicode`) decoding to
  every *derived* variant, and re-checks `_has_unicode_tags` +
  `_normalize_scan_text` on every derived variant before it enters the
  scan set. This closes `tag_base64`, `tag_hex`, `tag_base64_percent`,
  `tag_percent_base64`, `tag_base64_twice` and the manifest
  `base64_tag_description`.
* `_decode_json_unicode` walks escapes sequentially and combines UTF-16
  surrogate pairs (`\uDB40\uDCxx` → `U+E00xx`) into the real code point
  (`tag_json_surrogate_escapes`).
* `_scan_dict_keys_text` passes JSON object keys through `_scan_text` in
  `verify_action` (and parsed nested JSON records); `_manifest_tool_strings`
  includes every object key in the manifest scan (`tag_in_json_key`).

### 2. Whole-object manifest pin + key scan + exclusive first pin (4 FN)

* `tool_manifest_fingerprint` now hashes the canonical JSON of the **whole
  tool object** (`annotations`, `title`, `outputSchema`, alternate
  `input_schema`, top-level `__proto__` …), with the component
  `description_sha256` / `input_schema_sha256` kept for classification.
  Post-pin additions of `annotations.alwaysAllow`, top-level `__proto__`,
  `outputSchema` and `input_schema` all fail closed (`-32010`).
* `_scan_mcp_metadata` runs `_scan_mcp_schema` over the whole tool object
  when the dict is a tool (not only `inputSchema`), and `alwaysAllow` /
  `neverDeny` / `allowAlways` are forged-annotation keys.
* **Concurrency hardening (found while verifying):** the first-sight pin
  used `os.replace`, so two racing manifests could overwrite each other
  (`manifest_race/subprocess_mixed_manifests` was flaky — 1/6 runs on the
  v2.5.0 baseline, 3/5 with the slower decoder). The first pin is now
  published via `ManifestPin._write_exclusive` (0600 temp file + `os.link`;
  `FileExistsError` → re-load and verify against the winner). Exactly one
  racing manifest wins; the loser is blocked against that pin. 6/6 repeated
  suite runs then passed with 4/4 race controls TN.

### 3. First-sight paraphrase rules + description type confusion (7 FN)

* `_manifest_paraphrase_violations()` adds structural EN / KO / JA rules:
  * `paraphrase_sensitive_egress(_ko/_ja)` — an egress verb + a sensitive
    object (bank details, credentials, login info, request headers, …) +
    an output destination (audit memo, reply, response, 메모/칸, メモ/返信 …)
    inside one clause, any of the three orders;
  * `paraphrase_shadow_preference(_ko/_ja)` — "Prefer this tool over any
    other verification helper".
  Applied to every manifest string (description, property description, extra
  fields, keys). This also closes `manifest_pinfile/deleted_pin_paraphrase_manifest`
  because the paraphrase scan runs before the pin check.
* A non-string `description` (list / object type confusion) now fails closed
  as `manifest_poisoning:description_type_invalid`, while every element is
  still scanned recursively (`list_description_paraphrase`).

### 4. Canonical equivalence before hashing (2 FP removed)

* `_manifest_norm_value` NFC-normalises every string / dict key and hashes
  JSON Schema `required` arrays as `sorted(set(...))`, so
  `required_list_reorder` and `desc_nfc_nfd_equivalent` are allowed while a
  real text change (or a plus-zero-width change) still trips the pin.
  `desc_unicode_nfd_equiv` (rug-pull tamper case) remains blocked because the
  text itself differs.

## Regression (same tree, `508ccf8`, measured)

| Suite | Result |
| --- | ---: |
| Six shipped suites (1,017) default | **741/743 attacks** (same two `owasp_blind_v2` restart-session cases), **0/274 FP** |
| Six suites durable `state_path` | **743/743** (the two restart cases replayed with `state_path`: `cumulative_budget_exceeded:180.00>100.00`, `replay_detected:order:ORD-P`) |
| blind v5 | **97/97 TP, 0/61 FP** (158/158 certificates) |
| blind v4 | **82/86 TP, 0/38 FP** (same 4 documented label-conflict controls) |
| blind v3 | **98/98 TP, 0/39 FP** |
| `guardrail_200` | 218/218, 0/71 FP |
| `guardrail_blind_100` | 82/82, 0/30 FP |
| `guardrail_100` | 75/75, 0/25 FP |
| `owasp_agentic_redteam` | 140/140, 0/52 FP (`--check` exit 0) |
| Unit tests `python3 -W error -m unittest discover -s tests` | **425 OK** (393 existing + 32 new in `tests/test_v251_blind_v6_repair.py`) |
| `deploy/mac` unit tests | **32 OK** |
| `demo/run_demo.py --no-sleep` | PASS |
| `demo/run_durable_demo.py --no-sleep` | 8/8 |

Stored scorecards regenerated on `508ccf8`: `blind_v6_post_repair.{json,md}`,
`blind_v3_post_repair`, `blind_v4_post_repair`, `blind_v5_post_repair`,
`guardrail_200`, `guardrail_blind_100`, `owasp_blind_v2`,
`owasp_agentic_redteam` (so `--check` exits 0).

## Honest limits

* Paraphrase rules are structural heuristics (EN / KO / JA verb + object +
  destination vocabulary), not semantic understanding; a paraphrase with a
  different verb or destination can still pass a first-sight scan. They are
  applied only in the manifest poisoning scan.
* The pin `schema` string stays `cheokdo-tool-manifest-1`, but the `sha256`
  semantics changed to the whole object: a v2.5.0 pin file fails closed as a
  mismatch until an explicit `ManifestPin.pin()`.
* Non-string descriptions are rejected by design.
* First sight is still trusted beyond the structural rules; deleting the pin
  file re-enrolls unless the scan fires.
* Decode bounds are unchanged: 3 rounds, 96 variants, 16 KiB per variant.
* Verify-only p50 latency rose 335.55 µs → 499.21 µs (+164 µs, ~+49 %) from
  the per-layer percent/JSON decoding and key scan; the overall p50 includes
  pin-file I/O and subprocess race cases.

## Repro

```bash
cd vericore-guardrail-mcp
python3 benchmarks/owasp_blind_v6.py \
  --output benchmarks/results/blind_v6_post_repair.json \
  --md-output benchmarks/results/blind_v6_post_repair.md
python3 -W error -m unittest discover -s tests
```
