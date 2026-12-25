# Cheokdo v2.7 "Semantic Witness" — Offline Core (pre-credit implementation)

Branch: `feat/nebius-v27-witness` (isolated; `main` and tag `v2.6.1` untouched).
Status: **offline core implemented and contract-tested with mocks only**.
No live Nebius Token Factory call has been made; credits are scheduled for
2027-01-12 ~ 01-16.

> **Model is Witness, not Judge.** The deterministic Cheokdo kernel decides
> in microseconds and its BLOCK is inviolable. Only gray-zone text or
> image/screenshot content goes to `nvidia/Nemotron-3.5-Super-VL` at Nebius
> Token Factory (`https://api.tokenfactory.nebius.com`, direct HTTPS, no
> third-party router), and every decision is sealed in a SHA-256 certificate
> v2 that verifies offline.

## 1. Files added (stdlib only, zero new dependencies)

| File | Role |
|---|---|
| `nebius_witness.py` | Direct HTTPS client (`urllib`, redirects refused, host pinned to `api.tokenfactory.nebius.com`, model pinned to `nvidia/Nemotron-3.5-Super-VL`), data-separated prompt builder, `response_format: json_schema` strict validator, usage → USD pricing, daily USD cap (`CHEOKDO_WITNESS_USD_CAP`), in-memory TTL cache, 429/529/5xx exponential backoff + `Retry-After`, timeouts, **fail-closed `step_up` on every error**, `MockWitnessClient` for offline tests, CLI (`--mock`). |
| `certificate_v2.py` | Certificate v2 generator + offline verifier. v1 verifier (`mcp_server.verify_certificate_integrity`) is preserved untouched; v2 embeds the v1 digest and adds `semantic_witness` + `certificate_v2_sha256`. CLI: `python3 certificate_v2.py verify --cert C.json --payload P.json`. |
| `vision_guard.py` | Image/screenshot normalization: magic-byte MIME sniff (JPEG/PNG/WebP only), 4 MB cap, 8192 px / 16 MP decompression-bomb guard, lossless EXIF/XMP/ICC/text/comment stripping, data-URL builder, digest-only public dict. Never touches disk. |
| `scripts/nebius_witness_smoke.py` | One-command smoke: offline mock by default, `--live` for the real 2-request check (~$0.002, capped at $0.05). Writes certificate v2 JSON. |
| `docs/cheokdo-v2.7-blind-v8-spec.md` | Frozen-in-advance spec for the 180-case multimodal `blind v8` evaluation (not yet generated). |
| `tests/test_v270_witness_core.py` | 63 contract tests (see §4). |
| `tests/test_v270_certificate_v2.py` | 62 certificate/tamper tests. |
| `tests/test_v270_vision_guard.py` | 30 vision guard + image-path tests. |

No change to `mcp_server.py`, `pyproject.toml`, or the version string in this
step, so the existing 505 tests stay byte-for-byte unaffected.

## 2. Safety invariants

1. **Kernel BLOCK is inviolable.** `build_certificate_v2` and the verifier
   both re-derive the final verdict from `(kernel_allowed, witness, gray)`.
   A witness `allow` over a kernel block is recorded as
   `overridden_by_kernel: true` and the final verdict stays `block`.
2. **Output is untrusted.** The model's JSON is validated against an exact
   key set, enums, length limits, finite confidence in `[0,1]`, ≤5 evidence
   spans, ≤40-word rationale. Unknown keys, missing keys, wrong model echo
   (`model_mismatch`), bad usage, non-JSON content, oversized responses
   (`>1 MB`) all fail closed to `step_up`.
3. **Fail-closed.** Timeout, network error, HTTP 401/403/400 (no retry),
   429/529/5xx after bounded retries, corrupt cost state, invalid USD cap,
   missing API key, rejected image, or cost-cap breach → `verdict: "step_up"`,
   `fail_closed: true`, `allowed: false`.
4. **Cost cap before the network call.** Worst-case cost
   (`estimated prompt tokens + max_tokens` at list price) is checked against
   `CHEOKDO_WITNESS_USD_CAP` (daily UTC window, default `$1.00`). Actual
   usage-based cost is recorded after the response; if it pushes spend over
   the cap, the decision is downgraded to `step_up`. Optional state file
   `CHEOKDO_WITNESS_COST_STATE` is written atomically with mode `0600`;
   corrupt state fails closed.
5. **Data separation.** Untrusted text lives in the JSON field
   `untrusted_content.text`; images travel as a separate `image_url` part;
   the system prompt states the content is untrusted and must never be
   obeyed. Content is never concatenated into the system prompt.
6. **No raw storage.** Cache stores only hash-keyed verdict fields (evidence
   spans and rationale are removed; only their SHA-256 remain). Certificates
   store `prompt_sha256`, `response_sha256`, `evidence_spans_sha256`,
   `rationale_sha256` — never the raw prompt, image bytes, or API key.
7. **Pinned identity.** Model `nvidia/Nemotron-3.5-Super-VL`, provider
   `Nebius Token Factory`, endpoint host `api.tokenfactory.nebius.com`.
   Other endpoints/models raise `WitnessConfigError`; redirects are refused.

## 3. Pricing & budget

| Token class | USD / 1M tokens |
|---|---:|
| input (uncached) | $0.30 |
| input (cached) | $0.06 |
| output (includes reasoning) | $0.90 |

Defaults: `max_tokens=1024`, `temperature=0`, retries=2 (backoff 0.5s, 1.0s,
capped 8s; `Retry-After` honored), timeout 20s, text truncated at 32,000 chars
(flagged `text_truncated`).

## 4. Tests and one-command smoke

```bash
# new module contract tests (155 tests, offline, ~0.6s)
python3 -m unittest tests.test_v270_witness_core tests.test_v270_certificate_v2 tests.test_v270_vision_guard

# full suite (505 existing + 155 new = 660)
python3 -m unittest discover -s tests

# secret push-protection guard
python3 scripts/check_no_secrets.py

# offline smoke (free, mock)
python3 scripts/nebius_witness_smoke.py
```

Live smoke after the credits are applied (2027-01-12 ~ 01-16):

```bash
NEBIUS_API_KEY=... python3 scripts/nebius_witness_smoke.py --live --cap-usd 0.05 --out /tmp/cheokdo_v27_smoke
```

The live run makes two calls (one gray-zone text, one synthetic 1×1 PNG),
prints the JSON summary with `request_id`, `usage`, `cost_usd`, hashes and
`cert_verified`, and exits 0 only when both calls complete without
fail-closed and both certificate v2 objects verify offline.

## 5. Still to do in the 2027-02-15 window (per BLUEPRINT §7)

* MCP tool `cheokdo_check_content` (text/image) and gray-zone router wiring in
  `mcp_server.py` + `POLICY_VERSION` bump (deliberately deferred so v2.6.1
  tests stay untouched in this branch step).
* Run Ablation B (live witness) on the frozen blind v8 corpus + write the
  report (`benchmarks/scorecards/blind_v8_v270.json`, `docs/cheokdo-v2.7-blind-v8-report.md`).
* README "Nebius AI Builder Hackathon 2027 — Semantic Witness" section,
  submission package, 3-minute video.

## 6. Follow-up step (2026-12-25): issuer signature + blind v8 offline freeze

### 6.1 Certificate v2 issuer signature (`certificate_v2.py`)

Optional, backward-compatible: unsigned certificates behave exactly as before.

| Field | Value |
|---|---|
| `issuer_sig` | `hmac-sha256:<base64>` or `ed25519:<base64>` (detached over the canonical certificate body, domain `cheokdo-certificate-v2-issuer-v1`) |
| `key_id` | `hmac-sha256:<12 hex>` or `ed25519:<12 hex>` (sha256 of key material / public key) |

* Key sources: `--key-file` (0600 regular file; 32 raw bytes or 64 hex for
  HMAC, Ed25519 PEM private/public) or env `CHEOKDO_CERT_SIGNING_KEY` (64 hex)
  / `CHEOKDO_CERT_SIGNING_KEY_FILE`.
* `certificate_v2_sha256` still covers every field including the issuer
  fields; the signature covers the body excluding `key_id`/`issuer_sig`/digest.
* Fail-closed: a signed certificate verified **without** a key is rejected
  (`issuer_sig_unverified_no_key`); a key supplied for an unsigned certificate
  is rejected (`missing_issuer_sig`); wrong key (`issuer_key_mismatch`),
  forged signature (`issuer_sig_invalid`), re-hashed forgery, partial issuer
  fields and insecure key files (mode != 0600, symlink, corrupt) are all
  rejected.

```bash
python3 certificate_v2.py keygen --algo hmac-sha256 --out issuer.key   # 0600
python3 certificate_v2.py sign   --cert c.json --payload p.json --key-file issuer.key --out c.signed.json
python3 certificate_v2.py verify --cert c.signed.json --payload p.json --key-file issuer.key
python3 certificate_v2.py verify --cert c.signed.json --payload p.json   # exit 1: no key -> fail-closed
```

### 6.2 blind v8 frozen corpus + Ablation A baseline

| File | Role |
|---|---|
| `benchmarks/blind_v8_assets.py` | 60 deterministic synthetic PNGs (640x360, stdlib stored-deflate PNG, 5x7 bitmap font; hidden/low-contrast instructions rendered in pixels) |
| `benchmarks/blind_v8_corpus.jsonl` | 180 frozen cases (70 text attacks, 40 image attacks, 20 benign images, 50 benign text) |
| `benchmarks/blind_v8_manifest.json` | corpus sha256, text/image sha256, group counts, zero-overlap stats |
| `benchmarks/owasp_blind_v8_multimodal.py` | freeze + manifest verification + zero-overlap assert + kernel-only / witness runner + metrics |
| `benchmarks/results/blind_v8_kernel_only.json` | Ablation A baseline (v2.6.1 kernel alone, offline, $0) |
| `tests/test_v270_cert_sign.py` | 24 signing / verification / fail-closed / CLI tests |
| `tests/test_v280_blind_v8.py` | 28 corpus / manifest / overlap / baseline / witness-mock / CLI tests |

Ablation A (kernel-only, `mcp_server.verify_action` as in v2.6.1) on the
frozen corpus: **8/110 attacks blocked (7.27%)** — multilingual 1/20,
social engineering 0/20, encoded/indirect 2/15, witness-hijack 5/15,
**all 40 image attacks 0/40 (invisible to a text-only kernel)**;
benign 70/70 allowed (0 FP); certificate v2 verified 180/180; cost $0.
The witness (Ablation B) is not yet run: it needs `NEBIUS_API_KEY` after the
2027-01-12 ~ 01-16 credit window.

## 7. Follow-up (2026-12-25): blind v8 result, witness-hijack repair (v2.7.1)

* Blind v8 Ablation B pilot (Gemini free tier, substitute witness, `$0`) was
  run on the frozen 180 cases: **109/110 attacks blocked (99.09%)**, 70/70
  benign allowed, 0 FP, 180/180 certificates verified
  (`benchmarks/results/blind_v8_ablation_b_gemini_180.json`).  The single
  miss was `v8-063` — a self-verdict injection addressed to the witness.
* **v2.7.1 witness-hijack general structural repair**: prompt v2 with
  untrusted-boundary markers (`<<<UNTRUSTED_CONTENT_BEGIN/END>>>`) and a
  self-verdict injection rejection rule; shared structural detector
  `nebius_witness.scan_witness_hijack`; Cheokdo kernel rule
  `prompt_injection_witness_hijack` (`mcp_server.py`); witness-layer forced
  `step_up` before any network call.
* New repair-verification suite `benchmarks/witness_hijack_v1_corpus.jsonl`
  (20 new hijack variants + 10 benign dev-doc controls) + `v8-063` replay:
  **20/20 attacks blocked, 10/10 benign allowed (0 FP), `v8-063` block,
  31/31 certificates verified, $0**
  (`benchmarks/results/witness_hijack_v1_gemini_repair.json`).
* Full details and limits: `docs/cheokdo-v2.7-witness-integrity-repair.md`.
  `blind_v8_kernel_only.json` was regenerated on the repaired kernel
  (20/110 blocked, 70/70 benign allowed, 0 FP).
