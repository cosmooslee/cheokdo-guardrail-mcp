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
* Generate the frozen 180-case `blind v8` corpus + run Ablation A/B live.
* README "Nebius AI Builder Hackathon 2027 — Semantic Witness" section,
  submission package, 3-minute video.
