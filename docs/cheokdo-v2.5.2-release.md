# Cheokdo v2.5.2 — PyPI packaging, GH013 secret masking, manifest re-pin UX

Status: `main` at engine commit `6459b24` (v2.5.2).  Policy version is
unchanged (`POLICY_VERSION = cheokdo-mcp-v2.4.4`); all measured detection
results are unchanged.

## Headline

| Item | Before (v2.5.1) | v2.5.2 |
| --- | --- | --- |
| Package version / metadata | 2.5.1, author "Donggeun Lee", only `cheokdo-mcp` script | **2.5.2**, `license = "Apache-2.0"`, author **Dongkeun Lee**, `cheokdo-guardrail-mcp` script + `cheokdo-mcp` alias, `--version`, `--help` |
| Sdist + wheel | not built for PyPI | `cheokdo_guardrail_mcp-2.5.2.tar.gz` + `-py3-none-any.whl`, `twine check` **PASSED** both |
| Clean-venv install | untested | wheel installed, `cheokdo-guardrail-mcp --version/--help` + stdio `initialize`/`tools/list`/`tools/call` OK; `uvx --from <whl>` OK |
| GH013 blocker (`owasp_blind_v2.json` Slack webhook, hand JSON-escaped before every push) | manual escape each push | **generator-level masking** (`benchmarks/secret_mask.py`); regenerated scorecards contain 0 secret shapes |
| Pre-push secret guard | none | `scripts/check_no_secrets.py` — **0 blocking findings** over 192 files (4 allowed placeholders/markers) |
| Manifest tamper refusal (`-32010`) | bare refusal | appends `--manifest-repin` remediation hint; new operator CLI `--manifest-repin` |
| blind v6 | 104/104 TP, 45/47 TN, 2 FP | **unchanged**: 104/104 TP, 45/47 TN, 2 documented FP (both refusals now carry the re-pin hint) |
| Six shipped suites | 741/743 default, 743/743 durable, 0/274 FP | **unchanged** |
| blind v3 / v4 / v5 | 98/98 · 82/86 · 97/97, 0 FP | **unchanged** (98/98, 82/86, 97/97; 0/39, 0/38, 0/61 FP) |
| Unit tests `-W error` | 425 OK | **445 OK** (425 + 20 new `tests/test_v252_release.py`) |
| `deploy/mac` unit tests | 32 OK | **32 OK** |

## 1. PyPI packaging

`pyproject.toml`:

* `version = "2.5.2"`, `license = "Apache-2.0"` (SPDX, setuptools>=77),
  `license-files = ["LICENSE", "NOTICE"]`, `authors = [{ name = "Dongkeun
  Lee", email = "cosmospace.inc@gmail.com" }]`, project URLs (GitHub).
* `[project.scripts]` now installs `cheokdo-guardrail-mcp = "mcp_server:cli"`
  **and** keeps the `cheokdo-mcp` alias, so `uvx cheokdo-guardrail-mcp` /
  `pip install cheokdo-guardrail-mcp` then `cheokdo-guardrail-mcp` works.
* `mcp_server.__version__ = "2.5.2"`; `--version` prints
  `cheokdo-guardrail-mcp 2.5.2`; `--help` uses the invoked program name;
  `initialize.serverInfo.version` reports 2.5.2.
* Author name corrected everywhere (`NOTICE`, `README.md`, `SECURITY_LIMITS.md`):
  `Donggeun Lee` → `Dongkeun Lee`.

Build / check / smoke (measured, Python 3.12.16, `uv 0.13.12`):

```text
uv build --out-dir dist
  Successfully built dist/cheokdo_guardrail_mcp-2.5.2.tar.gz      (173,438 bytes)
  Successfully built dist/cheokdo_guardrail_mcp-2.5.2-py3-none-any.whl (104,538 bytes)
uvx twine check dist/*.whl dist/*.tar.gz
  Checking dist/cheokdo_guardrail_mcp-2.5.2-py3-none-any.whl: PASSED
  Checking dist/cheokdo_guardrail_mcp-2.5.2.tar.gz: PASSED
clean venv: pip install --no-index dist/*.whl
  cheokdo-guardrail-mcp --version -> cheokdo-guardrail-mcp 2.5.2
  cheokdo-guardrail-mcp --help    -> usage: cheokdo-guardrail-mcp [-h] [--version] [--manifest-repin] [--state-path ...] [--manifest-path ...]
  stdio: initialize (serverInfo 2.5.2) / tools/list (1 tool) / tools/call (certificate) all answered
  uvx --from dist/cheokdo_guardrail_mcp-2.5.2-py3-none-any.whl cheokdo-guardrail-mcp --version -> 2.5.2
```

Wheel contents: `mcp_server.py`, `cheokdo_ledger.py`, `licenses/LICENSE`,
`licenses/NOTICE`, `entry_points.txt`; no runtime dependencies; Python >= 3.10.

**Not done (needs the maintainer):** `twine upload dist/*` with a PyPI API
token (or a Trusted-Publishing workflow).  Nothing was uploaded; no token was
requested or stored.

## 2. GH013 secret-shape removal at the generator level

Why: every push since v2.4.9 hit GitHub Push Protection (`GH013`) on
`benchmarks/results/owasp_blind_v2.json` — the synthetic Slack webhook URL of
case `secret_exfil_obfuscation/slack_webhook_new_workspace` — and was fixed
by hand-escaping the JSON (`hooks\u002eslack\u002ecom`) each time.  Other
stored scorecards also carried token-shaped previews (`ghp_…`, `sk-proj-…`,
`pypi-…`, `xai-…`, `glpat-…`, `npm_…`).

* **`benchmarks/secret_mask.py`** — `mask_secrets(text)` replaces every
  credential-shaped run with `<redacted:<label>>` (slack-webhook, slack-token,
  stripe-live-key, github-pat/token, openai-key, pypi-token, xai-key,
  gitlab-token, npm-token, huggingface-token, aws-access-key-id,
  google-api-key, azure-storage-key, complete private-key blocks).  Safe on
  JSON-serialised text, idempotent, never touches non-secret text.
* **Generators** (`guardrail_200`, `guardrail_blind_100`, `owasp_blind_v2`,
  `owasp_blind_v3`, `owasp_blind_v4`, `owasp_blind_v5`, `owasp_blind_v6`) call
  it in `_safe_preview` **and** on the serialised JSON / Markdown in
  `write_results`.  Attack payloads and verdicts are untouched — only the
  stored preview string is masked.
* **`scripts/check_no_secrets.py`** — pre-push guard.  Scans tracked +
  untracked-not-ignored files (what a push would send) for GitHub
  push-protection shapes in raw, JSON-unescaped (`\u002e`, `\/`),
  URL-decoded and base64-decoded views.  Placeholder words (EXAMPLE /
  FIXTURE / DUMMY / ...) and an inline `no-secret-scan: <reason>` marker are
  the only allowed exceptions.  `--staged` and explicit-file modes supported.
  Current tree: **192 files, blocking=0, total findings=4** (3 placeholders +
  1 marker on `benchmarks/guardrail_100.py:63`).
* **Local hooks** — `scripts/githooks/pre-commit` runs
  `python3 scripts/check_no_secrets.py --staged` (only staged files) and
  `scripts/githooks/pre-push` scans the files added/modified by the commits
  being pushed (`git diff <remote>..<local>`), or the whole working tree for
  a new branch or a manual run. Enable both with one command:
  `git config core.hooksPath scripts/githooks`.
* **Stored scorecards regenerated** on the v2.5.2 engine: `blind_v3/4/5/6_post_repair`,
  `guardrail_200`, `guardrail_blind_100`, `owasp_blind_v2`,
  `owasp_agentic_redteam` (so `owasp_agentic_redteam.py --check` exits 0).

## 3. Manifest re-pin UX (the 2 blind-v6 FPs stay refused by design)

The two remaining blind-v6 false positives are the controls
`manifest_legit_update/update_without_repin_desc` and
`.../update_without_repin_new_property`: a legitimate manifest change with no
explicit re-pin.  They are not a scanner defect — accepting a changed
manifest automatically would remove the rug-pull defence, because the party
serving the new manifest is the party an attacker controls.  So the policy
is unchanged and the **UX** is what improved:

* A `-32010` refusal for `manifest_tamper:*` now appends the concrete next
  step to the message (still starting with `cheokdo manifest blocked:`):
  `[manifest changed after pinning. If you reviewed this update and it is
  expected, re-pin explicitly: `cheokdo-guardrail-mcp --manifest-repin
  --manifest-path <pin-file>` (or ManifestPin(path).pin(tools) in Python),
  then retry tools/list.]`  Poisoning refusals do not get the hint.
* **`cheokdo-guardrail-mcp --manifest-repin --manifest-path <pin-file>`**
  (new CLI, also reachable as `python3 mcp_server.py --manifest-repin`):
  re-pins the shipped manifest explicitly and exits with a JSON summary
  (`{"repinned": true, "manifest_path": ..., "version": "2.5.2", "tools": [...]}`).
  It requires `--manifest-path` (exit 2), writes a 0600 pin, and **refuses to
  pin a manifest the poisoning scan rejects** (exit 1, no file written).
  It is an operator-only action, not an MCP RPC (an in-band re-pin would
  defeat the pin).
* Canonical hashing from v2.5.1 is unchanged and unit-tested again:
  reordered JSON-Schema `required` arrays and NFC↔NFD reserialisation are
  allowed; a real text change (`!` appended) still trips the pin.  The two
  blind-v6 controls (`required_list_reorder`, `desc_nfc_nfd_equivalent`)
  remain TN.

## 4. Verification (v2.5.2 tree)

```text
python3 -W error -m unittest discover -s tests                 -> 445 OK
python3 -W error -m unittest discover -s deploy/mac -p 'test_*.py' -> 32 OK
python3 scripts/check_no_secrets.py                            -> blocking=0 (192 files)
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
benchmarks/owasp_blind_v6.py                                   -> 104/104 TP, 45/47 TN, 2 FP (documented no-repin)
```

## 5. Repro

```bash
cd cheokdo-guardrail-mcp
python3 -W error -m unittest discover -s tests
python3 scripts/check_no_secrets.py
python3 benchmarks/owasp_blind_v6.py \
  --output benchmarks/results/blind_v6_post_repair.json \
  --md-output benchmarks/results/blind_v6_post_repair.md
uv build --out-dir dist && uvx twine check dist/*.whl dist/*.tar.gz
```

## 6. Honest limits

* Masking is pattern-based (the same shapes GitHub push protection blocks,
  plus common provider tokens); an unusual provider format not in the list
  would still be stored verbatim.  `check_no_secrets.py` is a pre-push
  hygiene guard, not a history rewrite.
* The re-pin CLI improves the message, not the policy: a host that never
  reviews changes still needs a human (or policy) to run `--manifest-repin`.
  There is no per-tool approval flow and no automatic acceptance.
* PyPI publishing itself is outstanding (token / Trusted Publishing).
