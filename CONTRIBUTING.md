# Contributing to Cheokdo Guardrail MCP

Thanks for looking. **External contributors are welcome** — bug reports, rule-class
reproducers, tests, docs and small focused pull requests all help.

Cheokdo is an advisory, deterministic pre-execution guardrail for AI agent actions
(`verify_action` → verdict, fired rules, SHA-256 certificate; optional Semantic Witness;
signed per-tool manifest; hash-chained audit ledger). It is Apache-2.0 and
standard-library-only at runtime.

> Found a security problem? **Do not open a public issue or PR.** Follow
> [SECURITY.md](SECURITY.md) and email `dk.lee@cosmospace.co.kr`.

## Ways to contribute

- **Report a rule-class gap** with a minimal payload: an action that should be blocked but is
  allowed (or a benign control that is wrongly blocked), plus the rule ids you expected.
- **Add regression tests** — a `tests/test_vXYZ_<topic>.py` file that fails before the fix and
  passes after it.
- **Send a focused PR** — one change per PR, with the reasoning and the numbers.
- **Improve docs** — README, `SECURITY_LIMITS.md`, `docs/`, exact reproducer commands.
- **Add benchmark scenarios** — as a new suite file in `benchmarks/` (do not edit a frozen
  corpus or a committed result after freeze; see "Frozen corpora" below).
- **Review** — reproductions, rule-class analysis and second opinions on PRs are valued even
  without code.

Usually declined: rules tied to one literal entity/name instead of a general class
("structural generalisation" — see `SECURITY_LIMITS.md`), new runtime dependencies, changes
that make the deterministic kernel depend on wall-clock time, the network or randomness, and
anything that fails open.

## Development setup

- **Python 3.10+**, git. The runtime has **zero third-party dependencies**
  (`pyproject.toml` `dependencies = []`); `mcp_server.py` runs straight from a checkout:
  `python3 mcp_server.py`.
- Tests use `pytest` (or `unittest`) — a dev tool, not a runtime dependency:
  `python3 -m pip install pytest`.
- Optional extras, only for the opt-in/preview paths:
  - `pip install -e ".[crypto]"` (or `requirements-v2.txt`: `cryptography>=46,<51`) for
    Ed25519 certificate signing (`certificate_v2.py`).
  - `requirements-pg.txt` (adds `psycopg[binary,pool]>=3.2.6,<4`) and a disposable
    PostgreSQL 16 for `pgtests/` and the `nomos_v2/` preview.
- Turn on the local secret guards once per clone:
  ```bash
  git config core.hooksPath scripts/githooks   # pre-commit: check_no_secrets.py --staged · pre-push: pushed files
  ```
- Fork → branch → pull request against `main`.

## Repository map

| Path | What it is |
| --- | --- |
| `mcp_server.py` | `verify_action` kernel (v1 advisory checker) and the stdio MCP server / CLI |
| `nebius_witness.py` | Semantic Witness prompt layer (optional; external LLM when configured) |
| `certificate_v2.py`, `vision_guard.py` | certificate v2 (HMAC-SHA256 / Ed25519) and the vision guard |
| `cheokdo_ledger.py` | hash-chained audit ledger + offline verifier |
| `nomos_v2/` | opt-in v2 enforcement / PostgreSQL ledger / shared broker preview |
| `deploy/` | local deployment helpers (`deploy/mac/…`) |
| `benchmarks/` | deterministic suites, frozen blind corpora, committed results |
| `docs/` | per-version notes, `SECURITY_LIMITS.md`, field PoC |
| `scripts/` | `check_no_secrets.py`, githooks, benchmark runners, label verifier |
| `tests/` | offline pytest/unittest suite (the main gate) |
| `pgtests/` | PostgreSQL preview tests (need a disposable Postgres) |

## Run the tests

Verified on `main` at v2.7.7 (`a45ff37`, 2026-12-30, Python 3.12.16, offline):

```bash
python3 -m pytest -q tests/                              # 1,074 passed / 588 subtests — ~64 s
python3 -m pytest -q tests/test_v276_owasp_c01_c02.py     # one file: 12 passed in 1.3 s
python3 -m unittest discover -s tests -p 'test_mcp_server.py' -v
```

- The suite must stay **offline**: no live network, no live LLM calls. Witness tests use
  fixtures/fakes.
- A full run prints `1074 passed` (588 subtests). A PR that changes the count should update
  the number in `README.md` and `CHANGELOG.md`.
- `python3 scripts/check_no_secrets.py` must print `blocking=0` (2026-12-30:
  `scanned 396 files — blocking=0, total findings=4`, all placeholder/allowed).
- `python3 scripts/verify_benchmark_result_labels.py` checks measurement-provenance labels in
  `benchmarks/results/*.json` (errors must be 0; one known legacy-model warning is allow-listed).
- Benchmarks run per suite, e.g. `python3 benchmarks/guardrail_100.py`,
  `python3 benchmarks/guardrail_200.py`, `python3 benchmarks/owasp_agentic_redteam.py`.
  A blind-suite run needs a witness API key when it exercises the Witness; kernel-only modes do
  not.
- PostgreSQL preview tests: `python3 pgtests/run.py` against a disposable PostgreSQL 16 (as in
  `.github/workflows/dispatch-v2.yml`).

### Frozen corpora — do not edit after freeze

Blind suites (`benchmarks/owasp_blind_v*.py`, `benchmarks/blind_v*_corpus.jsonl` and their
manifests) are frozen by SHA-256 **before** the engine is measured on them. Never edit a
frozen corpus, a manifest or a committed result to make a number look better. Add new
scenarios as a new suite (`owasp_blind_v22.py`, …) with `--freeze` / `--verify`. A result JSON
whose `pilot.model` does not match what the API actually answered is rejected on purpose
(`scripts/verify_benchmark_result_labels.py`).

## Pull request checklist

- [ ] One focused change; the PR says **what**, **why** and the **measured effect**
      (numbers, before → after).
- [ ] `python3 -m pytest -q tests/` → all pass; new behaviour has a regression test
      (`tests/test_vXYZ_<topic>.py`).
- [ ] `python3 scripts/check_no_secrets.py` → `blocking=0`. No real secrets, tokens, personal
      data, phone numbers, addresses or private hostnames in code, tests, fixtures or docs.
- [ ] Test fixtures use obviously synthetic values (contain `EXAMPLE`, `FIXTURE`, `DUMMY`,
      `SAMPLE`, `TESTONLY` or `REDACTED`) or carry an inline `no-secret-scan: <reason>` marker.
- [ ] Rules are **general** — no hard-coded entity names or case-specific literals; the rule
      class is documented and matches `SECURITY_LIMITS.md`.
- [ ] New detectors **fail closed**: an exception in a detector blocks or escalates; it never
      returns `allow`.
- [ ] Regexes stay linear on attacker-controlled input: no nested quantifiers over unbounded
      whitespace/prose; check pathological inputs (e.g. `"\n" * 16384`, `"curl -o " * 2000`)
      and add a timing regression test where relevant.
- [ ] No new runtime dependency; Python 3.10+ standard library only in the shipped modules.
- [ ] `verify_action` stays deterministic and pure for the shipped rule set (no clock, random,
      network); any stateful option is documented and opt-in.
- [ ] User-visible changes are noted in `CHANGELOG.md`; version strings stay in sync
      (`pyproject.toml` `version` == `mcp_server.__version__`); `POLICY_VERSION` changes are
      explicit and called out.
- [ ] Docs updated (`README.md`, `SECURITY_LIMITS.md`, `docs/`) when behaviour changes.
- [ ] PR title follows the existing style, e.g. `fix(v2.7.8): …`, `docs(…): …`, `bench(…): …`.

## Code style

- **Python 3.10+**, standard library only for runtime code; 4-space indentation; modules
  importable without side effects.
- **Strict input handling**: reject unknown/extra arguments rather than ignoring them; keep
  the JSON-RPC framing limits and `additionalProperties: false` on tool schemas.
- **Fail-closed by default**: an error path is a block or an explicit error, never a silent
  `allow` (the v2.7.6 `C-02` fix is the pattern).
- **Normalise, then inspect**: Unicode NFKC/confusable folding and decoding happen before rule
  matching; tests cover raw and normalised forms.
- **Comments explain the threat**, not the syntax. Keep line lengths reasonable (~100 cols).
- **Evidence over adjectives**: this project reports measured numbers and their limits; a PR
  claim without a number or reproducer will be asked for one.
- No formatter or linter is enforced in CI beyond the tests; match the surrounding file.

## Commit messages

Conventional-commit-style prefix plus scope/version, as in the existing history
(`git log --oneline -20`):

```
fix(v2.7.8): reject duplicate JSON-RPC keys in tool arguments
docs(v2.7.8): release state — main @ <sha>, PyPI 2.7.8 LIVE
test(v2.7.8): regression for nested-whitespace ReDoS
bench(v2.7.5): blind v21 held-out first measurement — …
chore(security): remove internal token name from regex
```

The subject is one line; put verification numbers in the body; never mention secrets or
private systems in a message.

## Review and response times

Cheokdo is maintained by **one person** (Dongkeun Lee, CosmoSpace Inc.). Reviews are
best-effort. A small PR usually gets a first response within **7 days**; larger changes may
take longer. For anything bigger than a bug fix or a test, open an issue first so the approach
can be agreed. If a PR sits without a response for 14 days, a polite ping on the PR is welcome.

- No CLA is required: contributions are accepted under **Apache-2.0** (`LICENSE`, `NOTICE`).
  By submitting a PR you confirm you have the right to license your contribution under it
  (Apache-2.0 §5).
- A `Signed-off-by` line (DCO) is welcome but not required.
- Maintainers are listed in [GOVERNANCE.md](GOVERNANCE.md); the path from contributor to
  maintainer is written there.
- Be direct, specific and evidence-based. Harassment or personal attacks are not accepted.

## External contributors are welcome

This project began on 2026-12-23 with one author and has **0 external contributors today**
(2026-12-30). That is exactly why outside contributors matter: independent rule-class
reproducers, third-party benchmark runs and code review are the most useful things anyone can
give it. Small, well-scoped issues are labelled `good first issue` where they exist; a doc
correction or a new regression test is a complete, valuable PR on its own. Contributors are
credited in `CHANGELOG.md` / release notes unless they prefer otherwise.
