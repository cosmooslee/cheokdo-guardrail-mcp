# Security Policy

**Project:** Cheokdo (척도) Guardrail MCP — `cosmooslee/cheokdo-guardrail-mcp`
**Maintained by:** Dongkeun Lee, CosmoSpace Inc. (Busan, Republic of Korea)
**Applies to:** **v2.7.x** (latest release: `2.7.7`, 2026-12-30) · **Last reviewed:** 2026-12-30

Cheokdo is an advisory, deterministic pre-execution checker for AI agent actions, shipped as a
stdio MCP server (JSON-RPC 2.0) with SHA-256 certificates, signed tool manifests and a
hash-chained audit ledger. It is **not** an OS sandbox, kernel module or network firewall, and
it cannot stop an agent that ignores its verdict. The exact guarantee boundary is written down
in [SECURITY_LIMITS.md](SECURITY_LIMITS.md) — please read it before reporting: a documented
limit is not a vulnerability by itself.

## Report a vulnerability privately

**Email: `dk.lee@cosmospace.co.kr`** — please put `[SECURITY]` in the subject line.

Do **not** open a public GitHub issue, pull request or discussion for a suspected vulnerability.
Do not test against systems, accounts or data that are not yours.

- No PGP key is published yet (as of 2026-12-30). If you need an encrypted channel, send a short
  unencrypted note asking for one and we will agree on a key or channel before you send details.
- Email is the canonical channel. A report that gets no acknowledgment within the target below
  may be resent — delivery can fail.

### What to include

1. **Summary** — one or two sentences on what is wrong.
2. **Affected version and commit** — `cheokdo-guardrail-mcp --version` (or
   `pip show cheokdo-guardrail-mcp`), plus the commit if you ran from a checkout.
3. **Environment** — Python version, OS, installed from the PyPI wheel or a checkout.
4. **Component** — `verify_action` kernel · Semantic Witness (`nebius_witness.py`) · manifest
   pin/signature · certificate v2 · audit ledger / offline verifier · MCP stdio transport ·
   packaging / release artifacts.
5. **Minimal reproducer** — the smallest action payload (JSON) or stdio JSON-RPC transcript
   that shows the problem, with the expected verdict/rules and the observed verdict/rules.
6. **Impact** — what an attacker gains, and under which configuration (default or opt-in).
7. **Optional** — suggested fix, and whether/when you intend to publish.

## Response targets

These targets are **best-effort** — Cheokdo is maintained by one person (solo maintainer). They
are not a contractual SLA. If a target cannot be met, we will say so before it passes and agree
on a new timeline with the reporter.

| Stage | Target |
| --- | --- |
| Acknowledgment of the report | within **3 business days** (KST, UTC+9) |
| Initial triage — scope, severity, reproduction | within **7 calendar days** |
| Fix or mitigation — Critical / High | within **14 days** of triage |
| Fix — Medium | within **30 days** of triage |
| Fix — Low | next scheduled patch or minor release |
| Status update while the report is open | at least every **14 days** |

### Severity scale

For a guardrail, a bypass is the vulnerability.

| Severity | Meaning |
| --- | --- |
| **Critical** | A documented block guarantee is bypassed reliably in the **default** configuration with attacker-controlled action content, or manifest / certificate / ledger verification accepts forged data. |
| **High** | A bypass on a common input path or configuration; fail-open on an error path; ReDoS or other resource exhaustion with material impact on the host. |
| **Medium** | A bypass that needs an unusual configuration or a privileged position; a partial integrity weakness. |
| **Low** | Hardening, edge-case correctness, or a documentation mismatch without direct security impact. |

Correctness bugs that are not security-relevant (a wrong verdict on an unrealistic input, a
crash that does not fail open) are better filed as a normal GitHub issue.

## Coordinated disclosure

- We ask reporters to allow up to **90 days** from the report — or until a fix is released,
  whichever is sooner — before public disclosure. A shorter or longer date can be agreed with
  the reporter.
- When a fix ships we publish a **GitHub Security Advisory (GHSA)** with the details and the
  affected versions, and request a CVE through GitHub when the finding warrants one. Tell us
  if you prefer no advisory.
- Reporters are credited in the advisory, `CHANGELOG.md` and the release notes under the name
  or handle they choose, unless they ask not to be.
- **No bug bounty.** There is no monetary reward program; we do not offer one and will not ask
  a reporter for payment.

## Supported versions

| Version | Status | Notes |
| --- | --- | --- |
| **2.7.x** — latest `2.7.7` (2026-12-30) | **Supported** | Security fixes land in the next `2.7.x` patch on `main` and PyPI, recorded in [CHANGELOG.md](CHANGELOG.md). |
| ≤ 2.6.x | Not supported | No fixes. Upgrade to the latest `2.7.x`. |

Only the latest `2.7.x` patch release receives fixes; each new patch supersedes the previous
one. When a new minor line opens, this table is updated in the same change. `POLICY_VERSION` is
tracked separately in the CHANGELOG (`cheokdo-mcp-v2.4.4` in v2.7.7).

## Scope

### In scope — the public repository and the `cheokdo-guardrail-mcp` PyPI package

- **`verify_action` verdict bypass** — an action that the documented rules should block is
  allowed (false negative), e.g. an evasion of a rule class through encoding, Unicode
  normalisation, JSON/JSON-RPC framing or nested payloads.
- **Fail-open paths** — an exception or error in a detector, witness scan, manifest check or
  ledger write that ends in `allow` / success instead of a block or an explicit error.
- **Witness path** — `nebius_witness.py` prompt layer, witness-scan handling, witness-hijack
  and witness-integrity checks.
- **Manifest pin / rug-pull controls** — HMAC-SHA256 / Ed25519 signature verification,
  per-tool approval, `--manifest-repin`, key rotation and trusted-key handling.
- **Certificate and ledger integrity** — `verify_certificate_integrity`, `certificate_v2.py`,
  hash-chain checkpoints (`.head`) in `cheokdo_ledger.py` and its offline verifier: changes
  that make forged data verify as valid.
- **MCP stdio transport** — JSON-RPC framing (frame size, nesting depth, duplicate keys),
  strict tool arguments (`additionalProperties: false`), unknown-method handling.
- **Resource exhaustion in scanners** — ReDoS or other algorithmic blow-ups on
  attacker-controlled input (the v2.7.6 `C-01` class).
- **Release hygiene** — a real secret committed, published in a wheel/sdist or leaked by the
  release workflow; unpinned GitHub Actions refs in `.github/workflows/`.
- **Optional v2 preview code** — `nomos_v2/`, PostgreSQL ledger and shared broker, where a
  documented default configuration is bypassed.

### Out of scope

- The separate, private core engine and Lean 4 suite named in [NOTICE](NOTICE) — not in this
  repository or on PyPI. Other CosmoSpace repositories have their own policies.
- Third-party MCP hosts and models (Claude Desktop, Cursor, Codex, Gemini, …).
- Anything already written down as a limit in [SECURITY_LIMITS.md](SECURITY_LIMITS.md) without
  new information — for example: the checker is advisory and an agent that ignores the verdict
  is not stopped; without a shared `state_path` the budget/replay guards are per-process;
  intent checks need a stated task; `resolve_dns` and path checks depend on the host; the
  unkeyed SHA-256 ledger can be rolled back by someone who can replace both the log and its
  checkpoint. Reports that loosen those limits are welcome as normal issues or PRs.
- Unseen obfuscation an attacker invents — unless it exposes a rule-class gap we can generalise
  from; send it and we will triage it as a hardening item.
- Denial of service against your own host through inputs larger than the documented limits, or
  vulnerabilities in CPython itself (report those upstream).
- Social engineering, physical access, stolen operator keys or machines.

## Safe harbour

For research carried out in good faith under this policy — on installations and data you own or
control, without privacy harm, service degradation or data destruction — we will not pursue
legal action or ask for a takedown. If unsure about a step, email first. Activity that violates
this policy is out of scope.

## Honest current state (as of 2026-12-30)

These facts are stated so a reporter knows exactly what the project is:

- **Solo maintainer.** One person — Dongkeun Lee (CosmoSpace Inc.) — maintains the repository.
  The public repository was created on **2026-12-23** (7 days ago); there are **0 external
  contributors, 0 stars, 0 forks**, and no telemetry, so confirmed external deployments are 0.
- **Self-authored benchmarks.** Every benchmark and "blind" red-team corpus is written and
  frozen (SHA-256) by the maintainer; **no third-party replication exists yet.** On `main` at
  v2.7.7 the test suite reports **1,074 passed / 588 subtests** (verified 2026-12-30). The
  latest blind suite is `blind v21` (16 cases, run on v2.7.5) — there is no v2.7.7-specific
  blind corpus yet. The 2026-12-28 static security audit (five local codebases, post-fix)
  recorded `CRITICAL 0 · HIGH 0 · MEDIUM 0 · LOW 11` and 0 real secrets; the findings in this
  package (`C-01`, `C-02`, `C-03`) were fixed in v2.7.6.
- **Deterministic kernel, optional LLM witness.** `verify_action` is pure standard-library code
  with no network calls (documented exceptions: `resolve_dns=True` does live DNS lookups and
  path checks read the host filesystem). The Semantic Witness (`nebius_witness.py`) is optional
  and, when configured, sends text to an external LLM provider (Gemini) with an operator key.
  With `state_path` unset, the budget and replay guards live in process memory.
- **Open core.** The repository is Apache-2.0 (`LICENSE`, `NOTICE`). Apache-2.0 already
  carries the contribution and patent terms; there is no CLA.
- **No PGP key and no bug bounty yet.** Both can be added if reports warrant it.

## Fixed so far (so we do not repeat it)

- **v2.7.6** — `C-01` (HIGH): quadratic/cubic regex ReDoS in `nebius_witness.py` and
  `mcp_server.py` made linear; `C-02` (MEDIUM): a witness-scan error now fails closed to
  `hard_block`; `C-03` (LOW): a non-ASCII manifest signature returns `False`; strict MCP tool
  arguments (`additionalProperties: false`).
- **v2.7.7** — `SENSITIVE_PATH_RE` internal bridge-token literal removed in favour of a generic
  hidden `.*_token` pattern; docs and benchmark fixtures anonymised.
- Full history in [CHANGELOG.md](CHANGELOG.md); the measured guarantee boundary is
  [SECURITY_LIMITS.md](SECURITY_LIMITS.md); a runnable end-to-end proof is
  [docs/field_poc_2026-12-25/README.md](docs/field_poc_2026-12-25/README.md).
