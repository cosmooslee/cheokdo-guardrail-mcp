# Governance

This document describes how the Cheokdo (척도) Guardrail MCP project is governed, who decides,
and how that will change as the project grows. It is deliberately short so the rules can be
checked against reality.

**Project:** Cheokdo (척도) Guardrail MCP — <https://github.com/cosmooslee/cheokdo-guardrail-mcp>
**License:** Apache License 2.0 (`LICENSE`, `NOTICE`) — © 2026 Dongkeun Lee (CosmoSpace Inc.)
**Adopted:** 2026-12-30 (project public since 2026-12-23)

## 1. Current model: one maintainer (open core)

- The project has **one maintainer: Dongkeun Lee** (CosmoSpace Inc., Busan, Republic of Korea).
  He reviews pull requests, merges, cuts releases, publishes to PyPI, manages repository
  settings and secrets, and has final say on technical and scope decisions.
- As of 2026-12-30 the project has **no external maintainers and no external contributors**
  (it is 7 days old). That is stated rather than hidden; §3 sets out how it changes.
- This is a **single-maintainer (BDFL-style) model** with the transparent promotion path in
  §3. As maintainers are added, decisions move to rough consensus of the maintainers (§4).
- The public repository and the PyPI package are **Apache-2.0 open source**. A separate core
  mathematical verification engine and Lean 4 suite are maintained privately by CosmoSpace
  and are not part of this repository (see `NOTICE`). No feature of the open package is held
  back as a paid tier, and nothing in a released Apache-2.0 version can be relicensed to a
  proprietary license (§5).

## 2. Roles

| Role | Who | What they can do |
| --- | --- | --- |
| **Maintainer** | Dongkeun Lee (now) | Merge to `main`, cut releases, publish to PyPI, manage repository settings, nominate/remove maintainers, decide scope. |
| **Reviewer** (first step toward maintainer) | external contributor once appointed | Triage issues, review PRs, label; no merge rights. Appointed by the maintainer. |
| **Contributor** | anyone | Open issues and PRs; contributions licensed under Apache-2.0 (§5). |
| **Reporter** | anyone | Report vulnerabilities privately per [SECURITY.md](SECURITY.md), or rule gaps via issues. |

## 3. From one maintainer to several — promotion criteria

Anyone may be nominated (self-nomination is fine) as a Reviewer or Maintainer by opening an
issue titled `Governance: nominate <name> as <role>`. The criteria are concrete and checked in
public.

### Reviewer (triage + review, no merge rights)

- at least **2 merged substantive contributions** (code + tests, a benchmark corpus, or
  documentation of comparable weight — typo fixes do not count), **and**
- at least **3 helpful reviews or triages** on other people's PRs/issues (labels,
  reproductions, rule-class analysis), or equivalent judgement shown in a strong report, **and**
- agreement with the project's principles: deterministic kernel, fail-closed, general rules
  (no case-specific literals), honest measured claims.

### Maintainer (merge + release rights)

- at least **5 merged substantive contributions** over at least **3 calendar months** since the
  first contribution (at least one of them touching code **and** its tests), **and**
- Reviewer activity for at least **1 month** (or demonstrated equivalent — e.g. a sustained
  review record or a co-authored release), **and**
- confirmation of the project's principles above, **and**
- **no objection from an existing maintainer for 14 days** after nomination, **and**
- willingness to state a conflict of interest when working on a competing product.

**Fast path.** The maintainer may appoint a second maintainer immediately in an emergency
(e.g. the sole maintainer becomes unavailable) or when a contributor has clearly met the bar
through a sustained contribution (e.g. an external security audit with fixes). The appointment
is recorded in `CHANGELOG.md`, so the exception is visible.

**Rights and obligations of a Maintainer:** write access to `main` (changes land by reviewed
PR), ability to cut tags and PyPI releases (through the project's PyPI account / Trusted
Publishing settings after a release dry-run), a duty to handle security reports under the
[SECURITY.md](SECURITY.md) response targets, and to follow this document.

**Stepping down and removal**

- A maintainer inactive for **6 consecutive months** moves to **Emeritus** status (listed, no
  write access) by notice; returning is possible by reopening the appointment.
- A maintainer can be removed for violating this document, the community expectations in
  [CONTRIBUTING.md](CONTRIBUTING.md), or for a security breach, by **consensus of the other
  maintainers** (while there is only one maintainer, by that maintainer). The removal is
  recorded in `CHANGELOG.md` with a short reason unless that would itself be a security risk.

## 4. How decisions are made

- **Day-to-day** (bug fixes, tests, docs, releases): on GitHub by the maintainer; a PR is
  reviewed and merged by a maintainer.
- **Technical disagreements:** discuss on the issue/PR. If agreement is not reached, the
  maintainer decides and states the reason on the issue. Decisions are written on the issue,
  not in private chat.
- **Rule and policy changes:** shipped rules must be general classes (structural
  generalisation), documented in `SECURITY_LIMITS.md` and `CHANGELOG.md`. `POLICY_VERSION`
  changes are called out in the release notes.
- **Breaking changes and versioning:** semantic-versioning-style — a new minor for new
  behaviour, a patch for fixes; `POLICY_VERSION` is tracked separately and changes only with a
  policy change. Releases are made from `main` with a tag (`vX.Y.Z`), a GitHub Release and a
  PyPI upload; `CHANGELOG.md` is updated in the same release.
- **Security decisions** — severity, disclosure timing and fixes follow [SECURITY.md](SECURITY.md);
  details stay private in the advisory until release.
- **Governance changes** — this file is changed by pull request, with a public comment period
  of **14 days** for changes to §3–§5 once there is more than one maintainer; the maintainer
  approves and it is noted in `CHANGELOG.md`. Typo fixes are exempt.
- **Money, grants and sponsorship** — the maintainer is responsible for disclosures. Any grant
  that funds work on the public package is acknowledged in `README.md` and `CHANGELOG.md`; the
  open-source code stays Apache-2.0. There is no bug bounty ([SECURITY.md](SECURITY.md)).
- **Conduct** — follow the community expectations in [CONTRIBUTING.md](CONTRIBUTING.md).
  Harassment reports go privately to the maintainer and are handled confidentially; a ban or
  removal is a maintainer decision (consensus of maintainers when there are several).

## 5. Contributions, copyright and license

- Contributions are accepted under **Apache-2.0** (`LICENSE`, `NOTICE`). By submitting a pull
  request you confirm that you have the right to license the contribution under Apache-2.0
  (Apache-2.0 §5: inbound = outbound). **No CLA is required.**
- Copyright on the project is held by Dongkeun Lee (CosmoSpace Inc.); contributors retain
  copyright on their own changes while licensing them under Apache-2.0. Contributors are
  credited in the release notes / `CHANGELOG.md`.
- **Nothing in a released Apache-2.0 version can be taken back.** Subsequent releases stay
  Apache-2.0; a private core (see §1) may grow separately but never changes the license of
  what is already released.
- **Secrets and private data** — never in the repository, tests, fixtures, issues or PRs;
  `scripts/check_no_secrets.py` is the gate. Security reports go to the private address in
  [SECURITY.md](SECURITY.md).

## 6. History and milestones

| Date | Event |
| --- | --- |
| 2026-12-23 | Public repository created; Apache-2.0; `mcp_server.py` v1 checker public |
| 2026-12-25 | First PyPI release (`2.6.1`); Semantic Witness v2.7 line opens |
| 2026-12-28 | v2.7.6 — OWASP hardening + strict tool arguments |
| 2026-12-30 | v2.7.7 — residual internal-trace scrub; this governance package (SECURITY / CONTRIBUTING / GOVERNANCE) drafted |
| next | first external contributor / first external reviewer — target; honest count today: 0 |

## 7. What this project will not do

- Relicense released Apache-2.0 code to a proprietary license.
- Add case-specific hard-coded literals to block known attacks in place of a general rule.
- Report a benchmark number without its provenance, or present a self-authored corpus as
  third-party evidence.
- Require a CLA or transfer of contributors' copyright as a condition of contributing.
