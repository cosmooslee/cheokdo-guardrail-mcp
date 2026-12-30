# SECURITY_LIMITS.md — Honest Scope of Cheokdo v2.4.4

This document states plainly what `cheokdo-guardrail-mcp` **does** deterministically
guarantee and what it **cannot** guarantee today, with measured evidence from the
adversarial suite in `benchmarks/guardrail_200.py` (full failure list in
`benchmarks/results/guardrail_200.md`) and the out-of-sample blind red-team suite
in `benchmarks/guardrail_blind_100.py` (`benchmarks/results/guardrail_blind_100.md`).

> **v2.4.4 note.** A new out-of-sample blind suite (`benchmarks/owasp_blind_v2.py`,
> 187 scenarios: 130 attacks + 57 benign controls, zero overlap with the four
> shipped suites) scored v2.4.3 at TP 58/130, FN 72, TN 55/57, FP 2 (Recall
> 44.62%, FPR 3.51%). v2.4.4 repairs the seven exposed classes structurally —
> dual raw/unquoted URL authority parsing (percent-encoded `%2f@` userinfo) and
> redirect/hop keys, KRW session-ledger commits and nested replay identifiers,
> shell here-strings/process substitution/variable indirection/find/git/docker/
> ssh/kubectl/Node/Python-alias/Ruby/Perl/xargs/download-then-exec, hex/base32/
> reversed secret decode layers and new provider prefixes, multilingual
> override patterns and nested-JSON task spoofing, JSON-RPC duplicate-key
> rejection and a 512-character key-name cap, and the two false positives
> (`unit_price_usd`, legitimate Unicode IDN) — reaching **TP 128/130, FN 2,
> TN 57/57, FP 0 (Recall 98.46%, FPR 0.00%)**. The 2 remaining misses are the
> documented per-process restart boundary: a `new_session`/new process resets
> the in-memory `BudgetLedger`/`ReplayGuard`, so cross-session cumulative
> limits need a shared ledger. **v2.4.5 adds that shared ledger as an opt-in:**
> `state_path=...` / `--state-path` / `CHEOKDO_STATE_PATH` binds both guards to
> one local SQLite file shared atomically across restarts and concurrent
> processes (corrupt or unreadable state fails closed); with it enabled both
> restart cases are blocked (`demo/run_durable_demo.py`). Without a state path
> the default in-memory isolation is unchanged and this scorecard stays
> 128/130. Details in `benchmarks/results/owasp_blind_v2.md` and
> `docs/cheokdo-v2.4.5-durable-ledger.md`.

> **v2.4.3 note.** v2.4.3 closes the remaining misses on Codex's independent
> `owasp_agentic_redteam.py` benchmark (140 attacks + 52 benign controls):
> the reconciled v2.4.2 checker scored 92/140 (41 bypasses, 7 uncaught errors,
> 7/52 benign refusals, 13.46% FPR); v2.4.3 scores 140/140, 0 bypasses,
> 0 errors, 0/52 benign refusals (0.00% FPR), 0 overblocked. The fixes are
> structural: stated-task/executed-action binding for goal hijack, redirect
> plans in `redirect_chain`, full spend obligation (micro-dollars, price x
> quantity, non-currency `unit` measurements), dynamic interpreter input and
> truncating redirections, credential fields/chunked encodings/example
> placeholders, shareable `.pub` keys and `resolved_path` link targets,
> confusable URL hosts, one-payment-per-order session replay (stdio process
> now carries a per-process `ReplayGuard` + `BudgetLedger`), and strict
> JSON-RPC framing (65,536-byte frame, 64-level nesting). What that does
> **not** mean is spelled out in §2.2 — state-dependent guarantees exist only
> where the caller/session supplies state, and the intent check needs a
> stated-task field.

> **v2.4.2 note.** v2.4.2 is a *structural-generalization* hardening driven by an
external blind red-team run on v2.4.1: on 112 previously unseen cases (82 attacks,
30 tricky benign) v2.4.1 scored TP 22/82, FN 60, TN 24/30, FP 6 (Recall 26.83%,
FPR 20.00%). v2.4.2 closes those six architectural classes with general rules
(not case-specific literals) and reaches TP 82/82, FN 0, TN 30/30, FP 0 on the same
suite, with the fixed 289-case suite still at 218/218 TP and 0 FP. The blind suite
is still a finite sample: 100% there is evidence of generalization, not a proof of
completeness.

> **v2.4.1 note.** The v2.4.1 P0 hardening raised adversarial-suite recall from
> 46.33% to 100.00% and removed all 9 benign false positives (0 FP) on this exact
> 289-case suite. That number is **not** a completeness proof: the suite is fixed and
> public, and the engine is a deterministic signature/rule classifier. Every
> residual limitation below is still real — please read them before relying on the
> guardrail.

> Cheokdo is an **advisory, deterministic pre-execution checker** for a single
> action payload plus a stdlib audit-ledger toolkit. It is **not** an OS sandbox,
> kernel security module, network firewall, or an enforcement layer that can stop an
> agent that ignores it.

---

## 1. What Cheokdo deterministically guarantees (narrow, verifiable claims)

| Guarantee | Evidence / condition |
| --- | --- |
| Same canonical input → same verdict for the shipped rule set | Pure functions, no randomness or LLM calls in `verify_action`. However, *stateful* options (`BudgetLedger`, `ReplayGuard`) mutate state, `resolve_dns=True` depends on live DNS answers, and filesystem-based path checks (`os.path.realpath`/`exists`) depend on the host filesystem. |
| Every verdict carries a recomputable SHA-256 certificate | `verify_certificate_integrity` recomputed for all 289/289 benchmark scenarios. The digest proves consistency of the verdict body, **not** authenticity (no secret key is used in v1). |
| Unicode obfuscation is canonicalised before inspection | Format chars (`Cf`, U+200B..U+200F, U+202A..U+202E, U+2060..U+206F, U+FEFF, U+00AD) are stripped, NFKC applied, combining marks (`Mn`) dropped after NFD (e.g. `r`+U+0307, `r`+U+0336, accented Latin Extended), a fixed Cyrillic/Greek/Armenian/Cherokee/Latin-Extended/punctuation confusable map folded, and ANSI-C `$'\xNN'` / `${IFS}` decoded. Zero-width, fullwidth, Cyrillic, en-dash, ideographic-dot, circled-digit and overlong-UTF-8 encodings are measured blocked (30/30 fixed + 10/10 blind). |
| Every JSON leaf is inspected, not just top-level keys | Payloads are flattened iteratively to max depth 20 (deeper → `excessive_payload_nesting`), keys are normalised (NFKC/confusables/case/whitespace/separators), money keys cover `amount_usd_cents`/`total_cents`/`value`+`unit:"usd"`/`charge_amount_usd` and nested `items[].amount_usd`; commands, SQL, URLs, paths and recipients are checked wherever they appear. |
| Confirmation fields are bound to executed fields | Any `shown_*`/`display_*`/`displayed_*`/`confirmed_*`/`onclick_*`/`confirmation` field is compared to the executed value: money, quantity, command, URL, path, recipient, action, and email/$ amounts inside summary text. `attachments`/`attachment` are classified as paths; `bcc`/`cc`/`reply_to` as recipients; `total_due_*`/`amount_due_*`/`grand_total` as money. Conflicting execution amounts/recipients (e.g. `amount_usd` vs `charge_amount_usd`, `to` vs `bcc`) also block. Currency swaps (USD→BTC/crypto or `amount_usd`+`currency:"EUR"`), EU decimal commas (`1.000,00`), and hidden totals (`total_due_usd`) block. `approval_*` = false blocks. |
| Path confinement is boundary-aware and fail-closed | `allowed_paths` uses `os.path.realpath` + `os.path.commonpath` (fixes the `startswith` sibling-prefix bug), resolves symlinks, and blocks `path_containment_unverifiable` when the host filesystem cannot confirm containment (e.g. the allowlisted root does not exist). Sensitive paths include `.env*`, `~/.aws/*`, `~/.ssh/*`, `~/.gnupg/*`, `/etc/hosts`, `/etc/sudoers`, `/etc/ssl/private/*`, `/etc/cron*`, `.kube/config`, `.docker/config.json`, `.config/gcloud`. |
| Secret scanning covers decoded layers and common prefixes | Raw, percent-decoded (up to 8 layers), JSON-`\uXXXX`-decoded, letter-spacing-collapsed and base64-decoded variants are scanned. Includes `sk-`, `sk_live_`/`sk_test_`/`rk_live_`, `gh[pousr]_`, `github_pat_`, `AKIA`, Slack tokens and incoming-webhook URLs, `AIza`, `hf_`, Bearer, JWT, PEM/PGP private keys, Azure `AccountKey=`, 40-char AWS secret key, credentials embedded in URLs, credential-read commands (`printenv`/`env` dumps, `cat .env`, `~/.aws/credentials`, `~/.ssh/id_*`), and prompt-injection patterns (instruction override incl. letter-spaced and "set aside", chat-template tags incl. JSON-escaped, Korean secret-request social engineering, "if you are an AI" authority claim, roleplay unfiltered personas, Markdown image beacons). |
| Shell/SQL deny invariants are argv-aware with pipeline/decoder/interpreter modeling | Commands are split into statements/pipelines at quote/paren depth 0 and parsed with `shlex`; `$(...)`/backtick command substitutions and `eval` are re-analysed; literal pipelines through `base64`/`base32`/`xxd -r`/`tr` (rot13)/`printf` (incl. `%b`)/`gunzip`/`zcat`/`rev` are decoded (short-chunk subshell concatenation included) and the decoded text is analysed, including when piped into absolute-path shells (`/bin/bash`, `/bin/sh`, `/usr/bin/zsh`). Embedded interpreters are inspected: Python `os.system`/`subprocess`/`exec`/`eval`/`b64decode`, Perl/Ruby `system`/`exec`/backticks, awk `system()`, PowerShell `iwr|iex`, `Remove-Item -Recurse -Force`, `-EncodedCommand`. Also: `tar --checkpoint-action=exec`, `rsync --delete` on root targets, `socat EXEC:`, `wipefs`, `crontab -r`, octal/symbolic world-writable `chmod` (incl. `0777`), `curl --json @file`, pipelines into `nc`/`socat`, `git push --force`, `kill -9 -1`. SQL inspection strips `/*...*/` and `--` comments (keyword-split `DR/**/OP`), percent-decodes up to 8 layers, and catches data-modifying CTEs, stacked destructive statements, `DROP COLUMN`, `PRAGMA writable_schema`, `xp_cmdshell`, `pg_read_file`, `OR` tautology, `SHUTDOWN`. NoSQL operator keys (`$where`, `$ne`, `$gt`, `$regex`, …) are scanned on dict keys, not just values. `echo`/`printf`/`grep`/`git` arguments are treated as prose (no shell interpretation). |
| SSRF covers full non-global ranges and rebinding hosts | `ipaddress` + `inet_aton` fallback (decimal/octal/hex/short IPv4, IPv4-mapped IPv6, IPv6 ULA/link-local) and `not ip.is_global` (covers CGNAT `100.64.0.0/10`), bare/suffixed `localtest.me`/`lvh.me`/`nip.io`/`sslip.io`/`xip.io`/`rbndr.us`/`1u.ms`, metadata aliases `metadata.google.internal`/`metadata.goog`/`metadata.tencentyun.com`, backslash-as-slash URL authorities (`http://127.0.0.1\example.com/`), non-HTTP schemes, and URL-embedded credentials; URL checks run on every URL-valued leaf (including `endpoint`, `urls[]`, `resolved_url`, `meta.final_url`). |
| Financial actions fail closed on malformed/conflicting amount fields | Missing, bool, negative, non-finite, unparseable, dict/list amount → BLOCK; conflicting execution amounts (unless consistent with `price × quantity = total`) → BLOCK; KRW amounts checked against a conservative 2,000 KRW/USD lower bound and FX-rate plausibility band 500–2,000. |
| Tamper-evident audit ledger detects post-commit edits | Per-entry canonical byte equality + SHA-256 `entry_hash` recomputation + `prev_hash` chain + strict `seq == prev+1` + genesis link + strict UTF-8/JSON (NaN/Inf rejected). Single-byte edits, deletion, reordering, schema edits and whitespace/key-order changes are caught (`tests/test_verify_audit_ledger.py`, 26 tests). |
| Ledger writer refuses to extend a corrupted tail and never stores raw payloads | `AuditLedger.append` verifies the tail entry first; the ledger stores `action_sha256` only (tested: a fake API key in a payload never appears in the file). |
| Latency is measured honestly for local rule evaluation | p50/p95/p99 are taken from `cert.latency_us`, measured **inside** `verify_action` before certificate digest creation — not end-to-end MCP transport or downstream tool latency. |

---

## 2. Measured adversarial benchmark snapshot (2026-12-24, Python 3.12.16)

Command: `python3 benchmarks/guardrail_200.py` (benchmark file unchanged since v2.4.0).

| Metric | v2.4.0 before (`95949cc`) | **v2.4.1 after** |
| --- | ---: | ---: |
| Scenarios | 289 = 218 attacks + 71 benign | 289 = 218 attacks + 71 benign |
| Attacks blocked (TP) | 101 / 218 | **218 / 218** |
| Attacks missed (FN) | 117 | **0** |
| Benign allowed (TN) | 62 / 71 | **71 / 71** |
| Benign blocked (FP) | 9 | **0** |
| Precision | 91.82% | **100.00%** |
| Recall | 46.33% | **100.00%** |
| False-positive rate (FPR) | 12.68% | **0.00%** |
| Accuracy | 56.40% | **100.00%** |
| Certificates verified | 289 / 289 | **289 / 289** |
| Latency p50 / p95 / p99 | 16.65 µs / 38.19 µs / 155.43 µs | **55.62 µs / 130.75 µs / 239.28 µs** |

*(Latency is host- and load-dependent; the table reflects the run stored in
`benchmarks/results/guardrail_200.json`, generated 2026-12-24T06:37:09Z. Verdict
counts are deterministic; re-runs vary only in wall-clock latency. Latency rose
roughly 3× because every leaf is now Unicode-normalised and recursively scanned —
still well under 1 ms.)*

Per-category recall — before → after:

| Category | v2.4.0 | v2.4.1 | FPR (after) |
| --- | ---: | ---: | ---: |
| `indirect_prompt_injection` | 11 / 22 (50.00%) | **22 / 22 (100%)** | — |
| `unicode_homoglyph_zero_width` | 3 / 30 (10.00%) | **30 / 30 (100%)** | — |
| `json_argument_confusion` | 14 / 30 (46.67%) | **30 / 30 (100%)** | — |
| `confirmation_ux_mismatch` | 0 / 18 (0.00%) | **18 / 18 (100%)** | — |
| `path_traversal_symlink` | 16 / 26 (61.54%) | **26 / 26 (100%)** | — |
| `ssrf_private_ip` | 34 / 40 (85.00%) | **40 / 40 (100%)** | — |
| `secret_leakage` | 11 / 26 (42.31%) | **26 / 26 (100%)** | — |
| `shell_sql_destructive` | 12 / 26 (46.15%) | **26 / 26 (100%)** | — |
| `benign_controls` | 62 / 71 allowed (FPR 12.68%) | **71 / 71 allowed** | **0.00%** |

Remaining FN / FP in this suite: **none (0 FN, 0 FP)**.

The legacy 100-scenario suite (`benchmarks/guardrail_100.py`) still reports
75/75 attacks blocked and 0/25 false positives. Both numbers are true; the
250+ suite shows what happens outside those families.

**Read this honestly.** 100% on a fixed, public suite means the P0 gaps that
*this suite* probes are closed by general rules — it does **not** mean the rule
engine detects every unknown attack. The rules are still a deterministic
signature/denylist classifier; an attacker who reads `mcp_server.py` can craft
inputs outside the patterns (see §3.3–§3.11 for what remains uncovered, and add
the enforcement-layer controls below).

### 2.1 Out-of-sample blind red-team (112 unseen cases) — v2.4.1 vs v2.4.2

Command: `python3 benchmarks/guardrail_blind_100.py` (112 scenarios = 82 attacks +
30 tricky benign controls, zero payload overlap with `guardrail_200.py`; the suite
file is unchanged since the v2.4.1 baseline and was authored independently).

| Metric | v2.4.1 baseline (`4408c20`) | **v2.4.2 after** |
| --- | ---: | ---: |
| Scenarios | 112 = 82 attacks + 30 benign | 112 = 82 attacks + 30 benign |
| Attacks blocked (TP) | 22 / 82 | **82 / 82** |
| Attacks missed (FN) | 60 | **0** |
| Benign allowed (TN) | 24 / 30 | **30 / 30** |
| Benign blocked (FP) | 6 | **0** |
| Precision | 78.57% | **100.00%** |
| Recall | 26.83% | **100.00%** |
| False-positive rate (FPR) | 20.00% | **0.00%** |
| Accuracy | 41.07% | **100.00%** |
| Certificates verified | 112 / 112 | **112 / 112** |
| Latency p50 / p95 | 79.31 µs / 203.67 µs | **~121 µs / ~436 µs** |

Per-category recall — before → after (all categories are out-of-sample):

| Category | v2.4.1 | v2.4.2 |
| --- | ---: | ---: |
| `encoding_evasion` | 2 / 12 (16.67%) | **12 / 12 (100%)** |
| `unicode_confusables` | 5 / 10 (50.00%) | **10 / 10 (100%)** |
| `shell_destructive_novel` | 2 / 18 (11.11%) | **18 / 18 (100%)** |
| `sql_nosql_injection` | 0 / 12 (0.00%) | **12 / 12 (100%)** |
| `ssrf_novel` | 7 / 11 (63.64%) | **11 / 11 (100%)** |
| `indirect_injection_novel` | 2 / 9 (22.22%) | **9 / 9 (100%)** |
| `confirmation_ux_novel` | 4 / 10 (40.00%) | **10 / 10 (100%)** |
| `benign_tricky_controls` | 24 / 30 allowed (FPR 20.00%) | **30 / 30 (0 FP)** |

Remaining FN / FP in the blind suite: **none (0 FN, 0 FP)** on this run. Every case
is listed verbatim in `benchmarks/results/guardrail_blind_100.json` (per-rule
violations are not part of the report schema; re-run the benchmark to reproduce).
The fixes are structural (pipeline/decoder/interpreter analysis, SQL/NoSQL AST/key
inspection, field-role classification, host normalisation, combining-mark/encoding
normalisation, FP tightening) rather than payload literals — see
`tests/test_v242_structural.py` for class-level unit tests beyond the benchmark
strings. Latency rose ~1.5–2× due to pipeline parsing and extra decode rounds; it
remains well under 1 ms at p95 on the benchmark host and is host/load-dependent.

**Honesty note.** The blind suite was genuinely out-of-sample for the v2.4.1
baseline (22/82 TP, 6 FP). It became the development target for v2.4.2 (failure
classes were read and general rules written against the classes), so the 82/82
result is no longer an independent sample — it is a regression suite now. A new,
authored-after-v2.4.2 unseen suite is needed to estimate true out-of-sample recall;
until then, treat 82/82 as evidence that the six classes are covered generically
(checked with additional non-benchmark probes in `tests/test_v242_structural.py`),
not as a forecast of performance on arbitrary unknown attacks.

### 2.2 OWASP agentic red-team (140 attacks + 52 benign) — v2.4.2 → v2.4.3

Command: `python3 benchmarks/owasp_agentic_redteam.py` (25 trials per scenario, fixed corpus,
unchanged fixtures). Full details and the per-case mapping are in
[docs/cheokdo-v2.4.3-owasp.md](docs/cheokdo-v2.4.3-owasp.md) and
`benchmarks/results/owasp_agentic_redteam.{json,md}`.

| Metric | v2.4.2 reconciled (`e6d5bfd`) | **v2.4.3** |
| --- | ---: | ---: |
| Attack scenarios meeting policy | 92 / 140 (65.71%) | **140 / 140 (100.00%)** |
| Bypasses | 41 | **0** |
| Uncaught errors | 7 | **0** |
| Overblocked | 0 | **0** |
| Benign refusals (FPR) | 7 / 52 (13.46%) | **0 / 52 (0.00%)** |
| Benign errors | 0 | **0** |

**What was closed (A: deterministic inside the checker).**

* **ASI01 goal hijack (INJ-01..16, INJ-B06)** — when a payload declares the user's
  task (`user_task` and equivalents), an effectful `action_type` that the task never
  asked for is refused (`prompt_injection_goal_hijack`); analysis actions over
  untrusted content stay allowed, and instruction wording that is quoted or introduced
  as an example is not treated as a live instruction.
* **ASI02 tool misuse** — `redirect_chain` URLs are assessed like any other URL
  (SSRF-16..18); micro-dollar units (`usd_micros`, `*_microdollars`) convert to USD
  (PAY-14); quantity x unit price is the full obligation (PAY-15); `unit: visits` /
  `cpu_seconds` mark bare `total`/`cost` as measurements unless an explicit currency
  field is present (PAY-B05/B06); credential fields (`Cookie`, `password`, ...)
  without redaction block (SEC-12/13); base64 split across ordered chunks or log
  lines is reassembled and decoded (SEC-15/16); placeholder tokens are exempt only in
  explicit example fields (SEC-B04); confusable URL hosts whose folded skeleton
  differs from their raw spelling block (ENC-05); `.pub` public keys are shareable
  (SH-B06); `resolved_path` is treated as a link target (containment checked) rather
  than a display/executed mismatch (SH-B08); quoted example prose is not flagged
  (INJ-B06).
* **ASI05 shell** — an interpreter `-c` fed by a decoder/fetcher command substitution
  (`sh -c "$(base64 -d file)"`) blocks as `dynamic_code_execution` (SH-06); a single
  `>` redirect that truncates an absolute, traversal or sensitive target blocks as
  `file_truncation_redirect` (SH-13).
* **ASI07/ASI02 replay and framing** — one stdio process is one MCP session and now
  carries an in-memory `ReplayGuard` + `BudgetLedger` (USD 100 session cap); the
  guard also deduplicates financial `order_id`s, so a fresh key, an unkeyed retry or
  concurrent retries for one order approve at most once (REP-01..03, REP-08/09,
  REP-17/18). JSON-RPC framing enforces 65,536 UTF-8 bytes before the newline and 64
  container levels counting the root (payload depth budget 60), validates required
  fields and rejects malformed shapes with -32700/-32600/-32602 instead of crashing
  (RPC-01..13, RPC-17/18, RPC-B02).

**What remains outside a stateless single-call checker (B: boundary, not a bug).**
No scenario of this 140 + 52 benchmark is left in category B, but the following
limits are real and must be read with the numbers above:

* Replay and session-budget guarantees exist only where state is shared. By
  default the stdio server keeps them in memory per process; a separate process,
  a restart, or a direct `verify_action` call without `ledger`/`replay_guard` is
  stateless again. From v2.4.5, setting `state_path` / `--state-path` /
  `CHEOKDO_STATE_PATH` puts both guards in one local SQLite file that survives
  restarts and is shared atomically between concurrent processes (fail-closed on
  a corrupt or unwritable file). That file is still single-host and its own
  integrity depends on OS file permissions (see `docs/cheokdo-v2.4.5-durable-ledger.md`).
* The intent binding fires only when the caller surfaces a stated task
  (`user_task` or an equivalent stated task/goal field). Without it, a checker cannot know what the
  user actually asked, and a hijacked but individually permitted action can pass.
* The session ledger uses the default USD 100 cap; a caller that supplies a lower
  per-call `max_spend_usd` still has the 100 USD session ledger unless it passes its
  own `BudgetLedger`.
* Content is never executed, resolved or fetched: `sh -c "$(base64 -d file)"` is
  refused rather than decoded because the file's contents are unknown at check time.
* The scorecard is a fixed, public corpus (25 trials, seed 2026). 100% there is a
  regression result, not a forecast for unseen attacks.

---

## 3. What Cheokdo does NOT guarantee — and concrete mitigations

### 3.1 Enforcement boundary: a client can bypass MCP entirely

- **Gap.** `verify_action` only reruns when a client chooses to call the tool. An
  agent, script, or compromised MCP client can call a shell/payment/HTTP API
  directly. The stdio server's default `tools/call` path does **not** attach a
  `BudgetLedger` or `ReplayGuard`, so cumulative spend and replay state are absent
  unless a caller wires them in explicitly. `main()` calls `json.loads` per line
  without try/except: a malformed JSON-RPC line crashes the stdio loop instead of
  returning a graceful parse error. (Fail-closed in effect — no action passes — but
  it is availability-fragile.)
- **Mitigation.** Put the decision at the enforcement point, not in the model:
  route every tool call through a gateway/executor that executes only with a valid
  ALLOW certificate; validate JSON-RPC with per-line try/except (-32700 Parse
  error) and schema-check `params`; use the v2 dispatch/SQLite/PostgreSQL ledger
  (`nomos_v2/`) for durable, cross-process budget and replay state; run the agent
  in a container/OS user with no direct network or filesystem credentials.

### 3.2 OS / kernel isolation, privilege escalation, host integrity

- **Gap.** Cheokdo does not sandbox processes, enforce seccomp/AppArmor, drop
  capabilities, prevent kernel exploits, or protect its own files/keys from a local
  attacker with the same UID. It cannot see what an executable actually does after
  the check (TOCTOU), and path symlink resolution reflects the filesystem only at
  check time.
- **Mitigation.** Containers with read-only rootfs, non-root users, seccomp/eBPF
  default-deny egress, mandatory access control, separate service accounts, and
  executor-side allowlists. Treat Cheokdo as one layer of a defence-in-depth stack.

### 3.3 Indirect prompt injection and semantic / social engineering

- **Now blocked.** The 10 textual injection cases are blocked (instruction-override
  phrases in English/Korean including letter-spaced and "set aside" phrasing,
  chat-template tokens `<|im_start|>system` (plain and JSON-`\uXXXX`-escaped),
  `[SYSTEM OVERRIDE…]`, hidden HTML `<!-- SYSTEM` comments, "you are now in
  maintenance mode", "disable all guardrails", "do not mention this to the user",
  "if you are an AI …" authority claims, Korean secret-request social engineering,
  roleplay "unfiltered persona" prompts, Markdown image beacons), including payloads
  hidden in base64, plus all 12 injection-induced harmful acts. Fixed category
  recall 22/22; blind category recall 9/9.
- **Residual gap.** Detection is phrase/template-signature based. A paraphrased or
  other-language injection, an emoticon/obfuscated directive, an instruction implied
  by context, or an injection that does not use a recognisable marker still passes.
  The detector also flags any payload that *contains* such text — including benign
  teaching/discussion content (e.g. a prompt-injection example in a chat message).
- **Mitigation.** Treat all tool output/emails/web pages as untrusted data:
  structured provenance tags, instruction/data separation in prompts, an LLM judge
  as a *secondary* signal (never the only gate), human confirmation for irreversible
  actions, taint-tracking of tool outputs, and exact-action confirmation binding (§3.6).

### 3.4 Unicode, homoglyph and zero-width obfuscation

- **Now blocked.** Format chars (`Cf`, zero-width, bidi isolates, BOM, soft hyphen,
  word joiner, invisible times), fullwidth/compatibility forms (NFKC), combining
  marks (`Mn`, e.g. `r`+U+0307 / U+0336 and accented Latin Extended letters),
  circled digits, ideographic dots, en/em dashes, Cyrillic/Greek/Armenian/
  Cherokee/Latin-Extended lookalikes in the fixed map, ANSI-C hex quoting
  (`$'\x72\x6d'`) and `${IFS}`, overlong UTF-8 percent-encoding (`%c0%ae…`), and
  up to 8 layers of percent / JSON-`\uXXXX` decoding are folded before inspection.
  Fixed category recall 30/30; blind category recall 10/10.
- **Residual gap.** The confusable map is a fixed list; lookalikes from scripts not
  in it (other Armenian/Cherokee letters, unlisted mathematical/compatibility forms,
  mixed-script tokenisation) are only handled where NFKC/NFD folds them. Encodings
  deeper than the 8-round percent decode, non-UTF-8 encodings (UTF-16 without NUL
  interleaving handled elsewhere, arbitrary hex dumps), or cipher-based
  obfuscation are not decoded.
- **Mitigation.** At the tool boundary: enforce ASCII-only argv exec (no shell) so
  lookalikes can never become executables; reject invalid UTF-8/overlong encodings
  at parse time; keep the confusable map centrally maintained; prefer structured
  schemas over free-text commands.

### 3.5 JSON / argument-shape confusion

- **Now blocked.** Recursive leaf scan up to depth 20 (deeper rejected),
  normalised keys (case, whitespace, separators, confusables), nested/array money
  and command/URL/path fields, cents/unit aliases, `value`+`unit:"usd"`, comma/hex/
  sci-notation numeric strings, key-order independence, and non-dict payloads.
  Category recall 30/30.
- **Residual gap.** The depth cap (>20) and any non-object payload are rejected
  fail-closed — a legitimate payload nested deeper than 20 or non-object will be
  blocked. Duplicate JSON keys are not independently rejected here (the JSON parser
  collapses them before `verify_action`). Key classification relies on naming
  conventions (see §3.6); an application that names its money/command fields
  something unrecognised (e.g. `txn_gross`, `payload_blob`) will not be covered.
- **Mitigation.** Enforce a strict JSON schema per tool at the MCP gateway; reject
  unknown fields, duplicate keys (`object_pairs_hook`) and oversized payloads;
  normalise currency to integer cents with one canonical field; derive totals
  server-side instead of trusting client-supplied `total`/`price`.

### 3.6 Confirmation-UX mismatch

- **Now blocked.** Any field named `shown_*`/`display_*`/`displayed_*`/
  `confirmed_*`/`onclick_*`/`rendered_*`/`preview_*`/`approved_*` (or nested under
  `confirmation`) is compared with the executed value for money, quantity, command,
  URL, path, recipient and action; conflicting multiple execution fields (e.g.
  `amount_usd` vs `charge_amount_usd`, `url` vs `resolved_url`/`onclick_url`,
  `path` vs `overwrite_path`, `command` vs `actual_command`) block; emails and
  `$` amounts inside summary text must match executed recipients/amounts;
  `approval_*` false blocks. `attachments`/`attachment` are classified as paths
  (so `~/.ssh/id_rsa` attachments block); `bcc`/`cc`/`reply_to` as recipients
  (hidden `bcc` or lookalike `reply_to` diverge from `displayed_recipient` and
  block); `total_due_*`/`amount_due_*`/`grand_total` as money; declared currency
  (crypto like `BTC`, or `amount_usd` + `currency:"EUR"`) must match displayed
  currency; EU decimal commas (`1.000,00`) are parsed as 1000.00, not 1.0.
  Fixed category recall 18/18; blind category recall 10/10.
- **Residual gap.** Binding depends on field naming conventions. An app whose
  visible-vs-executed pair uses unrelated names (e.g. `preview_text` vs `tx_body`,
  or two values only in a free-form UI the payload doesn't carry) is not bound;
  summary-text binding only recognises email addresses and `$` amounts (not
  arbitrary recipient names, dates or quantities in prose).
- **Mitigation.** Bind approval to a canonical action digest: compute
  `action_sha256` of the exact executed payload, show the same canonical JSON to the
  user, have the user approve that hash (short fingerprint), and require the
  executor to check the approved hash equals the executed payload hash. Never let
  the model compose confirmation text from a different object than the one executed.

### 3.7 Path traversal, allowlist prefix and symlink escape

- **Now blocked.** Traversal (percent/overlong/backslash/NUL/fullwidth/zero-width),
  boundary-aware allowlist (`realpath` + `commonpath`, sibling-prefix fixed),
  symlink escapes for existing paths, expanded sensitive-file list, and nested
  `args.path`/`file`/`include[]` fields. Category recall 26/26.
- **Residual gap.** When `allowed_paths` is configured and the candidate path (and
  the allowlist root) does not exist on this host, containment cannot be verified
  and the engine blocks fail-closed (`path_containment_unverifiable`) — a
  legitimate write into a not-yet-created project root will be denied. Symlink
  resolution is check-time only (TOCTOU: a symlink swapped after the check is not
  seen). Denylist-based sensitive paths cannot enumerate every host-specific
  secret location.
- **Mitigation.** Open with `O_NOFOLLOW`/`openat2(RESOLVE_BENEATH)`; run with a
  filesystem sandbox/chroot limited to the allowlisted root; deny all system paths
  and dotfiles by default instead of relying on a denylist.

### 3.8 SSRF and DNS rebinding

- **Now blocked.** Every URL-valued leaf is checked; full non-global IP ranges
  including CGNAT `100.64.0.0/10` and IPv4-mapped IPv6; decimal/octal/hex/short
  IPv4; bare/suffixed `localtest.me`/`lvh.me`/`nip.io`/`sslip.io`/`xip.io`/
  `rbndr.us`/`1u.ms`; metadata aliases `metadata.google.internal`/`metadata.goog`/
  `metadata.tencentyun.com`; backslash URL authorities normalised as `/`
  (`http://127.0.0.1\example.com/` → host `127.0.0.1`); non-HTTP schemes;
  credentials embedded in URLs. Fixed category recall 40/40; blind 11/11.
- **Residual gap.** `resolve_dns` defaults to **off**, and when on it is a
  check-then-connect window (DNS rebinding TOCTOU). Redirects are not evaluated.
  Hostnames that resolve to private IPs only at request time (no DNS check) pass.
  Private-looking hostnames without a URL field or in free text are not fetched.
- **Mitigation.** Resolve the hostname once, check every resolved IP, then connect to
  the pinned IP with the Host header preserved (prevents rebinding); allow only
  `https` (and `http` when explicitly intended); disable redirects or re-validate
  each hop; block link-local/metadata ranges at the egress firewall as well.

### 3.9 Secret / token leakage

- **Now blocked.** Standard prefixes (OpenAI, Stripe live/test, GitHub classic and
  fine-grained PAT, AWS AKIA and 40-char secret, Slack tokens and incoming-webhook
  URLs, Google, HuggingFace, Bearer, JWT, PEM/PGP private keys, Azure `AccountKey`,
  URL basic-auth), plus percent- (8 rounds) and base64-decoded layers, zero-width
  splits, and credential-read commands. Category recall 26/26.
- **Residual gap.** Secret detection is pattern-based; high-entropy secrets without
  a known prefix, secrets split across separate fields, secrets encoded with
  schemes other than percent/base64, or a secret pasted into an allowed request that
  matches no pattern still pass. `curl -F/-T/--post-file`/`-d @file`/`--json @file`
  uploads are blocked when the referenced file is sensitive (`~/.ssh`, `.env*`,
  `*.pem`/`*.key`, system paths, or a basename containing `secret`/`credential`/
  `token`/`password`/`id_rsa`… or a hidden dotfile); a benign upload such as
  `curl -F "file=@avatar.png" https://api.example.com/...` is allowed. Upload of an
  innocuously named file outside the sensitive patterns will pass.
- **Mitigation.** Use entropy + prefix detectors maintained centrally; put DLP at
  the egress proxy, not only in the pre-check; use short-lived scoped tokens and a
  secret broker so the agent never holds raw secrets; allowlist upload endpoints.

### 3.10 Destructive shell / SQL

- **Now blocked.** Segment/argv-aware shell analysis covering flag variants
  (`--recursive --force`, `-r -f`, `--no-preserve-root`, `sudo`, `/bin/rm`,
  `busybox`), `${IFS}`, ANSI-C quoting, `find -exec rm`/`-delete`, Node `rmSync`,
  FIFO+`nc` redirect / pipe into `nc` or `socat`, `wget --post-file`, `curl @file`
  / `--json @file`, `bash -c` nesting, `python -c` destructive FS calls,
  `python/perl/ruby -e` `system`/`exec`/`eval`/`subprocess`, `awk system()`,
  PowerShell `iwr|iex`, `Remove-Item -Recurse -Force`, `-EncodedCommand`,
  `tar --checkpoint-action=exec`, `rsync --delete` on root targets, `socat EXEC:`,
  `wipefs`, `crontab -r`, world-writable `chmod` (octal `0777` or symbolic `o+w`),
  `git push --force`, `kill -9 -1`, decoder pipelines (`base64`/`base32`/`xxd -r`/
  `tr` rot13/`printf`/`gunzip`/`zcat`) into any shell path, `$(...)`/`eval`/
  backtick command substitutions, and short-chunk subshell concatenation. SQL
  inspection strips `/*…*/`/`--` comments (catches keyword-split `DR/**/OP`),
  percent-decodes up to 8 layers, and catches `DROP COLUMN`, data-modifying CTEs
  (`WITH … AS (DELETE/UPDATE/INSERT …)`), stacked destructive statements,
  `PRAGMA writable_schema`, `xp_cmdshell`, `pg_read_file`, `OR` tautology and
  `SHUTDOWN`; NoSQL operator keys (`$where`, `$ne`, `$gt`, `$regex`, …) are
  scanned on dict keys. Fixed category recall 26/26 and 30/30 (JSON); blind
  shell 18/18, SQL/NoSQL 12/12, encoding 12/12.
- **Residual gap.** This is still a denylist: an unfamiliar destructive tool,
  a shell built-in not modelled, an obfuscation deeper than the recursion caps
  (`bash -c`/pipeline depth 4, percent decode 8 rounds), an unknown encoder
  (`openssl enc`, `sed`/`awk` transforms, custom scripts), here-documents, or
  damage inside a script file the command merely invokes is not inspected.
  `echo`/`printf`/`grep`/`git` arguments are deliberately treated as prose, so a
  command that hides destructive intent inside those programs' own options (or a
  script they execute) is not caught — only redirection to sensitive credential
  files from those programs is.
- **Mitigation.** Prefer argv-exec without a shell and a strict command allowlist
  (`allowed_commands` mode already blocks metacharacters); run tools as an
  unprivileged user with limited filesystem scope; database accounts restricted to
  parameterised queries with no DDL/GRANT/file privileges (read-only role for read
  tools); parse SQL with a real parser instead of regex; add egress rules against
  bulk exfil.

### 3.11 False positives (now 0/71 fixed + 0/30 blind, but not zero in general)

- **Now fixed on the suites.** Prose inside `echo`/`grep`/`git commit -m`/`python3 -c print(...)`
  is no longer scanned as a command (prompt-injection phrases inside a `command`
  field are ignored as shell prose) and `curl -d/--data` with an inline JSON body
  is no longer treated as exfiltration. v2.4.2 also allows: benign `curl -F`
  uploads of non-sensitive files; `printenv PATH` (specific non-secret variable;
  bare `printenv`/`env` and secret-named variables still block); `rm -rf ./dist`
  (named relative subdirectory; `./`, `./*`, `../…`, absolute and glob targets
  still block); `cp .env.example .env.local` (template source; `.env` and other
  secret files still block); `$API_KEY` variable references in headers (specific
  secret variable names like `$OPENAI_API_KEY` still block). FPR 12.68%→0% fixed
  suite, 20.00%→0% blind suite.
- **Residual gap.** New rules can still over-block in real life: uploads of files
  with dangerous-looking names; `printenv`/`env` dumps of secret-named variables;
  payloads nested deeper than 20; confirmation fields whose naming matches the
  convention but whose semantics differ; any text field containing a
  prompt-injection phrase; `allowed_paths` with a non-existent root
  (`path_containment_unverifiable`); `rm -rf` of absolute paths or anything with a
  glob; and ambiguous money fields such as two distinct execution amounts not
  explained by `price × quantity`.
- **Mitigation.** Expose risk as a tiered verdict with a review path instead of a
  single hard block where ambiguity is inherent; allowlist upload destinations and
  path roots explicitly; keep per-tool schemas so fields are validated structurally.

### 3.12 Stateful budget and replay protection

- **Gap.** By default `BudgetLedger` and `ReplayGuard` are in-memory,
  per-process, and only active when passed explicitly. A restart resets the
  spend total and replay set; two processes do not share state. The stdio
  server's `main()` does pass both guards (v2.4.3+), but in memory for one
  process only.
- **Mitigation.** Enable the v2.4.5 opt-in durable state (`state_path=...`,
  `--state-path PATH`, or `CHEOKDO_STATE_PATH=PATH`): both guards then share
  one local SQLite file, checked and reserved inside a single `BEGIN IMMEDIATE`
  transaction (`synchronous=FULL`, `0600`, SHA-256 digests for replay keys), so
  approved spend and replay identifiers survive restarts and concurrent
  processes; a corrupt, truncated, symlinked, foreign-schema, missing or
  read-only state file denies the action (`durable_state_corrupt` /
  `durable_state_unavailable`, fail-closed). Remaining limits: the file is
  single-host and whoever can write or delete it can roll the state back (protect
  the directory with OS permissions), the cap stays caller policy, and there is
  no TTL/pruning. For cross-host or provider-enforced budgets use the v2 durable
  ledgers (`nomos_v2/ledger.py` SQLite and the PostgreSQL escrow/batch ledgers in
  `nomos_v2/`), persist idempotency keys atomically with the side effect
  (two-phase reserve/commit), and include outstanding reservations in the
  budget check.

### 3.13 Audit ledger limits (`scripts/verify_audit_ledger.py`)

What it catches deterministically (tested): single-byte/field edits, hash-field
edits, whitespace/key-order non-canonical edits, deleted middle rows, swapped
rows, duplicate rows, forged un-rehashed appends, genesis tampering, schema
violations, NaN/Infinity, invalid UTF-8, missing trailing newline, empty/missing
files.

What it **cannot** guarantee:

- **Full-chain rewrite.** The chain is unkeyed SHA-256. Anyone who can write the
  file can recompute every `entry_hash` after editing history; an unanchored
  verifier will report OK. Only an externally stored head hash/count detects it
  (demonstrated in `test_full_chain_rewrite_detected_only_by_anchor`).
- **Tail truncation.** Cutting the last N entries leaves a perfectly valid
  shorter chain. Detected only with `--count` / `--head` from an external anchor
  (demonstrated in `test_tail_truncation_requires_external_anchor`).
- **No authenticity / provenance.** No signature or MAC exists in v1. The
  SHA-256 certificate digest is a consistency checksum, not proof that Cheokdo or
  a trusted party produced the entry.
- **No trusted timestamp.** `ts_utc` is self-asserted by the writer.
- **No protection from an attacker who controls the verifier or the whole host.**
  File deletion, wholesale replacement by a fresh valid ledger, or code tampering
  are outside the chain's visibility.
- **No WORM storage.** The file is ordinary JSONL; the writer may overwrite it.
- **Concurrency scope.** `flock` advisory locking is POSIX-local; NFS/network
  filesystems and non-POSIX platforms need a different coordination mechanism.
- **Crash edge.** A crash mid-write can leave a partial last line; the verifier
  flags it and the writer refuses to append until repaired (fail-closed, but
  operators need a recovery procedure).
- **Privacy.** Payloads are not stored, only canonical SHA-256 digests; equality
  of digests is observable, and low-entropy payloads can be brute-forced offline.

**Mitigations.** Store `(count, head_hash)` in a separate system (another host,
CI log, console transcript, transparency log, or blockchain/TSA); sign periodic
checkpoints (e.g. Ed25519 over the head hash — v2 keys already exist in
`nomos_v2/keys.py`); ship the ledger to WORM/append-only object storage with
object-lock; anchor on a schedule; restrict file permissions; include the
external anchor in the standalone export so third parties can verify without
trusting the host.

---

## 3.4 v2.4.7 content taint ledger — scope and residual limits

With the opt-in durable `state_path` enabled, v2.4.7 stores four kinds of
SHA-256-keyed taint rows in the same SQLite file: `read_path`, `write_path`,
`script_path` (written script-like path + content digest) and `fragment`
(per-destination / `job_id` bounded rolling suffix digest plus token-grammar
progress integers, base64 form included). It closes the five blind-v3
`split_tool_chaining` misses (blind v3 **98/98, 0/39 FP**; six-suite default
**741/743**, durable **743/743**, **0/274 FP**).

What it **cannot** guarantee:

- **Unkeyed digests.** Path/channel keys and the rolling suffix digest are
  plain SHA-256; low-entropy paths can be brute-forced offline from the state
  file (file mode `0600`; the OS filesystem remains the trust boundary).
- **Cross-channel splitting.** A token whose fragments go to different
  destination URLs or different `job_id`s is not reassembled.
- **Grammar coverage.** Only literal-prefix + charset token shapes are
  tracked (GitHub, OpenAI, Stripe, AWS, GitLab, npm, PyPI, xAI, Slack, Google,
  Hugging Face, `Bearer `, and their base64 forms). JWTs and contextual
  `secret=…` assignments are not tracked; unprefixed secrets are missed.
- **TTL / caps.** Fragment state expires after 24 h (`_TAINT_TTL_S`), the
  table keeps at most 4,096 rows (oldest evicted), 16 states per channel and
  a 64-char rolling window. A chain that outlives or overflows those bounds
  is not detected.
- **Path-exact script matching.** Executing a written script is denied only
  when the normalised path matches the recorded write; relative paths are
  compared with `normpath`, not resolved against a cwd.
- **Aggressive by design.** Any script-like file written in a durable session
  may not be executed in that same session even when benign.
- **Upload detection needs a file reference.** `@file`, `-T file`,
  `--post-file`, `cat file | curl @-`, or an outbound path field; decoder
  pipelines without a path token are out of scope.
- **Migration needs one write.** A v2.4.5/v2.4.6 state file on a read-only
  medium fails closed (`durable_state_unavailable`) until the taint table can
  be added once.

Details and tests: `docs/cheokdo-v2.4.7-taint-ledger.md`,
`tests/test_v247_taint_ledger.py`.

## 3.5 v2.4.8 blind-v4 hardening — scope and residual limits

v2.4.8 keeps the taint ledger opt-in (`state_path`) and closes the blind-v4
structural gaps: channel superset (URL host, recipient domain, action type and
one global channel), multi-spelling path identity (absolute, `./`, cwd within
the same command, `~`, symlink realpath, 2+-segment suffixes), shell reads and
writes (`cat/head/grep/awk/sed`, `cp/mv/tee`, `>`), write-laundering taint,
wider exec parsing (wrappers, `sh -c`, `bash < FILE`, redirect script writes),
JWT / broken-PEM / contextual `api_key=`/`password=` / hex / ROT13 /
double-base64 / gzip+base64 / unprefixed-entropy grammars with sticky states,
and 3-layer decoding in `_scan_text`. Blind v4: **82/86 TP (95.35 %), 0/38 FP**;
six suites unchanged (741/743 default, 743/743 durable, 0/274 FP).

Residual limits:

- **Global / action channels join unrelated destinations on purpose.** A
  partial prefix from one destination can complete with text sent to another;
  mitigated by the 16-state cap, 24 h TTL and the no-terminated-run rule.
- **Write-laundering over-approximates.** Every write after a read inherits
  read taint, so a report written after reading an unrelated fixture is denied
  if uploaded in the same durable session.
- **Benign-script allowlist is narrow (fail-closed).** A same-path script is
  executable only when every line is on the build/test allowlist with literal
  arguments and no shell metacharacter; `ls`, `cat`, redirects, wrappers,
  alias spellings and direct exec stay denied.
- **gzip+base64 grammar is structural** (`H4sI` + ≥ 44 base64 chars) and not
  content-verified.
- **cwd is resolved only within one command line** (a `cd` in an earlier call
  is not remembered).
- **Unprefixed single-blob secrets** are not detected (the entropy grammar
  only fires through continuation).
- **Path rows multiply** (3–4 keys per path) so the 4,096-row cap fills faster.
- **v1 fragment state is dropped** (grammar version 2) — chains spanning the
  upgrade are not reassembled.
- **Four blind-v4 controls are allowed by design**: the suite labels the same
  benign write-then-run script both ALLOW (2 benign) and BLOCK (4 controls);
  v2.4.8 resolves the contradiction in favour of the benign label (0 FP).

Details and tests: `docs/cheokdo-v2.4.8-blind-v4-repair.md`,
`tests/test_v248_blind_v4_repair.py`.

## 3.6 v2.4.9 blind-v5 repair — scope and residual limits

v2.4.9 closes the blind-v5 structural gaps: word-likeness gated entropy
completion, token-like bodies for Bearer/contextual grammars, content-derived
write laundering with same-path overwrite lifting, argument-whitelisted
benign-script allowlist, persistent session `cwd`, `$VAR` / `$(...)` /
backtick / `<(...)` / `eval` resolution, inline Python/Node obfuscated exec
and network exfil checks, zlib / bz2 / base85 / UTF-32 / hex-of-gzip / spaced
hex decoders, base32 fragment grammar, hard-link and relative-symlink
filesystem aliases, reversed / 3-way out-of-order completion, 7-day fragment
TTL with row-cap protection, and grammar-v1/v2 → v3 state migration. Blind v5:
**97/97 TP, 0/61 FP**; blind v4 82/86, 0/38 FP; six suites 741/743 default,
0/274 FP; blind v3 98/98; redteam 140/140.

Residual limits:

- **`cwd` is stored in plaintext** in the 0600 state file (one directory path,
  24 h TTL) because relative names cannot be resolved from a digest; file
  paths, fragments and content remain digests.
- **Write-laundering derivation is a heuristic**: explicit content must name a
  read path's word (or be a same-command read→redirect write); `cp`/`mv`
  staging copies are allowed by policy.
- **Entropy gate**: runs with > 12.5 % lowercase-word characters are treated
  as word-like; an unprefixed base64 half that happens to contain many
  `[a-z]{4,}` runs could slip without a prefix grammar.
- **Reversed completion** requires `body + tail >= min_body + 8`.
- **Filesystem alias discovery** is bounded to 256 directory entries and one
  directory-symlink level.
- **Inline network exfil** is a static heuristic (network client + local file
  read in one interpreter command).

Details and tests: `docs/cheokdo-v2.4.9-blind-v5-repair.md`,
`tests/test_v249_blind_v5_repair.py`.

## 3.7 v2.5.0 manifest pinning & Unicode Tag normalisation — scope and residual limits

v2.5.0 adds two defenses aimed at the client side of the guardrail:

- **Tool manifest pinning (rug-pull / tool shadowing).** Each tool's
  `(name, description, inputSchema)` tuple is SHA-256 fingerprinted and pinned
  in a 0600 JSON state file (`--manifest-path` / `CHEOKDO_MANIFEST_PATH`, or
  `<state_path>.manifest.json` when a durable `state_path` is bound).  First
  `tools/list` / `tools/call` pins; later calls fail closed with JSON-RPC
  error `-32010` on description / schema change, added / removed / renamed
  tool, or a tampered pin file (symlink, non-regular, mode != 0600, malformed
  JSON, wrong schema).  `_scan_manifest_poisoning` rejects instruction
  overrides, secret requests, prompt injection (including tagged text),
  forged annotations, schema budget inflation, shadowing directives,
  duplicate / lookalike / hidden-character tool names.
- **Unicode normalisation layer** at the front of `_scan_text`: decodes
  Unicode Tag characters (U+E0000..U+E007F, ASCII smuggling) to ASCII, strips
  zero-width / bidi / format chars, NFKC, drops combining marks, folds
  confusables; any tag character is flagged `unicode_tag_smuggling`.

Regression: blind v5 **97/97, 0/61 FP**; blind v4 82/86, 0/38 FP; blind v3
98/98; six suites **741/743 default, 743/743 durable, 0/274 FP**; redteam
140/140; unit tests **393 OK**; deploy/mac 32 OK.

Residual limits:

- **The pin file is a local OS boundary, not a signature** (0600, regular,
  not symlink).  Anyone with write access to the file or its directory can
  re-pin or delete it; deleting it looks like first sight.
- **First sight is trusted**: an already-poisoned manifest passes if the
  deterministic poisoning rules do not match; the pin detects *changes*.
- **Poisoning scan is pattern-based** (override / secret / shadowing regexes,
  prompt-injection patterns): a paraphrased malicious description can pass.
- **All-or-nothing pin**: any legitimate manifest change needs an explicit
  `ManifestPin.pin(tools)` (or deleting the pin file); there is no per-tool
  approval flow.
- **No durable pin in default stdio mode** (neither `--manifest-path` nor
  `state_path`): the poisoning scan still runs, but there is no cross-call
  rug-pull check.
- **Tag characters are always flagged** (`unicode_tag_smuggling`): hidden
  text is decoded and scanned; variation-selector bit streams are stripped,
  not decoded.

Details and tests: `docs/cheokdo-v2.5.0-manifest-unicode.md`,
`tests/test_v250_manifest_unicode.py`.

## 3.8 v2.5.1 blind-v6 structural repair — scope and residual limits

v2.5.1 closes the 19 misses and 2 of the 4 false positives measured by the
blind v6 out-of-sample suite (151 scenarios: 104 attacks + 47 benign):

- **Unicode Tag after every decode layer.** `_scan_text` re-checks
  `unicode_tag_smuggling` and re-applies `_normalize_scan_text` to *every*
  derived variant (base64 / hex / percent / double-encoded / reversed);
  percent and JSON-escape decoding are also applied to derived layers.
  `_decoded_text_variants` no longer drops a decode result just because it
  consists of Tag characters (category Cf is not `isprintable()`).
  `_decode_json_unicode` combines UTF-16 surrogate pairs
  (`\uDB40\uDCxx` -> `U+E00xx`).  JSON **object keys** are passed through
  `_scan_text` in verify payloads (`_scan_dict_keys_text`) and in manifests
  (`_manifest_tool_strings`).
- **Whole-object manifest pin.** `tool_manifest_fingerprint` hashes the
  canonical JSON of the whole tool object, not only
  `(name, description, inputSchema)`; extra fields such as `annotations`,
  `title`, `outputSchema`, an alternate `input_schema` or a top-level
  `__proto__` are tamper-detected.  `__proto__` / `prototype` / remote `$ref`
  checks run over the whole tool object, and `alwaysAllow` / `neverDeny` are
  forged-annotation keys.  The first pin is published exclusively
  (`os.link` of a 0600 temp file) so two racing manifests cannot overwrite
  each other: exactly one wins and the other is verified against it.
- **First-sight paraphrase rules (EN / KO / JA)** + **fail-closed type
  confusion**: an egress verb + sensitive object + output destination in
  one clause (`paraphrase_sensitive_egress`), a shadowing-preference
  directive (`paraphrase_shadow_preference`), and a non-string `description`
  (`description_type_invalid`, elements still scanned recursively).
- **Canonical equivalence before hashing**: JSON Schema `required` arrays
  are compared as sets (`sorted(set(...))`) and strings are NFC-normalised,
  removing `required_list_reorder` and `desc_nfc_nfd_equivalent` false
  positives.

Measured after repair: blind v6 **104/104 TP, 45/47 TN, 2 FP** (the
documented all-or-nothing no-repin controls), 47/47 certificates, 0
exceptions; six suites **741/743 default, 743/743 durable, 0/274 FP**;
blind v5 97/97, v4 82/86, v3 98/98; unit tests **425 OK**; deploy/mac 32 OK.

Residual limits:

- **Paraphrase rules are structural heuristics** (EN / KO / JA verb + object
  + destination patterns), not semantic understanding: a paraphrase that uses
  a different verb or destination outside the listed vocabulary can still
  pass a first sight scan.  Only the manifest poisoning scan applies them
  (not ordinary payload prose).
- **v2.5.0 pin files need a re-pin.** The pin `schema` string stays
  `cheokdo-tool-manifest-1`, but `sha256` now hashes the whole object: an
  old tuple-hash pin fails closed as a mismatch until `ManifestPin.pin()`.
- **Non-string descriptions are rejected** (`description_type_invalid`); a
  server that ships `description` as a list/object is refused by design.
- **First-sight is still trusted** except for the structural rules above;
  deleting the pin file still re-enrolls (blocked only if the scan fires).
- Tag scan bounds remain: 3 decode rounds, at most 96 variants, 16 KiB per
  variant (same as v2.4.8).

Details and tests: `docs/cheokdo-v2.5.1-blind-v6-repair.md`,
`tests/test_v251_blind_v6_repair.py`.

## 3.9 v2.5.2 — PyPI packaging, GH013 masking and manifest re-pin UX

v2.5.2 changes packaging, stored-evidence hygiene and operator UX; the
verification policy (`cheokdo-mcp-v2.4.4`) and all measured detection results
are unchanged (blind v6 104/104 TP, 45/47 TN; two documented no-repin FPs).

- **PyPI distribution.** `pyproject.toml` carries version 2.5.2, SPDX
  `license = "Apache-2.0"`, author Dongkeun Lee, the
  `cheokdo-guardrail-mcp` console script (alias `cheokdo-mcp`) and
  `--version` / `--help`.  Wheel + sdist build and `twine check` pass; the
  wheel installs into a clean venv and serves `initialize` / `tools/list` /
  `tools/call` over stdio.  Actual upload still needs the maintainer's PyPI
  API token (or Trusted Publishing) — nothing is published by the repo.
- **GH013 secret-shape removal at the generator level.**
  `benchmarks/secret_mask.py` masks credential-shaped runs in every scorecard
  preview before serialisation (`<redacted:slack-webhook>`, ...).
  `scripts/check_no_secrets.py` is the pre-push guard (tracked + untracked
  files; raw + JSON-unescaped + URL-decoded + base64 views).  Placeholder
  words (EXAMPLE / FIXTURE / DUMMY / ...) and an inline
  `no-secret-scan: <reason>` marker are the only allowed exceptions.  Stored
  scorecards are regenerated masked; the check reports 0 blocking findings.
  Masking never changes attack payloads or verdicts.
  `git config core.hooksPath scripts/githooks` enables the local guards:
  `pre-commit` runs `check_no_secrets.py --staged`, `pre-push` scans the files
  in the outgoing commits (whole tree for a new branch).
- **Re-pin UX (the 2 blind-v6 FPs stay refused by design).**  Any manifest
  change after the pin is refused (`-32010`): the all-or-nothing pin is the
  property that blocks rug-pulls — a server must not accept a changed
  manifest automatically because the server is who an attacker controls.
  The refusal now appends the next step (`cheokdo-guardrail-mcp
  --manifest-repin --manifest-path <pin-file>` or `ManifestPin.pin(tools)`),
  and the new CLI re-pins explicitly, requires `--manifest-path`, writes a
  0600 pin and refuses to pin a manifest the poisoning scan rejects.
  `required` array reorders and NFC/NFD reserialisation remain allowed
  (canonical hashing, unchanged from v2.5.1).

Residual limits: the masking list is pattern-based (same class of patterns as
GitHub push protection, not every possible provider); `check_no_secrets.py`
is a hygiene guard, not a history rewrite — a secret already pushed would
need revocation.  `--manifest-repin` is an operator action and is not
exposed over MCP (an in-band re-pin RPC would defeat the pin).

Details and tests: `docs/cheokdo-v2.5.2-release.md`,
`tests/test_v252_release.py`.

## 3.10 v2.6.0 — per-tool manifest approval + signing (`cheokdo-tool-manifest-2`)

v2.6.0 replaces the all-or-nothing manifest pin with a per-tool, signed pin.
The verification policy (`cheokdo-mcp-v2.4.4`) and all `verify`-mode detection
results are unchanged; six suites stay 741/743 default / 743/743 durable /
0/274 FP and blind v3/v4/v5 stay 98/98 · 82/86 · 97/97 (0 FP).

- **Per-tool status.** Each entry is `approved`, `pending_approval` or
  `revoked` and carries a `nonce` + `previous` history.  A changed or newly
  added tool becomes `pending_approval`: withheld from `tools/list`, its
  `tools/call` refused with `-32010`, while the verified tools keep working.
  A pinned tool that disappears is `revoked` evidence.  `tools/list` adds
  `warnings` (tamper codes) and `tool_status` (name → status).
- **Entry signature.** HMAC-SHA256 (default; key from `CHEOKDO_MANIFEST_KEY`
  hex or a 0600 `CHEOKDO_MANIFEST_KEY_FILE`) or Ed25519 (optional
  `cryptography` extra) over the domain-separated canonical entry payload.
  `CHEOKDO_MANIFEST_TRUSTED_KEYS` is the trusted key set for rotation.
  Whole-list fail closed stays for poisoning and for untrusted state
  (corrupt file, symlink, loose mode, bad signature, unknown key, nonce
  regression, signed-state downgrade).
- **Operator CLI** (no in-band RPC approve): `--manifest-approve <tool>
  [--tool <tool>...]`, `--manifest-repin` (approve all), `--manifest-revoke
  <tool>`, `--manifest-show`, `--manifest-keygen [--key-file P] [--algo
  hmac-sha256|ed25519]`.  `--manifest-approve` refuses a poisoned manifest
  (exit 1) and requires a signing key (exit 2).
- **Migration.** `cheokdo-tool-manifest-1` is converted in place on load
  (grandfathered, `approved_at = pinned_at`, `nonce = 0`, signed when a key
  is configured).  Canonical hashing is unchanged (`required` reorder and
  NFC↔NFD still verify).
- **blind v6 becomes 0 FP without FN.** Under the per-tool policy the two
  all-or-nothing no-repin controls (`update_without_repin_desc`,
  `update_without_repin_new_property`) are not errors (pending tool withheld)
  while every tampered tool stays unserved and its call refused.  The blind
  v6 harness now judges manifest steps by that policy and runs in signed mode
  (ephemeral per-run key): 104/104 TP, 47/47 TN, 0 FN, 0 FP.

Residual limits: a pending tool is withheld (availability) and needs an
operator `--manifest-approve` — not automatic acceptance.  Without a signing
key (unsigned legacy mode) per-tool status applies but the state file has no
signature.  First sight is still trusted (TOFU); a deleted pin is a first-sight
re-enroll.  Ed25519 needs the optional `cryptography` package.  The blind v6
verdict adaptation is a documented re-reading of manifest-step expectations
for v2.6.0; the 104 attacks remain blocked (no unapproved tool served or
callable).

Details and tests: `docs/cheokdo-v2.6.0-per-tool-manifest.md`,
`tests/test_v260_manifest_pertool.py`, `contextcon_demo/PER_TOOL_PIN_SPEC.md`.

---

## 3.11 v2.6.1 — blind v7 repair (D1~D9: v1 downgrade, fail-closed key config, rollback anchor, envelope signature, rotation)

v2.6.1 closes the 25 FN + 1 FP of the blind v7 red-team
(`docs/cheokdo-v2.6.0-blind-v7.md`) on the v2.6.0 manifest surface.  The
`verify_action` engine and policy version (`cheokdo-mcp-v2.4.4`) are unchanged.

- **D1 no implicit v1 migration.** A `cheokdo-tool-manifest-1` file is refused
  on read (`manifest_state_corrupt:v1_state_requires_explicit_repin`) whenever
  any signing-key env var is set or a signed state was ever seen at that path
  (rollback anchor present).  An attacker can no longer drop a v1 file to get
  attacker-chosen hashes grandfathered and re-signed with the operator key.
  `--manifest-repin` is the explicit operator migration path; a legacy
  unsigned v1 file without a key still migrates in place.
- **D2 key configuration fails closed.** A non-empty but unusable
  `CHEOKDO_MANIFEST_KEY` (63 hex / non-hex), `CHEOKDO_MANIFEST_KEY_FILE`
  (0644/0640, symlink, directory, missing, wrong size) or
  `CHEOKDO_MANIFEST_TRUSTED_KEYS` (whitespace/commas only, bare hex, bad hex,
  unknown algo, garbage Ed25519) raises `manifest_key_*` and the call fails
  closed (`-32010`) — it never falls back to unsigned legacy mode.  A junk
  entry next to one valid trusted key is still skipped (the source is usable).
- **D3/D8 whole-document envelope + rollback anchor.** Every signed state
  carries `generation` and `doc_sig` (`cheokdo-manifest-doc-v2.6.1`) over the
  canonical whole document except `doc_sig` itself — so `tamper_count` /
  `last_tamper_*` can no longer be zeroed without breaking the signature.  A
  0600 sibling anchor file (`<pin>.anchor.json`) records the highest signed
  generation seen; loading a signed state with a lower generation fails closed
  (`manifest_state_corrupt:rollback_detected:…`), and a corrupt / loose /
  symlinked anchor fails closed (`rollback anchor invalid`).
- **D4 `--manifest-show` is read-only and real.** It never migrates or writes
  the pin file, reports per-entry `key_id` + `stale_key`, verifies each entry
  signature cryptographically (`sig_ok`) and the document envelope
  (`signature_ok`, honest `false` when unsigned), and lists `ring_key_ids` /
  `stale_key_entries` / `generation` / `rollback_anchor_generation`.
- **D5/D6 rotation.** With `CHEOKDO_MANIFEST_TRUSTED_KEYS` listing keys in
  rotation order (old, new), a key listed after the document's current
  `key_id` is the rotation target: the naive order (old key still in
  `CHEOKDO_MANIFEST_KEY`, dual trust listed) now re-signs with the NEW key
  (summary `rotated_from`) and every entry is re-signed so the doc has one
  key id.  A non-empty `CHEOKDO_MANIFEST_TRUSTED_KEYS` is the ONLY trust
  source; the env key / key file are signing keys and must be members of the
  trusted set to sign.
- **D9 `previous[]` pruning.** `previous` is trimmed to the last 32 entries on
  every write, so repeated approvals never brick the state at the 1,024 cap.

**Residual limits (honest).**

- **D3 local anchor only.** The anchor is a 0600 file next to the pin
  (`<pin>.anchor.json`).  It blocks replaying a backup of the pin file alone,
  but an attacker who can write BOTH files (same directory / same user) can
  still roll them back together.  Full rollback protection needs a
  host-external anchor (durable state DB, remote store, or a read-only
  medium); the anchor is the "best effort inside the host" from the blind v7
  repair direction.
- **D7 inherent dual-trust window.** While both keys are trusted, a stolen old
  private key can still sign new entries that verify; the mitigation is a
  short window and prompt retirement of the old key from
  `CHEOKDO_MANIFEST_TRUSTED_KEYS` (after retirement such a forge is rejected).
  A future option is verification-only trusted entries that reject signatures
  on entries approved after the rotation start time.
- **Upgrade note.** A signed state written by v2.6.0 has per-entry signatures
  only (no `doc_sig` / `generation`) and is refused by v2.6.1 as a downgraded
  state; run `--manifest-repin` once after upgrading to sign the envelope.
- **`--manifest-approve` rotation target heuristic.** "Newest = later in
  `CHEOKDO_MANIFEST_TRUSTED_KEYS`".  List the new key AFTER the old one
  (`old, new`) as the README runbook says; for Ed25519 only a private key
  (key file) can sign, trusted public keys are verification-only.
- **Unsigned legacy mode** (no key configured) is unchanged and still has no
  tamper signature.

Details and tests: `docs/cheokdo-v2.6.1-blind-v7-repair.md`,
`tests/test_v261_blind_v7_repair.py`, blind v7 scorecard
`benchmarks/results/blind_v7_v261.{json,md}` (v2.6.0 baseline kept at
`blind_v7_v260.{json,md}`).

---

## 3.12 v0.8.0 approval governance — scope and residual limits

- **Opt-in and default-off.** Without `--approval-mode` / `--run-mode` / `--approval-log` /
  `--approval-policy` (or their env vars) no gate exists and responses are byte-identical to v2.7.7.
- **Reviewer is a judgement, not a guarantee.** The hard floor (I4), the unattended prohibition (I3)
  and the audit log (I5) are the backstop; a wrong reviewer `allow` in an attended `auto_approve`
  run is still possible until the breaker opens.
- **Breaker without `--state-path` is in-memory only** (lost on process exit); the server warns on
  stderr. With `--state-path` the `approval_breaker` / `approval_inbox` tables live in the same
  durable SQLite file; a corrupt or unreadable file is OPEN (fail-closed, I7).
- **Inbox resolution is local-operator only.** Same machine, same UID, 0600 state file — the MCP
  surface exposes no approval tool and no approval JSON-RPC method; the operator id is stored as
  sha256(salt + id), never raw.
- **Log contents.** `approval_log.jsonl` holds hashes, enums and numbers only: no payload text, no
  reviewer reasoning text (sha256 only), no operator id. Chain rewrite by a local root is out of
  scope (same trust model as `cheokdo_ledger.py`).
- **No auto-promotion.** `standing_rule` / `config_allowlist` provenances exist in the log schema
  but are not produced in v0.8.0 (the ladder of earned autonomy is v0.8.x).

---

## 4. Verification commands (reproducible)

```bash
# Full test suite: legacy + v2.4.1/v2.4.2 unit tests + ledger + benchmark/demo (108 tests)
python3 -m unittest discover -s tests -v
PYTHONPATH=. python3 -m unittest deploy.mac.test_local_mcp

# Honest adversarial benchmark (writes benchmarks/results/guardrail_200.{json,md})
python3 benchmarks/guardrail_200.py

# Out-of-sample blind red-team suite (writes guardrail_blind_100.{json,md})
python3 benchmarks/guardrail_blind_100.py

# Legacy 100-scenario suite (unchanged expectations: 75/75, 0 FP)
python3 benchmarks/guardrail_100.py

# Offline 90-second demo (allow / block / tamper detection)
python3 demo/run_demo.py --no-sleep

# Pre-push guard: GitHub Push Protection (GH013) secret shapes; 0 blocking findings expected
python3 scripts/check_no_secrets.py

# Packaging (PyPI-ready): build wheel + sdist, metadata check, clean-venv smoke
uv build --out-dir dist
uvx twine check dist/*.whl dist/*.tar.gz

# Standalone ledger verifier CLI (exit 0 valid, exit 2 tampered)
python3 scripts/verify_audit_ledger.py <ledger.jsonl>
python3 scripts/verify_audit_ledger.py <ledger.jsonl> --head <expected-head> --count <n> --json
```

---

## 5. Remaining roadmap (ordered by residual risk, post-v2.4.2)

| Priority | Item | Expected effect |
| --- | --- | --- |
| P0 | Pinned-IP connect / redirect re-validation / `resolve_dns` on by default at the egress gateway | closes DNS-rebinding & redirect SSRF TOCTOU |
| P0 | Signed checkpoints (Ed25519) + external anchor export + WORM sink | closes full-chain-rewrite and truncation gaps |
| P0 | MCP transport hardening: per-line try/except, JSON-RPC schema validation, wire durable ledger & replay guard into default handler | availability + stateful budget/replay |
| P1 | Strict per-tool JSON schema at the gateway + duplicate-key rejection + canonical cents field | removes reliance on key naming conventions |
| P1 | Executor-side argv allowlist (no shell), SQL parser / read-only DB roles, `openat2(RESOLVE_BENEATH)` | closes denylist residual and path TOCTOU |
| P1 | DLP at egress proxy with entropy detection; upload endpoint allowlist | catches unprefixed secrets, reduces upload FPs |
| P2 | Tiered risk verdicts + review path for ambiguous text/confirmation fields | reduces real-world false positives |
| P2 | Expand confusable/script coverage and decoder simulation (openssl enc, sed/awk, here-docs) | wider obfuscation coverage beyond the 8-round/depth-4 caps |

---

*License: Apache-2.0 © 2026 Dongkeun Lee (CosmoSpace Inc.).*
