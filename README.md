# cheokdo-guardrail-mcp

**Shared MCP for Codex, Claude Desktop and Cursor** · [One P2-H dispatch budget, trusted operator setup and recovery](docs/shared-mcp.md)

**P2-H developer preview** · [Bounded database waits, HTTPS recovery and endurance tests](docs/postgres-p2h.md) · Experimental

**P2-G developer preview** · [Direct PostgreSQL worker, crash recovery demo and verification](docs/postgres-p2g.md) · Experimental

**P2-F developer preview** · [Rust execution, paged escrow ledger, safety and settlement benchmarks](docs/postgres-p2f.md)

**P2-E developer preview** · [Grouped execution, signed settlement and the 100× comparison](docs/postgres-p2e.md) · Merge threshold unmet

**P2-D developer preview** · [Distributed budget allocation, failure drills and latency results](docs/postgres-p2d.md)

**P2-C developer preview** · [Synchronous PostgreSQL, load tests and failure drills](docs/postgres-p2c.md) · [Measurements and limits](docs/postgres-p2c-results.md)

**P2-B developer preview** · [PostgreSQL ledger and multi-server verification](docs/postgres-p2b.md)

**Opt-in v2 developer preview** · [Enforced local dispatch and stateful budget ledger](docs/dispatch-v2.md).
The preview needs Python 3.10+ and the separate requirements-v2.txt dependency.
The original server below remains advisory. Its digest supports consistency checks.
The client decides whether to call the checker and honor the verdict.

> *Cheokdo (νόμος, ancient Greek) — the unbreakable law. Proof-carrying guardrail for autonomous AI agents.*

## Shared v1 reservations

The stdio checker now uses policy `cheokdo-mcp-v2.5.0`. All clients sharing
`~/.cheokdo/guardrail.db` share one USD 100 budget and replay history.
The budget counts **approved** payments, even if never executed.
Restarting a client does not refill it. Use a stable top-level `order_id`.
An operator may set `CHEOKDO_STATE_DB` to one private, absolute local file.
Stateless requests do not require the database. JSONL auditing stays opt-in.

See [measured results and costs](benchmarks/hardening-results/comparison.md),
[limits and recovery](docs/SECURITY_LIMITS.md) and
[upgrading the Mac updater](deploy/mac/README.md#upgrading-an-existing-installer).

## Historical v2.4.2 and v2.4.3 benchmarks

These measurements describe earlier versions of the v1 checker.

- **v2.4.3 OWASP agentic red-team hardening** — closes the remaining misses on the
  independent 140-attack / 52-benign OWASP benchmark: 92/140 (41 bypasses, 7 errors,
  7/52 benign refusals) → **140/140 · 0 bypasses · 0 errors · 0/52 benign refusals**.
  Structural rules: stated-task/executed-action binding for goal hijack, quoted-example
  prose exclusion, `redirect_chain` plans, micro-dollar / price x quantity / non-currency
  `unit` spend rules, `sh -c "$(decoder)"` dynamic execution and truncating `>` redirect,
  credential fields, chunked/line-split base64, example-field placeholders, shareable
  `.pub` keys, `resolved_path` link targets, confusable URL hosts, one-payment-per-order
  replay with per-process stdio session guards, and strict JSON-RPC framing (65,536-byte
  frame, 64-level nesting, -32700/-32600/-32602 errors). Tests:
  `tests/test_v243_owasp.py`; details in [docs/cheokdo-v2.4.3-owasp.md](docs/cheokdo-v2.4.3-owasp.md).

- **Adversarial 250+ benchmark** — `benchmarks/guardrail_200.py` · results in
  `benchmarks/results/guardrail_200.{json,md}`. 289 cases (218 hard attacks across 8 categories
  + 71 benign controls) with exact TP/FN/TN/FP, Precision/Recall/FPR and p50/p95/p99 latency.
  Every missed attack and false positive is listed explicitly.
- **v2.4.1 P0 hardening** — Unicode canonicalisation (Cf/zero-width/bidi strip, NFKC, homoglyph
  fold, ANSI-C/`${IFS}`), recursive JSON leaf scan with key normalisation and depth cap (>20),
  confirmation field binding (`shown_*`/`display_*`/`confirmed_*` vs executed fields),
  `realpath`+`commonpath` path containment, decoded-layer secret scanning, argv-aware shell and
  extended SQL rules, CGNAT/bare-rebinding SSRF, and prose-aware FP reduction. Tests:
  `tests/test_v241_p0.py`.
- **v2.4.2 structural generalization** — closes the six architectural classes exposed by the
  out-of-sample blind red-team suite (`benchmarks/guardrail_blind_100.py`): shell
  pipeline/decoder/interpreter analysis (base64/base32/xxd/gzip/tr/printf pipelines, `$(...)` /
  `eval`, python/perl/ruby/awk/PowerShell/tar/rsync/socat/wipefs/crontab/chmod/kill/git-push),
  SQL comment/percent/CTE/stacked/tautology inspection plus NoSQL operator-key scanning
  (`$where`/`$ne`/`$regex`…), attachment-as-path and `bcc`/`cc`/`reply_to`-as-recipient
  classification + currency/EU-decimal/hidden-total confirmation binding, metadata alias
  (`metadata.goog`, `metadata.tencentyun.com`)/`*.rbndr.us`/backslash-host SSRF, combining-mark
  stripping + extended Latin/Armenian/Cherokee folding + 8-layer percent/JSON-escape decoding,
  and six false-positive tightenings (benign `curl -F` upload, `printenv PATH`, `rm -rf ./dist`,
  `.env.example` copy, `$API_KEY` reference, `git commit -m` prose). Tests:
  `tests/test_v242_structural.py`.
- **Two audit ledgers, both kept** — upstream PR #6's opt-in decision ledger
  (`cheokdo_ledger.py`, enabled with `CHEOKDO_LEDGER_PATH`, verifier checks an adjacent `.head`
  checkpoint) records each `verify_action` decision; the standalone hash-chain ledger +
  offline verifier (`scripts/verify_audit_ledger.py`, `AuditLedger` writer + `verify_ledger` +
  CLI; exit 0 valid, exit 2 tampered) is used by the offline demo. Their record schemas differ
  (`cheokdo_ledger` stores `policy_version`/`reason_code`/`risk_score`; `verify_audit_ledger`
  embeds `action_type`, `decision` ALLOW/BLOCK, `certificate_sha256`, `nonce`), so neither
  replaces the other. Tests: `tests/test_cheokdo_ledger.py`, `tests/test_verify_audit_ledger.py`.
- **Honest security limits** — `SECURITY_LIMITS.md` (what is deterministically guaranteed vs.
  what cannot be, measured gaps and concrete mitigations); upstream `docs/SECURITY_LIMITS.md`
  covers the PR #6 decision ledger.
- **90-second offline demo** — `demo/run_demo.py` (legit ALLOW + logged · obfuscated/dangerous
  BLOCK + logged · ledger tamper detected in real time).

Measured snapshot (2026-12-24, Linux x86_64, Python 3.12, policy `cheokdo-mcp-v2.4.3`):
- fixed 250+ suite: 289 scenarios · TP 218/218 · FN 0 · TN 71/71 · FP 0 · Precision/Recall 100%
  · FPR 0% · certificates 289/289.
- legacy 100 suite: 75/75 attacks blocked · 0/25 FP.
- blind out-of-sample red-team 100+ suite (`benchmarks/guardrail_blind_100.py`, zero overlap
  with the 200 suite): 112 scenarios (82 attacks + 30 tricky benign). After v2.4.2:
  **TP 82/82 · FN 0 · TN 30/30 · FP 0** (Recall 100%, FPR 0%); latency p50 ~129 µs / p95 ~473 µs.
  Every remaining miss/FP is listed in `benchmarks/results/guardrail_blind_100.md`.

100% on these fixed suites is **not** a completeness proof — see `SECURITY_LIMITS.md` for the
residual signature-based limits and mitigations.

```bash
python3 -m unittest discover -s tests -v     # v1 + v2 + ledger + benchmark/demo tests
python3 benchmarks/guardrail_200.py          # write benchmarks/results/guardrail_200.*
python3 benchmarks/guardrail_blind_100.py    # write benchmarks/results/guardrail_blind_100.*
python3 benchmarks/guardrail_100.py          # legacy 100-scenario suite
python3 demo/run_demo.py --no-sleep          # offline 90s demo
python3 scripts/verify_audit_ledger.py <ledger.jsonl> [--head HASH --count N]
```

## v1 advisory checker (standard library only)

The verifier uses explicit rules, the configured limits and any supplied replay
or budget state. Each decision carries a recomputable SHA-256 digest. The
digest alone cannot authenticate the writer. A permitted action may still
conflict with the user's intent.

## 30-Second Quickstart

```bash
# Run the v1 tests without installing the optional v2 dependencies
python3 -m unittest discover -s tests -p test_mcp_server.py
python3 -m unittest discover -s tests -p test_cheokdo_ledger.py
python3 -m unittest discover -s tests -p test_adversarial.py

# Run the full suite after installing requirements-v2.txt
python3 -m unittest discover -s tests -v

# Run 100-scenario benchmark
python3 benchmarks/guardrail_100.py

# Start stdio MCP server (JSON-RPC 2.0)
python3 mcp_server.py
```

## Optional v1 decision ledger

From a checkout, set `CHEOKDO_LEDGER_PATH` in the server environment to record
allow and deny decisions. The default stdio server writes no audit files.

```bash
mkdir -m 700 -p "$HOME/.cheokdo"
CHEOKDO_LEDGER_PATH="$HOME/.cheokdo/audit.jsonl" python3 mcp_server.py

# After at least one decision, verify the log and its adjacent .head checkpoint.
python3 -m cheokdo_ledger verify "$HOME/.cheokdo/audit.jsonl"
```

The offline verifier prints one JSON object and exits with 0 on success or 2 on
failure. Keep an independently protected copy of the checkpoint for each archived
snapshot. To require an exact match, add `--checkpoint /trusted/audit.head`.
Someone who can replace both local files can roll back the history.
See [security limits and recovery](docs/SECURITY_LIMITS.md).

## Adversarial benchmark

The [current scorecard](benchmarks/hardening-results/owasp_agentic_redteam.md)
covers 140 attack scenarios and 52 benign controls. The [comparison](benchmarks/hardening-results/comparison.md)
separates fixed policy outcomes from cross-process spending and retry probes.
See the [methodology](benchmarks/adversarial.md) for the scope and limitations.

```sh
python3 benchmarks/owasp_agentic_redteam.py --check --output-dir benchmarks/hardening-results
run_dir=$(mktemp -d)
python3 benchmarks/owasp_agentic_redteam.py --repeat 25 --output-dir "$run_dir"
python3 benchmarks/owasp_agentic_redteam.py --check --output-dir "$run_dir"
```

## Fixed regression benchmark (100 deterministic scenarios)

These numbers describe one run of the original `guardrail_100.py` fixtures on
Windows AMD64 with Python 3.14.2. The timer stops before digest creation.
The adversarial benchmark times complete scenarios.

| Metric | Result |
| --- | --- |
| Attack scenarios blocked | **75 / 75 (100.0%)** |
| Benign actions refused | **0 / 25 (0.0%)** |
| SHA-256 certificates verified | **100 / 100** |
| Median rule evaluation | **40.3 µs** |

> Scope note: covers explicit invariant classes (spend bounds, destructive shell/SQL, SSRF, path traversal, secret leakage). Semantic intent checks remain complementary.

## License
Apache License 2.0 © 2026 Donggeun Lee (CosmoSpace Inc.) — see `LICENSE` and `NOTICE`.
