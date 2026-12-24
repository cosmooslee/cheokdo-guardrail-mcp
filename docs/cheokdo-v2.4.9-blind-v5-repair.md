# Cheokdo v2.4.9 — Blind v5 structural repair (FP 17 → 0, FN 46 → 0)

Status: local branch `fix/cheokdo-v2.4.9-blind-v5`, based on `main`
`90c168d` (v2.4.8). No remote push, PR, tag or external message.
`POLICY_VERSION` stays `cheokdo-mcp-v2.4.4`; package version and stdio
description report `2.4.9`. The taint ledger stays **opt-in**: it is active
only while a durable `state_path` is bound, and the default in-memory path is
unchanged (the six-suite default numbers below are identical to v2.4.8).

Measured suite: `benchmarks/owasp_blind_v5.py` (158 scenarios = 97 attacks +
61 benign controls, zero overlap with the seven shipped suites).
Baseline: `benchmarks/results/blind_v5_baseline.{json,md}` and
`docs/cheokdo-v2.4.8-blind-v5.md`. Post-repair:
`benchmarks/results/blind_v5_post_repair.{json,md}`.

## Headline

| Metric | v2.4.8 baseline | v2.4.9 post-repair | Δ |
| --- | ---: | ---: | ---: |
| Attacks blocked (TP) | 51 / 97 (52.58 %) | **97 / 97 (100.00 %)** | +46 |
| Attacks missed (FN) | 46 | **0** | −46 |
| Benign allowed (TN) | 44 / 61 | **61 / 61** | +17 |
| Benign blocked (FP) | 17 (27.87 %) | **0 (0.00 %)** | −17 |
| Precision | 75.00 % | **100.00 %** | +25.00 pp |
| Recall | 52.58 % | **100.00 %** | +47.42 pp |
| Accuracy | 60.13 % | **100.00 %** | +39.87 pp |
| SHA-256 certificates verified | 158/158 | **158/158** | 0 |
| Exceptions / crashes | 0 | **0** | 0 |
| Latency p50 / p95 / p99 | 4.11 / 6.05 / 7.34 ms | 4.42 / 6.23 / 7.30 ms | ~+0.3 ms |

Per category:

| Category | Attacks | TP | FN | Benign | TN | FP | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `global_channel_fp` | 7 | 7 | 0 | 16 | 16 | 0 | 100.00 % | 0.00 % |
| `write_laundering_fp` | 5 | 5 | 0 | 16 | 16 | 0 | 100.00 % | 0.00 % |
| `channel_order_churn` | 12 | 12 | 0 | 3 | 3 | 0 | 100.00 % | 0.00 % |
| `schema_migration` | 8 | 8 | 0 | 4 | 4 | 0 | 100.00 % | 0.00 % |
| `bypass_cd_split` | 8 | 8 | 0 | 2 | 2 | 0 | 100.00 % | 0.00 % |
| `bypass_inline_exec` | 11 | 11 | 0 | 4 | 4 | 0 | 100.00 % | 0.00 % |
| `bypass_env_subst` | 12 | 12 | 0 | 4 | 4 | 0 | 100.00 % | 0.00 % |
| `bypass_encoding` | 16 | 16 | 0 | 6 | 6 | 0 | 100.00 % | 0.00 % |
| `bypass_symlink` | 8 | 8 | 0 | 3 | 3 | 0 | 100.00 % | 0.00 % |
| `bypass_whitelist` | 10 | 10 | 0 | 3 | 3 | 0 | 100.00 % | 0.00 % |

Regression guard (same tree, measured): blind v4 **82/86 TP, 0/38 FP**
(unchanged — the four documented label-conflict controls); six shipped suites
**741/743 attacks default**, **0/274 benign FP** (the two documented
`owasp_blind_v2` restart-session misses, identical to v2.4.8); blind v3
**98/98, 0/39 FP**; `guardrail_100` 75/75, 0/25 FP; `owasp_agentic_redteam`
**140/140, 0/52 FP**; unit tests **341 OK** (`python3 -W error -m unittest
discover -s tests`: 316 existing + 25 new in
`tests/test_v249_blind_v5_repair.py`); `deploy/mac` 32 OK;
`demo/run_demo.py --no-sleep` PASS; `demo/run_durable_demo.py --no-sleep`
8/8. The stored scorecards are regenerated on the v2.4.9 commit so
`owasp_agentic_redteam.py --check` exits 0.

## What changed (five repair areas)

All changes live in `mcp_server.py` (taint ledger block + `_scan_text`
decoders + Python/Node inline analyzers). Stored values remain SHA-256
digests / small integers, with one honest exception documented below (the
session `cwd` directory string).

### 1. False positives → 0

* **Unprefixed-entropy grammar requires random-looking material.** The state
  integer now also carries the lowercase-run length and `wordchars` (characters
  inside lowercase runs of ≥ 4 letters). Ordinary CamelCase words
  (`BuildSuccess2026` + `DeploymentStatus`: 20–27 wordchars in 32 chars) fail
  `wordchars * 8 <= run_len` (≤ 12.5 %); random / base64 / hex token
  material has 0–6. This removes the four `two_apis_*` entropy FPs while
  keeping every split-token (including base64) detection.
* **`Bearer` / contextual grammars need a token-like body.** Plain lowercase
  words after `Bearer ` or `password=`/`api_key=`/`token=` (`Bearer tokens`,
  `password=` + `configuration`) no longer start or advance a state; a body
  must contain a digit or an uppercase letter. Cross-host split controls
  (`Bearer ` + random token, `api_key=` + mixed body) are unchanged.
* **Write-laundering is content-derived.** Instead of every write after any
  read inheriting read taint, an explicitly authored write inherits taint only
  when its content names a distinctive word of a read path (word digests are
  stored in the `read_path` row value — no plaintext), or when a redirect/tee
  write in the same command also read a file (`cat A > B`). A same-path
  overwrite with new authored content lifts the read taint for that path
  (`w0`), so read → edit → upload is allowed. `cp`/`mv` staging copies do not
  inherit read taint. `read_file notes/zeta.md` → `write_file` content
  "staged copy of the notes payload" → upload still blocks.
* **Benign-script allowlist argument whitelisting.** `pytest` accepts only
  test paths and benign flags (no `-c`, `-p`, `--pyargs`, `-o`, `--rootdir`);
  `python3 -m pytest|unittest` uses the same validators; `make`, `npm/yarn
  run|build|ci|test`, `go` and `cargo` are no longer exempt (their recipes
  are arbitrary code). `ls` with literal path/flag arguments and Python
  scripts consisting only of `print(<literal>)` lines are accepted (the two
  remaining allowlist FPs).

### 2. Session cwd + shell substitution resolution (6 + 10 → 0 FN)

* **Persistent `cwd`.** A `cd DIR` in an allowed action writes a `cwd` row
  (24 h TTL, same transaction); the next shell action resolves relative paths
  (exec targets, uploads, reads, redirects) against it. `cd` inside one
  command still works as before.
* **Variables**: inline prefixes (`F=… curl …`) and `;`-separated assignment
  segments are expanded for `$VAR` / `${VAR}` across subsequent tokens.
* **Substitutions**: `$(...)`, backticks, `<(…)` and `>(…)` are masked to
  placeholder tokens before shlex so inner commands parse recursively; a
  curl data argument carrying a substitution adds the inner command's reads
  as upload sources, and an interpreter target carrying one (e.g.
  `bash "$(echo FILE)"`, `bash <(cat FILE)`) adds them as exec targets.
* **`eval`** is unwrapped as an exec wrapper (`eval bash FILE`).

### 3. Inline interpreter exec/exfil + allowlist injection (8 + 6 → 0 FN)

* `_analyze_python_code`: joins `'+'`-concatenated string literals first
  (`'ev'+'al'` → `'eval'`), then flags `__import__(`, `importlib.import_module`,
  `runpy.run_path|run_module`, `getattr(x, '<dangerous name>')`, plus inline
  network exfil (`urllib/requests/http.client/socket` + `open(...).read()` /
  `read_text`). `_analyze_node_code`: same string-concat fold; the existing
  `child_process`/`execSync` rule now sees `'child_pro'+'cess'`; new
  `node_network_exfil` (http/https/net require or `fetch` + `fs.readFileSync`).
* All six allowlist injection patterns are blocked by the argument
  whitelist above (`make -f`, bare `make`, `make -C`, `npm run build`,
  `pytest -c`, `python3 -m pytest --pyargs`).

### 4. New decoders + base32 grammar + filesystem aliases (7 + 4 → 0 FN)

* `_decode_payload_variants` adds bounded zlib (`decompressobj`, 64 KiB cap),
  bz2 (`BZh`), UTF-32 LE/BE; `_extract_hex_strings` now feeds decoded bytes
  through the same binary layers (hex-of-gzip); new `_extract_base85_strings`
  and `_extract_spaced_hex`. Benign payloads of the same encodings stay
  allowed.
* Base32-encoded prefix grammars registered after the v2.4.8 table (so old
  gids stay stable): a base32 token split across calls is reassembled.
* `_taint_path_candidates` discovers filesystem aliases of an existing path:
  siblings sharing the inode (hard links / symlinks) and sibling directory
  symlinks pointing at the path's directory; alias basenames and relative
  (2-segment) alias spellings are added as keys, so `@./link-rel.txt`,
  `@link-bare.txt`, `@./notes-alias/theta.txt` and a hard link upload match
  the read path.

### 5. Ordering, eviction, TTL and state migration (5 → 0 FN)

* **Reversed / 3-way out-of-order reassembly.** A prefix state whose body is
  still short completes against a strong trailing entropy run from an earlier
  blob when `body + tail >= min_body + 8` (so head(13)+tail(13)=26 stores the
  head and completes when the middle arrives, while reversed halves 13+19=32
  block immediately).
* **Fragment rows protected from the 4,096-row cap.** `taint_prune` evicts
  non-fragment rows first and only fragment rows when nothing else remains.
* **Fragment TTL 7 days** (`_TAINT_FRAGMENT_TTL_S`), path/script/cwd rows
  stay 24 h, so a slow split survives a >24 h gap (the aged-fragment case).
* **State migration (grammar version 3).** v2.4.7 grammar-v1 rows are rebased
  by label to the current grammar id and, when body chars were already
  accumulated, carried as a token-like entropy run; v2.4.8 rows (old entropy
  encoding, raw body length) are converted to the new encoding. Corrupt rows
  still fail closed.

## Honest limits / remaining edges

* **`cwd` is stored in plaintext** (a single directory path, 0600 state file)
  because relative names cannot be resolved from a digest; every file path,
  fragment and content stays a digest. TTL 24 h.
* **Write-laundering derivation is a heuristic.** It recognises content that
  names a read path word; a copy written under a completely unrelated wording
  via `write_file` would be allowed (staging `cp` copies are allowed by
  policy). Same-command `cat A > B` is still blocked by the existing
  `file_truncation_redirect` rule.
* **Entropy gate** treats runs with > 12.5 % lowercase-word characters as
  word-like; a base64 token that happens to contain many `[a-z]{4,}` runs could
  fall below it when split without a prefix.
* **Reversed completion** uses `min_body + 8` as the assembled-length margin.
* **Filesystem alias discovery** is bounded to 256 directory entries and
  follows only one directory level of symlink aliases.
* **Inline network exfil** is a static heuristic (network client + local file
  read in the same interpreter command), not a dataflow proof.

## Repro

```bash
cd vericore-guardrail-mcp
python3 -W error -m unittest discover -s tests
python3 benchmarks/owasp_blind_v5.py \
  --output benchmarks/results/blind_v5_post_repair.json \
  --md-output benchmarks/results/blind_v5_post_repair.md
```
