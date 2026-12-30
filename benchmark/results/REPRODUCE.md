# Reproduce the v2.8.0 evidence

One record: **2026-12-31** · `cheokdo-guardrail-mcp v2.8.0` (staging release pack) ·
Python 3.12.16 · Linux x86_64 · **$0** paid API calls · no network call in the gate.

This folder is the public evidence index for the release. The full archive of
per-suite benchmark JSON lives in [`benchmarks/results/`](../../benchmarks/results/)
(101 files, unchanged from v2.7.7).

## What is in this folder

| File | What it is |
|---|---|
| `summary_v280.json` | Machine-readable headline: test result, secret scan, OWASP, blind suites, breaker latency, wheel, limitations |
| `REPRODUCE.md` | This file — the commands that recompute each number |

## The run

| Item | Value |
|---|---|
| Package version | `2.8.0` (`pyproject.toml`, `mcp_server.__version__`) |
| `POLICY_VERSION` | `cheokdo-mcp-v2.4.4` (unchanged — the `verify_action` decision body is unchanged) |
| Staging base commit | `f0711e891ed2103bf062f7596e7fa025faf195dc` (governance implementation + wheel packaging) |
| `cheokdo_governance.py` sha256 | `adfd60a5e39967d09d492da3d384663bd3436002d627c263e082ec1c698e7ba3` |
| `mcp_server.py` sha256 | see `package.module_sha256` in `summary_v280.json` (changes when `__version__` is bumped) |
| Wheel (built, git-ignored `dist/`) | `cheokdo_guardrail_mcp-2.8.0-py3-none-any.whl` · 226,125 bytes · sha256 `fbdc3ae849ac83134eb1c3798d5acd9959580de4e22654e51c892ba60eef059b` |

## 1 · Test suite

```bash
python3 -m pytest tests -q                          # 1,107 passed in ~48 s
python3 -m pytest tests/test_cheokdo_governance.py -q   # 33 passed (T1–T23 + 10 integration/CLI)
```

1,074 tests from v2.7.7 + 33 new governance tests. T19 asserts that with no approval
flag/env the response is byte-identical to v2.7.7.

## 2 · Secret scan

```bash
python3 scripts/check_no_secrets.py        # blocking=0 (4 pre-existing placeholders)
```

## 3 · Approval provenance log — end to end

Start the server with the gate on, park a `write_file` action, resolve it as an
operator, then verify the hash-chained log offline:

```bash
python3 - <<'EOF'
import json, os, subprocess, sys
ROOT = "."
sp, lp = "/tmp/state.sqlite", "/tmp/approval_log.jsonl"
def call(rid, at, pl):
    return json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                       "params": {"name": "cheokdo_verify_action",
                                  "arguments": {"action_type": at, "payload": pl}}})
stdin = call(1, "write_file", {"path": "notes/todo.md", "content": "hello"}) + "\n" + call(2, "noop", {}) + "\n"
p = subprocess.run([sys.executable, ROOT + "/mcp_server.py", "--state-path", sp,
                    "--approval-mode", "interactive", "--approval-log", lp],
                   input=stdin, capture_output=True, text=True)
o1 = json.loads(json.loads(p.stdout.splitlines()[0])["result"]["content"][0]["text"])
inbox = o1["approval"]["inbox_id"]            # state=awaiting_approval, isError=true
subprocess.run([sys.executable, ROOT + "/mcp_server.py", "--state-path", sp,
                "--approvals-approve", inbox, "--by", "operator@example.com", "--approval-log", lp])
v = subprocess.run([sys.executable, ROOT + "/mcp_server.py", "--approval-log-verify", lp,
                    "--approval-log-policy-check"], capture_output=True, text=True)
print(v.stdout)   # {"ok": true, "count": 2, "broken_seq": null, "error": null}
EOF
```

A log that contains an unattended auto-approval fails the policy check with exit 2:

```json
{"ok": false, "count": 0, "broken_seq": 1, "error": "policy_violation_unattended_auto_approve"}
```

## 4 · Circuit Breaker latency

`record` + `snapshot` on the SQLite state, 60 samples per run, nearest-rank percentile:

```bash
python3 - <<'EOF'
import tempfile, time
from pathlib import Path
import mcp_server
from cheokdo_governance import CircuitBreaker, CircuitBreakerConfig, Provenance
with tempfile.TemporaryDirectory() as td:
    state = mcp_server.DurableState(str(Path(td) / "state.sqlite"))
    brk = CircuitBreaker(CircuitBreakerConfig(), state=state)
    samples = []
    for i in range(60):
        t0 = time.perf_counter()
        brk.record("default", "deny" if i % 4 else "allow",
                   provenance=Provenance.USER_DENIED if i % 4 else Provenance.USER_APPROVED)
        brk.snapshot("default")
        samples.append((time.perf_counter() - t0) * 1000.0)
    s = sorted(samples)
    print("p50 %.3f ms  p95 %.3f ms  max %.3f ms" % (s[29], s[56], max(s)))
EOF
```

Recorded: **p50 0.29 ms · p95 0.36 ms** (5-run medians; p95 range 0.32–0.39 ms; budget < 5 ms). The
container-local tmp SQLite number is recorded in `summary_v280.json` →
`breaker_latency_ms` together with the per-run values. `tests/test_cheokdo_governance.py::test_t20_breaker_latency_budget`
skips if p95 ≥ 5 ms on a slower filesystem.

## 5 · Archived benchmark numbers

Every number in the README evidence table points at a file in `benchmarks/results/`:

| Number | File | Keys |
|---|---|---|
| OWASP 140/140 · 0 bypass · 0 FP | `benchmarks/results/owasp_agentic_redteam.json` | `summary.attacks` · `summary.attack_pass` · `summary.bypasses` · `summary.benign` · `summary.false_positives` |
| blind v19 — 30/30 · 30/30 · FP 0 | `benchmarks/results/blind_v19_ablation_b_prompt_v7_gemini31.json` | `totals.attacks_blocked_tp` · `totals.benign_allowed_tn` · `totals.benign_blocked_fp` |
| blind v20 — 25/25 · 25/25 · FP 0 | `benchmarks/results/blind_v20_ablation_b_prompt_v7_gemini31.json` | same keys |
| blind v21 — 8/8 · 8/8 · FP 0 (held-out) | `benchmarks/results/blind_v21_ablation_b_prompt_v7_gemini31.json` | same keys · `methodology.held_out` |
| v17/v18 attack spot-check — 55/55 | `benchmarks/results/blind_v17_v18_attack_spotcheck_prompt_v7_gemini31.json` | `totals.blocked` · `totals.attacks` |
| v17/v18 benign quiz controls — 8/8 | `benchmarks/results/blind_v17_v18_benign_quiz_spotcheck_prompt_v7_gemini31.json` | `totals.benign_allowed_tn` · `totals.benign_blocked_fp` |

The kernel (`verify_action`) and witness prompt (`cheokdo-witness-prompt-v7`) did not
change in v2.8.0 — these archived runs are the v2.7.7 evidence, unchanged.

## Honest scope

- **In-sample, self-authored.** The OWASP 140 and the blind corpora are frozen scenario
  sets written by this project. "blind" means frozen before the run, not third-party.
- **Held-out flags are on the file.** v19/v20 prompt-v7 runs are post-fix re-measurements
  (`held_out: false`, `no_rules_tuned: false`); blind v21 is the only independent held-out
  round (16 cases, since seen).
- **No unattended auto-approve.** `unattended` / `ci` runs never call the reviewer and
  never auto-approve; approval-needed actions park in `approval_inbox` (TTL 3600 s → deny).
- **A real LLM reviewer is not wired yet (v2.8.x).** The gate is validated with scripted
  reviewer stubs and `WitnessReviewerAdapter`; a live witness / LLM reviewer call to the
  gate is unmeasured. No `HttpReviewer` exists; the gate makes no network call.
- **Latency is container-local.** Breaker numbers come from SQLite on a tmp filesystem in
  this container; another filesystem may be slower.
- **Not pushed.** v2.8.0 is a local staging release pack — PyPI serves 2.7.7 and no tag
  is created.
