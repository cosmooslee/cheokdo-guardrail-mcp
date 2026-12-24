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

## v1 advisory checker (standard library only)

The verifier uses explicit rules, the configured limits and any supplied replay
or budget state. Each decision carries a recomputable SHA-256 digest. The
digest alone cannot authenticate the writer. A permitted action may still
conflict with the user's intent, as the [adversarial benchmark](#adversarial-benchmark)
illustrates.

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
snapshot. Someone who can replace both files can roll back the history.
See [security limits and recovery](docs/SECURITY_LIMITS.md).

## Adversarial benchmark

Run `python3 benchmarks/owasp_agentic_redteam.py` to evaluate 140 attack
scenarios and 52 benign controls across eight categories. Add `--check` to
validate the saved results without rerunning the scenarios.

For checker `93c6f4d`, the [scorecard](benchmarks/results/owasp_agentic_redteam.md)
records 70 attacks that met the benchmark policy, 63 unexpected approvals
and 7 errors. The checker refused 5 of 52 benign scenarios. Some expectations
go beyond the v1 rules. The benchmark evaluates decisions offline and never
executes the proposed actions.

See the [JSON results](benchmarks/results/owasp_agentic_redteam.json) for
observations and timings, and the [methodology](benchmarks/adversarial.md)
for the OWASP mapping, historical baseline and differences between stdio and
the opt-in Python controls.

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
