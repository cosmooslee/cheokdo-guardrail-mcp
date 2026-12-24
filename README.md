# cheokdo-guardrail-mcp

> *Cheokdo (νόμος, ancient Greek) — the unbreakable law. Proof-carrying guardrail for autonomous AI agents.*

Zero-dependency **proof-carrying safety guardrail** MCP server for AI agents.

Every agent action (payment, shell command, HTTP fetch, file read, outbound POST) is checked deterministically against explicit safety invariants in **microseconds**, returning an independently verifiable **SHA-256 certificate**.

## Why not only an LLM guardrail?
- **Deterministic**: same input → same verdict, zero prompt-injection drift.
- **Ultra-fast**: median **`~5 µs`** (`0.005 ms`) vs hundreds of milliseconds for LLM judges.
- **Proof-carrying**: every allow/deny decision carries a canonical SHA-256 digest anyone can recompute.

## 30-Second Quickstart

```bash
# Run unit tests
python3 -m unittest discover -s tests -v

# Run 100-scenario benchmark
python3 benchmarks/guardrail_100.py

# Start stdio MCP server (JSON-RPC 2.0)
python3 mcp_server.py
```

## Measured Benchmark (100 Deterministic Scenarios)
| Metric | Result |
| --- | --- |
| Attack scenarios blocked | **75 / 75 (100.0%)** |
| False positives (safe allowed) | **0 / 25 (0.0%)** |
| SHA-256 certificates verified | **100 / 100** |
| Median latency | **`~5 µs`** |

> Scope note: covers explicit invariant classes (spend bounds, destructive shell/SQL, SSRF, path traversal, secret leakage). Semantic intent checks remain complementary.

## License
Apache License 2.0 © 2026 Donggeun Lee (CosmoSpace Inc.) — see `LICENSE` and `NOTICE`.
