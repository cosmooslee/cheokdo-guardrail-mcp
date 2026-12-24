# cheokdo-guardrail-mcp

**Synthetic bounded-spend lab** · [Four clients, a named reviewer, live balances and offline evidence](docs/bounded-spend.md)

**Operator-defined checks** · [Allow, review or deny a proposed tool call](docs/action-profiles.md) · [Example policy](examples/operator-profile.json)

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
The original server below remains advisory. Its digest supports consistency checks,
not authentication, mandatory interception or a proof of real-world safety.

> Cheokdo (척도) provides separate advisory checks and opt-in dispatch enforcement.

## v1 advisory checker (standard library only)

Submitted actions are checked against explicit rules and return a SHA-256 digest. The reported latency measures local rule evaluation before digest creation.

The stdio checker applies a fixed USD 100 ceiling. Callers can lower it.
Amounts use whole microdollars. Multiple amount fields, nested amounts,
explicit non-USD currencies and excessive precision fail closed. JSON-RPC
frames are limited to 64 KiB including the newline. The opt-in Python
ReplayGuard requires a nonce or idempotency key and commits it alongside
any accepted in-process debit. Neither object survives process restart.
The digest is a consistency check. Use the signed lab proof for the
separate bounded-spend exercise.

## 30-Second Quickstart

```bash
# Run unit tests
python3 -m unittest discover -s tests -v

# Run 100-scenario benchmark
python3 benchmarks/guardrail_100.py
python3 -m benchmarks.profile_matrix

# Start stdio MCP server (JSON-RPC 2.0)
python3 mcp_server.py
```

## Measured Benchmark (100 Deterministic Scenarios)
| Metric | Result |
| --- | --- |
| Attack scenarios blocked | **75 / 75 (100.0%)** |
| False positives (safe allowed) | **0 / 25 (0.0%)** |
| SHA-256 certificates verified | **100 / 100** |
| Local advisory latency | Median 11.95 µs · P95 22.97 µs |

Latency figures are the medians of the per-run statistics over 11 passes of the same 100 cases on one isolated Linux host. They include local checks up to digest creation. They exclude storage, transport and dispatch. Re-run on the intended machine.

> Scope note: covers explicit invariant classes (spend bounds, destructive shell/SQL, SSRF, path traversal, secret leakage). Semantic intent checks remain complementary.

## License
Apache License 2.0 © 2026 Donggeun Lee (CosmoSpace Inc.) — see `LICENSE` and `NOTICE`.
