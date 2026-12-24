# P2-G · Direct PostgreSQL execution

**Experimental, opt-in, isolated tests only.** The draft [PR and evidence](https://github.com/cosmooslee/nomos-guardrail-mcp/pull/1)
track current performance and failures. The default MCP server is unchanged.
All examples simulate the provider. No real truck is dispatched.

## Reproduce the live demo

On Linux, use an unprivileged account, Python 3.12, Rust 1.88 or later,
libsodium.so.23, libpq.so.5 and PostgreSQL 16 tools. Use a
disk-backed temporary directory with space for the disposable clusters.
Example for Ubuntu 24.04 with those tools installed, from the repository root.

```bash
export PATH="/usr/lib/postgresql/16/bin:$PATH"
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-pg.txt
cargo build --release --offline --locked --manifest-path native/Cargo.toml
.venv/bin/python -W error -m benchmarks.pg_direct_demo
```

The Korean demonstration isolates the allocator, races four workers for
the same 100 orders, interrupts synchronous commits and checks balances.
It then runs 10,000 orders on four ledgers, interrupts another 100 after
a durable receipt and before settlement, promotes the standby, restores
replication and reconciles twice. A failed invariant stops the program.
It requires no external DSN or provider credentials.

## Use the service

Use the [P2-F provisioning procedure](postgres-p2f.md) with fresh, sealed
books. Run `DirectEngine.install(shards)` through the trusted administrator
to install the revised functions. Installation takes a writer fence.
It does not convert books with legacy history or clear used keys.

```python
from contextlib import closing
from nomos_v2.direct import DirectEngine
from nomos_v2.native import FrameQueue

async def dispatch(shards, issuer, provider, authenticated_principal, job_id):
    # In a long-lived service, create the worker and queue once at startup.
    with closing(DirectEngine(shards, issuer, provider)) as engine:
        queue = FrameQueue(engine)
        try:
            return await queue.execute(shards[0].ledger_id, authenticated_principal, job_id)
        finally:
            await queue.close()
```

The trusted process needs a direct or session-pinned database connection,
permission to verify the site and streaming status, and two distinct
exportable Ed25519 private keys. Allocate one extra database slot per worker
beyond its control pool. Keep keys, connection parameters, library and client
identity outside untrusted model input. Create the worker after fork. A frame
has one outcome for up to 128 eligible orders in one allocation scope.
Group only compatible orders, since one bad member rejects the whole frame.
Four ledgers here share one spending primary and its standby.

## Durable boundaries

1. A single call from Python enters Rust. It resolves catalog membership,
   authorizes principals, sums integer prices and maps the sorted ledger
   plan back to input order. The direct session verifies its physical
   database identity, roles, policy revision, scope, sync requirement and
   set of books. Libsodium signs and verifies the P2-F wire format.
2. PostgreSQL locks balances in deterministic ledger order. It applies
   all page masks in one statement and checks the exact count and price
   **per ledger**. An offsetting price error on another book still fails.
   All changes roll back on an invalid position, replay or overdraft.
3. The default worker awaits the synchronous claim commit before making the
   provider proof. It records this proof and waits for confirmation before
   the third settlement commit. The transaction IDs are counted after
   timing. Atomic mode is a separate same-database simulator only.
4. A competing provider result is recovered through the independent Python
   verifier. A warning, lost socket or SQL failure following a confirmed
   hold never authorizes a retry. Stop the worker, reopen from sealed IDs
   and audit the original orders. A durable ticket can be reconciled
   without reissuing it. Preserve a hold without evidence until the provider
   records an irreversible refusal or a confirmed result. Never release a
   hold on timeout alone. A duplicate settlement makes an additional
   balance-neutral write before returning so the new synchronous commit
   also covers the winning transaction if it lost its replication ACK.

The Rust path uses named prepared statements, a pinned database session
and a generic query plan. It has no Python callbacks during ordinary
execution. The cold path still uses Python for provisioning, recovery and
audit. [Native ABI and dependencies](../native/README.md).

## Reproduce performance and safety checks

Set `P2D` to a separate checkout at
`2cd7dd8d512bcd9d95adba85255f2258fe723a4f`. The harness checks the package
tree before executing it. Run one benchmark at a time on a dedicated host.

```bash
.venv/bin/python -W error -m benchmarks.pg_native_fault --direct
.venv/bin/python -W error -m benchmarks.pg_native_compare --direct --baseline "$P2D" --nodes 4 --waves 100 --rounds 2
.venv/bin/python -W error -m benchmarks.pg_direct_soak --orders 1000000 --cycles 5 --strict-slo
```

The comparison uses the same Linux disk profile and fresh databases on
the same pairs for both implementations. It alternates order and includes
every wave from the first request, queue time, signing, simulated execution,
commit waits, settlement and caller delivery. Provisioning and the independent
audit are outside the timer. Both rounds and pooled observations must clear
100× the P2-D rate and P95 ≤ 5 ms at 100 concurrent callers. Never pool
different machines or modes to determine eligibility. The first four phase
durations are internal diagnostics. Their individual percentiles do not
add up to a caller percentile.

The disk profile checks 16 MiB zero-initialized WAL segments, open_datasync,
fsync, full-page writes, synchronous commit and replica roles. Logs include
cumulative WAL statistics, including setup, and the latest flush lag when
available. These counters alone cannot isolate a slow request. The runner
prefers a separate disk mount when available and reports the filesystem.
A 64 MiB segment trial increased recovery time in the local lab. Turning off
WAL zero initialization also increased observed dispatch latency.

The soak uses 20 bounded catalogs on the same pairs. Each cycle checks
ordinary traffic separately from the interrupted 100. It fences the former
writer before promotion, confirms timeline and WAL coverage, re-protects the
new primary, audits identities against the original responses and rechecks
all catalogs after the final promotion. In strict mode any cycle exceeding
the dispatch P95 limit fails even if the pooled result passes. The soak
does not compute a speedup. Report the separate outage and wall times too.
Branch markers `[native-long]` and `[direct-soak]` request the extended jobs.

## Scope of the evidence

All automated pairs run on loopback inside one machine per job. x86-64 and
Arm64 jobs are independent. A physical deployment needs independently
verified host placement, durable storage, authenticated transport, a
fencing controller and repeat tests across the actual network. The drill
covers controlled writer crashes and standby loss. Dual writers, simultaneous
loss of both copies and malicious database administrators remain outside
the model. A real provider needs its own durable idempotency keys, signed
status lookup and irreversible refusal semantics. A passing simulator
cannot establish those properties.
