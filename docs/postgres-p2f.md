# P2-F · Rust execution and paged PostgreSQL storage

**Experimental, opt-in, isolated deployments only.** The merge requirement is
at least 100× the pinned P2-D throughput with P95 at most 5 ms for 100
concurrent callers. Both individual rounds and the pooled run must pass.
Check the [latest PR results](https://github.com/cosmooslee/nomos-guardrail-mcp/pull/1).
The original MCP server remains advisory. This prototype exposes a trusted
worker API and a simulated provider. No external dispatch occurs.

## What changed

The [Rust engine](../native/README.md) owns the sealed catalog index, bounded
request validation, deterministic lock order, integer charge calculation and
execution protocol. The Python adapter validates the plan independently,
signs and verifies exact envelopes with separate Ed25519 keys, and supplies
confirmed PostgreSQL acknowledgements to Rust. Rust stops on an unexpected
acknowledgement. No engine lock arbitrates capacity across processes.

A frame groups 1–128 fresh orders from up to 64 ledgers within the same
[P2-D](postgres-p2d.md) allocation root and spending database. The worker
authenticates the signed allocation slots and recomputes the sealed catalog
digests. A scope binds the installation, root, roles, TTL, ledger IDs and
catalog digests. Only revision 1 with immutable routing is supported. A refill
can raise a ceiling but cannot reorder the catalog.

- The catalog assigns ordinals in bytewise order. Each page holds up to 128
  prices and a 128-bit consumed mask. A uniform page stores one price and its
  precise length. Mixed pages store the ordered prices. The database
  recomputes price totals and verifies membership, unique positions, page
  bounds, freshness, budget and prior consumption before committing.
- An order ID is unique inside its ledger. An operation ID is a random
  30-hex-character frame ID followed by the two-hex-digit signed position.
  Receipts bind the entire claim including scope, exact positions, issue
  time, mode, issuer signature and provider outcome. A permanent refusal
  releases the hold and permanently consumes the business keys.
- Claims, provider tickets and settlements are separate append-only records.
  The signed plan and sealed catalogs reconstruct each order without copying
  full terms to every event. The new tables replace the per-order P2-E event
  representation only for newly bound books. Use the native audit reader.
- A group is all-or-nothing per phase, including a refusal. One invalid or
  unaffordable order rejects the group. Separate unrelated trust domains and
  groups needing independent outcomes. This tradeoff can increase denials
  under mixed traffic. The throughput workload uses eligible, unique orders.

## Two commit modes

| Mode | Commit sequence | Applicable effects |
| --- | --- | --- |
| Staged (default) | Reserve and claim together, issue a durable ticket, then settle in a third commit | Exercises lost acknowledgements between steps and recovery from a durable provider |
| Atomic | Check and consume the orders, insert claim, signed ticket and settlement, update all balances in a single synchronous transaction | Only a transactional simulator whose entire effect is in this same database |

The atomic mode cannot cover an external API call or a truck actually leaving.
A real provider needs persistent idempotency, signed lookup and a permanent
refusal protocol, plus separate testing. Both modes use PostgreSQL synchronous
replication. Each write checks the current streaming sender, synchronous
commit, fsync, full page writes and writer role. A warning during a cancelled
synchronous wait leaves an uncertain outcome. Reconciliation forces a new
synchronous WAL write before reusing evidence. Prior primaries must be fenced
before promotion. Two writable copies, malicious database owners and loss of
both storage replicas are outside this model.

## Build and provision

Use Linux with Rust 1.88 or compatible, Python 3.12, PostgreSQL 16 binaries
on PATH and the dependencies in `requirements-pg.txt`. Build the native library
before running the PostgreSQL suite. Keep the library and key paths under
trusted operator control.

```sh
cargo build --manifest-path native/Cargo.toml --offline --locked --release
cargo test --manifest-path native/Cargo.toml --offline --locked
python -W error -m pgtests.run
python -W error -m benchmarks.pg_native_fault
```

Use a disposable `NOMOS_TEST_DSN` for the integration tests. The fault drill
creates and destroys its own loopback PostgreSQL pairs. Run as a non-root user.
The single-node tests disable the synchronous requirement on their own temporary
ledgers. The benchmarks and failure drills require a synchronous replica.

Follow the [P2-D operator steps](postgres-p2d.md#isolated-setup) to create
new, unused escrow ledgers on one spending pair. Use distinct keys for the
allocator, issuer and simulated provider. Keep credentials away from clients.
Provide authenticated principals to the service. The database trusts the
worker for signature verification and the lab uses database owners. Production
role design and key custody need separate review.

```python
from contextlib import closing
from nomos_v2.native import FrameEngine, FrameQueue

# shards are open EscrowLedger instances. Install once as the administrator
# while legacy writers are stopped. Never change a bound group of books.
FrameEngine.install(shards)

async def serve_one_group(shards, issuer, provider, requests):
    import asyncio
    with closing(FrameEngine(shards, issuer, provider)) as engine:
        queue = FrameQueue(engine)
        try:
            return await asyncio.gather(*(queue.execute(*req) for req in requests))
        finally:
            await queue.close()
```

Each request is a tuple of ledger ID, authenticated principal and order ID.
Production-style callers share one queue per event loop. The default backlog is
2,048 requests. Cancellation before handoff removes the pending work. After
handoff check the original IDs. Stop admission and drain the queue before
closing the engine and its borrowed ledger connections.

The installer validates the compiled catalog before binding. Books with any
legacy execution history or balances cannot be converted. A database trigger
blocks stale legacy writers. For rollback, stop new admissions and retain the
new reader, old allocations, keys, frames and used bits. Do not delete bindings,
reuse an order in a fresh budget, or move unresolved holds into another ledger.

## Recovery

1. Restore one fenced primary and a synchronous standby. Reopen the same
   group of ledgers and keys. Call `engine.audit()` to reconstruct current
   order identities, verify both signatures, and compare every page and
   balance with the reconstructed history.
2. Resolve a missing response by the original business key. The first 30
   characters of its operation ID identify the frame. Use
   `engine.reconcile(fid)` to settle a confirmed receipt exactly once.
3. If no receipt exists, the claim remains funded. Only the authorized
   simulator operator may call `engine.refuse_if_absent(fid)` to compete for
   a permanent refusal. A concurrent ticket wins if it was recorded first.
   A timeout alone cannot establish either outcome.

## Reproducible comparison

The driver verifies the exact P2-D package tree before loading any baseline
code. It creates fresh databases on the same two disposable synchronous pairs
for each trial to keep the native triggers off the old engine. Both use the
same keys, order terms, budget, host, concurrency and full-page durability.
One event loop starts 100 requests per closed-loop wave. The clock starts
before scheduling and ends after caller notification of the last settlement.
It includes the first wave, queue waits, signing, execution and durable writes.
Provisioning and independent post-run audits occur outside both clocks.
P95 uses nearest rank on raw nanoseconds. The throughput comparison uses
integer elapsed times for equal counts. The workload order reverses in round two.

```bash
set -o pipefail
base=$(mktemp -d)
git archive 2cd7dd8d512bcd9d95adba85255f2258fe723a4f nomos_v2 | tar -x -C "$base"
python -W error -m benchmarks.pg_native_compare --baseline "$base" --nodes 4 --waves 100 --rounds 2
python -W error -m benchmarks.pg_native_compare --baseline "$base" --nodes 4 --waves 100 --rounds 2 --atomic
```

Each command exits nonzero if either requirement fails. The same-repository
PR uses 20 waves per round. A push marked `[native-long]` uses 100 waves per
round. Both exercise x86-64 with 1 and 4 ledgers, Arm64 with 4, and both
commit modes. These are virtual machines with loopback replication and
simulated orders. Runs are fixed request counts, not an hours-long soak.

## Development measurements

[Revision a40e064](https://github.com/cosmooslee/nomos-guardrail-mcp/commit/a40e06472e2cfc441e34e19cedd40149d2d5a0e8)
introduced the Rust execution state machine. The following results precede
the price compression and callback reuse changes. P95 is in milliseconds.
Each round column shows speedup and P95. VM performance varies across runs.
The single-ledger staged aggregate passed both cutoffs but missed the latency
bound in round two. The atomic runs passed the extended tests here and missed
the short tests. A passing row alone cannot justify a merge.

| Mode | Runner × ledgers | Orders per engine | P2-D /s | P2-F /s | Pooled speedup | Pooled P95 | Round 1 | Round 2 | Result |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Staged | [x86-64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51367985235/job/158705118594) | 20,000 | 352.21 | 29461.53 | 83.65× | 3.66 | 82.85× / 3.68 | 84.42× / 3.64 | Miss |
| Staged | [Arm64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51367985235/job/158705118702) | 20,000 | 248.28 | 22009.77 | 88.65× | 4.72 | 91.65× / 4.81 | 85.61× / 4.69 | Miss |
| Staged | [x86-64 × 1](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51367985235/job/158705118281) | 20,000 | 143.74 | 23359.50 | 162.51× | 4.95 | 191.60× / 4.84 | 134.46× / 5.95 | Miss |
| Atomic | [x86-64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51367985235/job/158705117883) | 20,000 | 368.13 | 45290.48 | 123.03× | 2.30 | 122.99× / 2.34 | 123.07× / 2.24 | Pass |
| Atomic | [Arm64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51367985235/job/158705118447) | 20,000 | 237.56 | 32283.98 | 135.90× | 3.22 | 141.12× / 3.12 | 130.75× / 3.26 | Pass |
| Atomic | [x86-64 × 1](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51367985235/job/158705118457) | 20,000 | 146.15 | 43166.75 | 295.36× | 2.39 | 347.70× / 2.40 | 243.90× / 2.38 | Pass |
| Staged | [x86-64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51368002504/job/158705181141) | 4,000 | 407.74 | 26471.55 | 64.92× | 4.11 | 71.79× / 4.11 | 59.27× / 4.02 | Miss |
| Staged | [Arm64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51368002504/job/158705181487) | 4,000 | 221.77 | 10376.29 | 46.79× | 11.31 | 84.14× / 6.97 | 31.78× / 50.97 | Miss |
| Staged | [x86-64 × 1](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51368002504/job/158705180955) | 4,000 | 205.93 | 22094.16 | 107.29× | 6.77 | 101.81× / 6.77 | 113.27× / 5.46 | Miss |
| Atomic | [x86-64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51368002504/job/158705180757) | 4,000 | 416.04 | 14525.35 | 34.91× | 6.37 | 89.65× / 6.37 | 21.64× / 5.29 | Miss |
| Atomic | [Arm64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51368002504/job/158705181537) | 4,000 | 254.43 | 17009.66 | 66.85× | 7.62 | 119.48× / 4.11 | 46.22× / 7.74 | Miss |
| Atomic | [x86-64 × 1](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51368002504/job/158705181352) | 4,000 | 142.27 | 9266.60 | 65.13× | 9.21 | 213.92× / 7.03 | 38.52× / 9.21 | Miss |

The [concurrent recovery drill](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51367985235)
also exercises a disconnected allocator, four workers contending for the
same 100 orders, six standby outages including two interrupted synchronous
waits and three promotions. The audit expects 204 successful orders and
four permanent refusals with exactly 30,306 KRW committed and zero held.
The separate seeded reference model compares three ledger balances and
individual state histories against an independent Python calculation.
