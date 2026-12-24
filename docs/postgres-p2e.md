# P2-E · Grouped execution and signed settlement

**Developer preview. Keep the PR in draft until full settlement throughput reaches
100× the pinned P2-D implementation.** The [comparison](#experiment-record)
includes admission, acquiring execution rights, issuing a durable simulated
provider receipt, settling the balance and notifying the caller. Only completed
orders count. The benchmark also reports the earlier 2,000 orders/s and 5 ms
P95 objective separately.

The [P2-D allocation and fencing assumptions](postgres-p2d.md) still apply.
The allocator stays off the execution path. Each spending ledger has its own
balance and sealed catalog. The test provider stores tickets in PostgreSQL.
Real dispatch requires a provider with durable idempotency, lookup and a
permanent refusal mechanism. This lab cannot establish exactly-once effects
at a carrier or survive two unfenced writable copies of a database.

## Isolated upgrade

Use disposable PostgreSQL 16 databases with a single writable primary and
priority synchronous standby per pair. Install the dependencies from
`requirements-pg.txt`. Run as a non-root user. For new ledgers follow the
[P2-D provisioning steps](postgres-p2d.md#isolated-setup). To update a P2-D
test spending database, stop writers, retain a recoverable backup and point
`NOMOS_PG_DSN` at its primary. Run as the schema owner.

```sh
python -m nomos_v2.pggateway install --require-sync
```

The installer adds `nomos_pg.receipt_sets` and the group functions. It retains
scalar tickets, order IDs, allocations and audit events. Put the new readers
and recovery workers in place before enabling group writers. Old readers
cannot validate a `batch1:` receipt. To disable new groups, drain the queues,
return to scalar execution with the updated reader, and retain all signed sets
with their tickets. Do not downgrade the reader, discard evidence, or mint a
new budget to clear unresolved work.

The lab uses database owners. Applications must isolate operator, worker and
gateway credentials. The Python worker verifies Ed25519 signatures. The SQL
functions trust that worker, recheck database state and are revoked from PUBLIC.
Keep database credentials, keys and SQL execution away from untrusted clients.
Readers that lock evidence need the corresponding row-lock privileges.

## Worker contract

A trusted worker accepts 1–128 distinct operation IDs from one ledger. The
worker CLI requires synchronous replication for both group commands. After
reserving two orders on one P2-D spending ledger, run the first command to
execute. Use the second command to inspect and settle durable receipts again
without calling the provider.

```bash
opts=(--escrow --ledger-id "$LEDGER_ID" --issuer-public issuer.pub --provider-key provider.pem)
python -m nomos_v2.pgworker run-many "$OP1" "$OP2" "${opts[@]}"
python -m nomos_v2.pgworker reconcile-many "$OP1" "$OP2" "${opts[@]}"
```

For an async service, use one `ExecutionQueue(worker)` from
`nomos_v2.execution` per ledger and event loop. Each trusted caller awaits
`queue.execute(operation_id)`. The queue drains ready IDs immediately, limits
outstanding work to 2,048 by default, and rejects duplicates already pending
or in flight. Await `queue.close()` before closing the ledger. Once the worker
takes a group, cancellation does not stop its database work. Check the original
order and operation IDs after any lost response.

| Durable step | Checks and recovery |
| --- | --- |
| Reservation | A signed manifest covers proposals. Only accepted rows hold money. An unclaimed reservation can expire or be revoked. |
| Claim | Recheck the issuer, membership, live catalog, revision, time window and state for every ID. One ineligible ID rolls back the entire group. A local worker can reuse the last confirmed manifest after verifying its signature and matching all database rows. Other workers read the durable manifests. |
| Provider | Each order keeps a unique ticket and exact typed envelope. One domain-separated signature binds the ledger, successful result and complete ordered member list. Insert the proof and tickets atomically. On a conflict, read and authenticate prior results, including permanent refusals. |
| Settlement | Verify the exact evidence, lock it, transition pending rows and update held and committed amounts in one transaction. A later reconciliation charges nothing for an already settled ID. |

Each row keeps its own event history. The stages commit separately. A crash
can leave `CLAIMED` or `UNKNOWN` with the full amount held. A failed synchronous
commit acknowledgement never authorizes the next stage. Fence a failed primary
before promotion and restore synchronous replication before resuming work.
Use `reconcile-many` only for IDs with conclusive receipts. A missing receipt
prevents settlement of that group. The simulator's operator-only
`refuse-if-absent` arbitrates a permanent refusal against a late delivery.
A missing lookup, elapsed time or a cancelled coroutine cannot release funds.

## Reproduce

Use a checkout with the P2-D commit available and PostgreSQL 16 binaries on
PATH. The drills create and destroy their own loopback clusters. The integration
suite separately requires `NOMOS_TEST_DSN` pointing to a disposable database.

```bash
python -W error -m pgtests.run
python -W error -m benchmarks.pg_batch_fault
base=$(mktemp -d)
git archive 2cd7dd8d512bcd9d95adba85255f2258fe723a4f nomos_v2 | tar -x -C "$base"
python -W error -m benchmarks.pg_execution_compare --baseline "$base" \
    --waves 20 --rounds 2 --nodes 4 --require-100x
```

A missed threshold exits nonzero after printing both rounds and the aggregate.
Repeat with `--nodes 1` for a single ledger. Use `--waves 100` for the
longer four-ledger run. The same-repository feature PR runs the 20-wave matrix
on x86-64 with four ledgers, Arm64 with four, and x86-64 with one. The check
reports the result. Branch protection remains a repository setting.

The driver verifies the baseline package against its pinned Git tree before
loading it. It uses one event loop, 100 concurrent calls per wave, a 16-thread
worker pool, a separate allocator pair and a shared spending pair. Both engines
use the same host, keys, catalog terms, durability settings and number of
orders. Trials use fresh ledgers and alternate the order of the two engines.
Timing begins before scheduling the first wave. It includes all waves and ends
after the final settlement response. Provisioning and independent audits run
outside the timing window. Each audit checks order identity, transitions,
ticket coverage, signed membership, allocation, balances and sample scalar
reconciliation. The gate uses integer elapsed times and requires both rounds
and their aggregate to pass. Latencies pool raw observations.

## Experiment record

[Engine revision 112e4d1](https://github.com/cosmooslee/nomos-guardrail-mcp/commit/112e4d1583e88b220867bc747ea92f0c7b3a7de3)
against [P2-D](https://github.com/cosmooslee/nomos-guardrail-mcp/commit/2cd7dd8d512bcd9d95adba85255f2258fe723a4f)
on isolated GitHub runners. Each row pools two 20-wave trials per engine
(4,000 completed orders per engine). Times are milliseconds. Last reservation
is the mean time from the wave start until every reservation has returned.
The 100× deadline is the baseline mean wave time divided by 100.

| CPU × ledgers | P2-D /s | P2-E /s | Speedup | P2-E P95 | 100× deadline | Last reservation | P2-E mean wave |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [x86-64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51361531268/job/158682794923) | 406.85 | 7407.91 | 18.21 | 19.62 | 2.46 | 4.84 | 13.50 |
| [Arm64 × 4](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51361531268/job/158682794936) | 211.86 | 4808.38 | 22.70 | 25.69 | 4.72 | 6.41 | 20.80 |
| [x86-64 × 1](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51361531268/job/158682795328) | 160.56 | 3784.67 | 23.57 | 76.16 | 6.23 | 4.65 | 26.42 |

All three trials missed the throughput threshold. In both four-ledger trials,
even the last reservation arrived after the target mean completion time.
The stages overlap across ledgers, so subtracting stage percentiles would
misstate the cost. One 100-order wave reduced worker write transactions
from 300 to 12 with four ledgers, or to 3 with one. That count excludes
reservation transactions, reads and physical WAL flushes. It does not measure
completed orders per second.

The [fault drill](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51361531268/job/158682795094)
at this revision promoted three standbys, blocked three operations while
replication was down and raced four pools on the same 100 orders. Exactly
one pool won. Recovery settled 100 stored receipts and permanently refused
four unresolved claims. The final audit counted 208 operations, 625 events,
204 successful tickets, 30,306 KRW committed out of 30,306 and zero held.
The expanded drill also cuts replication before claiming the latest signed
manifest and before direct settlement of a newly issued group.

A separate [partition and budget test](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51361531268/job/158682794864)
exercised 4,200 requests including 800 wrong-site requests, a promotion and
20 waves of allocator isolation. The audit counted 100 receipts and 49,610 KRW
committed out of 49,610. These are controlled virtual machines. Neither
host separation, arbitrary network conditions nor physical power loss was tested.

A marked `[execution-compare]` push runs the 100-wave version of the matrix.
An initial local extended run stopped on a P2-D policy lock timeout during
scalar claim. No incomplete run contributes to the speedup calculation.
See [PR #1](https://github.com/cosmooslee/nomos-guardrail-mcp/pull/1) for the
latest paired results and the merge decision.
