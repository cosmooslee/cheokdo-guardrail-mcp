# P2-D · Distributed budget allocation

This opt-in preview lets independent dispatch services reserve against local
allowances while their allocation service is unreachable. It uses the
[P2-C replication and execution model](postgres-p2c.md) with real PostgreSQL 16
and a simulated carrier. The original MCP server and default ledger remain unchanged.

[Measurements and test evidence](#experiment-record)

## Budget and ownership

A trusted operator gives each real budget one stable root ID on one pinned
coordinator database. Use integer KRW. At provisioning, each order has exactly
one spending node. The root seals a digest of each node's order IDs, principals,
carriers and prices. The mapping is implicit for distinct principals. Supply a
complete `routes` object keyed by order ID if a principal spans nodes.
Every node has a separate policy row and operation history. A wrong destination
cannot admit the order, even if it has spare money and serves the same principal.

For each node i, let C be the cumulative ceiling issued at the root, L the latest
ceiling installed locally, H the amount held and S the amount settled.

- The root serializes provisioning, site binding and top-ups. The sum of C across
  all nodes is at most the original budget.
- Each node enforces H + S ≤ L ≤ C. Summing over nodes bounds the total obligation
  even if a grant is lost. A refused or expired reservation releases only local
  capacity. A claim or uncertain execution stays funded until a signed outcome.
- The root commits a unique destination before local activation. A top-up debits
  the unallocated amount before a signed message can leave the coordinator.
  It binds the root, node, ledger, receiving database, principal, catalog, sequence
  and cumulative limit. The Ed25519 allocation key is separate from issuer and
  provider keys. A repeated request ID must have the same node and amount.
  Retrying an uncertain top-up forces a fresh WAL write before returning it.
- Applying a newer signed ceiling takes the local policy lock. Old or repeated
  messages cannot increase credit again. An offline, missing or delayed node
  keeps its allocation. There is no timeout reclamation, live order reassignment
  or automatic redistribution. Unused funds can remain stranded.
- Reservations, claims and settlements need only the spending database. Normal
  admissions do zero allocation-service work. Each local ledger still serializes
  updates to its balance. Batch signatures, the SQL catalog check, both unique
  indexes, the event log and the synchronous commit guard remain active.
  Time-prefixed operation IDs with random suffixes group index writes by time.
  IDs do not authorize execution or decide order ownership.

## Isolated setup

Use the PostgreSQL 16 binaries on PATH and install `requirements-pg.txt` in a
virtual environment. Run the disposable tests as a non-root user. They create
their own loopback clusters. Never point crash drills at a live service.

```sh
python -W error -m benchmarks.pg_escrow_cli
python -W error -m benchmarks.pg_escrow_fault
python -W error -m benchmarks.pg_escrow_stress
python -W error -m benchmarks.pg_escrow_execution
python -W error -m benchmarks.pg_escrow_lab --seconds 120 --period-ms 40 --compare
python -W error -m benchmarks.pg_escrow_lab --seconds 180 --period-ms 50 --wal-dsync --strict-slo
```

For manual staging, provision a writable primary with one priority synchronous
standby for the allocator and for each spending database. Pin each DSN to
its own physical pair with verified transport and a writable target. Use
`NOMOS_ROOT_DSN` only in the trusted administration environment. Provide
`NOMOS_PG_DSN` for the local target. Keep credentials out of arguments and logs.
The lab uses database owners. Production role provisioning remains separate.
The service needs replication status visibility and access to the database
identity from `pg_control_system()`.

Example policy with one principal and two nodes in `plan.json`

```json
{
  "budget": 10000, "ttl": 600,
  "plan": {"A": ["dispatcher", 3000], "B": ["dispatcher", 4000]},
  "orders": {
    "first": {"principal": "dispatcher", "carrier": "demo", "amount": 3100},
    "second": {"principal": "dispatcher", "carrier": "demo", "amount": 4000}
  },
  "routes": {"first": "A", "second": "B"}
}
```

Use three separate key pairs as in the [end-to-end CLI test](../benchmarks/pg_escrow_cli.py).
Keep private PEM files readable only by their owners. Initialize the root once.
Save the printed site identifier in trusted configuration outside the database.
Never regenerate that pin or change the budget ID as an outage workaround.

```sh
python -m nomos_v2.escrow_admin initialize
```

For the following Bash example, set ROOT_SITE to the recorded pin. Prepare
`A.json` and `B.json` as the respective subsets of the orders object, without
the enclosing orders key. Point NOMOS_PG_DSN at the chosen destination for
each attach. Save its returned ledger ID. The example shows node A.

```bash
root=(--root-site "$ROOT_SITE" --root-id demo-1 --authority-key authority.pem)
python -m nomos_v2.escrow_admin provision "${root[@]}" --policy plan.json \
  --issuer-public issuer.pub --provider-public provider.pub
python -m nomos_v2.escrow_admin attach "${root[@]}" --node A --orders A.json
python -m nomos_v2.escrow_admin grant "${root[@]}" --node A \
  --request-id refill-1 --amount 100 > grant.json
python -m nomos_v2.escrow_admin inspect "${root[@]}"
```

Deliver the signed file to the destination. With LEDGER_ID set to A's saved ID,
apply the ceiling locally. Only the local DSN is required here. The gateway and
worker run as separate trusted processes with different keys.

```sh
python -m nomos_v2.escrow_admin apply --ledger-id "$LEDGER_ID" --token grant.json
python -m nomos_v2.pggateway inspect --escrow --ledger-id "$LEDGER_ID"
python -m nomos_v2.pggateway serve --escrow --ledger-id "$LEDGER_ID" \
  --principal dispatcher --signing-key issuer.pem
python -m nomos_v2.pgworker run "$OPERATION_ID" --escrow --ledger-id "$LEDGER_ID" \
  --issuer-public issuer.pub --provider-key provider.pem
```

Use the ID returned by the reservation as OPERATION_ID. After an uncertain worker
outcome use `reconcile` and the original ID. A missing receipt alone cannot
release funds. The operator-only `refuse-if-absent` records a permanent refusal
at the simulated provider if no winner exists. Never expose administration,
database access or signing keys to untrusted MCP callers.

## Fault boundaries

The CLI requires synchronous replication. The Python-only `require_sync=False`
option is for standalone fixtures. A synchronous allocation refuses a weaker
client. Losing the local standby disables new approvals. An in-flight write
can block or return an uncertain outcome. Never treat timeout as rollback.
The root's available balance excludes all issued credit, including undelivered
messages. Check each local ledger for actual held and committed totals.

A database site binds a random installation ID, PostgreSQL system ID and
database OID. Pool reconnects check this identity. A physical clone can share
all three. The operator must fence old writers before promotion, maintain one
live timeline, keep the original site pin and never bootstrap a second root
for the same money. An outdated physical restore, two writable primaries,
a compromised database owner or signing key, or a newly invented order ID for
the same business are outside the model. No automatic failover controller is
included. An isolated node cannot observe emergency revocation at the root.

Actual delivery requires a provider that durably deduplicates the business
key and supports authoritative lookup. A ticket in this lab is a separate
database transaction. It does not demonstrate exactly-once external effects.

## Experiment record

Tests on 2026-12-23 used synthetic orders on a single Linux VM per job.
The independent topology has a coordinator pair and four separate spending
pairs, ten PostgreSQL instances in total. The shared topology
places the four spending ledgers on one pair plus a separate coordinator pair.
Neither arrangement demonstrates physical server separation.

Each wave schedules 100 calls from four processes, 25 concurrent coroutines
each, every 40 or 50 ms. Each process groups calls in the same event loop tick.
The timer starts at the common scheduled deadline and includes late starts,
queueing, signing, catalog checks, local WAL flush, synchronous standby flush
and the reservation response. No warm-up samples are removed. Throughput
includes final backlog. Provisioning, pool creation, MCP transport, worker
execution, settlement and the post-run promotion audit are outside the timer.
These are reservation rates with prefunded balances and a known catalog.

The goal requires at least 2,000 completed reservations/s and nearest-rank
p95 at most 5 ms. The stricter check also requires each node and minute to
meet 5 ms. Even a strict pass can have individual late waves. Inspect the
per-wave misses. Use `--strict-slo` to fail the process on a strict miss after
auditing. The workflow reports timing misses as warnings so correctness and
timing can be evaluated separately.

### Recovery and execution

Both [branch](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262083873/job/158346350603)
and [PR](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262092944/job/158346378143)
jobs on e9e2e34 checked the following scenarios. Each row describes one run.

| Injection | Observed outcome |
| --- | --- |
| Two destination databases compete for one grant | Exactly one spending ledger installed. Both attempts to recreate the allocator at the wrong site were refused. |
| Standby stopped between guard and WAL confirmation | New approval was blocked. Cancelling the synchronous wait returned an uncertain result. The original reservation IDs and a single 100 KRW grant were recovered on retry. |
| Close the allocator TCP relay, leave the allocator running | Top-up failed over that route. Nodes A and B used only 3,000 and 4,000 of the 10,000 KRW root budget. They approved 70 of 100 orders and denied 30. An undelivered 500 KRW grant stayed debited. |
| Crash A after receipt, before settlement, then crash the allocator | The controller stopped and fenced each old writer, promoted its standby and restored synchronous protection. The recorded receipt survived. Reconciliation twice charged it once. The same top-up retried at the new allocator returned the same token. |
| Complete the original 100 orders | Four workers raced on each of the remaining 99 orders. There were 297 losing claims, plus a separate denial on the recovered order. Every order had exactly one reservation, claim, settlement and ticket. Total committed 10,000, held 0, available 0. |
| Variable prices and a single principal, seed 20704 | 42 waves, 4,200 attempts, 800 sent to the wrong node, 16 grants, 20 waves of simulated grant delivery loss, reordered and duplicate messages, one real writer promotion. The independent audit compared balances, IDs and receipt sets after every wave and at both settlement points. Exactly 100 tickets, 49,610 KRW committed of 49,610. |
| Operator CLI through MCP to the worker | Initial insufficient-funds denial, stable grant retry, two applications, identical reservation retry, single successful worker execution and reconciliation. The repeat execution was denied. |

On these small fixtures, stopping, fencing, promoting and replacing the standby
took 476–1,030 ms for A and 475–1,229 ms for the allocator. These are controlled
recovery measurements. They exclude failure detection and give no latency
guarantee during an outage.

The [branch](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262942412/job/158349134273)
and [PR](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262948652/job/158349155510)
jobs at c8fcf61 also interrupted 100 live admissions on one hot escrow node
while the allocation link was closed. All four signed groups waited inside
PostgreSQL at the cut. The same application pools reconnected to the promoted
writer. All 100 business keys were retried in 1.111 and 1.154 seconds from
injection. Four earlier acknowledgments retained their IDs and states.
There were 188 competing claims, 141 duplicate denials, one permanent refusal,
50 committed tickets and exactly 5,000 KRW committed with zero holds.

Additional checks on e9e2e34 covered [38 dispatch tests](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262083873/job/158346349774),
[50 PostgreSQL tests](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262083873/job/158346349808),
[the original four-container exercise](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262083873/job/158346349741)
and [three interrupted P2-C workloads](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262083873/job/158346349390).

### Timed reservations

All latency columns are in milliseconds. A late wave has its own p95 above 5 ms.
The P2-C control logs use a 10 ms late-wave counter, so those cells are omitted.
Each letter groups two sequential tests on the same VM, control first.
Different jobs can have different CPU scheduling and storage performance.

- Initial runs used e541b36 for 180 seconds. A durability test on
  that revision failed to explicitly request weakened durability after the
  default changed. It was corrected in a4c6bb1 and the fault drill reran.
- Paired runs used a4c6bb1 for 120 seconds per topology, including the
  locality-aware operation IDs for P2-D.
- The Linux dsync profile on e9e2e34 used 180 seconds with
  `wal_sync_method=open_datasync` on spending pairs. The primary and standby
  still require durable writes. Inspect WAL write time for this method since
  a separate flush call is no longer necessary. The default remains unchanged.
- The da4b3e2 runs repeated dsync. The pinned profile places each application
  process on one logical CPU. Independent spending pairs inherit the same CPU
  mask as their respective clients. A shared pair remains free to use all CPUs.
  The repeat profile leaves scheduling unchanged and uses the shared pair.
  These jobs ran on separate VMs, so the results do not isolate the effect of
  affinity, processor architecture or WAL method.

| Code / spending topology | Calls/s | Orders | p50 | p95 | p99 | Worst minute p95 | Worst node p95 | Late waves / total | Strict |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| [initial · x86 · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51260469829/job/158341100705) | 2,000 | 360,000 | 4.690 | 19.603 | 329.565 | 27.817 | 19.798 | 2165 / 3600 | miss |
| [initial · x86 · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51260469829/job/158341100702) | 2,500 | 450,000 | 3.837 | 77.283 | 475.662 | 202.961 | 84.839 | 1495 / 4500 | miss |
| [initial · x86 · shared](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51260469829/job/158341100910) | 2,500 | 450,000 | 4.542 | 5.585 | 7.976 | 5.638 | 5.603 | 2502 / 4500 | miss |
| [pair A · x86 · P2-C](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51261312367/job/158343875359) | 2,000 | 240,000 | 3.717 | 4.685 | 5.387 | 4.805 | 4.700 | — | — |
| [pair A · x86 · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51261312367/job/158343875359) | 2,000 | 240,000 | 2.891 | 14.467 | 16.119 | 15.146 | 14.587 | 962 / 2400 | miss |
| [pair B · x86 · P2-C](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51261312367/job/158343875411) | 2,500 | 300,000 | 4.763 | 73.368 | 495.364 | 80.730 | 76.196 | — | — |
| [pair B · x86 · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51261312367/job/158343875411) | 2,500 | 300,000 | 4.060 | 28.999 | 498.078 | 75.745 | 29.439 | 1397 / 3000 | miss |
| [pair C · x86 · P2-C](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51261312367/job/158343875410) | 2,500 | 300,000 | 4.441 | 26.006 | 213.576 | 26.716 | 29.252 | — | — |
| [pair C · x86 · shared](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51261312367/job/158343875410) | 2,500 | 300,000 | 3.800 | 18.085 | 391.216 | 32.995 | 18.431 | 212 / 3000 | miss |
| [dsync · x86 · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262083873/job/158346349608) | 2,000 | 360,000 | 3.344 | 13.960 | 15.809 | 15.444 | 14.007 | 989 / 3600 | miss |
| [dsync · Arm · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262083873/job/158346349734) | 2,500 | 450,000 | 3.263 | 14.902 | 234.526 | 18.308 | 15.324 | 1265 / 4500 | miss |
| [dsync · x86 · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262083873/job/158346349785) | 2,500 | 450,000 | 4.182 | 124.009 | 570.619 | 296.515 | 128.494 | 1902 / 4500 | miss |
| [dsync · x86 · shared](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262083873/job/158346349832) | 2,500 | 450,000 | 2.909 | 3.642 | 4.329 | 3.712 | 3.654 | 36 / 4500 | pass |
| [pinned · x86 · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262802409/job/158348675420) | 2,000 | 360,000 | 4.430 | 38.585 | 482.209 | 101.643 | 41.737 | 1352 / 3600 | miss |
| [pinned · Arm · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262802409/job/158348675409) | 2,500 | 450,000 | 3.496 | 14.809 | 282.869 | 44.040 | 15.312 | 1324 / 4500 | miss |
| [repeat · Arm · shared](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262802409/job/158348675385) | 2,500 | 450,000 | 3.000 | 3.989 | 110.901 | 13.980 | 3.997 | 188 / 4500 | miss |
| [pinned · x86 · independent](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262802409/job/158348675329) | 2,500 | 450,000 | 3.177 | 16.103 | 18.143 | 17.792 | 16.196 | 1185 / 4500 | miss |
| [pinned · x86 · shared](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262802409/job/158348675283) | 2,500 | 450,000 | 4.507 | 5.511 | 6.620 | 5.515 | 5.536 | 2300 / 4500 | miss |
| [repeat · x86 · shared](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51262802409/job/158348675292) | 2,500 | 450,000 | 3.575 | 4.304 | 4.940 | 4.388 | 4.310 | 65 / 4500 | pass |

Across the 16 P2-D trials, each run matched its response IDs, business
keys, amounts, events and holds before and after the controlled promotion
of every database pair. That covers 6,420,000 reservations, excluding the
840,000 P2-C control calls. The controls were audited before shutdown. Trials
use different revisions and workloads. Counts are totals across runs, not
a claim of one continuous test or 6,420,000 completed dispatches.

Three of the 16 runs met both overall targets. Two passed the stricter
per-minute and per-node checks. Both were unpinned x86 runs with four local
ledgers on one synchronously replicated spending database and a separate
coordinator. Both sustained 2,500 reservations/s over 180 seconds.
Their worst minute p95 values were 3.712 and 4.388 ms. Their maximum single
latencies were 24.140 and 31.439 ms. The Arm repeat had an overall p95 of
3.989 ms but a first-minute p95 of 13.980 ms and a p99 of 110.901 ms.

None of the ten independent spending-pair runs met 5 ms overall. The paired
trials also show a regression at 2,000/s and improvements at 2,500/s.
Median latency fell in all three comparisons. Those outcomes include both
the changed ID layout and the allocation design. The tests establish that
the coordinator is off the reservation path. They do not establish a
universal speedup or a cause for each latency spike. Compare WAL timings,
standby feedback and host scheduling on isolated hardware before choosing
a deployment topology. Keep the original service in place pending further
qualification.

### Timing through settlement

These measurements use a separate closed-loop workload at da31f61. One
application process starts 100 simultaneous requests per wave on four local
ledgers sharing a dsync spending pair. A 16-thread executor drives the simulated
workers. The next wave begins only after all 100 finish. All 20 waves are
included. The timer includes signed reservation, claim, simulated provider
receipt and settlement. Every run verified 2,000 matching signed ticket records,
200,000 KRW settled, zero remaining holds and no duplicate IDs.

| Trial | Settlements/s | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| [Branch](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51263189909/job/158349914879) | 400.20 | 141.994 | 242.988 | 263.795 |
| [PR](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51263195499/job/158349931424) | 252.90 | 226.120 | 384.966 | 411.279 |
| Local workspace, PostgreSQL 16.2 | 257.91 | 213.708 | 378.553 | 422.383 |

Execution still needs separate durable transactions per order for the claim,
receipt and settlement. The complete simulated flow missed both targets.
The application and workload differ from the reservation test. Subtracting
their percentiles would not measure the cost of any individual stage.

### Reproducing the profiles

For the two strict passes use Linux x86, PostgreSQL 16 and the following
command with a disk-backed temporary directory. Repeat on the intended host.

```sh
python -W error -m benchmarks.pg_escrow_lab --shared-db --wal-dsync --seconds 180 --period-ms 40 --strict-slo
```

Omit `--shared-db` for independent pairs, use `--pin` for the CPU placement
trial or omit `--wal-dsync` for default WAL handling. Optional feature branch
push markers are `[escrow-load]`, `[escrow-compare]`, `[escrow-dsync]` and
`[escrow-pin]`. Choose one marker per performance run. Normal pushes and PR
checks run the failure, stress, CLI and simulated settlement checks without
starting the full performance matrix.
