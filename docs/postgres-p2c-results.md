# P2-C · Experiment record

Measured on 2026-12-23 with disposable PostgreSQL 16 clusters. See the [protocol and limitations](postgres-p2c.md). Each linked run has a single host for its application processes, primary and synchronous standby. No live carrier or customer data was involved.

## Scheduled load and full audits

Each wave schedules 100 calls. Latency percentiles are in milliseconds. The last column is in seconds. The count of late minutes includes any minute with p95 over 10 ms. Rebuild measures the post-load crash, promotion and creation of a new synchronous standby from a fresh copy. These results span revisions and runners, so differences cannot be attributed solely to tuning.

| Trial | Commit | Calls/s | Orders | p50 | p95 | p99 | Worst minute p95 | Calls >10 ms | Late minutes | Rebuild (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [15 min · standard](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51256628129/job/158328550146) | 0edb25c | 1,000 | 900,000 | 4.685 | 14.219 | 93.634 | 89.577 | 55,906 | 7/15 | 7.343 |
| [10 min · tuned](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51257311107/job/158330758068) | 9cc6fd9 | 1,000 | 600,000 | 4.471 | 5.545 | 10.122 | 8.866 | 6,183 | 0/10 | 4.537 |
| [10 min · tuned](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51257311107/job/158330757899) | 9cc6fd9 | 2,000 | 1,200,000 | 3.666 | 25.184 | 175.340 | 169.052 | 78,724 | 10/10 | 9.795 |
| [3 min · mid-run crash](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51258071873/job/158333254394) | a12c44a | 2,000 | 360,000 | 5.138 | 7.093 | 156.741 | 8.591 | 7,956 | 0/3 | 2.085 |

All 3,060,000 reservations in this table matched the order, returned ID, event and balance checks before and after the post-load promotion. These are funded holds. Competing executions were measured separately.

During the interrupted run, 4 processes retried 100 reservations after 32 failed group attempts. The controller confirmed synchronous replication after 1.453 s. The first retried groups on each process returned after 1.436, 1.443, 1.440, 1.438 s from injection. Retries and accumulated delay remain in the distributions. The slowest call took 1393.508 ms.

The two long tuned jobs ran on different hosts. The 1,000/s run met the target in all ten minutes. The 2,000/s run missed it in every minute, with a 2,408.963 ms maximum. The PostgreSQL counters show 2,323.555 ms across 24,188 WAL syncs and 18,809.778 ms across 48,371 syncs respectively. These cumulative counters include fixture setup. They suggest investigating storage latency on a controlled host. They do not isolate the cause of tail latency.

## Additional local checks

On a separate shared Linux workspace with PostgreSQL 16.2, an earlier P2-C build ran 900,000 requests over 15 minutes at 1,000/s with four processes and synchronous replication. The local audit matched 900,000 operations, 900,000 events and 90,000,000 KRW held. The p50, p95 and p99 were 8.000, 31.654 and 109.820 ms. All 15 one-minute windows missed the p95 target. Other development tests overlapped on this machine. This run did not repeat its audit on a promoted writer and is excluded from the table.

A separate randomized trial with eight clients checked the balance after each of 150 bursts of 100 proposals against 5,000 possible orders. After promotion, all 805 accepted IDs were still present. Eight competing attempts per ID produced 805 committed tickets and 5,635 denials. The ledger closed at 119,956 of 120,000 KRW committed, 44 available and no holds. These two local runs have no GitHub Actions log.

## Standby feedback sensitivity

[Paired trial](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51257890385/job/158332645425) at bdc84fe on a separate runner. Each condition used 2,000 calls/s scheduled for 60 seconds across four principals. A single admission process shared one queue. Four application processes used one queue each. The delay is per read from the standby on the test link. The control uses the same forwarding path.

| Added delay (ms) | App processes | Orders | p50 (ms) | p95 (ms) | p99 (ms) | Calls >10 ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 4 | 120,000 | 5.932 | 22.548 | 300.859 | 8,125 |
| 0 | 1 | 120,000 | 6.328 | 45.149 | 195.109 | 7,600 |
| 2 | 1 | 120,000 | 10.103 | 11.065 | 162.873 | 72,383 |
| 2 | 4 | 120,000 | 17.413 | 94.508 | 513.713 | 92,175 |

## Execution safety

At a12c44a, the [push](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51258071873/job/158333254105) and [pull request](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51258077765/job/158333274105) jobs each exercised three deterministic crashes, including cut points before execution, after provider receipt and before settlement. Counts below are per cycle. Each cycle interrupted 100 live calls and resubmitted the same IDs. The 188 competing attempts yielded 47 winning claims and 141 duplicate denials. The simulated sink finished with 50 committed tickets, one permanent refusal, 5,000 KRW charged, zero held and zero available. Recovery of all 100 replies took 1.134–1.363 s on those small fixtures. Both jobs also cancelled waits on explicit and autocommit transactions.

Short checks vary too. At a12c44a the two five-second synchronous trials returned p95 of 7.305 and 12.353 ms. At 9cc6fd9 the [branch](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51257311107/job/158330757894) and [PR](https://github.com/cosmooslee/nomos-guardrail-mcp/actions/runs/51257318841/job/158330782637) trials returned 6.278 and 230.789 ms. A green invariant check does not establish a repeatable 10 ms latency target. Keep rollout gated on repeatable target-host measurements, independent fencing and external-effect recovery.
