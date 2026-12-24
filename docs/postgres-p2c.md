# P2-C · Replicated dispatch ledger and failure drills

This preview adds a synchronous replication profile to the [PostgreSQL
ledger](postgres-p2b.md). The lab uses one writable PostgreSQL 16 instance,
one synchronous physical standby and synthetic orders. All database processes
in a trial run on the same machine with different ports, processes and data
directories. Separate CI jobs have independent fixtures. There is no evidence
of physical host separation within a trial.

[Experiment record and CI evidence](postgres-p2c-results.md)

## Running the lab

Use Linux, a non-root user, Python 3.10+ and the PostgreSQL 16 binaries
`initdb`, `pg_ctl` and `pg_basebackup` on PATH. Use a disk-backed temporary
directory with space for WAL, the old primary and a fresh base backup per
promotion. For a million orders allow at least 10 GiB of free space and
monitor it. The following lab commands ignore external DSNs. They create
disposable, loopback-only clusters with private SCRAM credentials. They
stop only their own instances and clean up on exit.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-pg.txt
export PATH="/usr/lib/postgresql/16/bin:$PATH"
python -W error -m benchmarks.pg_failover --cycles 3
python -W error -m benchmarks.pg_ha --seconds 900 --period-ms 100
python -W error -m benchmarks.pg_ha --seconds 600 --period-ms 50 --tuned
python -W error -m benchmarks.pg_ha --seconds 180 --period-ms 50 --tuned --interrupt
python -W error -m benchmarks.pg_delay --seconds 60 --delay-ms 2
```

Use `--strict-slo` with `benchmarks.pg_ha` to exit unsuccessfully after the
audits if global p95, **any** minute p95 or **any** client p95 exceeds 10 ms.
The default reports misses separately from correctness so they stay visible
even when other profiles are still running. It also counts individual calls
over 10 ms and 100-request bursts whose own p95 exceeds 10 ms. A strict
pass does not promise that every burst or every request met the limit.

Ordinary branch checks include the deterministic drill and a short HA smoke
test. Optional push commit markers on the feature branch run longer jobs.
`[soak]` requests two 10-minute profiles at 1,000 and 2,000 orders per second.
`[interrupt]` requests the three-minute interrupted profile.
`[delay]` compares four conditions for a minute each. Skipped optional jobs
indicate that their marker was absent. Check the measured commit for each
experiment. A green correctness check alone cannot qualify a release.

## What a response means

- The database checks the authoritative policy and reserves integer KRW before
  returning permission. Fresh, fully funded groups receive one acknowledgement
  bound to the signed manifest ID, count and expiry. The host checks all three
  after commit, then constructs individual results from the signed proposals.
  Conflicting, mixed or partially funded groups still return per-order outcomes.
  The original seven-argument SQL interface retains the per-row result format.
- All state changes and their events share a transaction. The database checks
  immutable fields on each update and writes the changed rows to the audit
  log in one statement. The two uniqueness constraints still arbitrate
  competing clients. A failed speculative group rolls back to its savepoint.
- A principal-bound gateway caches only that principal's order specifications.
  A cache miss checks the revision first. Catalog changes must use the normal
  revision operation. A separate database policy check remains mandatory.
- Select `require_sync=True` on PgLedger, PgLedger.create and PgLedger.install,
  or pass `--require-sync` on **each** host and worker CLI subcommand, including
  provisioning. The default remains compatible with the standalone P2-B lab.
  The option checks for a writable database, fsync, full-page writes,
  synchronous commits and a streaming priority-synchronous receiver with a
  flush position. The admission check runs in the same SQL statement as the
  reservation. The PostgreSQL commit protocol waits for remote WAL flush.
  A standby can still be behind in replay when the primary acknowledges.
- The tested setup names exactly one synchronous follower. The guard requires
  visibility into replication stats, rejects quorum-only configurations and
  cannot validate the physical identity of a receiver. An operator must keep
  the intended receiver, its durability settings, service roles and fencing
  correct. Do not change synchronous replication policy while serving traffic.
- Losing the standby can block an already committing transaction. PostgreSQL
  may commit locally and return a warning if a synchronous wait is cancelled.
  The adapter treats a warning as uncertainty. Loss of a connection is also
  inconclusive. Check the authoritative writer and recover by the original
  business key. Do not issue another carrier call based on a timeout. Keep
  CLAIMED and UNKNOWN amounts held until a durable receipt or refusal exists.
  Limit application wait times separately. A statement timeout alone is
  insufficient to bound all synchronous replication waits.

### Staging operator notes

Reapply the schema with the provisioning role on an isolated database before
starting the P2-C client. Back up and rehearse any upgrade off production.
The preview adds functions and triggers, including an overload for the
compact response. Review execute privileges on the new signatures. Keep
administration, issuer and provider credentials separate. The tests run as
the owner. They do not provision least-privilege production roles.

For multiple endpoints supply a libpq DSN through the host secret manager.
Use `target_session_attrs=read-write`, bounded connect timeouts and verified
transport on real networks. New connections select a writable endpoint.
Existing connections to a failed writer can return an error. A host list
cannot prevent two writable primaries. The lab stops the old process and
checks its exit before promotion. A real deployment needs an independently
verified fence and failover controller. Do not point these crash drills at
existing infrastructure.

```python
from nomos_v2.admission import Admission
from nomos_v2.postgres import PgLedger

ledger = PgLedger(dsn, ledger_id, require_sync=True)
queue = Admission(ledger, issuer_private)

async def reserve(session, order_id):
    return await queue.reserve(session.authenticated_principal, order_id)

async def stop():
    await queue.close()
    ledger.close()
```

Share a queue within the trusted event loop for the same budget to coalesce
concurrent requests into one commit. Other application processes can use
their own queues with the same ledger ID. Each independently committed
group must serialize on the common budget row. With appreciable standby
latency, routing a budget to a preferred admission process can reduce the
number of waits. That process must still use the same database checks. Its
routing, availability and network costs need testing in the target topology.

## Interpreting the measurements

| Trial | What is checked |
| --- | --- |
| Steady load | Four spawned application processes issue 25 concurrent calls each, four principals and one budget. A fixed monotonic clock charges missed deadlines and earlier backlog to later bursts. There are no discarded warm-up waves. |
| Full audit | Every order ID, returned operation ID, principal, amount, RESERVED state and single event is compared with the database. Held funds must match the full budget. After a writer crash, promotion and fresh synchronous base backup, the audit repeats on the new writer. |
| Interrupted load | Halfway through the scheduled run the primary crashes. Only the benchmark retries transient reservation failures using the same business keys under the fixed catalog. All four processes must observe an interruption. Timings include retries and catch-up. The full post-load audit and another promotion follow. |
| Controlled interruption | Four signed groups containing 100 requests are held inside PostgreSQL before commit. Crash, fence, promote, rebuild, reconnect the same pools and retry the original orders. Earlier settlements, unclaimed holds, unknown outcomes and a ticket awaiting settlement must survive. Four workers then race every executable hold. Validate signed receipts, exact event sequences and balances. |
| Receiver outage | Observe a real SyncRep wait and replay. Cancel waits on both an explicit transaction and an autocommit reservation group. Verify the service reports uncertainty, rejects new work without a peer and recovers existing order IDs. |
| Delayed feedback | A loopback link sleeps on each read from standby to writer, including feedback. Compare against the same link with zero injected delay. A single-process alternative serves the same four principal channels through one queue. The synthetic delay includes scheduler overhead. It is not calibrated to an actual network. |

Nearest-rank p95 includes the scheduled release, application queue, signature,
database round trip, lock waits, synchronous commit and return to the caller.
The test excludes startup, catalog load, external MCP transport, worker
execution and a real carrier. A scheduled wave can be late. Each process
waits for its own previous wave and then catches up against the original
clock. Scheduled concurrency is 100, even when actual overlap is lower.
A successful reservation places a hold. Execution is measured separately.

The tuned lab uses 512 MiB shared buffers per instance, 16 MiB WAL buffers,
WAL compression and a 2 GiB WAL limit with I/O timing. The comparison lab
uses 64 MiB shared buffers and other PostgreSQL defaults. Both retain fsync,
full-page writes and synchronous commits. Shared CI storage, scheduler
stalls and network latency can exceed the entire 10 ms budget. Review p99,
worst minute, retry delay, maximum and counts over 10 ms as well as p95.
Manual crash detection time, physical isolation, split-brain recovery and
external provider idempotency remain outside these measurements.

See [PostgreSQL synchronous replication](https://www.postgresql.org/docs/16/warm-standby.html#SYNCHRONOUS-REPLICATION),
[failover and fencing](https://www.postgresql.org/docs/16/warm-standby-failover.html) and
[libpq connection options](https://www.postgresql.org/docs/16/libpq-connect.html#LIBPQ-CONNECT-TARGET-SESSION-ATTRS).
