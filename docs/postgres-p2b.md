# P2-B · PostgreSQL dispatch ledger

For synchronous replication, HA client options and promotion drills, see [P2-C](postgres-p2c.md).

An opt-in ledger shared by application servers. A single writable PostgreSQL
primary coordinates each budget. This is a developer preview. A durable ticket
in a separate PostgreSQL transaction models a carrier response. No live order
or transfer is made. The [SQLite pilot](dispatch-v2.md) and v1 remain available.
There is no automatic import or cutover of existing data.

## Run on a fresh test database

Use Python 3.10+, PostgreSQL 16, and a disposable database. Set NOMOS_PG_DSN
through your host's secret manager or libpq service configuration. Keep it
out of agent input and command-line arguments. The install command creates and
manages the dedicated nomos_pg schema. Run it only as the provisioning operator.
Use a fresh schema for this preview. Installation is repeatable for this schema
version and does not migrate older layouts.

```sh
python3 -m pip install -r requirements-pg.txt
python3 -m nomos_v2.pggateway install
D="$(mktemp -d)"
python3 - "$D" <<'PY'
from pathlib import Path
import sys
from nomos_v2.keys import generate
for role in ("issuer", "provider"):
    generate(Path(sys.argv[1], role+".key"), Path(sys.argv[1], role+".pub"))
PY
cat > "$D/policy.json" <<'JSON'
{"budget":900000,"ttl":300,"orders":{
  "job-a":{"principal":"agent-a","carrier":"fleet-a","amount":550000},
  "job-b":{"principal":"agent-a","carrier":"fleet-b","amount":350000},
  "job-c":{"principal":"agent-a","carrier":"fleet-c","amount":450000}
}}
JSON
LID="$(python3 -m nomos_v2.pggateway create --policy "$D/policy.json" \
  --issuer-public "$D/issuer.pub" --provider-public "$D/provider.pub")"
python3 -m nomos_v2.pggateway serve --ledger-id "$LID" --principal agent-a \
  --signing-key "$D/issuer.key" <<'END'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"trial","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nomos_reserve_dispatch","arguments":{"order_id":"job-a"}}}
END
OP="$(python3 -m nomos_v2.pggateway inspect --ledger-id "$LID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["operations"][0]["operation_id"])')"
python3 -m nomos_v2.pgworker run "$OP" --ledger-id "$LID" \
  --issuer-public "$D/issuer.pub" --provider-key "$D/provider.key"
python3 -m nomos_v2.pggateway inspect --ledger-id "$LID"
```

Expect one committed ticket for 550,000 KRW and 350,000 available. Reuse the
same ledger ID, primary, issuer and provider identities on every replica.
Never call create independently on each replica for a shared budget.
One order ID corresponds to one immutable economic effect within a ledger.
Different IDs for the same economic effect require upstream deduplication.

## Admission and execution

- In a trusted Python application, instantiate one PgLedger per process per
  budget and share an Admission instance among requests in one event loop.
  Start the pool after process startup. Shut down the queue before the pool.
  Resolve the principal from a trusted session. Never accept it from tool input.
- Concurrent calls in the same event-loop turn share one transaction, up to 128
  proposals. The MCP host also groups consecutive valid reservation frames from
  one read. A status query flushes earlier requests. No requests wait for a full
  group. Individual synchronous calls are supported for low-rate clients.
- A bounded queue rejects overload. Withdrawal or an I/O exception does not
  establish whether the transaction committed. Query status and use the same ID
  for retries. Treat Denied, a failed terminal state, and database errors separately.

```python
from nomos_v2.admission import Admission
from nomos_v2.postgres import PgLedger

# Service startup, with operator-supplied credentials and a trusted issuer key.
ledger = PgLedger(dsn, ledger_id)
queue = Admission(ledger, issuer_private)

async def reserve(authenticated_principal, order_id):
    return await queue.reserve(authenticated_principal, order_id)

async def stop():
    await queue.close()
    ledger.close()
```

A signed manifest binds a unique batch ID, ledger, revision, issuance and expiry
to the exact ordered proposals. It can include rejected proposals. A signature
alone never grants execution. The worker must also find the matching accepted
row and current policy, verify the signature and exact member, then atomically
transition RESERVED to CLAIMED. The scalar worker signs each outcome separately.
The opt-in [P2-E worker](postgres-p2e.md) can sign a set of exact outcomes.
Upgrade all readers before writing that format.
Proposals and ticket data include business details. Restrict access
and apply a retention policy appropriate to the deployment.

New, fully funded groups validate the catalog and stage their operations
in parallel. A conditional UPDATE takes the policy row lock, rechecks the
revision and remaining balance, and serializes budget changes under READ
COMMITTED. A conflict rolls the entire speculative group back to a savepoint.
The fallback path locks first and skips unaffordable orders in input order.
Per-ledger shared/exclusive transaction advisory locks separate the two write
orders. Existing and single requests also use the lock-first fallback. A unique
business key, an operation ID, a transactionally updated balance, a check
constraint and an event log cover each accepted effect. Timeouts fail closed.
Each service uses synchronous commits. Keep fsync and normal WAL durability
enabled, and synchronize server clocks. A proposal dated more than one second
ahead of the database clock fails. A lagging issuer shortens the useful TTL.

Only an unclaimed hold can expire. Expiry is cleaned up on access. Policy
revision revokes all unclaimed authorizations, preserves outstanding charges,
and rolls back if a lower cap cannot cover them. Use the operator command
revise with --ledger-id, --expected-revision and --policy. Retries keep the
original order identity and terminal outcome. Check state before acting.

## Recovery and limits

The worker exits its claim transaction before the simulated effect. On any
uncertainty, CLAIMED or UNKNOWN holds the full amount. Use the same worker
arguments with reconcile to validate and settle a stored receipt. Only for
this test sink, refuse-if-absent commits a permanent refusal if no ticket
exists. It races on the same unique key as delivery. A delayed delivery
cannot override a refusal. Never implement this operation against a carrier
that lacks an equivalent durable fence. A missing lookup, expiry or server
restart cannot establish non-delivery.

Agents can only access the MCP stream. Keep environment, launch command, DB
access, private keys and policy administration outside their reach. The demo
and CI use a trusted database owner with synthetic keys. They do not configure
production role separation, protect against privileged DB edits, or provide
row-level tenant isolation. Schema functions run with invoker permissions.
Do not publish this schema through an unrestricted API. Use independent
service accounts, authenticated encrypted connections and an operator-reviewed
privilege model before connecting real data. The code assumes one primary,
one catalog of business IDs, and a consistent history. Network partitions
with competing primaries, asynchronous failover losing commits, restoring
stale snapshots, and real external side effects are outside the tested model.

## Reproduction

Use a dedicated disposable test database as NOMOS_TEST_DSN. Tests create
synthetic ledgers and leave them for inspection. The isolated Docker exercise
creates and destroys only its own ephemeral containers and network.

```sh
python3 -W error -m unittest discover -s tests -v
python3 -W error -m pgtests.run
python3 benchmarks/pg_latency.py --repeat 50
bash benchmarks/pg_cluster.sh
```

The slow baseline issues 100 synchronous calls on 100 threads. Async trials
use 100 separate tasks on one replica or 25 on each of four replicas.
All requests use distinct, fully funded orders. Every returned operation ID
and aggregate hold is checked. p95 uses nearest rank over all timed requests.
Each burst starts together. Three warm-ups are reported separately. The
timer includes scheduling, queueing, signing, PostgreSQL round trips,
serialized budget updates, commit confirmation and return to the coroutine.
It excludes pool creation, catalog loading, external MCP transport, worker
execution and carrier response. This measures burst admission, not sustained
throughput. A separate test races overlapping orders and competing workers.

The Docker test uses four distinct IPs on a single Linux host, an internal
bridge and one PostgreSQL container. It schedules 100 bursts 100 ms apart after warm-up,
using a common host monotonic deadline including wake-up skew. Diagnostics
separate scheduler lateness from admission time. Timing reports are stored after the
workload. A late burst cannot reset the deadline of the next burst. The test forcibly stops
only the disposable test primary between ticket creation and settlement.
WAL recovery must retain the hold, prevent a second execution and permit
idempotent settlement. This is a restart test, not a multi-host failover test.

CI fails on invariant errors or skipped PostgreSQL tests. The 10 ms target is
reported as within_10ms rather than used to suppress noisy-runner results.
Compare all reported runs and test on the intended host topology before rollout.
