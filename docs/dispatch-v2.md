# Dispatch v2 developer preview

This opt-in Python 3.10+ pilot enforces **one kind of action**. An approved order
creates one durable ticket in a separate local SQLite store. No external carrier,
payment, shell, arbitrary URL, or live database is contacted. Each ledger has
one budget in whole KRW. Existing v1 clients and their advisory checks are unchanged.

## Run a local trial

In a virtual environment at the repository root, install the extra dependency
and use a fresh directory. Both roles use one OS user in this demonstration.
Keep real credentials and production data out of it.

```sh
python3 -m pip install -r requirements-v2.txt
D="$(mktemp -d)"
python3 -m nomos_v2.admin init-demo "$D"
python3 -m nomos_v2.gateway --db "$D/ledger.db" --signing-key "$D/issuer.key" --principal agent-a <<'END'
{"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"trial","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"nomos_reserve_dispatch","arguments":{"order_id":"job-a"}}}
END
OP="$(python3 -m nomos_v2.admin inspect "$D" | python3 -c 'import json,sys; print(json.load(sys.stdin)["operations"][0]["operation_id"])')"
python3 -m nomos_v2.worker run "$OP" --db "$D/ledger.db" --issuer-public "$D/issuer.pub" --sink "$D/dispatch.db" --provider-key "$D/provider.key"
python3 -m nomos_v2.admin inspect "$D"
```

The initial budget is 900,000. After job-a, expect COMMITTED, 550,000 spent,
zero held, and 350,000 available. Repeating the worker command should exit 2.
Job-b costs 350,000 and fits. Job-c costs 450,000 and must be denied at this
point. Demo grants have 300 seconds to be claimed. The directory contains
private keys. Keep the pair of databases together and outside version control.

## Trust boundary

* Only the trusted operator provisions keys, policy, order IDs and principals.
  The host supplies the gateway arguments. Never let an agent choose the
  process command, environment, imports, principal, key path or working directory.
* The two MCP tools are nomos_reserve_dispatch and nomos_dispatch_status.
  Both accept only order_id. The order catalog fixes actor, carrier and cost.
  One order ID represents one economic effect for the lifetime of a ledger.
  Aliases for the same effect would defeat this model. Registration is privileged.
* A reservation is a signed single-use authorization. The issuer signs the ledger,
  operation, order, principal, carrier, amount, revision, issuance and claim expiry.
  The worker verifies the pinned issuer, exact authorization, active order and
  budget inside a write transaction before committing the claim. Only the worker
  should have access to the ticket database and provider signing key. Receipt
  signatures bind the same fields and outcome under a separate domain and key.
* The agent must only see the stream. **A client that can read keys, modify the
  ledger, launch privileged processes or call the provider directly is outside
  this guarantee.** The broker and worker are trusted. This is not a host sandbox.
  Keep code, key files, socket ancestors, system clock and database storage trusted.
  History triggers preserve ordinary application events, not tamper resistance
  against a database owner.
* On Linux a trusted service can expose a dedicated Unix socket instead of
  giving the client access to the gateway launch command. For example:

```sh
python3 -m nomos_v2.broker --uid 2001 --principal agent-a \
  --socket /run/nomos-client/agent-a.sock --db /var/lib/nomos/ledger.db \
  --signing-key /var/lib/nomos/issuer.key
```

Use a separate unprivileged service identity, a service-owned 2710 socket
directory with a dedicated client group, and a client with the specified UID.
The socket is 0660. Kernel peer credentials select the allowed UID, not the
request body. Serve one client at a time, one principal per endpoint. A trusted
launcher can also attach stdio directly. Restrict ledger access to trusted
services, keeping issuer and provider keys private to their own users. The demo
does not provision accounts or perform that separation for you.

## Accounting and recovery

SQLite BEGIN IMMEDIATE serializes writers across processes. In-process locks
reduce polling. Use independent service processes on local storage, never fork
a running threaded gateway or place this ledger on shared/network storage.
Each reservation and its history event commit together. Totals are derived
from operations. Issuance and expiry read the clock after obtaining the lock.

| State | Budget treatment | Valid next states |
|---|---|---|
| RESERVED | Held | CLAIMED, EXPIRED, REVOKED |
| CLAIMED | Held | COMMITTED, REJECTED, UNKNOWN |
| UNKNOWN | Held | COMMITTED, REJECTED |
| COMMITTED | Spent | Terminal |
| EXPIRED, REVOKED, REJECTED | Released | Terminal |

The claim deadline only releases unclaimed reservations. After claim, time alone
never releases a hold. An interrupted worker can leave CLAIMED even if the ticket
was created. Do not resubmit. Replace the worker subcommand run with reconcile
to read the durable outcome and validate its signature. If the local sink has
no record, reconciliation refuses to infer failure. The operator-only command
refuse-if-absent atomically records a permanent signed refusal **in that same
sink** or returns the existing committed record. This fences late arrivals.
It must never be substituted with a timeout or a missing remote lookup.
Restore both stores consistently with all writers stopped. Never run independent
copies, use an old backup as evidence of absence, or reinitialize a lost sink.

Ledger.revise(expected_revision, budget=..., ttl=..., orders=...) is an operator
API. It revokes every pending reservation in the revision, even unchanged ones.
It preserves in-flight and spent balances, rejects insufficient budgets and
prevents reuse of any recorded ID for a different effect. A retry reads the old
state. A failed terminal order stays terminal. A new ID for a replacement
requires separate business review. No production policy loader is enabled.

## Reproduce

```sh
python3 -W error -m unittest discover -s tests -v
python3 benchmarks/guardrail_100.py
python3 benchmarks/dispatch_v2.py --repeat 3
```

The race harness uses independent SQLite connections in synchronized threads
and synthetic orders. It checks the hold limit, retry identity, final balances,
ticket equality and history. Latency includes local lock waiting, and excludes
MCP transport and external I/O. The process tests separately use concurrent
gateway/worker subprocesses and abrupt child exits. No result here estimates
live carrier throughput. A production rollout still needs independent access
control verification, durable external idempotency and reconciliation contracts,
key rotation and recovery drills, PostgreSQL multi-host validation, and load
testing against the intended service-level objectives.
