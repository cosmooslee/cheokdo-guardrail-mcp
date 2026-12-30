# Shared P2-H dispatch on a Mac

Codex, Claude Desktop and Cursor can use one trusted broker, one dedicated
P2-H book and one provider. All prices are integer KRW. The three clients
share the same OS user and authority. Client names are not identities.
A process with that UID can request any pre-approved order in this book.
Keep unapproved work out of the sealed catalog. Do not give this UID direct
access to the database, vendor credentials, keys, service files or a second
execution path. This controls only the broker-mediated dispatch action.
It does not intercept shell commands, other tools, ERP calls or payments.

| MCP tool | Input | Effect |
| --- | --- | --- |
| cheokdo_budget | Empty object | Return budget, held, committed and available |
| cheokdo_order_status | order_id | Read and verify the original order |
| cheokdo_execute_order | order_id | Claim, submit at most once, verify proof and settle |
| cheokdo_reconcile_order | order_id | Use recorded evidence or signed lookup only |

A notification cannot execute an order. Unknown fields, user-supplied terms,
wrong peers and scope mismatches fail closed. Rust selects the canonical order
and amount. PostgreSQL locks the balance and consumes the order position in
one synchronous claim. Only a confirmed claim can reach the provider.
COMMITTED means an authenticated provider outcome was recorded and the ledger
settled. REJECTED is terminal and releases the hold. Neither reopens the key.
PENDING, disconnects, unavailable storage and missing evidence are uncertain.
Use the same order ID for status and reconciliation. READY only describes a
snapshot. Never generate a replacement order or infer that funds can be freed.
The signed refusal fence in [P2-H](postgres-p2h.md) stays operator-only.

## Before enabling execution

* Use separate OS accounts for the desktop and broker. Put the broker socket
  in a short, service-owned directory (e.g. /private/var/run/cheokdo) with
  trusted ancestors, mode 2710, and a dedicated group shared with the desktop.
  Recreate this directory at boot if it is volatile. The socket is 0660.
  Protect the service account, code, native libraries, venv, configuration,
  supervisor and operator tools from desktop writes. All private config and
  key files use absolute paths in private 0700 directories, file mode 0600.
* Use a verified HTTPS provider implementing the [signed receipt, lookup and
  refusal contract](postgres-p2h.md). Its service must durably arbitrate effects
  and refusals under the sole original key. A copied database or independent
  provider can break this guarantee. No provider is shipped or selected.
* Follow [P2-D provisioning](postgres-p2d.md#isolated-setup) for the approved
  budget. Use one principal, one node and one dedicated spending database
  with a synchronous PostgreSQL 16 standby and a fenced writer. Pin the
  original root, site, catalog and ledger ID. Preserve backups together.
  Never bind simulator history, reset the book, grant funds on startup or
  run a fault drill against production.
* Use a trusted checkout, Python 3.11+ venv with requirements-pg.txt, Rust,
  libpq and libsodium. The Apple Silicon linking example is in
  [check_native.sh](../deploy/mac/check_native.sh). Build the library with
  `cargo build --manifest-path native/Cargo.toml --offline --locked --release`.
  The CI script itself creates a disposable cluster and is not a launcher.

## Operator activation

Keep the books quiescent during initial binding. The administrator's private
bind.json contains exactly dsn, ledger_id and provider_url. Use the spending
administrator DSN with an explicit database and user. Remote DSNs require
sslmode=verify-full. Keep passwords in an operator-controlled passfile.
The provider URL must have no credentials, fragment or query parameters.
The following commands assume a trusted checkout and prepared shell variables.

```sh
python -B -E -s -m nomos_v2.shared_service bind --config "$ADMIN_PRIVATE/bind.json"
psql -X -v ON_ERROR_STOP=1 -f deploy/mac/shared_role.sql
```

Point psql at that same dedicated database as its administrator. First
provision a fresh restricted LOGIN named cheokdo_worker using the site's
credential manager. Review the SQL before granting access. It scopes the
replication check to a fixed search path and its trusted owner. Reapply the
grants after any schema reinstall. The broker remains a trusted writer of
this dedicated ledger, never grant its role to an app.

Record the returned scope with the provider and the desktop operator.
The separate broker user needs a private service.json as shown below.
Replace every example value. Never use production secrets in this repository.

```json
{
  "dsn": "host=writer.example.invalid dbname=dispatch user=cheokdo_worker sslmode=verify-full sslrootcert=/private/service/ca.pem passfile=/private/service/pgpass target_session_attrs=read-write connect_timeout=5",
  "ledger_id": "<32 lowercase hexadecimal characters from attach>",
  "scope": "<64 lowercase hexadecimal characters from bind>",
  "provider_url": "https://provider.example.invalid/dispatch",
  "issuer_key": "/private/service/issuer.key",
  "provider_public": "/private/service/provider.pub",
  "client_uid": 501,
  "socket": "/private/var/run/cheokdo/broker.sock"
}
```

Only the issuer key belongs on the broker. The provider and allocation
private keys stay elsewhere. Check audits the local book without making
a provider request. Run the following as the dedicated broker account.

```sh
python -B -E -s -m nomos_v2.shared_service check --config "$PRIVATE/service.json"
python -B -E -s -m nomos_v2.shared_service serve --config "$PRIVATE/service.json"
```

For verified automatic updates, replace the standalone serve command with
the supervisor below. Install the reviewed supervisor outside the checkout.
Give launchd the same non-root broker account, KeepAlive, a private release
root, an absolute toolchain PATH, HOME and the required libpq/libsodium
RUSTFLAGS. Use a pre-provisioned venv. Do not run two supervisors.

```sh
python3 -IB "$PRIVATE/shared_release.py" supervise --root "$PRIVATE/releases" \
  --python "$PRIVATE/venv/bin/python" --config "$PRIVATE/service.json"
```

The supervisor checks upstream main every 600 seconds and requires a successful
mac-local push workflow for the exact commit, including the HA job. It checks
out the pinned revision, builds offline and verifies the same local binding.
Only then does it drain the old worker and start its replacement. Expect a
short reconnect gap. An unsuccessful startup restores the previous process
where possible. This cannot reverse an external dispatch. Retain trusted
release directories, monitor disk use, and protect upstream write access.
The supervisor, client, venv, schema and keys require separate operator updates.
For a manual rollback, stop the supervisor and run check then serve in the
previous known compatible release. Never roll back ledger data independently.

## Desktop registration

Quit all three apps. Under the desktop account use the broker UID from check,
the pinned scope and the socket path. No credentials belong in the command.

```sh
python3 -IB deploy/mac/shared_client.py install --socket "$SOCKET" \
  --service-uid "$BROKER_UID" --scope "$SCOPE"
python3 -IB "$HOME/Library/Application Support/Cheokdo Shared MCP/shared_client.py" status
```

Existing settings are backed up privately. Conflicting registrations stop
installation. The separate advisory checker is unchanged. Reopen all three
apps and call cheokdo_budget. Compare the balances at a quiescent point.
Verify scope, service and client UIDs, installed release and provider readiness
before declaring a rollout successful. Do not use a real dispatch as a probe.

## Inspect pending holds

The [operator report](shared-pending.md) shows the number, amount and age of
unsettled dispatches. It uses a separate read-only role and exposes no new
MCP tool.

## Isolated verification

Run the following on a disposable Linux host with PostgreSQL 16 binaries
on PATH and a release build. Neither drill accepts a live DSN or provider.
The first uses a restricted PostgreSQL role, HTTPS and a replica outage.
The second uses three independent synthetic client processes, a shared
Unix listener, two waves of 100 callers, a lost reply and writer promotion.
They do not qualify real carrier infrastructure or separate physical hosts.

```sh
python -W error -m benchmarks.pg_shared_role
python -W error -m benchmarks.pg_shared_fault
```
