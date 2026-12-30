# Inspect outstanding P2-H holds

Use this operator CLI on a dedicated [shared dispatch book](shared-mcp.md).
It needs a separate database login and an operator-controlled config. The
four desktop MCP tools and the worker's permissions stay unchanged. No
issuer key, provider credentials or connection to the provider are needed.

## Provision the reader

Use the trusted database administrator on the bound PG16 spending database.
Create a fresh unprivileged LOGIN named `cheokdo_reporter` through the site's
credential manager. Do not grant it membership in other roles or grant it
to the desktop or broker users. Review and apply the separate grants once
after binding. The report never runs this setup itself.

```sh
psql -X -v ON_ERROR_STOP=1 -f deploy/mac/shared_report.sql
```

The login reads ledger metadata, signed frames, settlement markers and sealed
page prices. It cannot read the order directory or invoke spending functions.
The new administrator-owned function returns only a boolean observation of
the local writer settings and synchronous sender. It has a fixed search path.
Keep the existing `require_sync` write check unchanged. Review and reapply
the grants when reinstalling the schema.

Keep an operator-owned file with mode 0600 in a directory with mode 0700.
Use an absolute file path. Pin the original ledger ID and scope obtained at
provisioning. Use a dedicated passfile and a verified TLS writer connection
or an absolute Unix socket directory. Example values must be replaced.

```json
{
  "dsn": "host=writer.example.invalid dbname=dispatch user=cheokdo_reporter sslmode=verify-full sslrootcert=/private/operator/ca.pem passfile=/private/operator/reporter.pass",
  "ledger_id": "<32 lowercase hex characters>",
  "scope": "<64 lowercase hex characters>"
}
```

## Run from a trusted checkout

Use the Python environment with `requirements-pg.txt` as a non-root operator.

```sh
python -B -E -s -m nomos_v2.shared_pending --config "$PRIVATE/report.json" --min-age-seconds 900
```

The default alert threshold is 900 seconds, inclusive. It is independent of
claim TTL and never expires, releases or retries an order. Use 0 to include
every pending hold. The maximum accepted threshold is 2147483647 seconds.

| Output | Meaning |
| --- | --- |
| `as_of` | Database time used for the age calculation in this snapshot |
| `pending_count`, `held_krw`, `oldest_seconds` | All outstanding orders, total KRW held and age of the oldest claim |
| `with_evidence_count` | Outstanding claims with a verified outcome still awaiting ledger settlement |
| `min_age_seconds` | Applied inclusive threshold |
| `long_pending_count`, `long_held_krw`, `long_oldest_seconds` | Same measures for holds at or above the threshold |

An empty group has a null age. Age uses elapsed whole seconds since the
database recorded `claimed_at`. Signed issuance time can precede admission.
Both a recorded success and a recorded refusal remain pending until a
settlement marker exists. The query uses a read-only repeatable-read
transaction on the primary. It checks the original site and allocation,
scope, claim signatures, any stored proofs, single-order positions, spent
bits, prices and the complete held total before returning aggregates.
It scans outstanding claims against the book's settlement history. Use an
operator cadence appropriate for the size of the book.

| Exit | Meaning |
| --- | --- |
| 0 | `OK`. The writer reported a synchronous streaming sender when sampled. |
| 2 | `DEGRADED` with valid local figures. Investigate durability and replication before trusting the writer. |
| 1 | Configuration, authorization, read or verification failed. No snapshot was emitted. Never convert missing output to zero. |

Check for valid JSON before interpreting exit 2. Invalid command-line options
can also exit 2 with no report. The replication sample is observational. It cannot confirm fresh WAL durability
or authorize spending. Keep all holds intact during an outage. Resolve them
through the existing signed reconciliation process. The report contains no
order identifiers, customer data, signatures or connection string.

## Isolated checks

Run the offline suite and the disposable fault drill on a test host with
the Rust release library built and PostgreSQL 16 binaries on PATH.

```sh
python -W error -m unittest pgtests.test_shared_pending -v
python -W error -m benchmarks.pg_shared_pending
```

The drill creates temporary databases, keys and a simulated HTTPS provider.
It checks the dedicated role, outstanding signed evidence, loss and recovery
of the synchronous standby, unchanged ledger rows during inspection and
partial settlements. It accepts no production DSN.
