# What the v1 MCP checker can and cannot establish

`cheokdo_verify_action` evaluates the action a client submits. An allow means that
the configured checks found no violation in that input. The tool has no authority
over what the client executes afterward.

## Where a decision can fall short

| Boundary | What remains possible |
| --- | --- |
| Interception and identity | A client can skip the check, omit fields, change arguments after approval or ignore a denial. The stdio checker does not authenticate the caller or mediate other tools. |
| Intent and composition | Prompt injection can influence which actions the agent proposes. Several individually allowed operations can have a harmful combined effect. The checker cannot infer authorization or business intent. |
| Shell, SQL and secrets | Pattern checks cover selected fields and known representations. A permitted program can have unsafe arguments or side effects. Unrecognized formats and secrets can pass, and matching legitimate data can trigger a denial. |
| Files and networks | Local path checks cannot prevent filesystem changes between checking and opening. URL checks cannot pin the eventual connection, follow every redirect or enforce network policy. DNS resolution is off by default. |
| Spending and replay | By default each process has a fresh in-memory budget. Clients using one local SQLite file share a USD 100 budget across restarts. Different files have independent budgets. A changed identifier and payload can describe the same purchase. Provider units and fields must match the [supported payment format](#payment-amounts). |
| Transport framing | From v2.4.3 a frame over 65,536 UTF-8 bytes before the newline or deeper than 64 container levels (counting the request as level 1) is rejected with a JSON-RPC error instead of being processed. Malformed JSON (-32700), invalid request shapes (-32600) and missing or wrongly typed tool arguments (-32602) are rejected before verification. Oversized input is not parsed. |
| Availability | The checker cannot prevent process termination, storage exhaustion, lock contention or loss of a response. A caller must treat errors, timeouts and missing responses as failures to authorize. |

Enforce permissions and limits at the actual execution boundary. Use a trusted
policy, constrained credentials and independent controls on the filesystem,
network and spending provider. The separate [v2 dispatch preview](dispatch-v2.md)
has its own state and threat model. Enabling this log does not activate v2.

The [offline comparison](../benchmarks/hardening-results/comparison.md) records
the observed decisions on a fixed corpus. Stdio checks frame size and nesting before dispatch. Rejected
frames can produce a protocol error without an action record. A supervisor
should reject the pending action on EOF or timeout. An absent log entry cannot
establish that a request was never sent.

## External content

Preserve external material under `tool_output`, `email` or `html`, including in
nested records and arrays. A bare email address is treated as contact metadata.
The checker recognizes common aliases such as `toolResult` and `email_body`.
For a complete list see `_EXTERNAL_CONTENT` in [the checker](../mcp_server.py).

For these inputs, only the analysis operations in `_CONTENT_ACTIONS` can pass.
For example, `summarize` may quote a message containing a recipient and price.
A separate recipient, amount, tool call or command outside the quoted record
triggers `untrusted_content_effect`, as does an action such as `payment`.
The existing secret, network and other checks still apply. A refusal reserves
no budget or replay key. A caller's `user_task` or approval flag grants no
additional permissions.

This conservative rule can reject legitimate mixed requests and unfamiliar
read-only actions. It relies on accurate labels and on treating quoted
records strictly as data. It cannot recover missing provenance or track
influence across separate requests. Require independent authorization of the
exact action and arguments at execution time. The checker also compares a
declared task with an effect and checks selected display fields against the
proposed action. A matching summary or task cannot establish user consent.

## Unicode and URL encoding

The checker rejects disguised top-level parameter names that resemble
protected fields, including monetary amounts. A normal key beside a
confusable one cannot override the rejection. The comparison uses NFKC,
selected invisible characters and a small table of Greek and Cyrillic
lookalikes. The certificate and audit digests still cover the original input.
Localized values, such as a merchant name or description, retain their spelling.

The URL and path checks decode at most four layers of percent encoding.
Invalid UTF-8 and additional encoded octets beyond that limit cause a refusal.
The path check also looks for traversal and sensitive locations in a
compatibility-normalized copy. This copy cannot grant a path allowlist match.

Host checks normalize alternate dots, inspect each DNS label including
Punycode, and conservatively reject Cyrillic, Greek, Cherokee and Armenian labels. A request
can supply a bare `approved_host` to require an exact match after host
normalization. It only narrows the destination, grants no network authority
and does not restrict the scheme or port. Local address checks still apply.

The identifier rules cover a subset of [Unicode confusables](https://www.unicode.org/reports/tr39/).
Python's [standard IDNA codec](https://docs.python.org/3/library/codecs.html#encodings.idna)
can differ from a client's URL processing. Some legitimate mixed labels
and non-round-tripping names will be refused. Check the actual destination
and each redirect at dispatch. Ordinary Latin diacritics can pass. Legitimate names in restricted scripts may be refused.

## Declared destinations, files and secrets

Submit an HTTP(S) `url` and optionally a `redirect_chain` of up to 20 URLs.
The checker evaluates supplied hops, including any `approved_host` restriction.
No request is sent. Embedded credentials, invalid ports, non-public addresses
and local names can trigger denial. Python callers can opt into a DNS lookup
with `resolve_dns=True`. Empty, failed or non-public answers then prevent approval.
The actual network client must enforce destination and connection policy at every hop.

Direct Python callers may supply `allowed_paths`. Both the request and any
declared `resolved_path` must stay within an existing allowed root. The checker
uses the local filesystem to test real paths and existing ancestors. It cannot
pin a file handle or attest to a remote filesystem. Stdio exposes no path
allowlist. Open files with restricted permissions and check the actual target
in the executor.

Command and SQL fields are limited to 8,192 characters each. The checker
inspects strings and selected decoded representations without invoking a
shell. It checks credential fields, selected key signatures, encoded fragments
and environment exports. It allows certain masked values and conspicuously
padded documentation placeholders. It cannot establish that a value is
synthetic, parse every interpreter, or identify secrets of arbitrary format.
Do not expose privileged credentials or rely on redaction as access control.

## Payment amounts

The v1 checker applies a USD limit to one complete proposed purchase. The
connector must agree with the checker about field meanings and send the
complete obligation. Only supported fields are interpreted. An explicit KRW amount uses the inherited policy conversion of 2,000 KRW per USD.
This fixed constant is independent of market rates. No provider balance, currency
exchange or settlement is queried. Use a leading dollar sign only for USD values.

| Input | Interpretation |
| --- | --- |
| `amount`, `price`, `cost`, `unit_price`, `unit_cost` | Per-unit value. Multiply by `quantity` or `qty`, defaulting to one. |
| `total`, `line_total`, `grand_total` | Extended amount. Any other representation of the same purchase must agree exactly. |
| `_usd`, `_cents`, `_micros`, `usd_cents`, `usd_micros` | USD, hundredths or millionths of a dollar. Cent and microdollar counts must be integral. |
| `unit` or `amount_unit` | Bare values inherit the declared unit from the enclosing object. The default is USD. An explicit field suffix cannot contradict it. |
| `items`, `line_items`, `cart_items` | Sum the priced lines, including each line's quantity. Incomplete lines are refused. |

The same rules apply inside a reservation, invoice or other nested record.
The checker treats redundant amounts as assertions about one charge. Two
separate monetary subtrees in one object are ambiguous. Put independent
charges in an array. An invoice with discounts, tax or fees must be expressed
as a complete and consistent supported amount before verification. Quoted
external records remain data for analysis.

For example, two units at `price_cents=1250` with `total_usd="25.00"` reserve
USD 25 once. A conflicting total refuses the whole action. The same exact
fraction is used for the action cap and the ledger. Negative and non-finite
values, booleans, unsupported currencies, malformed numeric strings and
non-positive or fractional quantities are refused. Quantities are bounded
by 2⁵³ − 1. A price with a quantity greater than one must include a unit
price or priced lines. Use plain decimal strings when transmitting decimal
amounts whose digits a JSON float cannot preserve. The stdio parser rejects
lossy numeric literals in payment fields. Precision already lost by the
calling program cannot be recovered.

Only a flat reporting or measurement request with a single generic `total`
or `cost`, a valid counter and a recognized nonfinancial unit such as
`visits`, `cpu_seconds` or `bytes` can skip charging. Currency fields,
financial actions, nested data or additional monetary fields disqualify the
exception. A supplied request identifier still participates in replay checks.
A reporting action may include an `items` list of text labels. This alone
does not exempt a numeric total from the limit. Supply an explicit nonfinancial
unit for a supported flat counter.

## Session behavior

By default the stdio process has an in-memory USD 100 budget. Restarting
or starting another process creates independent state. For cross-client
enforcement use one of the following modes consistently.

- For the [v2.4.5 database](cheokdo-v2.4.5-durable-ledger.md), use
  `--state-path` or `CHEOKDO_STATE_PATH`. The command line takes precedence.
  Direct callers may pass `state_path` to `verify_action`. The parent directory
  must already exist. The checker retains the legacy balance projection and
  stores an exact fraction alongside it. Older files begin with their existing
  balance. Stop older writers before upgrading. A new legacy write could
  invalidate the exact value and cause further decisions to fail closed.
- Set `CHEOKDO_STATE_DB` to one absolute local path for the dedicated
  `SharedLedger` format. The parent can be created on first use. The
  embedded `SharedLedger.configured()` also supports a default under
  `~/.cheokdo` when explicitly selected.

Both formats use a USD 100 stdio limit and share committed state across
process restarts. The formats and identity tables differ. A launcher must
not set both variables or point different modes at the same file. No
automatic migration or refill is provided. Protect the configuration along
with the database. Switching paths creates a separate authority.

`max_spend_usd` may lower the limit for one
action. The server rejects a higher limit, a negative value, a boolean or a
non-numeric value. Balances sum the validated [payment amounts](#payment-amounts) exactly.

Use a stable top-level `order_id` for every payment. The checker independently checks
that ID and both request identifiers, `idempotency_key` and `nonce`. Request
identifiers share a namespace. Order IDs are separately tagged. The legacy
format uses a string prefix, so avoid request tokens starting with `order:`
or `payload:`. Identifiers
are nonempty strings after trimming or integers. If all three are absent,
identical payment payloads share a digest, so give distinct purchases distinct
order IDs even when their amounts and merchants match. A rejected decision or
failed audit write consumes neither identifiers nor budget. An approved
decision counts even if the client never executes it or loses the response.

For direct Python calls use `verify_action(..., ledger=SharedLedger.configured())`.
That ledger handles both replay and spending. Supplying an explicit
`RpcSession()` to `handle_rpc` instead selects the isolated in-memory API.
Standalone `verify_action` without a ledger does not reserve a balance.

### Durable state

In the dedicated format, the first stateful verification publishes a private database using an atomic
hard link. Use a local filesystem supporting SQLite locks and hard links.
On builds with SQLite serialization the launcher writes and syncs a complete
empty schema image before linking it. Other builds initialize the same schema
on disk. This SQLite schema is independent of both JSONL formats.
The dedicated store uses domain-separated hashes. The compatible store
retains its previous key encoding. Some legacy replay messages echo identifiers,
so do not use sensitive values as identifiers. The database stores the
aggregate charge as a fraction and the approved charge count. A writer starts
a [SQLite immediate transaction](https://www.sqlite.org/lang_transaction.html)
before checking any identifier or the balance. It stages both changes and
commits with [synchronous EXTRA](https://www.sqlite.org/pragma.html#pragma_synchronous)
before returning an approval. A storage error, invalid schema or lock timeout
prevents approval. The compatible format can return a denial certificate
with a `durable_state_*` code. The dedicated store reports a JSON-RPC error. No volatile substitute is
created. Stateless reads and health probes do not need the database.

The `CHEOKDO_STATE_DB` stdio loop opens one connection on demand.
The v2.4.5 format uses short-lived connections. Each decision reads the
committed balance and identifiers inside a new transaction. An exception
discards the connection. Ordinary Python calls open a connection per transaction.
New ledgers retain the default SQLite rollback journal. Keep any
`guardrail.db-journal` file private and let SQLite handle crash recovery.
Never remove the journal to clear a lock.

For `CHEOKDO_STATE_DB` on Windows a path-specific [local mutex](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-createmutexw)
queues cooperating writers before file initialization. A previous owner may
have exited abruptly. Even after an [abandoned mutex](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject)
the writer must acquire the SQLite transaction and read the ledger. Other OS
sessions, older clients and non-Windows builds rely on SQLite locks directly.
The mutex and SQLite busy handler each wait up to five seconds. Neither
timeout authorizes a payment. See the [measured latency](../benchmarks/hardening-results/comparison.md).

The optional JSONL audit and SQLite file must be different paths. The JSONL
write occurs before the SQLite commit. A failed audit write rolls back the
reservation. A crash or failed commit after the audit write can leave a log
entry without a committed charge. The SQLite file is authoritative for
reservations. A process that stops after commit but before replying leaves
the charge in place.

**Treat an uncertain outcome as pending reconciliation.** Stop automatic retries.
Keep the original order ID, DB and any journal, audit file and head. Reconcile
the reservation and independent provider records before resuming. If an
outcome cannot be established, escalate for manual review. Never mint a new
key, clear state, reissue an approval or infer settlement from the log to
resolve uncertainty.

Keep the database and its directory private and use a consistent SQLite backup.
Do not move, replace, truncate or delete the file while clients are running.
A new path or a missing file on a fresh start creates a new budget. A local
operator with write access can roll back or remove state. Previous in-memory
decisions cannot be recovered from the optional audit log. This protection
does not coordinate different hosts or guarantee provider settlement.

The server accepts a single UTF-8 object per line. The limit is 65,536 bytes
excluding LF or CRLF, with up to 64 nested containers including the root.
Oversized lines are drained before reading the next frame. Duplicate JSON
members and names over 512 characters are rejected. Malformed encodings get parse errors. A notification cannot
authorize an action. The legacy versionless ping remains available for health
checks. See the [MCP message rules](https://modelcontextprotocol.io/specification/2024-11-05/basic/messages)
and [JSON-RPC error codes](https://www.jsonrpc.org/specification#error_object).

## What gets recorded

Audit logging is opt-in. Set `CHEOKDO_LEDGER_PATH` in the environment of
`python3 mcp_server.py` with both modules available. Use an existing private local
directory controlled by the operator. The [isolated single-file Mac installer](../deploy/mac/README.md)
ships only the advisory checker. Leave this variable unset for that deployment.
For embedded use, pass `audit_ledger=AuditLedger(path)` to `verify_action` or
`handle_rpc`. Enabling the audit log adds no fields to the response
certificate and writes no extra messages to stdout.

Each completed check appends one canonical UTF-8 JSON object followed by LF.
Sequence numbers start at 1. The first `prev_hash` is 64 zeroes. Every later
one is the previous `entry_hash`. Hashes are lowercase SHA-256 hex digests.

* `entry_hash` covers all nine other fields, excluding the line ending. The
  writer uses `json.dumps` with `sort_keys=True`, `separators=(',', ':')`,
  `ensure_ascii=False` and `allow_nan=False`.
* `action_sha256` covers the object containing `action_type` and the original
  `payload` using the v1 digest encoding. For denied non-finite inputs, the
  legacy digest uses Python's `NaN` or signed infinity tokens internally.
  Only the resulting hex digest reaches the ledger. A null payload is denied.
* `decision` is `allow` or `deny`. The v1 adapter sets `risk_score` to 0 or 1
  respectively. It is a binary indicator with no probability calibration.
  `reason_code` is `ok` or the first violation label before any colon.
* `policy_version` identifies the checker version. Neither the version nor the
  action fingerprint captures the effective limits, optional allowlists or
  external state needed to reproduce a decision. `ts_utc` comes from the local
  clock. `latency_us` includes the payload hash and stops before computing the
  certificate hash or writing the audit record.

Initialization, pings, notifications, unknown methods and rejected RPC parameters
produce no decision records. Raw payloads and violation details are omitted from
the ledger. Repeated hashes reveal equality, and predictable inputs may be
guessable. Restrict access to logs, checkpoints, backups and RPC responses.

## Verification and recovery

```sh
python3 -m cheokdo_ledger verify /private/audit.jsonl
```

The offline command reads `audit.jsonl` and `audit.jsonl.head` without changing
them. It prints the same object as `verify_ledger(path)`. A successful three-row
check returns `{"broken_seq":null,"count":3,"error":null,"ok":true}` and exits
with 0. A failure exits with 2. `count` gives the length of the validated
prefix. `broken_seq` identifies the first failed check, which can be later than
the original edit. A missing checkpoint fails after the final row. Empty or
missing logs, partial lines, invalid fields and noncanonical bytes also fail.

**Keep a trusted checkpoint.** Any prefix of a hash chain can be internally
valid. The adjacent checkpoint records the final sequence, digest and file size
so removing complete lines or replacing a rehashed tail is detectable against
that checkpoint. Both the chain and v1 certificates use unkeyed hashes. Anyone
who can replace both files can recompute a history or restore an older pair.
They can also disable logging or erase both files before a fresh start.

For a verifiable snapshot, pause writers, verify the pair, and retain the
checkpoint under separate access control with the snapshot identity. At review
time, check the archived pair against the independently retained file.

```sh
python3 -m cheokdo_ledger verify /archive/audit.jsonl --checkpoint /trusted/audit.head
```

The optional check requires both the adjacent head and the trusted file to match
the exact snapshot. It detects rollback of the pair, and also rejects a newer
log with additional entries. Use the matching checkpoint for each archive.
The Python equivalent is `verify_ledger(path, checkpoint=trusted_path)`.
For guidance on restricting access and keeping independent copies, see the
[OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#protection).

Writers serialize cooperating local processes and threads. Each append checks
the tail and checkpoint in bounded space. Run full verification to detect older
same-length edits. Use one stable file path on a local filesystem. Avoid
symlinks, hard links, network shares and external rotation during writes.

The writer syncs the appended line before replacing the checkpoint. A crash can
leave a partial line or a stale checkpoint. If recording fails, the checker
withholds the certificate and commits neither a budget charge nor a replay key.
A decision may already be on disk even if its response never reached the client.
The JSONL log, its checkpoint, SQLite reservations and external actions do
not share a single transaction.
On failure, stop writers, preserve both files, compare with a trusted snapshot
and investigate before resuming. Never rebuild a checkpoint from suspect data
to make verification pass. A valid ledger alone proves neither completeness,
execution, settlement nor the identity of the writer.
