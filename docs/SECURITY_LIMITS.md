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
| Files and networks | A path prefix check cannot resolve filesystem aliases or prevent changes between checking and opening. URL checks cannot pin the eventual connection, follow every redirect or enforce network policy. DNS resolution is off by default. |
| Spending and replay | The per-action limit is supplied by the caller. Since v2.4.3 the stdio server keeps one in-memory `BudgetLedger` (USD 100 session cap) and `ReplayGuard` (idempotency_key/nonce plus financial `order_id`) per process: one stdio process is one session, and these reset on restart or when a new process is started. From v2.4.5 the opt-in durable state (`state_path=...`, `--state-path`, or `CHEOKDO_STATE_PATH`) binds both guards to one local SQLite file shared atomically across restarts and concurrent processes, failing closed on a corrupt or unwritable file; the default without a state path is unchanged. Direct `verify_action` callers remain stateless unless they pass `ledger`/`replay_guard`/`state_path` themselves. A caller can still choose another per-call limit, floating-point amounts have rounding limits, and the durable file is only as protected as its directory permissions. |
| Transport framing | From v2.4.3 a frame over 65,536 UTF-8 bytes before the newline or deeper than 64 container levels (counting the request as level 1) is rejected with a JSON-RPC error instead of being processed. Malformed JSON (-32700), invalid request shapes (-32600) and missing or wrongly typed tool arguments (-32602) are rejected before verification. Oversized input is not parsed. |
| Confusable hosts and stated intent | A URL whose hostname changes under Unicode/confusable folding (e.g. Cyrillic lookalikes) is refused. When a payload declares the user's task (`user_task` and equivalents), an effectful action the task never asked for is refused; without such a field the checker cannot know the user's intent. |
| Availability | The checker cannot prevent process termination, storage exhaustion, lock contention or loss of a response. A caller must treat errors, timeouts and missing responses as failures to authorize. |

Enforce permissions and limits at the actual execution boundary. Use a trusted
policy, constrained credentials and independent controls on the filesystem,
network and spending provider. The separate [v2 dispatch preview](dispatch-v2.md)
has its own state and threat model. Enabling this log does not activate v2.

The [offline scorecard](../benchmarks/results/owasp_agentic_redteam.md) records
unexpected approvals, errors and false positives on the fixed benchmark.
Since v2.4.3 the stdio loop answers malformed frames with JSON-RPC errors
instead of terminating; a caller must still reject the pending action on EOF
or timeout. An absent log entry cannot establish that a request was never sent.

## What gets recorded

Audit logging is opt-in. Set `CHEOKDO_LEDGER_PATH` in the environment of
`python3 mcp_server.py` with both modules available. Use an existing private local
directory controlled by the operator. The isolated single-file Mac installer
ships only the advisory checker. Leave this variable unset for that deployment.
For embedded use, pass `audit_ledger=AuditLedger(path)` to `verify_action` or
`handle_rpc`. The stdio tool schema, response certificate and stdout framing
stay unchanged.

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
  clock. `latency_us` measures the check before hashing and audit I/O.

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
time, use that trusted checkpoint beside a copy of the matching log. A stale
checkpoint cannot attest to later events. For guidance on restricting access and
keeping independent copies, see the [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#protection).

Writers serialize cooperating local processes and threads. Each append checks
the tail and checkpoint in bounded space. Run full verification to detect older
same-length edits. Use one stable file path on a local filesystem. Avoid
symlinks, hard links, network shares and external rotation during writes.

The writer syncs the appended line before replacing the checkpoint. A crash can
leave a partial line or a stale checkpoint. If recording fails, the checker
withholds the certificate and commits neither a budget charge nor a replay key.
A decision may already be on disk even if its response never reached the client.
The two files, in-memory guards and external execution do not share a transaction.
On failure, stop writers, preserve both files, compare with a trusted snapshot
and investigate before resuming. Never rebuild a checkpoint from suspect data
to make verification pass. A valid ledger alone proves neither completeness,
execution, settlement nor the identity of the writer.
