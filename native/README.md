# Native escrow execution core

The Rust library has no Cargo dependencies. It compiles a fixed order catalog, validates
each request against its ledger and principal, and groups exact integer charges
by ledger in ascending lock order. P2-F drives execution through synchronous
storage callbacks. P2-G executes through a persistent libpq connection. PostgreSQL independently enforces spending
limits, order consumption and durable transitions. Repeating a plan is safe
only because the database checks it again. The caller must authenticate the
principal and bind the plan to the verified catalog scope before execution.

## Build and verify

Run in `native/` with Rust 1.88 or newer, Cargo, the system libpq.so.5 and
OpenSSL 3 libcrypto (Ubuntu packages `libpq5` and `libssl-dev`). The Linux library is
`target/release/libnomos_native.so`.

```sh
cargo build --locked --offline --release
cargo test --locked --offline
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
```

## C interface

```c
#include <stddef.h>
#include <stdint.h>
typedef struct Engine Engine;
Engine *nomos_new(const uint8_t *data, size_t len);
ptrdiff_t nomos_plan(const Engine *engine, const uint8_t *data, size_t len,
                     uint8_t *out, size_t cap);
typedef int32_t (*NomosCallback)(void *ctx, uint8_t action,
                                 const uint8_t *plan, size_t plan_len);
int32_t nomos_execute(const Engine *engine, const uint8_t *data, size_t len,
                      uint8_t atomic, NomosCallback callback, void *ctx);
void nomos_free(Engine *engine);
```

Inputs are ASCII records with exactly one LF after every row and no NUL
terminator. Validate user fields before assembling rows. Reject separators and
line breaks inside fields so a single request cannot supply extra records.

- `nomos_new` accepts 1–1,000,000 rows of
  `ledger_id|order_id|principal|carrier|amount` across up to 64 ledgers.
  Ledger IDs use 32 lowercase hex digits. Order IDs, principals and carriers
  follow `[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}`. Prices use canonical positive
  decimal integers up to 10¹⁵ KRW. Each ledger must have distinct order IDs.
  The library owns the compiled snapshot. Invalid catalogs return NULL.
- `nomos_plan` accepts 1–128 rows of `ledger_id|principal|order_id`. Unknown
  orders, principal mismatches and repeated ledger/order pairs reject the
  entire group. The result is compact JSON with one
  `[ledger_id,total_krw,[ordinal,...]]` per ledger. Ordinals are zero-based
  positions after sorting each ledger's order IDs under PostgreSQL
  `COLLATE "C"`. Within each ledger the result preserves request order.
  Keep sums in 64-bit integers. Even a valid plan may exceed available funds.
- A positive `nomos_plan` result counts bytes written with no trailing NUL.
  An 8,192-byte buffer covers all valid plans. Negative returns leave the
  output unchanged. Discard prior contents on any error. Codes are −1 for
  invalid arguments or rejected requests, −2 for insufficient space and −3
  for a caught Rust panic.

Pass each non-null input as a single allocation readable and immutable for
the specified length until the call returns. The output must be an exclusive,
disjoint writable allocation of at least `cap` bytes. Concurrent calls may
share an engine with separate output buffers. The caller must keep a live
handle for all in-flight calls, wait for them to finish, then call
`nomos_free` exactly once. Freeing NULL is harmless. A forged pointer, stale
handle, double free or concurrent destruction causes undefined behavior.
Panic handling cannot recover invalid memory access or allocator exhaustion.

## Execution protocol

`nomos_execute` validates the entire group using the same format as
`nomos_plan`. It calls the trusted storage adapter synchronously, passing the
same read-only plan to every phase. Use a distinct context for each execution.
The adapter must bind the frame ID, scope, signatures and provider result to
the plan and confirm the durable commit before returning a positive status.

| Mode | Action | Adapter operation | Accepted acknowledgement | Next step |
| --- | ---: | --- | --- | --- |
| 0 | 1 | Claim and hold the budget | 1 | Issue |
| 0 | 2 | Issue a signed receipt | 1 | Finish |
| 0 | 2 | Detect a competing receipt | 2 | Reconcile |
| 0 | 3 | Finish settlement | 1 | Return 1 |
| 0 | 4 | Reconcile the winning receipt | 1 or 3 | Return that result |
| 1 | 5 | Execute and settle the transactional simulator in one commit | 1 | Return 1 |

Return 1 means confirmed settlement. Return 3 means a confirmed permanent
refusal. Invalid inputs or an unsupported mode return −1 before execution.
A missing callback or any unexpected acknowledgement returns −2. A caught
Rust panic returns −3. The core never retries. When an outcome is uncertain,
look up the original durable frame before taking further action. Earlier phases
may already have committed. Reserve mode 1 for effects entirely within the
same transaction.

The callback and context must remain live until `nomos_execute` returns.
The adapter may copy plan bytes, but cannot modify them or retain their pointer
after returning. It must keep the engine alive and immutable. Never propagate
an exception or unwind across the ABI. In a Python ctypes adapter, catch
`BaseException`, save the error in the context, return a negative acknowledgement
and re-raise on the Python side only after the native call ends.

## P2-G direct session

See [the service guide](../docs/postgres-p2g.md) and the matching ctypes
declarations in `nomos_v2/direct.py`. A trusted worker owns the libpq session.
It must serialize dispatch and close, and open a separate session per process.

```c
typedef struct Session Session;
typedef struct {
    uint64_t timings[4];
    uint8_t id[30];
    uint8_t count;
    uint8_t positions[128];
} Reply;
Session *nomos_session_open(const Engine *engine, const char *dsn,
    const char *site, const char *scope, const uint8_t issuer[32],
    const uint8_t provider[32], uint8_t sync, uint8_t atomic);
int32_t nomos_dispatch(Session *s, const uint8_t *data, size_t len, Reply *out);
void nomos_session_close(Session *s);
```

The three C strings must be NUL-terminated. The two raw private seeds
must each have exactly 32 readable bytes. Keep their buffers alive throughout
open. The session holds a shared reference to its catalog. Open returns NULL
on failure. Close a non-null handle once. Sync and atomic must be 0 or 1.
Sync 0 only works with explicitly non-replicated test grants.

Supply a zero-initialized output disjoint from all live inputs. Dispatch
returns 1 on a confirmed settlement. Code 2 means a competing ticket needs
independent verification and reconciliation. For either positive result,
the 30 ASCII hex bytes and the two-digit hex position for each caller
identify the operation. Timings are monotonic nanosecond durations for
planning and issuer proof, claim, provider proof and recording, then settlement.
Atomic mode includes both proofs in the first duration and all writes in the
second. Only read output on a positive result. Code −1 rejects the request
and −2 indicates the claim failed a prerequisite. Code −3 means uncertainty.
Discard the session, audit the original keys and reconcile before proceeding.
A failed later stage cannot be treated as a fresh rejection.
