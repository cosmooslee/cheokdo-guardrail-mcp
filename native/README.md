# Native escrow planner

The dependency-free Rust library compiles a fixed order catalog, validates
each request against its ledger and principal, and groups exact integer charges
by ledger in ascending lock order. PostgreSQL independently enforces spending
limits, order consumption and durable transitions. Repeating a plan is safe
only because the database checks it again. The caller must authenticate the
principal and bind the plan to the verified catalog scope before execution.

## Build and verify

Run in `native/` with Rust 1.88 and Cargo. The Linux library is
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
- A positive result is the number of bytes written with no trailing NUL.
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
