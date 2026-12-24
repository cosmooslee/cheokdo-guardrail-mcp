# Four clients, one dispatch budget

A freight desk needs to book a truck once even when an agent retries an
uncertain dispatch or several clients request the same load. This experiment
uses **synthetic data only**. It runs on one machine with disposable PG16
primary and standby pairs, four in-process MCP workloads, an isolated
reviewer and a simulated carrier with a separate SQLite effect store.
The default run scripts both decisions with a fresh test key. No desktop
application, payment rail, Qatom service or production credential is used.

## Decision and evidence flow

```mermaid
flowchart TD
  A[Four MCP test clients] --> B[Broker and sealed order]
  B --> C{Above KRW 50000?}
  C -->|No| F[PostgreSQL atomic claim]
  C -->|Yes| D[Alex Park signs exact terms]
  D -->|Approve| F
  D -->|Refuse or missing| E[Stop before dispatch]
  F -->|No capacity or no sync| E
  F -->|Confirmed| G[HTTPS test fleet]
  G --> H[Signed receipt]
  G -->|Lost reply| I[Hold and look up original]
  I --> H
  H --> J[Verify and settle once]
  J --> K[Signed evidence file]
  E --> K
  K --> L[Offline check with separate pin]
```

The authority signs a fixed KRW 120,000 mandate. The book disallows
top-ups in this experiment. A separate reviewer key approves or refuses
an exact order above KRW 50,000. Each decision includes the mandate
fingerprint, named reviewer, order ID, principal, carrier, currency and
amount. MCP has no decision-writing method. A client cannot approve itself.
Order terms come from the verified catalog. Rust maps them to a single
ordinal and amount. The original P2-H transaction still arbitrates capacity
and single use. An unconfirmed outcome leaves the original amount held.

## Reproduce on an isolated test machine

Use a non-root Linux account, Python 3.11+, a Rust toolchain, libpq,
libsodium and PostgreSQL 16 server binaries on PATH. Choose a new output
directory. Run from a trusted checkout with no production environment or
credentials. The drill creates and stops disposable processes on loopback.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-pg.txt
cargo build --manifest-path native/Cargo.toml --offline --release --locked
export PATH="/usr/lib/postgresql/16/bin:$PATH"
.venv/bin/python -m benchmarks.trust_lab --out ./trial
```

Open `trial/index.html` locally. The page refreshes during the drill.
After the final check it offers an English or Korean two-minute replay
with twelve selectable checkpoints. The clock is for playback. Each
measured stage includes checks and may include setup or a failover.
It is not a request-latency percentile. For a prompted test, add
`--interactive` with a fresh output directory. Review the terms, type
`refuse` for the 55,000 job and `approve` for the 60,000 job. Any different
choice stops this scripted trial. This is a role-play, not identity proof.

| Exercise | Required observation |
| --- | --- |
| Lost HTTPS reply and duplicate | One effect, KRW 30,000 held |
| Standby outage, then promotion | No new dispatch during the outage, original hold survives |
| Signed lookup | One recovery lookup, original KRW 30,000 settled |
| Missing and refused decisions | Both attempts stopped without spending |
| Authorized KRW 60,000 order | Four clients each send 25 requests, one new effect |
| KRW 50,000 request with KRW 30,000 left | Denied even though within the automatic limit |
| Last KRW 30,000 | Three provider effects in total, KRW 120,000 settled, nothing held |

## Independent check

Obtain the 64-character mandate pin printed by the trusted run separately
from the JSON being checked. The file alone cannot establish who the issuer
is. On an offline machine with the reviewed source and `cryptography` from
`requirements-v2.txt` already installed, set PIN to that value and run

```sh
python3 -B -E -s -m nomos_v2.trust_proof trial/proof.json --pin "$PIN"
```

A successful run returns JSON with `verified` set to true. Invalid evidence
exits nonzero. The verifier needs no database, native library, private key,
provider or network. It checks the signed delegation, the exact reviewer
decisions, original P2-H claims and provider receipts, unique orders, prices,
the signed step chain, final issuer seal and the expected scenario totals.
Test a copy with one receipt altered. Keep the pin unchanged. The verifier
must reject that copy. The trust model is narrow. The issuer attests to
observations such as blocked requests. The provider signs terminal outcomes.
A signed test report does not independently prove that no off-channel events
occurred. The HTML displays generated results and never authorizes an action.

## Boundaries and next steps

The reviewer, authority and provider are separate keys inside an isolated
test harness. The client labels share one OS identity. The runtime decision
cache is in memory and resets locked on restart. The proof verifier checks
this specific demonstration. It is not a general-purpose audit of live books.
A production deployment would need authenticated users, a protected approval
service with durable non-conflicting decisions, controlled revocation and a
fixed allocation per mandate. The production launcher remains unchanged.
The [operator profile](action-profiles.md) covers other proposed tool calls
and never dispatches orders. The [P2-D](postgres-p2d.md) and
[P2-E](postgres-p2e.md) measurements retain their original limits.
