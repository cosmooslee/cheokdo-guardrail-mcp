# P2-H · Bounded PostgreSQL waits and provider reconciliation

Experimental opt-in. The default MCP entry point is unchanged. Track the
candidate, results and missed targets in [PR 1](https://github.com/cosmooslee/nomos-guardrail-mcp/pull/1).
Use the Linux prerequisites, disposable PostgreSQL 16 pairs and fresh books
from [P2-G](postgres-p2g.md). Rebuild the native library and run
`FrameEngine.install(shards)` with the revised SQL before testing.

## Commit boundaries

The staged simulator still has three separate synchronous commits. The
single-transaction simulator remains a separate workload. Multi-ledger
writes lock balances in ledger ID order and check headroom on update.
The page update proves the price and distinct position count per ledger.
The DB must acknowledge the whole statement and return to idle before
the next phase. The Rust worker reuses encoded parameters, waits for socket
readiness and discards a session on a warning, lost connection or expiry.

`DirectEngine(..., dispatch_timeout_ms=15000)` accepts 1 through 60000.
The clock covers the native call including all phases. It excludes startup,
queue and lock waiting before that call and exceptional Python recovery.
The existing server statement limit still applies. The timed ABI reports
-4 for expiry and the original ABI maps this to -3. Treat both as uncertain.
The server can still finish after disconnect. Reopen on a fenced healthy
writer, audit the original order and reconcile by its frame ID. Never
resubmit an effect on timeout. A lost claim acknowledgement can leave no
visible claim. Confirm writer recovery before resolving that case.

## External provider (one order per frame)

The separate adapter requires its own sealed scope and provider key. Never
mix it with a local simulator, another tenant or another provider. The worker
has only the provider **public** key. The operator fixes the authenticated
principal, endpoint and key bindings outside model input. The provider must
verify the signed command, check its own pinned issuer and scope, and bind
each idempotency key to the original terms. It must atomically arbitrate
dispatch and permanent refusal in the same durable store as the effect.
A lookup is read-only. An absent order or HTTP error cannot release funds.
The fixture in `pgtests/test_provider.py` demonstrates the wire contract.

```python
from contextlib import closing
from nomos_v2.provider import ExternalDispatch, HttpsProvider, Pending

def dispatch_one(shards, issuer, provider_public, operator_url, principal, job):
    with closing(ExternalDispatch(shards, issuer, provider_public,
                                  HttpsProvider(operator_url))) as service:
        try:
            return service.dispatch(shards[0].ledger_id, principal, job)
        except Pending as error:
            return {"state": "PENDING", "fid": error.fid}
```

After restart, audit the original order to retrieve its operation ID.
Use `service.recover(fid)` with the first 30 characters. A durable ticket
allows recovery offline. Otherwise the service requests a signed lookup.
Only an operator with authority to permanently refuse an unexecuted order
may use `service.refuse_if_absent(fid)`. Keep unresolved holds for review.
The HTTP timeout is per socket operation. The demonstration uses a temporary
loopback HTTPS endpoint and a separate SQLite effect store. It does not
certify a carrier, payment processor or ERP.

## Reproduce

Run from the repository root in the environment described in P2-G.
Each command creates disposable local databases. Use the exact P2-D
checkout at `2cd7dd8d512bcd9d95adba85255f2258fe723a4f` for comparison.

```bash
python -W error -m benchmarks.pg_provider_fault
python -W error -m benchmarks.pg_native_fault --direct
python -W error -m benchmarks.pg_native_compare --direct --strict-h \
  --baseline ../baseline-p2d --nodes 4 --waves 100 --rounds 2
python -W error -m benchmarks.pg_endurance --orders 10000 --strict-slo
```

Compare 100 concurrent callers through notification after settlement.
Include cold waves. Alternate the order of the two engines. Use both
20 and 100 waves per trial and both staged and `--atomic` profiles. The
original gate requires a 100× ratio and P95 at most 5 ms. CI also requires
P95 at most 3 ms and P99 at most 5 ms, per trial and in aggregate.
`outside_phases` includes scheduling, queueing, boundary overhead and
notification. Phase percentiles cannot be added to reconstruct the total.

For the volume experiment the explicit push marker `[endurance-100m]`
starts 20 isolated shards. Each has ten fresh 500,000-order windows. Every
window also interrupts 100 orders between ticket and settlement, promotes a
standby, restores replication and checks all receipts and balances. The
interrupted orders are counted separately and excluded from latency.
A successful shard certifies completion of its checks only. Retrieve the
base64 gzip JSON after `endurance evidence` in each trusted job log. Decode
each to a separate file and run the combined latency gate once.

```bash
python -W error -m benchmarks.pg_endurance --orders 100000000 \
  --window-orders 500000 --shards 20 --campaign "$GITHUB_SHA" \
  --combine evidence/*.json --strict-slo
```

The merger checks campaign, exact coverage and histogram consistency.
It reports conservative pooled bounds and exact worst-window tails.
The rate divides orders by summed active dispatch time. Provisioning,
audit, recovery and promotion time are outside that throughput measure.
A single worker can set `--min-dispatch-seconds 86400` for an active
dispatch floor across fresh windows. Parallel work cannot satisfy that
floor. Neither protocol proves 24 hours of continuous operation on one
cluster. Independent hosts, fencing under real network partitions and
a separately qualified provider remain release requirements.
