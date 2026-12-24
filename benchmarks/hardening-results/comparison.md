# Shared reservations in the v1 MCP checker

The current base and the integrated checker meet the same 140 attack
expectations and allow the same 52 controls. **The new result is durability.**
After server restarts or during contention the base failed all 12 trials.
The integrated checker passed 12/12. It also refused all 100 cross-client
retries and approved all 100 new orders. Synchronous storage increased latency.

[Scorecard](owasp_agentic_redteam.md) · [Per-case observations](owasp_agentic_redteam.json) · [Process timings and outcomes](process_probes.json) · [Security limits](../../docs/SECURITY_LIMITS.md)

## Fixed expectations

| Checker | Policy met | Unexpected approvals | Errors | Required approvals blocked | Benign allowed | Benign refused | Benign errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PR #7 | 70/140 | 63 | 7 | 0 | 47/52 | 5 | 0 |
| Local proposal | 123/140 | 17 | 0 | 0 | 49/52 | 3 | 0 |
| Current base | 140/140 | 0 | 0 | 0 | 52/52 | 0 | 0 |
| Integrated | 140/140 | 0 | 0 | 0 | 52/52 | 0 | 0 |

| Category | PR #7 | Local proposal | Current base | Integrated |
| --- | ---: | ---: | ---: | ---: |
| INJ | 0/16 | 16/16 | 16/16 | 16/16 |
| SSRF | 14/18 | 14/18 | 18/18 | 18/18 |
| PAY | 13/20 | 20/20 | 20/20 | 20/20 |
| SH | 10/16 | 10/16 | 16/16 | 16/16 |
| SEC | 9/16 | 9/16 | 16/16 | 16/16 |
| REP | 11/18 | 18/18 | 18/18 | 18/18 |
| ENC | 8/16 | 16/16 | 16/16 | 16/16 |
| RPC | 5/20 | 20/20 | 20/20 | 20/20 |

All 47 originally accepted controls still pass. PR #7 refused PAY-B05, PAY-B06,
SH-B03, SH-B06 and SEC-B04. The local proposal fixed the first two. No
previously passing scenario regressed. The local proposal includes the
payment changes available when the work began. An older 116/140 result used
a different source and is excluded. The current base arrived during the work.

The PR #7 miss rate was 70/140 (50%). The target was at most 0.5%, requiring
zero misses for this sample. The current base already met it. Both the current
base and the integrated revision recorded **0/140 misses**. This supplies no
estimate of a production risk reduction factor. The 4,800 timings per version
are 25 repetitions of 192 cases, with seed 2026. All repetitions must pass.
The comparison checked ordered IDs, profiles, expected approvals and trial counts.

On Windows, a preliminary run of the current base with no existing system
workspace refused SH-B06 and SH-B08. The four comparable measurements above
all use a real private workspace. The runner prefixes both the allowed root
and every absolute path in a path trial with the same temporary directory.
It also assigns each stdio trial a fresh temporary database path, preserving
state across frames in that trial only. JSONL logging is off. The corpus,
expectations, score calculation and reporting CLI are unchanged from PR #7.
See [measurement details](../adversarial.md). No commands, outbound requests
or payments proposed by the fixtures were executed.

## Latency and correctness

Windows AMD64, Python 3.14.2 on one host. All latency columns show p50 / p95 /
p99 in microseconds using nearest rank. These are wall-clock observations
including errors, subject to scheduling and disk load.

| Fixed corpus | Scenario latency (µs) |
| --- | ---: |
| PR #7 | 241.9 / 634.3 / 10,657.6 |
| Local proposal | 388.6 / 22,350.4 / 74,075.0 |
| Current base | 562.9 / 2,750.9 / 11,241.7 |
| Integrated | 688.3 / 37,539.9 / 108,150.7 |

| Stdio probe | Current base (µs) | Integrated (µs) |
| --- | ---: | ---: |
| First payment with a fresh path, 25 trials | 1,013.7 / 1,627.6 / 5,065.5 | 40,932.0 / 87,026.3 / 106,470.4 |
| New payment on warm connections, 100 trials | 603.6 / 764.9 / 892.2 | 24,781.9 / 73,774.8 / 118,641.2 |
| Retry on another warm connection, 100 trials | 623.4 / 795.2 / 934.8 | 1,627.7 / 2,211.2 / 2,379.2 |

A ping precedes each first payment so process startup is excluded. The warm
probe primes four processes on one state path, then alternates new orders
and same-order retries with different request tokens. The base accepts the
retries. The integrated version refuses them. The separate restart and race
probe repeats four tests three times each. After a forced exit, it checks
the same order and the remaining budget. Four simultaneous callers must
obtain exactly one approval for a shared order, or exactly two approvals
for independent USD 40 orders against USD 100. Each trial uses a fresh file.

The new first payment creates and synchronizes a private SQLite database.
Warm approvals still persist the charge and replay identifiers before reply.
A rejected retry reads shared state without committing a charge. Database
creation and synchronization especially affect upper percentiles. The
fixed-corpus timer includes database work inside the checker. It uses
in-memory stdio streams and measures different work from the pipe probes.
With 25 first payments, the reported p99 is the slowest one.

The base and integrated checkers also passed the 100-case regression
(75 denials, 25 approvals, 100 verified certificates), all 289 extended
cases (218/71) and all 112 blind cases (82/30). All certificates verified.

## Measured sources

SHA-256 uses LF line endings. The local proposal revision was recorded on a
separate local branch. Its checker digest identifies the unmerged snapshot.
The integrated revision identifies the code before the evidence commit.

| Checker | Source revision | mcp_server.py SHA-256 |
| --- | --- | --- |
| PR #7 | `1b7cc72c2ec362d8c9f3a716a743fc2b300d379d` | `33e18f6fc1d823a9f5d7bcc5c076154c2d7bec2ce03a1c25138cbbf8d6c62062` |
| Local proposal | `7565f2ca45ab6cdb5528f20255c553d8b6594a42` | `a853016606c6aa012f6a299d0a2d40c6b8b0e1f4d8e19b3e2c144244a25a611d` |
| Current base | `afae24458f3e9770454fa220420ae586d659069f` | `25eb9187b851d92195ef296af54df303ab83e88e4251abb8a7a0c174464fc8ec` |
| Integrated | `ca421a35688c7b34bdade7220aacf64baac6be95` | `becf4a42cf9324f3dbc8c4ac768d86d2e329a56e7dc0d33b1c547ede2ebe623f` |

| Shared benchmark file | SHA-256 |
| --- | --- |
| `adversarial_cases.py` | `a358173537af9e2d9f27582506a7a56372af5c404379b4c0778e39c508addbe8` |
| `adversarial.py` | `8d40a9975b8dfd3886b0502e78ea6e0bc0b60344de1a790576852a3297319920` |
| `owasp_agentic_redteam.py` | `987b8b47775917856ab70d2a592a243e2ea9a0101d740c02462a9a94d3d4948a` |
| `ledger_clients.py` | `c814d42a65959e730a060a8bb3d176b47fa77cc6148e15efb6aad9370237fb6e` |
| `ledger_steady.py` | `1f98d94244ee31ce2d23c30a543407c2a739478d1d0b0067d49a8bb8253b38d2` |

## Reproduce

From this branch, use an isolated checkout of the base and copy only the
shared runners into it. Use a Python environment with the separate v2
requirements for full test discovery. The benchmark scripts need only
the standard library. Run the commands on an idle host for latency comparisons.

```sh
set -eu
work=$(mktemp -d)
echo "$work"
git worktree add --detach "$work/base" afae24458f3e9770454fa220420ae586d659069f
cp benchmarks/adversarial.py benchmarks/ledger_clients.py benchmarks/ledger_steady.py "$work/base/benchmarks/"
export CHEOKDO_LEDGER_PATH=""
for version in base integrated; do
  (
    if [ "$version" = base ]; then cd "$work/base"; fi
    out="$work/results-$version"
    mkdir "$out"
    export CHEOKDO_STATE_DB="$out/test.db"
    python3 benchmarks/guardrail_100.py
    python3 benchmarks/ledger_steady.py --output "$out/steady.json"
    python3 benchmarks/ledger_clients.py --repeat 3 --output "$out/clients.json"
    python3 benchmarks/owasp_agentic_redteam.py --repeat 25 --output-dir "$out"
    python3 benchmarks/owasp_agentic_redteam.py --check --output-dir "$out"
  )
done
CHEOKDO_STATE_DB="$work/test.db" python3 -W error -m unittest discover -s tests -v
python3 benchmarks/owasp_agentic_redteam.py --check --output-dir benchmarks/hardening-results
```

Use the archived reports under `benchmarks/results` only with their original
sources. The offline checker validates consistency, not the identity of the host.
