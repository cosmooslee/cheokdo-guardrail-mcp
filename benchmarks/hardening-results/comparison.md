# Shared reservations in the v1 MCP checker

The current base and the integrated checker meet the same 140 attack
expectations and allow the same 52 controls. **The new result is durability.**
On this Windows host the base's opt-in SQLite store could not serve the
synthetic payments. Both integrated durable modes passed all 12 restart
and race trials, allowed 100 new orders and refused 100 cross-client retries.
With no shared store, the two versions continue to reset on restart.
Synchronous persistence increased the cost of successful approvals.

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

On Windows a preliminary run of the intervening v2.4.3 revision with no
system workspace refused SH-B06 and SH-B08. The four comparable measurements
above all use a real private workspace. The runner prefixes the allowed root
and every absolute path in a path trial with the same temporary directory.
It also assigns each stdio trial a fresh temporary database path, preserving
state across frames in that trial only. It clears CHEOKDO_STATE_PATH and
sets CHEOKDO_STATE_DB. The current base ignores that new setting, so it
uses in-memory stdio. The integrated checker uses a temporary database.
The direct ledger and race cases still use in-memory Python guards.
JSONL logging is off. The corpus,
expectations, score calculation and reporting CLI are unchanged from PR #7.
See [measurement details](../adversarial.md). No commands, outbound requests
or payments proposed by the fixtures were executed.

## Latency and correctness

Windows AMD64, Python 3.14.2 on one host. All latency columns show p50 / p95 /
p99 in microseconds using nearest rank. These are wall-clock observations
including errors, subject to scheduling and disk load. Some runs overlapped
local tests. Treat the timings as indicative and repeat on an idle host.

| Fixed corpus | Scenario latency (µs) |
| --- | ---: |
| PR #7 | 215.4 / 441.0 / 9,962.4 |
| Local proposal | 318.8 / 16,130.9 / 25,304.5 |
| Current base | 940.9 / 1,912.9 / 4,136.7 |
| Integrated | 1,293.4 / 17,861.9 / 29,270.7 |

| Version / mode | First payment | Warm approval | Cross-client retry |
| --- | ---: | ---: | ---: |
| Current base / session | 715.6 / 876.6 / 894.8 | 518.8 / 647.8 / 1,068.2 | 612.8 / 728.2 / 794.2 |
| Current base / path | unavailable | unavailable | unavailable |
| Integrated / session | 938.5 / 1,076.9 / 1,112.2 | 675.6 / 849.1 / 979.9 | 791.1 / 931.9 / 1,029.5 |
| Integrated / path | 11,665.4 / 15,305.5 / 21,992.6 | 11,841.8 / 14,055.2 / 15,216.4 | 3,194.8 / 4,137.2 / 4,564.8 |
| Integrated / db | 21,454.5 / 37,607.7 / 42,054.0 | 12,104.7 / 34,391.9 / 40,433.6 | 1,997.3 / 2,325.7 / 2,573.8 |

| Configuration | Restart and race trials | New orders | Correct retry refusals |
| --- | ---: | ---: | ---: |
| Base, memory | 0/12 | 100/100 | 0/100 |
| Base, CHEOKDO_STATE_PATH | 0/12 | unavailable | unavailable |
| Integrated, memory | 0/12 | 100/100 | 0/100 |
| Integrated, CHEOKDO_STATE_PATH | 12/12 | 100/100 | 100/100 |
| Integrated, CHEOKDO_STATE_DB | 12/12 | 100/100 | 100/100 |

On the base, all 36 responses in the Windows durable trials were
`durable_state_unavailable`. The warm-up approval failed, so no valid warm
timings exist. A denial caused by unavailable storage cannot establish
either availability or correct replay detection. This result is specific
to the measured Windows environment. Both integrated SQLite modes
correctly accepted the required orders and denied only the invalid retries.
The base has no CHEOKDO_STATE_DB mode.

A ping precedes each first payment so process startup is excluded. The warm
probe primes four processes on one state path, then alternates new orders
and same-order retries with different request tokens. In memory each client can
accept the same order. Both durable modes share state across clients. The separate restart and race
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

The separate 187-case blind v2 suite uses explicitly fresh memory guards
after restart. With both versions, 128/130 attack expectations pass.
The two misses are restart budget reset and restart order replay. The
base allowed 57/57 controls. The integrated checker allowed 56/57. It
refused `post_placeholder_token_example`, a key-shaped value inside an
outbound example. Conservative credential handling can block legitimate
examples. Changing this benchmark to use persistence would conceal the
remaining default behavior. The restart and race probes above report
opt-in behavior separately.

On Windows, full unittest discovery on the base found 233 tests, 46
failures, six errors and seven platform skips. These included canonical
line endings, missing filesystem roots and durable storage failures.
The integrated suite ran 313 tests, with 306 passing and seven Linux or
POSIX checks deferred to CI. Cycles that fail to initialize storage must
be investigated before rollout.

## Measured sources

SHA-256 uses LF line endings. The local proposal revision was recorded on a
separate local branch. Its checker digest identifies the unmerged snapshot.
The integrated revision identifies the code before the evidence commit.

| Checker | Source revision | mcp_server.py SHA-256 |
| --- | --- | --- |
| PR #7 | `1b7cc72c2ec362d8c9f3a716a743fc2b300d379d` | `33e18f6fc1d823a9f5d7bcc5c076154c2d7bec2ce03a1c25138cbbf8d6c62062` |
| Local proposal | `7565f2ca45ab6cdb5528f20255c553d8b6594a42` | `a853016606c6aa012f6a299d0a2d40c6b8b0e1f4d8e19b3e2c144244a25a611d` |
| Current base | `71abe99a25fada89d396c83bfa6ae2d0d016cf98` | `305c4a6260513eaa84c8504c35c97d1abc2178386f413e8707a4569f18593241` |
| Integrated | `927426429abb676ea840595a3be9a888429ab9d9` | `8a97e7f943a5665d2fa1b8b31c0db70dccd827cfdb26bd69a8b6ce98fc295e9e` |

| Shared benchmark file | SHA-256 |
| --- | --- |
| `adversarial_cases.py` | `a358173537af9e2d9f27582506a7a56372af5c404379b4c0778e39c508addbe8` |
| `adversarial.py` | `07870c7ef8c02716a77ce014b927a82f958afd5fef8a28bc9cafb79215f97ffe` |
| `owasp_agentic_redteam.py` | `987b8b47775917856ab70d2a592a243e2ea9a0101d740c02462a9a94d3d4948a` |
| `ledger_clients.py` | `8f31fa88888ad02e70389e06730cb6a6acde8f7857a3275435c66dd201d163ff` |
| `ledger_steady.py` | `22abdccc2fb3b0cdc058808babf586b102b5ae37657599a5cd465e31c1e24507` |

## Reproduce

From this branch, use an isolated checkout of the base and copy only the
shared runners into it. Use a Python environment with the separate v2
requirements for full test discovery. The benchmark scripts need only
the standard library. Run the commands on an idle host for latency comparisons.

```sh
set -eu
work=$(mktemp -d)
echo "$work"
git worktree add --detach "$work/base" 71abe99a25fada89d396c83bfa6ae2d0d016cf98
cp benchmarks/adversarial.py benchmarks/ledger_clients.py benchmarks/ledger_steady.py "$work/base/benchmarks/"
export CHEOKDO_LEDGER_PATH=""
for version in base integrated; do
  (
    if [ "$version" = base ]; then cd "$work/base"; fi
    out="$work/results-$version"
    mkdir "$out"
    unset CHEOKDO_STATE_PATH CHEOKDO_STATE_DB
    python3 benchmarks/guardrail_100.py
    modes="session path"
    if [ "$version" = integrated ]; then modes="session path db"; fi
    for mode in $modes; do
      python3 benchmarks/ledger_clients.py --repeat 3 --backend "$mode" --output "$out/$mode-clients.json"
      if ! python3 benchmarks/ledger_steady.py --backend "$mode" --output "$out/$mode-steady.json"; then
        echo "No completed timing run for $version / $mode" >&2
        [ "$version/$mode" = base/path ] || exit 1
      fi
    done
    python3 benchmarks/owasp_blind_v2.py --output-dir "$out"
    python3 benchmarks/owasp_agentic_redteam.py --repeat 25 --output-dir "$out"
    python3 benchmarks/owasp_agentic_redteam.py --check --output-dir "$out"
  )
done
unset CHEOKDO_STATE_PATH CHEOKDO_STATE_DB
python3 -W error -m unittest discover -s tests -v
python3 benchmarks/owasp_agentic_redteam.py --check --output-dir benchmarks/hardening-results
```

Use the archived reports under `benchmarks/results` only with their original
sources. The offline checker validates consistency. It cannot authenticate the host.
