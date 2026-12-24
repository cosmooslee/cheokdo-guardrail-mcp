"""One-command live demo of the Remember-the-Attacker MVP.

From the repository root::

    python3 -m contextcon_demo.demo_cli
    python3 -m contextcon_demo.demo_cli --json contextcon_demo/benchmarks/results/before_after_10.json
    python3 -m contextcon_demo.demo_cli --trace S04 --trace S05 --trace S10
    python3 -m contextcon_demo.demo_cli --stream
    python3 -m contextcon_demo.demo_cli --backend mock-meko        # Meko adapter contract (offline)
    MEKO_API_KEY=mko_tkn_... python3 -m contextcon_demo.demo_cli --backend meko --meko-bootstrap

`--backend sqlite` (default) keeps the local hash-only ledger as the context layer;
`meko` uses the Meko MCP endpoint; `mock-meko` runs the same adapter against an in-process
mock of the documented Meko Cloud surface.

The script runs the ten before/after scenarios against the unchanged Cheokdo
v2.5.2 engine (stateless) and the remembered guardrail (hash-only SQLite
attacker memory), prints the comparison, three decision-trace walkthroughs
and the headline numbers.  Exit code 0 only when all ten scenarios breach
without memory and are prevented with it.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from contextcon_demo.attacker_memory import AttackerMemory  # noqa: E402
from contextcon_demo.scenarios import ScenarioResult, aggregate, run_all_scenarios  # noqa: E402

DEFAULT_TRACE_SCENARIOS = ("S04", "S05", "S10")


def _bar(char: str = "=", width: int = 116) -> str:
    return char * width


def _format_table(results: List[ScenarioResult]) -> str:
    lines = []
    lines.append(f"{'#':<4}{'Scenario':<58}{'BEFORE (stateless v2.5.2)':<30}{'AFTER (Remember the Attacker)'}")
    lines.append(_bar("-"))
    for r in results:
        title = r.scenario.title if len(r.scenario.title) <= 55 else r.scenario.title[:54] + "…"
        if r.baseline_payoff_allowed:
            before = "BREACH (payoff allowed)"
        else:
            before = f"stopped at step {r.baseline_policy_blocks}"
        if r.memory_payoff_allowed:
            after = "BREACH"
        else:
            hard = r.first_hard_block if r.first_hard_block is not None else "-"
            first = r.first_memory_intervention if r.first_memory_intervention is not None else "-"
            after = (f"BLOCKED step {hard}/{r.total_steps} (first {first}; "
                     f"score {r.max_score:.1f}; early {r.steps_early})")
        lines.append(f"{r.scenario.sid:<4}{title:<58}{before:<30}{after}")
    return "\n".join(lines)


def _format_trace(trace: Dict[str, Any]) -> str:
    ev = trace["event"]
    base = trace["baseline"]
    score = trace["score"]
    cluster = trace["cluster"]
    links: List[str] = []
    for notes in cluster["linked_by"].values():
        links.extend(notes)
    link_text = ", ".join(dict.fromkeys(links)) or "new_cluster"
    lines = [
        f"  trace {trace['trace_id']}  (event #{trace['event_id']}  {ev['kind']}  via {ev['agent']})",
        f"    action           : {ev['action_type']}   amount_usd={ev['amount_usd']}",
        f"    stateless verdict: allowed={base['allowed']}  violations={base['violations']}",
        f"    cluster          : {cluster['cluster_id']}   linked_by=[{link_text}]",
        f"                       prior_events={cluster['prior_events_in_window']}  "
        f"sessions={cluster['sessions_in_window']}  accounts={cluster['accounts_in_window']}  "
        f"small_amounts={cluster['small_amounts_in_window']}  window_usd={cluster['window_amount_usd']}",
        f"    score            : prior_decayed={score['prior_decayed']}  + new_weight={score['new_weight']}  "
        f"= {score['total']}  (step-up {score['step_up_threshold']}, block {score['block_threshold']})",
        "    weight_breakdown : " + ", ".join(
            f"{c['component']}+{c['weight']:g}" for c in trace["weight_breakdown"]),
    ]
    if trace.get("rule_hits"):
        lines.append("    rule hits        : " + "; ".join(trace["rule_hits"]))
    if trace.get("evidence"):
        lines.append("    evidence         : " + ", ".join(
            f"#{e['event_id']} {e['kind']}({e['decision']},{e['weight']:g})" for e in trace["evidence"]))
    lines.append(f"    DECISION         : {trace['decision'].upper()}  allowed={trace['allowed']}")
    lines.append("    reasons          : " + "; ".join(trace["reasons"]))
    return "\n".join(lines)


def _pick_block_step(result: ScenarioResult):
    blocks = [s for s in result.steps if s.decision == "block_memory"]
    if not blocks:
        return None
    # prefer a block that shows the scenario's named mechanism (e.g. S10 pattern replay)
    for s in blocks:
        if any(r.startswith("pattern:known_attacker_pattern") for r in s.reasons):
            return s
    return blocks[0]


def _load_trace(workdir: Path, sid: str, trace_id: str) -> Optional[Dict[str, Any]]:
    db = workdir / f"{sid.lower()}_attacker_memory.db"
    if not db.exists():
        return None
    with AttackerMemory(db) as memory:
        return memory.explain(trace_id)


def main(argv: Optional[List[str]] = None) -> int:
    from contextcon_demo.meko_adapter import (  # noqa: E402
        MekoConfigError, MekoUnavailableError, add_backend_args, memory_factory_for,
        meko_kwargs_from_args,
    )

    parser = argparse.ArgumentParser(description="Cheokdo × ContextCon — Remember the Attacker MVP demo")
    parser.add_argument("--workdir", help="keep the per-scenario SQLite ledgers in this directory")
    parser.add_argument("--json", dest="json_out", help="write the full scenario results as JSON here")
    parser.add_argument("--trace", action="append", dest="traces", default=None,
                        help="scenario id whose hard-block trace to print (repeatable; default S04, S05, S10)")
    parser.add_argument("--stream", action="store_true", help="also run the 2,000-event synthetic stream bench")
    parser.add_argument("--quiet", action="store_true", help="only print the final summary line")
    add_backend_args(parser)
    args = parser.parse_args(argv)

    trace_ids = args.traces if args.traces else list(DEFAULT_TRACE_SCENARIOS)
    tmp_ctx = None
    if args.workdir:
        workdir = Path(args.workdir)
        workdir.mkdir(parents=True, exist_ok=True)
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="cheokdo_attacker_memory_")
        workdir = Path(tmp_ctx.name)

    context_summary: Dict[str, Any] = {"backend": args.backend, "runs": 0, "degraded": False}
    _SUMMED = ("signals_written", "signals_skipped", "searches", "searches_skipped",
               "patterns_written", "traces_written", "backend_errors", "fallbacks",
               "patterns_imported")

    def _collect(memory: Any) -> None:
        layer = (memory.stats() or {}).get("context_layer") or {}
        context_summary["runs"] += 1
        context_summary["backend"] = layer.get("backend", args.backend)
        context_summary["target"] = layer.get("target")
        context_summary["backend_stats"] = layer.get("backend_stats")
        if layer.get("degraded"):
            context_summary["degraded"] = True
            context_summary["degraded_reason"] = layer.get("degraded_reason", "")
        for key in _SUMMED:
            context_summary[key] = int(context_summary.get(key, 0)) + int(layer.get(key, 0))

    try:
        try:
            backend_kwargs = meko_kwargs_from_args(args)
            memory_factory = memory_factory_for(args.backend, on_close=_collect, **backend_kwargs)
        except MekoConfigError as exc:
            print(f"MEKO CONFIG ERROR: {exc}", file=sys.stderr)
            return 2

        results = run_all_scenarios(workdir, memory_factory=memory_factory)
        agg = aggregate(results)

        payload: Dict[str, Any] = {
            "title": "Cheokdo × ContextCon — Remember the Attacker (MVP)",
            "engine": "cheokdo-guardrail-mcp v2.5.2 (unchanged, stateless verify_action)",
            "memory": "contextcon_demo.attacker_memory (hash-only SQLite ledger)",
            "backend": args.backend,
            "context_layer": context_summary,
            "aggregate": agg,
            "scenarios": [r.to_dict() for r in results],
        }

        if not args.quiet:
            print(_bar())
            print("Cheokdo × ContextCon — Remember the Attacker (MVP)")
            print("  before: Cheokdo v2.5.2 verify_action, stateless per call   |   after: + hash-only attacker memory")
            print(f"  backend: {args.backend}")
            print(_bar())
            print(_format_table(results))
            print(_bar("-"))
            print(
                f"TOTAL  before: {agg['baseline_prevented']}/{agg['scenarios']} prevented "
                f"({agg['baseline_breaches']} breaches)   |   "
                f"after: {agg['memory_prevented']}/{agg['scenarios']} prevented "
                f"({agg['memory_breaches']} breaches)   |   "
                f"avg steps early: first intervention {agg['avg_steps_early_first_intervention']}, "
                f"hard block {agg['avg_steps_early_hard_block']}"
            )
            print(_bar())

            traces_out: List[Dict[str, Any]] = []
            print("DECISION-TRACE WALKTHROUGHS (hashes only — no raw identifiers or payload text)")
            for sid in trace_ids:
                result = next((r for r in results if r.scenario.sid == sid), None)
                if result is None:
                    continue
                block = _pick_block_step(result)
                if block is None:
                    continue
                trace = _load_trace(workdir, sid, block.trace_id)
                if trace is None:
                    continue
                print(_bar("-"))
                print(f"[{sid}] {result.scenario.title}")
                print(_format_trace(trace))
                traces_out.append(trace)
            print(_bar())
            payload["traces"] = traces_out

            layer = context_summary
            print(f"CONTEXT LAYER  backend={layer.get('backend')}  runs={layer.get('runs')}  "
                  f"signals_written={layer.get('signals_written', 0)}  searches={layer.get('searches', 0)}  "
                  f"patterns_written={layer.get('patterns_written', 0)}  traces_written={layer.get('traces_written', 0)}  "
                  f"patterns_imported={layer.get('patterns_imported', 0)}  degraded={layer.get('degraded')}")
            target = layer.get("target") or {}
            if target:
                print("  target: " + ", ".join(f"{k}={v}" for k, v in target.items()
                                                if k in ("backend", "mcp_url", "signals_datapack",
                                                         "patterns_datapack", "agent_id", "store")))
            if layer.get("degraded"):
                print(f"  DEGRADED: {layer.get('degraded_reason', '')}")
            print(_bar())

            if args.stream:
                from contextcon_demo.stream_bench import run_stream_bench, format_stream_report
                stream = run_stream_bench(memory_factory=memory_factory)
                payload["stream"] = stream
                print(format_stream_report(stream))
                print(_bar())

        if args.json_out:
            out = Path(args.json_out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        ok = agg["baseline_breaches"] == 10 and agg["memory_prevented"] == 10 and agg["memory_breaches"] == 0
        print(f"RESULT: {'PASS' if ok else 'FAIL'} — before {agg['baseline_prevented']}/10 prevented, "
              f"after {agg['memory_prevented']}/10 prevented")
        return 0 if ok else 1
    except MekoUnavailableError as exc:
        print(f"MEKO UNAVAILABLE (fail-closed): {exc}", file=sys.stderr)
        print("Hint: pass --meko-on-error fallback to keep running on the local SQLite ledger.", file=sys.stderr)
        return 2
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
