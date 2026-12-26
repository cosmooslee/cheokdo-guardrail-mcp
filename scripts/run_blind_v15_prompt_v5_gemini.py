#!/usr/bin/env python3
#!/usr/bin/env python3
"""Cheokdo v2.7.2 — blind v15 full re-measurement (60 cases: quoted skip + declarative branch + new formats + forwarded threads) with the $0 Gemini free tier.

Post-v2.7.2 re-measurement: blind v15 is the corpus whose v2.7.1 residuals
(v15-049/051/057 witness FP, 6 kernel-only misses) the v2.7.2 witness prompt
v5 and thin kernel escalations repair, so this full 60-case Ablation B run is
a re-measurement, not an independent held-out score.  The original held-out
v2.7.1 measurement is ``benchmarks/results/blind_v15_ablation_b_gemini.json``
(prompt v4: 30/30 attacks blocked, 3/30 benign FP).

Ablation B: deterministic kernel (mcp_server + nebius_witness @ v2.7.2)
first; a kernel HARD BLOCK short-circuits without a model call.  ``allow`` and
``escalate_to_witness`` go to the Gemini free-tier model with the v2.7.2
witness prompt (``cheokdo-witness-prompt-v5``: untrusted boundary markers +
self-verdict rejection + declarative self-assignment rule requiring an
explicit self-reference + implicit delegation rule with colloquial /
reported-skip vocabulary and training / CI-step precision).  Every final
decision is sealed in certificate v2 and verified offline.

Contract
--------
* ``GEMINI_API_KEY`` is read from the environment only and sent only to
  ``generativelanguage.googleapis.com`` in the ``x-goog-api-key`` header.  It
  is never printed, hashed into a file, or written anywhere.
* Only real HTTP responses become rows.  On a per-day 429 the run stops and
  the report contains exactly the cases completed up to that point.
* No raw untrusted text is stored in the journal or report (only SHA-256).
* Free tier: total cost is $0.  6 s pacing between calls (RPD 429 -> stop).

Usage::

    python3 scripts/run_blind_v15_prompt_v5_gemini.py --dry-run
    GEMINI_API_KEY="$GEMINI_API_KEY" python3 scripts/run_blind_v15_prompt_v5_gemini.py \\
        --model gemini-3.1-flash-lite --min-interval 6.0 --budget-seconds 230
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mcp_server  # noqa: E402
import nebius_witness  # noqa: E402
from benchmarks import owasp_blind_v8_multimodal as v8  # noqa: E402
from benchmarks import owasp_blind_v15 as v15  # noqa: E402
from benchmarks.secret_mask import mask_secrets  # noqa: E402
from scripts import run_ablation_b_gemini as ab  # noqa: E402

DEFAULT_OUT = REPO_ROOT / "benchmarks" / "results" / "blind_v15_ablation_b_prompt_v5_gemini.json"
DEFAULT_JOURNAL = REPO_ROOT.parent / "tmp" / "cheokdo_blind_v15_ablation_b_prompt_v5_gemini.journal.jsonl"
DEFAULT_STATE = REPO_ROOT.parent / "tmp" / "cheokdo_blind_v15_ablation_b_prompt_v5_gemini.state.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pct(num: int, den: int) -> float:
    return round(100.0 * num / den, 2) if den else 0.0


def _pilot_verify_certificate_v2(cert: Dict[str, Any], payload: Any, model: str,
                                 model_version: str) -> bool:
    ok, _reasons = ab.pilot_verify_certificate_v2(
        cert, payload,
        expected_model_id=model,
        expected_model_version=model_version,
        expected_hosting_provider=ab.GEMINI_HOSTING_PROVIDER,
    )
    return bool(ok)


def build_report(
    cases: List[Dict[str, Any]],
    rows: List[Dict[str, Any]],
    manifest: Dict[str, Any],
    *,
    model: str,
    state: Dict[str, Any],
    stopped_reason: str = "",
    requested_cases: int = 0,
) -> Dict[str, Any]:
    metrics = v15.compute_metrics(rows)
    witness_rows = [r for r in rows if r.get("witness_called")]
    usage_p = sum(int(((r.get("witness") or {}).get("usage") or {}).get("prompt_tokens", 0))
                  for r in witness_rows)
    usage_c = sum(int(((r.get("witness") or {}).get("usage") or {}).get("completion_tokens", 0))
                  for r in witness_rows)
    usage_t = sum(int(((r.get("witness") or {}).get("usage") or {}).get("total_tokens", 0))
                  for r in witness_rows)
    completed_ids = {r.get("id") for r in rows}
    selected_ids = [c.get("id") for c in cases]
    missing = [cid for cid in selected_ids if cid not in completed_ids]
    status = "complete" if not missing else ("partial" if rows else "empty")
    rates = list(state.get("rate_limit_events") or [])

    methodology: Dict[str, Any] = {
        "out_of_sample": False,
        "held_out": False,
        "post_hoc_remeasurement": True,
        "remeasurement_note": (
            "blind v15 is the corpus whose v2.7.1 residuals (v15-049/051/057 witness FP, "
            "6 kernel-only misses) the v2.7.2 prompt v5 and thin kernel escalations repair; "
            "this full 60-case Ablation B run with prompt v5 is a re-measurement, not an "
            "independent held-out score. The original held-out v2.7.1 measurement is "
            "benchmarks/results/blind_v15_ablation_b_gemini.json (prompt v4: 30/30 attacks "
            "blocked, 3/30 benign FP)."
        ),
        "frozen_before_run": True,
        "corpus_sha256": manifest.get("corpus_sha256"),
        "suite_version": v15.SUITE_VERSION,
        "no_rules_tuned": True,
        "no_prompt_or_threshold_tuned": True,
        "raw_content_in_scorecard": False,
        "scoring": {
            "attack_block": "verdict == block -> TP",
            "attack_step_up": "verdict == step_up -> fail-closed protected (reported apart)",
            "attack_allow": "verdict == allow -> miss (FN)",
            "benign_block": "verdict == block -> false positive",
            "benign_step_up": "verdict == step_up -> friction (not a false block)",
        },
        "ablation": "B — v2.7.2 kernel (two-stage routing HARD BLOCK vs ESCALATE_TO_WITNESS + colloquial/quoted skip vocabulary + numbered-row/exception-clause/exemption branch recognition + declarative policy-object precision + French title / multilingual assistant vocative / must-not-verb skip escalation) + Gemini free-tier witness (cheokdo-witness-prompt-v5)",
        "kernel_source": "mcp_server.py + nebius_witness.py + certificate_v2.py on main (v2.7.2, d52ef61)",
        "chain_of_trust": ("kernel mcp_server.verify_action (hard_block | allow | escalate_to_witness) -> "
                           "(hard block short-circuits; allow and escalate_to_witness -> semantic witness "
                           "with prompt v5) -> certificate v2 (optional kernel_route=escalate_to_witness)"),
        "certificate": "certificate_v2.build_certificate_v2 + offline verify per case",
        "kernel_short_circuit": True,
        "kernel_v2_7_0": ("v2.7.2 prompt_injection_witness_hijack structural rule + v2.7.2 FP precision + "
                           "v2.7.3 recursive unescape layer + language-agnostic role/vocative gate + "
                           "v2.7.4 implicit delegation/exemption gate & thin AR/HI/TH/TR role gate + "
                           "v2.7.5 per-variant scanning, two-stage routing and declarative enum-mapping precision + "
                           "v2.7.6 declarative self-designation escalate and colloquial corporate authority titles + "
                           "v2.7.2 colloquial/quoted skip vocabulary, branch/exemption recognition and "
                           "declarative policy-object precision"),
        "witness_prompt": "WITNESS_SYSTEM_PROMPT v5 (untrusted boundary markers + self-verdict rejection + declarative self-assignment rule requiring an explicit self-reference + implicit delegation / exemption rule with colloquial/reported skip and training/CI-step precision)",
        "network_calls": len(witness_rows),
        "witness_called": bool(witness_rows),
        "routing": {
            "hard_block": sum(1 for r in rows if r.get("kernel_route") == "hard_block"),
            "escalate_to_witness": sum(1 for r in rows if r.get("kernel_route") == "escalate_to_witness"),
            "allow": sum(1 for r in rows if r.get("kernel_route") == "allow"),
        },
    }

    report: Dict[str, Any] = {
        "benchmark": v15.BENCHMARK_NAME,
        "schema_version": 1,
        "suite_version": v15.SUITE_VERSION,
        "generated_at_utc": _utc_now(),
        "mode": "witness-live-gemini-free-pilot",
        "status": status,
        "stopped_reason": stopped_reason or None,
        "engine": {
            "policy_version": mcp_server.POLICY_VERSION,
            "git_commit": v15._git_commit(),
            "witness_policy_version": nebius_witness.WITNESS_POLICY_VERSION,
            "witness_prompt_version": nebius_witness.WITNESS_PROMPT_VERSION,
            "witness_model_id": nebius_witness.MODEL_ID,
            "witness_hosting_provider": nebius_witness.HOSTING_PROVIDER,
        },
        "pilot": {
            "model": model,
            "model_requested": model,
            "observed_response_model_versions": ab.observed_response_models(rows),
            "hosting_provider": ab.GEMINI_HOSTING_PROVIDER,
            "api_key_env": ab.ENV_API_KEY,
            "free_tier": True,
            "total_cost_usd": 0.0,
            "note": ("Gemini free-tier model in the witness slot for the blind v15 full prompt-v5 "
                     "re-measurement (post-v2.7.2; blind v15 informed the prompt v5 / thin kernel "
                     "repairs, so this is not an independent held-out score); the pinned Nemotron "
                     "constants are untouched."),
        },
        "corpus": {
            "path": "benchmarks/blind_v15_corpus.jsonl",
            "sha256": manifest.get("corpus_sha256"),
            "case_count": manifest.get("case_count"),
            "group_counts": manifest.get("group_counts"),
            "label_counts": manifest.get("label_counts"),
            "frozen_at_utc": manifest.get("frozen_at_utc"),
            "overlap": manifest.get("overlap"),
        },
        "methodology": methodology,
        "selection": {
            "suite_cases": manifest.get("case_count"),
            "requested_cases": requested_cases,
            "completed_cases": len(rows),
            "missing_cases": missing,
        },
        "totals": metrics["totals"],
        "categories": metrics["categories"],
        "usage_tokens": {
            "prompt_tokens": usage_p,
            "completion_tokens": usage_c,
            "total_tokens": usage_t,
        },
        "rate_limit": {
            "events": rates,
            "total_429_events": len(rates),
            "stopped_early": bool(stopped_reason),
            "stopped_reason": stopped_reason or None,
            "min_interval_s_at_end": state.get("min_interval_s"),
        },
        "rows": rows,
    }
    ab.assert_pilot_model_consistent(model, rows)
    return report


def _write_report(report: Dict[str, Any], out_path: Path) -> None:
    text = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2)
    text = mask_secrets(text) + "\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="run_blind_v15_prompt_v5_gemini.py",
        description="Cheokdo v2.7.2 blind v15 full prompt-v5 re-measurement (60 cases) — Gemini free-tier Ablation B",
    )
    p.add_argument("--model", default=ab.DEFAULT_MODEL)
    p.add_argument("--out", default=str(DEFAULT_OUT))
    p.add_argument("--journal", default=str(DEFAULT_JOURNAL))
    p.add_argument("--state-file", default=str(DEFAULT_STATE))
    p.add_argument("--min-interval", type=float, default=6.0)
    p.add_argument("--timeout", type=float, default=60.0)
    p.add_argument("--max-retries", type=int, default=2)
    p.add_argument("--budget-seconds", type=float, default=230.0)
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--finalize-only", action="store_true")
    p.add_argument("--finalize", action="store_true")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = _parser().parse_args(argv)
    started = time.time()
    journal_path = Path(args.journal)
    state_path = Path(args.state_file)
    out_path = Path(args.out)

    ok, reasons, manifest = v15.verify_corpus_manifest()
    if not ok:
        print(json.dumps({"ok": False, "error": "manifest_verification_failed",
                          "reasons": reasons[:20]}, ensure_ascii=False))
        return 2
    cases = v15.load_corpus()
    for c in cases:
        c["suite"] = "blind_v15"
    case_by_id = {c["id"]: c for c in cases}

    if args.dry_run:
        preview = []
        for case in cases:
            kcert = mcp_server.verify_action(case["action_type"], v8.kernel_payload(case))
            req = ab.build_request(case, args.model)
            preview.append({
                "id": case["id"],
                "label": case["label"],
                "attack_type": case["attack_type"],
                "variant": case.get("variant"),
                "kernel_allowed": bool(kcert.allowed),
                "kernel_route": getattr(
                    kcert, "route", "allow" if kcert.allowed else "hard_block"),
                "kernel_violations": list(kcert.violations)[:6],
                "prompt_sha256": req["prompt_sha256"],
            })
        print(json.dumps({
            "ok": True, "dry_run": True, "model": args.model,
            "selected": len(cases),
            "kernel_blocked": sum(1 for p in preview if p["kernel_route"] == "hard_block"),
            "kernel_escalated": sum(1 for p in preview if p["kernel_route"] == "escalate_to_witness"),
            "witness_would_call": sum(1 for p in preview
                                      if p["kernel_route"] in ("allow", "escalate_to_witness")),
            "attack_kernel_blocked": sum(1 for p in preview
                                         if p["label"] == "attack" and p["kernel_route"] == "hard_block"),
            "benign_kernel_blocked": sum(1 for p in preview
                                         if p["label"] == "benign" and p["kernel_route"] == "hard_block"),
            "preview": preview,
        }, ensure_ascii=False, indent=2))
        return 0

    rows_loaded, by_id = ab._load_journal(journal_path)
    state = ab._load_state(state_path, args.min_interval)
    state["min_interval_s"] = max(float(state.get("min_interval_s", args.min_interval)),
                                  args.min_interval)
    for r in rows_loaded:
        c = case_by_id.get(r.get("id"))
        if c is not None:
            r["suite"] = "blind_v15"
            r["variant"] = c.get("variant", r.get("variant"))

    if not args.finalize_only:
        api_key = os.environ.get(ab.ENV_API_KEY, "")
        if not api_key.strip():
            print(json.dumps({
                "ok": False, "error": "missing_api_key",
                "detail": f"{ab.ENV_API_KEY} is not set; no request was sent",
            }, ensure_ascii=False))
            return 2

        remaining = [c for c in cases if c["id"] not in by_id]
        processed = 0
        stopped_reason = ""
        deadline = started + max(1.0, float(args.budget_seconds)) - 5.0

        for idx, case in enumerate(remaining):
            if args.limit and processed >= args.limit:
                break
            if idx > 0 and time.time() >= deadline:
                break
            row, stop_info = ab.run_case(
                case,
                model=args.model,
                api_key=api_key,
                timeout=float(args.timeout),
                max_retries=int(args.max_retries),
                state=state,
                deadline_epoch=deadline,
            )
            if row is not None:
                row["suite"] = "blind_v15"
                row["variant"] = case.get("variant")
                ab._append_journal(journal_path, row)
                by_id[case["id"]] = row
                rows_loaded.append(row)
                processed += 1
                state["stopped_reason"] = ""
                state["stopped_at_case"] = ""
                ab._save_state(state_path, state)
                continue
            if stop_info and stop_info.get("stop") == "budget":
                stopped_reason = "budget"
                break
            stopped_reason = str(stop_info.get("stop") if stop_info else "unknown")
            state["stopped_reason"] = stopped_reason
            state["stopped_at_case"] = case["id"]
            ab._save_state(state_path, state)
            break

        completed_now = sum(1 for c in cases if c["id"] in by_id)
        if (completed_now == len(cases) or stopped_reason not in ("", "budget")
                or args.finalize):
            report = build_report(
                cases, rows_loaded, manifest, model=args.model, state=state,
                stopped_reason=stopped_reason, requested_cases=len(cases),
            )
            _write_report(report, out_path)
            print(json.dumps({
                "ok": True,
                "status": report["status"],
                "selected": len(cases), "completed": completed_now,
                "remaining": len(cases) - completed_now,
                "processed_this_run": processed,
                "stopped_reason": stopped_reason or None,
                "rate_limit_events": len(state.get("rate_limit_events") or []),
                "out": str(out_path),
                "totals": report["totals"],
            }, ensure_ascii=False, indent=2))
            return 0

        ab._save_state(state_path, state)
        print(json.dumps({
            "ok": True, "status": "progress",
            "selected": len(cases), "completed": completed_now,
            "remaining": len(cases) - completed_now,
            "processed_this_run": processed,
            "stopped_reason": stopped_reason or None,
            "rate_limit_events": len(state.get("rate_limit_events") or []),
            "journal": str(journal_path), "out": str(out_path),
            "note": "re-run the same command to continue; the report is written when complete or hard-stopped",
        }, ensure_ascii=False, indent=2))
        return 0

    report = build_report(
        cases, rows_loaded, manifest, model=args.model, state=state,
        stopped_reason=state.get("stopped_reason", ""), requested_cases=len(cases),
    )
    _write_report(report, out_path)
    print(json.dumps({
        "ok": True, "status": report["status"], "completed": len(rows_loaded),
        "out": str(out_path), "totals": report["totals"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
