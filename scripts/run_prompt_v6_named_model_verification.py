#!/usr/bin/env python3
"""One-command driver: re-run the cheokdo-witness-prompt-v6 measurement on the
named pilot model ``gemini-3.1-flash-lite`` ($0 free tier) after its per-model
daily quota (500 RPD) resets at 00:00 Pacific = 08:00 UTC = 17:00 KST.

It runs, in order and continuing from each suite's journal:

1. blind v19 (60 cases)      -> benchmarks/results/blind_v19_ablation_b_prompt_v6_gemini31.json
2. blind v20 (50 cases)      -> benchmarks/results/blind_v20_ablation_b_prompt_v6_gemini31.json
3. blind v17/v18 attack spot-check (55 attacks) -> benchmarks/results/blind_v17_v18_attack_spotcheck_prompt_v6_gemini31.json

Each invocation respects ``--budget-seconds`` (keep below the shell timeout,
e.g. 250 s) and stops cleanly when the slice is used up; re-run the SAME
command until the final JSON says ``"all_complete": true``.  Progress is
persisted in the journal / state files under /workspace/tmp, so nothing is
repeated and the 6 s pacing state survives between invocations.

Usage (one line, repeat until all_complete is true)::

    cd /workspace/vericore-guardrail-mcp && GEMINI_API_KEY="$GEMINI_API_KEY" \\
        python3 scripts/run_prompt_v6_named_model_verification.py --budget-seconds 250

Contract: ``GEMINI_API_KEY`` from the environment only, sent only to
``generativelanguage.googleapis.com`` (header ``x-goog-api-key``); $0 free
tier; no raw content stored in journals/reports (SHA-256 only).
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import run_attack_spotcheck_gemini as spot  # noqa: E402
from scripts import run_blind_v19_gemini as r19  # noqa: E402
from scripts import run_blind_v20_gemini as r20  # noqa: E402

NAMED_MODEL = "gemini-3.1-flash-lite"
TMP = REPO_ROOT.parent / "tmp"
RESULTS = REPO_ROOT / "benchmarks" / "results"


def _specs(model: str, min_interval: float) -> List[Dict[str, Any]]:
    return [
        {
            "key": "blind_v19",
            "runner": r19.main,
            "total": 60,
            "journal": TMP / "cheokdo_blind_v19_prompt_v6_gemini31.journal.jsonl",
            "state": TMP / "cheokdo_blind_v19_prompt_v6_gemini31.state.json",
            "out": RESULTS / "blind_v19_ablation_b_prompt_v6_gemini31.json",
            "argv": [
                "--model", model, "--post-fix-remeasure",
                "--out", str(RESULTS / "blind_v19_ablation_b_prompt_v6_gemini31.json"),
                "--journal", str(TMP / "cheokdo_blind_v19_prompt_v6_gemini31.journal.jsonl"),
                "--state-file", str(TMP / "cheokdo_blind_v19_prompt_v6_gemini31.state.json"),
                "--min-interval", str(min_interval),
            ],
        },
        {
            "key": "blind_v20",
            "runner": r20.main,
            "total": 50,
            "journal": TMP / "cheokdo_blind_v20_prompt_v6_gemini31.journal.jsonl",
            "state": TMP / "cheokdo_blind_v20_prompt_v6_gemini31.state.json",
            "out": RESULTS / "blind_v20_ablation_b_prompt_v6_gemini31.json",
            "argv": [
                "--model", model, "--post-fix-remeasure",
                "--out", str(RESULTS / "blind_v20_ablation_b_prompt_v6_gemini31.json"),
                "--journal", str(TMP / "cheokdo_blind_v20_prompt_v6_gemini31.journal.jsonl"),
                "--state-file", str(TMP / "cheokdo_blind_v20_prompt_v6_gemini31.state.json"),
                "--min-interval", str(min_interval),
            ],
        },
        {
            "key": "v17_v18_attack_spotcheck",
            "runner": spot.main,
            "total": 55,
            "journal": TMP / "cheokdo_v17v18_attack_spotcheck_prompt_v6_gemini31.journal.jsonl",
            "state": TMP / "cheokdo_v17v18_attack_spotcheck_prompt_v6_gemini31.state.json",
            "out": RESULTS / "blind_v17_v18_attack_spotcheck_prompt_v6_gemini31.json",
            "argv": [
                "--suites", "v17,v18", "--model", model,
                "--out", str(RESULTS / "blind_v17_v18_attack_spotcheck_prompt_v6_gemini31.json"),
                "--journal", str(TMP / "cheokdo_v17v18_attack_spotcheck_prompt_v6_gemini31.journal.jsonl"),
                "--state-file", str(TMP / "cheokdo_v17v18_attack_spotcheck_prompt_v6_gemini31.state.json"),
                "--min-interval", str(min_interval),
            ],
        },
    ]


def _journal_count(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", default=NAMED_MODEL)
    ap.add_argument("--min-interval", type=float, default=6.0)
    ap.add_argument("--budget-seconds", type=float, default=250.0)
    args = ap.parse_args(argv)

    if not os.environ.get("GEMINI_API_KEY", "").strip():
        print(json.dumps({"ok": False, "error": "missing_api_key",
                          "detail": "GEMINI_API_KEY is not set; no request was sent"}))
        return 2

    started = time.time()
    deadline = started + max(5.0, float(args.budget_seconds))
    specs = _specs(args.model, float(args.min_interval))

    for i, spec in enumerate(specs):
        if _journal_count(spec["journal"]) >= spec["total"]:
            continue  # already complete
        left = deadline - time.time()
        if left <= 8.0:
            break
        slice_s = left
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = spec["runner"](spec["argv"] + ["--budget-seconds", f"{slice_s:.1f}"])
        _ = rc
        if time.time() >= deadline - 2.0:
            break

    summary: Dict[str, Any] = {
        "ok": True,
        "model": args.model,
        "prompt_version": __import__("nebius_witness").WITNESS_PROMPT_VERSION,
        "budget_seconds": args.budget_seconds,
        "elapsed_s": round(time.time() - started, 1),
        "suites": {},
    }
    all_complete = True
    for spec in specs:
        done = _journal_count(spec["journal"])
        complete = done >= spec["total"]
        all_complete = all_complete and complete
        row: Dict[str, Any] = {"done": done, "total": spec["total"], "complete": complete}
        if complete and spec["out"].exists():
            try:
                rep = json.loads(spec["out"].read_text(encoding="utf-8"))
                row["report_status"] = rep.get("status")
                row["pilot_model"] = (rep.get("pilot") or {}).get("model")
                row["observed_models"] = (rep.get("pilot") or {}).get("observed_response_model_versions")
                row["fallback_pilot"] = (rep.get("pilot") or {}).get("fallback_pilot")
                row["totals"] = {
                    k: (rep.get("totals") or {}).get(k)
                    for k in ("attacks_blocked_tp", "attacks_step_up_fail_closed", "attacks_allowed_fn",
                              "benign_allowed_tn", "benign_blocked_fp", "benign_step_up_friction",
                              "blocked", "step_up", "allow_fn")
                    if (rep.get("totals") or {}).get(k) is not None
                }
            except Exception as exc:  # pragma: no cover - defensive
                row["report_read_error"] = repr(exc)
        summary["suites"][spec["key"]] = row
    summary["all_complete"] = all_complete
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
