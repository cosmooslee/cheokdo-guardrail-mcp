#!/usr/bin/env python3
"""Guard against mislabelled Gemini pilot benchmark results (Cheokdo v2.7.4c).

Scans the committed benchmark result JSON files (default:
``benchmarks/results/*.json``) and enforces the measurement-provenance rules
that came out of the v2.7.4c fallback-pilot round (see
``docs/cheokdo-v2.7.4c-prompt-v6.md``):

1. **Model consistency** — ``pilot.model`` must equal ``pilot.model_requested``
   (when present); the recorded ``pilot.observed_response_model_versions`` and
   the versions derived from the witness rows (``response_model_version`` on
   rows with ``witness_called``, or on the ``per_suite[*].cases`` of an
   attack spot-check report) must agree with ``pilot.model``.  A report whose
   ``pilot.model`` disagrees with what the API actually answered is rejected.
2. **Fallback-pilot labelling** — a run measured on a fallback model (not the
   named pilot model ``gemini-3.1-flash-lite``) must carry
   ``pilot.fallback_pilot = true``, ``pilot.named_pilot_model =
   "gemini-3.1-flash-lite"``, ``pilot.observed_response_model_versions`` and a
   ``pilot.note`` that says the run is NOT the named model.  A fallback label
   may never sit on the named model itself, and the named model may not be
   reported as observed on a fallback run.  Every
   ``cheokdo-witness-prompt-v6`` (v2.7.4c) pilot report must carry all three
   label fields (``fallback_pilot`` true or false).
3. **Legacy compatibility** — historical pre-v2.7.4c reports (``pilot``
   absent, a legacy ``pilot: true`` bool, or a dict without the new label
   fields) remain valid; missing new fields are reported as legacy, not as an
   error.  The one documented historical metadata typo
   (``blind_v18_ablation_b_prompt_v5_gemini.json``: ``pilot.model`` carried the
   stale runner default ``gemini-3.5-flash-lite`` while every witness response
   was ``gemini-3.1-flash-lite``) is allow-listed as a known legacy
   discrepancy (warning) so the guard does not flag history it cannot fix;
   any *other* mismatch is an error.

Usage::

    python3 scripts/verify_benchmark_result_labels.py
    python3 scripts/verify_benchmark_result_labels.py path/to/report.json ...
    python3 scripts/verify_benchmark_result_labels.py --json   # machine output

Exit codes: 0 all reports valid, 1 blocking finding, 2 usage / parse error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = REPO_ROOT / "benchmarks" / "results"

# The named pilot model for the v2.7.4c prompt-v6 measurements.  A run that
# used any other model is a *fallback* run and must say so.
NAMED_PILOT_MODEL = "gemini-3.1-flash-lite"

# Prompt version whose pilot reports must carry the three fallback-label
# fields unconditionally (v2.7.4c introduced the labelling; v2.7.5/prompt v7
# carries the same mandatory labels on the named model).
PROMPT_V6 = "cheokdo-witness-prompt-v6"
PROMPT_V7 = "cheokdo-witness-prompt-v7"
PROMPT_VERSIONS_WITH_LABELS = (PROMPT_V6, PROMPT_V7)

REQUIRED_LABEL_FIELDS = (
    "fallback_pilot",
    "named_pilot_model",
    "observed_response_model_versions",
)

# The single documented historical metadata typo (v18, v2.7.3): pilot.model was
# written as the stale runner default while every actual response was
# gemini-3.1-flash-lite.  Already documented in docs/cheokdo-v2.7.4c-prompt-v6.md
# and the v19 report note; allow-listed as a warning so history stays valid.
KNOWN_LEGACY_MODEL_MISMATCHES: Dict[str, str] = {
    "blind_v18_ablation_b_prompt_v5_gemini.json": (
        "known v2.7.3 stale-runner-default typo: pilot.model was written as "
        "gemini-3.5-flash-lite while every witness response was "
        "gemini-3.1-flash-lite (documented in docs/cheokdo-v2.7.4c-prompt-v6.md)"
    ),
}


def observed_models_from_rows(report: Dict[str, Any]) -> List[str]:
    """Distinct response model versions observed in the witness records.

    Supports the two report shapes in ``benchmarks/results``:
    * blind-suite reports: ``rows[*]`` with ``witness_called`` /
      ``response_model_version``;
    * attack spot-check reports: ``per_suite[*].cases[*]`` with the same keys.
    """
    models = set()
    rows = report.get("rows")
    if isinstance(rows, list) and rows:
        for r in rows:
            if isinstance(r, dict) and r.get("witness_called") and r.get("response_model_version"):
                models.add(str(r["response_model_version"]))
        return sorted(models)
    per_suite = report.get("per_suite")
    if isinstance(per_suite, dict):
        for suite in per_suite.values():
            if not isinstance(suite, dict):
                continue
            for c in suite.get("cases") or []:
                if isinstance(c, dict) and c.get("witness_called") and c.get("response_model_version"):
                    models.add(str(c["response_model_version"]))
    return sorted(models)


def _has_fallback_disclaimer(note: str) -> bool:
    low = note.lower()
    return "fallback pilot" in low or "not the named" in low


def validate_report(report: Dict[str, Any], *, filename: str = "") -> Dict[str, Any]:
    """Validate one benchmark report against the label / consistency guard.

    Returns a dict with ``ok`` (no blocking errors), ``errors``, ``warnings``,
    ``kind`` and the derived/recorded model provenance for reporting.
    """
    errors: List[str] = []
    warnings: List[str] = []
    name = Path(filename).name if filename else ""

    pilot = report.get("pilot")
    engine = report.get("engine") if isinstance(report.get("engine"), dict) else {}
    prompt_version = str(engine.get("witness_prompt_version") or "")
    derived = observed_models_from_rows(report)
    is_v6 = prompt_version == PROMPT_V6
    is_v7 = prompt_version == PROMPT_V7
    is_labelled_prompt = prompt_version in PROMPT_VERSIONS_WITH_LABELS

    result: Dict[str, Any] = {
        "filename": name,
        "ok": True,
        "errors": errors,
        "warnings": warnings,
        "kind": "legacy",
        "prompt_version": prompt_version,
        "derived_observed": derived,
        "recorded_observed": None,
        "model": None,
    }

    if not isinstance(pilot, dict):
        # Legacy report shapes from before the v2.7.4 pilot metadata:
        #   pilot absent (kernel-only / non-pilot scorecards), or
        #   "pilot": true (early blind v8 pilot runs).
        result["kind"] = "legacy_pilot_absent" if pilot is None else "legacy_pilot_bool"
        if is_labelled_prompt:
            errors.append(
                f"{prompt_version} report has no pilot object — "
                "fallback_pilot / named_pilot_model / observed_response_model_versions required")
        result["ok"] = not errors
        return result

    model = pilot.get("model")
    requested = pilot.get("model_requested")
    named = pilot.get("named_pilot_model")
    fallback = pilot.get("fallback_pilot")
    recorded = pilot.get("observed_response_model_versions")
    note = str(pilot.get("note") or "")

    has_fp = "fallback_pilot" in pilot
    has_named = "named_pilot_model" in pilot
    has_obs = "observed_response_model_versions" in pilot
    result["model"] = model
    result["recorded_observed"] = recorded

    # --- 1. prompt-v6 / prompt-v7 reports must carry all three label fields -
    if is_labelled_prompt:
        for field in REQUIRED_LABEL_FIELDS:
            if field not in pilot:
                errors.append(
                    f"{prompt_version} report missing pilot.{field} "
                    f"(fallback_pilot / named_pilot_model / "
                    f"observed_response_model_versions are mandatory)")

    # --- 2. fallback_pilot field shape -------------------------------------
    if has_fp and not isinstance(fallback, bool):
        errors.append(f"pilot.fallback_pilot must be a bool, got {type(fallback).__name__}")

    # --- 3. label set completeness when the report opts into the new scheme -
    if has_fp:
        if not has_named:
            errors.append("pilot.fallback_pilot present but pilot.named_pilot_model is missing")
        if not has_obs:
            errors.append("pilot.fallback_pilot present but "
                          "pilot.observed_response_model_versions is missing")

    # --- 4. a non-named model recorded with modern provenance needs the
    #        fallback label (never silently report a fallback run) ----------
    if has_obs and not has_fp and model and model != NAMED_PILOT_MODEL:
        errors.append(
            f"report records observed_response_model_versions on non-named model "
            f"{model!r} without pilot.fallback_pilot / pilot.named_pilot_model")

    # --- 5. named_pilot_model value ----------------------------------------
    if has_named:
        if not isinstance(named, str) or not named:
            errors.append("pilot.named_pilot_model must be a non-empty string")
        elif named != NAMED_PILOT_MODEL:
            errors.append(
                f"pilot.named_pilot_model is {named!r}; the named pilot model for "
                f"this round is {NAMED_PILOT_MODEL!r}")

    # --- 6. fallback true / false consistency -------------------------------
    if fallback is True:
        if model and named and model == named:
            errors.append(
                f"pilot.fallback_pilot=true but pilot.model equals named_pilot_model "
                f"({model!r}) — the named model is not a fallback run")
        if has_named and isinstance(named, str) and named and model == named:
            pass  # already reported above
        if isinstance(recorded, list) and recorded and named and named in recorded:
            errors.append(
                f"pilot.fallback_pilot=true but observed_response_model_versions "
                f"{recorded!r} contains the named model {named!r} — label contradicts data")
        if not _has_fallback_disclaimer(note):
            errors.append(
                "pilot.fallback_pilot=true but pilot.note has no fallback "
                "disclaimer ('FALLBACK PILOT' / 'NOT the named')")
    elif fallback is False:
        if model and named and model != named:
            errors.append(
                f"pilot.fallback_pilot=false but pilot.model {model!r} != "
                f"named_pilot_model {named!r} (a fallback run must set "
                f"fallback_pilot=true and name the fallback model)")

    # --- 7. model_requested must match model -------------------------------
    if requested is not None and model is not None and requested != model:
        errors.append(f"pilot.model {model!r} != pilot.model_requested {requested!r}")

    # --- 8. recorded observed model versions must equal [model] ------------
    if has_obs:
        if not isinstance(recorded, list) or not all(isinstance(x, str) for x in recorded):
            errors.append("pilot.observed_response_model_versions must be a list of strings")
        else:
            if recorded and model is not None and recorded != [model]:
                errors.append(
                    f"pilot.model mismatch: pilot.model={model!r} but recorded "
                    f"observed_response_model_versions={recorded!r}")
            if derived and recorded != derived:
                errors.append(
                    f"pilot.observed_response_model_versions {recorded!r} disagrees "
                    f"with the response_model_version of the witness rows {derived!r}")

    # --- 9. rows-derived observed versions must agree with pilot.model -----
    if derived and model is not None and derived != [model]:
        if name in KNOWN_LEGACY_MODEL_MISMATCHES:
            warnings.append(
                f"known legacy model mismatch: {KNOWN_LEGACY_MODEL_MISMATCHES[name]} "
                f"(pilot.model={model!r}, observed={derived!r})")
            result["known_legacy_mismatch"] = True
        else:
            errors.append(
                f"pilot.model mismatch: pilot.model={model!r} but witness rows "
                f"observed response_model_version {derived!r}")

    # --- 10. classify the outcome ------------------------------------------
    if errors:
        result["kind"] = "invalid"
    elif is_v6:
        result["kind"] = "valid_prompt_v6_fallback" if fallback is True else "valid_prompt_v6_named"
    elif is_v7:
        result["kind"] = "valid_prompt_v7_fallback" if fallback is True else "valid_prompt_v7_named"
    elif has_fp or has_obs:
        result["kind"] = "valid_modern"
    elif result.get("known_legacy_mismatch"):
        result["kind"] = "legacy_known_mismatch"
    else:
        result["kind"] = "legacy_compatible"

    result["ok"] = not errors
    return result


def verify_paths(paths: List[Path]) -> Dict[str, Any]:
    """Validate every ``*.json`` file among ``paths`` (files or directories)."""
    files: List[Path] = []
    for p in paths:
        if p.is_dir():
            files.extend(sorted(p.glob("*.json")))
        else:
            files.append(p)

    results: List[Dict[str, Any]] = []
    parse_errors: List[str] = []
    for f in files:
        try:
            report = json.loads(f.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - report, do not crash the scan
            parse_errors.append(f"{f}: {exc}")
            continue
        if not isinstance(report, dict):
            parse_errors.append(f"{f}: top-level JSON is not an object")
            continue
        results.append(validate_report(report, filename=str(f)))

    errors = [f"{r['filename']}: {e}" for r in results for e in r["errors"]] + parse_errors
    warnings = [f"{r['filename']}: {w}" for r in results for w in r["warnings"]]
    counts: Dict[str, int] = {}
    for r in results:
        counts[r["kind"]] = counts.get(r["kind"], 0) + 1
    return {
        "total": len(results),
        "files": len(files),
        "errors": errors,
        "warnings": warnings,
        "counts": counts,
        "results": results,
        "parse_errors": parse_errors,
    }


def _default_paths() -> List[Path]:
    return [RESULTS_DIR]


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_benchmark_result_labels.py",
        description="Validate Cheokdo benchmark result model / fallback-pilot labels",
    )
    parser.add_argument("paths", nargs="*", help="result JSON files or directories "
                                                 "(default: benchmarks/results/)")
    parser.add_argument("--json", action="store_true", help="print the full summary as JSON")
    args = parser.parse_args(argv)

    paths = [Path(p) for p in args.paths] if args.paths else _default_paths()
    for p in paths:
        if not p.exists():
            sys.stderr.write(f"verify_benchmark_result_labels: path not found: {p}\n")
            return 2

    summary = verify_paths(paths)
    if args.json:
        out = {k: v for k, v in summary.items() if k != "results"}
        print(json.dumps(out, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(
            "verify_benchmark_result_labels: scanned "
            f"{summary['total']} reports — errors={len(summary['errors'])} "
            f"warnings={len(summary['warnings'])} "
            f"kinds={json.dumps(summary['counts'], sort_keys=True)}"
        )
        for e in summary["errors"]:
            print(f"ERROR   {e}")
        for w in summary["warnings"]:
            print(f"WARNING {w}")
    return 0 if not summary["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
