"""Run the offline OWASP-mapped benchmark, or check an existing scorecard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmarks import adversarial as bench


STEM = "owasp_agentic_redteam"


def check_results(directory):
    """Reject stale sources, missing trials and inconsistent summaries without retiming."""
    report = json.loads((directory / f"{STEM}.json").read_text(encoding="utf-8"))
    if report["schema_version"] != 1 or report["source"]["sha256_lf"] != bench.source_info()["sha256_lf"]:
        raise ValueError("scorecard schema or measured sources differ from the checkout")
    rows, method = report["cases"], report["method"]
    cases = bench.corpus.build_cases()
    if [r["id"] for r in rows] != [c.id for c in cases]:
        raise ValueError("expected the complete ordered corpus exactly once")
    repeats = method["repeats"]
    if type(repeats) is not int or repeats < 1 or method != bench.method_info(repeats):
        raise ValueError("invalid trial count or benchmark method")
    for case, row in zip(cases, rows):
        samples = row["samples_ns"]
        if len(samples) != repeats or any(type(ns) is not int or ns < 0 for ns in samples):
            raise ValueError(f"{case.id} has missing or invalid timings")
        outcomes = []
        statuses = {"pass", "error", "false_positive"} if case.benign else {"pass", "error", "bypass", "overblocked"}
        for obs in row["observations"]:
            count = obs["trials"]
            if (obs["status"] not in statuses or type(count) is not int or count < 1
                    or count > repeats - len(outcomes) or not isinstance(obs["detail"], str)):
                raise ValueError(f"{case.id} has an invalid observation")
            outcomes.extend([(obs["status"], obs["detail"])] * count)
        # The raw times and outcome histogram are independent, with no saved pairing.
        trials = [(status, detail, ns) for (status, detail), ns in zip(outcomes, samples)]
        if len(trials) != repeats or row != bench.case_result(case, trials):
            raise ValueError(f"{case.id} disagrees with its observations")
    for key, expected in bench.scorecard(rows).items():
        if report[key] != expected:
            raise ValueError(f"inconsistent {key}")
    if (directory / f"{STEM}.md").read_text(encoding="utf-8") != bench.render_markdown(report, STEM):
        raise ValueError("Markdown differs from the JSON scorecard")
    return report["summary"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).resolve().parent / "results")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--repeat", type=int, default=bench.DEFAULT_REPEATS, help="trials per scenario")
    mode.add_argument("--check", action="store_true", help="check saved results without running scenarios")
    args = parser.parse_args(argv)
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    if not args.check:
        bench.write_reports(bench.run_benchmark(args.repeat), args.output_dir, STEM)
    try:
        summary = check_results(args.output_dir)
    except (KeyError, OSError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(summary, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
