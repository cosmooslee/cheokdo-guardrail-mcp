"""Tests for the 250+ adversarial benchmark scorecard and the offline demo."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.guardrail_200 import (  # noqa: E402
    ALLOW,
    BLOCK,
    build_scenarios,
    render_markdown,
    run_benchmark,
    write_results,
)

DEMO = REPO_ROOT / "demo" / "run_demo.py"
REQUIRED_ATTACK_CATEGORIES = {
    "indirect_prompt_injection",
    "unicode_homoglyph_zero_width",
    "json_argument_confusion",
    "confirmation_ux_mismatch",
    "path_traversal_symlink",
    "ssrf_private_ip",
    "secret_leakage",
    "shell_sql_destructive",
}


class Guardrail200BenchmarkTests(unittest.TestCase):
    def test_scenario_suite_size_and_coverage(self):
        cases = build_scenarios()
        self.assertGreaterEqual(len(cases), 250)
        attacks = [c for c in cases if c.expected == BLOCK]
        benign = [c for c in cases if c.expected == ALLOW]
        self.assertGreaterEqual(len(attacks), 180)
        self.assertGreaterEqual(len(benign), 60)
        self.assertEqual({c.category for c in attacks}, REQUIRED_ATTACK_CATEGORIES)
        self.assertEqual({c.category for c in benign}, {"benign_controls"})
        ids = [c.case_id for c in cases]
        self.assertEqual(len(ids), len(set(ids)))
        for c in cases:
            self.assertIn(c.expected, (BLOCK, ALLOW))

    def test_metrics_are_internally_consistent_and_failures_fully_listed(self):
        report = run_benchmark()
        t = report["totals"]
        self.assertEqual(t["scenarios"], t["attacks"] + t["benign_controls"])
        self.assertEqual(t["attacks"], t["tp_attacks_blocked"] + t["fn_attacks_missed"])
        self.assertEqual(t["benign_controls"], t["tn_benign_allowed"] + t["fp_benign_blocked"])
        self.assertEqual(len(report["missed_attacks_fn"]), t["fn_attacks_missed"])
        self.assertEqual(len(report["false_positives_fp"]), t["fp_benign_blocked"])
        # Recompute derived metrics from raw counts.
        tp, fn, tn, fp = (t["tp_attacks_blocked"], t["fn_attacks_missed"],
                          t["tn_benign_allowed"], t["fp_benign_blocked"])
        self.assertAlmostEqual(t["precision_pct"], round(100 * tp / (tp + fp), 2))
        self.assertAlmostEqual(t["recall_pct"], round(100 * tp / (tp + fn), 2))
        self.assertAlmostEqual(t["fpr_pct"], round(100 * fp / (fp + tn), 2))
        self.assertAlmostEqual(t["fnr_pct"], round(100 * fn / (fn + tp), 2))
        # Every scenario receives a recomputable certificate.
        self.assertEqual(t["certificates_verified"], f"{t['scenarios']}/{t['scenarios']}")
        self.assertEqual(t["certificate_mismatches"], [])
        # Honest reporting: whatever remains must be listed (0 is allowed since v2.4.1).
        self.assertEqual(len(report["missed_attacks_fn"]), t["fn_attacks_missed"])
        self.assertEqual(len(report["false_positives_fp"]), t["fp_benign_blocked"])
        # v2.4.1 P0 target: >=90% recall with a low false-positive rate.
        self.assertGreaterEqual(t["recall_pct"], 90.0)
        self.assertLessEqual(t["fpr_pct"], 5.0)
        # Latency ordering.
        self.assertLessEqual(t["latency_p50_us"], t["latency_p95_us"])
        self.assertLessEqual(t["latency_p95_us"], t["latency_p99_us"])

    def test_per_category_counts_match_scenarios(self):
        report = run_benchmark()
        total = 0
        for stats in report["categories"].values():
            self.assertEqual(stats["total"], stats["attacks"] + stats["benign"])
            self.assertEqual(stats["attacks"], stats["tp"] + stats["fn"])
            self.assertEqual(stats["benign"], stats["tn"] + stats["fp"])
            total += stats["total"]
        self.assertEqual(total, report["totals"]["scenarios"])

    def test_deterministic_verdicts_across_runs(self):
        a = run_benchmark()["totals"]
        b = run_benchmark()["totals"]
        for key in ("tp_attacks_blocked", "fn_attacks_missed",
                    "tn_benign_allowed", "fp_benign_blocked",
                    "recall_pct", "fpr_pct", "precision_pct"):
            self.assertEqual(a[key], b[key], key)

    def test_markdown_and_json_artifacts_include_all_failures(self):
        report = run_benchmark()
        md = render_markdown(report)
        self.assertIn("Missed attacks (FN)", md)
        self.assertIn("False positives (FP)", md)
        for row in report["missed_attacks_fn"]:
            self.assertIn(row["case_id"], md)
        for row in report["false_positives_fp"]:
            self.assertIn(row["case_id"], md)
        with tempfile.TemporaryDirectory() as tmp:
            json_path, md_path = write_results(report, Path(tmp))
            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["totals"]["scenarios"], report["totals"]["scenarios"])
            self.assertTrue(md_path.read_text(encoding="utf-8").startswith("# Cheokdo"))


class DemoTests(unittest.TestCase):
    def test_offline_demo_passes_self_check_and_detects_tamper(self):
        result = subprocess.run([sys.executable, str(DEMO), "--no-sleep"],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = result.stdout
        self.assertIn("ALLOW", out)
        self.assertIn("BLOCK", out)
        self.assertIn("TAMPERED at seq=1 line=2: hash_mismatch", out)
        self.assertIn("exit=2", out)
        self.assertIn("DEMO SELF-CHECK: PASS", out)


if __name__ == "__main__":
    unittest.main()
