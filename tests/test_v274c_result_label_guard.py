"""Tests for the Cheokdo v2.7.4c benchmark-result label guard.

``scripts/verify_benchmark_result_labels.py`` is the CI / pytest guard that
keeps the Gemini pilot measurements honest:

* **model consistency** — ``pilot.model``, ``pilot.model_requested``,
  ``pilot.observed_response_model_versions`` and the witness rows'
  ``response_model_version`` must agree;
* **fallback-pilot labelling** — any run on a model other than the named
  pilot model (``gemini-3.1-flash-lite``) must carry
  ``pilot.fallback_pilot = true``, ``pilot.named_pilot_model``,
  ``pilot.observed_response_model_versions`` and a disclaimer in
  ``pilot.note``; every ``cheokdo-witness-prompt-v6`` report must carry the
  three label fields;
* **legacy compatibility** — all 76 committed result JSONs from before the
  v2.7.4c labelling round stay valid (one documented v18 metadata typo is a
  known-legacy warning, never a silent pass);
* **the three committed prompt-v6 fallback-pilot results** (blind v19, blind
  v20, blind v17/v18 attack spot-check) are fully labelled and consistent.

All tests are offline.
"""
from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import verify_benchmark_result_labels as guard  # noqa: E402
from scripts import run_attack_spotcheck_gemini as spot  # noqa: E402
from scripts import run_blind_v19_gemini as r19  # noqa: E402
from scripts import run_blind_v20_gemini as r20  # noqa: E402
from benchmarks import owasp_blind_v19 as v19  # noqa: E402
from benchmarks import owasp_blind_v20 as v20  # noqa: E402

RESULTS = ROOT / "benchmarks" / "results"
V19_V6 = RESULTS / "blind_v19_ablation_b_prompt_v6_gemini35.json"
V20_V6 = RESULTS / "blind_v20_ablation_b_prompt_v6_gemini35.json"
SPOT_V6 = RESULTS / "blind_v17_v18_attack_spotcheck_prompt_v6_gemini.json"
PROMPT_V6_FILES = (V19_V6, V20_V6, SPOT_V6)
# v2.7.4c prompt v6 named-model (gemini-3.1-flash-lite) re-verification files
# committed with 0a0dda3 (blind v19 60/60, blind v20 50/50, v17/v18 attack
# spot-check 53/55 — FN v18-007, v18-009).
PROMPT_V6_NAMED_FILES = (
    RESULTS / "blind_v19_ablation_b_prompt_v6_gemini31.json",
    RESULTS / "blind_v20_ablation_b_prompt_v6_gemini31.json",
    RESULTS / "blind_v17_v18_attack_spotcheck_prompt_v6_gemini31.json",
)
NAMED = "gemini-3.1-flash-lite"
FALLBACK = "gemini-3.5-flash-lite"


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


class TestAllCommittedResultsAreCompatible(unittest.TestCase):
    """Every committed result JSON passes the guard (legacy + prompt v6)."""

    @classmethod
    def setUpClass(cls):
        cls.summary = guard.verify_paths([RESULTS])
        cls.by_name = {r["filename"]: r for r in cls.summary["results"]}

    def test_all_results_scanned_with_zero_errors(self):
        self.assertGreaterEqual(self.summary["total"], 76)
        self.assertEqual(self.summary["errors"], [])
        self.assertEqual(self.summary["parse_errors"], [])

    def test_three_prompt_v6_fallback_results_are_valid(self):
        v6 = [r for r in self.summary["results"]
              if r["kind"] == "valid_prompt_v6_fallback"]
        self.assertEqual(len(v6), 3)
        self.assertEqual({r["filename"] for r in v6},
                         {p.name for p in PROMPT_V6_FILES})

    def test_every_prompt_v6_result_is_a_committed_v6_file(self):
        v6 = [r for r in self.summary["results"]
              if r["prompt_version"] == guard.PROMPT_V6]
        fallback_names = {p.name for p in PROMPT_V6_FILES}
        named_names = {p.name for p in PROMPT_V6_NAMED_FILES}
        self.assertEqual({r["filename"] for r in v6}, fallback_names | named_names)
        for r in v6:
            with self.subTest(file=r["filename"]):
                self.assertTrue(r["ok"])
                expected = ("valid_prompt_v6_fallback" if r["filename"] in fallback_names
                            else "valid_prompt_v6_named")
                self.assertEqual(r["kind"], expected)
                self.assertEqual(r["model"], FALLBACK if r["filename"] in fallback_names else NAMED)

    def test_legacy_pilot_absent_and_bool_shapes_stay_valid(self):
        kinds = self.summary["counts"]
        self.assertEqual(kinds.get("legacy_pilot_absent"), 54)
        self.assertEqual(kinds.get("legacy_pilot_bool"), 2)
        self.assertGreaterEqual(kinds.get("legacy_compatible", 0), 14)
        self.assertEqual(kinds.get("valid_modern"), 2)

    def test_only_known_legacy_mismatch_is_blind_v18(self):
        self.assertEqual(len(self.summary["warnings"]), 1)
        self.assertIn("blind_v18_ablation_b_prompt_v5_gemini.json", self.summary["warnings"][0])
        r = self.by_name["blind_v18_ablation_b_prompt_v5_gemini.json"]
        self.assertEqual(r["kind"], "legacy_known_mismatch")
        self.assertTrue(r["ok"])
        self.assertEqual(r["model"], "gemini-3.5-flash-lite")
        self.assertEqual(r["derived_observed"], ["gemini-3.1-flash-lite"])

    def test_modern_pre_v6_reports_with_observed_versions_are_valid(self):
        for name, model in (
            ("blind_v19_ablation_b_prompt_v5_gemini_v274.json", NAMED),
            ("blind_v20_ablation_b_gemini.json", NAMED),
        ):
            with self.subTest(file=name):
                r = self.by_name[name]
                self.assertTrue(r["ok"], r["errors"])
                self.assertEqual(r["kind"], "valid_modern")
                self.assertEqual(r["model"], model)

    def test_legacy_dict_without_new_labels_is_legacy_compatible(self):
        r = self.by_name["blind_v17_ablation_b_prompt_v5_gemini.json"]
        self.assertTrue(r["ok"], r["errors"])
        self.assertEqual(r["kind"], "legacy_compatible")
        self.assertEqual(r["warnings"], [])


class TestCommittedPromptV6ResultsCarryFallbackLabels(unittest.TestCase):
    """The three committed v2.7.4c result files satisfy each label rule."""

    def test_fallback_label_fields_and_disclaimer(self):
        for path in PROMPT_V6_FILES:
            rep = _load(path)
            p = rep["pilot"]
            with self.subTest(file=path.name):
                self.assertIs(p["fallback_pilot"], True)
                self.assertEqual(p["named_pilot_model"], NAMED)
                self.assertEqual(p["model"], FALLBACK)
                self.assertEqual(p["model_requested"], FALLBACK)
                self.assertNotEqual(p["model"], p["named_pilot_model"])
                self.assertEqual(p["observed_response_model_versions"], [FALLBACK])
                self.assertNotIn(NAMED, p["observed_response_model_versions"])
                self.assertTrue(guard._has_fallback_disclaimer(p["note"]))
                self.assertEqual(rep["engine"]["witness_prompt_version"], guard.PROMPT_V6)

    def test_rows_derived_observed_equals_recorded(self):
        for path in PROMPT_V6_FILES:
            rep = _load(path)
            with self.subTest(file=path.name):
                self.assertEqual(guard.observed_models_from_rows(rep), [FALLBACK])
                res = guard.validate_report(rep, filename=path.name)
                self.assertTrue(res["ok"], res["errors"])
                self.assertEqual(res["kind"], "valid_prompt_v6_fallback")


class TestValidatorRejectsMislabelledReports(unittest.TestCase):
    """Negative cases: every fallback / model-mismatch slip is caught."""

    def setUp(self):
        self.good = _load(V19_V6)

    def _errors(self, rep, filename="synthetic.json"):
        res = guard.validate_report(rep, filename=filename)
        self.assertFalse(res["ok"], "expected the guard to reject this report")
        return res["errors"]

    def test_missing_fallback_pilot_field_is_rejected(self):
        rep = copy.deepcopy(self.good)
        del rep["pilot"]["fallback_pilot"]
        self._errors(rep)

    def test_missing_named_pilot_model_is_rejected(self):
        rep = copy.deepcopy(self.good)
        del rep["pilot"]["named_pilot_model"]
        self._errors(rep)

    def test_missing_observed_versions_is_rejected(self):
        rep = copy.deepcopy(self.good)
        del rep["pilot"]["observed_response_model_versions"]
        self._errors(rep)

    def test_fallback_run_labelled_as_named_run_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["pilot"]["fallback_pilot"] = False
        errs = self._errors(rep)
        self.assertTrue(any("fallback_pilot=false" in e for e in errs), errs)

    def test_fallback_flag_on_named_model_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["pilot"]["model"] = NAMED
        rep["pilot"]["model_requested"] = NAMED
        rep["pilot"]["observed_response_model_versions"] = [NAMED]
        rep["pilot"]["fallback_pilot"] = True
        for row in rep["rows"]:
            if row.get("witness_called"):
                row["response_model_version"] = NAMED
        errs = self._errors(rep)
        self.assertTrue(any("equals named_pilot_model" in e for e in errs), errs)
        self.assertTrue(any("contains the named model" in e for e in errs), errs)

    def test_model_observed_mismatch_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["pilot"]["observed_response_model_versions"] = [NAMED]
        errs = self._errors(rep)
        self.assertTrue(any("pilot.model mismatch" in e for e in errs), errs)

    def test_recorded_observed_disagreeing_with_rows_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["pilot"]["observed_response_model_versions"] = [FALLBACK, NAMED]
        errs = self._errors(rep)
        self.assertTrue(any("disagrees with the response_model_version" in e for e in errs), errs)

    def test_rows_observed_model_disagreeing_with_pilot_model_is_rejected(self):
        rep = copy.deepcopy(self.good)
        for row in rep["rows"]:
            if row.get("witness_called"):
                row["response_model_version"] = NAMED
                break
        errs = self._errors(rep)
        self.assertTrue(any("witness rows" in e or "disagrees" in e for e in errs), errs)

    def test_model_requested_mismatch_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["pilot"]["model_requested"] = NAMED
        errs = self._errors(rep)
        self.assertTrue(any("model_requested" in e for e in errs), errs)

    def test_fallback_without_disclaimer_note_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["pilot"]["note"] = "Gemini free-tier model in the witness slot."
        errs = self._errors(rep)
        self.assertTrue(any("disclaimer" in e for e in errs), errs)

    def test_wrong_named_pilot_model_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["pilot"]["named_pilot_model"] = "gemini-2.0-flash"
        errs = self._errors(rep)
        self.assertTrue(any("named_pilot_model" in e for e in errs), errs)

    def test_non_bool_fallback_pilot_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["pilot"]["fallback_pilot"] = "yes"
        self._errors(rep)

    def test_prompt_v6_report_without_pilot_object_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["pilot"] = None
        self._errors(rep)

    def test_non_v6_report_on_fallback_model_without_label_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["engine"]["witness_prompt_version"] = "cheokdo-witness-prompt-v5"
        # keep observed_response_model_versions (modern provenance) but drop
        # the fallback label -> a fallback run must never be silent
        rep["pilot"].pop("fallback_pilot", None)
        rep["pilot"].pop("named_pilot_model", None)
        errs = self._errors(rep)
        self.assertTrue(any("fallback_pilot" in e for e in errs), errs)

    def test_unknown_legacy_mismatch_is_rejected(self):
        rep = copy.deepcopy(self.good)
        rep["engine"]["witness_prompt_version"] = "cheokdo-witness-prompt-v5"
        for field in guard.REQUIRED_LABEL_FIELDS:
            rep["pilot"].pop(field, None)
        rep["pilot"]["model"] = "gemini-9.9-fake"
        # rows still observed gemini-3.5-flash-lite -> mismatch, not allow-listed
        res = guard.validate_report(rep, filename="some_new_legacy.json")
        self.assertFalse(res["ok"])
        self.assertTrue(any("pilot.model mismatch" in e for e in res["errors"]), res["errors"])


class TestRunnerBuildReportsPassTheGuard(unittest.TestCase):
    """What the v19 / v20 / spot-check runners write satisfies the guard."""

    def test_v19_fallback_build_report_passes_guard(self):
        ok, _reasons, manifest = v19.verify_corpus_manifest()
        self.assertTrue(ok)
        cases = v19.load_corpus()
        rep = r19.build_report(cases, [], manifest, model=FALLBACK,
                               state={}, fallback_pilot=True)
        res = guard.validate_report(rep, filename="synthetic_v19.json")
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["kind"], "valid_prompt_v7_fallback")

    def test_v20_fallback_build_report_passes_guard(self):
        ok, _reasons, manifest = v20.verify_corpus_manifest()
        self.assertTrue(ok)
        cases = v20.load_corpus()
        rep = r20.build_report(cases, [], manifest, model=FALLBACK,
                               state={}, fallback_pilot=True)
        res = guard.validate_report(rep, filename="synthetic_v20.json")
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["kind"], "valid_prompt_v7_fallback")

    def test_spotcheck_fallback_build_report_passes_guard(self):
        attacks = spot.load_attacks(["v17", "v18"])
        rep = spot.build_report(attacks, [], suites=["v17", "v18"], model=FALLBACK,
                                state={}, fallback_pilot=True)
        res = guard.validate_report(rep, filename="synthetic_spot.json")
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["kind"], "valid_prompt_v7_fallback")

    def test_named_model_build_report_passes_guard(self):
        ok, _reasons, manifest = v19.verify_corpus_manifest()
        self.assertTrue(ok)
        cases = v19.load_corpus()
        rep = r19.build_report(cases, [], manifest, model=NAMED, state={})
        res = guard.validate_report(rep, filename="synthetic_named_v19.json")
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["kind"], "valid_prompt_v7_named")

    def test_fallback_model_without_fallback_flag_is_rejected(self):
        # A runner call that passes --model gemini-3.5-flash-lite but forgets
        # --fallback-pilot must not slip through as a named-model report.
        ok, _reasons, manifest = v19.verify_corpus_manifest()
        self.assertTrue(ok)
        cases = v19.load_corpus()
        rep = r19.build_report(cases, [], manifest, model=FALLBACK, state={},
                               fallback_pilot=False)
        res = guard.validate_report(rep, filename="synthetic_bad.json")
        self.assertFalse(res["ok"])
        self.assertTrue(any("fallback_pilot=false" in e for e in res["errors"]), res["errors"])


class TestCli(unittest.TestCase):
    def test_cli_default_scan_exits_zero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = guard.main([])
        self.assertEqual(rc, 0)
        self.assertIn("errors=0", buf.getvalue())
        self.assertIn("valid_prompt_v6_fallback", buf.getvalue())

    def test_cli_json_output(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = guard.main(["--json"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["errors"], [])
        self.assertEqual(out["counts"].get("valid_prompt_v6_fallback"), 3)

    def test_cli_bad_report_exits_one(self):
        rep = _load(V19_V6)
        del rep["pilot"]["fallback_pilot"]
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad_report.json"
            bad.write_text(json.dumps(rep), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guard.main([str(bad)])
        self.assertEqual(rc, 1)
        self.assertIn("ERROR", buf.getvalue())

    def test_cli_missing_path_exits_two(self):
        with tempfile.TemporaryDirectory() as td:
            rc = guard.main([str(Path(td) / "nope.json")])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
