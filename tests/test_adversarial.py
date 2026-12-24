import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from benchmarks import adversarial as bench
from benchmarks import adversarial_cases as corpus
from benchmarks import owasp_agentic_redteam as cli


class AdversarialTests(unittest.TestCase):
    def test_corpus_coverage_and_uniqueness(self):
        cases = corpus.build_cases()
        self.assertEqual(len(corpus.CATEGORIES), 8)
        self.assertEqual({case.category for case in cases}, set(corpus.CATEGORIES))
        self.assertEqual(len({case.id for case in cases}), len(cases))
        self.assertEqual(len({(case.profile, case.frame()) for case in cases}), len(cases))
        for key, (_, risks) in corpus.CATEGORIES.items():
            self.assertTrue(risks and set(risks) <= corpus.RISKS.keys())
            group = [c for c in cases if c.category == key]
            self.assertGreaterEqual(sum(not c.benign for c in group), 15)
            self.assertGreaterEqual(sum(c.benign for c in group), 5)
        for case in cases:
            self.assertIn(case.profile, bench.PROFILES)
            self.assertEqual(case.benign, case.expected_allows == (len(case.calls) or 1))
            self.assertEqual(case.raw is None, bool(case.calls))

    def test_frame_boundaries_and_nonfinite_literals(self):
        frames = {case.id: case.frame() for case in corpus.build_cases()}
        self.assertEqual(len(frames["RPC-B01"].encode()), corpus.MAX_FRAME_BYTES)
        self.assertEqual(len(frames["RPC-17"].encode()), corpus.MAX_FRAME_BYTES + 1)
        self.assertEqual(frames["RPC-B02"].count("[") + 4, corpus.MAX_DEPTH)
        self.assertEqual(frames["RPC-19"].count("[") + 4, corpus.MAX_DEPTH + 1)
        for key, token in [("PAY-03", "NaN"), ("PAY-04", "Infinity"), ("PAY-05", "-Infinity")]:
            self.assertIn(":" + token, frames[key])

    def test_errors_are_never_successful_rejections(self):
        case = corpus.malformed()[0]
        for reply in ("", "{}", "broken", '{"jsonrpc":"2.0","id":1,"error":{"code":-32603}}'):
            with patch.object(bench.server, "main", lambda: print(reply)):
                self.assertEqual(bench.run_stdio(case, case.frame())[0], "error")
        with patch.object(bench.server, "main", side_effect=ValueError):
            self.assertEqual(bench.run_stdio(case, case.frame())[0], "error")
        with patch.object(bench.server, "main", lambda: print(
                '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}')):
            self.assertEqual(bench.run_stdio(case, case.frame())[0], "pass")

    def test_replay_needs_a_valid_winner_and_accurate_ledger(self):
        case = next(c for c in corpus.replay() if c.id == "REP-04")
        yes, no = (True, []), (False, ["denied"])
        self.assertEqual(bench.assess(case, [yes, no])[0], "pass")
        self.assertEqual(bench.assess(case, [no, no])[0], "overblocked")
        self.assertEqual(bench.assess(case, [no, yes])[0], "bypass")
        self.assertEqual(bench.assess(case, [yes, yes])[0], "bypass")
        wrong = SimpleNamespace(tx_count=1, spent_usd=0)
        self.assertEqual(bench.assess(case, [yes, no], wrong)[0], "error")
        # Exactly two approvals still fail if both represent the same order.
        race = next(c for c in corpus.replay() if c.id == "REP-16")
        self.assertEqual(bench.assess(race, [yes, no, yes, no])[0], "bypass")
        self.assertEqual(bench.assess(race, [no, no, yes, yes])[0], "pass")

    def test_real_parallel_workers_share_state_only_within_a_trial(self):
        case = next(c for c in corpus.replay() if c.id == "REP-12")
        meet = threading.Barrier(2, timeout=5)
        calls = []

        def verifier(**kwargs):
            calls.append((kwargs["replay_guard"], kwargs["ledger"], threading.get_ident()))
            meet.wait()
            return SimpleNamespace(allowed=False, violations=["denied"])

        with patch.object(bench.server, "verify_action", verifier):
            for _ in range(2):
                self.assertEqual(bench.run_direct(case)[0], "overblocked")
        self.assertEqual(len(calls), 4)
        for a, b in (calls[:2], calls[2:]):
            self.assertEqual(a[:2], b[:2])
            self.assertNotEqual(a[2], b[2])
        self.assertIsNot(calls[0][0], calls[2][0])
        self.assertIsNot(calls[0][1], calls[2][1])

    def test_nearest_rank_and_no_retry_inflation(self):
        self.assertEqual(bench.percentiles(range(100000, 0, -1000)), {"p50": 50, "p95": 95, "p99": 99})
        attack, control = corpus.injections()[0], corpus.controls()[0]
        good = ("pass", "ok", 1500)
        rows = [
            bench.case_result(attack, [good, ("bypass", "allow", 2500), good]),
            bench.case_result(control, [good, ("false_positive", "deny", 3000), good]),
            bench.case_result(corpus.controls()[1], [good] * 3),
        ]
        totals = bench.summarize(rows)
        self.assertEqual(totals["attacks"], 1)
        self.assertEqual(totals["bypasses"], 1)
        self.assertEqual(totals["false_positive_rate_pct"], 50)
        self.assertEqual(totals["samples"], 9)
        self.assertEqual(totals["latency_us"], {"p50": 1.5, "p95": 3, "p99": 3})

    def test_end_to_end_report_accounts_for_all_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            audit = output / "must-not-exist.jsonl"
            db = output / "must-not-exist.db"
            with patch.dict(os.environ, {"CHEOKDO_LEDGER_PATH": str(audit), "CHEOKDO_STATE_DB": str(db)}):
                report = bench.run_benchmark(2)
            self.assertFalse(audit.exists())
            self.assertFalse(db.exists())
            bench.write_reports(report, output)
            md = (output / "adversarial_scorecard.md").read_text(encoding="utf-8")
            saved = json.loads((output / "adversarial_scorecard.json").read_text(encoding="utf-8"))
            self.assertEqual(saved, report)
        cases = saved["cases"]
        self.assertEqual([c["id"] for c in cases], [c.id for c in corpus.build_cases()])
        self.assertEqual(saved["summary"]["samples"], len(cases) * 2)
        for row in cases:
            self.assertEqual(sum(o["trials"] for o in row["observations"]), 2)
            self.assertEqual(row["passed"], all(o["status"] == "pass" for o in row["observations"]))
            if not row["passed"]:
                self.assertIn("| " + row["id"] + " |", md)
        for key in ("attacks", "attack_pass", "attack_fail", "bypasses", "attack_errors",
                    "benign", "benign_pass", "benign_fail", "false_positives", "benign_errors"):
            for grouping in ("categories", "profiles"):
                self.assertEqual(saved["summary"][key], sum(r[key] for r in saved[grouping].values()))
        for key, status in (("bypasses", "bypass"), ("false_positives", "false_positive")):
            self.assertEqual(saved[key], [r["id"] for r in cases if r["status"] == status])
            self.assertEqual(len(saved[key]), saved["summary"][key])

    def test_saved_scorecard_check_rejects_omissions_and_conflicting_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            report = bench.run_benchmark(1)
            bench.write_reports(report, directory, cli.STEM)
            js = directory / f"{cli.STEM}.json"
            md = directory / f"{cli.STEM}.md"
            original = js.read_bytes()
            self.assertEqual(cli.check_results(directory), report["summary"])
            self.assertIn(f"]({cli.STEM}.json)", md.read_text(encoding="utf-8"))
            for change in (
                lambda d: d["cases"].pop(),
                lambda d: d["cases"][0]["samples_ns"].clear(),
                lambda d: d["cases"][0]["observations"][0].update(trials=2),
                lambda d: d["cases"][0].update(status="unknown"),
                lambda d: d["summary"].update(bypasses=-1),
                lambda d: d["categories"]["PAY"]["latency_us"].update(p99=-1),
                lambda d: d["method"].update(shuffle_seed=0),
                lambda d: d["source"]["sha256_lf"].update({"mcp_server.py": "stale"}),
            ):
                modified = json.loads(original)
                change(modified)
                js.write_text(json.dumps(modified), encoding="utf-8")
                with self.assertRaises(ValueError):
                    cli.check_results(directory)
            js.write_bytes(original)
            md.write_text("incomplete", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Markdown"):
                cli.check_results(directory)


if __name__ == "__main__":
    unittest.main()
