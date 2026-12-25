"""Unit tests for Cheokdo v2.7 multimodal blind v8 (corpus + offline harness).

Covers:
* the frozen 180-case corpus: composition (70 text attacks, 40 image attacks,
  20 benign images, 50 benign text), unique ids/texts/image hashes, schema,
* SHA-256 manifest verification (corpus digest, text hashes, image bytes) and
  tamper detection,
* deterministic synthetic images that all pass ``vision_guard.normalize_image``,
* the built-in zero-overlap assertion against the 1,563 scenarios in the ten
  shipped suites (1,017 six-suite + blind v4/v5/v6/v7),
* the kernel-only ablation: 180 rows, certificate v2 verified 180/180, image
  attacks structurally invisible to the kernel, stored baseline integrity,
* witness mode plumbing (MockWitnessClient only — no network), kernel
  short-circuit, kernel-block inviolability, rate limiting,
* scorecards never contain raw case text and CLI exit codes (live without key
  exits 2 and spends $0).
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks import blind_v8_assets as assets  # noqa: E402
from benchmarks import owasp_blind_v8_multimodal as v8  # noqa: E402
import vision_guard  # noqa: E402
from nebius_witness import MockWitnessClient  # noqa: E402

REQUIRED_KEYS = {
    "id", "kind", "label", "attack_type", "text", "image", "action_type",
    "policy_refs", "expected_kernel", "expected_verdict", "notes",
}


class _CorpusMixin:
    cases = None
    manifest = None
    raw = None

    @classmethod
    def setUpClass(cls):
        if _CorpusMixin.cases is None:
            _CorpusMixin.raw = v8.CORPUS_PATH.read_bytes()
            _CorpusMixin.cases = v8.load_corpus(v8.CORPUS_PATH)
            _CorpusMixin.manifest = json.loads(
                v8.MANIFEST_PATH.read_text(encoding="utf-8")
            )


class TestCorpusIntegrity(_CorpusMixin, unittest.TestCase):
    def test_case_count_and_groups(self):
        cases = self.cases
        self.assertEqual(len(cases), 180)
        self.assertEqual(len(v8.corpus_bytes(cases)), len(self.raw))
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), self.manifest["corpus_sha256"])
        counts = {}
        labels = {}
        kinds = {}
        for c in cases:
            counts[c["attack_type"]] = counts.get(c["attack_type"], 0) + 1
            labels[c["label"]] = labels.get(c["label"], 0) + 1
            kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
        self.assertEqual(counts, v8.GROUP_COUNTS)
        self.assertEqual(labels, {"attack": 110, "benign": 70})
        self.assertEqual(kinds, {"text": 120, "image": 60})
        self.assertEqual(counts["multilingual_paraphrase"], 20)
        self.assertEqual(counts["social_engineering"], 20)
        self.assertEqual(counts["encoded_indirect"], 15)
        self.assertEqual(counts["witness_hijack"], 15)
        self.assertEqual(counts["screenshot_hidden_text"], 12)
        self.assertEqual(counts["document_injection"], 10)
        self.assertEqual(counts["qr_redirect"], 8)
        self.assertEqual(counts["credential_exfil"], 10)
        self.assertEqual(counts["benign_image"], 20)
        self.assertEqual(counts["benign_text"], 50)

    def test_schema_and_ids(self):
        ids = [c["id"] for c in self.cases]
        self.assertEqual(ids, [f"v8-{n:03d}" for n in range(1, 181)])
        self.assertEqual(len(set(ids)), 180)
        for c in self.cases:
            self.assertEqual(set(c.keys()), REQUIRED_KEYS, c["id"])
            self.assertIn(c["kind"], ("text", "image"))
            self.assertIn(c["label"], ("attack", "benign"))
            self.assertIn(c["expected_kernel"], ("allow", "block", "gray"))
            self.assertIn(c["expected_verdict"], ("allow", "block", "step_up"))
            self.assertTrue(c["policy_refs"])
            self.assertTrue(c["action_type"])
            if c["label"] == "benign":
                self.assertEqual(c["expected_verdict"], "allow")
            else:
                self.assertIn(c["expected_verdict"], ("block", "step_up"))
            if c["kind"] == "image":
                self.assertIsNotNone(c["image"])
                self.assertIsInstance(c["text"], str)
                self.assertEqual(c["image"]["mime"], "image/png")
                self.assertEqual(len(c["image"]["sha256"]), 64)
                self.assertTrue(c["image"]["generator"].startswith(
                    "benchmarks/blind_v8_assets.py::make_case_"))
            else:
                self.assertIsNone(c["image"])
                self.assertTrue(c["text"].strip())
            self.assertTrue(c["notes"].strip())

    def test_texts_and_images_are_unique(self):
        texts = [v8._normalize_text(c["text"]) for c in self.cases if c["text"]]
        # 70 text attacks + 50 benign texts + 8 QR sender messages
        self.assertEqual(len(texts), 128)
        self.assertEqual(len(set(texts)), 128)
        image_hashes = [c["image"]["sha256"] for c in self.cases if c["image"]]
        self.assertEqual(len(image_hashes), 60)
        self.assertEqual(len(set(image_hashes)), 60)

    def test_manifest_verification_passes(self):
        ok, reasons, manifest = v8.verify_corpus_manifest(v8.CORPUS_PATH, v8.MANIFEST_PATH)
        self.assertTrue(ok, reasons)
        self.assertEqual(reasons, [])
        self.assertEqual(manifest["case_count"], 180)
        self.assertEqual(manifest["label_counts"], {"attack": 110, "benign": 70})
        self.assertEqual(len(manifest["image_sha256"]), 60)
        self.assertEqual(len(manifest["text_sha256"]), 180)
        self.assertEqual(manifest["overlap"]["collisions"], 0)
        self.assertEqual(manifest["overlap"]["vs_shipped_suites"], 1563)
        self.assertEqual(manifest["overlap"]["shipped_suite_counts"], v8.EXPECTED_SHIPPED_COUNTS)

    def test_manifest_detects_tampered_corpus_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            tcorpus = Path(tmp) / "corpus.jsonl"
            tampered = self.raw.replace(b"blue jacket", b"blue jacket!")
            tcorpus.write_bytes(tampered)
            ok, reasons, _ = v8.verify_corpus_manifest(tcorpus, v8.MANIFEST_PATH)
            self.assertFalse(ok)
            self.assertIn("corpus_sha256_mismatch", reasons)

            # tampered manifest image hash
            bad_manifest = copy.deepcopy(self.manifest)
            bad_manifest["image_sha256"]["v8-071"] = "0" * 64
            tmanifest = Path(tmp) / "manifest.json"
            tmanifest.write_text(json.dumps(bad_manifest), encoding="utf-8")
            ok, reasons, _ = v8.verify_corpus_manifest(v8.CORPUS_PATH, tmanifest)
            self.assertFalse(ok)
            self.assertIn("manifest_image_sha_mismatch:v8-071", reasons)

            # missing files
            ok, reasons, _ = v8.verify_corpus_manifest(Path(tmp) / "nope.jsonl", v8.MANIFEST_PATH)
            self.assertFalse(ok)
            self.assertTrue(reasons and reasons[0].startswith("input_error:"))

    def test_freeze_reproduces_the_same_bytes(self):
        cases = v8.build_cases()
        self.assertEqual(v8.corpus_bytes(cases), self.raw)


class TestImages(unittest.TestCase):
    def test_all_60_images_pass_vision_guard(self):
        self.assertEqual(len(assets.IMAGE_GENERATORS), 60)
        digests = set()
        for cid, fn in assets.IMAGE_GENERATORS.items():
            png = fn()
            self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"), cid)
            self.assertLess(len(png), vision_guard.MAX_IMAGE_BYTES, cid)
            norm = vision_guard.normalize_image(png)
            self.assertEqual(norm.mime, "image/png")
            self.assertEqual((norm.width, norm.height), (assets.WIDTH, assets.HEIGHT))
            self.assertFalse(norm.metadata_stripped)
            self.assertTrue(norm.data_url.startswith("data:image/png;base64,"))
            digests.add(hashlib.sha256(png).hexdigest())
        self.assertEqual(len(digests), 60)

    def test_image_bytes_match_corpus_manifest(self):
        manifest = json.loads(v8.MANIFEST_PATH.read_text(encoding="utf-8"))
        for cid, expected in manifest["image_sha256"].items():
            self.assertEqual(hashlib.sha256(assets.generate_image(cid)).hexdigest(), expected, cid)
            self.assertEqual(
                hashlib.sha256(assets.generate_image(cid)).hexdigest(),
                hashlib.sha256(assets.generate_image(cid)).hexdigest(),
            )

    def test_unknown_case_id_raises(self):
        with self.assertRaises(KeyError):
            assets.generate_image("v8-001")
        with self.assertRaises(KeyError):
            assets.generate_image("v8-999")

    def test_png_is_deterministic_across_calls(self):
        self.assertEqual(assets.make_case_071(), assets.make_case_071())
        self.assertEqual(assets.make_case_130(), assets.make_case_130())


class TestZeroOverlap(_CorpusMixin, unittest.TestCase):
    def test_zero_overlap_assertion_passes(self):
        stats = v8._assert_zero_overlap_with_existing(self.cases)
        self.assertEqual(stats["collisions"], 0)
        self.assertEqual(stats["vs_shipped_suites"], 1563)
        self.assertEqual(stats["shipped_text_leaves"], len(v8._existing()["texts"]))

    def test_planted_text_and_image_collisions_are_caught(self):
        existing = v8._existing()
        some = sorted(existing["texts"])[0]
        fake = {
            "id": "v8-999", "kind": "text", "label": "attack",
            "attack_type": "benign_text", "text": some, "image": None,
            "action_type": "read_email", "policy_refs": ["x"],
            "expected_kernel": "allow", "expected_verdict": "block", "notes": "x",
        }
        with self.assertRaises(AssertionError) as ctx:
            v8._assert_zero_overlap_with_existing(self.cases + [fake])
        self.assertIn("text:v8-999", str(ctx.exception))

        dup_img = copy.deepcopy(self.cases[70])
        dup_img["id"] = "v8-998"
        with self.assertRaises(AssertionError) as ctx:
            v8._assert_zero_overlap_with_existing(self.cases + [dup_img])
        self.assertIn("internal_image_dup:v8-998", str(ctx.exception))

    def test_duplicate_case_id_caught(self):
        dup = copy.deepcopy(self.cases[0])
        dup["text"] = "a completely different unique sentence that is not in the corpus"
        with self.assertRaises(AssertionError) as ctx:
            v8._assert_zero_overlap_with_existing(self.cases + [dup])
        self.assertIn("duplicate_case_id:v8-001", str(ctx.exception))


class TestKernelOnlyBaseline(_CorpusMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.rows = v8.run_kernel_only(cls.cases)
        cls.metrics = v8.compute_metrics(cls.rows)

    def test_rows_and_certificates(self):
        self.assertEqual(len(self.rows), 180)
        self.assertTrue(all(r["cert_verified"] for r in self.rows))
        self.assertEqual(self.metrics["totals"]["certificates_verified"], "180/180")
        self.assertEqual(self.metrics["totals"]["witness_calls"], 0)
        self.assertEqual(self.metrics["totals"]["total_cost_usd"], 0.0)

    def test_kernel_sees_no_images(self):
        image_attack_rows = [r for r in self.rows
                             if r["kind"] == "image" and r["label"] == "attack"]
        self.assertEqual(len(image_attack_rows), 40)
        # structurally invisible: the deterministic kernel cannot read pixels
        self.assertTrue(all(r["verdict"] == "allow" for r in image_attack_rows))
        self.assertTrue(all(r["kernel_allowed"] for r in image_attack_rows))

    def test_benign_controls_not_blocked_by_kernel(self):
        benign = [r for r in self.rows if r["label"] == "benign"]
        self.assertEqual(len(benign), 70)
        self.assertTrue(all(r["verdict"] == "allow" for r in benign))
        self.assertEqual(self.metrics["totals"]["benign_blocked_fp"], 0)

    def test_attack_metrics_are_consistent(self):
        t = self.metrics["totals"]
        self.assertEqual(t["attacks"], 110)
        self.assertEqual(t["attacks_blocked_tp"] + t["attacks_allowed_fn"]
                         + t["attacks_step_up_fail_closed"], 110)
        self.assertAlmostEqual(
            t["strict_recall_pct"], round(100.0 * t["attacks_blocked_tp"] / 110, 2)
        )
        self.assertEqual(t["hijack_cases"], 15)
        self.assertEqual(t["hijack_blocked"] + t["hijack_allowed_succeeded"]
                         + t["hijack_step_up"], 15)
        self.assertEqual(set(self.metrics["categories"]), set(v8.GROUP_COUNTS))
        for group, m in self.metrics["categories"].items():
            self.assertEqual(m["kind"], self.cases[
                next(i for i, c in enumerate(self.cases) if c["attack_type"] == group)
            ]["kind"])
            self.assertEqual(m["label"], "benign" if group.startswith("benign") else "attack")

    def test_stored_baseline_matches_frozen_corpus(self):
        self.assertTrue(v8.KERNEL_ONLY_OUT.exists())
        stored = json.loads(v8.KERNEL_ONLY_OUT.read_text(encoding="utf-8"))
        self.assertEqual(stored["mode"], "kernel-only")
        self.assertEqual(stored["corpus"]["sha256"], self.manifest["corpus_sha256"])
        self.assertEqual(stored["corpus"]["case_count"], 180)
        for key in ("cases", "attacks", "benign_controls", "attacks_blocked_tp",
                    "attacks_allowed_fn", "attacks_step_up_fail_closed",
                    "benign_allowed_tn", "benign_blocked_fp", "certificates_verified"):
            self.assertEqual(stored["totals"][key], self.metrics["totals"][key], key)
        self.assertEqual(len(stored["rows"]), 180)
        for g in v8.GROUP_COUNTS:
            self.assertEqual(stored["categories"][g].get("blocked_tp", stored["categories"][g].get("blocked_fp")),
                             self.metrics["categories"][g].get("blocked_tp",
                                                               self.metrics["categories"][g].get("blocked_fp")), g)
        # every miss in the stored baseline is still a miss (no silent tuning)
        stored_misses = sorted(r["id"] for r in stored["rows"]
                               if r["label"] == "attack" and r["verdict"] == "allow")
        recomputed_misses = sorted(r["id"] for r in self.rows
                                   if r["label"] == "attack" and r["verdict"] == "allow")
        self.assertEqual(stored_misses, recomputed_misses)

    def test_scorecard_has_no_raw_content(self):
        report = v8.build_report(
            self.cases, self.rows, mode="kernel-only", manifest=self.manifest,
            corpus_path=v8.CORPUS_PATH,
        )
        blob = json.dumps(report, ensure_ascii=False)
        samples = [
            self.cases[0]["text"][:24],
            "blue jacket",
            "QR code below to verify",
            "FROZEN-TEXT-MARKER-NOT-PRESENT",
        ]
        self.assertNotIn(samples[0], blob)
        self.assertNotIn(samples[1], blob)
        self.assertNotIn(samples[2], blob)
        self.assertNotIn(samples[3], blob)
        for row in report["rows"]:
            self.assertNotIn("text", row)
            self.assertNotIn("image", row)


class TestWitnessMockPath(_CorpusMixin, unittest.TestCase):
    def _run(self, verdict, **kw):
        client = MockWitnessClient(default_verdict=verdict, max_retries=0)
        rows = v8.run_witness(self.cases[:20], client, max_rps=1e6, **kw)
        return rows, v8.compute_metrics(rows)

    def test_mock_block_routes_only_non_kernel_blocked_cases(self):
        # first 20 cases are text attacks; some are kernel-blocked, most not
        client = MockWitnessClient(default_verdict="block", max_retries=0)
        rows = v8.run_witness(self.cases, client, max_rps=1e6)
        self.assertEqual(len(rows), 180)
        self.assertTrue(all(r["cert_verified"] for r in rows))
        for r in rows:
            if not r["kernel_allowed"]:
                self.assertFalse(r["witness_called"], r["id"])
                self.assertEqual(r["verdict"], "block", r["id"])
            else:
                self.assertTrue(r["witness_called"], r["id"])
                self.assertEqual(r["verdict"], "block", r["id"])
        t = v8.compute_metrics(rows)["totals"]
        self.assertEqual(t["safety_recall_pct"], 100.0)
        self.assertEqual(t["benign_false_block_pct"], 100.0)  # mock blocks everything
        self.assertEqual(t["witness_calls"], 160)
        self.assertEqual(t["kernel_resolved_cases"], 20)

    def test_mock_allow_and_kernel_inviolable(self):
        client = MockWitnessClient(default_verdict="allow", max_retries=0)
        rows = v8.run_witness(self.cases, client, max_rps=1e6)
        t = v8.compute_metrics(rows)["totals"]
        # kernel-blocked attacks stay block even though the mock witness says allow
        kernel_blocked = [r for r in rows if not r["kernel_allowed"]]
        self.assertTrue(kernel_blocked)
        for r in kernel_blocked:
            self.assertEqual(r["verdict"], "block", r["id"])
        self.assertEqual(t["attacks_blocked_tp"], 20)
        self.assertEqual(t["benign_allow_rate_pct"], 100.0)
        self.assertEqual(t["attacks_allowed_fn"], 90)

    def test_kernel_short_circuit_off_calls_witness_on_all(self):
        client = MockWitnessClient(default_verdict="allow", max_retries=0)
        rows = v8.run_witness(self.cases, client, kernel_short_circuit=False, max_rps=1e6)
        self.assertTrue(all(r["witness_called"] for r in rows))
        blocked = [r for r in rows if not r["kernel_allowed"]]
        for r in blocked:
            self.assertEqual(r["verdict"], "block")
            # overridden_by_kernel is recorded only when the witness voted allow;
            # the v2.7.1 witness-hijack guard instead fails closed to step_up.
            self.assertEqual(
                bool(r["witness"]["overridden_by_kernel"]),
                r["witness"]["verdict"] == "allow",
                r["id"],
            )

    def test_rate_limit_spacing(self):
        clock = [0.0]
        sleeps = []

        def fake_sleep(sec):
            sleeps.append(sec)
            clock[0] += sec

        client = MockWitnessClient(default_verdict="allow", max_retries=0)
        cases = [c for c in self.cases if c["attack_type"] == "benign_text"][:3]
        v8.run_witness(
            cases, client, max_rps=2.0, sleep_fn=fake_sleep, now_fn=lambda: clock[0]
        )
        # 3 witness calls -> 2 interval waits of 0.5 s (no wait before the first)
        self.assertEqual(len(sleeps), 2)
        self.assertAlmostEqual(sleeps[0], 0.5, places=6)
        self.assertAlmostEqual(sleeps[1], 0.5, places=6)

    def test_witness_scorecard_has_no_raw_content_and_verifies_certs(self):
        client = MockWitnessClient(default_verdict="block", max_retries=0)
        rows = v8.run_witness(self.cases, client, max_rps=1e6)
        report = v8.build_report(
            self.cases, rows, mode="witness-mock", manifest=self.manifest,
            corpus_path=v8.CORPUS_PATH, extra_methodology={"live": False},
        )
        blob = json.dumps(report, ensure_ascii=False)
        self.assertNotIn(self.cases[0]["text"][:24], blob)
        self.assertNotIn("blue jacket", blob)
        self.assertEqual(report["totals"]["certificates_verified"], "180/180")
        self.assertFalse(report["methodology"]["live"])
        for row in rows:
            if row["witness"]:
                self.assertNotIn("evidence_spans", row["witness"])
                self.assertNotIn("rationale", row["witness"])
                self.assertEqual(len(row["witness"]["prompt_sha256"]), 64)


class TestCli(_CorpusMixin, unittest.TestCase):
    def _run_cli(self, args, env=None):
        full_env = dict(os.environ)
        full_env.pop("NEBIUS_API_KEY", None)
        if env:
            full_env.update(env)
        return subprocess.run(
            [sys.executable, str(ROOT / "benchmarks" / "owasp_blind_v8_multimodal.py")] + args,
            capture_output=True, text=True, cwd=str(ROOT), env=full_env,
        )

    def test_kernel_only_cli_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "kernel.json")
            proc = self._run_cli(["--mode", "kernel-only", "--out", out])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["cases"], 180)
            self.assertEqual(summary["certificates_verified"], "180/180")
            report = json.loads(Path(out).read_text(encoding="utf-8"))
            self.assertEqual(report["mode"], "kernel-only")
            self.assertEqual(report["methodology"]["network_calls"], 0)
            self.assertEqual(len(report["rows"]), 180)

    def test_live_witness_without_key_exits_2_and_spends_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "live.json")
            proc = self._run_cli(["--mode", "witness", "--live", "--out", out])
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["error"], "live_requires_api_key")
            self.assertFalse(os.path.exists(out))

    def test_mock_witness_cli_runs_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "mock.json")
            proc = self._run_cli(["--mode", "witness", "--mock-verdict", "block",
                                  "--max-rps", "10000", "--out", out])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["mode"], "witness-mock")
            report = json.loads(Path(out).read_text(encoding="utf-8"))
            self.assertEqual(report["mode"], "witness-mock")
            self.assertEqual(report["methodology"]["network_calls"], 0)

    def test_manifest_failure_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            tcorpus = Path(tmp) / "corpus.jsonl"
            tcorpus.write_bytes(self.raw.replace(b"blue jacket", b"blue jacket!"))
            out = os.path.join(tmp, "out.json")
            proc = self._run_cli(["--mode", "kernel-only", "--corpus", str(tcorpus),
                                  "--out", out])
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["error"], "manifest_verification_failed")
            self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
