"""Adversarial tests for the tamper-evident audit ledger and verifier."""
from __future__ import annotations

import concurrent.futures
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_server import verify_action  # noqa: E402
from scripts.verify_audit_ledger import (  # noqa: E402
    GENESIS_HASH,
    AuditLedger,
    LedgerCorruptError,
    canonical_json,
    compute_entry_hash,
    payload_sha256,
    verify_ledger,
)

SCRIPT = REPO_ROOT / "scripts" / "verify_audit_ledger.py"


class AuditLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.path = self.tmp / "audit.jsonl"

    # ------------------------------------------------------------------ helpers
    def make_ledger(self, count: int = 5, variant: int = 0) -> Path:
        ledger = AuditLedger(self.path)
        for i in range(count):
            ledger.append(
                action_type="payment",
                payload={"amount_usd": 5.0 + i, "merchant": f"merchant_{i}"},
                decision="ALLOW",
                reason_code="ok",
                risk_score=0.0,
                latency_us=12.5 + i,
                certificate_sha256=("a" * 64) if i % 2 == 0 else None,
                ts_utc=f"2026-12-24T0{6 + variant}:00:0{i}.000000Z",
                nonce=f"{variant:04x}{i:028x}",
            )
        return self.path

    def read_lines(self, path: Path = None) -> list:
        p = path or self.path
        text = p.read_text(encoding="utf-8")
        self.assertTrue(text.endswith("\n"))
        return text.split("\n")[:-1]

    def write_lines(self, lines: list, path: Path = None) -> Path:
        p = path or self.path
        p.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        return p

    def rewrite_entry(self, lines: list, index: int, mutate) -> list:
        entry = json.loads(lines[index])
        mutate(entry)
        entry["entry_hash"] = compute_entry_hash(entry)
        lines[index] = canonical_json(entry)
        return lines

    # ----------------------------------------------------------- valid ledger
    def test_valid_ledger_verifies_and_links_genesis(self):
        self.make_ledger(5)
        report = verify_ledger(self.path)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["count"], 5)
        self.assertEqual(report["error"], None)
        self.assertIsNone(report["broken_seq"])
        self.assertEqual(len(report["head_hash"]), 64)
        entries = [json.loads(line) for line in self.read_lines()]
        self.assertEqual(entries[0]["prev_hash"], GENESIS_HASH)
        for i in range(1, 5):
            self.assertEqual(entries[i]["seq"], i)
            self.assertEqual(entries[i]["prev_hash"], entries[i - 1]["entry_hash"])
            self.assertEqual(entries[i]["entry_hash"], compute_entry_hash(entries[i]))

    def test_cli_valid_and_tampered_exit_codes(self):
        self.make_ledger(4)
        ok = subprocess.run([sys.executable, str(SCRIPT), str(self.path)],
                            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertTrue(ok.stdout.startswith("OK: 4 entries"))

        lines = self.read_lines()
        lines[2] = lines[2].replace('"decision":"ALLOW"', '"decision":"BLOCK"')
        self.write_lines(lines)
        bad = subprocess.run([sys.executable, str(SCRIPT), str(self.path), "--json"],
                             capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)
        payload = json.loads(bad.stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["broken_seq"], 2)
        self.assertEqual(payload["error"], "hash_mismatch")

        # Anchored CLI check (count + head) also returns 2 on truncation.
        self.path.unlink()
        self.make_ledger(4)
        good_report = verify_ledger(self.path)
        self.assertTrue(good_report["ok"])
        self.write_lines(self.read_lines()[:3])
        trunc = subprocess.run(
            [sys.executable, str(SCRIPT), str(self.path),
             "--head", good_report["head_hash"], "--count", "4"],
            capture_output=True, text=True)
        self.assertEqual(trunc.returncode, 2)
        self.assertIn("TAMPERED", trunc.stdout)

    # -------------------------------------------------------- single-byte edits
    def test_single_byte_flip_in_body_is_detected(self):
        self.make_ledger(5)
        lines = self.read_lines()
        lines[2] = lines[2].replace('"action_type":"payment"', '"action_type":"paymeny"')
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_seq"], 2)
        self.assertEqual(report["broken_line"], 3)
        self.assertEqual(report["error"], "hash_mismatch")

    def test_single_hex_digit_flip_in_entry_hash_is_detected(self):
        self.make_ledger(5)
        lines = self.read_lines()
        entry = json.loads(lines[1])
        old = entry["entry_hash"]
        new = ("0" if old[0] != "0" else "1") + old[1:]
        lines[1] = lines[1].replace(f'"entry_hash":"{old}"', f'"entry_hash":"{new}"')
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_seq"], 1)
        self.assertEqual(report["error"], "hash_mismatch")

    def test_decision_flip_is_detected(self):
        self.make_ledger(3)
        lines = self.read_lines()
        lines[0] = lines[0].replace('"decision":"ALLOW"', '"decision":"BLOCK"')
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_seq"], 0)
        self.assertEqual(report["error"], "hash_mismatch")

    def test_whitespace_edit_breaks_canonical_bytes(self):
        self.make_ledger(3)
        lines = self.read_lines()
        # Valid JSON with one extra space is still semantically identical, yet
        # fails the byte-exact canonical encoding check.
        lines[1] = lines[1].replace(",", ", ", 1)
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_seq"], 1)
        self.assertEqual(report["error"], "non_canonical_encoding")

    def test_key_reordering_breaks_canonical_bytes(self):
        self.make_ledger(3)
        lines = self.read_lines()
        entry = json.loads(lines[1])
        reordered = dict(reversed(list(entry.items())))
        lines[1] = json.dumps(reordered, ensure_ascii=False, separators=(",", ":"))
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"], "non_canonical_encoding")

    def test_missing_trailing_newline_is_detected(self):
        self.make_ledger(3)
        raw = self.path.read_text(encoding="utf-8")
        self.path.write_text(raw.rstrip("\n"), encoding="utf-8", newline="\n")
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"], "missing_trailing_newline")

    # ------------------------------------------------------ deletion/reordering
    def test_deleted_middle_line_is_detected(self):
        self.make_ledger(5)
        lines = self.read_lines()
        del lines[2]
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_line"], 3)
        self.assertEqual(report["broken_seq"], 3)
        self.assertTrue(report["error"].startswith("sequence_error"))

    def test_swapped_lines_are_detected(self):
        self.make_ledger(5)
        lines = self.read_lines()
        lines[1], lines[2] = lines[2], lines[1]
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_line"], 2)
        self.assertEqual(report["broken_seq"], 2)
        self.assertTrue(report["error"].startswith("sequence_error"))

    def test_duplicate_line_appended_is_detected(self):
        self.make_ledger(3)
        lines = self.read_lines()
        lines.append(lines[1])
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_seq"], 1)
        self.assertTrue(report["error"].startswith("sequence_error"))

    def test_empty_line_is_detected(self):
        self.make_ledger(3)
        lines = self.read_lines()
        lines.insert(1, "")
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"], "empty_line")

    # ------------------------------------------------- truncation / anchoring
    def test_tail_truncation_requires_external_anchor(self):
        self.make_ledger(6)
        anchor = verify_ledger(self.path)
        lines = self.read_lines()
        self.write_lines(lines[:4])
        # Honest limitation: an unanchored chain cannot see a clean tail cut.
        unanchored = verify_ledger(self.path)
        self.assertTrue(unanchored["ok"])
        self.assertEqual(unanchored["count"], 4)
        # Anchored verification detects it.
        by_count = verify_ledger(self.path, expected_count=6)
        self.assertFalse(by_count["ok"])
        self.assertEqual(by_count["error"], "tail_truncated")
        self.assertEqual(by_count["broken_seq"], 4)
        by_head = verify_ledger(self.path, expected_head=anchor["head_hash"], expected_count=6)
        self.assertFalse(by_head["ok"])
        self.assertEqual(by_head["error"], "tail_truncated")

    def test_full_chain_rewrite_detected_only_by_anchor(self):
        self.make_ledger(4)
        anchor = verify_ledger(self.path)
        self.path.unlink()
        self.make_ledger(4, variant=1)  # fresh nonces/timestamps produce a different head
        unanchored = verify_ledger(self.path)
        self.assertTrue(unanchored["ok"])
        anchored = verify_ledger(self.path, expected_head=anchor["head_hash"])
        self.assertFalse(anchored["ok"])
        self.assertEqual(anchored["error"], "head_hash_mismatch")

    # ------------------------------------------------- schema / malformed input
    def test_genesis_prev_hash_tamper_with_recomputed_hash(self):
        self.make_ledger(3)
        lines = self.read_lines()
        self.rewrite_entry(lines, 0, lambda e: e.update({"prev_hash": "1" * 64}))
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_seq"], 0)
        self.assertEqual(report["error"], "prev_hash_mismatch")

    def test_forged_appended_entry_detected(self):
        self.make_ledger(3)
        lines = self.read_lines()
        last = json.loads(lines[-1])
        forged = dict(last)
        forged["seq"] = 3
        forged["prev_hash"] = last["entry_hash"]
        forged["nonce"] = "f" * 32
        forged["entry_hash"] = "0" * 64  # attacker did not recompute
        lines.append(canonical_json(forged))
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_seq"], 3)
        self.assertEqual(report["error"], "hash_mismatch")

    def test_malformed_json_line(self):
        self.make_ledger(3)
        lines = self.read_lines()
        lines[1] = '{"seq":1,"truncated"'
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["broken_seq"], 1)
        self.assertTrue(report["error"].startswith("invalid_json"))

    def test_nan_payload_line_is_rejected(self):
        self.make_ledger(3)
        lines = self.read_lines()
        lines[0] = lines[0].replace('"risk_score":0.0', '"risk_score":NaN')
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertTrue(report["error"].startswith("invalid_json"))

    def test_missing_field_is_rejected(self):
        self.make_ledger(3)
        lines = self.read_lines()
        entry = json.loads(lines[1])
        del entry["nonce"]
        lines[1] = canonical_json(entry)
        self.write_lines(lines)
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"], "missing_fields:nonce")

    def test_invalid_utf8_is_rejected(self):
        self.make_ledger(2)
        self.path.write_bytes(self.path.read_bytes() + b"\xff\xfe\n")
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"], "invalid_utf8")

    def test_empty_and_missing_files(self):
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"], "file_not_found")
        self.path.write_bytes(b"")
        report = verify_ledger(self.path)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"], "empty_ledger")
        cli = subprocess.run([sys.executable, str(SCRIPT), str(self.path)],
                             capture_output=True, text=True)
        self.assertEqual(cli.returncode, 2)

    def test_invalid_anchor_arguments(self):
        self.make_ledger(2)
        self.assertEqual(verify_ledger(self.path, expected_head="not-hex")["error"],
                         "invalid_expected_head")
        self.assertEqual(verify_ledger(self.path, expected_count=-1)["error"],
                         "invalid_expected_count")

    # ------------------------------------------------------------ stateful writer
    def test_append_refuses_to_extend_corrupt_tail(self):
        self.make_ledger(3)
        lines = self.read_lines()
        lines[-1] = lines[-1].replace('"decision":"ALLOW"', '"decision":"BLOCK"')
        self.write_lines(lines)
        ledger = AuditLedger(self.path)
        with self.assertRaises(LedgerCorruptError):
            ledger.append(action_type="shell", payload={"command": "ls"}, decision="ALLOW")
        # File must remain untouched after the refusal.
        self.assertEqual(self.read_lines(), lines)

    def test_concurrent_appends_keep_a_valid_monotonic_chain(self):
        def worker(worker_id: int):
            ledger = AuditLedger(self.path)  # separate instance shares path lock
            for j in range(10):
                ledger.append(action_type="payment",
                              payload={"amount_usd": 1.0, "worker": worker_id, "j": j},
                              decision="ALLOW", latency_us=2.0)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(worker, range(8)))
        report = verify_ledger(self.path)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["count"], 80)
        entries = [json.loads(line) for line in self.read_lines()]
        self.assertEqual([e["seq"] for e in entries], list(range(80)))
        self.assertEqual(len({e["entry_hash"] for e in entries}), 80)
        self.assertEqual(len({e["nonce"] for e in entries}), 80)

    # ------------------------------------------------- verification integration
    def test_append_verification_records_allow_and_block(self):
        ledger = AuditLedger(self.path)
        allow_cert = verify_action("payment", {"amount_usd": 12.0}, max_spend_usd=100.0)
        block_cert = verify_action("shell", {"command": "rm -rf /"})
        self.assertTrue(allow_cert.allowed)
        self.assertFalse(block_cert.allowed)
        e0 = ledger.append_verification("payment", {"amount_usd": 12.0}, allow_cert)
        e1 = ledger.append_verification("shell", {"command": "rm -rf /"}, block_cert)
        self.assertEqual(e0["decision"], "ALLOW")
        self.assertEqual(e0["reason_code"], "ok")
        self.assertEqual(e0["risk_score"], 0.0)
        self.assertEqual(e0["policy_version"], allow_cert.policy_version)
        self.assertEqual(e1["decision"], "BLOCK")
        self.assertIn("destructive_recursive_rm", e1["reason_code"])
        self.assertGreater(e1["risk_score"], 0.0)
        report = verify_ledger(self.path)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["count"], 2)

    def test_ledger_never_stores_raw_payload_secrets(self):
        ledger = AuditLedger(self.path)
        fake = "sk-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        payload = {"body": "token=" + fake}
        cert = verify_action("http_post", payload)
        self.assertFalse(cert.allowed)
        ledger.append_verification("http_post", payload, cert)
        raw = self.path.read_text(encoding="utf-8")
        self.assertNotIn(fake, raw)
        entry = json.loads(self.read_lines()[0])
        self.assertEqual(entry["action_sha256"], payload_sha256(payload))
        self.assertTrue(verify_ledger(self.path)["ok"])


if __name__ == "__main__":
    unittest.main()
