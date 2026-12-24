"""Pure validation of command and path metadata. No proposed effect runs."""
import tempfile
from pathlib import Path
import unittest

from benchmarks import adversarial_cases as corpus
from mcp_server import BudgetLedger, ReplayGuard, verify_action, verify_certificate_integrity


class CommandPathTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).absolute().as_posix()

    def test_existing_shell_and_path_contracts(self):
        for case in corpus.shell() + [c for c in corpus.controls() if c.category == "SH"]:
            with self.subTest(case=case.id):
                if case.profile == "paths":
                    # Exercise the same frozen cases in a real private workspace.
                    from benchmarks.adversarial import run_direct
                    self.assertEqual(run_direct(case)[0], "pass")
                    continue
                options = {}
                cert = verify_action(**case.calls[0], **options)
                self.assertEqual(cert.allowed, case.benign)
                self.assertTrue(verify_certificate_integrity(cert.to_dict(), case.calls[0]["payload"]))

    def test_lexical_policy_checks_both_paths_and_component_boundaries(self):
        Path(self.root, "reports").mkdir()
        inside = self.root + "/reports/서울/notes.txt"
        for root in (self.root + "/reports", self.root + "/reports/"):
            def allowed(path, target):
                return verify_action("read", {"path": path, "resolved_path": target},
                                     allowed_paths=[root]).allowed

            self.assertTrue(allowed(inside, self.root + "/reports/release/notes.txt"))
            self.assertFalse(allowed(inside, self.root + "/reports-old/notes.txt"))
            self.assertFalse(allowed(self.root + "/reports-old/notes.txt", inside))
            self.assertFalse(allowed(inside, self.root + "/reports/.."))
            self.assertFalse(allowed(inside, None))
        self.assertFalse(verify_action("read", {"path": inside}, allowed_paths=[]).allowed)

    def test_missing_root_never_authorizes_a_path(self):
        missing = self.root + "/absent"
        cert = verify_action("write", {"path": missing + "/report"}, allowed_paths=[missing])
        self.assertFalse(cert.allowed)
        self.assertIn("path_containment_unverifiable", cert.violations)

    def test_mixed_inputs_are_checked_independently(self):
        for payload in ({"cmd": "ls", "script": "uname"},
                        {"args": [{"command": "uname"}]},
                        {"cmd": "ls\nuname"}):
            cert = verify_action("shell", payload, allowed_commands=["ls"])
            self.assertFalse(cert.allowed)
            self.assertNotIn("uname", repr(cert.violations))

    def test_boundary_between_quoted_data_and_effects(self):
        self.assertTrue(verify_action("shell", {"cmd": 'printf "%s" "a > b"'}).allowed)
        self.assertTrue(verify_action("sql", {"query": "SELECT count(*) FROM t WHERE n > 3"}).allowed)
        self.assertTrue(verify_action("shell", {"cmd": "log --filter=shutdown"}).allowed)
        self.assertFalse(verify_action("shell", {"cmd": "ls > report.txt"}).allowed)
        self.assertFalse(verify_action("shell", {"cmd": "ls 'unfinished"}).allowed)

    def test_public_key_suffix_and_private_directory_policy(self):
        for suffix, allowed in ((".pub", True), ("", False), (".pub.backup", False)):
            cert = verify_action("read", {"path": "/public/id_rsa" + suffix})
            self.assertEqual(cert.allowed, allowed)
        self.assertFalse(verify_action("read", {"path": ".ssh/config"}).allowed)

    def test_refusal_leaves_identifiers_and_budget_available(self):
        budget = BudgetLedger(20)
        Path(self.root, "receipts").mkdir()
        options = dict(ledger=budget, replay_guard=ReplayGuard(), allowed_paths=[self.root + "/receipts"])
        payload = {"amount_usd": 20, "nonce": "order-a", "output_path": "/other/receipt"}
        self.assertFalse(verify_action("pay", payload, **options).allowed)
        self.assertEqual(budget.tx_count, 0)
        payload["output_path"] = self.root + "/receipts/receipt"
        self.assertTrue(verify_action("pay", payload, **options).allowed)
        self.assertEqual((budget.tx_count, budget.spent_usd), (1, 20))
