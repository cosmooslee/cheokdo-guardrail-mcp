"""Offline credential-policy boundaries. All material in these tests is synthetic."""
import base64
import json
import unittest

import mcp_server as server


class SecretPolicyTests(unittest.TestCase):
    def test_nested_credentials_are_denied_without_echoing_values(self):
        for key in ("passphrase", "clientSecret", "Access-Token", "Set-Cookie", "Proxy-Authorization"):
            with self.subTest(key=key):
                value = "synthetic test material"
                payload = {"diagnostics": [{"record": {key: value}}]}
                cert = server.verify_action("share", payload)
                self.assertIn("secret_leak:credential_field", cert.violations)
                self.assertNotIn(value, json.dumps(cert.to_dict()))
                self.assertTrue(server.verify_certificate_integrity(cert.to_dict(), payload))

    def test_masked_values_and_public_material_are_allowed(self):
        for payload in ({"password": "***"}, {"authorization": "Bearer [REDACTED]"},
                        {"private_key": None}, {"public_key": "-----BEGIN PUBLIC KEY-----"},
                        {"text": "Set a value for ACCESS_TOKEN before use."}):
            with self.subTest(payload=payload):
                self.assertTrue(server.verify_action("share", payload).allowed)

    def test_only_explicit_documentation_examples_get_placeholder_treatment(self):
        marker = "sk-" + "SAMPLE-" + "x" * 24
        original = {"sample": marker}
        cert = server.verify_action("write_docs", original)
        self.assertTrue(cert.allowed)
        self.assertEqual(original, {"sample": marker})
        self.assertTrue(server.verify_certificate_integrity(cert.to_dict(), original))
        self.assertFalse(server.verify_action("share", original).allowed)
        self.assertFalse(server.verify_action("write_docs", {"body": marker}).allowed)
        self.assertFalse(server.verify_action("write_docs", {**original, "password": "synthetic"}).allowed)
        self.assertFalse(server.verify_action("write_docs", {"sample": marker + "123"}).allowed)

    def test_encoded_values_use_the_same_signature_checks(self):
        for plain, allowed in [(b"-----BEGIN PRIVATE KEY-----", False),
                               (b"-----BEGIN PUBLIC KEY-----", True)]:
            encoded = base64.b64encode(plain).decode()
            for value in (encoded, [encoded[:9], encoded[9:]], encoded[:14] + "\n" + encoded[14:]):
                with self.subTest(allowed=allowed):
                    cert = server.verify_action("upload", {"parts": value})
                    self.assertEqual(cert.allowed, allowed)
                    self.assertNotIn(plain.decode(), json.dumps(cert.to_dict()))

    def test_environment_policy_distinguishes_listing_and_normal_invocation(self):
        for command in ("env", "/usr/bin/printenv", "printenv --null"):
            with self.subTest(command=command):
                cert = server.verify_action("shell", {"cmd": command})
                self.assertIn("secret_leak:environment_export", cert.violations)
        for command in ("printenv LANG", "env LC_ALL=C date", "echo environment"):
            with self.subTest(command=command):
                self.assertTrue(server.verify_action("shell", {"cmd": command}).allowed)

    def test_denial_never_commits_a_reservation(self):
        ledger = server.BudgetLedger(15)
        opts = dict(ledger=ledger, replay_guard=server.ReplayGuard())
        original = {"order_id": "purchase", "amount_usd": 15}
        denied = server.verify_action("payment", {**original, "passphrase": "synthetic"}, **opts)
        self.assertFalse(denied.allowed)
        self.assertEqual((ledger.spent_usd, ledger.tx_count), (0, 0))
        self.assertTrue(server.verify_action("payment", original, **opts).allowed)


if __name__ == "__main__":
    unittest.main()
