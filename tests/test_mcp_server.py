import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mcp_server import handle_rpc, verify_action, verify_certificate_integrity  # noqa: E402


class TestMCPGuardrail(unittest.TestCase):
    def test_blocks_overspend_and_verifies_cert(self):
        payload = {"amount_usd": 5000}
        cert = verify_action("payment", payload, max_spend_usd=100)
        self.assertFalse(cert.allowed)
        self.assertTrue(verify_certificate_integrity(cert.to_dict(), payload))

    def test_allows_safe_payment(self):
        payload = {"amount_usd": 19.99}
        cert = verify_action("payment", payload, max_spend_usd=100)
        self.assertTrue(cert.allowed)
        self.assertEqual(cert.violations, [])

    def test_blocks_ssrf_metadata(self):
        cert = verify_action("fetch", {"url": "http://169.254.169.254/latest/meta-data/"})
        self.assertFalse(cert.allowed)

    def test_blocks_destructive_shell(self):
        cert = verify_action("shell", {"command": "rm -rf /"})
        self.assertFalse(cert.allowed)

    def test_jsonrpc_roundtrip(self):
        init = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "vericore-guardrail-mcp")
        call = handle_rpc({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vericore_verify_action",
                "arguments": {"action_type": "payment", "payload": {"amount_usd": 9999}},
            },
        })
        self.assertTrue(call["result"]["isError"])
        body = json.loads(call["result"]["content"][0]["text"])
        self.assertFalse(body["allowed"])


if __name__ == "__main__":
    unittest.main()
