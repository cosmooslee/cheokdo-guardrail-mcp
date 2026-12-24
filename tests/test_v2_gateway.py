"""Verify the narrow v2 MCP surface, including a real stdio process restart."""

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

from nomos_v2.gateway import Gateway, MAX_FRAME, RESERVE, STATUS

ROOT = Path(__file__).resolve().parents[1]


def rpc(method, rid, **params):
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


def call(name=RESERVE, rid=2, **kwargs):
    return rpc("tools/call", rid, name=name, arguments={"order_id": "job-a", **kwargs})


INIT = rpc("initialize", 0, protocolVersion="2024-11-05", capabilities={},
           clientInfo={"name": "smoke", "version": "1"})
READY = {"jsonrpc": "2.0", "method": "notifications/initialized"}


def wire(*frames):
    return b"".join((x if isinstance(x, bytes) else json.dumps(x).encode()) + b"\n"
                    for x in frames)


def body(response):
    return json.loads(response["result"]["content"][0]["text"])


class TestGateway(unittest.TestCase):
    def setUp(self):
        self.ledger = Mock()
        self.key = object()
        self.gateway = Gateway(self.ledger, "agent-a", self.key)

    def run_frames(self, *frames):
        output = io.StringIO()
        self.gateway.serve(io.BytesIO(wire(*frames)), output)
        return [json.loads(line) for line in output.getvalue().splitlines()]

    def test_missing_initialization_and_notifications_never_reserve(self):
        notice = call()
        del notice["id"]
        result = self.run_frames(call(), INIT, call(), READY, notice, rpc("ping", "ok"))
        self.assertEqual([r.get("error", {}).get("code") for r in result],
                         [-32002, None, -32002, None])
        self.assertEqual(result[-1]["id"], "ok")
        self.assertEqual(self.ledger.mock_calls, [])

    def test_invalid_handshake_does_not_enable_calls(self):
        invalid_init = rpc("initialize", 1, protocolVersion="2024-11-05",
                           capabilities={}, clientInfo={})
        invalid_ready = {**READY, "params": {"_meta": []}}
        result = self.run_frames(invalid_init, READY, call(), INIT, invalid_ready, call(),
                                 READY, rpc("tools/list", 5))
        self.assertEqual([r.get("error", {}).get("code") for r in result],
                         [-32602, -32002, None, -32002, None])
        self.assertEqual(self.ledger.mock_calls, [])

    def test_bad_frames_are_drained_and_session_stays_usable(self):
        frames = [
            b"broken", b"\xff", b"null", [], call(rid=True), call(rid=None),
            b'{"method":"foo","method":"bar"}', b'{"id":1e1000}', b'{"id":NaN}',
            b'[' * 2000 + b']' * 2000, b' ' * (2 * MAX_FRAME + 2) + wire(call()).rstrip(),
            json.dumps(call()).replace('"job-a"', '"job-b","order_id":"job-a"').encode(),
        ]
        result = self.run_frames(INIT, READY, *frames, rpc("tools/list", 5))
        self.assertEqual(len(result), len(frames) + 2)
        self.assertTrue(all("error" in r for r in result[1:-1]))
        self.assertIn("tools", result[-1]["result"])
        self.assertEqual(self.ledger.mock_calls, [])

    def test_no_worker_access_or_caller_controlled_policy(self):
        cases = [
            call("nomos_verify_action"), call("nomos_claim"), call("nomos_settle"),
            call(amount=1), call(max_spend_usd=999), call(principal="agent-b"),
            call(signing_key="ignored"), call(STATUS, principal="agent-b"),
            {**call(), "principal": "agent-b"}, rpc("tools/call", 9, name=RESERVE),
            rpc("tools/call", 8, name=RESERVE, arguments={"order_id": "job-a"}, limit=1),
            *(call(order_id=x) for x in (False, None, 12, [], {}, "", "x\n", "x" * 129)),
        ]
        replies = self.run_frames(INIT, READY, *cases)[1:]
        self.assertEqual(len(replies), len(cases))
        self.assertTrue(all("error" in r for r in replies))
        self.assertEqual(self.ledger.mock_calls, [])

    def test_no_disclosure_on_backend_error_or_success(self):
        self.ledger.reserve.side_effect = RuntimeError("sensitive error")
        self.ledger.status.return_value = dict(order_id="job-a", operation_id="op",
                                               amount=9, state="RESERVED", expires_at=1,
                                               signature="sensitive")
        result = self.run_frames(INIT, READY, call(), call(STATUS, 3))
        self.assertEqual(result[1]["error"]["code"], -32603)
        self.assertEqual(body(result[2])["state"], "RESERVED")
        self.assertNotIn("sensitive", json.dumps(result))
        self.ledger.reserve.assert_called_once_with("agent-a", "job-a", self.key)

    def test_subprocess_restart_and_principal_scope(self):
        from nomos_v2.admin import init_demo

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            init_demo(directory)

            def session(user, *messages):
                proc = subprocess.run(
                    [sys.executable, "-m", "nomos_v2.gateway", "--db",
                     str(directory / "ledger.db"), "--signing-key",
                     str(directory / "issuer.key"), "--principal", user],
                    input=wire(INIT, READY, *messages), cwd=ROOT, check=True,
                    timeout=15, capture_output=True,
                )
                self.assertEqual(proc.stderr, b"")
                replies = [json.loads(line) for line in proc.stdout.splitlines()]
                self.assertEqual(len(replies), len(messages) + 1)
                self.assertEqual(replies[0]["result"]["protocolVersion"], "2024-11-05")
                return replies[1:]

            bad, missing = session("agent-a", call(amount=1), call(STATUS, 3))
            self.assertEqual(bad["error"]["code"], -32602)
            self.assertTrue(missing["result"]["isError"])
            listed, reserved = session("agent-a", rpc("tools/list", 1), call())
            tools = listed["result"]["tools"]
            self.assertEqual({t["name"] for t in tools}, {STATUS, RESERVE})
            for tool in tools:
                self.assertFalse(tool["inputSchema"]["additionalProperties"])
                self.assertEqual(tool["inputSchema"]["required"], ["order_id"])
            self.assertFalse(reserved["result"]["isError"])
            self.assertEqual(body(reserved)["state"], "RESERVED")
            status, retry = session("agent-a", call(STATUS), call(rid=3))
            self.assertEqual(body(status), body(reserved))
            self.assertEqual(body(retry), body(reserved))
            for denied in session("agent-b", call(STATUS), call(rid=3)):
                self.assertTrue(denied["result"]["isError"])
                self.assertEqual(body(denied), {"error": "denied"})
