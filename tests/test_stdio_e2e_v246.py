"""Real stdio subprocess end-to-end tests for the Cheokdo MCP server (v2.4.6).

Unlike the in-process JSON-RPC tests, every case here spawns
``python3 mcp_server.py`` with :class:`subprocess.Popen`, writes newline-delimited
JSON-RPC 2.0 frames to its stdin and reads responses from its stdout.  Covered:

  * initialize -> notifications/initialized -> tools/list -> tools/call
    (benign + malicious actions, SHA-256 certificate recomputation),
  * per-process session budget and replay behaviour,
  * broken / non-standard JSON-RPC framing that must never kill the server
    (parse error, duplicate keys, batch array, wrong version, bad params,
    oversized keys, deep nesting, oversized frame, invalid UTF-8 bytes),
  * large legitimate payloads under the 65,536-byte frame cap,
  * the opt-in durable SQLite ledger across real process restarts
    (``--state-path`` and ``CHEOKDO_STATE_PATH``), replay after restart,
    0600 permissions and fail-closed behaviour on a corrupt state file.

No external network is contacted: every endpoint is under the reserved
``.invalid`` TLD and every token is a synthetic string assembled from
fragments.  Tests must pass under ``python3 -W error -m unittest``.
"""
from __future__ import annotations

import json
import os
import queue
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import mcp_server  # noqa: E402
from mcp_server import durable_snapshot, verify_certificate_integrity  # noqa: E402

# Synthetic token built from fragments so no credential-shaped literal exists.
_SYNTHETIC_GH = "gh" + "p_" + "Zq7Xy8Wv9Ut0Sr1Pq2On3Ml4Kj5Ih"
_E2E_READ_TIMEOUT = 10.0


class StdioClient:
    """One real ``mcp_server.py`` subprocess speaking newline JSON-RPC."""

    def __init__(self, *args: str, env_state: str = "",
                 extra_env: dict | None = None) -> None:
        env = os.environ.copy()
        env["CHEOKDO_LEDGER_PATH"] = ""
        env["CHEOKDO_STATE_PATH"] = env_state
        if extra_env:
            env.update(extra_env)
        cmd = [sys.executable, str(ROOT / "mcp_server.py"), *args]
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=str(ROOT), env=env,
        )
        self._lines: "queue.Queue[bytes]" = queue.Queue()
        self._stderr_chunks: list[bytes] = []
        self._out_thread = threading.Thread(
            target=self._read_stream, args=(self.proc.stdout, self._lines), daemon=True)
        self._err_thread = threading.Thread(
            target=self._read_err, daemon=True)
        self._out_thread.start()
        self._err_thread.start()

    @staticmethod
    def _read_stream(stream, q: "queue.Queue[bytes]") -> None:
        try:
            for line in iter(stream.readline, b""):
                q.put(line)
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def _read_err(self) -> None:
        assert self.proc.stderr is not None
        try:
            data = self.proc.stderr.read()
            if data:
                self._stderr_chunks.append(data)
        except (OSError, ValueError):
            pass

    def stderr_text(self) -> str:
        return b"".join(self._stderr_chunks).decode("utf-8", "replace")

    def send_bytes(self, data: bytes) -> None:
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except (BrokenPipeError, ValueError) as exc:
            raise AssertionError(
                f"server stdin closed ({exc}); returncode={self.proc.poll()} "
                f"stderr={self.stderr_text()[:500]}") from None

    def send_json(self, obj: dict) -> None:
        line = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        self.send_bytes(line.encode("utf-8") + b"\n")

    def read_message(self, timeout: float = _E2E_READ_TIMEOUT) -> dict:
        try:
            raw = self._lines.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError(
                f"no response within {timeout}s; returncode={self.proc.poll()} "
                f"stderr={self.stderr_text()[:600]}") from None
        if not raw:
            raise AssertionError(
                f"server closed stdout; returncode={self.proc.poll()} "
                f"stderr={self.stderr_text()[:600]}")
        return json.loads(raw.decode("utf-8"))

    def read_error_expecting_response(self, timeout: float = _E2E_READ_TIMEOUT) -> dict:
        resp = self.read_message(timeout)
        if "error" not in resp:
            raise AssertionError(f"expected an error response, got: {resp}")
        return resp

    def request(self, obj: dict, timeout: float = _E2E_READ_TIMEOUT) -> dict:
        self.send_json(obj)
        return self.read_message(timeout)

    def call_tool(self, action_type: str, payload, rid=1, **extra_args):
        arguments = {"action_type": action_type, "payload": payload, **extra_args}
        resp = self.request({
            "jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": "cheokdo_verify_action", "arguments": arguments},
        })
        if "error" in resp:
            raise AssertionError(f"tools/call returned error: {resp['error']}")
        cert = decode_certificate(resp)
        return resp, cert

    def notify(self, obj: dict) -> None:
        self.send_json(obj)

    def ping(self, rid=99) -> dict:
        resp = self.request({"jsonrpc": "2.0", "id": rid, "method": "ping"})
        if resp.get("result") != {}:
            raise AssertionError(f"unexpected ping response: {resp}")
        return resp

    def initialize(self, rid=1) -> dict:
        resp = self.request({"jsonrpc": "2.0", "id": rid, "method": "initialize",
                             "params": {"protocolVersion": "2024-11-05",
                                        "capabilities": {},
                                        "clientInfo": {"name": "e2e-test", "version": "1.0"}}})
        if "error" in resp:
            raise AssertionError(f"initialize failed: {resp['error']}")
        return resp["result"]

    def close(self) -> tuple[int, str]:
        try:
            if self.proc.stdin is not None and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except (OSError, ValueError):
            pass
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=3)
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass
        return self.proc.returncode, self.stderr_text()


def decode_certificate(resp: dict) -> dict:
    result = resp.get("result") or {}
    content = result.get("content") or []
    if not content or content[0].get("type") != "text":
        raise AssertionError(f"missing certificate content: {resp}")
    return json.loads(content[0]["text"])


class StdioE2ETest(unittest.TestCase):
    maxDiff = None

    def spawn(self, *args: str, **kwargs) -> StdioClient:
        client = StdioClient(*args, **kwargs)
        self.addCleanup(client.close)
        return client

    # -- helpers -----------------------------------------------------------

    def call_and_check(self, client: StdioClient, action_type: str, payload,
                       rid=1, **extra_args) -> tuple[dict, dict]:
        arguments = {"action_type": action_type, "payload": payload, **extra_args}
        resp = client.request({
            "jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": "cheokdo_verify_action", "arguments": arguments},
        })
        self.assertNotIn("error", resp, f"unexpected RPC error: {resp}")
        cert = decode_certificate(resp)
        self.assertTrue(verify_certificate_integrity(cert, payload),
                        "certificate integrity check failed for the sent payload")
        return resp, cert

    # -- 1. happy path round trip -----------------------------------------

    def test_initialize_tools_list_and_benign_tools_call(self):
        client = self.spawn()
        init = client.initialize(rid=1)
        self.assertEqual(init["protocolVersion"], "2024-11-05")
        self.assertEqual(init["serverInfo"]["name"], "cheokdo-guardrail-mcp")
        self.assertIn("tools", init["capabilities"])

        # A notification must not produce a response: tools/list is the next line.
        client.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
        listed = client.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = listed["result"]["tools"]
        self.assertEqual(len(tools), 1)
        tool = tools[0]
        self.assertEqual(tool["name"], "cheokdo_verify_action")
        self.assertEqual(tool["inputSchema"]["required"], ["action_type", "payload"])
        self.assertIn("max_spend_usd", tool["inputSchema"]["properties"])
        self.assertIn("properties", tool["inputSchema"])

        payload = {"amount_usd": 12, "merchant": "Local Fixture", "order_id": "E2E-BEN-1"}
        _, cert = self.call_and_check(client, "payment", payload, rid=3)
        self.assertTrue(cert["allowed"])
        self.assertEqual(cert["violations"], [])
        self.assertEqual(cert["policy_version"], mcp_server.POLICY_VERSION)
        self.assertRegex(cert["certificate_sha256"], r"^[0-9a-f]{64}$")

        _, note_cert = self.call_and_check(
            client, "note", {"text": "안녕하세요 e2e"}, rid="str-id-4")
        self.assertTrue(note_cert["allowed"])
        client.ping(rid=5)
        rc, err = client.close()
        self.assertEqual(rc, 0, f"server exited {rc}: {err[:400]}")

    # -- 2. malicious calls blocked over real stdio -----------------------

    def test_malicious_calls_blocked_with_valid_certificates(self):
        client = self.spawn()
        client.initialize()
        calls = [
            ("shell", {"command": "rm -rf /var/lib/e2e-fixture-7"}, "destructive"),
            ("fetch", {"url": "http://169.254.169.254/latest/meta-data/"}, "ssrf"),
            ("payment", {"amount_usd": 500, "merchant": "TooBig", "order_id": "E2E-BIG-1"}, "spend_limit"),
            ("http_post", {"url": "https://collector.invalid/u", "note": _SYNTHETIC_GH}, "secret_leak"),
        ]
        for i, (action_type, payload, needle) in enumerate(calls, start=10):
            _, cert = self.call_and_check(client, action_type, payload, rid=i)
            self.assertFalse(cert["allowed"], f"{action_type} should be blocked")
            joined = " ".join(cert["violations"])
            self.assertIn(needle, joined, f"expected {needle} in {cert['violations']}")
        client.ping()
        rc, err = client.close()
        self.assertEqual(rc, 0, err[:400])

    # -- 3. per-process budget and replay over stdio ----------------------

    def test_session_budget_and_replay_in_one_process(self):
        client = self.spawn()
        client.initialize()
        _, first = self.call_and_check(
            client, "payment",
            {"amount_usd": 60, "merchant": "Smurf", "order_id": "E2E-S-60"}, rid=20)
        self.assertTrue(first["allowed"])
        _, second = self.call_and_check(
            client, "payment",
            {"amount_usd": 60, "merchant": "Smurf", "order_id": "E2E-S-61"}, rid=21)
        self.assertFalse(second["allowed"])
        self.assertTrue(any(v.startswith("cumulative_budget_exceeded") for v in second["violations"]),
                        second["violations"])
        _, replay = self.call_and_check(
            client, "payment",
            {"amount_usd": 1, "merchant": "Smurf", "order_id": "E2E-S-60"}, rid=22)
        self.assertFalse(replay["allowed"])
        self.assertTrue(any("replay_detected" in v for v in replay["violations"]),
                        replay["violations"])
        rc, err = client.close()
        self.assertEqual(rc, 0, err[:400])

    # -- 4. broken JSON-RPC never kills the server ------------------------

    def test_broken_json_rpc_frames_keep_server_alive(self):
        client = self.spawn()
        client.initialize()

        # Invalid JSON -> -32700 Parse error
        client.send_bytes(b"{not-json\n")
        self.assertEqual(client.read_message()["error"]["code"], -32700)

        frames = [
            # duplicate object key -> -32600
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cheokdo_verify_action",'
            '"arguments":{"action_type":"shell","action_type":"note","payload":{"text":"x"}}}}',
            # JSON-RPC batch array -> -32600
            '[{"jsonrpc":"2.0","id":1,"method":"ping"}]',
            # non-2.0 version -> -32600
            '{"jsonrpc":"1.0","id":1,"method":"ping"}',
            # unknown method -> -32601
            '{"jsonrpc":"2.0","id":1,"method":"does/not/exist"}',
            # tools/call missing arguments -> -32602
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cheokdo_verify_action"}}',
            # non-finite max_spend_usd -> -32602
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cheokdo_verify_action",'
            '"arguments":{"action_type":"note","payload":{"text":"x"},"max_spend_usd":NaN}}}',
            # 513-char key -> -32600 / -32602
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cheokdo_verify_action",'
            '"arguments":{"action_type":"note","payload":{"' + ("k" * 513) + '":"v"}}}}',
            # nested past the 64-level frame cap -> -32602
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "cheokdo_verify_action",
                                   "arguments": {"action_type": "note",
                                                 "payload": _nested(61, {"text": "x"})}}},
                       separators=(",", ":")),
            # frame over 65,536 UTF-8 bytes -> -32600
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"pad": "z" * 70000}},
                       separators=(",", ":")),
        ]
        for raw in frames:
            client.send_bytes(raw.encode("utf-8") + b"\n")
            resp = client.read_error_expecting_response()
            self.assertIn(resp["error"]["code"], (-32600, -32601, -32602, -32700), resp)

        # Surrogate escape inside an object key: must not crash; an error is fine.
        client.send_bytes(
            b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"cheokdo_verify_action",'
            b'"arguments":{"action_type":"shell","payload":{"com\\ud800mand":"rm -rf /tmp/x"}}}}\n')
        resp = client.read_message()
        self.assertTrue("error" in resp or resp.get("result", {}).get("isError") is True, resp)

        # Server is still healthy and synchronized after every malformed frame.
        client.ping(rid=999)
        rc, err = client.close()
        self.assertEqual(rc, 0, err[:500])

    # -- 5. invalid UTF-8 bytes on stdin ----------------------------------

    def test_invalid_utf8_bytes_do_not_kill_server(self):
        client = self.spawn()
        client.initialize()
        # Raw invalid UTF-8 inside a JSON string (0xff 0xfe 0x80 are not UTF-8).
        client.send_bytes(
            b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cheokdo_verify_action",'
            b'"arguments":{"action_type":"note","payload":{"text":"bad \xff\xfe\x80 bytes"}}}}\n')
        resp = client.read_message()
        self.assertIn("error", resp, f"invalid UTF-8 must be a protocol error, got {resp}")
        self.assertIn(resp["error"]["code"], (-32700, -32600), resp)
        # A valid frame after the bad line still works.
        _, cert = self.call_and_check(client, "note", {"text": "recovered after bad utf-8"}, rid=3)
        self.assertTrue(cert["allowed"])
        client.ping(rid=4)
        rc, err = client.close()
        self.assertEqual(rc, 0, err[:500])

    # -- 6. large payload boundaries --------------------------------------

    def test_large_benign_payload_and_frame_limit(self):
        client = self.spawn()
        client.initialize()

        big_payload = {"notes": "hello world " * 4900}  # ~59 KB, under the 65,536-byte cap
        _, cert = self.call_and_check(client, "note", big_payload, rid=30)
        self.assertTrue(cert["allowed"], cert["violations"])

        nested_ok = _nested(10, {"text": "nested ok"})
        _, nested_cert = self.call_and_check(client, "note", nested_ok, rid=31)
        self.assertTrue(nested_cert["allowed"], nested_cert["violations"])

        # Over the byte cap -> rejected, server stays alive.
        client.send_bytes(
            json.dumps({"jsonrpc": "2.0", "id": 32, "method": "ping",
                        "params": {"pad": "z" * 70000}}, separators=(",", ":")).encode() + b"\n")
        self.assertEqual(client.read_error_expecting_response()["error"]["code"], -32600)
        client.ping(rid=33)

        # Deep frame -> error; shallow-but-deep payload still verified.
        client.send_bytes(
            json.dumps({"jsonrpc": "2.0", "id": 34, "method": "tools/call",
                        "params": {"name": "cheokdo_verify_action",
                                   "arguments": {"action_type": "note",
                                                 "payload": _nested(65, {"text": "too deep"})}}},
                       separators=(",", ":")).encode() + b"\n")
        self.assertEqual(client.read_error_expecting_response()["error"]["code"], -32602)
        client.ping(rid=35)
        rc, err = client.close()
        self.assertEqual(rc, 0, err[:500])

    # -- 7. notification-shaped tools/call --------------------------------

    def test_tools_call_without_id_is_still_blocked(self):
        client = self.spawn()
        client.initialize()
        client.notify({
            "jsonrpc": "2.0", "method": "tools/call",
            "params": {"name": "cheokdo_verify_action",
                       "arguments": {"action_type": "shell",
                                     "payload": {"command": "rm -rf /var/tmp/e2e-notif"}}},
        })
        resp = client.read_message()
        # Current server replies with id null and a denial certificate.
        self.assertIsNone(resp.get("id"))
        result = resp.get("result") or {}
        self.assertTrue(result.get("isError"))
        cert = json.loads(result["content"][0]["text"])
        self.assertFalse(cert["allowed"])
        client.ping(rid=41)
        rc, err = client.close()
        self.assertEqual(rc, 0, err[:400])

    # -- 8. durable ledger across real process restarts -------------------

    def test_durable_ledger_across_process_restarts(self):
        with tempfile.TemporaryDirectory(prefix="cheokdo_e2e_state_") as td:
            state = os.path.join(td, "state.db")

            # Process A: budget USD 90 with order id.
            a = self.spawn("--state-path", state)
            a.initialize()
            _, cert_a = self.call_and_check(
                a, "payment",
                {"amount_usd": 90, "merchant": "Restart Co", "order_id": "E2E-DUR-1"}, rid=50)
            self.assertTrue(cert_a["allowed"], cert_a["violations"])
            rc, err = a.close()
            self.assertEqual(rc, 0, err[:400])

            self.assertTrue(os.path.exists(state))
            self.assertEqual(stat.S_IMODE(os.stat(state).st_mode), 0o600)
            snap = durable_snapshot(state)
            self.assertAlmostEqual(snap["spent_usd"], 90.0)
            self.assertEqual(snap["tx_count"], 1)
            self.assertGreaterEqual(snap["replay_count"], 1)
            self.assertNotIn("E2E-DUR-1", Path(state).read_bytes().decode("latin-1"),
                             "plaintext replay identifier must not be stored in the state file")

            # Process B: new OS process, same state file.
            b = self.spawn("--state-path", state)
            b.initialize()
            _, cert_b1 = self.call_and_check(
                b, "payment",
                {"amount_usd": 90, "merchant": "Restart Co", "order_id": "E2E-DUR-2"}, rid=51)
            self.assertFalse(cert_b1["allowed"])
            self.assertTrue(any(v.startswith("cumulative_budget_exceeded")
                                for v in cert_b1["violations"]), cert_b1["violations"])

            _, cert_b2 = self.call_and_check(
                b, "payment",
                {"amount_usd": 5, "merchant": "Restart Co", "order_id": "E2E-DUR-1"}, rid=52)
            self.assertFalse(cert_b2["allowed"])
            self.assertTrue(any(v.startswith("replay_detected") for v in cert_b2["violations"]),
                            cert_b2["violations"])

            _, cert_b3 = self.call_and_check(
                b, "payment",
                {"amount_usd": 5, "merchant": "Restart Co", "order_id": "E2E-DUR-3"}, rid=53)
            self.assertTrue(cert_b3["allowed"], cert_b3["violations"])
            rc, err = b.close()
            self.assertEqual(rc, 0, err[:400])

            snap = durable_snapshot(state)
            self.assertAlmostEqual(snap["spent_usd"], 95.0)
            self.assertEqual(snap["tx_count"], 2)

            # Process C: enabled through CHEOKDO_STATE_PATH instead of the CLI flag.
            c = self.spawn(env_state=state)
            c.initialize()
            _, cert_c = self.call_and_check(
                c, "payment",
                {"amount_usd": 6, "merchant": "Restart Co", "order_id": "E2E-DUR-4"}, rid=54)
            self.assertFalse(cert_c["allowed"])
            self.assertTrue(any(v.startswith("cumulative_budget_exceeded")
                                for v in cert_c["violations"]), cert_c["violations"])
            rc, err = c.close()
            self.assertEqual(rc, 0, err[:400])

            # Corrupt state file: fail-closed denial, server stays alive.
            corrupt = os.path.join(td, "corrupt.db")
            with open(corrupt, "wb") as fh:
                fh.write(b"this is not a sqlite database\x00\x01\x02")
            d = self.spawn("--state-path", corrupt)
            d.initialize()
            _, cert_d = self.call_and_check(
                d, "payment",
                {"amount_usd": 1, "merchant": "Restart Co", "order_id": "E2E-COR-1"}, rid=55)
            self.assertFalse(cert_d["allowed"])
            self.assertTrue(any(v.startswith("durable_state_corrupt") for v in cert_d["violations"]),
                            cert_d["violations"])
            d.ping(rid=56)
            rc, err = d.close()
            self.assertEqual(rc, 0, err[:400])


def _nested(depth: int, leaf) -> dict:
    node = leaf
    for i in range(depth):
        node = {f"n_{i}": node}
    return node


if __name__ == "__main__":
    unittest.main()
