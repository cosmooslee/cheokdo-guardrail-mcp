"""Offline integration of the three application settings and one-shot stdio proxy."""
from contextlib import contextmanager, redirect_stdout
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from deploy.mac import shared_client as client

SCOPE = "b" * 64
PIN = {"path": "/private/var/run/cheokdo/broker.sock", "uid": os.getuid() + 1, "scope": SCOPE}
BUDGET = dict(state="ACTIVE", budget=10, available=7, held=1, committed=2)


def reply(rid, result):
    return client.encode(dict(jsonrpc="2.0", id=rid, result=result))


def fake_health(path, uid, scope, line):
    req = json.loads(line)
    if req["method"] == "tools/list":
        return reply(req["id"], dict(tools=[dict(name=n) for n in client.TOOLS]))
    if req["method"] == "tools/call" and req["params"] == dict(name="cheokdo_budget", arguments={}):
        return reply(req["id"], dict(isError=False, content=[dict(type="text", text=json.dumps(BUDGET))]))
    raise AssertionError("Unexpected setup request")


class Install(unittest.TestCase):
    def setUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.configs = dict(codex=home / ".codex/config.toml",
                            claude=home / "Library/Application Support/Claude/claude_desktop_config.json",
                            cursor=home / ".cursor/mcp.json")
        self.enterContext(patch.multiple(client, ROOT=home / "Shared Client", CONFIGS=self.configs))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.exchange = self.enterContext(patch.object(client, "exchange", side_effect=fake_health))
        self.original = dict(codex=b'# keep\n[mcp_servers.nomos]\ncommand = "existing"',
                             claude=b'{"mcpServers":{"nomos":{"command":"existing"}},"flag":true}')
        for app, data in self.original.items():
            client.atomic(self.configs[app], data)

    def test_install_all_preserves_advisory_and_status_checks_drift(self):
        client.manage("install", PIN)
        client.manage("install", PIN)
        client.manage("status")
        self.assertEqual(self.exchange.call_count, 6)
        for key, path in self.configs.items():
            raw = path.read_bytes()
            if key == "codex":
                self.assertTrue(raw.startswith(self.original[key]))
                servers = tomllib.loads(raw.decode())["mcp_servers"]
            else:
                doc = json.loads(raw)
                servers = doc["mcpServers"]
                if key == "claude":
                    self.assertIs(doc["flag"], True)
            if key != "cursor":
                self.assertEqual(servers["nomos"], {"command": "existing"})
            self.assertEqual(servers[client.NAME], client.registration(**PIN))
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        self.assertEqual((client.ROOT / "shared_client.py").read_bytes(), Path(client.__file__).read_bytes())
        self.assertEqual(len(list(client.ROOT.glob("backup-*"))), 2)
        self.configs["cursor"].unlink()
        self.assertRaises(ValueError, client.manage, "status")
        self.assertFalse(self.configs["cursor"].exists())
        self.assertRaises(ValueError, client.manage, "install", dict(PIN, scope="a" * 64))

    def test_no_existing_apps_required(self):
        for p in self.configs.values():
            p.unlink(missing_ok=True)
        client.manage("install", PIN)
        client.manage("status")
        self.assertTrue(all(p.exists() for p in self.configs.values()))

    def test_conflicting_or_invalid_existing_settings_untouched(self):
        path = self.configs["cursor"]
        for raw in (b'{"mcpServers":{"cheokdo_shared":{"command":"other"}}}', b'{"a":1,"a":2}',
                    b'{"x":1e400}', b'{"x":NaN}', b'{"mcpServers":null}'):
            client.atomic(path, raw)
            self.assertRaises(ValueError, client.manage, "install", PIN)
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(self.configs["codex"].read_bytes(), self.original["codex"])
        path.unlink()
        path.symlink_to(self.configs["claude"])
        self.assertRaises(ValueError, client.manage, "install", PIN)
        self.exchange.assert_not_called()

    def test_failure_halfway_restores_exact_old_settings(self):
        atomic = client.atomic

        def simulate_disk_error(path, data):
            if path == self.configs["cursor"]:
                raise OSError("disk")
            atomic(path, data)

        with patch.object(client, "atomic", side_effect=simulate_disk_error):
            self.assertRaises(OSError, client.manage, "install", PIN)
        self.assertFalse(self.configs["cursor"].exists())
        for app, data in self.original.items():
            self.assertEqual(self.configs[app].read_bytes(), data)
        for name in ("binding.json", "shared_client.py"):
            self.assertFalse((client.ROOT / name).exists())

    def test_bad_pin_or_health_leaves_clients_unchanged(self):
        for changed in (dict(scope="x" * 64), dict(path="relative"), dict(uid=os.getuid()), dict(uid=0)):
            self.assertRaises(ValueError, client.manage, "install", dict(PIN, **changed))
        self.exchange.assert_not_called()
        with patch.dict(BUDGET, available=8):
            self.assertRaises(ValueError, client.manage, "install", PIN)
        self.exchange.side_effect = lambda *args: reply(1, {"tools": []})
        self.assertRaises(ValueError, client.manage, "install", PIN)
        self.exchange.side_effect = ConnectionRefusedError()
        self.assertRaises(ConnectionRefusedError, client.manage, "install", PIN)
        self.assertFalse(self.configs["cursor"].exists())
        self.assertFalse((client.ROOT / "binding.json").exists())


@contextmanager
def connected(reply):
    """Use a real Unix socketpair even on Linux hosts that prohibit listeners."""
    if sys.platform == "darwin":
        with broker([reply]) as (path, captured):
            yield path, captured
        return
    client_side, peer = socket.socketpair()
    captured = []

    def respond():
        with peer:
            peer.settimeout(5)
            with peer.makefile("rb") as source:
                data = source.read(client.LIMIT + 66)
            if reply:
                peer.sendall(reply)
            captured.append(data)

    with ThreadPoolExecutor(1) as executor, client_side:
        request = executor.submit(respond)
        with patch.object(socket, "socket", return_value=client_side) as factory:
            with patch.object(type(client_side), "connect", return_value=None):
                yield "/unused", captured
            factory.assert_called_once_with(socket.AF_UNIX, socket.SOCK_STREAM)
        request.result(timeout=5)


@contextmanager
def broker(replies):
    """Exercise real named Unix sockets on the deployment platform."""
    try:
        server = socket.socket(socket.AF_UNIX)
    except PermissionError:
        if sys.platform == "linux" and not os.environ.get("CI"):
            raise unittest.SkipTest("restricted sandbox does not allow Unix listeners")
        raise
    with server, tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        path = str(Path(tmp) / "service.sock")
        server.bind(path)
        server.listen()
        server.settimeout(6)
        captured = []

        def run():
            for answer in replies:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(5)
                    with conn.makefile("rb") as source:
                        captured.append(source.read(client.LIMIT + 66))
                    if answer:
                        conn.sendall(answer)

        with ThreadPoolExecutor(1) as executor:
            future = executor.submit(run)
            yield path, captured
            future.result(timeout=10)


REQUEST = client.encode(dict(jsonrpc="2.0", id=7, method="tools/list"))
NOTICE = client.encode(dict(jsonrpc="2.0", method="notifications/initialized"))


class Relay(unittest.TestCase):
    def test_peer_rejected_before_writing_a_single_byte(self):
        with connected(b"") as (path, captured):
            row = client.relay(path, os.getuid() + 1, SCOPE, REQUEST)
            self.assertIn("error", json.loads(row))
        self.assertEqual(captured, [b""])

    def test_authenticated_peer_and_scope(self):
        with connected(reply(7, {})) as (path, captured):
            row = client.relay(path, os.getuid(), SCOPE, REQUEST)
        self.assertEqual(row, reply(7, {}))
        self.assertEqual(captured, [SCOPE.encode() + b" " + REQUEST])

    def test_real_stdio_raw_frames_notification_and_oversize_drain(self):
        # Run the same relay as a child. Only this isolated fixture shares the peer UID.
        entry = "import runpy,sys,os; runpy.run_path(sys.argv[1])['serve'](sys.argv[2],os.getuid(),sys.argv[3])"
        response = reply(7, dict(tools=[]))
        with broker([b"", response]) as (path, captured):
            proc = subprocess.run([sys.executable, "-I", "-B", "-c", entry, client.__file__, path, SCOPE],
                                  input=b"x" * client.LIMIT + REQUEST + NOTICE + REQUEST,
                                  capture_output=True, timeout=10, check=True)
        invalid, good = map(json.loads, proc.stdout.splitlines())
        self.assertIn("error", invalid)
        self.assertEqual(good, json.loads(response))
        self.assertEqual(captured, [SCOPE.encode() + b" " + line for line in (NOTICE, REQUEST)])

    def test_empty_oversized_unterminated_and_mismatched_replies_never_retry(self):
        for raw in (b"", b"x" * client.LIMIT + b"\n", reply(7, {})[:-1], reply(6, {})):
            with connected(raw) as (path, captured):
                row = client.relay(path, os.getuid(), SCOPE, REQUEST)
            self.assertEqual(json.loads(row)["id"], 7)
            self.assertIn("error", json.loads(row))
            self.assertEqual(captured, [SCOPE.encode() + b" " + REQUEST])

    def test_invalid_json_or_duplicate_fields_not_forwarded(self):
        with patch.object(client, "exchange") as send:
            for raw in (b'{"jsonrpc":"2.0","method":"a","method":"b"}\n', b'{}\n', b"\xff\n"):
                row = client.relay("/tmp/unused", 1, SCOPE, raw)
                self.assertIn("error", json.loads(row))
            send.assert_not_called()
