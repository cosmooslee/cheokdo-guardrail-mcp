import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from nomos_v2.admin import init_demo
from nomos_v2.broker import listener, serve_peer
from nomos_v2.keys import load_private


@unittest.skipUnless(sys.platform == "linux" and hasattr(socket, "SO_PEERCRED"), "Linux only")
class TestBroker(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ledger = init_demo(self.root / "private")
        self.key = load_private(self.root / "private" / "issuer.key")
        self.path = self.root / "agent.sock"

    def session(self, allowed_uid, configured_principal="agent-a", **extra):
        requests = [
            dict(jsonrpc="2.0", id=1, method="initialize", params=dict(
                protocolVersion="2024-11-05", clientInfo=dict(name="client", version="1"),
                capabilities={})),
            dict(jsonrpc="2.0", method="notifications/initialized"),
            dict(jsonrpc="2.0", id=2, method="tools/call", params=dict(
                name="nomos_reserve_dispatch", arguments=dict(order_id="job-a", **extra))),
        ]
        client, server = socket.socketpair()
        with client, server:
            client.settimeout(2)
            client.sendall(b"".join(json.dumps(r).encode() + b"\n" for r in requests))
            client.shutdown(socket.SHUT_WR)
            serve_peer(server, allowed_uid, configured_principal, self.ledger, self.key)
            server.shutdown(socket.SHUT_WR)
            with client.makefile("rb") as replies:
                return [json.loads(line) for line in replies]

    def test_mapped_uid_can_only_act_as_configured_principal(self):
        uid = os.geteuid()
        override = self.session(uid, "agent-b", uid=uid, principal="agent-a")
        self.assertEqual(override[-1]["error"]["code"], -32602)
        self.assertTrue(self.session(uid, "agent-b")[-1]["result"]["isError"])
        self.assertEqual(self.ledger.balances()["held"], 0)
        self.assertFalse(self.session(uid)[-1]["result"]["isError"])
        self.assertEqual(self.ledger.balances()["held"], 550000)

    def test_unmapped_peer_is_rejected_before_processing(self):
        self.assertEqual(self.session(os.geteuid() + 1), [])
        self.assertEqual(self.ledger.balances()["held"], 0)

    def test_linux_listener(self):
        try:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except PermissionError:
            self.skipTest("host disallows creation of Unix listeners")
        with probe as client, listener(self.path) as server:
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o660)
            client.settimeout(2)
            server.settimeout(2)
            client.connect(str(self.path))
            conn, _ = server.accept()
            with conn:
                client.sendall(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
                client.shutdown(socket.SHUT_WR)
                serve_peer(conn, os.geteuid(), "agent-a", self.ledger, self.key)
                with client.makefile("rb") as replies:
                    self.assertEqual(json.loads(replies.readline())["result"], {})
        self.assertFalse(self.path.exists())

    @patch("nomos_v2.broker.socket.socket")
    def test_listener_permissions_cleanup_and_existing_file(self, socket_factory):
        # Isolate filesystem lifecycle so it is still tested on restricted hosts.
        server = socket_factory.return_value.__enter__.return_value
        server.bind.side_effect = lambda path: Path(path).touch(exist_ok=False)
        with listener(self.path):
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o660)
        self.assertFalse(self.path.exists())
        self.path.write_text("preserve")
        with self.assertRaises(OSError), listener(self.path):
            self.fail("existing file must not be replaced")
        self.assertEqual(self.path.read_text(), "preserve")

    def test_unsafe_directory_refused(self):
        self.root.chmod(0o770)
        with self.assertRaises(PermissionError), listener(self.path):
            self.fail("group writable")
        self.assertFalse(self.path.exists())

    def test_cli_rejects_service_uid(self):
        proc = subprocess.run([
            sys.executable, "-m", "nomos_v2.broker", "--uid", str(os.geteuid()),
            "--principal", "agent-a", "--socket", str(self.path),
            "--db", str(self.root / "private" / "ledger.db"),
            "--signing-key", str(self.root / "private" / "issuer.key"),
        ], cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=5)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"separate unprivileged client UID", proc.stderr)
        self.assertFalse(self.path.exists())
