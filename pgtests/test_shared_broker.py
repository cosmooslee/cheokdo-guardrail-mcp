"""Real Unix socket pairs, disposable PG16 books and an isolated provider."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stderr, redirect_stdout
import errno
import io
import json
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from nomos_v2 import shared_broker as broker, shared_service as operator
from nomos_v2.ledger import Denied
from nomos_v2.native import FrameEngine
from nomos_v2.shared import SharedLedger
from pgtests.test_native_frames import FrameFixture
from pgtests.test_provider import Fleet


def call(name="cheokdo_execute_order", order="a-001", rid=1):
    args = {} if order is None else {"order_id": order}
    return dict(jsonrpc="2.0", id=rid, method="tools/call",
                params=dict(name=name, arguments=args))


def exchange(service, request, *, scope=None, uid=None, newline=True):
    scope = service.scope if scope is None else scope
    uid = os.geteuid() if uid is None else uid
    raw = request if isinstance(request, bytes) else json.dumps(request).encode()
    wire = scope.encode() + b" " + raw + (b"\n" if newline else b"")
    client, server = socket.socketpair()
    with client, server, ThreadPoolExecutor(1) as pool:
        client.settimeout(10)
        task = pool.submit(broker._request, server, service, uid)
        try:
            client.sendall(wire)
            client.shutdown(socket.SHUT_WR)
        except OSError as exc:
            # A denied peer may be disconnected before its first byte.
            if exc.errno not in (errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN):
                raise
        task.result(timeout=10)
        with client.makefile("rb") as reader:
            try:
                reply = reader.readline(broker.MAX_FRAME + 1)
            except ConnectionResetError:
                reply = b""
    if reply:
        if not reply.endswith(b"\n"):
            raise AssertionError("incomplete response")
        return json.loads(reply)
    return None


class Protocol(unittest.TestCase):
    def setUp(self):
        self.service = Mock(scope="a"*64)
        self.service.call.return_value = dict(state="COMMITTED", order_id="a-001")

    def test_peer_and_scope_are_both_required(self):
        self.assertIsNone(exchange(self.service, call(), uid=os.geteuid()+1))
        self.assertIsNone(exchange(self.service, call(), scope="b"*64))
        self.assertIsNone(exchange(self.service, call(), scope=""))
        self.service.call.assert_not_called()
        self.assertFalse(exchange(self.service, call())["result"]["isError"])
        self.service.call.assert_called_once_with("execute", "a-001")

    def test_notifications_and_incomplete_or_oversized_requests_never_dispatch(self):
        notification = call()
        del notification["id"]
        for req in [notification, dict(jsonrpc="2.0", method="notifications/initialized")]:
            self.assertIsNone(exchange(self.service, req))
        self.assertIsNone(exchange(self.service, call(), newline=False))
        oversized = json.dumps(call()).encode().ljust(broker.MAX_FRAME, b" ")
        self.assertIsNone(exchange(self.service, oversized))
        self.service.call.assert_not_called()

    def test_invalid_messages_cannot_supply_authority_or_change_terms(self):
        req = call()
        bad = [b"{", b"\xff", b'{"id":1,"id":2}', b'{"id":NaN}', [], dict(req, id=None),
               dict(req, id=True), dict(req, id=2**63), dict(req, jsonrpc="1.0"),
               dict(req, principal="alice"), dict(req, params=None),
               call("cheokdo_refuse_if_absent"), call("cheokdo_budget", "a-001"),
               call(order=None), call(order="a-001\na-002"), call(order=1)]
        for key in ("principal", "ledger_id", "amount", "carrier", "scope", "receipt",
                    "provider_url", "operation_id", "issuer_key"):
            altered = call()
            altered["params"]["arguments"][key] = "untrusted"
            bad.append(altered)
        for message in bad:
            with self.subTest(message=message):
                self.assertIn(exchange(self.service, message)["error"]["code"],
                              (-32700, -32600, -32602))
        self.service.call.assert_not_called()

    def test_failures_are_redacted_and_never_automatically_retried(self):
        marker = "private-provider-diagnostic"
        captured = io.StringIO()
        with redirect_stdout(captured), redirect_stderr(captured), self.assertNoLogs():
            self.service.call.side_effect = [Denied(marker), RuntimeError(marker)]
            denied = exchange(self.service, call())
            ambiguous = exchange(self.service, call())
        self.assertTrue(denied["result"]["isError"])
        self.assertEqual(ambiguous["error"]["code"], -32603)
        self.assertNotIn(marker, str((denied, ambiguous)) + captured.getvalue())
        self.assertEqual(self.service.call.call_count, 2)


class BrokerPG(FrameFixture):
    def test_three_clients_share_the_same_effect_and_settlement(self):
        FrameEngine.install([self.a])
        root = Path(self.enterContext(TemporaryDirectory()))
        service = self.enterContext(closing(SharedLedger(
            self.a, self.issuer, self.provider.public_key(),
            lambda key, body: fleet(key, body), allow_non_ha_test=True)))
        fleet = Fleet(root / "fleet.db", self.issuer.public_key(), self.provider, service.scope)

        def invoke(request):
            reply = exchange(service, request)
            self.assertEqual(reply["id"], request["id"])
            self.assertFalse(reply["result"]["isError"])
            return json.loads(reply["result"]["content"][0]["text"])

        clients = ("codex", "claude", "cursor")
        requests = [call(order="a-128", rid=client) for client in clients]
        outcomes = [invoke(request) for request in requests]
        self.assertEqual(outcomes, [outcomes[0]] * 3)
        self.assertEqual(outcomes[0]["state"], "COMMITTED")
        for method in ("cheokdo_order_status", "cheokdo_reconcile_order"):
            self.assertEqual(invoke(call(method, "a-128")), outcomes[0])
        for client in clients:
            self.assertEqual(invoke(call("cheokdo_budget", None, client)),
                             dict(state="ACTIVE", budget=20000, held=0, committed=129,
                                  available=19871))
        for order in ("b-001", "a-258"):
            self.assertTrue(exchange(service, call(order=order))["result"]["isError"])
        self.assertEqual(fleet.effects(), [(self.a.ledger_id, "a-128", "truck-128", 129)])
        self.assertEqual([entry[0] for entry in fleet.log], ["dispatch"])
        self.assertEqual(self.a.balances()["committed"], 129)


class OperatorSettings(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = root / "broker.json"
        self.key = root / "issuer.key"
        self.key.write_bytes(b"permission fixture only")
        self.key.chmod(0o600)
        self.admin = dict(ledger_id="a"*32, provider_url="https://provider.invalid/orders",
                          dsn="host=writer.invalid dbname=book user=desk sslmode=verify-full")
        self.runtime = dict(self.admin, client_uid=os.geteuid()+1, socket=str(root / "broker.sock"),
                            issuer_key=str(self.key), provider_public=str(root / "provider.pub"),
                            scope="b"*64)

    def write(self, data, mode=0o600):
        self.path.write_text(json.dumps(data))
        self.path.chmod(mode)

    def test_roles_require_private_settings_and_verified_remote_dsn(self):
        for admin, data in [(True, self.admin), (False, self.runtime)]:
            self.write(data)
            self.assertEqual(operator.settings(self.path, admin=admin), data)
            self.assertRaises(Denied, operator.settings, self.path, admin=not admin)
            self.write(data, 0o640)
            self.assertRaises(Denied, operator.settings, self.path, admin=admin)
            for change in [dict(extra="unknown"), dict(provider_url="http://provider.invalid"),
                           dict(provider_url="https://provider.invalid/?secret=test"),
                           dict(dsn="host=db.invalid dbname=book user=desk"),
                           dict(dsn="host=db.invalid dbname=book user=desk sslmode=require"),
                           dict(dsn="host=db.invalid dbname=book user=desk sslmode=verify-ca")]:
                self.write(dict(data, **change))
                self.assertRaises(Denied, operator.settings, self.path, admin=admin)

    def test_runtime_requires_separate_identity_and_private_issuer(self):
        for uid in (0, os.geteuid(), True):
            self.write(dict(self.runtime, client_uid=uid))
            self.assertRaises(Denied, operator.settings, self.path)
        self.write(self.runtime)
        self.key.chmod(0o644)
        self.assertRaises(Denied, operator.settings, self.path)
        self.key.chmod(0o600)
        self.path.parent.chmod(0o750)
        self.assertRaises(Denied, operator.settings, self.path)

    def test_cli_does_not_disclose_config_or_exception(self):
        err = io.StringIO()
        argv = ["shared_service", "check", "--config", str(self.path)]
        with (patch.object(sys, "argv", argv), redirect_stderr(err),
              patch.object(operator, "settings", side_effect=RuntimeError("private-detail")),
              patch.object(operator.os, "umask"), self.assertRaises(SystemExit) as failed):
            operator.main()
        self.assertEqual(failed.exception.code, 1)
        self.assertNotIn("private-detail", err.getvalue())
        self.assertNotIn(str(self.path), err.getvalue())
