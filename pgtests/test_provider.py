"""PG16 client plus a separate provider with its own durable dispatch database."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
import sqlite3
import ssl
from tempfile import TemporaryDirectory
from threading import Event, Thread
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from nomos_v2.keys import sign, verify
from nomos_v2.ledger import Denied
from nomos_v2.native import CLAIM, TICKET, FrameEngine
from nomos_v2.provider import COMMAND, ExternalDispatch, HttpsProvider, Pending
from pgtests import test_native_frames as fixtures


class Fleet:
    """Effect, terminal proof and refusal fence share one SQLite transaction."""

    def __init__(self, path, issuer, provider, scope):
        self.path, self.issuer, self.provider, self.scope = path, issuer, provider, scope
        self.log = []
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tickets (
                    key TEXT PRIMARY KEY, payload TEXT NOT NULL, reply BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS dispatches (
                    ledger TEXT, job TEXT, carrier TEXT, amount INTEGER, PRIMARY KEY(ledger,job));
            """)

    def __call__(self, key, body):
        message = json.loads(body)
        auth = message.pop("auth")
        if not verify(self.issuer, COMMAND, message, auth):
            raise ValueError("unauthorized action or order")
        action = message.pop("action")
        frame = {k: message[k] for k in ("scope", "fid", "plan", "inline", "issued")}
        if (action not in ("dispatch", "lookup", "refuse") or frame["inline"] != 0
                or frame["scope"] != self.scope or key != self.scope+"."+frame["fid"]
                or not verify(self.issuer, CLAIM, frame, message["sig"])):
            raise ValueError("unbound claim")
        frame["sig"] = message["sig"]
        self.log.append((action, key, body))
        payload = json.dumps(message, sort_keys=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT payload,reply FROM tickets WHERE key=?", (key,)).fetchone()
            if old:
                if old[0] != payload:
                    raise ValueError("changed order")
                return old[1]
            if action == "lookup":
                return b'{}'
            result = "REJECTED"
            if action == "dispatch":
                db.execute("INSERT INTO dispatches VALUES (?,?,?,?)",
                           tuple(message[k] for k in ("ledger_id", "order_id", "carrier", "amount")))
                result = "COMMITTED"
            proof = sign(self.provider, TICKET, dict(frame, result=result))
            reply = json.dumps(dict(result=result, proof=proof)).encode()
            db.execute("INSERT INTO tickets VALUES (?,?,?)", (key, payload, reply))
            return reply

    def effects(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT * FROM dispatches ORDER BY job").fetchall()


class ProviderTests(fixtures.FrameFixture):
    def setUp(self):
        super().setUp()
        FrameEngine.install(self.shards)
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.client = self.connect(lambda key, data: self.fleet(key, data))
        self.fleet = self.restart_fleet()

    def restart_fleet(self):
        return Fleet(self.folder / "fleet.db", self.issuer.public_key(),
                     self.provider, self.client.scope)

    def connect(self, transport):
        worker = ExternalDispatch(self.shards, self.issuer, self.provider.public_key(), transport,
                                  allow_non_ha_test=True)
        self.addCleanup(worker.close)
        return worker

    def test_no_remote_calls_on_policy_or_identity_failure(self):
        self.assertRaises(Denied, ExternalDispatch, self.shards, self.issuer,
                          self.provider.public_key(), self.fleet)
        for key in (self.provider, self.authority.public_key()):
            self.assertRaises(Denied, ExternalDispatch, self.shards, self.issuer,
                              key, self.fleet, allow_non_ha_test=True)
        self.assertRaises(Denied, self.client.dispatch, self.a.ledger_id, "bob", "a-000")
        self.assertRaises(Denied, self.client.dispatch, *self.request(258))
        self.assertEqual(self.fleet.log, [])
        self.assertEqual(self.client.audit(), {})

    def test_lost_claim_ack_never_authorizes_an_external_call(self):
        req = self.request(30)
        write = self.client._frames._write

        def lose_ack(db, action, frame, *args):
            self.assertEqual(write(db, action, frame, *args), "CLAIMED")
            raise ConnectionError

        with patch.object(self.client._frames, "_write", lose_ack):
            with self.assertRaises(Pending) as error:
                self.client.dispatch(*req)
        self.assertEqual(self.fleet.log, [])
        self.assertEqual(self.a.balances()["held"], 31)
        self.assertRaises(Denied, self.client.dispatch, *req)
        self.assertEqual(self.client.refuse_if_absent(error.exception.fid)["state"], "REJECTED")
        self.assertEqual(self.a.balances()["held"], 0)

    def test_lost_reply_restart_lookup_and_delayed_replay(self):
        def drop(key, body):
            self.fleet(key, body)
            raise ConnectionResetError

        worker = self.connect(drop)
        req = self.request(42)
        with self.assertRaises(Pending) as error:
            worker.dispatch(*req)
        fid = error.exception.fid
        worker.close()
        self.assertEqual(self.a.balances()["held"], 43)
        self.assertEqual(self.fleet.effects(), [(req[0], req[2], "truck-42", 43)])
        (_, key, body), = self.fleet.log
        self.fleet = self.restart_fleet()
        fresh = self.connect(self.fleet)
        row = fresh.recover(fid)
        self.assertEqual(row, dict(operation_id=fid+"00", order_id=req[2], state="COMMITTED"))
        self.assertEqual(fresh.recover(fid), row)
        self.assertEqual(fresh.refuse_if_absent(fid), row)
        self.assertRaises(Denied, fresh.dispatch, *req)
        self.assertEqual([a for a, _, _ in self.fleet.log], ["lookup"])
        self.assertEqual(json.loads(self.fleet(key, body))["result"], "COMMITTED")
        self.assertEqual(len(self.fleet.effects()), 1)
        self.assertEqual(fresh.audit()[req[0], req[2]]["operation_id"], fid+"00")
        self.assertEqual(self.a.balances()["committed"], 43)

    def test_disconnected_provider_and_unsigned_miss_cannot_release_budget(self):
        def offline(key, body):
            raise TimeoutError

        req = self.request(12)
        with self.assertRaises(Pending) as err:
            self.connect(offline).dispatch(*req)
        fid = err.exception.fid
        self.assertRaises(Pending, self.client.recover, fid)
        self.assertEqual(self.a.balances()["held"], 13)
        row = self.client.refuse_if_absent(fid)
        self.assertEqual(row["state"], "REJECTED")
        self.assertEqual(self.a.balances()["available"], 20000)
        self.assertRaises(Denied, self.client.dispatch, *req)
        self.assertEqual([a for a, _, _ in self.fleet.log], ["lookup", "refuse"])
        self.assertEqual(self.fleet.effects(), [])

    def test_fence_wins_against_inflight_dispatch(self):
        started, release = Event(), Event()

        def paused(key, body):
            started.set()
            if not release.wait(6):
                raise TimeoutError
            return self.fleet(key, body)

        req = self.request(10)
        worker = self.connect(paused)
        with ThreadPoolExecutor(1) as pool:
            pending = pool.submit(worker.dispatch, *req)
            try:
                self.assertTrue(started.wait(4))
                fid = self.client.audit()[req[0], req[2]]["operation_id"][:30]
                self.assertRaises(Denied, self.client.dispatch, *req)
                result = self.client.refuse_if_absent(fid)
            finally:
                release.set()
            self.assertEqual(pending.result(timeout=4), result)
        self.assertEqual(result["state"], "REJECTED")
        self.assertEqual(self.a.balances()["held"], 0)
        self.assertEqual(self.fleet.effects(), [])
        self.assertEqual(self.client.audit()[req[0], req[2]]["state"], "REJECTED")

    def test_client_crash_after_ticket_cannot_repeat_effect(self):
        req = self.request(37)
        with patch.object(self.client._frames, "reconcile", side_effect=ConnectionError):
            with self.assertRaises(Pending) as err:
                self.client.dispatch(*req)
        self.assertEqual(self.a.balances()["held"], 38)
        fresh = self.connect(self.fleet)
        self.assertEqual(fresh.recover(err.exception.fid)["state"], "COMMITTED")
        self.assertEqual(self.a.balances()["held"], 0)
        self.assertEqual(len(self.fleet.log), 1)
        self.assertEqual(len(self.fleet.effects()), 1)

    def test_proof_must_match_original_order_and_exact_result(self):
        self.client.dispatch(*self.request(1))
        _, key, request = self.fleet.log[0]
        replay = self.fleet(key, request)
        self.assertRaises(ValueError, self.fleet, key, request.replace(b'dispatch', b'refuse'))
        self.assertRaises(ValueError, self.fleet, key+"x", request)
        for i, response in enumerate((replay, b"x"*1025, b'{"result":"REJECTED","proof":""}',
                                      b'{"result":"COMMITTED","result":"REJECTED","proof":""}'), 2):
            worker = self.connect(lambda k, body: response)
            with self.assertRaises(Pending) as err:
                worker.dispatch(*self.request(i))
            self.assertEqual(self.a.balances()["held"], i+1)
            self.assertEqual(self.client.refuse_if_absent(err.exception.fid)["state"], "REJECTED")
        self.assertEqual(len(self.fleet.effects()), 1)
        self.assertEqual(self.a.balances()["committed"], 2)

    def test_https_loopback_requires_trusted_certificate(self):
        for url in ("http://localhost", "https://user:pass@localhost", "https://localhost?token"):
            self.assertRaises(ValueError, HttpsProvider, url)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "nomos.test")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(minutes=5))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]),
                               critical=False).sign(key, hashes.SHA256()))
        pem = self.folder / "cert.pem"
        secret = self.folder / "tls.key"
        pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        secret.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                            serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(pem, secret)
        fleet = self.fleet

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                if self.path != "/v1/dispatch":
                    self.send_error(404)
                    return
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                reply = fleet(self.headers["Idempotency-Key"], raw)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
            url = f"https://127.0.0.1:{server.server_port}/v1/dispatch"
            thread = Thread(target=server.serve_forever, args=(0.03,), daemon=True)
            thread.start()
            try:
                self.assertRaises(ssl.SSLCertVerificationError, HttpsProvider(url), "probe", b"{}")
                self.assertEqual(fleet.log, [])
                worker = self.connect(HttpsProvider(url, cafile=pem))
                row = worker.dispatch(*self.request(7))
                self.assertEqual(row["state"], "COMMITTED")
                self.assertEqual(fleet.effects(), [(self.a.ledger_id, "a-007", "truck-7", 8)])
            finally:
                server.shutdown()
                thread.join(timeout=3)
