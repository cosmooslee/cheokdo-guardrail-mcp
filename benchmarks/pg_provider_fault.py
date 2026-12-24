"""Lose an HTTPS dispatch acknowledgement, then interrupt its settlement.

Run as python -m benchmarks.pg_provider_fault. Only two disposable PG16
loopback pairs and an independent SQLite fleet fixture are touched. No
external URL, database, credential or real dispatch is accepted.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from http.client import RemoteDisconnected
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from threading import Thread

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
import psycopg

from benchmarks.pg_escrow_fault import denied
from benchmarks.pg_failover import wait_for
from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import require
from nomos_v2.escrow import Escrow, EscrowLedger
from nomos_v2.native import FrameEngine
from nomos_v2.provider import ExternalDispatch, HttpsProvider, Pending
from pgtests.test_provider import Fleet


@contextmanager
def endpoint(folder, fleet, *, drop_reply=False):
    """Start a fresh verified TLS endpoint on a private ephemeral port."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "nomos.test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=10))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]),
                           critical=False).sign(key, hashes.SHA256()))
    pem, secret = folder / "server.pem", folder / "server.key"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    secret.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem, secret)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            # The provider atomically commits the effect and proof before returning.
            reply = fleet(self.headers["Idempotency-Key"], raw)
            if drop_reply:
                self.close_connection = True
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, args=(0.03,), daemon=True)
        thread.start()
        try:
            yield HttpsProvider(f"https://127.0.0.1:{server.server_port}/dispatch", cafile=pem)
        finally:
            server.shutdown()
            thread.join(timeout=3)


def cut_settlement(pair, worker, fid):
    # Delay only the final INSERT. Ensure the provider's proof is already
    # durable locally before stopping the writer during reconciliation.
    with (ThreadPoolExecutor(1) as pool, closing(psycopg.connect(pair.primary_dsn)) as lock):
        lock.execute("LOCK TABLE nomos_pg.frame_settled IN SHARE MODE")
        result = pool.submit(worker.recover, fid)
        wait_for(lambda: lock.execute("""SELECT EXISTS (SELECT FROM pg_locks
            WHERE relation='nomos_pg.frame_settled'::regclass AND NOT granted
            AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))""").fetchone()[0])
        require(lock.execute("""SELECT outcome FROM nomos_pg.frame_tickets
                             WHERE fid=%s""", (fid,)).fetchall() == [("COMMITTED",)],
                "no durable ticket before interruption")
        promotion = pair.failover()
        try:
            result.result(timeout=10)
        except Pending as exc:
            require(exc.fid == fid, "lost original frame identity")
            return promotion
        raise AssertionError("reported settlement before confirmation")


def run(center, pair, folder):
    authority, issuer, provider = (ed25519.Ed25519PrivateKey.generate() for _ in range(3))
    job, principal, carrier, amount = "shipment-01", "operator", "test-truck", 30000
    orders = {job: dict(principal=principal, carrier=carrier, amount=amount)}
    root = Escrow.create(center.dsn, authority, issuer.public_key(), provider.public_key(),
                         root_site=Escrow.initialize(center.dsn), root_id="external-drill",
                         budget=amount, ttl=600, plan={"fleet": (principal, amount)}, orders=orders)
    held = dict(budget=amount, committed=0, held=amount, available=0)
    with closing(root.attach("fleet", pair.dsn, orders)) as shard:
        lid = shard.ledger_id
        FrameEngine.install([shard])
        with shard.transaction() as db:
            scope = db.execute("SELECT scope FROM nomos_pg.frame_books WHERE ledger_id=%s",
                               (lid,)).fetchone()["scope"]
        path = folder / "fleet.db"
        fleet = Fleet(path, issuer.public_key(), provider, scope)
        with (endpoint(folder, fleet, drop_reply=True) as api,
              closing(ExternalDispatch([shard], issuer, provider.public_key(), api)) as worker):
            try:
                worker.dispatch(lid, principal, job)
            except Pending as exc:
                require(isinstance(exc.__cause__, RemoteDisconnected), "unexpected dispatch failure")
                fid = exc.fid
            else:
                raise AssertionError("missing HTTPS response acknowledged")
            require(shard.balances() == held, "missing hold before promotion")
            original = worker.audit()[lid, job]
            require(original["operation_id"] == fid+"00" and original["state"] == "CLAIMED",
                    "wrong unresolved operation")
        require(fleet.effects() == [(lid, job, carrier, amount)], "lost independent fleet effect")
    first = pair.failover()

    # A fresh service process could learn the identity from the order audit.
    # Reopen both the PostgreSQL client and the SQLite-backed HTTPS fixture.
    restored = Fleet(path, issuer.public_key(), provider, scope)
    with (closing(EscrowLedger(pair.dsn, lid)) as shard, endpoint(folder, restored) as api,
          closing(ExternalDispatch([shard], issuer, provider.public_key(), api)) as worker):
        require(worker.audit()[lid, job] == original and shard.balances() == held,
                "claim changed across promotion")
        denied(worker.dispatch, lid, principal, job)
        second = cut_settlement(pair, worker, fid)
    calls = [(action, key) for action, key, _ in fleet.log + restored.log]
    key = scope+"."+fid
    require(calls == [("dispatch", key), ("lookup", key)], "unexpected provider call or key")

    def offline(*args):
        raise AssertionError("recovery contacted a stopped provider")

    with (closing(EscrowLedger(pair.dsn, lid)) as shard,
          closing(ExternalDispatch([shard], issuer, provider.public_key(), offline)) as worker):
        require(worker.audit()[lid, job] == original and shard.balances() == held,
                "hold or operation identity lost before recovery")
        expected = dict(operation_id=fid+"00", order_id=job, state="COMMITTED")
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(worker.recover, [fid]*100))
        require(all(row == expected for row in results), "recovery changed the terminal result")
        require(worker.refuse_if_absent(fid) == expected, "late refusal reversed the dispatch")
        denied(worker.dispatch, lid, principal, job)
        require(worker.audit() == {(lid, job): dict(original, state="COMMITTED")},
                "incorrect final audit")
        require(shard.balances() == dict(budget=amount, committed=amount, held=0, available=0),
                "budget violated or hold leaked")
    require(root.snapshot() == dict(budget=amount, allocated=amount, available=0),
            "allocator changed")
    require(restored.effects() == [(lid, job, carrier, amount)], "provider executed twice")
    return dict(single_host=True, simulated_provider=True, https=True, lost_replies=1,
                dispatches=1, lookups=1, effects=1, offline_recoveries=len(results),
                promotions_ms=[first["total_ms"], second["total_ms"]],
                committed=amount, budget=amount, held=0)


if __name__ == "__main__":
    with Cluster() as allocator, Cluster() as spending, TemporaryDirectory() as temp:
        print("provider fault", json.dumps(run(allocator, spending, Path(temp))), flush=True)
