"""Three independent entry points sharing one PostgreSQL budget and provider."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from nomos_v2.escrow import EscrowLedger
from nomos_v2.ledger import Denied
from nomos_v2.native import FrameEngine
from nomos_v2.shared import SharedLedger
from pgtests.test_native_frames import FrameFixture
from pgtests.test_provider import Fleet


class SharedTests(FrameFixture):
    def setUp(self):
        super().setUp()
        FrameEngine.install([self.a])
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.first = self.open_service(lambda key, raw: self.fleet(key, raw))
        self.fleet = Fleet(self.folder / "fleet.db", self.issuer.public_key(),
                           self.provider, self.first.scope)
        self.apps = [self.first, self.open_service(), self.open_service()]

    def open_service(self, transport=None):
        book = EscrowLedger(self.dsn, self.a.ledger_id, require_sync=False)
        self.addCleanup(book.close)
        client = SharedLedger(book, self.issuer, self.provider.public_key(),
                              transport or self.fleet, allow_non_ha_test=True)
        self.addCleanup(client.close)
        return client

    def test_unauthorized_actions_and_orders_never_reach_provider(self):
        self.assertRaises(Denied, SharedLedger, self.a, self.issuer,
                          self.provider.public_key(), self.fleet)
        self.assertRaises(Denied, SharedLedger, self.a, self.issuer,
                          self.authority.public_key(), self.fleet, allow_non_ha_test=True)
        for args in [("refuse", "a-000"), ("execute", "b-000"), ("execute", "a-258"),
                     ("budget", "a-000"), ("execute", {}), ("status", "b-000"),
                     ("reconcile", "b-000"), ("execute", "a-000\nb-001")]:
            self.assertRaises(Denied, self.first.call, *args)
        self.assertEqual(self.first.call("reconcile", "a-001"),
                         dict(order_id="a-001", state="READY"))
        self.assertEqual(self.fleet.log, [])
        self.assertEqual(self.first.call("budget"),
                         dict(state="ACTIVE", held=0, available=20000, committed=0, budget=20000))
        self.first.close()
        self.assertRaises(Denied, self.first.call, "execute", "a-000")

    def test_inflight_duplicates_return_one_id_and_do_not_submit_again(self):
        active, release = Event(), Event()

        def pause(key, body):
            active.set()
            if not release.wait(15):
                raise TimeoutError
            return self.fleet(key, body)

        leader = self.open_service(pause)
        with ThreadPoolExecutor(24) as executor:
            first = executor.submit(leader.call, "execute", "a-128")
            try:
                self.assertTrue(active.wait(5))
                others = list(executor.map(
                    lambda i: self.apps[i % 3].call("execute", "a-128"), range(99)))
                self.assertTrue(all(r["state"] == "PENDING" for r in others))
                self.assertEqual(self.first.call("budget")["held"], 129)
                self.assertEqual(self.fleet.log, [])
            finally:
                release.set()
            done = first.result(timeout=5)
        self.assertEqual(done["state"], "COMMITTED")
        self.assertEqual({r["operation_id"] for r in others}, {done["operation_id"]})
        for app in self.apps:
            for action in ("status", "execute", "reconcile"):
                self.assertEqual(app.call(action, "a-128"), done)
        self.assertEqual(len(self.fleet.effects()), 1)
        self.assertEqual(len(self.fleet.log), 1)

    def test_competing_apps_cannot_overdraw_and_all_see_same_balances(self):
        def spend(i):
            try:
                return self.apps[i % 3].call("execute", f"a-{i:03}")
            except Denied:
                return None

        with ThreadPoolExecutor(24) as executor:
            responses = list(executor.map(spend, range(158, 258)))
        accepted = [r for r in responses if r is not None]
        self.assertLess(len(accepted), 100)
        self.assertGreater(len(accepted), 0)
        self.assertTrue(all(r["state"] == "COMMITTED" for r in accepted))
        effects = self.fleet.effects()
        self.assertEqual({r["order_id"] for r in accepted}, {row[1] for row in effects})
        total = sum(row[3] for row in effects)
        self.assertLessEqual(total, 20000)
        for i, row in enumerate(responses, 158):
            if not row:
                self.assertGreater(i + 1, 20000 - total)
        for app in self.apps:
            self.assertEqual(app.call("budget"), dict(state="ACTIVE", held=0, committed=total,
                                                     budget=20000, available=20000-total))
        self.assertEqual(len(self.first._provider.audit()), len(accepted))

    def test_dropped_reply_restarts_and_only_looks_up_original_order(self):
        def drop(key, body):
            self.fleet(key, body)
            raise ConnectionResetError

        worker = self.open_service(drop)
        lost = worker.call("execute", "a-256")
        self.assertEqual(lost["state"], "PENDING")
        worker.close()
        observer = self.open_service()
        self.assertEqual(observer.call("execute", "a-256"), lost)
        self.assertEqual(observer.call("budget")["held"], 257)
        recovered = observer.call("reconcile", "a-256")
        self.assertEqual(recovered, dict(lost, state="COMMITTED"))
        self.assertEqual(self.first.call("status", "a-256"), recovered)
        self.assertEqual(self.first.call("budget")["committed"], 257)
        self.assertEqual([e[0] for e in self.fleet.log], ["dispatch", "lookup"])
        self.assertEqual(len(self.fleet.effects()), 1)

    def test_forged_terminal_proof_cannot_release_or_charge(self):
        def fake(key, body):
            return json.dumps({"result": "COMMITTED", "proof": "00"*64}).encode()

        reply = self.open_service(fake).call("execute", "a-006")
        self.assertEqual(reply["state"], "PENDING")
        self.assertEqual(self.first.call("reconcile", "a-006"), reply)
        self.assertEqual(self.first.call("budget")["held"], 7)
        # Only the separate operator role can permanently refuse a missing effect.
        refused = self.first._provider.refuse_if_absent(reply["operation_id"][:30])
        self.assertEqual(refused, dict(reply, state="REJECTED"))
        self.assertEqual(self.apps[1].call("execute", "a-006"), refused)
        self.assertEqual(self.first.call("budget")["available"], 20000)
        self.assertEqual([e[0] for e in self.fleet.log], ["lookup", "refuse"])

    def test_lost_claim_ack_preserves_hold_and_never_dispatches(self):
        engine = self.first._provider._frames
        write = engine._write

        def drop(db, action, *args):
            self.assertEqual(write(db, action, *args), "CLAIMED")
            raise ConnectionResetError

        with patch.object(engine, "_write", drop):
            reply = self.first.call("execute", "a-000")
        self.assertEqual(reply["state"], "PENDING")
        self.assertEqual(self.apps[2].call("execute", "a-000"), reply)
        self.assertEqual(self.fleet.log, [])
        self.assertEqual(self.first.call("budget")["held"], 1)

    def test_interruption_after_durable_ticket_recovers_offline(self):
        engine = self.first._provider._frames
        with patch.object(engine, "reconcile", side_effect=ConnectionResetError):
            reply = self.first.call("execute", "a-010")
        self.assertEqual(reply["state"], "PENDING")
        self.assertEqual(self.first.call("budget")["held"], 11)
        self.assertEqual(self.apps[2].call("execute", "a-010"), reply)
        restored = self.apps[1].call("reconcile", "a-010")
        self.assertEqual(restored, dict(reply, state="COMMITTED"))
        self.assertEqual(self.first.call("budget")["committed"], 11)
        self.assertEqual([e[0] for e in self.fleet.log], ["dispatch"])

    def test_invalid_stored_proof_cannot_be_replayed_or_settled(self):
        # Inject invalid durable evidence in this disposable database.
        engine = self.first._provider._frames
        fid = engine.claim([self.request(11)])
        with self.a.transaction() as db:
            db.execute("""INSERT INTO nomos_pg.frame_tickets(fid,outcome,proof)
                          VALUES (%s,'REJECTED',%s)""", (fid, "00"*64))
        for action in ("status", "execute", "reconcile"):
            self.assertRaises(Denied, self.apps[1].call, action, "a-011")
        self.assertEqual(self.first.call("budget")["held"], 12)
        self.assertEqual(self.fleet.log, [])

    def test_incompatible_simulation_or_batch_history_fails_closed(self):
        with closing(FrameEngine([self.a], self.issuer, self.provider, atomic=True)) as sim:
            sim.run([self.request(1)])
            sim.run([self.request(3), self.request(4)])
        for job in ("a-001", "a-003", "a-004"):
            for action in ("execute", "status", "reconcile"):
                self.assertRaises(Denied, self.first.call, action, job)
        self.assertEqual(self.fleet.log, [])
