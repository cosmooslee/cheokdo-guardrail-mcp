"""Real libpq and independent Python control-path tests on disposable PG16."""
from concurrent.futures import ThreadPoolExecutor
import json
from unittest.mock import patch

import psycopg

from benchmarks.pg_failover import wait_for
from nomos_v2.direct import DirectEngine, _direct
from nomos_v2.native import FrameEngine
from nomos_v2.ledger import Denied
from pgtests import test_native_frames as fixtures


class DirectTests(fixtures.FrameFixture):
    def connect(self, atomic=False):
        FrameEngine.install(self.shards)
        engine = DirectEngine(self.shards, self.issuer, self.provider, atomic=atomic)
        self.addCleanup(engine.close)
        return engine

    def test_native_round_trip_needs_no_python_storage_callback(self):
        for mode in (False, True):
            worker = self.connect(mode)
            group = [self.request(i+int(mode), n)
                     for i in (0, 126, 128, 254, *range(2, 122, 2)) for n in ("b", "a")]
            with (patch.object(worker, "_write", side_effect=AssertionError),
                  patch.object(worker, "_sign", side_effect=AssertionError),
                  patch.object(worker, "_receipt", side_effect=AssertionError)):
                rows = worker.run(group)
            self.assertTrue(all(t > 0 for t in worker.last_phase_ns[:2]))
            self.assertEqual(worker.last_phase_ns[2:] == (0, 0), mode)
            reader = self.engine(reopen=True)
            audit = reader.audit()
            for (lid, _, job), row in zip(group, rows, strict=True):
                self.assertEqual((job, audit[lid, job]["operation_id"], "COMMITTED"),
                                 (row["order_id"], row["operation_id"], row["state"]))
            self.assertRaises(Denied, worker.run, group[::-1])
            self.assertRaises(Denied, reader.run, group)
            worker.close()
            worker.close()
            self.assertRaises(Denied, worker.run, group)

    def test_wrong_socket_binding_mode_and_pid(self):
        worker = self.connect()
        lib = _direct()
        args = [worker._ptr, self.dsn.encode(), worker.db._expected_site.encode(),
                worker.scope.encode(), self.issuer.private_bytes_raw(),
                self.provider.private_bytes_raw(), 0, 0]
        for index, value in [(2, b"wrong"), (3, b"f"*64), (4, self.authority.private_bytes_raw()),
                             (5, self.authority.private_bytes_raw()), (6, 1), (7, 2)]:
            bad = args.copy()
            bad[index] = value
            self.assertIsNone(lib.nomos_session_open(*bad))
        with patch.object(worker, "_pid", -1):
            self.assertRaises(Denied, worker.run, [self.request(0)])
        self.assertEqual(worker.audit(), {})

    def test_per_ledger_charge_check_and_no_partial_claim(self):
        worker = self.connect()
        group = [self.request(7), self.request(6, "b")]
        parts = json.loads(worker._plan(group)[1])
        parts[0][1] += 1
        parts[1][1] -= 1
        for mode in (True, False):
            frame = worker._sign(json.dumps(parts, separators=(",", ":")), mode)
            proof = worker._receipt(frame, "COMMITTED") if mode else None
            with self.a.pool.connection() as conn:
                self.assertRaises(Denied, worker._write, conn, "claim", frame, proof)
            self.assertEqual(worker.audit(), {})
        self.assertRaises(Denied, worker.run, [group[0], self.request(258, "b")])
        self.assertRaises(Denied, worker.run, [group[0], group[0]])
        self.assertRaises(Denied, worker.run, [(self.a.ledger_id, "bob", "a-007")])
        self.assertEqual(worker.audit(), {})
        self.assertEqual(len(worker.run(group)), 2)

    def race_refusal(self, worker):
        group = [self.request(17, "b"), self.request(18)]
        with ThreadPoolExecutor(1) as pool:
            with self.a.transaction() as blocker:
                blocker.execute("LOCK TABLE nomos_pg.frame_tickets IN SHARE MODE")
                future = pool.submit(worker.run, group)
                wait_for(lambda: blocker.execute("""SELECT FROM pg_locks WHERE NOT granted
                    AND relation='nomos_pg.frame_tickets'::regclass
                    AND pg_backend_pid()=ANY(pg_blocking_pids(pid))""").fetchone() is not None)
                row = blocker.execute(worker._select, (worker.scope,)).fetchone()
                frame = worker._verify(row)
                sig = worker._receipt(frame, "REJECTED")
                self.assertTrue(worker._write(blocker, "record", frame, "REJECTED", sig))
            return group, future.result(timeout=5)

    def test_independent_refusal_wins_between_claim_and_ticket(self):
        worker = self.connect()
        group, rows = self.race_refusal(worker)
        self.assertEqual([r["state"] for r in rows], ["REJECTED"] * 2)
        self.assertEqual(worker.audit()[group[0][0], group[0][2]]["state"], "REJECTED")
        self.assertEqual([s.balances()["available"] for s in self.shards], [20000, 20000])
        self.assertRaises(Denied, worker.run, group)

    def test_lost_session_is_never_reconnected_or_replayed(self):
        worker = self.connect()
        with psycopg.connect(self.dsn, autocommit=True) as admin:
            rows = admin.execute("""SELECT pg_terminate_backend(pid, 3000)
                FROM pg_stat_activity WHERE application_name=%s
                AND datname=current_database()""", (worker._app,)).fetchall()
            self.assertEqual(rows, [(True,)])
        for i in range(2):
            self.assertRaisesRegex(psycopg.OperationalError, "uncertain commit",
                                   worker.run, [self.request(i)])
        self.assertEqual(worker.audit(), {})

    def test_late_sql_failure_cannot_turn_a_durable_hold_into_a_denial(self):
        for target in ("frame_tickets", "frame_settled"):
            worker = self.connect()
            job = self.request(8 if target == "frame_tickets" else 9)
            # Inject a deterministic failure inside the later statement. This
            # database is disposable. Limit the trigger to this worker only.
            with self.a.transaction() as db:
                db.execute("""CREATE OR REPLACE FUNCTION nomos_pg.test_late_failure()
                    RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN
                        IF current_setting('application_name') = TG_ARGV[0] THEN
                            RAISE SQLSTATE 'N0010';
                        END IF;
                        RETURN NEW;
                    END $$""")
                db.execute(psycopg.sql.SQL("""CREATE TRIGGER fail_late BEFORE INSERT
                    ON nomos_pg.{} FOR EACH ROW EXECUTE FUNCTION nomos_pg.test_late_failure({})"""
                    ).format(psycopg.sql.Identifier(target), psycopg.sql.Literal(worker._app)))
            try:
                self.assertRaisesRegex(psycopg.OperationalError, "uncertain commit",
                                       worker.run, [job])
                self.assertRaisesRegex(psycopg.OperationalError, "uncertain commit",
                                       worker.run, [self.request(11)])
                row = worker.audit()[job[0], job[2]]
                self.assertEqual(row["state"], "CLAIMED")
                fid = row["operation_id"][:30]
                result = worker.refuse_if_absent(fid)
                self.assertEqual(result, "REJECTED" if target == "frame_tickets" else "COMMITTED")
                self.assertEqual(worker.reconcile(fid), result)
            finally:
                with self.a.transaction() as db:
                    db.execute(psycopg.sql.SQL("DROP TRIGGER fail_late ON nomos_pg.{}")
                               .format(psycopg.sql.Identifier(target)))
                    db.execute("DROP FUNCTION nomos_pg.test_late_failure()")

    def test_competing_ticket_followed_by_recovery_error_is_uncertain(self):
        worker = self.connect()
        with patch.object(worker, "reconcile", side_effect=Denied("injected")):
            self.assertRaisesRegex(psycopg.OperationalError, "uncertain commit",
                                   self.race_refusal, worker)
        self.assertRaises(psycopg.OperationalError, worker.run, [self.request(25)])
        reader = self.engine(reopen=True)
        records = reader.audit()
        self.assertEqual(len(records), 2)
        self.assertEqual({r["state"] for r in records.values()}, {"CLAIMED"})
        fid = next(iter(records.values()))["operation_id"][:30]
        self.assertEqual(reader.reconcile(fid), "REJECTED")
        self.assertEqual([s.balances()["available"] for s in self.shards], [20000, 20000])

    def test_duplicate_finish_forces_a_new_write_without_an_extra_charge(self):
        worker = self.connect()
        row = worker.run([self.request(8), self.request(2, "b")])[0]
        frame, status, proof = worker._read(row["operation_id"][:30])
        balances = [s.balances() for s in self.shards]
        with self.a.pool.connection() as db:
            def versions():
                return db.execute("SELECT ledger_id,xmin::text FROM nomos_pg.policy "
                                  "WHERE ledger_id=ANY(%s) ORDER BY ledger_id",
                                  ([self.a.ledger_id, self.b.ledger_id],)).fetchall()
            previous = versions()
            self.assertEqual(worker._write(db, "finish", frame, status, proof), "COMMITTED")
            self.assertNotEqual(previous, versions())
        self.assertEqual([s.balances() for s in self.shards], balances)
        self.assertEqual(len(worker.audit()), 2)

    def test_invalid_wire_boundaries_never_claim_an_order(self):
        worker = self.connect()
        lid, user, job = self.request(0)
        for group in ([], [self.request(0)] * 129, [(lid, user)], [(lid, user, b"a-000")],
                      [(lid, user, job + "\n" + "|".join(self.request(1)))],
                      [(lid, user + "|", job)], [(lid, user, job + "\r")],
                      [(lid, user, "한")], [(lid, user, job + "\x00")]):
            self.assertRaises(Denied, worker.run, group)
        self.assertEqual(worker.audit(), {})
        for value in (0, 60_001, -1, True, 0.5):
            self.assertRaises(ValueError, DirectEngine, self.shards, self.issuer, self.provider,
                              dispatch_timeout_ms=value)

    def test_deadline_after_ticket_discards_connection_and_recovers_once(self):
        FrameEngine.install(self.shards)
        worker = DirectEngine(self.shards, self.issuer, self.provider, dispatch_timeout_ms=500)
        self.addCleanup(worker.close)
        job = self.request(42)
        with ThreadPoolExecutor(1) as pool, self.a.transaction() as blocker:
            blocker.execute("LOCK TABLE nomos_pg.frame_settled IN SHARE MODE")
            future = pool.submit(worker.run, [job])
            wait_for(lambda: blocker.execute("""SELECT FROM pg_locks WHERE NOT granted
                AND relation='nomos_pg.frame_settled'::regclass
                AND pg_backend_pid()=ANY(pg_blocking_pids(pid))""").fetchone() is not None)
            self.assertRaisesRegex(psycopg.OperationalError, "deadline", future.result, timeout=4)
            self.assertRaisesRegex(psycopg.OperationalError, "uncertain", worker.run, [job])
        # The server may have committed before observing the disconnect.
        with psycopg.connect(self.dsn, autocommit=True) as admin:
            wait_for(lambda: not admin.execute("""SELECT FROM pg_stat_activity
                WHERE application_name=%s""", (worker._app,)).fetchone())
        reader = self.engine(reopen=True)
        fid = reader.audit()[job[0], job[2]]["operation_id"][:30]
        for _ in range(2):
            self.assertEqual(reader.reconcile(fid), "COMMITTED")
        self.assertRaises(Denied, reader.run, [job])
        self.assertEqual(self.a.balances(), dict(budget=20000, committed=43, held=0, available=19957))
        self.assertEqual(len(reader.audit()), 1)
