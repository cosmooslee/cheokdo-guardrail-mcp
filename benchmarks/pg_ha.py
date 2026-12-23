"""Disposable PostgreSQL 16 physical streaming pair on one loopback interface.

Requires initdb, pg_ctl and pg_basebackup on PATH. Never uses an external
cluster. The old writer is stopped and fenced before promotion. This is a
controlled crash drill, not an automatic failure detector or a production HA
controller.
"""
from __future__ import annotations

import os
import secrets
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path

import psycopg
from psycopg.conninfo import make_conninfo


def _run(*args, **kwargs):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          timeout=120, check=True, **kwargs)


def _ports():
    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]


class Cluster:
    """Use as a context manager. The dsn remains valid after role changes."""

    def __init__(self, *, tuned=False):
        self.tuned = tuned

    def __enter__(self):
        self._stack = ExitStack()
        try:
            self._setup()
            return self
        except BaseException:
            self._stack.close()
            raise

    def __exit__(self, *exc):
        self._stack.close()

    def _setup(self):
        self._root = Path(self._stack.enter_context(tempfile.TemporaryDirectory()))
        self._ports = _ports()
        self._slot = 0
        self._nodes = {}
        self._generation = 0
        password = secrets.token_hex(32)
        pwfile = self._root / "pw"
        pwfile.write_text(password + "\n")
        passfile = self._root / "pgpass"
        passfile.write_text(f"127.0.0.1:*:*:nomos:{password}\n")
        passfile.chmod(0o600)
        self._env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        self._env["PGPASSFILE"] = str(passfile)
        self._conn = dict(user="nomos", dbname="postgres", connect_timeout=3,
                          passfile=str(passfile), sslmode="disable")
        self.dsn = make_conninfo(host="127.0.0.1,127.0.0.1",
                                 port=",".join(map(str, self._ports)),
                                 target_session_attrs="read-write", **self._conn)
        data = self._root / "original"
        _run("initdb", "-D", data, "--no-locale", "-E", "UTF8", "-U", "nomos",
             "--pwfile", pwfile, "-A", "scram-sha-256", env=self._env)
        pwfile.unlink()
        if (data / "PG_VERSION").read_text().strip() != "16":
            raise RuntimeError("this drill requires PostgreSQL 16")
        self._start(0, data)
        self._clone()
        self._sync()

    def _direct(self, slot):
        return make_conninfo(host="127.0.0.1", port=self._ports[slot], **self._conn)

    @property
    def primary_dsn(self):
        return self._direct(self._slot)

    @property
    def standby_dsn(self):
        return self._direct(1 - self._slot)

    def _options(self, slot):
        # Even the promoted node must wait for synchronous replication. Never
        # weaken synchronous_commit or synchronous_standby_names for recovery.
        opts = (f"-p {self._ports[slot]} -c listen_addresses=127.0.0.1 "
                "-c unix_socket_directories='' -c shared_buffers=64MB "
                "-c fsync=on -c full_page_writes=on -c synchronous_commit=on "
                "-c wal_level=replica -c synchronous_standby_names=nomos_follower")
        if self.tuned:
            # A separate test profile for Linux hosts with memory to spare.
            # Preserve flush-on-commit and normal time-based checkpoints.
            opts += (" -c shared_buffers=512MB -c wal_buffers=16MB "
                     "-c wal_compression=on -c max_wal_size=2GB "
                     "-c track_wal_io_timing=on -c track_io_timing=on")
        return opts

    def _start(self, slot, data):
        opts = self._options(slot)
        self._stack.callback(self._stop, data)
        _run("pg_ctl", "-D", data, "-l", self._root / (data.name + ".log"),
             "-o", opts, "-w", "start", env=self._env)
        self._nodes[slot] = data

    def _stream_port(self):
        return self._ports[self._slot]

    def _clone(self):
        self._generation += 1
        data = self._root / f"replica{self._generation}"
        _run("pg_basebackup", "-D", data, "-d", self.primary_dsn, "-X", "stream",
             "--no-password", "--checkpoint=fast", env=self._env)
        # The server inherits a private PGPASSFILE. Do not put credentials
        # into arguments, primary_conninfo, logs or the application DSN.
        conn = (f"host=127.0.0.1 port={self._stream_port()} user=nomos "
                "application_name=nomos_follower sslmode=disable connect_timeout=3")
        (data / "postgresql.auto.conf").write_text(f"primary_conninfo = '{conn}'\n")
        (data / "standby.signal").touch()
        self._start(1 - self._slot, data)

    def _stop(self, data):
        if (data / "postmaster.pid").exists():
            _run("pg_ctl", "-D", data, "-m", "immediate", "-w", "stop", env=self._env)

    def _sync(self):
        with (psycopg.connect(self.primary_dsn, autocommit=True) as writer,
              psycopg.connect(self.standby_dsn, autocommit=True) as reader):
            for db, recovery in ((writer, False), (reader, True)):
                if db.execute("""SELECT pg_is_in_recovery(), current_setting('fsync'),
                        current_setting('full_page_writes'), current_setting('synchronous_commit'),
                        current_setting('synchronous_standby_names')""").fetchone() != (
                            recovery, "on", "on", "on", "nomos_follower"):
                    raise RuntimeError("unsafe roles or durability settings")
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                row = writer.execute("""SELECT flush_lsn, left(pg_walfile_name(
                          pg_current_wal_insert_lsn()),8) FROM pg_stat_replication
                          WHERE application_name='nomos_follower' AND state='streaming'
                          AND sync_state='sync' AND flush_lsn IS NOT NULL""").fetchone()
                if row:
                    return row
                time.sleep(.02)
        raise TimeoutError("no synchronous WAL receiver")

    @contextmanager
    def standby_down(self):
        """Pause replication during an isolated test and restore the same standby."""
        follower = 1 - self._slot
        data = self._nodes[follower]
        self._stop(data)
        try:
            yield
        finally:
            self._start(follower, data)
            self._sync()

    def probe_sync_loss(self):
        """Check that a normal commit waits for its peer, then reaches replay."""
        with (psycopg.connect(self.primary_dsn, autocommit=True) as observer,
              psycopg.connect(self.primary_dsn, autocommit=True) as writer,
              ThreadPoolExecutor(max_workers=1) as executor, ExitStack() as cleanup):
            observer.execute("CREATE TABLE nomos_sync_probe (n int PRIMARY KEY)")
            pid = writer.info.backend_pid
            with self.standby_down():
                pending = executor.submit(writer.execute, "INSERT INTO nomos_sync_probe VALUES (1)")
                # A failed restart must not leave the executor waiting in SyncRep.
                cleanup.callback(writer.cancel)
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    event = observer.execute("SELECT wait_event FROM pg_stat_activity WHERE pid=%s",
                                             (pid,)).fetchone()
                    if event == ("SyncRep",):
                        break
                    time.sleep(.01)
                else:
                    raise RuntimeError("missing synchronous replication wait")
                start = time.monotonic()
                time.sleep(.2)
                if pending.done():
                    raise RuntimeError("commit returned without a synchronous peer")
                waited_ms = (time.monotonic() - start)*1000
            pending.result(timeout=5)
            cleanup.pop_all()
            with psycopg.connect(self.standby_dsn, autocommit=True) as reader:
                # The synchronous acknowledgement covers flush, not replay.
                lsn = observer.execute("SELECT pg_current_wal_flush_lsn()").fetchone()[0]
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if reader.execute("SELECT pg_last_wal_replay_lsn() >= %s::pg_lsn",
                                      (lsn,)).fetchone()[0]:
                        break
                    time.sleep(.02)
                if reader.execute("SELECT n FROM nomos_sync_probe").fetchall() != [(1,)]:
                    raise RuntimeError("missing probe after replication resumed")
            observer.execute("DROP TABLE nomos_sync_probe")
            return dict(blocked_ms=round(waited_ms, 3), wait_event="SyncRep", replayed_rows=1)

    def failover(self):
        """Crash the writer, verify fencing, promote and replace the follower."""
        flush, timeline = self._sync()
        old = self._nodes[self._slot]
        new = self._nodes[1 - self._slot]
        start = time.perf_counter()
        self._stop(old)
        status = subprocess.run(["pg_ctl", "-D", old, "status"], env=self._env,
                                stdout=subprocess.DEVNULL, timeout=5)
        if status.returncode != 3 or (old / "postmaster.pid").exists():
            raise RuntimeError("old primary not fenced, refusing promotion")
        fenced = time.perf_counter()
        _run("pg_ctl", "-D", new, "-w", "promote", env=self._env)
        self._slot = 1 - self._slot
        promoted = time.perf_counter()
        with psycopg.connect(self.primary_dsn, autocommit=True) as db:
            if db.execute("""SELECT NOT pg_is_in_recovery()
                        AND pg_last_wal_replay_lsn() >= %s::pg_lsn""",
                          (flush,)).fetchone()[0] is not True:
                raise RuntimeError("promoted server missed synchronous WAL")
        self._clone()
        _, current = self._sync()
        ready = time.perf_counter()
        if current == timeline:
            raise RuntimeError("timeline did not advance")
        return dict(fence_ms=round((fenced - start)*1000, 3),
                    promote_ms=round((promoted - fenced)*1000, 3),
                    reprotect_ms=round((ready - promoted)*1000, 3),
                    total_ms=round((ready - start)*1000, 3),
                    initial_timeline=timeline, promoted_timeline=current,
                    pre_crash_flush_lsn=flush)


def main():
    import argparse
    import json
    from benchmarks.pg_soak import run

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--period-ms", type=int, default=100)
    parser.add_argument("--strict-slo", action="store_true")
    parser.add_argument("--shared-writer", action="store_true")
    parser.add_argument("--interrupt", action="store_true")
    parser.add_argument("--tuned", action="store_true")
    args = parser.parse_args()
    with Cluster(tuned=args.tuned) as cluster:
        with psycopg.connect(cluster.primary_dsn) as db:
            settings = db.execute("""SELECT name, setting, unit FROM pg_settings
                    WHERE name IN ('shared_buffers','wal_buffers','wal_compression','max_wal_size',
                    'wal_sync_method','server_version','synchronous_commit','fsync',
                    'synchronous_standby_names','full_page_writes') ORDER BY name""").fetchall()
            print("settings", json.dumps(settings), flush=True)
        print("standby outage", json.dumps(cluster.probe_sync_loss()), flush=True)

        def promote():
            with psycopg.connect(cluster.primary_dsn) as db:
                stats = db.execute("""SELECT wal_bytes::bigint,wal_fpi,wal_sync,
                            wal_sync_time,wal_write_time,checkpoints_timed,checkpoints_req,
                            buffers_backend_fsync FROM pg_stat_wal CROSS JOIN pg_stat_bgwriter""")
                print("cumulative cluster I/O", json.dumps(dict(zip(
                    [col.name for col in stats.description], stats.fetchone()))), flush=True)
            print("post-load promotion", json.dumps(cluster.failover()), flush=True)

        run(cluster.dsn, seconds=args.seconds, period_ms=args.period_ms,
            strict_slo=args.strict_slo, require_sync=True, after_audit=promote,
            shared_writer=args.shared_writer, interrupt=cluster.failover if args.interrupt else None)


if __name__ == "__main__":
    main()
