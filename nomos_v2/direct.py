"""P2-G trusted worker. One Python/Rust crossing for an ordinary full frame."""
import ctypes as c
from functools import lru_cache
import os
import secrets
import weakref

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg
from psycopg.conninfo import make_conninfo

from .ledger import Denied
from .native import FID, FrameEngine, _load


class _Reply(c.Structure):
    _fields_ = [("timings", c.c_uint64 * 4), ("fid", c.c_char * 30),
                ("count", c.c_uint8), ("positions", c.c_uint8 * 128)]


@lru_cache(maxsize=1)
def _direct():
    lib = _load()
    lib.nomos_session_open.argtypes = [c.c_void_p] + [c.c_char_p]*5 + [c.c_uint8]*2
    lib.nomos_session_open.restype = c.c_void_p
    lib.nomos_session_close.argtypes = [c.c_void_p]
    lib.nomos_session_close.restype = None
    lib.nomos_dispatch.argtypes = [c.c_void_p, c.c_char_p, c.c_size_t, c.POINTER(_Reply)]
    lib.nomos_dispatch.restype = c.c_int32
    return lib


def _disconnect(pid, session, close):
    if pid == os.getpid():
        close(session)


class DirectEngine(FrameEngine):
    """Create after forking. Use a new instance after any uncertain commit.

    Only the ordinary dispatch path uses the dedicated connection. Installation,
    independent audit and exceptional recovery still use the control pool.
    """

    def __init__(self, shards, issuer, provider, *, atomic=False):
        if not all(isinstance(key, Ed25519PrivateKey) for key in (issuer, provider)):
            raise Denied("direct worker requires Ed25519 keys")
        super().__init__(shards, issuer, provider, atomic=atomic)
        self._pid = os.getpid()
        self.last_phase_ns = None
        try:
            lib = _direct()
            self._app = "nomos-direct-" + secrets.token_hex(8)
            dsn = make_conninfo(self.db.pool.conninfo, connect_timeout=5,
                                application_name=self._app).encode()
            seeds = issuer.private_bytes_raw(), provider.private_bytes_raw()
            if any(type(seed) is not bytes or len(seed) != 32 for seed in seeds):
                raise Denied("invalid key size")
            self._session = lib.nomos_session_open(
                self._ptr, dsn, self.db._expected_site.encode("ascii"), self.scope.encode("ascii"),
                *seeds, self.db.require_sync, atomic
            )
            if not self._session:
                raise Denied("direct worker unavailable or incompatible with sealed database")
            self._disconnect = weakref.finalize(self, _disconnect, self._pid, self._session,
                                                lib.nomos_session_close)
        except BaseException:
            super().close()
            raise

    def close(self):
        if os.getpid() != self._pid:
            return
        with self._lock:
            self._disconnect()
            self._session = None
            self._release()
            self._ptr = None

    def run(self, requests):
        if self._pid != os.getpid():
            raise Denied("open a new direct worker after fork")
        requests, raw = self._input(requests)
        reply = _Reply()
        with self._lock:
            self.last_phase_ns = None
            if not self._session:
                raise Denied("closed direct worker")
            code = self._lib.nomos_dispatch(self._session, raw, len(raw), c.byref(reply))
            if code == -1:
                raise Denied("frame conflict, budget or authorization rejected")
            if code == -2:
                raise psycopg.errors.ObjectNotInPrerequisiteState("synchronous writer unavailable")
            if code not in (1, 2):
                raise psycopg.OperationalError("uncertain commit, audit original orders and reopen")
            fid = reply.fid.decode("ascii")
            indices = reply.positions[:reply.count]
            if (not FID.fullmatch(fid) or reply.count != len(requests)
                    or sorted(indices) != list(range(len(requests)))):
                raise psycopg.OperationalError("invalid native reply, audit original orders")
            state = "COMMITTED"
            if code == 2:
                # A concurrent worker durably recorded its outcome first. Check
                # the signed winner including order membership before settlement.
                frame, winner, _ = self._read(fid)
                members = self._expand(frame["plan"])
                if (frame["inline"] or winner not in ("COMMITTED", "REJECTED")
                        or members.keys() != set(requests)
                        or [members[r][0] for r in requests] != indices):
                    raise Denied("inconsistent provider winner")
                state = self.reconcile(fid)
                if state != winner:
                    raise Denied("provider winner changed")
            self.last_phase_ns = tuple(reply.timings)
        return [dict(operation_id=fid + format(pos, "02x"), order_id=r[2], state=state)
                for r, pos in zip(requests, indices, strict=True)]
