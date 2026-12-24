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


_SUFFIX = tuple(format(i, "02x") for i in range(128))


def _pack(requests):
    """Freeze and bound the inputs before a single ASCII conversion.

    Rust rejects extra fields and mismatches against the sealed catalog.
    Reject injected line breaks here, before they could form extra requests.
    """
    if type(requests) not in (tuple, list) or not 1 <= len(requests) <= 128:
        raise Denied("expected 1..128 orders")
    pinned = []
    for request in tuple(requests):
        if type(request) not in (tuple, list) or len(request) != 3:
            raise Denied("invalid request shape")
        ledger, principal, job = item = tuple(request)
        if (type(ledger) is not str or type(principal) is not str or type(job) is not str
                or len(ledger) != 32 or len(principal) > 128 or len(job) > 128):
            raise Denied("invalid request")
        pinned.append(item)
    try:
        data = ("\n".join(map("|".join, pinned))+"\n").encode("ascii")
    except UnicodeEncodeError as exc:
        raise Denied("non-ASCII request") from exc
    if data.count(b"\n") != len(pinned):
        raise Denied("invalid request boundary")
    return pinned, data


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
    lib.nomos_dispatch_timed.argtypes = [*lib.nomos_dispatch.argtypes, c.c_uint32]
    lib.nomos_dispatch_timed.restype = c.c_int32
    return lib


def _disconnect(pid, session, close):
    if pid == os.getpid():
        close(session)


class DirectEngine(FrameEngine):
    """Create after forking. Use a new instance after any uncertain commit.

    Only the ordinary dispatch path uses the dedicated connection. Installation,
    independent audit and exceptional recovery still use the control pool.
    """

    def __init__(self, shards, issuer, provider, *, atomic=False, dispatch_timeout_ms=15_000):
        if type(dispatch_timeout_ms) is not int or not 1 <= dispatch_timeout_ms <= 60_000:
            raise ValueError("expected a native dispatch timeout of 1..60000 ms")
        self._timeout_ms = dispatch_timeout_ms
        if not all(isinstance(key, Ed25519PrivateKey) for key in (issuer, provider)):
            raise Denied("direct worker requires Ed25519 keys")
        super().__init__(shards, issuer, provider, atomic=atomic)
        self._pid = os.getpid()
        self.last_phase_ns = None
        self._uncertain = False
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
        requests, raw = _pack(requests)
        reply = _Reply()
        with self._lock:
            self.last_phase_ns = None
            if self._uncertain:
                raise psycopg.OperationalError("uncertain commit, audit original orders and reopen")
            if not self._session:
                raise Denied("closed direct worker")
            code = self._lib.nomos_dispatch_timed(self._session, raw, len(raw), c.byref(reply),
                                                  self._timeout_ms)
            if code == -1:
                raise Denied("frame conflict, budget or authorization rejected")
            if code == -2:
                raise psycopg.errors.ObjectNotInPrerequisiteState("synchronous writer unavailable")
            try:
                fid, indices, state = self._confirmed_reply(code, reply, requests)
            except Exception as exc:
                # The claim may already be durable, including on a losing ticket
                # race. A control-path denial does not undo that hold.
                self._uncertain = True
                self._session = None
                self._disconnect()
                detail = " (native deadline expired)" if code == -4 else ""
                raise psycopg.OperationalError(
                    "uncertain commit, audit original orders and reopen" + detail
                ) from exc
            self.last_phase_ns = tuple(reply.timings)
        return [{"operation_id": fid + _SUFFIX[pos], "order_id": r[2], "state": state}
                for r, pos in zip(requests, indices, strict=True)]

    def _confirmed_reply(self, code, reply, requests):
        if code not in (1, 2):
            raise Denied("unconfirmed native reply")
        fid = reply.fid.decode("ascii")
        indices = reply.positions[:reply.count]
        if (not FID.fullmatch(fid) or reply.count != len(requests)
                or sorted(indices) != list(range(len(requests)))):
            raise Denied("invalid native reply")
        if code == 1:
            return fid, indices, "COMMITTED"
        # A concurrent worker recorded its outcome first. Check the signed
        # winner including order membership before settlement.
        frame, winner, _ = self._read(fid)
        members = self._expand(frame["plan"])
        if (frame["inline"] or winner not in ("COMMITTED", "REJECTED")
                or members.keys() != set(requests)
                or [members[r][0] for r in requests] != indices):
            raise Denied("inconsistent provider winner")
        if self.reconcile(fid) != winner:
            raise Denied("provider winner changed")
        return fid, indices, winner
