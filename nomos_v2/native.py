"""P2-F trusted worker. A signed frame consumes a bounded set of sealed orders."""

from __future__ import annotations

import asyncio
import ctypes as c
from collections import deque
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import secrets
import sys
import threading
import time
import weakref

import psycopg

from .escrow import EscrowLedger, _digest, _site
from .keys import public_id, sign, verify
from .ledger import Denied
from .postgres import _confirmed

CLAIM = "nomos.frame.claim.v1"
TICKET = "nomos.frame.receipt.v1"
_CALL = c.CFUNCTYPE(c.c_int32, c.py_object, c.c_uint8, c.c_void_p, c.c_size_t)
FID = re.compile("[0-9a-f]{30}")


@_CALL
def _storage(handler, action, address, length):
    # Reuse one FFI trampoline. The context holds a strong reference to
    # this call's handler until Rust returns. Never propagate an exception.
    try:
        return handler(action, address, length)
    except BaseException:
        return -1


@lru_cache(maxsize=1)
def _load():
    name = "libnomos_native.dylib" if sys.platform == "darwin" else "libnomos_native.so"
    path = Path(__file__).resolve().parents[1] / "native/target/release" / name
    lib = c.CDLL(str(path))
    lib.nomos_new.argtypes = [c.c_char_p, c.c_size_t]
    lib.nomos_new.restype = c.c_void_p
    lib.nomos_free.argtypes = [c.c_void_p]
    lib.nomos_free.restype = None
    lib.nomos_plan.argtypes = [c.c_void_p, c.c_char_p, c.c_size_t, c.c_void_p, c.c_size_t]
    lib.nomos_plan.restype = c.c_ssize_t
    lib.nomos_execute.argtypes = [c.c_void_p, c.c_char_p, c.c_size_t, c.c_uint8, _CALL, c.py_object]
    lib.nomos_execute.restype = c.c_int32
    return lib


def _compile(catalogs):
    lib = _load()
    if sum(map(len, catalogs.values())) > 1_000_000:
        raise Denied("native catalog too large")
    catalog = "".join(
        f"{lid}|{r['order_id']}|{r['principal']}|{r['carrier']}|{r['amount']}\n"
        for lid, rows in catalogs.items()
        for r in rows
    ).encode("ascii")
    ptr = lib.nomos_new(catalog, len(catalog))
    if not ptr:
        raise Denied("catalog compilation failed")
    return ptr


def _books(shards):
    if (
        not 1 <= len(shards) <= 64
        or any(not isinstance(s, EscrowLedger) for s in shards)
        or len({s.ledger_id for s in shards}) != len(shards)
        or len({(s._expected_site, s.require_sync) for s in shards}) != 1
    ):
        raise Denied("distinct sealed ledgers on one spending database required")
    return sorted(shards, key=lambda s: s.ledger_id)


def _catalog(db, books):
    """Pin ordinal interpretation to the authenticated catalog, site and roles."""
    catalogs, scope, identity = {}, hashlib.sha256(), None
    site = _site(db)
    for shard in books:
        slot = shard._slot(db)
        lid = shard.ledger_id
        p = db.execute("SELECT * FROM nomos_pg.policy WHERE ledger_id=%s", (lid,)).fetchone()
        roles = (site, slot["root_id"], slot["authority"], p["issuer"], p["provider"], p["ttl"])
        if (
            identity is not None
            and identity != roles
            or slot["site"] != site
            or site != shard._expected_site
            or p["revision"] != 1
            or shard._catalog_principal not in (None, slot["principal"])
        ):
            raise Denied("incompatible native scope")
        identity = roles
        rows = db.execute(
            """SELECT order_id,principal,carrier,amount FROM nomos_pg.orders
            WHERE ledger_id=%s ORDER BY order_id COLLATE "C" """,
            (lid,),
        ).fetchall()
        orders = {
            r["order_id"]: {k: r[k] for k in ("principal", "carrier", "amount")} for r in rows
        }
        if not rows or _digest(orders) != slot["catalog"]:
            raise Denied("invalid sealed catalog")
        scope.update(json.dumps([*roles, lid, slot["catalog"]], separators=(",", ":")).encode())
        catalogs[lid] = rows
    return scope.hexdigest(), catalogs, identity[3:5]


def _check_request(request):
    # Bound user fields before joining them. Rust performs exact membership
    # and principal checks against a catalog of canonical ASCII identifiers.
    if type(request) not in (list, tuple) or len(request) != 3:
        raise Denied("invalid request shape")
    fields = tuple(request)
    for v in fields:
        if type(v) is not str or not 1 <= len(v) <= 128 or not v.isascii() or "|" in v or "\n" in v:
            raise Denied("invalid request")
    return fields


class FrameEngine:
    """One root on one physical spending pair. Only a trusted service holds both keys."""

    @staticmethod
    def install(shards):
        """Admin only. Bind unused books under a writer fence. Never reset used bits."""
        books = _books(shards)
        with books[0].transaction() as db:
            db.execute("SELECT pg_advisory_xact_lock(722433910)")
            db.execute("LOCK TABLE nomos_pg.operations IN SHARE ROW EXCLUSIVE MODE")
            db.execute(Path(__file__).with_suffix(".sql").read_text(encoding="utf8"))
            scope, catalogs, _ = _catalog(db, books)
            # A failed native build or an unsupported catalog must leave legacy access intact.
            _load().nomos_free(_compile(catalogs))
            for lid in catalogs:
                p = db.execute(
                    """SELECT held,committed FROM nomos_pg.policy
                            WHERE ledger_id=%s FOR UPDATE""",
                    (lid,),
                ).fetchone()
                existing = db.execute(
                    "SELECT scope FROM nomos_pg.frame_books WHERE ledger_id=%s", (lid,)
                ).fetchone()
                if existing:
                    if existing["scope"] != scope:
                        raise Denied("cannot regroup a bound book")
                    continue
                if (
                    p["held"]
                    or p["committed"]
                    or db.execute(
                        "SELECT 1 FROM nomos_pg.operations WHERE ledger_id=%s LIMIT 1", (lid,)
                    ).fetchone()
                ):
                    raise Denied("cannot convert a ledger with history")
                db.execute("INSERT INTO nomos_pg.frame_books VALUES (%s,%s)", (lid, scope))
                db.execute(
                    """INSERT INTO nomos_pg.frame_pages(ledger_id,page,prices,repetitions)
                    SELECT %s,pos/128,
                       CASE WHEN min(amount)=max(amount) THEN ARRAY[min(amount)]
                            ELSE array_agg(amount ORDER BY pos) END,
                       CASE WHEN min(amount)=max(amount) AND count(*)>1 THEN count(*) END
                    FROM (
                        SELECT row_number() OVER (ORDER BY order_id COLLATE "C")-1 AS pos,amount
                        FROM nomos_pg.orders WHERE ledger_id=%s
                    ) ordinals GROUP BY pos/128""",
                    (lid, lid),
                )

    def __init__(self, shards, issuer, provider, *, atomic=False):
        books = _books(shards)
        self.db = books[0]
        if type(atomic) is not bool:
            raise Denied("invalid mode")
        self.atomic = atomic
        self._issuer, self._provider = issuer, provider
        self._public = issuer.public_key()
        self._verifier = provider.public_key()
        with self.db.transaction() as db:
            self.scope, self._rows, roles = _catalog(db, books)
            if roles != (public_id(self._public), public_id(self._verifier)):
                raise Denied("worker identity mismatch")
            bound = db.execute(
                "SELECT ledger_id FROM nomos_pg.frame_books WHERE scope=%s", (self.scope,)
            ).fetchall()
            if {r["ledger_id"] for r in bound} != self._rows.keys():
                raise Denied("unbound native scope")
        self._lock = threading.Lock()
        self._lib = _load()
        self._ptr = _compile(self._rows)
        self._release = weakref.finalize(self, self._lib.nomos_free, self._ptr)
        scope = "nomos_pg.require_sync(%s)" if self.db.require_sync else "%s"
        self._sql = {
            "claim": f"SELECT nomos_pg.frame_claim({scope},%s,%s,%s,%s,%s) AS answer",
            "record": f"SELECT nomos_pg.frame_record({scope},%s,%s,%s,%s,%s,%s) AS answer",
            "finish": f"SELECT nomos_pg.frame_finish({scope},%s,%s,%s,%s,%s,%s) AS answer",
        }

    def close(self):
        with self._lock:
            self._release()
            self._ptr = None

    def _input(self, requests):
        if type(requests) not in (tuple, list) or not 1 <= len(requests) <= 128:
            raise Denied("expected 1..128 orders")
        requests = [_check_request(r) for r in requests]
        raw = "".join("|".join(r) + "\n" for r in requests).encode("ascii")
        return requests, raw

    def _plan(self, requests):
        requests, raw = self._input(requests)
        out = c.create_string_buffer(8192)
        with self._lock:
            n = self._lib.nomos_plan(self._ptr, raw, len(raw), out, len(out))
        if n <= 0 or n > len(out):
            raise Denied("native plan rejected")
        body = out.raw[:n].decode("ascii")
        members = self._expand(body)
        if len(requests) != len(members) or set(requests) != set(members):
            raise Denied("wrong plan membership")
        return requests, body, members

    def _expand(self, plan):
        """Independent interpretation of the signed positions for recovery and audit."""
        try:
            parts = json.loads(plan)
        except (ValueError, TypeError, RecursionError) as exc:
            raise Denied("invalid plan") from exc
        members, previous = {}, ""
        if type(parts) is not list or not 1 <= len(parts) <= 64:
            raise Denied("invalid plan")
        for part in parts:
            if type(part) is not list or len(part) != 3:
                raise Denied("invalid plan entry")
            lid, cost, slots = part
            if (
                type(lid) is not str
                or lid not in self._rows
                or lid <= previous
                or type(cost) is not int
                or type(slots) is not list
                or not 1 <= len(slots) <= 128 - len(members)
            ):
                raise Denied("invalid group")
            previous, total = lid, 0
            rows = self._rows[lid]
            for pos in slots:
                if type(pos) is not int or not 0 <= pos < len(rows):
                    raise Denied("unknown position")
                r = rows[pos]
                key = (lid, r["principal"], r["order_id"])
                if key in members:
                    raise Denied("duplicate member")
                members[key] = (len(members), pos, r)
                total += r["amount"]
            if total != cost:
                raise Denied("wrong total")
        return members

    def _write(self, db, action, frame, *extra):
        args = (self.scope, frame["fid"], frame["issued"], frame["plan"], frame["sig"], *extra)
        try:
            with _confirmed(db):
                return db.execute(self._sql[action], args).fetchone()["answer"]
        except psycopg.Error as e:
            if e.sqlstate in ("N0010", "23505"):
                raise Denied("frame conflict, budget or authorization rejected") from e
            raise

    def _sign(self, plan, inline):
        frame = dict(
            scope=self.scope,
            fid=secrets.token_hex(15),
            issued=int(time.time()),
            plan=plan,
            inline=int(inline),
        )
        sig = sign(self._issuer, CLAIM, frame)
        if not verify(self._public, CLAIM, frame, sig):
            raise Denied("issuer check failed")
        return dict(frame, sig=sig)

    def _receipt(self, frame, result):
        payload = dict(frame, result=result)
        proof = sign(self._provider, TICKET, payload)
        if not verify(self._verifier, TICKET, payload, proof):
            raise Denied("provider check failed")
        return proof

    def _verify(self, row):
        frame = dict(
            scope=self.scope,
            fid=row["fid"],
            issued=row["issued"],
            plan=row["plan"],
            inline=int(row["inline"]),
        )
        if not verify(self._public, CLAIM, frame, row["sig"]):
            raise Denied("invalid claim")
        frame["sig"] = row["sig"]
        outcome = row["outcome"]
        if outcome and not verify(
            self._verifier, TICKET, dict(frame, result=outcome), row["proof"]
        ):
            raise Denied("invalid ticket")
        if row["inline"] and (outcome != "COMMITTED" or not row["settled"]):
            raise Denied("incomplete atomic execution")
        return frame

    _select = """SELECT c.*,t.outcome,t.proof,(s.fid IS NOT NULL) AS settled
                 FROM nomos_pg.frame_claims c LEFT JOIN nomos_pg.frame_tickets t USING(fid)
                 LEFT JOIN nomos_pg.frame_settled s USING(fid) WHERE c.scope=%s"""

    def _read(self, fid):
        if type(fid) is not str or not FID.fullmatch(fid):
            raise Denied("invalid frame ID")
        with self.db.transaction() as db:
            return self._recover(db, fid)

    def _recover(self, db, fid):
        row = db.execute(self._select + " AND c.fid=%s", (self.scope, fid)).fetchone()
        if not row:
            raise Denied("unknown claim")
        frame = self._verify(row)
        first = next(iter(self._expand(frame["plan"])))[0]
        # A previous writer may have lost its synchronous commit confirmation.
        # Even a replay forces fresh WAL, covering the evidence we just read.
        if (
            db.execute("UPDATE nomos_pg.policy SET held=held WHERE ledger_id=%s", (first,)).rowcount
            != 1
        ):
            raise Denied("missing policy")
        return frame, row["outcome"], row["proof"]

    def claim(self, requests):
        _, plan, _ = self._plan(requests)
        frame = self._sign(plan, False)
        with self.db.pool.connection() as db:
            self._write(db, "claim", frame, None)
        return frame["fid"]

    def _issue(self, fid, result):
        frame, old, _ = self._read(fid)
        if old:
            return old
        proof = self._receipt(frame, result)
        with self.db.pool.connection() as db:
            if self._write(db, "record", frame, result, proof):
                return result
        _, old, _ = self._read(fid)
        if not old:
            raise Denied("no durable evidence")
        return old

    def record(self, fid):
        return self._issue(fid, "COMMITTED")

    def reconcile(self, fid):
        frame, result, proof = self._read(fid)
        if not result:
            raise Denied("no durable evidence")
        with self.db.pool.connection() as db:
            return self._write(db, "finish", frame, result, proof)

    def refuse_if_absent(self, fid):
        self._issue(fid, "REJECTED")
        return self.reconcile(fid)

    def run(self, requests):
        """Rust chooses the next transition only after a confirmed adapter response."""
        requests, raw = self._input(requests)
        frame = members = proof = error = None

        def adapter(action, address, length):
            nonlocal frame, members, proof, error
            try:
                if action in (1, 5):
                    plan = c.string_at(address, length).decode("ascii")
                    members = self._expand(plan)
                    if len(requests) != len(members) or set(requests) != members.keys():
                        raise Denied("wrong plan membership")
                    frame = self._sign(plan, action == 5)
                    if action == 5:
                        proof = self._receipt(frame, "COMMITTED")
                    ack = self._write(db, "claim", frame, proof)
                    return 1 if ack == ("COMMITTED" if action == 5 else "CLAIMED") else -1
                if action == 2:
                    proof = self._receipt(frame, "COMMITTED")
                    issued = self._write(db, "record", frame, "COMMITTED", proof)
                    return 1 if issued is True else (2 if issued is False else -1)
                if action == 3:
                    ack = self._write(db, "finish", frame, "COMMITTED", proof)
                    return 1 if ack == "COMMITTED" else -1
                if action == 4:
                    # Reuse this connection even when the caller has a one-slot pool.
                    with _confirmed(db), db.transaction():
                        if self.db.require_sync:
                            db.execute("SELECT nomos_pg.require_sync(%s)", (self.scope,))
                        winner, status, sig = self._recover(db, frame["fid"])
                    if winner != frame or status not in ("COMMITTED", "REJECTED"):
                        raise Denied("missing provider winner")
                    ack = self._write(db, "finish", winner, status, sig)
                    return {"COMMITTED": 1, "REJECTED": 3}.get(ack, -1)
                return -1
            except BaseException as exc:
                # Never let an exception cross ctypes or become a successful ACK.
                error = exc
                return -1

        with self._lock, self.db.pool.connection() as db:
            code = self._lib.nomos_execute(self._ptr, raw, len(raw), self.atomic, _storage, adapter)
        if error is not None:
            raise error
        if code not in (1, 3):
            raise Denied("native execution denied or uncertain, audit original orders")
        result = "COMMITTED" if code == 1 else "REJECTED"
        return [
            dict(
                operation_id=frame["fid"] + format(members[key][0], "02x"),
                order_id=key[2],
                state=result,
            )
            for key in requests
        ]

    def audit(self):
        """Rebuild every order, bit, held and spent amount in a consistent point-in-time view."""
        with self.db.transaction() as db:
            # Serialize with writers in the same global order as claim and finish.
            policies = db.execute(
                """SELECT * FROM nomos_pg.policy WHERE ledger_id=ANY(%s)
                       ORDER BY ledger_id COLLATE "C" FOR NO KEY UPDATE""",
                (list(self._rows),),
            ).fetchall()
            records = db.execute(self._select, (self.scope,)).fetchall()
            pages = db.execute(
                """SELECT * FROM nomos_pg.frame_pages WHERE ledger_id=ANY(%s)""",
                (list(self._rows),),
            ).fetchall()
        balances = {lid: [0, 0] for lid in self._rows}
        bits = {
            (lid, i // 128): 0 for lid, rows in self._rows.items() for i in range(0, len(rows), 128)
        }
        out = {}
        for row in records:
            frame = self._verify(row)
            for (lid, _, job), (idx, pos, r) in self._expand(frame["plan"]).items():
                if (lid, job) in out:
                    raise Denied("order repeated")
                state = row["outcome"] if row["settled"] else "CLAIMED"
                if state != "REJECTED":
                    balances[lid][int(state == "COMMITTED")] += r["amount"]
                bits[lid, pos // 128] |= 1 << (127 - pos % 128)
                out[lid, job] = dict(r, operation_id=frame["fid"] + format(idx, "02x"), state=state)
        if {p["ledger_id"]: [p["held"], p["committed"]] for p in policies} != balances:
            raise Denied("balance mismatch")
        for page in pages:
            lid, num = page["ledger_id"], page["page"]
            prices = page["prices"] * (page["repetitions"] or 1)
            if bits.pop((lid, num), None) != int(page["used"], 2) or prices != [
                r["amount"] for r in self._rows[lid][128 * num : 128 * num + 128]
            ]:
                raise Denied("page mismatch")
        if bits:
            raise Denied("missing page")
        return out


class FrameQueue:
    """Coalesce already-ready requests from a trusted service on one event loop."""

    def __init__(self, engine, *, backlog=2048):
        if type(backlog) is not int or backlog < 128:
            raise ValueError("invalid backlog")
        self.engine, self.backlog = engine, backlog
        self.loop = asyncio.get_running_loop()
        self._pending, self._busy = deque(), set()
        self._runner, self._closed = None, False

    async def execute(self, ledger, principal, job):
        if self._closed or asyncio.get_running_loop() is not self.loop:
            raise RuntimeError("queue unavailable")
        if len(self._busy) >= self.backlog:
            raise RuntimeError("queue full")
        # Keep the event loop cheap. Full syntax and authorization checks
        # run once in the native worker before any plan can be signed.
        if type(ledger) is not str or type(job) is not str or type(principal) is not str:
            raise Denied("invalid request")
        request = (ledger, principal, job)
        key = (ledger, job)
        if key in self._busy:
            raise Denied("already scheduled")
        self._busy.add(key)
        future = self.loop.create_future()
        self._pending.append((request, future))
        if self._runner is None:
            self._runner = self.loop.create_task(self._drain())
        return await future

    async def _drain(self):
        batch = []
        try:
            while self._pending:
                batch = []
                while self._pending and len(batch) < 128:
                    req, f = self._pending.popleft()
                    if f.cancelled():
                        self._busy.remove((req[0], req[2]))
                    else:
                        batch.append((req, f))
                if not batch:
                    continue
                try:
                    rows = await asyncio.to_thread(self.engine.run, [r for r, _ in batch])
                    if len(rows) != len(batch) or any(
                        row["order_id"] != req[2] or row["state"] not in ("COMMITTED", "REJECTED")
                        for (req, _), row in zip(batch, rows)
                    ):
                        raise RuntimeError("inconsistent frame result")
                except Exception as exc:
                    for _, f in batch:
                        if not f.done():
                            f.set_exception(exc)
                else:
                    for (_, f), row in zip(batch, rows, strict=True):
                        if not f.done():
                            f.set_result(row)
                for req, _ in batch:
                    self._busy.remove((req[0], req[2]))
        except asyncio.CancelledError:
            self._closed = True
            for _, f in (*batch, *self._pending):
                if not f.done():
                    f.set_exception(RuntimeError("worker cancelled, audit the original orders"))
            self._busy.clear()
            self._pending.clear()
            raise
        finally:
            self._runner = None

    async def close(self):
        self._closed = True
        if self._runner is not None:
            await asyncio.shield(self._runner)
