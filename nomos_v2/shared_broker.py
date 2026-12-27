"""Local P2-H dispatch gateway. Authentication is by OS user, not app label.

One request per connection. The relay prefixes the expected immutable scope.
The broker never accepts a DSN, charge, receipt, principal or URL over MCP.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import threading

from .gateway import MAX_FRAME, _error, _number, _tool_result, _unique
from .ledger import Denied, IDENT


SCOPE = re.compile(r"[0-9a-f]{64}")
METHODS = {
    "cheokdo_budget": ("budget", "Read shared KRW budget: held, committed, available."),
    "cheokdo_order_status": ("status", "Read a sealed dispatch order's status. No execution."),
    "cheokdo_execute_order": ("execute", "Execute a pre-approved dispatch once (incurs real cost). "
                              "On PENDING/disconnect use status+reconcile only."),
    "cheokdo_reconcile_order": ("reconcile", "Verify a receipt or look it up and settle. "
                                "Never submits or cancels."),
}
# 2026-12-28 P-05 (SCULTA_MCP_DIET): annotations(클라이언트 힌트) 제거 + 설명 1문장.
# 보안 경계는 아래 handle()의 METHODS·IDENT.fullmatch(args) 서버 검증과 원장이 그대로
# 담당한다 (Client names are not identities, docs/shared-mcp.md).
def _tool(name: str, op: str, desc: str) -> dict:
    schema = {"type": "object", "additionalProperties": False}
    if op != "budget":
        schema["properties"] = {"order_id": {"type": "string"}}
        schema["required"] = ["order_id"]
    else:
        schema["properties"] = {}
    return {"name": name, "description": desc, "inputSchema": schema}


TOOLS = [_tool(name, op, desc) for name, (op, desc) in METHODS.items()]


def handle(service, raw):
    """Only a bounded ID-bearing JSON-RPC call may result in a side effect."""
    try:
        req = json.loads(raw.decode("utf8"), object_pairs_hook=_unique,
                         parse_constant=_number, parse_float=_number)
    except (ValueError, RecursionError, OverflowError):
        return _error(None, -32700, "Invalid JSON")
    if (type(req) is not dict or req.get("jsonrpc") != "2.0"
            or type(req.get("method")) is not str
            or req.keys() - {"method", "id", "jsonrpc", "params"}):
        return _error(None, -32600, "Invalid request")
    if "id" not in req:
        return None
    rid = req["id"]
    if not ((type(rid) is str and len(rid) <= 256) or
            (type(rid) is int and -(2**63) <= rid < 2**63)):
        return _error(None, -32600, "Invalid request ID")
    method = req["method"]
    params = req.get("params", {})
    invalid = _error(rid, -32602, "Invalid parameters")
    if type(params) is not dict or type(params.get("_meta", {})) is not dict:
        return invalid
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "cheokdo-shared", "version": "2.0.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments", {})
        if (params.keys() - {"name", "arguments", "_meta"} or type(name) is not str
                or name not in METHODS or type(args) is not dict):
            return invalid
        op = METHODS[name][0]
        job = args.get("order_id")
        if op == "budget":
            if args:
                return invalid
        elif set(args) != {"order_id"} or type(job) is not str or not IDENT.fullmatch(job):
            return invalid
        try:
            outcome = service.call(op, job)
            result = _tool_result(outcome, failed=op == "execute" and outcome["state"] == "REJECTED")
        except Denied:
            result = _tool_result({"error": "denied"}, failed=True)
        except Exception:
            # A transport exception cannot prove that a dispatch was refused.
            return _error(rid, -32603, "Unavailable. Check the original order before any further action.")
    else:
        return _error(rid, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def peer_uid(conn):
    if sys.platform == "linux":
        return struct.unpack("iII", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                    struct.calcsize("iII")))[1]
    if sys.platform == "darwin":
        get = ctypes.CDLL(None, use_errno=True).getpeereid
        get.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
        get.restype = ctypes.c_int
        uid, gid = ctypes.c_uint(), ctypes.c_uint()
        if get(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0:
            return uid.value
    raise PermissionError("peer authentication unavailable")


def _request(conn, service, uid):
    with conn:
        try:
            if peer_uid(conn) != uid:
                return
            conn.settimeout(5)
            prefix = service.scope.encode("ascii") + b" "
            with conn.makefile("rb") as stream:
                line = stream.readline(len(prefix) + MAX_FRAME + 1)
            if (not line.endswith(b"\n") or not line.startswith(prefix)
                    or len(line) > len(prefix) + MAX_FRAME):
                return
            reply = handle(service, line[len(prefix):])
            if reply is not None:
                conn.sendall(json.dumps(reply, allow_nan=False).encode("ascii") + b"\n")
        except OSError:
            # Never retry an effect because the local client lost its reply.
            pass


@contextmanager
def _listen(path, *, separate_user):
    parent = path.parent.lstat()
    if (not path.is_absolute() or not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != os.geteuid() or parent.st_mode & 0o027
            or (separate_user and not parent.st_mode & 0o010)):
        raise PermissionError("expected service-owned private socket directory")
    # A held lock distinguishes another live instance from a crash. Never
    # replace an unrelated file, symlink or a socket that still accepts peers.
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
    with os.fdopen(os.open(str(path) + ".lock", flags, 0o600), "rb+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(path):
            old = path.lstat()
            if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.geteuid():
                raise PermissionError("unexpected listener path")
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(1)
                try:
                    probe.connect(str(path))
                except ConnectionRefusedError:
                    if not os.path.samestat(old, path.lstat()):
                        raise PermissionError("socket changed")
                    path.unlink()
                else:
                    raise PermissionError("listener already running")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(path))
            bound = path.lstat()
            try:
                if separate_user and bound.st_gid != parent.st_gid:
                    raise PermissionError("use a setgid socket directory with a dedicated group")
                path.chmod(0o660)
                server.listen(192)
                server.settimeout(0.25)
                yield server
            finally:
                try:
                    if os.path.samestat(bound, path.lstat()):
                        path.unlink()
                except FileNotFoundError:
                    pass


def serve(service, socket_path, client_uid, *, stop=None, ready=None):
    """Trusted code injects one sealed ledger and one local client identity."""
    if not SCOPE.fullmatch(service.scope) or type(client_uid) is not int or not 0 < client_uid < 2**32-1:
        raise ValueError("invalid identity")
    if stop is None:
        stop = threading.Event()
    slots = threading.BoundedSemaphore(192)

    def task(conn):
        try:
            _request(conn, service, client_uid)
        finally:
            slots.release()

    with (_listen(Path(socket_path), separate_user=client_uid != os.geteuid()) as server,
          ThreadPoolExecutor(max_workers=24) as pool):
        if ready is not None:
            ready.set()
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            if not slots.acquire(blocking=False):
                conn.close()
                continue
            try:
                pool.submit(task, conn)
            except BaseException:
                conn.close()
                slots.release()
                raise
