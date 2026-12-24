"""Per-user, standard-library-only stdio relay for one trusted Cheokdo broker.

Install after the operator starts the separate service. No credentials, database
driver, private keys or execution policy are installed with the MCP clients.
"""
import argparse
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import tempfile
import tomllib

HOME = Path.home()
ROOT = HOME / "Library/Application Support/Cheokdo Shared MCP"
CONFIGS = {
    "codex": Path(os.environ.get("CODEX_HOME") or HOME / ".codex") / "config.toml",
    "claude": HOME / "Library/Application Support/Claude/claude_desktop_config.json",
    "cursor": HOME / ".cursor/mcp.json",
}
NAME = "cheokdo_shared"
TOOLS = {"cheokdo_budget", "cheokdo_order_status", "cheokdo_execute_order",
         "cheokdo_reconcile_order"}
LIMIT = 65536


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), "Duplicate JSON field")
    return result


def finite(value):
    n = float(value)
    check(math.isfinite(n), "Non-finite number")
    return n


def decode(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=finite, parse_constant=finite)


def encode(obj):
    return (json.dumps(obj, separators=(",", ":"), allow_nan=False) + "\n").encode()


def peer_uid(conn):
    if sys.platform == "linux":
        cred = struct.Struct("iII")
        return cred.unpack(conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, cred.size))[1]
    if sys.platform == "darwin":
        uid, gid = ctypes.c_uint(), ctypes.c_uint()
        native = ctypes.CDLL(None, use_errno=True).getpeereid
        native.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_uint),
                           ctypes.POINTER(ctypes.c_uint))
        native.restype = ctypes.c_int
        check(native(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0,
              "Cannot verify the broker")
        return uid.value
    raise ValueError("Missing Unix peer credentials")


def exchange(path, uid, scope, line):
    """Exactly one authenticated transport attempt, including on a lost reply."""
    check(0 < len(line) <= LIMIT and line.endswith(b"\n") and line.count(b"\n") == 1,
          "Invalid frame")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(60)
        conn.connect(str(path))
        check(peer_uid(conn) == uid, "Wrong broker account")
        conn.sendall(scope.encode("ascii") + b" " + line)
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as stream:
            reply = stream.readline(LIMIT + 1)
            check(not reply or len(reply) <= LIMIT and reply.endswith(b"\n"), "Invalid reply")
            return reply


def response(reply, rid):
    obj = decode(reply)
    check(isinstance(obj, dict) and obj.get("jsonrpc") == "2.0"
          and type(obj.get("id")) is type(rid) and obj["id"] == rid
          and (("result" in obj) != ("error" in obj)), "Unmatched broker response")
    return obj


def error(rid, code, message):
    return encode({"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}})


def relay(path, uid, scope, line):
    try:
        req = decode(line)
        check(isinstance(req, dict) and req.get("jsonrpc") == "2.0"
              and isinstance(req.get("method"), str), "Invalid call")
        if "id" in req:
            rid = req["id"]
            check((type(rid) is str and len(rid) <= 256)
                  or (type(rid) is int and -(2**63) <= rid < 2**63), "Invalid ID")
    except (ValueError, RecursionError):
        return error(None, -32600, "Invalid request")
    try:
        reply = exchange(path, uid, scope, line)
        if "id" not in req:
            return b""
        response(reply, req["id"])
        return reply
    except (OSError, ValueError, RecursionError, AttributeError):
        if "id" not in req:
            return b""
        return error(req["id"], -32000,
                     "Unconfirmed broker response. Check the original order before any new request.")


def serve(path, uid, scope):
    source, sink = sys.stdin.buffer, sys.stdout.buffer
    while line := source.readline(LIMIT + 1):
        if len(line) > LIMIT or not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):
                line = source.readline(LIMIT + 1)
            reply = error(None, -32700, "Invalid frame")
        else:
            reply = relay(path, uid, scope, line)
        if reply:
            sink.write(reply)
            sink.flush()


def health(path, uid, scope):
    def request(rid, method, params):
        data = encode(dict(id=rid, method=method, params=params, jsonrpc="2.0"))
        return response(exchange(path, uid, scope, data), rid)["result"]

    tools = request(1, "tools/list", {})["tools"]
    check(len(tools) == len(TOOLS) and {t["name"] for t in tools} == TOOLS, "Wrong broker tools")
    result = request(2, "tools/call", dict(name="cheokdo_budget", arguments={}))
    check(result["isError"] is False and result["content"][0]["type"] == "text",
          "Budget query failed")
    data = decode(result["content"][0]["text"].encode("utf-8"))
    check(data["state"] == "ACTIVE"
          and all(type(data[k]) is int and data[k] >= 0
                  for k in ("budget", "available", "committed", "held"))
          and data["available"] + data["committed"] + data["held"] == data["budget"],
          "Inconsistent budget")


def binding(path, uid, scope):
    check(isinstance(path, str) and Path(path).is_absolute() and "\0" not in path,
          "Use an absolute Unix socket path")
    check(type(uid) is int and 0 < uid < 2**32 - 1 and uid not in (os.getuid(), os.geteuid()),
          "Use a separate non-root broker account")
    check(isinstance(scope, str) and re.fullmatch("[0-9a-f]{64}", scope), "Invalid scope")
    return dict(path=path, uid=uid, scope=scope)


def registration(path, uid, scope):
    return {"command": sys.executable,
            "args": ["-I", "-B", str(ROOT / "shared_client.py"), "serve",
                     "--socket", path, "--service-uid", str(uid), "--scope", scope]}


def read(path):
    check(path.is_absolute() and not path.is_symlink(), "Expected a regular absolute file path")
    if not path.exists():
        return None
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid(), "Unowned or invalid file")
    return path.read_bytes()


def atomic(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def prepare(key, path, desired):
    old = read(path)
    codex = key == "codex"
    if codex:
        original = (old or b"").decode("utf-8")
        obj = tomllib.loads(original)
    else:
        obj = decode(old if old is not None else b"{}")
    check(isinstance(obj, dict), "Invalid settings")
    servers = obj.setdefault("mcp_servers" if codex else "mcpServers", {})
    check(isinstance(servers, dict), "Invalid MCP configuration")
    if NAME in servers:
        check(servers[NAME] == desired, "Conflicting shared server in " + key)
        return path, old, old
    servers[NAME] = desired
    if codex:
        block = f"[mcp_servers.{NAME}]\n" + "".join(
            k + " = " + json.dumps(v, ensure_ascii=False) + "\n" for k, v in desired.items())
        updated = original + ("\n\n" if original else "") + block
        check(tomllib.loads(updated) == obj, "Unexpected Codex settings change")
        return path, old, updated.encode("utf-8")
    return path, old, (json.dumps(obj, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()


@contextmanager
def lock():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = ROOT.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
          "Expected a private user-owned directory")
    fd = os.open(ROOT / "install.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def manage(action, pin=None):
    with lock():
        saved = ROOT / "binding.json"
        source = Path(__file__).read_bytes()
        if action == "status":
            pin = binding(**decode(read(saved) or b"{}"))
        else:
            pin = binding(**pin)
        changes = []
        for p, new in ((ROOT / "shared_client.py", source), (saved, encode(pin))):
            old = read(p)
            check(old is None or old == new, "Different relay or binding already installed")
            changes.append((p, old, new))
        desired = registration(**pin)
        changes.extend(prepare(key, path, desired) for key, path in CONFIGS.items())
        check(action == "install" or all(old == new for _, old, new in changes),
              "Client registration missing or modified")
        health(**pin)
        applied = []
        try:
            for p, old, new in changes:
                if old == new:
                    continue
                if old is not None:
                    backup = ROOT / ("backup-" + p.name + "-" + hashlib.sha256(old).hexdigest())
                    atomic(backup, old)
                check(read(p) == old, "Settings changed during installation")
                atomic(p, new)
                applied.append((p, old, new))
            check(all(read(p) == new for p, _, new in changes), "Concurrent settings edit")
        except BaseException:
            for p, old, new in reversed(applied):
                if read(p) == new:
                    if old is None:
                        p.unlink()
                    else:
                        atomic(p, old)
            raise
    print(json.dumps(dict(server=NAME, clients=list(CONFIGS), health="ok", scope=pin["scope"])))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("status")
    for name in ("install", "serve"):
        sub = actions.add_parser(name, allow_abbrev=False)
        sub.add_argument("--socket", dest="path", required=True)
        sub.add_argument("--service-uid", dest="uid", required=True, type=int)
        sub.add_argument("--scope", required=True)
    args = vars(parser.parse_args())
    action = args.pop("action")
    os.umask(0o077)
    try:
        check(os.getuid() == os.geteuid() != 0, "Run as the desktop user")
        if action == "serve":
            serve(**binding(**args))
        else:
            check(sys.platform == "darwin", "Install on the Mac")
            manage(action, args)
    except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError, AttributeError):
        parser.exit(1, "Check broker identity, scope, health, Python and client settings. No automatic retry.\n")


if __name__ == "__main__":
    main()
