"""Agent-facing stdio gateway. A trusted launcher fixes the principal and paths."""

import argparse
import json
import math
import sys

from .keys import load_private
from .ledger import Denied, IDENT, Ledger, VISIBLE

MAX_FRAME = 65536
RESERVE = "nomos_reserve_dispatch"
STATUS = "nomos_dispatch_status"
TOOLS = [
    {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {"order_id": {"type": "string", "pattern": f"^{IDENT.pattern}$"}},
            "required": ["order_id"],
            "additionalProperties": False,
        },
    }
    for name, description in (
        (RESERVE, "Reserve a pre-approved dispatch for the separate worker."),
        (STATUS, "Read the current state of a dispatch for this principal."),
    )
]


def _unique(pairs):
    result = {}
    for field, value in pairs:
        if field in result:
            raise ValueError("duplicate field")
        result[field] = value
    return result


def _number(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


def _error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _tool_result(body, failed=False):
    return {"content": [{"type": "text", "text": json.dumps(body)}], "isError": failed}


class Gateway:
    def __init__(self, ledger, principal, signing_key):
        self.ledger = ledger
        self.principal = principal
        self.key = signing_key
        self.phase = "new"

    def prepare(self, req):
        """Return a validation response or a validated (id, tool, order) tuple."""
        if (not isinstance(req, dict) or req.get("jsonrpc") != "2.0"
                or not isinstance(req.get("method"), str)
                or req.keys() - {"jsonrpc", "id", "method", "params"}
                or ("id" in req and type(req["id"]) not in (int, str))):
            return _error(None, -32600, "Invalid request")
        method = req["method"]
        params = req.get("params", {})
        if "id" not in req:
            # Never perform an operation on behalf of a notification.
            if (method == "notifications/initialized" and self.phase == "starting"
                    and isinstance(params, dict) and not params.keys() - {"_meta"}
                    and isinstance(params.get("_meta", {}), dict)):
                self.phase = "ready"
            return None

        rid = req["id"]
        invalid = _error(rid, -32602, "Invalid parameters")
        if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
            return invalid
        if method == "initialize":
            client = params.get("clientInfo")
            if (self.phase != "new" or not isinstance(params.get("protocolVersion"), str)
                    or not params["protocolVersion"]
                    or not isinstance(params.get("capabilities"), dict)
                    or not isinstance(client, dict)
                    or not all(isinstance(client.get(k), str) for k in ("name", "version"))):
                return invalid
            self.phase = "starting"
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "nomos-dispatch", "version": "2.0.0-dev"},
            }
        elif method == "ping":
            result = {}
        elif self.phase != "ready":
            return _error(rid, -32002, "Not initialized")
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name, args = params.get("name"), params.get("arguments")
            if (params.keys() - {"name", "arguments", "_meta"} or name not in (RESERVE, STATUS)
                    or not isinstance(args, dict) or set(args) != {"order_id"}
                    or not isinstance(args["order_id"], str)
                    or not IDENT.fullmatch(args["order_id"])):
                return invalid
            return rid, name, args["order_id"]
        else:
            return _error(rid, -32601, "Method not found")
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    @staticmethod
    def reply(rid, name, row):
        if row is None:
            result = _tool_result({"error": "denied"}, failed=True)
        else:
            failed = name == RESERVE and row["state"] in ("REVOKED", "EXPIRED", "REJECTED")
            result = _tool_result({k: row[k] for k in VISIBLE}, failed=failed)
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    def execute(self, rid, name, order_id):
        try:
            if name == RESERVE:
                row = self.ledger.reserve(self.principal, order_id, self.key)
            else:
                row = self.ledger.status(self.principal, order_id)
            return self.reply(rid, name, row)
        except Denied:
            return self.reply(rid, name, None)
        except Exception:
            return _error(rid, -32603, "Operation unavailable")

    def handle(self, req):
        prepared = self.prepare(req)
        return self.execute(*prepared) if isinstance(prepared, tuple) else prepared

    def serve(self, source, output):
        while line := source.readline(MAX_FRAME + 1):
            if len(line) > MAX_FRAME or not line.endswith(b"\n"):
                # Drain the entire rejected frame before considering another call.
                while line and not line.endswith(b"\n"):
                    line = source.readline(MAX_FRAME + 1)
                reply = _error(None, -32700, "Invalid frame")
            else:
                try:
                    req = json.loads(line.decode("utf-8"), object_pairs_hook=_unique,
                                     parse_constant=_number, parse_float=_number)
                except (ValueError, RecursionError):
                    reply = _error(None, -32700, "Parse error")
                else:
                    reply = self.handle(req)
            if reply is not None:
                output.write(json.dumps(reply) + "\n")
                output.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--db", required=True)
    parser.add_argument("--signing-key", required=True)
    parser.add_argument("--principal", required=True)
    args = parser.parse_args()
    try:
        gateway = Gateway(Ledger(args.db), args.principal, load_private(args.signing_key))
    except Exception:
        parser.error("Cannot open ledger or signing key")
    gateway.serve(sys.stdin.buffer, sys.stdout)


if __name__ == "__main__":
    main()
