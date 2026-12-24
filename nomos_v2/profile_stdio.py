"""Advisory-only MCP server for one operator-selected local action profile."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import stat
import sys

from mcp_server import _error, serve, verify_action
from .action_profile import Decision, Profile, _MAX_BYTES, compile_profile


TOOL = "cheokdo_check_profile"
_DEFINITION = {
    "name": TOOL,
    "description": ("Check a proposed call against a fixed local profile and advisory rules. "
                    "No tool is invoked. Neither review nor deny permits execution."),
    "inputSchema": {
        "type": "object", "additionalProperties": False,
        "properties": {
            "tool_name": {"type": "string", "minLength": 1, "maxLength": 128},
            "arguments": {"type": "object"},
        },
        "required": ["tool_name", "arguments"],
    },
    "annotations": {"readOnlyHint": True, "destructiveHint": False,
                    "openWorldHint": False, "idempotentHint": True},
}
MAX_REQUESTS = 16384


def assess(profile: Profile, tool_name: str, arguments: dict) -> Decision:
    """The advisory verifier may only restrict an existing profile verdict."""
    decision = profile.check(tool_name, arguments)
    if decision.verdict == "deny":
        return decision
    try:
        if verify_action(tool_name, arguments, resolve_dns=False).allowed is True:
            return decision
    except Exception:
        return Decision("deny", "advisory_unavailable", profile.policy_sha256)
    return Decision("deny", "advisory_denied", profile.policy_sha256)


class Session:
    def __init__(self, profile: Profile):
        self._profile = profile
        self._phase = "new"
        self._seen = set()

    def __call__(self, req):
        if (type(req) is not dict or req.get("jsonrpc") != "2.0"
                or type(req.get("method")) is not str or not req["method"]
                or req.keys() - {"jsonrpc", "method", "id", "params"}):
            return _error(None, -32600, "Invalid request")
        method, params = req["method"], req.get("params", {})
        valid = type(params) is dict and type(params.get("_meta", {})) is dict
        if "id" not in req:
            if (method == "notifications/initialized" and self._phase == "starting"
                    and valid and not params.keys() - {"_meta"}):
                self._phase = "ready"
            return None

        rid = req["id"]
        if not ((type(rid) is int and -(2**63) <= rid < 2**63)
                or (type(rid) is str and 0 < len(rid) <= 256 and rid.strip())):
            return _error(None, -32600, "Invalid request ID")
        if rid in self._seen:
            return _error(rid, -32600, "Duplicate request ID")
        # Never silently evict a previously accepted ID within the session.
        if len(self._seen) >= MAX_REQUESTS:
            return _error(rid, -32000, "Session capacity reached. Reconnect.")
        self._seen.add(rid)
        invalid = _error(rid, -32602, "Invalid parameters")
        if not valid:
            return invalid
        if method == "initialize":
            client = params.get("clientInfo")
            if (self._phase != "new" or type(client) is not dict
                    or type(params.get("capabilities")) is not dict
                    or type(params.get("protocolVersion")) is not str
                    or not params["protocolVersion"].strip()
                    or not all(type(client.get(k)) is str and client[k].strip()
                               for k in ("name", "version"))):
                return invalid
            self._phase = "starting"
            result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "cheokdo-profile", "version": "1.0.0"}}
        elif method == "ping":
            result = {}
        elif self._phase != "ready":
            return _error(rid, -32002, "Not initialized")
        elif method == "tools/list":
            result = {"tools": [_DEFINITION]}
        elif method == "tools/call":
            args = params.get("arguments")
            if (params.keys() - {"name", "arguments", "_meta"} or params.get("name") != TOOL
                    or type(args) is not dict or args.keys() != {"tool_name", "arguments"}
                    or type(args["tool_name"]) is not str or not 1 <= len(args["tool_name"]) <= 128
                    or type(args["arguments"]) is not dict):
                return invalid
            decision = assess(self._profile, args["tool_name"], args["arguments"])
            result = {"content": [{"type": "text", "text": json.dumps(asdict(decision))}],
                      "isError": decision.verdict != "allow"}
        else:
            return _error(rid, -32601, "Method not found")
        return {"jsonrpc": "2.0", "id": rid, "result": result}


def load_profile(path: Path) -> Profile:
    if not path.is_absolute() or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected an absolute regular profile file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise ValueError("profile must be protected from writes")
        return compile_profile(source.read(_MAX_BYTES + 1).decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--profile", type=Path, required=True)
    try:
        profile = load_profile(parser.parse_args().profile)
    except (OSError, ValueError):
        parser.exit(1, "Cannot load trusted action profile. Check file permissions and format.\n")
    serve(sys.stdin.buffer, sys.stdout.buffer, Session(profile))


if __name__ == "__main__":
    main()
