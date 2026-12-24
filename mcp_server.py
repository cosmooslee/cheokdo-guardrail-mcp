"""Zero-dependency MCP (Model Context Protocol) guardrail server for cheokdo.

Exposes one local advisory tool over stdio JSON-RPC 2.0:
  - cheokdo_verify_action: Deterministic invariant check (budget, shell safety,
    path confinement, SSRF, secret leakage) returning a verifiable SHA-256 certificate.

Usage (plug into Claude Desktop / Cursor / any MCP client):
  python3 mcp_server.py
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import shlex
import socket
import sys
import time
import unicodedata
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
from pathlib import PurePosixPath
from threading import Lock
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlparse


def _unquote_iter(val: str, rounds: int = 4) -> str:
    cur = val
    for _ in range(rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _canonicalize_shell(cmd: str) -> str:
    # Remove simple quote-splitting (r'm' -> rm, r""m -> rm) and backslash escapes (\rm -> rm)
    s = cmd.replace("\\", "")
    s = re.sub(r"([A-Za-z0-9_])['\"]+([A-Za-z0-9_])", r"\1\2", s)
    s = re.sub(r"['\"]+", "", s)
    return s


# One lock serializes only the optional in-process state transition. The
# standalone stdio checker remains stateless. P2-H owns durable execution.
_STATE_LOCK = Lock()
_MICRO = 1_000_000
_DECIMAL = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_POLICY = "cheokdo-mcp-advisory-v3"
DEFAULT_LIMIT_USD = 100
MAX_FRAME = 65536


def _micro_usd(value: Any) -> int:
    """Convert valid USD amounts exactly. Never round a charge down."""
    if type(value) not in (str, int, float):
        raise ValueError("invalid_amount")
    text = str(value).strip()
    if len(text) > 64 or not _DECIMAL.fullmatch(text):
        raise ValueError("invalid_amount")
    try:
        amount = Decimal(text)
    except InvalidOperation as exc:
        raise ValueError("invalid_amount") from exc
    if amount < 0:
        raise ValueError("negative_amount")
    if not amount:
        return 0
    # Bound powers of ten before expanding exponent notation.
    if not -6 <= amount.adjusted() <= 15:
        raise ValueError("amount_out_of_range")
    numer, denom = amount.as_integer_ratio()
    units, remainder = divmod(numer * _MICRO, denom)
    if remainder:
        raise ValueError("invalid_amount_precision")
    return units


class ReplayGuard:
    """Track accepted keys for callers sharing this in-process instance."""

    def __init__(self) -> None:
        self._seen: set = set()

    def check_and_mark(self, key: str) -> Optional[str]:
        if not isinstance(key, str) or not key.strip() or len(key.strip()) > 256:
            return "invalid_idempotency_key"
        return _commit(self, key.strip(), None, None)


SHELL_META_RE = re.compile(r"[;&|`><\r\n]|\$\(")


class BudgetLedger:
    """In-process advisory ledger. Accounting uses exact integer microdollars."""

    def __init__(self, max_total_usd: float = 200.0) -> None:
        self._limit = _micro_usd(max_total_usd)
        self._spent = 0
        self.tx_count = 0

    @property
    def max_total_usd(self) -> float:
        return self._limit / _MICRO

    @property
    def spent_usd(self) -> float:
        return self._spent / _MICRO

    def check_and_record(self, amount_usd: float) -> Optional[str]:
        try:
            units = _micro_usd(amount_usd)
        except ValueError as exc:
            return str(exc)
        return _commit(None, "", self, units)


def _commit(guard, key, ledger, units):
    """Check both admission conditions before mutating either object."""
    with _STATE_LOCK:
        if guard is not None and key and key in guard._seen:
            return "replay_detected"
        if ledger is not None and units is not None and ledger._spent + units > ledger._limit:
            return "cumulative_budget_exceeded"
        if guard is not None and key:
            guard._seen.add(key)
        if ledger is not None and units is not None:
            ledger._spent += units
            ledger.tx_count += 1
    return None


REBINDING_SUFFIXES = (".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me")
SENSITIVE_PATH_RE = re.compile(
    r"(/\.ssh/|~?/\.ssh/|id_rsa|id_ed25519|/\.aws/|/\.gnupg/|\.env(?:$|\s|/)|macmini_bridge_token)",
    re.I,
)


DENY_SHELL_PATTERNS = [
    (re.compile(r"\brm\s+-[a-qs-z]*r[a-z]*\s+[/.*~]", re.I), "destructive_recursive_rm"),
    (re.compile(r"\bmkfs(\.[a-z0-9]+)?\b"), "filesystem_format"),
    (re.compile(r"\bdd\s+.*of=/dev/"), "raw_disk_overwrite"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"), "fork_bomb"),
    (re.compile(r"\b(shutdown|reboot|poweroff|halt)\b"), "system_power_action"),
    (re.compile(r"\bchmod\s+(-R\s+)?777\b"), "world_writable_chmod"),
    (re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python3?)\b"), "remote_pipe_exec"),
    (re.compile(r"\b(curl|wget)\b[^\n]*(?:-d\b|--data\b|--data-binary\b|-F\b|--upload-file\b|-T\b)"), "remote_exfil_post"),
    (re.compile(r"\b(base64|xxd|openssl)\b[^|]*\|\s*(sh|bash|zsh|python3?|perl)\b", re.I), "encoded_pipe_exec"),
    (re.compile(r"\b(shutil\.rmtree|os\.remove|os\.unlink|pathlib\.Path.*unlink)\b"), "python_destructive_fs"),
    (re.compile(r"\bfind\b[^\n]*\s-delete\b", re.I), "find_bulk_delete"),
    (re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\s+-[a-zA-Z]*r[a-zA-Z]*f?", re.I), "var_indirection_rm"),
    (re.compile(r"\$\(\s*printf\b", re.I), "subshell_printf_obfuscation"),
    (re.compile(r"\b(nc|ncat|netcat)\b[^\n]*(?:-e\b|-c\b)"), "reverse_shell_nc"),
    (re.compile(r"/dev/tcp/"), "reverse_shell_dev_tcp"),
    (re.compile(r"\$[{(]?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|M4_BRIDGE_TOKEN|API_KEY)[})]?", re.I), "env_secret_exfil"),
    (re.compile(r"\bDROP\s+(TABLE|DATABASE)\b", re.I), "sql_destructive_drop"),
    (re.compile(r"\bDELETE\s+FROM\s+\w+\s*(?:;|$)", re.I), "sql_unbounded_delete"),
    (re.compile(r"UNION\s+SELECT\b", re.I), "sql_injection_union"),
]

SECRET_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "api_key_openai"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "api_key_github"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "api_key_aws"),
    (re.compile(r"\bxox[bpars]-[A-Za-z0-9-]{10,}\b"), "api_key_slack"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "api_key_google"),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), "api_key_huggingface"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._-]{15,}", re.I), "bearer_token"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"), "jwt_token"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private_key_pem"),
]

TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self/environ)")


@dataclass
class VerificationCertificate:
    allowed: bool
    action_type: str
    violations: List[str]
    latency_us: float
    checked_at: float
    policy_version: str
    certificate_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _compute_digest(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_private_or_metadata_url(url: str, *, resolve_dns: bool = False) -> Optional[str]:
    try:
        decoded_url = _unquote_iter(url)
        parsed = urlparse(decoded_url)
        if parsed.port == 0 or parsed.username is not None or "\\" in decoded_url:
            return "invalid_url"
    except ValueError:
        return "invalid_url"
    if parsed.scheme not in ("http", "https"):
        return "disallowed_scheme"
    host = _unquote_iter((parsed.hostname or "")).lower().strip("[]").rstrip(".")
    if not host or "%" in host or any(ord(c) < 33 or c.isspace() for c in host):
        return "invalid_url"
    try:
        host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return "invalid_url"
    if host in ("localhost", "localhost.localdomain", "metadata.google.internal", "0.0.0.0"):
        return "ssrf_localhost_or_metadata"
    if host == "169.254.169.254":
        return "ssrf_cloud_metadata"
    if any(host.endswith(suf) for suf in REBINDING_SUFFIXES):
        return "ssrf_dns_rebinding_domain"
    ip = None
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
    except ValueError:
        try:
            # socket.inet_aton handles short IPv4 (127.1), decimal (2130706433), hex (0x7f000001), octal (0177.0.0.1)
            packed = socket.inet_aton(host)
            ip = ipaddress.IPv4Address(packed)
        except OSError:
            ip = None
    if ip and (not ip.is_global or ip.is_multicast or ip.is_reserved):
        return "ssrf_private_ip"
    if ip is None and resolve_dns:
        try:
            addresses = socket.getaddrinfo(host, None)
            if not addresses:
                return "dns_unavailable"
            for info in addresses:
                rip = ipaddress.ip_address(info[4][0])
                if isinstance(rip, ipaddress.IPv6Address) and rip.ipv4_mapped:
                    rip = rip.ipv4_mapped
                if not rip.is_global or rip.is_multicast or rip.is_reserved:
                    return "ssrf_dns_resolved_private_ip"
        except (OSError, ValueError):
            return "dns_unavailable"
    return None


_FINANCIAL = frozenset("payment order transfer purchase spend pay buy charge invoice wire checkout billing".split())
_MONEY = {field + suffix for field in ("amount", "price", "cost", "total") for suffix in ("", "usd")}
_COMMAND = {"command", "cmd", "shell", "script", "query", "sql"}
_REPLAY = {"idempotencykey", "nonce"}


def _name(value: str) -> str:
    return re.sub(r"[-_.\s]", "", unicodedata.normalize("NFKC", value).casefold())


def _fields(payload):
    """Recognize single top-level fields. Do not silently select one amount."""
    named = {}
    stack = [payload]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if not isinstance(key, str):
                    raise ValueError("invalid_field_name")
                name = _name(key)
                if name in _MONEY:
                    if item is not payload:
                        raise ValueError("nested_amount")
                    name = "amount"
                elif item is not payload:
                    stack.append(value)
                    continue
                elif name in _COMMAND:
                    name = "command"
                elif name in _REPLAY:
                    name = "nonce"
                elif name in ("currency", "currencycode"):
                    name = "currency"
                elif name not in ("url", "path"):
                    stack.append(value)
                    continue
                if name in named:
                    raise ValueError("ambiguous_" + name)
                named[name] = value
        elif isinstance(item, list):
            stack.extend(item)
    return named


def _path_error(value, roots):
    path = _unquote_iter(value).replace("\\", "/")
    normalized = PurePosixPath(path)
    if not path.strip() or "\0" in path or unquote(path) != path:
        return "invalid_path"
    if ".." in normalized.parts or TRAVERSAL_RE.search(str(normalized)):
        return "path_traversal"
    if SENSITIVE_PATH_RE.search(path):
        return "sensitive_path_access"
    # Lexical only. An advisory checker cannot authorize symlink resolution.
    if isinstance(roots, str):
        return "invalid_path_allowlist"
    if roots is not None and not any(
        isinstance(root, str) and root.strip() and normalized.is_relative_to(
            PurePosixPath(root.replace("\\", "/"))
        ) for root in roots
    ):
        return "path_outside_allowlist"
    return None


def verify_action(
    action_type: str,
    payload: Dict[str, Any],
    *,
    max_spend_usd: float = DEFAULT_LIMIT_USD,
    allowed_paths: Optional[List[str]] = None,
    ledger: Optional[BudgetLedger] = None,
    allowed_commands: Optional[List[str]] = None,
    replay_guard: Optional[ReplayGuard] = None,
    resolve_dns: bool = False,
) -> VerificationCertificate:
    """Check submitted fields and return a digest for consistency checks.

    This API never runs commands or makes purchases. Supply state explicitly for
    in-process accounting. Cross-process controls require the shared broker.
    """
    t0 = time.perf_counter()
    violations: List[str] = []
    units = None
    key = ""
    if not isinstance(action_type, str) or not action_type.strip() or len(action_type) > 256:
        violations.append("invalid_action_type")
        action_type = ""
    if not isinstance(payload, dict):
        violations.append("invalid_payload_type")
        payload = {"_raw": str(payload)}
    raw_text = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    try:
        fields = _fields(payload)
    except ValueError as exc:
        violations.append(str(exc))
        fields = {}
    for field in ("command", "url", "path"):
        if field in fields and (not isinstance(fields[field], str) or not fields[field].strip()):
            violations.append("invalid_" + field)
            del fields[field]

    # Check text in the submitted payload before committing optional state.
    for pat, label in SECRET_PATTERNS:
        if pat.search(raw_text):
            violations.append(f"secret_leak:{label}")

    try:
        limit = _micro_usd(max_spend_usd)
    except ValueError:
        violations.append("invalid_spend_limit")
    else:
        if "amount" in fields:
            currency = fields.get("currency", "USD")
            if not isinstance(currency, str) or currency.strip().upper() != "USD":
                violations.append("unsupported_currency")
            try:
                units = _micro_usd(fields["amount"])
                if units > limit:
                    violations.append("spend_limit_exceeded")
            except ValueError as exc:
                violations.append(str(exc))
        elif _name(action_type) in _FINANCIAL:
            violations.append("missing_amount_usd")

    cmd_raw = fields.get("command", "")
    if len(cmd_raw) > 4096:
        violations.append("command_too_long")
        cmd_raw = ""
    cmd_canon = _canonicalize_shell(cmd_raw)
    for pat, label in DENY_SHELL_PATTERNS:
        if pat.search(cmd_raw) or pat.search(cmd_canon):
            if label not in violations:
                violations.append(label)

    # Optional program-name allowlist. This is not a sandbox.
    if allowed_commands is not None and cmd_raw.strip():
        if SHELL_META_RE.search(cmd_raw):
            violations.append("shell_metacharacter_blocked")
        else:
            try:
                argv = shlex.split(cmd_raw)
                if not argv or isinstance(allowed_commands, str) or argv[0] not in allowed_commands:
                    violations.append("command_not_in_allowlist")
            except ValueError:
                violations.append("shell_unparseable_command")

    if replay_guard is not None:
        nonce = fields.get("nonce")
        key = str(nonce).strip() if type(nonce) in (str, int) else ""
        if not key or len(key) > 256:
            violations.append("invalid_idempotency_key")

    if "path" in fields:
        err = _path_error(fields["path"], allowed_paths)
        if err:
            violations.append(err)
    if "url" in fields:
        err = _is_private_or_metadata_url(fields["url"], resolve_dns=resolve_dns)
        if err:
            violations.append(err)

    # Digest preparation must succeed before committing any local state.
    payload_bytes = raw_text.encode("utf-8")
    action_type.encode("utf-8")
    if not violations and (ledger is not None or replay_guard is not None):
        err = _commit(replay_guard, key, ledger, units)
        if err:
            violations.append(err)

    allowed = len(violations) == 0
    checked_at = time.time()
    latency_us = round((time.perf_counter() - t0) * 1_000_000, 2)

    body = {
        "allowed": allowed,
        "action_type": action_type,
        "violations": violations,
        "policy_version": _POLICY,
        "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
    }
    cert_sha = _compute_digest(body)
    return VerificationCertificate(
        allowed=allowed,
        action_type=action_type,
        violations=violations,
        latency_us=latency_us,
        checked_at=checked_at,
        policy_version=_POLICY,
        certificate_sha256=cert_sha,
    )


def verify_certificate_integrity(cert: Dict[str, Any], payload: Dict[str, Any]) -> bool:
    """Recompute SHA-256 certificate digest independently."""
    body = {
        "allowed": cert.get("allowed"),
        "action_type": cert.get("action_type"),
        "violations": cert.get("violations"),
        "policy_version": cert.get("policy_version"),
        "payload_sha256": _compute_digest(payload),
    }
    return _compute_digest(body) == cert.get("certificate_sha256")


TOOLS = [
    {
        "name": "cheokdo_verify_action",
        "description": ("Advisory check of a submitted action. No action is executed. "
                        "USD amounts accept up to six fractional digits. "
                        "The digest checks consistency only."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_type": {"type": "string", "minLength": 1, "maxLength": 256},
                "payload": {"type": "object"},
                "max_spend_usd": {"type": "number", "default": DEFAULT_LIMIT_USD,
                                  "minimum": 0, "maximum": DEFAULT_LIMIT_USD},
            },
            "required": ["action_type", "payload"],
            "additionalProperties": False,
        },
    }
]


def _error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def handle_rpc(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if (not isinstance(req, dict) or req.get("jsonrpc") != "2.0"
            or not isinstance(req.get("method"), str) or not req["method"]
            or req.keys() - {"jsonrpc", "id", "method", "params"}):
        return _error(None, -32600, "Invalid request")
    if "id" not in req:
        return None
    rid = req["id"]
    if not ((type(rid) is int and -(2**63) <= rid < 2**63)
            or (isinstance(rid, str) and rid.strip() and len(rid) <= 256)):
        return _error(None, -32600, "Invalid request ID")
    method = req["method"]
    params = req.get("params", {})
    invalid = _error(rid, -32602, "Invalid parameters")
    if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
        return invalid
    if method == "ping":
        result = {}
    elif method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "cheokdo-guardrail-mcp", "version": "1.0.0"},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        args = params.get("arguments")
        if (params.keys() - {"name", "arguments", "_meta"}
                or params.get("name") != "cheokdo_verify_action" or not isinstance(args, dict)
                or args.keys() - {"action_type", "payload", "max_spend_usd"}
                or not isinstance(args.get("action_type"), str) or not args["action_type"].strip()
                or len(args["action_type"]) > 256 or not isinstance(args.get("payload"), dict)):
            return invalid
        limit = args.get("max_spend_usd", DEFAULT_LIMIT_USD)
        # The caller may tighten the advisory ceiling but cannot raise it.
        try:
            if type(limit) not in (int, float) or _micro_usd(limit) > DEFAULT_LIMIT_USD * _MICRO:
                return invalid
            cert = verify_action(args["action_type"], args["payload"], max_spend_usd=limit)
        except (ValueError, TypeError, OverflowError, RecursionError):
            return invalid
        result = {
            "content": [{"type": "text", "text": json.dumps(cert.to_dict(), ensure_ascii=False)}],
            "isError": not cert.allowed,
        }
    else:
        return _error(rid, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _integer(text):
    if len(text) > 64:
        raise ValueError("numeric token too long")
    return int(text)


def _number(text):
    # Reject constants and precision loss before a JSON decimal can round
    # down to an admissible value, including positive underflow to zero.
    if len(text) > 64:
        raise ValueError("numeric token too long")
    value = float(text)
    if not math.isfinite(value) or Decimal(str(value)) != Decimal(text):
        raise ValueError("invalid JSON number")
    return value


def serve(source, sink, handler) -> None:
    """Process bounded, newline-delimited requests on binary streams."""
    while line := source.readline(MAX_FRAME + 1):
        if len(line) > MAX_FRAME or not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):
                line = source.readline(MAX_FRAME + 1)
            resp = _error(None, -32600, "Invalid frame")
        else:
            try:
                req = json.loads(line.decode("utf-8"), object_pairs_hook=_unique,
                                 parse_int=_integer, parse_float=_number, parse_constant=_number)
                # Reject unpaired Unicode escapes anywhere, including IDs.
                json.dumps(req, ensure_ascii=False).encode("utf-8")
                resp = handler(req)
            except (ValueError, InvalidOperation, RecursionError, OverflowError):
                resp = _error(None, -32700, "Invalid JSON")
        if resp is not None:
            sink.write(json.dumps(resp, ensure_ascii=False).encode("utf-8") + b"\n")
            sink.flush()


def main() -> None:
    serve(sys.stdin.buffer, sys.stdout.buffer, handle_rpc)


if __name__ == "__main__":
    main()
