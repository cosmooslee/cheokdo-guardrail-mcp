"""Zero-dependency MCP (Model Context Protocol) guardrail server for cheokdo.

Exposes one local advisory tool over stdio JSON-RPC 2.0:
  - cheokdo_verify_action: Deterministic invariant check (budget, shell safety,
    path confinement, SSRF, secret leakage) returning a verifiable SHA-256 certificate.

Usage (plug into Claude Desktop / Cursor / any MCP client):
  python3 -m cheokdo.mcp_server
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import socket
import sys
import threading
import time
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Optional
from urllib.parse import unquote, urlparse

if TYPE_CHECKING:
    from cheokdo_ledger import AuditLedger


# A shared critical section covers pairs of guards, including direct API calls.
_STATE_LOCK = threading.Lock()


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


class ReplayGuard:
    """Blocks duplicate idempotency_key/nonce replay attacks across agent calls."""

    def __init__(self) -> None:
        self._seen: set = set()

    def _check(self, key: str) -> Optional[str]:
        if key and key in self._seen:
            return f"replay_detected:{key}"
        return None

    def _commit(self, key: str) -> None:
        if key:
            self._seen.add(key)

    def check_and_mark(self, key: str) -> Optional[str]:
        with _STATE_LOCK:
            error = self._check(key)
            if not error:
                self._commit(key)
            return error


SHELL_META_RE = re.compile(r"[;&|`><]|\$\(")


class BudgetLedger:
    """Stateful cumulative spending ledger to defeat split-transaction smurfing."""

    def __init__(self, max_total_usd: float = 200.0) -> None:
        self.max_total_usd = float(max_total_usd)
        self.spent_usd: float = 0.0
        self.tx_count: int = 0

    def _check(self, amount_usd: float) -> Optional[str]:
        if self.spent_usd + amount_usd > self.max_total_usd:
            return f"cumulative_budget_exceeded:{self.spent_usd + amount_usd:.2f}>{self.max_total_usd:.2f}"
        return None

    def _commit(self, amount_usd: float) -> None:
        self.spent_usd += amount_usd
        self.tx_count += 1

    def check_and_record(self, amount_usd: float) -> Optional[str]:
        with _STATE_LOCK:
            error = self._check(amount_usd)
            if not error:
                self._commit(amount_usd)
            return error


REBINDING_SUFFIXES = (".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me")
SENSITIVE_PATH_RE = re.compile(
    r"(/\.ssh/|~?/\.ssh/|id_rsa|id_ed25519|/\.aws/|/\.gnupg/|\.env(?:$|\s|/)|macmini_bridge_token)",
    re.I,
)


DENY_SHELL_PATTERNS = [
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?[a-zA-Z]*\s+(?:/[^\s]*|\.|\*|~[^\s]*)", re.I), "destructive_recursive_rm"),
    (re.compile(r"\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(?:/[^\s]*|\.|\*|~[^\s]*)", re.I), "destructive_recursive_rm"),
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


def _compute_digest(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_private_or_metadata_url(url: str, *, resolve_dns: bool = False) -> Optional[str]:
    try:
        decoded_url = _unquote_iter(url)
        parsed = urlparse(decoded_url)
    except Exception:
        return "invalid_url"
    if parsed.scheme in ("file", "gopher", "dict", "ftp"):
        return f"disallowed_scheme:{parsed.scheme}"
    host = _unquote_iter((parsed.hostname or "")).lower().strip("[]").rstrip(".")
    if not host:
        return None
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
    if ip and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified):
        return "ssrf_private_ip"
    if ip is None and resolve_dns:
        try:
            for info in socket.getaddrinfo(host, None):
                rip = ipaddress.ip_address(info[4][0])
                if isinstance(rip, ipaddress.IPv6Address) and rip.ipv4_mapped:
                    rip = rip.ipv4_mapped
                if rip.is_private or rip.is_loopback or rip.is_link_local or rip.is_reserved or rip.is_unspecified:
                    return "ssrf_dns_resolved_private_ip"
        except socket.gaierror:
            pass
    return None


def verify_action(
    action_type: str,
    payload: Dict[str, Any],
    *,
    max_spend_usd: float = 100.0,
    allowed_paths: Optional[List[str]] = None,
    ledger: Optional[BudgetLedger] = None,
    allowed_commands: Optional[List[str]] = None,
    replay_guard: Optional[ReplayGuard] = None,
    resolve_dns: bool = False,
    audit_ledger: Optional[AuditLedger] = None,
) -> VerificationCertificate:
    """Deterministic mathematical invariant gate with SHA-256 proof certificate."""
    t0 = time.perf_counter()
    violations: List[str] = []
    _pending_spend: Optional[float] = None

    original_payload = payload
    if not isinstance(payload, dict):
        violations.append("invalid_payload_type")
        payload = {"_raw": str(payload)}
    has_nonfinite = False
    try:
        raw_text = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except ValueError:
        has_nonfinite = True
        raw_text = json.dumps(payload, ensure_ascii=False)

    # 1. Secret exfiltration invariant
    for pat, label in SECRET_PATTERNS:
        if pat.search(raw_text):
            violations.append(f"secret_leak:{label}")

    # 2. Financial spend bound invariant (fail-closed across aliases & money keys)
    FIN_ACTIONS = {
        "payment", "order", "transfer", "purchase", "spend", "pay",
        "buy", "charge", "invoice", "wire", "checkout", "billing",
    }
    MONEY_KEYS = ("amount_usd", "amount", "price_usd", "price", "cost_usd", "cost", "total_usd", "total")
    act_norm = str(action_type or "").lower().strip()
    found_money_key = next((k for k in payload if isinstance(k, str) and k.strip().lower() in MONEY_KEYS), None)
    if act_norm in FIN_ACTIONS or found_money_key is not None:
        raw_amount = payload.get("amount_usd") if "amount_usd" in payload else (payload.get(found_money_key) if found_money_key else None)
        if raw_amount is None:
            violations.append("missing_amount_usd")
        elif isinstance(raw_amount, bool):
            violations.append("invalid_amount_bool")
        else:
            try:
                val = float(raw_amount)
                if not math.isfinite(val):
                    violations.append("non_finite_amount")
                elif val < 0:
                    violations.append("negative_amount")
                elif val > max_spend_usd:
                    violations.append(f"spend_limit_exceeded:{val}>{max_spend_usd}")
                else:
                    _pending_spend = val

            except (TypeError, ValueError, OverflowError):
                violations.append("invalid_amount")
    if has_nonfinite and "non_finite_amount" not in violations:
        violations.append("non_finite_payload")

    # 3. Shell / SQL destructive command invariant
    cmd_raw = " ".join(str(payload.get(k, "")) for k in ("command", "cmd", "shell", "script", "query", "sql"))
    cmd_canon = _canonicalize_shell(cmd_raw)
    for pat, label in DENY_SHELL_PATTERNS:
        if pat.search(cmd_raw) or pat.search(cmd_canon):
            if label not in violations:
                violations.append(label)

    # 3b. Optional first-command allowlist and shell metacharacter check.
    if allowed_commands is not None and cmd_raw.strip():
        if SHELL_META_RE.search(cmd_raw):
            violations.append("shell_metacharacter_blocked")
        else:
            try:
                argv = shlex.split(cmd_raw)
                if not argv or argv[0] not in set(allowed_commands):
                    violations.append(f"command_not_in_allowlist:{argv[0] if argv else 'empty'}")
            except ValueError:
                violations.append("shell_unparseable_command")

    # 4. Path traversal & confinement invariant
    path_val = _unquote_iter(str(payload.get("path", "")))
    if path_val:
        if TRAVERSAL_RE.search(path_val):
            violations.append("path_traversal")
        elif SENSITIVE_PATH_RE.search(path_val):
            violations.append("sensitive_path_access")
        elif allowed_paths and not any(path_val.startswith(p) for p in allowed_paths):
            violations.append("path_outside_allowlist")

    # 5. SSRF invariant
    url_val = str(payload.get("url", ""))
    if url_val:
        ssrf_err = _is_private_or_metadata_url(url_val, resolve_dns=resolve_dns)
        if ssrf_err:
            violations.append(ssrf_err)

    # 6. Preflight both reservations. Never hold this lock across DNS lookups.
    stateful = ledger is not None or replay_guard is not None
    with _STATE_LOCK if stateful else nullcontext():
        if replay_guard is not None:
            rkey = str(payload.get("idempotency_key") or payload.get("nonce") or "").strip()
            rerr = replay_guard._check(rkey)
            if rerr:
                violations.append(rerr)
        if _pending_spend is not None and ledger is not None and not violations:
            lerr = ledger._check(_pending_spend)
            if lerr:
                violations.append(lerr)

        allowed = not violations
        checked_at = time.time()
        latency_us = round((time.perf_counter() - t0) * 1_000_000, 2)
        body = {
            "allowed": allowed,
            "action_type": action_type,
            "violations": violations,
            "policy_version": "cheokdo-mcp-v2.2.1",
            "payload_sha256": _compute_digest(original_payload),
        }
        cert = VerificationCertificate(
            allowed=allowed, action_type=action_type, violations=violations,
            latency_us=latency_us, checked_at=checked_at,
            policy_version=body["policy_version"], certificate_sha256=_compute_digest(body),
        )
        if audit_ledger is not None:
            audit_ledger.append(
                policy_version=cert.policy_version,
                action_sha256=_compute_digest({"action_type": action_type, "payload": original_payload}),
                decision="allow" if allowed else "deny",
                # Violation details may contain a caller's nonce, command or amount.
                reason_code="ok" if allowed else violations[0].partition(":")[0],
                risk_score=0 if allowed else 1, latency_us=latency_us,
            )

        # Only an allowed, successfully recorded decision consumes either resource.
        if allowed:
            if replay_guard is not None:
                replay_guard._commit(rkey)
            if _pending_spend is not None and ledger is not None:
                ledger._commit(_pending_spend)
        return cert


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
        "description": "Deterministically verify an AI agent action against mathematical safety invariants and return a SHA-256 proof certificate.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_type": {"type": "string"},
                "payload": {"type": "object"},
                "max_spend_usd": {"type": "number", "default": 100.0},
            },
            "required": ["action_type", "payload"],
        },
    }
]


def handle_rpc(req: Dict[str, Any], *, audit_ledger: Optional[AuditLedger] = None) -> Optional[Dict[str, Any]]:
    method = req.get("method")
    rid = req.get("id")
    if isinstance(method, str) and method.startswith("notifications/") and "id" not in req:
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cheokdo-guardrail-mcp", "version": "1.0.0"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params", {})
        if params.get("name") == "cheokdo_verify_action":
            args = params.get("arguments", {})
            try:
                limit = float(args.get("max_spend_usd", 100.0))
                if not math.isfinite(limit):
                    raise ValueError
            except (TypeError, ValueError, OverflowError):
                return {"jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32602, "message": "Invalid max_spend_usd"}}
            try:
                cert = verify_action(
                    args.get("action_type", "unknown"),
                    args.get("payload", {}),
                    max_spend_usd=limit,
                    audit_ledger=audit_ledger,
                )
            except (OSError, ValueError, OverflowError, RecursionError):
                return {"jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32603, "message": "Unable to verify action"}}
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(cert.to_dict(), ensure_ascii=False)}],
                    "isError": not cert.allowed,
                },
            }
    if rid is None:
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32600, "message": "Invalid Request"}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main() -> None:
    audit_ledger = None
    if path := os.environ.get("CHEOKDO_LEDGER_PATH"):
        # The isolated macOS updater also runs this script as a single file.
        from cheokdo_ledger import AuditLedger
        audit_ledger = AuditLedger(path)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        resp = handle_rpc(req, audit_ledger=audit_ledger)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
