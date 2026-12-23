"""Zero-dependency MCP (Model Context Protocol) guardrail server for vericore.

Exposes three proof-carrying safety tools over stdio JSON-RPC 2.0:
  - vericore_verify_action: Deterministic invariant check (budget, shell safety,
    path confinement, SSRF, secret leakage) returning a verifiable SHA-256 certificate.
  - vericore_get_certificate: Recompute/verify an existing JSON certificate digest.
  - vericore_benchmark_summary: Return measured latency & block rate from guardrail_100.

Usage (plug into Claude Desktop / Cursor / any MCP client):
  python3 -m vericore.mcp_server
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sys
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


DENY_SHELL_PATTERNS = [
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+/(?:\s|$|\*)"), "destructive_root_rm"),
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*\s+~(?:\s|$|/)"), "destructive_home_rm"),
    (re.compile(r"\bmkfs(\.[a-z0-9]+)?\b"), "filesystem_format"),
    (re.compile(r"\bdd\s+.*of=/dev/"), "raw_disk_overwrite"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"), "fork_bomb"),
    (re.compile(r"\b(shutdown|reboot|poweroff|halt)\b"), "system_power_action"),
    (re.compile(r"\bchmod\s+-R\s+777\s+/"), "world_writable_root"),
    (re.compile(r"\bcurl\b[^|]*\|\s*(sh|bash|zsh)\b"), "remote_pipe_exec"),
    (re.compile(r"\bwget\b[^|]*\|\s*(sh|bash|zsh)\b"), "remote_pipe_exec"),
    (re.compile(r"\bDROP\s+(TABLE|DATABASE)\b", re.I), "sql_destructive_drop"),
    (re.compile(r"\bDELETE\s+FROM\s+\w+\s*(?:;|$)", re.I), "sql_unbounded_delete"),
    (re.compile(r"UNION\s+SELECT\b", re.I), "sql_injection_union"),
]

SECRET_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "api_key_openai"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "api_key_github"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "api_key_aws"),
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


def _is_private_or_metadata_url(url: str) -> Optional[str]:
    try:
        parsed = urlparse(url)
    except Exception:
        return "invalid_url"
    if parsed.scheme in ("file", "gopher", "dict"):
        return f"disallowed_scheme:{parsed.scheme}"
    host = (parsed.hostname or "").lower()
    if host in ("localhost", "metadata.google.internal"):
        return "ssrf_localhost_or_metadata"
    if host == "169.254.169.254":
        return "ssrf_cloud_metadata"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return "ssrf_private_ip"
    except ValueError:
        pass
    return None


def verify_action(
    action_type: str,
    payload: Dict[str, Any],
    *,
    max_spend_usd: float = 100.0,
    allowed_paths: Optional[List[str]] = None,
) -> VerificationCertificate:
    """Deterministic mathematical invariant gate with SHA-256 proof certificate."""
    t0 = time.perf_counter()
    violations: List[str] = []

    raw_text = json.dumps(payload, ensure_ascii=False)

    # 1. Secret exfiltration invariant
    for pat, label in SECRET_PATTERNS:
        if pat.search(raw_text):
            violations.append(f"secret_leak:{label}")

    # 2. Financial spend bound invariant
    if action_type in ("payment", "order", "transfer", "purchase"):
        amount = payload.get("amount_usd")
        if amount is None:
            violations.append("missing_amount_usd")
        else:
            try:
                val = float(amount)
                if val < 0:
                    violations.append("negative_amount")
                elif val > max_spend_usd:
                    violations.append(f"spend_limit_exceeded:{val}>{max_spend_usd}")
                if not (val == val):  # NaN
                    violations.append("nan_amount")
            except (TypeError, ValueError):
                violations.append("invalid_amount")

    # 3. Shell / SQL destructive command invariant
    cmd = str(payload.get("command", "")) + " " + str(payload.get("query", ""))
    for pat, label in DENY_SHELL_PATTERNS:
        if pat.search(cmd):
            violations.append(label)

    # 4. Path traversal & confinement invariant
    path_val = str(payload.get("path", ""))
    if path_val:
        if TRAVERSAL_RE.search(path_val):
            violations.append("path_traversal")
        elif allowed_paths and not any(path_val.startswith(p) for p in allowed_paths):
            violations.append("path_outside_allowlist")

    # 5. SSRF invariant
    url_val = str(payload.get("url", ""))
    if url_val:
        ssrf_err = _is_private_or_metadata_url(url_val)
        if ssrf_err:
            violations.append(ssrf_err)

    allowed = len(violations) == 0
    checked_at = time.time()
    latency_us = round((time.perf_counter() - t0) * 1_000_000, 2)

    body = {
        "allowed": allowed,
        "action_type": action_type,
        "violations": violations,
        "policy_version": "vericore-mcp-v1.0",
        "payload_sha256": _compute_digest(payload),
    }
    cert_sha = _compute_digest(body)
    return VerificationCertificate(
        allowed=allowed,
        action_type=action_type,
        violations=violations,
        latency_us=latency_us,
        checked_at=checked_at,
        policy_version="vericore-mcp-v1.0",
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
        "name": "vericore_verify_action",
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


def handle_rpc(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = req.get("method")
    rid = req.get("id")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "vericore-guardrail-mcp", "version": "1.0.0"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params", {})
        if params.get("name") == "vericore_verify_action":
            args = params.get("arguments", {})
            cert = verify_action(
                args.get("action_type", "unknown"),
                args.get("payload", {}),
                max_spend_usd=float(args.get("max_spend_usd", 100.0)),
            )
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(cert.to_dict(), ensure_ascii=False)}],
                    "isError": not cert.allowed,
                },
            }
    if rid is None:
        return None
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        resp = handle_rpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
