"""Meko context-layer adapter for the Remember-the-Attacker MVP.

What this module does
---------------------
The deterministic scorer in :mod:`contextcon_demo.attacker_memory` stays the
brain (hash-only SQLite ledger, clusters, risk score, thresholds).  This module
adds the *context layer* behind a small ``MemoryBackend`` protocol so the same
guardrail can run on three backends::

    sqlite      SQLiteBackend     the local ledger is the context layer (default, offline)
    meko        MekoBackend       Meko Cloud MCP server (https://mcp.mekodata.ai/mcp)
    mock-meko   MockMekoBackend   in-process MCP mock of the documented Meko Cloud surface

Every backend receives and returns the same hash-only records: salted SHA-256
digests, signal kind / agent / action labels, amounts, scores, reason codes,
cluster id and record hashes.  Raw identifiers, raw payload text and intent
words never leave the ledger -- not even to Meko (asserted by the tests over
every outbound request body recorded by the mock server).

Meko facts this adapter is built on (Meko docs, checked 2026-12-25)
-------------------------------------------------------------------
* MCP endpoint: ``https://mcp.mekodata.ai/mcp`` (one URL for every datapack;
  the ``datapack_id`` argument, id **or name**, selects the datapack).
* Auth: ``Authorization: Bearer mko_tkn_...`` **and** a ``User-Agent`` header.
  An env var named ``MEKO_API_KEY`` does not authenticate the wire call -- the
  adapter reads it from the environment and sends it in the header.
* Streamable HTTP: POST JSON-RPC 2.0 (``initialize`` -> ``notifications/
  initialized`` -> ``tools/call``); the client must send
  ``Accept: application/json, text/event-stream``.  Responses may be plain JSON
  or an SSE stream; the ``Mcp-Session-Id`` header is echoed when the server
  issues one.
* Tools used: ``conversation_create`` (Meko Cloud requires a
  ``conversation_id`` on every tool call), ``memory_add``, ``context_search``
  (``force_source: "memory"``), ``memory_get_all``, ``conversation_add_message``
  (decision traces), ``datapack_list`` / ``datapack_create`` (bootstrap).
* Datapacks: raw risk signals go to ``signals`` (default name
  ``cheokdo-attacker-signals``); confirmed attack patterns go to a separate
  ``patterns`` datapack (default ``cheokdo-confirmed-patterns``) -- raw signals
  and confirmed patterns stay apart, as the ContextCon brief asks.
* Free tier (one-time, no renewal): pricing page lists 5 datapacks,
  500 conversation turns, 5,000 memory adds, 500 memory searches, 500 context
  searches; the MCP reference lists 10,000 memory adds and 1,000 searches.
  The adapter's default budget caps (600 writes / 120 searches per run) stay
  under the smaller figure.
* Open-source Meko runs locally (``http://127.0.0.1:7777/mcp``, token from
  ``meko token``, not ``mko_tkn_``); point ``MEKO_MCP_URL`` there to use it.

Live Meko Cloud run (2026-12-25, Meko MCP 3.2.4): this adapter was exercised end-to-end
against ``https://mcp.mekodata.ai/mcp`` with the key injected from the environment only
(never stored in the repo). ``--meko-bootstrap`` created the datapacks
``cheokdo-attacker-signals`` and ``cheokdo-confirmed-patterns``; the 10-scenario run and
the 2,000-event stream both returned PASS with ``degraded=False`` (results in
``benchmarks/results/before_after_10_meko_live.json`` and ``stream_2000_meko_live.json``).
The wire contract is also verified offline against the documented shapes via
:class:`MockMekoBackend`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Protocol, Sequence, Tuple, runtime_checkable
from urllib import error as urlerror
from urllib import request as urlrequest

from contextcon_demo.attacker_memory import (
    AttackerMemory,
    AttackerMemoryError,
    MemoryDecision,
    PolicyConfig,
)

__all__ = [
    "ADAPTER_NAME",
    "ADAPTER_VERSION",
    "DEFAULT_AGENT_ID",
    "DEFAULT_MAX_SEARCHES",
    "DEFAULT_MAX_WRITES",
    "DEFAULT_PATTERNS_DATAPACK",
    "DEFAULT_SIGNALS_DATAPACK",
    "MEKO_CLOUD_MCP_URL",
    "MEKO_SIGNAL_KINDS",
    "MemoryBackend",
    "MekoAuthError",
    "MekoBackend",
    "MekoConfig",
    "MekoConfigError",
    "MekoError",
    "MekoMCPClient",
    "MekoQuotaError",
    "MekoToolError",
    "MekoTransportError",
    "MekoUnavailableError",
    "MockMekoBackend",
    "MockMekoServer",
    "RememberedMemory",
    "SQLiteBackend",
    "add_backend_args",
    "meko_kwargs_from_args",
    "build_signal_record",
    "bootstrap_meko",
    "memory_factory_for",
    "open_memory",
    "parse_pattern_text",
    "parse_signal_text",
    "pattern_text",
    "signal_search_query",
    "signal_text",
]

MEKO_CLOUD_MCP_URL = "https://mcp.mekodata.ai/mcp"
MEKO_API_KEY_PREFIX = "mko_tkn_"
DEFAULT_SIGNALS_DATAPACK = "cheokdo-attacker-signals"
DEFAULT_PATTERNS_DATAPACK = "cheokdo-confirmed-patterns"
DEFAULT_AGENT_ID = "cheokdo-contextcon-demo"
ADAPTER_NAME = "cheokdo-contextcon-meko-adapter"
ADAPTER_VERSION = "1.0.0"
DEFAULT_USER_AGENT = f"{ADAPTER_NAME}/{ADAPTER_VERSION}"
MCP_PROTOCOL_VERSION = "2025-03-26"

SIGNAL_SCHEMA = "cheokdo-meko-signal-1"
PATTERN_SCHEMA = "cheokdo-meko-pattern-1"
TRACE_SCHEMA = "cheokdo-meko-trace-1"

# Signal kinds written to the shared context layer even when the local verdict
# is ``allow`` (the brief: "save only risk signals and confirmed patterns").
# Plain payments, support requests and login attempts are only remembered when
# they actually produced a step-up or a block.
MEKO_SIGNAL_KINDS = frozenset({
    "new_device", "location_change", "auth_failure", "password_reset_request",
    "email_change_request", "test_transaction", "risky_tool_attempt",
    "data_export", "profile_update",
})

DEFAULT_MAX_WRITES = 600
DEFAULT_MAX_SEARCHES = 120
DEFAULT_SEARCH_LIMIT = 5


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class MekoError(RuntimeError):
    """Base class for every Meko context-layer failure."""


class MekoConfigError(MekoError, ValueError):
    """The Meko configuration is missing or invalid."""


class MekoAuthError(MekoError):
    """Meko rejected the API key (HTTP 401/403)."""


class MekoTransportError(MekoError):
    """Meko could not be reached, or spoke an unexpected transport (HTTP 5xx, 429, 406, bad JSON)."""


class MekoToolError(MekoError):
    """A Meko MCP tool replied with an error payload / JSON-RPC error."""

    def __init__(self, code: str, detail: str = "", payload: Any = None) -> None:
        self.code = str(code or "meko_tool_error")
        self.detail = str(detail or "")
        self.payload = payload
        super().__init__(f"{self.code}: {self.detail}" if self.detail else self.code)


class MekoQuotaError(MekoToolError):
    """A Meko plan limit was hit (``free_tier_limit_reached`` or HTTP 402)."""

    def __init__(self, code: str, detail: str = "", payload: Any = None) -> None:
        self.metric_name = ""
        self.resets_at = None
        self.usage_url = ""
        if isinstance(payload, Mapping):
            self.metric_name = str(payload.get("metric_name") or "")
            self.resets_at = payload.get("resets_at")
            self.usage_url = str(payload.get("usage_url") or "")
        super().__init__(code, detail, payload)


class MekoUnavailableError(MekoError):
    """Fail-closed: the Meko context layer failed and the run must not pretend it succeeded."""

    def __init__(self, message: str, *, cause: Optional[BaseException] = None,
                 decision: Optional[MemoryDecision] = None) -> None:
        self.cause = cause
        self.decision = decision
        super().__init__(message)


# ---------------------------------------------------------------------------
# Configuration (environment variables)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MekoConfig:
    """Meko connection settings.  ``api_key`` is never part of ``repr``/stats."""

    api_key: str = field(default="", repr=False)
    mcp_url: str = MEKO_CLOUD_MCP_URL
    user_agent: str = DEFAULT_USER_AGENT
    signals_datapack: str = DEFAULT_SIGNALS_DATAPACK
    patterns_datapack: str = DEFAULT_PATTERNS_DATAPACK
    agent_id: str = DEFAULT_AGENT_ID
    timeout_seconds: float = 20.0
    on_error: str = "fail-closed"          # fail-closed | fallback
    max_writes: int = DEFAULT_MAX_WRITES
    max_searches: int = DEFAULT_MAX_SEARCHES
    import_patterns: bool = False
    run_id: str = ""

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None, **overrides: Any) -> "MekoConfig":
        """Read ``MEKO_*`` variables.  Only ``MEKO_API_KEY`` carries the key."""
        e = os.environ if env is None else env
        values: Dict[str, Any] = {}
        if e.get("MEKO_API_KEY"):
            values["api_key"] = str(e["MEKO_API_KEY"]).strip()
        if e.get("MEKO_MCP_URL"):
            values["mcp_url"] = str(e["MEKO_MCP_URL"]).strip()
        if e.get("MEKO_SIGNALS_DATAPACK"):
            values["signals_datapack"] = str(e["MEKO_SIGNALS_DATAPACK"]).strip()
        if e.get("MEKO_PATTERNS_DATAPACK"):
            values["patterns_datapack"] = str(e["MEKO_PATTERNS_DATAPACK"]).strip()
        if e.get("MEKO_AGENT_ID"):
            values["agent_id"] = str(e["MEKO_AGENT_ID"]).strip()
        if e.get("MEKO_USER_AGENT"):
            values["user_agent"] = str(e["MEKO_USER_AGENT"]).strip()
        if e.get("MEKO_RUN_ID"):
            values["run_id"] = str(e["MEKO_RUN_ID"]).strip()
        if e.get("MEKO_TIMEOUT_SECONDS"):
            try:
                values["timeout_seconds"] = float(e["MEKO_TIMEOUT_SECONDS"])
            except ValueError:
                raise MekoConfigError("MEKO_TIMEOUT_SECONDS must be a number") from None
        if e.get("MEKO_ON_ERROR"):
            values["on_error"] = str(e["MEKO_ON_ERROR"]).strip().lower()
        for var, name in (("MEKO_MAX_WRITES", "max_writes"), ("MEKO_MAX_SEARCHES", "max_searches")):
            if e.get(var):
                try:
                    values[name] = int(e[var])
                except ValueError:
                    raise MekoConfigError(f"{var} must be an integer") from None
        if e.get("MEKO_IMPORT_PATTERNS"):
            values["import_patterns"] = str(e["MEKO_IMPORT_PATTERNS"]).strip().lower() in {"1", "true", "yes", "on"}
        for key, val in overrides.items():
            if val is not None:
                values[key] = val
        return cls(**values)

    def validate(self) -> None:
        if not self.api_key:
            raise MekoConfigError(
                "MEKO_API_KEY is not set. Create a key in the Meko portal (Settings > API Keys; "
                "the key starts with mko_tkn_) and export it: export MEKO_API_KEY=mko_tkn_...")
        cloud = self.mcp_url.startswith(("https://mcp.mekodata.ai", "https://cloud.mekodata.ai"))
        if cloud and not self.api_key.startswith(MEKO_API_KEY_PREFIX):
            raise MekoConfigError("Meko Cloud API keys start with mko_tkn_ (a local Meko token is only for http://127.0.0.1:7777/mcp)")
        if not self.mcp_url.startswith(("http://", "https://")):
            raise MekoConfigError("MEKO_MCP_URL must be an http(s) URL")
        if self.on_error not in ("fail-closed", "fallback"):
            raise MekoConfigError("on_error must be 'fail-closed' or 'fallback'")
        if not self.signals_datapack or not self.patterns_datapack:
            raise MekoConfigError("datapack names must not be empty")
        if self.signals_datapack == self.patterns_datapack:
            raise MekoConfigError("signals and confirmed patterns must live in separate datapacks")
        if self.max_writes < 0 or self.max_searches < 0:
            raise MekoConfigError("budgets must be >= 0")
        if self.timeout_seconds <= 0:
            raise MekoConfigError("timeout_seconds must be > 0")


# ---------------------------------------------------------------------------
# Minimal MCP Streamable-HTTP (JSON-RPC 2.0) client -- Python stdlib only
# ---------------------------------------------------------------------------

Transport = Callable[[str, str, Dict[str, str], bytes], Tuple[int, Dict[str, str], bytes]]


def _decode_rpc_response(content_type: str, raw: Any) -> List[Any]:
    """Decode one HTTP response body into a list of JSON-RPC messages (JSON or SSE)."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    if "text/event-stream" in (content_type or "").lower() or text.lstrip().startswith(("event:", "data:")):
        messages: List[Any] = []
        data_lines: List[str] = []

        def flush() -> None:
            if not data_lines:
                return
            payload = "\n".join(data_lines)
            data_lines.clear()
            try:
                obj = json.loads(payload)
            except ValueError:
                return
            messages.extend(obj if isinstance(obj, list) else [obj])

        for line in text.splitlines():
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
            elif not line.strip():
                flush()
        flush()
        if messages:
            return messages
        raise MekoTransportError("Meko returned an event stream without a JSON-RPC message")
    try:
        obj = json.loads(text)
    except ValueError:
        raise MekoTransportError(f"Meko returned a non-JSON response: {text[:200]!r}") from None
    return obj if isinstance(obj, list) else [obj]


def _find_response(messages: Sequence[Any], request_id: Any) -> Optional[Dict[str, Any]]:
    for message in messages:
        if isinstance(message, dict) and message.get("id") is not None:
            if message.get("id") == request_id or str(message.get("id")) == str(request_id):
                return message
    return None


def _tool_result_payload(result: Mapping[str, Any]) -> Tuple[str, Any]:
    """Meko replies carry the JSON reply in ``content[0].text`` and structuredContent."""
    text = ""
    for item in (result.get("content") or []):
        if isinstance(item, Mapping) and item.get("type") == "text":
            text = str(item.get("text") or "")
            break
    payload: Any = None
    if text:
        try:
            payload = json.loads(text)
        except ValueError:
            payload = text
    if payload is None:
        structured = result.get("structuredContent")
        if isinstance(structured, Mapping) and "result" in structured:
            payload = structured["result"]
    return text, ({} if payload is None else payload)


class MekoMCPClient:
    """Tiny MCP client for Meko's Streamable HTTP endpoint.

    ``transport`` is pluggable: the default speaks HTTP with ``urllib``; the
    offline mock injects an in-process transport so tests never touch a socket.
    """

    def __init__(self, url: str, api_key: str, *, user_agent: str = DEFAULT_USER_AGENT,
                 timeout: float = 20.0, transport: Optional[Transport] = None) -> None:
        self.url = url
        self._api_key = api_key
        self.user_agent = user_agent
        self.timeout = float(timeout)
        self._transport: Transport = transport or self._urllib_transport
        self._next_id = 0
        self._initialized = False
        self.session_id = ""
        self.protocol_version = MCP_PROTOCOL_VERSION
        self.server_info: Dict[str, Any] = {}
        self.request_count = 0

    # -- transport ---------------------------------------------------------

    def _urllib_transport(self, method: str, url: str, headers: Dict[str, str], body: bytes
                          ) -> Tuple[int, Dict[str, str], bytes]:
        request = urlrequest.Request(url, data=body, headers=headers, method=method)
        try:
            with urlrequest.urlopen(request, timeout=self.timeout) as response:
                return (int(response.status),
                        {str(k).lower(): str(v) for k, v in response.headers.items()},
                        response.read())
        except urlerror.HTTPError as exc:
            hdrs = {str(k).lower(): str(v) for k, v in (exc.headers.items() if exc.headers else [])}
            try:
                payload = exc.read()
            except Exception:  # pragma: no cover - defensive
                payload = b""
            return int(exc.code), hdrs, payload
        except (urlerror.URLError, TimeoutError, socket.timeout, OSError) as exc:
            raise MekoTransportError(f"cannot reach Meko MCP endpoint {url}: {exc}") from None

    def _headers(self) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {self._api_key}",
            "User-Agent": self.user_agent,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self._initialized:
            headers["MCP-Protocol-Version"] = self.protocol_version
        return headers

    def _new_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def _post_rpc(self, message: Mapping[str, Any]) -> Tuple[int, Dict[str, str], List[Any]]:
        body = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.request_count += 1
        status, response_headers, raw = self._transport("POST", self.url, self._headers(), body)
        headers = {str(k).lower(): str(v) for k, v in (response_headers or {}).items()}
        if status >= 400:
            self._raise_http_error(status, raw)
        if status == 202 or not raw:
            return status, headers, []
        return status, headers, _decode_rpc_response(headers.get("content-type", ""), raw)

    @staticmethod
    def _raise_http_error(status: int, raw: Any) -> None:
        text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
        code = ""
        detail = text[:400]
        try:
            doc = json.loads(text) if text else {}
        except ValueError:
            doc = {}
        if isinstance(doc, dict):
            err = doc.get("error")
            if isinstance(err, dict):
                code = str(err.get("code") or "")
                detail = str(err.get("message") or detail)
            elif isinstance(err, str):
                code = err
                detail = str(doc.get("detail") or detail)
            else:
                code = str(doc.get("code") or "")
                detail = str(doc.get("detail") or doc.get("message") or detail)
        if status in (401, 403):
            raise MekoAuthError(f"Meko rejected the credentials (HTTP {status}): {detail}")
        if status == 402 or "FREE_TIER" in code.upper() or "QUOTA" in code.upper():
            raise MekoQuotaError(code or f"HTTP_{status}", detail, doc if isinstance(doc, dict) else None)
        if status == 406:
            raise MekoTransportError(f"Meko MCP endpoint refused the request headers (HTTP 406): {detail}")
        if status == 429:
            raise MekoTransportError(f"Meko rate limit reached (HTTP 429): {detail}")
        if status >= 500:
            raise MekoTransportError(f"Meko MCP endpoint unavailable (HTTP {status}): {detail}")
        raise MekoToolError(code or f"HTTP_{status}", detail)

    # -- MCP methods -------------------------------------------------------

    def initialize(self) -> Dict[str, Any]:
        """MCP ``initialize`` handshake (+ ``notifications/initialized``); idempotent."""
        if self._initialized:
            return self.server_info
        request_id = self._new_id()
        message = {
            "jsonrpc": "2.0", "id": request_id, "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": ADAPTER_NAME, "version": ADAPTER_VERSION},
            },
        }
        _status, headers, messages = self._post_rpc(message)
        if headers.get("mcp-session-id"):
            self.session_id = headers["mcp-session-id"]
        response = _find_response(messages, request_id)
        if response is None:
            raise MekoTransportError("Meko MCP initialize returned no JSON-RPC result")
        if response.get("error"):
            err = response["error"]
            raise MekoToolError(str(err.get("code") if isinstance(err, dict) else "initialize_error"),
                                str(err.get("message") if isinstance(err, dict) else err))
        result = response.get("result") or {}
        if isinstance(result, dict):
            self.server_info = dict(result.get("serverInfo") or {})
            if result.get("protocolVersion"):
                self.protocol_version = str(result["protocolVersion"])
        self._initialized = True
        self._post_rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result if isinstance(result, dict) else {}

    def call_tool(self, name: str, arguments: Optional[Mapping[str, Any]] = None) -> Any:
        """Call one Meko MCP tool and return its decoded JSON payload."""
        if not name:
            raise ValueError("tool name is required")
        self.initialize()
        request_id = self._new_id()
        message = {
            "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": name, "arguments": dict(arguments or {})},
        }
        _status, _headers, messages = self._post_rpc(message)
        response = _find_response(messages, request_id)
        if response is None:
            raise MekoTransportError(f"Meko returned no response for tool {name}")
        if response.get("error") is not None:
            err = response["error"]
            if isinstance(err, dict):
                raise MekoToolError(str(err.get("code") or "rpc_error"), str(err.get("message") or ""))
            raise MekoToolError("rpc_error", str(err))
        result = response.get("result")
        if not isinstance(result, dict):
            raise MekoToolError("invalid_tool_result", f"tool {name} returned no result object")
        text, payload = _tool_result_payload(result)
        if result.get("isError"):
            raise MekoToolError("tool_error", text[:400] or f"tool {name} failed", payload)
        if isinstance(payload, str) and payload.strip().startswith("Error:"):
            raise MekoToolError("legacy_error", payload.strip()[:400])
        if isinstance(payload, dict) and payload.get("error"):
            code = str(payload.get("error"))
            detail = str(payload.get("detail") or payload.get("message") or "")
            if code == "free_tier_limit_reached":
                raise MekoQuotaError(code, detail or "Meko Free tier limit reached", payload)
            raise MekoToolError(code, detail, payload)
        return payload

    def close(self) -> None:
        self._initialized = False


# ---------------------------------------------------------------------------
# Hash-only record builders (shared by every backend)
# ---------------------------------------------------------------------------

def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_signal_record(memory: AttackerMemory, decision: MemoryDecision) -> Dict[str, Any]:
    """Build the hash-only context-layer record for one decided signal."""
    row = memory.get_event(decision.event_id)
    record: Dict[str, Any] = {
        "schema": SIGNAL_SCHEMA,
        "trace_id": str(row["trace_id"]),
        "event_id": int(row["id"]),
        "ts": round(float(row["ts"]), 3),
        "kind": str(row["kind"]),
        "agent": str(row["agent"]),
        "action_type": str(row["action_type"]),
        "amount_usd": row["amount_usd"],
        "decision": str(row["decision"]),
        "memory_score": float(row["memory_score"]),
        "weight": float(row["weight"]),
        "cluster_id": str(row["cluster_id"]),
        "reasons": list(row["reasons"]),
        "hashes": {
            "account": str(row["account_h"]),
            "device": str(row["device_h"]),
            "network": str(row["net_h"]),
            "session": str(row["session_h"]),
        },
        "intent_token_hashes": list(row.get("intent_token_hashes") or []),
        "ledger": {"prev_hash": str(row["prev_hash"]), "entry_hash": str(row["entry_hash"])},
    }
    record["record_hash"] = _sha256_hex(_canonical(record))
    return record


def signal_text(record: Mapping[str, Any]) -> str:
    """One-line hash-only memory text for Meko (no raw identifiers or wording)."""
    hashes = record.get("hashes") or {}
    parts = [
        SIGNAL_SCHEMA,
        f"cluster={record.get('cluster_id', '')}",
        f"kind={record.get('kind', '')}",
        f"agent={record.get('agent', '')}",
        f"action={record.get('action_type', '')}",
        f"decision={record.get('decision', '')}",
        f"score={record.get('memory_score', '')}",
        f"weight={record.get('weight', '')}",
        f"amount={record.get('amount_usd', '')}",
        f"ts={record.get('ts', '')}",
        f"account_h={hashes.get('account', '')}",
        f"device_h={hashes.get('device', '')}",
        f"net_h={hashes.get('network', '')}",
        f"session_h={hashes.get('session', '')}",
        f"event={record.get('event_id', '')}",
        f"trace={record.get('trace_id', '')}",
        f"record_hash={record.get('record_hash', '')}",
    ]
    tokens = record.get("intent_token_hashes") or []
    if tokens:
        parts.append("intent_h=" + ",".join(str(t) for t in tokens[:8]))
    reasons = record.get("reasons") or []
    if reasons:
        parts.append("reasons=" + ";".join(str(r) for r in reasons)[:300])
    return " | ".join(parts)


def signal_search_query(record: Mapping[str, Any]) -> str:
    """Hash-only lookup query: cluster id + anchor digests (keyword-matchable)."""
    hashes = record.get("hashes") or {}
    parts = ["cheokdo-signal", f"cluster={record.get('cluster_id', '')}"]
    for key in ("account", "device", "session"):
        if hashes.get(key):
            parts.append(f"{key}_h={hashes[key]}")
    for key, label in (("account", "account_h"), ("device", "device_h"), ("session", "session_h")):
        if hashes.get(key):
            parts.append(str(hashes[key]))
    parts.append(f"kind={record.get('kind', '')}")
    return " ".join(p for p in parts if p)


def parse_signal_text(text: str) -> Dict[str, str]:
    """Best-effort parse of a signal memory line back into its key=value fields."""
    out: Dict[str, str] = {}
    if not text or SIGNAL_SCHEMA not in str(text):
        return out
    for part in str(text).split(" | "):
        if "=" in part and not part.startswith(("reasons=", "intent_h=")):
            key, _, value = part.partition("=")
            out[key.strip()] = value.strip()
    return out


def pattern_text(record: Mapping[str, Any]) -> str:
    """One-line memory text for a confirmed attack pattern (separate datapack)."""
    return " | ".join([
        PATTERN_SCHEMA,
        f"signature={record.get('signature', '')}",
        f"cluster_id={record.get('cluster_id', '')}",
        f"confirmed={int(record.get('confirmed', 1))}",
        f"created_at={record.get('created_at', 0)}",
        f"source_trace={record.get('source_trace', '')}",
        f"record_hash={record.get('record_hash', '')}",
    ])


def parse_pattern_text(text: str) -> Optional[Dict[str, Any]]:
    """Parse a confirmed-pattern memory line; ``None`` when it is not one."""
    if not text or PATTERN_SCHEMA not in str(text):
        return None
    fields: Dict[str, str] = {}
    for part in str(text).split(" | "):
        if "=" in part:
            key, _, value = part.partition("=")
            fields[key.strip()] = value.strip()
    signature = fields.get("signature", "")
    cluster_id = fields.get("cluster_id", "")
    if not signature or not cluster_id:
        return None
    try:
        created_at = float(fields.get("created_at", "0") or 0)
    except ValueError:
        created_at = 0.0
    return {
        "signature": signature,
        "cluster_id": cluster_id,
        "confirmed": 1,
        "created_at": created_at,
        "record_hash": fields.get("record_hash", ""),
    }


def build_pattern_record(pattern: Mapping[str, Any], *, source_trace: str = "") -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "schema": PATTERN_SCHEMA,
        "signature": str(pattern.get("signature", "")),
        "cluster_id": str(pattern.get("cluster_id", "")),
        "confirmed": 1,
        "created_at": float(pattern.get("created_at", time.time())),
        "source_trace": str(source_trace or ""),
    }
    record["record_hash"] = _sha256_hex(_canonical(record))
    return record


def build_trace_record(memory: AttackerMemory, decision: MemoryDecision) -> Dict[str, Any]:
    """Hash-only decision-trace record for Meko conversation traces."""
    trace = memory.explain(decision.trace_id)
    record: Dict[str, Any] = {
        "schema": TRACE_SCHEMA,
        "trace_id": decision.trace_id,
        "event_id": int(decision.event_id),
        "cluster_id": decision.cluster_id,
        "decision": decision.decision,
        "allowed": bool(decision.allowed),
        "memory_score": float(decision.memory_score),
        "reasons": list(decision.reasons),
        "rule_hits": list(trace.get("rule_hits") or []),
        "baseline": trace.get("baseline"),
        "score": trace.get("score"),
        "weight_breakdown": trace.get("weight_breakdown"),
        "ledger": trace.get("ledger"),
    }
    record["record_hash"] = _sha256_hex(_canonical(record))
    return record


def _trace_turn(record: Mapping[str, Any]) -> Dict[str, Any]:
    """Map a trace record to ``conversation_add_message`` input/output/reasoning/plan."""
    weights = ", ".join(f"{c.get('component')}+{c.get('weight')}"
                        for c in (record.get("weight_breakdown") or []) if isinstance(c, Mapping))
    score = record.get("score") or {}
    reasoning = (
        f"weights: {weights}; prior_decayed={score.get('prior_decayed')}; "
        f"total={score.get('total')} (step-up {score.get('step_up_threshold')}, "
        f"block {score.get('block_threshold')})"
    )
    summary = (
        f"{TRACE_SCHEMA} | trace={record.get('trace_id')} | event={record.get('event_id')} | "
        f"cluster={record.get('cluster_id')} | decision={record.get('decision')} | "
        f"score={record.get('memory_score')} | record_hash={record.get('record_hash')}"
    )
    return {
        "input": summary,
        "output": f"{record.get('decision')} score={record.get('memory_score')} reasons={';'.join(record.get('reasons') or [])}",
        "reasoning": reasoning,
        "plan": [str(r) for r in (record.get("reasons") or [])],
    }


# ---------------------------------------------------------------------------
# MemoryBackend protocol
# ---------------------------------------------------------------------------

@runtime_checkable
class MemoryBackend(Protocol):
    """The context-layer contract: signals, confirmed patterns and decision traces."""

    name: str

    def write_signal(self, record: Mapping[str, Any]) -> str:
        """Persist one hash-only risk-signal record; return its backend record id."""

    def search_signals(self, query: Mapping[str, Any], *, limit: int = DEFAULT_SEARCH_LIMIT) -> List[Dict[str, Any]]:
        """Find prior shared signals for the same cluster / anchor digests."""

    def write_pattern(self, record: Mapping[str, Any]) -> str:
        """Persist a confirmed attack pattern (separate patterns datapack); return its id."""

    def load_patterns(self, *, limit: int = 200) -> List[Dict[str, Any]]:
        """Load confirmed patterns (for a fresh guardrail to inherit)."""

    def write_trace(self, record: Mapping[str, Any]) -> str:
        """Record a decision trace; return its backend id."""

    def stats(self) -> Dict[str, Any]:
        """Backend counters / labels (never the credential)."""

    def describe(self) -> Dict[str, Any]:
        """Where this backend stores its context (datapack names, endpoint)."""

    def close(self) -> None:
        """Release resources."""


# ---------------------------------------------------------------------------
# SQLiteBackend -- the local ledger IS the context layer (default / fallback)
# ---------------------------------------------------------------------------

class SQLiteBackend:
    """Reference backend over the local hash-only ledger (no network)."""

    name = "sqlite"

    def __init__(self, memory: AttackerMemory) -> None:
        self.memory = memory
        self.counts: Dict[str, int] = {
            "signal_writes": 0, "signal_searches": 0, "pattern_writes": 0,
            "pattern_loads": 0, "trace_writes": 0,
        }

    def write_signal(self, record: Mapping[str, Any]) -> str:
        self.counts["signal_writes"] += 1
        return f"sqlite:event:{record.get('event_id')}"

    def search_signals(self, query: Mapping[str, Any], *, limit: int = DEFAULT_SEARCH_LIMIT
                       ) -> List[Dict[str, Any]]:
        self.counts["signal_searches"] += 1
        current_event_id = int(query.get("event_id") or 0)
        cluster_id = str(query.get("cluster_id") or "")
        rows = self.memory.search_events(cluster_id=cluster_id, limit=max(1, limit) + 1) if cluster_id else []
        hits: List[Dict[str, Any]] = []
        for row in rows:
            if int(row["id"]) == current_event_id:
                continue
            hits.append({
                "id": f"sqlite:event:{row['id']}", "event_id": int(row["id"]), "cluster_id": row["cluster_id"],
                "kind": row["kind"], "agent": row["agent"], "decision": row["decision"],
                "score": round(float(row["memory_score"]), 2), "trace_id": row["trace_id"],
            })
            if len(hits) >= limit:
                break
        return hits

    def write_pattern(self, record: Mapping[str, Any]) -> str:
        self.counts["pattern_writes"] += 1
        signature = str(record.get("signature") or "")
        cluster_id = str(record.get("cluster_id") or "")
        if signature and cluster_id:
            self.memory.register_pattern(signature, cluster_id, record.get("created_at"))
        return f"sqlite:pattern:{signature}"

    def load_patterns(self, *, limit: int = 200) -> List[Dict[str, Any]]:
        self.counts["pattern_loads"] += 1
        return self.memory.list_patterns()[:max(0, limit)]

    def write_trace(self, record: Mapping[str, Any]) -> str:
        self.counts["trace_writes"] += 1
        return f"sqlite:trace:{record.get('trace_id', '')}"

    def stats(self) -> Dict[str, Any]:
        return {"backend": self.name, **self.counts}

    def describe(self) -> Dict[str, Any]:
        return {"backend": self.name, "store": "local SQLite ledger (hash-only)", "path": self.memory.path}

    def close(self) -> None:
        return None


# ---------------------------------------------------------------------------
# MekoBackend -- live Meko Cloud / self-hosted Meko over MCP
# ---------------------------------------------------------------------------

def _extract_memory_hits(payload: Any) -> List[Dict[str, Any]]:
    """Pull memory hits out of a ``context_search`` / ``memory_search`` reply."""
    if isinstance(payload, list):
        return [h for h in payload if isinstance(h, dict)]
    if not isinstance(payload, dict):
        return []
    results = payload.get("results")
    memory: Any = None
    if isinstance(results, dict):
        memory = results.get("memory")
    if memory is None:
        memory = payload.get("memory")
    if isinstance(memory, dict):
        memory = memory.get("hits") or memory.get("results") or memory.get("memories") or []
    if not isinstance(memory, list):
        return []
    return [h for h in memory if isinstance(h, dict)]


def _normalize_memory_hit(hit: Mapping[str, Any]) -> Dict[str, Any]:
    text = str(hit.get("memory") or hit.get("text") or hit.get("content") or hit.get("data") or "")
    meta = hit.get("metadata")
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except ValueError:
            meta = {}
    if not isinstance(meta, dict):
        meta = {}
    parsed = parse_signal_text(text)
    score = hit.get("score")
    try:
        score_value = round(float(score), 4) if score is not None else None
    except (TypeError, ValueError):
        score_value = None
    return {
        "id": str(hit.get("id") or hit.get("memory_id") or ""),
        "text": text[:320],
        "score": score_value,
        "raw_similarity_score": hit.get("raw_similarity_score"),
        "agent_id": hit.get("agent_id") or meta.get("agent") or parsed.get("agent", ""),
        "cluster_id": meta.get("cluster_id") or parsed.get("cluster", ""),
        "kind": meta.get("kind") or parsed.get("kind", ""),
        "decision": meta.get("decision") or parsed.get("decision", ""),
        "created_at": hit.get("created_at"),
    }


class MekoBackend:
    """Context layer backed by Meko (Cloud or self-hosted) over MCP."""

    name = "meko"

    def __init__(self, config: MekoConfig, *, client: Optional[MekoMCPClient] = None) -> None:
        config.validate()
        self.config = config
        self.client = client or MekoMCPClient(
            config.mcp_url, config.api_key, user_agent=config.user_agent, timeout=config.timeout_seconds)
        self.run_id = config.run_id or ("run-" + uuid.uuid4().hex[:12])
        self._conversations: Dict[str, str] = {}
        self._bootstrap_conversation = ""
        self._datapack_ids: Dict[str, str] = {}   # "signals"/"patterns" -> resolved id after bootstrap
        self.counts: Dict[str, int] = {
            "signal_writes": 0, "signal_searches": 0, "pattern_writes": 0,
            "pattern_loads": 0, "trace_writes": 0, "tool_calls": 0,
        }
        self.latencies_ms: List[float] = []
        self.last_error = ""

    # -- datapack routing --------------------------------------------------

    def _datapack(self, key: str) -> str:
        if key in self._datapack_ids:
            return self._datapack_ids[key]
        return self.config.signals_datapack if key == "signals" else self.config.patterns_datapack

    def _call(self, tool: str, arguments: Mapping[str, Any]) -> Any:
        started = time.monotonic()
        try:
            payload = self.client.call_tool(tool, arguments)
        except MekoError as exc:
            self.last_error = f"{tool}: {type(exc).__name__}: {exc}"
            raise
        finally:
            self.latencies_ms.append((time.monotonic() - started) * 1000.0)
        self.counts["tool_calls"] += 1
        return payload

    def _conversation(self, datapack: str) -> str:
        """Meko Cloud requires a conversation_id on every tool call; one per datapack per run."""
        conversation_id = self._conversations.get(datapack)
        if conversation_id:
            return conversation_id
        payload = self._call("conversation_create", {
            "agent_id": self.config.agent_id,
            "session_id": f"cheokdo-{self.run_id}-{_sha256_hex(datapack)[:12]}",
            "datapack_id": datapack,
            "title": f"Cheokdo Remember-the-Attacker run {self.run_id}",
        })
        conversation_id = ""
        if isinstance(payload, Mapping):
            conversation_id = str(payload.get("id") or payload.get("conversation_id") or "")
        if not conversation_id:
            raise MekoToolError("conversation_create_failed", "reply has no conversation id", payload)
        self._conversations[datapack] = conversation_id
        return conversation_id

    def bootstrap(self) -> Dict[str, str]:
        """Resolve the signals / patterns datapacks by name, creating missing ones.

        Uses the documented MCP tools: ``conversation_create`` (on the account's
        default datapack), ``datapack_list``, ``datapack_create``.
        """
        boot = self._call("conversation_create", {
            "agent_id": self.config.agent_id,
            "session_id": f"cheokdo-bootstrap-{self.run_id}",
            "title": f"Cheokdo bootstrap {self.run_id}",
        })
        boot_cid = str((boot or {}).get("id") or (boot or {}).get("conversation_id") or "")
        if not boot_cid:
            raise MekoToolError("conversation_create_failed", "bootstrap conversation has no id", boot)
        self._bootstrap_conversation = boot_cid
        listed = self._call("datapack_list", {"conversation_id": boot_cid})
        items: Sequence[Any] = []
        if isinstance(listed, list):
            items = listed
        elif isinstance(listed, Mapping):
            items = listed.get("datapacks") or listed.get("items") or []
        by_name: Dict[str, str] = {}
        for item in items:
            if isinstance(item, Mapping):
                name = str(item.get("datapack_name") or item.get("name") or "")
                did = str(item.get("datapack_id") or item.get("id") or "")
                if name and did:
                    by_name[name] = did
        for key, name in (("signals", self.config.signals_datapack), ("patterns", self.config.patterns_datapack)):
            if name in by_name:
                self._datapack_ids[key] = by_name[name]
                continue
            created = self._call("datapack_create", {
                "name": name,
                "description": ("Cheokdo Remember-the-Attacker: hash-only risk signals"
                                if key == "signals" else "Cheokdo Remember-the-Attacker: confirmed attack patterns"),
                "conversation_id": boot_cid,
            })
            did = ""
            if isinstance(created, Mapping):
                did = str(created.get("datapack_id") or created.get("id") or "")
            if not did:
                raise MekoToolError("datapack_create_failed", f"could not create datapack {name}", created)
            self._datapack_ids[key] = did
        return dict(self._datapack_ids)

    # -- MemoryBackend -----------------------------------------------------

    def write_signal(self, record: Mapping[str, Any]) -> str:
        datapack = self._datapack("signals")
        conversation_id = self._conversation(datapack)
        metadata = {
            "schema": SIGNAL_SCHEMA,
            "kind": record.get("kind"), "agent": record.get("agent"),
            "cluster_id": record.get("cluster_id"), "decision": record.get("decision"),
            "trace_id": record.get("trace_id"), "event_id": record.get("event_id"),
            "record_hash": record.get("record_hash"),
        }
        payload = self._call("memory_add", {
            "text": signal_text(record),
            "conversation_id": conversation_id,
            "agent_id": self.config.agent_id,
            "datapack_id": datapack,
            "metadata": _canonical(metadata),
        })
        memory_id = ""
        results = payload.get("results") if isinstance(payload, Mapping) else None
        if isinstance(results, list) and results and isinstance(results[0], Mapping):
            memory_id = str(results[0].get("id") or "")
        elif isinstance(payload, Mapping):
            memory_id = str(payload.get("id") or payload.get("memory_id") or "")
        if not memory_id:
            raise MekoToolError("memory_add_failed", "reply has no memory id", payload)
        self.counts["signal_writes"] += 1
        return memory_id

    def search_signals(self, query: Mapping[str, Any], *, limit: int = DEFAULT_SEARCH_LIMIT
                       ) -> List[Dict[str, Any]]:
        datapack = self._datapack("signals")
        conversation_id = self._conversation(datapack)
        text = str(query.get("query") or signal_search_query(query))
        payload = self._call("context_search", {
            "query": text,
            "conversation_id": conversation_id,
            "agent_id": self.config.agent_id,
            "datapack_id": datapack,
            "limit": int(limit),
            "force_source": "memory",
        })
        hits = [_normalize_memory_hit(h) for h in _extract_memory_hits(payload)[:max(1, int(limit))]]
        self.counts["signal_searches"] += 1
        return hits

    def write_pattern(self, record: Mapping[str, Any]) -> str:
        datapack = self._datapack("patterns")
        conversation_id = self._conversation(datapack)
        metadata = {
            "schema": PATTERN_SCHEMA, "signature": record.get("signature"),
            "cluster_id": record.get("cluster_id"), "record_hash": record.get("record_hash"),
        }
        payload = self._call("memory_add", {
            "text": pattern_text(record),
            "conversation_id": conversation_id,
            "agent_id": self.config.agent_id,
            "datapack_id": datapack,
            "metadata": _canonical(metadata),
        })
        memory_id = ""
        results = payload.get("results") if isinstance(payload, Mapping) else None
        if isinstance(results, list) and results and isinstance(results[0], Mapping):
            memory_id = str(results[0].get("id") or "")
        elif isinstance(payload, Mapping):
            memory_id = str(payload.get("id") or payload.get("memory_id") or "")
        if not memory_id:
            raise MekoToolError("memory_add_failed", "pattern reply has no memory id", payload)
        self.counts["pattern_writes"] += 1
        return memory_id

    def load_patterns(self, *, limit: int = 200) -> List[Dict[str, Any]]:
        datapack = self._datapack("patterns")
        conversation_id = self._conversation(datapack)
        patterns: List[Dict[str, Any]] = []
        page = 1
        max_pages = 10
        while page <= max_pages:
            payload = self._call("memory_get_all", {
                "conversation_id": conversation_id,
                "agent_id": self.config.agent_id,
                "datapack_id": datapack,
                "page": page,
                "page_size": 100,
            })
            rows: Sequence[Any] = []
            total_pages = 1
            if isinstance(payload, Mapping):
                rows = payload.get("memories") or payload.get("results") or []
                try:
                    total_pages = max(1, int(payload.get("total_pages") or 1))
                except (TypeError, ValueError):
                    total_pages = 1
            elif isinstance(payload, list):
                rows = payload
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                text = row.get("data") or row.get("memory") or row.get("text") or ""
                parsed = parse_pattern_text(str(text))
                if parsed:
                    parsed["memory_id"] = str(row.get("id") or "")
                    patterns.append(parsed)
                if len(patterns) >= limit:
                    break
            if len(patterns) >= limit or page >= total_pages:
                break
            page += 1
        self.counts["pattern_loads"] += 1
        return patterns[:limit]

    def write_trace(self, record: Mapping[str, Any]) -> str:
        datapack = self._datapack("signals")
        conversation_id = self._conversation(datapack)
        turn = _trace_turn(record)
        metadata = {
            "schema": TRACE_SCHEMA, "trace_id": record.get("trace_id"),
            "cluster_id": record.get("cluster_id"), "decision": record.get("decision"),
            "record_hash": record.get("record_hash"),
        }
        payload = self._call("conversation_add_message", {
            "conversation_id": conversation_id,
            "agent_id": self.config.agent_id,
            "datapack_id": datapack,
            "input": turn["input"],
            "output": turn["output"],
            "reasoning": turn["reasoning"],
            "plan": turn["plan"],
            "metadata": _canonical(metadata),
        })
        message_id = ""
        if isinstance(payload, Mapping):
            message_id = str(payload.get("message_id") or payload.get("id") or "")
        if not message_id:
            raise MekoToolError("conversation_add_message_failed", "reply has no message id", payload)
        self.counts["trace_writes"] += 1
        return message_id

    # -- diagnostics -------------------------------------------------------

    def stats(self) -> Dict[str, Any]:
        latencies = self.latencies_ms[-500:]
        return {
            "backend": self.name,
            "mcp_url": self.config.mcp_url,
            "agent_id": self.config.agent_id,
            "run_id": self.run_id,
            **self.counts,
            "requests": self.client.request_count,
            "last_error": self.last_error,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
        }

    def describe(self) -> Dict[str, Any]:
        return {
            "backend": self.name,
            "mcp_url": self.config.mcp_url,
            "signals_datapack": self._datapack("signals"),
            "patterns_datapack": self._datapack("patterns"),
            "agent_id": self.config.agent_id,
            "run_id": self.run_id,
            "datapacks_bootstrapped": bool(self._datapack_ids),
        }

    def close(self) -> None:
        self.client.close()


# ---------------------------------------------------------------------------
# MockMekoServer / MockMekoBackend -- offline contract test double
# ---------------------------------------------------------------------------

class MockMekoServer:
    """In-process mock of the documented Meko Cloud MCP surface.

    Enforces the documented wire rules (Bearer ``mko_tkn_`` + ``User-Agent``,
    ``Accept`` advertising JSON and SSE, ``conversation_id`` required on every
    tool except ``conversation_create``) and records every raw request body so
    the tests can assert that no raw identifier ever leaves the ledger.
    """

    _TOOLS = frozenset({
        "conversation_create", "conversation_add_message", "datapack_list", "datapack_create",
        "memory_add", "context_search", "memory_search", "memory_get_all",
        "knowledgebase_upload_document", "knowledgebase_document_status",
        "knowledgebase_search", "track_token_usage",
    })

    def __init__(self, *, sse_mode: bool = False, session_header: bool = False, down: bool = False,
                 fail_tools: Iterable[str] = (), quota_error: Optional[str] = None) -> None:
        self.sse_mode = bool(sse_mode)
        self.session_header = bool(session_header)
        self.down = bool(down)
        self.fail_tools = set(fail_tools or ())
        self.quota_error = quota_error
        self.lock = threading.Lock()
        self.requests: List[Dict[str, Any]] = []
        self.datapacks: Dict[str, Dict[str, Any]] = {
            "dp_default": {
                "datapack_id": "dp_default", "datapack_name": "meko_default_datapack",
                "description": "default datapack", "grant": "owner", "user_id": "mock-user",
                "created_at": 0.0, "updated_at": 0.0,
            },
        }
        self.datapack_ids_by_name: Dict[str, str] = {"meko_default_datapack": "dp_default"}
        self.conversations: Dict[str, Dict[str, Any]] = {}
        self.conversations_by_session: Dict[str, str] = {}
        self.memories: Dict[str, List[Dict[str, Any]]] = {}
        self.turns: Dict[str, List[Dict[str, Any]]] = {}
        self.kb_documents: Dict[str, Dict[str, Any]] = {}
        self.kb_status_sequence: List[str] = ["indexing", "completed"]
        self.kb_uploads: List[Dict[str, Any]] = []
        self.token_usage: List[Dict[str, Any]] = []
        self._kb_seq = 0
        self._session_id = ""

    # -- transport ---------------------------------------------------------

    def handle(self, method: str, url: str, headers: Mapping[str, str], body: bytes
               ) -> Tuple[int, Dict[str, str], bytes]:
        hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body or "")
        try:
            message = json.loads(text) if text else {}
        except ValueError:
            return self._json(400, {"error": {"code": "PARSE_ERROR", "message": "invalid JSON"}})
        if not isinstance(message, dict):
            return self._json(400, {"error": {"code": "PARSE_ERROR", "message": "expected one JSON-RPC message"}})
        rpc_method = str(message.get("method") or "")
        tool = ""
        arguments: Dict[str, Any] = {}
        if rpc_method == "tools/call":
            params = message.get("params") or {}
            tool = str(params.get("name") or "")
            arguments = params.get("arguments") or {}
        with self.lock:
            self.requests.append({
                "rpc": rpc_method, "tool": tool, "arguments": arguments,
                "headers": dict(hdrs), "raw_text": text,
            })
        if method != "POST" or not str(url).endswith("/mcp"):
            return self._json(405, {"error": {"code": "METHOD_NOT_ALLOWED", "message": "use POST /mcp"}})
        auth = hdrs.get("authorization", "")
        if not auth.startswith("Bearer ") or not auth[7:].startswith(MEKO_API_KEY_PREFIX):
            return self._json(401, {"error": {"code": "UNAUTHORIZED",
                                              "message": "missing or malformed authorization header"}})
        if not hdrs.get("user-agent"):
            return self._json(400, {"error": {"code": "USER_AGENT_REQUIRED",
                                              "message": "User-Agent header is required"}})
        accept = hdrs.get("accept", "")
        if "application/json" not in accept or "text/event-stream" not in accept:
            return self._json(406, {"error": {"code": "NOT_ACCEPTABLE",
                                              "message": "Client must accept both application/json and text/event-stream"}})
        if self.down:
            return self._json(503, {"error": {"code": "SERVICE_UNAVAILABLE", "message": "mock Meko is down"}})
        if self.session_header and rpc_method != "initialize":
            if not self._session_id or hdrs.get("mcp-session-id") != self._session_id:
                return self._json(400, {"error": {"code": "SESSION_REQUIRED",
                                                  "message": "missing or unknown Mcp-Session-Id"}})
        if "id" not in message:
            return 202, {}, b""
        request_id = message.get("id")
        if rpc_method == "initialize":
            result = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "Meko", "version": "mock-1.0"},
            }
            extra: Dict[str, str] = {}
            if self.session_header:
                self._session_id = "mock-session-" + uuid.uuid4().hex[:12]
                extra["Mcp-Session-Id"] = self._session_id
            return self._rpc_result(request_id, result, extra)
        if rpc_method == "tools/call":
            payload, is_error, rpc_error = self._dispatch(tool, arguments)
            if rpc_error is not None:
                return self._json(200, {"jsonrpc": "2.0", "id": request_id, "error": rpc_error})
            result = {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "structuredContent": {"result": payload},
                "isError": bool(is_error),
            }
            return self._rpc_result(request_id, result, {})
        return self._json(200, {"jsonrpc": "2.0", "id": request_id,
                                "error": {"code": -32601, "message": f"method not found: {rpc_method}"}})

    def _json(self, status: int, obj: Any) -> Tuple[int, Dict[str, str], bytes]:
        return status, {"Content-Type": "application/json"}, json.dumps(obj, ensure_ascii=False).encode("utf-8")

    def _rpc_result(self, request_id: Any, result: Any, extra_headers: Mapping[str, str]
                    ) -> Tuple[int, Dict[str, str], bytes]:
        doc = json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}, ensure_ascii=False)
        headers = {"Content-Type": "text/event-stream" if self.sse_mode else "application/json"}
        headers.update(extra_headers or {})
        body = (f"event: message\ndata: {doc}\n\n" if self.sse_mode else doc).encode("utf-8")
        return 200, headers, body

    # -- tools -------------------------------------------------------------

    def _dispatch(self, tool: str, args: Mapping[str, Any]) -> Tuple[Any, bool, Optional[Dict[str, Any]]]:
        if tool not in self._TOOLS:
            return None, False, {"code": -32602, "message": f"unknown tool: {tool}"}
        if tool != "conversation_create":
            conversation_id = str(args.get("conversation_id") or "")
            if not conversation_id:
                return {"error": "conversation_id_required", "detail": "conversation_id is required"}, False, None
            if conversation_id not in self.conversations:
                return {"error": "not_found", "detail": "conversation not found"}, False, None
        if tool in self.fail_tools:
            return {"error": f"{tool}_failed", "detail": "mock failure"}, True, None
        if self.quota_error == tool:
            return {"error": "free_tier_limit_reached",
                    "detail": f"Free tier limit reached for {tool}",
                    "metric_name": tool, "resets_at": None}, False, None
        handler = getattr(self, f"_tool_{tool}")
        return handler(args), False, None

    def _tool_conversation_create(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        agent_id = str(args.get("agent_id") or "meko_agent")
        datapack = str(args.get("datapack_id") or "meko_default_datapack")
        session_id = str(args.get("session_id") or "")
        if session_id and session_id in self.conversations_by_session:
            existing = self.conversations[self.conversations_by_session[session_id]]
            return {k: v for k, v in existing.items() if k != "datapack_id"}
        conversation_id = str(uuid.uuid4())
        now = round(time.time(), 3)
        record = {
            "id": conversation_id, "conversation_id": conversation_id, "agent_id": agent_id,
            "user_id": "mock-user", "app_id": None, "run_id": str(uuid.uuid4()),
            "title": str(args.get("title") or ""), "datapack_id": datapack,
            "metadata": {}, "created_at": now, "updated_at": now,
        }
        self.conversations[conversation_id] = record
        if session_id:
            self.conversations_by_session[session_id] = conversation_id
        self.turns.setdefault(conversation_id, [])
        return {k: v for k, v in record.items() if k != "datapack_id"}

    def _tool_datapack_list(self, args: Mapping[str, Any]) -> List[Dict[str, Any]]:
        return [dict(dp) for dp in self.datapacks.values()]

    def _tool_datapack_create(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        name = str(args.get("name") or "")
        if not (3 <= len(name) <= 60):
            return {"error": "VALIDATION_ERROR", "detail": "name must be 3-60 characters"}
        if name in self.datapack_ids_by_name:
            return {"error": "CONFLICT", "detail": "a datapack with this name already exists"}
        datapack_id = str(uuid.uuid4())
        now = round(time.time(), 3)
        self.datapacks[datapack_id] = {
            "datapack_id": datapack_id, "datapack_name": name,
            "description": str(args.get("description") or ""), "grant": "owner",
            "user_id": "mock-user", "created_at": now, "updated_at": now,
        }
        self.datapack_ids_by_name[name] = datapack_id
        return {"datapack_id": datapack_id, "agent_id": "mock-agent", "name": name}

    def _tool_memory_add(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        text = str(args.get("text") or "")
        datapack = str(args.get("datapack_id") or "meko_default_datapack")
        metadata = args.get("metadata")
        if isinstance(metadata, str):
            try:
                metadata = json.loads(metadata)
            except ValueError:
                return {"error": "invalid_metadata", "detail": "metadata must be a valid JSON string."}
        if not isinstance(metadata, dict):
            metadata = {}
        memory_id = str(uuid.uuid4())
        record = {
            "id": memory_id, "memory": text, "metadata": metadata,
            "agent_id": str(args.get("agent_id") or "meko_agent"),
            "conversation_id": str(args.get("conversation_id") or ""),
            "created_at": round(time.time(), 3), "datapack": datapack,
        }
        self.memories.setdefault(datapack, []).append(record)
        return {"results": [{"id": memory_id, "memory": text, "event": "ADD",
                             "actor_id": record["agent_id"], "role": "user"}]}

    def _search(self, args: Mapping[str, Any]) -> List[Dict[str, Any]]:
        query = str(args.get("query") or "")
        datapack = str(args.get("datapack_id") or "meko_default_datapack")
        try:
            limit = max(1, int(args.get("limit") or 10))
        except (TypeError, ValueError):
            limit = 10
        token_pattern = re.compile(r"[a-z0-9_]+")
        query_tokens = {t for t in token_pattern.findall(query.lower()) if len(t) >= 4}
        hits: List[Dict[str, Any]] = []
        if not query_tokens:
            return hits
        for record in self.memories.get(datapack, []):
            memory_tokens = {t for t in token_pattern.findall(str(record["memory"]).lower()) if len(t) >= 4}
            overlap = len(query_tokens & memory_tokens)
            if overlap == 0:
                continue
            score = round(overlap / max(1, len(query_tokens)), 4)
            hits.append({
                "id": record["id"], "memory": record["memory"], "score": score,
                "raw_similarity_score": score, "agent_id": record["agent_id"],
                "created_at": record["created_at"], "metadata": record["metadata"],
            })
        hits.sort(key=lambda h: (-h["score"], -h["created_at"]))
        return hits[:limit]

    def _tool_context_search(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        force = str(args.get("force_source") or "auto")
        hits = self._search(args) if force in ("auto", "memory") else []
        kb_hits = self._kb_search(args) if force in ("auto", "knowledge_base") else []
        sent = 200 * (len(hits) + len(kb_hits))
        return {
            "results": {
                "knowledge_base": kb_hits,
                "memory": hits,
                "conversation": {"hits": [], "thread": []},
            },
            "token_savings": {"tokens_sent": sent, "tokens_saved": max(0, 10000 - sent),
                              "baseline_tokens": 10000},
            "match_quality": "high" if (hits or kb_hits) else "none",
            "agent_hint": "mock Meko context search",
        }

    # -- knowledge base + token usage (contract surface for meko_kb_playbook) --

    def register_kb_chunks(self, document_key: str, text: str) -> int:
        """Split a markdown document on '## ' headings for the mock KB search."""
        doc = self.kb_documents[document_key]
        chunks = [c.strip() for c in re.split(r"(?m)^## ", text) if c.strip()]
        doc["chunks"] = chunks
        return len(chunks)

    def _kb_search(self, args: Mapping[str, Any]) -> List[Dict[str, Any]]:
        query = str(args.get("query") or "")
        datapack = str(args.get("datapack_id") or "meko_default_datapack")
        try:
            limit = max(1, int(args.get("limit") or 10))
        except (TypeError, ValueError):
            limit = 10
        tokens = {t for t in re.findall(r"[a-z0-9_]+", query.lower()) if len(t) >= 3}
        scored: List[Tuple[float, str, int, str, Dict[str, Any]]] = []
        for key, doc in self.kb_documents.items():
            if doc["datapack"] != datapack:
                continue
            for index, chunk in enumerate(doc.get("chunks") or []):
                chunk_tokens = {t for t in re.findall(r"[a-z0-9_]+", chunk.lower()) if len(t) >= 3}
                overlap = len(tokens & chunk_tokens)
                if overlap == 0:
                    continue
                scored.append((overlap / max(1, len(tokens)), key, index, chunk, doc))
        scored.sort(key=lambda row: (-row[0], row[1], row[2]))
        results: List[Dict[str, Any]] = []
        for rank, (score, key, index, chunk, doc) in enumerate(scored[:limit], 1):
            results.append({
                "id": f"{key}#{index}", "chunk_text": chunk,
                "document_id": doc.get("document_id") or key,
                "distance": round(1.0 - score, 4), "match_type": "hybrid",
                "rerank_score": round(score, 4), "rank": rank,
            })
        return results

    def _tool_knowledgebase_upload_document(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        filename = str(args.get("filename") or "")
        try:
            size = int(args.get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        content_hash = str(args.get("content_hash") or "")
        head = str(args.get("content_head_base64") or "")
        if not filename or size <= 0 or not content_hash or not head:
            return {"error": "VALIDATION_ERROR",
                    "detail": "filename, size, content_hash, content_head_base64 are required"}
        datapack = str(args.get("datapack_id") or "meko_default_datapack")
        for key, doc in self.kb_documents.items():
            if doc["datapack"] == datapack and doc["content_hash"] == content_hash:
                return {"datapack_id": datapack, "url": "", "key": key,
                        "already_uploaded": True, "existing_filename": doc["filename"]}
        self._kb_seq += 1
        key = f"kb/{datapack}/doc-{self._kb_seq}"
        self.kb_documents[key] = {
            "filename": filename, "size": size, "content_hash": content_hash,
            "content_head_base64": head, "datapack": datapack,
            "state_index": 0, "chunks": [], "document_id": "",
        }
        self.kb_uploads.append({k: args.get(k) for k in
                                ("filename", "size", "content_hash", "content_head_base64", "datapack_id")})
        return {"datapack_id": datapack, "url": f"https://mock-presigned.s3.local/{key}",
                "fields": {"key": key, "policy": "mock-policy", "x-amz-signature": "mock"},
                "key": key, "already_uploaded": False}

    def _tool_knowledgebase_document_status(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        key = str(args.get("document_key") or "")
        doc = self.kb_documents.get(key)
        if doc is None:
            return {"error": "NOT_FOUND", "detail": f"unknown document_key {key}"}
        sequence = self.kb_status_sequence or ["completed"]
        state = sequence[min(doc["state_index"], len(sequence) - 1)]
        doc["state_index"] += 1
        payload: Dict[str, Any] = {
            "document_key": key, "state": state, "filename": doc["filename"], "size": doc["size"],
            "message": "" if state == "completed" else f"document is {state}",
        }
        if state == "completed":
            if not doc.get("document_id"):
                doc["document_id"] = "doc-" + key.rsplit("/", 1)[-1]
            payload["document_id"] = doc["document_id"]
        return payload

    def _tool_knowledgebase_search(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        hits = self._kb_search(args)
        return {"results": hits, "count": len(hits)}

    def _tool_track_token_usage(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        record = dict(args)
        input_tokens = int(record.get("input_tokens") or 0)
        output_tokens = int(record.get("output_tokens") or 0)
        total = record.get("total_tokens")
        total_tokens = int(total) if total is not None else input_tokens + output_tokens
        self.token_usage.append(record)
        return {"recorded": True, "name": record.get("name"),
                "usage": {"input": input_tokens, "output": output_tokens, "total": total_tokens}}

    def _tool_memory_search(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        return {"results": self._search(args)}

    def _tool_memory_get_all(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        datapack = str(args.get("datapack_id") or "meko_default_datapack")
        try:
            page = max(1, int(args.get("page") or 1))
            page_size = min(100, max(1, int(args.get("page_size") or 20)))
        except (TypeError, ValueError):
            page, page_size = 1, 20
        rows = list(reversed(self.memories.get(datapack, [])))
        total = len(rows)
        total_pages = max(1, (total + page_size - 1) // page_size)
        chunk = rows[(page - 1) * page_size: page * page_size]
        memories = [{
            "id": r["id"], "data": r["memory"], "agent_id": r["agent_id"],
            "conversation_id": r["conversation_id"], "user_id": "mock-user",
            "created_at": r["created_at"], "is_mine": True,
        } for r in chunk]
        return {"criteria": {}, "memories": memories, "top_k": page_size, "total": total,
                "page": page, "page_size": page_size, "total_pages": total_pages}

    def _tool_conversation_add_message(self, args: Mapping[str, Any]) -> Dict[str, Any]:
        conversation_id = str(args.get("conversation_id") or "")
        message_id = str(uuid.uuid4())
        self.turns.setdefault(conversation_id, []).append({
            "message_id": message_id, "input": args.get("input"), "output": args.get("output"),
            "reasoning": args.get("reasoning"), "plan": args.get("plan"),
            "agent_id": args.get("agent_id"), "created_at": round(time.time(), 3),
        })
        return {"status": "accepted", "message_id": message_id, "conversation_id": conversation_id}


class MockMekoBackend(MekoBackend):
    """MekoBackend wired to an in-process :class:`MockMekoServer` (offline contract tests)."""

    name = "mock-meko"

    def __init__(self, *, sse_mode: bool = False, session_header: bool = False, down: bool = False,
                 fail_tools: Iterable[str] = (), quota_error: Optional[str] = None,
                 server: Optional[MockMekoServer] = None) -> None:
        self.server = server or MockMekoServer(
            sse_mode=sse_mode, session_header=session_header, down=down,
            fail_tools=fail_tools, quota_error=quota_error)
        config = MekoConfig(
            api_key="mko_tkn_mock_contract_test",
            mcp_url="http://mock-meko.local/mcp",
            user_agent=DEFAULT_USER_AGENT,
            signals_datapack=DEFAULT_SIGNALS_DATAPACK,
            patterns_datapack=DEFAULT_PATTERNS_DATAPACK,
            agent_id=DEFAULT_AGENT_ID,
            max_writes=1_000_000,
            max_searches=1_000_000,
        )
        client = MekoMCPClient(config.mcp_url, config.api_key, user_agent=config.user_agent,
                               timeout=5.0, transport=self.server.handle)
        super().__init__(config, client=client)

    @property
    def requests(self) -> List[Dict[str, Any]]:
        return self.server.requests

    def describe(self) -> Dict[str, Any]:
        described = super().describe()
        described["backend"] = self.name
        described["mcp_url"] = "mock://in-process/mcp"
        return described

    def close(self) -> None:
        super().close()


# ---------------------------------------------------------------------------
# RememberedMemory -- facade: local scorer + context-layer backend
# ---------------------------------------------------------------------------

class RememberedMemory:
    """Wrap :class:`AttackerMemory` with a :class:`MemoryBackend` context layer.

    ``observe(event)`` returns exactly the same :class:`MemoryDecision` the local
    scorer produces (parity), while sharing hash-only signals with the backend,
    writing confirmed patterns to the separate patterns store, looking up prior
    shared signals on interventions and recording decision traces.  The backend
    evidence lands in the trace document under ``"context_layer"``.
    """

    def __init__(self, memory: AttackerMemory, backend: MemoryBackend, *,
                 on_error: str = "fail-closed", import_patterns: bool = False,
                 max_writes: int = DEFAULT_MAX_WRITES, max_searches: int = DEFAULT_MAX_SEARCHES,
                 on_close: Optional[Callable[["RememberedMemory"], None]] = None) -> None:
        if on_error not in ("fail-closed", "fallback"):
            raise ValueError("on_error must be fail-closed or fallback")
        self.memory = memory
        self.backend = backend
        self.on_error = on_error
        self._on_close = on_close
        self._closed = False
        self.degraded = False
        self.degraded_reason = ""
        self._sqlite_backend = SQLiteBackend(memory)
        self.max_writes = int(max_writes)
        self.max_searches = int(max_searches)
        self._searched_clusters: set = set()
        self._patterns_written: set = set()
        self.counts: Dict[str, int] = {
            "signals_written": 0, "signals_skipped": 0, "searches": 0, "searches_skipped": 0,
            "patterns_written": 0, "traces_written": 0, "backend_errors": 0, "fallbacks": 0,
            "patterns_imported": 0,
        }
        if import_patterns:
            self._import_patterns()

    # -- lifecycle ---------------------------------------------------------

    @property
    def path(self) -> str:
        return self.memory.path

    def __enter__(self) -> "RememberedMemory":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self._on_close is not None:
                self._on_close(self)
        except Exception:  # pragma: no cover - defensive
            pass
        try:
            self.backend.close()
        except Exception:  # pragma: no cover - defensive
            pass
        self.memory.close()

    # -- error handling (fail-closed or fallback) --------------------------

    def _handle_error(self, exc: MekoError) -> None:
        self.counts["backend_errors"] += 1
        if self.on_error == "fallback" and not isinstance(self.backend, SQLiteBackend):
            self.degraded = True
            reason = f"{type(exc).__name__}: {exc}"
            if not self.degraded_reason:
                self.degraded_reason = reason
            self.backend = self._sqlite_backend
            self.counts["fallbacks"] += 1
            print(f"[meko_adapter] context layer failed ({reason}); "
                  f"continuing with the local SQLite fallback backend", file=sys.stderr)
            return
        raise MekoUnavailableError(
            f"Meko context layer unavailable (fail-closed): {exc}", cause=exc)

    def _backend_call(self, method_name: str, *args: Any, **kwargs: Any) -> Any:
        method = getattr(self.backend, method_name)
        try:
            return method(*args, **kwargs)
        except MekoError as exc:
            self._handle_error(exc)
            # fallback: _handle_error switched to SQLiteBackend -> retry locally
            return getattr(self.backend, method_name)(*args, **kwargs)

    def _import_patterns(self) -> None:
        try:
            rows = self._backend_call("load_patterns", limit=200)
        except MekoUnavailableError:
            raise
        existing = {p["signature"] for p in self.memory.list_patterns()}
        for pattern in rows or []:
            signature = str(pattern.get("signature") or "")
            cluster_id = str(pattern.get("cluster_id") or "")
            if not signature or not cluster_id or signature in existing:
                continue
            if self.memory.register_pattern(signature, cluster_id, pattern.get("created_at")):
                self.counts["patterns_imported"] += 1
                existing.add(signature)

    # -- observe -----------------------------------------------------------

    @staticmethod
    def _should_write(record: Mapping[str, Any], decision: MemoryDecision) -> bool:
        return decision.decision != "allow" or record.get("kind") in MEKO_SIGNAL_KINDS

    def _write_new_patterns(self, decision: MemoryDecision, context: Dict[str, Any]) -> None:
        for pattern in self.memory.list_patterns():
            signature = str(pattern.get("signature") or "")
            if pattern.get("cluster_id") != decision.cluster_id or signature in self._patterns_written:
                continue
            record = build_pattern_record(pattern, source_trace=decision.trace_id)
            memory_id = self._backend_call("write_pattern", record)
            self._patterns_written.add(signature)
            self.counts["patterns_written"] += 1
            context["pattern_memory_id"] = memory_id
            context["pattern_signature"] = signature

    def observe(self, event: Mapping[str, Any]) -> MemoryDecision:
        """Decide one event locally, then share/lookup its hash-only context."""
        decision = self.memory.observe(event)
        record = build_signal_record(self.memory, decision)
        context: Dict[str, Any] = {"backend": getattr(self.backend, "name", "unknown")}

        # 1) risk signal -> shared signals datapack (only risk signals / interventions)
        if self._should_write(record, decision) and self.counts["signals_written"] < self.max_writes:
            context["signal_memory_id"] = self._backend_call("write_signal", record)
            self.counts["signals_written"] += 1
        else:
            self.counts["signals_skipped"] += 1

        # 2) confirmed attack pattern -> separate patterns datapack
        if decision.decision in ("block_memory", "block_policy"):
            self._write_new_patterns(decision, context)

        # 3) shared-context lookup on interventions, once per cluster per run
        if decision.decision != "allow" and decision.cluster_id not in self._searched_clusters:
            if self.counts["searches"] < self.max_searches:
                hits = self._backend_call("search_signals", record, limit=DEFAULT_SEARCH_LIMIT)
                self._searched_clusters.add(decision.cluster_id)
                self.counts["searches"] += 1
                context["search"] = {"queried": True, "hit_count": len(hits), "hits": list(hits)}
            else:
                self.counts["searches_skipped"] += 1

        # 4) decision trace (Meko conversation trace) for hard blocks
        if decision.decision in ("block_memory", "block_policy") and self.counts["traces_written"] < self.max_writes:
            trace_record = build_trace_record(self.memory, decision)
            context["trace_message_id"] = self._backend_call("write_trace", trace_record)
            self.counts["traces_written"] += 1

        context["backend"] = getattr(self.backend, "name", "unknown")
        context["degraded"] = self.degraded
        self.memory.attach_context(decision.trace_id, "context_layer", context)
        return decision

    # -- read side ---------------------------------------------------------

    def explain(self, trace_id: str) -> Dict[str, Any]:
        return self.memory.explain(trace_id)

    def verify_chain(self) -> bool:
        return self.memory.verify_chain()

    def raw_scan(self, needles: Iterable[str]) -> List[str]:
        return self.memory.raw_scan(needles)

    def stats(self) -> Dict[str, Any]:
        ledger = dict(self.memory.stats())
        ledger["context_layer"] = {
            "backend": getattr(self.backend, "name", "unknown"),
            "degraded": bool(self.degraded),
            "degraded_reason": self.degraded_reason,
            **self.counts,
            "backend_stats": self.backend.stats(),
            "target": self.backend.describe(),
        }
        return ledger


# ---------------------------------------------------------------------------
# Factories
# ---------------------------------------------------------------------------

VALID_BACKENDS = ("sqlite", "meko", "mock-meko")


def open_memory(backend: str = "sqlite", db_path: Any = "attacker_memory.db", *,
                config: Optional[PolicyConfig] = None,
                meko_config: Optional[MekoConfig] = None,
                on_error: Optional[str] = None,
                import_patterns: Optional[bool] = None,
                max_writes: Optional[int] = None,
                max_searches: Optional[int] = None,
                mock_options: Optional[Mapping[str, Any]] = None,
                on_close: Optional[Callable[[RememberedMemory], None]] = None) -> RememberedMemory:
    """Open a :class:`RememberedMemory` on ``sqlite``, ``meko`` or ``mock-meko``."""
    key = str(backend or "").strip().lower()
    if key not in VALID_BACKENDS:
        raise ValueError(f"unknown backend {backend!r} (expected one of {', '.join(VALID_BACKENDS)})")
    memory = AttackerMemory(db_path, config=config)
    try:
        if key == "sqlite":
            layer: MemoryBackend = SQLiteBackend(memory)
            return RememberedMemory(memory, layer, on_error="fail-closed", import_patterns=False,
                                    max_writes=1_000_000, max_searches=1_000_000, on_close=on_close)
        if key == "meko":
            cfg = meko_config or MekoConfig.from_env()
            if on_error is not None:
                cfg = replace(cfg, on_error=on_error)
            if import_patterns is not None:
                cfg = replace(cfg, import_patterns=bool(import_patterns))
            if max_writes is not None:
                cfg = replace(cfg, max_writes=int(max_writes))
            if max_searches is not None:
                cfg = replace(cfg, max_searches=int(max_searches))
            cfg.validate()
            layer = MekoBackend(cfg)
            return RememberedMemory(memory, layer, on_error=cfg.on_error,
                                    import_patterns=cfg.import_patterns,
                                    max_writes=cfg.max_writes, max_searches=cfg.max_searches,
                                    on_close=on_close)
        opts = dict(mock_options or {})
        layer = MockMekoBackend(**opts)
        return RememberedMemory(
            memory, layer, on_error=on_error or "fail-closed",
            import_patterns=bool(import_patterns),
            max_writes=int(max_writes if max_writes is not None else 1_000_000),
            max_searches=int(max_searches if max_searches is not None else 1_000_000),
            on_close=on_close)
    except Exception:
        try:
            memory.close()
        except Exception:  # pragma: no cover - defensive
            pass
        raise


def memory_factory_for(backend: str, **kwargs: Any) -> Callable[[Any], RememberedMemory]:
    """Return a ``db_path -> RememberedMemory`` factory for the scenario/stream runners."""
    def factory(db_path: Any) -> RememberedMemory:
        return open_memory(backend, db_path, **kwargs)
    return factory


# ---------------------------------------------------------------------------
# CLI helpers shared by demo_cli.py and stream_bench.py
# ---------------------------------------------------------------------------

def add_backend_args(parser: argparse.ArgumentParser) -> None:
    """Add ``--backend`` and the Meko / mock-meko flags to an argparse parser."""
    parser.add_argument("--backend", choices=list(VALID_BACKENDS), default="sqlite",
                        help="context-layer backend (default: sqlite local ledger)")
    parser.add_argument("--meko-on-error", choices=["fail-closed", "fallback"], default=None,
                        help="Meko failure mode (default: fail-closed)")
    parser.add_argument("--meko-import-patterns", action="store_true", default=None,
                        help="load confirmed patterns from Meko at session start")
    parser.add_argument("--meko-max-writes", type=int, default=None, help="cap Meko signal writes per run")
    parser.add_argument("--meko-max-searches", type=int, default=None, help="cap Meko context searches per run")
    parser.add_argument("--meko-signals-datapack", default=None, help="signals datapack name or id")
    parser.add_argument("--meko-patterns-datapack", default=None, help="confirmed-patterns datapack name or id")
    parser.add_argument("--meko-bootstrap", action="store_true",
                        help="ensure the signals / confirmed-patterns datapacks exist on Meko before the run")
    parser.add_argument("--mock-meko-fault", choices=["none", "down", "quota"], default="none",
                        help="offline mock-meko fault injection (tests only)")
    parser.add_argument("--mock-meko-sse", action="store_true", help="make mock-meko reply with SSE streams")
    parser.add_argument("--mock-meko-session", action="store_true",
                        help="make mock-meko require Mcp-Session-Id")


def meko_kwargs_from_args(args: argparse.Namespace) -> Dict[str, Any]:
    """Build the ``open_memory`` kwargs for the chosen backend from parsed CLI args."""
    backend = args.backend
    if backend == "sqlite":
        return {}
    if backend == "meko":
        cfg = MekoConfig.from_env(
            signals_datapack=getattr(args, "meko_signals_datapack", None),
            patterns_datapack=getattr(args, "meko_patterns_datapack", None),
            on_error=getattr(args, "meko_on_error", None),
            import_patterns=getattr(args, "meko_import_patterns", None),
            max_writes=getattr(args, "meko_max_writes", None),
            max_searches=getattr(args, "meko_max_searches", None),
        )
        cfg.validate()
        if getattr(args, "meko_bootstrap", False):
            ids = bootstrap_meko(cfg)
            cfg = replace(cfg, signals_datapack=ids["signals"], patterns_datapack=ids["patterns"])
        return {"meko_config": cfg, "on_error": cfg.on_error,
                "import_patterns": cfg.import_patterns,
                "max_writes": cfg.max_writes, "max_searches": cfg.max_searches}
    mock_options = {
        "sse_mode": bool(getattr(args, "mock_meko_sse", False)),
        "session_header": bool(getattr(args, "mock_meko_session", False)),
        "down": getattr(args, "mock_meko_fault", "none") == "down",
        "quota_error": "context_search" if getattr(args, "mock_meko_fault", "none") == "quota" else None,
    }
    return {"mock_options": mock_options, "on_error": getattr(args, "meko_on_error", None) or "fail-closed",
            "import_patterns": bool(getattr(args, "meko_import_patterns", False)),
            "max_writes": getattr(args, "meko_max_writes", None),
            "max_searches": getattr(args, "meko_max_searches", None)}


def bootstrap_meko(meko_config: Optional[MekoConfig] = None) -> Dict[str, str]:
    """Ensure the signals / confirmed-patterns datapacks exist; return their ids."""
    cfg = meko_config or MekoConfig.from_env()
    cfg.validate()
    layer = MekoBackend(cfg)
    try:
        return layer.bootstrap()
    finally:
        layer.close()
