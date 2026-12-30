"""Cheokdo v0.8.0 approval governance layer (opt-in).

Three runtime approval features sit *around* the deterministic ``verify_action``
gate (which is unchanged):

  1. :class:`CircuitBreaker` — consecutive denials open the breaker and pause
     auto-approval (``CLOSED -> OPEN -> HALF_OPEN``), persisted in the durable
     SQLite state file (``approval_breaker`` table).
  2. :class:`ApprovalAuditLog` / :func:`verify_approval_log` — hash-chained
     ``approval_log.jsonl`` recording the provenance of every allow/deny
     decision.  Only hashes, enums and numbers are written (never the payload,
     the reviewer reasoning text or the operator id).
  3. :class:`ApprovalInbox` + :class:`ApprovalGate` — unattended runs (no TTY,
     cron, CI) never auto-approve: the reviewer is not called and every action
     that needs approval is parked in ``approval_inbox`` until a local operator
     CLI resolves it or the TTL (default 3600 s) expires (= deny).

Invariants (normative, see drafts/cheokdo_v080_circuit_breaker_spec.md §3):

  I1  The reviewer can only raise AWAITING_APPROVAL to ALLOW; never a DENY,
      never a HARD_FLOOR action.
  I2  Unknown / timeout / malformed reviewer output is UNSURE -> human.
  I3  run_mode unattended (or ci) never auto-approves; reviewer is not called
      and every approval-needed action is parked in the inbox.
  I4  HUMAN_ONLY actions need a human in every mode.
  I5  Every allow/deny decision is appended to the hash-chained approval log.
  I6  Approval settings are read only from operator-global sources (CLI flags,
      env, ~/.cheokdo/approval_policy.json); repository files are ignored.
  I7  A broken/unreadable breaker state fails closed (treated as OPEN).

Standard library only.
"""
from __future__ import annotations

import enum
import hashlib
import json
import math
import os
import re
import stat
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Protocol, Sequence, Tuple, runtime_checkable


# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------
GENESIS = "0" * 64
_DIGEST = re.compile(r"[0-9a-f]{64}")
_LABEL = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")
_MAX_LINE = 4096
_MAX_ACTION_TYPE = 64
_MAX_NOTE = 200
_THREAD_LOCK = threading.Lock()

APPROVER_SALT = "cheokdo-approval-approver-v1:"
APPROVAL_POLICY_ENV = "CHEOKDO_APPROVAL_POLICY"
APPROVAL_LOG_ENV = "CHEOKDO_APPROVAL_LOG"
APPROVAL_MODE_ENV = "CHEOKDO_APPROVAL_MODE"
RUN_MODE_ENV = "CHEOKDO_RUN_MODE"
BREAKER_THRESHOLD_ENV = "CHEOKDO_BREAKER_THRESHOLD"
BREAKER_COOLDOWN_ENV = "CHEOKDO_BREAKER_COOLDOWN_S"
INBOX_TTL_ENV = "CHEOKDO_APPROVAL_INBOX_TTL_S"

DEFAULT_INBOX_TTL_S = 3600.0
USER_POLICY_RELATIVE = os.path.join(".cheokdo", "approval_policy.json")


# ---------------------------------------------------------------------------
# enums
# ---------------------------------------------------------------------------
class RunMode(str, enum.Enum):
    ATTENDED = "attended"
    UNATTENDED = "unattended"
    CI = "ci"


class ApprovalMode(str, enum.Enum):
    INTERACTIVE = "interactive"
    AUTO_APPROVE = "auto_approve"
    AUTO_APPROVE_SHADOW = "auto_approve_shadow"


class ApprovalClass(str, enum.Enum):
    NONE = "none"
    REVIEWABLE = "reviewable"
    HUMAN_ONLY = "human_only"


class Provenance(str, enum.Enum):
    VERIFY_ALLOW = "verify_allow"
    USER_APPROVED = "user_approved"
    USER_DENIED = "user_denied"
    AUTO_APPROVED_REVIEWER = "auto_approved_reviewer"
    REVIEWER_DENIED = "reviewer_denied"
    STANDING_RULE = "standing_rule"
    CONFIG_ALLOWLIST = "config_allowlist"
    VERIFY_BLOCK = "verify_block"
    POLICY_DEFAULT_DENY = "policy_default_deny"


class ReviewerVerdictKind(str, enum.Enum):
    ALLOW = "allow"
    DENY = "deny"
    UNSURE = "unsure"


class BreakerState(str, enum.Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class PolicyError(ValueError):
    """An operator approval policy file is invalid or tries to weaken a floor."""


# ---------------------------------------------------------------------------
# data classes
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CircuitBreakerConfig:
    consecutive_denial_threshold: int = 3
    cooldown_s: float = 900.0
    max_cooldown_s: float = 3600.0
    backoff_factor: float = 2.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "consecutive_denial_threshold": int(self.consecutive_denial_threshold),
            "cooldown_s": float(self.cooldown_s),
            "max_cooldown_s": float(self.max_cooldown_s),
            "backoff_factor": float(self.backoff_factor),
        }


@dataclass(frozen=True)
class BreakerSnapshot:
    scope: str
    state: str
    consecutive_denials: int
    reopen_count: int
    opened_at: Optional[float]
    paused_until: Optional[float]
    updated_at: float

    def as_dict(self) -> Dict[str, Any]:
        return {
            "scope": self.scope,
            "state": self.state,
            "consecutive_denials": self.consecutive_denials,
            "reopen_count": self.reopen_count,
            "opened_at": self.opened_at,
            "paused_until": self.paused_until,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class ApprovalRequest:
    request_id: str
    session_id: str
    run_mode: RunMode
    approval_mode: ApprovalMode
    action_type: str
    payload_sha256: str
    certificate_sha256: str
    policy_version: str
    approval_class: ApprovalClass
    hard_floor: bool
    created_at: float


@dataclass(frozen=True)
class ReviewerVerdict:
    verdict: ReviewerVerdictKind
    reasoning: Optional[str]
    provider: Optional[str]
    model: Optional[str]
    called: bool
    validation_ok: bool
    latency_ms: float
    tokens_in: Optional[int] = None
    tokens_out: Optional[int] = None


@dataclass(frozen=True)
class ApprovalDecision:
    request_id: str
    decision: str  # "allow" | "deny"
    provenance: Provenance
    approver_kind: Optional[str]  # "human" | "reviewer" | None
    approver_id_hash: Optional[str]
    reviewer: Optional[ReviewerVerdict]
    breaker_state: str
    consecutive_denials: int
    reason_code: str
    risk_score: float
    latency_us: int
    decided_at: float

    def as_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "decision": self.decision,
            "provenance": self.provenance.value,
            "approver_kind": self.approver_kind,
            "approver_id_hash": self.approver_id_hash,
            "reviewer": reviewer_verdict_to_log(self.reviewer) if self.reviewer is not None else None,
            "breaker_state": self.breaker_state,
            "consecutive_denials": self.consecutive_denials,
            "reason_code": self.reason_code,
            "risk_score": self.risk_score,
            "latency_us": self.latency_us,
            "decided_at": self.decided_at,
        }


@dataclass(frozen=True)
class GateResult:
    request_id: str
    allowed: bool
    state: str  # "allowed" | "denied" | "awaiting_approval" | "blocked"
    decision: Optional[ApprovalDecision]
    inbox_id: Optional[str]
    message: str

    def as_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "allowed": self.allowed,
            "state": self.state,
            "decision": self.decision.as_dict() if self.decision is not None else None,
            "inbox_id": self.inbox_id,
            "message": self.message,
        }


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _digest_json(value: Any) -> str:
    """sha256 over a canonical JSON document; robust to non-JSON objects."""
    try:
        return hashlib.sha256(_canonical(value)).hexdigest()
    except (TypeError, ValueError, RecursionError):
        return hashlib.sha256(repr(value).encode("utf-8", "backslashreplace")).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8", "surrogatepass")).hexdigest()


def hash_operator_id(operator_id: str) -> str:
    """Approver id digest: sha256(fixed salt + operator id).  The raw id never lands in a log."""
    return _sha256_text(APPROVER_SALT + str(operator_id))


def _label(text: Any, default: str = "unknown") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", str(text or ""))[:128]
    return cleaned or default


def _new_uuid() -> str:
    return str(uuid.uuid4())


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def reviewer_verdict_to_log(v: ReviewerVerdict) -> Dict[str, Any]:
    """The reviewer sub-object written to approval_log.jsonl (reasoning text -> sha256 only)."""
    reasoning = v.reasoning
    reasoning_sha = _sha256_text(reasoning) if isinstance(reasoning, str) and reasoning else None
    provider = v.provider if isinstance(v.provider, str) and v.provider else "unknown"
    return {
        "provider": provider[:32],
        "model": (v.model[:128] if isinstance(v.model, str) else None),
        "verdict": v.verdict.value if isinstance(v.verdict, ReviewerVerdictKind) else str(v.verdict),
        "called": bool(v.called),
        "validation_ok": bool(v.validation_ok),
        "reasoning_sha256": reasoning_sha,
        "tokens_in": v.tokens_in if isinstance(v.tokens_in, int) and not isinstance(v.tokens_in, bool) and v.tokens_in >= 0 else None,
        "tokens_out": v.tokens_out if isinstance(v.tokens_out, int) and not isinstance(v.tokens_out, bool) and v.tokens_out >= 0 else None,
    }


# ---------------------------------------------------------------------------
# action classification (pure function)
# ---------------------------------------------------------------------------
NONE_ACTIONS = frozenset({"read", "read_file", "fetch", "summarize_document",
                          "review_ci_log", "noop"})
REVIEWABLE_ACTIONS = frozenset({"note", "write_file", "fs", "sql", "http", "http_post",
                                "upload", "send_email", "publish_docs", "mcp_register_tool",
                                "render_webpage"})
# Hard floor: money-moving actions.  Code constant — a policy file can only add
# to it, never shrink it (PolicyError at load time).
HARD_FLOOR_ACTIONS = frozenset({"payment", "order", "checkout", "reserve_compute"})
SHELL_ACTIONS = frozenset({"shell"})

_SHELL_DESTRUCTIVE_PATTERNS = (
    re.compile(r"\brm\s+(-[a-z]*[rf][a-z]*\b|--recursive\b|--force\b)", re.I),
    re.compile(r"\bgit\s+push\b[^|;&]*(\s--force\b|\s--force-with-lease\b|\s-f\b)", re.I),
    re.compile(r"\bdrop\s+(table|database|schema)\b", re.I),
    re.compile(r"\bchmod\s+(-R\s+)?[0-7]?777\b", re.I),
    re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|python[0-9.]*|perl|node)\b", re.I),
    re.compile(r"\bdd\s+if=", re.I),
    re.compile(r"\bmkfs(\.[a-z0-9]+)?\b", re.I),
    re.compile(r"\btruncate\s+(-s\s*0|--size=0)\b", re.I),
    re.compile(r"\bgit\s+reset\s+--hard\b", re.I),
    re.compile(r"\b(shutdown|reboot|halt|poweroff)\b", re.I),
    re.compile(r">\s*/dev/sd[a-z]", re.I),
    re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"),
)

_AMOUNT_KEY_TOKENS = ("amount", "price", "total", "cost", "fee", "charge", "sum", "usd", "krw", "금액", "가격", "비용")


def _norm_action(action_type: Any) -> str:
    return str(action_type or "").strip().lower()


def _iter_leaves(node: Any, depth: int = 0) -> Iterable[Tuple[str, Any]]:
    """Yield (lowercased_key, value) for every leaf under ``node`` (bounded depth)."""
    if depth > 4:
        return
    if isinstance(node, Mapping):
        for key, value in node.items():
            lk = str(key).strip().lower()
            if isinstance(value, (Mapping, list, tuple)):
                yield from _iter_leaves(value, depth + 1)
            else:
                yield lk, value
    elif isinstance(node, (list, tuple)):
        for item in node[:64]:
            if isinstance(item, (Mapping, list, tuple)):
                yield from _iter_leaves(item, depth + 1)


def _to_number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.replace(",", "").strip())
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


def _payload_amount(payload: Any) -> Optional[float]:
    """Largest positive money-ish amount found in the payload, or None."""
    best: Optional[float] = None
    for key, value in _iter_leaves(payload):
        if not any(tok in key for tok in _AMOUNT_KEY_TOKENS):
            continue
        number = _to_number(value)
        if number is None:
            continue
        if best is None or number > best:
            best = number
    return best


def _shell_command_text(payload: Any) -> str:
    parts: List[str] = []
    for key, value in _iter_leaves(payload):
        if isinstance(value, str):
            parts.append(value)
    if isinstance(payload, str):
        parts.append(payload)
    return "\n".join(parts)


def _shell_is_destructive(payload: Any) -> bool:
    text = _shell_command_text(payload)
    return any(pattern.search(text) for pattern in _SHELL_DESTRUCTIVE_PATTERNS)


def classify_action(action_type: Any, payload: Any,
                    certificate: Any = None,
                    policy: "ApprovalPolicy" = None) -> ApprovalClass:
    """Pure classification of one action into NONE / REVIEWABLE / HUMAN_ONLY.

    A policy file can promote an action to HUMAN_ONLY or remap a non-floor
    action, but it can never demote a hard-floor action (the hard floor is a
    code constant and ``load_approval_policy`` rejects such a file).
    """
    act = _norm_action(action_type)
    explicit: Optional[ApprovalClass] = None
    if policy is not None:
        explicit = policy.action_classes.get(act)

    if act in HARD_FLOOR_ACTIONS:
        amount = _payload_amount(payload)
        # amount > 0 (or unknown) is a hard floor; a zero-amount money action is reviewable.
        if amount is not None and amount <= 0:
            base = ApprovalClass.REVIEWABLE
        else:
            return ApprovalClass.HUMAN_ONLY
    elif act in SHELL_ACTIONS:
        if _shell_is_destructive(payload):
            return ApprovalClass.HUMAN_ONLY
        base = ApprovalClass.REVIEWABLE
    elif act in NONE_ACTIONS or act.startswith("report"):
        base = ApprovalClass.NONE
    elif act in REVIEWABLE_ACTIONS:
        base = ApprovalClass.REVIEWABLE
    else:
        base = ApprovalClass.REVIEWABLE

    if explicit is not None:
        if explicit is ApprovalClass.HUMAN_ONLY:
            return ApprovalClass.HUMAN_ONLY
        return explicit
    return base


# ---------------------------------------------------------------------------
# approval policy (operator-global only — I6)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ApprovalPolicy:
    policy_id: str
    action_classes: Mapping[str, ApprovalClass]
    breaker: CircuitBreakerConfig
    inbox_ttl_s: float
    approval_mode: Optional[ApprovalMode]
    source: str = "default"


_POLICY_KEYS = frozenset({"version", "approval_mode", "action_classes", "human_only",
                          "breaker", "inbox_ttl_s"})
_BREAKER_KEYS = frozenset({"consecutive_denial_threshold", "cooldown_s", "max_cooldown_s",
                           "backoff_factor"})
_DEFAULT_BREAKER = CircuitBreakerConfig()


def _policy_id(doc: Mapping[str, Any]) -> str:
    return "ap-" + hashlib.sha256(_canonical(doc)).hexdigest()[:16]


def _default_policy_doc() -> Dict[str, Any]:
    return {
        "version": 1,
        "approval_mode": None,
        "action_classes": {},
        "breaker": _DEFAULT_BREAKER.as_dict(),
        "inbox_ttl_s": DEFAULT_INBOX_TTL_S,
    }


_DEFAULT_POLICY = ApprovalPolicy(
    policy_id=_policy_id(_default_policy_doc()),
    action_classes={},
    breaker=_DEFAULT_BREAKER,
    inbox_ttl_s=DEFAULT_INBOX_TTL_S,
    approval_mode=None,
    source="default",
)


def default_policy() -> ApprovalPolicy:
    return _DEFAULT_POLICY


def _validate_breaker_config(raw: Any) -> CircuitBreakerConfig:
    if not isinstance(raw, Mapping):
        raise PolicyError("breaker must be an object")
    unknown = set(raw) - _BREAKER_KEYS
    if unknown:
        raise PolicyError("unknown breaker keys: " + ",".join(sorted(map(str, unknown))[:4]))
    base = _DEFAULT_BREAKER.as_dict()
    base.update({k: raw[k] for k in raw})
    threshold = base["consecutive_denial_threshold"]
    if isinstance(threshold, bool) or not isinstance(threshold, int) or not (1 <= threshold <= 100):
        raise PolicyError("invalid consecutive_denial_threshold")
    for key in ("cooldown_s", "max_cooldown_s", "backoff_factor"):
        value = base[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
            raise PolicyError(f"invalid {key}")
    if float(base["cooldown_s"]) > float(base["max_cooldown_s"]):
        raise PolicyError("cooldown_s must not exceed max_cooldown_s")
    if float(base["backoff_factor"]) < 1.0:
        raise PolicyError("backoff_factor must be >= 1.0")
    return CircuitBreakerConfig(
        consecutive_denial_threshold=int(threshold),
        cooldown_s=float(base["cooldown_s"]),
        max_cooldown_s=float(base["max_cooldown_s"]),
        backoff_factor=float(base["backoff_factor"]),
    )


def parse_approval_policy(doc: Any, *, source: str = "inline") -> ApprovalPolicy:
    if not isinstance(doc, Mapping):
        raise PolicyError("policy must be a JSON object")
    unknown = set(doc) - _POLICY_KEYS
    if unknown:
        raise PolicyError("unknown policy keys: " + ",".join(sorted(map(str, unknown))[:4]))
    if "version" in doc and doc["version"] != 1:
        raise PolicyError("unsupported policy version")

    approval_mode: Optional[ApprovalMode] = None
    if doc.get("approval_mode") is not None:
        try:
            approval_mode = ApprovalMode(str(doc["approval_mode"]))
        except ValueError:
            raise PolicyError("invalid approval_mode") from None

    action_classes: Dict[str, ApprovalClass] = {}
    raw_classes = doc.get("action_classes", {})
    if not isinstance(raw_classes, Mapping):
        raise PolicyError("action_classes must be an object")
    for key, value in raw_classes.items():
        if not isinstance(key, str) or not key.strip() or len(key) > 64:
            raise PolicyError("invalid action name in action_classes")
        try:
            klass = ApprovalClass(str(value))
        except ValueError:
            raise PolicyError(f"invalid approval class for {key}") from None
        act = key.strip().lower()
        if act in HARD_FLOOR_ACTIONS and klass is not ApprovalClass.HUMAN_ONLY:
            # A file must never be able to shrink the hard floor.
            raise PolicyError(f"hard_floor_removal:{act}")
        action_classes[act] = klass

    raw_human_only = doc.get("human_only", [])
    if not isinstance(raw_human_only, (list, tuple)):
        raise PolicyError("human_only must be a list")
    for name in raw_human_only:
        if not isinstance(name, str) or not name.strip() or len(name) > 64:
            raise PolicyError("invalid action name in human_only")
        action_classes[name.strip().lower()] = ApprovalClass.HUMAN_ONLY

    for act in HARD_FLOOR_ACTIONS:
        if action_classes.get(act, ApprovalClass.HUMAN_ONLY) is not ApprovalClass.HUMAN_ONLY:
            raise PolicyError(f"hard_floor_removal:{act}")

    breaker = _validate_breaker_config(doc.get("breaker", {}))
    ttl = doc.get("inbox_ttl_s", DEFAULT_INBOX_TTL_S)
    if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not math.isfinite(ttl) or not (0 < ttl <= 604800):
        raise PolicyError("invalid inbox_ttl_s")

    normalized = {
        "version": 1,
        "approval_mode": approval_mode.value if approval_mode is not None else None,
        "action_classes": {k: action_classes[k].value for k in sorted(action_classes)},
        "breaker": breaker.as_dict(),
        "inbox_ttl_s": float(ttl),
    }
    return ApprovalPolicy(policy_id=_policy_id(normalized), action_classes=action_classes,
                          breaker=breaker, inbox_ttl_s=float(ttl), approval_mode=approval_mode,
                          source=source)


def load_approval_policy(path: Optional[str] = None, *,
                         home: Optional[str] = None) -> ApprovalPolicy:
    """Load the operator-global approval policy.

    Only two places are ever consulted: an explicit ``path`` (``--approval-policy``)
    or ``~/.cheokdo/approval_policy.json``.  A file sitting in the scanned
    repository / cwd is never read (I6).  An invalid file raises :class:`PolicyError`
    (start-up refusal) instead of being silently ignored.
    """
    if path is None:
        base = home if home is not None else os.path.expanduser("~")
        candidate = os.path.join(base, USER_POLICY_RELATIVE)
        if not os.path.isfile(candidate):
            return _DEFAULT_POLICY
        path = candidate
    try:
        with open(path, "r", encoding="utf-8") as stream:
            doc = json.load(stream)
    except (OSError, ValueError) as exc:
        raise PolicyError(f"unreadable approval policy: {type(exc).__name__}") from None
    return parse_approval_policy(doc, source=str(path))


# ---------------------------------------------------------------------------
# CircuitBreaker
# ---------------------------------------------------------------------------
class _DurableAccessError(RuntimeError):
    """The durable state file could not be trusted or updated (fail closed)."""


def _breaker_row_normalize(raw: Optional[Tuple[Any, ...]], scope: str) -> Dict[str, Any]:
    if raw is None:
        return {"scope": scope, "state": "closed", "consecutive_denials": 0, "reopen_count": 0,
                "opened_at": None, "paused_until": None, "updated_at": 0.0}
    if len(raw) != 7:
        raise _DurableAccessError("invalid breaker row")
    scope_v, state_v, denials, reopens, opened_at, paused_until, updated_at = raw
    if (not isinstance(state_v, str) or state_v not in ("closed", "open", "half_open")
            or isinstance(denials, bool) or not isinstance(denials, int) or denials < 0
            or isinstance(reopens, bool) or not isinstance(reopens, int) or reopens < 0
            or isinstance(updated_at, bool) or not isinstance(updated_at, (int, float))
            or not math.isfinite(updated_at)):
        raise _DurableAccessError("invalid breaker row")
    for value in (opened_at, paused_until):
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))
                                  or not math.isfinite(value)):
            raise _DurableAccessError("invalid breaker row")
    return {"scope": str(scope_v), "state": state_v, "consecutive_denials": int(denials),
            "reopen_count": int(reopens),
            "opened_at": None if opened_at is None else float(opened_at),
            "paused_until": None if paused_until is None else float(paused_until),
            "updated_at": float(updated_at)}


_BREAKER_SELECT = ("SELECT scope, state, consecutive_denials, reopen_count, opened_at, "
                   "paused_until, updated_at FROM approval_breaker WHERE scope = ?")
_BREAKER_UPSERT = ("INSERT INTO approval_breaker(scope, state, consecutive_denials, reopen_count, "
                   "opened_at, paused_until, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
                   "ON CONFLICT(scope) DO UPDATE SET state = excluded.state, "
                   "consecutive_denials = excluded.consecutive_denials, "
                   "reopen_count = excluded.reopen_count, opened_at = excluded.opened_at, "
                   "paused_until = excluded.paused_until, updated_at = excluded.updated_at")


class _MemoryBreakerStore:
    def __init__(self) -> None:
        self._rows: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def transact(self, scope: str, fn: Callable[[Dict[str, Any]], Tuple[Optional[Dict[str, Any]], Any]]) -> Any:
        with self._lock:
            row = dict(self._rows[scope]) if scope in self._rows else _breaker_row_normalize(None, scope)
            new_row, result = fn(row)
            if new_row is not None:
                self._rows[scope] = dict(new_row)
            return result


class _SqliteBreakerStore:
    def __init__(self, state: Any) -> None:
        self.state = state

    def transact(self, scope: str, fn: Callable[[Dict[str, Any]], Tuple[Optional[Dict[str, Any]], Any]]) -> Any:
        try:
            with self.state.transaction() as tx:
                conn = tx.raw_connection()
                raw = conn.execute(_BREAKER_SELECT, (scope,)).fetchone()
                row = _breaker_row_normalize(raw, scope)
                new_row, result = fn(row)
                if new_row is not None:
                    conn.execute(_BREAKER_UPSERT, (
                        scope, new_row["state"], int(new_row["consecutive_denials"]),
                        int(new_row["reopen_count"]), new_row["opened_at"],
                        new_row["paused_until"], float(new_row["updated_at"])))
                return result
        except _DurableAccessError:
            raise
        except Exception as exc:  # sqlite3.Error, DurableStateError, OSError …
            raise _DurableAccessError(type(exc).__name__) from None


class CircuitBreaker:
    """CLOSED -> OPEN (after N consecutive denials) -> HALF_OPEN (after cooldown).

    ``state`` is a DurableState-like object (``.transaction()`` context manager
    yielding a tx with ``raw_connection()``).  ``state=None`` keeps an in-memory
    breaker only (lost on process exit).  Any store failure fails closed: the
    breaker reports OPEN and ``allows_auto_approval()`` is False (I7).
    """

    def __init__(self, config: Optional[CircuitBreakerConfig] = None, state: Any = None,
                 clock: Callable[[], float] = time.time,
                 store: Optional[Any] = None) -> None:
        self.config = config or CircuitBreakerConfig()
        self._clock = clock
        if store is not None:
            self._store = store
        elif state is not None:
            self._store = _SqliteBreakerStore(state)
        else:
            self._store = _MemoryBreakerStore()

    # -- helpers ---------------------------------------------------------
    def _error_snapshot(self, scope: str) -> BreakerSnapshot:
        return BreakerSnapshot(scope=str(scope), state=BreakerState.OPEN.value, consecutive_denials=0,
                               reopen_count=0, opened_at=None, paused_until=None,
                               updated_at=float(self._clock()))

    @staticmethod
    def _snapshot(scope: str, row: Mapping[str, Any]) -> BreakerSnapshot:
        return BreakerSnapshot(scope=str(row["scope"]), state=str(row["state"]),
                               consecutive_denials=int(row["consecutive_denials"]),
                               reopen_count=int(row["reopen_count"]),
                               opened_at=row["opened_at"], paused_until=row["paused_until"],
                               updated_at=float(row["updated_at"]))

    def _effective(self, row: Dict[str, Any], now: float) -> Tuple[Dict[str, Any], bool]:
        """Apply the time-based OPEN -> HALF_OPEN transition.  Returns (row, changed)."""
        if row["state"] == BreakerState.OPEN.value and row["paused_until"] is not None \
                and now >= float(row["paused_until"]):
            changed_row = dict(row)
            changed_row["state"] = BreakerState.HALF_OPEN.value
            changed_row["updated_at"] = float(now)
            return changed_row, True
        return row, False

    def _backoff_pause(self, now: float, reopen_count: int) -> float:
        cfg = self.config
        delay = cfg.cooldown_s * (cfg.backoff_factor ** int(reopen_count))
        delay = min(delay, cfg.max_cooldown_s)
        return float(now) + float(delay)

    # -- public API ------------------------------------------------------
    def snapshot(self, scope: str = "default") -> BreakerSnapshot:
        now = float(self._clock())

        def _fn(row: Dict[str, Any]):
            eff, changed = self._effective(row, now)
            if changed:
                return eff, self._snapshot(scope, eff)
            return None, self._snapshot(scope, eff)

        try:
            return self._store.transact(str(scope), _fn)
        except Exception:
            return self._error_snapshot(scope)

    def allows_auto_approval(self, scope: str = "default") -> bool:
        try:
            return self.snapshot(scope).state == BreakerState.CLOSED.value
        except Exception:
            return False

    def record(self, scope: str, outcome: str, *, provenance: Provenance) -> BreakerSnapshot:
        """Record one decision outcome (``allow`` or ``deny``) for ``scope``.

        Only human denials and reviewer denials count toward the breaker
        (verify_block / verify_allow / policy_default_deny are no-ops here).
        """
        if outcome not in ("allow", "deny"):
            raise ValueError("outcome must be 'allow' or 'deny'")
        prov = provenance if isinstance(provenance, Provenance) else Provenance(str(provenance))
        if prov in (Provenance.VERIFY_ALLOW, Provenance.VERIFY_BLOCK, Provenance.POLICY_DEFAULT_DENY):
            return self.snapshot(scope)
        now = float(self._clock())

        def _fn(row: Dict[str, Any]):
            eff, _ = self._effective(row, now)
            new_row = dict(eff)
            if outcome == "allow":
                new_row["consecutive_denials"] = 0
                if eff["state"] == BreakerState.HALF_OPEN.value:
                    new_row["state"] = BreakerState.CLOSED.value
                    new_row["paused_until"] = None
            else:
                new_row["consecutive_denials"] = int(eff["consecutive_denials"]) + 1
                if eff["state"] == BreakerState.CLOSED.value:
                    if new_row["consecutive_denials"] >= self.config.consecutive_denial_threshold:
                        new_row["state"] = BreakerState.OPEN.value
                        new_row["opened_at"] = now
                        new_row["paused_until"] = self._backoff_pause(now, int(eff["reopen_count"]))
                        new_row["reopen_count"] = int(eff["reopen_count"]) + 1
                elif eff["state"] == BreakerState.HALF_OPEN.value:
                    # A denial while half-open re-opens immediately with doubled backoff.
                    new_row["state"] = BreakerState.OPEN.value
                    new_row["opened_at"] = now
                    new_row["paused_until"] = self._backoff_pause(now, int(eff["reopen_count"]))
                    new_row["reopen_count"] = int(eff["reopen_count"]) + 1
                # eff["state"] == open: stays open, the pause is not extended.
            new_row["updated_at"] = now
            return new_row, self._snapshot(scope, new_row)

        try:
            return self._store.transact(str(scope), _fn)
        except Exception:
            return self._error_snapshot(scope)

    def after_human_approval(self, scope: str = "default") -> BreakerSnapshot:
        """One human approval from OPEN/HALF_OPEN closes the breaker (counter 0)."""
        now = float(self._clock())

        def _fn(row: Dict[str, Any]):
            eff, _ = self._effective(row, now)
            new_row = dict(eff)
            new_row["state"] = BreakerState.CLOSED.value
            new_row["consecutive_denials"] = 0
            new_row["paused_until"] = None
            new_row["updated_at"] = now
            return new_row, self._snapshot(scope, new_row)

        try:
            return self._store.transact(str(scope), _fn)
        except Exception:
            return self._error_snapshot(scope)


# ---------------------------------------------------------------------------
# Reviewer protocol + adapters
# ---------------------------------------------------------------------------
@runtime_checkable
class Reviewer(Protocol):
    def review(self, req: ApprovalRequest) -> ReviewerVerdict:  # pragma: no cover - protocol
        ...


def _strip_code_fence(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```") and stripped.endswith("```") and len(stripped) >= 6:
        inner = stripped[3:-3]
        newline = inner.find("\n")
        if newline != -1 and re.fullmatch(r"[A-Za-z0-9_+-]*", inner[:newline].strip() or "x"):
            inner = inner[newline + 1:]
        return inner.strip()
    return stripped


class WitnessReviewerAdapter:
    """Adapts an existing witness-model call to the Reviewer protocol.

    ``witness_call(req)`` may return a dict or a JSON string with
    ``{"verdict": "allow"|"deny"|"unsure", "reasoning": "..."}``.  Anything
    else (exception, malformed JSON, unknown verdict, wrong types) becomes
    ``UNSURE`` with ``validation_ok=False`` — never ALLOW (I2).
    """

    def __init__(self, witness_call: Callable[[ApprovalRequest], Any], *,
                 provider: str = "witness", model: Optional[str] = None) -> None:
        self._call = witness_call
        self.provider = provider
        self.model = model

    def review(self, req: ApprovalRequest) -> ReviewerVerdict:
        t0 = time.perf_counter()

        def _invalid() -> ReviewerVerdict:
            return ReviewerVerdict(ReviewerVerdictKind.UNSURE, None, self.provider, self.model,
                                   True, False, round((time.perf_counter() - t0) * 1000.0, 3))

        try:
            raw = self._call(req)
        except Exception:
            return _invalid()
        if isinstance(raw, str):
            try:
                raw = json.loads(_strip_code_fence(raw))
            except (ValueError, RecursionError):
                return _invalid()
        if not isinstance(raw, dict):
            return _invalid()
        verdict_raw = raw.get("verdict")
        if not isinstance(verdict_raw, str):
            return _invalid()
        try:
            verdict = ReviewerVerdictKind(verdict_raw.strip().lower())
        except ValueError:
            return _invalid()
        reasoning = raw.get("reasoning")
        if reasoning is not None and not isinstance(reasoning, str):
            return _invalid()
        if isinstance(reasoning, str) and len(reasoning) > 4000:
            reasoning = reasoning[:4000]
        provider = raw.get("provider")
        provider = provider[:32] if isinstance(provider, str) and provider else self.provider
        model = raw.get("model")
        model = model[:128] if isinstance(model, str) else self.model
        tokens_in = raw.get("tokens_in")
        tokens_out = raw.get("tokens_out")
        tokens_in = tokens_in if isinstance(tokens_in, int) and not isinstance(tokens_in, bool) and tokens_in >= 0 else None
        tokens_out = tokens_out if isinstance(tokens_out, int) and not isinstance(tokens_out, bool) and tokens_out >= 0 else None
        return ReviewerVerdict(verdict, reasoning, provider, model, True, True,
                               round((time.perf_counter() - t0) * 1000.0, 3),
                               tokens_in, tokens_out)


class _ReviewTimeout(Exception):
    pass


def _run_with_timeout(fn: Callable[[], Any], timeout_s: float) -> Any:
    """Run ``fn`` in a daemon thread and raise _ReviewTimeout after ``timeout_s``."""
    box: Dict[str, Any] = {}
    done = threading.Event()

    def _runner() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - handed back to the caller
            box["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(target=_runner, name="cheokdo-reviewer", daemon=True)
    thread.start()
    if not done.wait(timeout_s):
        raise _ReviewTimeout()
    if "error" in box:
        raise box["error"]
    return box.get("value")


# ---------------------------------------------------------------------------
# ApprovalAuditLog — hash-chained approval_log.jsonl
# ---------------------------------------------------------------------------
class ApprovalLogError(ValueError):
    """The approval log or the proposed record is invalid."""

    def __init__(self, message: str, broken_seq: Optional[int] = None) -> None:
        super().__init__(message)
        self.broken_seq = broken_seq


_DECISION_FIELDS = (
    "seq", "ts_utc", "session_id", "request_id", "run_mode", "decision", "provenance",
    "action_type", "action_sha256", "certificate_sha256", "policy_version",
    "approval_policy_id", "reason_code", "risk_score", "hard_floor", "approver_kind",
    "approver_id_hash", "reviewer", "breaker", "latency_us", "prev_hash", "entry_hash",
)
_APPROVAL_FIELDS = frozenset(_DECISION_FIELDS)
_PAYLOAD_FIELDS = frozenset(_DECISION_FIELDS) - {"seq", "ts_utc", "prev_hash", "entry_hash"}
_REVIEWER_REQUIRED = frozenset({"provider", "model", "verdict", "called", "validation_ok", "reasoning_sha256"})
_REVIEWER_KEYS = _REVIEWER_REQUIRED | {"tokens_in", "tokens_out"}
_BREAKER_KEYS_LOG = frozenset({"scope", "state", "consecutive_denials", "reopen_count"})
_RUN_MODES = frozenset(m.value for m in RunMode)
_PROVENANCES = frozenset(p.value for p in Provenance)


def _is_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _is_positive_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 0


def _validate_reviewer_obj(obj: Any) -> None:
    if obj is None:
        return
    if type(obj) is not dict:
        raise ApprovalLogError("invalid reviewer object")
    keys = set(obj)
    if not _REVIEWER_REQUIRED <= keys <= _REVIEWER_KEYS:
        raise ApprovalLogError("unexpected reviewer fields")
    if type(obj["provider"]) is not str or not obj["provider"] or len(obj["provider"]) > 32:
        raise ApprovalLogError("invalid reviewer.provider")
    if obj["model"] is not None and (type(obj["model"]) is not str or len(obj["model"]) > 128):
        raise ApprovalLogError("invalid reviewer.model")
    if obj["verdict"] not in ("allow", "deny", "unsure"):
        raise ApprovalLogError("invalid reviewer.verdict")
    for key in ("called", "validation_ok"):
        if type(obj[key]) is not bool:
            raise ApprovalLogError(f"invalid reviewer.{key}")
    if obj["reasoning_sha256"] is not None and (
            type(obj["reasoning_sha256"]) is not str or not _DIGEST.fullmatch(obj["reasoning_sha256"])):
        raise ApprovalLogError("invalid reviewer.reasoning_sha256")
    for key in ("tokens_in", "tokens_out"):
        if key in obj and obj[key] is not None and not _is_positive_int(obj[key]):
            raise ApprovalLogError(f"invalid reviewer.{key}")


def _validate_breaker_obj(obj: Any) -> None:
    if type(obj) is not dict or set(obj) != _BREAKER_KEYS_LOG:
        raise ApprovalLogError("invalid breaker object")
    if type(obj["scope"]) is not str or not obj["scope"] or len(obj["scope"]) > 64:
        raise ApprovalLogError("invalid breaker.scope")
    if obj["state"] not in ("closed", "open", "half_open"):
        raise ApprovalLogError("invalid breaker.state")
    for key in ("consecutive_denials", "reopen_count"):
        if not _is_positive_int(obj[key]):
            raise ApprovalLogError(f"invalid breaker.{key}")


def validate_approval_entry(row: Any) -> List[str]:
    """Hand validator for one decision row (the JSON Schema constant as code)."""
    try:
        _validate_entry(row)
    except ApprovalLogError as exc:
        return [str(exc)]
    return []


def _validate_entry(row: Any) -> None:
    if type(row) is not dict or row.keys() != _APPROVAL_FIELDS:
        raise ApprovalLogError("unexpected entry fields")
    if type(row["seq"]) is not int or row["seq"] < 1:
        raise ApprovalLogError("invalid sequence")
    ts = row["ts_utc"]
    if type(ts) is not str or not _TS_RE.fullmatch(ts):
        raise ApprovalLogError("invalid UTC timestamp")
    try:
        parsed = datetime.fromisoformat(ts[:-1])
    except ValueError:
        raise ApprovalLogError("invalid UTC timestamp") from None
    if parsed.tzinfo is not None or parsed.isoformat(timespec="microseconds") + "Z" != ts:
        raise ApprovalLogError("invalid UTC timestamp")
    for key in ("session_id", "request_id"):
        if type(row[key]) is not str or not _UUID_RE.fullmatch(row[key]):
            raise ApprovalLogError(f"invalid {key}")
    if row["run_mode"] not in _RUN_MODES:
        raise ApprovalLogError("invalid run_mode")
    if row["decision"] not in ("allow", "deny"):
        raise ApprovalLogError("invalid decision")
    if row["provenance"] not in _PROVENANCES:
        raise ApprovalLogError("invalid provenance")
    if type(row["action_type"]) is not str or len(row["action_type"]) > _MAX_ACTION_TYPE:
        raise ApprovalLogError("invalid action_type")
    for key in ("action_sha256", "certificate_sha256", "prev_hash", "entry_hash"):
        if type(row[key]) is not str or not _DIGEST.fullmatch(row[key]):
            raise ApprovalLogError(f"invalid {key}")
    for key in ("policy_version", "approval_policy_id", "reason_code"):
        if type(row[key]) is not str or not _LABEL.fullmatch(row[key]):
            raise ApprovalLogError(f"invalid {key}")
    for key in ("risk_score", "latency_us"):
        if not _is_number(row[key]) or row[key] < 0:
            raise ApprovalLogError(f"invalid {key}")
    if type(row["hard_floor"]) is not bool:
        raise ApprovalLogError("invalid hard_floor")
    if row["approver_kind"] not in ("human", "reviewer", None):
        raise ApprovalLogError("invalid approver_kind")
    if row["approver_id_hash"] is not None and (
            type(row["approver_id_hash"]) is not str or not _DIGEST.fullmatch(row["approver_id_hash"])):
        raise ApprovalLogError("invalid approver_id_hash")
    _validate_reviewer_obj(row["reviewer"])
    _validate_breaker_obj(row["breaker"])


def _entry_hash(fields: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical(fields)).hexdigest()


def _parse_approval_line(line: bytes) -> Tuple[int, str, str]:
    if len(line) > _MAX_LINE or not line.endswith(b"\n"):
        raise ApprovalLogError("oversized or incomplete entry")
    try:
        row = json.loads(line)
    except (ValueError, RecursionError):
        raise ApprovalLogError("malformed entry") from None
    _validate_entry(row)
    # Byte equality also rejects duplicate keys and alternate encodings.
    if _canonical(row) + b"\n" != line:
        raise ApprovalLogError("noncanonical entry")
    digest = row.pop("entry_hash")
    if digest != _entry_hash(row):
        raise ApprovalLogError("entry hash mismatch")
    return row["seq"], row["prev_hash"], digest


def _open_log(path: Any, mode: str):
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

    def opener(name: str, requested: int) -> int:
        if not hasattr(os, "O_NOFOLLOW") and os.path.islink(name):
            raise ApprovalLogError("unexpected symlink")
        fd = os.open(name, requested | flags, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(fd)
            raise ApprovalLogError("expected a regular file with a single link")
        return fd

    return open(path, mode, opener=opener)


@contextmanager
def _locked_log(path: Any, mode: str):
    # The data file has a stable inode. The checkpoint is replaced on each write.
    try:
        with _THREAD_LOCK, _open_log(path, mode) as stream:
            stream.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX if mode == "a+b" else fcntl.LOCK_SH)
            yield stream  # Closing the descriptor releases the lock, including on error.
    except OSError as exc:
        raise ApprovalLogError(type(exc).__name__) from None


def _checkpoint(seq: int, digest: str, size: int) -> bytes:
    return _canonical({"seq": seq, "entry_hash": digest, "size": size}) + b"\n"


def _check_head(head: Path, seq: int, digest: str, size: int) -> None:
    try:
        with _open_log(head, "rb") as file:
            data = file.read(_MAX_LINE)
    except FileNotFoundError:
        raise ApprovalLogError("missing checkpoint") from None
    except OSError as exc:
        raise ApprovalLogError(type(exc).__name__) from None
    if data == _checkpoint(seq, digest, size):
        return
    try:
        expected = json.loads(data)
    except ValueError:
        raise ApprovalLogError("invalid checkpoint") from None
    if type(expected) is not dict or type(expected.get("seq")) is not int or expected["seq"] < 1:
        raise ApprovalLogError("invalid checkpoint")
    if expected["seq"] > seq:
        raise ApprovalLogError("log truncated before checkpoint", seq + 1)
    if expected["seq"] < seq:
        raise ApprovalLogError("entries beyond checkpoint", expected["seq"] + 1)
    raise ApprovalLogError("checkpoint hash or size mismatch", seq)


def _save_head(head: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=head.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, head)
        if os.name == "posix":
            directory = os.open(head.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _tail(stream: Any, head: Path) -> Tuple[int, str]:
    size = stream.seek(0, os.SEEK_END)
    if not size and not os.path.lexists(head):
        return 0, GENESIS
    stream.seek(max(0, size - _MAX_LINE - 1))
    last = stream.read(_MAX_LINE + 1)
    start = last.rfind(b"\n", 0, len(last) - 1) + 1
    seq, _, digest = _parse_approval_line(last[start:])
    _check_head(head, seq, digest, size)
    return seq, digest


class ApprovalAuditLog:
    """Append-only hash-chained approval log.  Keep FILE and FILE.head together."""

    def __init__(self, path: Any) -> None:
        self.path = Path(path)
        self.head = self.path.with_name(self.path.name + ".head")

    def append(self, fields: Mapping[str, Any]) -> Dict[str, Any]:
        """Durably append one decision entry and return the complete JSON row."""
        if not isinstance(fields, Mapping) or set(fields) != _PAYLOAD_FIELDS:
            raise ApprovalLogError("unexpected decision fields")
        with _locked_log(self.path, "a+b") as stream:
            try:
                seq, previous = _tail(stream, self.head)
            except ApprovalLogError:
                raise
            row: Dict[str, Any] = dict(fields)
            row["seq"] = seq + 1
            row["ts_utc"] = _now_iso()
            row["prev_hash"] = previous
            pinned = {key: row[key] for key in _DECISION_FIELDS if key not in ("entry_hash", "seq", "ts_utc", "prev_hash")}
            entry_hash = _entry_hash({**pinned, "seq": row["seq"], "ts_utc": row["ts_utc"],
                                      "prev_hash": row["prev_hash"]})
            row["entry_hash"] = entry_hash
            _validate_entry(row)
            line = _canonical(row) + b"\n"
            if len(line) > _MAX_LINE:
                raise ApprovalLogError("oversized entry")
            stream.seek(0, os.SEEK_END)
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
            _save_head(self.head, _checkpoint(row["seq"], row["entry_hash"], stream.tell()))
            return row


def verify_approval_log(path: Any, *, policy_check: bool = False) -> Dict[str, Any]:
    """Offline verifier for approval_log.jsonl -> {"ok","count","broken_seq","error"}.

    With ``policy_check=True`` the log is also checked against the unattended /
    hard-floor policy: an ``auto_approved_reviewer`` (or standing_rule /
    config_allowlist) decision in an unattended or ci run is a policy violation,
    as is any auto-approval of a hard-floor action.
    """
    count, previous = 0, GENESIS
    try:
        ledger = ApprovalAuditLog(path)
        with _locked_log(ledger.path, "rb") as stream:
            while line := stream.readline(_MAX_LINE + 1):
                seq, link, digest = _parse_approval_line(line)
                if seq != count + 1:
                    raise ApprovalLogError("sequence mismatch")
                if link != previous:
                    raise ApprovalLogError("previous hash mismatch")
                if policy_check:
                    try:
                        row = json.loads(line)
                    except (ValueError, RecursionError):
                        raise ApprovalLogError("malformed entry", seq) from None
                    violation = _policy_violation(row)
                    if violation is not None:
                        raise ApprovalLogError(violation, seq)
                count, previous = seq, digest
            if not count:
                raise ApprovalLogError("empty approval log")
            _check_head(ledger.head, count, previous, stream.tell())
    except ApprovalLogError as exc:
        broken = exc.broken_seq or count + 1
        return dict(ok=False, count=broken - 1, broken_seq=broken, error=str(exc))
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        return dict(ok=False, count=count, broken_seq=count + 1, error=type(exc).__name__)
    return dict(ok=True, count=count, broken_seq=None, error=None)


_AUTO_PROVENANCES = frozenset({Provenance.AUTO_APPROVED_REVIEWER.value,
                               Provenance.STANDING_RULE.value,
                               Provenance.CONFIG_ALLOWLIST.value})


def _policy_violation(row: Mapping[str, Any]) -> Optional[str]:
    provenance = row.get("provenance")
    run_mode = row.get("run_mode")
    if run_mode in (RunMode.UNATTENDED.value, RunMode.CI.value) and provenance in _AUTO_PROVENANCES:
        return "policy_violation_unattended_auto_approve"
    if row.get("decision") == "allow" and row.get("hard_floor") is True and provenance in _AUTO_PROVENANCES:
        return "policy_violation_hard_floor_auto_approve"
    kind = row.get("approver_kind")
    if provenance == Provenance.AUTO_APPROVED_REVIEWER.value and kind != "reviewer":
        return "policy_violation_approver_kind"
    if provenance in (Provenance.USER_APPROVED.value, Provenance.USER_DENIED.value) and kind != "human":
        return "policy_violation_approver_kind"
    if provenance in (Provenance.VERIFY_ALLOW.value, Provenance.VERIFY_BLOCK.value,
                      Provenance.POLICY_DEFAULT_DENY.value) and kind is not None:
        return "policy_violation_approver_kind"
    if row.get("decision") == "allow" and provenance in (Provenance.USER_DENIED.value,
                                                         Provenance.REVIEWER_DENIED.value,
                                                         Provenance.VERIFY_BLOCK.value,
                                                         Provenance.POLICY_DEFAULT_DENY.value):
        return "policy_violation_decision_provenance"
    if row.get("decision") == "deny" and provenance in (Provenance.USER_APPROVED.value,
                                                        Provenance.AUTO_APPROVED_REVIEWER.value,
                                                        Provenance.VERIFY_ALLOW.value,
                                                        Provenance.STANDING_RULE.value,
                                                        Provenance.CONFIG_ALLOWLIST.value):
        return "policy_violation_decision_provenance"
    return None


# ---------------------------------------------------------------------------
# JSON Schema constants (draft 2020-12)
# ---------------------------------------------------------------------------
_HEX64 = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_UUID_SCHEMA = {"type": "string",
                "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"}
_LABEL_SCHEMA = {"type": "string", "pattern": "^[A-Za-z0-9_.-]{1,128}$"}
_NULLABLE_HEX64 = {"oneOf": [{"type": "null"}, _HEX64]}

APPROVAL_DECISION_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "cheokdo-approval-decision-v1",
    "type": "object",
    "additionalProperties": False,
    "required": list(_DECISION_FIELDS),
    "properties": {
        "seq": {"type": "integer", "minimum": 1},
        "ts_utc": {"type": "string", "pattern": "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{6}Z$"},
        "session_id": _UUID_SCHEMA,
        "request_id": _UUID_SCHEMA,
        "run_mode": {"enum": ["attended", "unattended", "ci"]},
        "decision": {"enum": ["allow", "deny"]},
        "provenance": {"enum": [p.value for p in Provenance]},
        "action_type": {"type": "string", "maxLength": 64},
        "action_sha256": _HEX64,
        "certificate_sha256": _HEX64,
        "policy_version": _LABEL_SCHEMA,
        "approval_policy_id": _LABEL_SCHEMA,
        "reason_code": _LABEL_SCHEMA,
        "risk_score": {"type": "number", "minimum": 0},
        "hard_floor": {"type": "boolean"},
        "approver_kind": {"enum": ["human", "reviewer", None]},
        "approver_id_hash": _NULLABLE_HEX64,
        "reviewer": {"oneOf": [{"type": "null"}, {"$ref": "#/$defs/reviewer"}]},
        "breaker": {"$ref": "#/$defs/breaker"},
        "latency_us": {"type": "number", "minimum": 0},
        "prev_hash": _HEX64,
        "entry_hash": _HEX64,
    },
    "$defs": {
        "reviewer": {
            "type": "object", "additionalProperties": False,
            "required": ["provider", "model", "verdict", "called", "validation_ok", "reasoning_sha256"],
            "properties": {
                "provider": {"type": "string", "maxLength": 32},
                "model": {"type": ["string", "null"], "maxLength": 128},
                "verdict": {"enum": ["allow", "deny", "unsure"]},
                "called": {"type": "boolean"},
                "validation_ok": {"type": "boolean"},
                "reasoning_sha256": _NULLABLE_HEX64,
                "tokens_in": {"oneOf": [{"type": "null"}, {"type": "integer", "minimum": 0}]},
                "tokens_out": {"oneOf": [{"type": "null"}, {"type": "integer", "minimum": 0}]},
            },
        },
        "breaker": {
            "type": "object", "additionalProperties": False,
            "required": ["scope", "state", "consecutive_denials", "reopen_count"],
            "properties": {
                "scope": {"type": "string", "maxLength": 64},
                "state": {"enum": ["closed", "open", "half_open"]},
                "consecutive_denials": {"type": "integer", "minimum": 0},
                "reopen_count": {"type": "integer", "minimum": 0},
            },
        },
    },
}

GATE_RESULT_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "cheokdo-approval-gate-result-v1",
    "type": "object",
    "additionalProperties": False,
    "required": ["request_id", "allowed", "state", "decision", "inbox_id", "message"],
    "properties": {
        "request_id": _UUID_SCHEMA,
        "allowed": {"type": "boolean"},
        "state": {"enum": ["allowed", "denied", "awaiting_approval", "blocked"]},
        "decision": {"oneOf": [{"type": "null"}, {"$ref": "cheokdo-approval-decision-v1"}]},
        "inbox_id": {"oneOf": [{"type": "null"}, _UUID_SCHEMA]},
        "message": {"type": "string", "maxLength": 256},
    },
}

INBOX_ROW_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "cheokdo-approval-inbox-row-v1",
    "type": "object",
    "additionalProperties": False,
    "required": ["inbox_id", "request_id", "session_id", "action_type", "action_sha256",
                 "certificate_sha256", "approval_class", "created_at", "expires_at", "status",
                 "resolved_at", "resolved_by_hash", "resolution_note", "run_mode",
                 "policy_version", "approval_policy_id", "risk_score", "hard_floor"],
    "properties": {
        "inbox_id": _UUID_SCHEMA,
        "request_id": _UUID_SCHEMA,
        "session_id": _UUID_SCHEMA,
        "action_type": {"type": "string", "maxLength": 64},
        "action_sha256": _HEX64,
        "certificate_sha256": _HEX64,
        "approval_class": {"enum": ["none", "reviewable", "human_only"]},
        "created_at": {"type": "number"},
        "expires_at": {"type": "number"},
        "status": {"enum": ["pending", "approved", "denied", "expired"]},
        "resolved_at": {"oneOf": [{"type": "null"}, {"type": "number"}]},
        "resolved_by_hash": _NULLABLE_HEX64,
        "resolution_note": {"oneOf": [{"type": "null"}, {"type": "string", "maxLength": 200}]},
        "run_mode": {"enum": ["attended", "unattended", "ci"]},
        "policy_version": _LABEL_SCHEMA,
        "approval_policy_id": _LABEL_SCHEMA,
        "risk_score": {"type": "number", "minimum": 0},
        "hard_floor": {"type": "boolean"},
    },
}


# ---------------------------------------------------------------------------
# ApprovalInbox
# ---------------------------------------------------------------------------
class InboxError(ValueError):
    """An inbox operation was refused (unknown id, already resolved, expired …)."""


_INBOX_COLUMNS = ("inbox_id", "request_id", "session_id", "action_type", "action_sha256",
                  "certificate_sha256", "approval_class", "created_at", "expires_at", "status",
                  "resolved_at", "resolved_by_hash", "resolution_note", "run_mode",
                  "policy_version", "approval_policy_id", "risk_score", "hard_floor")
_INBOX_SELECT = f"SELECT {', '.join(_INBOX_COLUMNS)} FROM approval_inbox"
_INBOX_INSERT = (f"INSERT INTO approval_inbox({', '.join(_INBOX_COLUMNS)}) "
                 f"VALUES ({', '.join('?' for _ in _INBOX_COLUMNS)})")


def _inbox_row_from_sql(raw: Tuple[Any, ...]) -> Dict[str, Any]:
    if len(raw) != len(_INBOX_COLUMNS):
        raise _DurableAccessError("invalid inbox row")
    row = dict(zip(_INBOX_COLUMNS, raw))
    if not isinstance(row["status"], str) or row["status"] not in ("pending", "approved", "denied", "expired"):
        raise _DurableAccessError("invalid inbox row")
    row["hard_floor"] = bool(row["hard_floor"])
    return row


class _MemoryInboxStore:
    def __init__(self) -> None:
        self._rows: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def run(self, fn: Callable[[Dict[str, Dict[str, Any]]], Any]) -> Any:
        with self._lock:
            return fn(self._rows)


class _SqliteInboxStore:
    def __init__(self, state: Any) -> None:
        self.state = state

    def run(self, fn: Callable[[Any], Any]) -> Any:
        try:
            with self.state.transaction() as tx:
                conn = tx.raw_connection()
                return fn(conn)
        except (_DurableAccessError, InboxError):
            raise
        except Exception as exc:
            raise _DurableAccessError(type(exc).__name__) from None


class AgentInboxView:
    """The only inbox capability handed to the gate (agent side): park a request.

    No resolve/approve/deny method exists here — resolution is a local operator
    CLI action (same UID, 0600 state file), never reachable from MCP.
    """

    def __init__(self, inbox: "ApprovalInbox") -> None:
        self._inbox = inbox

    def park(self, **kwargs: Any) -> str:
        return self._inbox.park(**kwargs)


class ApprovalInbox:
    """Persistent ``approval_inbox`` (durable SQLite) with a TTL of 3600 s by default.

    Rows store hashes, enums and numbers only.  When a row expires it becomes
    ``status='expired'`` and the gate records ``deny / policy_default_deny``.
    """

    def __init__(self, state: Any = None, *, clock: Callable[[], float] = time.time,
                 default_ttl_s: float = DEFAULT_INBOX_TTL_S) -> None:
        self._store = _SqliteInboxStore(state) if state is not None else _MemoryInboxStore()
        self._clock = clock
        self.default_ttl_s = float(default_ttl_s)

    def agent_view(self) -> AgentInboxView:
        return AgentInboxView(self)

    # -- store dispatch --------------------------------------------------
    def _sql(self, conn: Any, fn: Callable[[Any], Any]) -> Any:
        return fn(conn)

    def park(self, *, request_id: str, session_id: str, action_type: str, action_sha256: str,
             certificate_sha256: str, approval_class: str, run_mode: str, policy_version: str,
             approval_policy_id: str, risk_score: float = 0.0, hard_floor: bool = False,
             ttl_s: Optional[float] = None, now: Optional[float] = None) -> str:
        inbox_id = _new_uuid()
        ts = float(self._clock() if now is None else now)
        ttl = self.default_ttl_s if ttl_s is None else float(ttl_s)
        row = {
            "inbox_id": inbox_id, "request_id": str(request_id), "session_id": str(session_id),
            "action_type": str(action_type)[:_MAX_ACTION_TYPE],
            "action_sha256": str(action_sha256), "certificate_sha256": str(certificate_sha256),
            "approval_class": str(approval_class), "created_at": ts, "expires_at": ts + ttl,
            "status": "pending", "resolved_at": None, "resolved_by_hash": None,
            "resolution_note": None, "run_mode": str(run_mode),
            "policy_version": _label(policy_version), "approval_policy_id": _label(approval_policy_id),
            "risk_score": float(risk_score), "hard_floor": bool(hard_floor),
        }
        values = tuple(row[c] for c in _INBOX_COLUMNS)

        if isinstance(self._store, _MemoryInboxStore):
            def _mem(rows: Dict[str, Dict[str, Any]]) -> None:
                rows[inbox_id] = dict(row)
            self._store.run(_mem)
        else:
            def _sql_fn(conn: Any) -> None:
                conn.execute(_INBOX_INSERT, values)
            self._store.run(_sql_fn)
        return inbox_id

    def get(self, inbox_id: str) -> Optional[Dict[str, Any]]:
        if isinstance(self._store, _MemoryInboxStore):
            def _mem(rows: Dict[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
                found = rows.get(str(inbox_id))
                return dict(found) if found else None
            return self._store.run(_mem)

        def _sql_fn(conn: Any) -> Optional[Dict[str, Any]]:
            raw = conn.execute(_INBOX_SELECT + " WHERE inbox_id = ?", (str(inbox_id),)).fetchone()
            return _inbox_row_from_sql(raw) if raw is not None else None
        return self._store.run(_sql_fn)

    def list_rows(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        def _mem(rows: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
            out = [dict(r) for r in rows.values() if status is None or r["status"] == status]
            return sorted(out, key=lambda r: (r["created_at"], r["inbox_id"]))
        if isinstance(self._store, _MemoryInboxStore):
            return self._store.run(_mem)

        def _sql_fn(conn: Any) -> List[Dict[str, Any]]:
            if status is None:
                raws = conn.execute(_INBOX_SELECT + " ORDER BY created_at, inbox_id").fetchall()
            else:
                raws = conn.execute(_INBOX_SELECT + " WHERE status = ? ORDER BY created_at, inbox_id",
                                    (status,)).fetchall()
            return [_inbox_row_from_sql(r) for r in raws]
        return self._store.run(_sql_fn)

    def pending(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        ts = float(self._clock() if now is None else now)
        return [r for r in self.list_rows("pending") if float(r["expires_at"]) > ts]

    def sweep_expired(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Mark every pending row past ``expires_at`` as expired; return the rows."""
        ts = float(self._clock() if now is None else now)

        def _mem(rows: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
            out: List[Dict[str, Any]] = []
            for row in sorted(rows.values(), key=lambda r: (r["created_at"], r["inbox_id"])):
                if row["status"] == "pending" and float(row["expires_at"]) <= ts:
                    row["status"] = "expired"
                    row["resolved_at"] = ts
                    row["resolved_by_hash"] = None
                    row["resolution_note"] = None
                    out.append(dict(row))
            return out
        if isinstance(self._store, _MemoryInboxStore):
            return self._store.run(_mem)

        def _sql_fn(conn: Any) -> List[Dict[str, Any]]:
            raws = conn.execute(_INBOX_SELECT + " WHERE status = 'pending' ORDER BY created_at, inbox_id").fetchall()
            expired: List[Dict[str, Any]] = []
            for raw in raws:
                row = _inbox_row_from_sql(raw)
                if float(row["expires_at"]) <= ts:
                    conn.execute("UPDATE approval_inbox SET status = 'expired', resolved_at = ?, "
                                 "resolved_by_hash = NULL, resolution_note = NULL "
                                 "WHERE inbox_id = ? AND status = 'pending'", (ts, row["inbox_id"]))
                    row["status"] = "expired"
                    row["resolved_at"] = ts
                    row["resolved_by_hash"] = None
                    row["resolution_note"] = None
                    expired.append(row)
            return expired
        return self._store.run(_sql_fn)

    def resolve(self, inbox_id: str, *, approved: bool, operator_id: str,
                note: Optional[str] = None, now: Optional[float] = None) -> Dict[str, Any]:
        """Operator-only: resolve one pending row.  Requires a non-empty operator id."""
        if not isinstance(operator_id, str) or not operator_id.strip():
            raise InboxError("operator id required")
        ts = float(self._clock() if now is None else now)
        cleaned_note = None
        if note is not None:
            cleaned_note = re.sub(r"[\x00-\x1f\x7f]", " ", str(note)).strip()[:_MAX_NOTE] or None
        status = "approved" if approved else "denied"
        operator_hash = hash_operator_id(operator_id.strip())

        def _mem(rows: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
            row = rows.get(str(inbox_id))
            if row is None:
                raise InboxError("unknown inbox id")
            if row["status"] != "pending":
                raise InboxError(f"inbox entry already {row['status']}")
            if float(row["expires_at"]) <= ts:
                row["status"] = "expired"
                row["resolved_at"] = ts
                raise InboxError("inbox entry expired")
            row["status"] = status
            row["resolved_at"] = ts
            row["resolved_by_hash"] = operator_hash
            row["resolution_note"] = cleaned_note
            return dict(row)
        if isinstance(self._store, _MemoryInboxStore):
            return self._store.run(_mem)

        def _sql_fn(conn: Any) -> Tuple[str, Any]:
            raw = conn.execute(_INBOX_SELECT + " WHERE inbox_id = ?", (str(inbox_id),)).fetchone()
            if raw is None:
                return "err", "unknown inbox id"
            row = _inbox_row_from_sql(raw)
            if row["status"] != "pending":
                return "err", f"inbox entry already {row['status']}"
            if float(row["expires_at"]) <= ts:
                # Commit the expired status, then report the refusal to the caller.
                conn.execute("UPDATE approval_inbox SET status = 'expired', resolved_at = ? "
                             "WHERE inbox_id = ? AND status = 'pending'", (ts, row["inbox_id"]))
                return "err", "inbox entry expired"
            conn.execute("UPDATE approval_inbox SET status = ?, resolved_at = ?, resolved_by_hash = ?, "
                         "resolution_note = ? WHERE inbox_id = ? AND status = 'pending'",
                         (status, ts, operator_hash, cleaned_note, row["inbox_id"]))
            row.update(status=status, resolved_at=ts, resolved_by_hash=operator_hash,
                       resolution_note=cleaned_note)
            return "ok", row
        kind, payload = self._store.run(_sql_fn)
        if kind == "err":
            raise InboxError(payload)
        return payload


# ---------------------------------------------------------------------------
# ApprovalGate
# ---------------------------------------------------------------------------
class ApprovalGate:
    """Wraps ``verify_action``'s certificate with the approval-provenance layer.

    ``evaluate`` is the single entry point for an agent-side decision.  It logs
    every allow/deny decision (I5), updates the breaker after the append, and
    never calls the reviewer for unattended/CI runs or HUMAN_ONLY actions
    (I3/I4).  The gate exposes no method to resolve an inbox entry.
    """

    def __init__(self, *, session_id: Optional[str] = None,
                 run_mode: RunMode = RunMode.ATTENDED,
                 approval_mode: ApprovalMode = ApprovalMode.INTERACTIVE,
                 policy: Optional[ApprovalPolicy] = None,
                 breaker: Optional[CircuitBreaker] = None,
                 reviewer: Optional[Reviewer] = None,
                 audit_log: Optional[ApprovalAuditLog] = None,
                 inbox: Optional[ApprovalInbox] = None,
                 policy_version: str = "cheokdo-mcp-v2.4.4",
                 scope: str = "default",
                 review_timeout_s: float = 5.0,
                 clock: Callable[[], float] = time.time,
                 request_id_factory: Callable[[], str] = _new_uuid) -> None:
        self.session_id = session_id or _new_uuid()
        self.run_mode = run_mode if isinstance(run_mode, RunMode) else RunMode(str(run_mode))
        self.approval_mode = approval_mode if isinstance(approval_mode, ApprovalMode) else ApprovalMode(str(approval_mode))
        self.policy = policy or default_policy()
        self._clock = clock
        self.breaker = breaker or CircuitBreaker(self.policy.breaker, clock=clock)
        self.reviewer = reviewer
        self.audit_log = audit_log
        self._inbox = inbox
        self.inbox_view: Optional[AgentInboxView] = inbox.agent_view() if inbox is not None else None
        self.policy_version = _label(policy_version, "unknown")
        self.scope = str(scope)[:64] or "default"
        self.review_timeout_s = float(review_timeout_s)
        self._request_ids = request_id_factory
        self._shadow: Dict[str, ReviewerVerdict] = {}

    # -- request ---------------------------------------------------------
    def make_request(self, cert: Any, action_type: str, payload: Any, *,
                     request_id: Optional[str] = None) -> ApprovalRequest:
        act = action_type if isinstance(action_type, str) and action_type else "unknown"
        payload_sha = _digest_json({"action_type": act, "payload": payload})
        certificate_sha = str(getattr(cert, "certificate_sha256", "") or "")
        if not _DIGEST.fullmatch(certificate_sha):
            certificate_sha = hashlib.sha256(b"missing-certificate").hexdigest()
        klass = classify_action(act, payload, cert, self.policy)
        return ApprovalRequest(
            request_id=request_id or self._request_ids(),
            session_id=self.session_id,
            run_mode=self.run_mode,
            approval_mode=self.approval_mode,
            action_type=act,
            payload_sha256=payload_sha,
            certificate_sha256=certificate_sha,
            policy_version=self.policy_version,
            approval_class=klass,
            hard_floor=klass is ApprovalClass.HUMAN_ONLY,
            created_at=float(self._clock()),
        )

    # -- evaluation ------------------------------------------------------
    def evaluate(self, *, cert: Any, request: ApprovalRequest) -> GateResult:
        t0 = time.perf_counter()
        req = request
        if not getattr(cert, "allowed", False):
            violations = list(getattr(cert, "violations", []) or [])
            reason = _label(str(violations[0]).partition(":")[0], "verify_block") if violations else "verify_block"
            return self._finalize(req, decision="deny", provenance=Provenance.VERIFY_BLOCK,
                                  approver_kind=None, approver_id_hash=None, reviewer=None,
                                  reason_code=reason, risk_score=1.0, t0=t0)

        if req.approval_class is ApprovalClass.NONE:
            return self._finalize(req, decision="allow", provenance=Provenance.VERIFY_ALLOW,
                                  approver_kind=None, approver_id_hash=None, reviewer=None,
                                  reason_code="ok", risk_score=0.0, t0=t0)

        # I3: unattended / CI never auto-approve — reviewer is never called.
        if req.run_mode in (RunMode.UNATTENDED, RunMode.CI):
            return self._park(req, "unattended run: approval required, parked in inbox (reviewer not called)")

        # I4: hard floor — no reviewer in any mode.
        if req.approval_class is ApprovalClass.HUMAN_ONLY:
            return self._park(req, "hard floor: human approval required")

        # REVIEWABLE + attended
        mode = req.approval_mode
        if mode is ApprovalMode.AUTO_APPROVE_SHADOW and self.reviewer is not None:
            verdict = self._call_reviewer(req)
            self._shadow[req.request_id] = verdict
            return self._park(req, "shadow mode: reviewer recorded, human approval required")

        if (mode is ApprovalMode.AUTO_APPROVE and self.reviewer is not None
                and self.breaker.allows_auto_approval(self.scope)):
            verdict = self._call_reviewer(req)
            if verdict.validation_ok and verdict.verdict is ReviewerVerdictKind.ALLOW:
                return self._finalize(req, decision="allow", provenance=Provenance.AUTO_APPROVED_REVIEWER,
                                      approver_kind="reviewer", approver_id_hash=None, reviewer=verdict,
                                      reason_code="reviewer_allow", risk_score=0.5, t0=t0)
            if verdict.validation_ok and verdict.verdict is ReviewerVerdictKind.DENY:
                return self._finalize(req, decision="deny", provenance=Provenance.REVIEWER_DENIED,
                                      approver_kind="reviewer", approver_id_hash=None, reviewer=verdict,
                                      reason_code="reviewer_deny", risk_score=1.0, t0=t0)
            # I2: unsure / invalid / timeout -> human (never an allow fallback).
            self._shadow[req.request_id] = verdict
            return self._park(req, "reviewer unsure: human approval required")

        if mode is ApprovalMode.AUTO_APPROVE and not self.breaker.allows_auto_approval(self.scope):
            return self._park(req, "circuit breaker open: reviewer skipped, human approval required")
        return self._park(req, "approval required")

    def submit_human_decision(self, request: ApprovalRequest, *, approved: bool,
                              operator_id: Optional[str] = None,
                              reason_code: Optional[str] = None) -> GateResult:
        """Record the decision a human gave through the host's approval card."""
        t0 = time.perf_counter()
        shadow = self._shadow.pop(request.request_id, None)
        provenance = Provenance.USER_APPROVED if approved else Provenance.USER_DENIED
        operator_hash = hash_operator_id(operator_id) if isinstance(operator_id, str) and operator_id else None
        rc = _label(reason_code or ("human_approved" if approved else "human_denied"))
        return self._finalize(request, decision="allow" if approved else "deny", provenance=provenance,
                              approver_kind="human", approver_id_hash=operator_hash, reviewer=shadow,
                              reason_code=rc, risk_score=0.0 if approved else 1.0, t0=t0)

    def expire_inbox(self, now: Optional[float] = None) -> List[GateResult]:
        """Sweep expired pending rows and log each as deny / policy_default_deny."""
        if self._inbox is None:
            return []
        ts = float(self._clock() if now is None else now)
        expired = self._inbox.sweep_expired(ts)
        results: List[GateResult] = []
        for row in expired:
            try:
                req = ApprovalRequest(
                    request_id=row["request_id"], session_id=row["session_id"],
                    run_mode=RunMode(str(row["run_mode"])), approval_mode=self.approval_mode,
                    action_type=row["action_type"], payload_sha256=row["action_sha256"],
                    certificate_sha256=row["certificate_sha256"],
                    policy_version=row["policy_version"],
                    approval_class=ApprovalClass(str(row["approval_class"])),
                    hard_floor=bool(row["hard_floor"]), created_at=float(row["created_at"]))
            except ValueError:
                continue
            res = self._finalize(req, decision="deny", provenance=Provenance.POLICY_DEFAULT_DENY,
                                 approver_kind=None, approver_id_hash=None, reviewer=None,
                                 reason_code="inbox_expired", risk_score=1.0,
                                 t0=time.perf_counter())
            results.append(replace(res, inbox_id=row["inbox_id"]))
        return results

    # -- internals -------------------------------------------------------
    def _provider_of_reviewer(self) -> Tuple[str, Optional[str]]:
        reviewer = self.reviewer
        provider = getattr(reviewer, "provider", None)
        model = getattr(reviewer, "model", None)
        if not isinstance(provider, str) or not provider:
            provider = "unknown"
        return provider[:32], (model[:128] if isinstance(model, str) else None)

    def _call_reviewer(self, req: ApprovalRequest) -> ReviewerVerdict:
        t0 = time.perf_counter()
        provider, model = self._provider_of_reviewer()

        def _unsure() -> ReviewerVerdict:
            return ReviewerVerdict(ReviewerVerdictKind.UNSURE, None, provider, model, True, False,
                                   round((time.perf_counter() - t0) * 1000.0, 3))
        try:
            if self.review_timeout_s and self.review_timeout_s > 0:
                verdict = _run_with_timeout(lambda: self.reviewer.review(req), self.review_timeout_s)
            else:
                verdict = self.reviewer.review(req)
        except _ReviewTimeout:
            return _unsure()
        except Exception:
            return _unsure()
        if not isinstance(verdict, ReviewerVerdict):
            return _unsure()
        return verdict

    def _entry_fields(self, req: ApprovalRequest, dec: ApprovalDecision,
                      snap: BreakerSnapshot) -> Dict[str, Any]:
        reviewer = reviewer_verdict_to_log(dec.reviewer) if dec.reviewer is not None else None
        return {
            "session_id": req.session_id,
            "request_id": req.request_id,
            "run_mode": req.run_mode.value,
            "decision": dec.decision,
            "provenance": dec.provenance.value,
            "action_type": (req.action_type or "unknown")[:_MAX_ACTION_TYPE],
            "action_sha256": req.payload_sha256,
            "certificate_sha256": req.certificate_sha256,
            "policy_version": _label(req.policy_version),
            "approval_policy_id": self.policy.policy_id,
            "reason_code": _label(dec.reason_code),
            "risk_score": float(dec.risk_score),
            "hard_floor": bool(req.hard_floor),
            "approver_kind": dec.approver_kind,
            "approver_id_hash": dec.approver_id_hash,
            "reviewer": reviewer,
            "breaker": {"scope": snap.scope[:64], "state": snap.state,
                        "consecutive_denials": int(snap.consecutive_denials),
                        "reopen_count": int(snap.reopen_count)},
            "latency_us": float(dec.latency_us),
        }

    def _finalize(self, req: ApprovalRequest, *, decision: str, provenance: Provenance,
                  approver_kind: Optional[str], approver_id_hash: Optional[str],
                  reviewer: Optional[ReviewerVerdict], reason_code: str, risk_score: float,
                  t0: float) -> GateResult:
        latency_us = round((time.perf_counter() - t0) * 1_000_000, 2)
        snap = self.breaker.snapshot(self.scope)  # snapshot at decision time (pre-record)
        dec = ApprovalDecision(
            request_id=req.request_id, decision=decision, provenance=provenance,
            approver_kind=approver_kind, approver_id_hash=approver_id_hash, reviewer=reviewer,
            breaker_state=snap.state, consecutive_denials=int(snap.consecutive_denials),
            reason_code=_label(reason_code), risk_score=float(risk_score),
            latency_us=int(latency_us), decided_at=float(self._clock()))
        if self.audit_log is not None:
            try:
                self.audit_log.append(self._entry_fields(req, dec, snap))
            except Exception:
                # I5 + fail-closed: if the decision cannot be recorded, it is not allowed.
                fail = replace(dec, decision="deny", provenance=Provenance.POLICY_DEFAULT_DENY,
                               reason_code="approval_log_append_failed")
                return GateResult(request_id=req.request_id, allowed=False, state="denied",
                                  decision=fail, inbox_id=None,
                                  message="approval log append failed: denied (fail-closed)")
            try:
                self.breaker.record(self.scope, decision, provenance=provenance)
            except Exception:
                pass  # breaker failures fail closed through allows_auto_approval() == False
        else:
            try:
                self.breaker.record(self.scope, decision, provenance=provenance)
            except Exception:
                pass
        if decision == "allow":
            return GateResult(request_id=req.request_id, allowed=True, state="allowed",
                              decision=dec, inbox_id=None, message="allowed")
        state = "blocked" if provenance is Provenance.VERIFY_BLOCK else "denied"
        return GateResult(request_id=req.request_id, allowed=False, state=state,
                          decision=dec, inbox_id=None,
                          message=f"denied ({provenance.value}: {dec.reason_code})")

    def _park(self, req: ApprovalRequest, message: str) -> GateResult:
        if self._inbox is None or self.inbox_view is None:
            return GateResult(request_id=req.request_id, allowed=False, state="awaiting_approval",
                              decision=None, inbox_id=None, message=message)
        try:
            inbox_id = self.inbox_view.park(
                request_id=req.request_id, session_id=req.session_id,
                action_type=req.action_type, action_sha256=req.payload_sha256,
                certificate_sha256=req.certificate_sha256,
                approval_class=req.approval_class.value, run_mode=req.run_mode.value,
                policy_version=req.policy_version, approval_policy_id=self.policy.policy_id,
                risk_score=1.0 if req.hard_floor else 0.5, hard_floor=req.hard_floor,
                ttl_s=self.policy.inbox_ttl_s, now=self._clock())
        except Exception:
            return GateResult(request_id=req.request_id, allowed=False, state="denied",
                              decision=None, inbox_id=None,
                              message="approval inbox unavailable: denied (fail-closed)")
        return GateResult(request_id=req.request_id, allowed=False, state="awaiting_approval",
                          decision=None, inbox_id=inbox_id, message=message)


def operator_resolve_inbox(*, inbox: ApprovalInbox, gate: ApprovalGate, inbox_id: str,
                           approved: bool, operator_id: str,
                           note: Optional[str] = None) -> Dict[str, Any]:
    """Operator-CLI only: resolve one pending inbox row and append the decision.

    Never exposed on the gate or the agent inbox view — the local operator CLI
    (``--approvals-approve`` / ``--approvals-deny --by <operator>``) is the sole
    caller.  Returns ``{"inbox": row, "gate": GateResult.as_dict()}``.
    """
    if not isinstance(operator_id, str) or not operator_id.strip():
        raise InboxError("operator id required (--by)")
    row = inbox.resolve(inbox_id, approved=approved, operator_id=operator_id, note=note)
    req = ApprovalRequest(
        request_id=row["request_id"], session_id=row["session_id"],
        run_mode=RunMode(str(row["run_mode"])), approval_mode=gate.approval_mode,
        action_type=row["action_type"], payload_sha256=row["action_sha256"],
        certificate_sha256=row["certificate_sha256"], policy_version=row["policy_version"],
        approval_class=ApprovalClass(str(row["approval_class"])),
        hard_floor=bool(row["hard_floor"]), created_at=float(row["created_at"]))
    result = gate.submit_human_decision(
        req, approved=approved, operator_id=operator_id,
        reason_code="operator_approved" if approved else "operator_denied")
    return {"inbox": row, "gate": result.as_dict()}


__all__ = [
    "RunMode", "ApprovalMode", "ApprovalClass", "Provenance", "ReviewerVerdictKind",
    "BreakerState", "PolicyError", "InboxError", "ApprovalLogError",
    "CircuitBreakerConfig", "BreakerSnapshot", "ApprovalRequest", "ReviewerVerdict",
    "ApprovalDecision", "GateResult", "ApprovalPolicy", "ApprovalAuditLog",
    "ApprovalInbox", "ApprovalGate", "AgentInboxView", "CircuitBreaker",
    "WitnessReviewerAdapter", "Reviewer", "classify_action", "load_approval_policy",
    "parse_approval_policy", "default_policy", "verify_approval_log",
    "validate_approval_entry", "operator_resolve_inbox", "hash_operator_id",
    "DEFAULT_INBOX_TTL_S", "HARD_FLOOR_ACTIONS", "APPROVAL_DECISION_SCHEMA",
    "GATE_RESULT_SCHEMA", "INBOX_ROW_SCHEMA",
]
