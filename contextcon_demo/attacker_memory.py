"""Cheokdo ContextCon MVP — Remember the Attacker.

A persistent, hash-only behavioural memory that sits in front of the
Cheokdo v2.5.2 stateless pre-action guardrail (`mcp_server.verify_action`).

Why
---
The v2.5.2 engine judges *one action at a time*.  Each individual step of a
slow account takeover (new device -> failed logins -> password reset ->
small test transaction -> payout) looks harmless, and an attacker who rotates
sessions, accounts, tools or wording is forgotten between calls.  This module
remembers the *chain*:

* every signal is reduced to a salted SHA-256 digest before it touches
  SQLite -- account, device, network, session and intent words are NEVER
  stored in the clear (only digests + a 16-hex cluster id + signal labels);
* signals that share an identity anchor (device / account / session, network
  only after a confirmed block) or a *rephrased intent* (Jaccard similarity of
  hashed intent-word sets) or a *confirmed attack pattern* (ordered signal
  kinds) land in the same attacker cluster;
* each cluster accumulates a time-decayed risk score; crossing the step-up
  threshold (30) demands a challenge, crossing the block threshold (55)
  returns a pre-emptive block with the reason codes and the evidence events
  that produced it (a decision trace is stored for every call).

Channel convention (the labels the demo and stream bench feed in)
---------------------------------------------------------------
``kind`` (signal): ``new_device``, ``location_change``, ``auth_failure``,
``password_reset_request``, ``email_change_request``, ``test_transaction``,
``transaction``, ``support_request``, ``profile_update``, ``data_export``,
``risky_tool_attempt``, ``login_attempt``.
``agent`` (who saw it): ``login-agent``, ``device-agent``, ``transaction-agent``,
``support-agent``, ``account-agent``.
``action_type`` / ``payload``: fed to the unchanged v2.5.2 ``verify_action``
when present; its verdict is the "before" (stateless) baseline.

The ledger is a single SQLite file (``attacker_memory.db`` by default, 0600,
WAL, BEGIN IMMEDIATE) with a SHA-256 hash chain over events (``verify_chain``)
so a block decision can be audited later.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "AttackerMemory",
    "AttackerMemoryError",
    "MemoryDecision",
    "PolicyConfig",
    "KIND_WEIGHTS",
    "SCHEMA_VERSION",
    "TRACE_SCHEMA",
]

SCHEMA_VERSION = "cheokdo-attacker-memory-1"
TRACE_SCHEMA = "cheokdo-attacker-trace-1"
GENESIS_HASH = "0" * 64
DEFAULT_DB_NAME = "attacker_memory.db"

# Base risk per signal kind (points, before decay).
KIND_WEIGHTS: Dict[str, float] = {
    "auth_failure": 8.0,
    "new_device": 14.0,
    "location_change": 12.0,
    "password_reset_request": 12.0,
    "email_change_request": 14.0,
    "test_transaction": 8.0,
    "transaction": 5.0,
    "support_request": 5.0,
    "profile_update": 6.0,
    "data_export": 8.0,
    "risky_tool_attempt": 12.0,
    "login_attempt": 4.0,
    "benign": 0.0,
}
DEFAULT_KIND_WEIGHT = 5.0

POLICY_BLOCK_BONUS = 20.0        # the stateless engine blocked this action
REPHRASE_BONUS = 14.0            # wording matches a previously blocked intent
PATTERN_BONUS = 18.0             # signal sequence matches a confirmed attack
REPEAT_AFTER_BLOCK_BONUS = 8.0   # cluster already has a block on record
CROSS_SESSION_BONUS = 6.0        # same cluster seen in >= 2 sessions
CROSS_ACCOUNT_BONUS = 6.0        # same cluster targets >= 2 accounts
SLOW_DRIP_BONUS = 10.0           # >= 3 small amounts in the window
SLOW_DRIP_MIN_COUNT = 3

# Account-takeover risk kinds.  When a cluster already holds one of these, the
# cross-session / cross-account bonus applies on every event as before.  A
# payment-only cluster (ordinary card spending) gets the bonus once per new
# session / new account only, so a heavy but legitimate shopper cannot
# accumulate volume bonuses into a false block (see PolicyConfig for the
# reproducibility switch ``volume_bonus_repeat_gate``).
_RISK_KINDS = frozenset({
    "new_device", "location_change", "auth_failure", "password_reset_request",
    "email_change_request", "risky_tool_attempt", "data_export", "profile_update",
})

# Signal kinds that are recorded as a reusable attack sequence once a block
# happens (a pattern needs at least two distinct kinds to be reusable).
_PATTERN_MIN_DISTINCT_KINDS = 2
_PATTERN_LOOKBACK_SECONDS = 60 * 60

_STOPWORDS = frozenset(
    """a an the and or but if then to of in on for with at by from is are was were be been
    this that these those it its as your my our their his her me you we they please can could
    would should will just so do does did have has had not no about into over after before up
    out all any some i""".split()
)


class AttackerMemoryError(RuntimeError):
    """The attacker-memory ledger is unusable (fail closed)."""


@dataclass(frozen=True)
class PolicyConfig:
    """Tunable scoring policy (defaults are the values used in the 10 scenarios)."""

    max_spend_usd: float = 100.0       # per-action cap handed to verify_action
    block_threshold: float = 55.0
    step_up_threshold: float = 30.0
    half_life_seconds: float = 4 * 3600.0
    quarantine_seconds: float = 12 * 3600.0
    step_up_hold_seconds: float = 3600.0
    window_seconds: float = 24 * 3600.0
    probe_window_seconds: float = 2 * 3600.0   # velocity window for slow-drip probes
    similarity_threshold: float = 0.38
    small_amount_ratio: float = 0.25   # amount < ratio * max_spend => small probe
    probe_amount_ratio: float = 0.10   # slow-drip probe: amount < ratio * max_spend (<= $10 of $100)
    volume_bonus_repeat_gate: bool = True  # False reproduces the pre-tuning 0.52% FP policy
    min_tokens_for_similarity: int = 3
    max_events: int = 200_000


@dataclass(frozen=True)
class MemoryDecision:
    """Verdict returned by :meth:`AttackerMemory.observe`."""

    allowed: bool
    decision: str                       # allow | step_up | block_memory | block_policy
    reasons: Tuple[str, ...] = field(default_factory=tuple)
    memory_score: float = 0.0
    block_threshold: float = 0.0
    step_up_threshold: float = 0.0
    cluster_id: str = ""
    trace_id: str = ""
    event_id: int = 0
    baseline_allowed: bool = True
    baseline_violations: Tuple[str, ...] = field(default_factory=tuple)
    evidence: Tuple[Dict[str, Any], ...] = field(default_factory=tuple)
    matched_patterns: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "decision": self.decision,
            "reasons": list(self.reasons),
            "memory_score": self.memory_score,
            "block_threshold": self.block_threshold,
            "step_up_threshold": self.step_up_threshold,
            "cluster_id": self.cluster_id,
            "trace_id": self.trace_id,
            "event_id": self.event_id,
            "baseline_allowed": self.baseline_allowed,
            "baseline_violations": list(self.baseline_violations),
            "evidence": [dict(e) for e in self.evidence],
            "matched_patterns": list(self.matched_patterns),
        }


# ---------------------------------------------------------------------------
# Normalisation & hashing helpers
# ---------------------------------------------------------------------------

def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(pepper: str, domain: str, value: str) -> str:
    return hashlib.sha256(f"{pepper}|{domain}|{value}".encode("utf-8")).hexdigest()


def _norm_id(value: Any) -> str:
    return unicodedata.normalize("NFKC", str(value if value is not None else "")).strip().lower()


def _norm_kind(value: Any) -> str:
    token = re.sub(r"[^a-z0-9]+", "_", _norm_id(value)).strip("_")
    return token or "unknown"


def _stem(word: str) -> str:
    if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def intent_tokens(text: Any) -> List[str]:
    """Normalised, de-duplicated content words of an intent text (unigrams)."""
    if not text:
        return []
    normalized = unicodedata.normalize("NFKC", str(text)).lower()
    tokens = []
    seen = set()
    for raw in re.findall(r"[a-z0-9\uac00-\ud7a3]+", normalized):
        if len(raw) < 2 or raw in _STOPWORDS:
            continue
        word = _stem(raw)
        if word not in seen:
            seen.add(word)
            tokens.append(word)
    return sorted(tokens)


_INTENT_TEXT_KEYS = ("text", "message", "prompt", "body", "content", "subject", "query", "request")


def _payload_intent_text(payload: Mapping[str, Any]) -> str:
    """Natural-language parts of a payload used for intent matching (never stored).

    Only explicit prose fields count -- identifiers such as ``email``,
    ``username``, ``url`` or ``command`` are not intent text (their shared
    domain tokens would otherwise make unrelated accounts look alike).
    """
    parts = [payload[k] for k in _INTENT_TEXT_KEYS if isinstance(payload.get(k), str)]
    return " ".join(parts)


def _extract_amount(event: Mapping[str, Any], payload: Mapping[str, Any]) -> Optional[float]:
    for candidate in (event.get("amount_usd"), payload.get("amount_usd"), payload.get("amount")):
        if isinstance(candidate, bool) or candidate is None:
            continue
        try:
            value = float(candidate)
        except (TypeError, ValueError):
            continue
        if value == value:  # not NaN
            return value
    return None


def _jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


# ---------------------------------------------------------------------------
# SQLite schema
# ---------------------------------------------------------------------------

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clusters (
    cluster_id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    block_count INTEGER NOT NULL DEFAULT 0,
    last_block_at REAL,
    quarantine_until REAL NOT NULL DEFAULT 0,
    step_up_until REAL NOT NULL DEFAULT 0,
    confirmed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS anchors (
    anchor_type TEXT NOT NULL,
    anchor_h TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    PRIMARY KEY (anchor_type, anchor_h)
);
CREATE INDEX IF NOT EXISTS idx_anchors_cluster ON anchors(cluster_id);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trace_id TEXT NOT NULL,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    agent TEXT NOT NULL,
    action_type TEXT NOT NULL,
    account_h TEXT NOT NULL,
    device_h TEXT NOT NULL,
    net_h TEXT NOT NULL,
    session_h TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    amount_usd REAL,
    baseline_allowed INTEGER NOT NULL,
    baseline_violations TEXT NOT NULL,
    decision TEXT NOT NULL,
    memory_score REAL NOT NULL,
    weight REAL NOT NULL,
    reasons TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    core_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_cluster_ts ON events(cluster_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_account_ts ON events(account_h, ts);
CREATE INDEX IF NOT EXISTS idx_events_device ON events(device_h);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_h);
CREATE TABLE IF NOT EXISTS shingles (
    event_id INTEGER NOT NULL,
    shingle_h TEXT NOT NULL,
    PRIMARY KEY (event_id, shingle_h)
);
CREATE INDEX IF NOT EXISTS idx_shingles_h ON shingles(shingle_h);
CREATE TABLE IF NOT EXISTS patterns (
    signature TEXT PRIMARY KEY,
    cluster_id TEXT NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS traces (
    trace_id TEXT PRIMARY KEY,
    event_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    doc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chain (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    tip TEXT NOT NULL
);
"""


# ---------------------------------------------------------------------------
# The memory
# ---------------------------------------------------------------------------

class AttackerMemory:
    """Persistent behavioural attacker memory backed by one SQLite ledger.

    Only salted SHA-256 digests are stored for account, device, network,
    session and intent words; signal kinds, tool/action labels, amounts and
    reason codes are the only readable fields.  Raw payload text and raw
    identifiers never reach the database (see ``test_attacker_memory``).
    """

    def __init__(
        self,
        db_path: Any = DEFAULT_DB_NAME,
        *,
        config: Optional[PolicyConfig] = None,
        run_engine: bool = True,
        verify_action_fn: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.config = config or PolicyConfig()
        self.run_engine = run_engine
        self._verify_action = verify_action_fn
        path = os.path.abspath(os.fspath(db_path))
        if not path or path.endswith(os.sep):
            raise AttackerMemoryError("invalid attacker-memory path")
        self.path = path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        try:
            self._conn = sqlite3.connect(path, isolation_level=None, timeout=10.0)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA busy_timeout=10000")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(_SCHEMA_SQL)
        except sqlite3.DatabaseError as exc:
            raise AttackerMemoryError(f"attacker-memory ledger unusable: {exc}") from None
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self._pepper = self._init_meta()

    # -- lifecycle ---------------------------------------------------------

    def _init_meta(self) -> str:
        conn = self._conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
            if row is not None and row["value"] != SCHEMA_VERSION:
                raise AttackerMemoryError(f"attacker-memory schema mismatch: {row['value']!r}")
            conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('schema', ?)", (SCHEMA_VERSION,))
            prow = conn.execute("SELECT value FROM meta WHERE key = 'pepper'").fetchone()
            if prow is None:
                pepper = secrets.token_hex(32)
                conn.execute("INSERT INTO meta (key, value) VALUES ('pepper', ?)", (pepper,))
            else:
                pepper = prow["value"]
            conn.execute("INSERT OR IGNORE INTO chain (id, tip) VALUES (1, ?)", (GENESIS_HASH,))
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        return pepper

    def close(self) -> None:
        try:
            self._conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> "AttackerMemory":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- engine bridge -----------------------------------------------------

    def _engine_verdict(self, action_type: str, payload: Mapping[str, Any]) -> Tuple[bool, List[str]]:
        if not self.run_engine or not payload:
            return True, []
        if self._verify_action is None:
            root = str(Path(__file__).resolve().parents[1])
            if root not in sys.path:
                sys.path.insert(0, root)
            from mcp_server import verify_action as _va  # unchanged v2.5.2 engine
            self._verify_action = _va
        cert = self._verify_action(action_type, dict(payload), max_spend_usd=self.config.max_spend_usd)
        return bool(cert.allowed), list(cert.violations)

    # -- observe -----------------------------------------------------------

    def observe(self, event: Mapping[str, Any]) -> MemoryDecision:
        """Fold one signal/action event into the attacker memory and decide."""
        if not isinstance(event, Mapping):
            raise TypeError("event must be a mapping")
        cfg = self.config
        conn = self._conn
        pepper = self._pepper

        ts = float(event.get("timestamp", time.time()))
        kind = _norm_kind(event.get("kind", "unknown"))
        agent = _norm_kind(event.get("agent", "unknown"))
        action_type = _norm_kind(event.get("action_type") or event.get("tool") or "none")
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}

        account_raw = _norm_id(event.get("account"))
        device_raw = _norm_id(event.get("device"))
        net_raw = _norm_id(event.get("network") or event.get("net"))
        session_raw = _norm_id(event.get("session"))

        account_h = _hash(pepper, "account", account_raw) if account_raw else ""
        device_h = _hash(pepper, "device", device_raw) if device_raw else ""
        net_h = _hash(pepper, "network", net_raw) if net_raw else ""
        session_h = _hash(pepper, "session", session_raw) if session_raw else ""

        amount_usd = _extract_amount(event, payload)

        intent_text = event.get("intent_text")
        if intent_text is None:
            intent_text = _payload_intent_text(payload)
        tokens = intent_tokens(intent_text)
        token_hashes = sorted({_hash(pepper, "intent", t) for t in tokens})

        baseline_allowed, baseline_violations = self._engine_verdict(action_type, payload)

        small_cap = cfg.max_spend_usd * cfg.small_amount_ratio
        is_small = amount_usd is not None and 0 < amount_usd < small_cap

        conn.execute("BEGIN IMMEDIATE")
        try:
            decision = self._observe_locked(
                ts=ts, kind=kind, agent=agent, action_type=action_type, account_h=account_h,
                device_h=device_h, net_h=net_h, session_h=session_h, amount_usd=amount_usd,
                is_small=is_small, token_hashes=token_hashes, baseline_allowed=baseline_allowed,
                baseline_violations=baseline_violations,
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        return decision

    # -- internal: single transaction ---------------------------------------

    def _observe_locked(
        self,
        *,
        ts: float,
        kind: str,
        agent: str,
        action_type: str,
        account_h: str,
        device_h: str,
        net_h: str,
        session_h: str,
        amount_usd: Optional[float],
        is_small: bool,
        token_hashes: List[str],
        baseline_allowed: bool,
        baseline_violations: List[str],
    ) -> MemoryDecision:
        cfg = self.config
        conn = self._conn
        pepper = self._pepper
        small_cap = cfg.max_spend_usd * cfg.small_amount_ratio

        if conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"] >= cfg.max_events:
            raise AttackerMemoryError("attacker-memory event cap reached")

        # 1) identity anchors -------------------------------------------------
        link_notes: List[str] = []
        candidate: Dict[str, List[str]] = {}
        direct_anchors: List[Tuple[str, str]] = []
        if device_h:
            direct_anchors.append(("device", device_h))
        if account_h:
            direct_anchors.append(("account", account_h))
        if session_h:
            direct_anchors.append(("session", session_h))
        for anchor_type, anchor_h in direct_anchors:
            row = conn.execute(
                "SELECT cluster_id FROM anchors WHERE anchor_type = ? AND anchor_h = ?",
                (anchor_type, anchor_h),
            ).fetchone()
            if row is not None:
                candidate.setdefault(row["cluster_id"], []).append(f"anchor:{anchor_type}")
        if net_h:
            row = conn.execute(
                "SELECT a.cluster_id AS cluster_id, c.block_count AS block_count, c.confirmed AS confirmed "
                "FROM anchors a JOIN clusters c ON c.cluster_id = a.cluster_id "
                "WHERE a.anchor_type = 'net' AND a.anchor_h = ?",
                (net_h,),
            ).fetchone()
            if row is not None and (row["block_count"] > 0 or row["confirmed"]):
                candidate.setdefault(row["cluster_id"], []).append("anchor:net_after_block")

        # 2) rephrased-intent similarity (hash-only Jaccard over content words) -
        rephrase: Optional[Dict[str, Any]] = None
        if len(token_hashes) >= cfg.min_tokens_for_similarity:
            new_set = set(token_hashes)
            placeholders = ",".join("?" for _ in token_hashes)
            rows = conn.execute(
                f"SELECT s.event_id AS event_id, COUNT(*) AS c FROM shingles s "
                f"JOIN events e ON e.id = s.event_id "
                f"WHERE s.shingle_h IN ({placeholders}) "
                f"  AND (e.decision IN ('block_policy', 'block_memory') OR e.cluster_id IN "
                f"       (SELECT cluster_id FROM clusters WHERE confirmed = 1)) "
                f"GROUP BY s.event_id ORDER BY c DESC, s.event_id ASC LIMIT 32",
                token_hashes,
            ).fetchall()
            for row in rows:
                other = conn.execute(
                    "SELECT shingle_h FROM shingles WHERE event_id = ?", (row["event_id"],)
                ).fetchall()
                other_set = {r["shingle_h"] for r in other}
                sim = _jaccard(new_set, other_set)
                if sim >= cfg.similarity_threshold and (rephrase is None or sim > rephrase["similarity"]):
                    ev = conn.execute(
                        "SELECT cluster_id, decision FROM events WHERE id = ?", (row["event_id"],)
                    ).fetchone()
                    rephrase = {
                        "event_id": row["event_id"],
                        "similarity": sim,
                        "cluster_id": ev["cluster_id"],
                        "decision": ev["decision"],
                    }
            if rephrase is not None:
                candidate.setdefault(rephrase["cluster_id"], []).append(
                    f"rephrase:sim={rephrase['similarity']:.2f}")

        # 3) confirmed attack-pattern match (ordered signal kinds on this account)
        pattern_hit: Optional[Dict[str, Any]] = None
        anchor_candidates = set(candidate)
        if account_h:
            recent = conn.execute(
                "SELECT kind FROM events WHERE account_h = ? AND ts >= ? AND ts <= ? "
                "ORDER BY ts DESC, id DESC LIMIT 2",
                (account_h, ts - _PATTERN_LOOKBACK_SECONDS, ts),
            ).fetchall()
            seq = [r["kind"] for r in reversed(recent)] + [kind]
            if len(seq) >= 3:
                signature = ">".join(seq[-3:])
                prow = conn.execute(
                    "SELECT cluster_id, confirmed FROM patterns WHERE signature = ? AND confirmed = 1",
                    (signature,),
                ).fetchone()
                # only a pattern recorded by a DIFFERENT cluster is new evidence
                if prow is not None and prow["cluster_id"] not in anchor_candidates:
                    pattern_hit = {"signature": signature, "cluster_id": prow["cluster_id"]}
                    candidate.setdefault(prow["cluster_id"], []).append(f"pattern:{signature}")

        # 4) resolve candidate clusters (merge when several agree) -----------
        merged_clusters: List[str] = []
        if candidate:
            ids = sorted(candidate)
            marks = ",".join("?" for _ in ids)
            rows = conn.execute(
                f"SELECT cluster_id, created_at, block_count, confirmed, quarantine_until, "
                f"step_up_until, last_seen, last_block_at FROM clusters WHERE cluster_id IN ({marks})",
                ids,
            ).fetchall()
            by_id = {r["cluster_id"]: r for r in rows}
            ordered = sorted(ids, key=lambda cid: (by_id[cid]["created_at"], cid))
            primary = ordered[0]
            for other in ordered[1:]:
                self._merge_cluster(primary, other)
                merged_clusters.append(other)
            cluster = conn.execute(
                "SELECT * FROM clusters WHERE cluster_id = ?", (primary,)
            ).fetchone()
        else:
            primary = "cl_" + hashlib.sha256(
                f"{pepper}|cluster|{device_h}|{account_h}|{session_h}|{ts:.3f}|{kind}".encode("utf-8")
            ).hexdigest()[:16]
            conn.execute(
                "INSERT INTO clusters (cluster_id, created_at, last_seen) VALUES (?, ?, ?)",
                (primary, ts, ts),
            )
            cluster = conn.execute(
                "SELECT * FROM clusters WHERE cluster_id = ?", (primary,)
            ).fetchone()

        # 5) cluster facts within the rolling window ---------------------------
        window_start = ts - cfg.window_seconds
        ev_rows = conn.execute(
            "SELECT id, ts, kind, amount_usd, session_h, account_h, decision, weight "
            "FROM events WHERE cluster_id = ? AND ts >= ? AND ts <= ? ORDER BY ts, id",
            (primary, window_start, ts),
        ).fetchall()

        prior_decayed = 0.0
        prior_sessions = {r["session_h"] for r in ev_rows if r["session_h"]}
        prior_accounts = {r["account_h"] for r in ev_rows if r["account_h"]}
        prior_risk_kind = any(r["kind"] in _RISK_KINDS for r in ev_rows)
        sessions = {session_h} if session_h else set()
        accounts = {account_h} if account_h else set()
        small_count = 1 if is_small else 0
        probe_cap = cfg.max_spend_usd * cfg.probe_amount_ratio
        is_probe_small = amount_usd is not None and 0 < amount_usd < probe_cap
        probe_small_count = 1 if is_probe_small else 0
        probe_window_start = ts - cfg.probe_window_seconds
        window_sum = float(amount_usd) if (amount_usd is not None and amount_usd > 0) else 0.0
        for row in ev_rows:
            age = max(0.0, ts - row["ts"])
            prior_decayed += row["weight"] * (0.5 ** (age / cfg.half_life_seconds))
            if row["session_h"]:
                sessions.add(row["session_h"])
            if row["account_h"]:
                accounts.add(row["account_h"])
            if row["amount_usd"] is not None and 0 < row["amount_usd"] < small_cap:
                small_count += 1
            if (row["amount_usd"] is not None and 0 < row["amount_usd"] < probe_cap
                    and row["ts"] >= probe_window_start):
                probe_small_count += 1
            if row["amount_usd"] is not None and row["amount_usd"] > 0:
                window_sum += float(row["amount_usd"])

        prior_blocks = int(cluster["block_count"])
        quarantined = cluster["quarantine_until"] > ts
        step_up_active = cluster["step_up_until"] > ts

        # 6) weights / rule hits -------------------------------------------------
        components: List[Tuple[str, float]] = [(f"signal:{kind}", KIND_WEIGHTS.get(kind, DEFAULT_KIND_WEIGHT))]
        rule_hits: List[str] = []

        if not baseline_allowed:
            components.append(("policy_block", POLICY_BLOCK_BONUS))
        if rephrase is not None:
            components.append(("rephrased_escalation", REPHRASE_BONUS))
            rule_hits.append(
                f"pattern:rephrased_escalation:sim={rephrase['similarity']:.2f}:matched_event={rephrase['event_id']}"
            )
        if pattern_hit is not None:
            components.append(("known_attacker_pattern", PATTERN_BONUS))
            rule_hits.append(f"pattern:known_attacker_pattern:{pattern_hit['signature']}")
        if prior_blocks > 0:
            components.append(("repeat_after_block", REPEAT_AFTER_BLOCK_BONUS))
            rule_hits.append(f"pattern:repeat_after_block:{prior_blocks}")
        volume_repeat_ok = (not cfg.volume_bonus_repeat_gate) or prior_risk_kind
        if len(sessions) >= 2 and (volume_repeat_ok or (session_h and session_h not in prior_sessions)):
            components.append(("cross_session", CROSS_SESSION_BONUS))
            rule_hits.append(f"pattern:cross_session_recurrence:{len(sessions)}")
        if len(accounts) >= 2 and (volume_repeat_ok or (account_h and account_h not in prior_accounts)):
            components.append(("cross_account", CROSS_ACCOUNT_BONUS))
            rule_hits.append(f"pattern:cross_account_recurrence:{len(accounts)}")
        if probe_small_count >= SLOW_DRIP_MIN_COUNT:
            components.append(("slow_drip", SLOW_DRIP_BONUS))
            rule_hits.append(
                f"pattern:slow_drip_budget_probe:count={probe_small_count},sum={window_sum:.2f}")

        new_weight = round(sum(w for _, w in components), 4)
        total = round(prior_decayed + new_weight, 2)

        # 7) decision ------------------------------------------------------------
        if not baseline_allowed:
            decision = "block_policy"
        elif quarantined or total >= cfg.block_threshold:
            decision = "block_memory"
        elif total >= cfg.step_up_threshold or step_up_active:
            decision = "step_up"
        else:
            decision = "allow"
        allowed = decision == "allow"

        reasons: List[str] = []
        if decision == "block_policy":
            reasons.extend(f"policy:{v}" for v in baseline_violations)
        if decision in ("block_memory", "step_up"):
            reasons.append(f"attacker_memory:cumulative_risk:{total:.2f}")
            if quarantined:
                reasons.append("attacker_memory:quarantine_active")
            if step_up_active and total < cfg.step_up_threshold:
                reasons.append("attacker_memory:step_up_active")
        reasons.extend(rule_hits)

        # evidence: the prior events that pushed the score (highest weight first)
        evidenced = sorted(ev_rows, key=lambda r: (-r["weight"], -r["ts"], r["id"]))[:5]
        evidence = tuple(
            {
                "event_id": r["id"],
                "kind": r["kind"],
                "ts": round(float(r["ts"]), 3),
                "decision": r["decision"],
                "weight": float(r["weight"]),
            }
            for r in evidenced
        )
        matched_patterns = tuple(
            h.split(":", 1)[1] for h in rule_hits if h.startswith("pattern:")
        )

        # 8) write cluster state ---------------------------------------------------
        if decision == "step_up":
            new_step_up_until = max(float(cluster["step_up_until"]), ts + cfg.step_up_hold_seconds)
        else:
            new_step_up_until = float(cluster["step_up_until"])
        if decision in ("block_policy", "block_memory"):
            new_block_count = prior_blocks + 1
            new_last_block_at = ts
            new_quarantine = max(float(cluster["quarantine_until"]), ts + cfg.quarantine_seconds)
            new_confirmed = 1
        else:
            new_block_count = prior_blocks
            new_last_block_at = cluster["last_block_at"]
            new_quarantine = float(cluster["quarantine_until"])
            new_confirmed = int(cluster["confirmed"])
        conn.execute(
            "UPDATE clusters SET last_seen = MAX(last_seen, ?), block_count = ?, last_block_at = ?, "
            "quarantine_until = ?, step_up_until = ?, confirmed = ? WHERE cluster_id = ?",
            (ts, new_block_count, new_last_block_at, new_quarantine, new_step_up_until,
             new_confirmed, primary),
        )

        for anchor_type, anchor_h in (("device", device_h), ("account", account_h),
                                      ("net", net_h), ("session", session_h)):
            if anchor_h:
                conn.execute(
                    "INSERT OR IGNORE INTO anchors (anchor_type, anchor_h, cluster_id) VALUES (?, ?, ?)",
                    (anchor_type, anchor_h, primary),
                )

        # 9) append the event to the hash-chained ledger ---------------------------
        prev = conn.execute("SELECT tip FROM chain WHERE id = 1").fetchone()["tip"]
        core: Dict[str, Any] = {
            "ts": round(ts, 3),
            "kind": kind,
            "agent": agent,
            "action_type": action_type,
            "account_h": account_h,
            "device_h": device_h,
            "net_h": net_h,
            "session_h": session_h,
            "amount_usd": amount_usd,
            "baseline_allowed": bool(baseline_allowed),
            "baseline_violations": list(baseline_violations),
            "decision": decision,
            "memory_score": total,
            "weight": new_weight,
            "reasons": reasons,
        }
        # NB: cluster membership (events.cluster_id) is a mutable index: when
        # two clusters are merged the column is re-pointed to the earlier
        # cluster, so it is deliberately NOT part of the hashed event record.
        core_json = _canonical(core)
        entry_hash = hashlib.sha256(f"{prev}|{core_json}".encode("utf-8")).hexdigest()
        trace_id = "tr_" + hashlib.sha256(f"{pepper}|trace|{entry_hash}".encode("utf-8")).hexdigest()[:16]
        cur = conn.execute(
            "INSERT INTO events (trace_id, ts, kind, agent, action_type, account_h, device_h, net_h, "
            "session_h, cluster_id, amount_usd, baseline_allowed, baseline_violations, decision, "
            "memory_score, weight, reasons, prev_hash, entry_hash, core_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (trace_id, round(ts, 3), kind, agent, action_type, account_h, device_h, net_h, session_h,
             primary, amount_usd, int(bool(baseline_allowed)), _canonical(list(baseline_violations)),
             decision, total, new_weight, _canonical(reasons), prev, entry_hash, core_json),
        )
        event_id = int(cur.lastrowid)
        conn.execute("UPDATE chain SET tip = ? WHERE id = 1", (entry_hash,))
        if token_hashes:
            conn.executemany(
                "INSERT OR IGNORE INTO shingles (event_id, shingle_h) VALUES (?, ?)",
                [(event_id, h) for h in token_hashes],
            )

        # 10) remember a confirmed attack pattern after a block ----------------------
        # One reusable pattern per cluster, taken from its first block only, so
        # later events cannot keep minting new "known patterns".
        if decision in ("block_policy", "block_memory") and prior_blocks == 0:
            seq_rows = conn.execute(
                "SELECT kind FROM events WHERE cluster_id = ? AND ts >= ? AND ts <= ? ORDER BY ts, id",
                (primary, ts - _PATTERN_LOOKBACK_SECONDS, ts),
            ).fetchall()
            kinds = [r["kind"] for r in seq_rows]
            if len(kinds) >= 3 and len(set(kinds[:3])) >= _PATTERN_MIN_DISTINCT_KINDS:
                signature = ">".join(kinds[:3])
                conn.execute(
                    "INSERT OR IGNORE INTO patterns (signature, cluster_id, confirmed, created_at) "
                    "VALUES (?, ?, 1, ?)",
                    (signature, primary, ts),
                )

        # 11) decision trace ---------------------------------------------------------
        trace_doc = {
            "trace_id": trace_id,
            "schema": TRACE_SCHEMA,
            "event_id": event_id,
            "ts": round(ts, 3),
            "event": {
                "kind": kind,
                "agent": agent,
                "action_type": action_type,
                "amount_usd": amount_usd,
                "hashes": {
                    "account": account_h,
                    "device": device_h,
                    "network": net_h,
                    "session": session_h,
                },
                "intent_token_count": len(token_hashes),
            },
            "baseline": {"allowed": bool(baseline_allowed), "violations": list(baseline_violations)},
            "cluster": {
                "cluster_id": primary,
                "linked_by": {cid: notes for cid, notes in candidate.items() if cid != primary} or {
                    primary: candidate.get(primary, ["new_cluster"])
                },
                "merged_clusters": merged_clusters,
                "prior_events_in_window": len(ev_rows),
                "prior_blocks": prior_blocks,
                "quarantined": quarantined,
                "step_up_active": step_up_active,
                "sessions_in_window": len(sessions),
                "accounts_in_window": len(accounts),
                "small_amounts_in_window": small_count,
                "window_amount_usd": round(window_sum, 2),
            },
            "score": {
                "prior_decayed": round(prior_decayed, 2),
                "new_weight": new_weight,
                "total": total,
                "block_threshold": cfg.block_threshold,
                "step_up_threshold": cfg.step_up_threshold,
                "half_life_seconds": cfg.half_life_seconds,
            },
            "weight_breakdown": [{"component": name, "weight": w} for name, w in components],
            "rule_hits": rule_hits,
            "evidence": [dict(e) for e in evidence],
            "decision": decision,
            "allowed": allowed,
            "reasons": reasons,
            "ledger": {"prev_hash": prev, "entry_hash": entry_hash},
        }
        conn.execute(
            "INSERT INTO traces (trace_id, event_id, created_at, doc) VALUES (?, ?, ?, ?)",
            (trace_id, event_id, ts, _canonical(trace_doc)),
        )

        return MemoryDecision(
            allowed=allowed,
            decision=decision,
            reasons=tuple(reasons),
            memory_score=total,
            block_threshold=cfg.block_threshold,
            step_up_threshold=cfg.step_up_threshold,
            cluster_id=primary,
            trace_id=trace_id,
            event_id=event_id,
            baseline_allowed=bool(baseline_allowed),
            baseline_violations=tuple(baseline_violations),
            evidence=evidence,
            matched_patterns=matched_patterns,
        )

    def _merge_cluster(self, primary: str, other: str) -> None:
        conn = self._conn
        a = conn.execute("SELECT * FROM clusters WHERE cluster_id = ?", (primary,)).fetchone()
        b = conn.execute("SELECT * FROM clusters WHERE cluster_id = ?", (other,)).fetchone()
        if b is None:
            return
        if a is None:
            conn.execute("UPDATE clusters SET cluster_id = ? WHERE cluster_id = ?", (primary, other))
            return
        conn.execute(
            "UPDATE clusters SET created_at = ?, last_seen = ?, block_count = ?, "
            "last_block_at = MAX(COALESCE(last_block_at, 0), COALESCE(?, 0)), "
            "quarantine_until = MAX(quarantine_until, ?), step_up_until = MAX(step_up_until, ?), "
            "confirmed = MAX(confirmed, ?) WHERE cluster_id = ?",
            (
                min(a["created_at"], b["created_at"]),
                max(a["last_seen"], b["last_seen"]),
                int(a["block_count"]) + int(b["block_count"]),
                b["last_block_at"],
                float(b["quarantine_until"]),
                float(b["step_up_until"]),
                int(b["confirmed"]),
                primary,
            ),
        )
        conn.execute("UPDATE anchors SET cluster_id = ? WHERE cluster_id = ?", (primary, other))
        conn.execute("UPDATE events SET cluster_id = ? WHERE cluster_id = ?", (primary, other))
        conn.execute("UPDATE patterns SET cluster_id = ? WHERE cluster_id = ?", (primary, other))
        conn.execute("DELETE FROM clusters WHERE cluster_id = ?", (other,))

    # -- read-side helpers ---------------------------------------------------

    def explain(self, trace_id: str) -> Dict[str, Any]:
        """Return the stored decision trace for one call."""
        row = self._conn.execute("SELECT doc FROM traces WHERE trace_id = ?", (trace_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown trace_id: {trace_id}")
        return json.loads(row["doc"])

    def verify_chain(self) -> bool:
        """Recompute the SHA-256 hash chain and check columns against it."""
        prev = GENESIS_HASH
        rows = self._conn.execute(
            "SELECT * FROM events ORDER BY id"
        ).fetchall()
        for row in rows:
            if row["prev_hash"] != prev:
                return False
            expected = hashlib.sha256(f"{prev}|{row['core_json']}".encode("utf-8")).hexdigest()
            if expected != row["entry_hash"]:
                return False
            try:
                core = json.loads(row["core_json"])
            except ValueError:
                return False
            # every column must still agree with the hashed core record
            if (round(float(row["ts"]), 3) != core.get("ts")
                    or row["kind"] != core.get("kind")
                    or row["agent"] != core.get("agent")
                    or row["action_type"] != core.get("action_type")
                    or row["account_h"] != core.get("account_h")
                    or row["device_h"] != core.get("device_h")
                    or row["net_h"] != core.get("net_h")
                    or row["session_h"] != core.get("session_h")
                    or row["amount_usd"] != core.get("amount_usd")
                    or bool(row["baseline_allowed"]) != bool(core.get("baseline_allowed"))
                    or json.loads(row["baseline_violations"]) != core.get("baseline_violations")
                    or row["decision"] != core.get("decision")
                    or round(float(row["memory_score"]), 2) != core.get("memory_score")
                    or round(float(row["weight"]), 4) != core.get("weight")
                    or json.loads(row["reasons"]) != core.get("reasons")):
                return False
            prev = row["entry_hash"]
        tip = self._conn.execute("SELECT tip FROM chain WHERE id = 1").fetchone()["tip"]
        return tip == prev

    def cluster_summary(self, cluster_id: str) -> Dict[str, Any]:
        row = self._conn.execute("SELECT * FROM clusters WHERE cluster_id = ?", (cluster_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown cluster_id: {cluster_id}")
        return dict(row)

    def stats(self) -> Dict[str, Any]:
        conn = self._conn
        return {
            "schema": SCHEMA_VERSION,
            "events": int(conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]),
            "clusters": int(conn.execute("SELECT COUNT(*) AS n FROM clusters").fetchone()["n"]),
            "confirmed_clusters": int(
                conn.execute("SELECT COUNT(*) AS n FROM clusters WHERE confirmed = 1").fetchone()["n"]),
            "blocked_events": int(
                conn.execute("SELECT COUNT(*) AS n FROM events WHERE decision IN ('block_memory','block_policy')").fetchone()["n"]),
            "memory_blocks": int(
                conn.execute("SELECT COUNT(*) AS n FROM events WHERE decision = 'block_memory'").fetchone()["n"]),
            "step_ups": int(
                conn.execute("SELECT COUNT(*) AS n FROM events WHERE decision = 'step_up'").fetchone()["n"]),
            "patterns": int(conn.execute("SELECT COUNT(*) AS n FROM patterns").fetchone()["n"]),
            "traces": int(conn.execute("SELECT COUNT(*) AS n FROM traces").fetchone()["n"]),
            "chain_valid": self.verify_chain(),
        }

    # -- context-layer helpers (used by meko_adapter; never change scoring) ---

    def get_event(self, event_id: int) -> Dict[str, Any]:
        """Return one stored event row (decoded) plus its intent-token digests."""
        row = self._conn.execute("SELECT * FROM events WHERE id = ?", (int(event_id),)).fetchone()
        if row is None:
            raise KeyError(f"unknown event_id: {event_id}")
        out: Dict[str, Any] = dict(row)
        out["baseline_allowed"] = bool(row["baseline_allowed"])
        out["baseline_violations"] = json.loads(row["baseline_violations"])
        out["reasons"] = json.loads(row["reasons"])
        out["intent_token_hashes"] = [
            r["shingle_h"] for r in self._conn.execute(
                "SELECT shingle_h FROM shingles WHERE event_id = ? ORDER BY shingle_h",
                (int(event_id),)).fetchall()
        ]
        return out

    def search_events(self, *, cluster_id: str = "", anchor_hash: str = "",
                      limit: int = 5) -> List[Dict[str, Any]]:
        """Hash-only lookup over stored events (cluster or any anchor digest)."""
        limit = max(1, min(int(limit), 50))
        if cluster_id:
            rows = self._conn.execute(
                "SELECT id, trace_id, ts, kind, agent, action_type, decision, memory_score, cluster_id "
                "FROM events WHERE cluster_id = ? ORDER BY id DESC LIMIT ?",
                (cluster_id, limit)).fetchall()
        elif anchor_hash:
            rows = self._conn.execute(
                "SELECT id, trace_id, ts, kind, agent, action_type, decision, memory_score, cluster_id "
                "FROM events WHERE account_h = ? OR device_h = ? OR net_h = ? OR session_h = ? "
                "ORDER BY id DESC LIMIT ?",
                (anchor_hash, anchor_hash, anchor_hash, anchor_hash, limit)).fetchall()
        else:
            rows = []
        return [dict(r) for r in rows]

    def list_patterns(self) -> List[Dict[str, Any]]:
        """All confirmed attack patterns stored in the local ledger."""
        rows = self._conn.execute(
            "SELECT signature, cluster_id, confirmed, created_at FROM patterns "
            "ORDER BY created_at, signature").fetchall()
        return [dict(r) for r in rows]

    def register_pattern(self, signature: str, cluster_id: str,
                         created_at: Optional[float] = None) -> bool:
        """Import a confirmed pattern (e.g. loaded from Meko) into the local ledger.

        Idempotent: an already known signature is left untouched.  Returns True
        only when a new pattern row was inserted.
        """
        if not signature or not cluster_id:
            return False
        cur = self._conn.execute(
            "INSERT OR IGNORE INTO patterns (signature, cluster_id, confirmed, created_at) "
            "VALUES (?, ?, 1, ?)",
            (str(signature), str(cluster_id), float(created_at if created_at is not None else time.time())))
        return int(cur.rowcount or 0) > 0

    def attach_context(self, trace_id: str, key: str, value: Any) -> bool:
        """Annotate a stored decision trace with context-layer evidence.

        Only the trace document is updated -- the hash-chained event ledger is
        untouched, so ``verify_chain()`` is unaffected.
        """
        row = self._conn.execute("SELECT doc FROM traces WHERE trace_id = ?", (trace_id,)).fetchone()
        if row is None:
            return False
        doc = json.loads(row["doc"])
        doc[str(key)] = value
        self._conn.execute("UPDATE traces SET doc = ? WHERE trace_id = ?", (_canonical(doc), trace_id))
        return True

    def raw_scan(self, needles: Iterable[str]) -> List[str]:
        """Return any of ``needles`` that appear verbatim in any stored value.

        Used by the tests to prove that no raw identifier or payload text was
        persisted.  Every table's text values are scanned (table/column names
        and the schema are not, so a column like ``memory_score`` cannot
        produce a false hit on the word "memo").
        """
        hits = set()
        conn = self._conn
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")]
        normed = [(n, re.compile(r"(?<![a-z0-9])" + re.escape(_norm_id(n)) + r"(?![a-z0-9])"))
                  for n in needles if n]
        for table in tables:
            for row in conn.execute(f'SELECT * FROM "{table}"').fetchall():
                for value in tuple(row):
                    if isinstance(value, str):
                        low = value.lower()
                        for original, pattern in normed:
                            if pattern.search(low):
                                hits.add(original)
        return sorted(hits)
