"""Tamper-evident SHA-256 hash-chain audit ledger and offline verifier.

Pure standard-library implementation (no third-party dependencies).

Ledger format (one canonical JSON object per line, append-only JSONL)::

    {
      "seq": 0,                          # zero-based, strictly +1 per entry
      "ts_utc": "2026-12-24T06:15:00.123456Z",
      "prev_hash": "<64 zeros>",          # genesis link for seq 0; else previous entry_hash
      "policy_version": "cheokdo-mcp-v2.4.0",
      "action_type": "payment",
      "action_sha256": "<sha256 of canonical payload>",
      "decision": "ALLOW" | "BLOCK",
      "reason_code": "ok" | "violation;...",
      "risk_score": 0.0..1.0,
      "latency_us": 17.42,
      "certificate_sha256": "<64 hex>" | null,
      "nonce": "<32 hex random>",
      "entry_hash": "<sha256 of canonical JSON of the entry without entry_hash>"
    }

Canonical JSON = ``json.dumps(..., sort_keys=True, separators=(",", ":"),
ensure_ascii=False, allow_nan=False)`` encoded as UTF-8.

Verification checks, per line:
  1. strict UTF-8 and strict JSON (NaN / Infinity rejected)
  2. exact field schema and value types (bool is not accepted as int/float)
  3. byte-for-byte canonical serialization (any whitespace/key-order edit fails)
  4. entry_hash == SHA-256(canonical entry without entry_hash)
  5. seq == previous seq + 1 (monotonic, no gaps, no duplicates)
  6. prev_hash == previous entry_hash (genesis == 64 zeros for seq 0)

Tail truncation or a full-chain rewrite cannot be detected from an unanchored
file alone (unkeyed SHA-256 has no secret).  Pass ``--head <hash>`` and/or
``--count <n>`` (or ``expected_head`` / ``expected_count``) from an externally
stored checkpoint to detect those attacks.

CLI::

    python3 scripts/verify_audit_ledger.py LEDGER.jsonl
    python3 scripts/verify_audit_ledger.py LEDGER.jsonl --head <hash> --count 12
    python3 scripts/verify_audit_ledger.py LEDGER.jsonl --json

Exit codes: 0 = valid ledger, 2 = tampered / invalid / unreadable ledger.

Limitations are documented in ``SECURITY_LIMITS.md``.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import re
import secrets
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

try:  # POSIX advisory locking; optional on non-POSIX platforms
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

GENESIS_HASH = "0" * 64
DEFAULT_POLICY_VERSION = "cheokdo-mcp-v2.4.0"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DECISIONS = ("ALLOW", "BLOCK")
REQUIRED_FIELDS = (
    "seq", "ts_utc", "prev_hash", "policy_version", "action_type",
    "action_sha256", "decision", "reason_code", "risk_score", "latency_us",
    "certificate_sha256", "nonce", "entry_hash",
)
OPTIONAL_FIELDS = ()


class LedgerError(Exception):
    """Base error for audit ledger operations."""


class LedgerCorruptError(LedgerError):
    """Raised when appending would extend a ledger whose tail is invalid."""


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant rejected: {token}")


def canonical_json(obj: Any) -> str:
    """Canonical JSON used for hashing and byte-exact serialization."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def payload_sha256(payload: Any) -> str:
    """SHA-256 of the canonical JSON of an action payload."""
    return sha256_hex(canonical_json(payload).encode("utf-8"))


def compute_entry_hash(entry_without_hash: Dict[str, Any]) -> str:
    body = {k: v for k, v in entry_without_hash.items() if k != "entry_hash"}
    return sha256_hex(canonical_json(body).encode("utf-8"))


def _is_number(value: Any) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(float(value)))


def _validate_schema(entry: Any) -> Optional[str]:
    if not isinstance(entry, dict):
        return "entry_not_object"
    missing = [f for f in REQUIRED_FIELDS if f not in entry]
    if missing:
        return "missing_fields:" + ",".join(missing)
    extra = sorted(set(entry) - set(REQUIRED_FIELDS) - set(OPTIONAL_FIELDS))
    if extra:
        return "unexpected_fields:" + ",".join(extra)

    if not isinstance(entry["seq"], int) or isinstance(entry["seq"], bool) or entry["seq"] < 0:
        return "invalid_seq"
    for field in ("ts_utc", "policy_version", "action_type", "reason_code", "nonce"):
        if not isinstance(entry[field], str) or not entry[field]:
            return f"invalid_{field}"
    for field in ("prev_hash", "action_sha256", "entry_hash"):
        if not isinstance(entry[field], str) or not HEX64_RE.fullmatch(entry[field]):
            return f"invalid_{field}"
    cert = entry["certificate_sha256"]
    if not (cert is None or (isinstance(cert, str) and HEX64_RE.fullmatch(cert))):
        return "invalid_certificate_sha256"
    if entry["decision"] not in DECISIONS:
        return "invalid_decision"
    if not _is_number(entry["risk_score"]) or not (0.0 <= float(entry["risk_score"]) <= 1.0):
        return "invalid_risk_score"
    if not _is_number(entry["latency_us"]) or float(entry["latency_us"]) < 0:
        return "invalid_latency_us"
    if not isinstance(entry["nonce"], str) or len(entry["nonce"]) < 8:
        return "invalid_nonce"
    return None


def _check_entry(raw_line: str, *, expected_seq: int,
                 previous_hash: str) -> Optional[str]:
    """Return an error code for one line, or None when valid."""
    try:
        parsed = json.loads(raw_line, parse_constant=_reject_constant)
    except (ValueError, json.JSONDecodeError) as exc:
        return f"invalid_json:{type(exc).__name__}"
    if parsed is None:
        return "invalid_json:null"
    schema_err = _validate_schema(parsed)
    if schema_err:
        return schema_err
    # Byte-for-byte canonical check catches whitespace / key-order / encoding edits
    # even when the semantic JSON and entry_hash would still match.
    if canonical_json(parsed) != raw_line:
        return "non_canonical_encoding"
    if parsed["entry_hash"] != compute_entry_hash(parsed):
        return "hash_mismatch"
    if parsed["seq"] != expected_seq:
        return f"sequence_error:expected={expected_seq},got={parsed['seq']}"
    if parsed["prev_hash"] != previous_hash:
        return "prev_hash_mismatch"
    return None


def verify_ledger(path: os.PathLike | str, *, expected_head: Optional[str] = None,
                  expected_count: Optional[int] = None) -> Dict[str, Any]:
    """Verify a hash-chain ledger file without trusting its contents.

    Returns a dict with: ok, count, broken_seq, broken_line, error, head_hash,
    anchored, expected_head, expected_count.
    """
    p = Path(path)
    result: Dict[str, Any] = {
        "ok": False,
        "count": 0,
        "broken_seq": None,
        "broken_line": None,
        "error": None,
        "head_hash": None,
        "anchored": expected_head is not None or expected_count is not None,
        "expected_head": expected_head,
        "expected_count": expected_count,
    }
    if expected_head is not None:
        if not isinstance(expected_head, str) or not HEX64_RE.fullmatch(expected_head.lower()):
            result["error"] = "invalid_expected_head"
            return result
        expected_head = expected_head.lower()
    if expected_count is not None:
        if (not isinstance(expected_count, int) or isinstance(expected_count, bool)
                or expected_count < 0):
            result["error"] = "invalid_expected_count"
            return result

    try:
        raw_bytes = p.read_bytes()
    except FileNotFoundError:
        result["error"] = "file_not_found"
        return result
    except OSError as exc:
        result["error"] = f"io_error:{type(exc).__name__}"
        return result

    if len(raw_bytes) == 0:
        result["error"] = "empty_ledger"
        return result
    if not raw_bytes.endswith(b"\n"):
        # A missing trailing newline means the last record was edited/truncated.
        result["error"] = "missing_trailing_newline"
        result["broken_line"] = raw_bytes.count(b"\n") + 1
        return result

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        result["error"] = "invalid_utf8"
        return result
    lines = text.split("\n")[:-1]
    if not lines:
        result["error"] = "empty_ledger"
        return result

    previous_hash = GENESIS_HASH
    head_hash: Optional[str] = None
    for index, raw_line in enumerate(lines):
        line_no = index + 1
        if raw_line == "":
            result.update(error="empty_line", broken_line=line_no, broken_seq=index)
            return result
        err = _check_entry(raw_line, expected_seq=index, previous_hash=previous_hash)
        if err:
            seq: Optional[int] = index
            try:
                maybe = json.loads(raw_line, parse_constant=_reject_constant)
                if isinstance(maybe, dict) and isinstance(maybe.get("seq"), int) and not isinstance(maybe.get("seq"), bool):
                    seq = maybe["seq"]
            except Exception:
                pass
            result.update(error=err, broken_line=line_no, broken_seq=seq)
            return result
        entry = json.loads(raw_line)
        previous_hash = entry["entry_hash"]
        head_hash = previous_hash

    count = len(lines)
    result["count"] = count
    result["head_hash"] = head_hash
    result["ok"] = True

    if expected_count is not None and count != expected_count:
        if count < expected_count:
            result.update(ok=False, error="tail_truncated",
                          broken_seq=count, broken_line=count + 1)
        else:
            result.update(ok=False, error="count_exceeds_anchor",
                          broken_seq=expected_count, broken_line=expected_count + 1)
        return result
    if expected_head is not None and head_hash != expected_head:
        result.update(ok=False, error="head_hash_mismatch",
                      broken_seq=count - 1, broken_line=count)
        return result
    return result


@contextlib.contextmanager
def _exclusive_file_lock(handle: Any) -> Iterator[None]:
    if fcntl is not None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    else:  # pragma: no cover
        yield


class AuditLedger:
    """Append-only JSONL hash-chain writer (thread-safe; POSIX file-locked)."""

    _path_locks: Dict[str, threading.Lock] = {}
    _path_locks_guard = threading.Lock()

    def __init__(self, path: os.PathLike | str, *,
                 policy_version: str = DEFAULT_POLICY_VERSION) -> None:
        self.path = Path(path)
        self.policy_version = policy_version
        key = str(self.path.resolve())
        with self._path_locks_guard:
            self._lock = self._path_locks.setdefault(key, threading.Lock())

    def _tail_state(self, handle: Any) -> tuple[int, str]:
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        if size == 0:
            return 0, GENESIS_HASH
        handle.seek(0)
        data = handle.read()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise LedgerCorruptError("ledger tail is not valid UTF-8") from exc
        if not text.endswith("\n"):
            raise LedgerCorruptError("ledger is missing trailing newline")
        last_line = text.split("\n")[-2]
        try:
            entry = json.loads(last_line, parse_constant=_reject_constant)
        except (ValueError, json.JSONDecodeError) as exc:
            raise LedgerCorruptError("ledger tail is not valid JSON") from exc
        err = _check_entry(last_line, expected_seq=entry.get("seq") if isinstance(entry, dict) else -1,
                           previous_hash=entry.get("prev_hash") if isinstance(entry, dict) else "")
        if err:
            raise LedgerCorruptError(f"ledger tail failed verification: {err}")
        return int(entry["seq"]) + 1, str(entry["entry_hash"])

    def append(self, *, action_type: str, payload: Any, decision: str,
               reason_code: str = "ok", risk_score: float = 0.0,
               latency_us: float = 0.0, certificate_sha256: Optional[str] = None,
               policy_version: Optional[str] = None, action_sha256: Optional[str] = None,
               ts_utc: Optional[str] = None, nonce: Optional[str] = None) -> Dict[str, Any]:
        if decision not in DECISIONS:
            raise ValueError("decision must be ALLOW or BLOCK")
        if not isinstance(latency_us, (int, float)) or isinstance(latency_us, bool) \
                or not math.isfinite(float(latency_us)) or latency_us < 0:
            raise ValueError("latency_us must be a finite non-negative number")
        if not isinstance(risk_score, (int, float)) or isinstance(risk_score, bool) \
                or not math.isfinite(float(risk_score)) or not (0.0 <= float(risk_score) <= 1.0):
            raise ValueError("risk_score must be within [0.0, 1.0]")
        if certificate_sha256 is not None and not HEX64_RE.fullmatch(certificate_sha256):
            raise ValueError("certificate_sha256 must be 64 lowercase hex characters")
        computed_action_sha = action_sha256 or payload_sha256(payload)
        if not HEX64_RE.fullmatch(computed_action_sha):
            raise ValueError("action_sha256 must be 64 lowercase hex characters")
        stamped = ts_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            with open(self.path, "a+b") as handle:
                with _exclusive_file_lock(handle):
                    seq, prev_hash = self._tail_state(handle)
                    body: Dict[str, Any] = {
                        "seq": seq,
                        "ts_utc": stamped,
                        "prev_hash": prev_hash,
                        "policy_version": policy_version or self.policy_version,
                        "action_type": action_type,
                        "action_sha256": computed_action_sha,
                        "decision": decision,
                        "reason_code": reason_code or "ok",
                        "risk_score": round(float(risk_score), 4),
                        "latency_us": round(float(latency_us), 3),
                        "certificate_sha256": certificate_sha256,
                        "nonce": nonce or secrets.token_hex(16),
                    }
                    body["entry_hash"] = compute_entry_hash(body)
                    line = canonical_json(body)
                    handle.seek(0, os.SEEK_END)
                    handle.write((line + "\n").encode("utf-8"))
                    handle.flush()
                    os.fsync(handle.fileno())
        return body

    def append_verification(self, action_type: str, payload: Any, certificate: Any) -> Dict[str, Any]:
        """Append a ``mcp_server.verify_action`` certificate (dataclass or dict)."""
        cert = certificate.to_dict() if hasattr(certificate, "to_dict") else dict(certificate)
        allowed = bool(cert.get("allowed"))
        violations = list(cert.get("violations") or [])
        decision = "ALLOW" if allowed else "BLOCK"
        reason = "ok" if allowed else ";".join(str(v) for v in violations) or "blocked"
        risk = 0.0 if allowed else min(1.0, round(len(violations) / 4.0, 4))
        return self.append(
            action_type=action_type,
            payload=payload,
            decision=decision,
            reason_code=reason,
            risk_score=risk,
            latency_us=float(cert.get("latency_us", 0.0)),
            certificate_sha256=cert.get("certificate_sha256"),
            policy_version=cert.get("policy_version") or self.policy_version,
        )

    def read_all(self) -> List[Dict[str, Any]]:
        report = verify_ledger(self.path)
        if not report["ok"]:
            raise LedgerCorruptError(f"ledger invalid at seq={report['broken_seq']}: {report['error']}")
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").split("\n")[:-1]]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Cheokdo SHA-256 hash-chain audit ledger.")
    parser.add_argument("ledger", help="path to the JSONL audit ledger")
    parser.add_argument("--head", default=None, help="externally stored expected head entry_hash (64 hex)")
    parser.add_argument("--count", type=int, default=None, help="externally stored expected entry count")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON result")
    args = parser.parse_args(argv)

    report = verify_ledger(args.ledger, expected_head=args.head, expected_count=args.count)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    elif report["ok"]:
        print(f"OK: {report['count']} entries, head={report['head_hash']}"
              + (" (anchored)" if report["anchored"] else " (unanchored)"))
    else:
        print(f"TAMPERED at seq={report['broken_seq']} line={report['broken_line']}: {report['error']}")
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
