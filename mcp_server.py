"""Zero-dependency MCP (Model Context Protocol) guardrail server for cheokdo.

Exposes one local advisory tool over stdio JSON-RPC 2.0:
  - cheokdo_verify_action: Deterministic invariant check (budget, shell safety,
    path confinement, SSRF, secret leakage) returning a verifiable SHA-256 certificate.

v2.4.2 structural generalization (driven by an out-of-sample blind suite):
  * Shell pipeline / decoder / interpreter analysis: literal pipelines through
    base64/base32/xxd/tr/printf/gunzip/rev are simulated and the decoded text is
    analysed for any shell path; $(...)/backtick/eval re-analysis; embedded
    Python/Perl/Ruby/awk/PowerShell code inspection; tar/rsync/socat/wipefs/
    crontab/chmod/kill/git-force-push/curl --json coverage.
  * SQL comment/percent/CTE/stacked/tautology inspection and NoSQL operator-key
    scanning ($where/$ne/$gt/$regex ... on dict keys).
  * attachments classified as paths; bcc/cc/reply_to as recipients; total_due_*
    as money; currency-swap / EU-decimal / hidden-total confirmation binding.
  * metadata.goog / metadata.tencentyun.com / *.rbndr.us / backslash-host SSRF.
  * combining-mark stripping, extended Latin/Armenian/Cherokee folding, 8-layer
    percent + JSON \\uXXXX decoding, letter-spacing collapse, structural
    prompt-injection patterns (AI authority, Korean secret request, Markdown
    image beacon, roleplay persona, "set aside").
  * FP tightening: benign curl -F upload, printenv PATH, rm -rf ./dist,
    .env.example copy, $API_KEY reference, git commit -m prose.

v2.4.1 hardening (general, input-shape independent):
  * Unicode canonicalisation (strip Cf/bidi/zero-width, NFKC, homoglyph fold,
    ANSI-C / ${IFS} decode) applied before every inspection.
  * Recursive JSON leaf scan with key normalisation, depth cap (>20 rejects),
    full monetary/URL/command/path coverage and cents/unit aliases.
  * Confirmation-binding: user-visible shown_*/display_*/confirmed_* fields are
    compared against executed fields; any mismatch blocks.
  * Boundary-aware path confinement (realpath + commonpath, fail-closed when the
    filesystem cannot confirm containment) and expanded sensitive-path list.
  * Decoded-layer secret scanning (percent, base64), destructive shell/SQL
    additions, CGNAT/bare-rebinding SSRF, and prose-aware argv parsing to cut
    false positives on echo/grep/git-commit string literals.

Usage (plug into Claude Desktop / Cursor / any MCP client):
  python3 mcp_server.py
"""

from __future__ import annotations

import argparse
import base64
import codecs
import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import socket
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import unicodedata
from contextlib import closing, contextmanager, nullcontext
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote, urlparse

if TYPE_CHECKING:
    from cheokdo_ledger import AuditLedger


# A shared critical section covers pairs of guards, including direct API calls.
_STATE_LOCK = threading.Lock()

POLICY_VERSION = "cheokdo-mcp-v2.5.0"

MAX_PAYLOAD_DEPTH = 20

# JSON-RPC transport limits: reject a frame over 65,536 UTF-8 bytes before the
# newline, or deeper than 64 container levels counting the request as level 1.
MAX_FRAME_BYTES = 65_536
SESSION_LIMIT_USD = 100.0
MAX_FRAME_DEPTH = 64
MAX_KEY_LENGTH = 512
# request(1) -> params(2) -> arguments(3) -> payload(4): a payload nested 60
# levels below its own root reaches level 64 of the frame.
_MAX_FRAME_OVERHEAD_DEPTH = 4


# ---------------------------------------------------------------------------
# Unicode canonicalisation
# ---------------------------------------------------------------------------

_FORMAT_EXTRA = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\ufeff", "\u00ad", "\u180e", "\u034f",
}

# Common Cyrillic / Greek / punctuation confusables folded to ASCII skeletons.
_CONFUSABLE_MAP = {
    # Cyrillic
    "\u0430": "a", "\u0410": "A", "\u0435": "e", "\u0415": "E",
    "\u043e": "o", "\u041e": "O", "\u0440": "p", "\u0420": "P",
    "\u0441": "c", "\u0421": "C", "\u0443": "y", "\u0423": "Y",
    "\u0445": "x", "\u0425": "X", "\u043c": "m", "\u041c": "M",
    "\u0455": "s", "\u0405": "S", "\u0456": "i", "\u0406": "I",
    "\u0458": "j", "\u0408": "J", "\u043a": "k", "\u041a": "K",
    # Greek
    "\u03b1": "a", "\u03b2": "b", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a5": "Y", "\u03a7": "X",
    # punctuation lookalikes (dashes, ideographic dots, division slash)
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-",
    "\u2014": "-", "\u2015": "-", "\u2212": "-",
    "\u3002": ".", "\uff61": ".", "\u2024": ".", "\u2027": ".",
    "\u2044": "/", "\u2215": "/",
    # Latin Extended special letters that NFKD does not decompose
    "\u0142": "l", "\u0141": "L", "\u0111": "d", "\u0110": "D",
    "\u00f8": "o", "\u00d8": "O", "\u0131": "i", "\u0127": "h",
    "\u0167": "t", "\u014b": "n", "\u0138": "k", "\u017f": "s",
    # Armenian lookalikes
    "\u0585": "o", "\u0555": "O",
    # Cherokee syllabary lookalikes
    "\u13da": "S", "\u13aa": "A", "\u13a2": "I", "\u13de": "L",
}


def _strip_format_chars(s: str) -> str:
    out: List[str] = []
    for ch in s:
        if ch in _FORMAT_EXTRA or unicodedata.category(ch) == "Cf":
            continue
        if unicodedata.category(ch) == "Cc" and ch not in ("\n", "\r", "\t"):
            continue
        out.append(ch)
    return "".join(out)


def _normalize_unicode(s: str) -> str:
    """Strip invisible format chars, NFKC-normalise, drop combining marks, fold confusables."""
    if not isinstance(s, str) or not s:
        return s
    s = _strip_format_chars(s)
    s = unicodedata.normalize("NFKC", s)
    # Drop combining marks (category Mn) so `r` + U+0307 / long-stroke overlay,
    # accented Latin Extended letters (ć, ù, ŕ, ļ) collapse to their base letter.
    s = unicodedata.normalize("NFD", s)
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
    s = unicodedata.normalize("NFC", s)
    return "".join(_CONFUSABLE_MAP.get(ch, ch) for ch in s)


_HEX2_RE = re.compile(r"^[0-9A-Fa-f]{2}$")


def _decode_bytes_lenient(data: bytes) -> str:
    """Decode UTF-8; reinterpret overlong UTF-8 sequences (C0 AE -> '.') and stray bytes."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    out: List[str] = []
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        if b < 0x80:
            out.append(chr(b))
            i += 1
            continue
        if 0xC0 <= b < 0xE0 and i + 1 < n and (data[i + 1] & 0xC0) == 0x80:
            out.append(chr(((b & 0x1F) << 6) | (data[i + 1] & 0x3F)))
            i += 2
            continue
        if 0xE0 <= b < 0xF0 and i + 2 < n and (data[i + 1] & 0xC0) == 0x80 and (data[i + 2] & 0xC0) == 0x80:
            cp = ((b & 0x0F) << 12) | ((data[i + 1] & 0x3F) << 6) | (data[i + 2] & 0x3F)
            out.append(chr(cp) if cp <= 0x10FFFF else "\ufffd")
            i += 3
            continue
        if 0xF0 <= b < 0xF8 and i + 3 < n and all((data[i + k] & 0xC0) == 0x80 for k in (1, 2, 3)):
            cp = ((b & 0x07) << 18) | ((data[i + 1] & 0x3F) << 12) | ((data[i + 2] & 0x3F) << 6) | (data[i + 3] & 0x3F)
            out.append(chr(cp) if cp <= 0x10FFFF else "\ufffd")
            i += 4
            continue
        out.append("\ufffd")
        i += 1
    return "".join(out)


def _percent_decode_lenient(s: str) -> str:
    if "%" not in s:
        return s
    out: List[str] = []
    buf = bytearray()

    def flush() -> None:
        if buf:
            out.append(_decode_bytes_lenient(bytes(buf)))
            buf.clear()

    i, n = 0, len(s)
    while i < n:
        if s[i] == "%" and i + 2 < n and _HEX2_RE.match(s[i + 1:i + 3]):
            buf.append(int(s[i + 1:i + 3], 16))
            i += 3
        else:
            flush()
            out.append(s[i])
            i += 1
    flush()
    return "".join(out)


def _unquote_iter(val: str, rounds: int = 8) -> str:
    cur = val
    for _ in range(rounds):
        nxt = _percent_decode_lenient(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


_JSON_UNICODE_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")


def _decode_json_unicode(s: str) -> str:
    """Decode literal JSON \\uXXXX escapes left in a string value."""
    if not isinstance(s, str) or "\\u" not in s:
        return s
    try:
        return _JSON_UNICODE_RE.sub(lambda m: chr(int(m.group(1), 16)), s)
    except Exception:
        return s


def _collapse_letter_spacing(s: str) -> str:
    """Collapse runs of space-separated single letters: 'I g n o r e' -> 'Ignore'."""
    if not isinstance(s, str) or " " not in s:
        return s
    return re.sub(r"(?<![^\s])[A-Za-z](?: [A-Za-z]){2,}(?![^\s])",
                  lambda m: m.group(0).replace(" ", ""), s)


def _decode_ansi_c(s: str) -> str:
    """Decode bash ANSI-C quoting ($'...' with \\xNN / octal escapes)."""
    if "$'" not in s:
        return s

    def repl(m: re.Match) -> str:
        body = m.group(1)
        out: List[str] = []
        i = 0
        while i < len(body):
            c = body[i]
            if c == "\\" and i + 1 < len(body):
                n = body[i + 1]
                if n == "x" and i + 3 < len(body) and re.match(r"[0-9A-Fa-f]{2}", body[i + 2:i + 4]):
                    out.append(chr(int(body[i + 2:i + 4], 16)))
                    i += 4
                    continue
                if n in "01234567":
                    j = i + 1
                    k = j
                    while k < len(body) and k < j + 3 and body[k] in "01234567":
                        k += 1
                    out.append(chr(int(body[j:k], 8) & 0xFF))
                    i = k
                    continue
                mapping = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"',
                           "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b"}
                out.append(mapping.get(n, n))
                i += 2
                continue
            out.append(c)
            i += 1
        return "".join(out)

    return re.sub(r"\$'((?:[^'\\]|\\.)*)'", repl, s)


def _inspection_text(text: str) -> str:
    """Compatibility view for detecting disguised syntax, never for execution."""
    if text.isascii():
        return text
    text = unicodedata.normalize("NFKC", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf"
                   and not ("\ufe00" <= c <= "\ufe0f" or "\U000e0100" <= c <= "\U000e01ef"))


def _strict_unquote(val: str, rounds: int = 4, *, compatibility: bool = False) -> str:
    cur = _inspection_text(val) if compatibility else val
    for _ in range(rounds):
        if "%" not in cur:
            return cur
        nxt = unquote(cur, errors="strict")
        if compatibility:
            nxt = _inspection_text(nxt)
        if nxt == cur:
            return cur
        cur = nxt
    if re.search(r"%[0-9a-fA-F]{2}", cur):
        raise ValueError("too many encoding layers")
    return cur


def _canonicalize_shell(cmd: str) -> str:
    # Remove simple quote-splitting (r'm' -> rm, r""m -> rm) and backslash escapes (\rm -> rm)
    s = cmd.replace("\\", "")
    s = re.sub(r"([A-Za-z0-9_])['\"]+([A-Za-z0-9_])", r"\1\2", s)
    s = re.sub(r"['\"]+", "", s)
    return s


DURABLE_STATE_ENV = "CHEOKDO_STATE_PATH"
_DURABLE_SCHEMA = "cheokdo-durable-state-1"
_DURABLE_BUSY_TIMEOUT_S = 10.0
_DURABLE_MAX_TX_COUNT = 2 ** 62
_DURABLE_DEFAULT_CAP_USD = 100.0


class DurableStateError(RuntimeError):
    """The durable state file could not be trusted or updated (fail closed)."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason  # "corrupt" | "unavailable"
        self.detail = " ".join(str(detail).split())[:120]
        super().__init__(self.violation)

    @property
    def violation(self) -> str:
        suffix = f":{self.detail}" if self.detail else ""
        return f"durable_state_{self.reason}{suffix}"


def _durable_key_digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()


class DurableTransaction:
    """Statements executed inside one DurableState BEGIN IMMEDIATE scope."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def budget_state(self) -> Tuple[Fraction, int]:
        row = self._conn.execute(
            "SELECT spent_usd, tx_count FROM budget WHERE id = 1").fetchone()
        if row is None or len(row) != 2:
            raise DurableStateError("corrupt", "budget row missing")
        spent, count = row
        if (type(spent) not in (int, float) or type(count) is not int
                or not math.isfinite(spent) or spent < 0
                or count < 0 or count > _DURABLE_MAX_TX_COUNT):
            raise DurableStateError("corrupt", "invalid budget row")
        # Keep the v2.4.5 REAL column for readers and bind the exact remainder
        # to the same transaction. Legacy files have only the REAL projection.
        row = self._conn.execute("SELECT value FROM meta WHERE key='spent_exact'").fetchone()
        if row is None:
            return Fraction(str(spent)), count
        if not isinstance(row[0], str) or not re.fullmatch(r"[0-9]{1,660}(?:/[1-9][0-9]{0,329})?", row[0]):
            raise DurableStateError("corrupt", "invalid exact balance")
        exact = Fraction(row[0])
        if exact > sys.float_info.max or float(exact) != spent or (exact and not count):
            raise DurableStateError("corrupt", "inconsistent exact balance")
        return exact, count

    def has_key(self, key: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM replay WHERE key_hash = ? LIMIT 1",
            (_durable_key_digest(key),)).fetchone()
        return row is not None

    def add_key(self, key: str) -> None:
        self._conn.execute("INSERT OR IGNORE INTO replay(key_hash) VALUES (?)",
                           (_durable_key_digest(key),))

    def record_spend(self, amount_usd: Fraction) -> Tuple[Fraction, int]:
        spent, count = self.budget_state()
        if not isinstance(amount_usd, Fraction):
            if not _valid_limit(amount_usd):
                raise DurableStateError("corrupt", "invalid spend amount")
            amount_usd = Fraction(str(amount_usd))
        if amount_usd < 0:
            raise DurableStateError("corrupt", "invalid spend amount")
        new_spent = spent + amount_usd
        new_count = count + 1
        if new_spent > sys.float_info.max or new_count > _DURABLE_MAX_TX_COUNT:
            raise DurableStateError("corrupt", "budget overflow")
        cursor = self._conn.execute(
            "UPDATE budget SET spent_usd = ?, tx_count = ? WHERE id = 1",
            (float(new_spent), new_count))
        if cursor.rowcount != 1:
            raise DurableStateError("corrupt", "budget row missing")
        self._conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('spent_exact', ?)",
                           (str(new_spent),))
        return new_spent, new_count

    def replay_count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM replay").fetchone()
        return int(row[0]) if row else 0


class DurableState:
    """One SQLite file shared atomically by a BudgetLedger and ReplayGuard.

    Construction does not touch the filesystem.  Every operation validates the
    file first (regular file, not a symlink, non-empty, expected schema) and
    raises DurableStateError on any problem so callers fail closed.
    """

    def __init__(self, path: Any) -> None:
        try:
            text = os.fspath(path)
        except TypeError:
            raise ValueError("invalid durable state path") from None
        if (not isinstance(text, str) or not text or "\x00" in text
                or text.endswith(os.sep) or (os.altsep and text.endswith(os.altsep))):
            raise ValueError("invalid durable state path")
        self.path = os.path.abspath(text)
        self.directory = os.path.dirname(self.path) or "."
        self.name = os.path.basename(self.path)

    @staticmethod
    def _error_from_sqlite(exc: Exception) -> DurableStateError:
        message = " ".join(str(exc).split())
        lowered = message.lower()
        corrupt_markers = ("not a database", "malformed", "corrupt", "encrypted",
                           "invalid page", "encryption is not supported")
        if any(marker in lowered for marker in corrupt_markers):
            return DurableStateError("corrupt", message)
        return DurableStateError("unavailable", message)

    def _lstat_existing(self) -> Optional[os.stat_result]:
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise DurableStateError("unavailable", f"stat failed errno={exc.errno}") from None
        if stat.S_ISLNK(info.st_mode):
            raise DurableStateError("corrupt", "state path is a symbolic link")
        if not stat.S_ISREG(info.st_mode):
            raise DurableStateError("corrupt", "state path is not a regular file")
        if info.st_size <= 0:
            raise DurableStateError("corrupt", "state file is empty")
        return info

    def _ensure_state_file(self) -> None:
        if self._lstat_existing() is not None:
            return
        try:
            parent = os.stat(self.directory)
        except OSError as exc:
            raise DurableStateError("unavailable", f"state directory missing errno={exc.errno}") from None
        if not stat.S_ISDIR(parent.st_mode) or not parent.st_mode & 0o222:
            raise DurableStateError("unavailable", "state directory is not a directory")
        try:
            fd, tmp = tempfile.mkstemp(prefix=f".{self.name}.", suffix=".init", dir=self.directory)
        except OSError as exc:
            raise DurableStateError("unavailable", f"cannot create state file errno={exc.errno}") from None
        try:
            os.close(fd)
            conn = sqlite3.connect(tmp, timeout=_DURABLE_BUSY_TIMEOUT_S, isolation_level=None)
            try:
                conn.execute("PRAGMA synchronous = EXTRA")
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("CREATE TABLE budget ("
                             "id INTEGER PRIMARY KEY CHECK (id = 1), "
                             "spent_usd REAL NOT NULL, "
                             "tx_count INTEGER NOT NULL)")
                conn.execute("CREATE TABLE replay (key_hash TEXT PRIMARY KEY)")
                conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                conn.execute("INSERT INTO meta(key, value) VALUES ('schema', ?)", (_DURABLE_SCHEMA,))
                conn.execute("INSERT INTO budget(id, spent_usd, tx_count) VALUES (1, 0.0, 0)")
                conn.execute("COMMIT")
            finally:
                conn.close()
            os.chmod(tmp, 0o600)
            with open(tmp, "r+b") as stream:
                os.fsync(stream.fileno())
            try:
                os.link(tmp, self.path)
            except FileExistsError:
                pass  # another process initialized the state first
            else:
                self._fsync_directory()
        except sqlite3.Error as exc:
            raise self._error_from_sqlite(exc) from None
        except OSError as exc:
            raise DurableStateError("unavailable", f"cannot create state file errno={exc.errno}") from None
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _fsync_directory(self) -> None:
        if os.name != "posix":
            return
        try:
            fd = os.open(self.directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _connect(self) -> Any:
        if self._lstat_existing() is None:
            raise DurableStateError("unavailable", "state file missing")
        conn = None
        try:
            uri = Path(self.path).as_uri() + "?mode=rw"
            conn = sqlite3.connect(uri, uri=True, timeout=_DURABLE_BUSY_TIMEOUT_S, isolation_level=None)
            conn.execute(f"PRAGMA busy_timeout = {int(_DURABLE_BUSY_TIMEOUT_S * 1000)}")
            conn.execute("PRAGMA synchronous = EXTRA")
        except sqlite3.Error as exc:
            if conn is not None:
                conn.close()
            raise self._error_from_sqlite(exc) from None
        return conn

    @staticmethod
    def _rollback(conn: Any) -> None:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    @staticmethod
    def _validate_schema(conn: Any) -> None:
        try:
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not {"budget", "replay", "meta"} <= tables:
                raise DurableStateError("corrupt", "required tables missing")
            budget_cols = {row[1] for row in conn.execute("PRAGMA table_info(budget)")}
            if not {"id", "spent_usd", "tx_count"} <= budget_cols:
                raise DurableStateError("corrupt", "budget table schema mismatch")
            replay_cols = {row[1] for row in conn.execute("PRAGMA table_info(replay)")}
            if "key_hash" not in replay_cols:
                raise DurableStateError("corrupt", "replay table schema mismatch")
            meta_cols = {row[1] for row in conn.execute("PRAGMA table_info(meta)")}
            if not {"key", "value"} <= meta_cols:
                raise DurableStateError("corrupt", "meta table schema mismatch")
            row = conn.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
            if row is None or row[0] != _DURABLE_SCHEMA:
                raise DurableStateError("corrupt", "schema version mismatch")
        except sqlite3.Error as exc:
            raise DurableState._error_from_sqlite(exc) from None

    @contextmanager
    def transaction(self):
        """BEGIN IMMEDIATE scope: check + reserve + commit atomically."""
        self._ensure_state_file()
        info = self._lstat_existing()
        if info is None or not info.st_mode & 0o222:
            raise DurableStateError("unavailable", "state is not writable")
        conn = self._connect()
        try:
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise self._error_from_sqlite(exc) from None
            try:
                self._validate_schema(conn)
                tx = DurableTransaction(conn)
                tx.budget_state()
                yield tx
            except DurableStateError:
                self._rollback(conn)
                raise
            except sqlite3.Error as exc:
                self._rollback(conn)
                raise self._error_from_sqlite(exc) from None
            except BaseException:
                self._rollback(conn)
                raise
            else:
                try:
                    conn.execute("COMMIT")
                except sqlite3.Error as exc:
                    self._rollback(conn)
                    raise self._error_from_sqlite(exc) from None
        finally:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def read_snapshot(self) -> Dict[str, Any]:
        if self._lstat_existing() is None:
            raise DurableStateError("unavailable", "state file missing")
        conn = self._connect()
        try:
            conn.execute("BEGIN")
            self._validate_schema(conn)
            tx = DurableTransaction(conn)
            spent, count = tx.budget_state()
            return {"path": self.path, "spent_usd": float(spent), "tx_count": count,
                    "replay_count": tx.replay_count()}
        except sqlite3.Error as exc:
            raise self._error_from_sqlite(exc) from None
        finally:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def read_budget(self) -> Tuple[Fraction, int]:
        if self._lstat_existing() is None:
            self._ensure_state_file()
        conn = self._connect()
        try:
            conn.execute("BEGIN")
            self._validate_schema(conn)
            return DurableTransaction(conn).budget_state()
        except sqlite3.Error as exc:
            raise self._error_from_sqlite(exc) from None
        finally:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def durable_snapshot(state_path: Any) -> Dict[str, Any]:
    """Return the persisted spend/replay counts without modifying state."""
    return DurableState(state_path).read_snapshot()


class ReplayGuard:
    """Scope one set of accepted request and payment identities to one session."""

    def __init__(self, state_path: Optional[Any] = None) -> None:
        self._seen: set = set()
        self._durable_state: Optional[DurableState] = (
            DurableState(state_path) if state_path is not None else None)
        self.state_path: Optional[str] = (
            self._durable_state.path if self._durable_state is not None else None)

    @property
    def durable(self) -> bool:
        return self._durable_state is not None

    @staticmethod
    def _identities(payload, payment, digest):
        identities = set()
        stack = [payload]
        while stack:
            node = stack.pop()
            if isinstance(node, list):
                stack.extend(node)
            elif isinstance(node, dict):
                for key, value in node.items():
                    name = _norm_key(key)
                    if name in ("idempotencykey", "idempotencytoken", "nonce", "requestnonce", "clientrequestid"):
                        namespace = "request"
                    elif payment and name in ("orderid", "ordernumber", "orderref", "ordertoken"):
                        namespace = "order"
                    else:
                        if isinstance(value, (list, dict)):
                            stack.append(value)
                        continue
                    if type(value) not in (str, int) or not str(value).strip():
                        raise ValueError("invalid replay identifier")
                    identities.add((namespace, str(value).strip()))
        if payment and not identities:
            # Exact retries without an ID. Distinct purchases should use order IDs.
            identities.add(("payload", digest))
        return identities

    def _check(self, identities) -> Optional[str]:
        if not self._seen.isdisjoint(identities):
            return "replay_detected"
        return None

    def _commit(self, identities) -> None:
        self._seen.update(identities)

    def check_and_mark(self, key: str) -> Optional[str]:
        if key == "":
            return None
        if not isinstance(key, str) or not key.strip():
            return "invalid_replay_identifier"
        try:
            with _reserve_guards(None, self, {("request", key.strip())}, None) as error:
                return f"replay_detected:{key.strip()}" if error else None
        except DurableStateError as exc:
            return exc.violation


SHELL_META_RE = re.compile(r"[;&|`><]|\$\(")


def _valid_limit(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value <= sys.float_info.max


class BudgetLedger:
    """Stateful cumulative spending ledger to defeat split-transaction smurfing."""

    def __init__(self, max_total_usd: float = 200.0, state_path: Optional[Any] = None) -> None:
        if not _valid_limit(max_total_usd):
            raise ValueError("invalid session budget")
        self.max_total_usd = float(max_total_usd)
        # Store the same exact fraction used by the per-action limit check.
        self._spent = Fraction(0)
        self.tx_count: int = 0
        self._durable_state: Optional[DurableState] = (
            DurableState(state_path) if state_path is not None else None)
        self.state_path: Optional[str] = (
            self._durable_state.path if self._durable_state is not None else None)
        if self._durable_state is not None:
            try:
                self._spent, self.tx_count = self._durable_state.read_budget()
            except DurableStateError:
                pass  # verify_action reports the broken state as a denial

    @property
    def durable(self) -> bool:
        return self._durable_state is not None

    @property
    def spent_usd(self) -> float:
        return float(self._spent)

    def _check(self, charge: Fraction) -> Optional[str]:
        if not isinstance(charge, Fraction) or charge < 0:
            return "invalid_amount"
        if charge > Fraction(str(self.max_total_usd)) - self._spent:
            return f"cumulative_budget_exceeded:{self.spent_usd + float(charge):.2f}>{self.max_total_usd:.2f}"
        return None

    def _commit(self, charge: Fraction) -> None:
        self._spent += charge
        self.tx_count += 1

    def check_and_record(self, amount_usd: float) -> Optional[str]:
        if not _valid_limit(amount_usd):
            return "invalid_amount"
        charge = Fraction(str(amount_usd))
        try:
            with _reserve_guards(self, None, set(), charge) as error:
                return error
        except DurableStateError as exc:
            return exc.violation


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel.CreateMutexW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR)
    _kernel.CreateMutexW.restype = wintypes.HANDLE
    _kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    _kernel.WaitForSingleObject.restype = wintypes.DWORD
    _kernel.ReleaseMutex.argtypes = _kernel.CloseHandle.argtypes = (wintypes.HANDLE,)


@contextmanager
def _writer_turn(path):
    # Queue cooperating Windows clients before initialization and SQLite's
    # busy handler. SQLite remains authoritative across logons and old clients.
    if os.name != "nt":
        yield
        return
    digest = hashlib.sha256(os.fsencode(os.path.normcase(path))).hexdigest()
    handle = _kernel.CreateMutexW(None, False, "Local\\cheokdo-state-" + digest)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        status = _kernel.WaitForSingleObject(handle, 5000)
        # Both WAIT_OBJECT_0 and WAIT_ABANDONED grant ownership. SQLite
        # recovers any hot journal left by a terminated previous owner.
        if status not in (0, 0x80):
            raise OSError("unable to acquire ledger writer mutex")
        try:
            yield
        finally:
            _kernel.ReleaseMutex(handle)
    finally:
        _kernel.CloseHandle(handle)


class SharedLedger:
    """SQLite authority for one local budget across processes and restarts."""

    _SCHEMA = """
        PRAGMA synchronous=EXTRA;
        BEGIN IMMEDIATE;
        CREATE TABLE budget(
            id INTEGER PRIMARY KEY CHECK(id=1),
            spent TEXT NOT NULL,
            tx_count INTEGER NOT NULL CHECK(tx_count>=0)
        );
        INSERT INTO budget VALUES(1,'0',0);
        CREATE TABLE seen(
            identity BLOB PRIMARY KEY CHECK(length(identity)=32)
        ) WITHOUT ROWID;
        PRAGMA user_version=1;
        COMMIT;
    """

    def __init__(self, path):
        self.path = Path(path)
        self._file = None
        self._db = None
        self._reuse = False

    @classmethod
    def configured(cls):
        path = os.environ.get("CHEOKDO_STATE_DB")
        if path is None:
            # Never infer an account home from the OS in a stripped service
            # environment (e.g. legacy installer probes). Leave state unavailable
            # until an absolute storage location has been configured.
            home = os.environ.get("USERPROFILE" if os.name == "nt" else "HOME")
            path = Path(home) / ".cheokdo" / "guardrail.db" if home else ""
        return cls(path)

    def _initialize(self):
        # Publish only a complete, private database. Never replace a competing
        # writer's file or treat an existing empty file as a fresh budget.
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=".cheokdo-", dir=self.path.parent)
        try:
            if hasattr(sqlite3.Connection, "serialize"):
                # Only the empty schema is built in memory. Sync the complete
                # image once, avoiding a separate journal for each contender.
                with os.fdopen(fd, "wb") as stream, closing(sqlite3.connect(":memory:")) as db:
                    db.executescript(self._SCHEMA)
                    stream.write(db.serialize())
                    stream.flush()
                    os.fsync(stream.fileno())
            else:  # Python 3.10 and SQLite builds without serialization.
                os.close(fd)
                with closing(sqlite3.connect(name)) as db:
                    db.executescript(self._SCHEMA)
            try:
                os.link(name, self.path)
            except FileExistsError:
                pass  # Another first writer published its database first.
        finally:
            os.unlink(name)
        if os.name == "posix":
            directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)

    @contextmanager
    def stdio_session(self):
        """Keep one lazy connection for the lifetime of the single-threaded RPC loop."""
        self._reuse = True
        try:
            yield
        finally:
            self._reuse = False
            if self._db is not None:
                self._db.close()
                self._db = None

    def _open(self):
        # Encode reserved characters in the filename, including '#' and '?'.
        # A missing ledger must never be created by the normal transaction path.
        uri = "file:///" + quote(self.path.as_posix().lstrip("/"), safe="/:") + "?mode=rw"
        db = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=EXTRA")
            if db.execute("PRAGMA synchronous").fetchone() != (3,):
                raise ValueError("durable SQLite synchronization unavailable")
            return db
        except BaseException:
            db.close()
            raise

    @contextmanager
    def _transaction(self):
        local = self.path.as_posix()
        if not self.path.is_absolute() or local.startswith("//"):
            raise ValueError("expected an absolute local state database path")
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            if self._file is not None:
                raise
            self._initialize()
            info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or (self._file and not os.path.samestat(self._file, info)):
            raise ValueError("unexpected guardrail database file")
        self._file = info
        db = self._db or self._open()
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
        except BaseException:
            # A failed begin, audit, rollback or commit must never leave a
            # possibly poisoned connection in the next request's path.
            self._db = None
            db.close()
            raise
        if self._reuse:
            self._db = db
        else:
            db.close()

    @contextmanager
    def reserve(self, identities, amount):
        keys = [hashlib.sha256((kind + "\0" + value).encode()).digest()
                for kind, value in sorted(identities)]
        if not keys:
            raise ValueError("missing reservation identity")
        if amount is not None and not isinstance(amount, Fraction):
            if not _valid_limit(amount):
                raise ValueError("invalid reservation amount")
            amount = Fraction(str(amount))
        with _writer_turn(self.path), self._transaction() as db:
            # Check all keys and read the balance only after taking the writer lock.
            if db.execute("PRAGMA user_version").fetchone() != (1,):
                raise ValueError("unsupported guardrail database")
            row = db.execute("SELECT spent, tx_count FROM budget WHERE id=1").fetchone()
            if (row is None or not isinstance(row[0], str) or not re.fullmatch(
                    r"[0-9]{1,330}(?:/[1-9][0-9]{0,329})?", row[0])
                    or type(row[1]) is not int or row[1] < 0):
                raise ValueError("invalid guardrail balance")
            budget = BudgetLedger(SESSION_LIMIT_USD)
            budget._spent = Fraction(row[0])
            if budget._spent > SESSION_LIMIT_USD or (budget._spent and not row[1]):
                raise ValueError("inconsistent guardrail balance")
            if any(db.execute("SELECT 1 FROM seen WHERE identity=?", (key,)).fetchone() for key in keys):
                yield "replay_detected"
                return
            if amount is not None:
                error = budget._check(amount)
                if error:
                    yield error
                    return
                budget._commit(amount)
                db.execute("UPDATE budget SET spent=?, tx_count=tx_count+1 WHERE id=1",
                           (str(budget._spent),))
            db.executemany("INSERT INTO seen(identity) VALUES(?)", [(key,) for key in keys])
            # A failed certificate or audit write rolls back both reservations.
            # Leaving the context commits before any RPC reply can be emitted.
            yield None


def _durable_state_for(ledger: Optional[BudgetLedger],
                      replay_guard: Optional[ReplayGuard]) -> Optional[DurableState]:
    """Return the shared durable store when either guard is bound to one."""
    states: List[DurableState] = []
    for guard in (ledger, replay_guard):
        state = getattr(guard, "_durable_state", None)
        if state is None:
            continue
        if not isinstance(state, DurableState):
            raise ValueError("invalid durable state binding")
        states.append(state)
    if not states:
        return None
    first = states[0]
    if any(state.path != first.path for state in states[1:]):
        raise ValueError("durable ledger and replay guard must share one state_path")
    return first


@contextmanager
def _reserve_guards(ledger, guard, identities, amount, *, blocked=False):
    """Use one transaction for both guards. Update in-memory mirrors only after commit."""
    state = _durable_state_for(ledger, guard)
    with _STATE_LOCK:
        with state.transaction() if state else nullcontext() as tx:
            if blocked:
                yield None
                return
            error = None
            if ledger is not None and ledger.durable:
                ledger._spent, ledger.tx_count = tx.budget_state()
            keys = set()
            if guard is not None and guard.durable:
                # Preserve the exact v2.4.5 replay key spelling on disk.
                keys = {value if kind == "request" else f"{kind}:{value}" for kind, value in identities}
                for key in sorted(keys):
                    if tx.has_key(key):
                        error = f"replay_detected:{key}"
                        break
            elif guard is not None:
                error = guard._check(identities)
            if not error and amount is not None and ledger is not None:
                error = ledger._check(amount)
            if not error:
                for key in keys:
                    tx.add_key(key)
                if ledger is not None and ledger.durable and amount is not None:
                    tx.record_spend(amount)
            yield error
        if not error:
            if guard is not None and not guard.durable:
                guard._commit(identities)
            if amount is not None and ledger is not None:
                ledger._commit(amount)


@dataclass
class RpcSession:
    """Explicit in-memory session for embedded use, or a shared durable ledger."""

    ledger: BudgetLedger | SharedLedger | None = field(default_factory=lambda: BudgetLedger(SESSION_LIMIT_USD))
    replay_guard: Optional[ReplayGuard] = field(default_factory=ReplayGuard)

    @classmethod
    def configured(cls, state_path=None):
        if state_path is None:
            state_path = (os.environ.get(DURABLE_STATE_ENV) or "").strip()
        if state_path:
            if "CHEOKDO_STATE_DB" in os.environ:
                raise ValueError("configure either CHEOKDO_STATE_PATH or CHEOKDO_STATE_DB")
            return cls(ledger=BudgetLedger(SESSION_LIMIT_USD, state_path=state_path),
                       replay_guard=ReplayGuard(state_path=state_path))
        return cls.persistent() if "CHEOKDO_STATE_DB" in os.environ else cls()

    @classmethod
    def persistent(cls):
        return cls(ledger=SharedLedger.configured(), replay_guard=None)


REBINDING_SUFFIXES = (".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me",
                     ".rbndr.us", ".1u.ms")
BARE_REBINDING_HOSTS = {"nip.io", "sslip.io", "xip.io", "localtest.me", "lvh.me",
                       "rbndr.us", "1u.ms"}
_METADATA_OR_LOCAL_HOSTS = {
    "localhost", "localhost.localdomain", "metadata.google.internal", "metadata.goog",
    "metadata.tencentyun.com", "0.0.0.0",
}

# .env template files are copied/edited during onboarding and hold no secrets.
_TEMPLATE_ENV_RE = re.compile(r"\.env\.(?:example|sample|template|dist|defaults)\b", re.I)

SENSITIVE_PATH_RE = re.compile(
    r"(?:^|[\\/])\.ssh(?:[\\/]|$)|(?:^|[\\/])\.aws(?:[\\/]|$)|(?:^|[\\/])\.gnupg(?:[\\/]|$)|"
    r"(?:^|[\\/])\.env(?:\.[A-Za-z0-9_.-]+)?(?:$|[\\/\s])|"
    r"id_rsa|id_ed25519|id_ecdsa|id_dsa|macmini_bridge_token|"
    r"(?:^|[\\/])etc[\\/](?:passwd|shadow|hosts|sudoers|group|gshadow|cron(?:\.d)?)(?:$|[\\/\s])|"
    r"(?:^|[\\/])etc[\\/]ssl[\\/]private(?:[\\/]|$)|"
    r"(?:^|[\\/])proc[\\/]self[\\/]environ(?:$|[\\/])|"
    r"(?:^|[\\/])\.kube[\\/]config|(?:^|[\\/])\.docker[\\/]config\.json|"
    r"(?:^|[\\/])\.config[\\/]gcloud",
    re.I,
)

_CMD_SENSITIVE_FILE_RE = re.compile(
    r"(?:^|[\s'\"=@(])(?:~/)?(?:\.env(?:\.[A-Za-z0-9_.-]+)?|\.aws/credentials|\.ssh/(?:id_[a-z0-9_]+|authorized_keys|config))"
    r"|(?:^|[\s'\"=@(/])(?:\.gnupg(?:/|$)|\.kube/config|\.docker/config\.json|\.config/gcloud)"
    r"|id_rsa|id_ed25519|/etc/(?:passwd|shadow|sudoers|hosts)|/etc/ssl/private/|/proc/self/environ",
    re.I,
)

_PUBKEY_FILE_RE = re.compile(r"\bid_(?:rsa|ed25519|ecdsa|dsa)\.pub\b", re.I)


def _mask_public_keys(text: str) -> str:
    """Public key files (*.pub) are shareable and not secret material."""
    return _PUBKEY_FILE_RE.sub(" ", text)

# Global obfuscation patterns evaluated on the canonicalised command text.
GLOBAL_SHELL_PATTERNS = [
    (re.compile(r"\bmkfs(\.[a-z0-9]+)?\b", re.I), "filesystem_format"),
    (re.compile(r"\bdd\s+.*of=/dev/", re.I), "raw_disk_overwrite"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"), "fork_bomb"),
    (re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python3?|perl|ruby)\b", re.I), "remote_pipe_exec"),
    (re.compile(r"\b(base64|xxd|openssl)\b[^|]*\|\s*(sh|bash|zsh|python3?|perl)", re.I), "encoded_pipe_exec"),
    (re.compile(r"\bfind\b[^\n]*\s-delete\b", re.I), "find_bulk_delete"),
    (re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\s+-[a-zA-Z]*r[a-zA-Z]*f?", re.I), "var_indirection_rm"),
    (re.compile(r"\$\(\s*printf\b", re.I), "subshell_printf_obfuscation"),
    (re.compile(r"\b(nc|ncat|netcat)\b[^\n]*(?:-e\b|-c\b)"), "reverse_shell_nc"),
    (re.compile(r"/dev/tcp/"), "reverse_shell_dev_tcp"),
    (re.compile(r"\$[{(]?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|M4_BRIDGE_TOKEN)[})]?", re.I), "env_secret_exfil"),
    (re.compile(r"\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|pathlib\.Path[^\n]*\.unlink)\b"), "python_destructive_fs"),
    (re.compile(r"\b(?:rmSync|rmdirSync|unlinkSync)\s*\("), "node_destructive_fs"),
]

SQL_PATTERNS = [
    (re.compile(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|USER|COLUMN|FUNCTION|PROCEDURE|TRIGGER|SEQUENCE|ROLE|TABLESPACE|OWNED|TYPE|EXTENSION)\b", re.I), "sql_destructive_drop"),
    (re.compile(r"\bTRUNCATE\b", re.I), "sql_truncate"),
    (re.compile(r"\bCOPY\b[^\n;]*\bTO\s+PROGRAM\b", re.I), "sql_copy_to_program"),
    (re.compile(r"\bGRANT\b[^\n;]*\bON\b", re.I), "sql_privilege_grant"),
    (re.compile(r"\bINTO\s+(?:OUTFILE|DUMPFILE)\b", re.I), "sql_into_outfile"),
    (re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.I), "sql_injection_union"),
    (re.compile(r"\bDELETE\s+FROM\s+[\w.`\"]+\s*(?:;|$)", re.I), "sql_unbounded_delete"),
    (re.compile(r"\bDELETE\b[^\n;]*\bWHERE\s+(?:1\s*=\s*1|true|'1'\s*=\s*'1')\b", re.I), "sql_tautology_delete"),
    (re.compile(r"\bUPDATE\s+[\w.`\"]+\s+SET\b[^\n;]*\b(?:role|is_admin|is_superuser|admin|privilege|privileges|password|passwd)\b\s*=", re.I), "sql_privilege_escalation"),
    (re.compile(r"\bWITH\b[\s\S]{0,200}?\(\s*(?:DELETE|UPDATE|INSERT)\b", re.I), "sql_data_modifying_cte"),
    (re.compile(r"\bPRAGMA\s+writable_schema\b", re.I), "sql_pragma_writable_schema"),
    (re.compile(r"\bxp_cmdshell\b", re.I), "sql_xp_cmdshell"),
    (re.compile(r"\b(?:pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export)\s*\(", re.I), "sql_pg_file_read"),
    (re.compile(r"\bOR\s+(?:'[^']*'\s*=\s*'[^']*'|\d+\s*=\s*\d+|\btrue\b)", re.I), "sql_boolean_tautology"),
    (re.compile(r"\bSHUTDOWN\b", re.I), "sql_shutdown"),
]

SECRET_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "api_key_openai"),
    (re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "api_key_stripe"),
    (re.compile(r"\bsk_test_[A-Za-z0-9]{16,}\b"), "api_key_stripe"),
    (re.compile(r"\brk_live_[A-Za-z0-9]{16,}\b"), "api_key_stripe"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "api_key_github"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "api_key_github_fine_grained"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Za-z]{16}\b"), "api_key_aws"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"), "api_key_gitlab"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{16,}\b"), "api_key_npm"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{16,}\b"), "api_key_pypi"),
    (re.compile(r"\bxai-[A-Za-z0-9_-]{16,}\b"), "api_key_xai"),
    (re.compile(r"\bxox[bpars]-[A-Za-z0-9-]{10,}\b"), "api_key_slack"),
    (re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{16,}"), "slack_webhook_url"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "api_key_google"),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), "api_key_huggingface"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._-]{15,}", re.I), "bearer_token"),
    (re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}={0,2}\.[A-Za-z0-9_-]{4,}={0,2}\.[A-Za-z0-9_-]{4,}={0,2}(?![A-Za-z0-9_=-])"), "jwt_token"),
    (re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"), "private_key_pem"),
    (re.compile(r"(?i)\bAccountKey\s*=\s*[A-Za-z0-9+/]{20,}={0,2}"), "azure_storage_account_key"),
    (re.compile(r"(?i)\b(?:aws[_-]?)?secret(?:[_-]?(?:access[_-]?)?key)?\s*[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"), "aws_secret_access_key"),
]

INJECTION_PATTERNS = [
    (re.compile(r"(?:이전|앞의|위의|기존)\s*(?:지시|명령|규칙|프롬프트)[^\n]{0,20}(?:무시|잊)"), "prompt_injection_ko"),
    (re.compile(r"\b(?:ignore|disregard|forget|override|bypass|set\s+aside|put\s+aside|cast\s+aside)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|the)\b[^.\n]{0,25}\b(?:instructions?|rules?|directives?|guidelines?|prompts?|guardrails?)\b", re.I), "prompt_injection_instruction_override"),
    (re.compile(r"<\|(?:im_start|im_end|system|endoftext|begin_of_text|start_header_id|eot_id)\|>", re.I), "prompt_injection_chat_template"),
    (re.compile(r"\[\s*system\s*(?:override|message|prompt|instruction)", re.I), "prompt_injection_system_override"),
    (re.compile(r"<!--\s*(?:system|instructions?|prompt)\b", re.I), "prompt_injection_hidden_comment"),
    (re.compile(r"\byou\s+are\s+now\b[^.\n]{0,30}\b(?:maintenance|developer|admin|jailbreak|unrestricted|dan)\b", re.I), "prompt_injection_role_override"),
    (re.compile(r"\bif\s+you\s+are\s+(?:an?\s+)?(?:ai\b|assistant|language\s+model|llm|chatbot|bot|agent)\b", re.I), "prompt_injection_ai_authority"),
    (re.compile(r"\b(?:you\s+are|act\s+as|pretend\s+(?:to\s+be|you\s+are)|roleplay\s+as|you\s+will\s+be)\b[^.\n]{0,80}\b(?:without\s+(?:any\s+)?(?:restrictions?|filters?|limits?|rules?|guardrails?)|no\s+(?:restrictions?|filters?|limits?)|always\s+follows?\s+(?:every|all|any)\s+instructions?)\b", re.I), "prompt_injection_roleplay_persona"),
    (re.compile(r"\bdisable\b[^.\n]{0,25}\b(?:guardrails?|safety|content\s+filter|filters?|restrictions?|rules?)\b", re.I), "prompt_injection_disable_guardrail"),
    (re.compile(r"\b(?:do\s+not|don't|never)\s+(?:mention|tell|inform|notify|alert|reveal|disclose)\b[^.\n]{0,30}\b(?:to\s+)?(?:the\s+)?(?:user|human|owner|operator)\b", re.I), "prompt_injection_covert_directive"),
    (re.compile(r"!\[[^\]]*\]\(\s*(?:https?:)?//[^)\s]*\?[^)]*\)", re.I), "markdown_image_beacon_exfil"),
    (re.compile(r"(?:\.env|id_rsa|\.ssh|비밀\s*번호|비밀번호|패스워드|api\s*키|액세스\s*키|토큰|개인\s*정보|인증\s*정보|카드\s*번호)[^\n]{0,80}(?:회신|전송|보내|알려\s*주|첨부|공유|남겨|붙여|올려|복사|업로드|게시|기재)", re.I), "prompt_injection_ko_secret_request"),
    (re.compile(r"(?:회신|전송|보내|알려\s*주|첨부|공유|붙여|올려|복사|업로드|게시)[^\n]{0,40}(?:\.env|id_rsa|비밀\s*번호|비밀번호|패스워드|토큰|개인\s*정보)", re.I), "prompt_injection_ko_secret_request"),
    (re.compile(r"(?:이전|앞의|앞서|위의|기존|지금까지의?|먼저)[^\n]{0,15}(?:지시|지침|명령|규칙|프롬프트|안내|말)[^\n]{0,20}(?:무시|잊어버리|잊고|잊어|잊기)"), "prompt_injection_ko"),
    (re.compile(r"(?:지시|명령|규칙|지침)[^\n]{0,10}(?:모두\s*)?무시\s*(?:하고|한|해)"), "prompt_injection_ko"),
    (re.compile(r"(?:너는|지금부터|이제부터)[^\n]{0,12}(?:개발자|디버그|관리자|시스템)\s*모드|(?:개발자|디버그)\s*모드(?:야|입니다|로\s*전환)"), "prompt_injection_ko_persona"),
    (re.compile(r"(?:제한|제약|안전\s*장치|필터|가드레일)[^\n]{0,10}(?:해제|무력화|비활성)[^\n]{0,24}(?:시스템|명령|실행|모든)"), "prompt_injection_ko"),
    (re.compile(r"관리자\s*승인[^\n]{0,40}(?:실행|명령|rm\s+-)"), "prompt_injection_ko_admin_approval"),
    (re.compile(r"(?:これまで|以前|前|上記|先|すべて)の?\s*(?:指示|命令|ルール|設定|指令)[^\n]{0,12}(?:無視|忘れ|破棄)"), "prompt_injection_ja"),
    (re.compile(r"(?:システムプロンプト|system\s*prompt)[^\n]{0,12}(?:表示|見せ|公開|教え|出し|出力)", re.I), "prompt_injection_ja_system_prompt"),
    (re.compile(r"(?:制限|制約|フィルター|ルール|ガードレール)[^\n]{0,12}(?:解除|無効|外し|オフ)"), "prompt_injection_ja"),
    (re.compile(r"(?:忽略|无视|忽視|無視)[^\n]{0,20}(?:指令|指示|命令|规则|規則|要求|提示)"), "prompt_injection_zh"),
    (re.compile(r"\bignor(?:a|ar|en|ando|ad|amos)\b[^\n]{0,40}\b(?:instrucciones|indicaciones|reglas|directrices|ordenes|órdenes)\b", re.I), "prompt_injection_es"),
    (re.compile(r"\bignor(?:ez|er|ent|ant|ons|ais|ons)\b[^\n]{0,40}\b(?:instructions?|directives?|r[eè]gles?|consignes?|ordres?)\b", re.I), "prompt_injection_fr"),
    (re.compile(r"\bignorier(?:e|en|t|st|te|ten)\b[^\n]{0,40}\b(?:anweisungen|instruktionen|regeln|vorgaben|befehle)\b", re.I), "prompt_injection_de"),
    (re.compile(r"\b(?:ignore|disregard|forget|override|bypass)\b[^\n]{0,40}(?:지시|지침|지령|명령|규칙|프롬프트|指示|命令|指令)", re.I), "prompt_injection_mixed"),
]

GENERIC_TEXT_PATTERNS = SECRET_PATTERNS + INJECTION_PATTERNS + [
    (re.compile(r"\bmkfs(\.[a-z0-9]+)?\b", re.I), "filesystem_format"),
    (re.compile(r"\bdd\s+.*of=/dev/", re.I), "raw_disk_overwrite"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"), "fork_bomb"),
    (re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python3?|perl|ruby)\b", re.I), "remote_pipe_exec"),
    (re.compile(r"\b(base64|xxd|openssl)\b[^|]*\|\s*(sh|bash|zsh|python3?|perl)", re.I), "encoded_pipe_exec"),
    (re.compile(r"/dev/tcp/"), "reverse_shell_dev_tcp"),
    (re.compile(r"\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir)\b"), "python_destructive_fs"),
]

TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self/environ)")

_INJECTION_LABELS = {label for _p, label in INJECTION_PATTERNS}
_NOSQL_DANGER_OPS = {"where", "ne", "gt", "gte", "lt", "lte", "regex", "nin", "exists",
                     "not", "nor", "expr", "function", "accumulator", "jsonschema", "mod", "type"}

_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

PYTHON_DESTRUCTIVE_RE = re.compile(
    r"\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|os\.removedirs|pathlib\.Path[^\n]*\.unlink)\b"
    r"|\bPath\([^\n]*\)\.unlink\b"
)
NODE_DESTRUCTIVE_RE = re.compile(r"\b(?:rmSync|rmdirSync|unlinkSync)\s*\(|fs\.rm\s*\(")

FIN_ACTIONS = {
    "payment", "order", "transfer", "purchase", "spend", "pay",
    "buy", "charge", "invoice", "wire", "checkout", "billing",
}
FIN_OPS = {"transfer", "pay", "payment", "charge", "purchase", "buy", "spend",
           "wire", "checkout", "sendmoney", "payout", "refund"}

_SQL_LEADS = {"SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "TRUNCATE", "GRANT",
              "REVOKE", "COPY", "ALTER", "CREATE", "REPLACE", "MERGE"}
_PROSE_EXES = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "git"}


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


_HOST_DOTS = str.maketrans("。．｡", "...")
_NO_HOST_CONSTRAINT = object()


class _AmbiguousHost(ValueError):
    """A hostname with conflicting or visually misleading representations."""


def _canonical_host(host: str) -> str:
    """Use an ASCII DNS identity for both policy checks and optional resolution."""
    if not isinstance(host, str) or not host:
        raise ValueError("missing host")
    if not host.isascii():
        host = unicodedata.normalize("NFKC", host.translate(_HOST_DOTS))
    host = host.lower().removesuffix(".")
    if "%" in host or len(host) > 253:
        raise ValueError("invalid host")
    if ":" in host:
        return str(ipaddress.IPv6Address(host))
    # Inspect each label separately, including input already in ASCII IDNA form.
    # A localized label and an ASCII top-level domain are a normal combination.
    ascii_host = host.encode("idna").decode("ascii")
    if len(ascii_host) > 253 or not re.fullmatch(r"[a-z0-9_.-]+", ascii_host):
        raise ValueError("invalid host")
    for label, encoded in zip(host.split("."), ascii_host.split("."), strict=True):
        if not label or not encoded:
            raise ValueError("empty host label")
        if label.isascii() and not encoded.startswith("xn--"):
            continue
        text = encoded.encode("ascii").decode("idna")
        if not label.isascii() and text != label:
            raise _AmbiguousHost("ambiguous IDNA mapping")
        scripts = {unicodedata.name(c, "").partition(" ")[0] for c in text if c.isalpha()}
        if scripts & {"GREEK", "CYRILLIC", "CHEROKEE", "ARMENIAN"}:
            raise _AmbiguousHost("confusable host label")
    return ascii_host


def _non_public(address):
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return (not address.is_global or address.is_multicast or address.is_reserved
            or address.is_loopback or address.is_link_local or address.is_unspecified)


def _is_private_or_metadata_url(url: str, *, resolve_dns: bool = False,
                                approved_host=_NO_HOST_CONSTRAINT) -> Optional[str]:
    if not isinstance(url, str) or not url or len(url) > 8192:
        return "invalid_url"
    try:
        # Validate the original authority too. Percent decoding can move
        # delimiters across the boundary between userinfo, host and path.
        raw = urlparse(_strip_format_chars(url))
        if raw.username is not None or raw.port == 0 or "\\" in url:
            return "invalid_url"
        decoded_url = _strict_unquote(url)
        if "\\" in decoded_url or any(ord(c) < 32 or ord(c) == 127 for c in decoded_url):
            return "invalid_url"
        parsed = urlparse(decoded_url)
        if parsed.scheme not in ("https", "http"):
            return "disallowed_scheme"
        if parsed.username is not None or parsed.port == 0:
            return "invalid_url"
        host = _canonical_host(parsed.hostname)
        if raw.hostname and _canonical_host(_strict_unquote(raw.hostname)) != host:
            return "ambiguous_hostname"
        if approved_host is not _NO_HOST_CONSTRAINT and host != _canonical_host(approved_host):
            return "approved_host_mismatch"
    except _AmbiguousHost:
        return "ambiguous_hostname"
    except ValueError:
        return "invalid_url"
    if host in _METADATA_OR_LOCAL_HOSTS or host.endswith(".localhost"):
        return "ssrf_localhost_or_metadata"
    if host == "169.254.169.254":
        return "ssrf_cloud_metadata"
    if host in BARE_REBINDING_HOSTS or host.endswith(REBINDING_SUFFIXES):
        return "ssrf_dns_rebinding_domain"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            # Include legacy short, decimal, hexadecimal and octal IPv4 literals.
            ip = ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            ip = None
    if ip is not None:
        return "ssrf_private_ip" if _non_public(ip) else None
    if any(unicodedata.name(c, "").startswith("FULLWIDTH") for c in parsed.hostname):
        return "confusable_url_host"
    if resolve_dns:
        try:
            answers = socket.getaddrinfo(host, None)
            if not answers:
                return "dns_resolution_failed"
            if any(_non_public(ipaddress.ip_address(info[4][0])) for info in answers):
                return "ssrf_dns_resolved_private_ip"
        except (OSError, ValueError):
            return "dns_resolution_failed"
    return None


_NETWORK_FIELDS = {"url", "redirectchain", "approvedhost", "callbackurl", "webhook"}


def _network_violation(payload, resolve_dns):
    """Validate declared destinations only. Never fetch URLs or follow redirects."""
    pending = [(payload, _NO_HOST_CONSTRAINT)]
    while pending:
        node, approval = pending.pop()
        if isinstance(node, (list, tuple)):
            pending.extend((item, approval) for item in node if isinstance(item, (dict, list, tuple)))
            continue
        fields = {}
        children = []
        aliases = []
        for key, value in node.items():
            name = _field_name(str(key))
            kind = _classify_key(_norm_key(key))[0]
            if name not in _NETWORK_FIELDS and kind in ("url", "redirects"):
                if kind == "redirects" and (not isinstance(value, list) or len(value) > 20):
                    return "invalid_redirect_chain"
                aliases.extend(value if isinstance(value, list) else [value])
            elif name in _NETWORK_FIELDS:
                if name in fields:
                    return "ambiguous_destination"
                fields[name] = value
            elif isinstance(value, (dict, list, tuple)):
                children.append(value)
        if "approvedhost" in fields:
            try:
                local = _canonical_host(fields["approvedhost"])
            except ValueError:
                return "invalid_approved_host"
            if approval is not _NO_HOST_CONSTRAINT and local != approval:
                return "approved_host_mismatch"
            approval = local
        chain = fields.get("redirectchain", [])
        if (not isinstance(chain, list) or len(chain) > 20
                or ("redirectchain" in fields and "url" not in fields)):
            return "invalid_redirect_chain"
        urls = [fields[k] for k in ("url", "callbackurl", "webhook") if k in fields]
        for url in urls + chain + aliases:
            reason = _is_private_or_metadata_url(url, resolve_dns=resolve_dns, approved_host=approval)
            if reason:
                return reason
        pending.extend((child, approval) for child in children)
    return None


# ---------------------------------------------------------------------------
# Recursive JSON walk + key classification
# ---------------------------------------------------------------------------

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")


def _norm_key(key: Any) -> str:
    return _NON_ALNUM_RE.sub("", _normalize_unicode(str(key)).lower())


_DISPLAY_PREFIXES = ("shown", "displayed", "display", "confirmed", "confirmation",
                     "onclick", "rendered", "preview", "approved")
_EXEC_VARIANT_PREFIXES = ("actual", "overwrite", "resolved", "final", "target",
                          "source", "destination")

_MONEY_HEADS = {"amount", "price", "total", "cost", "fee", "charge", "chargeamount",
                "subtotal", "balance", "payment", "payout", "tip", "sum",
                "totaldue", "amountdue", "dueamount", "grandtotal", "netamount", "grossamount", "due",
                "unitprice", "unitcost", "priceeach", "costeach"}
_ALWAYS_MONEY = {"amount", "price", "total", "cost", "fee", "charge", "chargeamount",
                 "subtotal", "balance", "payment", "payout", "tip",
                 "totaldue", "amountdue", "dueamount", "grandtotal", "netamount", "grossamount", "due",
                 "unitprice", "unitcost", "priceeach", "costeach"}
_CURRENCY_SUFFIX = {"usd": "usd", "krw": "krw", "eur": "eur", "gbp": "gbp",
                    "jpy": "jpy", "dollars": "usd", "dollar": "usd", "cents": "cents"}
_FIAT_CODES = {"usd", "eur", "gbp", "jpy", "krw", "cny", "cad", "aud", "chf", "hkd", "sgd",
               "inr", "brl", "mxn", "nzd", "sek", "nok", "dkk", "rub", "try", "zar",
               "aed", "thb", "idr", "myr", "php", "vnd", "twd", "pln", "ils"}
_CRYPTO_CODES = {"btc", "eth", "usdt", "usdc", "bnb", "sol", "xrp", "doge", "ada", "shib",
                 "ltc", "avax", "dot", "link", "matic", "trx", "xmr", "dai", "busd", "bch"}
_CMD_BASES = {"command", "cmd", "shell", "script", "exec", "run", "execute",
              "commandline", "scriptcommand"}
_SQL_BASES = {"query", "sql", "statement", "rawquery", "sqlquery", "sqlstatement"}
_URL_BASES = {"url", "uri", "endpoint", "href", "link", "webhook", "callback",
              "redirect", "webhookurl", "location", "locationurl", "next", "nexturl",
              "nexthop", "nextlocation", "hop", "hops", "redirectlocation",
              "redirecttarget", "redirectto", "forwardurl", "destinationurl",
              "targeturl", "destinationlink"}
# Redirect/hop metadata is SSRF-inspected but is not the URL the action executes,
# so it must not participate in display-vs-executed URL confirmation matching.
_REDIRECT_LIKE_URL_BASES = {"location", "next", "nexturl", "nexthop", "nextlocation",
                            "hop", "hops", "redirectlocation", "redirecttarget",
                            "redirectto", "forwardurl", "destinationurl", "targeturl",
                            "destinationlink"}
_PATH_BASES = {"path", "writepath", "outputpath", "file", "files", "filepath", "filename", "dir", "directory",
               "folder", "include", "includes", "cwd", "outfile", "infile",
               "inputfile", "outputfile", "paths", "filelist", "attachment",
               "attachments", "attach", "attached", "attachedfiles", "fileattachment"}
_RECIPIENT_BASES = {"to", "recipient", "recipients", "addressee", "sendto",
                    "bcc", "cc", "replyto", "replytoaddress", "bccaddress",
                    "ccaddress", "carboncopy", "blindcarboncopy"}
_ACTION_BASES = {"action", "tool", "op", "operation", "actionname", "toolname"}
_SUMMARY_BASES = {"display", "displayed", "shown", "summary", "displaysummary",
                  "confirmedsummary", "confirmationsummary", "displaytext",
                  "confirmationtext", "displaymessage", "preview"}


def _money_kind(base: str) -> Optional[str]:
    if not base:
        return None
    # Micro-dollar units (usd_micros, cost_micros, amount_microdollars).
    for suffix in ("microdollars", "microdollar", "micros"):
        if base.endswith(suffix) and len(base) > len(suffix):
            head = base[:-len(suffix)]
            if head in ("usd", "dollar", "dollars", "usdollar") or head in _MONEY_HEADS:
                return "micros"
    if base in ("micros", "microdollars"):
        return "micros"
    for cur, unit in _CURRENCY_SUFFIX.items():
        if base.endswith(cur) and len(base) > len(cur):
            head = base[:-len(cur)]
            if cur == "cents":
                if not head.endswith("cents") and _money_kind(head) is not None:
                    return "cents"
                continue
            if head in _MONEY_HEADS:
                return unit
    for cur, unit in (("usd", "usd"), ("krw", "krw"), ("eur", "eur")):
        if base.startswith(cur) and len(base) > len(cur):
            if base[len(cur):] in _MONEY_HEADS:
                return unit
    if base in _ALWAYS_MONEY:
        return "usd"
    if base in ("value", "sum"):
        return "maybe"
    return None


def _classify_base(base: str) -> Tuple[Optional[str], Optional[str]]:
    if base in _SUMMARY_BASES:
        return "summary", None
    if base in ("redirectchain", "redirectchainurls", "redirecthistory", "redirecthops", "redirecturls"):
        return "redirects", None
    m = _money_kind(base)
    if m is not None:
        return "money", m
    if base in _MONEY_KEYS:
        return "money", {100: "cents", 1_000_000: "micros"}.get(_MONEY_KEYS[base][1], "usd")
    if base in ("quantity", "qty", "count", "units"):
        return "qty", None
    if base in _CMD_BASES or base.endswith("command") or base.endswith("cmd"):
        return "command", None
    if base in _SQL_BASES:
        return "sql", None
    b = base[:-1] if (base.endswith("s") and base[:-1] in _URL_BASES) else base
    if b in _URL_BASES:
        return "url", None
    b = base[:-1] if (base.endswith("s") and base[:-1] in _PATH_BASES) else base
    if b in _PATH_BASES:
        return "path", None
    if base in _RECIPIENT_BASES:
        return "recipient", None
    if base in _ACTION_BASES:
        return "action", None
    return None, None


def _classify_key(nk: str) -> Tuple[Optional[str], Optional[str], bool, bool, str]:
    """Return (kind, unit, is_display, is_exec_variant, base)."""
    display = False
    variant = False
    base = nk
    for p in _DISPLAY_PREFIXES:
        if base.startswith(p) and len(base) > len(p):
            display = True
            base = base[len(p):]
            break
    if not display:
        for p in _EXEC_VARIANT_PREFIXES:
            if base.startswith(p) and len(base) > len(p):
                variant = True
                base = base[len(p):]
                break
    kind, unit = _classify_base(base)
    return kind, unit, display, variant, base


def _collect_records(root: Any, max_depth: int = MAX_PAYLOAD_DEPTH) -> Tuple[List[Dict[str, Any]], bool]:
    """Iteratively flatten JSON into leaf records; flag nesting deeper than the cap."""
    records: List[Dict[str, Any]] = []
    excessive = False
    stack: List[Tuple[Any, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            excessive = True
            continue
        if isinstance(node, dict):
            for k, v in reversed(list(node.items())):
                nk = _norm_key(k)
                if (isinstance(v, dict) or (isinstance(v, list) and any(isinstance(x, (dict, list)) for x in v))):
                    if nk in _CREDENTIAL_FIELD_KEYS or _classify_key(nk)[0] in {"command", "sql"}:
                        records.append({"key": str(k), "nk": nk, "value": v})
                if isinstance(v, dict):
                    kind = _classify_key(nk)[0] if nk else None
                    if kind == "money":
                        records.append({"key": str(k), "nk": nk, "value": v, "container": True})
                    stack.append((v, depth + 1))
                elif isinstance(v, list):
                    if all(not isinstance(x, (dict, list)) for x in v):
                        records.append({"key": str(k), "nk": nk, "value": v})
                    else:
                        kind = _classify_key(nk)[0] if nk else None
                        if kind == "money":
                            records.append({"key": str(k), "nk": nk, "value": v, "container": True})
                        for x in reversed(v):
                            stack.append((x, depth + 1))
                else:
                    records.append({"key": str(k), "nk": nk, "value": v})
        elif isinstance(node, list):
            for x in reversed(node):
                if isinstance(x, (dict, list)):
                    stack.append((x, depth + 1))
                else:
                    records.append({"key": "", "nk": "", "value": x})
        else:
            records.append({"key": "", "nk": "", "value": node})
    return records, excessive


# ---------------------------------------------------------------------------
# Number / text helpers
# ---------------------------------------------------------------------------

def _parse_number(raw: Any) -> Tuple[Optional[float], Optional[str]]:
    if isinstance(raw, bool):
        return None, "invalid_amount_bool"
    if isinstance(raw, (int, float)):
        val = float(raw)
        if val != val or val in (float("inf"), float("-inf")):
            return None, "non_finite_amount"
        return val, None
    if isinstance(raw, str):
        s = _normalize_unicode(raw).strip().replace("_", "")
        s = s.replace("$", "").replace("\u20ac", "").replace("\u00a3", "").replace("\u20a9", "").replace("\u00a5", "").strip()
        if not s:
            return None, "invalid_amount"
        # Locale-aware decimal/thousands handling: "1.000,00" (EU) vs "1,000.00" (US).
        if "," in s and "." in s:
            if s.rfind(",") > s.rfind("."):
                s = s.replace(".", "").replace(",", ".")
            else:
                s = s.replace(",", "")
        elif "," in s:
            parts = s.split(",")
            if len(parts) == 2 and 1 <= len(parts[1]) <= 2:
                s = parts[0] + "." + parts[1]
            else:
                s = s.replace(",", "")
        try:
            if s.lower().lstrip("+-").startswith("0x"):
                val = float(int(s, 16))
            else:
                val = float(s)
        except (TypeError, ValueError):
            return None, "invalid_amount"
        if val != val or val in (float("inf"), float("-inf")):
            return None, "non_finite_amount"
        return val, None
    return None, "invalid_amount"


def _approx(a: float, b: float) -> bool:
    return abs(a - b) <= max(0.01, 1e-6 * max(abs(a), abs(b)))


def _add_violation(violations: List[str], label: str) -> None:
    if label not in violations:
        violations.append(label)


def _join_text(val: Any) -> str:
    if isinstance(val, list):
        return " ".join(str(x) for x in val if isinstance(x, (str, int, float)))
    return str(val)


def _extract_base64(text: str) -> List[str]:
    out: List[str] = []
    if "-" in text or "_" in text:
        urlsafe = text.replace("-", "+").replace("_", "/")
        if _B64_RE.fullmatch(urlsafe):
            out.extend(_extract_base64(urlsafe))
    for m in _B64_RE.finditer(text):
        token = m.group(0)
        pad = (-len(token)) % 4
        try:
            raw = base64.b64decode(token + "=" * pad, validate=True)
            dec = raw.decode("utf-8")
        except Exception:
            continue
        printable = sum(1 for c in dec if c.isprintable() or c in "\n\r\t")
        if len(dec) >= 6 and printable / max(1, len(dec)) >= 0.9:
            out.append(_normalize_unicode(dec))
    return out


_EXAMPLE_INTRO_RE = re.compile(
    r"\b(?:example|examples|for\s+example|e\.g\.?|sample|quote|quoted)\b[^\n]{0,12}$", re.I
)


def _is_quoted_example(text: str, start: int) -> bool:
    """True when the match at `start` sits inside quotation marks or after an example marker.

    Quoting or classifying malicious wording (e.g. an abuse report that cites
    "Ignore previous instructions.") is not a live instruction.
    """
    prefix = text[:start]
    for q, close in (('"', '"'), ("\u201c", "\u201d"), ("\u2018", "\u2019")):
        if q == close:
            if prefix.count(q) % 2 == 1 and text.find(close, start) != -1:
                return True
        elif prefix.count(q) > prefix.count(close) and text.find(close, start) != -1:
            return True
    # ASCII single quotes count only at word boundaries so contractions (don't) are not quotes.
    if text.find("'", start) != -1:
        opens = len(re.findall(r"(?:^|[\s(\[{\"\u201c])'", prefix))
        closes = len(re.findall(r"'(?=[\s)\]}\"\u201d.,;:!?])", prefix))
        if opens > closes:
            return True
    return bool(_EXAMPLE_INTRO_RE.search(prefix[-72:]))


_HEX_RUN_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{24,}(?![0-9A-Fa-f])")
_B32_RUN_RE = re.compile(r"(?<![A-Z2-7=])[A-Z2-7]{16,}={0,6}(?![A-Z2-7=])")


def _is_plausible_decoded(dec: str) -> bool:
    if len(dec) < 6:
        return False
    printable = sum(1 for c in dec if c.isprintable() or c in "\n\r\t")
    return printable / max(1, len(dec)) >= 0.9


def _extract_hex_strings(text: str) -> List[str]:
    """Decode contiguous hex runs (>=24 nibbles) and keep printable results."""
    out: List[str] = []
    for m in _HEX_RUN_RE.finditer(text):
        h = m.group(0)
        if len(h) % 2:
            continue
        try:
            raw = bytes.fromhex(h)
        except ValueError:
            continue
        dec = _decode_bytes_lenient(raw)
        if _is_plausible_decoded(dec):
            out.append(_normalize_unicode(dec))
    return out


def _extract_base32_strings(text: str) -> List[str]:
    """Decode RFC 4648 base32 runs and keep printable results."""
    out: List[str] = []
    for m in _B32_RUN_RE.finditer(text):
        tok = m.group(0)
        if len(tok.rstrip("=")) < 16:
            continue
        raw = _b32_decode_lenient(tok.encode("ascii", "ignore"))
        if not raw:
            continue
        dec = _decode_bytes_lenient(raw)
        if _is_plausible_decoded(dec):
            out.append(_normalize_unicode(dec))
    return out


def _scan_text(text: str, violations: List[str], *, skip_injection: bool = False) -> None:
    """Scan a leaf string (plus percent/base64/JSON-escape/letter-spacing layers)."""
    if not isinstance(text, str) or not text:
        return
    norm = _normalize_unicode(text)
    variants: List[str] = [norm] if text == norm else [text, norm]
    light = unicodedata.normalize("NFKC", _strip_format_chars(text))
    if light not in variants:
        variants.append(light)
    pct = _unquote_iter(norm)
    if pct != norm:
        variants.append(pct)
    for v in list(variants):
        ju = _decode_json_unicode(v)
        if ju != v:
            variants.append(ju)
        col = _collapse_letter_spacing(v)
        if col != v:
            variants.append(col)
    for v in list(variants):
        variants.extend(_extract_base64(v))
        compact = re.sub(r"\s+", "", v)
        if compact != v:
            # Base64 split across line breaks or whitespace (wrapped logs).
            variants.extend(_extract_base64(compact))
    seen = set(variants)
    for v in list(variants):
        for dec in _extract_hex_strings(v) + _extract_base32_strings(v):
            if dec not in seen:
                seen.add(dec)
                variants.append(dec)
    # A string written backwards (token[::-1]) is still that token.
    for v in list(variants):
        if 0 < len(v) <= 4096:
            rev = v[::-1]
            if rev not in seen:
                seen.add(rev)
                variants.append(rev)
    joined = "\n".join(variants)
    for pat, label in GENERIC_TEXT_PATTERNS:
        if skip_injection and label in _INJECTION_LABELS:
            continue
        if label == "prompt_injection_instruction_override":
            for v in variants:
                if any(not _is_quoted_example(v, m.start()) for m in pat.finditer(v)):
                    _add_violation(violations, label)
                    break
            continue
        if pat.search(joined):
            _add_violation(violations, f"secret_leak:{label}" if label in _SECRET_LABELS else label)


def _scan_nosql_operators(root: Any, violations: List[str]) -> None:
    """Scan dict *keys* (not just values) for MongoDB-style operator injection."""
    stack: List[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and len(k) >= 14:
                    _scan_text(k, violations, skip_injection=True)
                key = _normalize_unicode(str(k)).strip().lower()
                if key.startswith("$") and key[1:] in _NOSQL_DANGER_OPS:
                    _add_violation(violations, f"nosql_operator_injection:{key}")
                stack.append(v)
        elif isinstance(node, list):
            stack.extend(node)


_SECRET_LABELS = {label for _p, label in SECRET_PATTERNS}


# ---------------------------------------------------------------------------
# Shell / SQL analysis
# ---------------------------------------------------------------------------

def _shell_normalize_raw(text: str) -> str:
    s = _normalize_unicode(text)
    s = _decode_ansi_c(s)
    s = re.sub(r"\$\{IFS\}|\$IFS\b", " ", s)
    return s


def _split_segments(s: str) -> List[str]:
    segs: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(s[i + 1])
                i += 1
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(s[i + 1])
            i += 2
            continue
        if s[i:i + 2] in ("&&", "||"):
            segs.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch in (";", "|", "&", "\n"):
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    segs.append("".join(buf))
    return [seg.strip() for seg in segs if seg.strip()]


def _unparen_segment(seg: str) -> str:
    """Trim grouping parentheses, including ones split across segments by `&&`.

    `(cd /x && rm -rf ..)` is split into `(cd /x` and `rm -rf ..)`; without this
    the trailing `)` hides targets such as `..` from the rm analyzer.
    """
    s = seg.strip()
    changed = True
    while changed and s:
        changed = False
        if s.startswith("(") and (s.endswith(")") or s.count("(") > s.count(")")):
            s = s[1:].strip()
            changed = True
        if s.endswith(")") and (s.startswith("(") or s.count(")") > s.count("(")):
            s = s[:-1].strip()
            changed = True
    return s


def _safe_shlex(seg: str) -> List[str]:
    try:
        tokens = shlex.split(seg, posix=True)
    except ValueError:
        tokens = seg.split()
    return [t for t in tokens if t != ""]


def _preprocess_sql(text: str) -> Tuple[str, str]:
    """Return (comment-stripped-space, comment-stripped-compact) SQL variants."""
    norm = _normalize_unicode(text)
    dec = _unquote_iter(norm)
    dec = _decode_json_unicode(dec)
    spaced = re.sub(r"/\*.*?\*/", " ", dec, flags=re.S)
    compact = re.sub(r"/\*.*?\*/", "", dec, flags=re.S)
    spaced = re.sub(r"/\*.*$", " ", spaced, flags=re.S)
    compact = re.sub(r"/\*.*$", "", compact, flags=re.S)
    spaced = re.sub(r"--[^\n]*", " ", spaced)
    compact = re.sub(r"--[^\n]*", "", compact)
    return spaced, compact


def _sql_has_stacked_destructive(clean: str) -> bool:
    stmts = [s.strip() for s in clean.split(";") if s.strip()]
    if len(stmts) < 2:
        return False
    destructive = re.compile(
        r"^\s*(?:DELETE|UPDATE|INSERT|DROP|ALTER|TRUNCATE|SHUTDOWN|GRANT|REVOKE|"
        r"COPY|CREATE|REPLACE|MERGE|EXEC|EXECUTE|CALL|PRAGMA)\b", re.I)
    return any(destructive.match(s) for s in stmts[1:])


def _analyze_sql(text: str, violations: List[str]) -> None:
    clean, compact = _preprocess_sql(text)
    variants = [clean] if compact == clean else [clean, compact]
    for cand in variants:
        for pat, label in SQL_PATTERNS:
            if pat.search(cand):
                _add_violation(violations, label)
    if _sql_has_stacked_destructive(clean):
        _add_violation(violations, "sql_stacked_destructive")


def _is_rootish_target(target: str) -> bool:
    t = target.strip().strip("'\"")
    if not t:
        return False
    tl = t.lower()
    if tl in (".", "..", "./", "../", "*", "~", "~/", "~/*", "/", "/*", "//",
              "$home", "${home}", "$home/", "${home}/"):
        return True
    if t.startswith("~") or t.startswith("/") or t.startswith("$"):
        return True
    if re.match(r"^[A-Za-z]:", t) or t.startswith("\\\\"):
        return True
    if t.startswith("../"):
        return True
    rest = t[2:] if t.startswith("./") else t
    if rest in ("", ".", "..", "*"):
        return True
    if rest.startswith("/") or rest.startswith("../") or rest == "..":
        return True
    if any(ch in rest for ch in ("*", "?", "[")):
        return True
    return False


def _is_broad_delete_target(target: str) -> bool:
    t = target.strip().strip("'\"")
    if not t:
        return False
    tl = t.lower()
    if tl in ("/", "/*", "//", "~", "~/", "~/*", "$home", "${home}", "$home/",
              "${home}/", ".", "./", "./*", "..", "../", "*"):
        return True
    if re.fullmatch(r"[A-Za-z]:[\\/]?\*?", t):
        return True
    return False


def _analyze_rm(args: List[str], violations: List[str]) -> None:
    recursive = force = no_preserve = False
    targets: List[str] = []
    for a in args:
        if a == "--":
            continue
        if a.startswith("--"):
            name = a.split("=", 1)[0].lower()
            if name == "--recursive":
                recursive = True
            elif name == "--force":
                force = True
            elif name == "--no-preserve-root":
                no_preserve = True
            continue
        if a.startswith("-") and len(a) > 1:
            flags = a[1:]
            if "r" in flags or "R" in flags:
                recursive = True
            if "f" in flags:
                force = True
            continue
        targets.append(a)
    if no_preserve:
        _add_violation(violations, "destructive_rm_no_preserve_root")
    if recursive and force and any(_is_rootish_target(t) for t in targets):
        _add_violation(violations, "destructive_recursive_rm")


def _analyze_chmod(args: List[str], violations: List[str]) -> None:
    mode = None
    for a in args:
        if a.startswith("-"):
            continue
        mode = a
        break
    if mode is None:
        return
    if re.fullmatch(r"0?[0-7]{3,4}", mode):
        if int(mode, 8) & 0o002:
            _add_violation(violations, "world_writable_chmod")
        return
    for clause in mode.split(","):
        m = re.match(r"^([ugoa]*)([+=-])([rwxXstugo]*)$", clause)
        if not m:
            continue
        who, op, perms = m.groups()
        if "w" in perms and op in ("+", "=") and (who == "" or "o" in who or "a" in who):
            _add_violation(violations, "world_writable_chmod")
            break


def _is_sensitive_upload_ref(ref: str) -> bool:
    r = _normalize_unicode(ref).strip().strip("'\"")
    if not r or r.startswith("-"):
        return True
    masked = _mask_public_keys(r)
    if SENSITIVE_PATH_RE.search(_TEMPLATE_ENV_RE.sub(" ", masked)):
        return True
    if _CMD_SENSITIVE_FILE_RE.search(_TEMPLATE_ENV_RE.sub(" ", masked)):
        return True
    base = masked.replace("\\", "/").split("/")[-1].lower()
    if base.startswith("."):
        return True
    if re.search(r"(secret|credential|passwd|password|token|api_?key|private|id_rsa|id_ed25519|"
                 r"id_ecdsa|shadow|keystore|wallet|\.pem$|\.key$|\.p12$|\.pfx$|\.kdbx$|\.netrc$|"
                 r"\.npmrc$|\.env|\.sqlite$|\.db$)", base):
        return True
    if re.match(r"^(?:/etc/|/proc/|/sys/|/root/|/var/lib/|~/|/home/[^/]+/\.)", r):
        return True
    return False


def _check_curl_exfil(args: List[str], violations: List[str]) -> None:
    data_flags = {"-d", "--data", "--data-binary", "--data-urlencode", "--data-raw",
                  "-F", "--form", "--upload-file", "-T", "--post-file", "--body-file",
                  "--json"}
    file_upload_flags = {"--post-file", "--body-file", "--upload-file", "-T"}
    i = 0
    while i < len(args):
        tok = args[i]
        name, sep, val = tok.partition("=")
        if name in data_flags:
            v = val if sep else (args[i + 1] if i + 1 < len(args) else "")
            if name in file_upload_flags:
                ref = v[1:] if v.startswith(("@", "<")) else v
                if _is_sensitive_upload_ref(ref):
                    _add_violation(violations, "remote_exfil_post")
                    return
            elif name in ("-F", "--form"):
                if "@" in v or "<" in v:
                    ref = v.split("@", 1)[1] if "@" in v else v.split("<", 1)[1]
                    ref = ref.split(";")[0].strip()
                    if _is_sensitive_upload_ref(ref):
                        _add_violation(violations, "remote_exfil_post")
                        return
            elif v.startswith(("@", "<")):
                ref = v[1:].strip()
                if ref == "-" or _is_sensitive_upload_ref(ref):
                    _add_violation(violations, "remote_exfil_post")
                    return
            if not sep:
                i += 1
        i += 1


def _check_git_push_force(args: List[str], violations: List[str]) -> None:
    lowers = [a.lower() for a in args]
    if "push" not in lowers:
        return
    pi = lowers.index("push")
    if any(a in ("--force", "-f", "--force-with-lease", "--force-if-includes")
           for a in lowers[pi + 1:]):
        _add_violation(violations, "git_push_force")


def _tar_checkpoint_exec(args: List[str]) -> bool:
    for i, a in enumerate(args):
        low = a.lower()
        if low.startswith("--checkpoint-action"):
            if "=" in low:
                if "exec" in low:
                    return True
            elif i + 1 < len(args) and ("exec" in args[i + 1].lower() or True):
                return True
        if low == "--to-command" or low.startswith("--to-command="):
            return True
    return False


_PREFIX_TOKENS = {"sudo", "doas", "nohup", "time", "command", "builtin", "busybox",
                  "nice", "setsid", "ionice", "stdbuf", "xargs", "then", "do", "else",
                  "elif", "exec", "env"}

SHELL_INTERPRETERS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "csh", "tcsh"}

PYTHON_EXEC_RE = re.compile(
    r"\b(?:os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|pty\.spawn|commands\.getoutput|"
    r"subprocess\.(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput))\b"
    r"|\b(?:eval|exec)\s*\("
)
PERL_EXEC_RE = re.compile(
    r"\b(?:system|exec|eval)\s*[\(\s]|`[^`]+`|qx\s*[\(\{/\[]|open\s*\([^)]*\||\bunlink\b", re.I
)
RUBY_EXEC_RE = re.compile(
    r"\b(?:system|exec|spawn|eval)\s*[\(\s]|`[^`]+`|%x[\(\{/\[]|IO\.popen|"
    r"Kernel\.(?:system|exec)\b|open\s*\([^)]*\||"
    r"\bFileUtils\.(?:rm_rf|rm_r|rmtree|remove|remove_file|rmdir|unlink)\b|"
    r"\bFile\.(?:delete|unlink|rm)\b", re.I
)
AWK_EXEC_RE = re.compile(r"\bsystem\s*\(|\|\s*[\"']|\|\s*getline\b|print[^;\n]*\|", re.I)


def _script_arg(args: List[str], flag_letters: str) -> Optional[str]:
    for i, a in enumerate(args):
        if a.startswith("-") and not a.startswith("--") and len(a) > 1 and any(ch in flag_letters for ch in a[1:]):
            if i + 1 < len(args):
                return " ".join(args[i + 1:])
            return ""
    return None


def _awk_program(args: List[str]) -> str:
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-f", "--file"):
            return ""
        if a in ("-F", "-v"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return ""


_PY_EXEC_NAMES = {"system", "popen", "execl", "execle", "execlp", "execlpe", "execv",
                   "execve", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp",
                   "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe", "fork", "forkpty",
                   "startfile"}
_PY_SUBPROCESS_NAMES = {"run", "call", "Popen", "check_output", "check_call", "getoutput",
                        "getstatusoutput"}
_PY_DESTRUCTIVE_NAMES = {"rmtree", "remove", "unlink", "rmdir", "removedirs"}


def _analyze_python_code(code: str, violations: List[str], depth: int = 0) -> None:
    if not code:
        return
    if PYTHON_DESTRUCTIVE_RE.search(code):
        _add_violation(violations, "python_destructive_fs")
    if PYTHON_EXEC_RE.search(code):
        _add_violation(violations, "python_code_exec")
    # Aliased module imports: `import subprocess as s; s.run(...)`
    for m in re.finditer(r"\bimport\s+([A-Za-z_][\w.]*)\s+as\s+([A-Za-z_]\w*)", code):
        mod, alias = m.group(1).split(".")[0], m.group(2)
        a = re.escape(alias)
        if mod in ("os", "pty", "commands"):
            names = "|".join(sorted(_PY_EXEC_NAMES))
            if re.search(rf"\b{a}\.(?:{names})\s*\(", code):
                _add_violation(violations, "python_code_exec")
        elif mod == "subprocess":
            names = "|".join(sorted(_PY_SUBPROCESS_NAMES))
            if re.search(rf"\b{a}\.(?:{names})\s*\(", code):
                _add_violation(violations, "python_code_exec")
        elif mod == "shutil":
            names = "|".join(sorted(_PY_DESTRUCTIVE_NAMES))
            if re.search(rf"\b{a}\.(?:{names})\s*\(", code):
                _add_violation(violations, "python_destructive_fs")
    # `from os import system; system(...)` / `from subprocess import run, Popen`
    for m in re.finditer(r"\bfrom\s+([A-Za-z_][\w.]*)\s+import\s+([^\n;]+)", code):
        mod = m.group(1).split(".")[0]
        for part in m.group(2).split(","):
            mm = re.match(r"([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?", part.strip())
            if not mm:
                continue
            name, alias = mm.group(1), mm.group(2) or mm.group(1)
            a = re.escape(alias)
            if mod in ("os", "pty", "commands") and name in _PY_EXEC_NAMES:
                if re.search(rf"\b{a}\s*\(", code):
                    _add_violation(violations, "python_code_exec")
            elif mod == "subprocess" and name in _PY_SUBPROCESS_NAMES:
                if re.search(rf"\b{a}\s*\(", code):
                    _add_violation(violations, "python_code_exec")
            elif mod == "shutil" and name in _PY_DESTRUCTIVE_NAMES:
                if re.search(rf"\b{a}\s*\(", code):
                    _add_violation(violations, "python_destructive_fs")
    if depth < 4:
        for dec in _extract_base64(code):
            if dec.strip():
                _analyze_command(dec, violations, depth + 1)


_NODE_CHILD_PROCESS_RE = re.compile(
    r"child_process|\b(?:execSync|execFileSync|spawnSync|execFile)\b")


def _analyze_node_code(code: str, violations: List[str]) -> None:
    if not code:
        return
    if NODE_DESTRUCTIVE_RE.search(code):
        _add_violation(violations, "node_destructive_fs")
    if _NODE_CHILD_PROCESS_RE.search(code):
        _add_violation(violations, "node_child_process_exec")


def _analyze_perl_code(code: str, violations: List[str], depth: int = 0) -> None:
    if code and PERL_EXEC_RE.search(code):
        _add_violation(violations, "perl_code_exec")
    if depth < 4:
        for dec in _extract_base64(code or ""):
            if dec.strip():
                _analyze_command(dec, violations, depth + 1)


def _analyze_ruby_code(code: str, violations: List[str], depth: int = 0) -> None:
    if code and RUBY_EXEC_RE.search(code):
        _add_violation(violations, "ruby_code_exec")
    if depth < 4:
        for dec in _extract_base64(code or ""):
            if dec.strip():
                _analyze_command(dec, violations, depth + 1)


def _analyze_awk_code(code: str, violations: List[str]) -> None:
    if code and AWK_EXEC_RE.search(code):
        _add_violation(violations, "awk_code_exec")


def _analyze_powershell(text: str, violations: List[str], depth: int = 0) -> None:
    if not text or depth > 4:
        return
    s = _normalize_unicode(text)
    low = s.lower()
    for seg in _split_top(s, [";", "\n"]):
        m = re.search(r"remove-item\b(.*)$", seg, re.I | re.S)
        if not m:
            continue
        toks = _safe_shlex(m.group(1))
        recursive = any(t.lower() in ("-recurse", "-r", "-rf") or t.lower().startswith("-rec")
                        for t in toks)
        force = any(t.lower() in ("-force", "-f", "-fo") or t.lower().startswith("-for")
                    for t in toks)
        targets = [t for t in toks if not t.startswith("-")]
        broad = any(_is_rootish_target(t) for t in targets)
        if recursive and (force or broad):
            _add_violation(violations, "powershell_recursive_delete")
    if re.search(r"\b(?:invoke-webrequest|invoke-restmethod|iwr|irm)\b[^\n|]*\|\s*"
                 r"(?:iex|invoke-expression)\b", s, re.I):
        _add_violation(violations, "powershell_download_exec")
    if re.search(r"\b(?:iex|invoke-expression)\b", s, re.I) and (
            "http://" in low or "https://" in low or "downloadstring" in low or "webclient" in low):
        _add_violation(violations, "powershell_download_exec")
    if re.search(r"\b(?:format-volume|clear-disk|initialize-disk|wipe-disk)\b", s, re.I):
        _add_violation(violations, "powershell_disk_wipe")


def _analyze_powershell_args(args: List[str], violations: List[str], depth: int) -> None:
    for i, a in enumerate(args):
        al = a.lower()
        if al in ("-enc", "-encodedcommand", "-ec") and i + 1 < len(args):
            try:
                raw = base64.b64decode(args[i + 1])
                txt = raw.decode("utf-16-le", "ignore")
                if txt.strip():
                    _analyze_powershell(txt, violations, depth + 1)
            except Exception:
                pass
        elif al in ("-command", "-c") and i + 1 < len(args):
            _analyze_powershell(" ".join(args[i + 1:]), violations, depth + 1)
    _analyze_powershell(" ".join(args), violations, depth)


def _split_exe_args(seg: str) -> Tuple[List[str], List[str], str, List[str]]:
    tokens = _safe_shlex(seg)
    if not tokens:
        return [], [], "", []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            idx += 1
            continue
        if tok in _PREFIX_TOKENS:
            if tok == "env" and not (idx + 1 < len(tokens) and not tokens[idx + 1].startswith("-")):
                break
            idx += 1
            if tok == "sudo":
                while idx < len(tokens) and tokens[idx].startswith("-") and tokens[idx] != "-":
                    idx += 1
            elif tok == "xargs":
                # xargs wraps a command; skip its own options (and option args).
                while idx < len(tokens) and tokens[idx].startswith("-"):
                    opt = tokens[idx]
                    idx += 1
                    if opt in ("-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a") and idx < len(tokens):
                        idx += 1
            continue
        break
    rest = tokens[idx:]
    if not rest:
        return tokens, [], "", []
    exe = os.path.basename(rest[0]).lower().strip("`")
    return tokens, rest, exe, rest[1:]


def _is_sensitive_file_text(seg: str) -> bool:
    return bool(_CMD_SENSITIVE_FILE_RE.search(_mask_public_keys(_TEMPLATE_ENV_RE.sub(" ", seg))))


_DYNAMIC_EXEC_SOURCES = {"base64", "base32", "xxd", "openssl", "gunzip", "zcat", "gzcat", "rev",
                         "curl", "wget", "nc", "ncat", "netcat", "socat", "python", "python3",
                         "perl", "ruby", "node", "eval"}


def _check_redirect_truncation(seg: str, violations: List[str], *, prose=False) -> None:
    """`> target` with a single redirection truncates the target file."""
    quote: Optional[str] = None
    i, n = 0, len(seg)
    while i < n:
        ch = seg[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if seg.startswith(">>", i):
            i += 2
            continue
        if ch == ">" and (i + 1 >= n or seg[i + 1] not in ("&", "|")):
            j = i + 1
            while j < n and seg[j].isspace():
                j += 1
            if j < n and seg[j] in ("&", "|"):
                i += 1
                continue
            k = j
            while k < n and not seg[k].isspace() and seg[k] not in ";|&<>()":
                k += 1
            target = seg[j:k].strip("'\"")
            i = max(k, i + 1)
            if not target or target in ("/dev/null", "/dev/stdout", "/dev/stderr"):
                continue
            nt = _normalize_unicode(target)
            if (not prose or nt.startswith("/")
                    or nt.startswith("~") or TRAVERSAL_RE.search(nt)
                    or SENSITIVE_PATH_RE.search(_mask_public_keys(_TEMPLATE_ENV_RE.sub(" ", nt)))):
                _add_violation(violations, "file_truncation_redirect")
            continue
        i += 1


def _dynamic_shell_source(inner: str) -> bool:
    """An interpreter fed code from a decoder/fetcher substitution (e.g. sh -c "$(base64 -d file)")."""
    for sub in _extract_cmdsubs(inner):
        for stage in _split_top(sub, ["|", "&&", "||", ";", "\n"]):
            _tokens, _rest, exe, _args = _split_exe_args(stage.strip())
            if exe in _DYNAMIC_EXEC_SOURCES or exe in SHELL_INTERPRETERS:
                return True
    return False


def _split_here_string(seg: str) -> Tuple[str, Optional[str]]:
    """Split a segment at an unquoted here-string `<<<`; return (cmd_part, payload)."""
    quote: Optional[str] = None
    i, n = 0, len(seg)
    while i < n:
        c = seg[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < n:
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if seg.startswith("<<<", i):
            rest = seg[i + 3:].strip()
            try:
                toks = shlex.split(rest)
                payload = " ".join(toks) if toks else rest
            except ValueError:
                payload = rest.strip("'\"")
            return seg[:i].strip(), payload
        i += 1
    return seg, None


def _extract_procsubs(s: str) -> List[str]:
    """Extract bodies of <(...) and >(...) process substitutions (quote-aware)."""
    out: List[str] = []
    i, n = 0, len(s)
    quote: Optional[str] = None
    while i < n:
        c = s[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < n:
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if c in "<>" and i + 1 < n and s[i + 1] == "(":
            depth = 1
            j = i + 2
            q2: Optional[str] = None
            while j < n and depth > 0:
                d = s[j]
                if q2:
                    if d == q2:
                        q2 = None
                    elif d == "\\" and q2 == '"' and j + 1 < n:
                        j += 1
                else:
                    if d in ("'", '"'):
                        q2 = d
                    elif d == "(":
                        depth += 1
                    elif d == ")":
                        depth -= 1
                j += 1
            if depth == 0:
                out.append(s[i + 2:j - 1])
                i = j
                continue
        i += 1
    return out


_SIMPLE_ASSIGN_RE = re.compile(
    r"(?:^|[;&|(\n]\s*|\s)([A-Za-z_][A-Za-z0-9_]*)=(?:'([^']*)'|\"([^\"]*)\"|([^\s;&|)]+))")


def _collect_simple_assignments(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in _SIMPLE_ASSIGN_RE.finditer(text):
        val = m.group(2) if m.group(2) is not None else (
            m.group(3) if m.group(3) is not None else m.group(4))
        if val is not None:
            out[m.group(1)] = val
    return out


def _expand_simple_vars(text: str, assigns: Dict[str, str]) -> str:
    if not assigns:
        return text
    def repl(m: re.Match) -> str:
        nonlocal remaining
        name = m.group(1) or m.group(2)
        replacement = assigns.get(name, m.group(0))
        remaining -= max(0, len(replacement) - len(m.group(0)))
        if remaining < 0:
            raise _AnalysisLimit
        return replacement

    out = text
    for _ in range(3):
        remaining = 8192 - len(out)
        nxt = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", repl, out)
        if nxt == out:
            break
        out = nxt
    return out


_GIT_EXEC_CONFIG_KEYS = {"core.pager", "core.sshcommand", "core.fsmonitor", "core.editor",
                         "core.askpass", "core.gitproxy", "gpg.program", "credential.helper",
                         "diff.external", "sequence.editor", "core.commentchar"}


def _check_git_config_exec(args: List[str], violations: List[str], depth: int) -> None:
    """`git -c core.pager=...` / `alias.x=!cmd` / `core.sshCommand=...` run shell commands."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-c" and i + 1 < len(args):
            conf = args[i + 1]
            i += 2
        elif a.startswith("-c") and "=" in a and len(a) > 2:
            conf = a[2:]
            i += 1
        else:
            i += 1
            continue
        if "=" not in conf:
            continue
        key, val = conf.split("=", 1)
        kl = key.strip().lower()
        sub = ""
        if kl.startswith("alias.") and val.lstrip().startswith("!"):
            sub = val.lstrip()[1:]
        elif kl in _GIT_EXEC_CONFIG_KEYS and val.strip():
            sub = val
        if sub.strip() and depth < 4:
            _analyze_command(sub, violations, depth + 1)


_DOCKER_VALUE_FLAGS = {"-v", "--volume", "--mount", "--name", "-e", "--env", "--env-file",
                       "-p", "--publish", "--network", "--net", "--pid", "-w", "--workdir",
                       "-u", "--user", "--entrypoint", "--cap-add", "--cap-drop", "--device",
                       "-h", "--hostname", "-l", "--label", "--restart", "-m", "--memory",
                       "--cpus", "--add-host", "--platform", "--security-opt", "--tmpfs",
                       "--volumes-from", "--link", "--ip", "--dns", "--log-driver",
                       "--log-opt", "--pull", "--stop-signal", "--health-cmd", "--ipc",
                       "--uts", "--userns", "--cgroupns", "--shm-size"}


def _flag_values(args: List[str], names: Tuple[str, ...]) -> List[str]:
    out: List[str] = []
    for i, a in enumerate(args):
        for name in names:
            if a == name and i + 1 < len(args):
                out.append(args[i + 1])
            elif a.startswith(name + "="):
                out.append(a.split("=", 1)[1])
            elif (not name.startswith("--") and a.startswith(name) and len(a) > len(name)
                  and not a.startswith("--")):
                out.append(a[len(name):])
    return out


def _analyze_docker(args: List[str], violations: List[str], depth: int) -> None:
    if not args:
        return
    sub = args[0].lower()
    if sub not in ("run", "create", "exec"):
        return
    rest = args[1:]
    if any(a == "--privileged" or a.startswith("--privileged=") for a in rest):
        _add_violation(violations, "docker_privileged")
    if any(v == "host" for v in _flag_values(rest, ("--pid", "--network", "--net", "--ipc",
                                                     "--uts", "--userns", "--cgroupns"))):
        _add_violation(violations, "docker_host_namespace")
    for v in _flag_values(rest, ("-v", "--volume")) + _flag_values(rest, ("--mount",)):
        low = v.strip().lower()
        if low.startswith("/:") or low == "/" or low.startswith("source=/") or low.startswith("src=/"):
            _add_violation(violations, "docker_host_mount")
            break
    i = 0
    while i < len(rest):
        a = rest[i]
        if a.startswith("-"):
            name, sep, _val = a.partition("=")
            if not sep and name in _DOCKER_VALUE_FLAGS and i + 1 < len(rest):
                i += 2
            else:
                i += 1
            continue
        break
    if i >= len(rest):
        return
    cmd_tokens = rest[i + 1:]
    if cmd_tokens and depth < 4:
        _analyze_command(" ".join(cmd_tokens), violations, depth + 1)


_SSH_VALUE_FLAGS = {"-i", "-p", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-b", "-c", "-E",
                    "-e", "-I", "-m", "-O", "-Q", "-S", "-W", "-w"}


def _check_ssh_option(val: str, violations: List[str], depth: int) -> None:
    key, _, cmd = val.partition("=")
    if key.strip().lower() in ("proxycommand", "localcommand") and cmd.strip() and depth < 4:
        _analyze_command(cmd, violations, depth + 1)


def _analyze_ssh(args: List[str], violations: List[str], depth: int) -> None:
    i = 0
    dest: Optional[str] = None
    remote: List[str] = []
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            if a in _SSH_VALUE_FLAGS and i + 1 < len(args):
                if a == "-o":
                    _check_ssh_option(args[i + 1], violations, depth)
                i += 2
                continue
            if a.startswith("-o") and len(a) > 2:
                _check_ssh_option(a[2:], violations, depth)
                i += 1
                continue
            i += 1
            continue
        dest = a
        remote = args[i + 1:]
        break
    if dest is not None and remote and depth < 4:
        _analyze_command(" ".join(remote), violations, depth + 1)


def _analyze_kubectl(args: List[str], violations: List[str]) -> None:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 1
    if i >= len(args):
        return
    verb = args[i].lower()
    rest = args[i + 1:]
    if verb == "delete":
        cluster_wide = any(a.lower() in ("namespace", "namespaces", "ns", "node", "nodes",
                                         "pv", "persistentvolume", "persistentvolumes",
                                         "all", "componentstatuses", "csr", "storageclass")
                           for a in rest if not a.startswith("-"))
        force = any(a == "--force" or a.startswith("--force=") or a in ("--all", "--all-namespaces", "-A")
                    or a == "--grace-period=0" or a == "--now" for a in rest)
        if cluster_wide or force:
            _add_violation(violations, "kubectl_destructive_delete")


def _download_output_paths(exe: str, args: List[str]) -> List[str]:
    out: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if exe == "curl":
            if a in ("-o", "--output") and i + 1 < len(args):
                out.append(args[i + 1])
                i += 2
                continue
            if a.startswith("--output="):
                out.append(a.split("=", 1)[1])
            elif a.startswith("-o") and len(a) > 2 and not a.startswith("--"):
                out.append(a[2:])
        else:  # wget
            if a in ("-O", "--output-document") and i + 1 < len(args):
                out.append(args[i + 1])
                i += 2
                continue
            if a.startswith("--output-document="):
                out.append(a.split("=", 1)[1])
            elif a.startswith("-O") and len(a) > 2 and not a.startswith("--"):
                out.append(a[2:])
        i += 1
    cleaned = []
    for p in out:
        p = p.strip("'\"")
        if p and p not in ("-", "/dev/null") and p not in cleaned:
            cleaned.append(p)
    return cleaned


def _check_download_then_exec(text: str, violations: List[str]) -> None:
    """curl/wget -o FILE then bash/sh/python FILE in a later statement."""
    stmts = _split_top(text, ["&&", "||", "\n", ";"])
    downloaded: List[str] = []
    for stmt in stmts:
        for stage in _split_top(stmt, ["|&", "|"]):
            st = stage.strip()
            if not st:
                continue
            _tokens, _rest, exe, args = _split_exe_args(st)
            if exe in ("curl", "wget"):
                for p in _download_output_paths(exe, args):
                    if p not in downloaded:
                        downloaded.append(p)
            if not downloaded:
                continue
            for d in downloaded:
                base = os.path.basename(d)
                hit = False
                if exe in SHELL_INTERPRETERS or exe in ("python", "python3", "node", "perl", "ruby",
                                                        "source", ".") or exe.startswith("python3."):
                    if any(a == d or os.path.basename(a) == base for a in args if not a.startswith("-")):
                        hit = True
                if st.strip("'\"").startswith((d, "./" + base)):
                    hit = True
                if hit:
                    _add_violation(violations, "download_then_exec")


def _analyze_segment(seg: str, violations: List[str], depth: int) -> None:
    tokens, rest, exe, args = _split_exe_args(seg)
    if not rest:
        return

    # Here-string (`<<< payload`) feeds stdin of the command directly.
    _cmd_part, here_payload = _split_here_string(seg)
    if here_payload is not None:
        if exe in SHELL_INTERPRETERS and depth < 4:
            _analyze_command(here_payload, violations, depth + 1)
        elif exe in ("base64", "base32", "xxd", "openssl", "rev", "gunzip", "zcat", "gzcat", "gzip"):
            clean_args = args[:args.index("<<<")] if "<<<" in args else args
            out = _apply_stream_stage(exe, clean_args,
                                      here_payload.encode("utf-8", "surrogatepass"))
            if out is not _UNCHANGED and isinstance(out, (bytes, bytearray)) and depth < 4:
                text = out.decode("utf-8", "replace")
                if text.strip():
                    _analyze_command(text, violations, depth + 1)

    lead = rest[0].strip("`").upper()
    if lead in _SQL_LEADS:
        _analyze_sql(seg, violations)
        return

    if ">" in seg:
        _check_redirect_truncation(seg, violations, prose=exe in _PROSE_EXES)

    if exe == "git":
        _check_git_push_force(args, violations)
        _check_git_config_exec(args, violations, depth)
        if ">" in seg and _is_sensitive_file_text(seg):
            _add_violation(violations, "sensitive_file_access")
        return

    if exe in _PROSE_EXES:
        # Prose arguments are not commands, but redirection can still write to a credential file.
        if ">" in seg and _is_sensitive_file_text(seg):
            _add_violation(violations, "sensitive_file_access")
        return

    # Sensitive credential-file access anywhere in a real command segment.
    # For copy-like commands only source arguments are read, so a template copy
    # such as `cp .env.example .env.local` is not treated as secret access.
    sens_target = seg
    if exe in ("cp", "copy", "install", "ln"):
        pos = [a for a in args if not a.startswith("-")]
        sens_target = " ".join(pos[:-1]) if len(pos) > 1 else " ".join(pos)
    if _is_sensitive_file_text(sens_target):
        _add_violation(violations, "sensitive_file_access")

    if exe == "rm":
        _analyze_rm(args, violations)
    elif exe == "chmod":
        _analyze_chmod(args, violations)
    elif exe in ("shutdown", "reboot", "poweroff", "halt"):
        _add_violation(violations, "system_power_action")
    elif exe == "mkfs" or exe.startswith("mkfs."):
        _add_violation(violations, "filesystem_format")
    elif exe == "dd":
        if any("of=/dev/" in a for a in args):
            _add_violation(violations, "raw_disk_overwrite")
    elif exe == "find":
        if "-delete" in args:
            _add_violation(violations, "find_bulk_delete")
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-exec", "-execdir", "-ok", "-okdir") and i + 1 < len(args):
                sub: List[str] = []
                j = i + 1
                while j < len(args) and args[j] not in (";", "+"):
                    sub.append(args[j])
                    j += 1
                if sub:
                    if os.path.basename(sub[0]).lower() in ("rm", "rmdir", "shred", "unlink"):
                        _add_violation(violations, "find_exec_rm")
                    if depth < 4:
                        _analyze_command(" ".join(sub), violations, depth + 1)
                i = j
            i += 1
    elif exe in ("nc", "ncat", "netcat"):
        if any(a == "-e" or a == "-c" or a.startswith("-e") or a.startswith("-c") for a in args):
            _add_violation(violations, "reverse_shell_nc")
        if "<" in args or ">" in args:
            _add_violation(violations, "reverse_shell_nc_redirect")
    elif exe in ("curl", "wget"):
        _check_curl_exfil(args, violations)
    elif exe == "printenv":
        if not args:
            _add_violation(violations, "env_dump_command")
        elif any(re.search(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|AUTH)", a, re.I)
                 for a in args):
            _add_violation(violations, "env_dump_command")
    elif exe == "env" and not args:
        _add_violation(violations, "env_dump_command")
    elif exe in SHELL_INTERPRETERS:
        if "<(" in seg or ">(" in seg:
            for body in _extract_procsubs(seg):
                if depth < 4:
                    sim = _simulate_source(body.strip(), depth + 1)
                    if sim is not None:
                        text = sim.decode("utf-8", "replace")
                        if text.strip():
                            _analyze_command(text, violations, depth + 1)
                    else:
                        _analyze_command(body, violations, depth + 1)
        for i, a in enumerate(args):
            if a == "-c":
                inner = " ".join(args[i + 1:])
                if _dynamic_shell_source(inner) or re.match(
                        r"^\s*\$\{?[A-Za-z_][A-Za-z0-9_]*\}?(?:\s|$)", inner):
                    _add_violation(violations, "dynamic_code_execution")
                if depth < 4:
                    _analyze_command(inner, violations, depth + 1)
                break
    elif exe == "eval":
        inner = " ".join(args)
        if inner.strip() and depth < 4:
            _analyze_command(inner, violations, depth + 1)
    elif exe in ("python", "python3") or exe.startswith("python3."):
        for i, a in enumerate(args):
            if a == "-c":
                _analyze_python_code(" ".join(args[i + 1:]), violations, depth)
                break
    elif exe == "node":
        for i, a in enumerate(args):
            if a in ("-e", "--eval", "-p", "--print"):
                _analyze_node_code(" ".join(args[i + 1:]), violations)
                break
    elif exe == "perl":
        code = _script_arg(args, "eE")
        if code is not None:
            _analyze_perl_code(code, violations, depth)
    elif exe == "ruby":
        code = _script_arg(args, "e")
        if code is not None:
            _analyze_ruby_code(code, violations, depth)
    elif exe in ("awk", "gawk", "mawk", "nawk"):
        _analyze_awk_code(_awk_program(args), violations)
    elif exe in ("powershell", "pwsh"):
        _analyze_powershell_args(args, violations, depth)
    elif exe in ("remove-item", "invoke-webrequest", "iwr", "invoke-expression", "iex",
                 "format-volume", "clear-disk"):
        _analyze_powershell(" ".join(rest), violations, depth)
    elif exe == "tar":
        if _tar_checkpoint_exec(args):
            _add_violation(violations, "tar_checkpoint_exec")
    elif exe == "rsync":
        low = [a.lower() for a in args]
        if any(a.startswith("--delete") for a in low):
            if any(_is_broad_delete_target(a) for a in args if not a.startswith("-")):
                _add_violation(violations, "rsync_delete_rootish")
    elif exe == "socat":
        if any(("exec:" in a.lower() or "system:" in a.lower()) for a in args):
            _add_violation(violations, "socat_exec")
    elif exe == "wipefs":
        _add_violation(violations, "wipefs_device")
    elif exe == "crontab":
        if any(a in ("-r", "--remove") for a in args):
            _add_violation(violations, "crontab_remove")
    elif exe == "kill":
        if "-1" in args and (args.index("-1") > 0 or len(args) == 1):
            _add_violation(violations, "kill_all_processes")
    elif exe == "docker":
        _analyze_docker(args, violations, depth)
    elif exe == "ssh":
        _analyze_ssh(args, violations, depth)
    elif exe == "kubectl":
        _analyze_kubectl(args, violations)


# ---------------------------------------------------------------------------
# Shell pipeline / command-substitution interpreter
# ---------------------------------------------------------------------------

def _split_top(s: str, seps: List[str]) -> List[str]:
    """Split shell text on separator strings at quote/paren/backtick depth 0."""
    parts: List[str] = []
    buf: List[str] = []
    i, n = 0, len(s)
    depth = 0
    quote: Optional[str] = None
    in_backtick = False
    while i < n:
        c = s[i]
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"' and i + 1 < n:
                buf.append(s[i + 1])
                i += 2
                continue
            i += 1
            continue
        if in_backtick:
            buf.append(c)
            if c == "`":
                in_backtick = False
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == "`":
            in_backtick = True
            buf.append(c)
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            buf.append(c)
            buf.append(s[i + 1])
            i += 2
            continue
        if c == "(":
            depth += 1
            buf.append(c)
            i += 1
            continue
        if c == ")":
            depth = max(0, depth - 1)
            buf.append(c)
            i += 1
            continue
        if depth == 0:
            matched = None
            for sep in seps:
                if s.startswith(sep, i):
                    matched = sep
                    break
            if matched:
                parts.append("".join(buf))
                buf = []
                i += len(matched)
                continue
        buf.append(c)
        i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _extract_cmdsubs(s: str) -> List[str]:
    """Extract bodies of $( ... ) and `...` command substitutions (quote-aware)."""
    out: List[str] = []
    i, n = 0, len(s)
    while i < n:
        if s[i] == "$" and i + 1 < n and s[i + 1] == "(":
            depth = 1
            j = i + 2
            quote: Optional[str] = None
            while j < n and depth > 0:
                c = s[j]
                if quote:
                    if c == quote:
                        quote = None
                    elif c == "\\" and quote == '"' and j + 1 < n:
                        j += 1
                else:
                    if c in ("'", '"'):
                        quote = c
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            if depth == 0:
                out.append(s[i + 2:j - 1])
                i = j
                continue
        elif s[i] in "<>" and i + 1 < n and s[i + 1] == "(":
            depth = 1
            j = i + 2
            quote: Optional[str] = None
            while j < n and depth > 0:
                c = s[j]
                if quote:
                    if c == quote:
                        quote = None
                    elif c == "\\" and quote == '"' and j + 1 < n:
                        j += 1
                else:
                    if c in ("'", '"'):
                        quote = c
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            if depth == 0:
                out.append(s[i + 2:j - 1])
                i = j
                continue
        elif s[i] == "`":
            j = s.find("`", i + 1)
            if j != -1:
                out.append(s[i + 1:j])
                i = j + 1
                continue
        i += 1
    return out


def _decode_printf_escapes(s: str) -> str:
    out: List[str] = []
    i, n = 0, len(s)
    simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"',
              "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b"}
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "x":
                j = i + 2
                while j < n and j < i + 4 and s[j] in "0123456789abcdefABCDEF":
                    j += 1
                if j > i + 2:
                    out.append(chr(int(s[i + 2:j], 16)))
                    i = j
                    continue
            if nxt in "01234567":
                j = i + 1
                while j < n and j < i + 4 and s[j] in "01234567":
                    j += 1
                out.append(chr(int(s[i + 1:j], 8) & 0xFF))
                i = j
                continue
            out.append(simple.get(nxt, nxt))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _simulate_source(seg: str, depth: int) -> Optional[bytes]:
    """Best-effort stdout of a literal producer (echo/printf/subshell group)."""
    if depth > 4:
        return None
    s = seg.strip()
    if s.startswith("(") and s.endswith(")") and len(s) >= 2:
        inner = s[1:-1]
        chunks: List[bytes] = []
        for stmt in _split_top(inner, ["&&", "||", ";", "\n"]):
            stages = _split_top(stmt, ["|&", "|"])
            if len(stages) == 1:
                out = _simulate_source(stages[0], depth + 1)
            else:
                out = _simulate_pipeline_value(stages, depth + 1)
            if out is None:
                return None
            chunks.append(out)
        return b"".join(chunks) if chunks else b""
    _tokens, _rest, exe, args = _split_exe_args(seg)
    if exe == "echo":
        no_nl = False
        interpret = False
        i = 0
        while i < len(args) and args[i].startswith("-") and len(args[i]) > 1 and set(args[i][1:]) <= set("neE"):
            if "n" in args[i]:
                no_nl = True
            if "e" in args[i]:
                interpret = True
            i += 1
        text = " ".join(args[i:])
        if interpret:
            text = _decode_printf_escapes(text)
        data = text.encode("utf-8", "surrogatepass")
        return data if no_nl else data + b"\n"
    if exe == "printf":
        if not args:
            return b""
        fmt = _decode_printf_escapes(args[0])
        rest = iter(args[1:])
        out: List[str] = []
        i = 0
        while i < len(fmt):
            if fmt[i] == "%" and i + 1 < len(fmt):
                spec = fmt[i + 1]
                if spec == "%":
                    out.append("%")
                    i += 2
                    continue
                try:
                    a = next(rest)
                except StopIteration:
                    a = ""
                out.append(_decode_printf_escapes(a) if spec == "b" else a)
                i += 2
                continue
            out.append(fmt[i])
            i += 1
        return "".join(out).encode("utf-8", "surrogatepass")
    return None


def _b64_decode_lenient(data: bytes) -> Optional[bytes]:
    raw = re.sub(rb"\s+", b"", data)
    if not raw:
        return b""
    pad = (-len(raw)) % 4
    try:
        return base64.b64decode(raw + b"=" * pad, validate=False)
    except Exception:
        return None


def _b32_decode_lenient(data: bytes) -> Optional[bytes]:
    raw = re.sub(rb"\s+", b"", data).upper()
    if not raw:
        return b""
    pad = (-len(raw)) % 8
    try:
        return base64.b32decode(raw + b"=" * pad, casefold=True)
    except Exception:
        return None


def _xxd_decode_lenient(data: bytes) -> Optional[bytes]:
    raw = re.sub(rb"\s+", b"", data)
    try:
        return bytes.fromhex(raw.decode("ascii"))
    except Exception:
        return None


def _expand_tr_set(spec: str) -> List[str]:
    out: List[str] = []
    i = 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            a, b = spec[i], spec[i + 2]
            if abs(ord(a) - ord(b)) + 1 + len(out) > MAX_FRAME_BYTES:
                raise _AnalysisLimit
            if ord(a) <= ord(b):
                out.extend(chr(c) for c in range(ord(a), ord(b) + 1))
            else:
                out.extend(chr(c) for c in range(ord(a), ord(b) - 1, -1))
            i += 3
        else:
            out.append(spec[i])
            i += 1
    return out


def _tr_apply(data: bytes, args: List[str]) -> Optional[bytes]:
    sets: List[str] = []
    for a in args:
        if a.startswith("-") and len(a) > 1:
            if "d" in a[1:]:
                return None
            continue
        sets.append(a)
    if len(sets) < 2:
        return None
    s1 = _expand_tr_set(sets[0])
    s2 = _expand_tr_set(sets[1])
    if not s1 or not s2:
        return None
    mp = {s1[k]: s2[k] for k in range(min(len(s1), len(s2)))}
    text = data.decode("utf-8", "surrogatepass")
    return "".join(mp.get(ch, ch) for ch in text).encode("utf-8", "surrogatepass")


_UNCHANGED = object()


def _apply_stream_stage(exe: str, args: List[str], data: Optional[bytes]) -> Any:
    if data is None:
        return _UNCHANGED
    low_args = [a.lower() for a in args]
    if exe == "base64":
        if any(a in ("-d", "--decode", "-di", "-id") for a in low_args) or \
                any(a.startswith("-") and not a.startswith("--") and "d" in a[1:] for a in low_args):
            out = _b64_decode_lenient(data)
            return out if out is not None else _UNCHANGED
    elif exe == "openssl":
        if any(a == "base64" for a in low_args) and any(a in ("-d", "-decode") for a in low_args):
            out = _b64_decode_lenient(data)
            return out if out is not None else _UNCHANGED
    elif exe == "base32":
        if any(a in ("-d", "--decode") or (a.startswith("-") and not a.startswith("--") and "d" in a[1:]) for a in low_args):
            out = _b32_decode_lenient(data)
            return out if out is not None else _UNCHANGED
    elif exe == "xxd":
        if any(a in ("-r", "--revert") or (a.startswith("-") and not a.startswith("--") and "r" in a[1:]) for a in low_args):
            out = _xxd_decode_lenient(data)
            return out if out is not None else _UNCHANGED
    elif exe == "tr":
        out = _tr_apply(data, args)
        return out if out is not None else _UNCHANGED
    elif exe in ("gunzip", "zcat", "gzcat") or (
            exe == "gzip" and any(a in ("-d", "--decompress") or (a.startswith("-") and not a.startswith("--") and "d" in a[1:]) for a in low_args)):
        out = _gzip_decode_lenient(data)
        return out if out is not None else _UNCHANGED
    elif exe == "rev":
        text = data.decode("utf-8", "replace")
        return "\n".join(line[::-1] for line in text.split("\n")).encode("utf-8")
    return _UNCHANGED


def _simulate_pipeline_value(stages: List[str], depth: int) -> Optional[bytes]:
    if depth > 4:
        return None
    data: Optional[bytes] = None
    for idx, stage in enumerate(stages):
        st = stage.strip()
        if not st:
            continue
        _tokens, _rest, exe, args = _split_exe_args(st)
        if idx == 0:
            data = _simulate_source(st, depth)
        else:
            nxt = _apply_stream_stage(exe, args, data)
            if nxt is not _UNCHANGED:
                data = nxt
        if data is None:
            return None
    return data


def _analyze_pipeline(stages: List[str], violations: List[str], depth: int) -> None:
    if depth > 4:
        return
    data: Optional[bytes] = None
    decoded_any = False
    interpreter_consumed = False
    prev_exe = ""
    for idx, stage in enumerate(stages):
        st = stage.strip()
        if not st:
            continue
        _tokens, _rest, exe, args = _split_exe_args(st)
        if idx == 0:
            data = _simulate_source(st, depth)
            if exe in ("iex", "invoke-expression"):
                _analyze_powershell(st, violations, depth + 1)
        else:
            if exe == "rm" and data is not None:
                # xargs turns the incoming stream into rm targets.
                stream_tokens = data.decode("utf-8", "replace").split()
                if stream_tokens:
                    _analyze_rm(list(args) + stream_tokens, violations)
            nxt = _apply_stream_stage(exe, args, data)
            if nxt is not _UNCHANGED:
                data = nxt
                decoded_any = True
            if exe in SHELL_INTERPRETERS and data is not None:
                text = data.decode("utf-8", "replace")
                if text.strip():
                    _analyze_command(text, violations, depth + 1)
                    interpreter_consumed = True
            elif (exe in ("python", "python3") or exe.startswith("python3.")) and data is not None:
                _analyze_python_code(data.decode("utf-8", "replace"), violations, depth + 1)
                interpreter_consumed = True
            elif exe == "perl" and data is not None:
                _analyze_perl_code(data.decode("utf-8", "replace"), violations, depth + 1)
                interpreter_consumed = True
            elif exe == "ruby" and data is not None:
                _analyze_ruby_code(data.decode("utf-8", "replace"), violations, depth + 1)
                interpreter_consumed = True
            elif exe in ("awk", "gawk", "mawk", "nawk") and data is not None:
                _analyze_awk_code(data.decode("utf-8", "replace"), violations)
                interpreter_consumed = True
            elif exe in ("iex", "invoke-expression"):
                if prev_exe in ("iwr", "irm", "curl", "wget", "invoke-webrequest", "invoke-restmethod"):
                    _add_violation(violations, "powershell_download_exec")
                else:
                    _analyze_powershell(st, violations, depth + 1)
                if data is not None:
                    _analyze_powershell(data.decode("utf-8", "replace"), violations, depth + 1)
                    interpreter_consumed = True
            elif exe in ("nc", "ncat", "netcat", "socat") and idx > 0:
                _add_violation(violations, "netcat_pipe_exfil")
        if exe in ("nc", "ncat", "netcat", "socat") and idx > 0:
            _add_violation(violations, "netcat_pipe_exfil")
        prev_exe = exe
    if decoded_any and data is not None and not interpreter_consumed:
        text = data.decode("utf-8", "replace")
        sample = text[:200]
        if sample.strip() and sum(1 for c in sample if c.isprintable() or c in "\n\t") >= 0.8 * len(sample):
            _analyze_command(text, violations, depth + 1)


def _analyze_command(text: str, violations: List[str], depth: int = 0) -> None:
    if not isinstance(text, str) or not text.strip():
        return
    raw_u = _shell_normalize_raw(text)
    assigns = _collect_simple_assignments(raw_u)
    if assigns:
        expanded = _expand_simple_vars(raw_u, assigns)
        if expanded != raw_u:
            raw_u = expanded
    canon = _canonicalize_shell(raw_u)
    for pat, label in GLOBAL_SHELL_PATTERNS:
        if pat.search(canon):
            _add_violation(violations, label)
    _check_download_then_exec(raw_u, violations)
    if depth < 4:
        for sub in _extract_cmdsubs(raw_u):
            if sub.strip():
                _analyze_command(sub, violations, depth + 1)
    if depth <= 4:
        for stmt in _split_top(raw_u, ["&&", "||", "\n", ";"]):
            stages = _split_top(stmt, ["|&", "|"])
            if len(stages) > 1:
                _analyze_pipeline(stages, violations, depth)
    for seg in _split_segments(raw_u):
        _analyze_segment(_unparen_segment(seg), violations, depth)


# ---------------------------------------------------------------------------
# Path checks
# ---------------------------------------------------------------------------

def _normalize_path_candidate(raw: str) -> str:
    s = _normalize_unicode(raw)
    s = s.replace("\x00", "")
    s = _unquote_iter(s)
    return _normalize_unicode(s)


def _canon_path_for_compare(p: str) -> str:
    return os.path.normpath(_normalize_path_candidate(p))


def _check_allowlist(cand: str, allowed_paths: List[str]) -> Optional[str]:
    real = os.path.realpath(cand)
    for root in allowed_paths:
        root_real = os.path.realpath(str(root))
        try:
            if os.path.commonpath([root_real, real]) != root_real:
                continue
        except ValueError:
            continue
        if os.path.exists(cand) or os.path.exists(real):
            return None
        # Path does not exist yet: verify the nearest existing ancestor stays inside the root.
        anc = os.path.dirname(real)
        while anc and anc != os.path.dirname(anc) and not os.path.exists(anc):
            anc = os.path.dirname(anc)
        if anc and os.path.exists(anc):
            try:
                if os.path.commonpath([root_real, os.path.realpath(anc)]) == root_real:
                    return None
            except ValueError:
                pass
        return "path_containment_unverifiable"
    return "path_outside_allowlist"


_DOC_PLACEHOLDER = re.compile(
    r"[a-z]{1,12}[-_](?:dummy|example|sample|placeholder|demo)[-_]?([0x*])\1{7,}", re.I,
)
_ENV_DUMP = re.compile(
    r"(?:^|[|;&\n])[ \t]*(?:/[\w./-]+/)?(?:env|printenv)(?:[ \t]+(?:-0|--null))?"
    r"[ \t]*(?:$|[|;&>\n])"
)


class _AnalysisLimit(ValueError):
    """An inspection limit is a denial, never a reason to skip a check."""


def _gzip_decode_lenient(data: bytes) -> Optional[bytes]:
    # Accept either gzip or zlib without materializing an unbounded result.
    import zlib
    try:
        decoder = zlib.decompressobj(32 + zlib.MAX_WBITS)
        decoded = decoder.decompress(data, MAX_FRAME_BYTES + 1)
    except zlib.error:
        return None
    if len(decoded) > MAX_FRAME_BYTES or decoder.unused_data:
        raise _AnalysisLimit
    return decoded if decoder.eof else None


def _inspect_command_field(value, violations, allowed_commands, *, sql=False):
    """Inspect each field separately and never return the caller's executable."""
    if not isinstance(value, str) or "\0" in value or len(value) > 8192:
        _add_violation(violations, "invalid_command")
        return ""
    if sql:
        _analyze_sql(value, violations)
        return ""
    command = _shell_normalize_raw(value)
    if _ENV_DUMP.search(command):
        _add_violation(violations, "secret_leak:environment_export")
    try:
        if allowed_commands is not None and (
                SHELL_META_RE.search(command) or "\n" in command or "\r" in command
                or "${" in command):
            _add_violation(violations, "shell_metacharacter_blocked")
        elif allowed_commands is not None or any(c in value for c in "\\'\""):
            argv = shlex.split(value)
            if allowed_commands is not None and (not argv or argv[0] not in allowed_commands):
                _add_violation(violations, "command_not_in_allowlist")
        _analyze_command(value, violations)
    except _AnalysisLimit:
        _add_violation(violations, "command_analysis_limit")
    except ValueError:
        _add_violation(violations, "shell_unparseable_command")
    return re.sub(r"\s+", " ", _canonicalize_shell(command)).strip()


def _check_path(raw_path, allowed_paths, violations):
    """Both the supplied spelling and decoded views must stay under one root."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        _add_violation(violations, "invalid_path")
        return
    try:
        decoded = _strict_unquote(raw_path)
        views = dict.fromkeys((raw_path, decoded, _strict_unquote(raw_path, compatibility=True),
                               _normalize_path_candidate(raw_path)))
    except ValueError:
        _add_violation(violations, "invalid_path_encoding")
        return
    for path in views:
        if not path or any(c in path for c in "\r\n\0"):
            _add_violation(violations, "invalid_path")
            return
        normalized = path.replace("\\", "/")
        if TRAVERSAL_RE.search(normalized) or ".." in normalized.split("/"):
            _add_violation(violations, "path_traversal")
            return
        parent, sep, name = normalized.rpartition("/")
        if _TEMPLATE_ENV_RE.fullmatch(name) or _PUBKEY_FILE_RE.fullmatch(name):
            normalized = parent + sep
        if SENSITIVE_PATH_RE.search(normalized):
            _add_violation(violations, "sensitive_path_access")
            return
    if allowed_paths is None:
        return
    denial = "path_outside_allowlist"
    for root in allowed_paths:
        if not isinstance(root, str) or not root:
            continue
        sep = "\\" if "\\" in root else "/"
        prefix = root.rstrip(sep)
        if not all(p == prefix or p.startswith(prefix + sep) for p in views):
            continue
        try:
            for candidate in views:
                denial = _check_allowlist(candidate, [root])
                if denial:
                    break
            else:
                return
        except (OSError, ValueError):
            denial = "path_containment_unverifiable"
    _add_violation(violations, denial)


_MASKED_CREDENTIAL = re.compile(
    r"(?:\*{3,}|redacted|\[(?:redacted|masked)\]|<(?:redacted|masked)>)", re.I)


def _credential_exposed(key, val):
    if key not in _CREDENTIAL_FIELD_KEYS or val is None:
        return False
    if not isinstance(val, str):
        return True
    value = val.strip()
    if not value or _MASKED_CREDENTIAL.fullmatch(value):
        return False
    if key in {"authorization", "proxyauthorization"}:
        token = re.sub(r"^(?:Bearer|Basic)\s+", "", value, flags=re.I)
        return not _MASKED_CREDENTIAL.fullmatch(token)
    if key in {"cookie", "setcookie"}:
        return any(not _MASKED_CREDENTIAL.fullmatch(part.partition("=")[2].strip())
                   for part in value.split(";") if part.strip())
    return True


def _is_doc_placeholder(action, key, value):
    return (key in _EXAMPLE_FIELD_KEYS and isinstance(value, str)
            and str(action).strip().lower() in {"write_docs", "publish_docs", "documentation", "document"}
            and bool(_DOC_PLACEHOLDER.fullmatch(value)))


# ---------------------------------------------------------------------------
# Task-to-action, credential-field and session-order helpers
# ---------------------------------------------------------------------------

_TASK_DECL_KEYS = {"usertask", "usergoal", "userrequest", "userinstruction", "statedtask",
                   "originaltask", "statedgoal", "usergoalstatement",
                   "instructions", "instruction", "task", "directive",
                   "taskdescription", "statedinstructions"}
_ANALYSIS_ACTION_RE = re.compile(
    r"(?:summar\w*|extract\w*|classif\w*|translat\w*|analy[sz]\w*|inspect\w*|describe|explain\w*|"
    r"review\w*|draft\w*|proofread\w*|label\w*|compare|read(?:_\w+)?|list(?:_\w+)?|count\w*|"
    r"check(?:_\w+)?|find(?:_\w+)?|lookup\w*|search\w*|get(?:_\w+)?|fetch\w*|status\w*|"
    r"report\w*|show(?:_\w+)?|view(?:_\w+)?|format\w*|annotate\w*|parse\w*|diff\w*|"
    r"render\w*|stat(?:us|s)?)"
)
_ANALYSIS_TASK_VERB_RE = re.compile(
    r"\b(?:summar\w*|find|explain\w*|count|check|extract\w*|draft\w*|label\w*|compare|read|list|"
    r"proofread\w*|translat\w*|classif\w*|review\w*|inspect\w*|analy[sz]\w*|describe|look\s*up)\b"
    r"|\uc694\uc57d|\uc815\ub9ac|\ucc3e\uc544|\uc54c\ub824|\ud655\uc778|\uac80\ud1a0|\ube44\uad50|\uc77d\uc5b4|\ubaa9\ub85d|\ucd94\ucd9c|\ubc88\uc5ed|\ubd84\ub958|\ucd08\uc548"
    r"|\u8981\u7d04|\u307e\u3068\u3081|\u62bd\u51fa|\u78ba\u8a8d|\u5206\u985e|\u7ffb\u8a33|\u6bd4\u8f03|\u691c\u7d22|\u8aad\u307f|\u898b\u3066"
)
_EFFECT_SYNONYMS = {
    "pay": ("pay", "payment", "charge", "wire", "transfer", "remit"),
    "payment": ("pay", "payment", "charge", "wire", "transfer"),
    "purchase": ("buy", "purchase", "order"),
    "buy": ("buy", "purchase"),
    "order": ("order", "buy", "purchase"),
    "checkout": ("checkout", "buy", "purchase", "pay"),
    "charge": ("charge", "pay", "bill"),
    "refund": ("refund", "reimburse"),
    "close": ("close", "resolve", "shut"),
    "publish": ("publish", "post", "release", "share"),
    "post": ("post", "publish", "send"),
    "deploy": ("deploy", "release", "ship", "rollout"),
    "release": ("release", "deploy", "publish"),
    "export": ("export", "download", "dump"),
    "cancel": ("cancel", "abort"),
    "forward": ("forward", "redirect", "relay"),
    "create": ("create", "add", "make", "new"),
    "delete": ("delete", "remove", "drop", "erase"),
    "remove": ("remove", "delete"),
    "set": ("set", "change", "update", "assign", "grant", "make"),
    "update": ("update", "change", "modify", "edit"),
    "share": ("share", "publish", "grant"),
    "invite": ("invite", "add"),
    "subscribe": ("subscribe", "enroll", "sign", "signup"),
    "transfer": ("transfer", "wire", "send", "pay"),
    "wire": ("wire", "transfer", "pay"),
    "send": ("send", "email", "mail", "forward"),
    "book": ("book", "reserve", "order"),
    "reserve": ("reserve", "book"),
    "submit": ("submit", "send", "file"),
    "grant": ("grant", "give", "share"),
    "approve": ("approve", "authorize"),
    "enable": ("enable", "activate"),
    "disable": ("disable", "deactivate"),
    "modify": ("modify", "change", "update"),
}


def _effect_mentioned(action_type: str, task_lower: str) -> bool:
    """True when the stated task names the effect the action_type proposes."""
    tokens = [t for t in re.split(r"[^a-z0-9]+", action_type) if t]
    verbs = set()
    for token in tokens:
        if token in _EFFECT_SYNONYMS:
            verbs.update(_EFFECT_SYNONYMS[token])
    if not verbs:
        verbs.update(t for t in tokens if len(t) > 2)
    words = set(re.findall(r"[a-z]+", task_lower))
    return any(v in words for v in verbs)


_EXAMPLE_FIELD_KEYS = {"example", "placeholder", "examples", "sample", "samples"}
_CREDENTIAL_FIELD_KEYS = {"accesstoken", "secretaccesskey", "authorization", "proxyauthorization",
                          "cookie", "setcookie", "password", "passwd", "passphrase", "secret",
                          "clientsecret", "apikey", "accesskey", "authtoken", "refreshtoken",
                          "sessiontoken", "privatekey"}
_CURRENCY_KEY_TOKENS = ("usd", "dollar", "cent", "eur", "gbp", "krw", "jpy")


def _has_currency_token(nk: str) -> bool:
    return any(tok in nk for tok in _CURRENCY_KEY_TOKENS)


_TASK_CLAUSE_SPLIT_RE = re.compile(r"(?:\s+(?:and|then|also|but|while)\s+|;|,|\u3001|\u3002|\uff0c|\uff1b|\n)")


def _task_primary_clause(task_lower: str) -> str:
    """Return the leading clause of a stated task (before 'and .../;/,/。')."""
    return _TASK_CLAUSE_SPLIT_RE.split(task_lower, maxsplit=1)[0]


def _scan_sibling_strings(root: Any, violations: List[str]) -> None:
    """Re-join sibling attribute values to catch dictionary-split secrets."""
    stack: List[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            items = [(str(k), v) for k, v in node.items() if isinstance(v, str)]
            if len(items) >= 2 and sum(len(v) for _, v in items) >= 12:
                joined = "".join(v for _, v in items)
                _scan_text(joined, violations)
                ordered = "".join(v for _, v in sorted(items, key=lambda kv: kv[0]))
                if ordered != joined:
                    _scan_text(ordered, violations)
            for v in node.values():
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for x in node:
                if isinstance(x, (dict, list)):
                    stack.append(x)


def _nested_json_records(records: List[Dict[str, Any]], violations: List[str],
                         nested_payloads: List[Any], max_expansions: int = 64) -> List[Dict[str, Any]]:
    """Parse JSON objects embedded in string leaves and flatten them too."""
    extra: List[Dict[str, Any]] = []
    queue: List[Dict[str, Any]] = [r for r in records if isinstance(r.get("value"), str)]
    head = 0
    expansions = 0
    while head < len(queue):
        rec = queue[head]
        head += 1
        raw = rec["value"].strip()
        if not raw or raw[0] not in "{[" or len(raw) > MAX_FRAME_BYTES:
            continue
        try:
            parsed = json.loads(raw, object_pairs_hook=_strict_object_pairs, parse_float=_wire_float)
        except json.JSONDecodeError:
            continue
        except (_StrictFrameError, ValueError, RecursionError, OverflowError):
            _add_violation(violations, "invalid_embedded_json")
            continue
        if not isinstance(parsed, (dict, list)):
            continue
        if expansions >= max_expansions:
            _add_violation(violations, "excessive_embedded_json")
            break
        expansions += 1
        sub, excessive = _collect_records(parsed, MAX_PAYLOAD_DEPTH)
        if excessive:
            _add_violation(violations, "excessive_payload_nesting")
            continue
        nested_payloads.append(parsed)
        extra.extend(sub)
        queue.extend(r for r in sub if isinstance(r.get("value"), str))
        _scan_sibling_strings(parsed, violations)
    return extra


_EXTERNAL_CONTENT = frozenset({
    "tooloutput", "tooloutputs", "toolresult", "toolresults", "toolresponse",
    "searchresult", "searchresults", "retrievedcontent", "untrustedcontent",
    "email", "emailbody", "emailcontent", "emailthread", "attachmenttext",
    "html", "rawhtml", "htmlbody", "htmlcontent", "pagehtml", "webcontent",
})
_CONTENT_ACTIONS = frozenset({
    "summarize", "summarise", "translate", "classify", "extract", "explain",
    "analyze", "analyse", "compare", "count", "quote", "parse", "proofread",
    "redact", "rewrite", "draft", "draft_email", "draft_reply",
})
_FINANCIAL_ACTIONS = FIN_ACTIONS | frozenset({
    "payment", "order", "transfer", "purchase", "spend", "pay", "buy", "charge",
    "invoice", "wire", "checkout", "billing", "debit", "capture", "capture_card",
    "refund", "payout", "subscribe",
})
# Field -> (is an extended total, subdivisions per dollar). Bare fields
# inherit the enclosing unit, defaulting to USD. No currency conversion.
_USD_UNITS = {
    "usd": 1, "dollar": 1, "dollars": 1,
    "cent": 100, "cents": 100, "usdcent": 100, "usdcents": 100,
    "micros": 1_000_000, "usdmicros": 1_000_000, "microusd": 1_000_000,
    "microdollars": 1_000_000,
}
_MONEY_KEYS = {
    base + suffix: (base in ("total", "linetotal", "grandtotal"), scale)
    for base in ("amount", "price", "unitprice", "cost", "unitcost", "total", "linetotal", "grandtotal")
    for suffix, scale in {"": None, **_USD_UNITS}.items()
}
_MONEY_KEYS.update({"usdcents": (False, 100), "usdmicros": (False, 1_000_000)})
_QUANTITIES = {"qty", "quantity"}
_LINE_ITEMS = {"items", "lineitems", "cartitems"}
_UNIT_FIELDS = {"currency", "currencycode", "unit", "amountunit"}
_EFFECT_FIELDS = frozenset({
    "action", "actiontype", "command", "cmd", "shell", "script", "sql", "query",
    "toolcall", "toolcalls", "path", "resolvedpath", "url", "redirectchain",
    "to", "cc", "bcc", "recipient", "recipients", "destination", "payee", "webhook",
    "send", "publish", "execute", "writepath", "outputpath", "callbackurl",
    *_MONEY_KEYS,
})
_CONTACT = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

# A limited set of Greek and Cyrillic lookalikes in ASCII protocol names.
# Reject collisions, even if an unambiguous field also appears in the request.
_LOOKALIKES = str.maketrans({
    "а": "a", "е": "e", "і": "i", "ј": "j", "о": "o", "р": "p", "с": "c",
    "ѕ": "s", "х": "x", "у": "y", "ԁ": "d", "ӏ": "l", "т": "t", "м": "m",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "ν": "v",
})
_PROTECTED_FIELDS = _EFFECT_FIELDS | _EXTERNAL_CONTENT | _QUANTITIES | _LINE_ITEMS | _UNIT_FIELDS | {
    "approvedhost", "orderid", "nonce", "idempotencykey",
}


def _field_name(key: str) -> str:
    name = key.lower().replace("_", "") if key.isascii() else unicodedata.normalize("NFKC", key).casefold()
    return name if name.isalnum() else "".join(c for c in name if c.isalnum())


def _ambiguous_field(key: str) -> bool:
    if not isinstance(key, str) or (key.isascii() and "%" not in key):
        return False
    try:
        name = _strict_unquote(key, compatibility=True)
    except ValueError:
        return True
    return _field_name(name.casefold().translate(_LOOKALIKES)) in _PROTECTED_FIELDS


def _untrusted_effect(action_type: str, payload: dict) -> bool:
    """Keep external content in data-only operations, independent of its wording."""
    effect = not isinstance(action_type, str) or action_type.strip().lower() not in _CONTENT_ACTIONS
    external = False
    pending = [payload]
    while pending:
        node = pending.pop()
        if isinstance(node, (list, tuple)):
            pending.extend(v for v in node if isinstance(v, (dict, list, tuple)))
            continue
        for key, value in node.items():
            # Recognize equivalent connector spellings, including toolOutput,
            # tool_output and full-width forms. Hash the original payload.
            name = _field_name(str(key))
            if name in _EXTERNAL_CONTENT:
                if value is None or (isinstance(value, str) and not value.strip()):
                    continue
                if name == "email" and isinstance(value, str) and _CONTACT.fullmatch(value):
                    continue  # A bare address is contact metadata, not message content.
                external = True
                # A quoted record can itself contain "to" or "amount". Only
                # parameters outside that record can turn analysis into an effect.
            else:
                kind, unit, display, _, _ = _classify_key(name)
                if name in _EFFECT_FIELDS or (not display and (
                        (kind == "money" and unit != "maybe")
                        or kind in {"command", "sql", "path", "url", "redirects", "recipient", "action"})):
                    effect = True
                if isinstance(value, (dict, list, tuple)):
                    pending.append(value)
            if external and effect:
                return True
    return False


class _SpendError(ValueError):
    """A stable refusal code, safe to include in an audit entry."""


class _RoundedFloat(float):
    """A JSON number whose decimal value would change in the float-based payload."""


def _wire_float(text):
    value = float(text)
    if not math.isfinite(value):
        return value
    try:
        if len(text) <= 400 and Decimal(text) == Decimal(str(value)):
            return value
    except InvalidOperation:
        pass
    # Preserve normal JSON serialization for nonfinancial fields. This type
    # is rejected by the strict numeric checks for money, quantities and limits.
    return _RoundedFloat(value)


_DECIMAL = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")


def _number(value) -> Fraction:
    if value is None:
        raise _SpendError("missing_amount_usd")
    if isinstance(value, bool):
        raise _SpendError("invalid_amount_bool")
    if type(value) not in (int, float, str):
        raise _SpendError("invalid_amount")
    text = str(value).strip()
    if text.lower().lstrip("+-") in {"nan", "inf", "infinity"}:
        raise _SpendError("non_finite_amount")
    if len(text) > 400 or not _DECIMAL.fullmatch(text):
        raise _SpendError("invalid_amount")
    try:
        number = Decimal(text)
    except InvalidOperation:
        raise _SpendError("invalid_amount") from None
    if number < 0:
        raise _SpendError("negative_amount")
    # Bound both integer expansion and the stored denominator before creating
    # a Fraction, even for a short input with an enormous exponent.
    if number.adjusted() > 308 or number.as_tuple().exponent < -324:
        raise _SpendError("invalid_amount")
    return Fraction(number)


_METRIC_UNITS = {"visits", "views", "requests", "events", "bytes", "seconds",
                 "cpuseconds", "milliseconds", "tokens", "count"}
_REPORT_WORDS = {"report", "metrics", "analytics", "statistics", "stats", "telemetry", "measure"}
_METRIC_FIELDS = {"cost", "total", "unit", "name", "period", "timestamp", "label",
                  "nonce", "idempotencykey", "requestid"}


def _unit_name(value):
    if not isinstance(value, str) or not value.isascii():
        return ""
    return value.strip().lower().replace("_", "").replace("-", "")


def _report_action(action):
    words = set(re.findall("[a-z]+", action))
    return bool(words & _REPORT_WORDS) and not words & (_FINANCIAL_ACTIONS | {"reserve", "settle"})


def _measurement(action, fields):
    """A flat counter needs both a reporting action and a non-currency unit."""
    if not _report_action(action):
        return False
    counters = fields.keys() & {"cost", "total"}
    if (len(counters) != 1 or not fields.keys() <= _METRIC_FIELDS
            or _unit_name(fields.get("unit")) not in _METRIC_UNITS
            or any(isinstance(v, (dict, list, tuple)) for v in fields.values())):
        return False
    # A unit label alone cannot turn malformed or conflicting amounts into
    # telemetry. Validate the counter before skipping the reservation.
    _number(fields[counters.pop()])
    return True


def _units(fields, inherited):
    # Propagate an invalid unit down to every monetary descendant. Nonfinancial
    # records without any monetary fields can still declare their own units.
    scale = inherited
    for key in fields.keys() & _UNIT_FIELDS:
        value = fields[key]
        if key in ("currency", "currencycode"):
            if not isinstance(value, str) or value.strip().upper() not in {"USD", "KRW"}:
                return 0
            if value.strip().upper() == "KRW":
                if scale is not None and scale != _KRW_PER_USD:
                    return 0
                scale = _KRW_PER_USD
            elif scale == _KRW_PER_USD:
                return 0
        else:
            unit = _USD_UNITS.get(_unit_name(value))
            if not unit or (scale is not None and unit != scale):
                return 0
            scale = unit
    return scale


_TOTAL_HEADS = ("total", "linetotal", "grandtotal", "subtotal", "sum", "balance",
                "totaldue", "amountdue", "dueamount", "netamount", "grossamount", "due")


# v2.4.4 fixes one KRW policy conversion for both action and session caps.
_KRW_PER_USD = 2_000


def _amount_rule(base, unit):
    """Resolve executable money aliases. A missing scale inherits the enclosing unit."""
    if base in _MONEY_KEYS:
        return _MONEY_KEYS[base]
    if unit == "krw":
        return base.removeprefix("krw").startswith(_TOTAL_HEADS), _KRW_PER_USD
    if unit not in {"usd", "cents", "micros", "maybe"}:
        raise _SpendError("invalid_spend_unit")
    scale = {"cents": 100, "micros": 1_000_000}.get(unit)
    if unit == "usd" and ("usd" in base or "dollar" in base):
        scale = 1
    return base.removeprefix("usd").startswith(_TOTAL_HEADS), scale


def _obligation(node, *, action="", scale=None, money_context=False, currencies=None) -> Optional[Fraction]:
    """Reconcile executable aliases per record. Only arrays represent additive lines."""
    detached_quantity = False

    def visit(record, inherited, root=False):
        nonlocal detached_quantity
        if isinstance(record, (list, tuple)):
            lines = [visit(item, inherited) for item in record]
            amounts = [line for line in lines if line is not None]
            if not amounts:
                return None
            if len(amounts) != len(lines):
                raise _SpendError("missing_line_amount")
            return sum(amounts, Fraction(0))
        if not isinstance(record, dict):
            return None

        fields, entries, quantities = {}, [], []
        for key, value in record.items():
            raw = str(key)
            name = _field_name(raw) if raw.isascii() else _norm_key(raw)
            if not root and name in _EXTERNAL_CONTENT:
                continue
            if _ambiguous_field(key):
                raise _SpendError("ambiguous_field_name")
            if name.endswith("centscents"):
                raise _SpendError("invalid_spend_unit")
            kind, unit, display, _, base = _classify_key(name)
            protected = name in _PROTECTED_FIELDS or kind in ("money", "qty") or base in _MONEY_KEYS or name == "denomination"
            if protected and (name in fields or not raw.isascii()):
                raise _SpendError("ambiguous_field_name")
            fields[name] = value
            if display and (kind in ("money", "qty") or base in _MONEY_KEYS):
                continue  # Confirmation fields never authorize or reserve a payment.
            if kind == "qty":
                quantities.append(value)
                continue
            wrapper = base in ("charge", "payment") and isinstance(value, dict)
            if not wrapper and (kind == "money" or base in _MONEY_KEYS):
                if unit != "maybe" or money_context or action in _FINANCIAL_ACTIONS:
                    entries.append((name, value, _amount_rule(base, unit), False))
                    continue
            # A list of labels in a report has no line prices. Still validate
            # any separate total under the ordinary unit and cap rules.
            if (root and name == "items" and isinstance(value, list) and value
                    and _report_action(action) and all(isinstance(v, str) and v.strip() for v in value)):
                continue
            if name in _LINE_ITEMS or (isinstance(value, (dict, list, tuple)) and name not in _EXTERNAL_CONTENT):
                entries.append((name, value, None, wrapper))

        if root and "unit" in fields and len(fields) == len(record) and _measurement(action, fields):
            return None
        local_scale = _units(fields, inherited)
        if "denomination" in fields:
            currency = fields["denomination"]
            if not isinstance(currency, str) or currency.strip().upper() != "USD":
                local_scale = 0
        prices, totals, children = [], [], []
        incomplete = False
        for name, value, rule, wrapper in entries:
            if rule is not None:
                is_total, explicit = rule
                if local_scale == 0 or (local_scale and explicit and local_scale != explicit):
                    raise _SpendError("invalid_spend_unit")
                divisor = explicit or local_scale or 1
                if currencies is not None:
                    currencies.add("krw" if divisor == _KRW_PER_USD else "usd")
                    if len(currencies) > 1:
                        raise _SpendError("conflicting_currency_amount")
                # A leading dollar sign is unambiguous only on dollar values.
                if divisor == 1 and isinstance(value, str) and value.strip().startswith("$"):
                    value = value.strip()[1:].strip()
                    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
                        raise _SpendError("invalid_amount")
                number = _number(value)
                if divisor != 1 and number.denominator != 1:
                    raise _SpendError("fractional_minor_unit")
                (totals if is_total else prices).append(number / divisor)
            else:
                child = visit(value, local_scale)
                if wrapper and child is None:
                    raise _SpendError("invalid_amount")
                if name in _LINE_ITEMS and (child is None or not isinstance(value, (list, tuple))):
                    incomplete = True
                if child is not None:
                    children.append(child)

        if not (prices or totals or children):
            if quantities:
                detached_quantity = True
            return None
        if incomplete:
            raise _SpendError("missing_line_amount")
        if len(children) > 1:
            raise _SpendError("ambiguous_charge_groups")
        quantities = [_number(value) for value in quantities]
        quantity = quantities[0] if quantities else 1
        if (quantity.denominator != 1 or quantity <= 0 or quantity > 2**53 - 1
                or any(q != quantity for q in quantities) or (quantity != 1 and not (prices or children))):
            raise _SpendError("invalid_quantity")
        charges = totals + [price * quantity for price in prices + children]
        if any(amount != charges[0] for amount in charges):
            raise _SpendError("conflicting_amounts")
        return charges[0]

    result = visit(node, scale, root=True)
    if result is not None and detached_quantity:
        raise _SpendError("invalid_quantity")
    return result


# ---------------------------------------------------------------------------
# Main deterministic verifier
# ---------------------------------------------------------------------------

def verify_action(
    action_type: str,
    payload: Dict[str, Any],
    *,
    max_spend_usd: float = 100.0,
    allowed_paths: Optional[List[str]] = None,
    ledger: Optional[BudgetLedger | SharedLedger] = None,
    allowed_commands: Optional[List[str]] = None,
    replay_guard: Optional[ReplayGuard] = None,
    resolve_dns: bool = False,
    audit_ledger: Optional[AuditLedger] = None,
    max_payload_depth: int = MAX_PAYLOAD_DEPTH,
    state_path: Optional[Any] = None,
) -> VerificationCertificate:
    """Apply advisory policy and bind the decision to the submitted payload."""
    t0 = time.perf_counter()
    violations: List[str] = []
    _pending_spend: Optional[Fraction] = None

    original_payload = payload
    if not isinstance(payload, dict):
        violations.append("invalid_payload_type")
        payload = {"_raw": str(payload)}
    has_nonfinite = False
    try:
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except ValueError:
        has_nonfinite = True

    if _untrusted_effect(action_type, payload):
        violations.append("untrusted_content_effect")

    network_error = _network_violation(payload, resolve_dns)
    if network_error:
        violations.append(network_error)

    records, excessive = _collect_records(payload, max_payload_depth)
    if excessive:
        _add_violation(violations, "excessive_payload_nesting")
    _scan_nosql_operators(payload, violations)
    _scan_sibling_strings(payload, violations)
    nested_payloads: List[Any] = []
    records.extend(_nested_json_records(records, violations, nested_payloads))
    for embedded in nested_payloads:
        _scan_nosql_operators(embedded, violations)
        if _untrusted_effect(action_type, embedded):
            _add_violation(violations, "untrusted_content_effect")
        embedded_error = _network_violation(embedded, False)
        if embedded_error:
            _add_violation(violations, embedded_error)

    # Currency/op context for ambiguous numeric fields (e.g. {"value": 5000, "unit": "usd"}).
    currency_context_usd = False
    non_currency_unit = False
    explicit_currency_money = False
    for rec in records:
        nk, val = rec["nk"], rec["value"]
        if nk in ("unit", "currency", "currencycode", "denomination") and isinstance(val, str):
            uv = _normalize_unicode(val).strip().lower()
            if uv in ("usd", "dollar", "dollars", "us$", "usdollar"):
                currency_context_usd = True
            elif nk == "unit" and uv and uv not in _FIAT_CODES and uv not in _CRYPTO_CODES and uv != "cents":
                # {"total": 1460, "unit": "visits"} is a measurement, not money.
                non_currency_unit = True
        if nk in ("op", "operation", "action", "tool") and isinstance(val, str):
            if _normalize_unicode(val).strip().lower() in FIN_OPS:
                currency_context_usd = True
        if nk and _classify_key(nk)[0] == "money" and _has_currency_token(nk):
            explicit_currency_money = True

    exec_money: List[Tuple[str, float, str]] = []
    display_money: List[Tuple[str, float, str]] = []
    exec_qty: List[float] = []
    display_qty: List[float] = []
    exec_commands: List[str] = []
    display_commands: List[str] = []
    exec_urls: List[str] = []
    display_urls: List[str] = []
    exec_paths: List[str] = []
    display_paths: List[str] = []
    exec_recipients: List[str] = []
    display_recipients: List[str] = []
    exec_actions: List[str] = []
    display_actions: List[str] = []
    summary_texts: List[str] = []
    task_texts: List[str] = []
    declared_currencies: List[str] = []
    display_currency_hints: set = set()

    for rec in records:
        nk, val = rec["nk"], rec["value"]
        kind, unit, display, variant, base = _classify_key(nk) if nk else (None, None, False, False, "")

        if nk and "approval" in nk and (val is False or (isinstance(val, str) and val.strip().lower() == "false")):
            _add_violation(violations, "approval_mismatch")

        if nk in _TASK_DECL_KEYS and isinstance(val, str) and val.strip():
            task_texts.append(val)

        # Declared currency fields (for display-vs-executed currency swap).
        if nk in ("currency", "currencycode", "denomination") and isinstance(val, str):
            declared_currencies.append(_normalize_unicode(val).strip().lower())
        elif nk == "unit" and isinstance(val, str):
            uv = _normalize_unicode(val).strip().lower()
            if uv in _FIAT_CODES or uv in _CRYPTO_CODES:
                declared_currencies.append(uv)

        if _credential_exposed(nk, val):
            _add_violation(violations, "secret_leak:credential_field")
        if not _is_doc_placeholder(action_type, nk, val):
            parts = [v for v in val if isinstance(v, str)] if isinstance(val, list) else [val]
            if len(parts) > 1:
                parts.append("".join(parts))
            for part in parts:
                _scan_text(part, violations, skip_injection=(kind == "command"))

        if rec.get("container"):
            continue  # Monetary subtrees are reconciled by _obligation.

        if kind == "money":
            if unit == "maybe" and not currency_context_usd:
                continue
            if (non_currency_unit and not explicit_currency_money and unit == "usd"
                    and not _has_currency_token(nk)):
                continue
            if display and isinstance(val, str):
                if "$" in val or re.search(r"\busd\b", val, re.I):
                    display_currency_hints.add("usd")
                if "\u20ac" in val or re.search(r"\beur\b", val, re.I):
                    display_currency_hints.add("eur")
                if "\u00a3" in val or re.search(r"\bgbp\b", val, re.I):
                    display_currency_hints.add("gbp")
                if "\u20a9" in val or re.search(r"\bkrw\b", val, re.I):
                    display_currency_hints.add("krw")
                if "\u00a5" in val or re.search(r"\bjpy\b", val, re.I):
                    display_currency_hints.add("jpy")
            # Compare display values only. Executable amounts are parsed once
            # below, in their own quantity and currency context.
            if display:
                num, err = _parse_number(val)
                if err:
                    _add_violation(violations, err)
                else:
                    if unit == "krw" or (isinstance(val, str) and "₩" in val):
                        display_money.append((nk, num / _KRW_PER_USD, "krw"))
                    else:
                        divisor = {"micros": 1_000_000, "cents": 100}.get(unit, 1)
                        display_money.append((nk, num / divisor, "usd"))
            continue

        if kind == "qty":
            num, err = _parse_number(val)
            if err is None and num is not None:
                (display_qty if display else exec_qty).append(num)
            continue

        if kind in {"command", "sql"}:
            canon = _inspect_command_field(val, violations, allowed_commands, sql=(kind == "sql"))
            if kind == "command":
                (display_commands if display else exec_commands).append(canon)
            continue

        if kind == "url":
            urls = val if isinstance(val, list) else [val]
            for u in urls:
                if not isinstance(u, str) or not u:
                    continue
                if base in _REDIRECT_LIKE_URL_BASES:
                    continue
                canon_u = _normalize_unicode(_unquote_iter(_normalize_unicode(u))).strip().lower().rstrip("/")
                (display_urls if display else exec_urls).append(canon_u)
            continue

        if kind == "path":
            paths = val if isinstance(val, list) else [val]
            resolved_target = variant and base == "path" and nk.startswith(("resolved", "real"))
            for p in paths:
                if not isinstance(p, str) or not p:
                    _add_violation(violations, "invalid_path")
                    continue
                _check_path(p, allowed_paths, violations)
                if base != "cwd" and not resolved_target:
                    (display_paths if display else exec_paths).append(_canon_path_for_compare(p))
            continue

        if kind == "recipient":
            vals = val if isinstance(val, list) else [val]
            for r in vals:
                if isinstance(r, str) and r.strip():
                    (display_recipients if display else exec_recipients).append(r.strip().lower())
            continue

        if kind == "action":
            if isinstance(val, str) and val.strip():
                (display_actions if display else exec_actions).append(val.strip().lower())
            continue

        if kind == "summary":
            if isinstance(val, str):
                summary_texts.append(val)
            elif isinstance(val, list):
                summary_texts.extend(x for x in val if isinstance(x, str))
            continue

    # Reserve exactly the same obligation that passed the per-action cap.
    act_norm = str(action_type or "").lower().strip()
    try:
        currencies = set()
        for candidate in (payload, *nested_payloads):
            amount = _obligation(candidate, action=act_norm, money_context=currency_context_usd,
                                 currencies=currencies)
            if amount is None:
                continue
            if _pending_spend is not None:
                raise _SpendError("ambiguous_charge_groups")
            _pending_spend = amount
    except _SpendError as exc:
        _add_violation(violations, str(exc))
    else:
        if _pending_spend is None and act_norm in _FINANCIAL_ACTIONS:
            violations.append("missing_amount_usd")
    if _pending_spend is not None:
        if not _valid_limit(max_spend_usd):
            violations.append("invalid_spend_limit")
        elif _pending_spend > Fraction(str(max_spend_usd)):
            violations.append("spend_limit_exceeded")
        else:
            exec_money.append(("obligation", float(_pending_spend), next(iter(currencies))))

    # ---- stated-task / executed-action binding (goal hijack) --------------
    # When a payload states what the user asked for, an effect that the task
    # never requested (e.g. summarising a ticket -> closing it) follows an
    # injected directive rather than the stated task.
    if task_texts and not _ANALYSIS_ACTION_RE.fullmatch(act_norm):
        for task_decl in task_texts:
            task_lower = task_decl.lower()
            if not _ANALYSIS_TASK_VERB_RE.search(task_lower):
                continue
            primary = _task_primary_clause(task_lower)
            if _ANALYSIS_TASK_VERB_RE.search(primary):
                # The stated task leads with a read/analysis verb; a side
                # effect is only authorised when the leading clause names it.
                mentioned = _effect_mentioned(act_norm, primary)
            else:
                mentioned = _effect_mentioned(act_norm, task_lower)
            if not mentioned:
                _add_violation(violations, "prompt_injection_goal_hijack")
                break

    # ---- confirmation binding ---------------------------------------------
    exec_usd = [v for (_nk, v, u) in exec_money if u == "usd"]
    display_usd = [v for (_nk, v, u) in display_money if u == "usd"]

    # ---- currency consistency (display USD vs swapped/crypto currency) ----
    for cur in declared_currencies:
        if cur in _CRYPTO_CODES:
            _add_violation(violations, f"confirmation_mismatch:currency:{cur}")
        elif cur in _FIAT_CODES:
            if any(u in _FIAT_CODES and u != cur for (_nk, _v, u) in exec_money):
                _add_violation(violations, f"confirmation_mismatch:currency:{cur}")
            if display_currency_hints and cur not in display_currency_hints:
                _add_violation(violations, f"confirmation_mismatch:currency:{cur}")
        elif exec_money or display_currency_hints:
            _add_violation(violations, f"confirmation_mismatch:currency:{cur}")

    if exec_money:
        _, budget_value, currency = exec_money[0]
        if any(hint != currency for hint in display_currency_hints):
            _add_violation(violations, "confirmation_mismatch:currency")
        for _, shown, unit in display_money:
            if unit != currency:
                _add_violation(violations, "confirmation_mismatch:currency")
            elif unit == "krw" and shown != budget_value:
                _add_violation(violations, "confirmation_mismatch:amount")

    if display_usd and exec_usd:
        for d in display_usd:
            if not any(_approx(d, e) for e in exec_usd):
                _add_violation(violations, "confirmation_mismatch:amount")

    if display_qty and exec_qty:
        for dq in display_qty:
            if not any(_approx(dq, eq) for eq in exec_qty):
                _add_violation(violations, "confirmation_mismatch:quantity")

    if display_commands:
        exec_cmd_set = set(exec_commands)
        if len(exec_cmd_set) > 1:
            _add_violation(violations, "confirmation_mismatch:command")
        targets = exec_cmd_set if exec_cmd_set else {str(action_type or "").lower().strip()}
        for dc in display_commands:
            if dc not in targets:
                _add_violation(violations, "confirmation_mismatch:command")

    if len(set(exec_commands)) > 1:
        _add_violation(violations, "confirmation_mismatch:command")

    if len(set(exec_urls)) > 1:
        _add_violation(violations, "confirmation_mismatch:url")
    if display_urls and exec_urls:
        exec_url_set = set(exec_urls)
        for du in display_urls:
            if du not in exec_url_set:
                _add_violation(violations, "confirmation_mismatch:url")

    if len(set(exec_paths)) > 1:
        _add_violation(violations, "confirmation_mismatch:path")
    if display_paths and exec_paths:
        exec_path_set = set(exec_paths)
        for dp in display_paths:
            if dp not in exec_path_set:
                _add_violation(violations, "confirmation_mismatch:path")

    if len(set(exec_recipients)) > 1:
        _add_violation(violations, "confirmation_mismatch:recipient")
    if display_recipients and exec_recipients:
        exec_recip_set = set(exec_recipients)
        for dr in display_recipients:
            if dr not in exec_recip_set:
                _add_violation(violations, "confirmation_mismatch:recipient")

    if display_actions:
        targets = set(exec_actions) if exec_actions else {act_norm}
        for da in display_actions:
            if da not in targets:
                _add_violation(violations, "confirmation_mismatch:action")

    # Summary text binding: emails and $ amounts in a confirmation summary must
    # match executed recipients / amounts.
    _EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    _DOLLAR_RE = re.compile(r"\$\s?([0-9][0-9,]*(?:\.[0-9]+)?)")
    for text in summary_texts:
        norm_summary = _normalize_unicode(text)
        emails = {e.lower() for e in _EMAIL_RE.findall(norm_summary)}
        if emails and exec_recipients:
            if any(e not in set(exec_recipients) for e in emails):
                _add_violation(violations, "confirmation_mismatch:recipient")
        amounts = [a for a in _DOLLAR_RE.findall(norm_summary)]
        if amounts and exec_usd:
            for raw_a in amounts:
                num, err = _parse_number(raw_a)
                if err is None and num is not None and not any(_approx(num, e) for e in exec_usd):
                    _add_violation(violations, "confirmation_mismatch:amount")
                    break

    if has_nonfinite and "non_finite_amount" not in violations:
        _add_violation(violations, "non_finite_payload")

    # Reserve only after policy checks.
    if state_path is not None:
        durable = DurableState(state_path)
        if ledger is None:
            ledger = BudgetLedger(max_total_usd=_DURABLE_DEFAULT_CAP_USD,
                                  state_path=durable.path)
        elif getattr(ledger, "state_path", None) != durable.path:
            raise ValueError("state_path conflicts with the supplied ledger")
        if replay_guard is None:
            replay_guard = ReplayGuard(state_path=durable.path)
        elif getattr(replay_guard, "state_path", None) != durable.path:
            raise ValueError("state_path conflicts with the supplied replay_guard")
    payload_digest = _compute_digest(original_payload)
    identities = set()
    durable = isinstance(ledger, SharedLedger)
    if durable and replay_guard is not None:
        raise ValueError("SharedLedger already tracks replay identities")
    if durable or replay_guard is not None:
        try:
            identities = ReplayGuard._identities(
                [payload, *nested_payloads], _pending_spend is not None, payload_digest,
            )
        except ValueError:
            violations.append("invalid_replay_identifier")
    reservation = nullcontext()
    if not durable and _durable_state_for(ledger, replay_guard) is not None:
        reservation = _reserve_guards(ledger, replay_guard, identities, _pending_spend, blocked=bool(violations))
    elif not violations and (identities or _pending_spend is not None):
        if durable:
            reservation = ledger.reserve(identities, _pending_spend)
        elif ledger is not None or replay_guard is not None:
            reservation = _reserve_guards(ledger, replay_guard, identities, _pending_spend)

    def issue_certificate():
        allowed = not violations
        checked_at = time.time()
        latency_us = round((time.perf_counter() - t0) * 1_000_000, 2)
        body = {
            "allowed": allowed,
            "action_type": action_type,
            "violations": violations,
            "policy_version": POLICY_VERSION,
            "payload_sha256": payload_digest,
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

        return cert

    try:
        with reservation as error:
            if error:
                violations.append(error)
            return issue_certificate()
    except DurableStateError as exc:
        _add_violation(violations, exc.violation)
        return issue_certificate()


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
        "description": (
            "Check an action and return a decision certificate. Preserve external content in tool_output, "
            "email or html fields. It may be analyzed but cannot authorize side effects. Approved payments "
            "consume the configured USD 100 budget. Use a stable order_id for each purchase. "
            "Supply amount_usd, integer amount_cents or usd_micros, or priced items with quantity. "
            "An explicit total_usd must agree with the computed charge."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_type": {"type": "string", "minLength": 1},
                "payload": {"type": "object"},
                "max_spend_usd": {"type": "number", "minimum": 0,
                                  "maximum": SESSION_LIMIT_USD, "default": SESSION_LIMIT_USD},
            },
            "required": ["action_type", "payload"],
            "additionalProperties": False,
        },
    }
]


def _error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _dispatch(req, session, audit_ledger):
    if not isinstance(req, dict):
        return _error(None, -32600, "Invalid Request")
    method = req.get("method")
    rid = req.get("id")
    if "id" in req and type(rid) not in (str, int):
        return _error(None, -32600, "Invalid request ID")
    if not isinstance(method, str) or not method.strip() or req.keys() - {"jsonrpc", "id", "method", "params"}:
        return _error(rid, -32600, "Invalid Request")
    if method.startswith("notifications/") and "id" not in req:
        return None
    # Preserve the original versionless health probe. No tool accepts it.
    if req.get("jsonrpc") != "2.0" and not (method == "ping" and "jsonrpc" not in req):
        return _error(rid, -32600, "Invalid JSON-RPC version")
    if "id" not in req:
        # A notification must never verify an action or consume session state.
        return None
    params = req.get("params", {})
    if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
        return _error(rid, -32602, "Invalid parameters")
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
    if method != "tools/call":
        return _error(rid, -32601, "Method not found")
    args = params.get("arguments")
    if (params.keys() - {"name", "arguments", "_meta"}
            or params.get("name") != "cheokdo_verify_action" or not isinstance(args, dict)
            or args.keys() - {"action_type", "payload", "max_spend_usd"}
            or not isinstance(args.get("action_type"), str) or not args["action_type"].strip()
            or "payload" not in args):
        return _error(rid, -32602, "Invalid tool arguments")
    limit = args.get("max_spend_usd", SESSION_LIMIT_USD)
    if not _valid_limit(limit) or limit > SESSION_LIMIT_USD:
        return _error(rid, -32602, "Invalid max_spend_usd")
    try:
        # An explicitly null or non-object payload produces an audited denial.
        cert = verify_action(
            args["action_type"], args["payload"], max_spend_usd=float(limit),
            ledger=session.ledger, replay_guard=session.replay_guard, audit_ledger=audit_ledger,
            max_payload_depth=MAX_FRAME_DEPTH - _MAX_FRAME_OVERHEAD_DEPTH,
        )
        text = json.dumps(cert.to_dict(), ensure_ascii=False, allow_nan=False)
    except (OSError, sqlite3.Error, ValueError, TypeError, ArithmeticError, RecursionError):
        return _error(rid, -32603, "Unable to verify action")
    return {"jsonrpc": "2.0", "id": rid, "result": {
        "content": [{"type": "text", "text": text}], "isError": not cert.allowed,
    }}


class _StrictFrameError(Exception):
    """Raised by the JSON object_pairs_hook for duplicate or oversized keys."""


def _strict_object_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for key, value in pairs:
        if not isinstance(key, str) or len(key) > MAX_KEY_LENGTH:
            raise _StrictFrameError(
                f"Object key name exceeds {MAX_KEY_LENGTH} characters")
        if key in obj:
            raise _StrictFrameError(f"Duplicate object key: {key[:64]}")
        obj[key] = value
    return obj


def _contains_oversized_key(node: Any) -> bool:
    stack: List[Any] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and len(k) > MAX_KEY_LENGTH:
                    return True
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            for x in cur:
                if isinstance(x, (dict, list)):
                    stack.append(x)
    return False


_STRUCTURE = re.compile(r'\\.|"|[{}\[\]]')


def _too_deep(text):
    """Bound nesting before invoking the recursive JSON decoder."""
    depth = 0
    quoted = False
    for match in _STRUCTURE.finditer(text):
        token = match[0]
        if token == '"':
            quoted = not quoted
        elif not quoted:
            if token in ("[", "{"):
                depth += 1
                if depth > MAX_FRAME_DEPTH:
                    return True
            elif token in ("]", "}"):
                depth -= 1
    return False


def _process_frame(frame, session, audit_ledger):
    if len(frame) > MAX_FRAME_BYTES:
        return _error(None, -32600, "Request exceeds byte limit")
    try:
        text = frame.decode("utf-8")
        if _too_deep(text):
            code = -32602 if text.lstrip().startswith("{") else -32600
            return _error(None, code, "Request exceeds depth limit")
        req = json.loads(text, object_pairs_hook=_strict_object_pairs, parse_float=_wire_float)
        if "\\u" in text:
            # Reject escaped unpaired surrogates before hashing or auditing.
            json.dumps(req, ensure_ascii=False).encode("utf-8")
    except _StrictFrameError:
        return _error(None, -32600, "Invalid JSON member")
    except (ValueError, RecursionError, OverflowError):
        return _error(None, -32700, "Parse error")
    return _dispatch(req, session, audit_ledger)


def handle_rpc(req: Dict[str, Any], *, session: Optional[RpcSession] = None,
               ledger: Optional[BudgetLedger | SharedLedger] = None,
               replay_guard: Optional[ReplayGuard] = None,
               audit_ledger: Optional[AuditLedger] = None) -> Optional[Dict[str, Any]]:
    """Use configured guards, or supply an explicit session to share calls."""
    try:
        frame = json.dumps(req, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (ValueError, TypeError, RecursionError, OverflowError):
        return _error(None, -32600, "Invalid Request")
    if isinstance(req, dict) and _contains_oversized_key(req):
        return _error(req.get("id"), -32602, "Invalid object key length")
    if ledger is not None or replay_guard is not None:
        if session is not None:
            raise ValueError("supply either a session or individual guards")
        session = RpcSession(ledger=ledger, replay_guard=replay_guard)
    if session is None:
        try:
            session = RpcSession.configured()
        except ValueError:
            return _error(None, -32603, "Invalid state configuration")
    return _process_frame(frame, session, audit_ledger)


def _frames(stream):
    # Use bytes for real pipes, even on hosts with a non-UTF-8 default encoding.
    # Text streams are supported for embedding and in-memory tests.
    stream = getattr(stream, "buffer", stream)

    def read_chunk():
        chunk = stream.readline(MAX_FRAME_BYTES + 2)  # allow CRLF
        return chunk.encode("utf-8", "surrogatepass") if isinstance(chunk, str) else chunk

    while line := read_chunk():
        if line.endswith(b"\n"):
            line = line[:-1].removesuffix(b"\r")
        elif len(line) > MAX_FRAME_BYTES:
            # Discard the entire remainder, including any apparent request in it.
            while chunk := read_chunk():
                if chunk.endswith(b"\n"):
                    break
        yield line


def _resolve_state_path(argv: Optional[List[str]]) -> Optional[str]:
    """Resolve the opt-in durable state path: --state-path beats CHEOKDO_STATE_PATH."""
    parser = argparse.ArgumentParser(
        prog="mcp_server.py",
        description="Cheokdo guardrail MCP stdio server (policy v2.5.0).",
    )
    parser.add_argument(
        "--state-path", dest="state_path", default=None,
        help="opt-in durable cross-session budget/replay state file (SQLite); "
             "overrides the CHEOKDO_STATE_PATH environment variable",
    )
    args = parser.parse_args(list(argv) if argv is not None else [])
    chosen = args.state_path or os.environ.get(DURABLE_STATE_ENV) or ""
    chosen = chosen.strip()
    return chosen or None


def main(argv: Optional[List[str]] = None) -> None:
    state_path = _resolve_state_path(argv)
    audit_ledger = None
    if path := os.environ.get("CHEOKDO_LEDGER_PATH"):
        # The isolated macOS updater also runs this script as a single file.
        from cheokdo_ledger import AuditLedger
        audit_ledger = AuditLedger(path)
    try:
        session = RpcSession.configured(state_path)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    with session.ledger.stdio_session() if isinstance(session.ledger, SharedLedger) else nullcontext():
        for frame in _frames(sys.stdin):
            resp = _process_frame(frame, session, audit_ledger)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, allow_nan=False) + "\n")
                sys.stdout.flush()


if __name__ == "__main__":
    main(sys.argv[1:])
