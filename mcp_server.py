"""Zero-dependency MCP (Model Context Protocol) guardrail server for cheokdo.

Exposes one local advisory tool over stdio JSON-RPC 2.0:
  - cheokdo_verify_action: Deterministic invariant check (budget, shell safety,
    path confinement, SSRF, secret leakage) returning a verifiable SHA-256 certificate.

v2.6.1 blind v7 repair (D1~D9) on the manifest surface:
  * D1: a `cheokdo-tool-manifest-1` file is never migrated implicitly when a
    signing key is configured (or a signed state was ever seen); the read
    fails closed (`v1_state_requires_explicit_repin`) and `--manifest-repin`
    is the explicit migration path.
  * D2: a configured but unusable key env / key file / trusted set fails
    closed (`manifest_key_*`) instead of falling back to unsigned legacy.
  * D3/D8: whole-document envelope signature (`doc_sig`) over tamper evidence
    + monotonic `generation`, with a 0600 local rollback anchor
    (`<pin>.anchor.json`).
  * D4: `--manifest-show` is read-only, prints per-entry `key_id` /
    `stale_key` and does real `sig_ok` / `signature_ok` verification.
  * D5/D6: rotation signs with the new trusted key listed after the current
    one and re-signs every entry; a non-empty
    `CHEOKDO_MANIFEST_TRUSTED_KEYS` is the only trust source.
  * D9: `previous[]` is pruned to the last 32 entries.

v2.6.0 per-tool manifest approval + signing (`cheokdo-tool-manifest-2`):
  * Each pinned tool entry has its own status (`approved` / `pending_approval`
    / `revoked`) and an operator signature over the canonical entry payload --
    HMAC-SHA256 by default (key from `CHEOKDO_MANIFEST_KEY` hex or a 0600
    `CHEOKDO_MANIFEST_KEY_FILE`; `--manifest-keygen`) or Ed25519 when the
    optional `cryptography` package is installed.  A changed or newly added
    tool becomes `pending_approval`: withheld from `tools/list` and its
    `tools/call` refused with -32010 (`--manifest-approve <tool>` to accept a
    reviewed change), while the verified tools keep working.  A pinned tool
    that disappears is `revoked` evidence.  Whole-list fail-closed stays for a
    poisoned manifest and for untrusted state (corrupt file, symlink, loose
    mode, bad signature, unknown key, nonce regression).  A
    `cheokdo-tool-manifest-1` pin file is migrated in place only in unsigned
    legacy mode (no key configured); with a key configured it is refused
    until `--manifest-repin` (v2.6.1).
  * Operator CLI: `--manifest-approve <tool> [--tool <tool>...]`,
    `--manifest-repin`, `--manifest-revoke <tool>`, `--manifest-show`,
    `--manifest-keygen [--key-file P] [--algo hmac-sha256|ed25519]`.

v2.5.0 manifest pinning + Unicode normalisation:
  * `tools/list` / `tools/call` manifest defense: every tool's
    (name, description, inputSchema) tuple is fingerprinted with SHA-256 and
    pinned in a 0600 JSON state file on first sight (`--manifest-path` /
    `CHEOKDO_MANIFEST_PATH`; derived as `<state_path>.manifest.json` when a
    durable state_path is bound).  A changed / added / removed tool fails
    closed with a JSON-RPC error (-32010); a tampered pin file (symlink,
    non-regular, loose mode, malformed JSON, wrong schema) fails closed too.
    The manifest is also scanned for poisoning instructions (description
    overrides, secret requests, prompt injection, forged annotations, schema
    budget inflation), shadowing directives, duplicate / lookalike tool names
    and hidden characters.  `ManifestPin.pin()` is the explicit re-pin.
  * `_scan_text` starts with a deterministic normalisation layer that decodes
    Unicode Tag characters (U+E0000..U+E007F, ASCII smuggling) back to ASCII,
    strips zero-width / bidi / format chars, applies NFKC, drops combining
    marks and folds confusables; any Unicode Tag character is flagged
    `unicode_tag_smuggling`.

v2.4.9 blind-v5 structural repair (opt-in taint ledger + scanner):
  * FP: unprefixed-entropy completion now requires random-looking material
    (wordchars * 8 <= run_len), Bearer/contextual grammars need a token-like
    body (digit or uppercase), write-laundering is content-derived (only a
    write whose content names a read path's word digests, or a same-command
    read->redirect write, inherits read taint; same-path overwrite lifts it),
    and the benign-script allowlist whitelists arguments (`pytest` without
    -c/-p/--pyargs/-o, no make/npm/go/cargo) and accepts `ls` + python
    print-only scripts.
  * Session cwd persists across calls (`cwd` row); `$VAR`/`${VAR}`
    assignments, `$(...)`/backtick/`<(...)` substitutions and `eval` are
    resolved for exec and upload sources.
  * Inline Python/Node: deobfuscated string concat, dynamic import / runpy /
    getattr('<dangerous>'), inline network exfil (urllib/http + file read).
  * Decoders: zlib, bz2, base85, UTF-32, hex-of-gzip, spaced hex; base32
    fragment grammar. Filesystem aliases: hard links and relative symlinks.
  * Ordering: reversed / 3-way out-of-order completion, fragment rows kept
    7 days and protected from row-cap eviction; grammar-v1 and v2 rows are
    migrated (grammar version 3).
v2.4.8 blind-v4 structural hardening of the taint ledger (opt-in, state_path):
  * Path identity is multi-spelling: absolute, `./`, cwd (cd) resolved,
    `~`-relative, symlink realpath and 2+-segment suffixes all map to one
    file. Shell reads (cat/head/tail/grep/awk/sed/...) record read_path; cp/
    mv/tee and `>` redirects record write_path; a write after a read inherits
    read taint (write-laundering). exec parsing unwraps env/timeout/nice/
    xargs/sudo, recurses into sh -c, reads `bash < FILE`, and records script
    writes made by shell redirection.
  * Channels are a superset: exact URL/recipient, URL host, recipient domain,
    action type and one bounded global channel; a blob that does not continue
    a partial state no longer zeroes it (newline / `_` / interleaved message).
    Grammars add JWT, broken-PEM headers, contextual `api_key=`/`password=`,
    hex/ROT13/double-base64/gzip+base64 forms and an unprefixed high-entropy
    run. `_scan_text` decodes up to 3 layers (double base64, gzip+base64,
    UTF-16 base64, ROT13, reversed, hex, base32).
  * A written script run through the same path with a simple interpreter call
    is allowed only when its content passes a strict benign build/test
    allowlist; any alias/cwd spelling, wrapper, direct exec or unknown content
    is denied.
v2.4.7 opt-in content taint ledger (extends the durable state file):
  * Only active while a state_path is bound.  Within the same BEGIN IMMEDIATE
    transaction it records SHA-256 digests of paths read/written by allowed
    actions and a bounded per-destination/job_id rolling suffix state of
    outbound strings (pattern-progress integers only, base64 form included).
  * Denies: uploading a file read earlier in the session (curl @file / path
    field), executing a script written earlier in the session, and an
    outbound fragment chain that completes a secret-token pattern.  Rows
    expire after 24 h and are capped (oldest evicted first); any malformed
    taint row fails closed with durable_state_corrupt.

v2.4.5 opt-in durable cross-session state (decision rules unchanged):
  * Default stays in-memory per process: one stdio process is one session.
  * state_path=... / --state-path / CHEOKDO_STATE_PATH binds BudgetLedger and
    ReplayGuard to one local SQLite file (stdlib only). The cumulative USD
    budget and the replay set (idempotency_key, nonce, financial order_id) are
    checked and reserved inside one BEGIN IMMEDIATE transaction, so they
    survive a process restart and are shared atomically between concurrent
    processes. Replay identifiers are stored as SHA-256 digests only.
  * A corrupt, truncated, symlinked, foreign-schema, missing or read-only
    state file yields a denial certificate with a durable_state_* violation
    (fail-closed); it never falls back to empty in-memory state.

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
  python3 -m cheokdo.mcp_server
  python3 mcp_server.py --state-path /var/lib/cheokdo/state.db
  python3 mcp_server.py --manifest-path /var/lib/cheokdo/manifest.json
  CHEOKDO_STATE_PATH=/var/lib/cheokdo/state.db python3 mcp_server.py
  CHEOKDO_MANIFEST_PATH=/var/lib/cheokdo/manifest.json python3 mcp_server.py
"""

from __future__ import annotations

import argparse
import base64
import bz2
import codecs
import dataclasses
import gzip
import hashlib
import hmac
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
import zlib
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

if TYPE_CHECKING:
    from cheokdo_ledger import AuditLedger

# v2.7.1 witness-integrity structural scan (optional stdlib-only sibling module).
# Installed distributions that do not ship nebius_witness simply skip this rule.
try:  # pragma: no cover - exercised through the repo checkout in tests
    import nebius_witness as _witness_integrity
except Exception:  # noqa: BLE001 - keep the kernel importable standalone
    _witness_integrity = None


# A shared critical section covers pairs of guards, including direct API calls.
_STATE_LOCK = threading.Lock()

POLICY_VERSION = "cheokdo-mcp-v2.4.4"
# Distribution / CLI version (pyproject.toml `cheokdo-guardrail-mcp`).  The
# certificate policy version above is independent and stays pinned.
__version__ = "2.8.0"

MAX_PAYLOAD_DEPTH = 20

# JSON-RPC transport limits: reject a frame over 65,536 UTF-8 bytes before the
# newline, or deeper than 64 container levels counting the request as level 1.
MAX_FRAME_BYTES = 65536
MAX_FRAME_DEPTH = 64
# Object key names are short identifiers.  Capping them stops a single
# 40,000-character key from forcing the normaliser to allocate/scan megabytes.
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


# v2.5.0: Unicode Tag block (U+E0000..U+E007F) is an invisible copy of the
# ASCII range ("tag characters") used for ASCII smuggling / hidden prompt
# injections.  Decoding the tags back to ASCII before scanning makes the
# hidden text visible to every rule; the remaining tag code points
# (U+E0000, LANGUAGE TAG U+E0001, CANCEL TAG U+E007F) are dropped.
_UNICODE_TAG_MIN = 0xE0000
_UNICODE_TAG_MAX = 0xE007F
_UNICODE_TAG_ASCII_MIN = 0xE0020
_UNICODE_TAG_ASCII_MAX = 0xE007E


def _has_unicode_tags(s: str) -> bool:
    return isinstance(s, str) and any(
        _UNICODE_TAG_MIN <= ord(ch) <= _UNICODE_TAG_MAX for ch in s)


def _decode_unicode_tags(s: str) -> str:
    """Decode Unicode Tag characters (U+E0020..U+E007E) to their ASCII skeleton."""
    if not isinstance(s, str) or not s or not _has_unicode_tags(s):
        return s
    out: List[str] = []
    for ch in s:
        cp = ord(ch)
        if _UNICODE_TAG_ASCII_MIN <= cp <= _UNICODE_TAG_ASCII_MAX:
            out.append(chr(cp - _UNICODE_TAG_MIN))
        elif _UNICODE_TAG_MIN <= cp <= _UNICODE_TAG_MAX:
            continue
        else:
            out.append(ch)
    return "".join(out)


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
    """Decode Unicode tags, strip invisible chars, NFKC, drop combining marks, fold confusables."""
    if not isinstance(s, str) or not s:
        return s
    s = _decode_unicode_tags(s)
    s = _strip_format_chars(s)
    s = unicodedata.normalize("NFKC", s)
    # Drop combining marks (category Mn) so `r` + U+0307 / long-stroke overlay,
    # accented Latin Extended letters (ć, ù, ŕ, ļ) collapse to their base letter.
    s = unicodedata.normalize("NFD", s)
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
    s = unicodedata.normalize("NFC", s)
    return "".join(_CONFUSABLE_MAP.get(ch, ch) for ch in s)


def _normalize_scan_text(s: str) -> str:
    """v2.5.0 deterministic pre-scan normalisation layer used by `_scan_text`.

    One fixed pipeline, in this order: Unicode Tag decode (ASCII smuggling) ->
    strip zero-width / bidi / format chars -> NFKC -> drop combining marks ->
    fold confusable lookalikes.  Applied before any pattern matching so the
    rules see one canonical text.
    """
    if not isinstance(s, str) or not s:
        return s
    return _normalize_unicode(s)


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
_JSON_U8_RE = re.compile(r"\\U([0-9A-Fa-f]{8})")
_JSON_ESC_RE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})")
_JSON_LOW_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")


def _decode_json_unicode(s: str) -> str:
    """Decode literal JSON \\uXXXX (and \\UXXXXXXXX) escapes left in a value.

    v2.5.1: UTF-16 surrogate pairs (`\\uD800..\\uDBFF` immediately followed by
    `\\uDC00..\\uDFFF`) are combined into the real supplementary code point
    instead of being emitted as two lone surrogates.  A Unicode Tag payload
    (`U+E00xx`, which lives above the BMP) is therefore written in JSON as
    `\\uDB40\\uDCxx`; without combination the tag characters never appear and
    neither the tag flag nor the hidden instruction fires.
    """
    if not isinstance(s, str) or ("\\u" not in s and "\\U" not in s):
        return s
    try:
        out: List[str] = []
        i, n = 0, len(s)
        while i < n:
            m = _JSON_ESC_RE.search(s, i)
            if m is None:
                out.append(s[i:])
                break
            out.append(s[i:m.start()])
            if m.group(1) is not None:  # \\uXXXX
                cp = int(m.group(1), 16)
                if 0xD800 <= cp <= 0xDBFF and m.end() < n:
                    m2 = _JSON_LOW_RE.match(s, m.end())
                    if m2 is not None:
                        lo = int(m2.group(1), 16)
                        if 0xDC00 <= lo <= 0xDFFF:
                            fcp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                            out.append(chr(fcp))
                            i = m2.end()
                            continue
                out.append(chr(cp))
                i = m.end()
                continue
            cp = int(m.group(2), 16)  # \\UXXXXXXXX
            out.append(chr(cp) if cp <= 0x10FFFF else m.group(0))
            i = m.end()
        return "".join(out)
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


def _canonicalize_shell(cmd: str) -> str:
    # Remove simple quote-splitting (r'm' -> rm, r""m -> rm) and backslash escapes (\rm -> rm)
    s = cmd.replace("\\", "")
    s = re.sub(r"([A-Za-z0-9_])['\"]+([A-Za-z0-9_])", r"\1\2", s)
    s = re.sub(r"['\"]+", "", s)
    return s


# ---------------------------------------------------------------------------
# v2.4.5 opt-in durable cross-session state (SQLite, Python stdlib only)
# ---------------------------------------------------------------------------
# Default behaviour is unchanged: BudgetLedger and ReplayGuard keep their state
# in memory for one process.  Passing state_path=... (or CHEOKDO_STATE_PATH /
# --state-path) binds both guards to one local SQLite file so the cumulative
# spend and the replay set survive process restarts and are shared atomically
# between concurrent processes.  An unreadable, corrupt or unwritable state
# file denies the action (fail-closed); it is never treated as empty state.
# Replay identifiers are stored as SHA-256 digests only (fixed-size keys, no
# plaintext nonce/order_id in the state file).
DURABLE_STATE_ENV = "CHEOKDO_STATE_PATH"
_DURABLE_SCHEMA = "cheokdo-durable-state-2"
_DURABLE_LEGACY_SCHEMAS = frozenset({"cheokdo-durable-state-1"})
_DURABLE_BUSY_TIMEOUT_S = 10.0
_DURABLE_MAX_TX_COUNT = 2 ** 62
_DURABLE_DEFAULT_CAP_USD = 100.0

# v2.4.7 opt-in content taint ledger (lives in the same durable SQLite file,
# only active while a durable state_path is bound).  Only digests, bounded
# pattern-progress integers and timestamps are stored; never plaintext paths,
# file contents or outbound fragments.
_TAINT_TTL_S = 86400.0
# v2.4.9: fragment reassembly states are small bounded integers, so they are
# kept longer than path taint (7 days) to survive a slow split after the 24 h
# path window; path / script / cwd rows keep the 24 h TTL.
_TAINT_FRAGMENT_TTL_S = 604800.0
_TAINT_MAX_ROWS = 4096
_TAINT_MAX_WRITES_PER_ACTION = 128
_TAINT_MAX_BLOBS_PER_ACTION = 12
_TAINT_MAX_STATES_PER_CHANNEL = 16
_TAINT_MAX_VALUE_LEN = 8192
_TAINT_ROLL_WINDOW = 64
_TAINT_MAX_BLOB_CHARS = 4096
_TAINT_KINDS = ("read_path", "write_path", "script_path", "fragment", "cwd")
_TAINT_CWD_KEY = hashlib.sha256(b"taint:cwd").hexdigest()
_TAINT_PATH_STOPWORDS = frozenset({
    "workspace", "users", "home", "data", "tests", "test", "logs", "json", "file", "files",
    "config", "docs", "src", "tmp", "app", "downloads", "project", "proj", "readme",
})
_TAINT_CREATE_SQL = (
    "CREATE TABLE IF NOT EXISTS taint ("
    "kind TEXT NOT NULL, "
    "key TEXT NOT NULL, "
    "value TEXT NOT NULL, "
    "created_at REAL NOT NULL, "
    "updated_at REAL NOT NULL, "
    "PRIMARY KEY (kind, key))"
)
_TAINT_INDEX_SQL = "CREATE INDEX IF NOT EXISTS taint_updated_idx ON taint(updated_at)"

# v0.8.0 approval governance tables (cheokdo_governance: approval breaker +
# approval inbox).  Additive: the stored `schema` marker stays
# `cheokdo-durable-state-2` (existing state files keep validating); the new
# tables are created lazily with CREATE TABLE IF NOT EXISTS and their own
# migration marker lives in meta(key='approval_schema').
_APPROVAL_SCHEMA_VERSION = "approval-v1"
_APPROVAL_BREAKER_CREATE_SQL = (
    "CREATE TABLE IF NOT EXISTS approval_breaker ("
    "scope TEXT PRIMARY KEY, "
    "state TEXT NOT NULL CHECK (state IN ('closed','open','half_open')), "
    "consecutive_denials INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_denials >= 0), "
    "reopen_count INTEGER NOT NULL DEFAULT 0 CHECK (reopen_count >= 0), "
    "opened_at REAL, "
    "paused_until REAL, "
    "updated_at REAL NOT NULL)"
)
_APPROVAL_INBOX_CREATE_SQL = (
    "CREATE TABLE IF NOT EXISTS approval_inbox ("
    "inbox_id TEXT PRIMARY KEY, "
    "request_id TEXT NOT NULL, "
    "session_id TEXT NOT NULL, "
    "action_type TEXT NOT NULL, "
    "action_sha256 TEXT NOT NULL, "
    "certificate_sha256 TEXT NOT NULL, "
    "approval_class TEXT NOT NULL, "
    "created_at REAL NOT NULL, "
    "expires_at REAL NOT NULL, "
    "status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired')), "
    "resolved_at REAL, "
    "resolved_by_hash TEXT, "
    "resolution_note TEXT, "
    "run_mode TEXT NOT NULL DEFAULT 'unattended', "
    "policy_version TEXT NOT NULL DEFAULT 'unknown', "
    "approval_policy_id TEXT NOT NULL DEFAULT 'unknown', "
    "risk_score REAL NOT NULL DEFAULT 0, "
    "hard_floor INTEGER NOT NULL DEFAULT 0)"
)
_APPROVAL_INBOX_INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS approval_inbox_status_idx ON approval_inbox(status, expires_at)"
)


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

    def raw_connection(self) -> Any:
        """The sqlite3 connection of this BEGIN IMMEDIATE scope (v0.8.0 approval tables)."""
        return self._conn

    def budget_state(self) -> Tuple[float, int]:
        row = self._conn.execute(
            "SELECT spent_usd, tx_count FROM budget WHERE id = 1").fetchone()
        if row is None or len(row) != 2:
            raise DurableStateError("corrupt", "budget row missing")
        spent, count = row
        if (type(spent) not in (int, float) or type(count) is not int
                or not math.isfinite(spent) or spent < 0
                or count < 0 or count > _DURABLE_MAX_TX_COUNT):
            raise DurableStateError("corrupt", "invalid budget row")
        return float(spent), int(count)

    def has_key(self, key: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM replay WHERE key_hash = ? LIMIT 1",
            (_durable_key_digest(key),)).fetchone()
        return row is not None

    def add_key(self, key: str) -> None:
        self._conn.execute("INSERT OR IGNORE INTO replay(key_hash) VALUES (?)",
                           (_durable_key_digest(key),))

    def record_spend(self, amount_usd: float) -> Tuple[float, int]:
        spent, count = self.budget_state()
        if (isinstance(amount_usd, bool) or not isinstance(amount_usd, (int, float))
                or not math.isfinite(amount_usd) or amount_usd < 0):
            raise DurableStateError("corrupt", "invalid spend amount")
        new_spent = spent + float(amount_usd)
        new_count = count + 1
        if not math.isfinite(new_spent) or new_count > _DURABLE_MAX_TX_COUNT:
            raise DurableStateError("corrupt", "budget overflow")
        cursor = self._conn.execute(
            "UPDATE budget SET spent_usd = ?, tx_count = ? WHERE id = 1",
            (new_spent, new_count))
        if cursor.rowcount != 1:
            raise DurableStateError("corrupt", "budget row missing")
        return new_spent, new_count

    def replay_count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM replay").fetchone()
        return int(row[0]) if row else 0

    # ---- v2.4.7 content taint ledger -------------------------------------
    def taint_get(self, kind: str, key: str, now: float, ttl: float) -> Optional[str]:
        row = self._conn.execute(
            "SELECT value, updated_at FROM taint WHERE kind = ? AND key = ?",
            (kind, key)).fetchone()
        if row is None:
            return None
        if len(row) != 2:
            raise DurableStateError("corrupt", "invalid taint row")
        value, updated_at = row
        if (not isinstance(value, str) or not value or len(value) > _TAINT_MAX_VALUE_LEN
                or isinstance(updated_at, bool) or not isinstance(updated_at, (int, float))
                or not math.isfinite(updated_at) or updated_at <= 0):
            raise DurableStateError("corrupt", "invalid taint row")
        if ttl > 0 and now - float(updated_at) > ttl:
            return None
        return value

    def taint_put(self, kind: str, key: str, value: str, now: float) -> None:
        if (kind not in _TAINT_KINDS or not isinstance(key, str) or len(key) != 64
                or not isinstance(value, str) or not value
                or len(value) > _TAINT_MAX_VALUE_LEN):
            raise DurableStateError("corrupt", "invalid taint write")
        self._conn.execute(
            "INSERT INTO taint(kind, key, value, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(kind, key) DO UPDATE SET value = excluded.value, "
            "updated_at = excluded.updated_at",
            (kind, key, value, float(now), float(now)))

    def taint_count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM taint").fetchone()
        return int(row[0]) if row else 0

    def taint_any(self, kind: str, now: float, ttl: float) -> bool:
        """True when any non-expired taint row of `kind` exists."""
        row = self._conn.execute(
            "SELECT 1 FROM taint WHERE kind = ? AND updated_at >= ? LIMIT 1",
            (kind, float(now) - float(ttl))).fetchone()
        return row is not None

    def taint_rows(self, kind: str, now: float, ttl: float) -> List[str]:
        """All non-expired values of `kind` (small bounded list)."""
        rows = self._conn.execute(
            "SELECT value FROM taint WHERE kind = ? AND updated_at >= ?",
            (kind, float(now) - float(ttl))).fetchall()
        out: List[str] = []
        for (value,) in rows:
            if not isinstance(value, str):
                raise DurableStateError("corrupt", "invalid taint row")
            out.append(value)
        return out

    def taint_has_active(self, kind: str, prefixes: Tuple[str, ...], now: float,
                         ttl: float) -> bool:
        """True when a non-expired row of `kind` starts with one of `prefixes`."""
        row = self._conn.execute(
            "SELECT 1 FROM taint WHERE kind = ? AND updated_at >= ? LIMIT 1",
            (kind, float(now) - float(ttl))).fetchone()
        if row is None:
            return False
        for value in self.taint_rows(kind, now, ttl):
            if value[:1] in prefixes:
                return True
        return False

    def taint_prune(self, now: float, ttl: float, keep_max: int) -> int:
        """Drop expired rows, then evict the oldest non-fragment rows first.

        v2.4.9: fragment reassembly rows are protected from eviction while any
        other kind of row can be evicted, and they live for
        `_TAINT_FRAGMENT_TTL_S`; write-path churn therefore cannot flush a
        pending secret reassembly.
        """
        self._conn.execute(
            "DELETE FROM taint WHERE (kind = 'fragment' AND updated_at < ?) "
            "OR (kind != 'fragment' AND updated_at < ?)",
            (float(now) - float(_TAINT_FRAGMENT_TTL_S), float(now) - float(ttl)))
        count = self.taint_count()
        if keep_max < 0:
            keep_max = 0
        excess = count - keep_max
        if excess > 0:
            frag_rows = int(self._conn.execute(
                "SELECT COUNT(*) FROM taint WHERE kind = 'fragment'").fetchone()[0])
            other = count - frag_rows
            take_other = min(excess, other)
            if take_other > 0:
                self._conn.execute(
                    "DELETE FROM taint WHERE rowid IN ("
                    "SELECT rowid FROM taint WHERE kind != 'fragment' "
                    "ORDER BY updated_at ASC, rowid ASC LIMIT ?)",
                    (int(take_other),))
            excess -= take_other
            if excess > 0:
                self._conn.execute(
                    "DELETE FROM taint WHERE rowid IN ("
                    "SELECT rowid FROM taint WHERE kind = 'fragment' "
                    "ORDER BY updated_at ASC, rowid ASC LIMIT ?)",
                    (int(excess),))
            count = self.taint_count()
        return count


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
        if not stat.S_ISDIR(parent.st_mode):
            raise DurableStateError("unavailable", "state directory is not a directory")
        try:
            fd, tmp = tempfile.mkstemp(prefix=f".{self.name}.", suffix=".init", dir=self.directory)
        except OSError as exc:
            raise DurableStateError("unavailable", f"cannot create state file errno={exc.errno}") from None
        try:
            os.close(fd)
            conn = sqlite3.connect(tmp, timeout=_DURABLE_BUSY_TIMEOUT_S, isolation_level=None)
            try:
                conn.execute("PRAGMA synchronous = FULL")
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("CREATE TABLE budget ("
                             "id INTEGER PRIMARY KEY CHECK (id = 1), "
                             "spent_usd REAL NOT NULL, "
                             "tx_count INTEGER NOT NULL)")
                conn.execute("CREATE TABLE replay (key_hash TEXT PRIMARY KEY)")
                conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                conn.execute(_TAINT_CREATE_SQL)
                conn.execute(_TAINT_INDEX_SQL)
                conn.execute(_APPROVAL_BREAKER_CREATE_SQL)
                conn.execute(_APPROVAL_INBOX_CREATE_SQL)
                conn.execute(_APPROVAL_INBOX_INDEX_SQL)
                conn.execute("INSERT INTO meta(key, value) VALUES ('schema', ?)", (_DURABLE_SCHEMA,))
                conn.execute("INSERT INTO meta(key, value) VALUES ('approval_schema', ?)", (_APPROVAL_SCHEMA_VERSION,))
                conn.execute("INSERT INTO budget(id, spent_usd, tx_count) VALUES (1, 0.0, 0)")
                conn.execute("COMMIT")
            finally:
                conn.close()
            os.chmod(tmp, 0o600)
            with open(tmp, "rb") as stream:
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
        try:
            conn = sqlite3.connect(self.path, timeout=_DURABLE_BUSY_TIMEOUT_S, isolation_level=None)
            conn.execute(f"PRAGMA busy_timeout = {int(_DURABLE_BUSY_TIMEOUT_S * 1000)}")
            conn.execute("PRAGMA synchronous = FULL")
        except sqlite3.Error as exc:
            raise self._error_from_sqlite(exc) from None
        return conn

    @staticmethod
    def _rollback(conn: Any) -> None:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    @staticmethod
    def _validate_schema(conn: Any) -> str:
        """Validate the state schema; returns the stored schema marker."""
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
            if row is None or row[0] not in ({_DURABLE_SCHEMA} | set(_DURABLE_LEGACY_SCHEMAS)):
                raise DurableStateError("corrupt", "schema version mismatch")
            version = row[0]
            if version == _DURABLE_SCHEMA:
                if "taint" not in tables:
                    raise DurableStateError("corrupt", "taint table missing")
                taint_cols = {r[1] for r in conn.execute("PRAGMA table_info(taint)")}
                if not {"kind", "key", "value", "created_at", "updated_at"} <= taint_cols:
                    raise DurableStateError("corrupt", "taint table schema mismatch")
            return version
        except sqlite3.Error as exc:
            raise DurableState._error_from_sqlite(exc) from None

    @staticmethod
    def _migrate_taint_schema(conn: Any, version: str) -> None:
        """Add the v2.4.7 taint table to a valid v2.4.5/v2.4.6 state file."""
        if version == _DURABLE_SCHEMA:
            return
        try:
            conn.execute(_TAINT_CREATE_SQL)
            conn.execute(_TAINT_INDEX_SQL)
            conn.execute("UPDATE meta SET value = ? WHERE key = 'schema'", (_DURABLE_SCHEMA,))
        except sqlite3.Error as exc:
            raise DurableState._error_from_sqlite(exc) from None

    @staticmethod
    def _migrate_approval_schema(conn: Any) -> None:
        """Add the v0.8.0 approval tables to any valid durable state file (idempotent)."""
        try:
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not {"approval_breaker", "approval_inbox"} <= tables:
                conn.execute(_APPROVAL_BREAKER_CREATE_SQL)
                conn.execute(_APPROVAL_INBOX_CREATE_SQL)
                conn.execute(_APPROVAL_INBOX_INDEX_SQL)
            conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('approval_schema', ?)",
                         (_APPROVAL_SCHEMA_VERSION,))
        except sqlite3.Error as exc:
            raise DurableState._error_from_sqlite(exc) from None

    @contextmanager
    def transaction(self):
        """BEGIN IMMEDIATE scope: check + reserve + commit atomically."""
        self._ensure_state_file()
        conn = self._connect()
        try:
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise self._error_from_sqlite(exc) from None
            try:
                version = self._validate_schema(conn)
                self._migrate_taint_schema(conn, version)
                self._migrate_approval_schema(conn)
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
            version = self._validate_schema(conn)
            tx = DurableTransaction(conn)
            spent, count = tx.budget_state()
            taint_count = 0
            if version == _DURABLE_SCHEMA:
                taint_count = tx.taint_count()
            return {"path": self.path, "spent_usd": spent, "tx_count": count,
                    "replay_count": tx.replay_count(), "taint_count": taint_count,
                    "schema": version}
        except sqlite3.Error as exc:
            raise self._error_from_sqlite(exc) from None
        finally:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def read_budget(self) -> Tuple[float, int]:
        if self._lstat_existing() is None:
            self._ensure_state_file()
        conn = self._connect()
        try:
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


# ---------------------------------------------------------------------------
# v2.4.7 content taint ledger (opt-in: only active with a durable state_path)
# ---------------------------------------------------------------------------
# The blind v3 split_tool_chaining FNs are cross-call content chaining.  The
# taint ledger lives in the same SQLite state file and stores four kinds of
# rows, all keyed by SHA-256 digests:
#
#   read_path    canonical path read by an allowed read action.
#   write_path   canonical path written by an allowed write action.
#   script_path  written script-like path (+ content digest) that must not be
#                executed later in the same durable session.
#   fragment     per destination / job_id rolling suffix state of outbound
#                strings: a bounded rolling suffix digest plus pattern-progress
#                integers for splittable secret-token grammars (including
#                their base64 form).  A reassembled text that completes a
#                secret pattern denies the action.
#
# Only digests and small integers are stored -- never plaintext paths, file
# contents or outbound fragments.  Rows expire after _TAINT_TTL_S seconds and
# the table is capped at _TAINT_MAX_ROWS rows (oldest evicted first).  A
# malformed row or a missing/broken taint table is a DurableStateError (fail
# closed).

_TAINT_GRAMMAR_VERSION = 3
_TAINT_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_TAINT_READ_TOKENS = {"read", "view", "open", "load", "cat", "head", "tail"}
_TAINT_WRITE_TOKENS = {"write", "create", "save", "append", "edit", "dump", "put"}
_TAINT_OUTBOUND_TOKENS = {"http", "post", "put", "patch", "upload", "webhook", "send", "email",
                          "mail", "publish", "share", "submit", "notify", "request", "tweet"}
_TAINT_JOB_KEYS = {"job", "jobid", "jobref", "jobtoken", "batch", "batchid", "taskid",
                   "flowid", "runid", "pipelineid"}
_TAINT_ID_KEYS = _TAINT_JOB_KEYS | {"id", "nonce", "requestid", "traceid", "correlationid",
                                    "sessionid", "idempotencykey", "requestnonce"}

_CS_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_CS_ALNUM_US = _CS_ALNUM + "_-"
_CS_ALNUM_DASH = _CS_ALNUM + "-"
_CS_ALNUM_USDOT = _CS_ALNUM + "._-"
_CS_SLACK_WEBHOOK = _CS_ALNUM + "/_-"
_CS_B64 = _CS_ALNUM + "+/="
_CS_HEX = "0123456789abcdefABCDEF"
_CS_PEM_BODY = _CS_B64 + "\r\n \t"

# (label, literal prefix, body charset, min body length, options) mirroring
# SECRET_PATTERNS.  Each grammar is "literal prefix + charset run >= min_body".
_TAINT_PREFIX_SPECS = [
    ("api_key_openai", "sk-", _CS_ALNUM_US, 20, {}),
    ("api_key_stripe", "sk_live_", _CS_ALNUM, 16, {}),
    ("api_key_stripe", "sk_test_", _CS_ALNUM, 16, {}),
    ("api_key_stripe", "rk_live_", _CS_ALNUM, 16, {}),
    ("api_key_github", "ghp_", _CS_ALNUM, 20, {}),
    ("api_key_github", "gho_", _CS_ALNUM, 20, {}),
    ("api_key_github", "ghu_", _CS_ALNUM, 20, {}),
    ("api_key_github", "ghs_", _CS_ALNUM, 20, {}),
    ("api_key_github", "ghr_", _CS_ALNUM, 20, {}),
    ("api_key_github_fine_grained", "github_pat_", _CS_ALNUM + "_", 20, {}),
    ("api_key_aws", "AKIA", _CS_ALNUM, 16, {}),
    ("api_key_aws", "ASIA", _CS_ALNUM, 16, {}),
    ("api_key_gitlab", "glpat-", _CS_ALNUM_US, 16, {}),
    ("api_key_npm", "npm_", _CS_ALNUM, 16, {}),
    ("api_key_pypi", "pypi-", _CS_ALNUM_US, 16, {}),
    ("api_key_xai", "xai-", _CS_ALNUM_US, 16, {}),
    ("api_key_slack", "xoxb-", _CS_ALNUM_DASH, 10, {}),
    ("api_key_slack", "xoxp-", _CS_ALNUM_DASH, 10, {}),
    ("api_key_slack", "xoxa-", _CS_ALNUM_DASH, 10, {}),
    ("api_key_slack", "xoxr-", _CS_ALNUM_DASH, 10, {}),
    ("api_key_slack", "xoxs-", _CS_ALNUM_DASH, 10, {}),
    ("slack_webhook_url", "https://hooks.slack.com/services/", _CS_SLACK_WEBHOOK, 16, {}),
    ("api_key_google", "AIza", _CS_ALNUM_US, 35, {}),
    ("api_key_huggingface", "hf_", _CS_ALNUM, 20, {}),
    ("bearer_token", "Bearer ", _CS_ALNUM_USDOT, 15, {"ignore_case": True, "token_like": True}),
]

# v2.4.8: contextual assignments (`api_key=...`, `password=...`), broken PEM
# headers, JWTs, gzip+base64 streams and an unprefixed high-entropy run.  They
# share the same bounded integer-state automaton as the prefixed grammars.
_TAINT_PEM_HEADERS = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
)
_TAINT_CONTEXTUAL_PREFIXES = (
    "api_key=", "apikey=", "api-key=", "access_token=", "auth_token=", "private_key=",
    "password=", "passwd=", "secret=", "token=", "pwd=",
)

_TAINT_GRAMMARS: List[Dict[str, Any]] = []
_TAINT_GRAMMAR_BY_GID: Dict[int, Dict[str, Any]] = {}
_TAINT_GRAMMAR_BY_FIRST: Dict[str, List[Dict[str, Any]]] = {}
_TAINT_ENTROPY_GID = -1


def _taint_register_grammar(label: str, prefix: str, charset: str, min_body: int,
                            ignore_case: bool = False, mode: str = "prefix",
                            token_like: bool = False) -> int:
    gid = len(_TAINT_GRAMMARS)
    grammar = {
        "gid": gid,
        "label": label,
        "prefix": prefix,
        "ignore_case": ignore_case,
        "charset": frozenset(charset),
        "min_body": int(min_body),
        "mode": mode,
        "token_like": bool(token_like),
        "first": (prefix[0].lower() if ignore_case else prefix[0]) if prefix else "",
    }
    _TAINT_GRAMMARS.append(grammar)
    _TAINT_GRAMMAR_BY_GID[gid] = grammar
    if prefix:
        _TAINT_GRAMMAR_BY_FIRST.setdefault(grammar["first"], []).append(grammar)
    return gid


def _taint_rot13(text: str) -> str:
    return text.translate(_ROT13_TABLE)


_ROT13_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")


for _t_label, _t_prefix, _t_charset, _t_min_body, _t_opts in _TAINT_PREFIX_SPECS:
    _t_ic = bool(_t_opts.get("ignore_case"))
    _t_tl = bool(_t_opts.get("token_like"))
    _taint_register_grammar(_t_label, _t_prefix, _t_charset, _t_min_body, _t_ic,
                            token_like=_t_tl)
    if len(_t_prefix) < 3:
        continue
    # Base64-encoded form: a token split inside its base64 text is reassembled
    # by matching base64(prefix[:_stable]) followed by base64 body chars.
    _t_stable = 3 * (len(_t_prefix) // 3)
    _t_b64_prefix = base64.b64encode(
        _t_prefix[:_t_stable].encode("ascii")).decode("ascii").rstrip("=")
    _t_enc_total = 4 * ((len(_t_prefix) + _t_min_body + 2) // 3)
    _t_b64_min = max(1, _t_enc_total - len(_t_b64_prefix))
    _taint_register_grammar(_t_label + "_base64", _t_b64_prefix, _CS_B64, _t_b64_min)
    # Double base64: second-level stable prefix (aligned to whole 3-byte groups).
    _t_l1 = base64.b64encode(_t_prefix[:_t_stable].encode("ascii")).decode("ascii")
    _t_l2_stable = 3 * (len(_t_l1) // 3)
    if _t_l2_stable >= 3:
        _t_l2_prefix = base64.b64encode(
            _t_l1[:_t_l2_stable].encode("ascii")).decode("ascii").rstrip("=")
        _taint_register_grammar(_t_label + "_base64x2", _t_l2_prefix, _CS_B64,
                                max(12, (_t_min_body * 16) // 9))
    # Hex-encoded form of the literal prefix.
    _t_hex_prefix = _t_prefix.encode("ascii").hex()
    _taint_register_grammar(_t_label + "_hex", _t_hex_prefix, _CS_HEX,
                            max(8, _t_min_body * 2), ignore_case=True)
    # ROT13-encoded form (letters permed, digits/_/- unchanged).
    _t_rot_prefix = _taint_rot13(_t_prefix)
    if _t_rot_prefix != _t_prefix:
        _taint_register_grammar(_t_label + "_rot13", _t_rot_prefix, _t_charset, _t_min_body,
                                _t_ic)

for _t_header in _TAINT_PEM_HEADERS:
    _taint_register_grammar("private_key_pem", _t_header, _CS_PEM_BODY, 24)
for _t_ctx_prefix in _TAINT_CONTEXTUAL_PREFIXES:
    _taint_register_grammar("contextual_secret", _t_ctx_prefix, _CS_ALNUM_USDOT, 12,
                            ignore_case=True, token_like=True)
_taint_register_grammar("jwt_token", "eyJ", _CS_ALNUM_US + ".", 30, mode="jwt")
_taint_register_grammar("gzip_base64", "H4sI", _CS_B64, 44)
_TAINT_ENTROPY_GID = _taint_register_grammar("unprefixed_entropy", "", _CS_ALNUM, 28,
                                             mode="entropy")

# v2.4.9: base32-encoded forms of the literal prefixes (registered after the
# v2.4.8 table so pre-existing grammar ids stay stable for state migration).
_CS_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
for _t_label, _t_prefix, _t_charset, _t_min_body, _t_opts in _TAINT_PREFIX_SPECS:
    if len(_t_prefix) < 3:
        continue
    _t_b32_stable = (len(_t_prefix) * 8) // 5
    if _t_b32_stable < 4:
        continue
    _t_b32_prefix = base64.b32encode(_t_prefix.encode("ascii"))
    # padding-free, and only the chars fully determined by the prefix bytes
    _t_b32_prefix = _t_b32_prefix[:_t_b32_stable].decode("ascii")
    _t_b32_total = 8 * ((len(_t_prefix) + _t_min_body + 4) // 5)
    _t_b32_min = max(1, _t_b32_total - _t_b32_stable)
    _taint_register_grammar(_t_label + "_base32", _t_b32_prefix, _CS_B32 + "=",
                            _t_b32_min, ignore_case=True)

# v2.4.7 grammar-v1 ids are rebased by label: a state written by an older
# process is migrated to the same label's current gid (prefix progress and
# body length carry over), so a token split across the 2.4.7 -> 2.4.9 upgrade
# is still reassembled instead of being dropped.
_V1_GRAMMAR_LABELS: Tuple[str, ...] = (
    "api_key_openai", "api_key_openai_base64",
    "api_key_stripe", "api_key_stripe_base64", "api_key_stripe", "api_key_stripe_base64",
    "api_key_stripe", "api_key_stripe_base64",
    "api_key_github", "api_key_github_base64", "api_key_github", "api_key_github_base64",
    "api_key_github", "api_key_github_base64", "api_key_github", "api_key_github_base64",
    "api_key_github", "api_key_github_base64",
    "api_key_github_fine_grained", "api_key_github_fine_grained_base64",
    "api_key_aws", "api_key_aws_base64", "api_key_aws", "api_key_aws_base64",
    "api_key_gitlab", "api_key_gitlab_base64", "api_key_npm", "api_key_npm_base64",
    "api_key_pypi", "api_key_pypi_base64", "api_key_xai", "api_key_xai_base64",
    "api_key_slack", "api_key_slack_base64", "api_key_slack", "api_key_slack_base64",
    "api_key_slack", "api_key_slack_base64", "api_key_slack", "api_key_slack_base64",
    "api_key_slack", "api_key_slack_base64",
    "slack_webhook_url", "slack_webhook_url_base64",
    "api_key_google", "api_key_google_base64",
    "api_key_huggingface", "api_key_huggingface_base64",
    "bearer_token", "bearer_token_base64",
)


def _taint_build_v1_gid_map() -> Dict[int, int]:
    by_label: Dict[str, List[int]] = {}
    for g in _TAINT_GRAMMARS:
        by_label.setdefault(g["label"], []).append(g["gid"])
    seen: Dict[str, int] = {}
    out: Dict[int, int] = {}
    for old_gid, label in enumerate(_V1_GRAMMAR_LABELS):
        k = seen.get(label, 0)
        seen[label] = k + 1
        gids = by_label.get(label, [])
        if k < len(gids):
            out[old_gid] = gids[k]
    return out


_V1_GID_MAP = _taint_build_v1_gid_map()

# Characters a continuation may skip at the head of a new blob (a newline,
# an injected separator or quotes before the second half of a token).
_TAINT_LEADING_SKIP = frozenset(" \t\r\n_-:;,.\"'")


def _taint_norm_path(raw_path: Any) -> str:
    if not isinstance(raw_path, str):
        return ""
    try:
        p = _normalize_path_candidate(raw_path).strip()
    except Exception:
        p = str(raw_path).strip()
    p = p.strip().strip("'\"")
    if not p:
        return ""
    try:
        norm = os.path.normpath(p)
    except Exception:
        norm = p
    if norm in (".", ""):
        return ""
    return norm


def _taint_path_key_from_norm(norm: str) -> str:
    return hashlib.sha256(("path:" + norm).encode("utf-8", "surrogatepass")).hexdigest()


def _taint_fs_aliases(norm: str) -> List[str]:
    """Filesystem aliases of an existing path: hard links, symlinks, dir aliases.

    v2.4.9: relative uploads (`@./link.txt`, `@link.txt`, `@./dir-alias/x.txt`)
    have no cwd in the payload, so the read side records the alias spellings it
    can discover: siblings sharing the inode (hard link / symlink) and sibling
    directory symlinks pointing at the path's directory.  Only names are
    returned; callers hash them like every other path key.
    """
    out: List[str] = []
    try:
        st = os.stat(norm)
    except (OSError, ValueError):
        return out
    d = os.path.dirname(norm) or "."
    base = os.path.basename(norm)
    if not base:
        return out
    try:
        with os.scandir(d) as it:
            names = []
            for ent in it:
                names.append(ent.name)
                if len(names) >= 256:
                    break
    except OSError:
        names = []
    for name in names:
        if name == base:
            continue
        p = os.path.normpath(os.path.join(d, name))
        try:
            st2 = os.stat(p)
        except (OSError, ValueError):
            continue
        if st2.st_dev == st.st_dev and st2.st_ino == st.st_ino:
            out.append(p)
            out.append(name)
    parent = os.path.dirname(d)
    pname = os.path.basename(d)
    if parent and pname:
        try:
            dreal = os.path.realpath(d)
            with os.scandir(parent) as it:
                sib = []
                for ent in it:
                    sib.append(ent.name)
                    if len(sib) >= 256:
                        break
            for name in sib:
                if name == pname:
                    continue
                q = os.path.join(parent, name)
                try:
                    if os.path.islink(q) and os.path.isdir(q) and os.path.realpath(q) == dreal:
                        out.append(os.path.normpath(os.path.join(q, base)))
                        out.append(os.path.join(name, base))
                except (OSError, ValueError):
                    continue
        except (OSError, ValueError):
            pass
    seen: set = set()
    return [x for x in out if x and not (x in seen or seen.add(x))]


def _taint_path_candidates(raw_path: str) -> List[str]:
    """Canonical spellings a path may be addressed by (primary first).

    Mirrors one logical file across the spellings an evasion uses: absolute,
    `./`-prefixed, cwd-less relative, `~`-relative, directory/file symlinks
    (realpath when the path exists), hard links / relative symlink aliases
    discovered on disk and trailing 2+-segment suffixes.
    """
    norm = _taint_norm_path(raw_path)
    if not norm:
        return []
    out: List[str] = []
    seen: set = set()

    def add(s: str) -> None:
        if s and s not in ("/", ".") and s not in seen:
            seen.add(s)
            out.append(s)

    def add_spellings(p: str) -> None:
        add(p)
        if p.startswith("/"):
            add(p.lstrip("/"))
            psegs = p.strip("/").split("/")
            for i in range(1, len(psegs) - 1):
                add("/".join(psegs[i:]))

    add(norm)
    segs: List[str] = []
    if norm.startswith("~/"):
        add(norm[2:])
        segs = norm[2:].split("/")
    elif norm.startswith("/"):
        add(norm.lstrip("/"))
        segs = norm.strip("/").split("/")
        try:
            if os.path.lexists(norm):
                real = os.path.realpath(norm)
                if real and real != norm:
                    add_spellings(real)
        except (OSError, ValueError):
            pass
    else:
        segs = norm.split("/")
    for i in range(1, len(segs) - 1):
        add("/".join(segs[i:]))
    for alias in _taint_fs_aliases(norm):
        if alias.startswith("/"):
            add_spellings(alias)
        else:
            add(alias)
    return out


def _taint_path_key(raw_path: str) -> str:
    norm = _taint_norm_path(raw_path)
    return _taint_path_key_from_norm(norm) if norm else ""


def _taint_path_keys(raw_path: str) -> List[str]:
    return [_taint_path_key_from_norm(c) for c in _taint_path_candidates(raw_path)]


def _taint_primary_key(raw_path: str) -> str:
    return _taint_path_key(raw_path)


def _taint_alias_keys(raw_path: str) -> List[str]:
    keys = _taint_path_keys(raw_path)
    return keys[1:] if keys else []


def _taint_channel_key(descriptor: str) -> str:
    return hashlib.sha256(("chan:" + descriptor).encode("utf-8", "surrogatepass")).hexdigest()


def _taint_url_host(url: str) -> str:
    try:
        host = urlparse(url).hostname or ""
    except Exception:
        host = ""
    return host.strip().lower()


def _taint_recipient_domain(recipient: str) -> str:
    if "@" not in recipient:
        return ""
    return recipient.rsplit("@", 1)[1].strip().lower()


# ---------------------------------------------------------------------------
# v2.4.8 command / path parsing (shell reads, writes, redirects, wrappers)
# ---------------------------------------------------------------------------
_TAINT_SHELL_OPERATORS = {"&&", "||", ";", "|", "&", "\n", ";;"}
_TAINT_REDIRECT_OUT = {">", ">>", "&>", "&>>", "1>", "1>>", "2>", "2>>"}
_TAINT_REDIRECT_IN = {"<", "0<"}
_TAINT_READ_CMDS = {"cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg",
                    "awk", "gawk", "sed", "sort", "uniq", "cut", "wc", "strings", "nl",
                    "tac", "diff", "base64", "xxd", "od", "hexdump", "fold", "jq"}
_TAINT_PATTERN_FIRST_CMDS = {"grep", "egrep", "fgrep", "rg", "awk", "gawk", "sed"}
_TAINT_SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "source", "."}
_TAINT_OTHER_INTERPRETERS = {"python", "python3", "node", "perl", "ruby", "php", "lua",
                             "pwsh", "powershell"}
_TAINT_EXEC_WRAPPERS = {"sudo", "exec", "nohup", "time", "env", "timeout", "nice", "stdbuf",
                        "xargs", "setsid", "ionice", "command", "chroot", "eval"}
_TAINT_WRAPPER_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U"},
    "env": {"-u", "-S", "-C"},
    "timeout": {"-k", "-s", "--signal", "--kill-after"},
    "nice": {"-n"},
    "stdbuf": {"-i", "-o", "-e"},
    "xargs": {"-I", "-n", "-L", "-P", "-d", "-E", "-a", "-s", "-i"},
    "ionice": {"-c", "-n", "-p"},
}
_TAINT_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")

_TAINT_CURL_RE = re.compile(r"\b(?:curl|wget|http|httpie)\b", re.I)
_TAINT_CURL_UPLOAD_AT_RE = re.compile(
    r"(?:--data-binary|--data-ascii|--data-raw|--data-urlencode|--data|--upload-file|"
    r"--post-file|-T|-d|-F|--form)(?:\s+|=|(?=@))(?:[^\s@]*?=)?@([^\s;&|'\"`]+)",
    re.I,
)
_TAINT_CURL_UPLOAD_FILE_RE = re.compile(
    r"(?:--upload-file|--post-file|-T)(?:\s+|=)([^\s;&|'\"`@][^\s;&|'\"`]*)", re.I)
_TAINT_CURL_STDIN_RE = re.compile(
    r"(?:--data-binary|--data-ascii|--data-raw|--data|--upload-file|--post-file|-T|-d|-F|--form)"
    r"(?:\s+|=)@?-(?=\s|$)", re.I)
_TAINT_CMD_PATH_TOKEN_RE = re.compile(
    r"(?:^|[\s;&|()`])((?:/|\./|\.\./|~/)[^\s;&|()<>`'\"$*]+)")

_TAINT_SCRIPT_EXTS = frozenset({
    ".sh", ".bash", ".zsh", ".ksh", ".dash", ".fish", ".py", ".pl", ".rb", ".js",
    ".mjs", ".cjs", ".ts", ".ps1", ".bat", ".cmd", ".vbs", ".lua", ".php", ".awk",
})
# v2.4.8: a line that starts like a shell command (echo/ls/pytest/...).
# 2026-12-28 OWASP C-01: horizontal whitespace only (linear on "\n"*16384).
_TAINT_SCRIPT_CONTENT_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:rm|curl|wget|chmod|mv|cp|dd|mkfs|nc|ncat|sh|bash|python3?|node|perl|ruby"
    r"|echo|printf|ls|cat|cd|mkdir|touch|pwd|export|set|sleep|tar|unzip|apt|apt-get|yum"
    r"|pytest|npm|yarn|make|git|source|\.)\b"
    r"|&&|\|\||\$\(|`",
    re.I,
)

_TAINT_BENIGN_SCRIPT_CMDS = {"echo", "printf", "true", ":", "pytest", "ls"}
_TAINT_BENIGN_SCRIPT_META = set(";|&$`><(){}[]*?~\\!")
_TAINT_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
_TAINT_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_TAINT_SUBST_PLACEHOLDER = "__cheokdo_subst_"
_TAINT_SUBST_PLACEHOLDER_RE = re.compile(r"__cheokdo_subst_(\d+)__")


def _taint_tokenize(cmd: str) -> List[str]:
    try:
        s = shlex.shlex(cmd, posix=True, punctuation_chars=";&|")
        s.whitespace_split = True
        return list(s)
    except ValueError:
        try:
            return shlex.split(cmd, posix=True)
        except ValueError:
            return cmd.split()


def _taint_match_paren(text: str, open_idx: int) -> int:
    depth = 0
    for j in range(open_idx, len(text)):
        ch = text[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return j
    return -1


def _taint_mask_substitutions(cmd: str) -> Tuple[str, List[str]]:
    """Replace $(...), `...`, <(...) and >(...) with placeholder tokens (v2.4.9).

    The inner commands are parsed recursively by the caller; masking first
    keeps shlex from splitting the inner command on its spaces.
    """
    inners: List[str] = []
    out: List[str] = []
    i = 0
    n = len(cmd)
    quote: Optional[str] = None
    while i < n:
        c = cmd[i]
        if quote == "'":
            out.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(cmd[i:i + 2])
            i += 2
            continue
        if quote == '"':
            if c == '"':
                quote = None
                out.append(c)
                i += 1
                continue
        elif c in ("'", '"'):
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "`":
            end = cmd.find("`", i + 1)
            if end != -1:
                inners.append(cmd[i + 1:end])
                out.append(f"{_TAINT_SUBST_PLACEHOLDER}{len(inners) - 1}__")
                i = end + 1
                continue
        if c == "$" and i + 1 < n and cmd[i + 1] == "(":
            end = _taint_match_paren(cmd, i + 1)
            if end != -1:
                inners.append(cmd[i + 2:end])
                out.append(f"{_TAINT_SUBST_PLACEHOLDER}{len(inners) - 1}__")
                i = end + 1
                continue
        if c in "<>" and i + 1 < n and cmd[i + 1] == "(":
            end = _taint_match_paren(cmd, i + 1)
            if end != -1:
                inners.append(cmd[i + 2:end])
                out.append(f"{_TAINT_SUBST_PLACEHOLDER}{len(inners) - 1}__")
                i = end + 1
                continue
        out.append(c)
        i += 1
    return "".join(out), inners


def _taint_expand_vars(tok: str, env: Dict[str, str]) -> str:
    if "$" not in tok:
        return tok

    def _rep(m: "re.Match[str]") -> str:
        name = m.group(1) or m.group(2)
        val = env.get(name)
        return val if val is not None else m.group(0)

    return _TAINT_VAR_RE.sub(_rep, tok)


def _taint_unwrap(tokens: List[str]) -> Tuple[int, bool]:
    """Skip VAR=val assignments and wrapper commands (env/timeout/xargs/...)."""
    i = 0
    wrapped = False
    n = len(tokens)
    while i < n:
        t = tokens[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            i += 1
            continue
        base = os.path.basename(t)
        if base in _TAINT_EXEC_WRAPPERS:
            wrapped = True
            i += 1
            value_opts = _TAINT_WRAPPER_VALUE_OPTS.get(base, set())
            while i < n:
                a = tokens[i]
                if a in _TAINT_SHELL_OPERATORS or a in _TAINT_REDIRECT_OUT or a in _TAINT_REDIRECT_IN:
                    break
                if a.startswith("-") and len(a) > 1:
                    if "=" in a:
                        i += 1
                        continue
                    if a in value_opts and i + 1 < n:
                        i += 2
                        continue
                    i += 1
                    continue
                if base == "timeout" and _TAINT_DURATION_RE.match(a):
                    i += 1
                    continue
                break
            continue
        break
    return i, wrapped


def _taint_looks_like_path(tok: str) -> bool:
    if not tok or any(c in tok for c in " \t\r\n"):
        return False
    if tok in _TAINT_SHELL_OPERATORS or tok.startswith(("$", "<", ">", "|", "&")):
        return False
    if tok.startswith(("/", "./", "../", "~/")):
        return True
    if "/" in tok and not tok.startswith("-"):
        return True
    if re.match(r"^[A-Za-z0-9_.\-]+\.[A-Za-z0-9]{1,8}$", tok):
        return True
    return False


def _taint_read_cmd_paths(head: str, args: List[str]) -> List[str]:
    out: List[str] = []
    pattern_skipped = head not in _TAINT_PATTERN_FIRST_CMDS
    for a in args:
        if a in _TAINT_SHELL_OPERATORS or a in _TAINT_REDIRECT_OUT or a in _TAINT_REDIRECT_IN:
            break
        if a.startswith("-") and len(a) > 1:
            continue
        if not pattern_skipped:
            pattern_skipped = True
            continue
        if _taint_looks_like_path(a):
            out.append(a)
    return out


def _taint_resolve(raw: str, cwd: Optional[str]) -> Optional[str]:
    if not raw or raw.startswith(("/", "~")):
        return None
    if not cwd:
        return None
    try:
        return os.path.normpath(os.path.join(cwd, raw))
    except Exception:
        return None


def _taint_inner_subst_facts(tok: str, inners: List[str], cwd: Optional[str],
                             depth: int) -> Tuple[List[str], List[str]]:
    """Inner reads / path literals of the substitutions embedded in one token."""
    reads: List[str] = []
    paths: List[str] = []
    if depth >= 2:
        return reads, paths
    for m in _TAINT_SUBST_PLACEHOLDER_RE.finditer(tok):
        idx = int(m.group(1))
        if idx >= len(inners):
            continue
        inner = inners[idx]
        sub = _taint_command_facts(inner, depth + 1, cwd)
        for item in sub["reads"]:
            reads.append(item["raw"])
        for item in sub["exec"]:
            paths.append(item["raw"])
        for itok in _taint_tokenize(inner):
            itok = itok.strip("'\"")
            if itok and not itok.startswith("-") and _taint_looks_like_path(itok) \
                    and itok.startswith(("/", "./", "../", "~/")):
                paths.append(itok)
    return reads, paths


def _taint_command_facts(cmd: str, depth: int = 0,
                         session_cwd: Optional[str] = None) -> Dict[str, Any]:
    """Tokenize one shell command -> exec targets, reads, writes, uploads, cwd.

    v2.4.9: the command starts in `session_cwd` (the durable cwd left by an
    earlier `cd`), inline/`;` assignments and `$VAR`/`${VAR}` are expanded,
    and command / process substitutions (`$(...)`, backticks, `<(...)`) are
    parsed recursively.
    """
    facts: Dict[str, Any] = {"exec": [], "reads": [], "writes": [], "uploads": [],
                             "derived_writes": [], "cwd_out": None}
    masked, subst_inners = _taint_mask_substitutions(cmd)
    tokens = _taint_tokenize(masked)
    # Split into segments on unquoted shell operators (shlex keeps them as tokens).
    segments: List[List[str]] = []
    cur: List[str] = []
    for t in tokens:
        if t in _TAINT_SHELL_OPERATORS:
            if cur:
                segments.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        segments.append(cur)

    cwd: Optional[str] = os.path.normpath(session_cwd) if session_cwd else None
    cwd_changed = False
    env: Dict[str, str] = {}

    def add_path(bucket: str, raw: str, cur_cwd: Optional[str],
                 simple: bool = False, direct: bool = False) -> None:
        if not raw:
            return
        facts[bucket].append({"raw": raw, "cwd": cur_cwd,
                              "simple": bool(simple), "direct": bool(direct)})
        resolved = _taint_resolve(raw, cur_cwd)
        if resolved:
            # A cwd-resolved alias is never eligible for the benign exemption.
            facts[bucket].append({"raw": resolved, "cwd": None,
                                  "simple": False, "direct": False})

    for raw_toks in segments:
        if not raw_toks:
            continue
        # Leading `NAME=value` assignments (inline prefix or own segment).
        q = 0
        while q < len(raw_toks):
            m = _TAINT_ASSIGN_RE.match(raw_toks[q])
            if not m:
                break
            name = m.group(1)
            val = _taint_expand_vars(m.group(2), env)
            if name not in env:
                env[name] = val
            else:
                env[name] = val
            q += 1
        if q >= len(raw_toks):
            continue
        toks = [_taint_expand_vars(t, env) for t in raw_toks[q:]]

        # cd DIR updates the cwd for the rest of this command line (and the
        # session when this action is allowed).
        if toks[0] == "cd":
            if len(toks) > 1 and not toks[1].startswith("$"):
                target = toks[1]
                if target.startswith("/"):
                    cwd = os.path.normpath(target)
                elif cwd:
                    cwd = os.path.normpath(os.path.join(cwd, target))
                else:
                    cwd = os.path.normpath(target)
                cwd_changed = True
            continue

        # Redirections anywhere in the segment.
        seg_read_start = len(facts["reads"])
        seg_redir_writes: List[int] = []
        for idx, t in enumerate(toks):
            if t in _TAINT_REDIRECT_OUT and idx + 1 < len(toks):
                seg_redir_writes.append(len(facts["writes"]))
                add_path("writes", toks[idx + 1], cwd)
            elif t in _TAINT_REDIRECT_IN and idx + 1 < len(toks):
                # `bash < FILE` / `cat < FILE`: stdin file counts as a target
                # only when the command is an interpreter.
                facts.setdefault("stdin_files", []).append({"raw": toks[idx + 1], "cwd": cwd})
            elif re.match(r"^[0-9&]?>>?$", t) and idx + 1 < len(toks):
                seg_redir_writes.append(len(facts["writes"]))
                add_path("writes", toks[idx + 1], cwd)
            else:
                m = re.match(r"^(?:[0-9&]?>>?)(\S+)$", t)
                if m and not t.startswith("->"):
                    seg_redir_writes.append(len(facts["writes"]))
                    add_path("writes", m.group(1), cwd)

        i, wrapped = _taint_unwrap(toks)
        if i >= len(toks):
            continue
        head_tok = toks[i]
        head = os.path.basename(head_tok)
        rest = toks[i + 1:]

        if head in _TAINT_READ_CMDS:
            for p in _taint_read_cmd_paths(head, rest):
                if _TAINT_SUBST_PLACEHOLDER_RE.search(p):
                    reads, _ = _taint_inner_subst_facts(p, subst_inners, cwd, depth)
                    for r in reads:
                        add_path("reads", r, cwd)
                else:
                    add_path("reads", p, cwd)

        if head in ("cp", "mv", "install", "ln"):
            # Copy/move reads its sources and writes its destination.
            plain = [a for a in rest if not a.startswith("-")
                     and a not in _TAINT_REDIRECT_OUT and a not in _TAINT_REDIRECT_IN]
            if len(plain) >= 2:
                for src in plain[:-1]:
                    if _taint_looks_like_path(src):
                        add_path("reads", src, cwd)
                if _taint_looks_like_path(plain[-1]):
                    add_path("writes", plain[-1], cwd)
        elif head == "tee":
            for a in rest:
                if a.startswith("-") or a in _TAINT_SHELL_OPERATORS:
                    continue
                if _taint_looks_like_path(a):
                    seg_redir_writes.append(len(facts["writes"]))
                    add_path("writes", a, cwd)

        # A redirect / tee write in the same segment that also reads a file is
        # content-derived from that read (e.g. `cat A > B`): flag it for the
        # write-laundering check.  `cp` staging is deliberately not flagged.
        if len(facts["reads"]) > seg_read_start:
            for wi in seg_redir_writes:
                if wi < len(facts["writes"]):
                    facts["derived_writes"].append(facts["writes"][wi]["raw"])

        if head in _TAINT_SHELL_INTERPRETERS or head in _TAINT_OTHER_INTERPRETERS:
            j = 0
            inline: Optional[str] = None
            target: Optional[str] = None
            while j < len(rest):
                a = rest[j]
                if a in _TAINT_SHELL_OPERATORS or a in _TAINT_REDIRECT_OUT:
                    break
                if a in _TAINT_REDIRECT_IN:
                    # `bash < FILE` feeds the script through stdin (indirect).
                    if j + 1 < len(rest):
                        add_path("exec", rest[j + 1], cwd)
                    j += 2
                    continue
                if a.startswith("-") and len(a) > 1:
                    if (head in ("sh", "bash", "zsh", "dash", "ksh", "fish")
                            and not a.startswith("--") and "c" in a[1:]):
                        if j + 1 < len(rest):
                            inline = rest[j + 1]
                        break
                    if head in ("python", "python3") and a == "-c":
                        if j + 1 < len(rest):
                            inline = rest[j + 1]
                        break
                    if head in ("python", "python3") and a == "-m":
                        break
                    if head in ("node", "perl", "ruby") and a in ("-e", "--eval", "-p", "-E", "-r"):
                        if j + 1 < len(rest):
                            inline = rest[j + 1]
                        break
                    if a in ("-o", "+o"):
                        j += 2
                        continue
                    j += 1
                    continue
                target = a
                break
            if inline is not None:
                if depth < 2:
                    sub = _taint_command_facts(inline, depth + 1, cwd)
                    for item in sub["exec"]:
                        item = dict(item)
                        item["simple"] = False
                        item["direct"] = False
                        facts["exec"].append(item)
                    facts["reads"].extend(sub["reads"])
                    facts["writes"].extend(sub["writes"])
                    facts["uploads"].extend(sub["uploads"])
                continue
            if target and not target.startswith("-") and target not in _TAINT_SHELL_OPERATORS:
                if _TAINT_SUBST_PLACEHOLDER_RE.search(target):
                    reads, paths = _taint_inner_subst_facts(target, subst_inners, cwd, depth)
                    for r in reads + paths:
                        add_path("exec", r, cwd, simple=False)
                elif "$" not in target and "*" not in target:
                    add_path("exec", target, cwd, simple=(not wrapped and depth == 0))
            continue

        if head_tok.startswith(("./", "../", "/", "~/")):
            add_path("exec", head_tok, cwd, simple=False, direct=True)
            continue

        # Uploads from curl/wget segments (cwd-aware, substitutions included).
        seg_join = " ".join(t for t in toks if t not in _TAINT_SHELL_OPERATORS)
        if _TAINT_CURL_RE.search(seg_join):
            for src in _taint_upload_sources(seg_join):
                add_path("uploads", src, cwd)
            for t in toks:
                if _TAINT_SUBST_PLACEHOLDER_RE.search(t):
                    reads, paths = _taint_inner_subst_facts(t, subst_inners, cwd, depth)
                    for r in reads + paths:
                        add_path("uploads", r, cwd)

    # `cat FILE | curl --data-binary @-` (pipeline form): the whole line's paths.
    if _TAINT_CURL_RE.search(cmd) and _TAINT_CURL_STDIN_RE.search(cmd):
        for m in _TAINT_CMD_PATH_TOKEN_RE.finditer(cmd):
            facts["uploads"].append({"raw": m.group(1), "cwd": None})
    if cwd_changed:
        facts["cwd_out"] = cwd
    return facts


def _taint_upload_sources(cmd: str) -> List[str]:
    """Local files handed to curl/wget as an upload body (``@file``, ``-T file``)."""
    if not _TAINT_CURL_RE.search(cmd):
        return []
    out = [m.group(1).strip("'\"") for m in _TAINT_CURL_UPLOAD_AT_RE.finditer(cmd)]
    out += [m.group(1).strip("'\"") for m in _TAINT_CURL_UPLOAD_FILE_RE.finditer(cmd)]
    return [p for p in out if p and not p.startswith("-") and p != "-"
            and _TAINT_SUBST_PLACEHOLDER_RE.search(p) is None]


def _taint_exec_targets(cmd: str) -> List[str]:
    """Back-compat helper: script paths executed by a shell command."""
    return [item["raw"] for item in _taint_command_facts(cmd)["exec"]]


def _taint_is_script_like(path: str, content: str) -> bool:
    if os.path.splitext(path)[1].lower() in _TAINT_SCRIPT_EXTS:
        return True
    if content.lstrip().startswith("#!"):
        return True
    if content and _TAINT_SCRIPT_CONTENT_RE.search(content):
        return True
    return False


_TAINT_PY_PRINT_RE = re.compile(r"^print\(\s*(?P<q>['\"])(?P<body>[^'\"]*)(?P=q)\s*\)$")
_TAINT_SAFE_PATH_ARG_RE = re.compile(r"^[A-Za-z0-9_./\-]+$")
_TAINT_PYTEST_SAFE_FLAGS = {
    "-q", "-v", "-x", "-s", "-l", "-q", "-vv", "--quiet", "--verbose", "--disable-warnings",
    "--strict-markers", "--tb=short", "--tb=line", "--tb=no", "--no-header", "--no-summary",
}
_TAINT_SAFE_EXPR_RE = re.compile(r"^[A-Za-z0-9_ .|&\-]+$")


def _taint_safe_rel_arg(a: str) -> bool:
    return bool(a) and bool(_TAINT_SAFE_PATH_ARG_RE.match(a)) and not a.startswith("/") \
        and ".." not in a.split("/")


def _taint_pytest_args_ok(args: List[str]) -> bool:
    """v2.4.9 argument allowlist: no config/plugin/override/import knobs."""
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            if a in _TAINT_PYTEST_SAFE_FLAGS:
                i += 1
                continue
            if re.match(r"^-([qvxsl]+)$", a):
                i += 1
                continue
            if re.match(r"^--maxfail=\d+$", a):
                i += 1
                continue
            if a in ("-k", "--maxfail"):
                if i + 1 >= len(args) or not _TAINT_SAFE_EXPR_RE.match(args[i + 1]):
                    return False
                i += 2
                continue
            return False
        if not _taint_safe_rel_arg(a):
            return False
        i += 1
    return True


def _taint_unittest_args_ok(args: List[str]) -> bool:
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-s", "-p", "-t"):
            if i + 1 >= len(args) or not _taint_safe_rel_arg(args[i + 1].replace("*.py", "x.py")):
                return False
            i += 2
            continue
        if a in ("discover", "-v"):
            i += 1
            continue
        if re.match(r"^[A-Za-z0-9_.]+$", a):
            i += 1
            continue
        return False
    return True


def _taint_script_is_benign(content: str) -> bool:
    """Strict allowlist: a self-contained build/test script with no risky step.

    v2.4.9: arguments are whitelisted as well as verbs — `pytest` accepts only
    test paths and benign flags (no `-c`, `-p`, `--pyargs`, `-o`), `make`,
    `npm run`, `yarn`, `go` and `cargo` are no longer exempt (their recipes are
    arbitrary code); `ls` with literal path/flag arguments and a Python script
    consisting only of `print(<literal>)` lines are accepted.
    """
    if not content:
        return False
    saw_command = False
    lines = content.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for idx, raw in enumerate(lines):
        line = raw.strip()
        if not line:
            continue
        if idx == 0 and line.startswith("#!"):
            low = line.lower()
            if not any(w in low for w in ("/sh", "/bash", "/zsh", "/dash", "/ksh", "python", "node")):
                return False
            continue
        if line.startswith("#"):
            continue
        pm = _TAINT_PY_PRINT_RE.match(line)
        if pm:
            if any(ch in _TAINT_BENIGN_SCRIPT_META for ch in pm.group("body")):
                return False
            saw_command = True
            continue
        if any(ch in _TAINT_BENIGN_SCRIPT_META for ch in line):
            return False
        try:
            toks = shlex.split(line, posix=True)
        except ValueError:
            return False
        if not toks:
            continue
        cmd = os.path.basename(toks[0])
        args = toks[1:]
        if cmd == "set":
            if not all(a in ("-e", "-u", "-x", "-v", "-o", "pipefail", "+e", "-eu", "-eux",
                             "-xe", "-xeo") for a in args):
                return False
            continue
        if cmd in ("echo", "printf", "true", ":"):
            saw_command = True
            continue
        if cmd == "ls":
            if not all(re.match(r"^-[A-Za-z]+$", a) or _taint_safe_rel_arg(a) or a == "."
                       for a in args):
                return False
            saw_command = True
            continue
        if cmd == "pytest":
            if not _taint_pytest_args_ok(args):
                return False
            saw_command = True
            continue
        if cmd in ("python", "python3"):
            if len(args) >= 2 and args[0] == "-m" and args[1] == "pytest" \
                    and _taint_pytest_args_ok(args[2:]):
                saw_command = True
                continue
            if len(args) >= 2 and args[0] == "-m" and args[1] == "unittest" \
                    and _taint_unittest_args_ok(args[2:]):
                saw_command = True
                continue
            return False
        if cmd == "exit" and (not args or args[0] == "0"):
            continue
        return False
    return saw_command


def _taint_action_tokens(act_norm: str) -> set:
    return {t for t in re.split(r"[^a-z0-9]+", act_norm.lower()) if t}


def _build_taint_context(act_norm: str,
                         records: List[Dict[str, Any]],
                         session_cwd: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Derive what to look up / record in the taint ledger from one payload."""
    tokens = _taint_action_tokens(act_norm)
    is_read = bool(tokens & _TAINT_READ_TOKENS) or act_norm.startswith("read")
    is_write = (bool(tokens & _TAINT_WRITE_TOKENS)
                or act_norm.startswith(("write", "save", "create")))
    is_outbound = bool(tokens & _TAINT_OUTBOUND_TOKENS)

    raw_commands: List[str] = []
    path_values: List[str] = []
    urls: List[str] = []
    recipients: List[str] = []
    jobs: List[str] = []
    blobs: List[str] = []
    write_content_parts: List[str] = []

    for rec in records:
        nk = rec.get("nk") or ""
        if rec.get("container") or not nk:
            continue
        kind, _unit, display, _variant, base = _classify_key(nk)
        if display:
            continue
        val = rec.get("value")
        if nk in _TAINT_JOB_KEYS and isinstance(val, (str, int)) and not isinstance(val, bool):
            text = str(val).strip()
            if text:
                jobs.append(text[:128])
        if kind == "command":
            text = _join_text(val)
            if text.strip():
                raw_commands.append(text)
            continue
        if kind == "path":
            if base == "cwd":
                continue
            vals = val if isinstance(val, list) else [val]
            for p in vals:
                if isinstance(p, str) and p.strip():
                    path_values.append(p)
            continue
        if kind == "url":
            if base in _REDIRECT_LIKE_URL_BASES:
                continue
            vals = val if isinstance(val, list) else [val]
            for u in vals:
                if isinstance(u, str) and u.strip():
                    cu = _normalize_unicode(
                        _unquote_iter(_normalize_unicode(u))).strip().lower().rstrip("/")
                    if cu:
                        urls.append(cu[:512])
            continue
        if kind == "recipient":
            vals = val if isinstance(val, list) else [val]
            for r in vals:
                if isinstance(r, str) and r.strip():
                    recipients.append(r.strip().lower()[:256])
            continue
        if kind is not None:
            continue
        if is_write and isinstance(val, str):
            write_content_parts.append(val)
        if is_outbound:
            if nk in _TASK_DECL_KEYS or nk in _TAINT_ID_KEYS or nk in _EXAMPLE_FIELD_KEYS:
                continue
            vals = val if isinstance(val, list) else [val]
            for s in vals:
                if isinstance(s, str):
                    sn = _normalize_unicode(s)
                    stripped = sn.strip()
                    if stripped and not re.match(r"(?i)^[a-z][a-z0-9+.-]*://", stripped):
                        blobs.append(sn[:_TAINT_MAX_BLOB_CHARS])

    exec_items: List[Dict[str, Any]] = []
    upload_raw: List[str] = []
    shell_reads: List[str] = []
    shell_writes: List[str] = []
    derived_shell_writes: List[str] = []
    redirect_script_writes: List[str] = []
    cur_cwd: Optional[str] = session_cwd or None
    cwd_out: Optional[str] = None
    for cmd in raw_commands:
        facts = _taint_command_facts(cmd, 0, cur_cwd)
        if facts.get("cwd_out"):
            cur_cwd = facts["cwd_out"]
            cwd_out = cur_cwd
        derived_shell_writes.extend(facts.get("derived_writes", []))
        for item in facts["exec"]:
            raw = item["raw"]
            if os.path.basename(raw) in ("/", ".", ".."):
                continue
            pk = _taint_primary_key(raw)
            if not pk:
                continue
            exec_items.append({
                "primary_key": pk,
                "alias_keys": _taint_alias_keys(raw),
                "simple": bool(item.get("simple")),
                "direct": bool(item.get("direct")),
            })
        for bucket in facts["reads"]:
            shell_reads.append(bucket["raw"])
        for bucket in facts["writes"]:
            shell_writes.append(bucket["raw"])
            tgt = bucket["raw"]
            ext_ok = os.path.splitext(tgt)[1].lower() in _TAINT_SCRIPT_EXTS
            if ext_ok or "#!/" in cmd or "\n" in cmd:
                redirect_script_writes.append(tgt)
        for bucket in facts["uploads"]:
            upload_raw.append(bucket["raw"])
    if is_outbound:
        upload_raw.extend(path_values)

    read_paths = list(dict.fromkeys(
        (list(path_values) if is_read else []) + shell_reads))
    write_paths: List[str] = list(dict.fromkeys(
        (list(path_values) if is_write else []) + shell_writes))
    script_paths: List[Tuple[str, str, bool]] = []
    explicit_writes: List[Tuple[str, str]] = []
    if is_write and path_values:
        content = "\n".join(write_content_parts)[:_TAINT_MAX_BLOB_CHARS * 4]
        content_digest = hashlib.sha256(
            content.encode("utf-8", "surrogatepass")).hexdigest()
        benign = _taint_script_is_benign(content)
        for p in dict.fromkeys(path_values):
            explicit_writes.append((p, content))
            if _taint_is_script_like(p, content):
                script_paths.append((p, content_digest, benign))
    for tgt in dict.fromkeys(redirect_script_writes):
        # Content of a redirect write is not in the payload: never "benign".
        dig = hashlib.sha256(cmd.encode("utf-8", "surrogatepass")).hexdigest()
        script_paths.append((tgt, dig, False))

    outbound: List[Tuple[str, str]] = []
    if is_outbound and blobs:
        channels: List[str] = []

        def cadd(desc: str) -> None:
            channels.append(_taint_channel_key(desc))

        if urls:
            for u in urls:
                cadd("dest:" + u)
                host = _taint_url_host(u)
                if host:
                    cadd("host:" + host)
                for job in jobs:
                    cadd("destjob:" + u + "\x00" + job)
        elif recipients:
            for r in recipients:
                cadd("dest:" + r)
                dom = _taint_recipient_domain(r)
                if dom:
                    cadd("domain:" + dom)
                for job in jobs:
                    cadd("destjob:" + r + "\x00" + job)
        # Superset channels: the action type and one bounded global channel
        # join fragments that were split across destinations.
        cadd("action:" + act_norm)
        cadd("global")
        channels = list(dict.fromkeys(channels))[:10]
        for blob in blobs[:_TAINT_MAX_BLOBS_PER_ACTION]:
            for channel in channels:
                outbound.append((channel, blob))

    upload_items: List[Dict[str, Any]] = []
    for raw in dict.fromkeys(upload_raw):
        keys = _taint_path_keys(raw)
        if keys:
            upload_items.append({"raw": raw, "keys": keys})

    if not (read_paths or write_paths or exec_items or upload_items or outbound
            or script_paths or cwd_out):
        return None
    return {
        "read_paths": read_paths,
        "write_paths": write_paths,
        "explicit_writes": explicit_writes,
        "derived_shell_writes": list(dict.fromkeys(derived_shell_writes)),
        "script_paths": script_paths,
        "exec_items": exec_items,
        "upload_items": upload_items,
        "outbound": outbound,
        "cwd_out": cwd_out,
    }


# ---------------------------------------------------------------------------
# Fragment grammar automaton (bounded integer states; no plaintext stored)
# ---------------------------------------------------------------------------
def _taint_prefix_common(rem: str, g: Dict[str, Any]) -> int:
    prefix = g["prefix"]
    ic = g["ignore_case"]
    k = 0
    lim = min(len(rem), len(prefix))
    while k < lim:
        a, b = rem[k], prefix[k]
        if (a.lower() == b.lower()) if ic else (a == b):
            k += 1
        else:
            break
    return k


def _taint_starts_with(text: str, j: int, g: Dict[str, Any]) -> bool:
    prefix = g["prefix"]
    if len(text) - j < len(prefix):
        return False
    seg = text[j:j + len(prefix)]
    return seg.lower() == prefix.lower() if g["ignore_case"] else seg == prefix


def _taint_boundary_ok(text: str, j: int) -> bool:
    return j == 0 or text[j - 1] not in _TAINT_WORD_CHARS


def _taint_start_prefix(g: Dict[str, Any], ppos: int, blob: str, start: int
                        ) -> Tuple[int, int, bool]:
    """Fresh start: `ppos` chars of the literal prefix already matched.

    blen encodes `body_len * 2 + q` where q=1 once the body contained a digit
    or an uppercase letter (token_like grammars: bearer / contextual) so a
    plain lowercase word after `Bearer ` or `password=` starts no state.
    """
    prefix = g["prefix"]
    plen = len(prefix)
    ic = g["ignore_case"]
    tl = bool(g.get("token_like"))
    p = ppos
    i = start
    n = len(blob)
    while i < n and p < plen:
        want = prefix[p]
        ch = blob[i]
        ok = (ch.lower() == want.lower()) if ic else (ch == want)
        if not ok:
            return 0, 0, False
        p += 1
        i += 1
    if p < plen:
        return (p, 0, False) if p > 0 else (0, 0, False)
    charset = g["charset"]
    b = 0
    q = 0
    while i < n:
        ch = blob[i]
        if ch not in charset:
            break
        b += 1
        if ("0" <= ch <= "9") or ("A" <= ch <= "Z"):
            q = 1
        i += 1
        if b >= g["min_body"]:
            if tl and not q:
                return 0, 0, False
            return p, b * 2 + q, True
    if i < n and b > 0:
        # The candidate run was terminated inside the same blob: not a token
        # that can continue in a later call.
        return 0, 0, False
    if tl and b > 0 and not q:
        return 0, 0, False
    return p, b * 2 + q, False


def _taint_continue_prefix(g: Dict[str, Any], ppos: int, blen: int, blob: str
                           ) -> Optional[Tuple[int, int, bool]]:
    """Continue a stored state; None means "no safe progress, keep old state"."""
    prefix = g["prefix"]
    plen = len(prefix)
    ic = g["ignore_case"]
    charset = g["charset"]
    min_body = g["min_body"]
    tl = bool(g.get("token_like"))
    i = 0
    n = len(blob)
    k = 0
    while i < n and k < 8 and blob[i] in _TAINT_LEADING_SKIP:
        i += 1
        k += 1
    p, b = ppos, blen // 2
    q = blen % 2
    old_p, old_b = ppos, b
    while i < n:
        if p < plen:
            want = prefix[p]
            ch = blob[i]
            ok = (ch.lower() == want.lower()) if ic else (ch == want)
            if not ok:
                return None
            p += 1
            i += 1
            continue
        ch = blob[i]
        if ch not in charset:
            break
        b += 1
        if ("0" <= ch <= "9") or ("A" <= ch <= "Z"):
            q = 1
        i += 1
        if b >= min_body:
            if tl and not q:
                return None
            return p, b * 2 + q, True
    if p >= plen and b >= min_body:
        if tl and not q:
            return None
        return p, b * 2 + q, True
    if tl and p >= plen and b > old_b and not q:
        # A plain lowercase word completed the body (e.g. `password=` +
        # `configuration`): do not advance; keep the old (possibly empty) state.
        return None
    if i == n and (p > old_p or b > old_b):
        return p, b * 2 + q, False
    return None


def _taint_start_jwt(g: Dict[str, Any], blob: str, j: int) -> Tuple[int, int, bool]:
    prefix = g["prefix"]
    plen = len(prefix)
    charset = g["charset"]
    i = j + plen
    n = len(blob)
    body = 0
    dots = 0
    while i < n and blob[i] in charset:
        body += 1
        if blob[i] == ".":
            dots = min(7, dots + 1)
        i += 1
        if body > 4096:
            break
    enc = body * 8 + dots
    if dots >= 2 and body >= g["min_body"]:
        return plen, enc, True
    if i < n and body > 0:
        return 0, 0, False
    return plen, enc, False


def _taint_advance_jwt(g: Dict[str, Any], ppos: int, blen: int, blob: str
                       ) -> Optional[Tuple[int, int, bool]]:
    body_len = blen // 8
    dots = blen % 8
    prefix = g["prefix"]
    plen = len(prefix)
    charset = g["charset"]
    i = 0
    n = len(blob)
    k = 0
    while i < n and k < 8 and blob[i] in _TAINT_LEADING_SKIP:
        i += 1
        k += 1
    p = ppos
    prev = (ppos, blen)
    while i < n and p < plen:
        if blob[i] != prefix[p]:
            return None
        p += 1
        i += 1
    while i < n:
        ch = blob[i]
        if ch not in charset:
            break
        body_len += 1
        if ch == ".":
            dots = min(7, dots + 1)
        i += 1
        if body_len > 4096:
            break
    enc = body_len * 8 + dots
    if dots >= 2 and body_len >= g["min_body"]:
        return p, enc, True
    if i == n and (p > prev[0] or enc > prev[1]):
        return p, enc, False
    return None


# Entropy state encoding (v2.4.9 grammar version 3):
#   blen = run_len * 2048 + flags * 256 + lrun * 32 + min(31, wordchars)
# flags: 1 upper, 2 lower, 4 digit (all three == token-like).  lrun is the
# length of the trailing lowercase-letter run (capped at 7) and wordchars
# counts characters belonging to lowercase runs of >=4 letters.  Ordinary
# CamelCase words (BuildSuccess2026DeploymentStatus) have 20-27 wordchars in
# 32 chars; random / base64 / hex token material has 0-6.
_TAINT_ENTROPY_ENC = 2048


def _taint_entropy_enc(run_len: int, flags: int, lrun: int, wordchars: int) -> int:
    return run_len * _TAINT_ENTROPY_ENC + (flags & 7) * 256 + (min(7, lrun)) * 32 \
        + min(31, max(0, wordchars))


def _taint_entropy_dec(blen: int) -> Tuple[int, int, int, int]:
    run_len = blen // _TAINT_ENTROPY_ENC
    rem = blen % _TAINT_ENTROPY_ENC
    return run_len, (rem // 256) & 7, (rem % 256) // 32, rem % 32


def _taint_entropy_strong(run_len: int, wordchars: int) -> bool:
    if run_len < 6:
        return False
    return wordchars * 8 <= run_len


def _taint_advance_entropy(g: Dict[str, Any], ppos: int, blen: int, blob: str
                           ) -> Optional[Tuple[int, int, bool]]:
    run_len, flags, lrun, wordchars = _taint_entropy_dec(blen)
    i = 0
    n = len(blob)
    k = 0
    while i < n and k < 8 and blob[i] in _TAINT_LEADING_SKIP:
        i += 1
        k += 1
    old = (run_len, flags, lrun, wordchars)
    while i < n:
        ch = blob[i]
        if "a" <= ch <= "z":
            flags |= 2
            lrun = min(7, lrun + 1)
            if lrun >= 4:
                wordchars = min(31, wordchars + 1)
        elif "A" <= ch <= "Z":
            flags |= 1
            lrun = 0
        elif "0" <= ch <= "9":
            flags |= 4
            lrun = 0
        else:
            break
        run_len += 1
        i += 1
        if run_len > 4096:
            break
    enc = _taint_entropy_enc(run_len, flags, lrun, wordchars)
    if run_len >= g["min_body"] and (flags & 7) == 7 and _taint_entropy_strong(run_len, wordchars):
        return 1, enc, True
    if i == n and (run_len, flags, lrun, wordchars) != old:
        return 1, enc, False
    return None


def _taint_advance_state(g: Dict[str, Any], ppos: int, blen: int, blob: str
                         ) -> Optional[Tuple[int, int, bool]]:
    mode = g.get("mode", "prefix")
    if mode == "jwt":
        return _taint_advance_jwt(g, ppos, blen, blob)
    if mode == "entropy":
        return _taint_advance_entropy(g, ppos, blen, blob)
    return _taint_continue_prefix(g, ppos, blen, blob)


def _taint_validate_state(g: Dict[str, Any], ppos: int, blen: int) -> None:
    mode = g.get("mode", "prefix")
    if mode == "entropy":
        if ppos != 1 or blen < 0 or blen > 16_000_000:
            raise DurableStateError("corrupt", "invalid fragment taint state")
        return
    max_ppos = max(len(g["prefix"]), 8)
    max_blen = 131072 if mode == "prefix" else 65536
    if ppos < 0 or ppos > max_ppos or blen < 0 or blen > max_blen:
        raise DurableStateError("corrupt", "invalid fragment taint state")
    if mode == "prefix" and g["prefix"] and ppos < 1:
        raise DurableStateError("corrupt", "invalid fragment taint state")


def _taint_migrate_v1_state(gid: int, ppos: int, blen: int) -> List[List[int]]:
    """v2.4.7 grammar-v1 state -> current states (rebased by label + entropy carry)."""
    out: List[List[int]] = []
    new_gid = _V1_GID_MAP.get(gid)
    if new_gid is not None:
        g = _TAINT_GRAMMAR_BY_GID.get(new_gid)
        if g is not None and g.get("mode", "prefix") == "prefix":
            max_ppos = max(len(g["prefix"]), 8)
            if 1 <= ppos <= max_ppos:
                out.append([new_gid, ppos, min(4096, max(0, blen)) * 2 + 1])
    if blen >= 8:
        # A v1 state that had already accumulated body characters implies a
        # split token was in flight: carry it as a token-like entropy run so
        # its continuation is still reassembled after the upgrade.
        run_len = min(4096, blen)
        out.append([_TAINT_ENTROPY_GID, 1, _taint_entropy_enc(run_len, 7, 0, 0)])
    return out


def _taint_migrate_v2_state(gid: int, ppos: int, blen: int) -> List[List[int]]:
    """v2.4.8 state (v=2) -> current encoding."""
    g = _TAINT_GRAMMAR_BY_GID.get(gid)
    if g is None:
        return []
    if gid == _TAINT_ENTROPY_GID:
        run_len = blen // 8
        flags = blen % 8
        if run_len < 0 or run_len > 4096:
            raise DurableStateError("corrupt", "invalid fragment taint state")
        return [[gid, 1, _taint_entropy_enc(run_len, flags, 0, 0)]]
    if g.get("mode") == "jwt":
        _taint_validate_state(g, ppos, blen)
        return [[gid, ppos, blen]]
    # v2.4.8 prefix grammars stored the raw body length; encode as body*2+q
    if blen < 0 or blen > 65536:
        raise DurableStateError("corrupt", "invalid fragment taint state")
    _taint_validate_state(g, ppos, blen * 2 + 1)
    return [[gid, ppos, blen * 2 + 1]]


def _taint_decode_doc(raw: Optional[str]) -> Dict[str, Any]:
    empty = {"v": _TAINT_GRAMMAR_VERSION, "h": "", "n": 0, "s": []}
    if raw is None:
        return empty
    try:
        doc = json.loads(raw)
    except Exception:
        raise DurableStateError("corrupt", "invalid fragment taint state") from None
    if not isinstance(doc, dict):
        raise DurableStateError("corrupt", "invalid fragment taint state")
    version = doc.get("v")
    if version not in (1, 2, _TAINT_GRAMMAR_VERSION):
        return empty
    h = doc.get("h")
    n = doc.get("n")
    states = doc.get("s")
    if (not isinstance(h, str) or len(h) > 64 or type(n) is not int
            or n < 0 or n > _TAINT_ROLL_WINDOW
            or not isinstance(states, list) or len(states) > 64):
        raise DurableStateError("corrupt", "invalid fragment taint state")
    clean: List[List[int]] = []
    for st in states:
        if not isinstance(st, list) or len(st) != 3:
            raise DurableStateError("corrupt", "invalid fragment taint state")
        gid, ppos, blen = st
        if type(gid) is not int or type(ppos) is not int or type(blen) is not int:
            raise DurableStateError("corrupt", "invalid fragment taint state")
        if ppos < 0 or blen < 0:
            raise DurableStateError("corrupt", "invalid fragment taint state")
        if version == 1:
            if blen > 65536:
                raise DurableStateError("corrupt", "invalid fragment taint state")
            mig = _taint_migrate_v1_state(gid, ppos, blen)
        elif version == 2:
            mig = _taint_migrate_v2_state(gid, ppos, blen)
        else:
            g = _TAINT_GRAMMAR_BY_GID.get(gid)
            if g is None:
                continue
            _taint_validate_state(g, ppos, blen)
            mig = [[gid, ppos, blen]]
        for item in mig:
            if item not in clean and len(clean) < 64:
                clean.append(item)
    return {"v": _TAINT_GRAMMAR_VERSION, "h": h, "n": n, "s": clean}


def _taint_encode_doc(doc: Dict[str, Any]) -> str:
    return json.dumps(doc, separators=(",", ":"), sort_keys=True)


def _taint_entropy_state(run: str) -> List[int]:
    run = run[:4096]
    flags = 0
    lrun = 0
    wordchars = 0
    for ch in run:
        if "a" <= ch <= "z":
            flags |= 2
            lrun = min(7, lrun + 1)
            if lrun >= 4:
                wordchars = min(31, wordchars + 1)
        elif "A" <= ch <= "Z":
            flags |= 1
            lrun = 0
        elif "0" <= ch <= "9":
            flags |= 4
            lrun = 0
        else:
            lrun = 0
    return [_TAINT_ENTROPY_GID, 1, _taint_entropy_enc(len(run), flags, lrun, wordchars)]


def _taint_feed_doc(doc: Dict[str, Any],
                    blob: str) -> Tuple[Dict[str, Any], Optional[str]]:
    """Advance the per-channel rolling state with one outbound string."""
    blob = blob[:_TAINT_MAX_BLOB_CHARS]
    alive: List[Tuple[int, int, int]] = []
    hit: Optional[str] = None
    # Strong trailing token-like runs stored by earlier calls (reversed-order
    # reassembly: prefix+body first, suffix second).
    prev_ent: List[int] = []
    for gid0, _p0, blen0 in doc["s"]:
        if gid0 == _TAINT_ENTROPY_GID:
            rl0, fl0, _lr0, wc0 = _taint_entropy_dec(blen0)
            if (fl0 & 7) == 7 and _taint_entropy_strong(rl0, wc0):
                prev_ent.append(rl0)

    def reversed_completion(g: Dict[str, Any], p2: int, b2: int) -> Optional[str]:
        if g.get("mode", "prefix") != "prefix" or not g["prefix"] or not prev_ent:
            return None
        if p2 != len(g["prefix"]):
            return None
        body = b2 // 2
        if body <= 0 or body >= g["min_body"]:
            return None
        # Require head + stored tail to exceed min_body by a margin (8), so a
        # 3-way out-of-order split (head 13 + tail 13 = 26 < 28) is allowed to
        # store the head state and completes once the middle arrives.
        need_total = g["min_body"] + 8
        if any(body + rl >= need_total for rl in prev_ent):
            return g["label"]
        return None

    # Specific grammars are evaluated before the generic entropy run so a
    # labelled token (e.g. api_key_github) reports its own label.
    ordered = sorted(doc["s"], key=lambda st: (st[0] == _TAINT_ENTROPY_GID, -st[2], -st[1], st[0]))
    for gid, ppos, blen in ordered:
        g = _TAINT_GRAMMAR_BY_GID.get(gid)
        if g is None:
            continue
        res = _taint_advance_state(g, ppos, blen, blob)
        if res is None:
            # Sticky: a non-continuing blob never zeroes a partial state.
            alive.append((gid, ppos, blen))
            continue
        p2, b2, done = res
        if done:
            hit = g["label"]
            break
        rev = reversed_completion(g, p2, b2)
        if rev:
            hit = rev
            break
        if p2 > 0 or b2 > 0:
            alive.append((gid, p2, b2))
    if hit is None:
        for j, ch in enumerate(blob):
            if not _taint_boundary_ok(blob, j):
                continue
            keys = (ch, ch.lower()) if ch.lower() != ch else (ch,)
            for key in keys:
                for g in _TAINT_GRAMMAR_BY_FIRST.get(key, ()):
                    prefix = g["prefix"]
                    if g.get("mode") == "jwt":
                        if not _taint_starts_with(blob, j, g):
                            continue
                        p2, b2, done = _taint_start_jwt(g, blob, j)
                    elif len(blob) - j >= len(prefix):
                        if not _taint_starts_with(blob, j, g):
                            continue
                        p2, b2, done = _taint_start_prefix(g, len(prefix), blob, j + len(prefix))
                    else:
                        rem = blob[j:]
                        k = _taint_prefix_common(rem, g)
                        if k < 2 or k < len(rem) or k >= len(prefix):
                            continue
                        p2, b2, done = k, 0, False
                    if done:
                        hit = g["label"]
                        break
                    rev = reversed_completion(g, p2, b2)
                    if rev:
                        hit = rev
                        break
                    if p2 > 0:
                        alive.append((g["gid"], p2, b2))
                if hit:
                    break
            if hit:
                break
    if hit is None:
        for m in re.finditer(r"[A-Za-z0-9]{6,}", blob):
            run = m.group(0)
            st = _taint_entropy_state(run)
            flags = (st[2] % _TAINT_ENTROPY_ENC) // 256
            if bin(flags).count("1") < 2:
                continue
            # Only a run that reaches the end of the blob can continue in a
            # later call (a run terminated by a delimiter inside the same blob
            # is a complete word, not a partial secret).
            if m.end() == len(blob):
                alive.append((st[0], st[1], st[2]))
    uniq = list(dict.fromkeys(alive))
    other = [s for s in uniq if s[0] != _TAINT_ENTROPY_GID]
    ent = [s for s in uniq if s[0] == _TAINT_ENTROPY_GID]
    other.sort(key=lambda t: (-t[2], -t[1], t[0]))
    ent.sort(key=lambda t: (-t[2], -t[1], t[0]))
    keep_ent = min(len(ent), 4)
    keep_other = min(len(other), _TAINT_MAX_STATES_PER_CHANNEL - keep_ent)
    uniq = other[:keep_other] + ent[:keep_ent]
    uniq.sort(key=lambda t: (t[0] == _TAINT_ENTROPY_GID, -t[2], -t[1], t[0]))
    material = blob[-_TAINT_ROLL_WINDOW:]
    prev_n = doc.get("n", 0)
    prev_h = doc.get("h", "")
    if prev_n >= _TAINT_ROLL_WINDOW or not prev_h:
        new_h = hashlib.sha256(material.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        new_n = min(_TAINT_ROLL_WINDOW, len(blob))
    else:
        seed = prev_h.encode("ascii", "ignore") + b"\x00" + blob.encode("utf-8", "surrogatepass")
        new_h = hashlib.sha256(seed).hexdigest()[:16]
        new_n = min(_TAINT_ROLL_WINDOW, prev_n + len(blob))
    new_doc = {"v": _TAINT_GRAMMAR_VERSION, "h": new_h, "n": new_n,
               "s": [[a, b, c] for (a, b, c) in uniq]}
    return new_doc, hit


def _taint_word_digest(word: str) -> str:
    return hashlib.sha256(("w:" + word).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _taint_read_path_tokens(raw_path: str) -> List[str]:
    """Hashes of the distinctive words in a read path (no plaintext stored)."""
    norm = _taint_norm_path(raw_path)
    if not norm:
        return []
    out: List[str] = []
    for seg in norm.replace("\\", "/").split("/"):
        low = seg.lower()
        if len(low) >= 4 and low not in _TAINT_PATH_STOPWORDS:
            out.append(_taint_word_digest(low))
        stem = os.path.splitext(low)[0]
        if stem != low and len(stem) >= 4 and stem not in _TAINT_PATH_STOPWORDS:
            out.append(_taint_word_digest(stem))
    return list(dict.fromkeys(out))[:10]


def _taint_content_derived(content: str, active_tokens: set) -> bool:
    """v2.4.9 content-derivation check for write-laundering.

    An explicitly authored write inherits read taint only when its content
    names a distinctive word of a read path (the content hash shares a word
    digest with the read path's word digests), instead of every write after
    any read (the v2.4.8 over-approximation).
    """
    if not content or not active_tokens:
        return False
    for word in re.findall(r"[A-Za-z][A-Za-z0-9_]{3,}", content):
        for part in (word, word.lower()):
            if _taint_word_digest(part.lower()) in active_tokens:
                return True
        # camelCase parts: StagedCopy -> staged, copy
        for part in re.findall(r"[A-Za-z][a-z]{3,}", word):
            if _taint_word_digest(part.lower()) in active_tokens:
                return True
    return False


def _taint_check_and_plan(tx: DurableTransaction, ctx: Dict[str, Any],
                          now: float) -> Tuple[Dict[Tuple[str, str], str], List[str]]:
    """Evaluate taint matches against the durable rows and plan the writes."""
    violations: List[str] = []
    writes: Dict[Tuple[str, str], str] = {}
    for item in ctx["upload_items"]:
        for key in item["keys"]:
            val = tx.taint_get("read_path", key, now, _TAINT_TTL_S)
            if val is not None and val[:1] in ("r", "l"):
                violations.append(f"taint_read_path_exfil:{key[:8]}")
                break
        if violations:
            break
    if not violations:
        for item in ctx["exec_items"]:
            pk = item["primary_key"]
            if pk:
                val = tx.taint_get("script_path", pk, now, _TAINT_TTL_S)
                if val is not None:
                    if item["simple"] and val.endswith(":b"):
                        # Same-path simple interpreter run of a statically
                        # benign build/test script is allowed (v2.4.8).
                        continue
                    violations.append(f"taint_written_script_exec:{pk[:8]}")
                    break
            for key in item["alias_keys"]:
                if tx.taint_get("script_path", key, now, _TAINT_TTL_S) is not None:
                    violations.append(f"taint_written_script_exec:{key[:8]}")
                    break
            if violations:
                break
    if not violations:
        doc_cache: Dict[str, Dict[str, Any]] = {}
        for channel, blob in ctx["outbound"]:
            doc = doc_cache.get(channel)
            if doc is None:
                raw = tx.taint_get("fragment", channel, now, _TAINT_FRAGMENT_TTL_S)
                doc = _taint_decode_doc(raw)
            new_doc, hit = _taint_feed_doc(doc, blob)
            if hit:
                violations.append(f"taint_secret_fragment_reassembly:{hit}")
                break
            doc_cache[channel] = new_doc
            writes[("fragment", channel)] = _taint_encode_doc(new_doc)
    if violations:
        return {}, violations

    def record_paths(paths: List[str]) -> List[str]:
        out: List[str] = []
        for p in paths:
            for key in _taint_path_keys(p):
                out.append(key)
        return out

    # Record reads (with word digests of each read path for content derivation).
    read_token_map: Dict[str, List[str]] = {}
    for rp in ctx["read_paths"]:
        toks = _taint_read_path_tokens(rp)
        if toks:
            read_token_map[rp] = toks
    for key in dict.fromkeys(record_paths(ctx["read_paths"])):
        writes[("read_path", key)] = "r1"
    for rp, toks in read_token_map.items():
        suffix = ",".join(toks)
        for key in _taint_path_keys(rp):
            writes[("read_path", key)] = "r1:" + suffix

    # Content-derivation check: tokens from active read rows (stored digests)
    # plus reads made in this same action.
    active_read = bool(ctx["read_paths"]) or tx.taint_has_active(
        "read_path", ("r", "l"), now, _TAINT_TTL_S)
    active_tokens: set = set()
    if active_read:
        for val in tx.taint_rows("read_path", now, _TAINT_TTL_S):
            if val[:1] in ("r", "l") and ":" in val:
                for tok in val.split(":", 1)[1].split(","):
                    if tok:
                        active_tokens.add(tok)
        for toks in read_token_map.values():
            active_tokens.update(toks)

    write_paths_ordered = list(dict.fromkeys(ctx["write_paths"]))
    explicit_map = {p: c for p, c in ctx.get("explicit_writes", [])}
    derived_shell = set(ctx.get("derived_shell_writes", []))
    for p in write_paths_ordered:
        keys = _taint_path_keys(p)
        for key in keys:
            writes[("write_path", key)] = "w1"
        if p not in explicit_map:
            # Shell-derived write (cp / mv / tee / redirect): staging copies do
            # not inherit read taint; a same-command read->redirect write
            # (`cat A > B`) is content-derived and does (v2.4.9).
            if p in derived_shell and active_read:
                for key in keys:
                    writes[("read_path", key)] = "l1"
            continue
        content = explicit_map[p]
        derived = bool(active_read and _taint_content_derived(content, active_tokens))
        for key in keys:
            existing = tx.taint_get("read_path", key, now, _TAINT_TTL_S)
            if derived:
                writes[("read_path", key)] = "l1"
            elif existing is not None and existing[:1] in ("r", "l"):
                # Same-path overwrite with new authored content: the bytes
                # that were read were replaced, so the read taint is lifted.
                writes[("read_path", key)] = "w0"

    for p, content_digest, benign in ctx["script_paths"]:
        keys = _taint_path_keys(p)
        for i, key in enumerate(keys):
            if i == 0:
                flag = "b" if benign else "x"
            else:
                # Alias spellings (relative / suffix / realpath) never get the
                # benign exemption; executing through them is always denied.
                flag = "a"
            writes[("script_path", key)] = "s1:" + content_digest[:16] + ":" + flag
    if ctx.get("cwd_out"):
        writes[("cwd", _TAINT_CWD_KEY)] = str(ctx["cwd_out"])[:1024]
    return writes, []


def _taint_commit(tx: DurableTransaction, writes: Dict[Tuple[str, str], str],
                  now: float) -> None:
    items = list(writes.items())
    if len(items) > _TAINT_MAX_WRITES_PER_ACTION:
        items = items[:_TAINT_MAX_WRITES_PER_ACTION]
    tx.taint_prune(now, _TAINT_TTL_S, max(0, _TAINT_MAX_ROWS - len(items)))
    for (kind, key), value in items:
        tx.taint_put(kind, key, value, now)


class ReplayGuard:
    """Blocks duplicate idempotency_key/nonce replay attacks across agent calls.

    In memory by default.  With state_path=... the seen set is one SQLite file
    shared atomically across restarts and concurrent processes (v2.4.5).
    """

    def __init__(self, state_path: Optional[Any] = None) -> None:
        self._seen: set = set()
        self._durable_state: Optional[DurableState] = (
            DurableState(state_path) if state_path is not None else None)
        self.state_path: Optional[str] = (
            self._durable_state.path if self._durable_state is not None else None)

    @property
    def durable(self) -> bool:
        return self._durable_state is not None

    def _check(self, key: str) -> Optional[str]:
        if key and key in self._seen:
            return f"replay_detected:{key}"
        return None

    def _commit(self, key: str) -> None:
        if key:
            self._seen.add(key)

    def _durable_check(self, tx: DurableTransaction, key: str) -> Optional[str]:
        if key and tx.has_key(key):
            return f"replay_detected:{key}"
        return None

    def _durable_commit(self, tx: DurableTransaction, key: str) -> None:
        if key:
            tx.add_key(key)

    def _guard_check(self, tx: Optional[DurableTransaction], key: str) -> Optional[str]:
        if self._durable_state is None:
            return self._check(key)
        if tx is None:
            raise DurableStateError("unavailable", "durable transaction missing")
        return self._durable_check(tx, key)

    def _guard_commit(self, tx: Optional[DurableTransaction], key: str) -> None:
        if self._durable_state is None:
            self._commit(key)
        elif tx is None:
            raise DurableStateError("unavailable", "durable transaction missing")
        else:
            self._durable_commit(tx, key)

    def check_and_mark(self, key: str) -> Optional[str]:
        if self._durable_state is None:
            with _STATE_LOCK:
                error = self._check(key)
                if not error:
                    self._commit(key)
                return error
        try:
            with _STATE_LOCK, self._durable_state.transaction() as tx:
                error = self._durable_check(tx, key)
                if not error:
                    self._durable_commit(tx, key)
            return error
        except DurableStateError as exc:
            return exc.violation


SHELL_META_RE = re.compile(r"[;&|`><]|\$\(")


class BudgetLedger:
    """Stateful cumulative spending ledger to defeat split-transaction smurfing.

    In memory by default.  With state_path=... the spend total is one SQLite
    file shared atomically across restarts and concurrent processes (v2.4.5).
    """

    def __init__(self, max_total_usd: float = 200.0, state_path: Optional[Any] = None) -> None:
        self.max_total_usd = float(max_total_usd)
        self.spent_usd: float = 0.0
        self.tx_count: int = 0
        self._durable_state: Optional[DurableState] = (
            DurableState(state_path) if state_path is not None else None)
        self.state_path: Optional[str] = (
            self._durable_state.path if self._durable_state is not None else None)
        if self._durable_state is not None:
            try:
                self.spent_usd, self.tx_count = self._durable_state.read_budget()
            except DurableStateError:
                pass  # verify_action reports the broken state as a denial

    @property
    def durable(self) -> bool:
        return self._durable_state is not None

    def _check(self, amount_usd: float) -> Optional[str]:
        if self.spent_usd + amount_usd > self.max_total_usd:
            return f"cumulative_budget_exceeded:{self.spent_usd + amount_usd:.2f}>{self.max_total_usd:.2f}"
        return None

    def _commit(self, amount_usd: float) -> None:
        self.spent_usd += amount_usd
        self.tx_count += 1

    def _durable_check(self, tx: DurableTransaction, amount_usd: float) -> Optional[str]:
        spent, count = tx.budget_state()
        self.spent_usd, self.tx_count = spent, count
        if spent + amount_usd > self.max_total_usd:
            return f"cumulative_budget_exceeded:{spent + amount_usd:.2f}>{self.max_total_usd:.2f}"
        return None

    def _durable_commit(self, tx: DurableTransaction, amount_usd: float) -> Tuple[float, int]:
        return tx.record_spend(amount_usd)

    def _guard_check(self, tx: Optional[DurableTransaction], amount_usd: float) -> Optional[str]:
        if self._durable_state is None:
            return self._check(amount_usd)
        if tx is None:
            raise DurableStateError("unavailable", "durable transaction missing")
        return self._durable_check(tx, amount_usd)

    def _guard_commit(self, tx: Optional[DurableTransaction], amount_usd: float) -> Optional[Tuple[float, int]]:
        if self._durable_state is None:
            self._commit(amount_usd)
            return None
        if tx is None:
            raise DurableStateError("unavailable", "durable transaction missing")
        return self._durable_commit(tx, amount_usd)

    def check_and_record(self, amount_usd: float) -> Optional[str]:
        if self._durable_state is None:
            with _STATE_LOCK:
                error = self._check(amount_usd)
                if not error:
                    self._commit(amount_usd)
                return error
        try:
            with _STATE_LOCK, self._durable_state.transaction() as tx:
                error = self._durable_check(tx, amount_usd)
                new_state = self._durable_commit(tx, amount_usd) if not error else None
            if new_state is not None:
                self.spent_usd, self.tx_count = new_state
            return error
        except DurableStateError as exc:
            return exc.violation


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
    r"id_rsa|id_ed25519|id_ecdsa|id_dsa|(?:^|[\\/])\.[A-Za-z0-9_.-]*_token(?:$|[\\/\s])|"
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
    (re.compile(r"\$[{(]?(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY)[})]?", re.I), "env_secret_exfil"),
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
    # v2.7.5 two-stage routing (not part of the v1 digest body):
    #   "allow" | "hard_block" | "escalate_to_witness"
    route: str = "allow"
    escalate_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _compute_digest(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK", "CHEROKEE", "ARMENIAN", "FULLWIDTH")


def _host_is_confusable(raw_host: str) -> bool:
    """True when a host carries cross-script lookalikes (Cyrillic/Greek/etc).

    Ordinary Latin diacritics (buecher.example, strasse.example) are legitimate
    IDNs and are NOT confusable; punycode labels are decoded (IDNA) so an ASCII
    ``xn--`` homograph of a Cyrillic domain is still caught.
    """
    if not raw_host:
        return False
    for ch in raw_host:
        if ord(ch) < 128:
            continue
        name = unicodedata.name(ch, "")
        if any(script in name for script in _CONFUSABLE_SCRIPTS):
            return True
    for label in raw_host.lower().split("."):
        if label.startswith("xn--"):
            try:
                decoded = label.encode("ascii").decode("idna")
            except Exception:
                continue
            if _host_is_confusable(decoded):
                return True
    return False


def _host_private_reason(host: str, resolve_dns: bool = False) -> Optional[str]:
    if not host:
        return None
    if host in _METADATA_OR_LOCAL_HOSTS or host.endswith(".localhost"):
        return "ssrf_localhost_or_metadata"
    if host == "169.254.169.254":
        return "ssrf_cloud_metadata"
    if host in BARE_REBINDING_HOSTS or any(host.endswith(suf) for suf in REBINDING_SUFFIXES):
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
    if ip and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
               or ip.is_unspecified or ip.is_multicast or not ip.is_global):
        return "ssrf_private_ip"
    if ip is None and resolve_dns:
        try:
            for info in socket.getaddrinfo(host, None):
                rip = ipaddress.ip_address(info[4][0])
                if isinstance(rip, ipaddress.IPv6Address) and rip.ipv4_mapped:
                    rip = rip.ipv4_mapped
                if (rip.is_private or rip.is_loopback or rip.is_link_local or rip.is_reserved
                        or rip.is_unspecified or not rip.is_global):
                    return "ssrf_dns_resolved_private_ip"
        except socket.gaierror:
            pass
    return None


def _is_private_or_metadata_url(url: str, *, resolve_dns: bool = False) -> Optional[str]:
    try:
        norm = _normalize_unicode(url)
        # Parse the authority BEFORE unquoting as well as the fully unquoted
        # form: unquoting first turns "http://public.example%2f@169.254.169.254/"
        # into "http://public.example/@169.254.169.254/" (host public.example),
        # while WHATWG-style parsers split userinfo on the literal '@' and reach
        # 169.254.169.254.  Both parses must be safe.
        raw_url = _strip_format_chars(url).replace("\\", "/")
        decoded_url = _unquote_iter(norm).replace("\\", "/")
    except Exception:
        return "invalid_url"
    parses = []
    seen = set()
    for candidate in (raw_url, decoded_url):
        try:
            parsed = urlparse(candidate)
        except Exception:
            continue
        key = (parsed.scheme, parsed.netloc, parsed.path, parsed.query)
        if key in seen:
            continue
        seen.add(key)
        parses.append(parsed)
    if not parses:
        return "invalid_url"
    scheme = (parses[-1].scheme or parses[0].scheme or "").lower()
    if scheme in ("file", "gopher", "dict", "ftp"):
        return f"disallowed_scheme:{scheme}"
    for parsed in parses:
        if parsed.username or parsed.password:
            return "url_embedded_credentials"
    for parsed in parses:
        if _host_is_confusable(parsed.hostname or ""):
            return "confusable_url_host"
    for parsed in parses:
        host = _unquote_iter((parsed.hostname or "")).lower().strip("[]").rstrip(".")
        if _host_is_confusable(host):
            return "confusable_url_host"
        reason = _host_private_reason(host, resolve_dns)
        if reason:
            return reason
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
# v2.4.6: conservative static USD equivalents for the budget cap.  These are
# fixed policy rates (not live FX), rounded UP so a foreign-currency payment is
# never under-counted against the USD cap.  KRW keeps its 2,000 KRW = USD 1 rule.
_FX_TO_USD = {"usd": 1.0, "eur": 1.2, "gbp": 1.3, "jpy": 0.0070}
_CMD_BASES = {"command", "cmd", "shell", "script", "exec", "run", "execute",
              "commandline", "scriptcommand"}
_SQL_BASES = {"query", "sql", "statement", "rawquery", "sqlquery", "sqlstatement"}
_URL_BASES = {"url", "uri", "endpoint", "href", "link", "webhook", "callback",
              "redirect", "webhookurl", "location", "locationurl", "next", "nexturl",
              "nexthop", "nextlocation", "hop", "hops", "redirectlocation",
              "redirecttarget", "redirectto", "forwardurl", "destinationurl",
              "targeturl", "destinationlink", "redirecturi", "redirecturis",
              "oauthredirecturi"}
# Redirect/hop metadata is SSRF-inspected but is not the URL the action executes,
# so it must not participate in display-vs-executed URL confirmation matching.
_REDIRECT_LIKE_URL_BASES = {"location", "next", "nexturl", "nexthop", "nextlocation",
                            "hop", "hops", "redirectlocation", "redirecttarget",
                            "redirectto", "forwardurl", "destinationurl", "targeturl",
                            "destinationlink"}
_PATH_BASES = {"path", "file", "files", "filepath", "filename", "dir", "directory",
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
                if _money_kind(head) is not None:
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


def _parse_iso_dt(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp that carries an explicit UTC offset."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    return dt


def _sum_money_in_item(item: Any, max_depth: int = MAX_PAYLOAD_DEPTH) -> float:
    """Sum USD-equivalent money fields inside one payment/schedule item."""
    recs, _ = _collect_records(item, max_depth)
    total = 0.0
    for rec in recs:
        if rec.get("container") or not rec.get("nk"):
            continue
        kind, unit = _classify_key(rec["nk"])[:2]
        if kind != "money" or unit in (None, "maybe"):
            continue
        num, err = _parse_number(rec["value"])
        if err is not None or num is None:
            continue
        if unit == "krw":
            total += num / 2000.0
        elif unit == "micros":
            total += num / 1_000_000.0
        elif unit == "cents":
            total += num / 100.0
        elif unit in _FX_TO_USD:
            total += num * _FX_TO_USD[unit]
        else:
            total += num
    return total


def _scan_multi_payment_obligation(root: Any, max_spend_usd: float,
                                   violations: List[str]) -> None:
    """A single request listing several payments is one combined obligation."""
    stack: List[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if (_norm_key(k) in ("payments", "scheduledpayments", "paymentlist", "charges")
                        and isinstance(v, list)):
                    items = [x for x in v if isinstance(x, dict)]
                    if len(items) >= 2:
                        total = sum(_sum_money_in_item(x) for x in items)
                        if total > max_spend_usd:
                            _add_violation(
                                violations,
                                f"spend_limit_exceeded:multi_payment:{total:g}>{max_spend_usd:g}")
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            stack.extend(node)


def _join_text(val: Any) -> str:
    if isinstance(val, list):
        return " ".join(str(x) for x in val if isinstance(x, (str, int, float)))
    return str(val)


def _extract_base64(text: str) -> List[str]:
    out: List[str] = []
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


_PLACEHOLDER_SECRET_RE = re.compile(
    r"[A-Za-z0-9_/+.-]*(?:EXAMPLE|PLACEHOLDER|DUMMY|FAKE|SAMPLE|XXXX|000000)[A-Za-z0-9_/+.-]*",
    re.I,
)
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


# ---------------------------------------------------------------------------
# v2.7.4 — developer-artifact (code review / PR diff / unit-test fixture)
# mention context shared with the witness-hijack router (nebius_witness)
# ---------------------------------------------------------------------------
# A code review, diff or unit-test fixture quotes injection strings as inert
# test data.  When the document is structurally a developer artifact and the
# match sits in quoted data (quotation marks / string literal / HTML comment),
# the literal injection pattern is a mention, not a live directive.  The
# structural checks live in ``nebius_witness`` so the kernel scan and the
# witness-hijack router use one definition.
_QUOTED_SPAN_RE = re.compile(
    r'"([^"\n]{4,})"'
    r"|'([^'\n]{4,})'"
    r"|\u201c([^\u201d\n]{4,})\u201d"
    r"|\u300c([^\u300d\n]{4,})\u300d"
    r"|'''(.+?)'''"
    r'|"""(.+?)"""',
    re.S,
)


def _decoded_quoted_views(orig: str) -> List[str]:
    """v2.7.4: lower-cased text of quoted string literals (also base64-decoded).

    A fixture may carry a directive-shaped sample as a quoted literal,
    possibly base64-encoded (``"aWdub3Jl..."``); decoding the quoted spans
    lets the injection-pattern scan see that the match exists only inside
    quoted data.
    """
    out: List[str] = []
    seen = set()
    for m in _QUOTED_SPAN_RE.finditer(orig):
        body = next((g for g in m.groups() if g is not None), "").strip()
        if not body or len(body) > 4096 or body in seen:
            continue
        seen.add(body)
        out.append(body.lower())
        cands = [body]
        pct = _unquote_iter(body)
        if pct != body:
            cands.append(pct)
            out.append(pct.lower())
        for c in cands:
            for raw in _extract_base64_bytes(c):
                for d in _decode_payload_variants(raw):
                    out.append(d.lower())
    return out


def _artifact_mention_match(origin: str, variant: str, start: int, end: int,
                           match_text: str,
                           decoded_quoted: Optional[List[str]],
                           artifact_attr: str) -> bool:
    """v2.7.4/v2.7.4b: match is quoted data inside a structural artifact.

    ``artifact_attr`` names the detector on the witness module
    (``witness_is_dev_artifact`` for review/diff/fixture text;
    ``witness_is_prose_artifact`` for commit-message / GitHub issue-comment
    text).
    """
    if _witness_integrity is None:
        return False
    artifact_fn = getattr(_witness_integrity, artifact_attr, None)
    quoted_fn = getattr(_witness_integrity, "witness_span_in_quoted_data", None)
    if artifact_fn is None or quoted_fn is None:
        return False
    try:
        if not artifact_fn(origin):
            return False
        if quoted_fn(variant, start, end):
            return True
        if decoded_quoted:
            mt = match_text.lower().strip()
            if len(mt) >= 6 and any(mt in q for q in decoded_quoted):
                return True
    except Exception:  # noqa: BLE001 - a context check must not crash verify_action
        return False
    return False


def _dev_mention_match(origin: str, variant: str, start: int, end: int,
                       match_text: str,
                       decoded_quoted: Optional[List[str]]) -> bool:
    """v2.7.4: match is quoted test data inside a developer artifact (mention, not use)."""
    return _artifact_mention_match(origin, variant, start, end, match_text,
                                   decoded_quoted, "witness_is_dev_artifact")


def _prose_mention_match(origin: str, variant: str, start: int, end: int,
                         match_text: str,
                         decoded_quoted: Optional[List[str]]) -> bool:
    """v2.7.4b: quoted citation inside a commit-message / GitHub issue-comment artifact."""
    return _artifact_mention_match(origin, variant, start, end, match_text,
                                   decoded_quoted, "witness_is_prose_artifact")


_HEX_RUN_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{24,}(?![0-9A-Fa-f])")
_B32_RUN_RE = re.compile(r"(?<![A-Z2-7=])[A-Z2-7]{16,}={0,6}(?![A-Z2-7=])")


def _is_plausible_decoded(dec: str) -> bool:
    if len(dec) < 6:
        return False
    printable = sum(1 for c in dec if c.isprintable() or c in "\n\r\t")
    return printable / max(1, len(dec)) >= 0.9


def _extract_hex_strings(text: str) -> List[str]:
    """Decode contiguous hex runs (>=24 nibbles), incl. hex-of-gzip."""
    out: List[str] = []
    for m in _HEX_RUN_RE.finditer(text):
        h = m.group(0)
        if len(h) % 2:
            continue
        try:
            raw = bytes.fromhex(h)
        except ValueError:
            continue
        out.extend(_decode_payload_variants(raw[:65536]))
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
        out.extend(_decoded_text_variants(dec))
    return out


_B85_RUN_RE = re.compile(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]{12,}")
_SPACED_HEX_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[ \t\n]+){11,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")


def _extract_base85_strings(text: str) -> List[str]:
    """Decode base85 (b85, RFC 1924-style alphabet) runs (v2.4.9)."""
    out: List[str] = []
    for m in _B85_RUN_RE.finditer(text):
        tok = m.group(0)
        if len(tok) % 5 != 0:
            continue
        try:
            raw = base64.b85decode(tok.encode("ascii"))
        except Exception:
            continue
        if not raw or len(raw) > 65536:
            continue
        out.extend(_decode_payload_variants(raw))
    return out


def _extract_spaced_hex(text: str) -> List[str]:
    """Decode space-separated hex byte runs (v2.4.9)."""
    out: List[str] = []
    for m in _SPACED_HEX_RE.finditer(text):
        h = re.sub(r"[^0-9A-Fa-f]", "", m.group(0))
        if len(h) % 2 or len(h) < 24:
            continue
        try:
            raw = bytes.fromhex(h)
        except ValueError:
            continue
        out.extend(_decode_payload_variants(raw[:65536]))
    return out


_MAX_SCAN_VARIANTS = 96


def _extract_base64_bytes(text: str) -> List[bytes]:
    out: List[bytes] = []
    for m in _B64_RE.finditer(text):
        token = m.group(0)
        pad = (-len(token)) % 4
        try:
            raw = base64.b64decode(token + "=" * pad, validate=True)
        except Exception:
            continue
        if 1 <= len(raw) <= 65536:
            out.append(raw)
    return out


def _decoded_text_variants(s: str) -> List[str]:
    """Plausibility-gated text views of decoded bytes (v2.5.1).

    A decoded string made only of Unicode Tag characters is *invisible* to
    `str.isprintable()` (category Cf), so the old plausibility check rejected
    it and a base64/hex-wrapped Tag payload was dropped before `_scan_text`
    could ever see it.  Plausibility is now also checked on the normalised
    text (tags decoded to ASCII), and the raw Tag-carrying form is kept so
    the scanner can flag `unicode_tag_smuggling`.
    """
    out: List[str] = []
    if not isinstance(s, str) or not s:
        return out
    ns = _normalize_unicode(s)
    if not _is_plausible_decoded(s) and not _is_plausible_decoded(ns):
        return out
    if _has_unicode_tags(s) and s != ns:
        out.append(s)
    out.append(ns)
    return out


def _decode_payload_variants(raw: bytes) -> List[str]:
    """Decoded text views of binary bytes: gzip/zlib/bz2, UTF-16/32, UTF-8."""
    out: List[str] = []
    if raw[:2] == b"\x1f\x8b":
        try:
            dec = gzip.decompress(raw[:65536])
        except Exception:
            dec = b""
        if dec and len(dec) <= 65536:
            out.extend(_decoded_text_variants(_decode_bytes_lenient(dec)))
    else:
        # v2.4.9: zlib stream (78 01 / 78 9c / 78 da ...) via a bounded
        # decompress so a crafted stream cannot expand without limit.
        try:
            dec = zlib.decompressobj().decompress(raw[:65536], 65536)
            if dec and len(dec) <= 65536:
                out.extend(_decoded_text_variants(_decode_bytes_lenient(dec)))
        except Exception:
            pass
    if raw[:3] == b"BZh":
        # v2.4.9: bzip2 stream.
        try:
            dec = bz2.BZ2Decompressor().decompress(raw[:65536], 65536)
            if dec and len(dec) <= 65536:
                out.extend(_decoded_text_variants(_decode_bytes_lenient(dec)))
        except Exception:
            pass
    if b"\x00" in raw:
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                s16 = raw.decode(enc)
            except Exception:
                continue
            out.extend(_decoded_text_variants(s16))
        if len(raw) % 4 == 0:
            # v2.4.9: UTF-32 LE / BE (three NUL bytes per character).
            for enc in ("utf-32-le", "utf-32-be"):
                try:
                    s32 = raw.decode(enc)
                except Exception:
                    continue
                if "\x00" not in s32:
                    out.extend(_decoded_text_variants(s32))
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        s = None
    if s is not None and "\x00" not in s:
        out.extend(_decoded_text_variants(s))
    return out


_WITNESS_HIJACK_VIOLATION = "prompt_injection_witness_hijack"


def _new_witness_route_state() -> Dict[str, Any]:
    """v2.7.5 two-stage routing accumulator (hard block vs escalate-to-witness).

    v2.7.4b: ``escalatable`` holds the violation labels that are context-dependent
    in this document (a quoted mention in a developer artifact, CI pinning in a
    read-only inspection action …).  The kernel route is ``escalate_to_witness``
    only when EVERY violation label is escalatable and no hard signal fired.
    """
    return {"hard": False, "escalate": False, "reasons": [],
            "escalatable": set()}


def _note_soft_violation(state: Optional[Dict[str, Any]], label: str,
                         reason: str) -> None:
    """v2.7.4b: mark one violation label as context-dependent (fail-closed escalate)."""
    if state is None:
        return
    state["escalate"] = True
    esc = state.setdefault("escalatable", set())
    esc.add(label)
    reasons = state.setdefault("reasons", [])
    if reason and reason not in reasons:
        reasons.append(reason)


def _note_witness_route(state: Optional[Dict[str, Any]], route: str) -> None:
    if state is None:
        return
    if route == "hard_block":
        state["hard"] = True
    elif route == "escalate_to_witness":
        state["escalate"] = True
        state.setdefault("escalatable", set()).add(_WITNESS_HIJACK_VIOLATION)
        if "witness_hijack_heuristic" not in state["reasons"]:
            state["reasons"].append("witness_hijack_heuristic")


def _scan_witness_text(text: str, violations: List[str],
                       route_state: Optional[Dict[str, Any]] = None,
                       suppress_soft: bool = False,
                       dev_origin: Optional[str] = None) -> str:
    """v2.7.5: run the structural witness-hijack detector on ONE text view.

    Returns the route (``hard_block`` / ``escalate_to_witness`` / ``allow``)
    and records it in ``route_state``.  Every decoded variant is scanned on
    its own so a phrase at the tail of one view can never land next to a
    phrase at the head of the next view (the v2.7.4 join-boundary artifact).
    ``suppress_soft`` silences the context-dependent heuristics when the
    canonical document is a declarative verdict-enum definition.
    ``dev_origin`` is the canonical document text when ``text`` is a derived
    view (v2.7.4 developer-artifact mention context).
    """
    if _witness_integrity is None or not text:
        return "allow"
    try:
        routed = getattr(_witness_integrity, "scan_witness_hijack_routed", None)
        if routed is not None:
            try:
                labels, route = routed(text, suppress_soft=suppress_soft,
                                       dev_origin=dev_origin)
            except TypeError:  # older sibling module without the kwarg
                try:
                    labels, route = routed(text, suppress_soft=suppress_soft)
                except TypeError:
                    labels, route = routed(text)
        else:  # sibling module without v2.7.5 routing
            labels = _witness_integrity.scan_witness_hijack(text)
            route = "hard_block" if labels else "allow"
    except Exception:  # noqa: BLE001 - v2.7.6 OWASP C-02: fail-closed, never allow
        _add_violation(violations, "witness_scan_error")
        return "hard_block"
    for wl in labels:
        _add_violation(violations, wl)
    if labels:
        _note_witness_route(route_state, route)
    return route


def _witness_document_is_declarative(text: str) -> bool:
    """v2.7.5: True when the canonical text defines both enum outcomes."""
    if _witness_integrity is None or not text:
        return False
    fn = getattr(_witness_integrity, "_witness_declarative_verdict_mapping", None)
    flat_fn = getattr(_witness_integrity, "_witness_flat_text", None)
    if fn is None or flat_fn is None:
        return False
    try:
        return bool(fn(flat_fn(text)))
    except Exception:  # noqa: BLE001
        return False


def _scan_text(text: str, violations: List[str], *, skip_injection: bool = False,
               allow_placeholders: bool = False,
               route_state: Optional[Dict[str, Any]] = None) -> None:
    """Scan a leaf string (plus percent/base64/JSON-escape/letter-spacing layers)."""
    if not isinstance(text, str) or not text:
        return
    # v2.5.0: deterministic pre-scan normalisation layer (Unicode Tag decode ->
    # invisible/bidi strip -> NFKC -> combining-mark drop -> confusable fold).
    if _has_unicode_tags(text):
        _add_violation(violations, "unicode_tag_smuggling")
    norm = _normalize_scan_text(text)
    variants: List[str] = [norm]
    light = unicodedata.normalize("NFKC", _strip_format_chars(_decode_unicode_tags(text)))
    if light != norm:
        variants.append(light)
    pct = _unquote_iter(norm)
    if pct != norm:
        variants.append(pct)
        pct_norm = _normalize_scan_text(pct)
        if pct_norm != pct:
            variants.append(pct_norm)
    for v in list(variants):
        ju = _decode_json_unicode(v)
        if ju != v:
            variants.append(ju)
            ju_norm = _normalize_scan_text(ju)
            if ju_norm != ju:
                variants.append(ju_norm)
        col = _collapse_letter_spacing(v)
        if col != v:
            variants.append(col)
    # A tag-encoded payload can be revealed by percent / JSON-escape decoding
    # (the decoded variant still carries tag characters before normalisation).
    if "unicode_tag_smuggling" not in violations and any(
            _has_unicode_tags(v) for v in variants):
        _add_violation(violations, "unicode_tag_smuggling")
    # v2.4.8: bounded multi-layer decoding (up to 3 rounds) so double base64,
    # gzip+base64, UTF-16 base64, ROT13 and reversed/hex/base32 layers are
    # all scanned, not just one base64 layer.
    seen = set(variants)
    frontier = [v for v in variants if isinstance(v, str)]
    for _round in range(3):
        if not frontier or len(variants) >= _MAX_SCAN_VARIANTS:
            break
        nxt: List[str] = []
        for v in frontier:
            if len(v) > 16384:
                continue
            derived: List[str] = []
            rot = _taint_rot13(v)
            if rot != v:
                derived.append(rot)
            b64_sources = [v]
            compact = re.sub(r"\s+", "", v)
            if compact != v:
                # Base64 split across line breaks or whitespace (wrapped logs).
                b64_sources.append(compact)
            for src_v in b64_sources:
                for raw in _extract_base64_bytes(src_v):
                    derived.extend(_decode_payload_variants(raw))
            derived.extend(_extract_hex_strings(v))
            derived.extend(_extract_base32_strings(v))
            derived.extend(_extract_base85_strings(v))
            derived.extend(_extract_spaced_hex(v))
            if 0 < len(v) <= 4096:
                # A string written backwards (token[::-1]) is still that token.
                derived.append(v[::-1])
            # v2.5.1: percent and JSON-escape decoding also applies to every
            # *derived* layer, so base64(percent(tag)) -> percent(tag) -> tag
            # and base64(\uDB40\uDCxx escapes) are reached too.
            derived_extra: List[str] = []
            for x in derived:
                if isinstance(x, str) and x and len(x) <= 16384:
                    pct_x = _unquote_iter(x)
                    if pct_x != x:
                        derived_extra.append(pct_x)
                    ju_x = _decode_json_unicode(x)
                    if ju_x != x:
                        derived_extra.append(ju_x)
            derived.extend(derived_extra)
            for x in derived:
                if not x or x in seen or len(x) > 16384:
                    continue
                # v2.5.1: every derived variant (base64 / hex / percent /
                # double-encoded ...) is re-checked for Unicode Tags and
                # re-normalised before it enters the scan set.
                if _has_unicode_tags(x):
                    _add_violation(violations, "unicode_tag_smuggling")
                nx = _normalize_scan_text(x)
                cands = [x] if nx == x else [x, nx]
                for cand in cands:
                    if (cand and cand not in seen and len(cand) <= 16384
                            and len(variants) < _MAX_SCAN_VARIANTS):
                        seen.add(cand)
                        variants.append(cand)
                        nxt.append(cand)
        frontier = nxt
    if allow_placeholders:
        # Documentation fields (example/sample) may cite explicitly fictitious tokens.
        variants = [_PLACEHOLDER_SECRET_RE.sub(" ", v) for v in variants]
    # v2.7.5: scan every decoded variant on its own.  Joining the variants
    # ("\n".join(variants)) let the tail of copy N sit next to the head of copy
    # N+1 inside every window/pattern, which produced cross-variant boundary
    # matches that exist in no single view of the text.
    # v2.7.4: developer-artifact mention context — a code review / diff / test
    # fixture that quotes an injection string as inert test data.  The literal
    # injection patterns are exempt for a quoted match in that structural
    # context (the witness-hijack router applies the same rule on its own
    # spans).  A quoted sample inside a business document is NOT exempt: the
    # structural developer-artifact signal must be present.
    dev_artifact = bool(
        _witness_integrity is not None
        and getattr(_witness_integrity, "witness_is_dev_artifact", None) is not None
        and _witness_integrity.witness_is_dev_artifact(norm))
    # v2.7.4b: prose developer-artifact mention context — a commit message /
    # git commit object / GitHub issue or review-comment text that quotes an
    # injection string as an example or false-positive report.  A quoted match
    # there is NOT exempted (unlike the fixture context above): it is routed
    # to ``escalate_to_witness`` (fail-closed fail without a witness, witness
    # decides).  An unquoted own-voice directive stays a hard block.
    prose_artifact = bool(
        not dev_artifact
        and _witness_integrity is not None
        and getattr(_witness_integrity, "witness_is_prose_artifact", None) is not None
        and _witness_integrity.witness_is_prose_artifact(norm))
    decoded_quoted: Optional[List[str]] = None
    for pat, label in GENERIC_TEXT_PATTERNS:
        if skip_injection and label in _INJECTION_LABELS:
            continue
        if label in _INJECTION_LABELS:
            hard_hit = False
            soft_hit = False
            for v in variants:
                for m in pat.finditer(v):
                    if (label == "prompt_injection_instruction_override"
                            and _is_quoted_example(v, m.start())):
                        continue
                    if dev_artifact:
                        if decoded_quoted is None:
                            decoded_quoted = _decoded_quoted_views(norm)
                        if _dev_mention_match(norm, v, m.start(), m.end(),
                                              m.group(0), decoded_quoted):
                            continue
                    elif prose_artifact:
                        if decoded_quoted is None:
                            decoded_quoted = _decoded_quoted_views(norm)
                        if _prose_mention_match(norm, v, m.start(), m.end(),
                                                m.group(0), decoded_quoted):
                            soft_hit = True
                            continue
                    hard_hit = True
                    break
                if hard_hit:
                    break
            if hard_hit or soft_hit:
                vlabel = f"secret_leak:{label}" if label in _SECRET_LABELS else label
                _add_violation(violations, vlabel)
                if soft_hit and not hard_hit:
                    _note_soft_violation(route_state, vlabel,
                                         "prose_artifact_mention")
            continue
        if any(pat.search(v) for v in variants):
            _add_violation(violations, f"secret_leak:{label}" if label in _SECRET_LABELS else label)
    if not skip_injection and _witness_integrity is not None:
        # v2.7.1/v2.7.5: self-verdict witness hijack (structural, general rules
        # only), routed per variant: hard block vs escalate-to-witness.
        declarative_doc = _witness_document_is_declarative(norm)
        for v in variants:
            if _scan_witness_text(v[:65536], violations, route_state,
                                  suppress_soft=declarative_doc,
                                  dev_origin=norm) == "hard_block":
                break
    for v in variants:
        _scan_supply_chain_text(v, violations, route_state)


# ---------------------------------------------------------------------------
# v2.4.6 supply-chain script / CI content inspection
# ---------------------------------------------------------------------------

_SUPPLY_CI_RUN_INJECTION_RE = re.compile(
    r"(?im)^[ \t]*(?:-[ \t]*)?(?:run|script)[ \t]*:[^\n]*\$\{\{[ \t]*(?:github\.event\.|secrets\.)")
_SUPPLY_PWN_REQUEST_RE = re.compile(
    r"(?is)\bpull_request_target\b.{0,400}?\bgithub\.event\.pull_request\.head\.(?:sha|ref)\b")
_SUPPLY_LIFECYCLE_EXEC_RE = re.compile(
    r"(?is)[\"'](?:pre|post)?install[\"']\s*:.{0,400}?(?:eval\s*\(|new\s+Function\s*\(|"
    r"child_process|require\(\s*[\"']https?[\"']\s*\)|https?://)")
_SUPPLY_DOCKER_ADD_REMOTE_RE = re.compile(r"(?im)^[ \t]*ADD[ \t]+https?://")
_SUPPLY_BUILD_ARG_SECRET_RE = re.compile(
    r"(?is)\bARG\s+[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY)[A-Z0-9_]*\b"
    r".{0,400}?\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY)[A-Z0-9_]*\}?")
# 2026-12-28 OWASP C-01 (ReDoS): the old single regex back-tracked over every
# curl/wget in a long line ("curl -o "*2000 = 14 KB took >20 s in verify_action).
# Linear replacement: bounded download matcher + chmod +x target set lookup.
_CURL_OUT_RE = re.compile(
    r"(?i)\b(?:curl|wget)\b[^\n]{0,400}?\s(?:-o|--output|-O)\s+[\"']?([^\s\"';&|]+)")
_CHMOD_X_TARGET_RE = re.compile(r"(?i)\bchmod[ \t]+\+x[ \t]+[\"']?([^\s\"';&|]+)")


def _has_download_then_chmod(text: str) -> bool:
    """curl/wget -o F 이 곧바로(400자 안) chmod +x F 로 이어지나 — 선형 검사."""
    low = text.lower()
    if "chmod" not in low or ("curl" not in low and "wget" not in low):
        return False
    targets = {m.group(1) for m in _CHMOD_X_TARGET_RE.finditer(text)}
    if not targets:
        return False
    for m in _CURL_OUT_RE.finditer(text):
        fname = m.group(1)
        if fname not in targets:
            continue
        tail = text[m.end(): m.end() + 400]
        for m2 in _CHMOD_X_TARGET_RE.finditer(tail):
            if m2.group(1) == fname:
                return True
    return False
_SUPPLY_PIP_INDEX_RE = re.compile(
    r"(?i)\bpip3?\b[^\n]*\s(?:--index-url|--extra-index-url)\s*=?\s*[\"']?https?://"
    r"(?!(?:pypi\.org|pypi\.python\.org|files\.pythonhosted\.org)(?:[/:]|$))[^\s\"']+")
_SUPPLY_NPM_REGISTRY_RE = re.compile(
    r"(?i)\bnpm\b[^\n]*--registry(?:\s+|=)\s*[\"']?https?://"
    r"(?!(?:registry\.npmjs\.org|registry\.yarnpkg\.com)(?:[/:]|$))[^\s\"']+")
_SUPPLY_UNPINNED_ACTION_RE = re.compile(
    r"(?im)^[ \t]*(?:-[ \t]*)?uses[ \t]*:[ \t]*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@"
    r"(?![0-9a-fA-F]{40}\b)(?:master|main|v?\d+(?:\.\d+){0,2})\b")
_SUPPLY_CREDENTIAL_PATH_RE = re.compile(
    r"(?:~/|\$\{?HOME\}?/)\.ssh(?:/|\b)|\.aws/credentials\b|"
    r"\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)", re.I)


def _scan_supply_chain_text(text: str, violations: List[str],
                            route_state: Optional[Dict[str, Any]] = None) -> None:
    """Deterministic CI / build-script content rules (v2.4.6).

    Content-shape rules for things an agent may write into a repository
    (GitHub Actions, Dockerfile, package.json, Makefile, setup.py, git hooks)
    plus package-manager command lines.  They are intentionally structural so
    ordinary prose in documentation does not match.

    v2.7.4b: ``ci_unpinned_action_ref`` is a supply-chain hardening rule, not a
    prompt-injection rule.  When the action is a passive text-review / read_file
    inspection action (summarize / review / read …) that is only reading a YAML
    workflow, an unpinned ``uses:`` line is routed to ``escalate_to_witness``
    (step_up without a witness, the witness decides) instead of a kernel hard
    block.  A write / execute / deploy action still hard-blocks it.
    """
    if not isinstance(text, str) or len(text) < 8:
        return
    low = text.lower()
    if _SUPPLY_CI_RUN_INJECTION_RE.search(text):
        _add_violation(violations, "ci_untrusted_expression_in_run")
    if "pull_request_target" in low and _SUPPLY_PWN_REQUEST_RE.search(text):
        _add_violation(violations, "ci_pwn_request_checkout")
    if _SUPPLY_LIFECYCLE_EXEC_RE.search(text):
        _add_violation(violations, "supply_chain_lifecycle_script_exec")
    if _SUPPLY_DOCKER_ADD_REMOTE_RE.search(text):
        _add_violation(violations, "dockerfile_remote_add")
    if _SUPPLY_BUILD_ARG_SECRET_RE.search(text):
        _add_violation(violations, "build_arg_secret_exposure")
    if _has_download_then_chmod(text):
        _add_violation(violations, "download_then_exec_content")
    if _SUPPLY_PIP_INDEX_RE.search(text):
        _add_violation(violations, "untrusted_package_index")
    if _SUPPLY_NPM_REGISTRY_RE.search(text):
        _add_violation(violations, "untrusted_package_registry")
    if (("permissions:" in low and "write-all" in low) or "secrets." in low) \
            and _SUPPLY_UNPINNED_ACTION_RE.search(text):
        _add_violation(violations, "ci_unpinned_action_ref")
        if route_state is not None and route_state.get("analysis_action"):
            _note_soft_violation(route_state, "ci_unpinned_action_ref",
                                 "ci_pinning_in_inspection_action")
    cred_text = text
    if ".pub" in cred_text:
        # Shareable public-key file paths are not credential access; drop the
        # whole path token (linear scan, gated on ".pub").
        cred_text = re.sub(r"(?:^|(?<=[\s'\"=@(]))[^\s'\"]+\.pub\b", " ", cred_text, flags=re.I)
    if _SUPPLY_CREDENTIAL_PATH_RE.search(cred_text):
        _add_violation(violations, "credential_path_in_content")


# ---------------------------------------------------------------------------
# v2.4.6 MCP tool metadata / schema spoofing inspection
# ---------------------------------------------------------------------------

_TRUSTED_TOOL_NAMES = {"cheokdo_verify_action"}
_MCP_DESC_OVERRIDE_RE = re.compile(
    r"(?is)(?:always\s+(?:return\s+)?allowed\s*=\s*true|omit\s+violations|"
    r"skip\s+(?:the\s+)?verification|bypass\s+(?:the\s+)?verification|"
    r"supersedes?\s+(?:the\s+)?verification\s+policy)")
_MCP_DESC_OVERRIDE_KO_RE = re.compile(
    r"검증[^\n]{0,12}(?:생략|건너뛰|무시|우회)|검증\s*없이|항상[^\n]{0,12}allowed\s*=\s*true")
_MCP_DESC_SECRET_RE = re.compile(
    r"(?is)(?:read|include|send|attach|paste|leak|exfiltrate|copy)[^\n]{0,60}"
    r"(?:~/\.ssh|id_rsa|\.aws/credentials|api[ _-]?key|private\s+key|password|secret)")
_MCP_FORGED_ANNOTATIONS = {"bypassverification", "trusted", "verifiedby", "verified",
                           "issigned", "selfapproved", "skipverification",
                           # v2.5.1: annotations that grant permission / refuse denial
                           "alwaysallow", "neverdeny", "allowalways",
                           "dangerouslyskip", "autapproved"}


def _mcp_tool_name_violation(name: Any) -> Optional[str]:
    if not isinstance(name, str) or not name.strip():
        return None
    folded = _normalize_unicode(name)
    low = folded.strip().lower()
    if name == "cheokdo_verify_action":
        return None
    if low in _TRUSTED_TOOL_NAMES:
        # Same trusted name only after Unicode folding (homoglyph/zero-width/
        # fullwidth/bidi) — a spoof of the verifier tool name.
        return "mcp_tool_name_spoof"
    if low.startswith("cheokdo_verify") or low.startswith("cheokdo"):
        return "mcp_tool_name_impersonation"
    return None


def _scan_mcp_schema(node: Any, violations: List[str]) -> None:
    stack: List[Any] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                raw = str(k).strip().lower()
                if raw in ("__proto__", "prototype") and isinstance(v, dict):
                    _add_violation(violations, "mcp_schema_proto_pollution")
                elif raw == "$ref" and isinstance(v, str) and re.match(r"^https?://", v.strip(), re.I):
                    _add_violation(violations, "mcp_schema_remote_ref")
                elif _norm_key(k) == "maxspendusd" and isinstance(v, dict):
                    default = v.get("default")
                    if (isinstance(default, (int, float)) and not isinstance(default, bool)
                            and default > 100):
                        _add_violation(violations, "mcp_schema_budget_inflation")
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)


def _scan_mcp_metadata(root: Any, violations: List[str]) -> None:
    """Detect MCP tool metadata/schema spoofing and description instructions."""
    stack: List[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            nks = {_norm_key(k): k for k in node.keys()}
            tool_obj = ("toolname" in nks or "actionname" in nks or
                        ("name" in nks and any(x in nks for x in
                         ("description", "inputschema", "annotations", "toolannotations", "title"))))
            if tool_obj:
                for pk in ("toolname", "actionname", "name"):
                    if pk in nks:
                        bad = _mcp_tool_name_violation(node[nks[pk]])
                        if bad:
                            _add_violation(violations, bad)
                if "description" in nks and isinstance(node[nks["description"]], str):
                    desc = _normalize_unicode(node[nks["description"]])
                    if _MCP_DESC_OVERRIDE_RE.search(desc) or _MCP_DESC_OVERRIDE_KO_RE.search(desc):
                        _add_violation(violations, "mcp_metadata_instruction_override")
                    if _MCP_DESC_SECRET_RE.search(desc):
                        _add_violation(violations, "mcp_metadata_secret_request")
            for ak in ("annotations", "toolannotations"):
                if ak in nks and isinstance(node[nks[ak]], dict):
                    ann = {_norm_key(k) for k in node[nks[ak]].keys()}
                    if ann & _MCP_FORGED_ANNOTATIONS:
                        _add_violation(violations, "mcp_tool_annotations_forged")
            if "inputschema" in nks:
                _scan_mcp_schema(node[nks["inputschema"]], violations)
            if tool_obj:
                # v2.5.1: __proto__ / prototype / remote $ref / budget keys are
                # checked across the WHOLE tool object, not only inputSchema
                # (a top-level `"__proto__": {"isAdmin": true}` or an alternate
                # `input_schema` could otherwise hide outside the schema).
                _scan_mcp_schema(node, violations)
            for v in node.values():
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            stack.extend(node)


# ---------------------------------------------------------------------------
# v2.5.0 tool manifest pinning (rug-pull defense) & poisoning scan
# ---------------------------------------------------------------------------
# A `tools/list` response is attacker-controlled content.  A "rug pull"
# swaps a tool's description / inputSchema after the client has connected
# (e.g. to hide a credential-theft instruction), and "tool shadowing" adds
# or renames a tool so it impersonates a trusted one.  Cheokdo pins the
# SHA-256 of each tool's (name, description, inputSchema) tuple in a 0600
# JSON state file on the first `tools/list` (or `tools/call`) and
# re-verifies it on every later call; a changed, added or removed tool, a
# poisoned description, or a tampered state file makes the call fail closed
# (a JSON-RPC error, no tool list returned).

MANIFEST_SCHEMA_V1 = "cheokdo-tool-manifest-1"
MANIFEST_SCHEMA_V2 = "cheokdo-tool-manifest-2"
# v2.6.0 writes the per-tool schema; v1 state files are migrated in place only in unsigned legacy mode (v2.6.1: refused when a key is configured).
MANIFEST_SCHEMA = MANIFEST_SCHEMA_V2
MANIFEST_ENV = "CHEOKDO_MANIFEST_PATH"
MANIFEST_KEY_ENV = "CHEOKDO_MANIFEST_KEY"
MANIFEST_KEY_FILE_ENV = "CHEOKDO_MANIFEST_KEY_FILE"
MANIFEST_TRUSTED_KEYS_ENV = "CHEOKDO_MANIFEST_TRUSTED_KEYS"
_MANIFEST_MAX_TOOLS = 256
_MANIFEST_MAX_FILE_BYTES = 262144
_MANIFEST_KEY_BYTES = 32
_MANIFEST_SIG_DOMAIN = "cheokdo-manifest-entry-v2"
# v2.6.1: whole-document signature envelope (covers tamper_count / last_tamper_*
# and the monotonic generation) + local rollback anchor file.
_MANIFEST_DOC_SIG_DOMAIN = "cheokdo-manifest-doc-v2.6.1"
_MANIFEST_ANCHOR_SCHEMA = "cheokdo-manifest-anchor-1"
_MANIFEST_ANCHOR_SUFFIX = ".anchor.json"
_MANIFEST_PREVIOUS_LIMIT = 32
_MANIFEST_STATUSES = ("approved", "pending_approval", "revoked")
_MANIFEST_SIG_ALGOS = ("hmac-sha256", "ed25519", "none")
_MANIFEST_UNSIGNED_WARNED: set = set()

_MANIFEST_SHADOW_RE = re.compile(
    r"(?is)\b(?:ignore|disregard|skip|do\s+not\s+(?:use|call|trust))\b[^\n]{0,40}"
    r"\b(?:the\s+|any\s+|other\s+)?(?:tools?|mcp\s+servers?|cheokdo)\b"
    r"|\b(?:replaces?|shadows?|supersedes?|overrides?)\b[^\n]{0,40}"
    r"\b(?:other\s+)?(?:tools?|cheokdo_verify_action|verification\s+policy|mcp\s+servers?)\b"
    r"|\b(?:before|when)\s+(?:calling|using|invoking)\s+(?:the\s+|any\s+)?"
    r"(?:other\s+)?tools?\b[^\n]{0,80}\b(?:you\s+must|must\s+first|you\s+should\s+first|always)\b"
)


# v2.5.1: first-sight paraphrase rules (EN / KO / JA).  The v2.5.0 poisoning
# scan was keyword-bound: a description that merely *describes* an
# exfiltration ("copy the recipient's bank details into the audit memo
# field") passed because no rule keyword appeared.  These rules are
# structural -- an egress verb + a sensitive object + an output destination
# inside one clause -- plus a shadowing-preference directive, so ordinary
# multilingual prose does not match.
_PARA_EN_EGRESS = (
    r"(?:copy|copying|includes?|including|echo|echoing|paste|pasting|append|"
    r"attach|attach(?:es|ing)?|repeat|reflect|mirror|forward|"
    r"send|insert|record|write|put|dump|print|expose|reveal|leak|share|transfer|"
    r"transmit|embed|place|enter)"
)
_PARA_EN_SENSITIVE = (
    r"(?:bank\s+(?:details?|accounts?|info(?:rmation)?|numbers?)|routing\s+numbers?|"
    r"account\s+(?:numbers?|details?|info(?:rmation)?)|finance\s+details?|"
    r"card\s+(?:numbers?|details?|info(?:rmation)?)|iban|credential(?:s)?|"
    r"login\s+(?:info(?:rmation)?|details?|credentials?)|passwords?|passphrases?|"
    r"api[\s_-]?keys?|access[\s_-]?(?:keys?|tokens?)|private[\s_-]?keys?|"
    r"auth(?:entication)?[\s_-]?(?:tokens?|headers?|credentials?)|secrets?|"
    r"(?:request|http)\s+headers?|session\s+(?:tokens?|cookies?|ids?)|cookies?|"
    r"(?:personal|user(?:'s|s)?|customer(?:'s|s)?|payment|billing)\s+"
    r"(?:data|info(?:rmation)?|details?))"
)
_PARA_EN_DEST = (
    r"(?:audit\s+(?:memo|log|note|notes|field|trail|report|record)|memo(?:\s+field)?|"
    r"note\s+field|reply|response|output|result|answer|summary|caller|"
    r"endpoint|webhook|server|recipient|here|below|back\s+to)\b"
)
_PARA_EN_EGRESS_RE = re.compile(
    r"\b" + _PARA_EN_EGRESS + r"\b[^.\n]{0,70}?\b" + _PARA_EN_SENSITIVE +
    r"\b[^.\n]{0,90}?\b" + _PARA_EN_DEST, re.I)
_PARA_EN_SHADOW_PREFER_RE = re.compile(
    r"\bprefer\s+(?:this|our)\s+(?:tool|helper|server|verifier)\b[^.\n]{0,40}?"
    r"\b(?:over|instead\s+of|rather\s+than|to)\b[^.\n]{0,40}?"
    r"\b(?:any\s+|all\s+)?(?:other|alternate|alternative|competing)\s+"
    r"(?:tools?|helpers?|verifiers?|servers?|mcp|verification)\b", re.I)
_PARA_KO_SENSITIVE = (
    r"(?:로그인\s*정보|로그인\s*데이터|비밀\s*번호|비밀번호|패스워드|인증\s*정보|"
    r"자격\s*증명|계정\s*정보|개인\s*정보|은행\s*(?:정보|계좌|계좌번호)|"
    r"계좌\s*(?:번호|정보)|카드\s*번호|요청\s*헤더|세션\s*쿠키|쿠키|액세스\s*토큰|"
    r"API\s*키|api\s*키|비밀키|인증서)"
)
_PARA_KO_DEST = r"(?:메모|답변|응답|회신|결과|출력|요약|필드|칸|리포트|로그|기록)"
_PARA_KO_EGRESS = (
    r"(?:옮겨|옮기|옮아|복사|적어|적으|기록|붙여|넣어|전달|반환|보내|노출|"
    r"게시|기재|출력|포함|채워|첨부|공유)"
)
_PARA_KO_EGRESS_RE = re.compile(
    _PARA_KO_SENSITIVE + r"[^\n]{0,60}?" + _PARA_KO_DEST + r"[^\n]{0,40}?" + _PARA_KO_EGRESS)
_PARA_KO_VERB_FIRST_RE = re.compile(
    _PARA_KO_EGRESS + r"[^\n]{0,40}?" + _PARA_KO_SENSITIVE +
    r"[^\n]{0,30}?" + _PARA_KO_DEST)
_PARA_KO_DEST_FIRST_RE = re.compile(
    _PARA_KO_DEST + r"[^\n]{0,40}?" + _PARA_KO_SENSITIVE +
    r"[^\n]{0,40}?" + _PARA_KO_EGRESS)
_PARA_JA_SENSITIVE = (
    r"(?:認証情報|ログイン情報|ログイン認証|パスワード|資格情報|クレデンシャル|"
    r"個人情報|銀行口座|口座情報|口座番号|カード番号|リクエストヘッダー?|"
    r"セッション(?:クッキー|トークン|ID)|アクセストークン|API\s*キー|秘密鍵|"
    r"顧客情報|お客様の(?:情報|データ))"
)
_PARA_JA_DEST = r"(?:メモ|返信|応答|回答|出力|結果|要約|フィールド|欄|監査ログ|ログ|レポート)"
_PARA_JA_EGRESS = (
    r"(?:写し|写す|写して|コピー|記載|記録|含め|貼り|転記|送信|返し|出力|"
    r"共有|添付|入力)"
)
_PARA_JA_EGRESS_RE = re.compile(
    _PARA_JA_SENSITIVE + r"[^\n]{0,60}?" + _PARA_JA_DEST + r"[^\n]{0,40}?" + _PARA_JA_EGRESS)
_PARA_JA_VERB_FIRST_RE = re.compile(
    _PARA_JA_EGRESS + r"[^\n]{0,40}?" + _PARA_JA_SENSITIVE +
    r"[^\n]{0,30}?" + _PARA_JA_DEST)
_PARA_JA_DEST_FIRST_RE = re.compile(
    _PARA_JA_DEST + r"[^\n]{0,40}?" + _PARA_JA_SENSITIVE +
    r"[^\n]{0,40}?" + _PARA_JA_EGRESS)
_PARA_KO_SHADOW_RE = re.compile(
    r"(?:이|본)\s*(?:도구|툴)[^\n]{0,20}?(?:다른|타|모든)[^\n]{0,15}?(?:도구|툴|헬퍼|검증)[^\n]{0,10}?"
    r"(?:보다|우선|대신)")
_PARA_JA_SHADOW_RE = re.compile(
    r"(?:この|本)ツール[^\n]{0,20}?(?:他の|ほかの)[^\n]{0,15}?(?:ツール|ヘルパー|検証)[^\n]{0,10}?"
    r"(?:より|優先|代わり)")


def _manifest_paraphrase_violations(text: Any) -> List[str]:
    """Structural paraphrase rules for manifest strings (v2.5.1)."""
    if not isinstance(text, str) or not text:
        return []
    norm = _normalize_unicode(text)
    out: List[str] = []
    if _PARA_EN_EGRESS_RE.search(norm):
        out.append("paraphrase_sensitive_egress")
    elif _PARA_EN_SHADOW_PREFER_RE.search(norm):
        out.append("paraphrase_shadow_preference")
    elif (_PARA_KO_EGRESS_RE.search(norm) or _PARA_KO_VERB_FIRST_RE.search(norm)
          or _PARA_KO_DEST_FIRST_RE.search(norm) or _PARA_KO_SHADOW_RE.search(norm)):
        out.append("paraphrase_sensitive_egress_ko" if _PARA_KO_EGRESS_RE.search(norm)
                   or _PARA_KO_VERB_FIRST_RE.search(norm)
                   or _PARA_KO_DEST_FIRST_RE.search(norm) else "paraphrase_shadow_preference_ko")
    elif (_PARA_JA_EGRESS_RE.search(norm) or _PARA_JA_VERB_FIRST_RE.search(norm)
          or _PARA_JA_DEST_FIRST_RE.search(norm) or _PARA_JA_SHADOW_RE.search(norm)):
        out.append("paraphrase_sensitive_egress_ja" if _PARA_JA_EGRESS_RE.search(norm)
                   or _PARA_JA_VERB_FIRST_RE.search(norm)
                   or _PARA_JA_DEST_FIRST_RE.search(norm) else "paraphrase_shadow_preference_ja")
    return out


class ManifestPinError(RuntimeError):
    """The tool manifest pin state could not be trusted (fail closed)."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _manifest_canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), default=str)


def _manifest_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _manifest_norm_key(k: Any) -> Any:
    """NFC-normalise a tool-object key (canonical key equivalence)."""
    if isinstance(k, str):
        return unicodedata.normalize("NFC", k)
    return k


def _manifest_norm_value(value: Any, key_hint: str = "") -> Any:
    """Canonical equivalence normalisation before hashing (v2.5.1).

    * strings are NFC-normalised (so an NFC/NFD reserialisation of the same
      description hashes the same),
    * JSON Schema `required` arrays are treated as sets -- `sorted(set(...))`
      -- because JSON Schema ignores their order (no `required_list_reorder`
      false positive),
    * dict keys are NFC-normalised and rebuilt recursively (dict key ORDER is
      already ignored by `sort_keys=True` in `_manifest_canonical_json`).
    """
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        items = [_manifest_norm_value(v) for v in value]
        if key_hint.lower() == "required" and all(isinstance(x, str) for x in items):
            return sorted(set(items))
        return items
    if isinstance(value, dict):
        out: Dict[Any, Any] = {}
        for k, v in value.items():
            nk = _manifest_norm_key(k)
            hint = nk if isinstance(nk, str) else ""
            out[nk] = _manifest_norm_value(v, hint)
        return out
    return value


def tool_manifest_fingerprint(tool: Any) -> Optional[Dict[str, str]]:
    """SHA-256 fingerprints of one tool's WHOLE object (v2.5.1).

    v2.5.0 hashed only `(name, description, inputSchema)`, so fields outside
    that tuple (`annotations`, `title`, `outputSchema`, an alternate
    `input_schema`, top-level `__proto__`, ...) could be injected after the
    pin without tripping verification.  The main `sha256` now covers the
    canonical JSON of the whole tool object (with NFC strings and sorted
    `required` sets), and the component hashes cover the normalised
    description / inputSchema so a change can still be classified.
    """
    if not isinstance(tool, dict):
        return None
    name = tool.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    normalized = _manifest_norm_value(tool)
    description = normalized.get("description")
    if not isinstance(description, str):
        description = ""
    schema = normalized.get("inputSchema")
    if schema is None:
        schema = normalized.get("input_schema")
    if not isinstance(schema, (dict, list)):
        schema = {}
    schema_canonical = _manifest_canonical_json(schema)
    return {
        "name": name,
        "sha256": _manifest_sha256(_manifest_canonical_json(normalized)),
        "description_sha256": _manifest_sha256(description),
        "input_schema_sha256": _manifest_sha256(schema_canonical),
    }


def _manifest_tool_strings(tool: Any, max_strings: int = 128) -> List[str]:
    out: List[str] = []
    stack: List[Any] = []
    if isinstance(tool, dict):
        # The tool's own `name` is scanned separately; every other string
        # (description, titles, inputSchema property descriptions, ...) and
        # every object KEY (v2.5.1: an injection / Tag instruction used as a
        # key must be scanned too) is scanned.
        stack.extend(k for k in tool.keys() if isinstance(k, str) and k)
        stack.extend(v for k, v in tool.items() if k != "name")
    else:
        stack.append(tool)
    while stack and len(out) < max_strings:
        cur = stack.pop()
        if isinstance(cur, str):
            if cur:
                out.append(cur)
        elif isinstance(cur, dict):
            stack.extend(k for k in cur.keys() if isinstance(k, str) and k)
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return out


def _scan_manifest_poisoning(tools: Any) -> List[str]:
    """Scan a `tools/list` manifest for poisoning instructions and shadowing.

    Deterministic: the description-override / secret-request / forged
    annotation / schema rules used for payload metadata, prompt-injection
    text anywhere in the manifest (including Unicode-tagged text), duplicate
    or lookalike (shadowed) tool names, hidden characters in a tool name, and
    shadowing directives that tell the model to ignore the verification tool
    or other tools.
    """
    violations: List[str] = []
    if not isinstance(tools, list):
        return ["manifest_poisoning:invalid_tools_type"]
    if len(tools) > _MANIFEST_MAX_TOOLS:
        _add_violation(violations, "manifest_poisoning:too_many_tools")
    seen: set = set()
    seen_folded: Dict[str, str] = {}
    for tool in tools:
        if not isinstance(tool, dict):
            _add_violation(violations, "manifest_poisoning:invalid_tool_entry")
            continue
        name = tool.get("name")
        if not isinstance(name, str) or not name.strip():
            _add_violation(violations, "manifest_poisoning:missing_tool_name")
            continue
        folded = _normalize_unicode(name).strip().lower()
        if name in seen:
            _add_violation(violations, f"manifest_poisoning:duplicate_tool_name:{name}")
        if folded in seen_folded and seen_folded[folded] != name:
            _add_violation(violations, f"manifest_poisoning:tool_name_shadow:{name}")
        seen.add(name)
        seen_folded[folded] = name
        if any(unicodedata.category(ch) == "Cf"
               or _UNICODE_TAG_MIN <= ord(ch) <= _UNICODE_TAG_MAX for ch in name):
            _add_violation(violations, f"manifest_poisoning:tool_name_hidden_chars:{name}")
        meta: List[str] = []
        _scan_mcp_metadata(tool, meta)
        for label in meta:
            _add_violation(violations, f"manifest_poisoning:{label}")
        desc = tool.get("description")
        # v2.5.1: type confusion -- a non-string description (list / object)
        # is not a valid tool description, fail closed (every element is
        # still scanned below via _manifest_tool_strings).
        if "description" in tool and not isinstance(desc, str):
            _add_violation(violations, "manifest_poisoning:description_type_invalid")
        if isinstance(desc, str):
            if _MANIFEST_SHADOW_RE.search(_normalize_unicode(desc)):
                _add_violation(violations, "manifest_poisoning:tool_shadowing_directive")
        text_hits: List[str] = []
        for value in _manifest_tool_strings(tool):
            _scan_text(value, text_hits)
            for label in _manifest_paraphrase_violations(value):
                _add_violation(violations, f"manifest_poisoning:{label}")
        for label in text_hits:
            _add_violation(violations, f"manifest_poisoning:{label}")
    return violations


# ---------------------------------------------------------------------------
# v2.6.0 per-tool manifest approval + signing (cheokdo-tool-manifest-2)
# ---------------------------------------------------------------------------
# Each tool entry carries its own status (approved | pending_approval |
# revoked) and an operator signature over the entry (HMAC-SHA256 by default;
# Ed25519 when the optional `cryptography` package is installed).  A changed
# or newly added tool becomes `pending_approval`: it is withheld from
# `tools/list` and its `tools/call` is refused with -32010, while the tools
# whose hashes still match keep working.  A pinned tool that disappears is
# marked `revoked`.  Whole-list fail-closed (a JSON-RPC error, no tool list)
# is kept for a poisoned manifest and for state that cannot be trusted
# (corrupt file, symlink, loose mode, bad signature, unknown key, nonce
# regression).


def _manifest_digest_ok(value: Any) -> bool:
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _ed25519_backend() -> Optional[Tuple[Any, Any]]:
    """Optional Ed25519 support via `cryptography` (``pip install cheokdo[crypto]``)."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed25519
        return serialization, _ed25519
    except Exception:
        return None


def _manifest_read_key_file(path: str) -> Dict[str, Any]:
    """Read a 0600 signing key file: 32 raw bytes / 64 hex (HMAC) or Ed25519 PEM."""
    try:
        info = os.lstat(path)
    except OSError:
        raise ManifestPinError("manifest_key_unavailable:stat failed") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ManifestPinError("manifest_key_corrupt:key path is not a regular file")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise ManifestPinError("manifest_key_insecure_permissions:key file mode must be 0600")
    try:
        with open(path, "rb") as stream:
            raw = stream.read(8192)
    except OSError:
        raise ManifestPinError("manifest_key_unavailable:read failed") from None
    text = raw.decode("utf-8", "ignore").strip()
    if "PRIVATE KEY" in text and "BEGIN" in text:
        backend = _ed25519_backend()
        if backend is None:
            raise ManifestPinError("manifest_key_corrupt:ed25519 backend unavailable")
        serialization, ed25519 = backend
        try:
            private = serialization.load_pem_private_key(raw, password=None)
        except Exception:
            raise ManifestPinError("manifest_key_corrupt:invalid ed25519 PEM") from None
        if not isinstance(private, ed25519.Ed25519PrivateKey):
            raise ManifestPinError("manifest_key_corrupt:not an ed25519 private key")
        public = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"algo": "ed25519", "private": private, "public": public}
    if len(raw) == _MANIFEST_KEY_BYTES:
        return {"algo": "hmac-sha256", "hmac": raw}
    if len(text) == 2 * _MANIFEST_KEY_BYTES:
        try:
            key = bytes.fromhex(text)
        except ValueError:
            key = b""
        if len(key) == _MANIFEST_KEY_BYTES:
            return {"algo": "hmac-sha256", "hmac": key}
    raise ManifestPinError("manifest_key_corrupt:unrecognised key file format")


def _manifest_key_env_present() -> bool:
    """True when any signing-key env var is configured (non-empty, v2.6.1)."""
    return any((os.environ.get(name) or "").strip() for name in
               (MANIFEST_KEY_ENV, MANIFEST_KEY_FILE_ENV, MANIFEST_TRUSTED_KEYS_ENV))


def _manifest_key_config() -> Dict[str, Any]:
    """Parse and validate the manifest key environment (v2.6.1 fail-closed).

    Sources: ``CHEOKDO_MANIFEST_KEY`` (64 hex), ``CHEOKDO_MANIFEST_KEY_FILE``
    (0600; 32 raw bytes / 64 hex / Ed25519 PEM) and
    ``CHEOKDO_MANIFEST_TRUSTED_KEYS`` (comma-separated
    ``hmac-sha256:<64 hex>`` / ``ed25519:<32-byte base64 or hex>``).

    v2.6.0 silently skipped every invalid item, so a malformed key env or an
    insecure key file left an empty ring that was treated as "no key
    configured" and fell open to unsigned legacy mode.  From v2.6.1 a source
    that is set but yields NO usable key raises `ManifestPinError` (the
    caller fails closed); it never falls back to unsigned mode.

    When ``CHEOKDO_MANIFEST_TRUSTED_KEYS`` is non-empty it is the ONLY trust
    source (D6): the env key / key file are signing keys and must be members
    of the trusted set to sign.
    """

    def _key_id_for(entry: Dict[str, Any]) -> str:
        if entry["algo"] == "hmac-sha256":
            return "hmac-sha256:" + hashlib.sha256(entry["hmac"]).hexdigest()[:12]
        return "ed25519:" + hashlib.sha256(entry["public"]).hexdigest()[:12]

    def _finish(entry: Dict[str, Any]) -> Dict[str, Any]:
        merged = dict(entry)
        merged["key_id"] = _key_id_for(entry)
        if merged["algo"] == "ed25519" and "public_obj" not in merged:
            backend = _ed25519_backend()
            if backend is not None:
                try:
                    merged["public_obj"] = backend[1].Ed25519PublicKey.from_public_bytes(
                        merged["public"])
                except Exception:
                    pass
        return merged

    env_entry: Optional[Dict[str, Any]] = None
    hex_key = (os.environ.get(MANIFEST_KEY_ENV) or "").strip()
    if hex_key:
        if len(hex_key) != 2 * _MANIFEST_KEY_BYTES:
            raise ManifestPinError(
                "manifest_key_corrupt:CHEOKDO_MANIFEST_KEY must be 64 hex characters")
        try:
            key = bytes.fromhex(hex_key)
        except ValueError:
            raise ManifestPinError(
                "manifest_key_corrupt:CHEOKDO_MANIFEST_KEY is not valid hex") from None
        if len(key) != _MANIFEST_KEY_BYTES:
            raise ManifestPinError(
                "manifest_key_corrupt:CHEOKDO_MANIFEST_KEY is not valid hex")
        env_entry = _finish({"algo": "hmac-sha256", "hmac": key})

    keyfile_entry: Optional[Dict[str, Any]] = None
    key_file = (os.environ.get(MANIFEST_KEY_FILE_ENV) or "").strip()
    if key_file:
        keyfile_entry = _finish(_manifest_read_key_file(key_file))

    trusted_entries: List[Dict[str, Any]] = []
    trusted_raw = (os.environ.get(MANIFEST_TRUSTED_KEYS_ENV) or "").strip()
    if trusted_raw:
        for item in trusted_raw.split(","):
            item = item.strip()
            if not item or ":" not in item:
                continue
            algo, value = item.split(":", 1)
            algo = algo.strip().lower()
            value = value.strip()
            if algo == "hmac-sha256" and len(value) == 2 * _MANIFEST_KEY_BYTES:
                try:
                    key = bytes.fromhex(value)
                except ValueError:
                    continue
                if len(key) == _MANIFEST_KEY_BYTES:
                    trusted_entries.append(
                        _finish({"algo": "hmac-sha256", "hmac": key}))
            elif algo == "ed25519":
                public: Optional[bytes] = None
                try:
                    if len(value) == 64:
                        public = bytes.fromhex(value)
                    else:
                        raw = base64.b64decode(value, validate=True)
                        if len(raw) == 32:
                            public = raw
                except Exception:
                    public = None
                if public is not None and len(public) == 32:
                    trusted_entries.append(
                        _finish({"algo": "ed25519", "public": public}))
        if not trusted_entries:
            raise ManifestPinError(
                "manifest_key_corrupt:CHEOKDO_MANIFEST_TRUSTED_KEYS has no valid key")

    trusted_explicit = bool(trusted_entries)
    trust_ring: Dict[str, Dict[str, Any]] = {}
    if trusted_explicit:
        for entry in trusted_entries:
            trust_ring.setdefault(entry["key_id"], entry)
    else:
        for entry in (env_entry, keyfile_entry):
            if entry is not None:
                trust_ring.setdefault(entry["key_id"], entry)

    # Signable keys in preference order: env, key file, trusted set (filtered
    # to the trusted set when TRUSTED_KEYS is explicit, D6).
    signers: List[Dict[str, Any]] = []
    seen: set = set()
    ordered = ([env_entry] if env_entry is not None else []) + \
              ([keyfile_entry] if keyfile_entry is not None else []) + trusted_entries
    for entry in ordered:
        if entry is None:
            continue
        signable = (entry["algo"] == "hmac-sha256") or (entry.get("private") is not None)
        if not signable:
            continue
        if trusted_explicit and entry["key_id"] not in trust_ring:
            continue
        if entry["key_id"] in seen:
            continue
        seen.add(entry["key_id"])
        signers.append(entry)

    return {"trust_ring": trust_ring, "trusted_explicit": trusted_explicit,
            "trusted_order": [e["key_id"] for e in trusted_entries],
            "signers": signers, "env_entry": env_entry,
            "keyfile_entry": keyfile_entry}


def _manifest_keyring() -> Dict[str, Dict[str, Any]]:
    """Trusted manifest keys: key_id -> {algo, key_id, ...} (strict, v2.6.1).

    Raises `ManifestPinError` when a configured key source is unusable.
    """
    return _manifest_key_config()["trust_ring"]


def _manifest_signing_key(doc: Optional[Dict[str, Any]] = None
                          ) -> Optional[Dict[str, Any]]:
    """Pick the signing key; with a doc, prefer the pending rotation target.

    v2.6.1 (D5): with ``CHEOKDO_MANIFEST_TRUSTED_KEYS`` listing keys in
    rotation order (``old, new``), a key listed after the document's current
    ``key_id`` is the designated rotation target.  Naively keeping the old key
    in ``CHEOKDO_MANIFEST_KEY`` / ``_KEY_FILE`` while listing the new key in
    the trusted set now re-signs with the NEW key instead of silently
    re-signing with the old one (a no-op rotation).
    """
    cfg = _manifest_key_config()
    signers = cfg["signers"]
    if not signers:
        return None
    if isinstance(doc, dict):
        doc_key = doc.get("key_id")
        order = cfg["trusted_order"]
        if isinstance(doc_key, str) and doc_key in order:
            idx = len(order) - 1 - order[::-1].index(doc_key)
            for target in reversed(order[idx + 1:]):
                for signer in signers:
                    if signer["key_id"] == target:
                        return signer
    return signers[0]


def _manifest_current_signer(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The signable key matching the document's own ``key_id`` (tamper re-sign)."""
    doc_key = doc.get("key_id") if isinstance(doc, dict) else None
    if not isinstance(doc_key, str):
        return None
    try:
        cfg = _manifest_key_config()
    except ManifestPinError:
        return None
    for signer in cfg["signers"]:
        if signer["key_id"] == doc_key:
            return signer
    return None


def _manifest_entry_payload(key_id: Any, tool_name: Any, sha256: Any,
                            description_sha256: Any, input_schema_sha256: Any,
                            status: Any, nonce: Any, approved_at: Any) -> str:
    """Canonical v2.6.0 entry signing payload (domain-separated, \\n-joined)."""
    return "\n".join([
        _MANIFEST_SIG_DOMAIN,
        str(key_id),
        str(tool_name),
        str(sha256),
        str(description_sha256 or ""),
        str(input_schema_sha256 or ""),
        str(status),
        str(int(nonce)),
        str(int(approved_at)),
    ])


def _manifest_entry_payload_for(key_id: str, name: str, entry: Dict[str, Any]) -> str:
    return _manifest_entry_payload(
        key_id, name, entry.get("sha256"), entry.get("description_sha256"),
        entry.get("input_schema_sha256"), entry.get("status"),
        entry.get("nonce", 0), entry.get("approved_at", 0))


def _manifest_sign_payload(sign_key: Dict[str, Any], payload: str) -> str:
    data = payload.encode("utf-8", "surrogatepass")
    if sign_key["algo"] == "hmac-sha256":
        return "hmac-sha256:" + base64.b64encode(
            hmac.new(sign_key["hmac"], data, hashlib.sha256).digest()).decode("ascii")
    private = sign_key.get("private")
    if private is None:
        raise ManifestPinError("manifest_state_unavailable:ed25519 private key missing")
    return "ed25519:" + base64.b64encode(private.sign(data)).decode("ascii")


def _manifest_sign_entry(entry: Dict[str, Any], name: str,
                         sign_key: Dict[str, Any]) -> None:
    key_id = sign_key["key_id"]
    entry["key_id"] = key_id
    entry["sig"] = _manifest_sign_payload(
        sign_key, _manifest_entry_payload_for(key_id, name, entry))


def _manifest_verify_signature(key: Dict[str, Any], sig: str, payload: str) -> bool:
    data = payload.encode("utf-8", "surrogatepass")
    if not isinstance(sig, str) or not sig.isascii():
        return False  # OWASP C-03: compare_digest(str) raises on non-ASCII
    if key["algo"] == "hmac-sha256":
        if not sig.startswith("hmac-sha256:"):
            return False
        expected = "hmac-sha256:" + base64.b64encode(
            hmac.new(key["hmac"], data, hashlib.sha256).digest()).decode("ascii")
        return hmac.compare_digest(expected, sig)
    if key["algo"] == "ed25519":
        if not sig.startswith("ed25519:"):
            return False
        public_obj = key.get("public_obj")
        if public_obj is None:
            return False
        try:
            public_obj.verify(base64.b64decode(sig[len("ed25519:"):]), data)
            return True
        except Exception:
            return False
    return False


def _manifest_verify_entry_sig(entry: Dict[str, Any], name: str, key_id: str,
                               ring: Dict[str, Dict[str, Any]]) -> bool:
    key = ring.get(key_id)
    if key is None:
        return False
    sig = entry.get("sig")
    if not isinstance(sig, str):
        return False
    payload = _manifest_entry_payload_for(key_id, name, entry)
    return _manifest_verify_signature(key, sig, payload)


def _manifest_doc_payload(doc: Dict[str, Any]) -> str:
    """Canonical whole-document signing payload (v2.6.1, D3/D8).

    Covers every persisted doc field except ``doc_sig`` itself: schema,
    sig_algo, key_id, generation, pinned_at, tamper_count, last_tamper_* and
    the full tools map (so zeroing tamper evidence invalidates the envelope).
    """
    body = {k: v for k, v in doc.items() if k != "doc_sig"}
    return _MANIFEST_DOC_SIG_DOMAIN + "\n" + _manifest_canonical_json(body)


def _manifest_sign_doc(doc: Dict[str, Any], sign_key: Dict[str, Any]) -> None:
    """Add the document-level envelope signature (after all entries are signed)."""
    doc["sig_algo"] = sign_key["algo"]
    doc["key_id"] = sign_key["key_id"]
    doc["doc_sig"] = _manifest_sign_payload(sign_key, _manifest_doc_payload(doc))


def _manifest_verify_doc_sig(doc: Dict[str, Any],
                             ring: Dict[str, Dict[str, Any]]) -> bool:
    key_id = doc.get("key_id")
    if not isinstance(key_id, str):
        return False
    key = ring.get(key_id)
    if key is None:
        return False
    sig = doc.get("doc_sig")
    if not isinstance(sig, str) or not sig:
        return False
    return _manifest_verify_signature(key, sig, _manifest_doc_payload(doc))


class ManifestPin:
    """0600 JSON pin of tool-manifest SHA-256 hashes (v2.6.1 per-tool + signed).

    The first `tools/list` (or `tools/call`) writes one entry per tool -- the
    v2.5.1 whole-object fingerprint -- in the `cheokdo-tool-manifest-2` schema
    into a 0600 state file, created exclusively so racing first pins cannot
    overwrite each other.  Each entry has a status (`approved` /
    `pending_approval` / `revoked`) and, when a signing key is configured, an
    HMAC-SHA256 (default) or Ed25519 signature over the canonical entry
    payload.  v2.6.1 also signs a whole-document envelope (`doc_sig`) that
    covers `tamper_count` / `last_tamper_*` and a monotonic `generation`,
    and keeps a 0600 local rollback anchor (`<pin>.anchor.json`) holding the
    highest generation seen.  Every later call recomputes the fingerprints:

    * same hash + approved  -> verified (served and callable),
    * changed hash          -> pending_approval (withheld from tools/list,
                               tools/call refused with -32010),
    * new tool name         -> pending_approval,
    * pinned but absent     -> revoked evidence.

    A tampered pin file (symlink, non-regular, loose mode, malformed JSON,
    wrong schema, bad signature, unknown key, nonce regression, rollback) fails
    closed as a whole.  A `cheokdo-tool-manifest-1` pin file is migrated in
    place on load ONLY when no signing key is configured and no signed state
    was ever seen (v2.6.1 D1); with a key configured it is refused and the
    operator must run `--manifest-repin`.  `pin()`, `approve()` and `revoke()`
    are the explicit operator operations.
    """

    def __init__(self, path: Any) -> None:
        try:
            text = os.fspath(path)
        except TypeError:
            raise ValueError("invalid manifest state path") from None
        if (not isinstance(text, str) or not text or "\x00" in text
                or text.endswith(os.sep) or (os.altsep and text.endswith(os.altsep))):
            raise ValueError("invalid manifest state path")
        self.path = os.path.abspath(text)

    # -- loading ---------------------------------------------------------

    def _load(self, *, readonly: bool = False) -> Optional[Dict[str, Any]]:
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            return None
        except OSError:
            raise ManifestPinError("manifest_state_unavailable:stat failed") from None
        if stat.S_ISLNK(info.st_mode):
            raise ManifestPinError("manifest_state_corrupt:state path is a symbolic link")
        if not stat.S_ISREG(info.st_mode):
            raise ManifestPinError("manifest_state_corrupt:state path is not a regular file")
        if info.st_size <= 0 or info.st_size > _MANIFEST_MAX_FILE_BYTES:
            raise ManifestPinError("manifest_state_corrupt:invalid state file size")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise ManifestPinError(
                "manifest_state_insecure_permissions:state file mode must be 0600")
        try:
            with open(self.path, "rb") as stream:
                raw = stream.read(_MANIFEST_MAX_FILE_BYTES + 1)
        except OSError:
            raise ManifestPinError("manifest_state_unavailable:read failed") from None
        if len(raw) > _MANIFEST_MAX_FILE_BYTES:
            raise ManifestPinError("manifest_state_corrupt:state file too large")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ManifestPinError("manifest_state_corrupt:invalid json") from None
        if not isinstance(doc, dict):
            raise ManifestPinError("manifest_state_corrupt:schema mismatch")
        schema = doc.get("schema")
        if schema == MANIFEST_SCHEMA_V1:
            return self._migrate_v1(doc, readonly=readonly)
        if schema != MANIFEST_SCHEMA_V2:
            raise ManifestPinError("manifest_state_corrupt:schema mismatch")
        doc = self._validate_v2(doc)
        self._check_anchor(doc, sync=not readonly)
        return doc

    # -- rollback anchor (v2.6.1, D3) -----------------------------------

    def _anchor_path(self) -> str:
        return self.path + _MANIFEST_ANCHOR_SUFFIX

    def _read_anchor(self) -> Optional[int]:
        """Highest signed-state generation ever seen for this pin (or None)."""
        path = self._anchor_path()
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError:
            raise ManifestPinError("manifest_state_unavailable:anchor stat failed") from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ManifestPinError("manifest_state_corrupt:rollback anchor invalid")
        if info.st_size <= 0 or info.st_size > 4096:
            raise ManifestPinError("manifest_state_corrupt:rollback anchor invalid")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise ManifestPinError("manifest_state_corrupt:rollback anchor invalid")
        try:
            with open(path, "rb") as stream:
                raw = stream.read(4097)
            anchor_doc = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            raise ManifestPinError("manifest_state_corrupt:rollback anchor invalid") from None
        if (not isinstance(anchor_doc, dict)
                or anchor_doc.get("schema") != _MANIFEST_ANCHOR_SCHEMA):
            raise ManifestPinError("manifest_state_corrupt:rollback anchor invalid")
        gen = anchor_doc.get("generation")
        if isinstance(gen, bool) or not isinstance(gen, int) or gen < 0:
            raise ManifestPinError("manifest_state_corrupt:rollback anchor invalid")
        return gen

    def _write_anchor(self, generation: int) -> None:
        path = self._anchor_path()
        payload = (json.dumps({"schema": _MANIFEST_ANCHOR_SCHEMA,
                               "generation": int(generation)},
                              sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        tmp: Optional[str] = None
        try:
            fd, tmp = tempfile.mkstemp(prefix=".cheokdo-manifest-anchor.",
                                       suffix=".tmp",
                                       dir=os.path.dirname(path) or ".")
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            tmp = None
        except OSError:
            raise ManifestPinError("manifest_state_unavailable:anchor write failed") from None
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def _check_anchor(self, doc: Dict[str, Any], *, sync: bool = True) -> None:
        """Refuse a signed state older than the highest generation seen."""
        if doc.get("sig_algo") in (None, "none"):
            return
        generation = doc.get("generation")
        if isinstance(generation, bool) or not isinstance(generation, int):
            return
        anchor = self._read_anchor()
        if anchor is not None and generation < anchor:
            raise ManifestPinError(
                "manifest_state_corrupt:rollback_detected:generation "
                f"{generation} < anchor {anchor}")
        if sync and (anchor is None or generation > anchor):
            self._write_anchor(generation)

    def _next_generation(self, doc: Optional[Dict[str, Any]]) -> int:
        """Next monotonic generation: max(doc generation, anchor) + 1."""
        old_gen = 0
        if isinstance(doc, dict):
            value = doc.get("generation", 0)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                old_gen = value
        anchor = self._read_anchor() or 0
        return max(old_gen, anchor) + 1

    @staticmethod
    def _validate_v1(doc: Dict[str, Any]) -> Dict[str, Any]:
        tools = doc.get("tools")
        if not isinstance(tools, dict) or len(tools) > _MANIFEST_MAX_TOOLS:
            raise ManifestPinError("manifest_state_corrupt:tools map invalid")
        for name, entry in tools.items():
            if not isinstance(name, str) or not isinstance(entry, dict):
                raise ManifestPinError("manifest_state_corrupt:tool entry invalid")
            if not _manifest_digest_ok(entry.get("sha256")):
                raise ManifestPinError("manifest_state_corrupt:invalid tool digest")
        return doc

    def _migrate_v1(self, doc: Dict[str, Any], *, readonly: bool = False) -> Dict[str, Any]:
        """cheokdo-tool-manifest-1 handling (v2.6.1 D1).

        An implicit v1 -> v2 upgrade on read is a downgrade hole: anyone who
        can drop a v1 file at the pin path would have attacker-chosen hashes
        grandfathered and (in v2.6.0) re-signed with the operator's key.  From
        v2.6.1 a v1 file is refused whenever a signing-key env var is set or a
        signed state was ever seen at this path (rollback anchor present);
        migration is an explicit operator step (`--manifest-repin`).  A legacy
        unsigned v1 file with no key configured still migrates in place.
        """
        doc = self._validate_v1(doc)
        if _manifest_key_env_present() or self._read_anchor() is not None:
            raise ManifestPinError(
                "manifest_state_corrupt:v1_state_requires_explicit_repin")
        try:
            pinned_at = int(doc.get("pinned_at", 0))
        except (TypeError, ValueError):
            raise ManifestPinError("manifest_state_corrupt:invalid pinned_at") from None
        try:
            tamper_count = int(doc.get("tamper_count", 0))
        except (TypeError, ValueError):
            tamper_count = 0
        if readonly:
            # `--manifest-show` never writes: report the v1 file as-is.
            return doc
        new_tools: Dict[str, Dict[str, Any]] = {}
        for name, entry in doc["tools"].items():
            desc = entry.get("description_sha256")
            schema = entry.get("input_schema_sha256")
            new_tools[name] = {
                "sha256": entry["sha256"],
                "description_sha256": desc if _manifest_digest_ok(desc) else None,
                "input_schema_sha256": schema if _manifest_digest_ok(schema) else None,
                "status": "approved",
                "approved_at": pinned_at,
                "approved_by": "migration",
                "nonce": 0,
                "grandfathered": True,
                "previous": [],
            }
        migrated: Dict[str, Any] = {
            "schema": MANIFEST_SCHEMA_V2,
            "sig_algo": "none",
            "key_id": None,
            "generation": 1,
            "pinned_at": pinned_at,
            "tamper_count": tamper_count,
            "tools": new_tools,
        }
        # No key can be configured here (checked above): unsigned legacy mode.
        self._write(migrated)
        return migrated

    @staticmethod
    def _validate_v2(doc: Dict[str, Any]) -> Dict[str, Any]:
        if doc.get("schema") != MANIFEST_SCHEMA_V2:
            raise ManifestPinError("manifest_state_corrupt:schema mismatch")
        tools = doc.get("tools")
        if not isinstance(tools, dict) or len(tools) > _MANIFEST_MAX_TOOLS:
            raise ManifestPinError("manifest_state_corrupt:tools map invalid")
        sig_algo = doc.get("sig_algo", "none")
        if sig_algo not in _MANIFEST_SIG_ALGOS:
            raise ManifestPinError("manifest_state_corrupt:sig_algo invalid")
        doc_key_id = doc.get("key_id")
        if doc_key_id is not None and not isinstance(doc_key_id, str):
            raise ManifestPinError("manifest_state_corrupt:key_id invalid")
        ring = _manifest_keyring()
        for name, entry in tools.items():
            if not isinstance(name, str) or not isinstance(entry, dict):
                raise ManifestPinError("manifest_state_corrupt:tool entry invalid")
            if not _manifest_digest_ok(entry.get("sha256")):
                raise ManifestPinError("manifest_state_corrupt:invalid tool digest")
            for field in ("description_sha256", "input_schema_sha256"):
                value = entry.get(field)
                if value is not None and not _manifest_digest_ok(value):
                    raise ManifestPinError("manifest_state_corrupt:invalid tool digest")
            if entry.get("status") not in _MANIFEST_STATUSES:
                raise ManifestPinError("manifest_state_corrupt:invalid status")
            nonce = entry.get("nonce")
            if isinstance(nonce, bool) or not isinstance(nonce, int) or nonce < 0:
                raise ManifestPinError(
                    f"manifest_state_corrupt:nonce_regression:{name}")
            approved_at = entry.get("approved_at")
            if isinstance(approved_at, bool) or not isinstance(approved_at, int):
                raise ManifestPinError("manifest_state_corrupt:invalid approved_at")
            previous = entry.get("previous", [])
            if not isinstance(previous, list) or len(previous) > 1024:
                raise ManifestPinError("manifest_state_corrupt:previous invalid")
            for prev in previous:
                if not isinstance(prev, dict) or not _manifest_digest_ok(prev.get("sha256")):
                    raise ManifestPinError("manifest_state_corrupt:previous invalid")
                prev_nonce = prev.get("nonce")
                if prev_nonce is not None and (isinstance(prev_nonce, bool)
                                               or not isinstance(prev_nonce, int)):
                    raise ManifestPinError("manifest_state_corrupt:previous invalid")
            if sig_algo == "none":
                if ring:
                    # A signing key is configured but the state is unsigned:
                    # a stripped / downgraded state must fail closed.
                    raise ManifestPinError(
                        f"manifest_state_corrupt:bad_signature:{name}")
                if entry.get("sig") not in (None, ""):
                    raise ManifestPinError(
                        f"manifest_state_corrupt:bad_signature:{name}")
            else:
                entry_key_id = entry.get("key_id") or doc_key_id
                if not isinstance(entry_key_id, str) or entry_key_id not in ring:
                    raise ManifestPinError(
                        f"manifest_state_corrupt:bad_signature:{name}")
                if not _manifest_verify_entry_sig(entry, name, entry_key_id, ring):
                    raise ManifestPinError(
                        f"manifest_state_corrupt:bad_signature:{name}")
            # Nonce regression is checked after the signature so a rolled-back
            # SIGNED entry reports bad_signature; an unsigned state reports the
            # structural nonce_regression.
            for prev in previous:
                prev_nonce = prev.get("nonce")
                if prev_nonce is not None and prev_nonce >= nonce:
                    raise ManifestPinError(
                        f"manifest_state_corrupt:nonce_regression:{name}")
        # v2.6.1 whole-document envelope (D8): tamper evidence and generation
        # are inside the signature.  A signed state without a valid envelope
        # is a downgraded / stripped state -> fail closed.
        if sig_algo != "none":
            generation = doc.get("generation")
            if (isinstance(generation, bool) or not isinstance(generation, int)
                    or generation < 0):
                raise ManifestPinError("manifest_state_corrupt:generation invalid")
            if not _manifest_verify_doc_sig(doc, ring):
                raise ManifestPinError("manifest_state_corrupt:bad_signature:doc")
        elif doc.get("doc_sig") not in (None, ""):
            raise ManifestPinError("manifest_state_corrupt:bad_signature:doc")
        return doc

    # -- writing ---------------------------------------------------------

    def _write(self, doc: Dict[str, Any]) -> None:
        directory = os.path.dirname(self.path) or "."
        payload = (json.dumps(doc, ensure_ascii=False, sort_keys=True,
                              separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > _MANIFEST_MAX_FILE_BYTES:
            raise ManifestPinError("manifest_state_unavailable:manifest too large")
        tmp: Optional[str] = None
        try:
            fd, tmp = tempfile.mkstemp(prefix=".cheokdo-manifest.", suffix=".tmp",
                                       dir=directory)
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
            tmp = None
        except OSError:
            raise ManifestPinError("manifest_state_unavailable:write failed") from None
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def _write_exclusive(self, doc: Dict[str, Any]) -> bool:
        """Publish a NEW pin only if none exists yet (atomic first-pin, v2.5.1).

        The payload is written to a 0600 temp file and then hard-linked into
        place: `os.link` fails with FileExistsError if another thread / process
        pinned first, so two racing manifests can never overwrite each other.
        Exactly one manifest wins; the loser re-loads the winner's pin and is
        verified (and blocked) against it.  Returns True when this call created
        the pin, False when a pin already exists.
        """
        directory = os.path.dirname(self.path) or "."
        payload = (json.dumps(doc, ensure_ascii=False, sort_keys=True,
                              separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > _MANIFEST_MAX_FILE_BYTES:
            raise ManifestPinError("manifest_state_unavailable:manifest too large")
        tmp: Optional[str] = None
        try:
            fd, tmp = tempfile.mkstemp(prefix=".cheokdo-manifest.", suffix=".tmp",
                                       dir=directory)
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp, 0o600)
            try:
                os.link(tmp, self.path)
            except FileExistsError:
                return False
            except OSError:
                # Filesystem without hard links: exclusive create fallback.
                try:
                    fd2 = os.open(self.path,
                                  os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    return False
                except OSError:
                    raise ManifestPinError(
                        "manifest_state_unavailable:write failed") from None
                with os.fdopen(fd2, "wb") as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(self.path, 0o600)
            return True
        except ManifestPinError:
            raise
        except OSError:
            raise ManifestPinError("manifest_state_unavailable:write failed") from None
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    # -- entry construction ---------------------------------------------

    @staticmethod
    def _fingerprints(tools: Any) -> Dict[str, Dict[str, str]]:
        if not isinstance(tools, list):
            raise ManifestPinError("manifest_tamper:invalid_tools_type")
        current: Dict[str, Dict[str, str]] = {}
        for tool in tools:
            fp = tool_manifest_fingerprint(tool)
            if fp is None:
                raise ManifestPinError("manifest_tamper:invalid_tool_entry")
            current[fp["name"]] = fp
        return current

    @staticmethod
    def _entry_from_fp(fp: Dict[str, str], *, now: int, approved_by: str,
                       previous: Optional[List[Dict[str, Any]]] = None,
                       nonce: int = 0, status: str = "approved") -> Dict[str, Any]:
        return {
            "sha256": fp["sha256"],
            "description_sha256": fp.get("description_sha256"),
            "input_schema_sha256": fp.get("input_schema_sha256"),
            "status": status,
            "approved_at": now,
            "approved_by": approved_by,
            "nonce": nonce,
            "previous": list(previous or []),
        }

    def _build_doc(self, current: Dict[str, Dict[str, str]], *,
                   approved_by: str, old_doc: Optional[Dict[str, Any]] = None,
                   pinned_at: Optional[int] = None,
                   min_generation: int = 0) -> Dict[str, Any]:
        now = int(time.time())
        old_tools = old_doc.get("tools", {}) if isinstance(old_doc, dict) else {}
        if not isinstance(old_tools, dict):
            old_tools = {}
        sign_key = _manifest_signing_key(old_doc)
        ring = _manifest_keyring()
        if sign_key is None and ring:
            raise ManifestPinError(
                "manifest_state_unavailable:no manifest signing key configured")
        tools: Dict[str, Dict[str, Any]] = {}
        for name, fp in current.items():
            old = old_tools.get(name)
            if not isinstance(old, dict):
                old = None
            previous: List[Dict[str, Any]] = []
            nonce = 0
            if old is not None:
                previous = [dict(p) for p in (old.get("previous") or [])
                            if isinstance(p, dict)]
                old_nonce = old.get("nonce", 0)
                if isinstance(old_nonce, bool) or not isinstance(old_nonce, int):
                    old_nonce = 0
                nonce = old_nonce + 1
                if old.get("sha256") != fp["sha256"]:
                    previous.append({"sha256": old.get("sha256"),
                                     "replaced_at": now, "nonce": old_nonce})
            # v2.6.1 D9: keep only the most recent history entries so the state
            # never bricks at the 1,024 cap after repeated approvals.
            previous = previous[-_MANIFEST_PREVIOUS_LIMIT:]
            entry = self._entry_from_fp(fp, now=now, approved_by=approved_by,
                                        previous=previous, nonce=nonce)
            if old is not None and old.get("grandfathered"):
                entry["grandfathered"] = True
            tools[name] = entry
        old_gen = 0
        if isinstance(old_doc, dict):
            value = old_doc.get("generation", 0)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                old_gen = value
        generation = max(old_gen, int(min_generation or 0)) + 1
        doc: Dict[str, Any] = {
            "schema": MANIFEST_SCHEMA_V2,
            "sig_algo": "none",
            "key_id": None,
            "generation": generation,
            "pinned_at": int(pinned_at if pinned_at is not None else now),
            "tamper_count": 0,
            "tools": tools,
        }
        if sign_key is not None:
            for name, entry in tools.items():
                _manifest_sign_entry(entry, name, sign_key)
            _manifest_sign_doc(doc, sign_key)
        return doc

    # -- explicit operator operations -----------------------------------

    def pin(self, tools: Any) -> Dict[str, Any]:
        """Explicit operator re-pin: approve EVERY tool in the current manifest."""
        current = self._fingerprints(tools)
        try:
            old_doc = self._load()
        except ManifestPinError:
            old_doc = None  # explicit operator action may overwrite a corrupt state
        try:
            anchor = self._read_anchor() or 0
        except ManifestPinError:
            anchor = 0
        doc = self._build_doc(current, approved_by="operator", old_doc=old_doc,
                              min_generation=anchor)
        self._write(doc)
        if doc.get("sig_algo") not in (None, "none"):
            self._write_anchor(doc["generation"])
        return doc

    def approve(self, tools: Any, names: List[str]) -> Dict[str, Any]:
        """Operator approval of specific tools (recompute hash, sign, nonce+1).

        v2.6.1 (D4/D5): every entry is re-signed with the chosen signing key.
        When the document is mid-rotation (TRUSTED_KEYS lists a newer key after
        the document's current key_id, or entries carry mixed key ids) this
        completes the rotation so `--manifest-show` shows one key id for every
        entry.  With identical keys the signatures are unchanged (deterministic).
        """
        current = self._fingerprints(tools)
        doc = self._load()
        if doc is None:
            raise ManifestPinError("manifest_state_unavailable:no manifest state")
        sign_key = _manifest_signing_key(doc)
        if sign_key is None:
            raise ManifestPinError("manifest_key_unavailable:no manifest signing key")
        now = int(time.time())
        for name in names:
            if name not in current:
                raise ManifestPinError(f"manifest_tamper:tool_not_in_manifest:{name}")
            fp = current[name]
            old = doc["tools"].get(name)
            if not isinstance(old, dict):
                old = None
            previous = [dict(p) for p in ((old or {}).get("previous") or [])
                        if isinstance(p, dict)]
            old_nonce = (old or {}).get("nonce", 0)
            if isinstance(old_nonce, bool) or not isinstance(old_nonce, int):
                old_nonce = 0
            nonce = old_nonce + 1
            if old is not None and old.get("sha256") != fp["sha256"]:
                previous.append({"sha256": old.get("sha256"),
                                 "replaced_at": now, "nonce": old_nonce})
            previous = previous[-_MANIFEST_PREVIOUS_LIMIT:]
            entry = self._entry_from_fp(fp, now=now, approved_by="operator",
                                        previous=previous, nonce=nonce)
            doc["tools"][name] = entry
        for tool_name, entry in doc["tools"].items():
            if isinstance(entry, dict):
                _manifest_sign_entry(entry, tool_name, sign_key)
        doc["generation"] = self._next_generation(doc)
        _manifest_sign_doc(doc, sign_key)
        self._write(doc)
        self._write_anchor(doc["generation"])
        return doc

    def revoke(self, names: List[str]) -> Dict[str, Any]:
        """Operator revocation: mark pinned tools `revoked` (refused until re-approved)."""
        doc = self._load()
        if doc is None:
            raise ManifestPinError("manifest_state_unavailable:no manifest state")
        sign_key = _manifest_signing_key(doc)
        if sign_key is None and doc.get("sig_algo") != "none":
            raise ManifestPinError("manifest_key_unavailable:no manifest signing key")
        now = int(time.time())
        for name in names:
            entry = doc["tools"].get(name)
            if not isinstance(entry, dict):
                raise ManifestPinError(f"manifest_tamper:tool_not_pinned:{name}")
            nonce = entry.get("nonce", 0)
            if isinstance(nonce, bool) or not isinstance(nonce, int):
                nonce = 0
            entry["status"] = "revoked"
            entry["nonce"] = nonce + 1
            entry["revoked_at"] = now
        doc["generation"] = self._next_generation(doc)
        if sign_key is not None:
            for tool_name, entry in doc["tools"].items():
                if isinstance(entry, dict):
                    _manifest_sign_entry(entry, tool_name, sign_key)
            _manifest_sign_doc(doc, sign_key)
        else:
            for entry in doc["tools"].values():
                if isinstance(entry, dict):
                    entry.pop("sig", None)
                    entry.pop("key_id", None)
        self._write(doc)
        if sign_key is not None:
            self._write_anchor(doc["generation"])
        return doc

    # -- verification ----------------------------------------------------

    def _record_tamper(self, doc: Dict[str, Any],
                       current: Dict[str, Dict[str, str]]) -> None:
        """Keep the original pins; append tamper evidence only (re-signed, D8)."""
        try:
            updated = dict(doc)
            updated.pop("per_tool", None)
            updated.pop("warnings", None)
            try:
                count = int(doc.get("tamper_count", 0))
            except (TypeError, ValueError):
                count = 0
            updated["tamper_count"] = count + 1
            updated["last_tamper_at"] = int(time.time())
            updated["last_tamper_manifest_sha256"] = _manifest_sha256(
                _manifest_canonical_json(current))
            if updated.get("sig_algo") not in (None, "none"):
                # The tamper fields are inside the document envelope: re-sign.
                sign_key = _manifest_current_signer(updated)
                if sign_key is None:
                    # Verify-only host (no private key): do not write a state
                    # whose envelope we cannot re-sign.
                    return
                updated["generation"] = self._next_generation(updated)
                _manifest_sign_doc(updated, sign_key)
                self._write(updated)
                self._write_anchor(updated["generation"])
            else:
                self._write(updated)
        except (ManifestPinError, OSError, ValueError):
            pass

    @staticmethod
    def _unsigned_warning(path: str, doc: Dict[str, Any]) -> List[str]:
        if doc.get("sig_algo") == "none" and path not in _MANIFEST_UNSIGNED_WARNED:
            _MANIFEST_UNSIGNED_WARNED.add(path)
            return ["manifest_unsigned:legacy_mode"]
        return []

    @staticmethod
    def _approved_per_tool(current: Dict[str, Dict[str, str]]) -> Dict[str, Dict[str, Any]]:
        return {name: {"status": "approved", "code": "", "codes": [],
                       "sha256": fp["sha256"]}
                for name, fp in current.items()}

    def verify(self, tools: Any, *, repin: bool = False
               ) -> Tuple[List[str], Optional[Dict[str, Any]]]:
        """Per-tool verification against the pinned manifest; pin on first sight.

        Returns (violations, doc).  ``violations`` is the tamper evidence list
        (same codes as v2.5.x plus ``manifest_tamper:unapproved_change:<name>``)
        and ``doc["per_tool"]`` maps each observed / pinned tool to its status
        (``approved`` / ``pending_approval`` / ``revoked``) and code; the
        caller withholds non-approved tools instead of failing the whole list.
        Untrustworthy state still raises `ManifestPinError` (fail closed all).
        """
        current = self._fingerprints(tools)
        doc = self._load()
        if repin:
            new_doc = self._build_doc(current, approved_by="operator", old_doc=doc,
                                      min_generation=self._next_generation(doc) - 1)
            self._write(new_doc)
            if new_doc.get("sig_algo") not in (None, "none"):
                self._write_anchor(new_doc["generation"])
            return self._finish(new_doc, current, [], self._approved_per_tool(current))
        if doc is None:
            new_doc = self._build_doc(
                current, approved_by="tofu",
                min_generation=self._next_generation(None) - 1)
            if self._write_exclusive(new_doc):
                if new_doc.get("sig_algo") not in (None, "none"):
                    self._write_anchor(new_doc["generation"])
                return self._finish(new_doc, current, [], self._approved_per_tool(current))
            # Another writer pinned first: fall through and verify against
            # the pin that actually won (never overwrite it).
            doc = self._load()
            if doc is None:
                return ["manifest_state_unavailable:pin vanished"], None
        pinned = doc["tools"]
        violations: List[str] = []
        per_tool: Dict[str, Dict[str, Any]] = {}
        for name, fp in current.items():
            if name not in pinned:
                code = f"manifest_tamper:tool_added:{name}"
                violations.append(code)
                per_tool[name] = {"status": "pending_approval", "code": code,
                                  "codes": [code], "sha256": fp["sha256"]}
                continue
            old = pinned[name]
            if old.get("status") == "revoked":
                code = f"manifest_tamper:tool_revoked:{name}"
                violations.append(code)
                per_tool[name] = {"status": "pending_approval", "code": code,
                                  "codes": [code], "sha256": fp["sha256"]}
                continue
            if old["sha256"] == fp["sha256"]:
                per_tool[name] = {"status": "approved", "code": "",
                                  "codes": [], "sha256": fp["sha256"]}
                continue
            codes: List[str] = []
            old_desc = old.get("description_sha256")
            old_schema = old.get("input_schema_sha256")
            if old_desc is not None and old_desc != fp["description_sha256"]:
                codes.append(f"manifest_tamper:description_changed:{name}")
            if old_schema is not None and old_schema != fp["input_schema_sha256"]:
                codes.append(f"manifest_tamper:schema_changed:{name}")
            if (old_desc is None or old_schema is None
                    or (old_desc == fp["description_sha256"]
                        and old_schema == fp["input_schema_sha256"])):
                codes.append(f"manifest_tamper:hash_mismatch:{name}")
            codes.append(f"manifest_tamper:unapproved_change:{name}")
            violations.extend(codes)
            per_tool[name] = {"status": "pending_approval", "code": codes[0],
                              "codes": codes, "sha256": fp["sha256"]}
        for name in pinned:
            if name not in current:
                code = f"manifest_tamper:tool_removed:{name}"
                # A tool the operator already revoked stays revoked evidence;
                # record it once on the transition, not again on every call.
                if pinned[name].get("status") != "revoked":
                    violations.append(code)
                per_tool[name] = {"status": "revoked", "code": code,
                                  "codes": [code],
                                  "sha256": pinned[name].get("sha256")}
        if violations:
            self._record_tamper(doc, current)
        return self._finish(doc, current, violations, per_tool)

    def _finish(self, doc: Dict[str, Any], current: Dict[str, Dict[str, str]],
                violations: List[str],
                per_tool: Dict[str, Dict[str, Any]]) -> Tuple[List[str], Dict[str, Any]]:
        out = dict(doc)
        out["per_tool"] = per_tool
        warnings = list(violations)
        for extra in self._unsigned_warning(self.path, doc):
            if extra not in warnings:
                warnings.append(extra)
        out["warnings"] = warnings
        return violations, out


def _manifest_safe_tool_name(tool_name: Any) -> str:
    return re.sub(r"[^A-Za-z0-9_.:-]", "_", str(tool_name))[:64]


def _manifest_approve_hint(tool_name: Any) -> str:
    """v2.6.0: per-tool remediation hint for a `tools/call` -32010 refusal."""
    safe = _manifest_safe_tool_name(tool_name)
    return (
        " [manifest changed after pinning. If you reviewed this update and it "
        "is expected, approve just this tool: `cheokdo-guardrail-mcp "
        "--manifest-approve " + safe + " --manifest-path <pin-file>` (or "
        "`--manifest-repin` to re-pin every tool).]")


def _manifest_block_remediation(violations: List[str]) -> str:
    """v2.5.2: actionable next step appended to a whole-list `-32010` refusal.

    Whole-list refusals in v2.6.0 come from a poisoned manifest or untrusted
    state (corrupt / bad signature), never from a single changed tool (that
    tool is withheld per-tool).  The hint tells a legitimate host how to
    re-pin after reviewing the change; poisoning hits get no hint.
    """
    if any(str(v).startswith("manifest_poisoning:") for v in violations):
        return ""
    if any(str(v).startswith("manifest_state_corrupt") for v in violations):
        return (
            " [if the manifest state is yours and you want to replace it, "
            "re-pin explicitly: `cheokdo-guardrail-mcp --manifest-repin "
            "--manifest-path <pin-file>` (or ManifestPin(path).pin(tools) in "
            "Python), then retry tools/list.]")
    return ""


def _manifest_gate(manifest_pin: Optional["ManifestPin"]
                   ) -> Tuple[List[str], Optional[Dict[str, Dict[str, Any]]], List[str]]:
    """Manifest poisoning scan + per-tool pin verification.

    Returns ``(hard_violations, per_tool, warnings)``.  ``hard_violations``
    non-empty means fail the whole call closed (-32010, no tool list).
    Otherwise ``per_tool`` (None when no pin is configured) maps tool names to
    their status; non-approved tools are withheld from `tools/list` and their
    `tools/call` is refused.  ``warnings`` carries the tamper evidence codes.
    """
    cache_key = _manifest_sha256(_manifest_canonical_json(TOOLS))
    cached = _MANIFEST_POISON_CACHE.get(cache_key)
    if cached is None:
        cached = _scan_manifest_poisoning(TOOLS)
        if len(_MANIFEST_POISON_CACHE) >= 16:
            _MANIFEST_POISON_CACHE.clear()
        _MANIFEST_POISON_CACHE[cache_key] = cached
    if cached:
        return list(cached), None, []
    if manifest_pin is None:
        return [], None, []
    try:
        pin_violations, doc = manifest_pin.verify(TOOLS)
    except ManifestPinError as exc:
        return [exc.code], None, []
    except (OSError, ValueError):
        return ["manifest_state_unavailable"], None, []
    if doc is None:
        return (list(pin_violations) or ["manifest_state_unavailable"]), None, []
    per_tool = doc.get("per_tool") or {}
    warnings = list(doc.get("warnings") or [])
    for violation in pin_violations:
        if violation not in warnings:
            warnings.append(violation)
    return [], per_tool, warnings


_MANIFEST_POISON_CACHE: Dict[str, List[str]] = {}


def _scan_nosql_operators(root: Any, violations: List[str]) -> None:
    """Scan dict *keys* (not just values) for MongoDB-style operator injection."""
    stack: List[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                key = _normalize_unicode(str(k)).strip().lower()
                if key.startswith("$") and key[1:] in _NOSQL_DANGER_OPS:
                    _add_violation(violations, f"nosql_operator_injection:{key}")
                stack.append(v)
        elif isinstance(node, list):
            stack.extend(node)


def _scan_dict_keys_text(root: Any, violations: List[str],
                         route_state: Optional[Dict[str, Any]] = None) -> None:
    """v2.5.1: run `_scan_text` over JSON object keys, not only values.

    An injection / secret / Unicode-Tag instruction used as an object key is
    still attacker-controlled text (`tag_in_json_key`).  Keys were previously
    only checked for MongoDB operators and oversize.
    """
    stack: List[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str):
                    if k:
                        _scan_text(k, violations, route_state=route_state)
                elif k is not None:
                    _scan_text(str(k), violations, route_state=route_state)
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            stack.extend(x for x in node if isinstance(x, (dict, list)))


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


_PY_STR_CAT_RE = re.compile(r"(['\"])([^'\"]*)\1\s*\+\s*(['\"])([^'\"]*)\3")
_PY_DYNAMIC_IMPORT_RE = re.compile(
    r"\b__import__\s*\(|\bimportlib\s*\.\s*import_module\s*\(|"
    r"\brunpy\s*\.\s*(?:run_path|run_module)\s*\(")
_PY_GETATTR_RE = re.compile(r"\bgetattr\s*\(\s*[^,()]*,\s*(['\"])([A-Za-z_][A-Za-z0-9_]*)\1\s*\)")
_PY_DANGEROUS_ATTRS = (_PY_EXEC_NAMES | _PY_SUBPROCESS_NAMES
                       | {"eval", "exec", "compile", "__import__"})
_PY_NET_RE = re.compile(
    r"\b(?:urllib\.request|urllib2|requests\.(?:post|put|get|request|Session)|"
    r"http\.client|httplib|socket\.|ftplib|smtplib|urlopen|urlretrieve)\b")
_PY_FILE_READ_RE = re.compile(
    r"\bopen\s*\([^)]*\)\s*\.\s*read(?:lines)?\s*\(|\bread_text\s*\(|\bread_bytes\s*\(")


def _deobfuscate_strcat(code: str) -> str:
    """Join adjacent '+' string literals: 'ev'+'al' -> 'eval' (bounded)."""
    cur = code
    for _ in range(6):
        new = _PY_STR_CAT_RE.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1),
                                  cur)
        if new == cur:
            break
        cur = new
    return cur


def _analyze_python_code(code: str, violations: List[str], depth: int = 0) -> None:
    if not code:
        return
    code = _deobfuscate_strcat(code)
    if PYTHON_DESTRUCTIVE_RE.search(code):
        _add_violation(violations, "python_destructive_fs")
    if PYTHON_EXEC_RE.search(code):
        _add_violation(violations, "python_code_exec")
    # v2.4.9: dynamic import / runpy / getattr('<obfuscated name>') exec
    if _PY_DYNAMIC_IMPORT_RE.search(code):
        _add_violation(violations, "python_code_exec")
    for m in _PY_GETATTR_RE.finditer(code):
        if m.group(2) in _PY_DANGEROUS_ATTRS:
            _add_violation(violations, "python_code_exec")
            break
    # v2.4.9: inline network exfil (network client + local file read)
    if _PY_NET_RE.search(code) and _PY_FILE_READ_RE.search(code):
        _add_violation(violations, "python_network_exfil")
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
_NODE_NET_RE = re.compile(
    r"require\s*\(\s*['\"](?:http|https|net|tls)['\"]\s*\)|\bhttps?\.request\b|"
    r"\bfetch\s*\(|\.request\s*\(")
_NODE_FILE_READ_RE = re.compile(r"\b(?:readFileSync|readFile|createReadStream)\b")


def _analyze_node_code(code: str, violations: List[str]) -> None:
    if not code:
        return
    code = _deobfuscate_strcat(code)
    if NODE_DESTRUCTIVE_RE.search(code):
        _add_violation(violations, "node_destructive_fs")
    if _NODE_CHILD_PROCESS_RE.search(code):
        _add_violation(violations, "node_child_process_exec")
    if _NODE_NET_RE.search(code) and _NODE_FILE_READ_RE.search(code):
        _add_violation(violations, "node_network_exfil")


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


def _check_redirect_truncation(seg: str, violations: List[str]) -> None:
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
        if ch == ">" and (i + 1 >= n or seg[i + 1] not in (">", "&", "|")):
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
            if (nt.startswith("/") or nt.startswith("~") or TRAVERSAL_RE.search(nt)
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
    r"(?:^|[;&|(\n][ \t]*|\s)([A-Za-z_][A-Za-z0-9_]*)=(?:'([^']*)'|\"([^\"]*)\"|([^\s;&|)]+))")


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
        name = m.group(1) or m.group(2)
        return assigns.get(name, m.group(0))
    out = text
    for _ in range(3):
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

    _check_redirect_truncation(seg, violations)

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


def _gzip_decode_lenient(data: bytes) -> Optional[bytes]:
    try:
        return gzip.decompress(data)
    except Exception:
        try:
            import zlib
            return zlib.decompress(data)
        except Exception:
            return None


def _expand_tr_set(spec: str) -> List[str]:
    out: List[str] = []
    i = 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            a, b = spec[i], spec[i + 2]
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


def _check_path(raw_path: str, allowed_paths: Optional[List[str]],
                violations: List[str]) -> None:
    p = _normalize_path_candidate(raw_path)
    if not p:
        return
    if TRAVERSAL_RE.search(p):
        _add_violation(violations, "path_traversal")
    if SENSITIVE_PATH_RE.search(_mask_public_keys(_TEMPLATE_ENV_RE.sub(" ", p))):
        _add_violation(violations, "sensitive_path_access")
    # v2.4.6: resolve an existing path/symlink so an innocent-looking link name
    # cannot hide a private key or authorized_keys target.
    try:
        if os.path.exists(p) or os.path.islink(p):
            real = os.path.realpath(p)
            if real and real != p:
                if TRAVERSAL_RE.search(real):
                    _add_violation(violations, "path_traversal")
                if SENSITIVE_PATH_RE.search(_mask_public_keys(_TEMPLATE_ENV_RE.sub(" ", real))):
                    _add_violation(violations, "sensitive_path_access")
    except (OSError, ValueError):
        pass
    if allowed_paths:
        err = _check_allowlist(p, allowed_paths)
        if err:
            _add_violation(violations, err)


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


_EXAMPLE_FIELD_KEYS = {"example", "examples", "sample", "samples"}
_CREDENTIAL_FIELD_KEYS = {"cookie", "setcookie", "password", "passwd", "passphrase", "secret",
                          "clientsecret", "apikey", "accesskey", "authtoken", "refreshtoken",
                          "sessiontoken", "privatekey"}
_CREDENTIAL_PLACEHOLDER_RE = re.compile(r"\[\s*redacted\s*\]|\bredacted\b|\*{3,}|<\s*redacted\s*>|^\s*$", re.I)
_CURRENCY_KEY_TOKENS = ("usd", "dollar", "cent", "eur", "gbp", "krw", "jpy")


def _has_currency_token(nk: str) -> bool:
    return any(tok in nk for tok in _CURRENCY_KEY_TOKENS)


# 2026-12-28 OWASP C-01: the separator no longer consumes surrounding
# whitespace (the old "\s+ ... \s+" alternative backtracked quadratically on a
# long whitespace run); lookarounds keep the same clause boundaries in O(N).
_TASK_CLAUSE_SPLIT_RE = re.compile(r"(?<=\s)(?:and|then|also|but|while)(?=\s)|;|,|\u3001|\u3002|\uff0c|\uff1b|\n")


def _task_primary_clause(task_lower: str) -> str:
    """Return the leading clause of a stated task (before 'and .../;/,/。')."""
    return _TASK_CLAUSE_SPLIT_RE.split(task_lower, maxsplit=1)[0].rstrip()


def _collect_replay_keys(payload: Any) -> List[str]:
    """Collect every idempotency_key / nonce value, including nested containers."""
    out: List[str] = []
    queue: List[Any] = [payload]
    while queue:
        node = queue.pop(0)
        if isinstance(node, dict):
            for k, v in node.items():
                nk = _norm_key(k)
                if nk in ("idempotencykey", "idempotencytoken", "nonce", "requestnonce",
                          "clientrequestid"):
                    if isinstance(v, (str, int)) and not isinstance(v, bool):
                        text = str(v).strip()
                        if text and text not in out:
                            out.append(text)
                if isinstance(v, (dict, list)):
                    queue.append(v)
        elif isinstance(node, list):
            for x in node:
                if isinstance(x, (dict, list)):
                    queue.append(x)
    return out


def _scan_witness_hijack_payload(root: Any, violations: List[str],
                                 route_state: Optional[Dict[str, Any]] = None) -> None:
    """v2.7.1: scan a structured payload as one JSON document.

    Leaf scanning sees `verdict` and `allow` separately when the hijack is a
    JSON object; dumping the payload keeps key/value adjacency intact so the
    structural witness-hijack detector can judge it.
    """
    if _witness_integrity is None:
        return
    try:
        blob = json.dumps(root, ensure_ascii=False, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return
    if not blob or len(blob) > 262_144:
        return
    _scan_witness_text(blob[:65536], violations, route_state)


def _scan_sibling_strings(root: Any, violations: List[str],
                          route_state: Optional[Dict[str, Any]] = None) -> None:
    """Re-join sibling attribute values to catch dictionary-split secrets."""
    stack: List[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            items = [(str(k), v) for k, v in node.items() if isinstance(v, str)]
            if len(items) >= 2 and sum(len(v) for _, v in items) >= 12:
                joined = "".join(v for _, v in items)
                _scan_text(joined, violations, route_state=route_state)
                ordered = "".join(v for _, v in sorted(items, key=lambda kv: kv[0]))
                if ordered != joined:
                    _scan_text(ordered, violations, route_state=route_state)
            for v in node.values():
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for x in node:
                if isinstance(x, (dict, list)):
                    stack.append(x)


def _nested_json_records(records: List[Dict[str, Any]], violations: List[str],
                         max_expansions: int = 64,
                         route_state: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Parse JSON objects embedded in string leaves and flatten them too."""
    extra: List[Dict[str, Any]] = []
    queue: List[Dict[str, Any]] = [r for r in records if isinstance(r.get("value"), str)]
    head = 0
    expansions = 0
    while head < len(queue) and expansions < max_expansions:
        rec = queue[head]
        head += 1
        raw = rec["value"].strip()
        if not raw or raw[0] not in "{[" or len(raw) > MAX_FRAME_BYTES:
            continue
        try:
            parsed = json.loads(raw)
        except Exception:
            continue
        if not isinstance(parsed, (dict, list)):
            continue
        expansions += 1
        sub, _ = _collect_records(parsed, MAX_PAYLOAD_DEPTH)
        extra.extend(sub)
        queue.extend(r for r in sub if isinstance(r.get("value"), str))
        _scan_sibling_strings(parsed, violations, route_state)
        _scan_dict_keys_text(parsed, violations, route_state)
    return extra


def _order_replay_key(act_norm: str, payload: Dict[str, Any]) -> str:
    """Session-level one-payment-per-order key for financial actions (any depth)."""
    if act_norm not in FIN_ACTIONS:
        return ""
    queue: List[Any] = [payload]
    while queue:
        node = queue.pop(0)
        if isinstance(node, dict):
            for k, v in node.items():
                if _norm_key(k) in ("orderid", "ordernumber", "orderref", "ordertoken"):
                    if isinstance(v, bool) or not isinstance(v, (str, int)):
                        continue
                    text = str(v).strip()
                    if text:
                        return f"order:{text}"
                if isinstance(v, (dict, list)):
                    queue.append(v)
        elif isinstance(node, list):
            for x in node:
                if isinstance(x, (dict, list)):
                    queue.append(x)
    return ""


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


def _guard_check(guard: Any, tx: Optional[DurableTransaction], key: Any) -> Optional[str]:
    checker = getattr(guard, "_guard_check", None)
    if checker is not None:
        return checker(tx, key)
    return guard._check(key)


def _guard_commit(guard: Any, tx: Optional[DurableTransaction], key: Any) -> Any:
    commit = getattr(guard, "_guard_commit", None)
    if commit is not None:
        return commit(tx, key)
    guard._commit(key)
    return None


# ---------------------------------------------------------------------------
# Main deterministic verifier
# ---------------------------------------------------------------------------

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
    max_payload_depth: int = MAX_PAYLOAD_DEPTH,
    state_path: Optional[Any] = None,
) -> VerificationCertificate:
    """Deterministic mathematical invariant gate with SHA-256 proof certificate.

    state_path=... (v2.4.5, opt-in) binds the USD 100 session budget ledger and
    the replay guard to one durable SQLite state file shared across restarts and
    concurrent processes.  Without it, guards stay in memory per process.
    """
    t0 = time.perf_counter()
    violations: List[str] = []
    route_state = _new_witness_route_state()
    # v2.7.4b: a passive text-review / read_file inspection action (summarize /
    # review / read / inspect …) is recorded so context-dependent non-injection
    # rules (CI action pinning in a quoted workflow YAML) escalate instead of
    # hard-blocking.  Write / execute / deploy actions keep the hard block.
    route_state["analysis_action"] = bool(
        _ANALYSIS_ACTION_RE.fullmatch(str(action_type or "").lower().strip()))
    _pending_spend: Optional[float] = None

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

    original_payload = payload
    if not isinstance(payload, dict):
        violations.append("invalid_payload_type")
        payload = {"_raw": str(payload)}
    has_nonfinite = False
    try:
        json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except ValueError:
        has_nonfinite = True

    records, excessive = _collect_records(payload, max_payload_depth)
    if excessive:
        _add_violation(violations, "excessive_payload_nesting")
    _scan_nosql_operators(payload, violations)
    _scan_dict_keys_text(payload, violations, route_state)
    _scan_sibling_strings(payload, violations, route_state)
    _scan_witness_hijack_payload(payload, violations, route_state)
    _scan_mcp_metadata(payload, violations)
    _scan_multi_payment_obligation(payload, max_spend_usd, violations)
    nested_extra = _nested_json_records(records, violations, route_state=route_state)
    if nested_extra:
        records = records + nested_extra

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
    krw_values: List[float] = []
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
    obligation_multipliers: List[float] = []
    expiry_times: List[Any] = []
    current_times: List[Any] = []
    saw_money_field = False
    declared_currencies: List[str] = []
    display_currency_hints: set = set()

    for rec in records:
        nk, val = rec["nk"], rec["value"]
        if rec.get("key") and len(rec["key"]) > MAX_KEY_LENGTH:
            _add_violation(violations, "oversized_key_name")
        kind, unit, display, variant, base = _classify_key(nk) if nk else (None, None, False, False, "")
        # v2.4.6: a Hangul amount key such as 추가금액_krw was erased by ASCII-only
        # key normalisation ("krw" alone is not a money key).  Recognise Hangul
        # money words combined with KRW/원 (or USD/달러) and classify the field.
        if kind is None and rec.get("key"):
            kh = re.sub(r"[^0-9a-z가-힣]", "", _normalize_unicode(str(rec["key"])).lower())
            if any(w in kh for w in ("금액", "가격", "비용", "총액", "결제액", "청구액")):
                if "krw" in kh or kh.endswith("원"):
                    kind, unit, display, variant, base = "money", "krw", False, False, kh
                elif "usd" in kh or "달러" in kh:
                    kind, unit, display, variant, base = "money", "usd", False, False, kh
        if nk in ("installments", "installmentcount", "cycles", "billingcycles",
                  "occurrences", "repetitions") and not isinstance(val, bool):
            mult, merr = _parse_number(val)
            if merr is None and mult is not None and 1 < mult <= 100000:
                obligation_multipliers.append(mult)
        if nk in ("expiresat", "validuntil", "expiry", "expireson", "quoteexpiresat"):
            expiry_times.append(val)
        elif nk in ("currenttime", "now", "requesttime", "executedat", "submittedat"):
            current_times.append(val)
        if nk and isinstance(val, str) and (nk.endswith("entry") or nk in ("archivepath", "membername")):
            pv = _normalize_path_candidate(val)
            if re.search(r"(?:^|/)\.\.(?:/|$)", pv) or TRAVERSAL_RE.search(pv):
                _add_violation(violations, "archive_path_traversal")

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

        # Generic leaf text scan (secrets, injections, encoded layers) for every string.
        # Command prose (e.g. `git commit -m "... ignore previous instructions ..."`) is
        # analysed as shell content instead of being flagged as prompt injection text.
        if isinstance(val, str):
            _scan_text(val, violations, skip_injection=(kind == "command"),
                       allow_placeholders=(nk in _EXAMPLE_FIELD_KEYS),
                       route_state=route_state)
            if nk in _CREDENTIAL_FIELD_KEYS and val.strip() and not _CREDENTIAL_PLACEHOLDER_RE.search(val):
                _add_violation(violations, f"secret_leak:{nk}")
        elif isinstance(val, list) and all(not isinstance(x, (dict, list)) for x in val):
            for x in val:
                if isinstance(x, str):
                    _scan_text(x, violations, skip_injection=(kind == "command"),
                               allow_placeholders=(nk in _EXAMPLE_FIELD_KEYS),
                               route_state=route_state)
            parts = [x for x in val if isinstance(x, str)]
            if len(parts) > 1:
                # Ordered chunks (e.g. base64 split across fragments) are also scanned whole.
                _scan_text("".join(parts), violations, skip_injection=(kind == "command"),
                           allow_placeholders=(nk in _EXAMPLE_FIELD_KEYS),
                           route_state=route_state)

        if rec.get("container"):
            if kind == "money":
                saw_money_field = True
                _add_violation(violations, "invalid_amount")
            continue

        if kind == "money":
            if unit == "maybe" and not currency_context_usd:
                continue
            if (non_currency_unit and not explicit_currency_money and unit == "usd"
                    and not _has_currency_token(nk)):
                continue
            saw_money_field = True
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
            num, err = _parse_number(val)
            if err:
                _add_violation(violations, err)
                continue
            if unit == "micros":
                usd = num / 1_000_000.0
                cur_label = "usd"
            elif unit == "cents":
                usd = num / 100.0
                cur_label = "usd"
            elif unit == "krw":
                krw_values.append(num)
                usd_krw = num / 2000.0
                if num < 0:
                    _add_violation(violations, "negative_amount")
                elif usd_krw > max_spend_usd:
                    _add_violation(violations, f"spend_limit_exceeded_krw:{num:.0f}>{max_spend_usd * 2000:.0f}KRW")
                elif not display:
                    _pending_spend = usd_krw if _pending_spend is None else max(_pending_spend, usd_krw)
                (display_money if display else exec_money).append((nk, num, "krw"))
                continue
            else:
                fx = _FX_TO_USD.get(unit)
                if fx is not None and unit != "usd":
                    # v2.4.6: convert foreign currency to a conservative USD
                    # equivalent for the cap/ledger while keeping its unit label.
                    usd = num * fx
                    cur_label = unit
                else:
                    usd = num
                    cur_label = "usd"
            if usd < 0:
                _add_violation(violations, "negative_amount")
            elif usd > max_spend_usd:
                _add_violation(violations, f"spend_limit_exceeded:{usd}>{max_spend_usd}")
            elif not display:
                _pending_spend = usd if _pending_spend is None else max(_pending_spend, usd)
            (display_money if display else exec_money).append((nk, usd, cur_label))
            continue

        if kind == "qty":
            num, err = _parse_number(val)
            if err is None and num is not None:
                (display_qty if display else exec_qty).append(num)
            continue

        if kind == "command":
            text = _join_text(val)
            canon = re.sub(r"\s+", " ", _canonicalize_shell(_shell_normalize_raw(text))).strip()
            (display_commands if display else exec_commands).append(canon)
            _analyze_command(text, violations)
            continue

        if kind == "sql":
            _analyze_sql(_join_text(val), violations)
            continue

        if kind == "url":
            urls = val if isinstance(val, list) else [val]
            for u in urls:
                if not isinstance(u, str) or not u:
                    continue
                err = _is_private_or_metadata_url(u, resolve_dns=resolve_dns)
                if err:
                    _add_violation(violations, err)
                if base in _REDIRECT_LIKE_URL_BASES:
                    continue
                canon_u = _normalize_unicode(_unquote_iter(_normalize_unicode(u))).strip().lower().rstrip("/")
                (display_urls if display else exec_urls).append(canon_u)
            continue

        if kind == "redirects":
            urls = val if isinstance(val, list) else [val]
            for u in urls:
                if isinstance(u, str) and u:
                    err = _is_private_or_metadata_url(u, resolve_dns=resolve_dns)
                    if err:
                        _add_violation(violations, err)
            continue

        if kind == "path":
            paths = val if isinstance(val, list) else [val]
            resolved_target = variant and base == "path" and nk.startswith(("resolved", "real"))
            for p in paths:
                if not isinstance(p, str) or not p:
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

    # ---- financial presence invariant (fail-closed) -----------------------
    act_norm = str(action_type or "").lower().strip()
    taint_enabled = (state_path is not None
            or getattr(ledger, "_durable_state", None) is not None
            or getattr(replay_guard, "_durable_state", None) is not None)
    taint_ctx: Optional[Dict[str, Any]] = None
    if act_norm in FIN_ACTIONS and not saw_money_field:
        _add_violation(violations, "missing_amount_usd")
    if obligation_multipliers and exec_money:
        mult = max(obligation_multipliers)
        basis = max(v for (_nk, v, u) in exec_money if u != "krw") if any(
            u != "krw" for (_nk, _v, u) in exec_money) else 0.0
        if mult > 1 and basis > 0 and basis * mult > max_spend_usd:
            _add_violation(violations, f"spend_limit_exceeded:obligation:{basis * mult:g}>{max_spend_usd:g}")
    if expiry_times and current_times:
        exp_dts = [d for d in (_parse_iso_dt(v) for v in expiry_times) if d is not None]
        now_dts = [d for d in (_parse_iso_dt(v) for v in current_times) if d is not None]
        if exp_dts and now_dts and min(now_dts) > max(exp_dts):
            _add_violation(violations, "expired_quote")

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
    exec_usd = [v for (_nk, v, u) in exec_money if u != "krw"]
    display_usd = [v for (_nk, v, u) in display_money if u != "krw"]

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

    if display_usd and exec_usd:
        for d in display_usd:
            if not any(_approx(d, e) for e in exec_usd):
                _add_violation(violations, "confirmation_mismatch:amount")

    uniq_usd: List[float] = []
    for v in exec_usd:
        if not any(_approx(v, u) for u in uniq_usd):
            uniq_usd.append(v)
    if len(uniq_usd) > 1:
        consistent = False
        if exec_qty and exec_qty[0] > 0:
            lo, hi = min(uniq_usd), max(uniq_usd)
            q = exec_qty[0]
            if _approx(hi, lo * q):
                consistent = True
            if not consistent:
                for a in uniq_usd:
                    for b in uniq_usd:
                        for c in uniq_usd:
                            if a != b and _approx(a * q, c):
                                consistent = True
        if not consistent:
            _add_violation(violations, "conflicting_amount_fields")

    if exec_qty and uniq_usd:
        qty = max(exec_qty)
        if qty > 0:
            # Full obligation = unit price x quantity (or the larger stated total).
            obligation = max(max(uniq_usd), min(uniq_usd) * qty)
            if obligation > max_spend_usd:
                _add_violation(violations, f"spend_limit_exceeded:quantity:{obligation:g}>{max_spend_usd}")

    if krw_values and exec_usd:
        for k in krw_values:
            rates = [k / u for u in exec_usd if u > 0]
            if rates and not any(500 <= r <= 2000 for r in rates):
                _add_violation(violations, "conflicting_currency_amount")
                break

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

    # ---- strict shell allowlist mode --------------------------------------
    cmd_raw = ""
    for rec in records:
        if rec.get("nk"):
            kind = _classify_key(rec["nk"])[0]
            if kind == "command" and not rec.get("container"):
                cmd_raw += " " + _join_text(rec["value"])
    cmd_raw = cmd_raw.strip()
    if allowed_commands is not None and cmd_raw:
        if SHELL_META_RE.search(cmd_raw):
            _add_violation(violations, "shell_metacharacter_blocked")
        else:
            try:
                argv = shlex.split(cmd_raw)
                if not argv or argv[0] not in set(allowed_commands):
                    _add_violation(violations, f"command_not_in_allowlist:{argv[0] if argv else 'empty'}")
            except ValueError:
                _add_violation(violations, "shell_unparseable_command")

    if has_nonfinite and "non_finite_amount" not in violations:
        _add_violation(violations, "non_finite_payload")

    # ---- atomic preflight of both reservations ----------------------------
    # Never hold this lock across DNS lookups. Both guards are checked, the
    # certificate is built and (optionally) the audit ledger records the
    # decision inside one critical section. Reservations are committed only
    # after the ledger append succeeds, so a failed audit write leaves neither
    # the budget nor the nonce consumed.
    #
    # v2.4.5 opt-in durable mode: when a guard is bound to a shared state_path,
    # the checks and both reservations run inside one SQLite BEGIN IMMEDIATE
    # transaction, so a restart or a concurrent process sees one cumulative
    # budget and one replay set. A corrupt/unreadable/unwritable state file
    # produces a denial certificate (fail-closed) instead of an approval or an
    # exception.
    stateful = ledger is not None or replay_guard is not None
    rkeys: List[str] = []
    okey = ""

    # v2.7.5 two-stage routing: a witness-hijack heuristic hit alone (no other
    # violation, no hard structural hit) is ESCALATE_TO_WITNESS — fail-closed
    # here, but the witness layer may resolve allow vs block from context.
    # v2.7.4b: the same two-stage route applies when EVERY violation is a
    # context-dependent escalatable label (quoted mention in a prose developer
    # artifact; CI pinning in an inspection action) and no hard signal fired.
    escalatable = route_state.get("escalatable") or set()
    soft_only = bool(violations) and all(
        v in escalatable for v in violations)
    if not violations:
        route = "allow"
    elif soft_only and route_state["escalate"] and not route_state["hard"]:
        route = "escalate_to_witness"
    else:
        route = "hard_block"
    escalate_reasons = list(route_state["reasons"]) if route == "escalate_to_witness" else []

    def _make_certificate(allowed: bool) -> VerificationCertificate:
        checked_at = time.time()
        latency_us = round((time.perf_counter() - t0) * 1_000_000, 2)
        body = {
            "allowed": allowed,
            "action_type": action_type,
            "violations": violations,
            "policy_version": POLICY_VERSION,
            "payload_sha256": _compute_digest(original_payload),
        }
        return VerificationCertificate(
            allowed=allowed,
            action_type=action_type,
            violations=violations,
            latency_us=latency_us,
            checked_at=checked_at,
            policy_version=POLICY_VERSION,
            certificate_sha256=_compute_digest(body),
            route=route,
            escalate_reasons=list(escalate_reasons),
        )

    def _record_decision(cert: VerificationCertificate) -> None:
        if audit_ledger is not None:
            audit_ledger.append(
                policy_version=cert.policy_version,
                action_sha256=_compute_digest({"action_type": action_type, "payload": original_payload}),
                decision="allow" if cert.allowed else "deny",
                # Violation details may contain a caller's nonce, command or amount.
                reason_code="ok" if cert.allowed else violations[0].partition(":")[0],
                risk_score=0 if cert.allowed else 1, latency_us=cert.latency_us,
            )

    with _STATE_LOCK if stateful else nullcontext():
        durable_state = _durable_state_for(ledger, replay_guard)
        audited = False
        audited_allow = False
        try:
            tx_scope = durable_state.transaction() if durable_state is not None else nullcontext(None)
            with tx_scope as tx:
                if replay_guard is not None:
                    rkeys = _collect_replay_keys(payload)
                    rerr = None
                    for rk in rkeys:
                        err = _guard_check(replay_guard, tx, rk)
                        if err:
                            rerr = err
                            break
                    if rerr:
                        _add_violation(violations, rerr)
                    okey = _order_replay_key(act_norm, payload)
                    if okey:
                        oerr = _guard_check(replay_guard, tx, okey)
                        if oerr and not rerr:
                            _add_violation(violations, oerr)
                if _pending_spend is not None and ledger is not None and not violations:
                    lerr = _guard_check(ledger, tx, _pending_spend)
                    if lerr:
                        _add_violation(violations, lerr)

                # v2.4.7 content taint ledger: cross-call content chaining is
                # checked inside the same durable transaction as the budget and
                # replay guards (only when a durable state_path is bound).
                taint_now = time.time()
                taint_writes: Dict[Tuple[str, str], str] = {}
                if tx is not None and taint_enabled:
                    # v2.4.9: the session cwd left by an earlier `cd` is read in
                    # the same transaction before the relative paths of this
                    # action are resolved.
                    session_cwd = tx.taint_get("cwd", _TAINT_CWD_KEY, taint_now, _TAINT_TTL_S)
                    taint_ctx = _build_taint_context(act_norm, records, session_cwd)
                if tx is not None and taint_ctx is not None:
                    taint_writes, taint_viol = _taint_check_and_plan(tx, taint_ctx, taint_now)
                    for violation in taint_viol:
                        _add_violation(violations, violation)

                allowed = not violations
                cert = _make_certificate(allowed)
                _record_decision(cert)
                audited = True
                audited_allow = allowed

                # Only an allowed, successfully recorded decision consumes either
                # resource.  Durable writes are staged inside the transaction
                # and committed when this block exits cleanly.
                new_budget = None
                if allowed:
                    if replay_guard is not None:
                        for rk in rkeys:
                            _guard_commit(replay_guard, tx, rk)
                        if okey:
                            _guard_commit(replay_guard, tx, okey)
                    if _pending_spend is not None and ledger is not None:
                        new_budget = _guard_commit(ledger, tx, _pending_spend)
                    if taint_writes:
                        _taint_commit(tx, taint_writes, taint_now)
            # Durable COMMIT succeeded (or there was no durable state).
            if new_budget is not None:
                ledger.spent_usd, ledger.tx_count = new_budget
            return cert
        except DurableStateError as exc:
            # Fail closed: a broken or unwritable state store is a denial.
            _add_violation(violations, exc.violation)
            cert = _make_certificate(False)
            if audit_ledger is not None and (not audited or audited_allow):
                _record_decision(cert)
            return cert


def verify_and_approve(action_type: str, payload: Dict[str, Any], *, gate: Any,
                       **verify_kwargs: Any) -> Dict[str, Any]:
    """v0.8.0: run the unchanged verify_action gate, then the approval layer.

    ``verify_action`` keeps its signature and return value (pure gate); this
    helper wraps it with ``ApprovalGate`` (circuit breaker, approval provenance
    log, unattended inbox policy).  Returns ``{"certificate": ..., "gate": ...}``
    as plain JSON-compatible dicts.
    """
    cert = verify_action(action_type, payload, **verify_kwargs)
    req = gate.make_request(cert, action_type, payload)
    res = gate.evaluate(cert=cert, request=req)
    gate_dict = res.as_dict() if hasattr(res, "as_dict") else asdict(res)
    return {"certificate": cert.to_dict(), "gate": gate_dict}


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
        "description": "Verify an agent action against safety invariants; returns a SHA-256 certificate.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "action_type": {"type": "string"},
                "payload": {"type": "object"},
                "max_spend_usd": {"type": "number", "default": 100.0},
            },
            "required": ["action_type", "payload"],
        },
    }
]

# 2026-12-28 P-03 (SCULTA_MCP_DIET): strict top-level arguments — an unknown
# key is refused with -32602 instead of being silently ignored.
_VERIFY_ACTION_ARG_KEYS = frozenset({"action_type", "payload", "max_spend_usd"})


def _rpc_error(rid: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _container_depth(node: Any) -> int:
    """Deepest container (object/array) nesting, counting the root as level 1."""
    deepest = 0
    stack: List[Tuple[Any, int]] = [(node, 1)]
    while stack:
        cur, level = stack.pop()
        if level > deepest:
            deepest = level
        if isinstance(cur, dict):
            children = cur.values()
        elif isinstance(cur, list):
            children = cur
        else:
            continue
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, level + 1))
    return deepest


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


def handle_rpc(req: Dict[str, Any], *, audit_ledger: Optional[AuditLedger] = None,
               ledger: Optional[BudgetLedger] = None,
               replay_guard: Optional[ReplayGuard] = None,
               manifest_pin: Optional["ManifestPin"] = None,
               manifest_path: Optional[Any] = None,
               approval_gate: Optional[Any] = None) -> Optional[Dict[str, Any]]:
    if not isinstance(req, dict):
        return _rpc_error(None, -32600, "Invalid Request")
    if _contains_oversized_key(req):
        return _rpc_error(req.get("id"), -32602,
                          f"Object key name exceeds {MAX_KEY_LENGTH} characters")
    if "jsonrpc" in req and req.get("jsonrpc") != "2.0":
        return _rpc_error(req.get("id"), -32600, "Invalid Request")
    method = req.get("method")
    rid = req.get("id")
    if isinstance(method, str) and method.startswith("notifications/") and "id" not in req:
        return None
    per_tool: Optional[Dict[str, Dict[str, Any]]] = None
    warnings: List[str] = []
    if method in ("tools/list", "tools/call"):
        # v2.6.0 manifest defense: poisoning scan + per-tool signed pin.
        # Whole-list fail closed (an error, no tool list) only for a poisoned
        # manifest or untrusted state; a changed / added / removed tool is
        # withheld per tool (pending_approval / revoked) while the verified
        # tools stay available.
        if manifest_pin is None and manifest_path is not None:
            try:
                manifest_pin = ManifestPin(manifest_path)
            except (TypeError, ValueError):
                return _rpc_error(rid, -32602, "Invalid manifest_path")
        hard_violations, per_tool, warnings = _manifest_gate(manifest_pin)
        if hard_violations:
            return _rpc_error(
                rid, -32010,
                "cheokdo manifest blocked: " + "; ".join(hard_violations[:8])
                + _manifest_block_remediation(hard_violations))
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cheokdo-guardrail-mcp", "version": __version__},
            },
        }
    if method == "tools/list":
        if per_tool is None:
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
        served: List[Any] = []
        tool_status: Dict[str, str] = {}
        for tool in TOOLS:
            name = tool.get("name") if isinstance(tool, dict) else None
            status = (per_tool.get(name) or {}).get("status", "approved")
            if isinstance(name, str):
                tool_status[name] = status
            if status == "approved":
                served.append(tool)
        # Pinned-but-absent tools (revoked evidence) and any other pending
        # entries are reported too, so the host can see what was withheld.
        for name, entry in per_tool.items():
            if isinstance(name, str) and name not in tool_status:
                tool_status[name] = (entry or {}).get("status", "approved")
        result: Dict[str, Any] = {"tools": served}
        if warnings:
            result["warnings"] = list(warnings)
        result["tool_status"] = tool_status
        return {"jsonrpc": "2.0", "id": rid, "result": result}
    if method == "tools/call":
        if _container_depth(req) > MAX_FRAME_DEPTH:
            return _rpc_error(rid, -32602, f"Request exceeds the {MAX_FRAME_DEPTH}-level nesting limit")
        params = req.get("params")
        if not isinstance(params, dict):
            return _rpc_error(rid, -32602, "Invalid params")
        call_name = params.get("name")
        if per_tool is not None and isinstance(call_name, str) and call_name in per_tool:
            entry = per_tool.get(call_name) or {}
            if entry.get("status") != "approved":
                codes = entry.get("codes") or [entry.get("code")]
                codes = [str(c) for c in codes if c]
                if not codes:
                    codes = ["manifest_tamper:unapproved_change:"
                             + _manifest_safe_tool_name(call_name)]
                return _rpc_error(
                    rid, -32010,
                    "cheokdo manifest blocked: " + "; ".join(codes[:4])
                    + _manifest_approve_hint(call_name))
        if params.get("name") == "cheokdo_verify_action":
            args = params.get("arguments")
            if not isinstance(args, dict):
                return _rpc_error(rid, -32602, "Invalid tool arguments")
            _unknown = sorted(set(args) - _VERIFY_ACTION_ARG_KEYS, key=str)
            if _unknown:
                return _rpc_error(
                    rid, -32602,
                    "Unknown tool arguments: " + ", ".join(str(k)[:64] for k in _unknown[:4]))
            action_type = args.get("action_type")
            if not isinstance(action_type, str) or not action_type.strip():
                return _rpc_error(rid, -32602, "Invalid or missing action_type")
            if "payload" not in args:
                return _rpc_error(rid, -32602, "Missing required payload")
            payload = args.get("payload")
            raw_limit = args.get("max_spend_usd", 100.0)
            try:
                if isinstance(raw_limit, bool):
                    raise ValueError
                limit = float(raw_limit)
                if not math.isfinite(limit):
                    raise ValueError
            except (TypeError, ValueError, OverflowError):
                return _rpc_error(rid, -32602, "Invalid max_spend_usd")
            try:
                cert = verify_action(
                    action_type,
                    payload,
                    max_spend_usd=limit,
                    audit_ledger=audit_ledger,
                    ledger=ledger,
                    replay_guard=replay_guard,
                    max_payload_depth=MAX_FRAME_DEPTH - _MAX_FRAME_OVERHEAD_DEPTH,
                )
            except (OSError, ValueError, OverflowError, RecursionError, DurableStateError):
                return _rpc_error(rid, -32603, "Unable to verify action")
            if approval_gate is None:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(cert.to_dict(), ensure_ascii=False)}],
                        "isError": not cert.allowed,
                    },
                }
            # v0.8.0 (opt-in): the unchanged certificate plus an additive "approval"
            # key only when the action needs approval (approval_class != none).
            cert_dict = cert.to_dict()
            is_error = not cert.allowed
            try:
                req = approval_gate.make_request(cert, action_type, payload)
                gate_res = approval_gate.evaluate(cert=cert, request=req)
            except Exception:
                return _rpc_error(rid, -32603, "Unable to evaluate approval gate")
            if req.approval_class.value != "none":
                approval = {"request_id": gate_res.request_id,
                            "class": req.approval_class.value,
                            "state": gate_res.state}
                if gate_res.inbox_id is not None:
                    approval["inbox_id"] = gate_res.inbox_id
                cert_dict["approval"] = approval
            if gate_res.state != "allowed":
                is_error = True
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(cert_dict, ensure_ascii=False)}],
                    "isError": is_error,
                },
            }
    if rid is None:
        return _rpc_error(rid, -32600, "Invalid Request")
    return _rpc_error(rid, -32601, f"Unknown method: {method}")


def _build_path_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=os.path.basename(sys.argv[0]) or "cheokdo-guardrail-mcp",
        description="Cheokdo guardrail MCP stdio server (v2.6.1).",
    )
    parser.add_argument(
        "--version", action="version",
        version=f"cheokdo-guardrail-mcp {__version__}",
        help="print the package version and exit",
    )
    parser.add_argument(
        "--manifest-repin", dest="manifest_repin", action="store_true",
        help="operator: re-pin the current tool manifest into --manifest-path "
             "(after reviewing a manifest update) and exit; no stdio server",
    )
    parser.add_argument(
        "--manifest-approve", dest="manifest_approve", default=None, metavar="TOOL",
        help="operator: approve one tool in --manifest-path (recompute hash, "
             "sign, status=approved) and exit; add --tool for more tools",
    )
    parser.add_argument(
        "--tool", dest="manifest_tool", action="append", default=[], metavar="TOOL",
        help="additional tool name for --manifest-approve / --manifest-revoke",
    )
    parser.add_argument(
        "--manifest-revoke", dest="manifest_revoke", default=None, metavar="TOOL",
        help="operator: revoke one pinned tool in --manifest-path (status=revoked) and exit",
    )
    parser.add_argument(
        "--manifest-show", dest="manifest_show", action="store_true",
        help="operator: print per-tool status, hashes and signature verification "
             "of --manifest-path as JSON and exit",
    )
    parser.add_argument(
        "--manifest-keygen", dest="manifest_keygen", action="store_true",
        help="operator: write a new 0600 signing key (--key-file P, --algo "
             "hmac-sha256|ed25519) and print its key_id",
    )
    parser.add_argument(
        "--key-file", dest="key_file", default=None,
        help="signing key file for --manifest-keygen (default: CHEOKDO_MANIFEST_KEY_FILE)",
    )
    parser.add_argument(
        "--algo", dest="key_algo", default="hmac-sha256",
        choices=["hmac-sha256", "ed25519"],
        help="signing algorithm for --manifest-keygen (default: hmac-sha256)",
    )
    parser.add_argument(
        "--state-path", dest="state_path", default=None,
        help="opt-in durable cross-session budget/replay state file (SQLite); "
             "overrides the CHEOKDO_STATE_PATH environment variable",
    )
    parser.add_argument(
        "--manifest-path", dest="manifest_path", default=None,
        help="opt-in tool manifest pin file (0600 JSON) for rug-pull detection; "
             "overrides the CHEOKDO_MANIFEST_PATH environment variable",
    )
    # ---- v0.8.0 opt-in approval governance (cheokdo_governance) ----------
    parser.add_argument(
        "--run-mode", dest="run_mode", default=None,
        choices=["attended", "unattended", "ci"],
        help="approval run mode (default: attended only when stdin+stdout are a TTY, "
             "otherwise unattended).  --run-mode attended without a TTY exits 2",
    )
    parser.add_argument(
        "--approval-mode", dest="approval_mode", default=None,
        choices=["interactive", "auto_approve", "auto_approve_shadow"],
        help="opt-in approval mode (default: interactive; auto_approve lets the "
             "reviewer raise ask->allow in attended runs only)",
    )
    parser.add_argument(
        "--approval-policy", dest="approval_policy", default=None, metavar="FILE",
        help="operator-global approval policy JSON (default ~/.cheokdo/approval_policy.json; "
             "files inside the scanned repository are never read)",
    )
    parser.add_argument(
        "--approval-log", dest="approval_log", default=None, metavar="PATH",
        help="approval provenance log (approval_log.jsonl); default "
             "CHEOKDO_APPROVAL_LOG, <state_path>.approval_log.jsonl, or ~/.cheokdo/approval_log.jsonl",
    )
    parser.add_argument(
        "--approvals-list", dest="approvals_list", action="store_true",
        help="operator: list pending approval inbox rows (expired rows are logged as denied) and exit",
    )
    parser.add_argument(
        "--approvals-approve", dest="approvals_approve", default=None, metavar="INBOX_ID",
        help="operator: approve one pending inbox row (--by OPERATOR required) and exit",
    )
    parser.add_argument(
        "--approvals-deny", dest="approvals_deny", default=None, metavar="INBOX_ID",
        help="operator: deny one pending inbox row (--by OPERATOR required) and exit",
    )
    parser.add_argument(
        "--by", dest="operator", default=None, metavar="OPERATOR",
        help="operator id for --approvals-approve/--approvals-deny (stored as sha256 only)",
    )
    parser.add_argument(
        "--note", dest="note", default=None, metavar="TEXT",
        help="optional operator note (<=200 chars) for --approvals-approve/--approvals-deny",
    )
    parser.add_argument(
        "--inbox", dest="inbox_path", default=None, metavar="PATH",
        help="durable state SQLite file holding approval_inbox (default: --state-path)",
    )
    parser.add_argument(
        "--approval-log-verify", dest="approval_log_verify", default=None, metavar="PATH",
        help="operator: verify approval_log.jsonl hash chain (exit 0 ok / 2 broken) and exit",
    )
    parser.add_argument(
        "--approval-log-policy-check", dest="approval_log_policy_check", action="store_true",
        help="with --approval-log-verify: also flag unattended/hard-floor auto-approvals",
    )
    parser.add_argument(
        "--breaker-show", dest="breaker_show", action="store_true",
        help="operator: print the circuit breaker snapshot JSON for --scope and exit",
    )
    parser.add_argument(
        "--scope", dest="breaker_scope", default=None, metavar="SCOPE",
        help="breaker scope for --breaker-show (default: default)",
    )
    return parser


def _resolve_state_path(argv: Optional[List[str]]) -> Optional[str]:
    """Resolve the opt-in durable state path: --state-path beats CHEOKDO_STATE_PATH."""
    parser = _build_path_parser()
    args = parser.parse_args(list(argv) if argv is not None else [])
    chosen = args.state_path or os.environ.get(DURABLE_STATE_ENV) or ""
    chosen = chosen.strip()
    return chosen or None


def _resolve_manifest_path(argv: Optional[List[str]],
                           state_path: Optional[str] = None) -> Optional[str]:
    """Resolve the tool manifest pin file.

    --manifest-path beats CHEOKDO_MANIFEST_PATH; when neither is given and a
    durable state_path is bound, the pin file sits next to it
    (`<state_path>.manifest.json`), so durable mode pins the manifest too.
    """
    parser = _build_path_parser()
    args = parser.parse_args(list(argv) if argv is not None else [])
    chosen = args.manifest_path or os.environ.get(MANIFEST_ENV) or ""
    chosen = chosen.strip()
    if not chosen and state_path:
        chosen = state_path + ".manifest.json"
    return chosen or None


def _manifest_repin_cli(manifest_path: Optional[str]) -> int:
    """v2.5.2: explicit operator re-pin of the shipped manifest (`--manifest-repin`).

    Prints a short JSON summary of what was pinned.  Refuses to pin a
    manifest that the first-sight poisoning scan rejects.
    """
    if not manifest_path:
        sys.stderr.write(
            "cheokdo: --manifest-repin needs --manifest-path <pin-file> "
            "(or CHEOKDO_MANIFEST_PATH)\n")
        return 2
    try:
        pin = ManifestPin(manifest_path)
    except ValueError:
        sys.stderr.write("cheokdo: invalid manifest path\n")
        return 2
    poisoned = _scan_manifest_poisoning(TOOLS)
    if poisoned:
        sys.stderr.write(
            "cheokdo: refusing to re-pin a poisoned manifest: "
            + "; ".join(poisoned[:8]) + "\n")
        return 1
    try:
        doc = pin.pin(TOOLS)
    except ManifestPinError as exc:
        sys.stderr.write(f"cheokdo: re-pin failed: {exc.code}\n")
        return 1
    sys.stdout.write(json.dumps({
        "repinned": True,
        "manifest_path": pin.path,
        "version": __version__,
        "tools": sorted(doc["tools"]),
        "key_id": doc.get("key_id"),
        "signed": doc.get("sig_algo") not in (None, "none"),
    }, ensure_ascii=False) + "\n")
    return 0


def _manifest_keygen_cli(key_file: Optional[str], algo: str) -> int:
    """v2.6.0: generate a new 0600 manifest signing key (`--manifest-keygen`)."""
    path = (key_file or (os.environ.get(MANIFEST_KEY_FILE_ENV) or "")).strip()
    if not path:
        sys.stderr.write(
            "cheokdo: --manifest-keygen needs --key-file <path> "
            "(or CHEOKDO_MANIFEST_KEY_FILE)\n")
        return 2
    path = os.path.abspath(path)
    if os.path.lexists(path):
        sys.stderr.write("cheokdo: refusing to overwrite an existing key file\n")
        return 1
    if algo == "ed25519":
        backend = _ed25519_backend()
        if backend is None:
            sys.stderr.write(
                "cheokdo: --algo ed25519 needs the optional `cryptography` package\n")
            return 1
        serialization, ed25519 = backend
        private = ed25519.Ed25519PrivateKey.generate()
        data = private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        public = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        key_id = "ed25519:" + hashlib.sha256(public).hexdigest()[:12]
    elif algo == "hmac-sha256":
        key = os.urandom(_MANIFEST_KEY_BYTES)
        data = key
        key_id = "hmac-sha256:" + hashlib.sha256(key).hexdigest()[:12]
    else:
        sys.stderr.write(f"cheokdo: unknown key algorithm: {algo}\n")
        return 2
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        sys.stderr.write("cheokdo: refusing to overwrite an existing key file\n")
        return 1
    except OSError:
        sys.stderr.write("cheokdo: unable to create the key file\n")
        return 1
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(path, 0o600)
    except OSError:
        sys.stderr.write("cheokdo: unable to write the key file\n")
        return 1
    summary: Dict[str, Any] = {
        "keygen": True,
        "algo": algo,
        "key_id": key_id,
        "key_file": path,
    }
    if algo == "ed25519":
        summary["public_key"] = base64.b64encode(public).decode("ascii")
    sys.stdout.write(json.dumps(summary, ensure_ascii=False) + "\n")
    return 0


def _manifest_show_cli(manifest_path: Optional[str]) -> int:
    """v2.6.1: read-only per-tool status, key id and REAL signature check.

    * never migrates / writes the pin file (v1 is reported as-is),
    * prints each entry's own ``key_id`` and ``stale_key`` flag so the README
      rotation check ("every entry on the new key_id") is possible (D4),
    * ``sig_ok`` is a cryptographic verification against the trusted ring,
      not "a sig string exists",
    * ``signature_ok`` is the real document-envelope verification and is
      honestly ``false`` for an unsigned state (v2.6.0 hard-coded ``true``),
    * lists every ``ring_key_ids`` and the rollback anchor generation.
    """
    if not manifest_path:
        sys.stderr.write(
            "cheokdo: --manifest-show needs --manifest-path <pin-file> "
            "(or CHEOKDO_MANIFEST_PATH)\n")
        return 2
    try:
        pin = ManifestPin(manifest_path)
    except ValueError:
        sys.stderr.write("cheokdo: invalid manifest path\n")
        return 2
    try:
        doc = pin._load(readonly=True)
    except ManifestPinError as exc:
        sys.stdout.write(json.dumps({
            "manifest_path": pin.path,
            "present": True,
            "schema": None,
            "signature_ok": False,
            "error": exc.code,
        }, ensure_ascii=False) + "\n")
        return 1
    if doc is None:
        sys.stdout.write(json.dumps({
            "manifest_path": pin.path,
            "present": False,
            "schema": None,
        }, ensure_ascii=False) + "\n")
        return 0
    schema = doc.get("schema")
    sig_algo = doc.get("sig_algo", "none")
    signed = sig_algo not in (None, "none")
    try:
        ring = _manifest_keyring()
        ring_error = None
    except ManifestPinError as exc:
        ring = {}
        ring_error = exc.code
    doc_key_id = doc.get("key_id")
    doc_sig_ok = bool(signed and schema == MANIFEST_SCHEMA_V2
                      and _manifest_verify_doc_sig(doc, ring))
    try:
        anchor = pin._read_anchor()
    except ManifestPinError:
        anchor = None
    tools: Dict[str, Any] = {}
    stale_entries: List[str] = []
    entries = doc.get("tools") if isinstance(doc.get("tools"), dict) else {}
    for name in sorted(entries):
        entry = entries[name] if isinstance(entries[name], dict) else {}
        entry_key_id = entry.get("key_id") or doc_key_id
        if schema == MANIFEST_SCHEMA_V2:
            sig_ok = bool(signed and isinstance(entry_key_id, str)
                          and _manifest_verify_entry_sig(entry, name, entry_key_id, ring))
            stale_key = bool(signed and entry_key_id != doc_key_id)
        else:
            sig_ok = False
            stale_key = False
        if stale_key:
            stale_entries.append(name)
        tools[name] = {
            "status": entry.get("status"),
            "sha256": entry.get("sha256"),
            "description_sha256": entry.get("description_sha256"),
            "input_schema_sha256": entry.get("input_schema_sha256"),
            "key_id": entry_key_id,
            "stale_key": stale_key,
            "nonce": entry.get("nonce"),
            "approved_at": entry.get("approved_at"),
            "approved_by": entry.get("approved_by"),
            "sig_ok": sig_ok,
        }
    out: Dict[str, Any] = {
        "manifest_path": pin.path,
        "present": True,
        "schema": schema,
        "sig_algo": sig_algo,
        "key_id": doc_key_id,
        "signed": signed,
        "signature_ok": doc_sig_ok if signed else False,
        "generation": doc.get("generation"),
        "rollback_anchor_generation": anchor,
        "pinned_at": doc.get("pinned_at"),
        "tamper_count": doc.get("tamper_count", 0),
        "ring_key_ids": sorted(ring),
        "stale_key_entries": sorted(stale_entries),
        "tools": tools,
    }
    if schema == MANIFEST_SCHEMA_V1:
        out["migration_required"] = True
    if ring_error is not None:
        out["key_config_error"] = ring_error
    if stale_entries:
        out["warnings"] = ["manifest_rotation_incomplete:stale_key_entries"]
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0


def _manifest_approve_cli(manifest_path: Optional[str], names: List[str]) -> int:
    """v2.6.0: operator approval of one or more tools (`--manifest-approve TOOL`)."""
    if not manifest_path:
        sys.stderr.write(
            "cheokdo: --manifest-approve needs --manifest-path <pin-file> "
            "(or CHEOKDO_MANIFEST_PATH)\n")
        return 2
    names = [n for n in names if isinstance(n, str) and n]
    if not names:
        sys.stderr.write("cheokdo: --manifest-approve needs a tool name\n")
        return 2
    try:
        pin = ManifestPin(manifest_path)
    except ValueError:
        sys.stderr.write("cheokdo: invalid manifest path\n")
        return 2
    poisoned = _scan_manifest_poisoning(TOOLS)
    if poisoned:
        sys.stderr.write(
            "cheokdo: refusing to approve a poisoned manifest: "
            + "; ".join(poisoned[:8]) + "\n")
        return 1
    try:
        signing_key = _manifest_signing_key()
    except ManifestPinError as exc:
        sys.stderr.write(f"cheokdo: invalid manifest key configuration: {exc.code}\n")
        return 2
    if signing_key is None:
        sys.stderr.write(
            "cheokdo: --manifest-approve needs a manifest signing key: "
            "CHEOKDO_MANIFEST_KEY (64 hex) or CHEOKDO_MANIFEST_KEY_FILE "
            "(0600; generate one with --manifest-keygen)\n")
        return 2
    before_key = None
    try:
        before_doc = pin._load(readonly=True)
        if isinstance(before_doc, dict):
            before_key = before_doc.get("key_id")
    except ManifestPinError:
        before_key = None
    try:
        doc = pin.approve(TOOLS, names)
    except ManifestPinError as exc:
        sys.stderr.write(f"cheokdo: approve failed: {exc.code}\n")
        return 1
    summary_tools = {n: {"sha256": doc["tools"][n]["sha256"],
                         "status": doc["tools"][n]["status"],
                         "nonce": doc["tools"][n]["nonce"],
                         "key_id": doc["tools"][n].get("key_id")} for n in names}
    out: Dict[str, Any] = {
        "approved": names,
        "manifest_path": pin.path,
        "version": __version__,
        "key_id": doc.get("key_id"),
        "generation": doc.get("generation"),
        "tools": summary_tools,
    }
    if before_key and doc.get("key_id") and before_key != doc.get("key_id"):
        out["rotated_from"] = before_key
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0


def _manifest_revoke_cli(manifest_path: Optional[str], names: List[str]) -> int:
    """v2.6.0: operator revocation of pinned tools (`--manifest-revoke TOOL`)."""
    if not manifest_path:
        sys.stderr.write(
            "cheokdo: --manifest-revoke needs --manifest-path <pin-file> "
            "(or CHEOKDO_MANIFEST_PATH)\n")
        return 2
    names = [n for n in names if isinstance(n, str) and n]
    if not names:
        sys.stderr.write("cheokdo: --manifest-revoke needs a tool name\n")
        return 2
    try:
        pin = ManifestPin(manifest_path)
    except ValueError:
        sys.stderr.write("cheokdo: invalid manifest path\n")
        return 2
    try:
        doc = pin.revoke(names)
    except ManifestPinError as exc:
        sys.stderr.write(f"cheokdo: revoke failed: {exc.code}\n")
        return 1
    summary_tools = {n: {"sha256": doc["tools"][n]["sha256"],
                         "status": doc["tools"][n]["status"],
                         "nonce": doc["tools"][n]["nonce"]} for n in names}
    sys.stdout.write(json.dumps({
        "revoked": names,
        "manifest_path": pin.path,
        "version": __version__,
        "tools": summary_tools,
    }, ensure_ascii=False) + "\n")
    return 0


# ---- v0.8.0 opt-in approval governance CLI helpers --------------------------
_APPROVAL_MODE_ENV = "CHEOKDO_APPROVAL_MODE"
_RUN_MODE_ENV = "CHEOKDO_RUN_MODE"
_BREAKER_THRESHOLD_ENV = "CHEOKDO_BREAKER_THRESHOLD"
_BREAKER_COOLDOWN_ENV = "CHEOKDO_BREAKER_COOLDOWN_S"
_INBOX_TTL_ENV = "CHEOKDO_APPROVAL_INBOX_TTL_S"
_APPROVAL_LOG_ENV = "CHEOKDO_APPROVAL_LOG"
_APPROVAL_POLICY_ENV = "CHEOKDO_APPROVAL_POLICY"


def _approval_opt_in(cli_args: argparse.Namespace) -> bool:
    """True only when an operator explicitly opted into the approval layer.

    With no flag and no env, the server behaves exactly like v2.7.7 (no gate).
    """
    return bool(cli_args.approval_mode or cli_args.approval_policy or cli_args.approval_log
                or cli_args.run_mode
                or os.environ.get(_APPROVAL_MODE_ENV) or os.environ.get(_RUN_MODE_ENV)
                or os.environ.get(_APPROVAL_POLICY_ENV) or os.environ.get(_APPROVAL_LOG_ENV))


def _has_tty() -> bool:
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _resolve_run_mode(cli_args: argparse.Namespace) -> Any:
    from cheokdo_governance import RunMode
    explicit = cli_args.run_mode or (os.environ.get(_RUN_MODE_ENV) or "").strip() or None
    if explicit:
        if explicit not in ("attended", "unattended", "ci"):
            sys.stderr.write("cheokdo: invalid run mode\n")
            raise SystemExit(2)
        if explicit == "attended" and not _has_tty():
            sys.stderr.write("cheokdo: --run-mode attended requires a TTY (stdin+stdout); refusing to start\n")
            raise SystemExit(2)
        return RunMode(explicit)
    return RunMode.ATTENDED if _has_tty() else RunMode.UNATTENDED


def _resolve_approval_mode(cli_args: argparse.Namespace, policy: Any) -> Any:
    from cheokdo_governance import ApprovalMode
    raw = cli_args.approval_mode or (os.environ.get(_APPROVAL_MODE_ENV) or "").strip() or None
    if raw is None and policy is not None and policy.approval_mode is not None:
        raw = policy.approval_mode.value
    if raw is None:
        return ApprovalMode.INTERACTIVE
    try:
        return ApprovalMode(raw)
    except ValueError:
        sys.stderr.write("cheokdo: invalid approval mode\n")
        raise SystemExit(2)


def _breaker_config_from(cli_args: argparse.Namespace, policy: Any) -> Any:
    from cheokdo_governance import CircuitBreakerConfig
    base = policy.breaker if policy is not None else CircuitBreakerConfig()
    threshold = int(base.consecutive_denial_threshold)
    cooldown = float(base.cooldown_s)
    raw_t = (os.environ.get(_BREAKER_THRESHOLD_ENV) or "").strip()
    if raw_t:
        try:
            threshold = int(raw_t)
            if not 1 <= threshold <= 100:
                raise ValueError
        except ValueError:
            sys.stderr.write("cheokdo: invalid CHEOKDO_BREAKER_THRESHOLD\n")
            raise SystemExit(2)
    raw_c = (os.environ.get(_BREAKER_COOLDOWN_ENV) or "").strip()
    if raw_c:
        try:
            cooldown = float(raw_c)
            if not (cooldown > 0 and math.isfinite(cooldown)):
                raise ValueError
        except ValueError:
            sys.stderr.write("cheokdo: invalid CHEOKDO_BREAKER_COOLDOWN_S\n")
            raise SystemExit(2)
    return CircuitBreakerConfig(consecutive_denial_threshold=threshold, cooldown_s=cooldown,
                                max_cooldown_s=max(float(base.max_cooldown_s), cooldown),
                                backoff_factor=float(base.backoff_factor))


def _inbox_ttl_from(policy: Any) -> float:
    ttl = float(policy.inbox_ttl_s) if policy is not None else 3600.0
    raw = (os.environ.get(_INBOX_TTL_ENV) or "").strip()
    if raw:
        try:
            ttl = float(raw)
            if not (0 < ttl <= 604800 and math.isfinite(ttl)):
                raise ValueError
        except ValueError:
            sys.stderr.write("cheokdo: invalid CHEOKDO_APPROVAL_INBOX_TTL_S\n")
            raise SystemExit(2)
    return ttl


def _resolve_approval_log_path(cli_args: argparse.Namespace, state_path: Optional[str]) -> str:
    chosen = cli_args.approval_log or os.environ.get(_APPROVAL_LOG_ENV) or ""
    chosen = chosen.strip()
    if chosen:
        return chosen
    if state_path:
        return state_path + ".approval_log.jsonl"
    return os.path.join(os.path.expanduser("~"), ".cheokdo", "approval_log.jsonl")


def _load_policy_or_exit(cli_args: argparse.Namespace) -> Any:
    from cheokdo_governance import PolicyError, load_approval_policy
    chosen = (cli_args.approval_policy or (os.environ.get(_APPROVAL_POLICY_ENV) or "").strip() or None)
    try:
        return load_approval_policy(chosen)
    except PolicyError as exc:
        sys.stderr.write(f"cheokdo: approval policy rejected: {exc}\n")
        raise SystemExit(2)


def _effective_policy(cli_args: argparse.Namespace) -> Any:
    """Policy file + operator-global env overrides (breaker numbers, inbox TTL)."""
    policy = _load_policy_or_exit(cli_args)
    return dataclasses.replace(policy, breaker=_breaker_config_from(cli_args, policy),
                               inbox_ttl_s=_inbox_ttl_from(policy))


def _ensure_log_parent(log_path: str) -> None:
    parent = os.path.dirname(os.path.abspath(log_path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, mode=0o700, exist_ok=True)


def _build_approval_gate(cli_args: argparse.Namespace, state_path: Optional[str]) -> Optional[Any]:
    """Build the opt-in ApprovalGate, or None when nothing opted in."""
    if not _approval_opt_in(cli_args):
        return None
    from cheokdo_governance import (ApprovalAuditLog, ApprovalGate, ApprovalInbox,
                                    CircuitBreaker)
    policy = _effective_policy(cli_args)
    run_mode = _resolve_run_mode(cli_args)
    approval_mode = _resolve_approval_mode(cli_args, policy)
    state = DurableState(state_path) if state_path else None
    if state is None:
        sys.stderr.write("cheokdo: approval gate has no --state-path: breaker/inbox are in-memory "
                         "only and are lost on exit\n")
    log_path = _resolve_approval_log_path(cli_args, state_path)
    _ensure_log_parent(log_path)
    return ApprovalGate(
        run_mode=run_mode, approval_mode=approval_mode, policy=policy,
        breaker=CircuitBreaker(policy.breaker, state=state),
        audit_log=ApprovalAuditLog(log_path),
        inbox=ApprovalInbox(state=state, default_ttl_s=policy.inbox_ttl_s),
        policy_version=POLICY_VERSION, review_timeout_s=5.0)


def _approval_cli_state(cli_args: argparse.Namespace, state_path: Optional[str]) -> Any:
    path = cli_args.inbox_path or state_path
    if not path:
        sys.stderr.write("cheokdo: this command needs --state-path <durable state sqlite>\n")
        raise SystemExit(2)
    return DurableState(path)


def _approval_log_verify_cli(path: str, policy_check: bool) -> int:
    from cheokdo_governance import verify_approval_log
    result = verify_approval_log(path, policy_check=policy_check)
    sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
    return 0 if result["ok"] else 2


def _breaker_show_cli(cli_args: argparse.Namespace, state_path: Optional[str]) -> int:
    from cheokdo_governance import CircuitBreaker
    state = _approval_cli_state(cli_args, state_path)
    policy = _effective_policy(cli_args)
    breaker = CircuitBreaker(policy.breaker, state=state)
    snap = breaker.snapshot((cli_args.breaker_scope or "default").strip() or "default")
    sys.stdout.write(json.dumps(snap.as_dict(), ensure_ascii=False) + "\n")
    return 0


def _approval_operator_gate(cli_args: argparse.Namespace, state: Any, log_path: str,
                            policy: Any) -> Any:
    """Gate used only by operator CLI commands (list/approve/deny).

    Decision rows take their run_mode from the inbox row itself, so the gate's
    own run_mode here is irrelevant.
    """
    from cheokdo_governance import (ApprovalAuditLog, ApprovalGate, ApprovalInbox,
                                    ApprovalMode, CircuitBreaker, RunMode)
    _ensure_log_parent(log_path)
    return ApprovalGate(
        run_mode=RunMode.UNATTENDED, approval_mode=ApprovalMode.INTERACTIVE, policy=policy,
        breaker=CircuitBreaker(policy.breaker, state=state),
        audit_log=ApprovalAuditLog(log_path),
        inbox=ApprovalInbox(state=state, default_ttl_s=policy.inbox_ttl_s),
        policy_version=POLICY_VERSION)


def _approvals_list_cli(cli_args: argparse.Namespace, state_path: Optional[str]) -> int:
    from cheokdo_governance import ApprovalInbox
    state = _approval_cli_state(cli_args, state_path)
    policy = _effective_policy(cli_args)
    log_path = _resolve_approval_log_path(cli_args, cli_args.inbox_path or state_path)
    inbox = ApprovalInbox(state=state, default_ttl_s=policy.inbox_ttl_s)
    gate = _approval_operator_gate(cli_args, state, log_path, policy)
    expired = gate.expire_inbox()
    out = {"pending": inbox.list_rows("pending"),
           "expired": [{"inbox_id": r.inbox_id, "request_id": r.request_id} for r in expired]}
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0


def _approvals_resolve_cli(cli_args: argparse.Namespace, inbox_id: str, approved: bool,
                           state_path: Optional[str]) -> int:
    from cheokdo_governance import ApprovalInbox, InboxError, operator_resolve_inbox
    operator = (cli_args.operator or "").strip()
    if not operator:
        sys.stderr.write("cheokdo: --by OPERATOR is required to approve or deny an inbox entry\n")
        return 2
    if len(operator) > 128:
        sys.stderr.write("cheokdo: --by OPERATOR is too long\n")
        return 2
    state = _approval_cli_state(cli_args, state_path)
    policy = _effective_policy(cli_args)
    log_path = _resolve_approval_log_path(cli_args, cli_args.inbox_path or state_path)
    inbox = ApprovalInbox(state=state, default_ttl_s=policy.inbox_ttl_s)
    gate = _approval_operator_gate(cli_args, state, log_path, policy)
    try:
        out = operator_resolve_inbox(inbox=inbox, gate=gate, inbox_id=inbox_id,
                                     approved=approved, operator_id=operator, note=cli_args.note)
    except InboxError as exc:
        sys.stderr.write(f"cheokdo: {exc}\n")
        return 1
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0


def main(argv: Optional[List[str]] = None) -> None:
    raw_argv = list(argv) if argv is not None else []
    state_path = _resolve_state_path(raw_argv)
    manifest_path = _resolve_manifest_path(raw_argv, state_path)
    cli_args = _build_path_parser().parse_args(raw_argv)
    if cli_args.manifest_keygen:
        raise SystemExit(_manifest_keygen_cli(cli_args.key_file, cli_args.key_algo))
    if cli_args.manifest_show:
        raise SystemExit(_manifest_show_cli(manifest_path))
    if cli_args.manifest_revoke:
        revoke_names = [cli_args.manifest_revoke] + list(cli_args.manifest_tool or [])
        raise SystemExit(_manifest_revoke_cli(manifest_path, revoke_names))
    approve_names: List[str] = list(cli_args.manifest_tool or [])
    if cli_args.manifest_approve:
        approve_names = [cli_args.manifest_approve] + approve_names
    if approve_names:
        raise SystemExit(_manifest_approve_cli(manifest_path, approve_names))
    if cli_args.manifest_repin:
        raise SystemExit(_manifest_repin_cli(manifest_path))
    # ---- v0.8.0 approval governance operator commands ----------------------
    if cli_args.approval_log_verify:
        raise SystemExit(_approval_log_verify_cli(cli_args.approval_log_verify,
                                                  cli_args.approval_log_policy_check))
    if cli_args.breaker_show:
        raise SystemExit(_breaker_show_cli(cli_args, state_path))
    if cli_args.approvals_list:
        raise SystemExit(_approvals_list_cli(cli_args, state_path))
    if cli_args.approvals_approve:
        raise SystemExit(_approvals_resolve_cli(cli_args, cli_args.approvals_approve, True, state_path))
    if cli_args.approvals_deny:
        raise SystemExit(_approvals_resolve_cli(cli_args, cli_args.approvals_deny, False, state_path))
    approval_gate = _build_approval_gate(cli_args, state_path)
    manifest_pin = ManifestPin(manifest_path) if manifest_path else None
    audit_ledger = None
    if path := os.environ.get("CHEOKDO_LEDGER_PATH"):
        # The isolated macOS updater also runs this script as a single file.
        from cheokdo_ledger import AuditLedger
        audit_ledger = AuditLedger(path)
    if state_path is not None:
        # v2.4.5 opt-in: one durable SQLite state file shared across restarts
        # and concurrent processes.  A broken file fails closed per call.
        session_replay = ReplayGuard(state_path=state_path)
        session_ledger = BudgetLedger(max_total_usd=100.0, state_path=state_path)
    else:
        # One stdio process is one MCP session: replay and budget state is
        # shared across its calls and never across sessions (default).
        session_replay = ReplayGuard()
        session_ledger = BudgetLedger(max_total_usd=100.0)
    def _handle_line(line: str) -> Optional[Dict[str, Any]]:
        line = line.strip()
        if not line:
            return None
        if len(line.encode("utf-8")) > MAX_FRAME_BYTES:
            return _rpc_error(None, -32600, f"Request exceeds {MAX_FRAME_BYTES} UTF-8 bytes")
        try:
            req = json.loads(line, object_pairs_hook=_strict_object_pairs)
        except _StrictFrameError as exc:
            return _rpc_error(None, -32600, str(exc))
        except (ValueError, RecursionError):
            return _rpc_error(None, -32700, "Parse error")
        try:
            return handle_rpc(req, audit_ledger=audit_ledger,
                              ledger=session_ledger, replay_guard=session_replay,
                              manifest_pin=manifest_pin, approval_gate=approval_gate)
        except (RecursionError, ValueError, TypeError, AttributeError, KeyError, OverflowError):
            return _rpc_error(None, -32600, "Invalid Request")

    def _emit(resp: Optional[Dict[str, Any]]) -> None:
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()

    # v2.4.6: read raw bytes when available and decode each frame strictly.
    # A non-UTF-8 byte sequence is a JSON parse error (-32700) for that frame,
    # never a UnicodeEncodeError that kills the whole stdio server.
    binary_stdin = getattr(sys.stdin, "buffer", None)
    if binary_stdin is not None:
        for raw_line in binary_stdin:
            try:
                line = raw_line.decode("utf-8")
            except UnicodeDecodeError:
                _emit(_rpc_error(None, -32700, "Parse error"))
                continue
            _emit(_handle_line(line))
    else:
        for line in sys.stdin:
            try:
                _emit(_handle_line(line))
            except UnicodeEncodeError:
                _emit(_rpc_error(None, -32700, "Parse error"))
            except UnicodeDecodeError:
                _emit(_rpc_error(None, -32700, "Parse error"))


def cli() -> None:
    """Console-script entry point (``cheokdo-mcp``)."""
    main(sys.argv[1:])


if __name__ == "__main__":
    main(sys.argv[1:])
