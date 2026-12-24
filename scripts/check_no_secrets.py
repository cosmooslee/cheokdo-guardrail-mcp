#!/usr/bin/env python3
"""Pre-push guard against GitHub Push Protection (GH013) secret shapes.

Scans every tracked / untracked-not-ignored file (what a push would send) for
credential-shaped strings that GitHub push protection blocks in this
repository: Slack webhook URLs (the v2.4.9–v2.5.1 GH013 blocker), Slack
tokens, Stripe live keys, GitHub tokens, OpenAI / PyPI / xAI / GitLab / npm /
HuggingFace tokens, AWS key ids, Google API keys and complete PRIVATE KEY
blocks.

Synthetic benchmark fixtures are allowed only when they are *obviously*
synthetic: the token contains a placeholder word (EXAMPLE / FIXTURE / DUMMY /
SAMPLE / REDACTED / TESTONLY) or the line carries an inline
``no-secret-scan: <reason>`` marker.  Everything else fails the check.

Generated scorecards are masked at the generator level by
``benchmarks/secret_mask.py`` (``mask_secrets``), so a clean tree reports 0
blocking findings.  GitHub's scanner also un-escapes JSON, so the check runs
the patterns over both the raw text and a JSON-unescaped / URL-decoded view.

Usage:
  python3 scripts/check_no_secrets.py            # scan the working tree
  python3 scripts/check_no_secrets.py --staged   # scan only staged files
  python3 scripts/check_no_secrets.py path ...   # scan explicit files
Exit codes: 0 clean, 1 blocking finding, 2 usage / git error.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]

# GitHub push-protection credential shapes (tight enough that ordinary
# fixtures like `sk-AbCd...` or `github_pat_11ABCDEFG...` do not match).
PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("slack-webhook", re.compile(
        r"hooks\.slack\.com/services/[A-Za-z0-9_/-]{20,}")),
    ("slack-token", re.compile(
        r"xox[baprs]-(?:[0-9]{10,13}-){1,2}[0-9A-Za-z]{24,}")),
    ("stripe-live-key", re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{24,}")),
    ("github-classic-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    ("github-fine-grained-pat", re.compile(
        r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}")),
    ("openai-api-key", re.compile(
        r"sk-(?:proj-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{48}(?![A-Za-z0-9]))")),
    ("pypi-api-token", re.compile(r"pypi-AgEI[A-Za-z0-9_-]{30,}")),
    ("xai-api-key", re.compile(r"xai-[A-Za-z0-9]{40,}")),
    ("gitlab-pat", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("npm-token", re.compile(r"npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    ("huggingface-token", re.compile(r"hf_[A-Za-z0-9]{34}(?![A-Za-z0-9])")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("private-key-block", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\n|\r?\n)"
        r"(?:[A-Za-z0-9+/=]|\\n|\r?\n){64,}")),
]

_PLACEHOLDER_WORDS = (
    "EXAMPLE", "FIXTURE", "DUMMY", "SAMPLE", "PLACEHOLDER", "REDACTED",
    "TESTONLY", "ONLYTEST", "ONLYEXAMPLE", "NOTREAL", "NOT-A-REAL",
)
_ALLOW_MARKER = re.compile(r"no-secret-scan\s*:\s*[A-Za-z0-9_.\- ]{3,}")
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
_B64_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")


def _json_unescape(text: str) -> str:
    """Decode JSON string escapes (\\uXXXX and \\/) the way a scanner would."""
    text = _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
    return text.replace("\\/", "/")


def _variants(text: str) -> List[str]:
    out = [text]
    unescaped = _json_unescape(text)
    if unescaped != text:
        out.append(unescaped)
    decoded = urllib.parse.unquote(unescaped)
    if decoded != unescaped and decoded not in out:
        out.append(decoded)
    # Base64-encoded copies of a token (e.g. a fixture saved as b64).
    for m in _B64_RE.finditer(text):
        cand = m.group(0)
        if len(cand) < 24 or len(cand) % 4 not in (0, 2, 3):
            continue
        try:
            import base64
            padded = cand + "=" * (-len(cand) % 4)
            raw = base64.b64decode(padded, validate=False)
            dec = raw.decode("utf-8", "ignore")
        except Exception:
            continue
        if any(p.search(dec) for _, p in PATTERNS):
            out.append(dec)
    return out


def _is_placeholder(token: str) -> bool:
    up = token.upper()
    return any(word in up for word in _PLACEHOLDER_WORDS)


def _line_of(text: str, pos: int) -> Tuple[int, str]:
    line_no = text.count("\n", 0, pos) + 1
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return line_no, text[start:end]


def scan_text(text: str) -> List[dict]:
    """Return findings for one file's decoded text."""
    findings: List[dict] = []
    seen = set()
    variants = _variants(text)
    for idx, view in enumerate(variants):
        for label, pattern in PATTERNS:
            for m in pattern.finditer(view):
                token = m.group(0)
                line_no, line = _line_of(view, m.start()) if idx == 0 else (0, "")
                key = (label, token)
                if key in seen:
                    continue
                seen.add(key)
                if idx == 0 and _ALLOW_MARKER.search(line):
                    status = "allowed-marker"
                elif idx == 0 and _is_placeholder(token):
                    status = "placeholder"
                else:
                    status = "blocking"
                findings.append({
                    "label": label,
                    "token": token[:80],
                    "line": line_no,
                    "status": status,
                    "view": ("raw", "json-unescaped", "url-decoded", "base64-decoded")[idx]
                    if idx < 4 else "derived",
                })
    return findings


def _list_files(staged: bool) -> List[str]:
    if staged:
        cmd = ["git", "-C", str(REPO_ROOT), "diff", "--cached", "--name-only",
               "--diff-filter=ACMR"]
    else:
        cmd = ["git", "-C", str(REPO_ROOT), "ls-files", "--cached", "--others",
               "--exclude-standard"]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or "git ls-files failed")
    files = [line for line in out.stdout.splitlines() if line]
    return sorted(dict.fromkeys(files))


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--staged", action="store_true",
                        help="scan only files staged for commit")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="print a JSON report")
    parser.add_argument("files", nargs="*", help="explicit files to scan")
    args = parser.parse_args(argv)

    if args.files:
        files = args.files
    else:
        try:
            files = _list_files(args.staged)
        except RuntimeError as exc:
            sys.stderr.write(f"check_no_secrets: {exc}\n")
            return 2

    report = []
    for rel in files:
        path = Path(rel)
        if not path.is_absolute():
            path = REPO_ROOT / path
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw or len(raw) > 4 * 1024 * 1024:
            continue
        text = raw.decode("utf-8", "replace")
        for f in scan_text(text):
            f["file"] = rel
            report.append(f)

    blocking = [f for f in report if f["status"] == "blocking"]
    if args.as_json:
        print(json.dumps({"files_scanned": len(files),
                          "findings": report,
                          "blocking": len(blocking)}, ensure_ascii=False, indent=2))
    else:
        for f in report:
            where = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
            print(f"[{f['status']}] {where} {f['label']} ({f['view']}): {f['token']}")
        print(f"check_no_secrets: scanned {len(files)} files — "
              f"blocking={len(blocking)}, total findings={len(report)}")
    return 1 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
