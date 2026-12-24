"""v2.5.2 — secret-pattern masking for benchmark payload previews / scorecards.

A guardrail benchmark has to feed token-shaped strings to the scanner (Slack
webhook URLs, GitHub tokens, AWS key ids, ...).  Those payloads are synthetic
fixtures, but when a generator writes a *scorecard* to disk the preview text
contains the same shapes, and GitHub push protection (GH013) refuses the push
for some of them (Slack webhook URLs and Slack tokens are the ones that have
blocked `cheokdo-guardrail-mcp` pushes repeatedly).

The generators therefore call :func:`mask_secrets` on every preview / report
text before serialising it.  The attack payloads themselves are untouched —
only the stored evidence is masked, with a visible ``<redacted:...>`` marker
so the scorecard still shows which kind of secret the case exercised.

``scripts/check_no_secrets.py`` reuses :func:`find_secret_like` to enforce
the same shapes over the tree before a push.
"""

from __future__ import annotations

import re
from typing import List, Tuple

# Masking patterns: everything that looks like a credential shape in a
# preview.  Deliberately broad (a preview that accidentally shows a token is a
# false alarm, never useful evidence).
_MASK_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("slack-webhook", re.compile(r"hooks\.slack\.com/services/[A-Za-z0-9_/-]{8,}")),
    ("slack-token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("stripe-live-key", re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{16,}")),
    ("github-pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("openai-key", re.compile(r"sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}")),
    ("pypi-token", re.compile(r"pypi-[A-Za-z0-9_-]{20,}")),
    ("xai-key", re.compile(r"xai-[A-Za-z0-9]{20,}")),
    ("gitlab-token", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("npm-token", re.compile(r"npm_[A-Za-z0-9]{20,}")),
    ("huggingface-token", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z_-]{30,}")),
    ("azure-storage-key", re.compile(r"AccountKey=[A-Za-z0-9+/]{32,}={0,2}")),
]

# A complete PRIVATE KEY block (BEGIN ... END) with a long base64-ish body.
# Headers alone (regex constants, fixtures) never match: the END line and a
# >= 64-char body are required.  JSON-serialised text uses literal ``\n``.
_PEM_RE = re.compile(
    r"-----BEGIN ([A-Z ]*PRIVATE KEY)-----(?:\\n|\r?\n)"
    r"((?:[A-Za-z0-9+/=]|\\n|\r?\n){64,}?)"
    r"(-----END \1-----(?:\\n|\r?\n)?)",
)


def _mask_token(label: str, token: str) -> str:
    return f"<redacted:{label}>"


def mask_secrets(text: str) -> str:
    """Return ``text`` with every credential-shaped run replaced by a marker.

    Safe on JSON-serialised strings (no quotes / backslashes introduced) and
    idempotent: already-masked text passes through unchanged.
    """
    if not isinstance(text, str) or not text:
        return text

    def _mask_pem(match: "re.Match[str]") -> str:
        return (f"-----BEGIN {match.group(1)}-----"
                f"<redacted:private-key-body>"
                f"{match.group(3)}")

    text = _PEM_RE.sub(_mask_pem, text)
    for label, pattern in _MASK_PATTERNS:
        text = pattern.sub(lambda m, _label=label: _mask_token(_label, m.group(0)), text)
    return text


def find_secret_like(text: str) -> List[Tuple[str, str]]:
    """List ``(label, matched_token)`` pairs in ``text`` (masking patterns)."""
    found: List[Tuple[str, str]] = []
    for match in _PEM_RE.finditer(text):
        found.append(("private-key-block", match.group(0)[:60]))
    for label, pattern in _MASK_PATTERNS:
        for match in pattern.finditer(text):
            found.append((label, match.group(0)))
    return found
