"""Cheokdo v2.7 Certificate v2 — SHA-256 certificate that seals a kernel verdict
together with the Semantic Witness evidence.

The v1 certificate produced by ``mcp_server.verify_action`` is preserved
untouched (``verify_certificate_integrity`` still verifies v1 certificates).
Certificate v2 embeds the full v1 body digest and adds a ``semantic_witness``
block plus ``certificate_v2_sha256`` over every field:

    {
      "certificate_version": "cheokdo-certificate-v2",
      "allowed": <final decision>,
      "verdict": "allow" | "block" | "step_up",
      "action_type": ..., "violations": [...],
      "kernel_allowed": <deterministic kernel decision>,
      "gray": <was the action routed from the gray zone>,
      "policy_version": ..., "witness_policy_version": ...,
      "payload_sha256": ..., "latency_us": ..., "checked_at": ...,
      "certificate_sha256": <v1 digest>,
      "policy_refs": [...],
      "semantic_witness": {
          "model_id": "nvidia/Nemotron-3.5-Super-VL",
          "model_version": ...,
          "hosting_provider": "Nebius Token Factory",
          "prompt_sha256": ..., "response_sha256": ...,
          "request_id": ..., "usage": {...}, "cost_usd": ...,
          "verdict": ..., "category": ..., "confidence": ...,
          "fail_closed": ..., "fail_reason": ..., "cached": ...,
          "attempts": ..., "evidence_spans_sha256": ...,
          "rationale_sha256": ..., "overridden_by_kernel": ...
      } | null,
      "certificate_v2_sha256": <digest over every other field>
    }

Invariants enforced by generation *and* verification:

* A deterministic kernel BLOCK can never be flipped by the witness.
* ``allow`` requires the kernel to have allowed the action, and any witness
  invocation must have returned ``allow`` without failing closed.
* A gray action with no witness, or any fail-closed witness, is ``step_up``
  (``allowed: false``).
* Any modification to any field (including nested witness fields) breaks the
  SHA-256 digest.

Issuer signature (optional, v2.7 step 2):

    "key_id": "hmac-sha256:<12 hex>" | "ed25519:<12 hex>",
    "issuer_sig": "hmac-sha256:<base64>" | "ed25519:<base64>"

The signature is *detached* over the canonical certificate body (every field
except ``certificate_v2_sha256``, ``issuer_sig`` and ``key_id``,
domain-separated with ``cheokdo-certificate-v2-issuer-v1``).  The v2 digest
still covers every field except itself, including the issuer fields, so any
edit to them also breaks ``certificate_v2_sha256``.  HMAC-SHA256 is the
stdlib default; Ed25519 is used when the optional ``cryptography`` package is
installed and a PEM key is given.  A signed certificate verifies only with a
key (``--key-file`` / ``--key``); without a key a signed certificate is
rejected (fail-closed) rather than silently treated as valid.  Unsigned
certificates behave exactly as before.

Offline CLI::

    python3 certificate_v2.py sign   --cert c.json --payload p.json --key-file k --out c.signed.json
    python3 certificate_v2.py verify --cert c.signed.json --payload p.json --key-file k
    python3 certificate_v2.py keygen --algo hmac-sha256 --out k
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import re
import stat
import sys
from dataclasses import asdict, is_dataclass
from typing import Any, Dict, List, Optional, Tuple

from mcp_server import _compute_digest, verify_certificate_integrity

from nebius_witness import (
    HOSTING_PROVIDER,
    MODEL_ID,
    MODEL_VERSION,
    WITNESS_POLICY_VERSION,
    canonical_json,
    sha256_bytes,
    sha256_json,
)

CERTIFICATE_V2_VERSION = "cheokdo-certificate-v2"
VERDICTS = ("allow", "block", "step_up")

ISSUER_SIG_DOMAIN = "cheokdo-certificate-v2-issuer-v1"
ISSUER_KEY_ENV = "CHEOKDO_CERT_SIGNING_KEY"
ISSUER_KEY_FILE_ENV = "CHEOKDO_CERT_SIGNING_KEY_FILE"
_ISSUER_KEY_BYTES = 32
_ISSUER_FIELDS = ("key_id", "issuer_sig")
_KEY_ID_RE = re.compile(r"^(hmac-sha256|ed25519):[0-9a-f]{12}$")


class IssuerKeyError(ValueError):
    """Signing / verification key rejected. ``code`` is a stable reason."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code

_TOP_KEYS = frozenset(
    {
        "certificate_version",
        "allowed",
        "verdict",
        "action_type",
        "violations",
        "kernel_allowed",
        "gray",
        "policy_version",
        "witness_policy_version",
        "payload_sha256",
        "latency_us",
        "checked_at",
        "certificate_sha256",
        "policy_refs",
        "semantic_witness",
        "certificate_v2_sha256",
    }
)
_OPTIONAL_TOP_KEYS = frozenset(_ISSUER_FIELDS) | {"kernel_route"}
_SW_KEYS = frozenset(
    {
        "model_id",
        "model_version",
        "hosting_provider",
        "prompt_sha256",
        "response_sha256",
        "request_id",
        "usage",
        "cost_usd",
        "verdict",
        "category",
        "confidence",
        "fail_closed",
        "fail_reason",
        "cached",
        "attempts",
        "evidence_spans_sha256",
        "rationale_sha256",
        "overridden_by_kernel",
    }
)
_USAGE_KEYS = ("prompt_tokens", "completion_tokens", "total_tokens", "cached_tokens")
_HEX64 = set("0123456789abcdef")


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))


def _is_hex64(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in _HEX64 for c in v)


def _normalize_kernel_cert(kernel_cert: Any) -> Dict[str, Any]:
    if hasattr(kernel_cert, "to_dict"):
        kernel_cert = kernel_cert.to_dict()
    elif is_dataclass(kernel_cert) and not isinstance(kernel_cert, type):
        kernel_cert = asdict(kernel_cert)
    if not isinstance(kernel_cert, dict):
        raise ValueError("kernel certificate must be a dict or VerificationCertificate")
    return kernel_cert


def _normalize_usage(usage: Any) -> Tuple[Optional[Dict[str, int]], str]:
    if not isinstance(usage, dict):
        return None, "usage must be an object"
    out: Dict[str, int] = {}
    for key in _USAGE_KEYS:
        value = usage.get(key, 0)
        if not _is_int(value) or value < 0:
            return None, f"usage.{key} must be a non-negative int"
        out[key] = value
    return out, ""


def _normalize_witness(witness: Any) -> Dict[str, Any]:
    if witness is None:
        raise ValueError("witness is required")
    if hasattr(witness, "to_dict"):
        w = witness.to_dict()
    elif is_dataclass(witness) and not isinstance(witness, type):
        w = asdict(witness)
    elif isinstance(witness, dict):
        w = dict(witness)
    else:
        raise ValueError("witness must be a WitnessDecision or dict")
    if w.get("verdict") not in VERDICTS:
        raise ValueError("witness.verdict must be allow|block|step_up")
    fail_closed = w.get("fail_closed")
    if not isinstance(fail_closed, bool):
        raise ValueError("witness.fail_closed must be bool")
    cost = w.get("cost_usd", 0.0)
    if not _is_number(cost) or cost < 0:
        raise ValueError("witness.cost_usd must be a non-negative number")
    usage, err = _normalize_usage(w.get("usage", {}))
    if usage is None:
        raise ValueError("witness." + err)
    confidence = w.get("confidence", 0.0)
    if not _is_number(confidence) or not (0.0 <= float(confidence) <= 1.0):
        raise ValueError("witness.confidence must be in [0, 1]")
    spans = w.get("evidence_spans", [])
    if not isinstance(spans, list) or not all(isinstance(s, str) for s in spans):
        raise ValueError("witness.evidence_spans must be a list of strings")
    rationale = w.get("rationale", "")
    if not isinstance(rationale, str):
        raise ValueError("witness.rationale must be a string")
    spans_hash = w.get("evidence_spans_sha256") or sha256_json(spans)
    rationale_hash = w.get("rationale_sha256") or sha256_json(rationale)
    attempts = w.get("attempts", 0)
    if not _is_int(attempts) or attempts < 0:
        raise ValueError("witness.attempts must be a non-negative int")
    prompt_sha = w.get("prompt_sha256", "")
    response_sha = w.get("response_sha256", "")
    request_id = w.get("request_id", "")
    for name, value in (
        ("prompt_sha256", prompt_sha),
        ("response_sha256", response_sha),
        ("request_id", request_id),
        ("evidence_spans_sha256", spans_hash),
        ("rationale_sha256", rationale_hash),
    ):
        if not isinstance(value, str):
            raise ValueError(f"witness.{name} must be a string")
    model_id = w.get("model_id", MODEL_ID)
    model_version = w.get("model_version", MODEL_VERSION)
    hosting_provider = w.get("hosting_provider", HOSTING_PROVIDER)
    for name, value in (
        ("model_id", model_id),
        ("model_version", model_version),
        ("hosting_provider", hosting_provider),
    ):
        if not isinstance(value, str) or not value:
            raise ValueError(f"witness.{name} must be a non-empty string")
    if not isinstance(w.get("category", ""), str):
        raise ValueError("witness.category must be a string")
    if not isinstance(w.get("fail_reason", ""), str):
        raise ValueError("witness.fail_reason must be a string")
    if not isinstance(w.get("cached", False), bool):
        raise ValueError("witness.cached must be bool")
    # Raw evidence spans / rationale are never embedded in the certificate.
    return {
        "model_id": model_id,
        "model_version": model_version,
        "hosting_provider": hosting_provider,
        "prompt_sha256": prompt_sha,
        "response_sha256": response_sha,
        "request_id": request_id,
        "usage": usage,
        "cost_usd": round(float(cost), 10),
        "verdict": w["verdict"],
        "category": w.get("category", ""),
        "confidence": float(confidence),
        "fail_closed": fail_closed,
        "fail_reason": w.get("fail_reason", ""),
        "cached": bool(w.get("cached", False)),
        "attempts": attempts,
        "evidence_spans_sha256": spans_hash,
        "rationale_sha256": rationale_hash,
        "overridden_by_kernel": False,
    }


def _ed25519_backend() -> Optional[Tuple[Any, Any]]:
    """Optional Ed25519 support via ``cryptography`` (``pip install cheokdo[crypto]``)."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed25519
        return serialization, _ed25519
    except Exception:
        return None


def _key_id_for(algo: str, material: bytes) -> str:
    return f"{algo}:" + hashlib.sha256(material).hexdigest()[:12]


def _finish_issuer_key(algo: str, material: bytes, *,
                       private: Any = None) -> Dict[str, Any]:
    key: Dict[str, Any] = {
        "algo": algo,
        "key_id": _key_id_for(algo, material),
        "can_sign": private is not None or algo == "hmac-sha256",
    }
    if algo == "hmac-sha256":
        key["hmac"] = material
        return key
    key["public"] = material
    key["private"] = private
    backend = _ed25519_backend()
    if backend is not None:
        try:
            key["public_obj"] = backend[1].Ed25519PublicKey.from_public_bytes(material)
        except Exception:
            raise IssuerKeyError("issuer_key_corrupt", "invalid Ed25519 public bytes") from None
    return key


def load_issuer_key_bytes(raw: bytes, *, algo: Optional[str] = None) -> Dict[str, Any]:
    """Parse key material: 32 raw bytes / 64 hex (HMAC) or Ed25519 PEM."""
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise IssuerKeyError("issuer_key_corrupt", "empty key material")
    raw = bytes(raw)
    if len(raw) > 8192:
        raise IssuerKeyError("issuer_key_corrupt", "key material too large")
    text = raw.decode("utf-8", "ignore").strip()
    if "PRIVATE KEY" in text and "BEGIN" in text:
        if algo not in (None, "ed25519"):
            raise IssuerKeyError("issuer_key_algo_mismatch", "PEM key is not " + str(algo))
        backend = _ed25519_backend()
        if backend is None:
            raise IssuerKeyError("issuer_key_backend_unavailable", "cryptography package missing")
        serialization, ed25519 = backend
        try:
            private = serialization.load_pem_private_key(raw, password=None)
        except Exception:
            raise IssuerKeyError("issuer_key_corrupt", "invalid PEM private key") from None
        if not isinstance(private, ed25519.Ed25519PrivateKey):
            raise IssuerKeyError("issuer_key_not_ed25519", "private key is not Ed25519")
        public = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return _finish_issuer_key("ed25519", public, private=private)
    if "PUBLIC KEY" in text and "BEGIN" in text:
        if algo not in (None, "ed25519"):
            raise IssuerKeyError("issuer_key_algo_mismatch", "PEM key is not " + str(algo))
        backend = _ed25519_backend()
        if backend is None:
            raise IssuerKeyError("issuer_key_backend_unavailable", "cryptography package missing")
        serialization, ed25519 = backend
        try:
            public_obj = serialization.load_pem_public_key(raw)
        except Exception:
            raise IssuerKeyError("issuer_key_corrupt", "invalid PEM public key") from None
        if not isinstance(public_obj, ed25519.Ed25519PublicKey):
            raise IssuerKeyError("issuer_key_not_ed25519", "public key is not Ed25519")
        public = public_obj.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return _finish_issuer_key("ed25519", public)
    if algo not in (None, "hmac-sha256"):
        raise IssuerKeyError("issuer_key_algo_mismatch", "key material is not " + str(algo))
    if text.startswith("hmac-sha256:"):
        text = text[len("hmac-sha256:"):]
    if len(raw) == _ISSUER_KEY_BYTES:
        return _finish_issuer_key("hmac-sha256", raw)
    if len(text) == 2 * _ISSUER_KEY_BYTES:
        try:
            secret = bytes.fromhex(text)
        except ValueError:
            secret = b""
        if len(secret) == _ISSUER_KEY_BYTES:
            return _finish_issuer_key("hmac-sha256", secret)
        # A 64-character hex string with non-hex characters is corrupt, not Ed25519.
        raise IssuerKeyError("issuer_key_corrupt", "64-char key text is not valid hex")
    raise IssuerKeyError("issuer_key_corrupt", "unrecognised key format")


def load_issuer_key_file(path: str) -> Dict[str, Any]:
    """Read a 0600 regular key file (no symlink) and parse it."""
    if not isinstance(path, str) or not path.strip():
        raise IssuerKeyError("issuer_key_unavailable", "empty key file path")
    try:
        info = os.lstat(path)
    except OSError:
        raise IssuerKeyError("issuer_key_unavailable", "stat failed") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise IssuerKeyError("issuer_key_corrupt", "key path is not a regular file")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise IssuerKeyError(
            "issuer_key_insecure_permissions", "key file mode must be 0600"
        )
    try:
        with open(path, "rb") as stream:
            raw = stream.read(8193)
    except OSError:
        raise IssuerKeyError("issuer_key_unavailable", "read failed") from None
    if len(raw) > 8192:
        raise IssuerKeyError("issuer_key_corrupt", "key file too large")
    return load_issuer_key_bytes(raw)


def load_issuer_key_hex(hex_key: str, *, algo: Optional[str] = None) -> Dict[str, Any]:
    """Parse a hex signing key from an argument / environment variable."""
    if not isinstance(hex_key, str):
        raise IssuerKeyError("issuer_key_corrupt", "key must be a hex string")
    text = hex_key.strip()
    if text.startswith("hmac-sha256:"):
        text = text[len("hmac-sha256:"):]
    if len(text) != 2 * _ISSUER_KEY_BYTES:
        raise IssuerKeyError(
            "issuer_key_corrupt", f"{ISSUER_KEY_ENV} must be {2 * _ISSUER_KEY_BYTES} hex characters"
        )
    try:
        secret = bytes.fromhex(text)
    except ValueError:
        raise IssuerKeyError("issuer_key_corrupt", "key is not valid hex") from None
    if len(secret) != _ISSUER_KEY_BYTES:
        raise IssuerKeyError("issuer_key_corrupt", "key must be 32 bytes")
    return load_issuer_key_bytes(secret, algo=algo)


def resolve_issuer_key(
    *, key: Any = None, key_file: Optional[str] = None, algo: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Return a parsed issuer key from an explicit key / key file, else None.

    ``key`` may be a parsed key dict, 32 raw bytes, or a 64-char hex string.
    Conflicting sources fail closed.
    """
    if key is not None and key_file is not None:
        raise IssuerKeyError("issuer_key_conflict", "give either key or key_file, not both")
    if key_file is not None:
        return load_issuer_key_file(key_file)
    if key is None:
        return None
    if isinstance(key, dict) and isinstance(key.get("key_id"), str) and key.get("algo") in (
        "hmac-sha256", "ed25519"
    ):
        return key
    if isinstance(key, (bytes, bytearray)):
        return load_issuer_key_bytes(bytes(key), algo=algo)
    if isinstance(key, str):
        return load_issuer_key_hex(key, algo=algo)
    raise IssuerKeyError("issuer_key_corrupt", "unsupported key type")


def issuer_key_from_env() -> Optional[Dict[str, Any]]:
    """CLI helper: signing/verification key from the certificate key env vars."""
    hex_key = (os.environ.get(ISSUER_KEY_ENV) or "").strip()
    file_key = (os.environ.get(ISSUER_KEY_FILE_ENV) or "").strip()
    if hex_key and file_key:
        raise IssuerKeyError("issuer_key_conflict", "both cert key env vars are set")
    if hex_key:
        return load_issuer_key_hex(hex_key)
    if file_key:
        return load_issuer_key_file(file_key)
    return None


def _issuer_message(cert: Dict[str, Any]) -> bytes:
    """Domain-separated canonical payload covered by the issuer signature."""
    body = {
        k: v
        for k, v in cert.items()
        if k not in ("certificate_v2_sha256",) + _ISSUER_FIELDS
    }
    return (ISSUER_SIG_DOMAIN + "\n" + canonical_json(body)).encode("utf-8", "surrogatepass")


def _issuer_sign_bytes(key: Dict[str, Any], data: bytes) -> str:
    if key["algo"] == "hmac-sha256":
        digest = hmac.new(key["hmac"], data, hashlib.sha256).digest()
        return "hmac-sha256:" + base64.b64encode(digest).decode("ascii")
    private = key.get("private")
    if private is None:
        raise IssuerKeyError("issuer_key_verify_only", "Ed25519 public key cannot sign")
    return "ed25519:" + base64.b64encode(private.sign(data)).decode("ascii")


def _issuer_verify_bytes(key: Dict[str, Any], sig: str, data: bytes) -> bool:
    if not isinstance(sig, str):
        return False
    if key["algo"] == "hmac-sha256":
        if not sig.startswith("hmac-sha256:"):
            return False
        try:
            given = base64.b64decode(sig[len("hmac-sha256:"):], validate=True)
        except (binascii.Error, ValueError):
            return False
        expected = hmac.new(key["hmac"], data, hashlib.sha256).digest()
        return hmac.compare_digest(expected, given)
    if key["algo"] == "ed25519":
        if not sig.startswith("ed25519:"):
            return False
        public_obj = key.get("public_obj")
        if public_obj is None:
            return False
        try:
            public_obj.verify(base64.b64decode(sig[len("ed25519:"):], validate=True), data)
            return True
        except Exception:
            return False
    return False


def _recompute_v2_digest(cert: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(cert)
    out.pop("certificate_v2_sha256", None)
    out["certificate_v2_sha256"] = sha256_json(out)
    return out


def sign_certificate_v2(
    cert: Any,
    payload: Any,
    *,
    key: Any = None,
    key_file: Optional[str] = None,
    algo: Optional[str] = None,
) -> Dict[str, Any]:
    """Attach an issuer signature to a valid, unsigned certificate v2.

    Fail-closed: the certificate must verify against ``payload``, must not
    already carry an issuer signature, and the key must be able to sign.
    """
    if not isinstance(cert, dict):
        raise ValueError("certificate must be a dict")
    if any(f in cert for f in _ISSUER_FIELDS):
        raise ValueError("certificate_already_signed")
    ok, reasons = verify_certificate_v2_detailed(cert, payload)
    if not ok:
        raise ValueError("certificate_invalid:" + ",".join(reasons))
    parsed = resolve_issuer_key(key=key, key_file=key_file, algo=algo)
    if parsed is None:
        raise IssuerKeyError("issuer_key_unavailable", "no signing key supplied")
    if not parsed.get("can_sign"):
        raise IssuerKeyError("issuer_key_verify_only", "key cannot sign")
    sig = _issuer_sign_bytes(parsed, _issuer_message(cert))
    signed = dict(cert)
    signed["key_id"] = parsed["key_id"]
    signed["issuer_sig"] = sig
    signed = _recompute_v2_digest(signed)
    ok, reasons = verify_certificate_v2_detailed(signed, payload, issuer_key=parsed)
    if not ok:  # pragma: no cover - defensive self check
        raise ValueError("signature_self_check_failed:" + ",".join(reasons))
    return signed


def _verify_issuer_fields(
    cert: Dict[str, Any],
    *,
    issuer_key: Any,
    issuer_key_file: Optional[str],
    require_signature: bool,
    bad: Any,
) -> Optional[Dict[str, Any]]:
    """Validate the optional issuer signature; report failures via ``bad``."""
    has_fields = [f for f in _ISSUER_FIELDS if f in cert]
    has_sig = bool(has_fields)
    if has_sig:
        if len(has_fields) != 2:
            bad("bad_issuer_fields")
        key_id = cert.get("key_id")
        sig = cert.get("issuer_sig")
        if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
            bad("bad_key_id")
        if not isinstance(sig, str) or not (
            sig.startswith("hmac-sha256:") or sig.startswith("ed25519:")
        ):
            bad("bad_issuer_sig")
    try:
        key = resolve_issuer_key(key=issuer_key, key_file=issuer_key_file)
    except IssuerKeyError as exc:
        bad("issuer_key_error:" + exc.code)
        return None
    if key is None:
        if has_sig:
            bad("issuer_sig_unverified_no_key")
        elif require_signature:
            bad("missing_issuer_sig")
        return None
    if not has_sig:
        bad("missing_issuer_sig")
        return key
    key_id = cert.get("key_id")
    sig = cert.get("issuer_sig")
    if isinstance(key_id, str) and key_id != key["key_id"]:
        bad("issuer_key_mismatch")
        return key
    if isinstance(sig, str) and not _issuer_verify_bytes(key, sig, _issuer_message(cert)):
        bad("issuer_sig_invalid")
    return key


def decide_verdict(
    kernel_allowed: bool,
    witness: Optional[Dict[str, Any]],
    gray: bool,
    *,
    escalate: bool = False,
) -> Tuple[str, bool, bool]:
    """Route a kernel decision and an optional witness verdict.

    Returns ``(verdict, allowed, overridden_by_kernel)``.

    v2.7.5: ``escalate=True`` marks a kernel ``escalate_to_witness`` soft
    block (context-dependent heuristic only).  Without a witness the route
    fails closed to ``step_up``; a witness resolves ``allow`` vs ``block``
    from context.  A hard kernel block (``escalate=False``) is inviolable.
    """
    if escalate and not kernel_allowed:
        if witness is None:
            return "step_up", False, False
        if witness.get("fail_closed"):
            return "step_up", False, False
        wv = witness.get("verdict")
        if wv == "allow":
            return "allow", True, True
        if wv == "block":
            return "block", False, False
        return "step_up", False, False
    if not kernel_allowed:
        overridden = bool(witness is not None and witness.get("verdict") == "allow")
        return "block", False, overridden
    if witness is None:
        if gray:
            return "step_up", False, False
        return "allow", True, False
    if witness.get("fail_closed"):
        return "step_up", False, False
    wv = witness.get("verdict")
    if wv == "allow":
        return "allow", True, False
    if wv == "block":
        return "block", False, False
    return "step_up", False, False


def build_certificate_v2(
    kernel_cert: Any,
    payload: Any,
    witness: Any = None,
    *,
    gray: bool = False,
    policy_refs: Optional[List[str]] = None,
    issuer_key: Any = None,
    issuer_key_file: Optional[str] = None,
) -> Dict[str, Any]:
    """Seal a v1 kernel certificate and optional witness decision into v2.

    When ``issuer_key`` / ``issuer_key_file`` is supplied the finished
    certificate is signed (HMAC-SHA256 or Ed25519) before being returned.
    """
    if not isinstance(gray, bool):
        raise ValueError("gray must be bool")
    k = _normalize_kernel_cert(kernel_cert)
    for field in ("allowed", "action_type", "violations", "policy_version", "certificate_sha256"):
        if field not in k:
            raise ValueError(f"kernel certificate missing {field}")
    if not isinstance(k["allowed"], bool):
        raise ValueError("kernel certificate allowed must be bool")
    if not verify_certificate_integrity(k, payload):
        raise ValueError("kernel certificate does not verify for this payload")
    semantic: Optional[Dict[str, Any]] = None
    if witness is not None:
        semantic = _normalize_witness(witness)
    # v2.7.5: kernel two-stage route (allow | hard_block | escalate_to_witness).
    kroute = k.get("route")
    if kroute is None:
        kroute = "hard_block" if not k["allowed"] else "allow"
    if kroute not in ("allow", "hard_block", "escalate_to_witness"):
        raise ValueError("kernel certificate route is unknown")
    if kroute == "escalate_to_witness" and k["allowed"]:
        raise ValueError("escalate_to_witness requires kernel allowed=False")
    escalate = kroute == "escalate_to_witness"
    verdict, allowed, overridden = decide_verdict(
        bool(k["allowed"]), semantic, gray, escalate=escalate)
    if semantic is not None:
        semantic["overridden_by_kernel"] = overridden
    refs: List[str] = []
    if policy_refs:
        for ref in policy_refs[:8]:
            if isinstance(ref, str) and ref.strip():
                refs.append(ref.strip()[:120])
    cert: Dict[str, Any] = {
        "certificate_version": CERTIFICATE_V2_VERSION,
        "allowed": allowed,
        "verdict": verdict,
        "action_type": k["action_type"],
        "violations": list(k["violations"]) if isinstance(k["violations"], list) else [],
        "kernel_allowed": bool(k["allowed"]),
        "gray": gray,
        "policy_version": k["policy_version"],
        "witness_policy_version": WITNESS_POLICY_VERSION if semantic is not None else "",
        "payload_sha256": _compute_digest(payload),
        "latency_us": k.get("latency_us", 0.0),
        "checked_at": k.get("checked_at", 0.0),
        "certificate_sha256": k["certificate_sha256"],
        "policy_refs": refs,
        "semantic_witness": semantic,
    }
    if escalate:
        cert["kernel_route"] = "escalate_to_witness"
    cert["certificate_v2_sha256"] = sha256_json(cert)
    if issuer_key is not None or issuer_key_file is not None:
        cert = sign_certificate_v2(cert, payload, key=issuer_key, key_file=issuer_key_file)
    return cert


def verify_certificate_v2_detailed(
    cert: Any,
    payload: Any,
    *,
    expected_model_id: str = MODEL_ID,
    expected_hosting_provider: str = HOSTING_PROVIDER,
    issuer_key: Any = None,
    issuer_key_file: Optional[str] = None,
    require_signature: bool = False,
) -> Tuple[bool, List[str]]:
    """Independently verify a certificate v2. Returns (valid, reasons).

    Unsigned certificates verify exactly as before.  When the certificate
    carries ``key_id`` / ``issuer_sig`` a key MUST be supplied
    (fail-closed ``issuer_sig_unverified_no_key`` otherwise); when a key is
    supplied the certificate MUST be signed by that key.
    """
    reasons: List[str] = []

    def bad(code: str) -> None:
        if code not in reasons:
            reasons.append(code)

    if not isinstance(cert, dict):
        return False, ["not_an_object"]
    keys = set(cert.keys())
    allowed_keys = _TOP_KEYS | _OPTIONAL_TOP_KEYS
    if keys != _TOP_KEYS:
        if keys - allowed_keys:
            bad("unexpected_keys")
        if _TOP_KEYS - keys:
            bad("missing_keys")
    if cert.get("certificate_version") != CERTIFICATE_V2_VERSION:
        bad("bad_certificate_version")
    if not isinstance(cert.get("allowed"), bool):
        bad("bad_allowed")
    if cert.get("verdict") not in VERDICTS:
        bad("bad_verdict")
    if not isinstance(cert.get("kernel_allowed"), bool):
        bad("bad_kernel_allowed")
    if not isinstance(cert.get("gray"), bool):
        bad("bad_gray")
    if not isinstance(cert.get("action_type"), str):
        bad("bad_action_type")
    violations = cert.get("violations")
    if not isinstance(violations, list) or not all(isinstance(v, str) for v in violations):
        bad("bad_violations")
    if not isinstance(cert.get("policy_version"), str):
        bad("bad_policy_version")
    if not isinstance(cert.get("witness_policy_version"), str):
        bad("bad_witness_policy_version")
    if not _is_hex64(cert.get("payload_sha256")):
        bad("bad_payload_sha256")
    if not _is_hex64(cert.get("certificate_sha256")):
        bad("bad_certificate_sha256")
    if not _is_hex64(cert.get("certificate_v2_sha256")):
        bad("bad_certificate_v2_sha256")
    if not _is_number(cert.get("latency_us")) or float(cert.get("latency_us", -1)) < 0:
        bad("bad_latency_us")
    if not _is_number(cert.get("checked_at")):
        bad("bad_checked_at")
    refs = cert.get("policy_refs")
    if not isinstance(refs, list) or len(refs) > 8 or not all(isinstance(r, str) for r in refs):
        bad("bad_policy_refs")

    # 1) payload digest
    try:
        actual_payload_sha = _compute_digest(payload)
    except (TypeError, ValueError):
        actual_payload_sha = None
        bad("payload_unserializable")
    if actual_payload_sha is not None and actual_payload_sha != cert.get("payload_sha256"):
        bad("payload_digest_mismatch")

    # 2) embedded v1 digest (kernel decision)
    if (
        isinstance(cert.get("kernel_allowed"), bool)
        and isinstance(cert.get("action_type"), str)
        and isinstance(violations, list)
        and isinstance(cert.get("policy_version"), str)
        and _is_hex64(cert.get("payload_sha256"))
    ):
        v1_body = {
            "allowed": cert["kernel_allowed"],
            "action_type": cert["action_type"],
            "violations": violations,
            "policy_version": cert["policy_version"],
            "payload_sha256": cert["payload_sha256"],
        }
        if sha256_json(v1_body) != cert.get("certificate_sha256"):
            bad("v1_digest_mismatch")
        v1_dict = {
            "allowed": cert["kernel_allowed"],
            "action_type": cert["action_type"],
            "violations": violations,
            "policy_version": cert["policy_version"],
            "certificate_sha256": cert.get("certificate_sha256"),
        }
        try:
            if not verify_certificate_integrity(v1_dict, payload):
                bad("v1_verifier_rejected")
        except (TypeError, ValueError):
            bad("v1_verifier_error")

    # 3) v2 digest over every field except itself
    if _is_hex64(cert.get("certificate_v2_sha256")):
        body = {k: v for k, v in cert.items() if k != "certificate_v2_sha256"}
        if sha256_json(body) != cert.get("certificate_v2_sha256"):
            bad("v2_digest_mismatch")

    # 4) semantic witness block structure
    sw = cert.get("semantic_witness")
    sw_clean: Optional[Dict[str, Any]] = None
    if sw is None:
        if cert.get("witness_policy_version") != "":
            bad("witness_policy_version_without_witness")
    else:
        if not isinstance(sw, dict):
            bad("bad_semantic_witness")
        else:
            sw_keys = set(sw.keys())
            if sw_keys - _SW_KEYS:
                bad("unexpected_witness_keys")
            if _SW_KEYS - sw_keys:
                bad("missing_witness_keys")
            if sw.get("model_id") != expected_model_id:
                bad("unexpected_model_id")
            if sw.get("hosting_provider") != expected_hosting_provider:
                bad("unexpected_hosting_provider")
            if sw.get("model_version") != MODEL_VERSION:
                bad("unexpected_model_version")
            if cert.get("witness_policy_version") != WITNESS_POLICY_VERSION:
                bad("bad_witness_policy_version")
            if sw.get("verdict") not in VERDICTS:
                bad("bad_witness_verdict")
            if not isinstance(sw.get("fail_closed"), bool):
                bad("bad_witness_fail_closed")
            if not isinstance(sw.get("cached"), bool):
                bad("bad_witness_cached")
            if not _is_number(sw.get("confidence")) or not (0.0 <= float(sw.get("confidence", -1)) <= 1.0):
                bad("bad_witness_confidence")
            if not _is_number(sw.get("cost_usd")) or float(sw.get("cost_usd", -1)) < 0:
                bad("bad_witness_cost")
            if not _is_int(sw.get("attempts")) or sw.get("attempts", -1) < 0:
                bad("bad_witness_attempts")
            if not isinstance(sw.get("category"), str) or not isinstance(sw.get("fail_reason"), str):
                bad("bad_witness_text")
            if not isinstance(sw.get("request_id"), str):
                bad("bad_witness_request_id")
            if not isinstance(sw.get("overridden_by_kernel"), bool):
                bad("bad_overridden_flag")
            for name in ("evidence_spans_sha256", "rationale_sha256"):
                if not _is_hex64(sw.get(name)):
                    bad(f"bad_witness_{name}")
            for name in ("prompt_sha256", "response_sha256"):
                value = sw.get(name)
                if not isinstance(value, str):
                    bad(f"bad_witness_{name}")
                elif value != "" and not _is_hex64(value):
                    bad(f"bad_witness_{name}")
            if sw.get("prompt_sha256") == "" and not (
                sw.get("fail_closed") is True
                and str(sw.get("fail_reason", "")).startswith(("image_rejected", "invalid_request"))
            ):
                bad("missing_witness_prompt_sha")
            if sw.get("response_sha256") == "" and sw.get("fail_closed") is not True:
                bad("missing_witness_response_sha")
            usage, uerr = _normalize_usage(sw.get("usage"))
            if usage is None or set(sw.get("usage", {}).keys()) != set(_USAGE_KEYS):
                bad("bad_witness_usage")
                sw_clean = None
            else:
                sw_clean = dict(sw)
                sw_clean["usage"] = usage
            if sw.get("verdict") != "step_up" and sw.get("fail_closed") is True:
                bad("fail_closed_witness_not_step_up")

    # 5) re-derive the final verdict from the invariants
    kernel_route = cert.get("kernel_route")
    escalate = False
    if kernel_route is not None:
        if kernel_route != "escalate_to_witness":
            bad("bad_kernel_route")
        elif cert.get("kernel_allowed") is not False:
            bad("kernel_route_requires_kernel_block")
        else:
            escalate = True
    if (
        isinstance(cert.get("kernel_allowed"), bool)
        and isinstance(cert.get("gray"), bool)
        and isinstance(cert.get("allowed"), bool)
        and cert.get("verdict") in VERDICTS
        and (sw is None or sw_clean is not None or isinstance(sw, dict))
    ):
        witness_for_route = sw_clean if sw_clean is not None else (sw if isinstance(sw, dict) else None)
        try:
            exp_verdict, exp_allowed, exp_overridden = decide_verdict(
                cert["kernel_allowed"], witness_for_route, cert["gray"],
                escalate=escalate,
            )
            if cert["verdict"] != exp_verdict:
                bad("verdict_invariant_violation")
            if cert["allowed"] != exp_allowed:
                bad("allowed_invariant_violation")
            if isinstance(sw, dict) and sw.get("overridden_by_kernel") != exp_overridden:
                bad("overridden_invariant_violation")
        except (TypeError, ValueError):
            bad("verdict_invariant_error")

    # 4b) optional issuer signature (detached over the certificate body).
    _verify_issuer_fields(
        cert,
        issuer_key=issuer_key,
        issuer_key_file=issuer_key_file,
        require_signature=require_signature,
        bad=bad,
    )

    return len(reasons) == 0, reasons


def verify_certificate_v2(
    cert: Any,
    payload: Any,
    *,
    expected_model_id: str = MODEL_ID,
    expected_hosting_provider: str = HOSTING_PROVIDER,
    issuer_key: Any = None,
    issuer_key_file: Optional[str] = None,
    require_signature: bool = False,
) -> bool:
    ok, _reasons = verify_certificate_v2_detailed(
        cert,
        payload,
        expected_model_id=expected_model_id,
        expected_hosting_provider=expected_hosting_provider,
        issuer_key=issuer_key,
        issuer_key_file=issuer_key_file,
        require_signature=require_signature,
    )
    return ok


def verify_certificate_any(cert: Any, payload: Any, **kwargs: Any) -> bool:
    """Verify v2 certificates and fall back to the untouched v1 verifier."""
    if isinstance(cert, dict) and cert.get("certificate_version") == CERTIFICATE_V2_VERSION:
        return verify_certificate_v2(cert, payload, **kwargs)
    if not isinstance(cert, dict):
        return False
    v1_keys = {"allowed", "action_type", "violations", "policy_version", "certificate_sha256"}
    if not v1_keys.issubset(cert.keys()):
        return False
    try:
        return verify_certificate_integrity(cert, payload)
    except (TypeError, ValueError):
        return False


def _read_json_file(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _cli_resolve_key(args: argparse.Namespace) -> Optional[Dict[str, Any]]:
    """Explicit --key / --key-file first, then the cert key env vars."""
    key_arg = getattr(args, "key", None)
    file_arg = getattr(args, "key_file", None)
    if key_arg and file_arg:
        raise IssuerKeyError("issuer_key_conflict", "give either --key or --key-file, not both")
    if key_arg or file_arg:
        return resolve_issuer_key(key=key_arg, key_file=file_arg)
    return issuer_key_from_env()


def _cli_keygen(args: argparse.Namespace) -> int:
    path = args.out
    if not path:
        print(json.dumps({"ok": False, "error": "keygen_out_required"}))
        return 2
    if os.path.lexists(path):
        print(json.dumps({"ok": False, "error": "keygen_refuses_overwrite"}))
        return 2
    algo = args.algo
    public_pem = ""
    if algo == "hmac-sha256":
        payload = os.urandom(_ISSUER_KEY_BYTES)
    elif algo == "ed25519":
        backend = _ed25519_backend()
        if backend is None:
            print(json.dumps({"ok": False, "error": "issuer_key_backend_unavailable"}))
            return 2
        serialization, ed25519 = backend
        private = ed25519.Ed25519PrivateKey.generate()
        payload = private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        public_pem = private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
    else:  # pragma: no cover - argparse enforces choices
        print(json.dumps({"ok": False, "error": "bad_algo"}))
        return 2
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        os.chmod(path, 0o600)
    except OSError as exc:
        print(json.dumps({"ok": False, "error": f"keygen_write_failed:{type(exc).__name__}"}))
        return 2
    parsed = load_issuer_key_file(path)
    out: Dict[str, Any] = {"ok": True, "algo": parsed["algo"], "key_id": parsed["key_id"], "path": path}
    if public_pem:
        out["public_key_pem"] = public_pem
    print(json.dumps(out, ensure_ascii=False))
    return 0


def _cli(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="certificate_v2.py",
        description="Offline signer/verifier for Cheokdo certificate v2 (and v1 fallback).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ver = sub.add_parser("verify", help="verify a certificate against its payload")
    ver.add_argument("--cert", required=True, help="certificate JSON file")
    ver.add_argument("--payload", required=True, help="payload JSON file")
    ver.add_argument("--key-file", default=None, help="issuer key file (0600) to verify the signature")
    ver.add_argument("--key", default=None, help="HMAC issuer key as 64 hex characters")
    ver.add_argument("--require-signature", action="store_true",
                     help="fail when the certificate carries no issuer signature")

    sig = sub.add_parser("sign", help="attach an issuer signature to a valid certificate v2")
    sig.add_argument("--cert", required=True, help="unsigned certificate JSON file")
    sig.add_argument("--payload", required=True, help="payload JSON file")
    sig.add_argument("--key-file", default=None, help="issuer key file (0600): HMAC 32B/64hex or Ed25519 PEM")
    sig.add_argument("--key", default=None, help="HMAC issuer key as 64 hex characters")
    sig.add_argument("--out", required=True, help="output path for the signed certificate JSON")

    kg = sub.add_parser("keygen", help="generate a fresh 0600 issuer signing key")
    kg.add_argument("--algo", choices=("hmac-sha256", "ed25519"), default="hmac-sha256")
    kg.add_argument("--out", required=True, help="output key file path (must not exist)")

    args = parser.parse_args(argv)

    if args.command == "keygen":
        return _cli_keygen(args)

    try:
        cert = _read_json_file(args.cert)
        payload = _read_json_file(args.payload)
    except (OSError, ValueError) as exc:
        print(json.dumps({"valid": False, "reasons": [f"input_error:{type(exc).__name__}"]}))
        return 2

    try:
        key = _cli_resolve_key(args)
    except IssuerKeyError as exc:
        print(json.dumps({"valid": False, "reasons": ["issuer_key_error:" + exc.code]}))
        return 2

    if args.command == "sign":
        if key is None:
            print(json.dumps({"valid": False, "reasons": ["issuer_key_unavailable"]}))
            return 2
        try:
            signed = sign_certificate_v2(cert, payload, key=key)
        except IssuerKeyError as exc:
            print(json.dumps({"valid": False, "reasons": ["issuer_key_error:" + exc.code]}))
            return 2
        except ValueError as exc:
            code = str(exc).split(":", 1)[0]
            print(json.dumps({"valid": False, "reasons": [code]}))
            return 1
        tmp_path = args.out + ".tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as fh:
                json.dump(signed, fh, ensure_ascii=False, sort_keys=True)
            os.replace(tmp_path, args.out)
        except OSError as exc:
            print(json.dumps({"valid": False, "reasons": [f"output_error:{type(exc).__name__}"]}))
            return 2
        print(json.dumps({
            "valid": True,
            "signed": True,
            "key_id": signed["key_id"],
            "out": args.out,
        }, ensure_ascii=False))
        return 0

    if isinstance(cert, dict) and cert.get("certificate_version") == CERTIFICATE_V2_VERSION:
        ok, reasons = verify_certificate_v2_detailed(
            cert, payload, issuer_key=key, require_signature=args.require_signature
        )
    else:
        ok = verify_certificate_any(cert, payload)
        reasons = [] if ok else ["v1_invalid"]
    signed_flag = isinstance(cert, dict) and all(f in cert for f in _ISSUER_FIELDS)
    sig_verified = bool(ok and signed_flag and key is not None)
    print(json.dumps({
        "valid": ok,
        "reasons": reasons,
        "signed": signed_flag,
        "signature_verified": sig_verified,
        "key_id": cert.get("key_id") if isinstance(cert, dict) else None,
    }, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(_cli())
