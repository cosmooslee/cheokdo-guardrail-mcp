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

Offline CLI::

    python3 certificate_v2.py verify --cert cert.json --payload payload.json
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import asdict, is_dataclass
from typing import Any, Dict, List, Optional, Tuple

from mcp_server import _compute_digest, verify_certificate_integrity

from nebius_witness import (
    HOSTING_PROVIDER,
    MODEL_ID,
    MODEL_VERSION,
    WITNESS_POLICY_VERSION,
    sha256_json,
)

CERTIFICATE_V2_VERSION = "cheokdo-certificate-v2"
VERDICTS = ("allow", "block", "step_up")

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


def decide_verdict(
    kernel_allowed: bool, witness: Optional[Dict[str, Any]], gray: bool
) -> Tuple[str, bool, bool]:
    """Route a kernel decision and an optional witness verdict.

    Returns ``(verdict, allowed, overridden_by_kernel)``.
    """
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
) -> Dict[str, Any]:
    """Seal a v1 kernel certificate and optional witness decision into v2."""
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
    verdict, allowed, overridden = decide_verdict(bool(k["allowed"]), semantic, gray)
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
    cert["certificate_v2_sha256"] = sha256_json(cert)
    return cert


def verify_certificate_v2_detailed(
    cert: Any,
    payload: Any,
    *,
    expected_model_id: str = MODEL_ID,
    expected_hosting_provider: str = HOSTING_PROVIDER,
) -> Tuple[bool, List[str]]:
    """Independently verify a certificate v2. Returns (valid, reasons)."""
    reasons: List[str] = []

    def bad(code: str) -> None:
        if code not in reasons:
            reasons.append(code)

    if not isinstance(cert, dict):
        return False, ["not_an_object"]
    keys = set(cert.keys())
    if keys != _TOP_KEYS:
        if keys - _TOP_KEYS:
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
                cert["kernel_allowed"], witness_for_route, cert["gray"]
            )
            if cert["verdict"] != exp_verdict:
                bad("verdict_invariant_violation")
            if cert["allowed"] != exp_allowed:
                bad("allowed_invariant_violation")
            if isinstance(sw, dict) and sw.get("overridden_by_kernel") != exp_overridden:
                bad("overridden_invariant_violation")
        except (TypeError, ValueError):
            bad("verdict_invariant_error")

    return len(reasons) == 0, reasons


def verify_certificate_v2(
    cert: Any,
    payload: Any,
    *,
    expected_model_id: str = MODEL_ID,
    expected_hosting_provider: str = HOSTING_PROVIDER,
) -> bool:
    ok, _reasons = verify_certificate_v2_detailed(
        cert,
        payload,
        expected_model_id=expected_model_id,
        expected_hosting_provider=expected_hosting_provider,
    )
    return ok


def verify_certificate_any(cert: Any, payload: Any) -> bool:
    """Verify v2 certificates and fall back to the untouched v1 verifier."""
    if isinstance(cert, dict) and cert.get("certificate_version") == CERTIFICATE_V2_VERSION:
        return verify_certificate_v2(cert, payload)
    if not isinstance(cert, dict):
        return False
    v1_keys = {"allowed", "action_type", "violations", "policy_version", "certificate_sha256"}
    if not v1_keys.issubset(cert.keys()):
        return False
    try:
        return verify_certificate_integrity(cert, payload)
    except (TypeError, ValueError):
        return False


def _cli(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="certificate_v2.py",
        description="Offline verifier for Cheokdo certificate v2 (and v1 fallback).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    ver = sub.add_parser("verify", help="verify a certificate against its payload")
    ver.add_argument("--cert", required=True, help="certificate JSON file")
    ver.add_argument("--payload", required=True, help="payload JSON file")
    args = parser.parse_args(argv)
    try:
        with open(args.cert, "r", encoding="utf-8") as fh:
            cert = json.load(fh)
        with open(args.payload, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError) as exc:
        print(json.dumps({"valid": False, "reasons": [f"input_error:{type(exc).__name__}"]}))
        return 2
    if isinstance(cert, dict) and cert.get("certificate_version") == CERTIFICATE_V2_VERSION:
        ok, reasons = verify_certificate_v2_detailed(cert, payload)
    else:
        ok = verify_certificate_any(cert, payload)
        reasons = [] if ok else ["v1_invalid"]
    print(json.dumps({"valid": ok, "reasons": reasons}, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(_cli())
