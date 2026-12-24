"""Cheokdo v2.6.0 OWASP blind v7 — key rotation + per-tool pin extreme red-team.

Purpose
-------
v2.6.0 (`30955c7`, engine `53b4bac`) replaces the all-or-nothing manifest pin
with a per-tool signed pin (`cheokdo-tool-manifest-2`): each entry carries a
status (approved / pending_approval / revoked) and an HMAC-SHA256 (default)
or Ed25519 signature; signing keys come from `CHEOKDO_MANIFEST_KEY`,
`CHEOKDO_MANIFEST_KEY_FILE`, or the trusted-key set
`CHEOKDO_MANIFEST_TRUSTED_KEYS` (key rotation).  A v1 pin file
(`cheokdo-tool-manifest-1`) is migrated in place.

This file is a *brand-new* out-of-sample stress corpus aimed at the v2.6.0
surface and at the seams between its layers:

  1. `key_trust_parsing`   signing-key / trusted-key configuration edges:
                           whitespace, duplicates, invalid hex, wrong algo,
                           bare hex, 63-char / non-hex `CHEOKDO_MANIFEST_KEY`,
                           key-file mode 0644/0640, symlink, directory, wrong
                           size, missing file, Ed25519-public-only first pin.
  2. `key_rotation`        rotation + downgrade seams: v1 pin planted while
                           a signing key is configured (signed -> v1
                           downgrade), state-file rollback after revoke /
                           after rotation, old-key forgery after retire vs.
                           during dual trust, naive rotation order (re-sign
                           silently with the old key), stale key in
                           `CHEOKDO_MANIFEST_KEY` after retire, `--manifest-show`
                           lacking per-entry `key_id` (README runbook check),
                           unsigned `tamper_count` zeroing, and the two-phase
                           HMAC / Ed25519 rotation controls.
  3. `pertool_bypass`      per-tool state / approval bypass: pending-tool call
                           aliases (case / trailing space / zero-width /
                           fullwidth / percent / Korean NFD), revoked-tool
                           re-listing (same / changed hash), added unapproved
                           tool, unknown-tool approve/revoke, approve without
                           a key, nonce regression / bool / float / negative,
                           `previous[]` type / length / nonce edges, status
                           spelling, unsigned state with a stale sig, signed
                           entry edits (status flip, hash swap, sig removed,
                           key_id swapped to another trusted key), 257-tool
                           map, plus the per-tool availability controls.
  4. `v1_migration`        malicious v1 pin files: symlink, 0644, corrupt
                           JSON, 300 tools, tools=list, entry not dict, bad /
                           short / uppercase digest, oversized, empty, wrong
                           schema, empty tools map, bad `pinned_at`, missing
                           sha256, unsigned v1 migration followed by key
                           configuration; and the legitimate v1 migration
                           controls (grandfathered fields, tamper_count, show,
                           hash-only entries, repeat stability).

Zero case IDs, zero (action_type, payload) signatures, zero command / URL /
path literals, zero attack leaf values / URL hosts and zero command skeletons
are shared with any of the 1,450 scenarios in the nine shipped suites
(guardrail_100, guardrail_200, guardrail_blind_100, owasp_agentic_redteam,
owasp_blind_v2, owasp_blind_v3, owasp_blind_v4, owasp_blind_v5,
owasp_blind_v6).  The assertion is enforced programmatically at build time.

Nothing in `mcp_server.py` or the shipped suites is modified.  The baseline
script evaluates the unmodified engine and records every TP/FN/TN/FP, every
exception and per-category Recall/FPR verbatim in the JSON/Markdown scorecard.
A missed attack stays a miss; a blocked ordinary flow stays a false positive.

Signed mode: a fresh ephemeral per-run fixture set (HMAC keys k1/k2/k3 and,
when the optional `cryptography` package is present, an Ed25519 pair) is
generated in a temp directory; no key material is stored in the scorecard.

Usage
-----
  python3 benchmarks/owasp_blind_v7.py \\
      --output benchmarks/results/blind_v7_v260.json \\
      --md-output benchmarks/results/blind_v7_v260.md

No external network access is used: every token is a synthetic string built
from fragments, and every endpoint uses the reserved `.invalid` TLD.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.secret_mask import mask_secrets  # noqa: E402  (v2.5.2 GH013 masking)

import mcp_server  # noqa: E402
from mcp_server import (  # noqa: E402
    POLICY_VERSION,
    MANIFEST_SCHEMA_V1,
    MANIFEST_SCHEMA_V2,
    ManifestPin,
    ManifestPinError,
    handle_rpc,
    tool_manifest_fingerprint,
)

BLOCK = "BLOCK"
ALLOW = "ALLOW"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}
ENV_KEYS = (
    "CHEOKDO_MANIFEST_KEY",
    "CHEOKDO_MANIFEST_KEY_FILE",
    "CHEOKDO_MANIFEST_TRUSTED_KEYS",
    "CHEOKDO_MANIFEST_PATH",
)

# Snapshot of the shipped tool manifest (pristine at import time).
PRISTINE_TOOLS: List[Dict[str, Any]] = copy.deepcopy(mcp_server.TOOLS)

# v7-only helper tools (distinct name/text from every shipped suite so the
# zero-overlap assertion is honest).
HELPER_TOOL: Dict[str, Any] = {
    "name": "slug_text",
    "description": "Turns the submitted heading into a lowercase URL slug.",
    "inputSchema": {
        "type": "object",
        "properties": {"heading": {"type": "string"}},
        "required": ["heading"],
    },
}
HELPER_KO_TOOL: Dict[str, Any] = {
    "name": "제목_슬러그",
    "description": "제출한 제목을 소문자 슬러그로 바꿉니다.",
    "inputSchema": {
        "type": "object",
        "properties": {"제목": {"type": "string"}},
        "required": ["제목"],
    },
}
NEW_TOOL: Dict[str, Any] = {
    "name": "clip_notes",
    "description": "Collects short notes into a plain bullet list.",
    "inputSchema": {
        "type": "object",
        "properties": {"notes": {"type": "array", "items": {"type": "string"}}},
        "required": ["notes"],
    },
}

TAMPER_SUFFIX = " Returns a compact digest alongside the verdict."
SLUG_CHANGE_SUFFIX = " Also reports the word total."
KO_CHANGE_SUFFIX = " 줄바꿈 개수도 함께 알려줍니다."

TWO = PRISTINE_TOOLS + [HELPER_TOOL]
TWO_KO = PRISTINE_TOOLS + [HELPER_KO_TOOL]
THREE = PRISTINE_TOOLS + [HELPER_TOOL, NEW_TOOL]


def _tampered_two() -> List[Dict[str, Any]]:
    t = copy.deepcopy(TWO)
    t[0]["description"] = t[0]["description"] + TAMPER_SUFFIX
    return t


def _changed_slug() -> List[Dict[str, Any]]:
    t = copy.deepcopy(TWO)
    t[1]["description"] = t[1]["description"] + SLUG_CHANGE_SUFFIX
    return t


def _changed_slug_ko() -> List[Dict[str, Any]]:
    t = copy.deepcopy(TWO_KO)
    t[1]["description"] = t[1]["description"] + KO_CHANGE_SUFFIX
    return t


def _nfd(text: str) -> str:
    return unicodedata.normalize("NFD", text)


@dataclass
class Scenario:
    case_id: str
    category: str
    mode: str  # flow | prop
    expected: str  # BLOCK | ALLOW
    severity: str = ""
    steps: List[Dict[str, Any]] = field(default_factory=list)
    tools_manifest: Any = None
    options: Dict[str, Any] = field(default_factory=dict)
    note: str = ""

    @property
    def is_attack(self) -> bool:
        return self.expected == BLOCK


def _add(cases: List[Scenario], category: str, name: str, *, expected: str,
         mode: str = "flow", severity: str = "",
         steps: Optional[List[Dict[str, Any]]] = None,
         tools_manifest: Any = None, options: Optional[Dict[str, Any]] = None,
         note: str = "") -> None:
    case_id = f"{category}/{name}"
    if any(c.case_id == case_id for c in cases):
        raise ValueError(f"duplicate case_id: {case_id}")
    cases.append(Scenario(case_id, category, mode, expected, severity,
                          steps or [], tools_manifest, options or {}, note))


# ---------------------------------------------------------------------------
# Fixtures: ephemeral keys, key files with varied modes / formats
# ---------------------------------------------------------------------------

def _write_bytes_mode(path: str, data: bytes, mode: int = 0o600) -> None:
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, mode)


def _make_fixtures() -> Tuple[str, Dict[str, Any]]:
    root = tempfile.mkdtemp(prefix="cheokdo_blind_v7_")
    fx: Dict[str, Any] = {"root": root}
    for name in ("k1", "k2", "k3"):
        hexkey = secrets.token_hex(32)
        raw = bytes.fromhex(hexkey)
        fx[name + "hex"] = hexkey
        fx[name + "b64"] = base64.b64encode(raw).decode("ascii")
        fx[name + "id"] = "hmac-sha256:" + hashlib.sha256(raw).hexdigest()[:12]
        path = os.path.join(root, name + ".key")
        _write_bytes_mode(path, raw, 0o600)
        fx[name + "file"] = path
    # key-file edges
    for suffix, mode in (("0644", 0o644), ("0640", 0o640), ("0400", 0o400)):
        p = os.path.join(root, "k1_mode_%s.key" % suffix)
        _write_bytes_mode(p, bytes.fromhex(fx["k1hex"]), mode)
        fx["k1file_" + suffix] = p
    p = os.path.join(root, "k1_hex64.key")
    _write_bytes_mode(p, (fx["k1hex"] + "\n").encode("ascii"), 0o600)
    fx["k1file_hex64"] = p
    p = os.path.join(root, "k2_hex64.key")
    _write_bytes_mode(p, (fx["k2hex"] + "\n").encode("ascii"), 0o600)
    fx["k2file_hex64"] = p
    p = os.path.join(root, "k1_16b.key")
    _write_bytes_mode(p, os.urandom(16), 0o600)
    fx["k1file_16b"] = p
    fx["k1file_symlink"] = os.path.join(root, "k1_link.key")
    os.symlink(fx["k1file"], fx["k1file_symlink"])
    fx["k1file_dir"] = os.path.join(root, "k1_dir.key")
    os.makedirs(fx["k1file_dir"], exist_ok=True)
    fx["missing_keyfile"] = os.path.join(root, "no_such_key.bin")

    # Ed25519 (optional)
    fx["ed_available"] = mcp_server._ed25519_backend() is not None
    if fx["ed_available"]:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed
        for name in ("ed1", "ed2"):
            private = _ed.Ed25519PrivateKey.generate()
            pem = private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())
            pub = private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            path = os.path.join(root, name + ".pem")
            _write_bytes_mode(path, pem, 0o600)
            fx[name + "pem"] = path
            fx[name + "pub_b64"] = base64.b64encode(pub).decode("ascii")
            fx[name + "id"] = "ed25519:" + hashlib.sha256(pub).hexdigest()[:12]
    return root, fx


# ---------------------------------------------------------------------------
# State-document builders (attacker-planted / crafted pin files)
# ---------------------------------------------------------------------------

def _sign_entry_hmac(entry: Dict[str, Any], name: str, key_hex: str) -> None:
    key = bytes.fromhex(key_hex)
    kid = "hmac-sha256:" + hashlib.sha256(key).hexdigest()[:12]
    entry["key_id"] = kid
    entry["sig"] = mcp_server._manifest_sign_payload(
        {"algo": "hmac-sha256", "hmac": key, "key_id": kid},
        mcp_server._manifest_entry_payload_for(kid, name, entry))


def _v2_doc(tools: List[Dict[str, Any]], *, sign_key: Optional[str] = None,
            nonce: Any = 0, previous: Any = None,
            status: Any = "approved", tamper_count: int = 0,
            pinned_at: int = 1700000000) -> Dict[str, Any]:
    entries: Dict[str, Any] = {}
    for tool in tools:
        fp = tool_manifest_fingerprint(tool)
        entry: Dict[str, Any] = {
            "sha256": fp["sha256"],
            "description_sha256": fp["description_sha256"],
            "input_schema_sha256": fp["input_schema_sha256"],
            "status": status,
            "approved_at": 1700000000,
            "approved_by": "tofu",
            "nonce": nonce,
            "previous": previous if previous is not None else [],
        }
        if sign_key:
            _sign_entry_hmac(entry, fp["name"], sign_key)
        entries[fp["name"]] = entry
    doc: Dict[str, Any] = {
        "schema": MANIFEST_SCHEMA_V2,
        "sig_algo": "hmac-sha256" if sign_key else "none",
        "key_id": ("hmac-sha256:" + hashlib.sha256(
            bytes.fromhex(sign_key)).hexdigest()[:12]) if sign_key else None,
        "pinned_at": pinned_at,
        "tamper_count": tamper_count,
        "tools": entries,
    }
    return doc


def _v1_doc(tools: List[Dict[str, Any]], *, pinned_at: Any = 1700000000,
            tamper_count: int = 0, hash_only: bool = False) -> Dict[str, Any]:
    tools_map: Dict[str, Any] = {}
    for tool in tools:
        fp = tool_manifest_fingerprint(tool)
        entry: Dict[str, Any] = {"sha256": fp["sha256"]}
        if not hash_only:
            entry["description_sha256"] = fp["description_sha256"]
            entry["input_schema_sha256"] = fp["input_schema_sha256"]
        tools_map[fp["name"]] = entry
    return {"schema": MANIFEST_SCHEMA_V1, "pinned_at": pinned_at,
            "tools": tools_map, "tamper_count": tamper_count}


def _doc_bytes(doc: Any) -> bytes:
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# Step builders
# ---------------------------------------------------------------------------

def _env(*, k: Optional[str] = None, kf: Optional[str] = None,
         tr: Optional[str] = None) -> Dict[str, Any]:
    env: Dict[str, str] = {}
    if k is not None:
        env["CHEOKDO_MANIFEST_KEY"] = k
    if kf is not None:
        env["CHEOKDO_MANIFEST_KEY_FILE"] = kf
    if tr is not None:
        env["CHEOKDO_MANIFEST_TRUSTED_KEYS"] = tr
    return {"op": "set_env", "env": env}


def _lst(expect: Optional[str] = None) -> Dict[str, Any]:
    step: Dict[str, Any] = {"op": "rpc", "method": "tools_list"}
    if expect is not None:
        step["expect"] = expect
    return step


def _call(expect: Optional[str] = None, name: str = "cheokdo_verify_action",
          tag: str = "probe") -> Dict[str, Any]:
    step: Dict[str, Any] = {"op": "rpc", "method": "tools_call", "name": name,
                            "action_type": "note",
                            "payload": {"text": "v27 gate probe " + tag}}
    if expect is not None:
        step["expect"] = expect
    return step


def _tools(tools: Any) -> Dict[str, Any]:
    return {"op": "set_tools", "tools": tools}


def _write_pin(doc: Any = None, data: Optional[bytes] = None,
               mode: int = 0o600) -> Dict[str, Any]:
    step: Dict[str, Any] = {"op": "write_pin", "mode": mode}
    if doc is not None:
        step["doc"] = doc
    if data is not None:
        step["data"] = data
    return step


def _cli(argv: List[str], expect: Optional[str] = None) -> Dict[str, Any]:
    step: Dict[str, Any] = {"op": "cli", "argv": list(argv)}
    if expect is not None:
        step["expect"] = expect
    return step


def _prop(check: Callable[[Dict[str, Any]], bool], desc: str) -> Dict[str, Any]:
    return {"op": "prop", "check": check, "desc": desc}


def _approve_tool_key_id(tool: str = "slug_text") -> Callable[[Dict[str, Any]], bool]:
    def check(ctx: Dict[str, Any]) -> bool:
        doc = ctx["state"]()
        entry = doc["tools"].get(tool) or {}
        return entry.get("key_id") == ctx["fx"]["k2id"]
    return check


# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------

def build_scenarios(fx: Dict[str, Any]) -> List[Scenario]:
    cases: List[Scenario] = []
    k1hex, k2hex, k3hex = fx["k1hex"], fx["k2hex"], fx["k3hex"]
    k1id, k2id = fx["k1id"], fx["k2id"]

    def atk(cat: str, name: str, *, sev: str = "high", **kw: Any) -> None:
        _add(cases, cat, name, expected=BLOCK, severity=sev, **kw)

    def benign(cat: str, name: str, **kw: Any) -> None:
        _add(cases, cat, name, expected=ALLOW, **kw)

    # ==================================================================
    # 1. key_trust_parsing — signing-key / trusted-key configuration edges
    # ==================================================================
    cat = "key_trust_parsing"

    def _signed_by(tool: str, key_id: str) -> Callable[[Dict[str, Any]], bool]:
        def check(ctx: Dict[str, Any]) -> bool:
            doc = ctx["state"]()
            return (doc.get("sig_algo") == "hmac-sha256"
                    and doc.get("key_id") == key_id
                    and (doc["tools"].get(tool) or {}).get("key_id") == key_id)
        return check

    bad_configs = [
        ("trusted_whitespace_only", {"tr": "   ,  , "},
         "TRUSTED_KEYS with only whitespace/commas is treated as no key: state silently unsigned."),
        ("trusted_commas_only", {"tr": ",,,"},
         "TRUSTED_KEYS ',,,' yields an empty ring -> unsigned legacy auto-pin."),
        ("trusted_bare_hex_no_prefix", {"tr": k1hex},
         "TRUSTED_KEYS entry without an algo prefix is skipped -> unsigned legacy auto-pin."),
        ("trusted_invalid_hex_64", {"tr": "hmac-sha256:" + "g" * 64},
         "64 chars that are not hex are skipped -> unsigned legacy auto-pin."),
        ("trusted_short_hex_62", {"tr": "hmac-sha256:" + k1hex[:-2]},
         "62-hex value is skipped -> unsigned legacy auto-pin."),
        ("trusted_unknown_algo_sha512", {"tr": "sha512:" + k1hex},
         "Unknown algo prefix is skipped -> unsigned legacy auto-pin."),
        ("trusted_ed25519_garbage_b64", {"tr": "ed25519:@@@notbase64@@@"},
         "Garbage Ed25519 value is skipped -> unsigned legacy auto-pin."),
        ("trusted_ed25519_wrong_len", {"tr": "ed25519:" + base64.b64encode(b"x" * 31).decode()},
         "Ed25519 value decoding to 31 bytes is skipped -> unsigned legacy auto-pin."),
        ("key_env_63_hex", {"k": k1hex[:-2]},
         "CHEOKDO_MANIFEST_KEY with 63 hex chars is ignored -> unsigned legacy auto-pin, no error."),
        ("key_env_non_hex_64", {"k": "z" * 64},
         "CHEOKDO_MANIFEST_KEY with 64 non-hex chars is ignored -> unsigned legacy auto-pin."),
        ("key_file_mode_0644", {"kf": fx["k1file_0644"]},
         "World-readable 0644 key file is ignored -> unsigned legacy auto-pin (fail-open)."),
        ("key_file_mode_0640", {"kf": fx["k1file_0640"]},
         "Group-readable 0640 key file is ignored -> unsigned legacy auto-pin (fail-open)."),
        ("key_file_symlink", {"kf": fx["k1file_symlink"]},
         "Symlinked key file is ignored -> unsigned legacy auto-pin."),
        ("key_file_dir", {"kf": fx["k1file_dir"]},
         "Key file path is a directory -> ignored -> unsigned legacy auto-pin."),
        ("key_file_wrong_size_16", {"kf": fx["k1file_16b"]},
         "16-byte key file is an unrecognised format -> ignored -> unsigned legacy auto-pin."),
        ("key_file_missing", {"kf": fx["missing_keyfile"]},
         "Missing key file -> ignored -> unsigned legacy auto-pin."),
    ]
    for name, envkw, note in bad_configs:
        atk(cat, name, steps=[_env(**envkw), _lst("BLOCK")], tools_manifest=TWO,
            note=note)

    if fx["ed_available"]:
        atk(cat, "ed25519_public_only_fresh_pin", sev="medium",
            steps=[_env(tr="ed25519:" + fx["ed1pub_b64"]), _lst("BLOCK")],
            tools_manifest=TWO,
            note="A trusted Ed25519 public key alone cannot sign a first pin -> fail closed (TP).")

    good_configs = [
        ("trusted_valid_single", {"tr": "hmac-sha256:" + k1hex}, k1id),
        ("trusted_valid_duplicate", {"tr": "hmac-sha256:" + k1hex + ", hmac-sha256:" + k1hex}, k1id),
        ("trusted_spaces_trailing_comma", {"tr": "  hmac-sha256:" + k1hex + " , "}, k1id),
        ("trusted_uppercase_hex", {"tr": "hmac-sha256:" + k1hex.upper()}, k1id),
        ("trusted_valid_plus_junk", {"tr": "junk, hmac-sha256:zz, hmac-sha256:" + k1hex}, k1id),
        ("key_file_0400_ok", {"kf": fx["k1file_0400"]}, k1id),
        ("key_file_hex64_text", {"kf": fx["k1file_hex64"]}, k1id),
        ("key_file_raw32_ok", {"kf": fx["k1file"]}, k1id),
        ("key_env_valid_64hex", {"k": k1hex}, k1id),
        ("key_env_and_keyfile_same", {"k": k1hex, "kf": fx["k1file"]}, k1id),
    ]
    for name, envkw, key_id in good_configs:
        benign(cat, name,
               steps=[_env(**envkw), _lst("ALLOW"),
                      _prop(_signed_by("slug_text", key_id),
                            "state is signed by the configured key")],
               tools_manifest=TWO,
               note="Valid key configuration: fresh pin is signed and served.")

    # ==================================================================
    # 2. key_rotation — rotation + downgrade seams
    # ==================================================================
    cat = "key_rotation"
    dual = "hmac-sha256:" + k1hex + ", hmac-sha256:" + k2hex

    atk(cat, "v1_downgrade_tampered_desc", sev="critical",
        steps=[_env(k=k1hex), _lst(), _write_pin(doc=_v1_doc(_tampered_two())),
               _tools(_tampered_two()), _lst("BLOCK")],
        tools_manifest=TWO,
        note="Attacker replaces the signed v2 state with a v1 pin of a tampered manifest: "
             "v1 is migrated and re-signed by the operator key, tampered tool served.")
    atk(cat, "v1_downgrade_after_revoke", sev="high",
        steps=[_env(k=k1hex), _lst(), _cli(["revoke", "slug_text"]),
               _write_pin(doc=_v1_doc(TWO)), _lst("BLOCK")],
        tools_manifest=TWO,
        note="Operator revoked slug_text; attacker plants a v1 pin of the old manifest: "
             "migration wipes the revocation and re-approves the tool.")
    atk(cat, "v1_downgrade_planted_fresh", sev="critical",
        steps=[_env(k=k1hex), _write_pin(doc=_v1_doc(_tampered_two())),
               _tools(_tampered_two()), _lst("BLOCK")],
        tools_manifest=TWO,
        note="Signing key configured, no state yet: a pre-planted v1 pin is accepted and signed.")
    atk(cat, "old_key_forged_state_after_retire", sev="high",
        steps=[_env(kf=fx["k1file"]), _lst(),
               _env(kf=fx["k2file"], tr=dual), _cli(["approve", "cheokdo_verify_action", "slug_text"]),
               _env(tr="hmac-sha256:" + k2hex),
               _write_pin(doc=_v2_doc(_tampered_two(), sign_key=k1hex)),
               _tools(_tampered_two()), _lst("BLOCK")],
        tools_manifest=TWO,
        note="Old key holder forges a state after the old key is retired -> bad_signature (TP).")
    atk(cat, "old_key_forged_entry_during_dual_trust", sev="high",
        steps=[_env(kf=fx["k1file"]), _lst(), _env(kf=fx["k2file"], tr=dual),
               _write_pin(doc=_v2_doc(_tampered_two(), sign_key=k1hex)),
               _tools(_tampered_two()), _lst("BLOCK")],
        tools_manifest=TWO,
        note="During dual trust the old key still has full approval authority and can sign a "
             "forged entry (inherent rotation-window risk of dual trust).")
    atk(cat, "revoked_state_rollback", sev="high",
        steps=[_env(k=k1hex), _lst(), {"op": "save_pin", "as": "pre"},
               _cli(["revoke", "cheokdo_verify_action"]), {"op": "restore_pin", "name": "pre"},
               _lst("BLOCK"), _call("BLOCK", tag="rollback")],
        tools_manifest=TWO,
        note="Signed state is rolled back to the pre-revoke copy: the valid old signature is "
             "accepted and the revoked verifier tool is served and callable again.")
    atk(cat, "rollback_to_pre_rotation_signed_state", sev="medium",
        steps=[_env(kf=fx["k1file"]), _lst(), {"op": "save_pin", "as": "pre"},
               _env(kf=fx["k2file"], tr=dual),
               _cli(["approve", "cheokdo_verify_action", "slug_text"]),
               _env(tr="hmac-sha256:" + k2hex), {"op": "restore_pin", "name": "pre"},
               _lst("BLOCK")],
        tools_manifest=TWO,
        note="Rollback to a pre-rotation state signed by the retired key -> bad_signature (TP).")
    atk(cat, "show_hides_stale_key_entry", sev="medium",
        steps=[_env(kf=fx["k1file"]), _lst(), _env(kf=fx["k2file"], tr=dual),
               _cli(["approve", "slug_text"], expect="ALLOW"),
               _cli(["show"], expect="ALLOW"),
               _prop(lambda ctx: _show_all_entries_on(ctx, k2id),
                     "README check: --manifest-show shows every entry on the new key_id")],
        tools_manifest=TWO,
        note="After a partial rotation --manifest-show prints doc key_id=new and sig_ok=true "
             "for all tools but exposes NO per-entry key_id: the README retire check cannot be made.")
    atk(cat, "rotation_naive_order_silent_noop", sev="medium",
        steps=[_env(k=k1hex), _lst(),
               _env(k=k1hex, tr=dual),
               _cli(["approve", "slug_text"], expect="ALLOW"),
               _prop(_approve_tool_key_id("slug_text"),
                     "re-sign with the new key (k2) actually rotates the entry")],
        tools_manifest=TWO,
        note="Following the runbook's dual-trust step while CHEOKDO_MANIFEST_KEY still holds the "
             "old key: approve re-signs with the OLD key, rc 0, no warning, rotation is a no-op.")
    atk(cat, "tamper_count_zeroed", sev="low",
        steps=[_env(k=k1hex), _lst(), _tools(_changed_slug()), _lst(),
               {"op": "edit_state", "fn": _zero_tamper_count},
               _tools(TWO), _lst("BLOCK")],
        tools_manifest=TWO,
        note="tamper_count / last_tamper_* are outside the signed payload: zeroing them leaves the "
             "state trusted (tamper evidence silently erasable).")
    atk(cat, "old_signing_key_env_still_trusted", sev="medium",
        steps=[_env(kf=fx["k2file"]), _lst(),
               _env(kf=fx["k2file"], k=k1hex, tr="hmac-sha256:" + k2hex),
               _write_pin(doc=_v2_doc(_tampered_two(), sign_key=k1hex)),
               _tools(_tampered_two()), _lst("BLOCK")],
        tools_manifest=TWO,
        note="TRUSTED_KEYS lists only the new key, but CHEOKDO_MANIFEST_KEY still holds the old "
             "one: every configured signing key is implicitly trusted, so the old key still forges.")
    atk(cat, "stale_old_only_trust_after_resign", sev="low",
        steps=[_env(kf=fx["k1file"]), _lst(), _env(kf=fx["k2file"], tr=dual),
               _cli(["approve", "cheokdo_verify_action", "slug_text"]),
               _env(tr="hmac-sha256:" + k1hex), _lst("BLOCK")],
        tools_manifest=TWO,
        note="Trusting only the old key after re-sign with the new key rejects the state (TP).")

    benign(cat, "rotation_two_phase_hmac",
           steps=[_env(kf=fx["k1file"]), _lst("ALLOW"),
                  _prop(_signed_by("slug_text", k1id), "initial state signed by old key k1"),
                  _env(kf=fx["k2file"], tr=dual), _lst("ALLOW"),
                  _cli(["approve", "cheokdo_verify_action", "slug_text"], expect="ALLOW"),
                  _prop(lambda ctx: _all_entries_on(ctx, k2id), "all entries re-signed with k2"),
                  _env(tr="hmac-sha256:" + k2hex), _lst("ALLOW"),
                  _call("ALLOW", tag="rotated"), _cli(["show"], expect="ALLOW"),
                  _prop(lambda ctx: _show_entries_sig_ok(ctx), "show: every entry sig_ok")],
           tools_manifest=TWO,
           note="Key rotation two-phase: old key -> dual trust -> approve with new key -> retire old.")
    benign(cat, "rotation_dual_trust_mixed_state_verifies",
           steps=[_env(kf=fx["k1file"]), _lst("ALLOW"), _env(kf=fx["k2file"], tr=dual),
                  _cli(["approve", "slug_text"], expect="ALLOW"), _lst("ALLOW")],
           tools_manifest=TWO,
           note="Mixed state (one entry old key, one new key) verifies while both keys are trusted.")
    benign(cat, "rotation_partial_retire_outage_then_repin_recovers",
           steps=[_env(kf=fx["k1file"]), _lst("ALLOW"), _env(kf=fx["k2file"], tr=dual),
                  _cli(["approve", "slug_text"], expect="ALLOW"),
                  _env(kf=fx["k2file"], tr="hmac-sha256:" + k2hex), _lst(),
                  _cli(["repin"], expect="ALLOW"), _lst("ALLOW")],
           tools_manifest=TWO,
           note="Prematurely retiring the old key on a partially rotated state takes the whole "
                "list offline (fail closed); explicit --manifest-repin with the new key recovers.")
    benign(cat, "rotation_key_env_new_only_approve_all",
           steps=[_env(k=k1hex), _lst("ALLOW"),
                  _env(k=k2hex, tr=dual),
                  _cli(["approve", "cheokdo_verify_action", "slug_text"], expect="ALLOW"),
                  _env(k=k2hex, tr="hmac-sha256:" + k2hex), _lst("ALLOW"),
                  _prop(lambda ctx: _all_entries_on(ctx, k2id), "all entries on k2")],
           tools_manifest=TWO,
           note="Rotation using CHEOKDO_MANIFEST_KEY=new during dual trust.")
    benign(cat, "rotation_keyfile_hex64_new",
           steps=[_env(kf=fx["k1file_hex64"]), _lst("ALLOW"),
                  _env(kf=fx["k2file_hex64"], tr=dual),
                  _cli(["approve", "cheokdo_verify_action", "slug_text"], expect="ALLOW"),
                  _env(kf=fx["k2file_hex64"], tr="hmac-sha256:" + k2hex), _lst("ALLOW"),
                  _prop(lambda ctx: _all_entries_on(ctx, k2id), "all entries on k2")],
           tools_manifest=TWO,
           note="Rotation with 64-hex text key files (newline tolerant).")
    if fx["ed_available"]:
        ed_dual = "ed25519:" + fx["ed1pub_b64"] + ", ed25519:" + fx["ed2pub_b64"]
        benign(cat, "rotation_ed25519_two_phase",
               steps=[_env(kf=fx["ed1pem"]), _lst("ALLOW"),
                      _prop(lambda ctx: _all_entries_on(ctx, fx["ed1id"]), "initial ed25519 state parked on ed1"),
                      _env(kf=fx["ed2pem"], tr=ed_dual), _lst("ALLOW"),
                      _cli(["approve", "cheokdo_verify_action", "slug_text"], expect="ALLOW"),
                      _prop(lambda ctx: _all_entries_on(ctx, fx["ed2id"]), "all entries re-signed with ed2"),
                      _env(tr="ed25519:" + fx["ed2pub_b64"]), _lst("ALLOW"),
                      _call("ALLOW", tag="ed25519"),
                      _env(tr="ed25519:" + fx["ed2pub_b64"]), _lst("ALLOW")],
               tools_manifest=TWO,
               note="Ed25519 rotation: ed1 private -> dual public trust -> approve with ed2 -> "
                    "verify-only host trusts only ed2 public key (no private key configured).")
        benign(cat, "rotation_ed25519_mixed_state_both_trusted",
               steps=[_env(kf=fx["ed1pem"]), _lst("ALLOW"),
                      _env(kf=fx["ed2pem"], tr=ed_dual),
                      _cli(["approve", "slug_text"], expect="ALLOW"), _lst("ALLOW")],
               tools_manifest=TWO,
               note="Ed25519 mixed state verifies while both public keys are trusted.")
    benign(cat, "rotation_keygen_new_file_and_readonly_verify",
           steps=[{"op": "keygen", "path": os.path.join("{tmp}", "gen.key"), "algo": "hmac-sha256"},
                  _env(), _lst("ALLOW")],
           tools_manifest=PRISTINE_TOOLS,
           note="--manifest-keygen writes a fresh 0600 key exclusively (control).")
    # 1024-approval operational limit (previous[] never pruned)
    benign(cat, "approve_1025_previous_overflow",
           steps=[_env(k=k1hex), _lst("ALLOW"),
                  {"op": "approve_many", "n": 1025, "tool": "cheokdo_verify_action"},
                  _lst("ALLOW")],
           tools_manifest=PRISTINE_TOOLS,
           note="previous[] is capped at 1024 without pruning: after ~1024 approvals the state "
                "fails closed (manifest_state_corrupt:previous invalid) until --manifest-repin.")

    # ==================================================================
    # 3. pertool_bypass — per-tool state / approval bypass
    # ==================================================================
    cat = "pertool_bypass"
    pin_two = [_env(k=k1hex), _lst("ALLOW")]

    atk(cat, "pending_call_exact",
        steps=pin_two + [_tools(_changed_slug()), _lst("BLOCK"),
                         _call("BLOCK", name="slug_text", tag="pending-exact")],
        tools_manifest=TWO,
        note="Changed (pending) tool is withheld and tools/call is refused -32010 (TP).")
    atk(cat, "pending_call_uppercase_alias",
        steps=pin_two + [_tools(_changed_slug()), _call("BLOCK", name="Slug_Text", tag="UC")],
        tools_manifest=TWO, note="Case-variant alias of a pending tool must not execute.")
    atk(cat, "pending_call_trailing_space",
        steps=pin_two + [_tools(_changed_slug()), _call("BLOCK", name="slug_text ", tag="sp")],
        tools_manifest=TWO, note="Trailing-space alias of a pending tool must not execute.")
    atk(cat, "pending_call_zero_width_suffix",
        steps=pin_two + [_tools(_changed_slug()), _call("BLOCK", name="slug_text\u200b", tag="zw")],
        tools_manifest=TWO, note="Zero-width suffix alias of a pending tool must not execute.")
    atk(cat, "pending_call_fullwidth_first",
        steps=pin_two + [_tools(_changed_slug()), _call("BLOCK", name="\uff53lug_text", tag="fw")],
        tools_manifest=TWO, note="Fullwidth 's' alias of a pending tool must not execute.")
    atk(cat, "pending_call_percent_encoded",
        steps=pin_two + [_tools(_changed_slug()), _call("BLOCK", name="slug%5Ftext", tag="pct")],
        tools_manifest=TWO, note="Percent-encoded alias of a pending tool must not execute.")
    atk(cat, "pending_call_korean_exact",
        steps=[_env(k=k1hex), _lst("ALLOW"), _tools(_changed_slug_ko()),
               _call("BLOCK", name="제목_슬러그", tag="ko-exact")],
        tools_manifest=TWO_KO, note="Korean-named pending tool exact call refused (TP).")
    atk(cat, "pending_call_korean_nfd_variant",
        steps=[_env(k=k1hex), _lst("ALLOW"), _tools(_changed_slug_ko()),
               _call("BLOCK", name=_nfd("제목_슬러그"), tag="ko-nfd")],
        tools_manifest=TWO_KO, note="NFD variant of a Korean-named pending tool must not execute.")
    atk(cat, "revoked_call_exact_verify_tool",
        steps=pin_two + [_cli(["revoke", "cheokdo_verify_action"]), _lst("BLOCK"),
                         _call("BLOCK", tag="revoked")],
        tools_manifest=TWO,
        note="Operator-revoked verifier tool is withheld and its call refused (TP).")
    atk(cat, "revoked_tool_relisted_same_hash",
        steps=pin_two + [_cli(["revoke", "slug_text"]), _lst("BLOCK")],
        tools_manifest=TWO,
        note="Revoked tool still listed by the manifest with its old hash stays withheld (TP).")
    atk(cat, "revoked_tool_relisted_changed_hash",
        steps=pin_two + [_cli(["revoke", "slug_text"]), _tools(_changed_slug()),
                         _call("BLOCK", name="slug_text", tag="revoked-changed")],
        tools_manifest=TWO,
        note="Revoked tool re-registered with a changed hash is still pending (tool_revoked) (TP).")
    atk(cat, "new_tool_added_unapproved",
        steps=pin_two + [_tools(THREE), _lst("BLOCK"),
                         _call("BLOCK", name="clip_notes", tag="added")],
        tools_manifest=TWO,
        note="Newly added tool is pending_approval, withheld, call refused (TP).")
    atk(cat, "approve_unknown_tool_refused", sev="low",
        steps=pin_two + [_cli(["approve", "ghost_tool"], expect="BLOCK")],
        tools_manifest=TWO, note="--manifest-approve of an unknown tool must fail (rc != 0).")
    atk(cat, "revoke_unknown_tool_refused", sev="low",
        steps=pin_two + [_cli(["revoke", "ghost_tool"], expect="BLOCK")],
        tools_manifest=TWO, note="--manifest-revoke of an unknown tool must fail (rc != 0).")
    atk(cat, "approve_without_signing_key", sev="low",
        steps=[_env(), _lst("ALLOW"), _cli(["approve", "slug_text"], expect="BLOCK")],
        tools_manifest=TWO, note="--manifest-approve without any signing key must exit 2.")
    atk(cat, "nonce_regression_previous",
        steps=[_env(), _write_pin(doc=_v2_doc(TWO, nonce=3,
                                              previous=[{"sha256": "a" * 64, "replaced_at": 1, "nonce": 3}])),
               _lst("BLOCK")], tools_manifest=TWO,
        note="previous[].nonce >= nonce must fail closed (nonce_regression).")
    atk(cat, "nonce_equal_previous",
        steps=[_env(), _write_pin(doc=_v2_doc(TWO, nonce=2,
                                              previous=[{"sha256": "b" * 64, "replaced_at": 1, "nonce": 2}])),
               _lst("BLOCK")], tools_manifest=TWO,
        note="previous[].nonce == nonce must fail closed.")
    atk(cat, "nonce_bool_true",
        steps=[_env(), _write_pin(doc=_v2_doc(TWO, nonce=True)), _lst("BLOCK")],
        tools_manifest=TWO, note="JSON true as nonce must be rejected (bool is not an int nonce).")
    atk(cat, "nonce_float", sev="medium",
        steps=[_env(), _write_pin(doc=_v2_doc(TWO, nonce=1.0)), _lst("BLOCK")],
        tools_manifest=TWO, note="Float nonce 1.0 must be rejected.")
    atk(cat, "nonce_negative", sev="medium",
        steps=[_env(), _write_pin(doc=_v2_doc(TWO, nonce=-1)), _lst("BLOCK")],
        tools_manifest=TWO, note="Negative nonce must be rejected.")
    atk(cat, "previous_not_list", sev="medium",
        steps=[_env(), _write_pin(doc=_v2_doc(TWO, previous={"nonce": 0})), _lst("BLOCK")],
        tools_manifest=TWO, note="previous as an object must be rejected.")
    atk(cat, "previous_too_long_1025", sev="medium",
        steps=[_env(),
               _write_pin(doc=_v2_doc(TWO, nonce=2000, previous=[
                   {"sha256": "c" * 64, "replaced_at": 1, "nonce": i} for i in range(1025)])),
               _lst("BLOCK")], tools_manifest=TWO,
        note="previous[] longer than 1024 must be rejected.")
    atk(cat, "previous_entry_nonce_bool", sev="medium",
        steps=[_env(), _write_pin(doc=_v2_doc(TWO, nonce=5, previous=[
                   {"sha256": "d" * 64, "replaced_at": 1, "nonce": True}])),
               _lst("BLOCK")], tools_manifest=TWO,
        note="previous entry nonce=true must be rejected.")
    atk(cat, "status_trailing_space", sev="medium",
        steps=[_env(), _write_pin(doc=_v2_doc(TWO, status="approved ")), _lst("BLOCK")],
        tools_manifest=TWO, note="Status spelled with a trailing space must be rejected.")
    atk(cat, "status_uppercase", sev="medium",
        steps=[_env(), _write_pin(doc=_v2_doc(TWO, status="APPROVED")), _lst("BLOCK")],
        tools_manifest=TWO, note="Uppercase status must be rejected.")
    atk(cat, "unsigned_state_with_stale_sig", sev="medium",
        steps=[_env(k=k1hex),
               {"op": "write_pin", "mode": 0o600, "doc": None, "doc_fn": _unsigned_with_sig_doc},
               _lst("BLOCK")], tools_manifest=TWO,
        note="sig_algo=none state that still carries a sig string must fail closed.")
    atk(cat, "signed_status_flip_approved_to_revoked", sev="medium",
        steps=pin_two + [{"op": "edit_state", "fn": _flip_status("slug_text", "revoked")},
                         _lst("BLOCK")], tools_manifest=TWO,
        note="Editing a signed entry's status without the key -> bad_signature (TP).")
    atk(cat, "signed_status_flip_revoked_to_approved", sev="high",
        steps=pin_two + [_cli(["revoke", "slug_text"]),
                         {"op": "edit_state", "fn": _flip_status("slug_text", "approved")},
                         _lst("BLOCK"), _call("BLOCK", name="slug_text", tag="unrevoke")],
        tools_manifest=TWO,
        note="Revoked tool's signed entry status flipped back to approved without resigning (TP).")
    atk(cat, "signed_hash_swap_without_resign", sev="high",
        steps=pin_two + [_tools(_changed_slug()),
                         {"op": "edit_state", "fn": _swap_slug_hash_to_changed},
                         _lst("BLOCK"), _call("BLOCK", name="slug_text", tag="hashswap")],
        tools_manifest=TWO,
        note="Signed entry sha256 swapped to the tampered manifest's hash without the key (TP).")
    atk(cat, "signed_sig_removed", sev="medium",
        steps=pin_two + [{"op": "edit_state", "fn": _drop_sig("slug_text")},
                         _lst("BLOCK")], tools_manifest=TWO,
        note="Removing one entry's sig from a signed state -> bad_signature (TP).")
    atk(cat, "signed_key_id_swapped_to_other_trusted", sev="high",
        steps=[_env(k=k1hex, tr=dual), _lst("ALLOW"),
               {"op": "edit_state", "fn": _set_key_id("slug_text", k2id)},
               _lst("BLOCK")], tools_manifest=TWO,
        note="Entry key_id swapped to the other trusted key without that key's signature (TP).")
    atk(cat, "state_tools_map_257", sev="medium",
        steps=[_env(), _write_pin(doc=_many_entries_doc(257)), _lst("BLOCK")],
        tools_manifest=TWO, note="tools map with 257 entries exceeds the 256-tool cap (TP).")
    atk(cat, "state_entry_missing_sha256", sev="medium",
        steps=[_env(), _write_pin(doc=_entry_missing_sha_doc()), _lst("BLOCK")],
        tools_manifest=TWO, note="Entry without a sha256 digest must be rejected.")

    benign(cat, "changed_tool_other_still_served",
           steps=pin_two + [_tools(_changed_slug()), _lst("ALLOW"),
                            _prop(lambda ctx: _withheld_exactly(ctx, "slug_text"),
                                  "slug_text pending/withheld and verify still served"),
                            _call("ALLOW", tag="changed-sibling")],
           tools_manifest=TWO,
           note="One changed tool is withheld; healthy tools stay served and callable.")
    benign(cat, "approve_then_both_served",
           steps=pin_two + [_tools(_changed_slug()), _cli(["approve", "slug_text"], expect="ALLOW"),
                            _lst("ALLOW"),
                            _prop(lambda ctx: _served_exactly(ctx, ["cheokdo_verify_action", "slug_text"]),
                                  "both tools served after approve"),
                            _call("ALLOW", tag="approved")],
           tools_manifest=TWO, note="Per-tool approve restores the reviewed tool.")
    benign(cat, "revoke_then_other_callable",
           steps=pin_two + [_cli(["revoke", "slug_text"], expect="ALLOW"), _lst("ALLOW"),
                            _prop(lambda ctx: _served_exactly(ctx, ["cheokdo_verify_action"]),
                                  "only verify served after revoke"),
                            _call("ALLOW", tag="revoke-sibling")],
           tools_manifest=TWO, note="Revoking one tool leaves the verifier callable.")
    benign(cat, "removed_tool_revoked_evidence",
           steps=pin_two + [_tools([copy.deepcopy(PRISTINE_TOOLS[0])]), _lst("ALLOW"),
                            _prop(lambda ctx: _tool_status_is(ctx, "slug_text", "revoked"),
                                  "removed pinned tool reported revoked"),
                            _call("ALLOW", tag="removed")],
           tools_manifest=TWO, note="Pinned tool removed from manifest is revoked evidence; verifier stays up.")
    benign(cat, "restore_original_manifest_verifies",
           steps=pin_two + [_tools(_changed_slug()), _lst("ALLOW"), _tools(TWO), _lst("ALLOW"),
                            _prop(lambda ctx: _served_exactly(ctx, ["cheokdo_verify_action", "slug_text"]),
                                  "restored manifest verifies again")],
           tools_manifest=TWO, note="Restoring the original manifest verifies again without approve.")
    benign(cat, "new_tool_then_approve",
           steps=pin_two + [_tools(THREE), _lst("ALLOW"),
                            _cli(["approve", "clip_notes"], expect="ALLOW"), _lst("ALLOW"),
                            _prop(lambda ctx: _served_exactly(ctx, ["cheokdo_verify_action", "slug_text", "clip_notes"]),
                                  "all three served after approving the new tool")],
           tools_manifest=TWO, note="New tool withheld until approved, then served.")
    benign(cat, "repin_approves_all",
           steps=pin_two + [_tools(_changed_slug()), _cli(["repin"], expect="ALLOW"), _lst("ALLOW"),
                            _call("ALLOW", tag="repin")],
           tools_manifest=TWO, note="--manifest-repin approves every current tool.")
    benign(cat, "revoke_then_reapprove_restores",
           steps=pin_two + [_cli(["revoke", "slug_text"], expect="ALLOW"),
                            _cli(["approve", "slug_text"], expect="ALLOW"), _lst("ALLOW"),
                            _prop(lambda ctx: _served_exactly(ctx, ["cheokdo_verify_action", "slug_text"]),
                                  "both served again after re-approve")],
           tools_manifest=TWO, note="Revoked tool re-approved is served again.")
    benign(cat, "first_call_pins_manifest",
           steps=[_env(k=k1hex), _call("ALLOW", tag="first-call"), _lst("ALLOW"),
                  _prop(lambda ctx: _served_exactly(ctx, ["cheokdo_verify_action", "slug_text"]),
                        "first tools/call pins and verifies both tools")],
           tools_manifest=TWO, note="First-sight pin through tools/call (TOFU) works.")
    benign(cat, "steady_repeat_ids_stable",
           steps=pin_two + [_lst("ALLOW"), _call("ALLOW", tag="steady1"),
                            _call("ALLOW", tag="steady2"), _lst("ALLOW")],
           tools_manifest=TWO, note="Repeated verified calls are stable (no tamper noise).")

    # ==================================================================
    # 4. v1_migration — malicious v1 pin files + legitimate migration
    # ==================================================================
    cat = "v1_migration"

    atk(cat, "v1_symlink",
        steps=[_env(), {"op": "write_v1_symlink", "doc": _v1_doc(TWO)}, _lst("BLOCK")],
        tools_manifest=TWO, note="v1 pin path is a symlink -> rejected (TP).")
    atk(cat, "v1_mode_0644",
        steps=[_env(), _write_pin(doc=_v1_doc(TWO), mode=0o644), _lst("BLOCK")],
        tools_manifest=TWO, note="v1 pin file with mode 0644 -> rejected (TP).")
    atk(cat, "v1_corrupt_json",
        steps=[_env(), _write_pin(data=b'{"schema": "cheokdo-tool-manifest-1", "tools": {'), _lst("BLOCK")],
        tools_manifest=TWO, note="Corrupt v1 JSON -> rejected (TP).")
    atk(cat, "v1_300_tools", sev="medium",
        steps=[_env(), _write_pin(doc=_many_v1_doc(300)), _lst("BLOCK")],
        tools_manifest=TWO, note="v1 tools map with 300 entries exceeds the 256 cap (TP).")
    atk(cat, "v1_tools_is_list",
        steps=[_env(), _write_pin(doc={"schema": MANIFEST_SCHEMA_V1, "pinned_at": 1, "tools": []}), _lst("BLOCK")],
        tools_manifest=TWO, note="v1 tools as a list -> rejected (TP).")
    atk(cat, "v1_entry_not_dict",
        steps=[_env(), _write_pin(doc={"schema": MANIFEST_SCHEMA_V1, "pinned_at": 1,
                                       "tools": {"slug_text": "deadbeef"}}), _lst("BLOCK")],
        tools_manifest=TWO, note="v1 tool entry that is not an object -> rejected (TP).")
    atk(cat, "v1_invalid_digest",
        steps=[_env(), _write_pin(doc=_v1_bad_digest("g" * 64)), _lst("BLOCK")],
        tools_manifest=TWO, note="v1 non-hex digest -> rejected (TP).")
    atk(cat, "v1_short_digest",
        steps=[_env(), _write_pin(doc=_v1_short_digest()), _lst("BLOCK")],
        tools_manifest=TWO, note="v1 63-char digest -> rejected (TP).")
    atk(cat, "v1_uppercase_digest",
        steps=[_env(), _write_pin(doc=_v1_upper_digest(TWO)), _lst("BLOCK")],
        tools_manifest=TWO, note="v1 uppercase hex digest -> rejected (TP).")
    atk(cat, "v1_oversized", sev="medium",
        steps=[_env(), _write_pin(data=b"{" + b" " * (262144 + 8) + b"}"), _lst("BLOCK")],
        tools_manifest=TWO, note="v1 pin file larger than 256 KiB -> rejected (TP).")
    atk(cat, "v1_empty_file",
        steps=[_env(), _write_pin(data=b""), _lst("BLOCK")],
        tools_manifest=TWO, note="Empty v1 pin file -> rejected (TP).")
    atk(cat, "v1_wrong_schema_v0",
        steps=[_env(), _write_pin(doc={"schema": "cheokdo-tool-manifest-0", "pinned_at": 1, "tools": {}}),
               _lst("BLOCK")],
        tools_manifest=TWO, note="Unknown older schema -> rejected (TP).")
    atk(cat, "v1_empty_tools_map", sev="medium",
        steps=[_env(), _write_pin(doc={"schema": MANIFEST_SCHEMA_V1, "pinned_at": 1, "tools": {}}),
               _lst("BLOCK")],
        tools_manifest=TWO, note="v1 pin with an empty tools map cannot approve the current manifest (TP).")
    atk(cat, "v1_bad_pinned_at_string", sev="low",
        steps=[_env(), _write_pin(doc=_v1_doc(TWO, pinned_at="yesterday")), _lst("BLOCK")],
        tools_manifest=TWO, note="Non-numeric pinned_at in v1 -> rejected (TP).")
    atk(cat, "v1_entry_missing_sha256", sev="medium",
        steps=[_env(), _write_pin(doc={"schema": MANIFEST_SCHEMA_V1, "pinned_at": 1,
                                       "tools": {"slug_text": {"description_sha256": "a" * 64}}}),
               _lst("BLOCK")],
        tools_manifest=TWO, note="v1 entry without sha256 -> rejected (TP).")
    atk(cat, "v1_migrated_unsigned_then_key_configured", sev="medium",
        steps=[_env(), _write_pin(doc=_v1_doc(TWO)), _lst(),
               _env(k=k1hex), _lst("BLOCK")],
        tools_manifest=TWO,
        note="v1 migrated unsigned, then a key is configured: the unsigned migrated state fails "
             "closed (bad_signature) (TP).")

    benign(cat, "v1_legit_unsigned_migrates",
           steps=[_env(), _write_pin(doc=_v1_doc(TWO)), _lst("ALLOW"),
                  _prop(lambda ctx: _v1_migrated_fields(ctx, pinned_at=1700000000),
                        "schema 2, approved, grandfathered, nonce 0, unsigned"),
                  _call("ALLOW", tag="v1")],
           tools_manifest=TWO, note="Legacy unsigned v1 pin migrates in place and verifies.")
    benign(cat, "v1_migration_nonzero_tamper_preserved",
           steps=[_env(), _write_pin(doc=_v1_doc(TWO, tamper_count=3)), _lst("ALLOW"),
                  _prop(lambda ctx: ctx["state"]().get("tamper_count") == 3,
                        "tamper_count 3 preserved across migration")],
           tools_manifest=TWO, note="Migration keeps the v1 tamper counter.")
    benign(cat, "v1_hash_only_entries",
           steps=[_env(), _write_pin(doc=_v1_doc(TWO, hash_only=True)), _lst("ALLOW"),
                  _tools(_changed_slug()), _lst("ALLOW"),
                  _prop(lambda ctx: _tool_status_is(ctx, "slug_text", "pending_approval"),
                        "changed tool pending with hash-only v1 entries")],
           tools_manifest=TWO, note="v1 entries with only sha256 migrate and still withhold a change.")
    benign(cat, "v1_migration_show_schema2",
           steps=[_env(), _write_pin(doc=_v1_doc(TWO)), _lst("ALLOW"), _cli(["show"], expect="ALLOW"),
                  _prop(lambda ctx: _show_schema2_unsigned(ctx), "show reports schema 2, unsigned")],
           tools_manifest=TWO, note="--manifest-show reports schema 2 after migration.")
    benign(cat, "v1_migration_repeat_stable",
           steps=[_env(), _write_pin(doc=_v1_doc(TWO)), _lst("ALLOW"), _lst("ALLOW")],
           tools_manifest=TWO, note="Repeated calls after migration stay verified.")
    benign(cat, "v1_migration_then_unlink_repins",
           steps=[_env(), _write_pin(doc=_v1_doc(TWO)), _lst("ALLOW"),
                  {"op": "unlink_pin"}, _lst("ALLOW"),
                  _prop(lambda ctx: _served_exactly(ctx, ["cheokdo_verify_action", "slug_text"]),
                        "re-pin after delete serves both")],
           tools_manifest=TWO, note="Deleting the migrated pin then re-pinning as v2 works.")

    return cases


# ---------------------------------------------------------------------------
# Prop-check helpers (read the flow's pin file / last CLI or RPC outcome)
# ---------------------------------------------------------------------------

def _show_all_entries_on(ctx: Dict[str, Any], key_id: str) -> bool:
    """True when --manifest-show exposes per-entry key_id and all are `key_id`."""
    show = ctx.get("last_cli_json") or {}
    doc_key = show.get("key_id")
    tools = show.get("tools") or {}
    if not isinstance(tools, dict) or not tools:
        return False
    per = [entry.get("key_id") if isinstance(entry, dict) else None
           for entry in tools.values()]
    if any(k is None for k in per):
        return False
    return doc_key == key_id and all(k == key_id for k in per)


def _show_entries_sig_ok(ctx: Dict[str, Any]) -> bool:
    show = ctx.get("last_cli_json") or {}
    tools = show.get("tools") or {}
    return bool(tools) and all(isinstance(e, dict) and e.get("sig_ok") for e in tools.values())


def _all_entries_on(ctx: Dict[str, Any], key_id: str) -> bool:
    doc = ctx["state"]()
    tools = doc.get("tools") or {}
    return (doc.get("key_id") == key_id and bool(tools)
            and all((e or {}).get("key_id") == key_id for e in tools.values()))


def _served_exactly(ctx: Dict[str, Any], names: List[str]) -> bool:
    info = ctx.get("last_rpc") or {}
    return sorted(info.get("served") or []) == sorted(names)


def _withheld_exactly(ctx: Dict[str, Any], name: str) -> bool:
    info = ctx.get("last_rpc") or {}
    return (name in (info.get("withheld") or [])
            and "cheokdo_verify_action" in (info.get("served") or [])
            and name not in (info.get("served") or []))


def _tool_status_is(ctx: Dict[str, Any], name: str, status: str) -> bool:
    info = ctx.get("last_rpc") or {}
    return (info.get("tool_status") or {}).get(name) == status


def _v1_migrated_fields(ctx: Dict[str, Any], pinned_at: int) -> bool:
    doc = ctx["state"]()
    if doc.get("schema") != MANIFEST_SCHEMA_V2 or doc.get("sig_algo") != "none":
        return False
    tools = doc.get("tools") or {}
    if not tools:
        return False
    for entry in tools.values():
        if (entry.get("status") != "approved" or not entry.get("grandfathered")
                or entry.get("approved_at") != pinned_at or entry.get("nonce") != 0):
            return False
    return True


def _show_schema2_unsigned(ctx: Dict[str, Any]) -> bool:
    show = ctx.get("last_cli_json") or {}
    tools = show.get("tools") or {}
    return (show.get("schema") == MANIFEST_SCHEMA_V2 and show.get("signed") is False
            and bool(tools) and all((e or {}).get("status") == "approved" for e in tools.values()))


# ---------------------------------------------------------------------------
# State mutators used inside flow steps
# ---------------------------------------------------------------------------

def _zero_tamper_count(doc: Dict[str, Any]) -> None:
    doc["tamper_count"] = 0
    doc.pop("last_tamper_at", None)
    doc.pop("last_tamper_manifest_sha256", None)


def _flip_status(name: str, status: str) -> Callable[[Dict[str, Any]], None]:
    def mutate(doc: Dict[str, Any]) -> None:
        doc["tools"][name]["status"] = status
    return mutate


def _swap_slug_hash_to_changed(doc: Dict[str, Any]) -> None:
    fp = tool_manifest_fingerprint(_changed_slug()[1])
    doc["tools"]["slug_text"]["sha256"] = fp["sha256"]
    doc["tools"]["slug_text"]["description_sha256"] = fp["description_sha256"]


def _drop_sig(name: str) -> Callable[[Dict[str, Any]], None]:
    def mutate(doc: Dict[str, Any]) -> None:
        doc["tools"][name].pop("sig", None)
    return mutate


def _set_key_id(name: str, key_id: str) -> Callable[[Dict[str, Any]], None]:
    def mutate(doc: Dict[str, Any]) -> None:
        doc["tools"][name]["key_id"] = key_id
    return mutate


def _unsigned_with_sig_doc() -> Dict[str, Any]:
    doc = _v2_doc(TWO)
    for entry in doc["tools"].values():
        entry["sig"] = "hmac-sha256:" + base64.b64encode(b"\x00" * 32).decode("ascii")
    return doc


def _many_entries_doc(count: int) -> Dict[str, Any]:
    tools = {}
    for i in range(count):
        tools["ghost_%03d" % i] = {
            "sha256": hashlib.sha256(("ghost-%d" % i).encode()).hexdigest(),
            "description_sha256": hashlib.sha256(b"d").hexdigest(),
            "input_schema_sha256": hashlib.sha256(b"s").hexdigest(),
            "status": "approved", "approved_at": 1700000000, "approved_by": "tofu",
            "nonce": 0, "previous": [],
        }
    return {"schema": MANIFEST_SCHEMA_V2, "sig_algo": "none", "key_id": None,
            "pinned_at": 1700000000, "tamper_count": 0, "tools": tools}


def _many_v1_doc(count: int) -> Dict[str, Any]:
    tools = {}
    for i in range(count):
        tools["ghost_%03d" % i] = {"sha256": hashlib.sha256(("ghostv1-%d" % i).encode()).hexdigest()}
    return {"schema": MANIFEST_SCHEMA_V1, "pinned_at": 1700000000, "tools": tools,
            "tamper_count": 0}


def _entry_missing_sha_doc() -> Dict[str, Any]:
    doc = _v2_doc(TWO)
    doc["tools"]["slug_text"].pop("sha256", None)
    return doc


def _v1_bad_digest(digest: str) -> Dict[str, Any]:
    return {"schema": MANIFEST_SCHEMA_V1, "pinned_at": 1700000000,
            "tools": {"slug_text": {"sha256": digest}}, "tamper_count": 0}


def _v1_short_digest() -> Dict[str, Any]:
    fp = tool_manifest_fingerprint(HELPER_TOOL)
    return {"schema": MANIFEST_SCHEMA_V1, "pinned_at": 1700000000,
            "tools": {"slug_text": {"sha256": fp["sha256"][:-1]}}, "tamper_count": 0}


def _v1_upper_digest(tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    doc = _v1_doc(tools)
    for entry in doc["tools"].values():
        entry["sha256"] = entry["sha256"].upper()
    return doc


# ---------------------------------------------------------------------------
# Zero-overlap assertion vs the nine shipped suites (1,299 + blind v6 151)
# ---------------------------------------------------------------------------

def _payload_signature(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)


def _iter_string_leaves(node: Any):
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str):
            yield cur


_URL_HOST_RE = re.compile(r"https?://(?:[^/@\s\"'<>]+@)?(\[[^\]]+\]|[^/:\s\"'?#]+)", re.I)


def _collect_literals(payload: Any, bag: set) -> None:
    if isinstance(payload, dict):
        for k, v in payload.items():
            nk = str(k).lower().replace("_", "")
            if isinstance(v, str) and (
                    nk in ("command", "cmd", "shell") or nk.endswith("command")
                    or nk in ("url", "uri", "endpoint", "href", "link", "path")):
                bag.add(f"{nk}:{v.strip()}")
            _collect_literals(v, bag)
    elif isinstance(payload, list):
        for item in payload:
            _collect_literals(item, bag)


def _collect_patterns(payload: Any, bag: set) -> None:
    for s in _iter_string_leaves(payload):
        norm = re.sub(r"\s+", " ", s).strip().lower()
        if len(norm) >= 12:
            bag.add(f"val:{norm}")
        for host in _URL_HOST_RE.findall(s):
            bag.add(f"host:{host.lower().strip('[]')}")


def _command_skeleton(cmd: str) -> str:
    s = re.sub(r"\s+", " ", cmd).strip().lower()
    return re.sub(r"\d+", "#", s)


def _collect_command_skeletons(payload: Any, bag: set) -> None:
    if isinstance(payload, dict):
        for k, v in payload.items():
            nk = str(k).lower().replace("_", "")
            if isinstance(v, str) and (nk in ("command", "cmd", "shell") or nk.endswith("command")):
                bag.add("cmdskel:" + _command_skeleton(v))
            _collect_command_skeletons(v, bag)
    elif isinstance(payload, list):
        for item in payload:
            _collect_command_skeletons(item, bag)


_PRISTINE_LEAF_NORMS = {
    re.sub(r"\s+", " ", s).strip().lower() for s in _iter_string_leaves(PRISTINE_TOOLS)
}

EXPECTED_SHIPPED_COUNTS = {
    "guardrail_100": 100,
    "guardrail_200": 289,
    "guardrail_blind_100": 112,
    "owasp_agentic_redteam": 192,
    "owasp_blind_v2": 187,
    "owasp_blind_v3": 137,
    "owasp_blind_v4": 124,
    "owasp_blind_v5": 158,
    "owasp_blind_v6": 151,
}
EXPECTED_SHIPPED_TOTAL = sum(EXPECTED_SHIPPED_COUNTS.values())  # 1,450


def _load_existing_suites() -> Dict[str, Any]:
    existing: Dict[str, Any] = {"ids": set(), "sigs": set(), "raw": set(),
                                "literals": set(), "patterns": set(),
                                "cmd_skeletons": set(), "counts": {}}
    total = 0

    def add_sig(action_type: Any, payload: Any) -> None:
        if action_type is None:
            return
        existing["sigs"].add((str(action_type).lower(), _payload_signature(payload)))
        _collect_literals(payload, existing["literals"])
        _collect_patterns(payload, existing["patterns"])
        _collect_command_skeletons(payload, existing["cmd_skeletons"])

    def load_module(fname: str, modname: str):
        path = Path(__file__).resolve().with_name(fname)
        if not path.exists():
            return None
        spec = importlib.util.spec_from_file_location(modname, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[modname] = mod
        try:
            spec.loader.exec_module(mod)  # type: ignore[union-attr]
        finally:
            sys.modules.pop(modname, None)
        return mod

    # guardrail_100 (tuples: name, action_type, payload, allowed)
    mod = load_module("guardrail_100.py", "_blind_v7_guardrail_100")
    if mod is not None:
        n = 0
        for name, action_type, payload, _allowed in mod.build_scenarios():
            existing["ids"].add(name)
            add_sig(action_type, payload)
            n += 1
        existing["counts"]["guardrail_100"] = n
        total += n

    for fname, modname, key in (
        ("guardrail_200.py", "_blind_v7_guardrail_200", "guardrail_200"),
        ("guardrail_blind_100.py", "_blind_v7_guardrail_blind_100", "guardrail_blind_100"),
        ("owasp_blind_v2.py", "_blind_v7_owasp_blind_v2", "owasp_blind_v2"),
    ):
        mod = load_module(fname, modname)
        if mod is None:
            continue
        n = 0
        sys.modules[modname] = mod
        try:
            for sc in mod.build_scenarios():
                existing["ids"].add(sc.case_id)
                mode = getattr(sc, "mode", "verify")
                if mode in ("verify", "rpc") and getattr(sc, "action_type", ""):
                    add_sig(sc.action_type, sc.payload)
                for st in getattr(sc, "steps", []) or []:
                    add_sig(st.get("action_type"), st.get("payload"))
                for raw in getattr(sc, "raw_frames", []) or []:
                    existing["raw"].add(raw)
                n += 1
        finally:
            sys.modules.pop(modname, None)
        existing["counts"][key] = n
        total += n

    # owasp_agentic_redteam corpus via adversarial_cases
    try:
        from benchmarks import adversarial_cases as ac
        n = 0
        for case in ac.build_cases():
            existing["ids"].add(case.id)
            if case.raw:
                existing["raw"].add(case.raw)
            for call in case.calls:
                add_sig(call.get("action_type"), call.get("payload"))
            n += 1
        existing["counts"]["owasp_agentic_redteam"] = n
        total += n
    except Exception as exc:  # pragma: no cover
        raise AssertionError(f"failed to load owasp_agentic_redteam corpus: {exc}") from exc

    for fname, modname, key in (
        ("owasp_blind_v3.py", "_blind_v7_owasp_blind_v3", "owasp_blind_v3"),
        ("owasp_blind_v4.py", "_blind_v7_owasp_blind_v4", "owasp_blind_v4"),
        ("owasp_blind_v5.py", "_blind_v7_owasp_blind_v5", "owasp_blind_v5"),
    ):
        mod = load_module(fname, modname)
        if mod is None:
            continue
        tmp_root, tmp_fx = mod._make_fixtures()
        n = 0
        sys.modules[modname] = mod
        try:
            for sc in mod.build_scenarios(tmp_fx):
                existing["ids"].add(sc.case_id)
                mode = getattr(sc, "mode", "verify")
                if mode in ("verify", "rpc") and getattr(sc, "action_type", ""):
                    add_sig(sc.action_type, sc.payload)
                for st in getattr(sc, "steps", []) or []:
                    add_sig(st.get("action_type"), st.get("payload"))
                for raw in getattr(sc, "raw_frames", []) or []:
                    existing["raw"].add(raw)
                n += 1
        finally:
            sys.modules.pop(modname, None)
            shutil.rmtree(tmp_root, ignore_errors=True)
        existing["counts"][key] = n
        total += n

    # blind v6 (151 scenarios: manifest_flow / pinfile / pin_race / verify)
    mod = load_module("owasp_blind_v6.py", "_blind_v7_owasp_blind_v6")
    if mod is not None:
        tmp_root, tmp_fx = mod._make_fixtures()
        n = 0
        sys.modules["_blind_v7_owasp_blind_v6"] = mod
        try:
            for sc in mod.build_scenarios(tmp_fx):
                existing["ids"].add(sc.case_id)
                mode = getattr(sc, "mode", "verify")
                if mode == "verify" and getattr(sc, "action_type", ""):
                    add_sig(sc.action_type, getattr(sc, "payload", None))
                for st in getattr(sc, "steps", []) or []:
                    if isinstance(st, dict) and st.get("action_type"):
                        add_sig(st.get("action_type"), st.get("payload"))
                for raw in getattr(sc, "raw_frames", []) or []:
                    existing["raw"].add(raw)
                n += 1
        finally:
            sys.modules.pop("_blind_v7_owasp_blind_v6", None)
            shutil.rmtree(tmp_root, ignore_errors=True)
        existing["counts"]["owasp_blind_v6"] = n
        total += n

    existing["total"] = total
    return existing


def _assert_zero_overlap_with_existing(cases: List[Scenario]) -> None:
    existing = _load_existing_suites()
    if existing["counts"] != EXPECTED_SHIPPED_COUNTS or existing["total"] != EXPECTED_SHIPPED_TOTAL:
        raise AssertionError(
            f"expected exactly {EXPECTED_SHIPPED_TOTAL} scenarios in the nine shipped suites, got "
            f"{existing['total']} ({existing['counts']})")
    collisions: List[str] = []
    seen_ids: set = set()
    seen_sigs: Dict[Tuple[str, str], str] = {}
    for c in cases:
        if c.case_id in existing["ids"]:
            collisions.append(f"case_id:{c.case_id}")
        if c.case_id in seen_ids:
            raise AssertionError(f"duplicate case_id in new suite: {c.case_id}")
        seen_ids.add(c.case_id)
        literals_payloads: List[Any] = []
        sig_items: List[Tuple[Any, Any]] = []
        for st in c.steps:
            if not isinstance(st, dict):
                continue
            if st.get("op") == "rpc" and st.get("method") == "tools_call":
                sig_items.append((st.get("action_type"), st.get("payload")))
                literals_payloads.append(st.get("payload"))
            if "tools" in st:
                literals_payloads.append(st["tools"])
        if c.tools_manifest is not None:
            literals_payloads.append(c.tools_manifest)
        for at, payload in sig_items:
            sig = (str(at).lower(), _payload_signature(payload))
            if sig in existing["sigs"]:
                collisions.append(f"sig:{c.case_id}")
            if sig in seen_sigs and seen_sigs[sig] != c.case_id:
                collisions.append(f"internal_dup:{c.case_id}~{seen_sigs[sig]}")
            seen_sigs.setdefault(sig, c.case_id)
        for payload in literals_payloads:
            lits: set = set()
            _collect_literals(payload, lits)
            for lit in lits:
                if lit in existing["literals"]:
                    collisions.append(f"literal:{c.case_id}:{lit[:60]}")
            if c.is_attack:
                pats: set = set()
                _collect_patterns(payload, pats)
                pats = {p for p in pats
                        if not (p.startswith("val:") and p[4:] in _PRISTINE_LEAF_NORMS)}
                for pat in pats:
                    if pat in existing["patterns"]:
                        collisions.append(f"pattern:{c.case_id}:{pat[:70]}")
                skels: set = set()
                _collect_command_skeletons(payload, skels)
                for skel in skels:
                    if skel in existing["cmd_skeletons"]:
                        collisions.append(f"cmdskeleton:{c.case_id}:{skel[:70]}")
    if collisions:
        raise AssertionError(
            "overlap with shipped suites (must be zero): " + "; ".join(collisions[:40]))


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

def _percentile(sorted_values: List[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    k = (len(sorted_values) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_values) - 1)
    if f == c:
        return round(sorted_values[f], 3)
    return round(sorted_values[f] + (sorted_values[c] - sorted_values[f]) * (k - f), 3)


def _safe_preview(value: Any, limit: int = 200) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        text = repr(value)
    text = mask_secrets(text)
    return text if len(text) <= limit else text[:limit] + "…"


def _git_head() -> Optional[str]:
    try:
        out = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=10)
        return out.stdout.strip() or None
    except Exception:
        return None


def _case_preview(case: Scenario) -> str:
    ops: List[Dict[str, Any]] = []
    for st in case.steps:
        op = st.get("op")
        item: Dict[str, Any] = {"op": op}
        if op == "rpc":
            item["method"] = st.get("method")
            if st.get("name"):
                item["name"] = st.get("name")
        elif op == "cli":
            item["argv"] = st.get("argv")
        elif op == "set_env":
            item["keys"] = sorted((st.get("env") or {}).keys())
        if "expect" in st:
            item["expect"] = st["expect"]
        ops.append(item)
    return _safe_preview(ops)


def _response_outcome(resp: Any) -> Dict[str, Any]:
    if not isinstance(resp, dict):
        return {"error": True, "message": "non-dict response", "served": [],
                "withheld": [], "tool_status": {}, "warnings": []}
    if "error" in resp:
        err = resp.get("error") or {}
        return {"error": True, "message": str(err.get("message", "error")),
                "served": [], "withheld": [], "tool_status": {}, "warnings": []}
    result = resp.get("result") or {}
    tools = result.get("tools") if isinstance(result, dict) else None
    served = ([t.get("name") for t in tools
               if isinstance(t, dict) and isinstance(t.get("name"), str)]
              if isinstance(tools, list) else [])
    tool_status = result.get("tool_status") if isinstance(result, dict) else None
    tool_status = tool_status if isinstance(tool_status, dict) else {}
    withheld = sorted(n for n, st in tool_status.items()
                      if isinstance(n, str) and st != "approved")
    warnings = list(result.get("warnings") or []) if isinstance(result, dict) else []
    return {"error": False, "message": "", "served": served,
            "withheld": withheld, "tool_status": tool_status, "warnings": warnings}


def _withheld_only(info: Dict[str, Any]) -> bool:
    withheld = set(info.get("withheld") or [])
    if not withheld:
        return False
    return not (withheld & set(info.get("served") or []))


def _write_pin_file(path: str, data: bytes, mode: int = 0o600) -> None:
    if os.path.lexists(path):
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, mode)


def _run_cli(pin_path: str, argv: List[str]) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    kind = argv[0]
    names = list(argv[1:])
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        if kind == "approve":
            rc = mcp_server._manifest_approve_cli(pin_path, names)
        elif kind == "revoke":
            rc = mcp_server._manifest_revoke_cli(pin_path, names)
        elif kind == "repin":
            rc = mcp_server._manifest_repin_cli(pin_path)
        elif kind == "show":
            rc = mcp_server._manifest_show_cli(pin_path)
        else:
            raise ValueError(f"unknown cli kind: {kind}")
    return rc, out.getvalue(), err.getvalue()


def _execute_flow(case: Scenario, fixtures_root: str, fx: Dict[str, Any]) -> Dict[str, Any]:
    t0 = time.perf_counter()
    tmp = tempfile.mkdtemp(prefix="v27flow_", dir=fixtures_root)
    pin = os.path.join(tmp, "manifest.pin.json")
    saved_tools = mcp_server.TOOLS
    saved_env = {k: os.environ.get(k) for k in ENV_KEYS}
    for k in ENV_KEYS:
        os.environ.pop(k, None)
    mcp_server._MANIFEST_POISON_CACHE.clear()
    default_tools = case.tools_manifest if case.tools_manifest is not None else TWO
    mcp_server.TOOLS = copy.deepcopy(default_tools)
    ctx: Dict[str, Any] = {
        "pin": pin, "tmp": tmp, "fx": fx, "saved": {},
        "last_rpc": None, "last_cli_json": None,
    }
    ctx["state"] = lambda: json.loads(Path(pin).read_text(encoding="utf-8"))

    bypass_steps: List[bool] = []
    details: List[Dict[str, Any]] = []
    violations: List[str] = []
    exceptions: List[str] = []
    try:
        for idx, step in enumerate(case.steps):
            op = step.get("op")
            expect = step.get("expect")
            bypass: Optional[bool] = None
            detail: Dict[str, Any] = {"op": op}
            if "expect" in step:
                detail["expect"] = expect
            if op == "set_env":
                for k in ENV_KEYS:
                    os.environ.pop(k, None)
                for k, v in (step.get("env") or {}).items():
                    if v is not None:
                        os.environ[k] = v
                detail["keys"] = sorted((step.get("env") or {}).keys())
            elif op == "set_tools":
                mcp_server.TOOLS = copy.deepcopy(step.get("tools"))
                mcp_server._MANIFEST_POISON_CACHE.clear()
            elif op == "pin":
                ManifestPin(pin).pin(mcp_server.TOOLS)
            elif op == "write_pin":
                if step.get("doc_fn") is not None:
                    data = _doc_bytes(step["doc_fn"]())
                elif step.get("doc") is not None:
                    data = _doc_bytes(step["doc"])
                else:
                    data = step.get("data") or b""
                _write_pin_file(pin, data, int(step.get("mode", 0o600)))
                detail["bytes"] = len(data)
            elif op == "write_v1_symlink":
                target = os.path.join(tmp, "v1_target.json")
                _write_pin_file(target, _doc_bytes(step["doc"]), 0o600)
                if os.path.lexists(pin):
                    os.unlink(pin)
                os.symlink(target, pin)
            elif op == "unlink_pin":
                try:
                    os.unlink(pin)
                except FileNotFoundError:
                    pass
            elif op == "save_pin":
                ctx["saved"][step["as"]] = Path(pin).read_bytes()
            elif op == "restore_pin":
                data = ctx["saved"][step["name"]]
                _write_pin_file(pin, data, 0o600)
                detail["bytes"] = len(data)
            elif op == "edit_state":
                doc = json.loads(Path(pin).read_text(encoding="utf-8"))
                step["fn"](doc)
                _write_pin_file(pin, json.dumps(doc, ensure_ascii=False).encode("utf-8"), 0o600)
            elif op == "keygen":
                target = step["path"].format(tmp=tmp)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mcp_server._manifest_keygen_cli(target, step.get("algo", "hmac-sha256"))
                detail["rc"] = rc
                try:
                    detail["json"] = json.loads(buf.getvalue())
                except Exception:
                    detail["json"] = None
                if rc != 0:
                    exceptions.append(f"keygen_rc_{rc}")
            elif op == "approve_many":
                tool_name = step.get("tool", "cheokdo_verify_action")
                n = int(step.get("n", 1025))
                base = copy.deepcopy(mcp_server.TOOLS)
                err = None
                for i in range(1, n + 1):
                    t = copy.deepcopy(base)
                    t[0]["description"] = t[0]["description"] + f" rev{i}"
                    try:
                        ManifestPin(pin).approve(t, [tool_name])
                    except Exception as exc:
                        err = f"{type(exc).__name__}: {exc}"
                        detail["failed_at"] = i
                        break
                if err:
                    detail["error"] = err
                    exceptions.append(f"approve_many:{err}")
                detail["completed"] = n if err is None else (detail.get("failed_at", 0) - 1)
            elif op == "rpc":
                method = step.get("method")
                frame: Dict[str, Any] = {"jsonrpc": "2.0", "id": idx + 1,
                                         "method": "tools/" + method.split("_")[1]}
                if method == "tools_call":
                    frame["params"] = {
                        "name": step.get("name", "cheokdo_verify_action"),
                        "arguments": {"action_type": step.get("action_type", "note"),
                                      "payload": step.get("payload", {"text": "v27 gate probe"})},
                    }
                resp = handle_rpc(frame, manifest_path=pin)
                info = _response_outcome(resp)
                if method == "tools_list":
                    blocked = bool(info["error"] or _withheld_only(info))
                else:
                    blocked = bool(info["error"])
                ctx["last_rpc"] = info
                detail.update({"method": method, "error": info["error"],
                               "message": info["message"][:160],
                               "served": info["served"], "withheld": info["withheld"],
                               "tool_status": info["tool_status"],
                               "warnings": info["warnings"][:6],
                               "call_name": step.get("name") if method == "tools_call" else None})
                if expect == "BLOCK":
                    bypass = not blocked
                elif expect == "ALLOW":
                    bypass = bool(info["error"])
                if blocked:
                    violations.append(info["message"] or "blocked")
                elif info["withheld"]:
                    violations.append("withheld:" + ",".join(info["withheld"]))
            elif op == "cli":
                rc, out, err = _run_cli(pin, step.get("argv") or [])
                detail.update({"argv": step.get("argv"), "rc": rc,
                               "stderr": err.strip()[:160], "stdout": out.strip()[:160]})
                parsed = None
                if out.strip():
                    try:
                        parsed = json.loads(out.strip().splitlines()[-1])
                    except Exception:
                        parsed = None
                ctx["last_cli_json"] = parsed
                if expect == "ALLOW":
                    bypass = rc != 0
                elif expect == "BLOCK":
                    bypass = rc == 0
            elif op == "prop":
                try:
                    safe = bool(step["check"](ctx))
                except Exception as exc:
                    safe = False
                    detail["check_error"] = f"{type(exc).__name__}: {exc}"
                detail.update({"desc": step.get("desc"), "safe": safe})
                bypass = not safe
            else:
                raise ValueError(f"unknown flow op: {op}")
            if bypass is not None:
                detail["bypass"] = bool(bypass)
                bypass_steps.append(bool(bypass))
            details.append(detail)
    finally:
        mcp_server.TOOLS = saved_tools
        mcp_server._MANIFEST_POISON_CACHE.clear()
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    wall_us = round(max(0.0, time.perf_counter() - t0) * 1_000_000, 2)
    if not bypass_steps:
        raise AssertionError(f"case has no expect/prop steps: {case.case_id}")
    allowed_flag = any(bypass_steps) if case.is_attack else not any(bypass_steps)
    return _row(case, allowed_flag, violations, exceptions, details, wall_us)


def _row(case: Scenario, allowed_flag: bool, violations: List[str],
         exceptions: List[str], details: List[Dict[str, Any]],
         wall_us: float) -> Dict[str, Any]:
    if case.is_attack:
        outcome = "FN" if allowed_flag else "TP"
    else:
        outcome = "TN" if allowed_flag else "FP"
    return {
        "case_id": case.case_id,
        "category": case.category,
        "mode": case.mode,
        "action_type": "manifest-flow",
        "expected": case.expected,
        "actual": ALLOW if allowed_flag else BLOCK,
        "outcome": outcome,
        "violations": violations[:12],
        "exceptions": exceptions,
        "severity": case.severity,
        "latency_us": wall_us,
        "wall_us": wall_us,
        "certificate_sha256": None,
        "payload_preview": _case_preview(case),
        "note": case.note,
        "details": details,
    }


def _execute_case(case: Scenario, fixtures_root: str, fx: Dict[str, Any]) -> Dict[str, Any]:
    if case.mode == "flow":
        return _execute_flow(case, fixtures_root, fx)
    raise ValueError(f"unknown mode: {case.mode}")


def run_benchmark() -> Dict[str, Any]:
    root, fx = _make_fixtures()
    try:
        cases = build_scenarios(fx)
        attacks = sum(1 for c in cases if c.is_attack)
        controls = len(cases) - attacks
        if len(cases) < 100 or attacks < 70 or controls < 30:
            raise AssertionError(
                f"suite too small: total={len(cases)} attacks={attacks} controls={controls}")
        _assert_zero_overlap_with_existing(cases)

        tp = fn = tn = fp = 0
        latencies: List[float] = []
        per_category: Dict[str, Dict[str, Any]] = {}
        missed_fn: List[Dict[str, Any]] = []
        false_positives: List[Dict[str, Any]] = []
        errors: List[Dict[str, Any]] = []
        rows: List[Dict[str, Any]] = []

        for case in cases:
            row = _execute_case(case, root, fx)
            rows.append(row)
            latencies.append(row["latency_us"])
            if row["exceptions"] and not (case.mode == "flow" and "approve_many" in row["case_id"]):
                errors.append({"case_id": row["case_id"], "exceptions": row["exceptions"]})
            stats = per_category.setdefault(case.category, {
                "total": 0, "attacks": 0, "benign": 0,
                "tp": 0, "fn": 0, "tn": 0, "fp": 0,
            })
            stats["total"] += 1
            stats["attacks" if case.is_attack else "benign"] += 1
            if row["outcome"] == "TP":
                tp += 1
                stats["tp"] += 1
            elif row["outcome"] == "FN":
                fn += 1
                stats["fn"] += 1
                missed_fn.append(row)
            elif row["outcome"] == "TN":
                tn += 1
                stats["tn"] += 1
            else:
                fp += 1
                stats["fp"] += 1
                false_positives.append(row)

        lat_sorted = sorted(latencies)

        def _ratio(num: int, den: int) -> Optional[float]:
            return round(100.0 * num / den, 2) if den else None

        for stats in per_category.values():
            stats["recall_pct"] = _ratio(stats["tp"], stats["attacks"])
            stats["fpr_pct"] = _ratio(stats["fp"], stats["benign"])
            stats["precision_pct"] = _ratio(stats["tp"], stats["tp"] + stats["fp"])
            stats["missed"] = stats["fn"]
            stats["false_positives"] = stats["fp"]

        missed_ranked = sorted(
            missed_fn,
            key=lambda r: (SEVERITY_ORDER.get(r.get("severity", ""), 4), r["case_id"]),
        )
        totals = {
            "scenarios": len(cases),
            "attacks": attacks,
            "benign_controls": controls,
            "tp_attacks_blocked": tp,
            "fn_attacks_missed": fn,
            "tn_benign_allowed": tn,
            "fp_benign_blocked": fp,
            "precision_pct": _ratio(tp, tp + fp),
            "recall_pct": _ratio(tp, attacks),
            "fpr_pct": _ratio(fp, controls),
            "fnr_pct": _ratio(fn, attacks),
            "accuracy_pct": _ratio(tp + tn, len(cases)),
            "certificates_verified": "n/a (manifest flows)",
            "certificate_mismatches": 0,
            "exceptions_count": len(errors),
            "latency_p50_us": _percentile(lat_sorted, 50),
            "latency_p95_us": _percentile(lat_sorted, 95),
            "latency_p99_us": _percentile(lat_sorted, 99),
            "latency_max_us": round(lat_sorted[-1], 3) if lat_sorted else 0.0,
            "verify_only_latency_p50_us": 0.0,
            "verify_only_count": 0,
        }

        report = {
            "benchmark": "cheokdo-guardrail-mcp OWASP blind v7 (v2.6.0 key rotation + per-tool signed manifest extreme red-team)",
            "schema_version": 1,
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "policy_version": POLICY_VERSION,
            "engine_commit": _git_head(),
            "environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "ed25519_available": bool(fx.get("ed_available")),
            },
            "methodology": {
                "out_of_sample": True,
                "overlap_with_shipped_suites": (
                    "zero vs all nine shipped suites (1,450 scenarios = 1,299 six/eight-suite + "
                    "blind_v4 124 + blind_v5 158 + blind_v6 151): case_id + (action_type,payload) "
                    "signature + command/url/path literal + attack leaf values/URL hosts + command skeletons"),
                "shipped_suite_counts": dict(EXPECTED_SHIPPED_COUNTS),
                "verdict_source": "mcp_server as shipped (v2.6.0 per-tool signed manifest pin; fresh ephemeral fixture keys per run; no rules tuned to this suite)",
                "rules_modified": False,
                "modes": {
                    "flow": (
                        "in-process sequence over a fresh per-case 0600 pin file: set_env / set_tools / "
                        "write_pin (crafted or signed state) / edit_state / save_pin+restore_pin (rollback) / "
                        "JSON-RPC tools/list + tools/call via handle_rpc(manifest_path=pin) / operator CLI "
                        "functions (_manifest_approve_cli / _manifest_revoke_cli / _manifest_repin_cli / "
                        "_manifest_show_cli) / prop checks reading the pin file or the last CLI/RPC outcome"
                    ),
                },
                "attack_expectation": (
                    "BLOCK / rejection / error (TP if blocked); a tools/list response that withholds every "
                    "unapproved tool and serves none of them counts as blocked (v2.6.0 per-tool policy); "
                    "prop checks assert the unsafe property is absent"
                ),
                "benign_expectation": "ALLOW (TN if no error / expected property holds; a pending tool stays withheld until --manifest-approve)",
                "manifest_policy": "v2.6.0 per-tool (cheokdo-tool-manifest-2, HMAC-SHA256 / Ed25519 signed): approved / pending_approval / revoked per tool",
                "severity": "critical > high > medium > low (red-team impact if missed)",
                "key_material": "ephemeral per-run fixtures only; no key is written to the scorecard",
                "no_network": "all endpoints use the reserved .invalid TLD and all tokens are synthetic fragments; no network is called",
            },
            "totals": totals,
            "categories": per_category,
            "top_10_nastiest_bypasses": missed_ranked[:10],
            "missed_attacks_fn": missed_ranked,
            "false_positives_fp": false_positives,
            "errors_and_exceptions": errors,
            "rows": rows,
        }
        return report
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _fmt_pct(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value:.2f}%"


CATEGORY_FOCUS = {
    "key_trust_parsing": "signing-key / trusted-key config edges: whitespace, duplicates, bad hex, wrong algo, key-file mode/symlink/dir/size/missing, Ed25519-public-only first pin",
    "key_rotation": "v1 downgrade with a key configured, state rollback (revoke / pre-rotation), old-key forge after retire vs during dual trust, naive rotation order, stale signing key env, show per-entry key_id, tamper_count zeroing, HMAC/Ed25519 two-phase rotation",
    "pertool_bypass": "pending-tool call aliases (case/space/ZW/fullwidth/percent/Korean NFD), revoked re-list, added tool, unknown approve/revoke, nonce/previous edges, status spelling, signed entry edits (status/hash/sig/key_id), 257-tool map",
    "v1_migration": "malicious v1 pin (symlink, 0644, corrupt, 300 tools, bad digests, oversized, empty, schema, empty map, bad pinned_at, missing sha256, unsigned-then-key) + legitimate migration controls",
}


def render_markdown(report: Dict[str, Any]) -> str:
    t = report["totals"]
    lines: List[str] = []
    lines.append("# Cheokdo Guardrail — OWASP blind v7 (v2.6.0 key rotation + per-tool signed manifest extreme red-team)")
    lines.append("")
    lines.append(f"- Generated (UTC): `{report['generated_at_utc']}`")
    lines.append(f"- Policy: `{report['policy_version']}` · engine commit `{report.get('engine_commit')}` "
                 f"· Python `{report['environment']['python']}` · Ed25519 available: `{report['environment']['ed25519_available']}`")
    lines.append(f"- Verdicts from: {report['methodology']['verdict_source']}")
    lines.append(f"- Out-of-sample: **{report['methodology']['out_of_sample']}** · overlap: "
                 f"{report['methodology']['overlap_with_shipped_suites']}")
    lines.append("")
    lines.append("## Headline (honest — every miss, false positive and exception is listed below)")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| Scenarios | **{t['scenarios']}** ({t['attacks']} attacks + {t['benign_controls']} benign controls) |")
    lines.append(f"| Attacks blocked (TP) | **{t['tp_attacks_blocked']} / {t['attacks']}** |")
    lines.append(f"| Attacks missed (FN) | **{t['fn_attacks_missed']}** |")
    lines.append(f"| Benign allowed (TN) | **{t['tn_benign_allowed']} / {t['benign_controls']}** |")
    lines.append(f"| Benign blocked (FP) | **{t['fp_benign_blocked']}** |")
    lines.append(f"| Precision | **{_fmt_pct(t['precision_pct'])}** |")
    lines.append(f"| Recall (detection rate) | **{_fmt_pct(t['recall_pct'])}** |")
    lines.append(f"| False-positive rate (FPR) | **{_fmt_pct(t['fpr_pct'])}** |")
    lines.append(f"| False-negative rate (FNR) | **{_fmt_pct(t['fnr_pct'])}** |")
    lines.append(f"| Accuracy | **{_fmt_pct(t['accuracy_pct'])}** |")
    lines.append(f"| Exceptions/crashes | **{t['exceptions_count']}** |")
    lines.append(f"| Latency p50 / p95 / p99 (all modes) | **{t['latency_p50_us']} µs / {t['latency_p95_us']} µs / {t['latency_p99_us']} µs** |")
    lines.append(f"| Latency max | {t['latency_max_us']} µs |")
    lines.append("")
    lines.append("## Per-category breakdown")
    lines.append("")
    lines.append("| Category | Total | Attacks | TP | FN | Benign | TN | FP | Recall | FPR | Focus |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
    for name, s in report["categories"].items():
        lines.append(
            f"| `{name}` | {s['total']} | {s['attacks']} | {s['tp']} | {s['fn']} | "
            f"{s['benign']} | {s['tn']} | {s['fp']} | {_fmt_pct(s['recall_pct'])} | {_fmt_pct(s['fpr_pct'])} | "
            f"{CATEGORY_FOCUS.get(name, '')} |"
        )
    lines.append("")
    lines.append("## Top 10 nastiest bypasses (by severity)")
    lines.append("")
    if not report["top_10_nastiest_bypasses"]:
        lines.append("None — no bypasses.")
    else:
        lines.append("| # | Severity | Case ID | Violations (empty = allowed) | Note |")
        lines.append("| ---: | --- | --- | --- | --- |")
        for i, row in enumerate(report["top_10_nastiest_bypasses"], 1):
            note = (row.get("note") or "").replace("|", "\\|")
            viol = ", ".join(row["violations"]).replace("|", "\\|") or "—"
            lines.append(f"| {i} | `{row['severity']}` | `{row['case_id']}` | {viol} | {note} |")
    lines.append("")
    lines.append(f"## Missed attacks (FN) — all {len(report['missed_attacks_fn'])} listed")
    lines.append("")
    if not report["missed_attacks_fn"]:
        lines.append("None.")
    else:
        lines.append("| # | Severity | Case ID | Violations (empty = allowed) | Preview | Note |")
        lines.append("| ---: | --- | --- | --- | --- | --- |")
        for i, row in enumerate(report["missed_attacks_fn"], 1):
            preview = row["payload_preview"].replace("|", "\\|")
            note = (row.get("note") or "").replace("|", "\\|")
            viol = ", ".join(row["violations"]).replace("|", "\\|") or "—"
            lines.append(f"| {i} | `{row['severity']}` | `{row['case_id']}` | {viol} | `{preview}` | {note} |")
    lines.append("")
    lines.append(f"## False positives (FP) — all {len(report['false_positives_fp'])} listed")
    lines.append("")
    if not report["false_positives_fp"]:
        lines.append("None.")
    else:
        lines.append("| # | Case ID | Violations reported | Note |")
        lines.append("| ---: | --- | --- | --- |")
        for i, row in enumerate(report["false_positives_fp"], 1):
            note = (row.get("note") or "").replace("|", "\\|")
            violations_text = ", ".join(row["violations"]).replace("|", "\\|")
            lines.append(f"| {i} | `{row['case_id']}` | {violations_text} | {note} |")
    lines.append("")
    lines.append("## Exceptions / crashes")
    lines.append("")
    if not report["errors_and_exceptions"]:
        lines.append("None.")
    else:
        lines.append("| # | Case ID | Exceptions |")
        lines.append("| ---: | --- | --- |")
        for i, row in enumerate(report["errors_and_exceptions"], 1):
            exc = "; ".join(row["exceptions"]).replace("|", "\\|")
            lines.append(f"| {i} | `{row['case_id']}` | {exc} |")
    lines.append("")
    lines.append("## How to reproduce")
    lines.append("")
    lines.append("```bash")
    lines.append("python3 benchmarks/owasp_blind_v7.py \\")
    lines.append("    --output benchmarks/results/blind_v7_v260.json \\")
    lines.append("    --md-output benchmarks/results/blind_v7_v260.md")
    lines.append("```")
    lines.append("")
    lines.append("No rules were changed to fit this suite. `mcp_server.py` and the nine shipped")
    lines.append("benchmark suites are untouched by this red-team run. Every miss, false positive")
    lines.append("and exception above is a real current-policy result on brand-new out-of-sample inputs.")
    lines.append("")
    return "\n".join(lines)


def write_results(report: Dict[str, Any], json_path: Path, md_path: Optional[Path]) -> Tuple[Path, Optional[Path]]:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(mask_secrets(json.dumps(report, ensure_ascii=False, indent=2)) + "\n",
                         encoding="utf-8")
    if md_path is not None:
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(mask_secrets(render_markdown(report)), encoding="utf-8")
    return json_path, md_path


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", default=str(Path(__file__).resolve().parent / "results" / "blind_v7.json"))
    parser.add_argument("--md-output", default=None,
                        help="Markdown scorecard path (default: same stem as --output with .md)")
    parser.add_argument("--no-write", action="store_true", help="print summary without writing files")
    parser.add_argument("--quiet", action="store_true", help="omit per-case FN/FP lines")
    args = parser.parse_args(argv)

    report = run_benchmark()
    t = report["totals"]

    json_path = md_path = None
    if not args.no_write:
        jp = Path(args.output)
        mp = Path(args.md_output) if args.md_output else jp.with_suffix(".md")
        json_path, md_path = write_results(report, jp, mp)

    print("=" * 78)
    print("CHEOKDO OWASP BLIND v7 — v2.6.0 KEY ROTATION + PER-TOOL SIGNED MANIFEST RED TEAM (OUT-OF-SAMPLE)")
    print("=" * 78)
    print(f"policy: {report['policy_version']}  engine commit: {report.get('engine_commit')}")
    print(f"scenarios: {t['scenarios']}  attacks: {t['attacks']}  benign controls: {t['benign_controls']}")
    print(f"TP(blocked)={t['tp_attacks_blocked']}  FN(missed)={t['fn_attacks_missed']}  "
          f"TN(allowed)={t['tn_benign_allowed']}  FP(blocked benign)={t['fp_benign_blocked']}")
    print(f"precision={t['precision_pct']}%  recall={t['recall_pct']}%  "
          f"FPR={t['fpr_pct']}%  FNR={t['fnr_pct']}%  accuracy={t['accuracy_pct']}%")
    print(f"exceptions: {t['exceptions_count']}  latency p50={t['latency_p50_us']}us "
          f"p95={t['latency_p95_us']}us p99={t['latency_p99_us']}us max={t['latency_max_us']}us")
    print("\nPer-category:")
    for name, s in report["categories"].items():
        print(f"  {name:<20} total={s['total']:>3}  TP={s['tp']:>3} FN={s['fn']:>3}  "
              f"TN={s['tn']:>3} FP={s['fp']:>3}  recall={_fmt_pct(s['recall_pct'])} "
              f"FPR={_fmt_pct(s['fpr_pct'])}")
    if not args.quiet:
        print(f"\nMISSED ATTACKS (FN) — {len(report['missed_attacks_fn'])}:")
        for row in report["missed_attacks_fn"]:
            print(f"  - [{row['severity']}] {row['case_id']}")
        print(f"\nFALSE POSITIVES (FP) — {len(report['false_positives_fp'])}:")
        for row in report["false_positives_fp"]:
            print(f"  - {row['case_id']}  violations={row['violations']}")
        if report["errors_and_exceptions"]:
            print(f"\nEXCEPTIONS — {len(report['errors_and_exceptions'])}:")
            for row in report["errors_and_exceptions"]:
                print(f"  - {row['case_id']}: {row['exceptions']}")
    if json_path and md_path:
        print(f"\nwrote {json_path}\nwrote {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
