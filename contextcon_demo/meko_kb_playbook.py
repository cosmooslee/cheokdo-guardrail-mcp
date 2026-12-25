"""Meko Knowledge Base playbook upload + token / latency / relevance metrics.

ContextCon 2027 deep-dive on the Meko context layer:

1. ``knowledgebase_upload_document`` asks Meko for a presigned URL for one
   document (the response playbook, hash-only policy, zero secrets); the
   script POSTs the exact bytes as multipart/form-data (fields in order, the
   file last as field ``file``) and polls ``knowledgebase_document_status``
   with the returned ``key`` until the file is indexed (``state=completed``).
2. ``knowledgebase_search`` runs a fixed set of probes against the uploaded
   playbook and records relevance metrics: hit@1 / hit@3 / hit@5, MRR, the
   top-1 ``distance`` / ``rerank_score`` / ``match_type`` and latency.
3. ``context_search`` (``force_source="knowledge_base"``) confirms the
   playbook is reachable through the shared recall surface and captures its
   ``token_savings`` block.
4. ``track_token_usage`` records token-usage observations against the run's
   conversation trace: one "Embedding (KB query)" per probe query, one
   "Embedding (KB document)" for the playbook, and one "Context retrieval
   (KB)" using Meko's own ``tokens_sent``.  Token counts are local estimates
   (ceil(UTF-8 bytes / 4)) except where Meko reports them; this is stated in
   the output JSON.

Run (key injected from the environment only)::

    export MEKO_API_KEY=mko_tkn_...
    python3 -m contextcon_demo.meko_kb_playbook \
        --json contextcon_demo/benchmarks/results/meko_kb_metrics_live.json
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import secrets
import ssl
import statistics
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib import error as urlerror
from urllib import request as urlrequest

from .meko_adapter import (
    DEFAULT_AGENT_ID,
    DEFAULT_SIGNALS_DATAPACK,
    MekoConfig,
    MekoError,
    MekoMCPClient,
    MekoToolError,
    MekoTransportError,
)

__all__ = [
    "KB_PLAYBOOK_SCHEMA",
    "DEFAULT_KB_DATAPACK",
    "DEFAULT_PLAYBOOK_PATH",
    "DEFAULT_PROBES",
    "Probe",
    "aggregate_probes",
    "build_multipart",
    "build_token_observations",
    "document_descriptor",
    "estimate_tokens",
    "evaluate_probe",
    "extract_tokens_sent",
    "poll_document_status",
    "post_presigned",
    "record_token_usage",
    "run_context_search_check",
    "run_kb_playbook",
    "run_search_probes",
    "scan_playbook_for_secrets",
    "upload_playbook",
]

KB_PLAYBOOK_SCHEMA = "cheokdo-meko-kb-playbook-1"
KB_METRICS_SCHEMA = "cheokdo-meko-kb-metrics-1"
DEFAULT_KB_DATAPACK = DEFAULT_SIGNALS_DATAPACK
DEFAULT_PLAYBOOK_FILENAME = "cheokdo_response_playbook_v1.md"
DEFAULT_PLAYBOOK_PATH = Path(__file__).resolve().parent / "playbook" / DEFAULT_PLAYBOOK_FILENAME
DEFAULT_RESULT_PATH = (Path(__file__).resolve().parent / "benchmarks" / "results"
                       / "meko_kb_metrics_live.json")
HEAD_SAMPLE_BYTES = 3072
DEFAULT_SEARCH_LIMIT = 5
DEFAULT_RUN_ID = "contextcon-2027-kb-playbook"
_TERMINAL_KB_STATES = frozenset({"completed", "failed", "abandoned", "oversized"})


# ---------------------------------------------------------------------------
# Probes (query -> anchor substrings that must appear in a relevant chunk)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Probe:
    probe_id: str
    query: str
    anchors: Tuple[str, ...]


DEFAULT_PROBES: Tuple[Probe, ...] = (
    Probe("thresholds",
          "At what risk score does Cheokdo require a step-up challenge versus block the action?",
          ("step-up threshold = 30", "block threshold = 55")),
    Probe("quarantine",
          "How long is a cluster quarantined after a block and what happens to retries during quarantine?",
          ("quarantine_seconds = 43200", "attacker_memory:quarantine_active", "quarantined for 12 h")),
    Probe("raw_hash_policy",
          "What data is hashed before it leaves the ledger and which raw identifiers are never sent to Meko?",
          ("salted SHA-256", "Raw identifiers are never stored")),
    Probe("slow_drip",
          "How does the slow-drip budget probe rule work and what is the probe amount ratio?",
          ("probe_amount_ratio = 0.10", "slow_drip")),
    Probe("pattern_replay",
          "How is a confirmed attack pattern recorded and how does it trigger on a new account replaying the same sequence?",
          ("known_attacker_pattern", "confirmed 3-signal pattern", "cheokdo-confirmed-patterns")),
    Probe("fail_closed",
          "What is the fail-closed behavior when the Meko context layer is unavailable?",
          ("MEKO_UNAVAILABLE", "fail-closed")),
    Probe("fp_tuning",
          "How was the false-positive rate tuned for benign high-frequency card spending?",
          ("Volume-bonus repeat gate", "0.00 %", "0.52 %")),
)


# ---------------------------------------------------------------------------
# Document descriptor + multipart upload to the presigned URL
# ---------------------------------------------------------------------------

def document_descriptor(content: bytes, filename: str) -> Dict[str, Any]:
    """Size, SHA-256 and the first-3072-byte base64 head Meko asks for."""
    if not isinstance(content, (bytes, bytearray)) or not content:
        raise ValueError("document content must be non-empty bytes")
    raw = bytes(content)
    head = raw[:HEAD_SAMPLE_BYTES]
    return {
        "filename": str(filename),
        "size": len(raw),
        "content_hash": hashlib.sha256(raw).hexdigest(),
        "content_head_base64": base64.b64encode(head).decode("ascii"),
    }


def _quote_filename(filename: str) -> str:
    return str(filename).replace("\\", "\\\\").replace('"', "%22").replace("\r", " ").replace("\n", " ")


def build_multipart(fields: Sequence[Tuple[str, str]], filename: str, content: bytes,
                    *, file_field: str = "file", file_content_type: str = "text/markdown",
                    boundary: Optional[str] = None) -> Tuple[bytes, str]:
    """Encode a multipart/form-data body: every field in order, then the file last."""
    if isinstance(fields, Mapping):
        items: List[Tuple[str, str]] = [(str(k), str(v)) for k, v in fields.items()]
    else:
        items = [(str(k), str(v)) for k, v in fields]
    b = boundary or ("----cheokdo" + secrets.token_hex(12))
    parts: List[bytes] = []
    for name, value in items:
        parts.append(
            f"--{b}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n".encode("utf-8"))
    parts.append(
        (f"--{b}\r\nContent-Disposition: form-data; name=\"{file_field}\"; "
         f"filename=\"{_quote_filename(filename)}\"\r\n"
         f"Content-Type: {file_content_type}\r\n\r\n").encode("utf-8"))
    parts.append(bytes(content))
    parts.append(f"\r\n--{b}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={b}"


def post_presigned(url: str, fields: Sequence[Tuple[str, str]], filename: str, content: bytes,
                   *, content_type: str = "text/markdown", timeout: float = 60.0) -> int:
    """POST the exact document bytes to the presigned URL (no auth header is added)."""
    body, multipart_type = build_multipart(fields, filename, content, file_content_type=content_type)
    request = urlrequest.Request(
        url, data=body, headers={"Content-Type": multipart_type}, method="POST")
    try:
        with urlrequest.urlopen(request, timeout=timeout, context=ssl.create_default_context()) as response:
            response.read()
            return int(response.status)
    except urlerror.HTTPError as exc:
        try:
            exc.read()
        except Exception:  # pragma: no cover - defensive
            pass
        return int(exc.code)
    except (urlerror.URLError, TimeoutError, OSError) as exc:
        raise MekoTransportError(f"presigned upload POST failed: {exc}") from None


def upload_playbook(client: MekoMCPClient, *, conversation_id: str, datapack_id: str,
                    path: Path = DEFAULT_PLAYBOOK_PATH, agent_id: Optional[str] = None,
                    post_fn: Callable[..., int] = post_presigned) -> Dict[str, Any]:
    """Request the presigned URL, POST the file, and return the document key.

    The presigned URL is a temporary credential and is deliberately not returned
    or logged.
    """
    path = Path(path)
    content = path.read_bytes()
    descriptor = document_descriptor(content, path.name)
    arguments: Dict[str, Any] = {
        "filename": descriptor["filename"],
        "size": descriptor["size"],
        "content_hash": descriptor["content_hash"],
        "content_head_base64": descriptor["content_head_base64"],
        "conversation_id": conversation_id,
        "datapack_id": datapack_id,
    }
    if agent_id:
        arguments["agent_id"] = agent_id
    payload = client.call_tool("knowledgebase_upload_document", arguments)
    if not isinstance(payload, Mapping):
        raise MekoToolError("upload_reply_invalid", "knowledgebase_upload_document reply is not an object", payload)
    if payload.get("error"):
        raise MekoToolError(str(payload.get("error")),
                            str(payload.get("detail") or payload.get("message") or ""), payload)
    document_key = str(payload.get("key") or payload.get("document_key") or "")
    already = bool(payload.get("already_uploaded"))
    out: Dict[str, Any] = {
        "descriptor": descriptor,
        "already_uploaded": already,
        "document_key": document_key,
        "document_id": str(payload.get("document_id") or ""),
        "upload_http_status": None,
        "fields_count": 0,
    }
    if already:
        out["existing_filename"] = str(payload.get("existing_filename") or "")
        return out
    url = str(payload.get("url") or "")
    if not url:
        raise MekoToolError("upload_url_missing", "knowledgebase_upload_document returned no url", payload)
    raw_fields = payload.get("fields") or {}
    if isinstance(raw_fields, Mapping):
        fields: List[Tuple[str, str]] = [(str(k), str(v)) for k, v in raw_fields.items()]
    elif isinstance(raw_fields, Sequence):
        fields = [(str(pair[0]), str(pair[1])) for pair in raw_fields if len(pair) >= 2]
    else:
        fields = []
    out["fields_count"] = len(fields)
    status = post_fn(url, fields, descriptor["filename"], content)
    out["upload_http_status"] = int(status)
    if int(status) < 200 or int(status) >= 300:
        raise MekoToolError("upload_post_failed", f"presigned upload POST returned HTTP {status}")
    if not document_key:
        raise MekoToolError("upload_key_missing", "knowledgebase_upload_document returned no key", payload)
    return out


def poll_document_status(client: MekoMCPClient, *, conversation_id: str, datapack_id: str,
                         document_key: str, agent_id: Optional[str] = None,
                         timeout_s: float = 180.0, poll_s: float = 2.0,
                         sleep: Callable[[float], None] = time.sleep,
                         clock: Callable[[], float] = time.monotonic
                         ) -> Dict[str, Any]:
    """Poll ``knowledgebase_document_status`` until the document is indexed."""
    deadline = clock() + float(timeout_s)
    states: List[Dict[str, Any]] = []
    started = clock()
    while True:
        arguments: Dict[str, Any] = {
            "document_key": document_key,
            "conversation_id": conversation_id,
            "datapack_id": datapack_id,
        }
        if agent_id:
            arguments["agent_id"] = agent_id
        payload = client.call_tool("knowledgebase_document_status", arguments)
        if not isinstance(payload, Mapping):
            raise MekoToolError("document_status_invalid", "document status reply is not an object", payload)
        state = str(payload.get("state") or "").strip().lower()
        states.append({"t_ms": round((clock() - started) * 1000.0, 1), "state": state})
        if state == "completed":
            return {"state": state, "payload": dict(payload), "states": states,
                    "wait_ms": round((clock() - started) * 1000.0, 1)}
        if state in _TERMINAL_KB_STATES:
            raise MekoToolError(f"kb_index_{state}", str(payload.get("message") or ""), payload)
        remaining = deadline - clock()
        if remaining <= 0:
            raise MekoToolError("kb_index_timeout", f"last state {state!r} after {timeout_s}s", payload)
        sleep(min(float(poll_s), remaining))


# ---------------------------------------------------------------------------
# Relevance metrics
# ---------------------------------------------------------------------------

def _chunk_text(hit: Mapping[str, Any]) -> str:
    for key in ("chunk_text", "text", "content", "chunk"):
        value = hit.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _finite(value: Any) -> Optional[float]:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def evaluate_probe(probe: Probe, results: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Rank of the first chunk that contains any of the probe's anchors."""
    anchors = tuple(a.lower() for a in probe.anchors)
    rank = 0
    for index, hit in enumerate(results, 1):
        if not isinstance(hit, Mapping):
            continue
        text = _chunk_text(hit).lower()
        if any(anchor in text for anchor in anchors):
            rank = index
            break
    top1 = results[0] if results and isinstance(results[0], Mapping) else {}
    top1_text = _chunk_text(top1)
    return {
        "probe_id": probe.probe_id,
        "query": probe.query,
        "anchors": list(probe.anchors),
        "n_results": len(results),
        "first_relevant_rank": rank or None,
        "reciprocal_rank": round(1.0 / rank, 4) if rank else 0.0,
        "hit_at_1": rank == 1,
        "hit_at_3": 0 < rank <= 3,
        "hit_at_5": 0 < rank <= 5,
        "top1": {
            "document_id": str(top1.get("document_id") or ""),
            "rank": top1.get("rank"),
            "match_type": str(top1.get("match_type") or ""),
            "distance": _finite(top1.get("distance")),
            "rerank_score": _finite(top1.get("rerank_score")),
            "chunk_chars": len(top1_text),
        },
        "result_states": [
            {
                "rank": index,
                "match_type": str(hit.get("match_type") or ""),
                "distance": _finite(hit.get("distance")),
                "rerank_score": _finite(hit.get("rerank_score")),
                "contains_anchor": any(a in _chunk_text(hit).lower() for a in anchors),
            }
            for index, hit in enumerate(results, 1) if isinstance(hit, Mapping)
        ],
    }


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(float(ordered[0]), 2)
    index = min(len(ordered) - 1, max(0, int(math.ceil(pct / 100.0 * len(ordered))) - 1))
    return round(float(ordered[index]), 2)


def aggregate_probes(probe_results: Sequence[Mapping[str, Any]],
                     latencies_ms: Sequence[float]) -> Dict[str, Any]:
    n = len(probe_results)
    hits = {f"hit_at_{k}": sum(1 for p in probe_results if p.get(f"hit_at_{k}")) for k in (1, 3, 5)}
    mrr = round(sum(float(p.get("reciprocal_rank") or 0.0) for p in probe_results) / n, 4) if n else 0.0
    distances = [p["top1"]["distance"] for p in probe_results if p.get("top1", {}).get("distance") is not None]
    reranks = [p["top1"]["rerank_score"] for p in probe_results
               if p.get("top1", {}).get("rerank_score") is not None]
    match_types: Dict[str, int] = {}
    for p in probe_results:
        mt = str(p.get("top1", {}).get("match_type") or "unknown")
        match_types[mt] = match_types.get(mt, 0) + 1
    latencies = [float(x) for x in latencies_ms]
    return {
        "n_probes": n,
        "hit_at_1": {"count": hits["hit_at_1"], "rate": round(hits["hit_at_1"] / n, 4) if n else 0.0},
        "hit_at_3": {"count": hits["hit_at_3"], "rate": round(hits["hit_at_3"] / n, 4) if n else 0.0},
        "hit_at_5": {"count": hits["hit_at_5"], "rate": round(hits["hit_at_5"] / n, 4) if n else 0.0},
        "mrr": mrr,
        "mean_top1_distance": round(statistics.fmean(distances), 4) if distances else None,
        "mean_top1_rerank_score": round(statistics.fmean(reranks), 4) if reranks else None,
        "top1_match_types": match_types,
        "latency_ms": {
            "mean": round(statistics.fmean(latencies), 2) if latencies else 0.0,
            "p50": _percentile(latencies, 50),
            "p95": _percentile(latencies, 95),
            "max": round(max(latencies), 2) if latencies else 0.0,
        },
    }


def run_search_probes(client: MekoMCPClient, *, conversation_id: str, datapack_id: str,
                      probes: Sequence[Probe] = DEFAULT_PROBES,
                      limit: int = DEFAULT_SEARCH_LIMIT, agent_id: Optional[str] = None,
                      clock: Callable[[], float] = time.perf_counter) -> Dict[str, Any]:
    """Run ``knowledgebase_search`` for each probe and score relevance + latency."""
    probe_results: List[Dict[str, Any]] = []
    latencies: List[float] = []
    for probe in probes:
        arguments: Dict[str, Any] = {
            "query": probe.query,
            "conversation_id": conversation_id,
            "datapack_id": datapack_id,
            "limit": int(limit),
        }
        if agent_id:
            arguments["agent_id"] = agent_id
        started = clock()
        payload = client.call_tool("knowledgebase_search", arguments)
        latency = round((clock() - started) * 1000.0, 2)
        latencies.append(latency)
        if isinstance(payload, Mapping):
            raw_results = payload.get("results") or []
        elif isinstance(payload, list):
            raw_results = payload
        else:
            raw_results = []
        results = [h for h in raw_results if isinstance(h, Mapping)]
        evaluated = evaluate_probe(probe, results)
        evaluated["latency_ms"] = latency
        probe_results.append(evaluated)
    return {
        "limit": int(limit),
        "probes": probe_results,
        "latency_ms": latencies,
        "aggregate": aggregate_probes(probe_results, latencies),
    }


def run_context_search_check(client: MekoMCPClient, *, conversation_id: str, datapack_id: str,
                             query: str, limit: int = 3,
                             clock: Callable[[], float] = time.perf_counter) -> Dict[str, Any]:
    """Confirm the playbook comes back through ``context_search`` (knowledge_base bucket)."""
    started = clock()
    payload = client.call_tool("context_search", {
        "query": query,
        "conversation_id": conversation_id,
        "datapack_id": datapack_id,
        "limit": int(limit),
        "force_source": "knowledge_base",
    })
    latency = round((clock() - started) * 1000.0, 2)
    results = payload.get("results") if isinstance(payload, Mapping) else None
    if isinstance(results, Mapping):
        bucket = results.get("knowledge_base") or []
    elif isinstance(results, list):
        bucket = results
    else:
        bucket = []
    hits = [h for h in bucket if isinstance(h, Mapping)] if isinstance(bucket, list) else []
    token_savings = payload.get("token_savings") if isinstance(payload, Mapping) else None
    return {
        "query": query,
        "latency_ms": latency,
        "knowledge_base_hits": len(hits),
        "top1_match_type": str(hits[0].get("match_type") or "") if hits else "",
        "top1_distance": _finite(hits[0].get("distance")) if hits else None,
        "top1_rerank_score": _finite(hits[0].get("rerank_score")) if hits else None,
        "match_quality": payload.get("match_quality") if isinstance(payload, Mapping) else None,
        "agent_hint": str(payload.get("agent_hint") or "") if isinstance(payload, Mapping) else "",
        "token_savings": token_savings if isinstance(token_savings, Mapping) else None,
        "results_buckets": sorted(results.keys()) if isinstance(results, Mapping) else [],
    }


# ---------------------------------------------------------------------------
# Token usage observations (track_token_usage)
# ---------------------------------------------------------------------------

def estimate_tokens(text: str) -> int:
    """Deterministic local token estimate: ceil(UTF-8 bytes / 4), at least 1."""
    return max(1, (len(str(text).encode("utf-8")) + 3) // 4)


def extract_tokens_sent(token_savings: Any) -> Optional[int]:
    """Read the tokens-sent figure from a context_search ``token_savings`` block."""
    if not isinstance(token_savings, Mapping):
        return None
    bucket = token_savings.get("knowledge_base")
    for candidate in (bucket.get("tokens_sent") if isinstance(bucket, Mapping) else None,
                      token_savings.get("tokens_sent"),
                      token_savings.get("total_tokens")):
        if isinstance(candidate, (int, float)) and not isinstance(candidate, bool):
            return int(candidate)
    return None


def build_token_observations(playbook_text: str, probes: Sequence[Probe], *,
                             conversation_id: str, datapack_id: str,
                             context_tokens_sent: Optional[int] = None
                             ) -> List[Dict[str, Any]]:
    """Observations recorded with ``track_token_usage`` for this run."""
    observations: List[Dict[str, Any]] = []
    for probe in probes:
        tokens = estimate_tokens(probe.query)
        observations.append({
            "conversation_id": conversation_id,
            "name": "Embedding (KB query)",
            "input_tokens": tokens,
            "output_tokens": 0,
            "total_tokens": tokens,
            "model": "estimate:ceil(utf8_bytes/4)",
            "datapack_id": datapack_id,
        })
    doc_tokens = estimate_tokens(playbook_text)
    observations.append({
        "conversation_id": conversation_id,
        "name": "Embedding (KB document)",
        "input_tokens": doc_tokens,
        "output_tokens": 0,
        "total_tokens": doc_tokens,
        "model": "estimate:ceil(utf8_bytes/4)",
        "datapack_id": datapack_id,
    })
    if context_tokens_sent is not None:
        observations.append({
            "conversation_id": conversation_id,
            "name": "Context retrieval (KB)",
            "input_tokens": int(context_tokens_sent),
            "output_tokens": 0,
            "total_tokens": int(context_tokens_sent),
            "model": "meko-context-search tokens_sent",
            "datapack_id": datapack_id,
        })
    return observations


def record_token_usage(client: MekoMCPClient,
                       observations: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Call ``track_token_usage`` for each observation; return args + reply."""
    allowed = ("conversation_id", "name", "input_tokens", "output_tokens", "total_tokens",
               "model", "message_id", "datapack_id")
    recorded: List[Dict[str, Any]] = []
    for observation in observations:
        arguments = {k: observation[k] for k in allowed if k in observation and observation[k] is not None}
        reply = client.call_tool("track_token_usage", arguments)
        entry = {k: arguments.get(k) for k in
                 ("name", "input_tokens", "output_tokens", "total_tokens", "model")}
        entry["ok"] = not (isinstance(reply, Mapping) and reply.get("error"))
        entry["reply_keys"] = sorted(reply.keys()) if isinstance(reply, Mapping) else []
        entry["reply"] = reply if isinstance(reply, (Mapping, list, str, int, float, bool)) else str(reply)
        recorded.append(entry)
    return recorded


# ---------------------------------------------------------------------------
# Playbook secret scan (must stay empty)
# ---------------------------------------------------------------------------

_SECRET_PATTERNS = (
    ("meko_key_prefix", re.compile(r"mko_tkn_[A-Za-z0-9_\-]+")),
    ("openai_like", re.compile(r"\bsk-[A-Za-z0-9]{16,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghs)_[A-Za-z0-9]{20,}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("email_address", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("bearer_header", re.compile(r"Authorization:\s*Bearer\s+\S+", re.IGNORECASE)),
)


def scan_playbook_for_secrets(text: str) -> List[Dict[str, str]]:
    """Return every secret-shaped match found in the playbook (expected: none)."""
    hits: List[Dict[str, str]] = []
    for name, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            hits.append({"pattern": name, "match": match.group(0)[:24]})
    return hits


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def _resolve_datapack(client: MekoMCPClient, *, agent_id: str, datapack_name: str,
                      session_id: str) -> Tuple[str, str]:
    """Find the datapack id by name (creates it when missing)."""
    boot = client.call_tool("conversation_create", {
        "agent_id": agent_id, "session_id": session_id,
        "title": f"Cheokdo KB playbook bootstrap ({session_id})",
    })
    boot_cid = str((boot or {}).get("id") or (boot or {}).get("conversation_id") or "")
    if not boot_cid:
        raise MekoToolError("conversation_create_failed", "bootstrap conversation has no id", boot)
    listed = client.call_tool("datapack_list", {"conversation_id": boot_cid})
    items: Sequence[Any] = []
    if isinstance(listed, list):
        items = listed
    elif isinstance(listed, Mapping):
        items = listed.get("datapacks") or listed.get("items") or []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("datapack_name") or item.get("name") or "")
        if name == datapack_name:
            did = str(item.get("datapack_id") or item.get("id") or "")
            if did:
                return did, boot_cid
    created = client.call_tool("datapack_create", {
        "name": datapack_name,
        "description": "Cheokdo Remember-the-Attacker: hash-only risk signals (+ response playbook KB)",
        "conversation_id": boot_cid,
    })
    did = ""
    if isinstance(created, Mapping):
        did = str(created.get("datapack_id") or created.get("id") or "")
    if not did:
        raise MekoToolError("datapack_create_failed", f"could not create datapack {datapack_name}", created)
    return did, boot_cid


def run_kb_playbook(*, config: Optional[MekoConfig] = None, run_id: str = DEFAULT_RUN_ID,
                    playbook_path: Path = DEFAULT_PLAYBOOK_PATH,
                    datapack_name: str = DEFAULT_KB_DATAPACK,
                    probes: Sequence[Probe] = DEFAULT_PROBES, limit: int = DEFAULT_SEARCH_LIMIT,
                    poll_timeout_s: float = 180.0, poll_interval_s: float = 2.0,
                    client: Optional[MekoMCPClient] = None,
                    post_fn: Callable[..., int] = post_presigned,
                    sleep: Callable[[float], None] = time.sleep,
                    clock: Callable[[], float] = time.monotonic,
                    perf_clock: Callable[[], float] = time.perf_counter) -> Dict[str, Any]:
    """Upload the playbook, poll indexing, run probes, record token usage."""
    cfg = config or MekoConfig.from_env()
    cfg.validate()
    own_client = client is None
    mcp = client or MekoMCPClient(cfg.mcp_url, cfg.api_key, user_agent=cfg.user_agent,
                                  timeout=cfg.timeout_seconds)
    started = perf_clock()
    try:
        mcp.initialize()
        datapack_id, bootstrap_cid = _resolve_datapack(
            mcp, agent_id=cfg.agent_id, datapack_name=datapack_name,
            session_id=f"cheokdo-{run_id}-kb-bootstrap")
        run_conv = mcp.call_tool("conversation_create", {
            "agent_id": cfg.agent_id, "session_id": f"cheokdo-{run_id}-kb",
            "datapack_id": datapack_id, "title": f"Cheokdo KB playbook run {run_id}",
        })
        conversation_id = str((run_conv or {}).get("id") or (run_conv or {}).get("conversation_id") or "")
        if not conversation_id:
            raise MekoToolError("conversation_create_failed", "KB run conversation has no id", run_conv)

        playbook_text = Path(playbook_path).read_text(encoding="utf-8")
        secret_hits = scan_playbook_for_secrets(playbook_text)

        upload_started = perf_clock()
        upload = upload_playbook(mcp, conversation_id=conversation_id, datapack_id=datapack_id,
                                 path=Path(playbook_path), agent_id=cfg.agent_id, post_fn=post_fn)
        upload_ms = round((perf_clock() - upload_started) * 1000.0, 2)
        indexed = poll_document_status(
            mcp, conversation_id=conversation_id, datapack_id=datapack_id,
            document_key=upload["document_key"], agent_id=cfg.agent_id,
            timeout_s=poll_timeout_s, poll_s=poll_interval_s, sleep=sleep, clock=clock)
        index_wait_ms = round((perf_clock() - upload_started) * 1000.0, 2)
        document_id = str(indexed["payload"].get("document_id") or upload.get("document_id") or "")

        search = run_search_probes(mcp, conversation_id=conversation_id, datapack_id=datapack_id,
                                   probes=probes, limit=limit, agent_id=cfg.agent_id, clock=perf_clock)
        if not document_id:
            document_id = next((p["top1"]["document_id"] for p in search["probes"]
                                if p.get("top1", {}).get("document_id")), "")
        ctx_query = probes[0].query if probes else "Cheokdo response playbook risk thresholds"
        context_check = run_context_search_check(
            mcp, conversation_id=conversation_id, datapack_id=datapack_id,
            query=ctx_query, limit=3, clock=perf_clock)
        tokens_sent = extract_tokens_sent(context_check.get("token_savings"))

        observations = build_token_observations(
            playbook_text, probes, conversation_id=conversation_id, datapack_id=datapack_id,
            context_tokens_sent=tokens_sent)
        token_usage = record_token_usage(mcp, observations)
        totals = {
            "observations": len(token_usage),
            "input_tokens": sum(int(o["input_tokens"] or 0) for o in token_usage),
            "output_tokens": sum(int(o["output_tokens"] or 0) for o in token_usage),
            "total_tokens": sum(int(o["total_tokens"] or 0) for o in token_usage),
            "ok": sum(1 for o in token_usage if o.get("ok")),
        }
        result: Dict[str, Any] = {
            "schema": KB_METRICS_SCHEMA,
            "title": "Meko Knowledge Base playbook upload + token / latency / relevance metrics (LIVE)",
            "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "run_id": run_id,
            "meko": {
                "mcp_url": cfg.mcp_url,
                "server_info": dict(mcp.server_info),
                "protocol_version": mcp.protocol_version,
                "agent_id": cfg.agent_id,
                "requests": mcp.request_count,
            },
            "datapack": {"name": datapack_name, "datapack_id": datapack_id},
            "conversations": {"bootstrap_id": bootstrap_cid, "kb_run_id": conversation_id},
            "document": {
                "filename": upload["descriptor"]["filename"],
                "size": upload["descriptor"]["size"],
                "sha256": upload["descriptor"]["content_hash"],
                "document_key": upload["document_key"],
                "document_id": document_id,
                "already_uploaded": upload["already_uploaded"],
                "upload_http_status": upload["upload_http_status"],
                "presigned_fields_count": upload["fields_count"],
                "index_state": indexed["state"],
                "index_states": indexed["states"],
                "index_message": str(indexed["payload"].get("message") or ""),
                "upload_call_ms": upload_ms,
                "upload_to_indexed_ms": index_wait_ms,
            },
            "knowledgebase_search": search,
            "context_search_check": context_check,
            "token_usage": {
                "method": ("input_tokens are local estimates ceil(UTF-8 bytes / 4) for embedding sinks; "
                           "the 'Context retrieval (KB)' row uses Meko's own token_savings.tokens_sent. "
                           "output_tokens = 0 (no LLM generation in this run)."),
                "totals": totals,
                "observations": token_usage,
            },
            "latency_ms": {
                "kb_search": search["aggregate"]["latency_ms"],
                "context_search": context_check["latency_ms"],
                "upload_call": upload_ms,
                "upload_to_indexed": index_wait_ms,
                "total_run": round((perf_clock() - started) * 1000.0, 2),
            },
            "raw_scan": {"playbook_secret_hits": secret_hits, "clean": not secret_hits},
        }
        return result
    finally:
        if own_client:
            mcp.close()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m contextcon_demo.meko_kb_playbook",
        description="Upload the Cheokdo playbook to the Meko knowledge base and measure retrieval.")
    parser.add_argument("--json", default=str(DEFAULT_RESULT_PATH), help="output JSON path")
    parser.add_argument("--playbook", default=str(DEFAULT_PLAYBOOK_PATH), help="playbook markdown path")
    parser.add_argument("--datapack", default=DEFAULT_KB_DATAPACK, help="target datapack name")
    parser.add_argument("--run-id", default=DEFAULT_RUN_ID)
    parser.add_argument("--limit", type=int, default=DEFAULT_SEARCH_LIMIT)
    parser.add_argument("--poll-timeout", type=float, default=180.0)
    parser.add_argument("--poll-interval", type=float, default=2.0)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        result = run_kb_playbook(
            run_id=args.run_id, playbook_path=Path(args.playbook), datapack_name=args.datapack,
            limit=args.limit, poll_timeout_s=args.poll_timeout, poll_interval_s=args.poll_interval)
    except MekoError as exc:
        print(f"MEKO UNAVAILABLE ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 2
    out_path = Path(args.json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    doc = result["document"]
    agg = result["knowledgebase_search"]["aggregate"]
    print(f"KB PLAYBOOK backend=meko datapack={result['datapack']['name']} "
          f"doc_key={doc['document_key']} state={doc['index_state']} "
          f"size={doc['size']} already_uploaded={doc['already_uploaded']}")
    print(f"KB SEARCH n={agg['n_probes']} hit@1={agg['hit_at_1']['count']}/{agg['n_probes']} "
          f"hit@3={agg['hit_at_3']['count']}/{agg['n_probes']} MRR={agg['mrr']} "
          f"latency_ms mean={agg['latency_ms']['mean']} p95={agg['latency_ms']['p95']}")
    print(f"TOKEN USAGE observations={result['token_usage']['totals']['observations']} "
          f"total_tokens={result['token_usage']['totals']['total_tokens']} "
          f"context_search_savings={result['context_search_check']['token_savings']}")
    print(f"RAW SCAN playbook_secret_hits={len(result['raw_scan']['playbook_secret_hits'])} "
          f"clean={result['raw_scan']['clean']}")
    print(f"WROTE {out_path}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
