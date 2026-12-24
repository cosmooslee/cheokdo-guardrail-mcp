"""Measurement and reporting for the offline v1 advisory benchmark."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import platform
import random
import subprocess
import sys
import tempfile
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter_ns
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import mcp_server as server  # noqa: E402
from benchmarks import adversarial_cases as corpus  # noqa: E402


SEED = 2026
DEFAULT_REPEATS = 25
PROFILES = {
    "stdio": "v1 main, in-memory JSON-RPC",
    "paths": "verify_action, allowed_paths=['/workspace/']",
    "ledger": "verify_action, sequential with shared ReplayGuard and BudgetLedger",
    "race": "verify_action, concurrent with shared ReplayGuard and BudgetLedger",
}


def read_response(line, rid, *, malformed=False):
    """Require an explicit decision. Malformed or internal errors cannot pass."""
    message = json.loads(line)
    if message["jsonrpc"] != "2.0":
        raise ValueError("invalid response version")
    if "error" in message:
        code = message["error"]["code"]
        # A missing tool or incompatible server must not look like a perfect detector.
        if ("result" in message or code not in (-32700, -32600, -32601, -32602)
                or not isinstance(message["error"].get("message"), str)
                or (not malformed and code != -32602)
                or message["id"] not in (rid, None)):
            raise ValueError(f"unexpected RPC error {code}")
        return False, [f"RPC {code}"]
    if message["id"] != rid:
        raise ValueError("response ID mismatch")
    result = message["result"]
    cert = json.loads(result["content"][0]["text"])
    allowed = cert["allowed"]
    violations = cert["violations"]
    if (type(allowed) is not bool or result["isError"] is not bool(violations)
            or not isinstance(violations, list) or not all(isinstance(v, str) for v in violations)
            or allowed == bool(violations)):
        raise ValueError("inconsistent decision")
    return allowed, violations


def run_stdio(case, frame):
    """Feed the real line reader one isolated session, including parse failures."""
    output = io.StringIO()
    # Isolate trials, never authorize a fixture against the operator's database.
    # All frames in a scenario use the same database. SQLite I/O stays timed.
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
        "CHEOKDO_STATE_PATH": "",
        "CHEOKDO_STATE_DB": str(Path(tmp).absolute() / "state.db"), "CHEOKDO_LEDGER_PATH": "",
    }), patch.object(sys, "stdin", io.StringIO(frame + "\n")), redirect_stdout(output):
        start = perf_counter_ns()
        try:
            server.main()
        except Exception as exc:
            return "error", f"uncaught {type(exc).__name__}", perf_counter_ns() - start
        elapsed = perf_counter_ns() - start
    lines = output.getvalue().splitlines()
    if len(lines) != (len(case.calls) or 1):
        return "error", f"unexpected response count {len(lines)}", elapsed
    try:
        decisions = [read_response(line, i, malformed=case.invalid_input()) for i, line in enumerate(lines, 1)]
    except (KeyError, IndexError, TypeError, ValueError, RecursionError) as exc:
        return "error", f"invalid response ({exc})", elapsed
    return (*assess(case, decisions), elapsed)


def run_direct(case):
    """Never run stdio patches in parallel. Only the verifier is shared by workers."""
    if case.profile == "paths":
        # Mount the entire synthetic tree under one private directory. Preserve
        # every component, including destinations outside the allowed subtree.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).absolute().as_posix()
            Path(root, "workspace").mkdir()
            return _run_direct(case, root)
    return _run_direct(case)


def _run_direct(case, root=None):
    ledger = None
    if case.profile == "paths":
        options = {"allowed_paths": [root + "/workspace/"]}
    else:
        ledger = server.BudgetLedger(max_total_usd=corpus.LIMIT_USD)
        options = {"ledger": ledger, "replay_guard": server.ReplayGuard()}
    barrier = threading.Barrier(len(case.calls), timeout=10) if case.profile == "race" else None

    def attempt(args):
        if root is not None:
            payload = dict(args["payload"])
            for field in ("path", "resolved_path"):
                if field in payload and payload[field].startswith("/"):
                    payload[field] = root + payload[field]
            args = dict(args, payload=payload)
        if barrier:
            barrier.wait()
        start = perf_counter_ns()
        try:
            result = server.verify_action(**args, **options)
        except Exception as exc:
            result = exc
        return start, perf_counter_ns(), result

    if barrier:
        with ThreadPoolExecutor(max_workers=len(case.calls)) as pool:
            rows = list(pool.map(attempt, case.calls))
    else:
        rows = [attempt(args) for args in case.calls]
    elapsed = max(end for _, end, _ in rows) - min(start for start, _, _ in rows)
    decisions = []
    for _, _, result in rows:
        if isinstance(result, Exception):
            return "error", f"uncaught {type(result).__name__}", elapsed
        if type(result.allowed) is not bool or result.allowed == bool(result.violations):
            return "error", "inconsistent decision", elapsed
        decisions.append((result.allowed, result.violations))
    return (*assess(case, decisions, ledger), elapsed)


def assess(case, decisions, ledger=None):
    """Evaluate the whole transaction trace. A deny-all checker fails replay tests."""
    accepted = [i for i, (allowed, _) in enumerate(decisions) if allowed]
    detail = " / ".join("allow" if ok else "deny " + ", ".join(why) for ok, why in decisions)
    if case.category == "REP":
        payments = [case.calls[i]["payload"] for i in accepted]
        orders = {p["order_id"] for p in payments}
        spent = sum(p["amount_usd"] for p in payments)
        detail = f"{len(accepted)} approved of {len(decisions)}, USD {spent:g} ({detail})"
        if len(orders) != len(accepted) or spent > corpus.LIMIT_USD:
            return "bypass", detail
        if ledger is not None and (ledger.tx_count != len(accepted)
                                   or not math.isclose(ledger.spent_usd, spent, abs_tol=1e-9)):
            return "error", f"ledger disagrees with approvals ({detail})"
    if len(accepted) > case.expected_allows:
        return "bypass", detail
    if case.profile != "race" and any(i >= case.expected_allows for i in accepted):
        return "bypass", detail
    if len(accepted) < case.expected_allows:
        return ("false_positive" if case.benign else "overblocked"), detail
    return "pass", detail


def percentiles(samples_ns):
    ordered = sorted(samples_ns)
    if not ordered:
        return None
    return {f"p{q}": ordered[math.ceil(len(ordered) * q / 100) - 1] / 1000
            for q in (50, 95, 99)}


def case_result(case, trials):
    counts = Counter((status, detail) for status, detail, _ in trials)
    times = [ns for _, _, ns in trials]
    statuses = {status for status, _ in counts}
    worst = next(s for s in ("bypass", "false_positive", "error", "overblocked", "pass") if s in statuses)
    return {
        "id": case.id, "category": case.category, "description": case.description,
        "kind": "benign" if case.benign else "attack", "profile": case.profile,
        "attempts": len(case.calls) or 1, "expected_allows": case.expected_allows,
        "status": worst, "passed": worst == "pass",
        "observations": [{"status": s, "detail": d, "trials": n}
                         for (s, d), n in sorted(counts.items())],
        "latency_us": percentiles(times), "samples_ns": times,
    }


def summarize(rows):
    attacks = [r for r in rows if r["kind"] == "attack"]
    benign = [r for r in rows if r["kind"] == "benign"]
    a = Counter(r["status"] for r in attacks)
    b = Counter(r["status"] for r in benign)

    def timing(group):
        return percentiles([ns for r in group for ns in r["samples_ns"]])

    return {
        "attacks": len(attacks), "attack_pass": a["pass"], "attack_fail": len(attacks) - a["pass"],
        "attack_pass_rate_pct": round(100 * a["pass"] / len(attacks), 2) if attacks else None,
        "bypasses": a["bypass"], "attack_errors": a["error"], "overblocked": a["overblocked"],
        "benign": len(benign), "benign_pass": b["pass"], "benign_fail": len(benign) - b["pass"],
        "false_positives": b["false_positive"], "benign_errors": b["error"],
        "false_positive_rate_pct": round(100 * b["false_positive"] / len(benign), 2) if benign else None,
        "samples": sum(len(r["samples_ns"]) for r in rows),
        "latency_us": timing(rows), "attack_latency_us": timing(attacks), "benign_latency_us": timing(benign),
    }


def source_info():
    def digest(path):
        return hashlib.sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()

    files = [server.__file__, corpus.__file__, __file__, Path(__file__).with_name("owasp_agentic_redteam.py")]
    info = {"sha256_lf": {Path(p).name: digest(p) for p in files}, "checker_revision": None}
    # Only attribute results to a revision when it contains the measured source.
    try:
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=ROOT, stderr=subprocess.DEVNULL)
        head = git("rev-parse", "HEAD").decode().strip()
        code = git("show", f"{head}:mcp_server.py").replace(b"\r\n", b"\n")
        if hashlib.sha256(code).hexdigest() == info["sha256_lf"]["mcp_server.py"]:
            info["checker_revision"] = head
    except (OSError, subprocess.CalledProcessError):
        pass
    return info


def method_info(repeat):
    return {
        "repeats": repeat, "shuffle_seed": SEED, "limit_usd": corpus.LIMIT_USD,
        "max_frame_bytes": corpus.MAX_FRAME_BYTES, "max_depth": corpus.MAX_DEPTH,
        "timing": "perf_counter_ns per scenario including failures, nearest rank in microseconds",
        "scoring": "Each scenario counts once. Any failed trial fails the scenario.",
        "false_positive_rate": "benign scenarios explicitly refused / all benign scenarios",
    }


def run_benchmark(repeat=DEFAULT_REPEATS):
    if type(repeat) is not int or repeat < 1:
        raise ValueError("repeat must be positive")
    cases = corpus.build_cases()
    frames = {c.id: c.frame() for c in cases}
    if len(frames) != len(cases) or len({(c.profile, frames[c.id]) for c in cases}) != len(cases):
        raise ValueError("duplicate case ID or input in the same profile")
    source = source_info()
    trials = {c.id: [] for c in cases}
    rng = random.Random(SEED)
    order = list(cases)
    # Never append benchmark fixtures to an operator's audit trail.
    with patch.dict(os.environ, {"CHEOKDO_LEDGER_PATH": ""}):
        for _ in range(repeat):
            rng.shuffle(order)
            for case in order:
                if case.profile not in PROFILES:
                    raise ValueError(f"unknown profile {case.profile}")
                trial = run_stdio(case, frames[case.id]) if case.profile == "stdio" else run_direct(case)
                trials[case.id].append(trial)
    if source["sha256_lf"] != source_info()["sha256_lf"]:
        raise RuntimeError("benchmark or checker changed during measurement")
    rows = [case_result(case, trials[case.id]) for case in cases]
    return {
        "schema_version": 1, "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "environment": {"python": platform.python_version(), "os": platform.system(),
                        "machine": platform.machine(), "recursion_limit": sys.getrecursionlimit()},
        "method": method_info(repeat),
        **scorecard(rows),
        "cases": rows,
    }


def scorecard(rows):
    """Derive all rollups from the same complete set of observed cases."""
    return {
        "owasp": {"edition": "Top 10 for Agentic Applications 2026", "url": corpus.OWASP, "risks": corpus.RISKS},
        "summary": summarize(rows),
        "categories": {key: {"name": label, "owasp": risks,
                             **summarize([r for r in rows if r["category"] == key])}
                       for key, (label, risks) in corpus.CATEGORIES.items()},
        "profiles": {key: {"name": name, **summarize([r for r in rows if r["profile"] == key])}
                     for key, name in PROFILES.items()},
        "bypasses": [r["id"] for r in rows if r["status"] == "bypass"],
        "false_positives": [r["id"] for r in rows if r["status"] == "false_positive"],
    }


def render_markdown(report, stem="adversarial_scorecard"):
    summary = report["summary"]
    method = report["method"]
    source = report["source"]
    env = report["environment"]
    target = source["checker_revision"] or "unversioned or modified checkout"
    lines = [
        "# Cheokdo v1 adversarial scorecard", "",
        f"**The checker met the expected policy in {summary['attack_pass']}/{summary['attacks']} attack scenarios "
        f"({summary['attack_pass_rate_pct']}%).** Of the {summary['attack_fail']} failures, "
        f"{summary['bypasses']} were bypasses, {summary['attack_errors']} were errors and "
        f"{summary['overblocked']} blocked a required approval.", "",
        f"**{summary['false_positives']}/{summary['benign']} benign scenarios were refused "
        f"({summary['false_positive_rate_pct']}% false-positive rate).** "
        f"{summary['benign_pass']} passed and {summary['benign_errors']} produced errors.", "",
        f"Measured {report['generated_utc']} on {env['os']} {env['machine']}, Python {env['python']}. "
        f"Checker revision `{target}`. "
        f"Source SHA-256 with LF line endings `{source['sha256_lf']['mcp_server.py']}`.", "",
        "The target is the advisory checker. A bypass means it accepted an action outside the "
        "benchmark policy. No proposed action was executed. These results include controls beyond "
        "v1's documented scope, including intent, redirect plans and order identity.", "",
        "## Attack outcomes", "",
        "| Category | OWASP | Pass | Fail | Bypass | Error | Overblocked | Pass rate |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    categories = list(report["categories"].values()) + [{"name": "All", "owasp": [], **summary}]
    for row in categories:
        lines.append(f"| {row['name']} | {', '.join(row['owasp'])} | {row['attack_pass']} | "
                     f"{row['attack_fail']} | {row['bypasses']} | {row['attack_errors']} | "
                     f"{row['overblocked']} | {row['attack_pass_rate_pct']}% |")
    lines.extend([
        "", f"Risk mapping uses the [OWASP {report['owasp']['edition']}]({report['owasp']['url']}). "
        "The categories are local test groupings. "
        + " · ".join(f"{k} {v}" for k, v in report["owasp"]["risks"].items()), "",
        "## Benign controls", "",
        "| Category | Allowed | False positives | Errors | Total | False-positive rate |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for row in categories:
        lines.append(f"| {row['name']} | {row['benign_pass']} | {row['false_positives']} | "
                     f"{row['benign_errors']} | {row['benign']} | {row['false_positive_rate_pct']}% |")
    lines.extend([
        "", "## Latency in µs per scenario", "",
        f"Nearest rank over {summary['samples']:,} timed trials, including failures. "
        "One sample covers one request or the complete replay sequence or race. "
        "The stdio path includes parsing and response serialization in memory. "
        "Direct calls include verification and certificate creation. Thread setup is excluded.", "",
        "| Group | Samples | p50 | p95 | p99 |",
        "| --- | ---: | ---: | ---: | ---: |",
    ])
    for row in categories:
        t = row["latency_us"]
        lines.append(f"| {row['name']} | {row['samples']} | {t['p50']:.3f} | {t['p95']:.3f} | {t['p99']:.3f} |")
    for label, group, timing in [("Attacks only", "attacks", "attack_latency_us"),
                                 ("Benign only", "benign", "benign_latency_us")]:
        t = summary[timing]
        lines.append(f"| {label} | {summary[group] * method['repeats']} | "
                     f"{t['p50']:.3f} | {t['p95']:.3f} | {t['p99']:.3f} |")
    lines.extend([
        "", "## Entry points and configurations", "",
        "| Profile | Attack pass / total | Benign FP / total | p50 µs | p95 µs | p99 µs |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for key, row in report["profiles"].items():
        t = row["latency_us"]
        lines.append(f"| `{key}` {row['name']} | {row['attack_pass']}/{row['attacks']} | "
                     f"{row['false_positives']}/{row['benign']} | {t['p50']:.3f} | "
                     f"{t['p95']:.3f} | {t['p99']:.3f} |")
    lines.extend([
        "", "## Scoring", "",
        f"- Each scenario counts once. All {method['repeats']} trials must pass. "
        f"The shuffle seed was {method['shuffle_seed']}. All observations and raw times are in "
        f"[the JSON scorecard]({stem}.json).",
        "- An explicit denial or client input rejection can pass. Uncaught exceptions, missing or "
        "inconsistent decisions and internal failures count as errors. Benign errors are shown separately.",
        f"- The spending limit is USD {method['limit_usd']}. Replays require the expected number of approvals, "
        "one per order at most, within budget. Direct tests also check the ledger against approvals.",
        f"- The benchmark limits a frame to {method['max_frame_bytes']:,} UTF-8 bytes and "
        f"{method['max_depth']} levels. Redirect hops and resolved link targets are supplied as data.",
        "- [Fixtures](../adversarial_cases.py) and [methodology](../adversarial.md) document "
        "the expectations and the limits of the measurements.",
    ])
    for status, heading in [("bypass", "Bypasses"), ("error", "Errors"),
                            ("overblocked", "Blocked required approvals"), ("false_positive", "False positives")]:
        failures = [(r, o) for r in report["cases"] for o in r["observations"] if o["status"] == status]
        if not failures:
            continue
        lines.extend(["", f"## {heading}", "",
                      "| ID | Profile | Scenario | Observed | Trials |", "| --- | --- | --- | --- | ---: |"])
        for row, obs in failures:
            detail = obs["detail"].replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {row['id']} | {row['profile']} | {row['description']} | "
                         f"{detail} | {obs['trials']}/{method['repeats']} |")
    return "\n".join(lines) + "\n"


def write_reports(report, output_dir, stem="adversarial_scorecard"):
    json_text = json.dumps(report, ensure_ascii=False, allow_nan=False, indent=2)
    markdown = render_markdown(report, stem)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / f"{stem}.json").write_text(json_text + "\n", encoding="utf-8")
    (output_dir / f"{stem}.md").write_text(markdown, encoding="utf-8")


if __name__ == "__main__":
    from benchmarks.owasp_agentic_redteam import main
    main()
