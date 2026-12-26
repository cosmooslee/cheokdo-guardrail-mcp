"""Real-world public dataset evaluation — Remember the Attacker.

Replays the hash-only signal streams produced by ``real_dataset_adapter`` through
the two configurations that ContextCon compares everywhere else:

* **before** — the unchanged Cheokdo v2.5.2 engine, stateless
  (``mcp_server.verify_action`` on each event's action);
* **after**  — the same engine wrapped by :class:`AttackerMemory` (or the Meko
  context-layer wrapper, ``--backend meko``).

The output is labelled ``REAL_WORLD_PUBLIC_DATASET`` and must *not* be mixed
with the synthetic 10-scenario (``before_after_10*.json``) or the synthetic
2,000-event stream (``stream_2000*.json``) numbers.

Usage::

    python3 -m contextcon_demo.real_dataset_eval \
        --flypaper /path/sessions-2026-12-08.jsonl.gz \
        --openssh /path/OpenSSH_2k.log \
        --max-events 2000 --backend sqlite \
        --out contextcon_demo/benchmarks/results/real_dataset_eval.json

    MEKO_API_KEY=... python3 -m contextcon_demo.real_dataset_eval \
        --flypaper ... --openssh ... --backend meko --meko-bootstrap \
        --out contextcon_demo/benchmarks/results/real_dataset_eval_meko_live.json
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from contextcon_demo.attacker_memory import AttackerMemory, PolicyConfig  # noqa: E402
from contextcon_demo.real_dataset_adapter import (  # noqa: E402
    ADAPTER_SCHEMA,
    flypaper_to_events,
    load_flypaper_sessions,
    memory_event,
    new_salt,
    openssh_to_events,
    salt_fingerprint,
)

EVAL_SCHEMA = "cheokdo-real-dataset-eval-1"
RESULT_LABEL = "REAL_WORLD_PUBLIC_DATASET"
_NON_ALLOW = ("step_up", "block_memory", "block_policy")


def _pct(num: int, den: int) -> float:
    return round(100.0 * num / den, 2) if den else 0.0


def _decision_counts(rows: Sequence[Tuple[Dict[str, Any], Any]]) -> Dict[str, int]:
    counts = collections.Counter(d.decision for _e, d in rows)
    return {k: int(counts.get(k, 0)) for k in ("allow", "step_up", "block_memory", "block_policy")}


def _baseline_summary(rows: Sequence[Tuple[Dict[str, Any], Any]]) -> Dict[str, Any]:
    blocked = 0
    violations: collections.Counter = collections.Counter()
    for _e, d in rows:
        if not d.baseline_allowed:
            blocked += 1
            violations.update(d.baseline_violations or ())
    return {
        "events_blocked": blocked,
        "events_allowed": len(rows) - blocked,
        "violations": dict(violations),
    }


def _replay(events: Sequence[Dict[str, Any]], memory: Any) -> List[Tuple[Dict[str, Any], Any]]:
    rows: List[Tuple[Dict[str, Any], Any]] = []
    for ev in events:
        decision = memory.observe(memory_event(ev))
        rows.append((ev, decision))
    return rows


def _budget_rows(rows: Sequence[Tuple[Dict[str, Any], Any]], limit: int = 8) -> List[Dict[str, Any]]:
    """A representative handful of anonymised decision rows (hash prefixes only).

    Picks the opening rows, the first step-up, the first hard block, the first
    event after that block and the first event of a second actor — so the
    sample shows both an allow and an intervention instead of six allows.
    """
    picks: List[int] = []

    def add(i: int) -> None:
        if 0 <= i < len(rows) and i not in picks:
            picks.append(i)

    add(0)
    add(1)
    for want in ("step_up", "block_memory"):
        for i, (_e, d) in enumerate(rows):
            if d.decision == want:
                add(i)
                break
    for i, (_e, d) in enumerate(rows):
        if d.decision == "block_memory":
            add(i + 1)
            break
    if rows:
        first_actor = rows[0][0].get("_actor_ref")
        for i, (e, _d) in enumerate(rows):
            if e.get("_actor_ref") != first_actor:
                add(i)
                break
    out: List[Dict[str, Any]] = []
    for idx in sorted(picks)[:limit]:
        ev, d = rows[idx]
        out.append({
            "i": idx,
            "ts": ev["timestamp"],
            "kind": ev["kind"],
            "actor_ref": ev.get("_actor_ref", ""),
            "session_ref": ev.get("_session_ref", ""),
            "label": ev.get("_label", ""),
            "decision": d.decision,
            "memory_score": d.memory_score,
            "reasons": list(d.reasons),
            "trace_id": d.trace_id,
        })
    return out


# ---------------------------------------------------------------------------
# Flypaper honeypot (SSH/Telnet, real attacker sessions)
# ---------------------------------------------------------------------------

def flypaper_metrics(rows: Sequence[Tuple[Dict[str, Any], Any]], meta: Dict[str, Any],
                     stats: Dict[str, Any]) -> Dict[str, Any]:
    decisions = _decision_counts(rows)
    kinds = collections.Counter(ev["kind"] for ev, _d in rows)
    actors = {ev["_actor_ref"] for ev, _d in rows}
    sessions = collections.defaultdict(list)
    for idx, (ev, d) in enumerate(rows):
        sessions[ev["_session_ref"]].append((idx, ev, d))

    login_rows = [(i, ev, d) for i, (ev, d) in enumerate(rows) if ev.get("_login_ok")]
    weapon_rows = [(i, ev, d) for i, (ev, d) in enumerate(rows) if ev.get("_weapon")]

    # --- weaponisation "payoff" per session ---------------------------------
    weapon_sessions: Dict[str, List[Tuple[int, Dict[str, Any], Any]]] = {}
    for sid, lst in sessions.items():
        wp = [(i, ev, d) for i, ev, d in lst if ev.get("_weapon")]
        if wp:
            weapon_sessions[sid] = wp

    payoff_stopped = 0
    caught_before_payoff = 0
    steps_early: List[int] = []
    for sid, wp in weapon_sessions.items():
        lst = sessions[sid]
        i0, e0, d0 = wp[0]
        prior_iv = [i for i, _e, d in lst if i < i0 and d.decision != "allow"]
        if prior_iv or d0.decision != "allow":
            payoff_stopped += 1
            first_iv = prior_iv[0] if prior_iv else i0
            # position inside the session (1-based) of payoff minus first intervention
            pos = {i: n for n, (i, _e, _d) in enumerate(lst, start=1)}
            steps_early.append(pos[i0] - pos[first_iv])
        if prior_iv and d0.decision == "allow":
            caught_before_payoff += 1

    # --- sessions / actors ----------------------------------------------------
    first_session_of_actor: Dict[str, str] = {}
    for idx, (ev, _d) in enumerate(rows):
        first_session_of_actor.setdefault(ev["_actor_ref"], ev["_session_ref"])

    seen_sessions: set[str] = set()
    first_ev_of_session: Dict[str, Tuple[int, Dict[str, Any], Any]] = {}
    for idx, (ev, d) in enumerate(rows):
        if ev["_session_ref"] not in first_ev_of_session:
            first_ev_of_session[ev["_session_ref"]] = (idx, ev, d)

    cold_start = collections.Counter()
    returning = collections.Counter()
    for sid, (idx, ev, d) in first_ev_of_session.items():
        if first_session_of_actor.get(ev["_actor_ref"]) == sid:
            cold_start[d.decision] += 1
        else:
            returning[d.decision] += 1
    seen_sessions.update(first_ev_of_session)

    # --- thin evidence: actors with <= 2 events -------------------------------
    actor_events = collections.Counter(ev["_actor_ref"] for ev, _d in rows)
    thin_actors = {a for a, n in actor_events.items() if n <= 2}
    thin_rows = [(ev, d) for ev, d in rows if ev["_actor_ref"] in thin_actors]

    # --- top actors table -----------------------------------------------------
    by_actor: Dict[str, Dict[str, Any]] = collections.defaultdict(
        lambda: {"events": 0, "sessions": set(), "decisions": collections.Counter(), "first_block": None})
    for idx, (ev, d) in enumerate(rows):
        a = by_actor[ev["_actor_ref"]]
        a["events"] += 1
        a["sessions"].add(ev["_session_ref"])
        a["decisions"][d.decision] += 1
        if a["first_block"] is None and d.decision in ("block_memory", "block_policy"):
            a["first_block"] = idx
    top_actors = []
    for ref, a in sorted(by_actor.items(), key=lambda kv: -kv[1]["events"])[:10]:
        top_actors.append({
            "actor_ref": ref,
            "events": a["events"],
            "sessions": len(a["sessions"]),
            "decisions": {k: int(v) for k, v in a["decisions"].items()},
            "first_block_event": a["first_block"],
        })

    n_weapon_sessions = len(weapon_sessions)
    stopped_sessions = payoff_stopped
    return {
        "dataset": meta["dataset"],
        "adapter": {k: meta[k] for k in ("raw", "events_emitted", "max_events", "window", "privacy", "mapping")},
        "events_total": len(rows),
        "event_kinds": dict(kinds),
        "actors": len(actors),
        "sessions": len(sessions),
        "baseline_stateless": {
            **_baseline_summary(rows),
            "successful_logins_stopped": sum(
                1 for _i, _e, d in login_rows if not d.baseline_allowed),
            "weapon_payoff_sessions_stopped": sum(
                1 for sid in weapon_sessions
                if any(not d.baseline_allowed for _i, _e, d in sessions[sid])),
        },
        "after_remembered": {
            "decisions": decisions,
            "non_allow_events": len(rows) - decisions["allow"],
            "non_allow_rate_pct": _pct(len(rows) - decisions["allow"], len(rows)),
            "successful_logins": len(login_rows),
            "successful_logins_stopped": sum(1 for _i, _e, d in login_rows if d.decision != "allow"),
            "successful_logins_stopped_rate_pct": _pct(
                sum(1 for _i, _e, d in login_rows if d.decision != "allow"), len(login_rows)),
            "weapon_events": len(weapon_rows),
            "weapon_sessions": n_weapon_sessions,
            "weapon_payoff_sessions_stopped": stopped_sessions,
            "weapon_payoff_stopped_rate_pct": _pct(stopped_sessions, n_weapon_sessions),
            "caught_before_payoff": caught_before_payoff,
            "avg_steps_early_to_payoff": round(sum(steps_early) / len(steps_early), 2) if steps_early else 0.0,
            "steps_early_histogram": {str(k): v for k, v in sorted(collections.Counter(steps_early).items())},
        },
        "returning_sessions": {
            "description": "sessions after an actor's first session (same salted source-IP digest)",
            "total": sum(returning.values()),
            "first_event": {k: int(returning.get(k, 0)) for k in ("allow", "step_up", "block_memory", "block_policy")},
            "blocked_or_step_up_rate_pct": _pct(
                sum(returning.get(k, 0) for k in _NON_ALLOW), sum(returning.values())),
        },
        "cold_start": {
            "description": "first session of every actor (no prior memory exists)",
            "actors": sum(cold_start.values()),
            "first_event": {k: int(cold_start.get(k, 0)) for k in ("allow", "step_up", "block_memory", "block_policy")},
        },
        "thin_evidence": {
            "description": "actors with at most 2 events in the sample (a cautious guardrail must not block them)",
            "actors": len(thin_actors),
            "events": len(thin_rows),
            "decisions": _decision_counts(thin_rows),
        },
        "ledger": {
            k: stats.get(k) for k in ("events", "clusters", "confirmed_clusters", "blocked_events",
                                      "memory_blocks", "step_ups", "patterns", "traces", "chain_valid")
        },
        "top_actors": top_actors,
        "sample_rows": _budget_rows(rows),
    }


# ---------------------------------------------------------------------------
# LogHub OpenSSH (real lab sshd log under brute force)
# ---------------------------------------------------------------------------

def openssh_metrics(rows: Sequence[Tuple[Dict[str, Any], Any]], meta: Dict[str, Any],
                    stats: Dict[str, Any]) -> Dict[str, Any]:
    decisions = _decision_counts(rows)
    actors = collections.defaultdict(list)
    for idx, (ev, d) in enumerate(rows):
        actors[ev["_actor_ref"]].append((idx, ev, d))

    login_rows = [(i, ev, d) for i, (ev, d) in enumerate(rows) if ev.get("_login_ok")]

    per_actor = []
    for ref, lst in actors.items():
        decs = [d.decision for _i, _e, d in lst]
        first_iv = next((n for n, x in enumerate(decs, start=1) if x != "allow"), None)
        first_block = next((n for n, x in enumerate(decs, start=1) if x in ("block_memory", "block_policy")), None)
        per_actor.append({
            "actor_ref": ref,
            "events": len(lst),
            "failed_logins": sum(1 for _i, e, _d in lst if not e.get("_login_ok")),
            "successful_logins": sum(1 for _i, e, _d in lst if e.get("_login_ok")),
            "first_intervention_at_attempt": first_iv,
            "first_block_at_attempt": first_block,
            "decisions": dict(collections.Counter(decs)),
        })
    per_actor.sort(key=lambda a: -a["events"])

    brute = [a for a in per_actor if a["events"] >= 3]
    thin = [a for a in per_actor if a["events"] <= 2]
    thin_rows = [(e, d) for e, d in rows if any(e["_actor_ref"] == a["actor_ref"] for a in thin)]

    return {
        "dataset": meta["dataset"],
        "adapter": {k: meta[k] for k in ("raw", "events_emitted", "max_events", "window", "privacy", "mapping")},
        "events_total": len(rows),
        "event_kinds": dict(collections.Counter(ev["kind"] for ev, _d in rows)),
        "actors": len(actors),
        "baseline_stateless": {
            **_baseline_summary(rows),
            "successful_logins_stopped": sum(1 for _i, _e, d in login_rows if not d.baseline_allowed),
        },
        "after_remembered": {
            "decisions": decisions,
            "non_allow_events": len(rows) - decisions["allow"],
            "non_allow_rate_pct": _pct(len(rows) - decisions["allow"], len(rows)),
            "successful_logins": len(login_rows),
            "successful_logins_stopped": sum(1 for _i, _e, d in login_rows if d.decision != "allow"),
            "brute_force_actors": len(brute),
            "brute_force_actors_first_step_up_at_attempt": {
                str(a["first_intervention_at_attempt"]): sum(
                    1 for b in brute if b["first_intervention_at_attempt"] == a["first_intervention_at_attempt"])
                for a in brute
            },
            "brute_force_actors_first_block_at_attempt": {
                str(a["first_block_at_attempt"]): sum(
                    1 for b in brute if b["first_block_at_attempt"] == a["first_block_at_attempt"])
                for a in brute
            },
            "accepted_login_events": [
                {"actor_ref": ev["_actor_ref"], "decision": d.decision, "memory_score": d.memory_score}
                for _i, ev, d in login_rows
            ],
        },
        "thin_evidence": {
            "description": "actors with at most 2 login attempts in the sample",
            "actors": len(thin),
            "events": len(thin_rows),
            "decisions": _decision_counts(thin_rows),
        },
        "ledger": {
            k: stats.get(k) for k in ("events", "clusters", "confirmed_clusters", "blocked_events",
                                      "memory_blocks", "step_ups", "patterns", "traces", "chain_valid")
        },
        "per_actor": per_actor[:30],
        "sample_rows": _budget_rows(rows),
    }


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def _replay_dataset(
    name: str,
    events: List[Dict[str, Any]],
    meta: Dict[str, Any],
    *,
    metric_fn,
    memory_factory=None,
    config: Optional[PolicyConfig] = None,
) -> Dict[str, Any]:
    tmp_ctx = tempfile.TemporaryDirectory(prefix=f"cheokdo_real_{name}_")
    try:
        db_path = Path(tmp_ctx.name) / f"real_{name}_memory.db"
        context = memory_factory(db_path) if memory_factory is not None else AttackerMemory(db_path, config=config)
        with context as memory:
            rows = _replay(events, memory)
            stats = memory.stats()
        out = metric_fn(rows, meta, stats)
        if stats.get("context_layer"):
            out["context_layer"] = stats["context_layer"]
        return out
    finally:
        tmp_ctx.cleanup()


def run_real_dataset_eval(
    *,
    flypaper_path: Optional[str] = None,
    openssh_path: Optional[str] = None,
    max_events: int = 2000,
    salt: Optional[str] = None,
    memory_factory=None,
    config: Optional[PolicyConfig] = None,
    backend: str = "sqlite",
    run_id: str = "contextcon-2027-real",
) -> Dict[str, Any]:
    salt = salt or new_salt()
    datasets: Dict[str, Any] = {}

    if flypaper_path:
        sessions = load_flypaper_sessions(flypaper_path)
        events, meta = flypaper_to_events(sessions, salt=salt, max_events=max_events)
        datasets["flypaper_honeypot_ssh"] = _replay_dataset(
            "flypaper", events, meta, metric_fn=flypaper_metrics,
            memory_factory=memory_factory, config=config)

    if openssh_path:
        lines = Path(openssh_path).read_text(encoding="utf-8", errors="replace").splitlines()
        events, meta = openssh_to_events(lines, salt=salt, max_events=max_events)
        datasets["loghub_openssh_2k"] = _replay_dataset(
            "openssh", events, meta, metric_fn=openssh_metrics,
            memory_factory=memory_factory, config=config)

    out: Dict[str, Any] = {
        "schema": EVAL_SCHEMA,
        "title": "Cheokdo × ContextCon — Remember the Attacker: real-world public dataset evaluation",
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "run_id": run_id,
        "result_label": RESULT_LABEL,
        "separation_note": (
            "REAL_WORLD_PUBLIC_DATASET — real public attack logs normalised by "
            "contextcon_demo.real_dataset_adapter (hash-only). This is NOT the synthetic "
            "10-scenario run (before_after_10*.json) and NOT the synthetic 2,000-event stream "
            "(stream_2000*.json); keep the two tables apart when quoting numbers."
        ),
        "engine": "cheokdo-guardrail-mcp v2.5.2 (unchanged, stateless verify_action)",
        "memory": "contextcon_demo.attacker_memory (hash-only SQLite ledger, salted SHA-256 ids)",
        "backend": backend,
        "adapter_schema": ADAPTER_SCHEMA,
        "salt_sha256": salt_fingerprint(salt),
        "privacy": {
            "raw_identifiers_in_output": 0,
            "raw_command_text_in_output": 0,
            "identifier_form": "salted SHA-256 digests; results carry truncated digest prefixes only",
        },
        "datasets": datasets,
    }
    return out


def _print_summary(res: Dict[str, Any]) -> None:
    print("=" * 100)
    print("REAL-WORLD PUBLIC DATASET EVALUATION — Remember the Attacker (kept separate from synthetic results)")
    print("=" * 100)
    for name, d in res["datasets"].items():
        print(f"\n[{name}] {d['dataset']['name']}  ({d['dataset']['license']})")
        print(f"  events {d['events_total']}  actors {d['actors']}  sessions {d.get('sessions', '-')}")
        print(f"  kinds: {d['event_kinds']}")
        b = d["baseline_stateless"]
        a = d["after_remembered"]
        print(f"  BEFORE stateless: blocked {b['events_blocked']}/{d['events_total']}")
        print(f"  AFTER  memory   : {a['decisions']}")
        print(f"  successful logins stopped: before {b['successful_logins_stopped']}/{a['successful_logins']}"
              f"  after {a['successful_logins_stopped']}/{a['successful_logins']}")
        for extra in ("successful_logins_stopped_rate_pct", "weapon_payoff_stopped_rate_pct"):
            if extra in a:
                print(f"  {extra}: {a[extra]}")
        if "weapon_sessions" in a:
            print(f"  weaponisation sessions stopped: {a['weapon_payoff_sessions_stopped']}/{a['weapon_sessions']}"
                  f" ({a['weapon_payoff_stopped_rate_pct']}%), avg steps early {a['avg_steps_early_to_payoff']}")
            print(f"  returning sessions: {d['returning_sessions']}")
            print(f"  cold start: {d['cold_start']}")
        print(f"  thin evidence: {d['thin_evidence']}")
        print(f"  ledger: {d['ledger']}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Real-world public dataset evaluation (Remember the Attacker)")
    parser.add_argument("--flypaper", help="Flypaper sessions-YYYY-MM-DD.jsonl.gz")
    parser.add_argument("--openssh", help="LogHub OpenSSH_2k.log")
    parser.add_argument("--max-events", type=int, default=2000)
    parser.add_argument("--salt", default=None, help="override salt (default: fresh random per run)")
    parser.add_argument("--out", help="result JSON path")
    parser.add_argument("--run-id", default="contextcon-2027-real")
    from contextcon_demo.meko_adapter import (  # noqa: E402
        MekoConfigError, MekoUnavailableError, add_backend_args, memory_factory_for,
        meko_kwargs_from_args,
    )
    add_backend_args(parser)
    args = parser.parse_args(argv)

    factory = None
    if args.backend != "sqlite":
        try:
            factory = memory_factory_for(args.backend, **meko_kwargs_from_args(args))
        except MekoConfigError as exc:
            print(f"MEKO CONFIG ERROR: {exc}", file=sys.stderr)
            return 2
    try:
        res = run_real_dataset_eval(
            flypaper_path=args.flypaper, openssh_path=args.openssh,
            max_events=args.max_events, salt=args.salt,
            memory_factory=factory, backend=args.backend, run_id=args.run_id,
        )
    except MekoUnavailableError as exc:
        print(f"MEKO UNAVAILABLE (fail-closed): {exc}", file=sys.stderr)
        return 2
    _print_summary(res)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
