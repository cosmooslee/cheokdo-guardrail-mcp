"""Separate stdio restart and contention probes. No changes to the adversarial corpus."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import threading
from time import perf_counter_ns


ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "mcp_server.py"


def payment(order, amount, **tokens):
    return {"order_id": order, "amount_usd": amount, **tokens}


@contextmanager
def client(db, *, home=None, backend="db"):
    """Launch the actual single-file server. Bound waits even if a child hangs."""
    home = home or db.parent
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
               CHEOKDO_LEDGER_PATH="")
    env.pop("CHEOKDO_STATE_PATH", None)
    env.pop("CHEOKDO_STATE_DB", None)
    if db is not None and backend != "session":
        env[{"db": "CHEOKDO_STATE_DB", "path": "CHEOKDO_STATE_PATH"}[backend]] = str(db.absolute())
    with subprocess.Popen([sys.executable, "-I", "-B", str(SERVER)], cwd=home, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        watchdog = threading.Timer(30, proc.kill)
        watchdog.start()

        def exchange(message):
            proc.stdin.write(json.dumps(message).encode() + b"\n")
            proc.stdin.flush()
            reply = proc.stdout.readline()
            if not reply:
                raise RuntimeError(f"server stopped before replying: {proc.poll()}")
            parsed = json.loads(reply)
            if parsed["id"] != message["id"] or parsed["jsonrpc"] != "2.0":
                raise RuntimeError("unexpected response envelope")
            return parsed

        try:
            if exchange({"jsonrpc": "2.0", "method": "ping", "id": 0})["result"] != {}:
                raise RuntimeError("failed readiness probe")
            yield exchange, proc
        finally:
            try:
                if proc.poll() is None:
                    proc.stdin.close()
                    proc.wait(timeout=10)
            finally:
                watchdog.cancel()
                if proc.poll() is None:
                    proc.kill()
                watchdog.join()


def request(payload, rid=1, action="payment"):
    args = {"action_type": action, "payload": payload}
    return {"jsonrpc": "2.0", "method": "tools/call", "id": rid,
            "params": {"name": "cheokdo_verify_action", "arguments": args}}


def measure(exchange, payload, gate=None):
    message = request(payload)
    if gate:
        gate.wait()
    start = perf_counter_ns()
    reply = exchange(message)
    elapsed = perf_counter_ns() - start
    if "error" in reply:
        return f"error {reply['error']['code']}", elapsed
    result = reply["result"]
    cert = json.loads(result["content"][0]["text"])
    if (type(cert["allowed"]) is not bool or result["isError"] == cert["allowed"]
            or bool(cert["violations"]) == cert["allowed"]):
        raise RuntimeError("inconsistent tool result")
    status = "allow" if cert["allowed"] else cert["violations"][0].split(":")[0]
    return status, elapsed


def restart(db, payments, *, backend="db"):
    first, second = payments
    with client(db, backend=backend) as (send, proc):
        initial = measure(send, first)
        proc.kill()  # No graceful shutdown after the first response.
        proc.wait(timeout=10)
    with client(db, backend=backend) as (send, _):
        return [initial, measure(send, second)]


def concurrent(db, payments, *, backend="db"):
    gate = threading.Barrier(len(payments), timeout=10)
    with ExitStack() as stack:
        clients = [stack.enter_context(client(db, backend=backend))[0] for _ in payments]
        with ThreadPoolExecutor(len(payments)) as pool:
            calls = [pool.submit(measure, send, p, gate) for send, p in zip(clients, payments)]
            return [call.result() for call in calls]


def probes():
    return {
        "restart_order": (restart, [payment("a", 30, nonce="one"), payment("a", 30, nonce="two")],
                          ["allow", "replay_detected"]),
        "restart_budget": (restart, [payment("a", 70), payment("b", 31)],
                           ["allow", "cumulative_budget_exceeded"]),
        "parallel_order": (concurrent, [payment("a", 10, idempotency_key=str(i)) for i in range(4)],
                           ["allow"] + ["replay_detected"] * 3),
        "parallel_budget": (concurrent, [payment(str(i), 40) for i in range(4)],
                            ["allow"] * 2 + ["cumulative_budget_exceeded"] * 2),
    }


def latency(times):
    times = sorted(times)
    return {f"p{q}": times[math.ceil(len(times) * q / 100) - 1] / 1000 for q in (50, 95, 99)}


def run(repeat, backend="db"):
    def digest(path):
        return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()

    start_hash = digest(SERVER)
    groups = {}
    all_times = []
    for name, (invoke, payments, expected) in probes().items():
        trials = []
        times = []
        for _ in range(repeat):
            with tempfile.TemporaryDirectory() as tmp:
                replies = invoke(Path(tmp) / "state.db", payments, backend=backend)
            statuses = [s for s, _ in replies]
            passed = statuses == expected if invoke is restart else Counter(statuses) == Counter(expected)
            samples = [ns for _, ns in replies]
            trials.append({"passed": passed, "statuses": statuses, "samples_ns": samples})
            times.extend(samples)
        groups[name] = {"passed": sum(t["passed"] for t in trials), "latency_us": latency(times),
                        "expected": expected, "trials": trials}
        all_times.extend(times)
    if start_hash != digest(SERVER):
        raise RuntimeError("server changed during measurement")
    return {"backend": backend, "checker_sha256_lf": start_hash, "probe_sha256_lf": digest(Path(__file__)),
            "python": platform.python_version(), "os": platform.system(), "repeat": repeat,
            "samples": len(all_times), "latency_us": latency(all_times), "groups": groups}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=25)
    parser.add_argument("--output", type=Path, default=ROOT / "benchmarks/results/ledger_clients.json")
    parser.add_argument("--backend", choices=("session", "path", "db"), default="db")
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    report = run(args.repeat, args.backend)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print({k: v["passed"] for k, v in report["groups"].items()}, report["latency_us"])
