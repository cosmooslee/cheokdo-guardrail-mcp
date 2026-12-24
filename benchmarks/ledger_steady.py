"""Round-trip measurements on fresh stores and four already-running MCP processes."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from benchmarks.ledger_clients import SERVER, client, latency, payment, measure  # noqa: E402


def run(backend="db"):
    digest = hashlib.sha256(SERVER.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    first, new, retries = [], [], []
    for i in range(25):
        with tempfile.TemporaryDirectory() as tmp, client(Path(tmp) / "state.db", backend=backend) as (send, _):
            status, ns = measure(send, payment("first", 0.50))
            first.append({"status": status, "ns": ns})
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        db = Path(tmp) / "state.db"
        senders = [stack.enter_context(client(db, backend=backend))[0] for _ in range(4)]
        for i, send in enumerate(senders):
            if measure(send, payment(f"prime-{i}", 0.01))[0] != "allow":
                raise RuntimeError("warm-up approval failed")
        for i in range(100):
            for j, samples in enumerate((new, retries)):
                send = senders[(i+j) % 4]
                status, elapsed = measure(send, payment(f"order-{i}", 0.50, nonce=f"attempt-{i}-{j}"))
                samples.append({"status": status, "ns": elapsed})
    if digest != hashlib.sha256(SERVER.read_bytes().replace(b"\r\n", b"\n")).hexdigest():
        raise RuntimeError("server changed during measurement")
    report = {"backend": backend, "checker_sha256_lf": digest}
    for label, samples, expected in [("first", first, "allow"), ("new", new, "allow"),
                                      ("retry", retries, "replay_detected")]:
        report[label] = {"passed": sum(s["status"] == expected for s in samples),
                         "latency_us": latency([s["ns"] for s in samples]), "samples": samples}
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=SERVER.parent / "benchmarks/results/ledger_steady.json")
    parser.add_argument("--backend", choices=("session", "path", "db"), default="db")
    args = parser.parse_args()
    result = run(args.backend)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for name in ("first", "new", "retry"):
        print(name, result[name]["passed"], result[name]["latency_us"])
