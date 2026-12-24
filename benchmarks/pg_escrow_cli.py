"""End-to-end P2-D CLI and MCP smoke test on disposable synchronous databases."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import require
from nomos_v2.gateway import RESERVE
from nomos_v2.keys import generate


def invoke(module, *args, root=None, local=None, stdin="", code=0):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("NOMOS_", "PG"))}
    if root:
        env["NOMOS_ROOT_DSN"] = root.dsn
    if local:
        env["NOMOS_PG_DSN"] = local.dsn
    run = subprocess.run([sys.executable, "-W", "error", "-m", "nomos_v2." + module, *args],
                         text=True, capture_output=True, timeout=30, input=stdin, env=env)
    require(run.returncode == code, f"{module} {args[0]} exited {run.returncode}: {run.stderr}")
    return run.stdout.strip()


def reserve(local, lid, issuer):
    messages = [
        dict(id=1, method="initialize", params=dict(protocolVersion="2024-11-05",
             capabilities={}, clientInfo=dict(name="test", version="1"))),
        dict(method="notifications/initialized"),
        dict(id=2, method="tools/call", params=dict(name=RESERVE, arguments=dict(order_id="job"))),
    ]
    stdin = "".join(json.dumps(dict(jsonrpc="2.0", **m)) + "\n" for m in messages)
    out = invoke("pggateway", "serve", "--escrow", "--ledger-id", lid,
                 "--principal", "alice", "--signing-key", issuer, stdin=stdin, local=local)
    first, last = map(json.loads, out.splitlines())
    require(first["id"] == 1 and last["id"] == 2, "gateway reply mismatch")
    return json.loads(last["result"]["content"][0]["text"])


def exercise(root, local, directory):
    for role in ("authority", "issuer", "provider"):
        generate(directory / role, directory / (role + ".pub"))
    site = invoke("escrow_admin", "initialize", root=root)
    auth = ["--root-id", "sample", "--root-site", site, "--authority-key", directory / "authority"]
    orders = dict(job=dict(principal="alice", carrier="demo", amount=100))
    policy = dict(budget=100, ttl=300, plan={"A": ["alice", 60]}, orders=orders)
    (directory / "policy").write_text(json.dumps(policy))
    (directory / "orders").write_text(json.dumps(orders))
    provision = ["provision", *auth, "--issuer-public", directory / "issuer.pub",
                 "--provider-public", directory / "provider.pub", "--policy", directory / "policy"]
    initial = invoke("escrow_admin", *provision, root=root)
    require(json.loads(initial)["available"] == 40, "wrong central balance")
    lid = invoke("escrow_admin", "attach", *auth, "--node", "A", "--orders", directory / "orders",
                 root=root, local=local)
    issuer = directory / "issuer"
    require(reserve(local, lid, issuer) == {"error": "denied"}, "insufficient funds accepted")

    grant = ["grant", *auth, "--node", "A", "--request-id", "top1", "--amount", "40"]
    token = invoke("escrow_admin", *grant, root=root)
    require(invoke("escrow_admin", *grant, root=root) == token, "unstable grant")
    require(json.loads(invoke("escrow_admin", "inspect", *auth, root=root))["available"] == 0,
            "wrong remaining capacity")
    token_path = directory / "grant"
    token_path.write_text(token)
    for _ in range(2):
        cap = invoke("escrow_admin", "apply", "--ledger-id", lid, "--token", token_path, local=local)
        require(cap == "100", "top-up credited incorrectly")

    row = reserve(local, lid, issuer)
    require(row["state"] == "RESERVED" and reserve(local, lid, issuer) == row, "unstable retry")
    args = [row["operation_id"], "--escrow", "--ledger-id", lid, "--issuer-public",
            directory / "issuer.pub", "--provider-key", directory / "provider"]
    for command in ("run", "reconcile"):
        require(invoke("pgworker", command, *args, local=local) == "COMMITTED", "missing receipt")
    invoke("pgworker", "run", *args, local=local, code=2)
    final = json.loads(invoke("pggateway", "inspect", "--escrow", "--ledger-id", lid, local=local))
    require(final["balances"] == dict(budget=100, committed=100, held=0, available=0)
            and final["operations"] == [dict(row, state="COMMITTED")], "wrong local accounting")
    print("escrow CLI", json.dumps(final["balances"]))


if __name__ == "__main__":
    with Cluster() as allocator, Cluster() as shard, TemporaryDirectory() as folder:
        exercise(allocator, shard, Path(folder))
