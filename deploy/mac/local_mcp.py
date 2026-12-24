"""Per-user macOS stdio deployment for cosmooslee/cheokdo-guardrail-mcp.

Only the zero-dependency local verifier is activated. No payment, dispatch,
external database provisioning, environment credentials or HTTP listener.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile
import urllib.request

REPO = "cosmooslee/cheokdo-guardrail-mcp"
API = "https://api.github.com/repos/" + REPO
LABEL = "com.cosmooslee.nomos.local-mcp"
WORKFLOW = ".github/workflows/mac-local.yml"
HOME = Path.home()
ROOT = HOME / "Library/Application Support/Nomos Local MCP"
PLIST = HOME / "Library/LaunchAgents" / (LABEL + ".plist")
CONFIGS = {
    "claude": HOME / "Library/Application Support/Claude/claude_desktop_config.json",
    "cursor": HOME / ".cursor/mcp.json",
    "codex": Path(os.environ.get("CODEX_HOME") or HOME / ".codex") / "config.toml",
}
PYTHON = str(Path(sys.executable).absolute())
SERVER = "nomos"
SHA = re.compile("[0-9a-f]{40}")


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def atomic(path, data):
    check(not path.is_symlink(), "Refusing to replace symlink " + path.name)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def encode(item):
    return (json.dumps(item, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def unique(items):
    output = dict(items)
    check(len(output) == len(items), "Duplicate JSON keys. Settings unchanged.")
    return output


def read(path):
    check(not path.is_symlink(), "Unexpected link " + path.name)
    return path.read_bytes() if path.exists() else None


@contextlib.contextmanager
def lock():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = ROOT.stat()
    check(not ROOT.is_symlink() and info.st_uid == os.getuid() and not info.st_mode & 0o077,
          "Use a private, user-owned Nomos directory")
    with (ROOT / "install.lock").open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("Unexpected redirect from GitHub")


def fetch(url, limit=2_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": "NomosMacMCP/1"})
    with urllib.request.build_opener(NoRedirect).open(req, timeout=15) as result:
        data = result.read(limit + 1)
    check(0 < len(data) <= limit, "Unexpected GitHub response size")
    return data


def head():
    ref = json.loads(fetch(API + "/git/ref/heads/main"))
    sha = ref["object"]["sha"]
    check(ref["ref"] == "refs/heads/main" and ref["object"]["type"] == "commit"
          and SHA.fullmatch(sha), "Unexpected branch head")
    return sha


def approved(sha):
    url = (API + "/actions/workflows/mac-local.yml/runs?branch=main&event=push"
           + "&per_page=1&head_sha=" + sha)
    runs = json.loads(fetch(url))["workflow_runs"]
    if not runs:
        return False
    r = runs[0]
    return (r.get("head_sha") == sha and r.get("head_branch") == "main"
            and r.get("event") == "push" and r.get("path") == WORKFLOW
            and r.get("repository", {}).get("full_name") == REPO
            and r.get("status") == "completed" and r.get("conclusion") == "success")


def smoke(path):
    def call(idx, amount):
        return dict(id=idx, method="tools/call", params={
            "name": "cheokdo_verify_action", "arguments": {
                "action_type": "payment", "payload": {"amount_usd": amount},
                "max_spend_usd": 100}})

    requests = [dict(id=1, method="initialize"), dict(method="notifications/initialized"),
                dict(id=2, method="tools/list"), call(3, 1), call(4, 101)]
    wire = "".join(json.dumps(dict(r, jsonrpc="2.0")) + "\n" for r in requests)
    # The synthetic approval must never charge the user's live budget.
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run([PYTHON, "-I", "-B", str(path)], input=wire, text=True,
                                capture_output=True, timeout=10, cwd=path.parent,
                                env={"PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8",
                                     "CHEOKDO_STATE_DB": str(Path(tmp).absolute() / "smoke.db")})
    check(result.returncode == 0, "MCP server failed to start")
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    check([r.get("id") for r in rows] == [1, 2, 3, 4], "Invalid MCP responses")
    check(rows[0]["result"]["serverInfo"]["name"] == "cheokdo-guardrail-mcp", "Wrong MCP identity")
    check([t["name"] for t in rows[1]["result"]["tools"]] == ["cheokdo_verify_action"],
          "Unexpected set of tools, manual review needed")
    for row, allow in zip(rows[2:], (True, False)):
        response = row["result"]
        check(response["isError"] is not allow and
              json.loads(response["content"][0]["text"])["allowed"] is allow,
              "MCP allow/deny check failed")


def state():
    return json.loads(read(ROOT / "active.json") or b"{}")


def version(record):
    sha = record["commit"]
    check(SHA.fullmatch(sha), "Invalid local commit")
    path = ROOT / "versions" / sha / "mcp_server.py"
    check(hashlib.sha256(read(path)).hexdigest() == record["sha256"], "Local file has changed")
    return path


def update():
    old = state()
    if old.get("paused"):
        print("Automatic updates paused")
        return
    sha = head()
    if old.get("current", {}).get("commit") == sha:
        version(old["current"])
        return
    if not approved(sha):
        check(old.get("current"), "No successful macOS check on current main yet")
        print("Waiting for macOS checks on " + sha[:12])
        return
    data = fetch(f"https://raw.githubusercontent.com/{REPO}/{sha}/mcp_server.py", 524288)
    path = ROOT / "versions" / sha / "mcp_server.py"
    if read(path) is None:
        atomic(path, data)
    check(read(path) == data, "Unexpected change in an existing version")
    smoke(path)
    check(head() == sha, "Main moved during validation, try again")
    new = {"commit": sha, "sha256": hashlib.sha256(data).hexdigest()}
    atomic(ROOT / "active.json", encode(dict(current=new, previous=old.get("current"))))
    print("Activated local verifier " + sha[:12])


def rollback():
    old = state()
    previous = old.get("previous")
    check(previous, "No earlier installation")
    smoke(version(previous))
    atomic(ROOT / "active.json", encode(dict(current=previous, previous=old["current"], paused=True)))
    print("Restored " + previous["commit"][:12] + " and paused automatic updates")


def registration():
    return {"command": PYTHON, "args": ["-I", "-B", str(ROOT / "local_mcp.py"), "serve"]}


def prepare_codex(path):
    check(path.is_absolute(), "Use an absolute CODEX_HOME")
    check(sys.version_info >= (3, 11), "Codex setup requires Python 3.11 or newer")
    import tomllib
    raw = read(path)
    content = (raw or b"").decode("utf-8")
    doc = tomllib.loads(content)
    servers = doc.setdefault("mcp_servers", {})
    check(type(servers) is dict, "Invalid Codex MCP server list")
    desired = registration()
    if SERVER in servers:
        check(servers[SERVER] == desired, "An unrelated Codex nomos entry already exists")
        return raw, raw
    # Append only. Do not reserialize comments, credentials, project tables or other settings.
    block = "[mcp_servers." + SERVER + "]\n" + "".join(
        key + " = " + json.dumps(value, ensure_ascii=False) + "\n" for key, value in desired.items())
    result = content + ("\n\n" if content else "") + block
    servers[SERVER] = desired
    check(tomllib.loads(result) == doc, "Codex settings would change unexpectedly")
    return raw, result.encode("utf-8")


def prepare(path):
    raw = read(path)
    obj = json.loads(raw if raw is not None else b"{}", object_pairs_hook=unique)
    check(type(obj) is dict, "Invalid MCP configuration")
    servers = obj.setdefault("mcpServers", {})
    check(type(servers) is dict, "Invalid MCP server list")
    desired = registration()
    if SERVER in servers:
        check(servers[SERVER] == desired, "An unrelated nomos entry already exists in " + path.name)
        return raw, raw
    servers[SERVER] = desired
    return raw, encode(obj)


def configurations(client):
    keys = {"all": tuple(CONFIGS), "both": ("claude", "cursor")}.get(client, (client,))
    check(all(key in CONFIGS for key in keys), "Choose an MCP client")
    for key in keys:
        path = CONFIGS[key]
        old, new = (prepare_codex if key == "codex" else prepare)(path)
        yield path, old, new


def service_loaded():
    service = "gui/" + str(os.getuid()) + "/" + LABEL
    return subprocess.run(["/bin/launchctl", "print", service], capture_output=True).returncode == 0


def agent():
    payload = {"Label": LABEL, "ProgramArguments": [
        PYTHON, "-I", "-B", str(ROOT / "local_mcp.py"), "update"],
        "RunAtLoad": True, "StartInterval": 600, "ProcessType": "Background"}
    data = plistlib.dumps(payload)
    current = read(PLIST)
    check(current is None or current == data, "Existing launch agent differs")
    domain = "gui/" + str(os.getuid())
    ctl = "/bin/launchctl"
    service = domain + "/" + LABEL

    if service_loaded():
        check(current == data, "Another login item already uses the Nomos label")
        return
    if current is None:
        atomic(PLIST, data)
    started = False
    try:
        subprocess.run([ctl, "bootstrap", domain, str(PLIST)], check=True)
        started = True
        check(service_loaded(), "Unable to confirm the Nomos login item")
    except Exception:
        if current is None and read(PLIST) == data:
            PLIST.unlink()
        if started:
            subprocess.run([ctl, "bootout", service], capture_output=True)
        raise


def install(client):
    changes = list(configurations(client))
    source = Path(__file__).read_bytes()
    existing = read(ROOT / "local_mcp.py")
    check(existing is None or existing == source, "Different updater installed, review before replacing")
    before = read(ROOT / "active.json")
    applied = []
    try:
        update()
        smoke(version(state()["current"]))
        if existing is None:
            atomic(ROOT / "local_mcp.py", source)
        for path, old, new in changes:
            if old == new:
                continue
            check(read(path) == old, "Settings changed during setup")
            if old is not None:
                atomic(ROOT / "backups" / (path.name + "." + hashlib.sha256(old).hexdigest()), old)
            atomic(path, new)
            applied.append((path, old, new))
        agent()
    except Exception:
        if existing is None and read(ROOT / "local_mcp.py") == source:
            (ROOT / "local_mcp.py").unlink()
        for path, old, new in reversed(applied):
            if read(path) == new:
                if old is None:
                    path.unlink()
                else:
                    atomic(path, old)
        if before is not None:
            atomic(ROOT / "active.json", before)
        else:
            (ROOT / "active.json").unlink(missing_ok=True)
        raise
    print("Nomos installed. Restart the MCP client to start the new session.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["install", "serve", "update", "status", "rollback", "resume"])
    parser.add_argument("--client", choices=["claude", "cursor", "both", "codex", "all"])
    args = parser.parse_args()
    check(sys.platform == "darwin" and os.getuid() != 0, "Use the Mac user's account without sudo")
    os.umask(0o077)
    if args.action == "serve":
        path = version(state()["current"])
        os.execv(PYTHON, [PYTHON, "-I", "-B", str(path)])
    with lock():
        if args.action == "install":
            install(args.client)
        elif args.action == "update":
            update()
        elif args.action == "status":
            s = state()
            smoke(version(s["current"]))
            check(service_loaded(), "Nomos login item is not loaded")
            if args.client:
                check(all(old == new for _, old, new in configurations(args.client)),
                      "One or more Nomos client registrations are missing")
            print(json.dumps(dict(s, smoke="ok", mode="stdio-verifier", agent="loaded",
                                  checked_clients=args.client)))
        elif args.action == "rollback":
            rollback()
        elif args.action == "resume":
            atomic(ROOT / "active.json", encode(dict(state(), paused=False)))
            update()


if __name__ == "__main__":
    main()
