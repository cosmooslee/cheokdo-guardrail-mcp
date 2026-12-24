"""Opt-in supervisor for an already provisioned, dedicated macOS service user.

Run this reviewed file outside all checkouts. Trust the protected upstream main,
the configured venv, operator toolchain and private local storage. No provisioning,
dependency installation, key rotation, schema changes or application registration.
"""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

REPO = "cosmooslee/cheokdo-guardrail-mcp"
API = "https://api.github.com/repos/" + REPO
ORIGIN = "https://github.com/" + REPO + ".git"
WORKFLOW = ".github/workflows/mac-local.yml"
SHA = re.compile("[a-f0-9]{40}")


def require(ok):
    if not ok:
        raise ValueError("Unverified release or configuration")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Unexpected redirect")


def fetch(path):
    request = urllib.request.Request(API + path, headers={"User-Agent": "CheokdoShared/1"})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=15) as response:
        data = response.read(2_000_001)
    require(len(data) <= 2_000_000)
    return json.loads(data)


def head():
    ref = fetch("/git/ref/heads/main")
    require(ref["ref"] == "refs/heads/main" and ref["object"]["type"] == "commit"
            and SHA.fullmatch(ref["object"]["sha"]))
    return ref["object"]["sha"]


def approved(sha):
    require(SHA.fullmatch(sha))
    runs = fetch("/actions/workflows/mac-local.yml/runs?branch=main&event=push"
                 "&per_page=1&head_sha=" + sha)["workflow_runs"]
    if not runs:
        return False
    job = runs[0]
    return (job["repository"]["full_name"] == REPO and job["path"] == WORKFLOW
            and job["head_branch"] == "main" and job["event"] == "push"
            and job["head_sha"] == sha and job["status"] == "completed"
            and job["conclusion"] == "success")


def private(path):
    s = path.lstat()
    require(path.is_absolute() and stat.S_ISDIR(s.st_mode)
            and s.st_uid == os.getuid() and not s.st_mode & 0o077)


@contextmanager
def exclusive(root):
    root.mkdir(mode=0o700, exist_ok=True)
    private(root)
    with os.fdopen(os.open(root / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def git(cwd, *args):
    # Ignore credential helpers, URL remapping, hooks, redirects and submodules.
    env = {"PATH": os.environ["PATH"], "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "http.followRedirects=false",
                           "-c", "credential.helper=", *args], env=env, cwd=cwd, timeout=120,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True).stdout.decode().strip()


def build(directory, sha):
    require(SHA.fullmatch(sha))
    git(directory, "init", "--quiet", "--template=")
    git(directory, "fetch", "--no-tags", "--no-recurse-submodules", "--depth=1", ORIGIN, sha)
    require(git(directory, "rev-parse", "FETCH_HEAD") == sha)
    git(directory, "checkout", "--detach", sha)
    require(git(directory, "rev-parse", "HEAD") == sha)
    # Keep only operator toolchain variables. Never pass provider or DB credentials.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "RUSTFLAGS",
                                     "SDKROOT", "MACOSX_DEPLOYMENT_TARGET") if k in os.environ}
    subprocess.run(["cargo", "build", "--manifest-path", "native/Cargo.toml",
                    "--release", "--offline", "--locked"], cwd=directory, env=env,
                   check=True, timeout=600, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    dylib = directory / "native/target/release/libnomos_native.dylib"
    require(dylib.is_file() and not dylib.is_symlink())


def stop(child):
    if child is not None and child.poll() is None:
        child.terminate()
        # Never overlap brokers or forcibly cut off a live settlement.
        child.wait()


def ready(child, path):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        require(child.poll() is None)
        try:
            info = path.lstat()
            require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid())
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(1)
                probe.connect(str(path))
            time.sleep(0.25)
            require(child.poll() is None)
            return
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.25)
    raise TimeoutError("No broker listener")


class Supervisor:
    def __init__(self, root, python, config):
        self.root = root
        self.config = config
        self.python = python
        self.state = root / "active.json"
        self.current = self.child = None

    def command(self, action):
        return [str(self.python), "-B", "-E", "-s", "-m", "nomos_v2.shared_service",
                action, "--config", str(self.config)]

    def check(self, directory):
        private(directory)
        result = subprocess.run(self.command("check"), cwd=directory, check=True, timeout=180,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        verified = json.loads(result.stdout)
        require(verified["state"] == "verified" and verified["service_uid"] == os.getuid()
                and verified["scope"] == json.loads(self.config.read_bytes())["scope"])

    def start(self, directory):
        endpoint = Path(json.loads(self.config.read_bytes())["socket"])
        require(endpoint.is_absolute())
        # A second supervisor or standalone broker must not satisfy our readiness probe.
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1)
            try:
                probe.connect(str(endpoint))
            except (FileNotFoundError, ConnectionRefusedError):
                pass
            else:
                raise RuntimeError("Existing broker listener")
        child = subprocess.Popen(self.command("serve"), cwd=directory, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ready(child, endpoint)
        except BaseException:
            stop(child)
            raise
        return child

    def restore(self):
        if self.state.exists():
            require(not self.state.is_symlink())
            sha = json.loads(self.state.read_bytes())["sha"]
            require(SHA.fullmatch(sha))
            self.check(self.root / sha)
            self.child = self.start(self.root / sha)
            self.current = sha

    def activate(self, sha):
        """Only move the durable pointer once the fresh broker accepts connections."""
        stop(self.child)
        self.child = None
        try:
            self.child = self.start(self.root / sha)
            fd, temp = tempfile.mkstemp(dir=self.root)
            try:
                with os.fdopen(fd, "w") as handle:
                    json.dump(dict(sha=sha, previous=self.current), handle)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temp, self.state)
            finally:
                Path(temp).unlink(missing_ok=True)
        except Exception:
            stop(self.child)
            self.child = None
            if self.current:
                self.child = self.start(self.root / self.current)
            raise
        self.current = sha
        print("Shared broker active", sha, flush=True)

    def update(self, stopping):
        sha = head()
        if sha == self.current or not approved(sha):
            return
        target = self.root / sha
        if not target.exists():
            tmp = Path(tempfile.mkdtemp(dir=self.root))
            try:
                build(tmp, sha)
                self.check(tmp)
                tmp.rename(target)
            finally:
                if tmp.exists():
                    shutil.rmtree(tmp)
        else:
            private(target)
            require(git(target, "rev-parse", "HEAD") == sha and not git(target, "status", "--porcelain"))
            self.check(target)
        if not stopping.is_set() and head() == sha and approved(sha):
            self.activate(sha)

    def supervise(self, stopping):
        try:
            self.restore()
            while not stopping.is_set():
                try:
                    self.update(stopping)
                except Exception:
                    print("Shared release unavailable. No new selection.", file=sys.stderr, flush=True)
                require(self.child is not None)
                for _ in range(600):
                    if stopping.wait(1):
                        return
                    require(self.child.poll() is None)
        finally:
            stop(self.child)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=["supervise"])
    for key in ("root", "python", "config"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(sys.platform == "darwin" and os.getuid() == os.geteuid() != 0
                and args.root.is_absolute() and args.config.is_absolute()
                and args.python.is_absolute() and os.access(args.python, os.X_OK)
                and (args.python.parent.parent / "pyvenv.cfg").is_file())
        stopping = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stopping.set())
        with exclusive(args.root):
            Supervisor(args.root, args.python, args.config).supervise(stopping)
    except Exception:
        parser.exit(1, "Shared broker stopped. Verify local service setup and release checks.\n")


if __name__ == "__main__":
    main()
