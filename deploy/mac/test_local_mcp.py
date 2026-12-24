"""Offline integration tests with isolated client configuration and a real stdio child."""
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import urllib.error

from deploy.mac import local_mcp as app

ORIGINAL = (Path(__file__).resolve().parents[2] / "mcp_server.py").read_bytes()
REV = "a" * 40
NEXT = "b" * 40


class LocalClient(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        home = Path(folder.name)
        self.first = home / "Claude/config.json"
        self.second = home / "Cursor/mcp.json"
        self.codex = home / ".codex/config.toml"
        self.other = {"mcpServers": {"another": {"command": "keep"}}, "setting": [42]}
        app.atomic(self.first, app.encode(self.other))
        self.home = home
        self.enterContext(patch.multiple(app, ROOT=home / "Library/Application Support/Nomos Local MCP",
                                        PLIST=home / "Agents/agent.plist",
                                        CONFIGS={"claude": self.first, "cursor": self.second,
                                                 "codex": self.codex}))
        self.enterContext(patch.object(app, "agent"))
        self.sha = REV
        self.source = ORIGINAL
        self.job = dict(head_branch="main", path=app.WORKFLOW, event="push",
                        repository={"full_name": app.REPO}, status="completed", conclusion="success")
        self.enterContext(patch.object(app, "fetch", self.fetch))

    def fetch(self, url, limit=0):
        if url.endswith("/git/ref/heads/main"):
            return app.encode({"ref": "refs/heads/main", "object": {"type": "commit", "sha": self.sha}})
        if "/actions/workflows/mac-local.yml/runs?" in url:
            self.assertIn("head_sha=" + self.sha, url)
            return app.encode({"workflow_runs": [{"head_sha": self.sha, **self.job}]})
        self.assertEqual(url, f"https://raw.githubusercontent.com/{app.REPO}/{self.sha}/mcp_server.py")
        return self.source

    def test_register_preserves_existing_settings_and_is_idempotent(self):
        app.install("both")
        app.install("both")
        for path in (self.first, self.second):
            settings = json.loads(path.read_bytes())
            self.assertEqual(settings["mcpServers"].pop("nomos"), app.registration())
            if path == self.first:
                self.assertEqual(settings, self.other)
        self.assertEqual(len(list((app.ROOT / "backups").iterdir())), 1)
        app.smoke(app.version(app.state()["current"]))

    def test_all_clients_preserve_codex_toml_and_comments(self):
        original = b'# Keep\nmodel = "existing"\n[mcp_servers.other]\ncommand = "keep"'
        app.atomic(self.codex, original)
        app.install("all")
        after = self.codex.read_bytes()
        self.assertTrue(after.startswith(original))
        self.assertEqual(tomllib.loads(after.decode())["mcp_servers"]["nomos"], app.registration())
        for path in [self.first, self.second]:
            self.assertEqual(json.loads(path.read_bytes())["mcpServers"]["nomos"], app.registration())
        app.install("codex")
        app.install("all")
        self.assertEqual(self.codex.read_bytes(), after)
        self.assertEqual(len(list((app.ROOT / "backups").iterdir())), 2)

    def test_codex_conflicts_and_invalid_toml_leave_all_apps_untouched(self):
        for raw in [b'[mcp_servers.nomos]\ncommand = "other"', b'no =', b'mcp_servers = {}']:
            app.atomic(self.codex, raw)
            self.assertRaises((ValueError, RuntimeError), app.install, "all")
            self.assertEqual(self.codex.read_bytes(), raw)
            self.assertEqual(self.first.read_bytes(), app.encode(self.other))
            self.assertFalse(self.second.exists())
            self.assertFalse(app.state())

    def test_all_clients_roll_back_together(self):
        app.agent.side_effect = RuntimeError("bootstrap")
        self.assertRaises(RuntimeError, app.install, "all")
        self.assertFalse(self.codex.exists())
        self.assertFalse(self.second.exists())
        self.assertEqual(self.first.read_bytes(), app.encode(self.other))

    def test_reject_collision_bad_json_or_symlink_before_changes(self):
        for body in (b'{"mcpServers":{"nomos":{}}}', b'{"x":2,"x":4}', b'{', b'{"x":1e400}'):
            app.atomic(self.second, body)
            self.assertRaises((RuntimeError, ValueError), app.install, "both")
            self.assertEqual(json.loads(self.first.read_bytes()), self.other)
        self.second.unlink()
        self.second.symlink_to(self.first)
        self.assertRaises(RuntimeError, app.install, "cursor")

    def test_bootstrap_failure_restores_client_config(self):
        app.agent.side_effect = RuntimeError("bootstrap")
        self.assertRaises(RuntimeError, app.install, "both")
        self.assertEqual(self.first.read_bytes(), app.encode(self.other))
        self.assertFalse(self.second.exists())
        self.assertFalse(app.state())
        self.assertFalse((app.ROOT / "local_mcp.py").exists())

    if sys.platform == "darwin":
        def test_mac_registered_command_with_temporary_home(self):
            app.install("all")
            config = json.loads(self.second.read_bytes())["mcpServers"]["nomos"]
            result = subprocess.run([config["command"], *config["args"]],
                                    input='{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n',
                                    env=dict(os.environ, HOME=str(self.home), CHEOKDO_LEDGER_PATH="",
                                             CHEOKDO_STATE_PATH="", CHEOKDO_STATE_DB=str(self.home / "registration.db")), text=True,
                                    capture_output=True, timeout=10, check=True)
            tools = json.loads(result.stdout)["result"]["tools"]
            self.assertEqual([t["name"] for t in tools], ["cheokdo_verify_action"])

    def test_wrong_repo_branch_sha_or_unsuccessful_build_never_activates(self):
        app.install("cursor")
        self.sha = NEXT
        for diff in ({"status": "in_progress"}, {"conclusion": "failure"}, {"head_sha": REV},
                     {"head_branch": "other"}, {"event": "pull_request"}, {"repository": {}},
                     {"path": ".github/workflows/untrusted.yml"}):
            with patch.dict(self.job, diff):
                app.update()
            self.assertEqual(app.state()["current"]["commit"], REV)
        with patch.object(app, "head", side_effect=[NEXT, REV]):
            self.assertRaises(RuntimeError, app.update)
        self.assertEqual(app.state()["current"]["commit"], REV)

    def test_offline_corrupt_and_unhealthy_versions_preserve_working_release(self):
        app.install("claude")
        with patch.object(app, "fetch", side_effect=urllib.error.URLError("offline")):
            self.assertRaises(urllib.error.URLError, app.update)
        self.sha, self.source = NEXT, b'print("invalid")'
        self.assertRaises(ValueError, app.update)
        self.assertEqual(app.state()["current"]["commit"], REV)
        path = app.version(app.state()["current"])
        path.write_bytes(b"tampered")
        self.assertRaises(RuntimeError, app.version, app.state()["current"])

    def test_update_and_rollback_pause(self):
        app.install("cursor")
        self.sha = NEXT
        app.update()
        self.assertEqual(app.state()["current"]["commit"], NEXT)
        app.rollback()
        app.update()
        self.assertTrue(app.state()["paused"])
        self.assertEqual(app.state()["current"]["commit"], REV)


class AgentPlist(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(app, "PLIST", Path(tmp)/"x.plist"))
        self.run = self.enterContext(patch.object(app.subprocess, "run"))
        self.missing = subprocess.CompletedProcess([], 1)
        self.ok = subprocess.CompletedProcess([], 0)

    def test_schedule_is_per_user_with_no_shell(self):
        self.run.side_effect = [self.missing, self.ok, self.ok, self.ok]
        app.agent()
        app.agent()
        item = plistlib.loads(app.PLIST.read_bytes())
        self.assertEqual(item["StartInterval"], 600)
        self.assertEqual(item["ProgramArguments"], [sys.executable, "-I", "-B",
                                                     str(app.ROOT/"local_mcp.py"), "update"])
        self.assertEqual([c.args[0][1] for c in self.run.call_args_list],
                         ["print", "bootstrap", "print", "print"])

    def test_reject_unowned_loaded_job(self):
        self.run.return_value = self.ok
        self.assertRaises(RuntimeError, app.agent)
        self.assertFalse(app.PLIST.exists())
        self.run.assert_called_once()

    def test_bootstrap_error_cleans_up_new_plist_only(self):
        error = subprocess.CalledProcessError(1, "bootstrap")
        self.run.side_effect = [self.missing, error]
        self.assertRaises(subprocess.CalledProcessError, app.agent)
        self.assertFalse(app.PLIST.exists())
        self.run.side_effect = [self.missing, self.ok, self.ok]
        app.agent()
        original = app.PLIST.read_bytes()
        self.run.side_effect = [self.missing, error]
        self.assertRaises(subprocess.CalledProcessError, app.agent)
        self.assertEqual(app.PLIST.read_bytes(), original)

    def test_missing_postcheck_unloads_our_job(self):
        self.run.side_effect = [self.missing, self.ok, self.missing, self.ok]
        self.assertRaises(RuntimeError, app.agent)
        self.assertFalse(app.PLIST.exists())
        self.assertEqual(self.run.call_args.args[0][1], "bootout")
