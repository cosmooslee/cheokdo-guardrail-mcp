"""Offline integration tests with isolated client configuration and a real stdio child."""
import json
from pathlib import Path
import plistlib
import sys
import tempfile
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
        self.other = {"mcpServers": {"another": {"command": "keep"}}, "setting": [42]}
        app.atomic(self.first, app.encode(self.other))
        self.enterContext(patch.multiple(app, ROOT=home / "Nomos private",
                                        PLIST=home / "Agents/agent.plist",
                                        CONFIGS={"claude": self.first, "cursor": self.second}))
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

    def test_reject_collision_bad_json_or_symlink_before_changes(self):
        for body in (b'{"mcpServers":{"nomos":{}}}', b'{"x":2,"x":4}', b'{'):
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
    def test_schedule_is_per_user_with_no_shell(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app, "PLIST", Path(tmp)/"x.plist"), \
                patch.object(app.subprocess, "run") as run:
            run.return_value.returncode = 1
            app.agent()
            item = plistlib.loads(app.PLIST.read_bytes())
            self.assertEqual(item["StartInterval"], 600)
            self.assertEqual(item["ProgramArguments"], [sys.executable, "-I", "-B",
                                                         str(app.ROOT/"local_mcp.py"), "update"])
            self.assertEqual(run.call_args.args[0][1], "bootstrap")
