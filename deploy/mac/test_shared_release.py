"""No network, database, service credentials or real process operations."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from deploy.mac import shared_release as release

OLD, NEXT = "a" * 40, "b" * 40


class Updates(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.service = release.Supervisor(self.root, Path("/opt/venv/bin/python"), Path("/private/run.json"))
        self.stopping = threading.Event()
        self.job = dict(head_sha=NEXT, event="push", path=release.WORKFLOW, head_branch="main",
                        repository={"full_name": release.REPO}, status="completed", conclusion="success")
        self.fetch = self.enterContext(patch.object(release, "fetch", side_effect=self.responses))
        self.build = self.enterContext(patch.object(release, "build"))
        self.enterContext(patch.object(release, "git",
                                       side_effect=lambda _, cmd, *args: NEXT if cmd == "rev-parse" else ""))
        self.start = self.enterContext(patch.object(self.service, "start"))
        self.check = self.enterContext(patch.object(self.service, "check"))
        self.service.current = OLD
        self.old = self.service.child = Mock()
        self.old.poll.return_value = None
        self.service.state.write_text(json.dumps(dict(sha=OLD)))

    def responses(self, path):
        if path == "/git/ref/heads/main":
            return {"ref": "refs/heads/main", "object": {"type": "commit", "sha": NEXT}}
        self.assertIn("head_sha=" + NEXT, path)
        return {"workflow_runs": [self.job]}

    def test_unapproved_never_starts_a_build(self):
        for changed in (dict(repository={"full_name": "other"}), dict(head_sha=OLD), dict(event="pull_request"),
                        dict(path="other"), dict(status="queued"), dict(head_branch="fork"), dict(conclusion="failure")):
            with patch.dict(self.job, changed):
                self.service.update(self.stopping)
        self.build.assert_not_called()
        self.old.terminate.assert_not_called()

    def test_offline_or_failed_check_keeps_current(self):
        with patch.object(release, "head", side_effect=ConnectionError()):
            self.assertRaises(ConnectionError, self.service.update, self.stopping)
        self.check.side_effect = ValueError()
        self.assertRaises(ValueError, self.service.update, self.stopping)
        self.assertEqual(list(self.root.iterdir()), [self.service.state])
        self.old.terminate.assert_not_called()
        self.start.assert_not_called()

    def test_branch_moved_or_shutdown_cancels_switch(self):
        with patch.object(release, "head", side_effect=[NEXT, OLD]):
            self.service.update(self.stopping)
        self.stopping.set()
        self.service.update(self.stopping)
        self.old.terminate.assert_not_called()
        self.start.assert_not_called()

    def test_success_drains_before_start_and_stores_previous(self):
        def start(directory):
            self.old.terminate.assert_called_once()
            self.old.wait.assert_called_once()
            self.assertEqual(directory, self.root / NEXT)
            self.assertEqual(json.loads(self.service.state.read_bytes())["sha"], OLD)
            return Mock()

        self.start.side_effect = start
        self.service.update(self.stopping)
        self.service.update(self.stopping)
        self.start.assert_called_once()
        self.assertEqual(json.loads(self.service.state.read_bytes()), dict(sha=NEXT, previous=OLD))

    def test_failed_start_restarts_old_and_preserves_pointer(self):
        previous = Mock()
        self.start.side_effect = [TimeoutError(), previous]
        self.assertRaises(TimeoutError, self.service.update, self.stopping)
        self.assertIs(self.service.child, previous)
        self.assertEqual(self.start.call_args.args, (self.root / OLD,))
        self.assertEqual(json.loads(self.service.state.read_bytes()), dict(sha=OLD))

    def test_failed_publication_stops_candidate_before_rollback(self):
        candidate = Mock()
        candidate.poll.return_value = None
        self.start.side_effect = [candidate, self.old]
        with patch.object(release.os, "replace", side_effect=OSError()):
            self.assertRaises(OSError, self.service.update, self.stopping)
        candidate.terminate.assert_called_once()
        candidate.wait.assert_called_once()
        self.assertIs(self.service.child, self.old)
        self.assertEqual(json.loads(self.service.state.read_bytes()), dict(sha=OLD))

    def test_restore_without_network_and_bad_pointer_rejected(self):
        self.service.restore()
        self.check.assert_called_once_with(self.root / OLD)
        self.fetch.assert_not_called()
        self.service.state.write_text('{"sha": "../other"}')
        self.assertRaises(ValueError, self.service.restore)
        self.start.assert_called_once()


class Build(unittest.TestCase):
    def test_wrong_scope_or_existing_listener_prevents_startup(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(release.subprocess, "run") as run:
            root = Path(tmp)
            config = root / "private.json"
            config.write_text(json.dumps(dict(scope="a" * 64, socket="/tmp/unused.sock")))
            service = release.Supervisor(root, Path("/opt/venv/bin/python"), config)
            run.return_value.stdout = json.dumps(dict(state="verified", scope="b" * 64,
                                                      service_uid=release.os.getuid())).encode()
            self.assertRaises(ValueError, service.check, root)
            with patch.object(release.socket, "socket"), patch.object(release.subprocess, "Popen") as start:
                self.assertRaises(RuntimeError, service.start, root)
                start.assert_not_called()

    def test_only_pinned_checkout_and_offline_cargo(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(release.subprocess, "run") as run:
            directory = Path(tmp)
            lib = directory / "native/target/release/libnomos_native.dylib"
            lib.parent.mkdir(parents=True)
            lib.touch()
            run.return_value.stdout = NEXT.encode()
            release.build(directory, NEXT)
            commands = [c.args[0] for c in run.call_args_list]
            self.assertTrue(any(c[-2:] == [release.ORIGIN, NEXT] for c in commands))
            self.assertTrue(any(c[-3:] == ["checkout", "--detach", NEXT] for c in commands))
            self.assertEqual(commands[-1][-3:], ["--release", "--offline", "--locked"])
            run.return_value.stdout = OLD.encode()
            self.assertRaises(ValueError, release.build, directory, NEXT)
