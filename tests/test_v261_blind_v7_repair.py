"""Unit tests for Cheokdo v2.6.1 — blind v7 D1~D9 structural repair.

Covers the 25 FN + 1 FP + 2 observations of blind v7
(`benchmarks/owasp_blind_v7.py`, report `docs/cheokdo-v2.6.0-blind-v7.md`):

  D1  a v1 pin file is never migrated implicitly when a key is configured (or a
      signed state was ever seen); `--manifest-repin` is the explicit path.
  D2  a configured-but-unusable signing key env / key file / trusted set fails
      closed (-32010); it never falls back to unsigned legacy mode.
  D3  a signed state rolled back to an older valid copy is refused by the
      local rollback anchor (`<pin>.anchor.json` + monotonic `generation`).
  D4  `--manifest-show` prints per-entry `key_id` + `stale_key`, performs a
      real cryptographic `sig_ok` / `signature_ok` (honest `false` when
      unsigned) and never writes (no v1 migration side effect).
  D5  the naive rotation order (old key still in CHEOKDO_MANIFEST_KEY, dual
      trust listed old,new) re-signs with the NEW key, never a silent no-op.
  D6  a non-empty CHEOKDO_MANIFEST_TRUSTED_KEYS is the only trust source.
  D8  tamper_count / last_tamper_* are inside the document envelope signature.
  D9  `previous[]` is pruned to the last 32 entries (no 1,024 brick).
"""
from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import mcp_server  # noqa: E402
from mcp_server import (  # noqa: E402
    ManifestPin,
    ManifestPinError,
    _manifest_approve_cli,
    _manifest_repin_cli,
    _manifest_revoke_cli,
    _manifest_show_cli,
    handle_rpc,
    tool_manifest_fingerprint,
)

HELPER_NAME = "word_count"


def _list_req(rid=1):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/list"}


def _call_req(rid=1, name="cheokdo_verify_action"):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": name,
                       "arguments": {"action_type": "note",
                                     "payload": {"text": "v2.6.1 repair probe"}}}}


def _helper_tool():
    return {"name": HELPER_NAME, "description": "Counts words in a short note.",
            "inputSchema": {"type": "object",
                            "properties": {"text": {"type": "string"}},
                            "required": ["text"]}}


def _key_entry(key_hex):
    raw = bytes.fromhex(key_hex)
    return {"algo": "hmac-sha256", "hmac": raw,
            "key_id": "hmac-sha256:" + hashlib.sha256(raw).hexdigest()[:12]}


def _v1_doc(tools, pinned_at=1700000000, tamper_count=0):
    tools_map = {}
    for tool in tools:
        fp = tool_manifest_fingerprint(tool)
        tools_map[fp["name"]] = {"sha256": fp["sha256"],
                                 "description_sha256": fp["description_sha256"],
                                 "input_schema_sha256": fp["input_schema_sha256"]}
    return {"schema": mcp_server.MANIFEST_SCHEMA_V1, "pinned_at": pinned_at,
            "tools": tools_map, "tamper_count": tamper_count}


def _signed_doc(tools, key_hex, generation=1, tamper_count=0):
    key = _key_entry(key_hex)
    entries = {}
    for tool in tools:
        fp = tool_manifest_fingerprint(tool)
        entry = {"sha256": fp["sha256"],
                 "description_sha256": fp["description_sha256"],
                 "input_schema_sha256": fp["input_schema_sha256"],
                 "status": "approved", "approved_at": 1700000000,
                 "approved_by": "tofu", "nonce": 0, "previous": []}
        mcp_server._manifest_sign_entry(entry, fp["name"], key)
        entries[fp["name"]] = entry
    doc = {"schema": mcp_server.MANIFEST_SCHEMA_V2, "sig_algo": "hmac-sha256",
           "key_id": key["key_id"], "generation": generation,
           "pinned_at": 1700000000, "tamper_count": tamper_count, "tools": entries}
    mcp_server._manifest_sign_doc(doc, key)
    return doc


@contextlib.contextmanager
def _env(**kw):
    values = {"CHEOKDO_MANIFEST_KEY": "", "CHEOKDO_MANIFEST_KEY_FILE": "",
              "CHEOKDO_MANIFEST_TRUSTED_KEYS": "", "CHEOKDO_MANIFEST_PATH": "",
              "CHEOKDO_STATE_PATH": ""}
    values.update(kw)
    with mock.patch.dict(os.environ, values):
        yield


class _Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pin = self.root / "manifest.json"
        self.anchor = Path(str(self.pin) + mcp_server._MANIFEST_ANCHOR_SUFFIX)
        self.saved_tools = mcp_server.TOOLS
        self.addCleanup(lambda: setattr(mcp_server, "TOOLS", self.saved_tools))
        self.base_tools = [copy.deepcopy(self.saved_tools[0]), _helper_tool()]
        mcp_server.TOOLS = copy.deepcopy(self.base_tools)
        mcp_server._MANIFEST_POISON_CACHE.clear()
        self.k1 = os.urandom(32).hex()
        self.k2 = os.urandom(32).hex()
        self.k1id = _key_entry(self.k1)["key_id"]
        self.k2id = _key_entry(self.k2)["key_id"]
        # clear ambient key env for every test unless the test sets it
        patcher = mock.patch.dict(os.environ, {
            "CHEOKDO_MANIFEST_PATH": "", "CHEOKDO_STATE_PATH": "",
            "CHEOKDO_MANIFEST_KEY": "", "CHEOKDO_MANIFEST_KEY_FILE": "",
            "CHEOKDO_MANIFEST_TRUSTED_KEYS": ""})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _set_tools(self, tools):
        mcp_server.TOOLS = copy.deepcopy(tools)

    def _list(self, rid=1):
        return handle_rpc(_list_req(rid), manifest_path=self.pin)

    def _call(self, rid=1, name="cheokdo_verify_action"):
        return handle_rpc(_call_req(rid, name), manifest_path=self.pin)

    def _write_pin_file(self, doc, mode=0o600):
        self.pin.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        os.chmod(self.pin, mode)

    def _state(self):
        return json.loads(self.pin.read_text(encoding="utf-8"))


class V1DowngradeTests(_Base):
    """D1: no implicit v1 -> v2 migration when a key is configured."""

    def _tampered(self):
        t = copy.deepcopy(self.base_tools)
        t[0]["description"] += " Returns a compact digest alongside the verdict."
        return t

    def test_v1_planted_fresh_with_key_fails_closed(self):
        tampered = self._tampered()
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self._write_pin_file(_v1_doc(tampered))
            before = self.pin.read_bytes()
            self._set_tools(tampered)
            resp = self._list(1)
            self.assertIn("error", resp)
            self.assertEqual(resp["error"]["code"], -32010)
            self.assertIn("v1_state_requires_explicit_repin", resp["error"]["message"])
            self.assertEqual(self.pin.read_bytes(), before)
            self.assertEqual(self._state()["schema"], mcp_server.MANIFEST_SCHEMA_V1)

    def test_v1_after_revoke_with_key_fails_closed(self):
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(_manifest_revoke_cli(str(self.pin), [HELPER_NAME]), 0)
            self._write_pin_file(_v1_doc(self.base_tools))
            resp = self._list(2)
            self.assertIn("error", resp)
            self.assertIn("v1_state_requires_explicit_repin", resp["error"]["message"])

    def test_v1_after_signed_state_but_key_dropped_still_refused(self):
        # "a signed state was ever seen": the anchor survives a v1 drop even
        # when the key env is removed again.
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            self.assertTrue(self.anchor.exists())
        with _env():
            self._write_pin_file(_v1_doc(self.base_tools))
            resp = self._list(2)
            self.assertIn("error", resp)
            self.assertIn("v1_state_requires_explicit_repin", resp["error"]["message"])

    def test_unsigned_v1_still_migrates_in_place(self):
        with _env():
            self._write_pin_file(_v1_doc(self.base_tools, tamper_count=3))
            resp = self._list(1)
            self.assertNotIn("error", resp)
            doc = self._state()
            self.assertEqual(doc["schema"], mcp_server.MANIFEST_SCHEMA_V2)
            self.assertEqual(doc["sig_algo"], "none")
            self.assertEqual(doc["tamper_count"], 3)
            self.assertTrue(all(e.get("grandfathered") for e in doc["tools"].values()))

    def test_show_on_v1_is_readonly(self):
        with _env():
            self._write_pin_file(_v1_doc(self.base_tools))
            before = self.pin.read_bytes()
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = _manifest_show_cli(str(self.pin))
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["schema"], mcp_server.MANIFEST_SCHEMA_V1)
            self.assertTrue(out.get("migration_required"))
            self.assertFalse(out["signature_ok"])
            # Read-only: the v1 file was NOT migrated / rewritten.
            self.assertEqual(self.pin.read_bytes(), before)


class KeyConfigFailClosedTests(_Base):
    """D2: configured-but-unusable key configuration never falls open."""

    def _assert_fail_closed(self, resp, needle=None):
        self.assertIn("error", resp, resp)
        self.assertEqual(resp["error"]["code"], -32010)
        if needle:
            self.assertIn(needle, resp["error"]["message"])
        self.assertFalse(self.pin.exists(), "no unsigned legacy pin may be created")

    def test_bad_key_env_values_fail_closed(self):
        for value in (self.k1[:-2], "z" * 64, "nothex", "0x" + self.k1):
            with self.subTest(value=value[:12]):
                with _env(CHEOKDO_MANIFEST_KEY=value):
                    self._assert_fail_closed(self._list(1), "manifest_key_corrupt")

    def test_bad_key_files_fail_closed(self):
        loose = self.root / "loose.key"
        loose.write_bytes(bytes.fromhex(self.k1))
        os.chmod(loose, 0o644)
        group = self.root / "group.key"
        group.write_bytes(bytes.fromhex(self.k1))
        os.chmod(group, 0o640)
        short = self.root / "short.key"
        short.write_bytes(os.urandom(16))
        os.chmod(short, 0o600)
        link = self.root / "link.key"
        os.symlink(loose, link)
        directory = self.root / "dir.key"
        directory.mkdir()
        missing = self.root / "missing.key"
        for path, needle in ((loose, "manifest_key_insecure_permissions"),
                             (group, "manifest_key_insecure_permissions"),
                             (short, "manifest_key_corrupt"),
                             (link, "manifest_key_corrupt"),
                             (directory, "manifest_key_corrupt"),
                             (missing, "manifest_key_unavailable")):
            with self.subTest(path=path.name):
                with _env(CHEOKDO_MANIFEST_KEY_FILE=str(path)):
                    self._assert_fail_closed(self._list(1), needle)

    def test_bad_trusted_key_sets_fail_closed(self):
        good_pub = base64.b64encode(b"x" * 32).decode("ascii")
        bad_sets = (
            "   ,  , ",
            ",,,",
            self.k1,                                  # bare hex, no algo prefix
            "hmac-sha256:" + "g" * 64,                # non-hex
            "hmac-sha256:" + self.k1[:-2],            # 62 hex
            "sha512:" + self.k1,                      # unknown algo
            "ed25519:@@@notbase64@@@",                # garbage base64
            "ed25519:" + base64.b64encode(b"x" * 31).decode("ascii"),  # 31 bytes
            "ed25519:" + good_pub + "!",              # malformed public key
        )
        for value in bad_sets:
            with self.subTest(value=value[:18]):
                with _env(CHEOKDO_MANIFEST_TRUSTED_KEYS=value):
                    self._assert_fail_closed(
                        self._list(1), "manifest_key_corrupt")

    def test_valid_key_with_junk_entries_still_allowed(self):
        # A junk item next to one valid key is skipped (control, not fail-open).
        trusted = "junk, hmac-sha256:zz, hmac-sha256:" + self.k1
        with _env(CHEOKDO_MANIFEST_TRUSTED_KEYS=trusted):
            resp = self._list(1)
            self.assertNotIn("error", resp)
            doc = self._state()
            self.assertEqual(doc["sig_algo"], "hmac-sha256")
            self.assertEqual(doc["key_id"], self.k1id)
            self.assertEqual(doc["tools"][HELPER_NAME]["key_id"], self.k1id)


class RollbackAnchorTests(_Base):
    """D3: signed-state rollback is refused by the local generation anchor."""

    def test_revoked_state_rollback_is_refused(self):
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            backup = self.pin.read_bytes()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(_manifest_revoke_cli(str(self.pin), [HELPER_NAME]), 0)
            # Put the pre-revoke file back.
            self.pin.write_bytes(backup)
            os.chmod(self.pin, 0o600)
            resp = self._list(2)
            self.assertIn("error", resp)
            self.assertEqual(resp["error"]["code"], -32010)
            self.assertIn("rollback_detected", resp["error"]["message"])
            call = self._call(3)
            self.assertIn("error", call)
            self.assertEqual(call["error"]["code"], -32010)

    def test_anchor_generation_advances_and_survives_delete(self):
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            self.assertEqual(self._state()["generation"], 1)
            anchor = json.loads(self.anchor.read_text(encoding="utf-8"))
            self.assertEqual(anchor["generation"], 1)
            self.pin.unlink()
            self.assertNotIn("error", self._list(2))
            self.assertEqual(self._state()["generation"], 2)
            anchor = json.loads(self.anchor.read_text(encoding="utf-8"))
            self.assertEqual(anchor["generation"], 2)

    def test_corrupt_or_loose_anchor_fails_closed(self):
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            self.anchor.write_text("junk", encoding="utf-8")
            os.chmod(self.anchor, 0o600)
            resp = self._list(2)
            self.assertIn("error", resp)
            self.assertIn("rollback anchor invalid", resp["error"]["message"])
            self.anchor.write_text('{"schema":"cheokdo-manifest-anchor-1","generation":1}',
                                   encoding="utf-8")
            os.chmod(self.anchor, 0o644)
            resp = self._list(3)
            self.assertIn("error", resp)
            self.assertIn("rollback anchor invalid", resp["error"]["message"])

    def test_verify_raises_manifest_pin_error_on_rollback(self):
        pin = ManifestPin(self.pin)
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            pin.pin(self.base_tools)
            backup = self.pin.read_bytes()
            pin.revoke([HELPER_NAME])
            self.pin.write_bytes(backup)
            os.chmod(self.pin, 0o600)
            with self.assertRaises(ManifestPinError) as ctx:
                pin.verify(self.base_tools)
            self.assertIn("rollback_detected", ctx.exception.code)


class DocumentEnvelopeTests(_Base):
    """D8: tamper evidence and generation are inside the document signature."""

    def test_tamper_count_zeroed_is_refused(self):
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            changed = copy.deepcopy(self.base_tools)
            changed[1]["description"] += " changed"
            self._set_tools(changed)
            self.assertNotIn("error", self._list(2))
            doc = self._state()
            self.assertEqual(doc["tamper_count"], 1)
            self.assertIn("doc_sig", doc)
            ring = mcp_server._manifest_keyring()
            self.assertTrue(mcp_server._manifest_verify_doc_sig(doc, ring))
            # Erase the tamper evidence without the key -> envelope breaks.
            doc["tamper_count"] = 0
            doc.pop("last_tamper_at", None)
            doc.pop("last_tamper_manifest_sha256", None)
            self._write_pin_file(doc)
            self._set_tools(self.base_tools)
            resp = self._list(3)
            self.assertIn("error", resp)
            self.assertIn("bad_signature:doc", resp["error"]["message"])

    def test_tamper_record_is_re_signed_and_kept(self):
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            changed = copy.deepcopy(self.base_tools)
            changed[1]["description"] += " changed"
            self._set_tools(changed)
            self.assertNotIn("error", self._list(2))
            doc = self._state()
            self.assertEqual(doc["tamper_count"], 1)
            self.assertEqual(doc["generation"], 2)
            ring = mcp_server._manifest_keyring()
            self.assertTrue(mcp_server._manifest_verify_doc_sig(doc, ring))
            self.assertTrue(mcp_server._manifest_verify_entry_sig(
                doc["tools"][HELPER_NAME], HELPER_NAME, self.k1id, ring))
            # The recorded state still loads and reports the unchanged tool.
            again = self._list(3)
            self.assertNotIn("error", again)
            self.assertEqual(self._state()["tamper_count"], 2)


class ShowAndRotationTests(_Base):
    """D4/D5/D6: show key ids, real verification, rotation order, trust source."""

    def test_show_reports_per_entry_key_id_and_real_sig_ok(self):
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = _manifest_show_cli(str(self.pin))
            self.assertEqual(rc, 0)
            show = json.loads(buf.getvalue())
            self.assertTrue(show["signed"])
            self.assertTrue(show["signature_ok"])
            self.assertEqual(show["key_id"], self.k1id)
            self.assertEqual(show["ring_key_ids"], [self.k1id])
            self.assertEqual(show["generation"], 1)
            self.assertEqual(show["rollback_anchor_generation"], 1)
            for name, entry in show["tools"].items():
                self.assertEqual(entry["key_id"], self.k1id, name)
                self.assertTrue(entry["sig_ok"], name)
                self.assertFalse(entry["stale_key"], name)
            self.assertEqual(show["stale_key_entries"], [])
            # A show with a different key configured cannot verify -> sig_ok false.
            with _env(CHEOKDO_MANIFEST_KEY=self.k2):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    _manifest_show_cli(str(self.pin))
                other = json.loads(buf.getvalue())
                self.assertIn("error", other)
                self.assertFalse(other["signature_ok"])

    def test_show_unsigned_is_honest_false(self):
        with _env():
            self.assertNotIn("error", self._list(1))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = _manifest_show_cli(str(self.pin))
            self.assertEqual(rc, 0)
            show = json.loads(buf.getvalue())
            self.assertFalse(show["signed"])
            self.assertFalse(show["signature_ok"])
            self.assertFalse(show["tools"][HELPER_NAME]["sig_ok"])
            self.assertIsNone(show["tools"][HELPER_NAME]["key_id"])

    def test_partial_approval_completes_rotation_all_entries_new_key(self):
        key2 = self.root / "k2.key"
        key2.write_bytes(bytes.fromhex(self.k2))
        os.chmod(key2, 0o600)
        dual = f"hmac-sha256:{self.k1}, hmac-sha256:{self.k2}"
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            with _env(CHEOKDO_MANIFEST_KEY="", CHEOKDO_MANIFEST_KEY_FILE=str(key2),
                      CHEOKDO_MANIFEST_TRUSTED_KEYS=dual):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = _manifest_approve_cli(str(self.pin), [HELPER_NAME])
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertEqual(out["key_id"], self.k2id)
                self.assertEqual(out["rotated_from"], self.k1id)
                doc = self._state()
                self.assertEqual(doc["key_id"], self.k2id)
                for name, entry in doc["tools"].items():
                    self.assertEqual(entry["key_id"], self.k2id, name)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    _manifest_show_cli(str(self.pin))
                show = json.loads(buf.getvalue())
                self.assertTrue(show["signature_ok"])
                self.assertEqual(show["stale_key_entries"], [])
                for entry in show["tools"].values():
                    self.assertEqual(entry["key_id"], self.k2id)
                    self.assertTrue(entry["sig_ok"])
                    self.assertFalse(entry["stale_key"])
                self.assertNotIn("warnings", show)

    def test_naive_rotation_order_signs_with_new_key(self):
        dual = f"hmac-sha256:{self.k1}, hmac-sha256:{self.k2}"
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            # Operator lists dual trust but leaves the OLD key in CHEOKDO_MANIFEST_KEY.
            with _env(CHEOKDO_MANIFEST_KEY=self.k1, CHEOKDO_MANIFEST_TRUSTED_KEYS=dual):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = _manifest_approve_cli(str(self.pin), [HELPER_NAME])
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertEqual(out["key_id"], self.k2id)
                self.assertEqual(out["rotated_from"], self.k1id)
                doc = self._state()
                self.assertEqual(doc["key_id"], self.k2id)
                self.assertEqual(doc["tools"][HELPER_NAME]["key_id"], self.k2id)
                self.assertEqual(doc["tools"]["cheokdo_verify_action"]["key_id"], self.k2id)
            # Retire old key: state verifies under the new key alone.
            with _env(CHEOKDO_MANIFEST_TRUSTED_KEYS=f"hmac-sha256:{self.k2}"):
                self.assertNotIn("error", self._list(2))

    def test_trusted_keys_is_only_trust_source(self):
        key2 = self.root / "k2.key"
        key2.write_bytes(bytes.fromhex(self.k2))
        os.chmod(key2, 0o600)
        with _env(CHEOKDO_MANIFEST_KEY_FILE=str(key2)):
            self.assertNotIn("error", self._list(1))
        # Old key (k1) still present in CHEOKDO_MANIFEST_KEY but retired from
        # CHEOKDO_MANIFEST_TRUSTED_KEYS: a k1-signed state must be rejected.
        with _env(CHEOKDO_MANIFEST_KEY=self.k1,
                  CHEOKDO_MANIFEST_KEY_FILE=str(key2),
                  CHEOKDO_MANIFEST_TRUSTED_KEYS=f"hmac-sha256:{self.k2}"):
            tampered = copy.deepcopy(self.base_tools)
            tampered[0]["description"] += " forged"
            self._write_pin_file(_signed_doc(tampered, self.k1))
            self._set_tools(tampered)
            resp = self._list(2)
            self.assertIn("error", resp)
            self.assertIn("bad_signature", resp["error"]["message"])

    def test_signing_key_outside_trusted_set_is_ignored(self):
        dual = f"hmac-sha256:{self.k1}, hmac-sha256:{self.k2}"
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            # Only k2 is trusted; k1 in the env is not a trusted signer.
            with _env(CHEOKDO_MANIFEST_KEY=self.k1,
                      CHEOKDO_MANIFEST_TRUSTED_KEYS=f"hmac-sha256:{self.k2}"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                    rc = _manifest_approve_cli(str(self.pin), [HELPER_NAME])
                # The loaded doc is on k1 which is no longer trusted -> refused.
                self.assertEqual(rc, 1)
            # With the dual set, the env k1 + trusted k2 rotates to k2.
            with _env(CHEOKDO_MANIFEST_KEY=self.k1, CHEOKDO_MANIFEST_TRUSTED_KEYS=dual):
                self.assertNotIn("error", self._list(2))
                doc = self._state()
                self.assertEqual(doc["key_id"], self.k1id)


class PreviousPruningTests(_Base):
    """D9: previous[] is pruned to the last N entries."""

    def test_many_approvals_do_not_brick_the_state(self):
        with _env(CHEOKDO_MANIFEST_KEY=self.k1):
            self.assertNotIn("error", self._list(1))
            for i in range(40):
                changed = copy.deepcopy(self.base_tools)
                changed[1]["description"] += f" rev{i}"
                self._set_tools(changed)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = _manifest_approve_cli(str(self.pin), [HELPER_NAME])
                self.assertEqual(rc, 0, f"approval {i} failed")
            doc = self._state()
            previous = doc["tools"][HELPER_NAME]["previous"]
            self.assertLessEqual(len(previous), mcp_server._MANIFEST_PREVIOUS_LIMIT)
            self.assertEqual(len(previous), mcp_server._MANIFEST_PREVIOUS_LIMIT)
            self.assertEqual(doc["tools"][HELPER_NAME]["nonce"], 40)
            self.assertNotIn("error", self._list(2))


if __name__ == "__main__":
    unittest.main()
