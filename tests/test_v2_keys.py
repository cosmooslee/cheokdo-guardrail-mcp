import os
import stat
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.keys import generate, load_private, load_public, public_id, sign, verify


class KeyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.private = Path(directory.name) / "issuer.key"
        self.public = Path(directory.name) / "issuer.pub"
        generate(self.private, self.public)
        self.key = load_private(str(self.private))
        self.pub = load_public(self.public)
        self.order = {"amount": 1000, "destination": "부산"}
        self.signature = sign(self.key, "approval", self.order)

    def test_key_identity_and_canonical_encoding(self):
        self.assertEqual(len(public_id(self.pub)), 64)
        self.assertEqual(public_id(self.pub), public_id(self.key.public_key()))
        reordered = dict(reversed(self.order.items()))
        self.assertEqual(self.signature, sign(self.key, "approval", reordered))
        self.assertTrue(verify(self.pub, "approval", reordered, self.signature))

    def test_expected_domain_key_and_order(self):
        other = Ed25519PrivateKey.generate().public_key()
        self.assertFalse(verify(other, "approval", self.order, self.signature))
        self.assertFalse(verify(self.pub, "receipt", self.order, self.signature))
        for amount in ("1000", 1001):
            self.assertFalse(verify(self.pub, "approval", dict(self.order, amount=amount), self.signature))

    def test_invalid_signatures_fail_closed(self):
        for invalid in (None, 42, b"", "", "z" * 128, " " * 128, "00" * 64):
            self.assertFalse(verify(self.pub, "approval", self.order, invalid))

    def test_no_ambiguous_payloads(self):
        for bad in ({"v": True}, {"v": 1.0}, {"v": None}, {"v": []}, {1: "x"}, None):
            with self.assertRaises(ValueError):
                sign(self.key, "approval", bad)
            self.assertFalse(verify(self.pub, "approval", bad, self.signature))
        with self.assertRaises(ValueError):
            sign(self.key, "", self.order)

    def test_never_overwrite_existing_keys(self):
        other = self.private.with_name("other.key")
        with self.assertRaises(FileExistsError):
            generate(other, self.public)
        self.assertFalse(other.exists())
        with self.assertRaises(FileExistsError):
            generate(self.private, other)
        self.assertFalse(other.exists())
        self.assertEqual(public_id(load_public(self.public)), public_id(self.pub))
        self.assertEqual(public_id(load_private(self.private).public_key()), public_id(self.pub))

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits")
    def test_owner_only_private_file(self):
        self.assertEqual(stat.S_IMODE(self.private.stat().st_mode) & 0o077, 0)
        self.private.chmod(0o640)
        with self.assertRaises(PermissionError):
            load_private(self.private)
