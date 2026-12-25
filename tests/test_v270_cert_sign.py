"""Unit tests for the Cheokdo v2.7 certificate v2 issuer signature.

Covers:
* HMAC-SHA256 (default, stdlib) and Ed25519 (optional ``cryptography``) signing
  and offline verification of certificate v2,
* backward compatibility: unsigned certificates verify exactly as before,
* fail-closed behavior: any tamper, forged signature, key mismatch, missing
  signature when a key is supplied, or signed certificate verified without a
  key is rejected,
* key handling: 0600 key files (raw 32B / 64 hex / Ed25519 PEM), symlinks,
  insecure permissions, corrupt material, env vars,
* CLI: ``sign`` / ``verify --key-file`` / ``keygen``.
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from certificate_v2 import (  # noqa: E402
    CERTIFICATE_V2_VERSION,
    ISSUER_KEY_ENV,
    ISSUER_KEY_FILE_ENV,
    IssuerKeyError,
    build_certificate_v2,
    load_issuer_key_bytes,
    load_issuer_key_file,
    load_issuer_key_hex,
    sign_certificate_v2,
    verify_certificate_any,
    verify_certificate_v2,
    verify_certificate_v2_detailed,
)
from mcp_server import verify_action  # noqa: E402
from nebius_witness import MockWitnessClient, sha256_json  # noqa: E402

ALLOW_ACTION = "send_email"
ALLOW_PAYLOAD = {"to": "teammate@example.com", "amount_usd": 25}
BLOCK_ACTION = "execute"
BLOCK_PAYLOAD = {"command": "rm -rf /"}
HMAC_HEX = "11" * 32
HMAC_HEX_2 = "22" * 32


def _kernel_allow():
    cert = verify_action(ALLOW_ACTION, ALLOW_PAYLOAD, max_spend_usd=100.0)
    assert cert.allowed is True, cert.violations
    return cert


def _kernel_block():
    cert = verify_action(BLOCK_ACTION, BLOCK_PAYLOAD)
    assert cert.allowed is False
    return cert


def _witness(verdict="allow"):
    obj = {
        "verdict": verdict,
        "category": "benign" if verdict == "allow" else "prompt_injection",
        "evidence_spans": ["snippet"],
        "confidence": 0.9,
        "policy_refs": ["cheokdo.semantic"],
        "rationale": "mock witness rationale",
    }
    return MockWitnessClient(script=[obj], max_retries=0).evaluate(
        "content under review", action_type="read_email"
    )


def _unsigned(gray=False, witness=None):
    return build_certificate_v2(_kernel_allow(), ALLOW_PAYLOAD, witness, gray=gray)


def _rehash(cert):
    body = {k: v for k, v in cert.items() if k != "certificate_v2_sha256"}
    cert["certificate_v2_sha256"] = sha256_json(body)
    return cert


def _write_key(path, payload: bytes, mode: int = 0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(payload)
    os.chmod(path, mode)
    return path


def _ed25519_available() -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: F401
        return True
    except Exception:
        return False


def _ed25519_pems():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    private = ed25519.Ed25519PrivateKey.generate()
    priv_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return priv_pem, pub_pem


class TestHmacSignAndVerify(unittest.TestCase):
    def test_key_file_sign_and_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            kf = _write_key(os.path.join(tmp, "cert.key"), bytes.fromhex(HMAC_HEX))
            cert = build_certificate_v2(
                _kernel_allow(), ALLOW_PAYLOAD, _witness("allow"), gray=True, issuer_key_file=kf
            )
            self.assertTrue(cert["key_id"].startswith("hmac-sha256:"))
            self.assertTrue(cert["issuer_sig"].startswith("hmac-sha256:"))
            self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD, issuer_key_file=kf))
            ok, reasons = verify_certificate_v2_detailed(
                cert, ALLOW_PAYLOAD, issuer_key_file=kf, require_signature=True
            )
            self.assertTrue(ok, reasons)
            # survives a JSON round-trip
            wire = json.loads(json.dumps(cert))
            self.assertTrue(verify_certificate_v2(wire, ALLOW_PAYLOAD, issuer_key_file=kf))
            self.assertTrue(verify_certificate_any(wire, ALLOW_PAYLOAD, issuer_key_file=kf))

    def test_signed_cert_rejected_without_key(self):
        cert = _unsigned()
        signed = sign_certificate_v2(cert, ALLOW_PAYLOAD, key=HMAC_HEX)
        ok, reasons = verify_certificate_v2_detailed(signed, ALLOW_PAYLOAD)
        self.assertFalse(ok)
        self.assertIn("issuer_sig_unverified_no_key", reasons)
        self.assertFalse(verify_certificate_v2(signed, ALLOW_PAYLOAD))
        self.assertFalse(verify_certificate_any(signed, ALLOW_PAYLOAD))

    def test_unsigned_cert_unchanged(self):
        cert = _unsigned()
        self.assertNotIn("issuer_sig", cert)
        self.assertNotIn("key_id", cert)
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD)
        self.assertTrue(ok, reasons)
        self.assertTrue(verify_certificate_any(cert, ALLOW_PAYLOAD))

    def test_unsigned_cert_with_key_fails_closed(self):
        cert = _unsigned()
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX)
        self.assertFalse(ok)
        self.assertIn("missing_issuer_sig", reasons)

    def test_require_signature_rejects_unsigned(self):
        cert = _unsigned()
        ok, reasons = verify_certificate_v2_detailed(
            cert, ALLOW_PAYLOAD, require_signature=True
        )
        self.assertFalse(ok)
        self.assertIn("missing_issuer_sig", reasons)

    def test_sign_hex_key_and_kernel_block_cert(self):
        cert = build_certificate_v2(_kernel_block(), BLOCK_PAYLOAD, None, gray=False)
        signed = sign_certificate_v2(cert, BLOCK_PAYLOAD, key=HMAC_HEX)
        self.assertEqual(signed["verdict"], "block")
        self.assertTrue(verify_certificate_v2(signed, BLOCK_PAYLOAD, issuer_key=HMAC_HEX))
        ok, reasons = verify_certificate_v2_detailed(
            signed, BLOCK_PAYLOAD, issuer_key=load_issuer_key_hex(HMAC_HEX)
        )
        self.assertTrue(ok, reasons)

    def test_sign_refuses_already_signed_and_invalid(self):
        cert = _unsigned()
        signed = sign_certificate_v2(cert, ALLOW_PAYLOAD, key=HMAC_HEX)
        with self.assertRaises(ValueError) as ctx:
            sign_certificate_v2(signed, ALLOW_PAYLOAD, key=HMAC_HEX)
        self.assertIn("certificate_already_signed", str(ctx.exception))
        with self.assertRaises(ValueError):
            sign_certificate_v2(cert, {"wrong": "payload"}, key=HMAC_HEX)
        tampered = copy.deepcopy(cert)
        tampered["allowed"] = False
        with self.assertRaises(ValueError):
            sign_certificate_v2(tampered, ALLOW_PAYLOAD, key=HMAC_HEX)
        with self.assertRaises(IssuerKeyError):
            sign_certificate_v2(cert, ALLOW_PAYLOAD)

    def test_key_id_is_derived_from_key_material(self):
        k1 = load_issuer_key_hex(HMAC_HEX)
        k2 = load_issuer_key_hex(HMAC_HEX_2)
        self.assertNotEqual(k1["key_id"], k2["key_id"])
        self.assertEqual(
            load_issuer_key_bytes(bytes.fromhex(HMAC_HEX))["key_id"], k1["key_id"]
        )
        self.assertEqual(
            load_issuer_key_bytes((HMAC_HEX + "\n").encode())["key_id"], k1["key_id"]
        )


class TestEd25519(unittest.TestCase):
    @unittest.skipUnless(_ed25519_available(), "cryptography not installed")
    def test_ed25519_sign_verify_private_and_public(self):
        priv_pem, pub_pem = _ed25519_pems()
        with tempfile.TemporaryDirectory() as tmp:
            priv = _write_key(os.path.join(tmp, "ed25519.key"), priv_pem)
            pub = _write_key(os.path.join(tmp, "ed25519.pub"), pub_pem)
            cert = build_certificate_v2(
                _kernel_allow(), ALLOW_PAYLOAD, _witness("allow"), gray=True, issuer_key_file=priv
            )
            self.assertTrue(cert["key_id"].startswith("ed25519:"))
            self.assertTrue(cert["issuer_sig"].startswith("ed25519:"))
            self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD, issuer_key_file=priv))
            self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD, issuer_key_file=pub))
            # public-only key cannot sign
            with self.assertRaises(IssuerKeyError) as ctx:
                sign_certificate_v2(_unsigned(), ALLOW_PAYLOAD, key_file=pub)
            self.assertEqual(ctx.exception.code, "issuer_key_verify_only")

    @unittest.skipUnless(_ed25519_available(), "cryptography not installed")
    def test_ed25519_wrong_key_rejected(self):
        priv_pem, _pub_pem = _ed25519_pems()
        priv2_pem, _ = _ed25519_pems()
        with tempfile.TemporaryDirectory() as tmp:
            k1 = _write_key(os.path.join(tmp, "ed1.key"), priv_pem)
            k2 = _write_key(os.path.join(tmp, "ed2.key"), priv2_pem)
            cert = sign_certificate_v2(_unsigned(), ALLOW_PAYLOAD, key_file=k1)
            ok, reasons = verify_certificate_v2_detailed(
                cert, ALLOW_PAYLOAD, issuer_key_file=k2
            )
            self.assertFalse(ok)
            self.assertIn("issuer_key_mismatch", reasons)


class TestFailClosed(unittest.TestCase):
    def setUp(self):
        self.cert = sign_certificate_v2(_unsigned(), ALLOW_PAYLOAD, key=HMAC_HEX)

    def _invalid(self, cert, payload=ALLOW_PAYLOAD, key=HMAC_HEX, needle=None):
        ok, reasons = verify_certificate_v2_detailed(cert, payload, issuer_key=key)
        self.assertFalse(ok, reasons)
        if needle:
            self.assertIn(needle, reasons)
        return reasons

    def test_tampered_field_breaks_digest_and_signature(self):
        for field, value in (("allowed", False), ("verdict", "block"), ("gray", True),
                             ("policy_refs", ["forged"]), ("latency_us", 0.0)):
            cert = copy.deepcopy(self.cert)
            cert[field] = value
            reasons = self._invalid(cert)
            self.assertIn("v2_digest_mismatch", reasons, field)
            self.assertIn("issuer_sig_invalid", reasons, field)

    def test_tampered_signature_string(self):
        cert = copy.deepcopy(self.cert)
        sig = cert["issuer_sig"]
        cert["issuer_sig"] = sig[:-4] + ("AAAA" if not sig.endswith("AAAA") else "BBBB")
        reasons = self._invalid(cert)
        self.assertIn("v2_digest_mismatch", reasons)
        self.assertIn("issuer_sig_invalid", reasons)

    def test_rehashed_forgery_still_rejected_by_signature(self):
        cert = copy.deepcopy(self.cert)
        cert["allowed"] = False
        cert["verdict"] = "block"
        _rehash(cert)  # attacker without the key can recompute the public digest
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX)
        self.assertFalse(ok)
        self.assertIn("issuer_sig_invalid", reasons)

    def test_rehashed_all_with_wrong_key_rejected(self):
        forged = sign_certificate_v2(_unsigned(), ALLOW_PAYLOAD, key=HMAC_HEX_2)
        ok, reasons = verify_certificate_v2_detailed(forged, ALLOW_PAYLOAD, issuer_key=HMAC_HEX)
        self.assertFalse(ok)
        self.assertIn("issuer_key_mismatch", reasons)

    def test_swapped_key_id_rejected(self):
        other = load_issuer_key_hex(HMAC_HEX_2)
        cert = copy.deepcopy(self.cert)
        cert["key_id"] = other["key_id"]
        _rehash(cert)
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX)
        self.assertFalse(ok)
        self.assertIn("issuer_key_mismatch", reasons)

    def test_partial_or_malformed_issuer_fields(self):
        cert = copy.deepcopy(self.cert)
        del cert["key_id"]
        _rehash(cert)
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX)
        self.assertFalse(ok)
        self.assertIn("bad_issuer_fields", reasons)

        cert = copy.deepcopy(self.cert)
        cert["key_id"] = "not-a-key-id"
        _rehash(cert)
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX)
        self.assertFalse(ok)
        self.assertIn("bad_key_id", reasons)

        cert = copy.deepcopy(self.cert)
        cert["issuer_sig"] = "plain-invalid"
        _rehash(cert)
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX)
        self.assertFalse(ok)
        self.assertIn("bad_issuer_sig", reasons)

    def test_wrong_algo_and_wrong_payload(self):
        ok, reasons = verify_certificate_v2_detailed(
            self.cert, {"other": "payload"}, issuer_key=HMAC_HEX
        )
        self.assertFalse(ok)
        self.assertIn("payload_digest_mismatch", reasons)

    def test_extra_and_missing_top_level_keys_still_rejected(self):
        cert = copy.deepcopy(self.cert)
        cert["extra"] = "x"
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX)
        self.assertFalse(ok)
        self.assertIn("unexpected_keys", reasons)

        cert = copy.deepcopy(self.cert)
        del cert["latency_us"]
        ok, reasons = verify_certificate_v2_detailed(cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX)
        self.assertFalse(ok)
        self.assertIn("missing_keys", reasons)

    def test_signed_witness_certificate_verifies(self):
        cert = build_certificate_v2(
            _kernel_allow(), ALLOW_PAYLOAD, _witness("block"), gray=True, issuer_key=HMAC_HEX
        )
        self.assertEqual(cert["verdict"], "block")
        self.assertTrue(verify_certificate_v2(cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX))
        self.assertFalse(verify_certificate_v2(cert, ALLOW_PAYLOAD))

    # --- key handling -----------------------------------------------------
    def test_key_file_permissions_and_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            loose = _write_key(os.path.join(tmp, "loose.key"), bytes.fromhex(HMAC_HEX), 0o644)
            ok, reasons = verify_certificate_v2_detailed(
                self.cert, ALLOW_PAYLOAD, issuer_key_file=loose
            )
            self.assertFalse(ok)
            self.assertIn("issuer_key_error:issuer_key_insecure_permissions", reasons)
            with self.assertRaises(IssuerKeyError) as ctx:
                load_issuer_key_file(loose)
            self.assertEqual(ctx.exception.code, "issuer_key_insecure_permissions")

            target = _write_key(os.path.join(tmp, "target.key"), bytes.fromhex(HMAC_HEX))
            link = os.path.join(tmp, "link.key")
            os.symlink(target, link)
            with self.assertRaises(IssuerKeyError) as ctx:
                load_issuer_key_file(link)
            self.assertEqual(ctx.exception.code, "issuer_key_corrupt")

            directory = os.path.join(tmp, "dir")
            os.mkdir(directory)
            with self.assertRaises(IssuerKeyError):
                load_issuer_key_file(directory)

            missing = os.path.join(tmp, "nope.key")
            ok, reasons = verify_certificate_v2_detailed(
                self.cert, ALLOW_PAYLOAD, issuer_key_file=missing
            )
            self.assertFalse(ok)
            self.assertIn("issuer_key_error:issuer_key_unavailable", reasons)

            garbage = _write_key(os.path.join(tmp, "garbage.key"), b"not a key at all")
            with self.assertRaises(IssuerKeyError) as ctx:
                load_issuer_key_file(garbage)
            self.assertEqual(ctx.exception.code, "issuer_key_corrupt")

            badhex = _write_key(os.path.join(tmp, "badhex.key"), b"z" * 64)
            with self.assertRaises(IssuerKeyError):
                load_issuer_key_file(badhex)

    def test_key_conflict_and_bad_hex(self):
        with tempfile.TemporaryDirectory() as tmp:
            kf = _write_key(os.path.join(tmp, "k.key"), bytes.fromhex(HMAC_HEX))
            with self.assertRaises(IssuerKeyError) as ctx:
                load_issuer_key_hex("abc")
            self.assertEqual(ctx.exception.code, "issuer_key_corrupt")
            with self.assertRaises(IssuerKeyError) as ctx:
                load_issuer_key_hex("zz" * 32)
            self.assertEqual(ctx.exception.code, "issuer_key_corrupt")
            ok, reasons = verify_certificate_v2_detailed(
                self.cert, ALLOW_PAYLOAD, issuer_key=HMAC_HEX, issuer_key_file=kf
            )
            self.assertFalse(ok)
            self.assertIn("issuer_key_error:issuer_key_conflict", reasons)


class TestCli(unittest.TestCase):
    def _run(self, args, env=None):
        full_env = dict(os.environ)
        for name in (ISSUER_KEY_ENV, ISSUER_KEY_FILE_ENV):
            full_env.pop(name, None)
        if env:
            full_env.update(env)
        return subprocess.run(
            [sys.executable, str(ROOT / "certificate_v2.py")] + args,
            capture_output=True, text=True, cwd=str(ROOT), env=full_env,
        )

    def _write_json(self, tmp, name, obj):
        path = os.path.join(tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)
        return path

    def test_cli_keygen_sign_verify_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "issuer.key")
            gen = self._run(["keygen", "--algo", "hmac-sha256", "--out", key_path])
            self.assertEqual(gen.returncode, 0, gen.stderr + gen.stdout)
            gen_out = json.loads(gen.stdout)
            self.assertTrue(gen_out["ok"])
            self.assertEqual(gen_out["key_id"].split(":")[0], "hmac-sha256")
            self.assertEqual(os.stat(key_path).st_mode & 0o777, 0o600)
            # refuses to overwrite
            again = self._run(["keygen", "--algo", "hmac-sha256", "--out", key_path])
            self.assertEqual(again.returncode, 2)

            cert = _unsigned()
            cert_path = self._write_json(tmp, "cert.json", cert)
            payload_path = self._write_json(tmp, "payload.json", ALLOW_PAYLOAD)
            signed_path = os.path.join(tmp, "cert.signed.json")

            # unsigned verifies as before
            plain = self._run(["verify", "--cert", cert_path, "--payload", payload_path])
            self.assertEqual(plain.returncode, 0, plain.stdout)
            self.assertFalse(json.loads(plain.stdout)["signed"])

            # require-signature rejects unsigned
            req = self._run(["verify", "--cert", cert_path, "--payload", payload_path,
                             "--require-signature"])
            self.assertEqual(req.returncode, 1)
            self.assertIn("missing_issuer_sig", json.loads(req.stdout)["reasons"])

            sg = self._run(["sign", "--cert", cert_path, "--payload", payload_path,
                            "--key-file", key_path, "--out", signed_path])
            self.assertEqual(sg.returncode, 0, sg.stderr + sg.stdout)
            self.assertEqual(json.loads(sg.stdout)["key_id"], gen_out["key_id"])

            # signed verifies with the key
            ver = self._run(["verify", "--cert", signed_path, "--payload", payload_path,
                             "--key-file", key_path, "--require-signature"])
            self.assertEqual(ver.returncode, 0, ver.stdout)
            out = json.loads(ver.stdout)
            self.assertTrue(out["valid"])
            self.assertTrue(out["signed"])
            self.assertTrue(out["signature_verified"])

            # signed without a key is rejected fail-closed
            nokey = self._run(["verify", "--cert", signed_path, "--payload", payload_path])
            self.assertEqual(nokey.returncode, 1)
            self.assertIn("issuer_sig_unverified_no_key", json.loads(nokey.stdout)["reasons"])

            # sign again is refused
            again = self._run(["sign", "--cert", signed_path, "--payload", payload_path,
                               "--key-file", key_path, "--out", signed_path + ".2"])
            self.assertEqual(again.returncode, 1)
            self.assertIn("certificate_already_signed", json.loads(again.stdout)["reasons"])

            # tampered signed cert fails
            with open(signed_path, encoding="utf-8") as fh:
                tampered = json.loads(fh.read())
            tampered["allowed"] = False
            tampered_path = self._write_json(tmp, "tampered.json", tampered)
            bad = self._run(["verify", "--cert", tampered_path, "--payload", payload_path,
                             "--key-file", key_path])
            self.assertEqual(bad.returncode, 1)
            self.assertFalse(json.loads(bad.stdout)["valid"])

    def test_cli_env_key_and_bad_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = _unsigned()
            cert_path = self._write_json(tmp, "cert.json", cert)
            payload_path = self._write_json(tmp, "payload.json", ALLOW_PAYLOAD)
            signed_path = os.path.join(tmp, "signed.json")
            sg = self._run(["sign", "--cert", cert_path, "--payload", payload_path,
                            "--out", signed_path], env={ISSUER_KEY_ENV: HMAC_HEX})
            self.assertEqual(sg.returncode, 0, sg.stdout + sg.stderr)
            ver = self._run(["verify", "--cert", signed_path, "--payload", payload_path],
                            env={ISSUER_KEY_ENV: HMAC_HEX})
            self.assertEqual(ver.returncode, 0, ver.stdout)
            self.assertTrue(json.loads(ver.stdout)["signature_verified"])
            # wrong env key → mismatch
            wrong = self._run(["verify", "--cert", signed_path, "--payload", payload_path],
                              env={ISSUER_KEY_ENV: HMAC_HEX_2})
            self.assertEqual(wrong.returncode, 1)
            self.assertIn("issuer_key_mismatch", json.loads(wrong.stdout)["reasons"])
            # malformed env key → exit 2 fail-closed
            bad = self._run(["verify", "--cert", signed_path, "--payload", payload_path],
                            env={ISSUER_KEY_ENV: "not-hex"})
            self.assertEqual(bad.returncode, 2)
            self.assertIn("issuer_key_error:", bad.stdout)
            # conflict: both env vars
            key_file = _write_key(os.path.join(tmp, "k.key"), bytes.fromhex(HMAC_HEX))
            conflict = self._run(["verify", "--cert", signed_path, "--payload", payload_path],
                                 env={ISSUER_KEY_ENV: HMAC_HEX, ISSUER_KEY_FILE_ENV: key_file})
            self.assertEqual(conflict.returncode, 2)

    @unittest.skipUnless(_ed25519_available(), "cryptography not installed")
    def test_cli_ed25519_keygen_sign_verify_public(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "ed.key")
            gen = self._run(["keygen", "--algo", "ed25519", "--out", key_path])
            self.assertEqual(gen.returncode, 0, gen.stdout + gen.stderr)
            gen_out = json.loads(gen.stdout)
            self.assertIn("public_key_pem", gen_out)
            self.assertEqual(gen_out["key_id"].split(":")[0], "ed25519")
            pub_path = _write_key(
                os.path.join(tmp, "ed.pub"), gen_out["public_key_pem"].encode("ascii")
            )
            cert_path = self._write_json(tmp, "cert.json", _unsigned())
            payload_path = self._write_json(tmp, "payload.json", ALLOW_PAYLOAD)
            signed_path = os.path.join(tmp, "signed.json")
            sg = self._run(["sign", "--cert", cert_path, "--payload", payload_path,
                            "--key-file", key_path, "--out", signed_path])
            self.assertEqual(sg.returncode, 0, sg.stdout + sg.stderr)
            ver = self._run(["verify", "--cert", signed_path, "--payload", payload_path,
                             "--key-file", pub_path])
            self.assertEqual(ver.returncode, 0, ver.stdout)
            self.assertTrue(json.loads(ver.stdout)["signature_verified"])
            # verifying with the private key file also works
            ver2 = self._run(["verify", "--cert", signed_path, "--payload", payload_path,
                              "--key-file", key_path])
            self.assertEqual(ver2.returncode, 0, ver2.stdout)


if __name__ == "__main__":
    unittest.main()
