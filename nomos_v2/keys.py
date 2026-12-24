"""Ed25519 envelopes for trusted local services. Keep key directories operator-owned."""

from __future__ import annotations

import json
import os
import stat
from contextlib import ExitStack
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def generate(private_path: str | Path, public_path: str | Path) -> None:
    """Provision a fresh PKCS8/SPKI pair. Refuse to overwrite either file."""
    key = Ed25519PrivateKey.generate()
    with ExitStack() as rollback:
        for path, mode, data in (
            (Path(private_path), 0o600, key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )),
            (Path(public_path), 0o644, key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )),
        ):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            rollback.callback(path.unlink, missing_ok=True)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        rollback.pop_all()


def _read(path: str | Path, *, private: bool) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected a regular key file")
        if os.name == "posix" and private and info.st_mode & 0o077:
            raise PermissionError("Expected owner-only private key permissions")
        return stream.read()


def load_private(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(_read(path, private=True), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key")
    return key


def load_public(path: str | Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(_read(path, private=False))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 public key")
    return key


def public_id(public_key: Ed25519PublicKey) -> str:
    return public_key.public_bytes_raw().hex()


def _message(domain: str, payload: dict) -> bytes:
    if type(domain) is not str or not domain.strip():
        raise ValueError("Expected a signature domain")
    if type(payload) is not dict or any(
        type(k) is not str or type(v) not in (int, str) for k, v in payload.items()
    ):
        raise ValueError("Expected a flat string/integer envelope")
    return json.dumps(
        ["nomos-v2", domain, payload], sort_keys=True, ensure_ascii=False,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def sign(key: Ed25519PrivateKey, domain: str, payload: dict) -> str:
    return key.sign(_message(domain, payload)).hex()


def verify(public_key: Ed25519PublicKey, domain: str, payload: dict, signature: str) -> bool:
    """Check a canonical lowercase hex signature in the caller's expected domain."""
    if not isinstance(public_key, Ed25519PublicKey) or type(signature) is not str or len(signature) != 128:
        return False
    try:
        raw = bytes.fromhex(signature)
        if raw.hex() != signature:
            return False
        public_key.verify(raw, _message(domain, payload))
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True
