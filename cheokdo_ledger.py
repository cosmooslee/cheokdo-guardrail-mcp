"""Append-only local decision log and offline verifier. Keep FILE and FILE.head together."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


GENESIS = "0" * 64
_DIGEST = re.compile("[0-9a-f]{64}")
_LABEL = re.compile("[a-zA-Z0-9_.-]{1,128}")
_FIELDS = {"seq", "ts_utc", "prev_hash", "policy_version", "action_sha256",
           "decision", "reason_code", "risk_score", "latency_us", "entry_hash"}
_MAX_LINE = 4096
_THREAD_LOCK = threading.Lock()


class LedgerError(ValueError):
    """The current log or the proposed record is invalid."""

    def __init__(self, message, broken_seq=None):
        super().__init__(message)
        self.broken_seq = broken_seq


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _entry_hash(fields):
    return hashlib.sha256(_canonical(fields)).hexdigest()


def _validate(row):
    if type(row) is not dict or row.keys() != _FIELDS:
        raise LedgerError("unexpected entry fields")
    if type(row["seq"]) is not int or row["seq"] < 1:
        raise LedgerError("invalid sequence")
    for key in ("prev_hash", "entry_hash", "action_sha256"):
        if type(row[key]) is not str or not _DIGEST.fullmatch(row[key]):
            raise LedgerError(f"invalid {key}")
    for key in ("reason_code", "policy_version"):
        if type(row[key]) is not str or not _LABEL.fullmatch(row[key]):
            raise LedgerError(f"invalid {key}")
    if row["decision"] not in ("allow", "deny"):
        raise LedgerError("invalid decision")
    for key in ("risk_score", "latency_us"):
        number = row[key]
        if type(number) not in (int, float) or number < 0 or not math.isfinite(number):
            raise LedgerError(f"invalid {key}")
    ts = row["ts_utc"]
    if type(ts) is not str or not ts.endswith("Z"):
        raise LedgerError("invalid UTC timestamp")
    parsed = datetime.fromisoformat(ts[:-1])
    if parsed.tzinfo is not None or parsed.isoformat(timespec="microseconds") + "Z" != ts:
        raise LedgerError("invalid UTC timestamp")


def _parse(line):
    if len(line) > _MAX_LINE or not line.endswith(b"\n"):
        raise LedgerError("oversized or incomplete entry")
    row = json.loads(line)
    _validate(row)
    # Byte equality also rejects duplicate keys and alternate encodings.
    if _canonical(row) + b"\n" != line:
        raise LedgerError("noncanonical entry")
    digest = row.pop("entry_hash")
    if digest != _entry_hash(row):
        raise LedgerError("entry hash mismatch")
    return row["seq"], row["prev_hash"], digest


def _open(path, mode):
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

    def opener(name, requested):
        if not hasattr(os, "O_NOFOLLOW") and os.path.islink(name):
            raise LedgerError("unexpected symlink")
        fd = os.open(name, requested | flags, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(fd)
            raise LedgerError("expected a regular file with a single link")
        return fd

    return open(path, mode, opener=opener)


@contextmanager
def _locked(path, mode):
    # The data file has a stable inode. The checkpoint is replaced on each write.
    with _THREAD_LOCK, _open(path, mode) as stream:
        stream.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX if mode == "a+b" else fcntl.LOCK_SH)
        yield stream  # Closing the descriptor releases the lock, including on error.


def _checkpoint(seq, digest, size):
    return _canonical({"seq": seq, "entry_hash": digest, "size": size}) + b"\n"


def _check_head(head, seq, digest, size):
    try:
        with _open(head, "rb") as file:
            data = file.read(_MAX_LINE)
    except FileNotFoundError:
        raise LedgerError("missing checkpoint") from None
    if data == _checkpoint(seq, digest, size):
        return
    # A self-consistent prefix can still be shorter than the last committed log.
    expected = json.loads(data)
    if type(expected) is not dict or type(expected.get("seq")) is not int or expected["seq"] < 1:
        raise LedgerError("invalid checkpoint")
    if expected["seq"] > seq:
        raise LedgerError("ledger truncated before checkpoint", seq + 1)
    if expected["seq"] < seq:
        raise LedgerError("entries beyond checkpoint", expected["seq"] + 1)
    raise LedgerError("checkpoint hash or size mismatch", seq)


def _save_head(head, data):
    fd, tmp = tempfile.mkstemp(dir=head.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, head)
        if os.name == "posix":
            directory = os.open(head.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _tail(stream, head):
    # Bounded work per append. Full verification of earlier rows is offline.
    size = stream.seek(0, os.SEEK_END)
    if not size and not os.path.lexists(head):
        return 0, GENESIS
    stream.seek(max(0, size - _MAX_LINE - 1))
    last = stream.read(_MAX_LINE + 1)
    start = last.rfind(b"\n", 0, len(last) - 1) + 1
    seq, _, digest = _parse(last[start:])
    _check_head(head, seq, digest, size)
    return seq, digest


class AuditLedger:
    """Serialize cooperating local writers. The parent directory must already exist."""

    def __init__(self, path):
        self.path = Path(path)
        self.head = self.path.with_name(self.path.name + ".head")

    def append(self, *, policy_version, action_sha256, decision, reason_code,
               risk_score, latency_us):
        """Durably append one decision and return the complete JSON-compatible row."""
        with _locked(self.path, "a+b") as stream:
            seq, previous = _tail(stream, self.head)
            row = dict(seq=seq + 1,
                       ts_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                       prev_hash=previous, policy_version=policy_version,
                       action_sha256=action_sha256, decision=decision,
                       reason_code=reason_code, risk_score=risk_score, latency_us=latency_us)
            row["entry_hash"] = _entry_hash(row)
            _validate(row)
            line = _canonical(row) + b"\n"
            if len(line) > _MAX_LINE:
                raise LedgerError("oversized entry")
            stream.seek(0, os.SEEK_END)
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
            _save_head(self.head, _checkpoint(row["seq"], row["entry_hash"], stream.tell()))
            return row


def verify_ledger(path, *, checkpoint=None):
    """Verify the chain, its local head and optionally a trusted snapshot head."""
    count, previous = 0, GENESIS
    try:
        ledger = AuditLedger(path)
        with _locked(ledger.path, "rb") as stream:
            while line := stream.readline(_MAX_LINE + 1):
                seq, link, digest = _parse(line)
                if seq != count + 1:
                    raise LedgerError("sequence mismatch")
                if link != previous:
                    raise LedgerError("previous hash mismatch")
                count, previous = seq, digest
            if not count:
                raise LedgerError("empty ledger")
            size = stream.tell()
            _check_head(ledger.head, count, previous, size)
            if checkpoint is not None:
                # A matching older log and local head can pass the first check.
                # An independently retained head binds the exact snapshot.
                try:
                    _check_head(checkpoint, count, previous, size)
                except LedgerError as exc:
                    raise LedgerError(f"trusted snapshot: {exc}", exc.broken_seq) from exc
    except LedgerError as exc:
        broken = exc.broken_seq or count + 1
        return dict(ok=False, count=broken - 1, broken_seq=broken, error=str(exc))
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        return dict(ok=False, count=count, broken_seq=count + 1, error=type(exc).__name__)
    return dict(ok=True, count=count, broken_seq=None, error=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("file")
    verify.add_argument("--checkpoint", type=Path, metavar="FILE",
                        help="also require an exact match to a separately retained .head file")
    args = parser.parse_args()
    result = verify_ledger(args.file, checkpoint=args.checkpoint)
    print(_canonical(result).decode("utf-8"))
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
