"""Linux operator process serving one mapped agent UID over a Unix socket.

Use a dedicated service account. Place the socket under an operator-owned
directory with trusted ancestors, mode 2710 and a dedicated client group.
The socket inherits that group and is mode 0660. Keep the database and keys
in a separate private directory. One connection at a time, 60s idle timeout.
"""

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import sys

from .gateway import Gateway
from .keys import load_private
from .ledger import IDENT, Ledger

_UCRED = struct.Struct("iII")  # Linux pid_t, uid_t, gid_t


def serve_peer(conn, uid, principal, ledger, key):
    credentials = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
    _, peer_uid, _ = _UCRED.unpack(credentials)
    if peer_uid != uid:
        return
    conn.settimeout(60)
    # A new gateway resets the handshake for each accepted stream.
    with conn.makefile("rb") as source, conn.makefile("w", encoding="utf-8") as output:
        Gateway(ledger, principal, key).serve(source, output)


@contextmanager
def listener(path):
    parent = path.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o027):
        raise PermissionError("unsafe socket directory")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        # Single-threaded service. Never unlink or take over an existing file.
        old_mask = os.umask(0o117)
        try:
            server.bind(str(path))
        finally:
            os.umask(old_mask)
        bound = path.lstat()
        try:
            path.chmod(0o660)
            server.listen(8)
            yield server
        finally:
            try:
                if os.path.samestat(bound, path.lstat()):
                    path.unlink()
            except FileNotFoundError:
                pass


def _stop(*_):
    raise SystemExit(0)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--uid", required=True, type=int)
    parser.add_argument("--principal", required=True)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--db", required=True)
    parser.add_argument("--signing-key", required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or not hasattr(socket, "SO_PEERCRED"):
        parser.error("Linux SO_PEERCRED is required")
    if not (0 < args.uid < 2**32 - 1) or args.uid in (os.getuid(), os.geteuid()):
        parser.error("a separate unprivileged client UID is required")
    if not IDENT.fullmatch(args.principal):
        parser.error("invalid principal")
    signal.signal(signal.SIGTERM, _stop)
    try:
        key = load_private(args.signing_key)
        ledger = Ledger(args.db)
        with listener(args.socket) as server:
            while True:
                conn, _ = server.accept()
                with conn:
                    try:
                        serve_peer(conn, args.uid, args.principal, ledger, key)
                    except OSError:
                        # A timeout or disconnected peer ends this session only.
                        continue
    except (OSError, ValueError):
        parser.error("cannot start broker or access its private files")


if __name__ == "__main__":
    main()
