#!/bin/bash
# Apple Silicon CI only. Use the active Python 3.12 with requirements-pg.txt.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 || "$(id -u)" == 0 ]]; then
    echo "Run this check as a non-root user on an Apple Silicon macOS runner." >&2
    exit 1
fi

# No inherited database, service definition or credential may select the target.
for name in ${!PG@} ${!NOMOS_@}; do unset "$name"; done
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET CARGO_ENCODED_RUSTFLAGS
export HOMEBREW_NO_INSTALL_CLEANUP=1
for formula in postgresql@16 libsodium; do
    if ! brew list --versions "$formula" >/dev/null 2>&1; then
        brew install "$formula"
    fi
done
pgbin="$(brew --prefix postgresql@16)/bin"
pqlib="$("$pgbin/pg_config" --libdir)"
sodiumlib="$(brew --prefix libsodium)/lib"
[[ "$("$pgbin/postgres" --version)" == "postgres (PostgreSQL) 16."* ]]
[[ -f "$pqlib/libpq.dylib" && -f "$sodiumlib/libsodium.dylib" ]]
export RUSTFLAGS="-Lnative=$pqlib -Lnative=$sodiumlib"
cargo build --manifest-path native/Cargo.toml --release --locked --offline
otool -L native/target/release/libnomos_native.dylib

# Start a separate cluster with no Unix listener. Never start a Homebrew service.
umask 077
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/nomos-pg.XXXXXXXX")"
cleanup() {
    if [[ -f "$work/db/postmaster.pid" ]]; then
        "$pgbin/pg_ctl" -D "$work/db" -w -t 30 -m fast stop ||
            "$pgbin/pg_ctl" -D "$work/db" -w -t 15 -m immediate stop || return 1
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

role="nomos_$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$work/password"
export PGPASSFILE="$work/pgpass"
printf '127.0.0.1:%s:postgres:%s:%s\n' "$port" "$role" "$(cat "$work/password")" >"$PGPASSFILE"
"$pgbin/initdb" -D "$work/db" --no-locale -E UTF8 --username="$role" \
    --auth=scram-sha-256 --pwfile="$work/password" >/dev/null
rm "$work/password"
"$pgbin/pg_ctl" -D "$work/db" -l "$work/server.log" -w -t 45 start \
    -o "-h 127.0.0.1 -p $port -c unix_socket_directories='' -c fsync=on -c synchronous_commit=on -c full_page_writes=on"
export NOMOS_TEST_DSN="host=127.0.0.1 port=$port dbname=postgres user=$role connect_timeout=5"
python3 -W error - "$work/db" <<'PY'
import os
from pathlib import Path
import sys
import psycopg

with psycopg.connect(os.environ["NOMOS_TEST_DSN"]) as db:
    actual = db.execute("SHOW data_directory").fetchone()[0]
    if db.info.server_version // 10000 != 16 or not Path(actual).samefile(sys.argv[1]):
        raise SystemExit("Refusing to run tests against an unexpected PostgreSQL instance")
PY

cargo test --manifest-path native/Cargo.toml --locked --offline
python3 -W error - <<'PY'
import unittest
from nomos_v2.direct import _direct

if not _direct().nomos_dispatch_timed:
    raise SystemExit("Native dispatch is missing")
suite = unittest.defaultTestLoader.loadTestsFromNames([
    "pgtests.test_direct", "pgtests.test_provider", "pgtests.test_native_frames",
    "pgtests.test_shared", "pgtests.test_shared_broker", "pgtests.test_shared_pending",
])
result = unittest.TextTestRunner(verbosity=2).run(suite)
if not result.wasSuccessful() or result.skipped or not result.testsRun:
    raise SystemExit(1)
PY
