# Nomos local MCP on a Mac

The per-user installer activates the repository's standard `mcp_server.py`
over stdio. It exposes only `cheokdo_verify_action`. Use `CHEOKDO_STATE_PATH` or
`CHEOKDO_STATE_DB` to share payment reservations across clients and
updates. Without either setting the budget resets on process exit. Smoke tests use a separate temporary database. The installer
never executes payments or dispatches, starts a listener, or installs
a GitHub Actions runner on the Mac. The optional Rust library is tested
separately on an Apple Silicon GitHub runner.

## First install

Use a standard Mac account logged into the desktop with Python 3.11 or newer and network access
to the public GitHub API and raw.githubusercontent.com. Quit the target
MCP app first. Run the following from a trusted checkout of this repository.

```sh
python3 -I -B deploy/mac/local_mcp.py install --client all
python3 -I -B "$HOME/Library/Application Support/Nomos Local MCP/local_mcp.py" status --client all
```

The `all` option registers Claude Desktop, Cursor and Codex for the same Mac
account. Codex uses `$CODEX_HOME/config.toml` or defaults to `~/.codex/config.toml`.
Use the same account and Codex home as the desktop apps when using a remote
web terminal. Do not paste credentials or raw application configuration into chat.
For just one client use `--client claude`, `--client cursor` or `--client codex`.
The `both` option selects Claude Desktop and Cursor only.
Reopen the chosen apps and verify that the local server named `nomos` offers the verifier.
A verification call with a test payment of 101 USD and a limit of 100
must return a denial. This tool never sends the payment.

The installer preserves other JSON settings, appends to existing Codex TOML
without reformatting and makes private backups.
Conflicting entries, links and malformed JSON stop installation. Backups
can contain sensitive settings. Do not copy them into this repository.
No administrator access is needed.

## Upgrading an existing installer

The installed updater and the checker are separate files. Older updaters
probe synthetic payments with a stripped environment. With no database configured, the probe runs in a temporary
memory session. New updaters explicitly use a disposable database. Before switching,
quit clients, suspend the login job, back up the updater, compare it with
`deploy/mac/local_mcp.py` from the reviewed checkout and replace the updater
only after reviewing the differences. Keep the existing private permissions.
Reload the job, run `update` and then `status` as below. Confirm the active
commit. Installation refuses to overwrite a different updater automatically.

Set only one state variable in the trusted launcher if durable
reservations are required. Use the same private database for every client. Leave `CHEOKDO_LEDGER_PATH` unset
in this single-file installation. When rolling back to an older checker,
pause financial use until all writers agree on the same budget and order
history. See [state and recovery](../../docs/SECURITY_LIMITS.md).

## Updates and rollback

A login LaunchAgent checks every ten minutes while the user is logged in.
Only the upstream main commit with a matching successful macOS push run
is eligible. The updater reads the one stdio file from that exact GitHub
commit over HTTPS. Before switching, it launches the candidate in isolated
Python mode and verifies the handshake, tool list, allow and deny results
and that main has not moved. This executes code from the trusted repository
with the local user's permissions. Isolated Python mode is not a sandbox.
Review changes to main and protect repository write access accordingly.

The active file is selected atomically, and its SHA-256 digest is checked
at process start. Existing MCP sessions stay on their current version until
the next client reconnect. A failed update keeps the working version.
Updates to the installer itself and changes to the exposed tool list require
a separate review. No settings or local data are uploaded to GitHub.

```sh
app="$HOME/Library/Application Support/Nomos Local MCP/local_mcp.py"
python3 -I "$app" status
python3 -I "$app" update
python3 -I "$app" rollback
python3 -I "$app" resume
```

Rollback requires one previous version and pauses automatic updates.
Resume reenables them. To stop checks, unload the user agent with
`launchctl bootout "gui/$(id -u)/com.cosmooslee.nomos.local-mcp"` and
move its plist out of `~/Library/LaunchAgents`. Remove only the managed
`nomos` entry from the chosen client's MCP configuration.

## Optional P2-H library

The macOS workflow builds the dylib with Homebrew PostgreSQL 16 and
libsodium. It runs the Rust and Python integration tests with a temporary
SCRAM-authenticated loopback database. No active PostgreSQL instance or
business credentials are used. Real deployments of the ledger require
their own authenticated principal, sealed books, keys and synchronous
PostgreSQL installation. The normal MCP setup cannot authorize a dispatch.
