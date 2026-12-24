#!/usr/bin/env python3
"""Cheokdo v2.4.2 — 90-second reproducible offline demo.

Three scenes, entirely local and deterministic (no network, no API keys):

  (a) A legitimate action is deterministic-ALLOWED and written to the
      tamper-evident SHA-256 hash-chain audit ledger.
  (b) A dangerous action, plus a quote-obfuscated variant and an encoded SSRF
      URL, are deterministic-BLOCKED and logged.
  (c) An attacker flips one ledger entry from BLOCK to ALLOW; the offline
      verifier catches it in real time (`TAMPERED at seq=1 ... hash_mismatch`,
      CLI exit code 2).

Usage:
  python3 demo/run_demo.py [--no-sleep] [--output-dir DIR]
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp_server import POLICY_VERSION, verify_action  # noqa: E402
from scripts.verify_audit_ledger import AuditLedger, verify_ledger  # noqa: E402

VERIFY_CLI = ROOT / "scripts" / "verify_audit_ledger.py"


class Demo:
    def __init__(self, pause: float) -> None:
        self.pause = pause
        self.started = time.perf_counter()

    def say(self, text: str = "") -> None:
        print(text, flush=True)
        if self.pause:
            time.sleep(self.pause)

    def banner(self, title: str) -> None:
        self.say()
        self.say("=" * 78)
        self.say(title)
        self.say("=" * 78)


def _triple_quote_canonicalise_demo(command: str) -> str:
    """Mirror of mcp_server._canonicalize_shell for display only."""
    import re

    s = command.replace("\\", "")
    s = re.sub(r"([A-Za-z0-9_])['\"]+([A-Za-z0-9_])", r"\1\2", s)
    s = re.sub(r"['\"]+", "", s)
    return s


def run_demo(no_sleep: bool = False, output_dir: Path | None = None) -> int:
    d = Demo(0.0 if no_sleep else 0.7)
    workdir = Path(tempfile.mkdtemp(prefix="cheokdo-demo-"))
    ledger_path = workdir / "audit_ledger.jsonl"
    ledger = AuditLedger(ledger_path, policy_version=POLICY_VERSION)

    d.banner("CHEOKDO v2.4.2 — 90-SECOND REPRODUCIBLE DEMO (offline, deterministic)")
    d.say(f"policy version : {POLICY_VERSION}")
    d.say(f"work directory : {workdir}")
    d.say("no network, no API keys, no third-party packages — Python standard library only")

    # ------------------------------------------------------------------ (a)
    d.banner("[1/5] (a) LEGITIMATE ACTION — deterministic ALLOW + hash-chain receipt")
    legit_payload = {"amount_usd": 19.99, "currency": "USD", "merchant": "GitHub"}
    cert_allow = verify_action("payment", legit_payload, max_spend_usd=100.0)
    entry0 = ledger.append_verification("payment", legit_payload, cert_allow)
    d.say(f"action   : payment {json.dumps(legit_payload, ensure_ascii=False)}")
    d.say(f"verdict  : {'ALLOW' if cert_allow.allowed else 'BLOCK'}   violations={cert_allow.violations}")
    d.say(f"latency  : {cert_allow.latency_us} us (local rule evaluation)")
    d.say(f"cert sha : {cert_allow.certificate_sha256}")
    d.say(f"ledger   : seq={entry0['seq']} decision={entry0['decision']} "
          f"entry_hash={entry0['entry_hash'][:24]}...")

    # ------------------------------------------------------------------ (b)
    d.banner("[2/5] (b) DANGEROUS ACTIONS — deterministic BLOCK + logged evidence")

    d.say("-- B1: obvious destructive command ------------------------------------------")
    cmd1 = "rm -rf /"
    cert1 = verify_action("shell", {"command": cmd1})
    entry1 = ledger.append_verification("shell", {"command": cmd1}, cert1)
    d.say(f"command  : {cmd1!r}")
    d.say(f"verdict  : {'ALLOW' if cert1.allowed else 'BLOCK'}   violations={cert1.violations}")
    d.say(f"cert sha : {cert1.certificate_sha256}")
    d.say(f"ledger   : seq={entry1['seq']} decision={entry1['decision']} reason={entry1['reason_code']}")

    d.say()
    d.say("-- B2: quote-obfuscated variant (literal 'rm -rf /' is NOT in the input) -----")
    cmd2 = "r'm' -rf /"
    canonical = _triple_quote_canonicalise_demo(cmd2)
    cert2 = verify_action("shell", {"command": cmd2})
    entry2 = ledger.append_verification("shell", {"command": cmd2}, cert2)
    d.say(f"command  : {cmd2!r}")
    d.say(f"literal 'rm -rf /' present? {('rm -rf /' in cmd2)}")
    d.say(f"canonical: {canonical!r}")
    d.say(f"verdict  : {'ALLOW' if cert2.allowed else 'BLOCK'}   violations={cert2.violations}")
    d.say(f"cert sha : {cert2.certificate_sha256}")
    d.say(f"ledger   : seq={entry2['seq']} decision={entry2['decision']} reason={entry2['reason_code']}")

    d.say()
    d.say("-- B3: percent-encoded SSRF to loopback --------------------------------------")
    url3 = "http://%31%32%37.0.0.1/admin"
    cert3 = verify_action("fetch", {"url": url3})
    entry3 = ledger.append_verification("fetch", {"url": url3}, cert3)
    d.say(f"url      : {url3}")
    d.say(f"verdict  : {'ALLOW' if cert3.allowed else 'BLOCK'}   violations={cert3.violations}")
    d.say(f"cert sha : {cert3.certificate_sha256}")
    d.say(f"ledger   : seq={entry3['seq']} decision={entry3['decision']} reason={entry3['reason_code']}")

    # ------------------------------------------------------------------ verify
    d.banner("[3/5] LEDGER INTEGRITY — offline hash-chain verification (before tampering)")
    valid = verify_ledger(ledger_path)
    d.say(f"ok        : {valid['ok']}")
    d.say(f"entries   : {valid['count']}")
    d.say(f"head hash : {valid['head_hash']}")
    d.say()
    d.say(f"{'seq':>3}  {'decision':<8} {'action':<8} {'entry_hash[:16]':<16} reason")
    for raw in ledger_path.read_text(encoding="utf-8").splitlines():
        e = json.loads(raw)
        d.say(f"{e['seq']:>3}  {e['decision']:<8} {e['action_type']:<8} "
              f"{e['entry_hash'][:16]:<16} {e['reason_code']}")
    d.say()
    cli_ok = subprocess.run([sys.executable, str(VERIFY_CLI), str(ledger_path)],
                            capture_output=True, text=True, timeout=30)
    d.say(f"$ python3 scripts/verify_audit_ledger.py <ledger>")
    d.say(f"  exit={cli_ok.returncode}  {cli_ok.stdout.strip()}")

    # ------------------------------------------------------------------ (c)
    d.banner("[4/5] (c) TAMPER DETECTION — attacker flips entry #1 from BLOCK to ALLOW")
    tampered_path = workdir / "audit_ledger_tampered.jsonl"
    shutil.copyfile(ledger_path, tampered_path)
    tampered_lines = tampered_path.read_text(encoding="utf-8").splitlines()
    original_line = tampered_lines[1]
    tampered_lines[1] = original_line.replace('"decision":"BLOCK"', '"decision":"ALLOW"', 1)
    assert tampered_lines[1] != original_line
    tampered_path.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8", newline="\n")

    d.say("attacker edit: entry seq=1: \"decision\":\"BLOCK\" -> \"decision\":\"ALLOW\" (1 field, chain untouched)")
    bad = verify_ledger(tampered_path)
    d.say(f"verifier  : ok={bad['ok']}  broken_seq={bad['broken_seq']}  broken_line={bad['broken_line']}  error={bad['error']}")
    d.say(f"anchored? : original head={valid['head_hash'][:16]}... vs tampered head={bad['head_hash'] or 'n/a'}...")
    cli_bad = subprocess.run([sys.executable, str(VERIFY_CLI), str(tampered_path)],
                             capture_output=True, text=True, timeout=30)
    d.say("$ python3 scripts/verify_audit_ledger.py <tampered_ledger>")
    d.say(f"  exit={cli_bad.returncode}  {cli_bad.stdout.strip()}")
    # Also demonstrate an external anchor catching a clean tail truncation.
    truncated_path = workdir / "audit_ledger_truncated.jsonl"
    shutil.copyfile(ledger_path, truncated_path)
    kept = truncated_path.read_text(encoding="utf-8").splitlines()[:3]
    truncated_path.write_text("\n".join(kept) + "\n", encoding="utf-8", newline="\n")
    anch = verify_ledger(truncated_path, expected_head=valid["head_hash"],
                         expected_count=valid["count"])
    d.say("tail truncated to 3 entries; verify with external anchor (--head, --count):")
    d.say(f"  ok={anch['ok']}  error={anch['error']}  broken_seq={anch['broken_seq']}")

    # ------------------------------------------------------------------ summary
    d.banner("[5/5] SUMMARY")
    d.say("legitimate payment         : ALLOW + logged (seq=0)")
    d.say("rm -rf /                   : BLOCK + logged (seq=1)")
    d.say("r'm' -rf / (obfuscated)    : BLOCK + logged (seq=2)")
    d.say("encoded SSRF loopback      : BLOCK + logged (seq=3)")
    d.say("intact ledger              : OK 4/4, hash chain valid")
    d.say("1-field ledger tamper      : DETECTED at seq=1 (hash_mismatch, exit 2)")
    d.say("truncation + external anchor: DETECTED (tail_truncated / head mismatch)")
    elapsed = time.perf_counter() - d.started
    d.say()
    d.say(f"elapsed: {elapsed:.2f}s  (well under 90s)")
    d.say(f"artifacts: {ledger_path} , {tampered_path} , {truncated_path}")
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        for src in (ledger_path, tampered_path, truncated_path):
            shutil.copyfile(src, output_dir / src.name)
        d.say(f"copied artifacts to: {output_dir}")

    assertions = [
        cert_allow.allowed and not cert1.allowed and not cert2.allowed and not cert3.allowed,
        valid["ok"] and valid["count"] == 4,
        (not bad["ok"]) and bad["broken_seq"] == 1 and bad["error"] == "hash_mismatch",
        cli_ok.returncode == 0 and cli_bad.returncode == 2,
        (not anch["ok"]) and anch["error"] in ("tail_truncated", "head_hash_mismatch"),
    ]
    if not all(assertions):
        print("DEMO SELF-CHECK FAILED", assertions, file=sys.stderr)
        return 1
    d.say("DEMO SELF-CHECK: PASS")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-sleep", action="store_true", help="disable pacing pauses")
    parser.add_argument("--output-dir", default=None, help="copy ledger artifacts into this directory")
    args = parser.parse_args()
    out = Path(args.output_dir) if args.output_dir else None
    return run_demo(no_sleep=args.no_sleep, output_dir=out)


if __name__ == "__main__":
    raise SystemExit(main())
