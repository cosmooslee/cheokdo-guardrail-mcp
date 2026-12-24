"""Offline verification of the pending report against P2-H signed fixtures."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2 import shared_pending
from nomos_v2.keys import sign
from nomos_v2.ledger import Denied
from nomos_v2.native import CLAIM, TICKET
from nomos_v2.shared_pending import settings, summarize


LEDGER = "a" * 32
SCOPE = "b" * 64
MAX_AGE = 2**31 - 1


class PendingSummary(unittest.TestCase):
    def setUp(self):
        self.issuer = Ed25519PrivateKey.generate()
        self.provider = Ed25519PrivateKey.generate()

    def row(self, pos=0, *, price=100, age=60, outcome=None, plan=None, scope=SCOPE,
            inline=False, issued=1_700_000_000, fid=None):
        if plan is None:
            plan = json.dumps([[LEDGER, price, [pos]]], separators=(",", ":"))
        # The wire signature uses an integer for inline. PG returns a boolean.
        frame = dict(scope=scope, fid=fid or f"{pos+1:030x}", issued=issued,
                     plan=plan, inline=int(inline))
        frame["sig"] = sign(self.issuer, CLAIM, frame)
        proof = (None if outcome is None else
                 sign(self.provider, TICKET, dict(frame, result=outcome)))
        return dict(frame, inline=inline, outcome=outcome, proof=proof,
                    age_seconds=age, used=True, price=price)

    def summary(self, rows, held, minimum=60):
        return summarize(rows, ledger_id=LEDGER, scope=SCOPE, issuer=self.issuer.public_key(),
                         provider=self.provider.public_key(), held=held, min_age_seconds=minimum)

    def test_empty_and_unrepresented_hold(self):
        self.assertEqual(self.summary([], 0), dict(
            pending_count=0, held_krw=0, oldest_seconds=None, with_evidence_count=0,
            long_pending_count=0, long_held_krw=0, long_oldest_seconds=None, min_age_seconds=60))
        self.assertRaises(Denied, self.summary, [], 1)

    def test_inclusive_age_uses_database_clock_and_keeps_both_unsettled_outcomes_held(self):
        rows = [self.row(0, price=7, age=59, issued=1),
                self.row(127, price=30, age=60, outcome="REJECTED"),
                self.row(128, price=200, age=61, outcome="COMMITTED")]
        # An exact aggregate schema also prevents raw IDs, keys and proofs leaking.
        self.assertEqual(self.summary(rows, 237), dict(
            pending_count=3, held_krw=237, oldest_seconds=61, with_evidence_count=2,
            long_pending_count=2, long_held_krw=230, long_oldest_seconds=61, min_age_seconds=60))
        self.assertEqual(self.summary(rows, 237, MAX_AGE), dict(
            pending_count=3, held_krw=237, oldest_seconds=61, with_evidence_count=2,
            long_pending_count=0, long_held_krw=0, long_oldest_seconds=None, min_age_seconds=MAX_AGE))
        self.assertEqual(self.summary([self.row(age=0)], 100, 0)["long_pending_count"], 1)

    def test_threshold_is_a_bounded_integer_even_on_an_empty_ledger(self):
        for minimum in (-1, MAX_AGE + 1, True, False, 1.0, "60", None):
            with self.subTest(minimum=minimum):
                self.assertRaises(Denied, self.summary, [], 0, minimum)

    def test_invalid_row_cannot_hide_below_age_threshold(self):
        row = self.row(age=1, outcome="COMMITTED")
        for change in [dict(sig="0"*128), dict(proof="0"*128), dict(proof=None),
                       dict(outcome="REJECTED"), dict(outcome=None), dict(used=False),
                       dict(price=100.0), dict(fid=None), dict(scope=None),
                       dict(issued=True), dict(plan=None),
                       dict(issued=row["issued"]+1), dict(age_seconds=-1),
                       dict(age_seconds=True), dict(age_seconds=1.5)]:
            with self.subTest(fields=list(change)):
                self.assertRaises(Denied, self.summary, [dict(row, **change)], 100)
        self.assertRaises(Denied, self.summary, [dict(row, price=101)], 101)
        self.assertRaises(Denied, self.summary, [dict(self.row(price=1), price=True)], 1)
        self.assertRaises(Denied, self.summary, [row], 99)
        self.assertRaises(Denied, self.summary, [row], 101)
        self.assertRaises(Denied, self.summary, [self.row(price=1)], True)
        self.assertRaises(Denied, self.summary, [self.row(price=0)], 0)
        self.assertRaises(Denied, self.summary, [self.row(price=10**15+1)], 10**15+1)

    def test_signed_but_out_of_scope_or_invalid_evidence(self):
        for row in [self.row(scope="c"*64), self.row(inline=True),
                    self.row(outcome="UNKNOWN"), self.row(fid="bad")]:
            self.assertRaises(Denied, self.summary, [row], 100)

    def test_malformed_plans_are_signed_independently_of_their_shape(self):
        for plan in ["{", "[]", "null", '["bad"]', f'[["{LEDGER}",100,[true]]]',
                     f'[["{LEDGER}",100,[-1]]]', f'[["{LEDGER}",100,[1,2]]]',
                     f'[["{LEDGER}",100,[]]]', f'[["{LEDGER}",100.0,[0]]]',
                     f'[["{LEDGER}",100,[0]],["{LEDGER}",100,[1]]]',
                     f'[["{LEDGER}",100,[1000000]]]', json.dumps([[LEDGER, 100, [0]]]),
                     json.dumps([["f"*32, 100, [0]]], separators=(",", ":"))]:
            with self.subTest(plan=plan):
                self.assertRaises(Denied, self.summary, [self.row(plan=plan)], 100)

    def test_different_signed_claims_cannot_count_the_same_ordinal_twice(self):
        first = self.row(128)
        other = self.row(128, fid="e"*30)
        self.assertRaises(Denied, self.summary, [first, other], 200)


class ReporterSettings(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())).resolve() / "report.json"
        self.dsn = "host=writer.invalid dbname=book user=cheokdo_reporter sslmode=verify-full"

    def write(self, **changes):
        config = dict(ledger_id=LEDGER, scope=SCOPE, dsn=self.dsn)
        config.update(changes)
        self.path.write_text(json.dumps(config), encoding="utf8")
        self.path.chmod(0o600)
        return config

    def test_only_read_only_role_over_verified_tcp_or_unix_socket(self):
        for dsn in [self.dsn, "host=/private/var/run/db dbname=book user=cheokdo_reporter"]:
            expected = self.write(dsn=dsn)
            self.assertEqual(settings(self.path), expected)
        for change in [dict(dsn=self.dsn.replace("reporter", "worker")),
                       dict(dsn=self.dsn.replace("verify-full", "require")),
                       dict(dsn=self.dsn.replace("verify-full", "verify-ca")),
                       dict(dsn=self.dsn + " hostaddr=127.0.0.1"),
                       dict(dsn=self.dsn + " password=placeholder"),
                       dict(dsn=self.dsn + " options=-csearch_path=tmp"),
                       dict(issuer_key="/not/a/reporter/field"), dict(ledger_id="bad"),
                       dict(scope="c"*63)]:
            with self.subTest(change=change):
                self.write(**change)
                self.assertRaises(Denied, settings, self.path)

    def test_private_file_and_directory_required(self):
        self.write()
        self.path.chmod(0o640)
        self.assertRaises(Denied, settings, self.path)
        self.path.chmod(0o600)
        self.path.parent.chmod(0o750)
        self.assertRaises(Denied, settings, self.path)

    def test_cli_redacts_database_error_and_never_prints_a_partial_snapshot(self):
        self.write()
        out, err = io.StringIO(), io.StringIO()
        args = ["shared_pending", "--config", str(self.path)]
        with (patch.object(sys, "argv", args), redirect_stdout(out), redirect_stderr(err),
              patch.object(shared_pending, "report", side_effect=RuntimeError(self.dsn)) as report,
              self.assertRaises(SystemExit) as failure):
            shared_pending.main()
        report.assert_called_once()
        self.assertEqual(failure.exception.code, 1)
        self.assertFalse(out.getvalue())
        for detail in ("writer.invalid", str(self.path), SCOPE, LEDGER):
            self.assertNotIn(detail, err.getvalue())

    def test_cli_distinguishes_degraded_replication_from_an_unavailable_snapshot(self):
        config = self.write()
        out = io.StringIO()
        args = ["shared_pending", "--config", str(self.path), "--min-age-seconds", "0"]
        degraded = dict(state="DEGRADED", pending_count=0, held_krw=0)
        with (patch.object(sys, "argv", args), redirect_stdout(out),
              patch.object(shared_pending, "report", return_value=degraded) as report,
              self.assertRaises(SystemExit) as status):
            shared_pending.main()
        report.assert_called_once_with(config, 0)
        self.assertEqual(status.exception.code, 2)
        self.assertEqual(json.loads(out.getvalue()), degraded)
