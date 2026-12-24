"""Synthetic bounded-spend trial. Writes a portable replay and a signed evidence file."""
import argparse
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
from time import perf_counter_ns, time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from benchmarks.pg_trust_rehearsal import BUDGET, Client, run_rehearsal
from benchmarks.pg_soak import require
from nomos_v2.ledger import Denied
from nomos_v2.keys import public_id, sign
from nomos_v2.mandate import BoundedSpend, DELEGATION, Mandate, catalog, decide, digest
from nomos_v2.trust_proof import EVENT, FORMAT, SEAL, load, verify_evidence


class Trial:
    """One ephemeral authority, a distinct test reviewer and a simulated provider."""

    def __init__(self, update, interactive=False):
        self.update = update
        self.interactive = interactive
        self.events = []
        self.reviews = {}
        self.reviewer = Ed25519PrivateKey.generate()

    def begin(self, service, book, authority, issuer, provider):
        # This lab has one policy row. Prevent even a signed top-up from
        # changing the ceiling during the trial. Never install on a real book.
        with book.transaction() as db:
            db.execute("ALTER TABLE nomos_pg.policy ADD CONSTRAINT lab_fixed_budget "
                       "CHECK (budget=120000)")
        self.root = authority.public_key()
        self.issuer = issuer
        self.orders = [asdict(row) for row in catalog(service)]
        self.mandate = Mandate(public_id(self.root), public_id(issuer.public_key()),
                               public_id(provider), public_id(self.reviewer.public_key()),
                               "Alex.Park", service.scope, book.ledger_id, "desk",
                               digest(self.orders), BUDGET, 50_000)
        self.signature = sign(authority, DELEGATION, asdict(self.mandate))
        self.guarded = BoundedSpend(service, self.mandate, self.signature, self.root)
        self.previous = self.mandate.pin

    def record(self, event):
        key = {"approve": "race", "refuse": "refused"}.get(event["kind"])
        step = dict(seq=len(self.events), previous=self.previous, event=dict(event),
                    review_digest=digest(self.reviews[key]) if key else "")
        record = dict(step=step, signature=sign(self.issuer, EVENT, {"digest": digest(step)}))
        self.previous = digest(record)
        self.events.append(record)
        self.update([entry["step"]["event"] for entry in self.events], self.mandate.pin)

    def _decision(self, job, expected):
        request = self.guarded.request(job)
        if self.interactive:
            print("Synthetic review request", json.dumps(request, sort_keys=True), flush=True)
            answer = input("As the test reviewer type approve or refuse (anything else stops): ")
            require(answer == expected, "decision differs from this rehearsal, stopping before dispatch")
        else:
            answer = expected
        record = decide(self.reviewer, request, answer)
        self.guarded.register(job, record)
        self.reviews[job] = record

    def review(self, service, book, issuer, provider, fleet, race, refused, over):
        self.guarded = BoundedSpend(service, self.mandate, self.signature, self.root)
        client = Client("werk", self.guarded, service.scope)

        def checkpoint(kind, actor, started, blocked):
            self.record(dict(kind=kind, actor=actor, calls=int(blocked), denied=int(blocked),
                             effects=len(fleet.effects()), **book.balances(),
                             elapsed_ms=round((perf_counter_ns()-started)/1e6, 3)))

        start = perf_counter_ns()
        require(client.call("execute_order", race) is None, "unapproved order admitted")
        checkpoint("review", "werk", start, True)
        start = perf_counter_ns()
        self._decision(refused, "refuse")
        require(client.call("execute_order", refused) is None, "refused order admitted")
        checkpoint("refuse", self.mandate.approver, start, True)
        start = perf_counter_ns()
        self._decision(race, "approve")
        checkpoint("approve", self.mandate.approver, start, False)

    def finish(self, book):
        with book.transaction() as db:
            self.frames = db.execute("""
                SELECT c.scope,c.fid,c.issued,c.plan,c.inline::int,c.sig,t.outcome AS result,t.proof
                  FROM nomos_pg.frame_claims c JOIN nomos_pg.frame_tickets t USING(fid)
                  JOIN nomos_pg.frame_settled s USING(fid)
                 WHERE c.scope=%s ORDER BY c.claimed_at,c.fid
            """, (self.mandate.scope,)).fetchall()

    def proof(self):
        body = dict(format=FORMAT, mandate=asdict(self.mandate), delegation=self.signature,
                    catalog=self.orders, frames=self.frames, reviews=self.reviews, events=self.events)
        return dict(body, seal=sign(self.issuer, SEAL, {"digest": digest(body)}))


def dashboard(folder, rows, pin, report=None):
    template = Path(__file__).with_name("trust_lab.html").read_text(encoding="utf8")
    view = json.dumps(dict(rows=rows, pin=pin, report=report, updated=int(time()*1000)),
                      ensure_ascii=True, allow_nan=False).replace("<", "\\u003c")
    tmp = folder / ".pending.html"
    tmp.write_text(template.replace("/*__REHEARSAL__*/null", view), encoding="utf8")
    os.replace(tmp, folder / "index.html")


def export(folder, interactive=False):
    folder.mkdir(mode=0o700)
    trial = Trial(lambda rows, pin: dashboard(folder, rows, pin), interactive)
    run_rehearsal(trial.record, exercise=trial)
    proof, pin = trial.proof(), trial.mandate.pin
    verify_evidence(proof, pin)
    target = folder / "proof.json"
    target.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf8")
    report = verify_evidence(load(target), pin)
    # Exercise the independent verifier on a changed provider receipt as well.
    changed = load(target)
    changed["frames"][0]["result"] = "REJECTED"
    try:
        verify_evidence(changed, pin)
    except Denied:
        pass
    else:
        raise AssertionError("modified proof accepted")
    report["modified_copy_rejected"] = True
    report["file_sha256"] = sha256(target.read_bytes()).hexdigest()
    dashboard(folder, [entry["step"]["event"] for entry in trial.events], pin, report)
    return dict(pin=pin, **report)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True, help="New output directory")
    parser.add_argument("--interactive", action="store_true", help="Prompt for the scripted review steps")
    args = parser.parse_args()
    os.umask(0o077)
    print("Synthetic data only. Local dashboard:", (args.out/"index.html").absolute(), flush=True)
    print(json.dumps(export(args.out, args.interactive), sort_keys=True))


if __name__ == "__main__":
    main()
