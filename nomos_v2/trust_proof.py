"""Verify a complete synthetic bounded-spend rehearsal without PostgreSQL or a network."""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import re

from .keys import verify
from .mandate import Mandate, Order, check, digest, public

# Cross-check against the original P2-H signatures without importing a DB driver.
CLAIM = "nomos.frame.claim.v1"
TICKET = "nomos.frame.receipt.v1"
EVENT = "cheokdo.rehearsal.event.v1"
SEAL = "cheokdo.rehearsal.final.v1"
FORMAT = "cheokdo.bounded-spend.fixture.v1"
STAGES = ("open", "hold", "replay", "outage", "recover", "review", "refuse",
          "approve", "race", "deny", "commit", "audit")
MAX_FILE = 1_048_576


def _unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs))
    return obj


def _reject(_):
    raise ValueError("invalid number")


def load(path):
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_FILE + 1)
    check(len(raw) <= MAX_FILE)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_reject)


def verify_evidence(proof, pin):
    """Require a separately trusted mandate fingerprint, never trust an embedded key alone."""
    check(proof.keys() == {"format", "mandate", "delegation", "catalog", "reviews",
                           "frames", "events", "seal"} and proof["format"] == FORMAT)
    m = Mandate(**proof["mandate"])
    check(m.pin == pin)
    orders = [Order(**row) for row in proof["catalog"]]
    m.validate(public(m.authority), proof["delegation"], orders)
    issuer, provider = public(m.issuer), public(m.provider)
    signed = {k: v for k, v in proof.items() if k != "seal"}
    check(verify(issuer, SEAL, {"digest": digest(signed)}, proof["seal"]))

    by_id = {o.order_id: o for o in orders}
    reviews = proof["reviews"]
    check(reviews.keys() == {"refused", "race"})
    answers = {name: m.verify_review(by_id[name], record) for name, record in reviews.items()}
    check(answers == {"race": "approve", "refused": "refuse"})
    check(by_id["over"].amount <= m.automatic_limit)
    charges, fids = {}, set()
    for record in proof["frames"]:
        check(record.keys() == {"scope", "fid", "issued", "plan", "inline", "sig", "result", "proof"})
        claim = {k: record[k] for k in ("scope", "fid", "issued", "plan", "inline")}
        check(claim["scope"] == m.scope and type(claim["issued"]) is int and claim["issued"] > 0
              and type(claim["inline"]) is int and claim["inline"] == 0
              and re.fullmatch("[0-9a-f]{30}", claim["fid"]) and claim["fid"] not in fids)
        fids.add(claim["fid"])
        check(verify(issuer, CLAIM, claim, record["sig"]))
        ticket = dict(claim, sig=record["sig"], result=record["result"])
        check(ticket["result"] == "COMMITTED" and verify(provider, TICKET, ticket, record["proof"]))
        [[lid, amount, [pos]]] = json.loads(claim["plan"])
        check(lid == m.ledger_id and type(amount) is int and type(pos) is int
              and 0 <= pos < len(orders)
              and json.dumps([[lid, amount, [pos]]], separators=(",", ":")) == claim["plan"])
        order = orders[pos]
        check(order.amount == amount and order.order_id not in charges)
        if amount > m.automatic_limit:
            check(answers.get(order.order_id) == "approve")
        charges[order.order_id] = amount
    check(set(charges) == {"lost", "race", "last"} and sum(charges.values()) == m.budget)
    check(by_id["over"].amount > charges["last"])

    # A receipt attests to the provider outcome. The separate step signatures
    # attribute observations (including denied calls) to the rehearsal issuer.
    previous, total = pin, 0
    check(len(proof["events"]) == len(STAGES))
    initial, race = charges["lost"], charges["race"]
    actors = ("system", "codex", "claude", "cursor", "werk", "werk", m.approver,
              m.approver, "system", "claude", "cursor", "system")
    for index, signed_step in enumerate(proof["events"]):
        check(signed_step.keys() == {"step", "signature"})
        step = signed_step["step"]
        check(step.keys() == {"seq", "previous", "event", "review_digest"}
              and type(step["seq"]) is int and step["seq"] == index and step["previous"] == previous
              and verify(issuer, EVENT, {"digest": digest(step)}, signed_step["signature"]))
        previous = digest(signed_step)
        row = step["event"]
        kind = STAGES[index]
        check(row.keys() == {"kind", "actor", "budget", "committed", "available", "held",
                             "elapsed_ms", "calls", "denied", "effects"})
        check(row["kind"] == kind and row["actor"] == actors[index])
        review = {"refuse": "refused", "approve": "race"}.get(kind)
        check(step["review_digest"] == (digest(reviews[review]) if review else ""))
        check(all(type(row[k]) is int and row[k] >= 0 for k in
                  ("budget", "committed", "available", "held", "effects", "calls", "denied")))
        check(type(row["elapsed_ms"]) in (int, float) and math.isfinite(row["elapsed_ms"])
              and row["elapsed_ms"] >= 0)
        check(row["budget"] == m.budget == row["committed"] + row["available"] + row["held"])
        check(row["held"] == (initial if 1 <= index <= 3 else 0))
        total = (0 if index < 4 else initial if index < 8 else
                 initial + race if index < 10 else m.budget)
        check(row["committed"] == total and
              row["effects"] == (0 if not index else 1 if index < 8 else 2 if index < 10 else 3))
        check(row["calls"] == (100 if kind == "race" else 0 if kind in ("open", "approve", "audit") else 1)
              and row["denied"] == int(kind in ("review", "refuse", "deny")))
    return dict(verified=True, synthetic=True, committed_krw=total, receipts=len(charges),
                approved=1, refused=1, checkpoints=len(STAGES), proof_sha256=digest(proof))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("proof", type=Path)
    parser.add_argument("--pin", required=True, help="Independent SHA-256 fingerprint of the mandate")
    args = parser.parse_args()
    try:
        report = verify_evidence(load(args.proof), args.pin)
    except Exception:
        parser.exit(1, "Evidence rejected. Check the file and the independently obtained pin.\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
