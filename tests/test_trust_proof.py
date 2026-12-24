"""Independent offline proof fixtures using fresh, separate test signers."""
from copy import deepcopy
from dataclasses import asdict
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nomos_v2.keys import public_id, sign
from nomos_v2.ledger import Denied
from nomos_v2.mandate import DELEGATION, Mandate, Order, decide, digest
from nomos_v2.trust_proof import CLAIM, EVENT, FORMAT, SEAL, TICKET, load, verify_evidence


# kind, client, action calls, denials, provider effects, committed KRW, held KRW
STEPS = [
    ("open", "system", 0, 0, 0, 0, 0),
    ("hold", "codex", 1, 0, 1, 0, 30000),
    ("replay", "claude", 1, 0, 1, 0, 30000),
    ("outage", "cursor", 1, 0, 1, 0, 30000),
    ("recover", "werk", 1, 0, 1, 30000, 0),
    ("review", "werk", 1, 1, 1, 30000, 0),
    ("refuse", "operator", 1, 1, 1, 30000, 0),
    ("approve", "operator", 0, 0, 1, 30000, 0),
    ("race", "system", 100, 0, 2, 90000, 0),
    ("deny", "claude", 1, 1, 2, 90000, 0),
    ("commit", "cursor", 1, 0, 3, 120000, 0),
    ("audit", "system", 0, 0, 3, 120000, 0),
]


class TrustProofTests(unittest.TestCase):
    def setUp(self):
        authority, self.issuer, self.provider, reviewer = (
            Ed25519PrivateKey.generate() for _ in range(4))
        amounts = {"last": 30000, "lost": 30000, "offline": 10000, "over": 50000,
                   "race": 60000, "refused": 55000}
        orders = {job: Order(job, "desk", "fixture", value) for job, value in amounts.items()}
        catalog = [asdict(order) for order in orders.values()]
        self.m = Mandate(*(public_id(k.public_key()) for k in (authority, self.issuer, self.provider, reviewer)),
                         approver="operator", scope="a"*64, ledger_id="b"*32, principal="desk",
                         catalog=digest(catalog), budget=120000, automatic_limit=50000)
        reviews = {job: decide(reviewer, self.m.request(orders[job]), answer)
                   for job, answer in [("race", "approve"), ("refused", "refuse")]}
        frames = [self.frame(pos, catalog[pos]["amount"]) for pos in (1, 4, 0)]
        events = []
        for kind, actor, calls, denied, effects, committed, held in STEPS:
            event = dict(kind=kind, actor=actor, budget=120000, committed=committed, held=held,
                         available=120000-committed-held, effects=effects, calls=calls,
                         denied=denied, elapsed_ms=1.5)
            job = {"refuse": "refused", "approve": "race"}.get(kind)
            events.append(dict(step=dict(event=event, review_digest=digest(reviews[job]) if job else "")))
        self.proof = dict(format=FORMAT, catalog=catalog, mandate=asdict(self.m), reviews=reviews,
                          delegation=sign(authority, DELEGATION, asdict(self.m)), frames=frames, events=events)
        self.rechain(self.proof)
        self.seal(self.proof)

    def frame(self, pos, amount, *, fid=None, signer=None):
        plan = json.dumps([[self.m.ledger_id, amount, [pos]]], separators=(",", ":"))
        fields = dict(scope=self.m.scope, fid=fid or f"{pos+1:030x}", plan=plan, issued=1000, inline=0)
        ticket = dict(fields, sig=sign(self.issuer, CLAIM, fields), result="COMMITTED")
        return dict(ticket, proof=sign(signer or self.provider, TICKET, ticket))

    def rechain(self, proof):
        previous = self.m.pin
        for index, record in enumerate(proof["events"]):
            step = record["step"]
            step.update(seq=index, previous=previous)
            record["signature"] = sign(self.issuer, EVENT, {"digest": digest(step)})
            previous = digest(record)

    def seal(self, proof):
        body = {k: v for k, v in proof.items() if k != "seal"}
        proof["seal"] = sign(self.issuer, SEAL, {"digest": digest(body)})

    def reject_resealed(self, proof):
        self.seal(proof)
        self.assertRaises(Denied, verify_evidence, proof, self.m.pin)

    def test_complete_proof_and_independent_pin(self):
        proof = json.loads(json.dumps(self.proof))
        result = verify_evidence(proof, self.m.pin)
        self.assertTrue(result["verified"] and result["synthetic"])
        self.assertEqual((result["receipts"], result["checkpoints"], result["committed_krw"]),
                         (3, 12, 120000))
        self.assertEqual(result["proof_sha256"], digest(proof))
        self.assertRaises(Denied, verify_evidence, proof, "0"*64)
        proof["seal"] = "0"*128
        self.assertRaises(Denied, verify_evidence, proof, self.m.pin)

    def test_removed_reordered_and_edited_steps(self):
        for mode in ("removed", "reordered", "changed", "detached"):
            with self.subTest(mode=mode):
                proof = deepcopy(self.proof)
                steps = proof["events"]
                if mode == "removed":
                    steps.pop(2)
                elif mode == "reordered":
                    steps[1], steps[2] = steps[2], steps[1]
                    self.rechain(proof)
                elif mode == "changed":
                    steps[8]["step"]["event"]["elapsed_ms"] = 3
                else:
                    step = steps[4]["step"]
                    step["previous"] = self.m.pin
                    steps[4]["signature"] = sign(self.issuer, EVENT, {"digest": digest(step)})
                self.reject_resealed(proof)

    def test_signed_events_still_have_to_conserve_budget_and_match_effects(self):
        for idx, change in [(3, dict(held=0, available=120000)), (4, dict(committed=0)),
                            (7, dict(effects=2)), (8, dict(calls=99)), (9, dict(denied=0)),
                            (10, dict(available=False)), (11, dict(elapsed_ms=-1))]:
            with self.subTest(step=idx):
                proof = deepcopy(self.proof)
                proof["events"][idx]["step"]["event"].update(change)
                self.rechain(proof)
                self.reject_resealed(proof)

    def test_actor_labels_must_match_each_stage_including_the_operator(self):
        for index, actor in ((1, "werk"), (6, "claude"), (7, "codex"), (8, "operator")):
            with self.subTest(index=index, actor=actor):
                proof = deepcopy(self.proof)
                proof["events"][index]["step"]["event"]["actor"] = actor
                self.rechain(proof)
                self.reject_resealed(proof)

    def test_reviewer_cannot_be_replaced_by_issuer_or_omitted(self):
        for name, idx in (("race", 7), ("refused", 6)):
            proof = deepcopy(self.proof)
            original = proof["reviews"].pop(name)
            self.reject_resealed(proof)
            fake = decide(self.issuer, original["request"], original["decision"])
            proof["reviews"][name] = fake
            proof["events"][idx]["step"]["review_digest"] = digest(fake)
            self.rechain(proof)
            self.reject_resealed(proof)

    def test_wrong_price_duplicate_position_duplicate_frame_and_wrong_provider(self):
        original = self.proof["frames"][0]
        for frame in (self.frame(4, 60000.0), self.frame(4, 59999),
                      self.frame(1, 30000, fid="d"*30), self.frame(4, 60000, fid=original["fid"]),
                      self.frame(4, 60000, signer=self.issuer), self.frame(5, 55000)):
            proof = deepcopy(self.proof)
            proof["frames"][1] = frame
            self.reject_resealed(proof)

    def test_duplicate_claim_and_missing_receipt_are_not_silently_deduplicated(self):
        for extra in (self.proof["frames"][0], self.frame(1, 30000, fid="e"*30)):
            proof = deepcopy(self.proof)
            proof["frames"].append(extra)
            self.reject_resealed(proof)
        proof = deepcopy(self.proof)
        del proof["frames"][0]["proof"]
        self.reject_resealed(proof)

    def test_loader_refuses_duplicate_keys_and_non_finite_numbers(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.json"
            path.write_text('{"frames":[],"frames":[]}', encoding="utf8")
            self.assertRaises(Denied, load, path)
            path.write_text('{"elapsed_ms":NaN}', encoding="utf8")
            self.assertRaises(ValueError, load, path)
