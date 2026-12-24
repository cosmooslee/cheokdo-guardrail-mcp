"""Optional bounded-spend gate for one sealed SharedLedger.

Only the trusted launcher supplies a signed mandate and the expected public
key. No approval action is exposed to the desktop principal. This opt-in
adapter is deliberately not installed by the production service launcher.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from hashlib import sha256
import json
from threading import Lock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .keys import public_id, sign, verify
from .ledger import Denied, MAX_AMOUNT, _valid_id

DELEGATION = "cheokdo.delegation.v1"
REVIEW = "cheokdo.review.v1"


def check(condition):
    if not condition:
        raise Denied("invalid or missing spending authority")


def digest(obj):
    return sha256(json.dumps(obj, ensure_ascii=True, sort_keys=True, allow_nan=False,
                             separators=(",", ":")).encode()).hexdigest()


def public(value):
    check(type(value) is str and len(value) == 64)
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))
    except ValueError as exc:
        raise Denied("invalid public key") from exc
    check(public_id(key) == value)
    return key


@dataclass(frozen=True)
class Order:
    order_id: str
    principal: str
    carrier: str
    amount: int


@dataclass(frozen=True)
class Mandate:
    authority: str
    issuer: str
    provider: str
    reviewer: str
    approver: str
    scope: str
    ledger_id: str
    principal: str
    catalog: str
    budget: int
    automatic_limit: int
    currency: str = "KRW"

    @property
    def pin(self):
        return digest(asdict(self))

    def validate(self, trusted_authority, signature, orders):
        body = asdict(self)
        check(self.authority == public_id(trusted_authority)
              and verify(trusted_authority, DELEGATION, body, signature))
        keys = (self.authority, self.issuer, self.provider, self.reviewer)
        check(len(set(keys)) == 4)
        for value in keys:
            public(value)
        check(type(self.budget) is type(self.automatic_limit) is int
              and 0 <= self.automatic_limit <= self.budget <= MAX_AMOUNT
              and self.budget > 0 and self.currency == "KRW"
              and all(_valid_id(x) for x in (self.principal, self.approver, self.ledger_id))
              and type(self.scope) is str and len(self.scope) == 64 and all(c in "0123456789abcdef" for c in self.scope))
        check(orders and self.catalog == digest([asdict(o) for o in orders]))
        previous = ""
        for o in orders:
            check(_valid_id(o.order_id) and o.order_id > previous and _valid_id(o.carrier)
                  and o.principal == self.principal and type(o.amount) is int
                  and 0 < o.amount <= MAX_AMOUNT)
            previous = o.order_id

    def request(self, order):
        check(order.amount > self.automatic_limit and order.principal == self.principal)
        return dict(mandate=self.pin, approver=self.approver, currency=self.currency, **asdict(order))

    def verify_review(self, order, record):
        check(type(record) is dict and record.keys() == {"request", "decision", "signature"}
              and record["request"] == self.request(order)
              and record["decision"] in ("approve", "refuse"))
        body = dict(record["request"], decision=record["decision"])
        check(verify(public(self.reviewer), REVIEW, body, record["signature"]))
        return record["decision"]


def decide(key, request, decision):
    """An operator signs exactly the displayed terms. Never export the private key."""
    check(decision in ("approve", "refuse"))
    body = dict(request, decision=decision)
    return dict(request=dict(request), decision=decision, signature=sign(key, REVIEW, body))


def catalog(service):
    frames = service._provider._frames
    return tuple(Order(**row) for row in frames._rows[service._ledger])


class BoundedSpend:
    """One fixed allocation and immutable operator decisions for this broker.

    A new process starts locked for high-value orders. The launcher must
    restore issued decisions from a trusted source. One order ID remains
    consumed by the PostgreSQL book across processes and replay.
    """

    def __init__(self, service, mandate, signature, trusted_authority):
        orders = catalog(service)
        mandate.validate(trusted_authority, signature, orders)
        engine = service._provider._frames
        check(mandate.ledger_id == service._ledger and mandate.scope == service.scope
              and mandate.issuer == public_id(engine._public)
              and mandate.provider == public_id(engine._verifier)
              and mandate.principal == service._principal
              and service.call("budget")["budget"] == mandate.budget)
        self._service, self._mandate = service, mandate
        self._orders = {o.order_id: o for o in orders}
        self._decisions = {}
        self._lock = Lock()
        self.scope = mandate.scope

    def request(self, order_id):
        check(_valid_id(order_id) and order_id in self._orders)
        return self._mandate.request(self._orders[order_id])

    def register(self, order_id, record):
        """Operator channel only. Refusals and approvals cannot replace each other."""
        check(_valid_id(order_id) and order_id in self._orders)
        decision = self._mandate.verify_review(self._orders[order_id], record)
        with self._lock:
            check(self._decisions.setdefault(order_id, decision) == decision)

    def call(self, action, order_id=None):
        if action == "execute":
            check(_valid_id(order_id) and order_id in self._orders)
            order = self._orders[order_id]
            if order.amount > self._mandate.automatic_limit:
                with self._lock:
                    check(self._decisions.get(order_id) == "approve")
            # P2-H still authorizes and settles atomically against the sealed
            # allocation. An approval never adjusts the underlying budget.
        else:
            check(action in ("status", "budget", "reconcile"))
        return self._service.call(action, order_id)
