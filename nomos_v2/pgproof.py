"""Signed provider receipts for a bounded set of exact dispatch envelopes."""
from __future__ import annotations

import json

from .keys import public_id, sign, verify
from .ledger import FIELDS, RECEIPT

DOMAIN = "nomos.pg.dispatch.receipts.v1"
PREFIX = "batch1:"


def _well_formed(member, lid):
    return (len(member) == len(FIELDS) and member[1] == lid
            and all(type(x) is str for x in member[:5])
            and all(type(x) is int for x in member[5:]))


def exact_envelope(stored, grant):
    """JSON booleans and floating-point numbers are never integer amounts."""
    return (type(stored) is dict and stored == grant
            and _well_formed(_member(stored), grant["ledger_id"]))


def _member(grant):
    return tuple(grant[field] for field in FIELDS)


def _proof(ledger_id, members):
    return dict(ledger_id=ledger_id, result="COMMITTED", members=members)


def _encode(grants):
    return json.dumps([_member(g) for g in grants], separators=(",", ":"))


def authenticated_body(provider, ledger_id, grants, signature):
    """Reconstruct the entire signed set from a successful claim, in order."""
    if not signature.startswith(PREFIX):
        return None
    members = _encode(grants)
    if verify(provider, DOMAIN, _proof(ledger_id, members), signature[len(PREFIX):]):
        return members
    return None


def issue(key, ledger_id, grants):
    """The provider stores the signed set and its tickets in one transaction."""
    members = _encode(grants)
    signature = PREFIX + sign(key, DOMAIN, _proof(ledger_id, members))
    return members, signature


def verify_receipt(db, provider, grant, result, signature, cache=None):
    """A group signature alone is insufficient. Check all fields of this member.

    A caller may reuse an initially empty cache inside one transaction for
    one provider key. The original single-order format remains valid.
    """
    if type(signature) is not str:
        return False
    if not signature.startswith(PREFIX):
        return verify(provider, RECEIPT, dict(grant, result=result), signature)
    if result != "COMMITTED" or len(signature) != len(PREFIX) + 128:
        return False
    lid = grant["ledger_id"]
    member = _member(grant)
    if not _well_formed(member, lid):
        return False
    key = (lid, signature, public_id(provider))
    if cache is None:
        cache = {}
    if key not in cache:
        row = db.execute("""SELECT members FROM nomos_pg.receipt_sets
                        WHERE ledger_id=%s AND signature=%s FOR SHARE""", (lid, signature)).fetchone()
        if not row or not verify(provider, DOMAIN, _proof(lid, row["members"]),
                                 signature[len(PREFIX):]):
            return False
        try:
            members = json.loads(row["members"])
            if type(members) is not list or not 1 <= len(members) <= 128:
                return False
            if (any(type(v) is not list or not _well_formed(v, lid) for v in members)
                    or len({v[0] for v in members}) != len(members)
                    or len({v[2] for v in members}) != len(members)):
                return False
            cache[key] = frozenset(map(tuple, members))
        except (ValueError, TypeError, RecursionError):
            return False
    return member in cache[key]
