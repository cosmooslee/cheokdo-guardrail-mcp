"""Single-order adapter for a trusted dispatch service and a separate provider.

The operator pins a provider public key and HTTPS endpoint to a sealed scope.
The provider authenticates both the claim and the command. One durable key
(scope.fid) must arbitrate dispatch and permanent refusal in the same
transaction as the business effect. A lookup must never execute an order.
An absent, unsigned or ambiguous result leaves the budget held. A provider
without this contract cannot be made safe by the HTTP client alone.
"""
from __future__ import annotations

from dataclasses import dataclass
from http.client import HTTPSConnection
import json
import math
import ssl
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .keys import sign, verify
from .ledger import Denied
from .native import FID, TICKET, FrameEngine

COMMAND = "nomos.provider.command.v1"
MAX_REPLY = 1024


class Pending(RuntimeError):
    """Audit by the original order or look up this fid. Never re-dispatch."""

    def __init__(self, fid):
        self.fid = fid
        super().__init__(f"unconfirmed dispatch {fid}, check original order")


class HttpsProvider:
    """Operator-configured JSON POST. No redirects, proxies or automatic retries."""

    def __init__(self, url, *, timeout=5, cafile=None):
        target = urlsplit(url)
        if (target.scheme != "https" or not target.hostname or target.username is not None
                or target.query or target.fragment or target.port == 0
                or type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
            raise ValueError("expected an HTTPS endpoint and positive timeout")
        self.host, self.port = target.hostname, target.port
        self.path = target.path or "/"
        self.timeout = timeout
        self.context = ssl.create_default_context(cafile=cafile)

    def __call__(self, key: str, body: bytes) -> bytes:
        conn = HTTPSConnection(self.host, self.port, context=self.context, timeout=self.timeout)
        try:
            conn.request("POST", self.path, body=body, headers={
                "Content-Type": "application/json", "Idempotency-Key": key})
            with conn.getresponse() as response:
                if response.status != 200 or response.headers.get_content_type() != "application/json":
                    raise ValueError("provider did not return a receipt")
                raw = response.read(MAX_REPLY + 1)
                if len(raw) > MAX_REPLY or response.length:
                    raise ValueError("invalid response size")
                return raw
        finally:
            conn.close()


@dataclass(frozen=True)
class _Verifier:
    """Expose only the public half of the provider role to FrameEngine."""

    key: Ed25519PublicKey

    def public_key(self):
        return self.key


def _unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate receipt field")
    return fields


class ExternalDispatch:
    """Use fresh FrameEngine.install books dedicated to this external provider.

    transport(key, body) receives the "scope.fid" key and a flat JSON object.
    Verify auth in COMMAND over all other fields. Check the pinned scope and
    issuer signature sig over {scope, fid, issued, plan, inline} in CLAIM.
    Bind ledger_id, order_id, principal, amount and carrier to this key forever.
    The action is dispatch, lookup or refuse. Return JSON bytes with exactly
    result and proof. The TICKET proof signs the five claim fields plus sig
    and result. Only a fresh, confirmed local claim may request dispatch.
    """

    def __init__(self, shards, issuer, provider_public, transport, *, allow_non_ha_test=False):
        if (not isinstance(issuer, Ed25519PrivateKey)
                or not isinstance(provider_public, Ed25519PublicKey) or not callable(transport)):
            raise Denied("expected issuer, separate provider public key and transport")
        books = list(shards)
        if allow_non_ha_test is not True and any(s.require_sync is not True for s in books):
            raise Denied("external dispatch requires synchronous replication")
        self._frames = FrameEngine(books, issuer, _Verifier(provider_public))
        self._transport = transport
        self.scope = self._frames.scope

    def close(self):
        self._frames.close()

    def audit(self):
        return self._frames.audit()

    def dispatch(self, ledger, principal, order_id):
        """Authorize one business effect. Return the original operation ID and state."""
        engine = self._frames
        _, plan, _ = engine._plan([(ledger, principal, order_id)])
        frame = engine._sign(plan, False)
        try:
            with engine.db.pool.connection() as db:
                ack = engine._write(db, "claim", frame, None)
        except Denied:
            raise
        except Exception as exc:
            raise Pending(frame["fid"]) from exc
        if ack != "CLAIMED":
            raise Pending(frame["fid"])
        return self._resolve(frame["fid"], "dispatch", expected=frame)

    def recover(self, fid):
        """Use a stored ticket or a signed lookup. Never repeat the original effect."""
        return self._resolve(fid, "lookup")

    def refuse_if_absent(self, fid):
        """Request an irreversible provider fence. A prior dispatch may have won."""
        return self._resolve(fid, "refuse")

    def _resolve(self, fid, action, *, expected=None):
        if type(fid) is not str or not FID.fullmatch(fid):
            raise Denied("invalid frame ID")
        engine = self._frames
        try:
            # No connection or balance lock is held across the remote call.
            frame, result, proof = engine._read(fid)
            if expected is not None and expected != frame:
                raise Denied("claim changed before dispatch")
            members = engine._expand(frame["plan"])
            if frame["inline"] or len(members) != 1:
                raise Denied("expected a single staged order")
            (lid, _, order_id), (_, _, terms) = next(iter(members.items()))
            if not result:
                command = dict(frame, action=action, ledger_id=lid, **terms)
                command["auth"] = sign(engine._issuer, COMMAND, command)
                body = json.dumps(command, separators=(",", ":")).encode("utf8")
                raw = self._transport(frame["scope"] + "." + fid, body)
                if type(raw) is not bytes or len(raw) > MAX_REPLY:
                    raise Denied("invalid provider response")
                reply = json.loads(raw.decode("utf8"), object_pairs_hook=_unique)
                if type(reply) is not dict or reply.keys() != {"result", "proof"}:
                    raise Denied("missing terminal evidence")
                result, proof = reply["result"], reply["proof"]
                if (result not in ("COMMITTED", "REJECTED") or not verify(
                        engine._verifier, TICKET, dict(frame, result=result), proof)):
                    raise Denied("invalid terminal evidence")
                with engine.db.pool.connection() as db:
                    inserted = engine._write(db, "record", frame, result, proof)
                if inserted is not True and engine._read(fid) != (frame, result, proof):
                    raise Denied("conflicting provider evidence")
            if engine.reconcile(fid) != result:
                raise Denied("settlement disagrees with proof")
            return dict(operation_id=fid+"00", order_id=order_id, state=result)
        except Exception as exc:
            # Even a local denial after claim cannot prove remote non-execution.
            raise Pending(fid) from exc
