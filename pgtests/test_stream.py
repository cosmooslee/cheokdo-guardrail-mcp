"""MCP frame parity and pipeline behavior with the actual PostgreSQL implementation."""
import io
import json
import os
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nomos_v2.gateway import MAX_FRAME, RESERVE, STATUS
from nomos_v2.pggateway import PgGateway
from nomos_v2.postgres import PgLedger


def request(num, method, **params):
    return json.dumps(dict(jsonrpc="2.0", id=num, method=method, params=params)).encode()+b"\n"


def call(num, name, job, **extra):
    return request(num,"tools/call",name=name,arguments=dict(order_id=job, **extra))


def session():
    return (request(0,"initialize",protocolVersion="2024-11-05",capabilities={},
                    clientInfo=dict(name="tester",version="1")) +
            b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')


def content(reply):
    return json.loads(reply["result"]["content"][0]["text"])


@unittest.skipUnless(os.getenv("NOMOS_TEST_DSN"), "requires disposable PostgreSQL")
class PipelineTests(unittest.TestCase):
    def setUp(self):
        dsn = os.environ["NOMOS_TEST_DSN"]
        PgLedger.install(dsn)
        key = Ed25519PrivateKey.generate()
        self.ledger = PgLedger.create(dsn,key.public_key(),Ed25519PrivateKey.generate().public_key(),
                                     budget=100,ttl=300,orders={
                                         str(i): dict(amount=1, principal="agent",carrier="test")
                                         for i in range(101)})
        self.addCleanup(self.ledger.close)
        self.gateway = PgGateway(self.ledger,"agent",key)

    def send(self, data):
        out = io.StringIO()
        self.gateway.serve(io.BytesIO(data), out)
        return [json.loads(line) for line in out.getvalue().splitlines()]

    def test_pipeline_order_and_status_barrier(self):
        frames = session()+b"".join(call(i+1, RESERVE,str(i)) for i in range(101))
        frames += call(102, RESERVE,"3")+call(103, STATUS,"3")
        with patch.object(self.ledger, "reserve_many", wraps=self.ledger.reserve_many) as bulk:
            replies = self.send(frames)
        self.assertEqual(bulk.call_count, 1)
        self.assertEqual([r["id"] for r in replies],list(range(104)))
        self.assertTrue(replies[101]["result"]["isError"])
        self.assertEqual(content(replies[4]),content(replies[102]))
        self.assertEqual(content(replies[4]),content(replies[103]))
        self.assertEqual(self.ledger.balances()["held"],100)

    def test_boundaries_drain_invalid_frames_without_accepting_any_suffix(self):
        frames = session()+call(1,RESERVE,"0",amount=0)+b"x"*MAX_FRAME*3
        frames += call(2,RESERVE,"2")+b"[]\n"+call(3,RESERVE,"3")+call(4,RESERVE,"4")[:-1]
        replies = self.send(frames)
        self.assertEqual([r.get("error",{}).get("code") for r in replies],
                         [None,-32602,-32700,-32600,None,-32700])
        self.assertEqual(content(replies[4])["order_id"],"3")
        self.assertEqual(self.ledger.balances()["held"],1)


if __name__ == "__main__":
    unittest.main()
