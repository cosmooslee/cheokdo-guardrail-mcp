"""Tests for the Meko knowledge-base playbook upload and metrics (offline, mock MCP).

Run from the repository root::

    python3 -W error -m unittest discover -s contextcon_demo -p 'test_*.py' -v
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from contextcon_demo.meko_adapter import (  # noqa: E402
    DEFAULT_USER_AGENT,
    MekoConfig,
    MekoMCPClient,
    MekoToolError,
    MockMekoServer,
)
from contextcon_demo import meko_kb_playbook as kb  # noqa: E402


def _mock_client(server: MockMekoServer) -> MekoMCPClient:
    return MekoMCPClient("http://mock-meko.local/mcp", "mko_tkn_test_key",
                         user_agent=DEFAULT_USER_AGENT, timeout=5.0, transport=server.handle)


class _FakePost:
    """Stands in for the presigned S3 POST; records the call and registers chunks."""

    def __init__(self, server: MockMekoServer, status: int = 204):
        self.server = server
        self.status = status
        self.calls = []

    def __call__(self, url, fields, filename, content):
        field_list = list(fields.items()) if isinstance(fields, dict) else list(fields)
        self.calls.append({"url": url, "fields": field_list, "filename": filename,
                           "size": len(content)})
        key = dict(field_list).get("key")
        if key and self.status < 400 and isinstance(content, (bytes, bytearray)):
            self.server.register_kb_chunks(key, bytes(content).decode("utf-8"))
            if key in self.server.kb_documents:
                self.server.kb_documents[key]["document_id"] = "doc-1"
        return self.status


class TestDocumentDescriptorAndMultipart(unittest.TestCase):
    def test_descriptor_hashes_full_bytes_and_heads_first_3072(self):
        content = b"a" * 4000
        desc = kb.document_descriptor(content, "x.md")
        self.assertEqual(desc["size"], 4000)
        self.assertEqual(desc["content_hash"], hashlib.sha256(content).hexdigest())
        head = base64.b64decode(desc["content_head_base64"])
        self.assertEqual(len(head), kb.HEAD_SAMPLE_BYTES)
        self.assertEqual(head, content[:kb.HEAD_SAMPLE_BYTES])

    def test_descriptor_short_file_head_is_whole_file(self):
        content = b"short"
        desc = kb.document_descriptor(content, "s.md")
        self.assertEqual(base64.b64decode(desc["content_head_base64"]), content)

    def test_empty_content_rejected(self):
        with self.assertRaises(ValueError):
            kb.document_descriptor(b"", "e.md")

    def test_multipart_fields_in_order_then_file_last(self):
        fields = [("key", "kb/k1"), ("policy", "p"), ("x-amz-signature", "sig")]
        content = b"# title\nbody\n"
        body, ctype = kb.build_multipart(fields, "playbook.md", content, boundary="BOUND")
        self.assertIn("multipart/form-data; boundary=BOUND", ctype)
        text = body.decode("utf-8", "replace")
        positions = [text.index('name="key"'), text.index('name="policy"'),
                     text.index('name="x-amz-signature"'), text.index('name="file"')]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('filename="playbook.md"', text)
        self.assertTrue(body.endswith(b"\r\n--BOUND--\r\n"))
        # the file bytes are byte-exact and follow the file part header
        file_header_end = body.index(b'Content-Type: text/markdown\r\n\r\n') + len(
            b'Content-Type: text/markdown\r\n\r\n')
        self.assertEqual(body[file_header_end:file_header_end + len(content)], content)

    def test_estimate_tokens(self):
        self.assertEqual(kb.estimate_tokens("abcd"), 1)
        self.assertEqual(kb.estimate_tokens("abcde"), 2)
        self.assertEqual(kb.estimate_tokens("한글"), 2)  # 6 UTF-8 bytes -> ceil(6/4)

    def test_extract_tokens_sent_reads_nested_kb_bucket(self):
        nested = {"total_tokens": 3000, "knowledge_base": {"tokens_sent": 3000, "tokens_saved": 0},
                  "tokens_saved": 9000}
        self.assertEqual(kb.extract_tokens_sent(nested), 3000)
        self.assertEqual(kb.extract_tokens_sent({"tokens_sent": 200, "tokens_saved": 9800}), 200)
        self.assertEqual(kb.extract_tokens_sent({"total_tokens": 50}), 50)
        self.assertIsNone(kb.extract_tokens_sent(None))


class TestRelevanceMetrics(unittest.TestCase):
    def test_evaluate_probe_rank_and_hits(self):
        probe = kb.DEFAULT_PROBES[0]
        hits = [
            {"chunk_text": "irrelevant preamble", "distance": 0.4, "match_type": "semantic"},
            {"chunk_text": "... the step-up threshold = 30 points ...", "distance": 0.2,
             "match_type": "hybrid", "rerank_score": 0.9},
        ]
        result = kb.evaluate_probe(probe, hits)
        self.assertEqual(result["first_relevant_rank"], 2)
        self.assertFalse(result["hit_at_1"])
        self.assertTrue(result["hit_at_3"])
        self.assertEqual(result["reciprocal_rank"], 0.5)
        self.assertEqual(result["top1"]["match_type"], "semantic")

    def test_evaluate_probe_no_hit(self):
        probe = kb.DEFAULT_PROBES[1]
        result = kb.evaluate_probe(probe, [{"chunk_text": "nothing here"}])
        self.assertIsNone(result["first_relevant_rank"])
        self.assertEqual(result["reciprocal_rank"], 0.0)
        self.assertFalse(result["hit_at_5"])

    def test_aggregate_probes(self):
        results = [
            {"hit_at_1": True, "hit_at_3": True, "hit_at_5": True, "reciprocal_rank": 1.0,
             "top1": {"distance": 0.1, "rerank_score": 0.9, "match_type": "hybrid"}},
            {"hit_at_1": False, "hit_at_3": True, "hit_at_5": True, "reciprocal_rank": 0.5,
             "top1": {"distance": 0.3, "rerank_score": 0.7, "match_type": "semantic"}},
        ]
        agg = kb.aggregate_probes(results, [100.0, 200.0])
        self.assertEqual(agg["n_probes"], 2)
        self.assertEqual(agg["hit_at_1"]["count"], 1)
        self.assertEqual(agg["hit_at_3"]["count"], 2)
        self.assertEqual(agg["mrr"], 0.75)
        self.assertEqual(agg["mean_top1_distance"], 0.2)
        self.assertEqual(agg["top1_match_types"], {"hybrid": 1, "semantic": 1})
        self.assertEqual(agg["latency_ms"]["mean"], 150.0)
        self.assertEqual(agg["latency_ms"]["max"], 200.0)


class TestPlaybookSecretScan(unittest.TestCase):
    def test_shipped_playbook_is_clean_and_covers_policy(self):
        text = kb.DEFAULT_PLAYBOOK_PATH.read_text(encoding="utf-8")
        self.assertEqual(kb.scan_playbook_for_secrets(text), [])
        for anchor in ("step-up threshold = 30", "block threshold = 55",
                       "quarantine_seconds = 43200", "probe_amount_ratio = 0.10",
                       "salted SHA-256", "MEKO_UNAVAILABLE", "known_attacker_pattern",
                       "Volume-bonus repeat gate", "cheokdo-confirmed-patterns"):
            self.assertIn(anchor, text)

    def test_scan_flags_secret_shapes(self):
        hits = kb.scan_playbook_for_secrets("key mko_tkn_abc123 and a@b.co")
        kinds = {h["pattern"] for h in hits}
        self.assertIn("meko_key_prefix", kinds)
        self.assertIn("email_address", kinds)


class TestUploadAndStatusAgainstMock(unittest.TestCase):
    def test_upload_posts_fields_then_file_and_second_call_is_already_uploaded(self):
        server = MockMekoServer()
        client = _mock_client(server)
        conv = client.call_tool("conversation_create", {"agent_id": "a", "session_id": "s1"})
        poster = _FakePost(server)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "doc.md"
            path.write_text("# playbook\n\n## Rule\nstep-up threshold = 30\n", encoding="utf-8")
            first = kb.upload_playbook(client, conversation_id=conv["id"], datapack_id="dp_default",
                                       path=path, agent_id="a", post_fn=poster)
            self.assertFalse(first["already_uploaded"])
            self.assertEqual(first["upload_http_status"], 204)
            self.assertEqual(len(poster.calls), 1)
            self.assertEqual([k for k, _ in poster.calls[0]["fields"]],
                             ["key", "policy", "x-amz-signature"])
            self.assertEqual(poster.calls[0]["size"], path.stat().st_size)
            self.assertNotIn("url", first)
            # Meko request carried the head sample and the sha256
            upload_args = [r["arguments"] for r in server.requests
                           if r["tool"] == "knowledgebase_upload_document"][0]
            self.assertEqual(upload_args["size"], path.stat().st_size)
            self.assertEqual(upload_args["content_hash"],
                             hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(base64.b64decode(upload_args["content_head_base64"]),
                             path.read_bytes())
            second = kb.upload_playbook(client, conversation_id=conv["id"],
                                        datapack_id="dp_default", path=path, post_fn=poster)
            self.assertTrue(second["already_uploaded"])
            self.assertEqual(len(poster.calls), 1)

    def test_upload_http_error_raises(self):
        server = MockMekoServer()
        client = _mock_client(server)
        conv = client.call_tool("conversation_create", {"agent_id": "a", "session_id": "s2"})
        poster = _FakePost(server, status=403)
        with self.assertRaises(MekoToolError) as ctx:
            kb.upload_playbook(client, conversation_id=conv["id"], datapack_id="dp_default",
                               path=kb.DEFAULT_PLAYBOOK_PATH, post_fn=poster)
        self.assertEqual(ctx.exception.code, "upload_post_failed")

    def test_poll_states_until_completed(self):
        server = MockMekoServer()
        client = _mock_client(server)
        conv = client.call_tool("conversation_create", {"agent_id": "a", "session_id": "s3"})
        poster = _FakePost(server)
        upload = kb.upload_playbook(client, conversation_id=conv["id"], datapack_id="dp_default",
                                    path=kb.DEFAULT_PLAYBOOK_PATH, post_fn=poster)
        now = [0.0]

        def clock():
            return now[0]

        def sleep(seconds):
            now[0] += seconds

        indexed = kb.poll_document_status(client, conversation_id=conv["id"],
                                          datapack_id="dp_default",
                                          document_key=upload["document_key"],
                                          timeout_s=30.0, poll_s=2.0, sleep=sleep, clock=clock)
        self.assertEqual(indexed["state"], "completed")
        self.assertEqual([s["state"] for s in indexed["states"]], ["indexing", "completed"])

    def test_poll_failed_state_raises(self):
        server = MockMekoServer()
        server.kb_status_sequence = ["failed"]
        client = _mock_client(server)
        conv = client.call_tool("conversation_create", {"agent_id": "a", "session_id": "s4"})
        upload = kb.upload_playbook(client, conversation_id=conv["id"], datapack_id="dp_default",
                                    path=kb.DEFAULT_PLAYBOOK_PATH, post_fn=_FakePost(server))
        with self.assertRaises(MekoToolError) as ctx:
            kb.poll_document_status(client, conversation_id=conv["id"], datapack_id="dp_default",
                                    document_key=upload["document_key"], timeout_s=5.0, poll_s=0.0)
        self.assertEqual(ctx.exception.code, "kb_index_failed")

    def test_poll_timeout_raises(self):
        server = MockMekoServer()
        server.kb_status_sequence = ["indexing"]
        client = _mock_client(server)
        conv = client.call_tool("conversation_create", {"agent_id": "a", "session_id": "s5"})
        upload = kb.upload_playbook(client, conversation_id=conv["id"], datapack_id="dp_default",
                                    path=kb.DEFAULT_PLAYBOOK_PATH, post_fn=_FakePost(server))
        now = [0.0]

        def sleep(seconds):
            now[0] += max(seconds, 1.0)

        with self.assertRaises(MekoToolError) as ctx:
            kb.poll_document_status(client, conversation_id=conv["id"], datapack_id="dp_default",
                                    document_key=upload["document_key"], timeout_s=3.0,
                                    poll_s=1.0, sleep=sleep, clock=lambda: now[0])
        self.assertEqual(ctx.exception.code, "kb_index_timeout")


class TestRunKbPlaybookEndToEnd(unittest.TestCase):
    def _config(self) -> MekoConfig:
        return MekoConfig(api_key="mko_tkn_mock_contract_test", mcp_url="http://mock-meko.local/mcp",
                          agent_id="cheokdo-contextcon-demo", timeout_seconds=5.0)

    def test_full_run_uploads_searches_and_records_token_usage(self):
        server = MockMekoServer()
        client = _mock_client(server)
        poster = _FakePost(server)
        result = kb.run_kb_playbook(
            config=self._config(), run_id="test-kb", playbook_path=kb.DEFAULT_PLAYBOOK_PATH,
            datapack_name="cheokdo-attacker-signals", limit=5, poll_timeout_s=5.0,
            poll_interval_s=0.0, client=client, post_fn=poster)

        self.assertEqual(result["schema"], kb.KB_METRICS_SCHEMA)
        self.assertEqual(result["datapack"]["name"], "cheokdo-attacker-signals")
        self.assertEqual(result["document"]["index_state"], "completed")
        self.assertEqual(result["document"]["sha256"],
                         hashlib.sha256(kb.DEFAULT_PLAYBOOK_PATH.read_bytes()).hexdigest())
        self.assertFalse(result["document"]["already_uploaded"])
        self.assertTrue(result["raw_scan"]["clean"])
        self.assertEqual(len(poster.calls), 1)

        n = len(kb.DEFAULT_PROBES)
        agg = result["knowledgebase_search"]["aggregate"]
        self.assertEqual(agg["n_probes"], n)
        self.assertEqual(agg["hit_at_1"]["count"], n)  # mock overlap ranks the right section first
        self.assertGreater(agg["latency_ms"]["mean"], 0.0)
        self.assertEqual(result["context_search_check"]["results_buckets"],
                         ["conversation", "knowledge_base", "memory"])
        self.assertGreater(result["context_search_check"]["token_savings"]["tokens_sent"], 0)

        totals = result["token_usage"]["totals"]
        self.assertEqual(totals["observations"], n + 2)
        self.assertEqual(totals["ok"], n + 2)
        self.assertEqual(len(server.token_usage), n + 2)
        # track_token_usage schema is closed: no agent_id may be sent
        for record in server.token_usage:
            self.assertNotIn("agent_id", record)
            self.assertIn("conversation_id", record)
            self.assertEqual(record["output_tokens"], 0)
        names = [o["name"] for o in server.token_usage]
        self.assertEqual(names.count("Embedding (KB query)"), n)
        self.assertEqual(names.count("Embedding (KB document)"), 1)
        self.assertEqual(names.count("Context retrieval (KB)"), 1)

        # the playbook bytes never went to the MCP endpoint itself (only to the presigned URL)
        for request in server.requests:
            if request["tool"] == "knowledgebase_upload_document":
                self.assertLessEqual(len(request["arguments"]["content_head_base64"]),
                                     len(base64.b64encode(b"x" * kb.HEAD_SAMPLE_BYTES)))
                self.assertNotIn("mko_tkn_test_key", json.dumps(request["arguments"]))

    def test_cli_fails_closed_without_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.json"
            env = {k: v for k, v in os.environ.items() if k != "MEKO_API_KEY"}
            stderr = io.StringIO()
            with mock.patch.dict(os.environ, env, clear=True):
                with contextlib.redirect_stderr(stderr):
                    code = kb.main(["--json", str(out)])
            self.assertEqual(code, 2)
            self.assertIn("MEKO UNAVAILABLE", stderr.getvalue())
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
