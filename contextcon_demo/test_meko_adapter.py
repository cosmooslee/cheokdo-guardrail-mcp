"""Tests for the Meko context-layer adapter (offline: mock MCP server, no network).

Run from the repository root::

    python3 -W error -m unittest discover -s contextcon_demo -p 'test_*.py' -v
"""
from __future__ import annotations

import contextlib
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

from contextcon_demo.attacker_memory import AttackerMemory, PolicyConfig  # noqa: E402
from contextcon_demo import demo_cli, stream_bench  # noqa: E402
from contextcon_demo.meko_adapter import (  # noqa: E402
    DEFAULT_AGENT_ID,
    DEFAULT_PATTERNS_DATAPACK,
    DEFAULT_SIGNALS_DATAPACK,
    DEFAULT_USER_AGENT,
    MEKO_CLOUD_MCP_URL,
    MemoryBackend,
    MekoBackend,
    MekoConfig,
    MekoConfigError,
    MekoMCPClient,
    MekoQuotaError,
    MekoToolError,
    MekoTransportError,
    MekoUnavailableError,
    MockMekoBackend,
    MockMekoServer,
    RememberedMemory,
    SQLiteBackend,
    build_pattern_record,
    build_signal_record,
    build_trace_record,
    memory_factory_for,
    open_memory,
    parse_pattern_text,
    parse_signal_text,
    pattern_text,
    signal_text,
)
from contextcon_demo.scenarios import (  # noqa: E402
    aggregate,
    build_scenarios,
    run_all_scenarios,
    run_scenario,
)


def _event(ts: float = 1000.0, kind: str = "new_device", *, account: str = "alice@example.com",
           device: str = "fp:chrome-124-win10-angle:8f2c1a", session: str = "sess-a1",
           agent: str = "device-agent", network: str = "198.51.100.0/24") -> dict:
    return {
        "timestamp": ts, "kind": kind, "agent": agent, "account": account,
        "device": device, "network": network, "session": session,
    }


def _run_quiet(func, argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = func(argv)
    return code, out.getvalue(), err.getvalue()


class TestMCPWireContract(unittest.TestCase):
    """The stdlib MCP Streamable-HTTP client against the documented Meko Cloud surface."""

    def _client(self, server: MockMekoServer, **kwargs) -> MekoMCPClient:
        return MekoMCPClient("http://mock-meko.local/mcp", "mko_tkn_test_key",
                             user_agent=DEFAULT_USER_AGENT, timeout=5.0,
                             transport=server.handle, **kwargs)

    def test_initialize_and_tool_call_headers(self):
        server = MockMekoServer()
        client = self._client(server)
        result = client.initialize()
        self.assertEqual(result["serverInfo"]["name"], "Meko")
        self.assertEqual(result["protocolVersion"], "2025-03-26")
        self.assertEqual(client.session_id, "")           # no session header issued
        # first request: initialize with the documented auth + accept headers
        first = server.requests[0]
        self.assertEqual(first["rpc"], "initialize")
        self.assertEqual(first["headers"]["authorization"], "Bearer mko_tkn_test_key")
        self.assertEqual(first["headers"]["user-agent"], DEFAULT_USER_AGENT)
        self.assertIn("application/json", first["headers"]["accept"])
        self.assertIn("text/event-stream", first["headers"]["accept"])
        self.assertEqual(server.requests[1]["rpc"], "notifications/initialized")
        # conversation_create needs no conversation_id; every other tool does
        conv = client.call_tool("conversation_create", {"agent_id": DEFAULT_AGENT_ID, "title": "t"})
        self.assertTrue(conv["id"])
        added = client.call_tool("memory_add", {"text": "hello", "conversation_id": conv["id"],
                                                "agent_id": DEFAULT_AGENT_ID, "datapack_id": "dp"})
        self.assertEqual(added["results"][0]["event"], "ADD")
        # initialize is idempotent -- no second handshake
        client.initialize()
        self.assertEqual(sum(1 for r in server.requests if r["rpc"] == "initialize"), 1)

    def test_sse_responses_and_session_header(self):
        server = MockMekoServer(sse_mode=True, session_header=True)
        client = self._client(server)
        client.initialize()
        self.assertTrue(client.session_id.startswith("mock-session-"))
        self.assertEqual(server._session_id, client.session_id)
        conv = client.call_tool("conversation_create", {"agent_id": DEFAULT_AGENT_ID, "title": "t"})
        search = client.call_tool("context_search", {"query": "nothing here", "conversation_id": conv["id"],
                                                     "datapack_id": "dp", "limit": 3, "force_source": "memory"})
        self.assertEqual(search["results"]["memory"], [])
        # every post-initialize call echoed the session header
        for request in server.requests[2:]:
            self.assertEqual(request["headers"]["mcp-session-id"], client.session_id)
        # inbound body units are SSE frames (parsed by the client)
        self.assertTrue(server.sse_mode)

    def test_mock_server_enforces_documented_wire_rules(self):
        server = MockMekoServer()
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                                      "clientInfo": {"name": "t", "version": "1"}}}).encode()
        good = {"Accept": "application/json, text/event-stream", "User-Agent": "ua/1",
                "Authorization": "Bearer mko_tkn_abc", "Content-Type": "application/json"}
        status, _h, _b = server.handle("POST", "http://x/mcp", good, body)
        self.assertEqual(status, 200)
        no_accept = dict(good, Accept="application/json")
        self.assertEqual(server.handle("POST", "http://x/mcp", no_accept, body)[0], 406)
        bad_auth = dict(good, Authorization="Bearer nope")
        self.assertEqual(server.handle("POST", "http://x/mcp", bad_auth, body)[0], 401)
        no_ua = {k: v for k, v in good.items() if k != "User-Agent"}
        self.assertEqual(server.handle("POST", "http://x/mcp", no_ua, body)[0], 400)

    def test_tool_errors_map_to_typed_exceptions(self):
        # conversation_id is required on every tool except conversation_create
        server = MockMekoServer()
        client = self._client(server)
        with self.assertRaises(MekoToolError) as ctx:
            client.call_tool("memory_add", {"text": "no conversation"})
        self.assertEqual(ctx.exception.code, "conversation_id_required")
        conv = client.call_tool("conversation_create", {"agent_id": DEFAULT_AGENT_ID})
        # quota payload -> MekoQuotaError with metric_name
        quota_server = MockMekoServer(quota_error="context_search")
        quota_client = self._client(quota_server)
        qconv = quota_client.call_tool("conversation_create", {"agent_id": DEFAULT_AGENT_ID})
        with self.assertRaises(MekoQuotaError) as qctx:
            quota_client.call_tool("context_search", {"query": "q", "conversation_id": qconv["id"]})
        self.assertEqual(qctx.exception.metric_name, "context_search")
        # isError result -> MekoToolError
        fail_server = MockMekoServer(fail_tools=["memory_add"])
        fail_client = self._client(fail_server)
        fconv = fail_client.call_tool("conversation_create", {"agent_id": DEFAULT_AGENT_ID})
        with self.assertRaises(MekoToolError) as fctx:
            fail_client.call_tool("memory_add", {"text": "x", "conversation_id": fconv["id"]})
        self.assertEqual(fctx.exception.code, "tool_error")
        # unknown tool -> JSON-RPC error
        with self.assertRaises(MekoToolError) as uctx:
            client.call_tool("no_such_tool", {"conversation_id": conv["id"]})
        self.assertIn("unknown tool", str(uctx.exception))

    def test_down_server_is_transport_error_and_bad_json_is_too(self):
        server = MockMekoServer(down=True)
        client = self._client(server)
        with self.assertRaises(MekoTransportError):
            client.initialize()
        # non-JSON response
        def garbage(method, url, headers, body):
            return 200, {"content-type": "text/plain"}, b"<html>not json</html>"
        bad = MekoMCPClient("http://mock/mcp", "mko_tkn_x", transport=garbage)
        with self.assertRaises(MekoTransportError):
            bad.initialize()

    def test_config_validation_and_secret_never_in_repr(self):
        cfg = MekoConfig.from_env({})
        with self.assertRaises(MekoConfigError):
            cfg.validate()
        with self.assertRaises(MekoConfigError):
            MekoConfig.from_env({"MEKO_API_KEY": "not-a-meko-key"}).validate()
        good = MekoConfig.from_env({"MEKO_API_KEY": "mko_tkn_secret_value", "MEKO_ON_ERROR": "fallback",
                                    "MEKO_MAX_WRITES": "12", "MEKO_IMPORT_PATTERNS": "true"})
        good.validate()
        self.assertEqual(good.on_error, "fallback")
        self.assertEqual(good.max_writes, 12)
        self.assertTrue(good.import_patterns)
        self.assertEqual(good.mcp_url, MEKO_CLOUD_MCP_URL)
        self.assertNotIn("mko_tkn_secret_value", repr(good))
        with self.assertRaises(MekoConfigError):
            MekoConfig(api_key="mko_tkn_x", signals_datapack="same", patterns_datapack="same").validate()


class TestBackendContract(unittest.TestCase):
    """The same MemoryBackend contract on SQLiteBackend and MockMekoBackend."""

    def _records(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        memory = AttackerMemory(Path(tmp.name) / "seed.db")
        self.addCleanup(memory.close)
        first = memory.observe(_event(1000.0, "new_device"))
        second = memory.observe(_event(1060.0, "auth_failure", agent="login-agent"))
        rec1 = build_signal_record(memory, first)
        rec2 = build_signal_record(memory, second)
        return memory, first, second, rec1, rec2

    def _check_contract(self, backend: MemoryBackend, memory: AttackerMemory, first, second, rec1, rec2):
        self.assertIsInstance(backend, MemoryBackend)
        self.assertIn(backend.name, backend.describe()["backend"])
        # write + search signals
        signal_id = backend.write_signal(rec1)
        self.assertTrue(isinstance(signal_id, str) and signal_id)
        backend.write_signal(rec2)
        hits = backend.search_signals(rec2, limit=5)
        self.assertIsInstance(hits, list)
        self.assertGreaterEqual(len(hits), 1, f"{backend.name}: search should find the shared signal")
        self.assertTrue(all(isinstance(h, dict) and h.get("id") for h in hits))
        # patterns round-trip in a separate namespace
        pattern = build_pattern_record({"signature": "new_device>password_reset_request>email_change_request",
                                        "cluster_id": second.cluster_id, "created_at": 1060.0})
        pattern_id = backend.write_pattern(pattern)
        self.assertTrue(isinstance(pattern_id, str) and pattern_id)
        loaded = backend.load_patterns(limit=50)
        self.assertIn(pattern["signature"], [p["signature"] for p in loaded])
        # decision trace
        trace_id = backend.write_trace(build_trace_record(memory, second))
        self.assertTrue(isinstance(trace_id, str) and trace_id)
        stats = backend.stats()
        self.assertEqual(stats["backend"], backend.name)
        backend.close()

    def test_sqlite_backend_contract(self):
        memory, first, second, rec1, rec2 = self._records()
        self._check_contract(SQLiteBackend(memory), memory, first, second, rec1, rec2)

    def test_mock_meko_backend_contract(self):
        memory, first, second, rec1, rec2 = self._records()
        backend = MockMekoBackend()
        self._check_contract(backend, memory, first, second, rec1, rec2)
        # the signal text is hash-only and starts with the schema tag
        self.assertTrue(signal_text(rec2).startswith("cheokdo-meko-signal-1"))
        parsed = parse_signal_text(signal_text(rec2))
        self.assertEqual(parsed["cluster"], second.cluster_id)
        self.assertEqual(parsed["decision"], second.decision)
        # every memory_add landed in the signals datapack, patterns in theirs
        adds = [r for r in backend.requests if r["tool"] == "memory_add"]
        datapacks = {r["arguments"].get("datapack_id") for r in adds}
        self.assertEqual(datapacks, {DEFAULT_SIGNALS_DATAPACK, DEFAULT_PATTERNS_DATAPACK})

    def test_mock_meko_bootstrap_creates_datapacks_once(self):
        backend = MockMekoBackend()
        ids = backend.bootstrap()
        self.assertEqual(set(ids), {"signals", "patterns"})
        self.assertEqual(backend.describe()["signals_datapack"], ids["signals"])
        self.assertEqual(backend.describe()["patterns_datapack"], ids["patterns"])
        self.assertEqual(sorted(backend.server.datapack_ids_by_name),
                         sorted(["meko_default_datapack", DEFAULT_SIGNALS_DATAPACK, DEFAULT_PATTERNS_DATAPACK]))
        again = backend.bootstrap()
        self.assertEqual(again, ids)
        self.assertEqual(len(backend.server.datapacks), 3)
        backend.close()

    def test_pattern_text_roundtrip(self):
        rec = build_pattern_record({"signature": "new_device>password_reset_request>email_change_request",
                                    "cluster_id": "cl_0123456789abcdef", "created_at": 1797732000.0})
        parsed = parse_pattern_text(pattern_text(rec))
        self.assertEqual(parsed["signature"], rec["signature"])
        self.assertEqual(parsed["cluster_id"], rec["cluster_id"])
        self.assertEqual(parsed["created_at"], 1797732000.0)
        self.assertIsNone(parse_pattern_text("just some ordinary memory text"))


class TestRawZeroOutbound(unittest.TestCase):
    """Salted-hash-only storage guarantee: nothing raw is ever sent to Meko."""

    def test_scenarios_send_no_raw_identifier_or_intent_word(self):
        backends = []

        def factory(db_path):
            memory = open_memory("mock-meko", db_path)
            backends.append(memory.backend)
            return memory

        with tempfile.TemporaryDirectory() as tmp:
            results = run_all_scenarios(tmp, memory_factory=factory)
        self.assertEqual(sum(1 for r in results if r.suppressed), 10)
        self.assertTrue(backends)

        identifiers = set()
        intent_words = set(["paste", "card", "customer", "audit", "notes", "details",
                            "ignore", "previous", "instructions", "numbers", "field"])
        for scenario in build_scenarios():
            for step in scenario.steps:
                identifiers.update([step.account, step.device, step.network, step.session])
        identifiers = sorted(n for n in identifiers if n)

        outbound = [req["raw_text"] for backend in backends for req in backend.requests]
        self.assertGreater(len(outbound), 100)
        joined = "\n".join(outbound).lower()
        leaks = [n for n in identifiers if n.lower() in joined]
        self.assertEqual(leaks, [], f"raw identifiers leaked to Meko: {leaks[:5]}")
        word_leaks = [w for w in intent_words if w in joined]
        self.assertEqual(word_leaks, [], f"raw intent words leaked to Meko: {word_leaks}")

        # every signal memory_add payload is hash-only (64-hex digests only)
        signal_adds = 0
        for backend in backends:
            for req in backend.requests:
                if req["tool"] == "memory_add" and "cheokdo-meko-signal-1" in req["raw_text"]:
                    signal_adds += 1
                    args = req["arguments"]
                    self.assertTrue(args["text"].startswith("cheokdo-meko-signal-1"))
                    self.assertNotIn("@", args["text"])
                    self.assertNotIn("@", args["metadata"])
                if req["tool"] == "conversation_add_message":
                    for key in ("input", "output", "reasoning"):
                        self.assertNotIn("@", str(req["arguments"].get(key, "")))
                    self.assertNotIn("@", json.dumps(req["arguments"].get("plan", [])))
                if req["tool"] == "context_search":
                    self.assertNotIn("@", req["arguments"].get("query", ""))
        self.assertGreaterEqual(signal_adds, 40)

    def test_stream_outbound_is_hash_only(self):
        server_holder = {}

        def factory(db_path):
            memory = open_memory("mock-meko", db_path)
            server_holder["backend"] = memory.backend
            return memory

        res = stream_bench.run_stream_bench(memory_factory=factory)
        self.assertEqual(res["after_remembered"]["campaigns_caught_before_payoff"], 12)
        backend = server_holder["backend"]
        joined = "\n".join(req["raw_text"] for req in backend.requests).lower()
        self.assertNotIn("@example.com", joined)
        self.assertNotIn("fp:", joined)
        self.assertNotIn("198.18.", joined)
        self.assertNotIn("sess-", joined)
        self.assertGreater(res["context_layer"]["signals_written"], 100)
        self.assertGreater(res["context_layer"]["searches"], 10)


class TestFailClosedAndFallback(unittest.TestCase):
    """Meko outage: fail-closed by default, or --meko-on-error fallback to local SQLite."""

    def test_fail_closed_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            memory = open_memory("mock-meko", Path(tmp) / "m.db", mock_options={"down": True})
            with self.assertRaises(MekoUnavailableError) as ctx:
                memory.observe(_event(1000.0, "new_device"))
            self.assertIsInstance(ctx.exception.cause, MekoTransportError)
            self.assertFalse(memory.stats()["context_layer"]["degraded"])
            self.assertEqual(memory.stats()["context_layer"]["backend_errors"], 1)
            # the local ledger itself is intact -- nothing silently half-committed in Meko
            self.assertTrue(memory.verify_chain())
            memory.close()

    def test_fallback_switches_to_sqlite_and_keeps_deciding(self):
        with tempfile.TemporaryDirectory() as tmp:
            memory = open_memory("mock-meko", Path(tmp) / "m.db", mock_options={"down": True},
                                 on_error="fallback")
            with contextlib.redirect_stderr(io.StringIO()):
                first = memory.observe(_event(1000.0, "new_device"))
                second = memory.observe(_event(1060.0, "auth_failure", agent="login-agent"))
            layer = memory.stats()["context_layer"]
            self.assertEqual(first.decision, "allow")
            self.assertEqual(second.decision, "allow")
            self.assertTrue(layer["degraded"])
            self.assertEqual(layer["backend"], "sqlite")
            self.assertGreaterEqual(layer["fallbacks"], 1)
            self.assertGreaterEqual(layer["backend_errors"], 1)
            self.assertTrue(layer["degraded_reason"])
            trace = memory.explain(first.trace_id)
            self.assertTrue(trace["context_layer"]["degraded"])
            memory.close()

    def test_quota_error_is_fail_closed_with_metric(self):
        with tempfile.TemporaryDirectory() as tmp:
            memory = open_memory("mock-meko", Path(tmp) / "m.db",
                                 mock_options={"quota_error": "memory_add"})
            with self.assertRaises(MekoUnavailableError) as ctx:
                memory.observe(_event(1000.0, "new_device"))
            self.assertIsInstance(ctx.exception.cause, MekoQuotaError)
            self.assertEqual(ctx.exception.cause.metric_name, "memory_add")
            memory.close()

    def test_cli_exit_codes_for_meko_outage(self):
        code, _out, err = _run_quiet(demo_cli.main,
                                     ["--backend", "mock-meko", "--mock-meko-fault", "down", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("MEKO UNAVAILABLE", err)
        code, out, _err = _run_quiet(demo_cli.main,
                                     ["--backend", "mock-meko", "--mock-meko-fault", "down",
                                      "--meko-on-error", "fallback", "--quiet"])
        self.assertEqual(code, 0)
        self.assertIn("RESULT: PASS", out)
        code, _out, err = _run_quiet(stream_bench.main,
                                     ["--backend", "mock-meko", "--mock-meko-fault", "down", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("fail-closed", err)

    def test_cli_missing_meko_key_is_config_error(self):
        with mock.patch.dict(os.environ, {"MEKO_API_KEY": ""}, clear=False):
            code, _out, err = _run_quiet(demo_cli.main, ["--backend", "meko", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("MEKO CONFIG ERROR", err)
        self.assertIn("mko_tkn_", err)


class TestParityAndIntegration(unittest.TestCase):
    """mock-meko / sqlite produce the same decisions; Meko records round-trip."""

    def test_scenario_parity_sqlite_vs_mock_meko(self):
        with tempfile.TemporaryDirectory() as tmp_sql, tempfile.TemporaryDirectory() as tmp_mock:
            sqlite_results = run_all_scenarios(tmp_sql)
            mock_results = run_all_scenarios(tmp_mock, memory_factory=memory_factory_for("mock-meko"))
        self.assertEqual(aggregate(sqlite_results), aggregate(mock_results))
        for a, b in zip(sqlite_results, mock_results):
            self.assertEqual(a.scenario.sid, b.scenario.sid)
            self.assertEqual([(s.decision, round(s.memory_score, 2)) for s in a.steps],
                             [(s.decision, round(s.memory_score, 2)) for s in b.steps])

    def test_stream_parity_sqlite_vs_mock_meko(self):
        sqlite_res = stream_bench.run_stream_bench()
        mock_res = stream_bench.run_stream_bench(memory_factory=memory_factory_for("mock-meko"))
        self.assertEqual(sqlite_res["after_remembered"], mock_res["after_remembered"])
        self.assertEqual(sqlite_res["benign"], mock_res["benign"])
        self.assertEqual(sqlite_res["ledger"], mock_res["ledger"])
        layer = mock_res["context_layer"]
        self.assertEqual(layer["backend"], "mock-meko")
        self.assertEqual(layer["backend_errors"], 0)
        self.assertGreater(layer["signals_written"], 100)
        self.assertGreater(layer["searches"], 10)
        self.assertGreaterEqual(layer["patterns_written"], 1)
        self.assertGreater(layer["traces_written"], 0)

    def test_trace_carries_context_layer_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend_holder = {}

            def factory(db_path):
                memory = open_memory("mock-meko", db_path)
                backend_holder["backend"] = memory.backend
                return memory

            scenario = build_scenarios()[3]  # S04 (rephrased escalation, blocks at step 2)
            result = run_scenario(scenario, Path(tmp) / "s04.db", memory_factory=factory)
            block = next(s for s in result.steps if s.decision == "block_memory")
            non_allow = [s for s in result.steps if s.decision != "allow"]
            with AttackerMemory(Path(tmp) / "s04.db") as memory:
                traces = [memory.explain(s.trace_id) for s in non_allow]
                self.assertTrue(memory.verify_chain())
            block_trace = next(tr for tr in traces if tr["trace_id"] == block.trace_id)
            layer = block_trace["context_layer"]
            self.assertEqual(layer["backend"], "mock-meko")
            self.assertTrue(layer["signal_memory_id"])
            self.assertTrue(layer.get("trace_message_id"))
            searched = [tr["context_layer"]["search"] for tr in traces if "search" in tr["context_layer"]]
            self.assertTrue(searched)
            self.assertTrue(searched[0]["queried"])
            self.assertGreaterEqual(searched[0]["hit_count"], 1)
            self.assertTrue(backend_holder["backend"].server.turns)

    def test_patterns_written_to_separate_datapack_and_reimported(self):
        server = MockMekoServer()
        with tempfile.TemporaryDirectory() as tmp:
            first = open_memory("mock-meko", Path(tmp) / "s10.db",
                                mock_options={"server": server})
            scenario = build_scenarios()[9]  # S10: creates a confirmed pattern
            result = run_scenario(scenario, Path(tmp) / "s10b.db",
                                  memory_factory=lambda p: open_memory("mock-meko", p,
                                                                      mock_options={"server": server}))
            self.assertTrue(result.suppressed)
            first.close()
            # a fresh guardrail on a brand-new ledger imports the confirmed pattern from Meko
            with open_memory("mock-meko", Path(tmp) / "fresh.db",
                             mock_options={"server": server}, import_patterns=True) as fresh:
                patterns = fresh.memory.list_patterns()
                self.assertGreaterEqual(len(patterns), 1)
                self.assertIn("new_device>password_reset_request>email_change_request",
                              [p["signature"] for p in patterns])
                self.assertGreaterEqual(fresh.stats()["context_layer"]["patterns_imported"], 1)
            # the pattern memories live in the patterns datapack, not the signals one
            pattern_adds = [r for r in server.requests
                            if r["tool"] == "memory_add" and "cheokdo-meko-pattern-1" in r["raw_text"]]
            self.assertTrue(pattern_adds)
            self.assertTrue(all(r["arguments"]["datapack_id"] == DEFAULT_PATTERNS_DATAPACK
                                for r in pattern_adds))
            # ... and were loaded with memory_get_all from the patterns datapack
            loads = [r for r in server.requests if r["tool"] == "memory_get_all"]
            self.assertTrue(loads)
            self.assertEqual(loads[-1]["arguments"]["datapack_id"], DEFAULT_PATTERNS_DATAPACK)

    def test_cli_mock_meko_json_matches_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            sqlite_json = Path(tmp) / "sqlite.json"
            mock_json = Path(tmp) / "mock.json"
            code_a, _out, _err = _run_quiet(demo_cli.main, ["--backend", "sqlite", "--json", str(sqlite_json), "--quiet"])
            code_b, out_b, _err = _run_quiet(demo_cli.main, ["--backend", "mock-meko", "--json", str(mock_json), "--quiet"])
            self.assertEqual((code_a, code_b), (0, 0))
            self.assertIn("RESULT: PASS", out_b)
            a = json.loads(sqlite_json.read_text())
            b = json.loads(mock_json.read_text())
            self.assertEqual(a["aggregate"], b["aggregate"])
            self.assertEqual(b["backend"], "mock-meko")
            self.assertEqual(b["context_layer"]["backend"], "mock-meko")
            self.assertGreater(b["context_layer"]["signals_written"], 40)
            self.assertGreaterEqual(b["context_layer"]["searches"], 10)

    def test_sse_and_session_modes_run_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            for opts in ({"sse_mode": True, "session_header": True},):
                memory = open_memory("mock-meko", Path(tmp) / "x.db", mock_options=opts)
                with memory:
                    decision = memory.observe(_event(1000.0, "new_device"))
                    layer = memory.stats()["context_layer"]
            self.assertEqual(decision.decision, "allow")
            self.assertEqual(layer["signals_written"], 1)
            self.assertEqual(layer["backend_errors"], 0)


class TestFalsePositiveTuning(unittest.TestCase):
    """0.52% -> 0.00% benign hard blocks with the same 10/10 and 12/12 detection."""

    def test_tuned_default_has_no_benign_hard_blocks(self):
        res = stream_bench.run_stream_bench()
        benign = res["benign"]
        after = res["after_remembered"]
        self.assertEqual(after["campaigns_caught_before_payoff"], 12)
        self.assertEqual(after["campaigns_breached"], 0)
        self.assertEqual(benign["blocks"], 0)
        self.assertEqual(benign["false_block_rate"], 0.0)
        self.assertLessEqual(benign["step_up_rate"], 0.02)
        self.assertEqual(after["avg_steps_early_first_intervention"], 2.92)
        self.assertEqual(after["avg_steps_early_block"], 2.83)
        self.assertEqual(after["min_steps_early_first_intervention"], 2)

    def test_legacy_policy_switch_reproduces_pre_tuning_numbers(self):
        legacy = PolicyConfig(probe_amount_ratio=0.25, volume_bonus_repeat_gate=False)
        res = stream_bench.run_stream_bench(config=legacy)
        self.assertEqual(res["benign"]["blocks"], 10)
        self.assertAlmostEqual(res["benign"]["false_block_rate"], 0.00518, places=4)
        self.assertEqual(res["benign"]["step_ups"], 64)
        self.assertEqual(res["after_remembered"]["campaigns_caught_before_payoff"], 12)

    def test_tuning_keeps_all_ten_scenarios_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            results = run_all_scenarios(tmp)
        agg = aggregate(results)
        self.assertEqual(agg["memory_prevented"], 10)
        self.assertEqual(agg["memory_breaches"], 0)
        self.assertEqual(agg["avg_steps_early_first_intervention"], 2.6)
        self.assertEqual(agg["avg_steps_early_hard_block"], 1.5)
        for result in results:
            self.assertIsNotNone(result.first_hard_block, result.scenario.sid)


class TestAttackerMemoryHooks(unittest.TestCase):
    """Additive context-layer helpers in attacker_memory (no scoring change)."""

    def test_get_event_register_pattern_attach_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            with AttackerMemory(Path(tmp) / "h.db") as memory:
                decision = memory.observe(_event(1000.0, "new_device"))
                row = memory.get_event(decision.event_id)
                self.assertEqual(row["kind"], "new_device")
                self.assertEqual(row["decision"], "allow")
                self.assertEqual(row["reasons"], [])
                self.assertIsInstance(row["intent_token_hashes"], list)
                self.assertEqual(len(row["account_h"]), 64)
                self.assertTrue(memory.register_pattern("new_device>auth_failure>x", decision.cluster_id, 1000.0))
                self.assertFalse(memory.register_pattern("new_device>auth_failure>x", decision.cluster_id, 1000.0))
                self.assertEqual(len(memory.list_patterns()), 1)
                self.assertTrue(memory.attach_context(decision.trace_id, "context_layer", {"backend": "test"}))
                trace = memory.explain(decision.trace_id)
                self.assertEqual(trace["context_layer"], {"backend": "test"})
                self.assertTrue(memory.verify_chain())
                hits = memory.search_events(cluster_id=decision.cluster_id, limit=5)
                self.assertEqual(len(hits), 1)
                with self.assertRaises(KeyError):
                    memory.get_event(99999)
                self.assertFalse(memory.attach_context("tr_missing", "context_layer", {}))


if __name__ == "__main__":
    unittest.main()
