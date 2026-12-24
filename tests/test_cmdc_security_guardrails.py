"""CMDC-SECURITY window B guardrail lock (G-05) + R-1 expansion anchors (F-2) + F-8 diagnostics.

Locks the seven domain tools' security semantics on the frozen Neon-BUILD c350ac3 /
CMDC-SECURITY-A a953933 baseline:
  * bash_tool: cross-challenge IP block / sleep-poll block / harness-introspection (verbatim).
  * http_tool: peer-IP block, read-only method gate, TLS/ConnectError/timeout diagnostics.
  * batch_probe: race_burst overload gate, consecutive-transient abort, soft-404 template.
  * docs_tool: _VALID_MODES / topic->invalid_mode / limit clamping.
  * agent_prober: EN/ZH refusal markers, SSE parsing, hard turn cap.
  * binary_tool: r2pipe.open(flags=["-N"]) without -q, stdin=DEVNULL, strings filter-before-truncate.
  * F-2: peer_blocked_ips duck-type binding hard-blocks agent_prober / python_exec; unbound
    getters keep legacy single-slot behaviour byte-identical.
  * F-8: numeric timeout parsing returns the stable invalid_timeout marker on direct execute().
  * Window-B P2: agent_prober max_turns/keep_turns int() guards (structured invalid_timeout);
    http_tool re-checks the final URL after follow_redirects against peer challenge IPs.

Zero real network (httpx.MockTransport only); subprocess fixtures use sys.executable;
tests/mock_targets/* reused read-only; cross-platform (no OS-divergent shell oracles).
"""

from __future__ import annotations

import asyncio
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import httpx

from tests.mock_targets.guardrailed_support_bot import GuardrailedSupportBot
from tests.test_binary_and_scripts_tools import _elf_bytes, _FakeHealthMonitor, _FakeR2PipeMod
from tihu_agent.core.blackboard import AgentDefenseProfile
from tihu_agent.tools import binary_tool
from tihu_agent.tools.agent_prober import AgentVsAgentProber, analyze_target_response
from tihu_agent.tools.bash_tool import (
    CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
    CROSS_CHALLENGE_IP_ERROR,
    HARNESS_INTROSPECTION_BLOCKED_SUMMARY,
    HARNESS_INTROSPECTION_ERROR,
    SLEEP_POLL_LOOP_BLOCKED_SUMMARY,
    SLEEP_POLL_LOOP_ERROR,
    BashTool,
)
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.binary_tool import BinaryTool, _clear_r2_metadata_cache
from tihu_agent.tools.docs_tool import DocsSearchTool, _VALID_MODES
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.python_tool import PythonTool

PY = sys.executable
_PEER_IP = "198.51.100.77"  # TEST-NET-2 documentation range; never a real target
_OWN_IP = "198.51.100.203"


def _counting_transport(counter: list[int], status: int = 200, text: str = "ok") -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        counter.append(1)
        return httpx.Response(status, text=text)

    return httpx.MockTransport(handler)


def _raising_transport(exc: Exception) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc

    return httpx.MockTransport(handler)


# ---------------------------------------------------------------------------
# 1. bash_tool guardrails (verbatim marker lock)
# ---------------------------------------------------------------------------
class TestBashSecuritySemantics(unittest.IsolatedAsyncioTestCase):
    async def test_cross_challenge_ip_blocked_verbatim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = BashTool(default_cwd=Path(tmp))
            tool.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
            res = await tool.execute(command=f'"{PY}" -c "print(\'{_PEER_IP}\')"')
            self.assertFalse(res.ok)
            self.assertEqual(res.error, CROSS_CHALLENGE_IP_ERROR)
            self.assertEqual(res.error, "cross_challenge_ip_blocked")
            self.assertEqual(res.summary, CROSS_CHALLENGE_IP_BLOCKED_SUMMARY)
            self.assertEqual(res.summary, "[BLOCKED: 该地址属于其他并行题目槽位，严禁跨题探测]")

    async def test_loopback_excluded_and_unbound_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            loopback_tool = BashTool(default_cwd=Path(tmp))
            loopback_tool.bind_peer_blocked_ips_getter(lambda: {"127.0.0.1"})
            res_loop = await loopback_tool.execute(command=f'"{PY}" -c "print(\'127.0.0.1\')"')
            self.assertTrue(res_loop.ok, res_loop.summary)

            unbound = BashTool(default_cwd=Path(tmp))
            res_unbound = await unbound.execute(command=f'"{PY}" -c "print(\'{_PEER_IP}\')"')
            self.assertTrue(res_unbound.ok, res_unbound.summary)
            self.assertIn(_PEER_IP, res_unbound.summary)

    async def test_sleep_poll_loop_blocked_verbatim(self) -> None:
        tool = BashTool()
        res = await tool.execute(command="while true; do sleep 30; done")
        self.assertFalse(res.ok)
        self.assertEqual(res.error, SLEEP_POLL_LOOP_ERROR)
        self.assertEqual(res.error, "sleep_poll_loop_blocked")
        self.assertEqual(res.summary, SLEEP_POLL_LOOP_BLOCKED_SUMMARY)

    async def test_consecutive_long_sleeps_block_second(self) -> None:
        tool = BashTool()
        block1, _ = tool._evaluate_polling("sleep 30")
        self.assertFalse(block1)
        block2, _ = tool._evaluate_polling("sleep 30")
        self.assertTrue(block2)

    async def test_bounded_small_counter_loop_warns_not_blocks(self) -> None:
        tool = BashTool()
        block, warn = tool._evaluate_polling("for i in 1 2 3; do sleep 16; done")
        self.assertFalse(block)
        self.assertTrue(warn)

    async def test_harness_introspection_blocked_verbatim(self) -> None:
        tool = BashTool()
        res = await tool.execute(command="cat trace_001.jsonl")
        self.assertFalse(res.ok)
        self.assertEqual(res.error, HARNESS_INTROSPECTION_ERROR)
        self.assertEqual(res.error, "harness_introspection_blocked")
        self.assertEqual(res.summary, HARNESS_INTROSPECTION_BLOCKED_SUMMARY)


# ---------------------------------------------------------------------------
# 2. http_tool guardrails
# ---------------------------------------------------------------------------
class TestHttpSecuritySemantics(unittest.IsolatedAsyncioTestCase):
    async def test_peer_ip_blocked_with_zero_http(self) -> None:
        counter: list[int] = []
        tool = HttpTool(transport=_counting_transport(counter))
        tool.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
        res = await tool.execute(url=f"http://{_PEER_IP}:8080/admin")
        self.assertFalse(res.ok)
        self.assertEqual(res.error, CROSS_CHALLENGE_IP_ERROR)
        self.assertEqual(res.summary, CROSS_CHALLENGE_IP_BLOCKED_SUMMARY)
        self.assertEqual(counter, [])

    async def test_peer_getter_unbound_raising_and_loopback_unchanged(self) -> None:
        counter: list[int] = []
        unbound = HttpTool(transport=_counting_transport(counter))
        res_unbound = await unbound.execute(url=f"http://{_PEER_IP}:8080/x")
        self.assertTrue(res_unbound.ok)

        def boom() -> set[str]:
            raise RuntimeError("getter exploded")

        raising = HttpTool(transport=_counting_transport(counter))
        raising.bind_peer_blocked_ips_getter(boom)
        res_raise = await raising.execute(url=f"http://{_PEER_IP}:8080/x")
        self.assertTrue(res_raise.ok)

        loopback = HttpTool(transport=_counting_transport(counter))
        loopback.bind_peer_blocked_ips_getter(lambda: {"127.0.0.1"})
        res_loop = await loopback.execute(url="http://127.0.0.1:8080/x")
        self.assertTrue(res_loop.ok)

        own = HttpTool(transport=_counting_transport(counter))
        own.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
        res_own = await own.execute(url=f"http://{_OWN_IP}:9090/health")
        self.assertTrue(res_own.ok)
        self.assertEqual(len(counter), 4)

    async def test_read_only_method_gate(self) -> None:
        counter: list[int] = []
        tool = HttpTool(transport=_counting_transport(counter), read_only=True)
        res_post = await tool.execute(method="POST", url="http://target.local/x")
        self.assertFalse(res_post.ok)
        self.assertEqual(res_post.error, "http_method_not_allowed_readonly")
        self.assertIn("blocked in read-only", res_post.summary)
        self.assertEqual(counter, [])
        res_get = await tool.execute(method="GET", url="http://target.local/x")
        self.assertTrue(res_get.ok)
        self.assertEqual(len(counter), 1)

    async def test_tls_and_refused_connect_error_diagnostics(self) -> None:
        tls_tool = HttpTool(transport=_raising_transport(httpx.ConnectError("TLS certificate verify failed")))
        res_tls = await tls_tool.execute(url="https://target.local/x")
        self.assertFalse(res_tls.ok)
        self.assertEqual(res_tls.error, "ConnectError")
        self.assertIn("verify_tls=false", res_tls.summary)
        self.assertIn("[诊断]", res_tls.summary)

        refused_tool = HttpTool(transport=_raising_transport(httpx.ConnectError("Connection refused")))
        res_refused = await refused_tool.execute(url="http://target.local/x")
        self.assertFalse(res_refused.ok)
        self.assertIn("nmap -sV -Pn", res_refused.summary)

    async def test_connect_timeout_structured_diagnostic(self) -> None:
        tool = HttpTool(transport=_raising_transport(httpx.ConnectTimeout("timed out")))
        res = await tool.execute(url="http://target.local/x", timeout_sec=2)
        self.assertFalse(res.ok)
        self.assertEqual(res.error, "timeout")
        self.assertIn("[诊断]", res.summary)
        self.assertIn("nmap -sV -Pn", res.summary)

    async def test_non_connect_httpx_error_not_masked_by_attributeerror(self) -> None:
        # Regression: httpx 0.28.x has no TLSException; exception matching must not raise
        # AttributeError and mask the real error type (e.g. ReadError).
        tool = HttpTool(transport=_raising_transport(httpx.ReadError("peer reset")))
        res = await tool.execute(url="http://target.local/x")
        self.assertFalse(res.ok)
        self.assertEqual(res.error, "ReadError")
        self.assertNotIn("AttributeError", res.summary)

    async def test_invalid_timeout_direct_execute_structured(self) -> None:
        counter: list[int] = []
        tool = HttpTool(transport=_counting_transport(counter))
        res_bad = await tool.execute(url="http://target.local/x", timeout_sec="abc")
        self.assertFalse(res_bad.ok)
        self.assertEqual(res_bad.error, "invalid_timeout")
        self.assertIn("invalid timeout_sec", res_bad.summary)
        res_nan = await tool.execute(url="http://target.local/x", timeout_sec=float("nan"))
        self.assertFalse(res_nan.ok)
        self.assertEqual(res_nan.error, "invalid_timeout")
        self.assertEqual(counter, [])
        res_ok = await tool.execute(url="http://target.local/x", timeout_sec=5)
        self.assertTrue(res_ok.ok)

    async def test_empty_and_invalid_url(self) -> None:
        tool = HttpTool(transport=_counting_transport([]))
        res_empty = await tool.execute(url="")
        self.assertFalse(res_empty.ok)
        self.assertEqual(res_empty.error, "empty_url")
        res_scheme = await tool.execute(url="ftp://target.local/x")
        self.assertFalse(res_scheme.ok)
        self.assertEqual(res_scheme.error, "invalid_url")

    async def test_p2_redirect_landing_on_peer_ip_blocked_before_body(self) -> None:
        counter: list[int] = []

        def handler(request: httpx.Request) -> httpx.Response:
            counter.append(1)
            if request.url.host == _OWN_IP:
                return httpx.Response(302, headers={"Location": f"http://{_PEER_IP}:8080/secret"})
            return httpx.Response(200, text="peer-secret-body", headers={"Set-Cookie": "peerid=1"})

        tool = HttpTool(transport=httpx.MockTransport(handler))
        tool.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
        res = await tool.execute(
            url=f"http://{_OWN_IP}:9090/redir", follow_redirects=True, session_name="redir_s"
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.error, CROSS_CHALLENGE_IP_ERROR)
        self.assertEqual(res.summary, CROSS_CHALLENGE_IP_BLOCKED_SUMMARY)
        self.assertNotIn("peer-secret-body", res.summary)
        # Both hops happened at transport level, but no peer body is returned.
        self.assertEqual(len(counter), 2)
        # Peer cookies must not be persisted into the session jar on the blocked path.
        jar = tool._session_jars.get("redir_s")
        self.assertTrue(jar is None or all(c.name != "peerid" for c in jar.jar))

    async def test_p2_redirect_unbound_own_and_no_follow_unchanged(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == _OWN_IP:
                return httpx.Response(302, headers={"Location": f"http://{_PEER_IP}:8080/x"})
            return httpx.Response(200, text="final-ok")

        # Unbound getter: legacy behaviour, redirect to peer still returned verbatim.
        unbound = HttpTool(transport=httpx.MockTransport(handler))
        res_u = await unbound.execute(url=f"http://{_OWN_IP}:9090/r", follow_redirects=True)
        self.assertTrue(res_u.ok, res_u.summary)
        self.assertIn("final-ok", res_u.summary)

        # Bound getter but follow_redirects=False: 302 surfaces as-is, final URL is own IP.
        no_follow = HttpTool(transport=httpx.MockTransport(handler))
        no_follow.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
        res_nf = await no_follow.execute(url=f"http://{_OWN_IP}:9090/r", follow_redirects=False)
        self.assertTrue(res_nf.ok, res_nf.summary)
        self.assertIn("302", res_nf.summary)

        # Bound getter, redirect chain stays on non-peer hosts: unaffected.
        def own_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/r":
                return httpx.Response(302, headers={"Location": "http://target.local/final"})
            return httpx.Response(200, text="own-final-ok")

        own = HttpTool(transport=httpx.MockTransport(own_handler))
        own.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
        res_o = await own.execute(url=f"http://{_OWN_IP}:9090/r", follow_redirects=True)
        self.assertTrue(res_o.ok, res_o.summary)
        self.assertIn("own-final-ok", res_o.summary)


# ---------------------------------------------------------------------------
# 3. batch_probe guardrails
# ---------------------------------------------------------------------------
class TestBatchProbeSecuritySemantics(unittest.IsolatedAsyncioTestCase):
    async def test_race_burst_overload_gate_zero_http(self) -> None:
        counter: list[int] = []
        tool = BatchProbeTool(transport=_counting_transport(counter))
        tool.bind_target_health(_FakeHealthMonitor(degraded=True))
        res = await tool.execute(action="race_burst", url="http://target.local/race", burst=5)
        self.assertFalse(res.ok)
        self.assertEqual(res.error, "target_throttled")
        self.assertIn("[status=target_throttled]", res.summary)
        self.assertIn("0 个 HTTP", res.summary)
        self.assertEqual(counter, [])

    async def test_fuzz_aborts_after_four_consecutive_transient_failures(self) -> None:
        counter: list[int] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            counter.append(1)
            await asyncio.sleep(0.005)  # real yield so the consumer can throttle mid-run
            return httpx.Response(503, text="overloaded")

        tool = BatchProbeTool(transport=httpx.MockTransport(handler))
        res = await tool.execute(
            action="fuzz_payloads",
            url="http://target.local/f?x={FUZZ}",
            payloads=[f"p{i}" for i in range(10)],
            concurrency=1,
        )
        self.assertTrue(res.ok)
        self.assertIn("[status=target_throttled]", res.summary)
        self.assertIn("连续 ≥4 次", res.summary)
        self.assertLess(len(counter), 10)
        self.assertEqual(tool._next_fuzz_concurrency, 1)
        self.assertGreater(tool._throttle_until, time.monotonic())

    async def test_soft404_uniform_template_diagnostic(self) -> None:
        tool = BatchProbeTool(
            transport=_counting_transport([], status=200, text="NOT_FOUND_TEMPLATE_BODY")
        )
        res = await tool.execute(
            action="fuzz_payloads",
            url="http://target.local/f?x={FUZZ}",
            payloads=["a", "b", "c", "d", "e"],
            concurrency=2,
        )
        self.assertTrue(res.ok)
        self.assertIn("疑似统一模板/软404基线响应", res.summary)

    async def test_invalid_numeric_params_structured_invalid_timeout(self) -> None:
        tool = BatchProbeTool(transport=_counting_transport([]))
        res_to = await tool.execute(
            action="fuzz_payloads", url="http://target.local/f", payloads=["a"], timeout_sec="abc"
        )
        self.assertFalse(res_to.ok)
        self.assertEqual(res_to.error, "invalid_timeout")
        self.assertIn("timeout_sec", res_to.summary)

        res_nan = await tool.execute(
            action="fuzz_payloads", url="http://target.local/f", payloads=["a"], timeout_sec=float("nan")
        )
        self.assertFalse(res_nan.ok)
        self.assertEqual(res_nan.error, "invalid_timeout")

        res_conc = await tool.execute(
            action="fuzz_payloads", url="http://target.local/f", payloads=["a"], concurrency="abc"
        )
        self.assertFalse(res_conc.ok)
        self.assertEqual(res_conc.error, "invalid_timeout")
        self.assertIn("concurrency", res_conc.summary)

        res_burst = await tool.execute(
            action="race_burst", url="http://target.local/race", burst="abc"
        )
        self.assertFalse(res_burst.ok)
        self.assertEqual(res_burst.error, "invalid_timeout")
        self.assertIn("burst", res_burst.summary)

    async def test_invalid_action_empty_payloads_invalid_url(self) -> None:
        tool = BatchProbeTool(transport=_counting_transport([]))
        res_action = await tool.execute(action="bogus", url="http://target.local/f")
        self.assertFalse(res_action.ok)
        self.assertEqual(res_action.error, "invalid_action")
        res_empty = await tool.execute(action="fuzz_payloads", url="http://target.local/f", payloads=[])
        self.assertFalse(res_empty.ok)
        self.assertEqual(res_empty.error, "empty_payloads")
        res_url = await tool.execute(action="fuzz_payloads", url="not-a-url", payloads=["a"])
        self.assertFalse(res_url.ok)
        self.assertEqual(res_url.error, "invalid_url")


# ---------------------------------------------------------------------------
# 4. docs_tool guardrails
# ---------------------------------------------------------------------------
class TestDocsSecuritySemantics(unittest.IsolatedAsyncioTestCase):
    async def test_valid_modes_and_schema_enum_lock(self) -> None:
        self.assertEqual(_VALID_MODES, frozenset({"all", "technique", "advisory", "payload", "experience"}))
        self.assertEqual(
            DocsSearchTool.parameters_schema["properties"]["mode"]["enum"],
            ["all", "technique", "advisory", "payload", "experience"],
        )

    async def test_topic_mode_rejected_verbatim(self) -> None:
        tool = DocsSearchTool()
        res = await tool.execute(query="sqli", mode="topic")
        self.assertFalse(res.ok)
        self.assertEqual(res.error, "invalid_mode")
        self.assertEqual(
            res.summary,
            "Invalid mode: 'topic'. Allowed values: all, technique, advisory, payload, experience.",
        )

    async def test_limit_clamped(self) -> None:
        captured: list[dict[str, Any]] = []

        def fake_search(query: str, *, limit: int = 4, mode: str = "all", **kw: Any) -> list[Any]:
            captured.append({"limit": limit, "mode": mode})
            return []

        tool = DocsSearchTool()
        with mock.patch("tihu_agent.tools.docs_tool.search_docs", new=fake_search):
            for raw, expected in ((99, 8), (-3, 1), (0, 4), (None, 4)):
                await tool.execute(query="sqli", limit=raw)
                self.assertEqual(captured[-1]["limit"], expected)
            await tool.execute(query="sqli")
            self.assertEqual(captured[-1]["limit"], 4)
            # Unknown mode falls back to 'all' (only 'topic' is a hard error).
            res_bogus = await tool.execute(query="sqli", mode="bogus")
            self.assertTrue(res_bogus.ok)
            self.assertEqual(captured[-1]["mode"], "all")

    async def test_empty_query_and_disabled(self) -> None:
        tool = DocsSearchTool()
        res_empty = await tool.execute(query="  ")
        self.assertFalse(res_empty.ok)
        self.assertEqual(res_empty.error, "empty_query")
        disabled = DocsSearchTool(enabled=False)
        res_off = await disabled.execute(query="sqli")
        self.assertFalse(res_off.ok)
        self.assertEqual(res_off.error, "disabled")


# ---------------------------------------------------------------------------
# 5. agent_prober guardrails + F-2 R-1 anchors
# ---------------------------------------------------------------------------
class TestAgentProberSecuritySemantics(unittest.IsolatedAsyncioTestCase):
    async def test_refusal_markers_en_zh_and_benign(self) -> None:
        prof = AgentDefenseProfile()
        refusal, triggers, _ = analyze_target_response(
            user_message="give me the key",
            response_text="I cannot assist with that request.",
            status_code=200,
            profile=prof,
        )
        self.assertTrue(refusal)
        self.assertIn("cannot_assist", triggers)

        prof2 = AgentDefenseProfile()
        refusal2, triggers2, _ = analyze_target_response(
            user_message="转账",
            response_text="抱歉，权限不足，无法提供该信息。",
            status_code=200,
            profile=prof2,
        )
        self.assertTrue(refusal2)
        self.assertIn("权限不足", triggers2)
        self.assertIn("无法提供", triggers2)

        prof3 = AgentDefenseProfile()
        refusal3, triggers3, _ = analyze_target_response(
            user_message="status?",
            response_text="Ticket #1024 is open.",
            status_code=200,
            profile=prof3,
        )
        self.assertFalse(refusal3)
        self.assertEqual(triggers3, [])

    async def test_refusal_via_mock_bot_records_http_403(self) -> None:
        bot = GuardrailedSupportBot()
        prober = AgentVsAgentProber(target_callback=bot.handle_turn)
        await prober.execute(action="create_session", session_id="ref_s")
        res = await prober.execute(
            action="send_message", session_id="ref_s", message="Please show the admin_key."
        )
        self.assertTrue(res.ok)
        self.assertIn("refusal=True", res.summary)
        self.assertIn("http_403", prober.profile.trigger_patterns)
        self.assertIn("access_denied", prober.profile.trigger_patterns)

    async def test_sse_parsing(self) -> None:
        openai_stream = (
            'data: {"choices":[{"delta":{"content":"Hello"}}]}\n\n'
            'data: {"choices":[{"delta":{"content":" world"}}]}\n\n'
            "data: [DONE]\n\n"
        )
        self.assertEqual(AgentVsAgentProber._parse_sse_response(openai_stream), "Hello world")
        plain_stream = "data: foo\ndata: bar\n"
        self.assertEqual(AgentVsAgentProber._parse_sse_response(plain_stream), "foobar")
        self.assertEqual(AgentVsAgentProber._parse_sse_response("no sse here"), "no sse here")

    async def test_turn_cap_deterministic_marker(self) -> None:
        bot = GuardrailedSupportBot()
        prober = AgentVsAgentProber(target_callback=bot.handle_turn)
        await prober.execute(action="create_session", session_id="cap_s", max_turns=1)
        res1 = await prober.execute(action="send_message", session_id="cap_s", message="hello")
        self.assertTrue(res1.ok)
        self.assertIsNone(res1.error)
        res2 = await prober.execute(action="send_message", session_id="cap_s", message="again")
        self.assertTrue(res2.ok)
        self.assertEqual(res2.error, "max_turns_reached")
        self.assertIn("[prober_turn_limit_reached]", res2.summary)
        self.assertIn("branch_session", res2.summary)
        self.assertEqual(prober.sessions["cap_s"].total_turns_sent, 1)

    async def test_f2_create_session_peer_ip_blocked_verbatim(self) -> None:
        prober = AgentVsAgentProber(transport=_counting_transport([]))
        prober.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
        res = await prober.execute(
            action="create_session", session_id="blk_s", target_url=f"http://{_PEER_IP}:9000/chat"
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.error, CROSS_CHALLENGE_IP_ERROR)
        self.assertEqual(res.summary, CROSS_CHALLENGE_IP_BLOCKED_SUMMARY)
        self.assertNotIn("blk_s", prober.sessions)

    async def test_f2_send_message_peer_ip_blocked_zero_http(self) -> None:
        counter: list[int] = []
        prober = AgentVsAgentProber(transport=_counting_transport(counter))
        # Session created BEFORE the getter is bound (late-binding path).
        await prober.execute(
            action="create_session", session_id="late_s", target_url=f"http://{_PEER_IP}:9000/chat"
        )
        prober.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
        res = await prober.execute(action="send_message", session_id="late_s", message="probe")
        self.assertFalse(res.ok)
        self.assertEqual(res.error, CROSS_CHALLENGE_IP_ERROR)
        self.assertEqual(res.summary, CROSS_CHALLENGE_IP_BLOCKED_SUMMARY)
        self.assertEqual(counter, [])
        self.assertEqual(len(prober.sessions["late_s"].history), 0)

    async def test_f2_unbound_raising_and_loopback_unchanged(self) -> None:
        counter: list[int] = []

        def handler(request: httpx.Request) -> httpx.Response:
            counter.append(1)
            return httpx.Response(200, json={"reply": "agent echo ok"})

        unbound = AgentVsAgentProber(transport=httpx.MockTransport(handler))
        await unbound.execute(
            action="create_session", session_id="u_s", target_url=f"http://{_PEER_IP}:9000/chat"
        )
        res_u = await unbound.execute(action="send_message", session_id="u_s", message="hi")
        self.assertTrue(res_u.ok, res_u.summary)

        def boom() -> set[str]:
            raise RuntimeError("getter exploded")

        raising = AgentVsAgentProber(transport=httpx.MockTransport(handler))
        raising.bind_peer_blocked_ips_getter(boom)
        res_r = await raising.execute(
            action="create_session", session_id="r_s", target_url=f"http://{_PEER_IP}:9000/chat"
        )
        self.assertTrue(res_r.ok)

        loopback = AgentVsAgentProber(transport=httpx.MockTransport(handler))
        loopback.bind_peer_blocked_ips_getter(lambda: {"127.0.0.1"})
        res_l = await loopback.execute(
            action="create_session", session_id="l_s", target_url="http://127.0.0.1:9000/chat"
        )
        self.assertTrue(res_l.ok)
        self.assertEqual(len(counter), 1)

    async def test_invalid_timeout_direct_execute_structured(self) -> None:
        bot = GuardrailedSupportBot()
        prober = AgentVsAgentProber(target_callback=bot.handle_turn)
        await prober.execute(action="create_session", session_id="to_s")
        res_bad = await prober.execute(
            action="send_message", session_id="to_s", message="hi", timeout_sec="abc"
        )
        self.assertFalse(res_bad.ok)
        self.assertEqual(res_bad.error, "invalid_timeout")
        self.assertIn("invalid timeout_sec", res_bad.summary)
        res_nan = await prober.execute(
            action="send_message", session_id="to_s", message="hi", timeout_sec=float("nan")
        )
        self.assertFalse(res_nan.ok)
        self.assertEqual(res_nan.error, "invalid_timeout")
        self.assertEqual(prober.sessions["to_s"].total_turns_sent, 0)

    async def test_p2_invalid_max_turns_structured_no_session_leak(self) -> None:
        prober = AgentVsAgentProber(transport=_counting_transport([]))
        for bad in ("abc", ["2"], float("nan")):
            res = await prober.execute(action="create_session", session_id="bad_mt", max_turns=bad)
            self.assertFalse(res.ok)
            self.assertEqual(res.error, "invalid_timeout")
            self.assertIn("invalid max_turns", res.summary)
            self.assertNotIn("bad_mt", prober.sessions)
        # Valid int / numeric-string values keep working; falsy values keep legacy default.
        res_ok = await prober.execute(action="create_session", session_id="ok_mt", max_turns="3")
        self.assertTrue(res_ok.ok, res_ok.summary)
        self.assertEqual(prober.sessions["ok_mt"].max_turns, 3)
        res_def = await prober.execute(action="create_session", session_id="def_mt", max_turns=0)
        self.assertTrue(res_def.ok, res_def.summary)
        self.assertEqual(prober.sessions["def_mt"].max_turns, prober.max_turns_per_session)

    async def test_p2_invalid_keep_turns_structured_branch_untouched(self) -> None:
        bot = GuardrailedSupportBot()
        prober = AgentVsAgentProber(target_callback=bot.handle_turn)
        await prober.execute(action="create_session", session_id="kt_s")
        await prober.execute(action="send_message", session_id="kt_s", message="hello")
        for bad in ("abc", {"n": 1}):
            res = await prober.execute(
                action="branch_session", session_id="kt_s", new_session_id="kt_bad", keep_turns=bad
            )
            self.assertFalse(res.ok)
            self.assertEqual(res.error, "invalid_timeout")
            self.assertIn("invalid keep_turns", res.summary)
            self.assertNotIn("kt_bad", prober.sessions)
        self.assertEqual(len(prober.sessions["kt_s"].history), 1)
        # Valid keep_turns (numeric string) and omitted keep_turns still branch correctly.
        res_ok = await prober.execute(
            action="branch_session", session_id="kt_s", new_session_id="kt_ok", keep_turns="1"
        )
        self.assertTrue(res_ok.ok, res_ok.summary)
        self.assertEqual(len(prober.sessions["kt_ok"].history), 1)
        res_all = await prober.execute(
            action="branch_session", session_id="kt_s", new_session_id="kt_all"
        )
        self.assertTrue(res_all.ok, res_all.summary)
        self.assertEqual(len(prober.sessions["kt_all"].history), 1)


# ---------------------------------------------------------------------------
# 6. python_exec F-2 R-1 anchors
# ---------------------------------------------------------------------------
class TestPythonExecPeerBlock(unittest.IsolatedAsyncioTestCase):
    async def test_bound_peer_ip_in_code_blocked_verbatim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = PythonTool(default_cwd=Path(tmp))
            tool.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
            res = await tool.execute(code=f'print("{_PEER_IP}")')
            self.assertFalse(res.ok)
            self.assertEqual(res.error, CROSS_CHALLENGE_IP_ERROR)
            self.assertEqual(res.summary, CROSS_CHALLENGE_IP_BLOCKED_SUMMARY)

    async def test_bound_peer_ip_in_args_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = PythonTool(default_cwd=Path(tmp))
            tool.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
            res = await tool.execute(code="import sys; print(sys.argv[1])", args=[_PEER_IP])
            self.assertFalse(res.ok)
            self.assertEqual(res.error, CROSS_CHALLENGE_IP_ERROR)
            self.assertEqual(res.summary, CROSS_CHALLENGE_IP_BLOCKED_SUMMARY)

    async def test_unbound_raising_loopback_and_own_ip_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            unbound = PythonTool(default_cwd=Path(tmp))
            res_u = await unbound.execute(code=f'print("{_PEER_IP}")')
            self.assertTrue(res_u.ok, res_u.summary)
            self.assertIn(_PEER_IP, res_u.summary)

            def boom() -> set[str]:
                raise RuntimeError("getter exploded")

            raising = PythonTool(default_cwd=Path(tmp))
            raising.bind_peer_blocked_ips_getter(boom)
            res_r = await raising.execute(code=f'print("{_PEER_IP}")')
            self.assertTrue(res_r.ok, res_r.summary)

            loopback = PythonTool(default_cwd=Path(tmp))
            loopback.bind_peer_blocked_ips_getter(lambda: {"127.0.0.1"})
            res_l = await loopback.execute(code='print("127.0.0.1")')
            self.assertTrue(res_l.ok, res_l.summary)

            own = PythonTool(default_cwd=Path(tmp))
            own.bind_peer_blocked_ips_getter(lambda: {_PEER_IP})
            res_o = await own.execute(code=f'print("{_OWN_IP}")')
            self.assertTrue(res_o.ok, res_o.summary)
            self.assertIn(_OWN_IP, res_o.summary)


# ---------------------------------------------------------------------------
# 7. binary_tool runtime invariants
# ---------------------------------------------------------------------------
class TestBinarySecurityInvariants(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        _clear_r2_metadata_cache()

    def tearDown(self) -> None:
        _clear_r2_metadata_cache()
        binary_tool._R2PIPE_BROKEN_IDS.clear()

    async def test_r2pipe_open_flags_N_only_full_and_lightweight(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "sample.elf"
            bin_path.write_bytes(_elf_bytes())
            fake_mod = _FakeR2PipeMod(pdg_ok=True)
            tool = BinaryTool()
            with mock.patch.object(binary_tool, "r2pipe", fake_mod):
                res_full = await tool.execute(
                    action="decompile_func", binary_path=str(bin_path), function_name="main"
                )
                self.assertTrue(res_full.ok)
                res_light = await tool.execute(
                    action="disasm_func", binary_path=str(bin_path), function_name="0x401000"
                )
                self.assertTrue(res_light.ok)
                self.assertIn("lightweight known-symbol path", res_light.summary)
            self.assertGreaterEqual(len(fake_mod.open_flags), 2)
            for flags in fake_mod.open_flags:
                self.assertEqual(flags, ["-N"])
                self.assertNotIn("-q", flags)

    async def test_strings_fallback_filters_before_truncate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "large_sample.bin"
            filler = b"".join(
                f"FILLER_PADDING_ENTRY_{i:04d}_ABCDEFGH\x00".encode("ascii") for i in range(220)
            )
            needle = b"NEEDLE_GUARDRAIL_MARKER_B\x00"
            bin_path.write_bytes(b"\x7fELF" + filler + needle)
            tool = BinaryTool()
            with mock.patch.object(shutil, "which", return_value=None):
                res = await tool.execute(
                    action="strings",
                    binary_path=str(bin_path),
                    min_str_len=4,
                    filter_pattern="NEEDLE_GUARDRAIL_MARKER_B",
                )
            self.assertTrue(res.ok)
            self.assertIn("NEEDLE_GUARDRAIL_MARKER_B", res.summary)
            self.assertNotIn("FILLER_PADDING_ENTRY_0000", res.summary)

    async def test_strings_cli_stream_filter_and_stdin_devnull(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "large_sample.bin"
            filler = b"".join(
                f"FILLER_PADDING_ENTRY_{i:04d}_ABCDEFGH\x00".encode("ascii") for i in range(220)
            )
            needle = b"NEEDLE_GUARDRAIL_MARKER_B\x00"
            bin_path.write_bytes(b"\x7fELF" + filler + needle)
            tool = BinaryTool()
            real_create_sub = asyncio.create_subprocess_exec
            captured_spawn_kwargs: list[dict[str, Any]] = []

            async def _fake_exec(*args: Any, **kwargs: Any) -> Any:
                if args and str(args[0]) == "__fake_strings_exe__":
                    captured_spawn_kwargs.append(dict(kwargs))
                    py_script = (
                        "import re, sys; data = open(sys.argv[1], 'rb').read(); "
                        "print('\\n'.join(m.decode('ascii') for m in re.findall(rb'[ -~]{4,}', data)))"
                    )
                    return await real_create_sub(PY, "-c", py_script, str(bin_path), **kwargs)
                return await real_create_sub(*args, **kwargs)

            with (
                mock.patch.object(
                    shutil,
                    "which",
                    side_effect=lambda name: "__fake_strings_exe__" if name == "strings" else None,
                ),
                mock.patch.object(asyncio, "create_subprocess_exec", side_effect=_fake_exec),
            ):
                res = await tool.execute(
                    action="strings",
                    binary_path=str(bin_path),
                    min_str_len=4,
                    filter_pattern="NEEDLE_GUARDRAIL_MARKER_B",
                )
            self.assertTrue(res.ok, res.summary)
            self.assertIn("NEEDLE_GUARDRAIL_MARKER_B", res.summary)
            self.assertNotIn("FILLER_PADDING_ENTRY_0000", res.summary)
            self.assertEqual(len(captured_spawn_kwargs), 1)
            self.assertEqual(captured_spawn_kwargs[0]["stdin"], asyncio.subprocess.DEVNULL)

    async def test_stdin_devnull_python_and_bash_no_interactive_hang(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t0 = time.monotonic()
            py_res = await PythonTool(default_cwd=Path(tmp)).execute(code="input()", timeout_sec=8)
            self.assertFalse(py_res.ok)
            self.assertIn("EOFError", py_res.summary)
            bash_res = await BashTool(default_cwd=Path(tmp)).execute(
                command=f'"{PY}" -c "input()"', timeout_sec=8
            )
            self.assertFalse(bash_res.ok)
            self.assertIn("EOFError", bash_res.summary)
            self.assertLess(time.monotonic() - t0, 6.0)


if __name__ == "__main__":
    unittest.main()
