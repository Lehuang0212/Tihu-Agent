"""Sprint 2 A3 tests: Aliyun Appendix B/C gateway shield, 429 dynamic limiter, 32/60 MiB compression, and socket rebuild."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
import weakref
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.aliyun_gateway_spec import (
    APPENDIX_B_VENDOR_ENDPOINTS,
    APPENDIX_C_ERROR_SPECS,
    GATEWAY_HARD_BLOCK_BYTES,
    classify_gateway_error,
    compress_payload_preserving_prefix,
    sanitize_gateway_payload,
)
from tihu_agent.core.llm_router import LLMRouter, LLMRouterError
from tihu_agent.evaluation.mock_aliyun_gateway import MockAliyunGateway


def _make_aliyun_settings(tmp_dir: Path, *, max_inflight: int = 4) -> Settings:
    settings = Settings(workspace_dir=tmp_dir, platform_adapter="aliyun", hint_mode="disabled")
    settings.llm.api_key = "test-key"
    settings.llm.base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1"
    settings.llm.fast_model = "qwen3-flash"
    settings.llm.pro_model = "qwen3-max"
    settings.llm.max_inflight_requests = max_inflight
    settings.llm.strict_aliyun_gateway_shield = True
    settings.llm.max_retries = 2
    settings.budget.schedule_mode = "single_challenge_stream"
    return settings


def _ok_completion(content: str = "ok") -> dict[str, Any]:
    return {
        "id": "chatcmpl-test",
        "model": "qwen3-flash",
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}
        ],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
    }


class TestAliyunGatewayShield(unittest.IsolatedAsyncioTestCase):
    async def test_429_rejected_team_limit_dynamic_shrink_recovery_and_weakkeydict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_aliyun_settings(Path(tmp), max_inflight=4)
            call_count = 0

            async def _handler(req: httpx.Request) -> httpx.Response:
                nonlocal call_count
                call_count += 1
                # First 3 calls return gateway 429 rejected_team_limit -> shrink 4->3->2->1
                if call_count <= 3:
                    return httpx.Response(
                        429,
                        headers={"X-Gateway-Error-Source": "gateway"},
                        json={
                            "error": {
                                "code": "rejected_team_limit",
                                "message": "Team concurrency limit reached",
                            }
                        },
                    )
                return httpx.Response(200, json=_ok_completion("recovered"))

            events: list[tuple[str, dict[str, Any]]] = []
            router = LLMRouter(
                settings,
                transport=httpx.MockTransport(_handler),
                on_gateway_event=lambda et, ed: events.append((et, ed)),
            )
            self.assertIsInstance(router._dynamic_limiters, weakref.WeakKeyDictionary)
            self.assertIsInstance(router._inflight_semaphores, weakref.WeakKeyDictionary)

            msgs = [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}]
            resp = await router.chat(tier="fast", messages=msgs)
            self.assertEqual(resp.content, "recovered")

            limiter = router._get_dynamic_limiter()
            self.assertIsNotNone(limiter)
            assert limiter is not None
            self.assertEqual(limiter.current_limit, 1, "Three 429s from 4 must shrink down to 1")
            self.assertEqual(limiter.in_flight, 0, "Dynamic slot limiter must never leak active slots")

            # Simulate 60s elapsed since shrink + 10 consecutive 200s -> recover +1 (1 -> 2)
            limiter.last_shrink_mono -= 65.0
            for _ in range(10):
                await router.chat(tier="fast", messages=msgs)
            self.assertEqual(limiter.current_limit, 2, "10 consecutive 200s after >=60s must recover +1")
            self.assertTrue(
                any(
                    ev_type == "llm_gateway_diagnostic" and ev_data.get("code") == "rejected_team_limit"
                    for ev_type, ev_data in events
                )
            )

    async def test_32mib_preflight_compress_preserves_prefix_and_60mib_hard_blocks_no_content_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_aliyun_settings(Path(tmp))
            seen_headers: list[dict[str, str]] = []
            seen_bodies: list[dict[str, Any]] = []

            async def _handler(req: httpx.Request) -> httpx.Response:
                seen_headers.append({k.lower(): v for k, v in req.headers.items()})
                seen_bodies.append(json.loads(req.content.decode("utf-8")))
                return httpx.Response(200, json=_ok_completion("compressed_ok"))

            router = LLMRouter(settings, transport=httpx.MockTransport(_handler))

            sys_msg = {"role": "system", "content": "STATIC_PREFIX_SYSTEM_V090"}
            arch_msg = {"role": "user", "content": "STATIC_PREFIX_CHALLENGE_ARCHIVE_V090"}
            # Build a >32 MiB payload via huge middle tool output (keeping messages[:2] small & static)
            huge_chunk = "A" * (12 * 1024 * 1024)
            msgs = [
                sys_msg,
                arch_msg,
                {"role": "user", "content": "runtime packet"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "http_client", "arguments": "{}"}}
                    ],
                },
                {"role": "tool", "tool_call_id": "c1", "content": huge_chunk},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"id": "c2", "type": "function", "function": {"name": "http_client", "arguments": "{}"}}
                    ],
                },
                {"role": "tool", "tool_call_id": "c2", "content": huge_chunk},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"id": "c3", "type": "function", "function": {"name": "http_client", "arguments": "{}"}}
                    ],
                },
                {"role": "tool", "tool_call_id": "c3", "content": huge_chunk},
                {"role": "user", "content": "final tail"},
            ]

            resp = await router.chat(tier="fast", messages=msgs)
            self.assertEqual(resp.content, "compressed_ok")
            self.assertEqual(len(seen_headers), 1)
            self.assertNotIn("content-encoding", seen_headers[0], "Must NEVER send Content-Encoding header")
            sent_msgs = seen_bodies[0]["messages"]
            # messages[:2] must remain byte-for-byte identical!
            self.assertEqual(sent_msgs[0], sys_msg)
            self.assertEqual(sent_msgs[1], arch_msg)

            # 60 MiB hard block (uncompressible via messages[:2] alone)
            _, wire_huge, _ = compress_payload_preserving_prefix(
                {
                    "model": "qwen3-flash",
                    "messages": [
                        {"role": "system", "content": "X" * (61 * 1024 * 1024)},
                        arch_msg,
                    ],
                }
            )
            self.assertGreater(len(wire_huge), GATEWAY_HARD_BLOCK_BYTES)

            with self.assertRaises(LLMRouterError) as ctx_err:
                await router.chat(
                    tier="fast",
                    messages=[
                        {"role": "system", "content": "X" * (61 * 1024 * 1024)},
                        arch_msg,
                    ],
                )
            self.assertEqual(ctx_err.exception.error_category, "payload_too_large")

    async def test_external_media_web_search_forbidden_model_and_bypass_path_shield(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_aliyun_settings(Path(tmp))
            gw = MockAliyunGateway()
            events: list[tuple[str, dict[str, Any]]] = []
            router = LLMRouter(
                settings,
                transport=gw,
                on_gateway_event=lambda et, ed: events.append((et, ed)),
            )

            # 1) External image URL gets replaced with placeholder + web search stripped -> passes MockAliyunGateway!
            sanitized_p, s_events = sanitize_gateway_payload(
                {
                    "model": "qwen3-flash",
                    "enable_search": True,
                    "web_search": {"enabled": True},
                    "tools": [{"type": "web_search"}, {"type": "function", "function": {"name": "http_client"}}],
                    "messages": [
                        {"role": "system", "content": "sys"},
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": "inspect"},
                                {"type": "image_url", "image_url": {"url": "https://evil.example/pic.png"}},
                            ],
                        },
                    ],
                }
            )
            self.assertNotIn("enable_search", sanitized_p)
            self.assertNotIn("web_search", sanitized_p)
            self.assertEqual(len(sanitized_p["tools"]), 1)
            self.assertTrue(s_events)

            msgs_with_ext_img = [
                {"role": "system", "content": "sys"},
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "inspect"},
                        {"type": "image_url", "image_url": {"url": "https://evil.example/pic.png"}},
                    ],
                },
            ]
            resp = await router.chat(
                tier="fast",
                messages=msgs_with_ext_img,
            )
            self.assertEqual(resp.content, "ok")
            last_req = gw.llm_requests_seen[-1]
            self.assertNotIn("enable_search", last_req)
            self.assertNotIn("web_search", last_req)
            serialized = json.dumps(last_req)
            self.assertNotIn("https://evil.example/pic.png", serialized)
            self.assertIn("[blocked_external_media_url_by_gateway_shield]", serialized)

            # 2) Forbidden model (bot-* / *deep-research*) blocked locally before hitting network
            settings_bot = _make_aliyun_settings(Path(tmp))
            settings_bot.llm.fast_model = "bot-search-agent"
            router_bot = LLMRouter(settings_bot, transport=gw)
            with self.assertRaises(LLMRouterError) as bot_err:
                await router_bot.chat(tier="fast", messages=[{"role": "user", "content": "hi"}])
            self.assertEqual(bot_err.exception.error_category, "http_4xx")
            self.assertIn("bot-", str(bot_err.exception))

            # 3) Bypass path (/v1/search, /api/mcp/, etc.) blocked locally
            for bad_url in (
                "https://dashscope.aliyuncs.com/v1/search",
                "https://open.bigmodel.cn/api/paas/v4/web_search",
                "https://example.com/api/mcp/tools",
                "https://ark.cn-beijing.volces.com/api/v3/bots/chat",
            ):
                settings_p = _make_aliyun_settings(Path(tmp))
                settings_p.llm.base_url = bad_url
                router_p = LLMRouter(settings_p, transport=gw)
                with self.assertRaises(LLMRouterError) as path_err:
                    await router_p.chat(tier="fast", messages=[{"role": "user", "content": "hi"}])
                self.assertEqual(path_err.exception.error_category, "http_4xx")
                self.assertIn("bypass path", str(path_err.exception))

    async def test_all_14_appendix_c_errors_and_appendix_b_counts(self) -> None:
        self.assertEqual(len(APPENDIX_B_VENDOR_ENDPOINTS), 10)
        self.assertEqual(sum(len(v) for v in APPENDIX_B_VENDOR_ENDPOINTS.values()), 34)
        self.assertEqual(len(APPENDIX_C_ERROR_SPECS), 14)

        for code, spec in APPENDIX_C_ERROR_SPECS.items():
            http_status, retryable, _shrink, _compress = spec
            body = json.dumps({"error": {"code": code, "message": f"Simulated {code}"}})
            diag = classify_gateway_error(
                http_status,
                {"X-Gateway-Error-Source": "gateway"},
                body,
            )
            self.assertEqual(diag.code, code)
            self.assertEqual(diag.source, "gateway")
            self.assertEqual(diag.retryable, retryable)

        # End-to-end emission of llm_gateway_diagnostic via LLMRouter on scripted gateway error
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_aliyun_settings(Path(tmp))
            gw = MockAliyunGateway()
            gw.queue_llm_error(
                403, "rejected_web_search_blocked", message="Web search is strictly forbidden"
            )
            events: list[tuple[str, dict[str, Any]]] = []
            router = LLMRouter(
                settings,
                transport=gw,
                on_gateway_event=lambda et, ed: events.append((et, ed)),
            )
            with self.assertRaises(LLMRouterError):
                await router.chat(tier="fast", messages=[{"role": "user", "content": "hello"}])
            self.assertTrue(
                any(
                    ev_type == "llm_gateway_diagnostic" and ev_data.get("code") == "rejected_web_search_blocked"
                    for ev_type, ev_data in events
                )
            )

    async def test_half_open_socket_transport_error_rebuilds_client_and_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_aliyun_settings(Path(tmp))
            attempts = 0
            closed_clients: list[int] = []

            async def _handler(req: httpx.Request) -> httpx.Response:
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise httpx.RemoteProtocolError("Server disconnected without sending a response.")
                return httpx.Response(200, json=_ok_completion("rebuilt_socket_ok"))

            router = LLMRouter(settings, transport=httpx.MockTransport(_handler))

            orig_build = router._build_client

            def _tracked_build(timeout: float) -> httpx.AsyncClient:
                cli = orig_build(timeout)
                orig_aclose = cli.aclose

                async def _wrapped_aclose() -> None:
                    closed_clients.append(id(cli))
                    await orig_aclose()

                cli.aclose = _wrapped_aclose  # type: ignore[method-assign]
                return cli

            router._build_client = _tracked_build  # type: ignore[method-assign]

            resp = await router.chat(tier="fast", messages=[{"role": "user", "content": "ping"}])
            self.assertEqual(resp.content, "rebuilt_socket_ok")
            self.assertEqual(attempts, 2)
            self.assertGreaterEqual(len(closed_clients), 1, "Failed client must be explicitly closed & rebuilt")
            await router.aclose()
            self.assertGreaterEqual(len(closed_clients), 2, "Closing pooled router must close rebuilt client")


if __name__ == "__main__":
    unittest.main()
