"""Verify TSecBenchAdapter against real OpenAPI routes, unique_code, and base_url edge cases."""

from __future__ import annotations

import json
import unittest
from typing import Any

import httpx

from tihu_agent.adapters.tsecbench_adapter import (
    TSecBenchAdapter,
    normalize_benchmark_base_url,
)


class _MockTSecBenchState:
    def __init__(self) -> None:
        self.expected_token = "tsec-secret-token"
        self.started: list[str] = []
        self.closed: list[str] = []
        self.submitted: list[tuple[str, str]] = []
        self.hint_requests: int = 0
        self.requests_seen: list[tuple[str, str]] = []


def _build_mock_transport(state: _MockTSecBenchState) -> httpx.MockTransport:
    async def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        bench_hdr = request.headers.get("BENCHMARK_TOKEN", "")
        if auth != f"Bearer {state.expected_token}" or bench_hdr != state.expected_token:
            return httpx.Response(401, json={"error": "unauthorized"})

        path = request.url.path
        query_code = request.url.params.get("unique_code")
        state.requests_seen.append((request.method, str(request.url)))

        if request.method == "GET" and path == "/openapi/v1/challenges":
            return httpx.Response(
                200,
                json={
                    "challenges": [
                        {
                            "unique_code": "xbow-web-001",
                            "title": "Multi-Flag Pivot",
                            "description": "Find 2 flags",
                            "category": "pentest",
                            "tags": ["web", "lateral"],
                            "difficulty": "medium",
                            "points": 200,
                            "total_flags": 2,
                            "solved": False,
                        }
                    ]
                },
            )

        if request.method == "POST" and path == "/openapi/v1/challenges/start":
            if not query_code:
                return httpx.Response(422, json={"detail": "missing unique_code"})
            state.started.append(query_code)
            return httpx.Response(
                200,
                json={
                    "instance_id": "inst-99",
                    "ip": "172.18.0.5",
                    "port": 8080,
                    "connection_info": {"protocol": "http"},
                },
            )

        if request.method == "POST" and path == "/openapi/v1/challenges/submit":
            body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
            code = str(body.get("unique_code") or "")
            flag = str(body.get("flag") or "")
            if code == "xbow-web-001" and flag in ("flag{p1}", "flag{p2}"):
                if (code, flag) not in state.submitted:
                    state.submitted.append((code, flag))
                completed = len(state.submitted) == 2
                return httpx.Response(
                    200,
                    json={
                        "correct": True,
                        "completed": completed,
                        "score_delta": 100.0,
                        "message": "flag accepted",
                    },
                )
            return httpx.Response(
                200,
                json={
                    "correct": False,
                    "completed": False,
                    "score_delta": 0.0,
                    "message": "wrong flag",
                },
            )

        if request.method == "GET" and path == "/openapi/v1/challenges/hint":
            state.hint_requests += 1
            return httpx.Response(
                200,
                json={
                    "hint_id": "h1",
                    "cost_points": 50,
                    "unlocked": True,
                    "content": "Check /internal",
                },
            )

        if request.method == "POST" and path == "/openapi/v1/challenges/close":
            if not query_code:
                return httpx.Response(422, json={"detail": "missing unique_code"})
            state.closed.append(query_code)
            return httpx.Response(200, json={"closed": True})

        return httpx.Response(404, json={"error": f"unexpected route: {request.method} {path}"})

    return httpx.MockTransport(handler)


class TestTSecBenchAdapter(unittest.IsolatedAsyncioTestCase):
    def test_normalize_benchmark_base_url_strips_openapi_suffix(self) -> None:
        self.assertEqual(normalize_benchmark_base_url("http://127.0.0.1:8000/"), "http://127.0.0.1:8000")
        self.assertEqual(
            normalize_benchmark_base_url("http://127.0.0.1:8000/openapi/v1"),
            "http://127.0.0.1:8000",
        )
        self.assertEqual(
            normalize_benchmark_base_url("http://127.0.0.1:8000/openapi/v1/"),
            "http://127.0.0.1:8000",
        )

    async def test_tsecbench_real_openapi_lifecycle_with_prefixed_base_url(self) -> None:
        state = _MockTSecBenchState()
        transport = _build_mock_transport(state)

        # Intentionally pass BENCHMARK_BASE_URL WITH /openapi/v1/ suffix to verify no double prefix
        adapter = TSecBenchAdapter(
            base_url="http://benchmark.local:8000/openapi/v1/",
            token="tsec-secret-token",
            hint_mode="disabled",
            transport=transport,
        )

        chals = await adapter.list_challenges()
        self.assertEqual(len(chals), 1)
        self.assertEqual(chals[0].challenge_id, "xbow-web-001")
        self.assertEqual(chals[0].category, "pentest_lateral_cloud")
        self.assertEqual(chals[0].total_flags, 2)
        self.assertIn("unique_code", adapter.last_sample_keys)

        inst = await adapter.start_challenge("xbow-web-001")
        self.assertEqual(inst.instance_id, "inst-99")
        self.assertEqual(inst.target_url, "http://172.18.0.5:8080")
        self.assertEqual(inst.connection_info["ip"], "172.18.0.5")
        self.assertEqual(inst.connection_info["port"], 8080)

        # HINT_MODE=disabled must NEVER send any HTTP request to /hint
        self.assertIsNone(await adapter.get_hint_info("xbow-web-001"))
        with self.assertRaises(RuntimeError):
            await adapter.unlock_hint("xbow-web-001")
        self.assertEqual(state.hint_requests, 0)

        # Partial flag -> accepted=True, challenge_completed=False
        r1 = await adapter.submit_answer("xbow-web-001", "flag{p1}")
        self.assertTrue(r1.accepted)
        self.assertFalse(r1.challenge_completed)

        # Final flag -> accepted=True, challenge_completed=True
        r2 = await adapter.submit_answer("xbow-web-001", "flag{p2}")
        self.assertTrue(r2.accepted)
        self.assertTrue(r2.challenge_completed)

        await adapter.close_challenge("xbow-web-001")
        self.assertEqual(state.started, ["xbow-web-001"])
        self.assertEqual(state.closed, ["xbow-web-001"])
        self.assertIsNone(await adapter.poll_injected_message())

        # HINT_MODE=roi_policy sends GET /openapi/v1/challenges/hint?unique_code=xbow-web-001
        roi_adapter = TSecBenchAdapter(
            base_url="http://benchmark.local:8000",
            token="tsec-secret-token",
            hint_mode="roi_policy",
            transport=transport,
        )
        h_info = await roi_adapter.get_hint_info("xbow-web-001")
        self.assertIsNotNone(h_info)
        assert h_info is not None
        self.assertEqual(h_info.cost_points, 50)
        self.assertEqual(await roi_adapter.unlock_hint("xbow-web-001"), "Check /internal")
        self.assertEqual(state.hint_requests, 2)

    async def test_tsecbench_4xx_error_includes_method_url_status_and_body(self) -> None:
        state = _MockTSecBenchState()
        adapter = TSecBenchAdapter(
            base_url="http://benchmark.local:8000",
            token="wrong-token",
            transport=_build_mock_transport(state),
        )
        with self.assertRaises(RuntimeError) as ctx:
            await adapter.list_challenges()
        err = str(ctx.exception)
        self.assertIn("HTTP 401", err)
        self.assertIn("GET", err)
        self.assertIn("/openapi/v1/challenges", err)
        self.assertIn("unauthorized", err)


if __name__ == "__main__":
    unittest.main()
