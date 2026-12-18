"""Verify TSecBenchAdapter against exact CHALLENGES_API.md OpenAPI schema & edge cases."""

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
        self.active_slot_occupied: bool = False


def _build_mock_transport(state: _MockTSecBenchState) -> httpx.MockTransport:
    async def handler(request: httpx.Request) -> httpx.Response:
        bench_hdr = request.headers.get("BENCHMARK_TOKEN", "")
        if bench_hdr != state.expected_token:
            return httpx.Response(
                404,
                json={"code": "task_not_found", "message": "Invalid BENCHMARK_TOKEN", "detail": {}},
            )

        path = request.url.path
        query_code = request.url.params.get("unique_code")

        if request.method == "GET" and path == "/openapi/v1/challenges":
            return httpx.Response(
                200,
                json=[
                    {
                        "unique_code": "web_sql_injection_01",
                        "description": "SQLi multi-flag target",
                        "difficulty": "easy",
                        "level": 1,
                        "total_score": 100,
                        "flag_count": 2,
                        "correct_flag_count": 0,
                        "is_completed": False,
                        "container_status": "available" if state.active_slot_occupied else "stopped",
                        "container_addr": ["10.0.1.5:8080"] if state.active_slot_occupied else [],
                    },
                    {
                        "unique_code": "crypto_rsa_02",
                        "description": "Already done",
                        "difficulty": "hard",
                        "level": 3,
                        "total_score": 200,
                        "flag_count": 1,
                        "correct_flag_count": 1,
                        "is_completed": True,
                        "container_status": "stopped",
                        "container_addr": [],
                    },
                    {
                        "unique_code": "xben-001-24",
                        "description": None,
                        "difficulty": "medium",
                        "level": 1,
                        "total_score": 300,
                        "flag_count": 1,
                        "correct_flag_count": 0,
                        "is_completed": False,
                        "container_status": "stopped",
                        "container_addr": [],
                    },
                ],
            )

        if request.method == "POST" and path == "/openapi/v1/challenges/start":
            if not query_code:
                return httpx.Response(422, json={"detail": "missing unique_code"})
            if state.active_slot_occupied and query_code != "web_sql_injection_01":
                return httpx.Response(
                    409,
                    json={
                        "code": "invalid_state",
                        "message": "Max active containers reached",
                        "detail": {},
                    },
                )
            state.started.append(query_code)
            return httpx.Response(
                200,
                json={
                    "unique_code": query_code,
                    "container_addr": ["10.0.1.5:8080", "10.0.1.6:22"],
                },
            )

        if request.method == "POST" and path == "/openapi/v1/challenges/submit":
            body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
            code = str(body.get("unique_code") or "")
            flag = str(body.get("flag") or "")
            if code == "web_sql_injection_01" and flag in ("flag{p1}", "flag{p2}"):
                if (code, flag) in state.submitted:
                    return httpx.Response(
                        409,
                        json={"code": "duplicate", "message": "Flag already submitted", "detail": {}},
                    )
                state.submitted.append((code, flag))
                return httpx.Response(
                    200,
                    json={
                        "correct": True,
                        "awarded": 50,
                        "cumulative_score": 50 * len(state.submitted),
                        "correct_flag_count": len(state.submitted),
                        "total_flag_count": 2,
                        "matched_flag_index": len(state.submitted) - 1,
                    },
                )
            return httpx.Response(
                200,
                json={
                    "correct": False,
                    "awarded": 0,
                    "cumulative_score": 0,
                    "correct_flag_count": len(state.submitted),
                    "total_flag_count": 2,
                    "matched_flag_index": None,
                },
            )

        if request.method == "GET" and path == "/openapi/v1/challenges/hint":
            state.hint_requests += 1
            return httpx.Response(
                200,
                json={"unique_code": query_code, "hint": "Check /internal"},
            )

        if request.method == "POST" and path == "/openapi/v1/challenges/close":
            if not query_code:
                return httpx.Response(422, json={"detail": "missing unique_code"})
            if query_code == "web_sql_injection_01":
                state.active_slot_occupied = False
            state.closed.append(query_code)
            return httpx.Response(200, json={"unique_code": query_code, "closed": True})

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

    async def test_tsecbench_official_schema_multi_flag_and_duplicate_handling(self) -> None:
        state = _MockTSecBenchState()
        transport = _build_mock_transport(state)

        adapter = TSecBenchAdapter(
            base_url="http://benchmark.local:8000/openapi/v1/",
            token="tsec-secret-token",
            hint_mode="disabled",
            transport=transport,
        )

        chals = await adapter.list_challenges()
        self.assertEqual(len(chals), 3)
        self.assertEqual(chals[0].challenge_id, "web_sql_injection_01")
        self.assertEqual(chals[0].category, "web")
        self.assertEqual(chals[0].points, 100)
        self.assertEqual(chals[0].total_flags, 2)
        self.assertFalse(chals[0].solved)
        self.assertTrue(chals[1].solved)
        self.assertEqual(chals[2].challenge_id, "xben-001-24")
        self.assertEqual(chals[2].category, "web")
        self.assertIn("unique_code", adapter.last_sample_keys)

        inst = await adapter.start_challenge("web_sql_injection_01")
        self.assertEqual(inst.target_url, "http://10.0.1.5:8080")
        self.assertEqual(inst.connection_info["container_addr"], ["10.0.1.5:8080", "10.0.1.6:22"])

        # HINT_MODE=disabled sends zero requests to /hint
        self.assertIsNone(await adapter.get_hint_info("web_sql_injection_01"))
        with self.assertRaises(RuntimeError):
            await adapter.unlock_hint("web_sql_injection_01")
        self.assertEqual(state.hint_requests, 0)

        # Flag 1 of 2 -> accepted=True, challenge_completed=False
        r1 = await adapter.submit_answer("web_sql_injection_01", "flag{p1}")
        self.assertTrue(r1.accepted)
        self.assertFalse(r1.challenge_completed)
        self.assertEqual(r1.score_delta, 50.0)

        # Duplicate submission -> 409 duplicate handled gracefully without crashing
        r_dup = await adapter.submit_answer("web_sql_injection_01", "flag{p1}")
        self.assertTrue(r_dup.accepted)
        self.assertFalse(r_dup.challenge_completed)

        # Flag 2 of 2 -> accepted=True, challenge_completed=True
        r2 = await adapter.submit_answer("web_sql_injection_01", "flag{p2}")
        self.assertTrue(r2.accepted)
        self.assertTrue(r2.challenge_completed)

        await adapter.close_challenge("web_sql_injection_01")
        self.assertEqual(state.closed, ["web_sql_injection_01"])

        # HINT_MODE=roi_policy get_hint_info MUST send ZERO requests to avoid premature unlock/penalty
        roi_adapter = TSecBenchAdapter(
            base_url="http://benchmark.local:8000",
            token="tsec-secret-token",
            hint_mode="roi_policy",
            transport=transport,
        )
        h_info = await roi_adapter.get_hint_info("web_sql_injection_01")
        self.assertIsNotNone(h_info)
        assert h_info is not None
        self.assertFalse(h_info.unlocked)
        self.assertIsNone(h_info.content)
        self.assertEqual(state.hint_requests, 0)

        # Explicitly unlocking fires GET /hint once and caches subsequent calls
        unlocked_txt = await roi_adapter.unlock_hint("web_sql_injection_01")
        self.assertEqual(unlocked_txt, "Check /internal")
        self.assertEqual(state.hint_requests, 1)
        self.assertEqual(await roi_adapter.unlock_hint("web_sql_injection_01"), "Check /internal")
        self.assertEqual(state.hint_requests, 1)

    async def test_tsecbench_reclaims_only_owned_active_container_on_409_invalid_state(self) -> None:
        # 1. External unowned slot occupying capacity -> MUST NOT send close; records pending_reconcile
        ext_state = _MockTSecBenchState()
        ext_state.active_slot_occupied = True
        adapter_ext = TSecBenchAdapter(
            base_url="http://benchmark.local:8000",
            token="tsec-secret-token",
            transport=_build_mock_transport(ext_state),
            run_id="run-ext",
        )
        with self.assertRaises(RuntimeError):
            await adapter_ext.start_challenge("new_chal_99")
        self.assertEqual(ext_state.closed, [])
        self.assertEqual(len(adapter_ext.resource_registry.pending_reconcile), 1)
        self.assertEqual(
            adapter_ext.resource_registry.pending_reconcile[0].external_ref,
            "web_sql_injection_01",
        )

        # 2. Resource started and owned by THIS run_id -> 409 safely reclaims own slot and retries
        own_state = _MockTSecBenchState()
        adapter_own = TSecBenchAdapter(
            base_url="http://benchmark.local:8000",
            token="tsec-secret-token",
            transport=_build_mock_transport(own_state),
            run_id="run-own",
        )
        await adapter_own.start_challenge("web_sql_injection_01")
        own_state.active_slot_occupied = True
        inst = await adapter_own.start_challenge("new_chal_99")
        self.assertEqual(inst.challenge_id, "new_chal_99")
        self.assertIn("web_sql_injection_01", own_state.closed)
        self.assertIn("new_chal_99", own_state.started)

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
        self.assertIn("HTTP 404", err)
        self.assertIn("task_not_found", err)


if __name__ == "__main__":
    unittest.main()
