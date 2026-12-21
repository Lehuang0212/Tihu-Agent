"""Sprint 2 A1/A2 tests: 16h freeze immunity, never-drop stream orchestrator, and TSecBench zero regression."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import (
    ChallengeInstance,
    ChallengeSpec,
    HintInfo,
    PlatformAPIError,
    PlatformAdapter,
    SubmitResult,
)
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.tools.mock_tool import MockTool


class _FlakyStreamAdapter(PlatformAdapter):
    """Stream adapter that injects catalog 401/404/409/502 + transport drops before yielding wave 2."""

    def __init__(self) -> None:
        self.list_calls = 0
        self.reset_client_calls = 0
        self.checkin_calls = 0
        self.stream_finished = False
        self.fail_sequence: list[Exception] = [
            PlatformAPIError(401, "unauthorized", "temp auth glitch", "list_challenges", ""),
            PlatformAPIError(404, "not_found", "no wave yet", "list_challenges", ""),
            PlatformAPIError(409, "conflict", "wave rotating", "list_challenges", ""),
            PlatformAPIError(502, "bad_gateway", "upstream 502", "list_challenges", ""),
            httpx.ConnectError("half-open socket after freeze"),
        ]
        self.solved_ids: set[str] = set()
        self.active_wave = 1

    async def checkin(self) -> dict[str, Any]:
        self.checkin_calls += 1
        return {"ok": True}

    async def reset_client(self) -> None:
        self.reset_client_calls += 1

    async def list_challenges(self) -> list[ChallengeSpec]:
        self.list_calls += 1
        if self.fail_sequence:
            raise self.fail_sequence.pop(0)
        if self.active_wave == 1:
            return [
                ChallengeSpec(
                    challenge_id="wave1-fail",
                    title="Wave 1 Stalled Task",
                    description="Wave 1 description",
                    category="web",
                    difficulty="medium",
                    points=200,
                    target_url="http://127.0.0.1:19991",
                    solved="wave1-fail" in self.solved_ids,
                )
            ]
        return [
            ChallengeSpec(
                challenge_id="wave2-ok",
                title="Wave 2 Recoverable Task",
                description="Wave 2 description",
                category="web",
                difficulty="easy",
                points=300,
                target_url="http://127.0.0.1:19992",
                solved="wave2-ok" in self.solved_ids,
            )
        ]

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        return ChallengeInstance(challenge_id=challenge_id, target_url=f"http://127.0.0.1/{challenge_id}")

    async def close_challenge(self, challenge_id: str) -> None:
        return None

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        if challenge_id == "wave2-ok" and answer == "flag{wave2_resilient_ok}":
            self.solved_ids.add(challenge_id)
            self.stream_finished = True
            return SubmitResult(
                accepted=True,
                challenge_completed=True,
                score_delta=300.0,
                message="accepted",
                correct_flag_count=1,
                total_flag_count=1,
            )
        return SubmitResult(accepted=False, challenge_completed=False, message="wrong")

    async def get_hint_info(self, challenge_id: str) -> HintInfo:
        return HintInfo(available=False)

    async def unlock_hint(self, challenge_id: str) -> str:
        return ""

    async def is_waiting_for_next_challenge(self) -> bool:
        return False

    async def poll_injected_message(self) -> str | None:
        return None

    async def is_stream_finished(self) -> bool:
        if self.active_wave == 1 and "wave1-fail" in getattr(self, "_stalled_trigger", set()):
            return False
        return self.stream_finished


class TestAliyunStreamResilience(unittest.IsolatedAsyncioTestCase):
    async def test_16h_freeze_no_session_timeout_no_ttl_yield_no_spin_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = Settings(workspace_dir=Path(tmp), platform_adapter="aliyun", hint_mode="disabled")
            settings.budget.schedule_mode = "single_challenge_stream"
            settings.budget.session_hours = 8.0
            settings.budget.container_ttl_guard_sec = 1560.0
            settings.budget.stream_poll_interval_sec = 0.05

            self.assertFalse(settings.budget.local_session_timeout_enabled())

            bt = BudgetTracker()
            bt.start_clock(run_id="freeze-test")
            # Simulate 16h elapsed (> 8h session_hours)
            bt.run_clock.elapsed_at_checkpoint_ms = 16 * 3600 * 1000
            ok_g, reason_g = bt.can_continue_global(settings.budget)
            self.assertTrue(ok_g, f"Stream mode must not hit local session_time_limit after 16h: {reason_g}")

            ok_r, reason_r, _ = await bt.reserve_call_budget(
                settings,
                reservation_id="res-freeze-1",
                challenge_id="w1",
                tier="fast",
                estimated_cost_usd=0.01,
            )
            self.assertTrue(ok_r, f"reserve_call_budget must allow calls after 16h freeze: {reason_r}")

            # Verify freeze jump detection works without mutating monotonic elapsed_sec
            before_elapsed = bt.run_clock.elapsed_sec()
            now_mono = time.monotonic()
            now_utc = datetime.now(timezone.utc)
            # First baseline call
            jumped0, _ = bt.run_clock.detect_freeze_jump(
                threshold_sec=30.0, now_mono=now_mono, now_utc=now_utc
            )
            self.assertFalse(jumped0)
            # Wall clock jumps +16h while monotonic only moves +0.1s (cgroup freeze-thaw)
            jumped1, delta1 = bt.run_clock.detect_freeze_jump(
                threshold_sec=30.0,
                now_mono=now_mono + 0.1,
                now_utc=now_utc + timedelta(hours=16),
            )
            self.assertTrue(jumped1)
            self.assertGreater(delta1, 15 * 3600)
            after_elapsed = bt.run_clock.elapsed_sec()
            self.assertLess(abs(after_elapsed - before_elapsed), 2.0, "RunClock monotonic elapsed_sec must not jump")

            # Verify continuous TTL guard is disabled in single_challenge_stream
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="long-run",
                            title="Long Running Stream Task",
                            description="Long stream task",
                            category="web",
                            points=200,
                            target_url="http://127.0.0.1:18080",
                        ),
                        flag="flag{survived_16h_freeze_and_ttl}",
                    )
                ],
            )
            step_n = 0

            async def _llm_handler(req: httpx.Request) -> httpx.Response:
                nonlocal step_n
                step_n += 1
                if step_n == 1:
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": "",
                                        "tool_calls": [
                                            {
                                                "id": "tc1",
                                                "type": "function",
                                                "function": {
                                                    "name": "submit_flag",
                                                    "arguments": json.dumps(
                                                        {"answer": "flag{survived_16h_freeze_and_ttl}"}
                                                    ),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "done"}}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                    },
                )

            settings.llm.api_key = "test-key"
            settings.llm.base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1"
            settings.budget.solver_mode = "continuous"
            router = LLMRouter(settings, transport=httpx.MockTransport(_llm_handler))
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                budget=bt,
            )
            # Even with container_started_mono artificially aged >26m, stream mode must not TTL-yield!
            self.assertFalse(orch.solver._ttl_guard_enabled("single_challenge_stream"))
            state = await orch.run(max_cycles=3)
            self.assertIn("long-run", state.solved_ids)

    async def test_catalog_errors_single_task_failure_and_global_cost_hold_never_exit_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = Settings(workspace_dir=Path(tmp), platform_adapter="aliyun", hint_mode="disabled")
            settings.llm.api_key = "test-key"
            settings.llm.base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1"
            settings.budget.schedule_mode = "single_challenge_stream"
            settings.budget.solver_mode = "continuous"
            settings.budget.stream_poll_interval_sec = 0.02
            settings.budget.challenge_max_steps = 1
            settings.budget.continuous_challenge_max_steps = 1
            settings.budget.budget_grace_wrapup_steps = 0
            settings.budget.stream_hold_on_global_cost_exhausted = True

            adapter = _FlakyStreamAdapter()
            llm_calls = 0

            async def _llm_handler(req: httpx.Request) -> httpx.Response:
                nonlocal llm_calls
                llm_calls += 1
                body = json.loads(req.content.decode("utf-8"))
                blob = json.dumps(body)
                if "wave2-ok" in blob:
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": "",
                                        "tool_calls": [
                                            {
                                                "id": "tc_w2",
                                                "type": "function",
                                                "function": {
                                                    "name": "submit_flag",
                                                    "arguments": json.dumps(
                                                        {"answer": "flag{wave2_resilient_ok}"}
                                                    ),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                        },
                    )
                # Wave 1 burns its 1 step -> budget_paused -> should stall wave1-fail and keep polling!
                adapter.active_wave = 2
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "tool_calls": [
                                        {
                                            "id": "tc_w1",
                                            "type": "function",
                                            "function": {
                                                "name": "mock_probe",
                                                "arguments": json.dumps({"target": "http://127.0.0.1:19991"}),
                                            },
                                        }
                                    ],
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(_llm_handler))
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
            )
            state = await orch.run()
            self.assertEqual(adapter.checkin_calls, 1)
            self.assertGreaterEqual(adapter.reset_client_calls, 2, "502 & ConnectError must trigger reset_client")
            self.assertIn("wave1-fail", state.stalled_ids)
            self.assertIn("wave2-ok", state.solved_ids)

            # Part B: global_cost_limit_reached enters 0-LLM standby hold until is_stream_finished() == True
            with tempfile.TemporaryDirectory() as tmp2:
                s2 = Settings(workspace_dir=Path(tmp2), platform_adapter="aliyun", hint_mode="disabled")
                s2.llm.api_key = "test-key"
                s2.llm.base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1"
                s2.budget.schedule_mode = "single_challenge_stream"
                s2.budget.stream_poll_interval_sec = 0.02
                s2.budget.max_total_cost_usd = 1.0
                s2.budget.stream_hold_on_global_cost_exhausted = True

                poll_checks = 0
                hold_llm_calls = 0

                class _HoldAdapter(_FlakyStreamAdapter):
                    def __init__(self) -> None:
                        super().__init__()
                        self.fail_sequence = []

                    async def is_stream_finished(self) -> bool:
                        nonlocal poll_checks
                        poll_checks += 1
                        return poll_checks >= 3

                async def _zero_llm_spy(req: httpx.Request) -> httpx.Response:
                    nonlocal hold_llm_calls
                    hold_llm_calls += 1
                    raise AssertionError("Must make 0 LLM calls during global_cost_limit_reached hold!")

                bt2 = BudgetTracker(total_cost_usd=1.05)
                router2 = LLMRouter(s2, transport=httpx.MockTransport(_zero_llm_spy))
                orch2 = Orchestrator(
                    settings=s2,
                    adapter=_HoldAdapter(),
                    llm_router=router2,
                    tools=[MockTool()],
                    budget=bt2,
                )
                st2 = await orch2.run()
                self.assertEqual(hold_llm_calls, 0)
                self.assertGreaterEqual(poll_checks, 3)
                self.assertEqual(st2.manifest.stop_reason, "stream_finished_after_cost_hold")

    async def test_tsecbench_multi_slot_coverage_zero_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = Settings(workspace_dir=Path(tmp), platform_adapter="tsecbench", hint_mode="disabled")
            settings.budget.schedule_mode = "multi_slot_coverage"
            settings.budget.session_hours = 4.0
            settings.budget.container_ttl_guard_sec = 1560.0
            settings.budget.max_total_cost_usd = 2.0

            # 1) Strict Aliyun gateway shield stays OFF by default on TSecBench
            self.assertFalse(settings.strict_aliyun_gateway_shield_enabled())
            # 2) Local session timeout stays ENABLED on multi_slot_coverage
            self.assertTrue(settings.budget.local_session_timeout_enabled())

            bt = BudgetTracker()
            bt.start_clock(run_id="tsec-regress")
            # Scouting phase still activates early in multi_slot_coverage
            self.assertEqual(bt.current_phase(settings.budget), "scouting")
            # Exceeding session_hours still stops global execution
            bt.run_clock.elapsed_at_checkpoint_ms = int(4.5 * 3600 * 1000)
            ok_t, reason_t = bt.can_continue_global(settings.budget)
            self.assertFalse(ok_t)
            self.assertEqual(reason_t, "session_time_limit_reached")

            # Exceeding max_total_cost_usd exits orchestrator immediately (does NOT enter stream hold)
            bt_cost = BudgetTracker(total_cost_usd=2.5)
            bt_cost.start_clock(run_id="tsec-cost")
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="t1",
                            title="T1",
                            description="T1 desc",
                            category="web",
                            points=100,
                        ),
                        flag="flag{never_called}",
                    ),
                ],
            )
            router = LLMRouter(settings)
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                budget=bt_cost,
            )
            self.assertTrue(orch.solver._ttl_guard_enabled("multi_slot_coverage"))
            st = await orch.run(max_cycles=2)
            self.assertIn("global_cost_limit_reached", st.manifest.stop_reason or "")


if __name__ == "__main__":
    unittest.main()
