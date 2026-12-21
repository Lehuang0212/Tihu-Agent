"""Verify Prefix Caching invariance across multi-turn ReAct, CHAP epochs, and challenges."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.solver_loop import SolverLoop
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


class TestCachePrefix(unittest.IsolatedAsyncioTestCase):
    async def test_prefix_strictly_immutable_within_epoch_and_tools_invariant_across_epochs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            settings = Settings(workspace_dir=ws)
            settings.budget.solver_mode = "react"
            settings.budget.chap_step_threshold = 3  # Trigger CHAP handoff after 3 steps
            settings.ensure_directories()

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="cache-test-01",
                            title="Prefix Cache Test",
                            description="Test multi-turn prefix caching and CHAP reset.",
                            category="web",
                            difficulty="easy",
                            points=100,
                        ),
                        flag="flag{prefix_ok}",
                    )
                ]
            )
            # Enqueue a finals injected message to ensure it only hits tail message, never prefix!
            adapter.push_injected_message("Focus on /admin route.")

            turn_counter = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal turn_counter
                turn_counter += 1
                if turn_counter <= 3:
                    tool_call = {
                        "id": f"call_{turn_counter}",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "probe", "target": f"/step/{turn_counter}"}),
                        },
                    }
                else:
                    tool_call = {
                        "id": f"call_{turn_counter}",
                        "type": "function",
                        "function": {
                            "name": "submit_flag",
                            "arguments": json.dumps({"answer": "flag{prefix_ok}"}),
                        },
                    }
                return httpx.Response(
                    200,
                    json={
                        "id": f"cmpl_{turn_counter}",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {"role": "assistant", "content": "", "tool_calls": [tool_call]},
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 800 + turn_counter * 50,
                            "completion_tokens": 30,
                            "prompt_tokens_details": {"cached_tokens": 700},
                        },
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )

            challenges = await adapter.list_challenges()
            outcome = await solver.solve_challenge(challenges[0])
            self.assertTrue(outcome.solved)
            self.assertEqual(outcome.chap_epochs, 2)
            self.assertEqual(len(router.sent_payloads), 4)

            # 1. System prompt (messages[0]) and tools[...] must be byte-for-byte identical across ALL turns & epochs
            sys_msg_0 = json.dumps(router.sent_payloads[0]["messages"][0], sort_keys=True)
            tools_0 = json.dumps(router.sent_payloads[0]["tools"], sort_keys=True)
            for idx, payload in enumerate(router.sent_payloads):
                self.assertEqual(
                    json.dumps(payload["messages"][0], sort_keys=True),
                    sys_msg_0,
                    f"SystemMessage mutated at turn {idx}",
                )
                self.assertEqual(
                    json.dumps(payload["tools"], sort_keys=True),
                    tools_0,
                    f"Tool schemas mutated/reordered at turn {idx}",
                )

            # 2. Within Epoch 1 (turns 0, 1, 2), each turn's messages must be a strict prefix extension
            for idx in (1, 2):
                prev_msgs = router.sent_payloads[idx - 1]["messages"]
                curr_msgs = router.sent_payloads[idx]["messages"]
                self.assertGreater(len(curr_msgs), len(prev_msgs))
                self.assertEqual(curr_msgs[: len(prev_msgs)], prev_msgs)

            # 3. Turn 3 is Epoch 2 after CHAP handoff -> messages reset to [system, static_card, runtime_with_handoff]
            epoch2_msgs = router.sent_payloads[3]["messages"]
            self.assertEqual(len(epoch2_msgs), 3)
            self.assertEqual(epoch2_msgs[:2], router.sent_payloads[0]["messages"][:2])
            self.assertIn("上轮交接摘要", epoch2_msgs[2]["content"])

    async def test_reasoning_content_roundtrip_and_dual_model_routing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            settings = Settings(workspace_dir=ws)
            settings.budget.solver_mode = "react"
            settings.budget.start_with_fast = False
            settings.load_models_yaml()
            settings.ensure_directories()

            self.assertEqual(settings.llm.fast_model, "deepseek-flash")
            self.assertEqual(settings.llm.pro_model, "deepseek-v4-pro")

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="think-01",
                            title="Thinking Mode Roundtrip",
                            description="Verify reasoning_content is echoed back across tool calls.",
                            category="web",
                            difficulty="easy",
                            points=100,
                        ),
                        flag="flag{reasoning_ok}",
                    )
                ]
            )

            turn_idx = 0
            models_called: list[str] = []

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal turn_idx
                turn_idx += 1
                body = json.loads(request.content.decode("utf-8"))
                models_called.append(body["model"])

                if turn_idx == 2:
                    # Turn 2 MUST receive Turn 1's exact reasoning_content in historical assistant msg
                    hist_assistant = body["messages"][3]
                    self.assertEqual(hist_assistant["role"], "assistant")
                    self.assertEqual(
                        hist_assistant.get("reasoning_content"),
                        "Internal step-1 planning thought from Pro.",
                    )

                tc = (
                    {
                        "id": "call_t1",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "inspect", "target": "/"}),
                        },
                    }
                    if turn_idx == 1
                    else {
                        "id": "call_t2",
                        "type": "function",
                        "function": {
                            "name": "submit_flag",
                            "arguments": json.dumps({"answer": "flag{reasoning_ok}"}),
                        },
                    }
                )
                return httpx.Response(
                    200,
                    json={
                        "id": f"cmpl_{turn_idx}",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "reasoning_content": (
                                        "Internal step-1 planning thought from Pro."
                                        if turn_idx == 1
                                        else "Submit verified flag."
                                    ),
                                    "tool_calls": [tc],
                                },
                            }
                        ],
                        "usage": {"prompt_tokens": 500, "completion_tokens": 30},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            challenges = await adapter.list_challenges()
            outcome = await solver.solve_challenge(challenges[0])
            self.assertTrue(outcome.solved)
            # Both Pro (Turn 1 planning) and Flash (Turn 2 execution) are invoked in the same run
            self.assertEqual(models_called, ["deepseek-v4-pro", "deepseek-flash"])

    async def test_http_4xx_includes_response_body_snippet_without_retries(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            settings = Settings(workspace_dir=Path(tmpdir))
            settings.llm.max_retries = 3
            attempts = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal attempts
                attempts += 1
                return httpx.Response(
                    400,
                    json={"error": {"message": "Missing reasoning_content in assistant tool call"}},
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            with self.assertRaises(RuntimeError) as ctx:
                await router.chat(
                    tier="fast",
                    messages=[{"role": "user", "content": "hi"}],
                )
            self.assertEqual(attempts, 1)
            self.assertIn("HTTP 400", str(ctx.exception))
            self.assertIn("Missing reasoning_content", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
