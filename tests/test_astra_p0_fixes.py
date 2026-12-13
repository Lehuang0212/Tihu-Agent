"""Regression tests for GPT 6.3 ASTRA audit P0/P1 fixes and HttpTool sessions."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec, HintInfo, PlatformAdapter
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAPIError, TSecBenchAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory, ExperienceCard
from tihu_agent.core.handoff import ChapHandoffManager
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop
from tihu_agent.tools.base import BaseTool, ToolResult
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import SubagentWorker


class _NoopTool(BaseTool):
    name = "noop_probe"
    description = "No-op probe tool that returns non-empty output without making progress."
    parameters_schema = {
        "type": "object",
        "properties": {"note": {"type": "string"}},
        "required": ["note"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        return ToolResult(
            ok=True,
            summary=f"probed: {kwargs.get('note', '')}",
        )


class TestAstraAuditFixes(unittest.IsolatedAsyncioTestCase):
    def _make_settings(self, tmp_dir: Path) -> Settings:
        settings = Settings(workspace_dir=tmp_dir, hint_mode="roi_policy")
        settings.budget.solver_mode = "react"
        settings.llm.api_key = "test-key"
        settings.ensure_directories()
        return settings

    async def test_p0_01_hint_not_fetched_before_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.hint_mode = "roi_policy"
            settings.budget.chap_step_threshold = 20

            class HintSpyAdapter(MockAdapter):
                def __init__(self) -> None:
                    super().__init__(
                        challenges=[
                            MockChallengeRecord(
                                spec=ChallengeSpec(
                                    challenge_id="hint-gate-01",
                                    title="Hint Gate Test",
                                    description="Check balance before inspecting hints",
                                    category="web",
                                    difficulty="medium",
                                    points=200,
                                ),
                                flag="flag{never_used}",
                                hint_cost=10,
                                hint_text="secret hint",
                            )
                        ]
                    )
                    self.hint_info_calls = 0

                async def get_balance_points(self) -> int | None:
                    # Mirrors TSecBenchAdapter where balance query is unavailable
                    return None

                async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
                    self.hint_info_calls += 1
                    return await super().get_hint_info(challenge_id)

            adapter = HintSpyAdapter()
            step_counter = 0

            def handler(request: httpx.Request) -> httpx.Response:
                nonlocal step_counter
                step_counter += 1
                if step_counter <= 5:
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": None,
                                        "tool_calls": [
                                            {
                                                "id": f"call_{step_counter}",
                                                "type": "function",
                                                "function": {
                                                    "name": "noop_probe",
                                                    "arguments": json.dumps({"note": f"attempt-{step_counter}"}),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "stopping"}}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            budget = BudgetTracker()
            logger = TraceLogger(settings.logs_dir)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[_NoopTool()],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
            )

            spec = (await adapter.list_challenges())[0]
            await solver.solve_challenge(
                spec,
                phase="attack",
                max_steps_this_slice=6,
                global_step_limit=20,
            )
            self.assertEqual(adapter.hint_info_calls, 0)

    async def test_p0_02_resume_chap_first_step_no_unbound_local(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.chap_step_threshold = 2
            adapter = MockAdapter()
            spec = (await adapter.list_challenges())[0]

            checkpoints = CheckpointManager(settings.checkpoints_dir)
            # Saved right on the CHAP boundary (steps_in_epoch == chap_step_threshold)
            checkpoints.save_challenge_state(
                spec.challenge_id,
                ChallengeCheckpoint(
                    challenge_id=spec.challenge_id,
                    instance_started=True,
                    instance_target_url="http://127.0.0.1:9000",
                    blackboard=Blackboard(challenge_id=spec.challenge_id),
                    chap_epoch=1,
                    steps_in_epoch=2,
                    global_step=2,
                    messages=[
                        {"role": "system", "content": "sys"},
                        {"role": "user", "content": "task"},
                    ],
                ),
            )

            def handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "done in epoch 2"}}],
                        "usage": {"prompt_tokens": 40, "completion_tokens": 10, "total_tokens": 50},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[_NoopTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=checkpoints,
                logger=TraceLogger(settings.logs_dir),
            )

            outcome = await solver.solve_challenge(
                spec,
                phase="attack",
                max_steps_this_slice=3,
                global_step_limit=10,
            )
            self.assertEqual(outcome.status, "step_slice_done")
            self.assertGreaterEqual(outcome.chap_epochs, 2)

    async def test_p0_03_endgame_skips_stalled_and_solved_challenges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.session_hours = 100.0 / 3600.0

            chal_a = MockChallengeRecord(
                spec=ChallengeSpec(
                    challenge_id="chal-a-high",
                    title="High Value Stalled",
                    description="Should not be reselected",
                    category="web",
                    difficulty="hard",
                    points=500,
                ),
                flag="flag{a}",
            )
            chal_b = MockChallengeRecord(
                spec=ChallengeSpec(
                    challenge_id="chal-b-low",
                    title="Low Value Runnable",
                    description="Should be selected instead of A",
                    category="web",
                    difficulty="easy",
                    points=100,
                ),
                flag="flag{b}",
            )

            class StartTrackAdapter(MockAdapter):
                def __init__(self) -> None:
                    super().__init__(challenges=[chal_a, chal_b])
                    self.started_ids: list[str] = []

                async def start_challenge(self, challenge_id: str):
                    self.started_ids.append(challenge_id)
                    return await super().start_challenge(challenge_id)

            adapter = StartTrackAdapter()

            def handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "done"}}],
                        "usage": {"prompt_tokens": 30, "completion_tokens": 10, "total_tokens": 40},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[_NoopTool()],
            )
            orch.state.budget.session_elapsed_sec = 85.0  # >= 0.80 -> endgame phase
            orch.state.stalled_ids.append("chal-a-high")

            ranked = orch._rank_challenges(
                [chal_a.spec, chal_b.spec],
                phase="endgame",
                stalled_ids={"chal-a-high"},
                scouted_ids=set(),
                solved_ids=set(),
            )
            self.assertEqual([c.challenge_id for c in ranked], ["chal-b-low"])

            await orch.run(max_cycles=1)
            self.assertEqual(adapter.started_ids, ["chal-b-low"])

    async def test_p0_04_elapsed_time_advances_on_start_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))

            class FailingStartAdapter(MockAdapter):
                async def start_challenge(self, challenge_id: str):
                    time.sleep(0.025)
                    raise RuntimeError("simulated container start failure")

            adapter = FailingStartAdapter()
            router = LLMRouter(
                settings,
                transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})),
            )
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[_NoopTool()],
            )
            final_state = await orch.run(max_cycles=2)
            self.assertGreaterEqual(final_state.budget.session_elapsed_sec, 0.02)

    async def test_p0_05_total_ledger_includes_chap_distill_and_subagent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))

            def handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                prompt_blob = json.dumps(body.get("messages", []), ensure_ascii=False)
                if "dead_ends" in prompt_blob and "next_priorities" in prompt_blob:
                    content = json.dumps(
                        {
                            "summary_text": "handoff summary",
                            "new_facts": ["fact1"],
                            "dead_ends": ["dead1"],
                            "next_priorities": ["prio1"],
                        }
                    )
                elif "effective_tactics" in prompt_blob and "target_signatures" in prompt_blob:
                    content = json.dumps(
                        {
                            "target_signatures": ["flask"],
                            "effective_tactics": ["check /admin"],
                            "dead_ends": ["blind sqli"],
                        }
                    )
                else:
                    content = "subagent finished audit"
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": content}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
                    },
                )

            router = LLMRouter(
                settings,
                transport=httpx.MockTransport(handler),
                supports_distillation=True,
            )
            budget = BudgetTracker()
            logger = TraceLogger(settings.logs_dir)
            bb = Blackboard(challenge_id="ledger-01")
            spec = ChallengeSpec(
                challenge_id="ledger-01",
                title="Ledger Test",
                description="Verify budget tracking",
                category="web",
            )

            handoff_mgr = ChapHandoffManager(handoff_prompt_path=settings.prompts_dir / "planner_handoff.md")
            await handoff_mgr.create_handoff(
                epoch=1,
                reason="step_threshold",
                blackboard=bb,
                recent_messages=[
                    {"role": "system", "content": "sys"},
                    {"role": "user", "content": "task"},
                    {"role": "assistant", "content": "step1"},
                ],
                current_step=1,
                llm_router=router,
                budget=budget,
                logger=logger,
            )

            evo = EvolutionMemory(
                settings.evolution_db_dir,
                post_mortem_prompt_path=settings.prompts_dir / "post_mortem.md",
            )
            await evo.distill_experience(
                challenge=spec,
                blackboard=bb,
                solved=True,
                llm_router=router,
                budget=budget,
                logger=logger,
            )

            worker = SubagentWorker(
                settings=settings,
                llm_router=router,
                tools=[_NoopTool()],
                budget=budget,
                logger=logger,
            )
            await worker.run_task(task="audit helper", challenge_id="ledger-01", max_steps=2)

            self.assertEqual(budget.total_prompt_tokens, 300)
            self.assertEqual(budget.total_completion_tokens, 60)
            event_types = {ev["event_type"] for ev in logger.read_events()}
            self.assertIn("chap_llm_call", event_types)
            self.assertIn("post_mortem_llm_call", event_types)
            self.assertIn("subagent_llm_call", event_types)

    async def test_p0_06_checkpoint_safe_id_and_id_mismatch_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            cp = CheckpointManager(settings.checkpoints_dir)
            self.assertNotEqual(cp.challenge_path("a/b"), cp.challenge_path("a_b"))

            adapter = MockAdapter()
            spec = (await adapter.list_challenges())[0]
            # Write mismatched challenge_id into spec.challenge_id's file
            cp.save_challenge_state(
                spec.challenge_id,
                ChallengeCheckpoint(
                    challenge_id="someone-else",
                    global_step=99,
                    blackboard=Blackboard(challenge_id="someone-else"),
                ),
            )

            def handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "done"}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                    },
                )

            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[_NoopTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=cp,
                logger=TraceLogger(settings.logs_dir),
            )
            outcome = await solver.solve_challenge(
                spec,
                phase="scouting",
                max_steps_this_slice=2,
                global_step_limit=10,
            )
            self.assertEqual(outcome.challenge_id, spec.challenge_id)
            self.assertEqual(outcome.blackboard.challenge_id, spec.challenge_id)
            restored = cp.load_challenge_state(spec.challenge_id, ChallengeCheckpoint)
            self.assertIsNotNone(restored)
            self.assertEqual(restored.challenge_id, spec.challenge_id)
            self.assertLess(restored.global_step, 10)

    async def test_p0_07_tsecbench_invalid_200_list_raises_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"unexpected_schema": True})

        adapter = TSecBenchAdapter(
            "http://bench.local",
            token="tok",
            hint_mode="disabled",
            transport=httpx.MockTransport(handler),
        )
        with self.assertRaises(TSecBenchAPIError) as ctx:
            await adapter.list_challenges()
        self.assertEqual(ctx.exception.code, "invalid_payload")

        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[_NoopTool()],
            )
            await orch.run(max_cycles=1)
            stop_events = [e for e in orch.logger.read_events() if e["event_type"] == "orchestrator_stop"]
            self.assertEqual(len(stop_events), 1)
            self.assertIn("platform_list_failed", stop_events[0]["data"]["reason"])

    async def test_p1_resilient_json_jsonl_and_overlap_retrieval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))

            # Malformed LLM payload where new_facts is string "ABC" instead of list[str]
            def bad_json_handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": json.dumps({"summary_text": "bad", "new_facts": "ABC"}),
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25},
                    },
                )

            router = LLMRouter(
                settings,
                transport=httpx.MockTransport(bad_json_handler),
                supports_distillation=True,
            )
            bb = Blackboard(challenge_id="p1-json")
            handoff_mgr = ChapHandoffManager(handoff_prompt_path=settings.prompts_dir / "planner_handoff.md")
            report = await handoff_mgr.create_handoff(
                epoch=1,
                reason="test",
                blackboard=bb,
                recent_messages=[
                    {"role": "system", "content": "sys"},
                    {"role": "user", "content": "task"},
                ],
                current_step=1,
                llm_router=router,
            )
            self.assertNotIn("A", bb.verified_facts)
            self.assertNotIn("B", bb.verified_facts)
            self.assertNotIn("C", bb.verified_facts)
            self.assertEqual(report.new_facts, [])

            # Truncated JSONL tolerance in EvolutionMemory & TraceLogger
            evo = EvolutionMemory(settings.evolution_db_dir)
            evo.append_card(
                ExperienceCard(
                    challenge_id="web-flask-01",
                    domain="web",
                    target_signatures=["flask", "jinja2"],
                    effective_tactics=["ssti check"],
                    solved=True,
                )
            )
            with evo.experiences_path.open("a", encoding="utf-8") as fh:
                fh.write('{"challenge_id": "corrupted-truncated-line\n')
            loaded_cards = evo.load_all()
            self.assertEqual(len(loaded_cards), 1)
            self.assertEqual(loaded_cards[0].challenge_id, "web-flask-01")

            # Zero keyword overlap must not inject unrelated card
            unrelated = ChallengeSpec(
                challenge_id="web-binary-99",
                title="Protobuf Parser",
                description="grpc reflection binary",
                category="web",
            )
            self.assertEqual(evo.retrieve_top_k(unrelated, k=3), [])

            logger = TraceLogger(settings.logs_dir)
            logger.log_event("startup", data={"ok": True})
            with logger.trace_file.open("a", encoding="utf-8") as fh:
                fh.write('{"timestamp": "broken_partial_line\n')
            events = logger.read_events()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["event_type"], "startup")

    async def test_http_tool_persistent_cookie_jar_and_reset(self) -> None:
        observed_cookies: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            observed_cookies.append(request.headers.get("cookie", ""))
            if request.url.path == "/login":
                return httpx.Response(
                    200,
                    json={"ok": True},
                    headers={"Set-Cookie": "session=secret123; Path=/; HttpOnly"},
                )
            return httpx.Response(200, json={"user": "admin" if "secret123" in request.headers.get("cookie", "") else "anon"})

        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            tool = HttpTool(transport=httpx.MockTransport(handler))

            res1 = await tool.safe_execute(
                log_dir=log_dir,
                method="POST",
                url="http://target.local/login",
                session_name="auth",
            )
            self.assertTrue(res1.ok)

            res2 = await tool.safe_execute(
                log_dir=log_dir,
                method="GET",
                url="http://target.local/profile",
                session_name="auth",
            )
            self.assertTrue(res2.ok)
            self.assertIn("admin", res2.summary)

            res3 = await tool.safe_execute(
                log_dir=log_dir,
                method="GET",
                url="http://target.local/profile",
                session_name="auth",
                reset_session=True,
            )
            self.assertTrue(res3.ok)
            self.assertIn("anon", res3.summary)

        self.assertEqual(observed_cookies[0], "")
        self.assertIn("session=secret123", observed_cookies[1])
        self.assertEqual(observed_cookies[2], "")


if __name__ == "__main__":
    unittest.main()
