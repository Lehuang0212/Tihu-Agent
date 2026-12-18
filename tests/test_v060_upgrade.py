"""Regression tests for Tihu-Agent v0.6.0 upgrade features."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import BudgetConfig, Settings
from tihu_agent.adapters.base import ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.adapters.mock_adapter import MockAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.resource_state import TaskCoverage
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop, SubmitFlagTool, _SolverRuntimeContext, _scoped_solver_ctx
from tihu_agent.evaluation.docs_index import search_docs
from tihu_agent.evaluation.review import AdvisorReview
from tihu_agent.tools.base import scoped_tool_context
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.context_tool import ReadContextTool, archive_overflow_messages
from tihu_agent.tools.docs_tool import DocsSearchTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.tools.python_tool import PythonTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def _make_settings(tmp: str, **budget_overrides: object) -> Settings:
    budget_kwargs: dict[str, object] = {
        "max_total_cost_usd": 12.0,
        "challenge_max_cost_usd": 1.0,
        "challenge_max_steps": 10,
        "bootstrap_max_steps": 1,
        "intent_worker_max_steps": 6,
    }
    budget_kwargs.update(budget_overrides)
    return Settings(
        workspace_dir=Path(tmp) / "ws",
        checkpoints_dir=Path(tmp) / "ckpt",
        evolution_db_dir=Path(tmp) / "evo",
        custom_scripts_dir=Path(tmp) / "scripts",
        logs_dir=Path(tmp) / "logs",
        prompts_dir=Path("tihu_agent/prompts").resolve(),
        kb_dir=Path("tihu_agent/kb").resolve(),
        budget=BudgetConfig(**budget_kwargs),  # type: ignore[arg-type]
    )


class TestV060Upgrade(unittest.IsolatedAsyncioTestCase):
    async def test_rejected_flag_blacklist_blocks_duplicate_submit(self) -> None:
        class _CountingAdapter(MockAdapter):
            def __init__(self) -> None:
                super().__init__()
                self.submit_calls = 0

            async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
                self.submit_calls += 1
                return await super().submit_answer(challenge_id, answer)

        adapter = _CountingAdapter()
        ctx = _SolverRuntimeContext(adapter)
        ctx.challenge_id = "web-easy-01"
        ctx.blackboard = Blackboard(challenge_id="web-easy-01", category="web")
        tool = SubmitFlagTool(ctx)

        with _scoped_solver_ctx(ctx):
            res1 = await tool.execute(answer="flag{wrong_guess_123}")
            self.assertFalse(res1.ok)
            self.assertEqual(res1.error, "incorrect_flag")
            self.assertEqual(adapter.submit_calls, 1)
            self.assertTrue(ctx.blackboard.is_flag_rejected("flag{wrong_guess_123}"))

            snap = ctx.blackboard.to_snapshot_markdown()
            self.assertIn("已拒绝伪 Flag", snap)
            self.assertIn("flag{wrong_guess_123}", snap)

            res2 = await tool.execute(answer="flag{wrong_guess_123}")
            self.assertFalse(res2.ok)
            self.assertEqual(res2.error, "rejected_flag_cached")
            self.assertEqual(adapter.submit_calls, 1)

    async def test_small_suite_and_budget_scaling_honors_global_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp, challenge_max_steps=10, challenge_max_cost_usd=1.0, max_total_cost_usd=2.2)
            budget = BudgetTracker()

            # Small-suite duration allocation
            adapter = MockAdapter()
            router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                logger=TraceLogger(settings.logs_dir),
                budget=budget,
            )
            cov = TaskCoverage(run_id=budget.run_clock.run_id, task_id="small-01")
            dur_small = orch._allocated_duration_for_stage(
                cov,
                "coverage",
                is_small_suite=True,
                runnable_count=3,
                effective_concurrency=1,
            )
            self.assertGreater(dur_small, settings.budget.coverage_round_sec)

            dur_large = orch._allocated_duration_for_stage(
                cov,
                "coverage",
                is_small_suite=False,
                runnable_count=50,
                effective_concurrency=3,
            )
            self.assertEqual(dur_large, settings.budget.coverage_round_sec)

            # Multi-flag step & cost scaling
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            state = ChallengeCheckpoint(
                challenge_id="multi-01",
                blackboard=Blackboard(challenge_id="multi-01", category="web"),
                multi_flag_detected=True,
            )
            eff_steps, eff_cost_mult = solver._effective_challenge_budget_caps(state, None)
            self.assertEqual(eff_steps, 30)
            self.assertEqual(eff_cost_mult, 3.0)

            cstats = budget.get_challenge_stats("multi-01")
            cstats.steps_used = 15
            cstats.cost_usd = 1.5
            budget.total_cost_usd = 1.5
            ok_within, _ = budget.can_continue_challenge("multi-01", settings.budget, step_limit_override=eff_steps)
            self.assertTrue(ok_within)

            # Global cost cap overrides per-challenge multiplier
            budget.total_cost_usd = 2.25
            ok_over_global, reason = budget.can_continue_challenge(
                "multi-01", settings.budget, step_limit_override=eff_steps
            )
            self.assertFalse(ok_over_global)
            self.assertIn("global_cost_limit_reached", reason)

    async def test_pro_takeover_hard_gate_and_fast_reasoner_tier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                reasoner_tier="fast",
                bootstrap_max_steps=1,
                challenge_max_steps=30,
                pro_takeover_min_cairn_round=3,
                pro_takeover_min_global_step=18,
            )
            seen_reasoner_models: list[str] = []
            seen_takeover_window = False
            reasoner_msg_snapshots: list[list[dict[str, object]]] = []

            def handler(req: httpx.Request) -> httpx.Response:
                nonlocal seen_takeover_window
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                tools = body.get("tools") or []
                tool_msgs = [m for m in msgs if m.get("role") == "tool"]

                if not tools and "Reasoner" in sys_txt:
                    seen_reasoner_models.append(body["model"])
                    reasoner_msg_snapshots.append(msgs)
                    dec = {
                        "execution_mode": "pro_takeover",
                        "deep_pro_goal": "Attempt early takeover",
                        "intents": [
                            {
                                "intent_id": "w_gated",
                                "goal": "Run deep_single fallback",
                                "target_surface": "/api",
                                "max_steps": 4,
                            }
                        ],
                        "reason_note": "Testing hard gate",
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}],
                            "usage": {"prompt_tokens": 120, "completion_tokens": 30},
                        },
                    )

                user_txt = msgs[1]["content"]
                if "Pro 王牌接管攻坚" in user_txt:
                    seen_takeover_window = True

                if "## 探索工单" in user_txt:
                    if len(tool_msgs) == 0:
                        tc = {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "mock_probe",
                                "arguments": json.dumps({"action": "exploit", "target": "web-easy-01"}),
                            },
                        }
                        return httpx.Response(
                            200,
                            json={
                                "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                            },
                        )
                    tc2 = {
                        "id": "call_2",
                        "type": "function",
                        "function": {
                            "name": "submit_observation",
                            "arguments": json.dumps(
                                {
                                    "summary": "Extracted flag",
                                    "candidate_flags": ["flag{mock_web_cookie_bypass_01}"],
                                    "discovered_facts": [
                                        {
                                            "statement": "Exploit returned flag",
                                            "evidence": "flag{mock_web_cookie_bypass_01}",
                                        }
                                    ],
                                }
                            ),
                        },
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc2]}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        },
                    )

                # Bootstrap finishes in 1 text step
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "bootstrap done"}}],
                        "usage": {"prompt_tokens": 80, "completion_tokens": 10},
                    },
                )

            adapter = MockAdapter()
            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            logger = TraceLogger(settings.logs_dir)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[
                    MockTool(target_responses={"exploit:web-easy-01": "ok flag{mock_web_cookie_bypass_01}"}),
                ],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
            )
            ch = (await adapter.list_challenges())[0]
            # Seed a verified fact so single-entry fast track doesn't bypass Reasoner
            pre_state = ChallengeCheckpoint(
                challenge_id=ch.challenge_id,
                blackboard=Blackboard(challenge_id=ch.challenge_id, category=ch.category),
                bootstrapped=True,
                pre_recon_done=True,
            )
            pre_state.blackboard.add_fact("Seed fact", evidence="bootstrap note", step=1, state="verified")
            solver._save_checkpoint(pre_state)

            outcome = await solver.solve_challenge(
                ch,
                macro_stage="coverage",
                is_small_suite=False,
            )
            self.assertTrue(outcome.solved)
            self.assertFalse(seen_takeover_window)
            self.assertTrue(all(m == settings.llm.fast_model for m in seen_reasoner_models))
            self.assertTrue(reasoner_msg_snapshots)
            self.assertEqual(len(reasoner_msg_snapshots[0]), 3)
            self.assertNotIn("http://mock.local", str(reasoner_msg_snapshots[0][1]["content"]))
            self.assertIn("http://mock.local", str(reasoner_msg_snapshots[0][2]["content"]))

    async def test_reasoner_static_card_invariant_on_retarget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp)
            router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
            solver = SolverLoop(
                settings=settings,
                adapter=MockAdapter(),
                llm_router=router,
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            bb = Blackboard(challenge_id="c1", category="web")
            verdict = AdvisorReview().review(bb, current_step=1)
            state1 = ChallengeCheckpoint(challenge_id="c1", blackboard=bb, cairn_round=1)
            c1 = ChallengeSpec(
                challenge_id="c1",
                title="T1",
                description="Static brief check",
                category="web",
                target_url="http://10.0.0.1:80",
            )
            m1 = solver._build_reasoner_messages(
                challenge=c1, state=state1, verdict=verdict, hint_context=None, remaining_steps=20, phase="attack", macro_stage="coverage"
            )
            state2 = ChallengeCheckpoint(challenge_id="c1", blackboard=bb, cairn_round=4)
            c2 = ChallengeSpec(
                challenge_id="c1",
                title="T1",
                description="Static brief check",
                category="web",
                target_url="http://10.0.0.2:8080",
            )
            m2 = solver._build_reasoner_messages(
                challenge=c2, state=state2, verdict=verdict, hint_context=None, remaining_steps=10, phase="closing", macro_stage="revisit"
            )
            self.assertEqual(len(m1), 3)
            self.assertEqual(m1[0], m2[0])
            self.assertEqual(m1[1], m2[1])
            self.assertNotEqual(m1[2], m2[2])

    async def test_context_archive_and_scoped_read_context_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs_dir = Path(tmp) / "logs"
            msgs: list[dict[str, object]] = [
                {"role": "system", "content": "STATIC_SYS"},
                {"role": "user", "content": "STATIC_BRIEF"},
            ]
            for i in range(12):
                msgs.append(
                    {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": f"tc_{i}",
                                "type": "function",
                                "function": {"name": "http_client", "arguments": "{}"},
                            }
                        ],
                    }
                )
                msgs.append(
                    {
                        "role": "tool",
                        "tool_call_id": f"tc_{i}",
                        "content": f"TURN_{i}_MARKER " + ("X" * 2000),
                    }
                )

            compacted, archive_id = archive_overflow_messages(
                msgs,
                logs_dir=logs_dir,
                scope_key="chal-A::gen=1::r1::w=w1",
                keep_recent_turns=4,
                max_est_tokens=2000,
            )
            self.assertIsNotNone(archive_id)
            assert archive_id is not None
            self.assertEqual(compacted[0], msgs[0])
            self.assertEqual(compacted[1], msgs[1])
            self.assertIn("[上下文归档索引]", str(compacted[2]["content"]))
            # Kept last 4 turns -> 8 messages + 2 prefix + 1 index = 11
            self.assertEqual(len(compacted), 11)
            self.assertIn("TURN_11_MARKER", str(compacted[-1]["content"]))

            reader = ReadContextTool(logs_dir=logs_dir)
            with scoped_tool_context("chal-A::gen=1::r2::w=w2"):
                res_ok = await reader.execute(archive_id=archive_id, offset=0, limit=99)
                self.assertTrue(res_ok.ok)
                self.assertIn("limit=20", res_ok.summary)
                self.assertIn("TURN_0_MARKER", res_ok.summary)

            with scoped_tool_context("chal-B::gen=1"):
                res_denied = await reader.execute(archive_id=archive_id, offset=0, limit=5)
                self.assertFalse(res_denied.ok)
                self.assertEqual(res_denied.error, "scope_violation")

    async def test_docs_version_weighting_and_execution_guard_hints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            (root / "README.md").write_text("# Overview\nApache note 2.4.49\n", encoding="utf-8")
            (kb / "cve_advisories.md").write_text(
                "# CVE Advisories\n\n## Apache HTTP Server 2.4.49 Path Traversal (CVE-2021-41773)\n"
                "Exploit /cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd on Apache 2.4.49.\n",
                encoding="utf-8",
            )
            hits = search_docs(
                "Apache 2.4.49 CVE-2021-41773",
                project_root=root,
                kb_dir=kb,
            )
            self.assertTrue(hits)
            self.assertEqual(hits[0].doc_id, "tihu_agent/kb/cve_advisories.md")
            self.assertTrue(hits[0].revision.startswith("v0.7.0:"))
            self.assertEqual(DocsSearchTool().corpus_version, "v0.7.0")

            py_tool = PythonTool()
            res_py = await py_tool.execute(code="import time; time.sleep(5)", timeout_sec=0.3)
            self.assertFalse(res_py.ok)
            self.assertIn("[执行护栏提示]", res_py.summary)
            self.assertLessEqual(len(res_py.summary), 3000)

            bash_tool = BashTool()
            res_bash = await bash_tool.execute(command='python -c "import time; time.sleep(5)"', timeout_sec=0.3)
            self.assertFalse(res_bash.ok)
            self.assertIn("[执行护栏提示]", res_bash.summary)
            self.assertLessEqual(len(res_bash.summary), 3000)


if __name__ == "__main__":
    unittest.main()
