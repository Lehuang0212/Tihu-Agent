"""Offline regression test suite for Tihu-Agent v0.6.1 reliability fixes (7 end-to-end groups)."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import BudgetConfig, Settings
from tihu_agent.adapters.base import ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAPIError
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.handoff import ChapHandoffManager
from tihu_agent.core.llm_router import LLMRouter, LLMRouterError
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.receipts import UsageReceipt
from tihu_agent.core.resource_state import ResourceRegistry, Scope, TaskCoverage
from tihu_agent.core.solver_loop import (
    ChallengeCheckpoint,
    SolverLoop,
    SubmitFlagTool,
    _SolverRuntimeContext,
    _scoped_solver_ctx,
)
from tihu_agent.tools.base import active_subprocess_count, scoped_tool_context
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.context_tool import ReadContextTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import IntentTicket, IntentWorker


def _make_settings(tmp: str, **budget_overrides: object) -> Settings:
    budget_kwargs: dict[str, object] = {
        "session_hours": 2.0,
        "max_total_cost_usd": 12.0,
        "challenge_max_cost_usd": 1.5,
        "challenge_max_steps": 20,
        "bootstrap_max_steps": 1,
        "intent_worker_max_steps": 8,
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


class TestV061Reliability(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # Group 1: small_suite single 9-flag no early close & 10/16 zero-starvation
    # ------------------------------------------------------------------
    async def test_1_small_suite_single_9flag_no_early_close_and_wave_allocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                session_hours=2.0,
                coverage_round_sec=360.0,
                zero_signal_stagnant_rounds=2,
                pro_takeover_min_global_step=4,
                pro_takeover_max_per_challenge=1,
            )
            spec = ChallengeSpec(
                challenge_id="coursecrack-9f",
                title="CourseCrack 9-Flag",
                description="Multi-stage web challenge with 9 flags",
                category="web",
                total_flags=9,
                points=900,
            )
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=spec,
                        flag="flag{cc_1}",
                        flags=[f"flag{{cc_{i}}}" for i in range(1, 10)],
                    )
                ]
            )
            budget = BudgetTracker()
            pro_takeovers_triggered = 0
            reasoner_round = 0

            def handler(req: httpx.Request) -> httpx.Response:
                nonlocal pro_takeovers_triggered, reasoner_round
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                runtime_txt = msgs[2]["content"] if len(msgs) > 2 else ""
                tools = body.get("tools") or []

                if not tools and "Reasoner" in sys_txt:
                    reasoner_round += 1
                    # Reasoner tries to quit at round 1 & stays stagnant at round 2
                    if reasoner_round == 1:
                        dec = {"execution_mode": "parallel", "stop_challenge": True, "reason_note": "Give up early"}
                    else:
                        dec = {
                            "execution_mode": "parallel",
                            "intents": [{"intent_id": f"w_{reasoner_round}", "goal": "No-op probe", "target_surface": "/", "max_steps": 2}],
                            "reason_note": "Keep probing",
                        }
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

                if "Hot Boost 同上下文" in runtime_txt or "Pro 王牌接管攻坚" in runtime_txt or "[上下文归档索引]" in runtime_txt:
                    if any("[强制收官沉淀]" in str(m.get("content") or "") for m in msgs):
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "wrapup done"}}], "usage": {"prompt_tokens": 90, "completion_tokens": 10}})
                    pro_takeovers_triggered += 1
                    if pro_takeovers_triggered == 1:
                        # First takeover stops without solving -> must allow 2nd takeover later for multi_flag_detected
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "need deeper pivot"}}], "usage": {"prompt_tokens": 120, "completion_tokens": 20}})
                    # Second takeover submits all 9 flags
                    tcs = [
                        {
                            "id": f"sf_{i}",
                            "type": "function",
                            "function": {"name": "submit_flag", "arguments": json.dumps({"answer": f"flag{{cc_{i}}}"})},
                        }
                        for i in range(1, 10)
                    ]
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": tcs}}], "usage": {"prompt_tokens": 120, "completion_tokens": 60}})

                if "## 探索工单" in user_txt:
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "no findings"}}], "usage": {"prompt_tokens": 90, "completion_tokens": 15}})

                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "boot done"}}], "usage": {"prompt_tokens": 80, "completion_tokens": 10}})

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            orch = Orchestrator(settings=settings, adapter=adapter, llm_router=router, tools=[MockTool()], budget=budget)
            cov = TaskCoverage(run_id="r1", task_id=spec.challenge_id)

            # 1) Single challenge: must allocate full remaining session seconds without 1800s cap!
            dur_1 = orch._allocated_duration_for_stage(cov, "coverage", is_small_suite=True, runnable_count=1, effective_concurrency=3)
            self.assertGreater(dur_1, 7000.0)

            # 2) 10 & 16 challenges wave allocation: avoids 30m hogging & covers all
            dur_10 = orch._allocated_duration_for_stage(cov, "coverage", is_small_suite=True, runnable_count=10, effective_concurrency=3)
            self.assertAlmostEqual(dur_10, 7200.0 * 3 / 10 * 0.6, delta=5.0)
            dur_16 = orch._allocated_duration_for_stage(cov, "coverage", is_small_suite=True, runnable_count=16, effective_concurrency=2)
            self.assertGreaterEqual(dur_16, 360.0)
            self.assertLessEqual(dur_16, 1800.0)

            # 3) Run SolverLoop directly with is_small_suite=True, remaining_unsolved_count=1
            outcome = await orch.solver.solve_challenge(
                spec,
                macro_stage="coverage",
                is_small_suite=True,
                remaining_unsolved_count=1,
            )
            self.assertTrue(outcome.solved)
            self.assertEqual(pro_takeovers_triggered, 2)
            events = [ev["event_type"] for ev in orch.logger.read_events()]
            self.assertIn("small_suite_stagnation_reset", events)
            self.assertEqual(events.count("cairn_hot_boost_window"), 2)

    # ------------------------------------------------------------------
    # Group 2: _run_react_window pro_takeover archive + read_context + chal__01 + tool pairing
    # ------------------------------------------------------------------
    async def test_2_react_window_pro_takeover_archive_and_read_context_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                challenge_max_steps=60,
                pro_takeover_max_steps=20,
                hot_boost_max_steps=20,
                pro_takeover_min_cairn_round=1,
                pro_takeover_min_global_step=1,
                context_archive_max_tokens=42000,
                context_archive_low_watermark_tokens=23000,
                context_archive_keep_recent_turns=4,
            )
            chal_id = "chal__01"
            spec = ChallengeSpec(challenge_id=chal_id, title="Double Underscore", description="Test archive", category="web", points=300)
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{arch_e2e_ok}")])
            read_tool = ReadContextTool(logs_dir=settings.logs_dir)

            big_payloads = {f"probe:step_{i}": f"ITEM_{i}_MARKER " + ("Z" * 18000) for i in range(1, 30)}
            captured_archive_id: str | None = None
            captured_post_archive_msgs: list[dict[str, object]] = []
            takeover_step = 0

            def handler(req: httpx.Request) -> httpx.Response:
                nonlocal captured_archive_id, takeover_step
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                user_txt = msgs[1]["content"]
                runtime_txt = msgs[2]["content"] if len(msgs) > 2 else ""
                tools = body.get("tools") or []

                if "## 题目简报" in user_txt and not tools:
                    dec = {"execution_mode": "pro_takeover", "deep_pro_goal": "Exploit chal__01", "reason_note": "pro takeover test"}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

                if "Hot Boost 同上下文" in runtime_txt or "Pro 王牌接管攻坚" in runtime_txt or "[上下文归档索引]" in runtime_txt:
                    takeover_step += 1
                    # Check if archive index message appeared in msgs
                    for m in msgs:
                        c = str(m.get("content") or "")
                        if "[上下文归档索引]" in c and "archive_id=" in c:
                            import re as _re
                            m_id = _re.search(r"archive_id=([a-zA-Z0-9._-]+)", c)
                            if m_id:
                                captured_archive_id = m_id.group(1)
                                captured_post_archive_msgs.clear()
                                captured_post_archive_msgs.extend(msgs)

                    if any("ITEM_1_MARKER" in str(m.get("content") or "") for m in msgs if m.get("role") == "tool") and captured_archive_id:
                        tc = {"id": f"sf_{takeover_step}", "type": "function", "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{arch_e2e_ok}"})}}
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                    if captured_archive_id:
                        # Invoke read_context on archived records!
                        tc = {"id": f"rc_{takeover_step}", "type": "function", "function": {"name": "read_context", "arguments": json.dumps({"archive_id": captured_archive_id, "offset": 0, "limit": 6})}}
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                    # Emit 8 tool_calls per turn (~22KB per turn) -> exceeds 42000 estimated tokens by turn 7
                    tcs = [
                        {
                            "id": f"p_{takeover_step}_{j}",
                            "type": "function",
                            "function": {
                                "name": "mock_probe",
                                "arguments": json.dumps({"action": "probe", "target": f"step_{(takeover_step - 1) * 4 + j}"}),
                            },
                        }
                        for j in range(1, 9)
                    ]
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": tcs}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "boot done"}}], "usage": {"prompt_tokens": 80, "completion_tokens": 10}})

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool(target_responses=big_payloads), read_tool],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            outcome = await solver.solve_challenge(spec, macro_stage="revisit")
            self.assertTrue(outcome.solved)
            self.assertIsNotNone(captured_archive_id)
            assert captured_archive_id is not None

            # Verify strict tool_calls <-> tool pairing in archived/trimmed messages
            for idx, msg in enumerate(captured_post_archive_msgs):
                if msg.get("role") == "tool":
                    # Must follow either assistant(tool_calls) or another tool from same turn
                    prev = captured_post_archive_msgs[idx - 1]
                    self.assertIn(prev.get("role"), ("assistant", "tool"))

            # Verify chal__01 scope succeeds & unrelated chal__02 is blocked
            with scoped_tool_context("chal__01::gen=2"):
                ok_res = await read_tool.execute(archive_id=captured_archive_id, offset=0, limit=4)
                self.assertTrue(ok_res.ok)
                self.assertIn("ITEM_1_MARKER", ok_res.summary)
            with scoped_tool_context("chal__02::gen=1"):
                deny_res = await read_tool.execute(archive_id=captured_archive_id, offset=0, limit=4)
                self.assertFalse(deny_res.ok)
                self.assertEqual(deny_res.error, "scope_violation")

    # ------------------------------------------------------------------
    # Group 3: promising_bonus_granted syncs IntentWorker & wrap-up past base cap
    # ------------------------------------------------------------------
    async def test_3_promising_bonus_syncs_intent_worker_and_wrapup_past_base_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                challenge_max_steps=5,
                promising_step_bonus=8,
                pro_takeover_max_steps=1,
                hot_boost_max_steps=1,
                pro_takeover_min_cairn_round=1,
                pro_takeover_min_global_step=1,
            )
            spec = ChallengeSpec(challenge_id="bonus-01", title="Bonus", description="Step cap sync", category="web", points=300)
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{bonus_ok}")])
            budget = BudgetTracker()
            # Pre-consume 6 steps (already >= base challenge_max_steps=5!)
            cstats = budget.get_challenge_stats("bonus-01")
            cstats.steps_used = 6

            intent_ran_calls = 0
            wrapup_ran = False

            def handler(req: httpx.Request) -> httpx.Response:
                nonlocal intent_ran_calls, wrapup_ran
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []

                if not tools and "Reasoner" in sys_txt:
                    if intent_ran_calls == 0:
                        dec = {"execution_mode": "parallel", "intents": [{"intent_id": "w_bonus", "goal": "Probe beyond base cap", "target_surface": "/api", "max_steps": 2}]}
                    elif not wrapup_ran:
                        dec = {"execution_mode": "pro_takeover", "deep_pro_goal": "Wrapup past base cap"}
                    else:
                        dec = {"execution_mode": "parallel", "intents": [{"intent_id": "w_finish", "goal": "Collect flag", "target_surface": "/api", "max_steps": 2}]}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

                if "## 探索工单" in user_txt:
                    intent_ran_calls += 1
                    t_msgs = [m for m in msgs if m.get("role") == "tool"]
                    if wrapup_ran and not t_msgs:
                        tc0 = {"id": "wp0", "type": "function", "function": {"name": "mock_probe", "arguments": json.dumps({"action": "exploit", "target": "bonus-01"})}}
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc0]}}], "usage": {"prompt_tokens": 90, "completion_tokens": 20}})
                    obs_args = (
                        {"summary": "solved after wrapup", "candidate_flags": ["flag{bonus_ok}"], "discovered_facts": [{"statement": "Flag extracted", "evidence": "flag{bonus_ok}"}]}
                        if wrapup_ran
                        else {"summary": "probed", "discovered_facts": [{"statement": "Found route /v2", "evidence": "200"}]}
                    )
                    tc = {"id": "w1", "type": "function", "function": {"name": "submit_observation", "arguments": json.dumps(obs_args)}}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 90, "completion_tokens": 20}})

                if any("[强制收官沉淀]" in str(m.get("content") or "") for m in msgs):
                    wrapup_ran = True
                    tc = {
                        "id": "ub",
                        "type": "function",
                        "function": {
                            "name": "update_blackboard",
                            "arguments": json.dumps(
                                {
                                    "entry_type": "fact",
                                    "content": "Wrapup recorded beyond base cap",
                                    "detail": "real probe",
                                }
                            ),
                        },
                    }
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

                if any("Hot Boost 同上下文" in str(m.get("content") or "") for m in msgs) or "Pro 王牌接管攻坚" in user_txt:
                    tool_msgs_p = [m for m in msgs if m.get("role") == "tool"]
                    if not wrapup_ran:
                        wrapup_ran = True
                        tc = {
                            "id": "ub",
                            "type": "function",
                            "function": {
                                "name": "update_blackboard",
                                "arguments": json.dumps(
                                    {
                                        "entry_type": "fact",
                                        "content": "Wrapup recorded beyond base cap",
                                        "detail": "real probe",
                                    }
                                ),
                            },
                        }
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                    if any("Wrapup recorded beyond base cap" in str(m.get("content") or "") for m in tool_msgs_p):
                        tc = {"id": "sf", "type": "function", "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{bonus_ok}"})}}
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                    tc = {"id": "mp", "type": "function", "function": {"name": "mock_probe", "arguments": json.dumps({"action": "probe", "target": "x"})}}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "boot"}}], "usage": {"prompt_tokens": 80, "completion_tokens": 10}})

            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool(target_responses={"exploit:bonus-01": "ok flag{bonus_ok}"})],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            cp = ChallengeCheckpoint(
                challenge_id="bonus-01",
                blackboard=Blackboard(challenge_id="bonus-01", category="web"),
                pre_recon_done=True,
                bootstrapped=True,
                promising_bonus_granted=True,
                global_step=6,
                budget_steps_snapshot=6,
            )
            cp.blackboard.add_fact("Seed", evidence="ev", step=1, state="verified")
            solver._save_checkpoint(cp)

            outcome = await solver.solve_challenge(spec, macro_stage="revisit")
            self.assertGreaterEqual(intent_ran_calls, 2)
            self.assertTrue(wrapup_ran)
            self.assertTrue(
                any("Wrapup recorded beyond base cap" in f.statement for f in outcome.blackboard.verified_facts)
            )
            self.assertTrue(outcome.solved)

    # ------------------------------------------------------------------
    # Group 4: fallback_deep_pro gating & step_slice_done early return
    # ------------------------------------------------------------------
    async def test_4_fallback_deep_pro_gating_and_slice_early_return(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp, pro_takeover_min_cairn_round=3, pro_takeover_min_global_step=18)
            spec = ChallengeSpec(challenge_id="deep-gate-01", title="DeepGate", description="Gate test", category="web", points=250)

            # Part A: coverage round 1 -> fallback_deep_pro must defer to deep_single Flash Worker
            adapter_a = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{deferred_flash_ok}")])
            pro_window_called = False
            flash_worker_called = False

            def handler_a(req: httpx.Request) -> httpx.Response:
                nonlocal pro_window_called, flash_worker_called
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []

                if not tools and "Reasoner" in sys_txt:
                    dec = {"intents": [], "fallback_deep_pro": True, "deep_pro_goal": "Exploit via deep path"}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                if "深度 Pro 专项排障" in user_txt:
                    pro_window_called = True
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "done"}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                if "## 探索工单" in user_txt:
                    flash_worker_called = True
                    self.assertEqual(body["model"], settings.llm.fast_model)
                    self.assertIn("Exploit via deep path", user_txt)
                    t_msgs = [m for m in msgs if m.get("role") == "tool"]
                    if not t_msgs:
                        tc0 = {"id": "pr0", "type": "function", "function": {"name": "mock_probe", "arguments": json.dumps({"action": "exploit", "target": "deep-gate-01"})}}
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc0]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                    tc = {"id": "so", "type": "function", "function": {"name": "submit_observation", "arguments": json.dumps({"summary": "got it", "candidate_flags": ["flag{deferred_flash_ok}"], "discovered_facts": [{"statement": "Flag found", "evidence": "flag{deferred_flash_ok}"}]})}}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "boot"}}], "usage": {"prompt_tokens": 80, "completion_tokens": 10}})

            logger_a = TraceLogger(settings.logs_dir)
            solver_a = SolverLoop(
                settings=settings,
                adapter=adapter_a,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler_a)),
                tools=[MockTool(target_responses={"exploit:deep-gate-01": "hit flag{deferred_flash_ok}"})],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger_a,
            )
            cp_a = ChallengeCheckpoint(challenge_id=spec.challenge_id, blackboard=Blackboard(challenge_id=spec.challenge_id, category="web"), pre_recon_done=True, bootstrapped=True)
            cp_a.blackboard.add_fact("Seed", evidence="e", step=1, state="verified")
            solver_a._save_checkpoint(cp_a)

            out_a = await solver_a.solve_challenge(spec, macro_stage="coverage")
            self.assertFalse(pro_window_called)
            self.assertTrue(flash_worker_called)
            self.assertTrue(out_a.solved)
            self.assertIn("fallback_deep_pro_deferred", [e["event_type"] for e in logger_a.read_events()])

            # Part B: revisit stage fallback_deep_pro hits deadline -> returns step_slice_done without stagnant_rounds += 1
            adapter_b = MockAdapter(challenges=[MockChallengeRecord(spec=ChallengeSpec(challenge_id="deep-slice-02", title="Slice", description="S", category="web"), flag="flag{x}")])

            def handler_b(req: httpx.Request) -> httpx.Response:
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                tools = body.get("tools") or []
                if not tools and "Reasoner" in sys_txt:
                    dec = {"intents": [], "fallback_deep_pro": True, "deep_pro_goal": "Run deep audit"}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "working"}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

            solver_b = SolverLoop(
                settings=settings,
                adapter=adapter_b,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler_b)),
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            cp_b = ChallengeCheckpoint(challenge_id="deep-slice-02", blackboard=Blackboard(challenge_id="deep-slice-02", category="web"), pre_recon_done=True, bootstrapped=True, stagnant_rounds=0)
            cp_b.blackboard.add_fact("Seed", evidence="e", step=1, state="verified")
            solver_b._save_checkpoint(cp_b)

            # Very tight deadline triggers round_time_budget_reached (step_slice_done) inside Pro window
            out_b = await solver_b.solve_challenge(
                (await adapter_b.list_challenges())[0],
                macro_stage="revisit",
                max_duration_sec=0.01,
            )
            self.assertEqual(out_b.status, "step_slice_done")
            reloaded_b = solver_b.checkpoints.load_challenge_state("deep-slice-02", ChallengeCheckpoint)
            assert reloaded_b is not None
            self.assertEqual(reloaded_b.stagnant_rounds, 0)

    # ------------------------------------------------------------------
    # Group 5: 409 backoff + concurrency recovery & failed start doesn't pollute coverage
    # ------------------------------------------------------------------
    async def test_5_concurrency_409_recovery_and_failed_start_preserves_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp, max_concurrent_challenges=2)
            specs = [
                ChallengeSpec(challenge_id=f"c{i}", title=f"C{i}", description="Test", category="web")
                for i in range(1, 5)
            ]
            recs = [MockChallengeRecord(spec=s, flag=f"flag{{c{i}}}") for i, s in enumerate(specs, 1)]
            base_adapter = MockAdapter(challenges=recs)
            c1_failed_once = False

            class _Flaky409Adapter(MockAdapter):
                async def start_challenge(self, challenge_id: str):
                    nonlocal c1_failed_once
                    if challenge_id == "c1" and not c1_failed_once:
                        c1_failed_once = True
                        raise TSecBenchAPIError(409, "concurrency_limit", "active slot limit", "mock", "")
                    return await super().start_challenge(challenge_id)

            adapter = _Flaky409Adapter(challenges=recs)

            def handler(req: httpx.Request) -> httpx.Response:
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []
                if not tools and "Reasoner" in sys_txt:
                    dec = {"execution_mode": "deep_single", "intents": [{"intent_id": "w1", "goal": "Solve", "target_surface": "/", "max_steps": 2}]}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}], "usage": {"prompt_tokens": 90, "completion_tokens": 20}})
                if "## 探索工单" in user_txt:
                    import re as _re
                    m = _re.search(r"ID: `(c\d)`", user_txt)
                    cid = m.group(1) if m else "c1"
                    t_msgs = [m for m in msgs if m.get("role") == "tool"]
                    if not t_msgs:
                        tc0 = {"id": "pr0", "type": "function", "function": {"name": "mock_probe", "arguments": json.dumps({"action": "probe", "target": cid})}}
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc0]}}], "usage": {"prompt_tokens": 90, "completion_tokens": 20}})
                    tc = {"id": "so", "type": "function", "function": {"name": "submit_observation", "arguments": json.dumps({"summary": "ok", "candidate_flags": [f"flag{{{cid}}}"], "discovered_facts": [{"statement": "Flag", "evidence": f"flag{{{cid}}}"}]})}}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 90, "completion_tokens": 20}})
                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "boot"}}], "usage": {"prompt_tokens": 70, "completion_tokens": 10}})

            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool(target_responses={f"probe:c{i}": f"ok flag{{c{i}}}" for i in range(1, 5)})],
            )

            # Check failed start helper invariant directly
            cov_failed_start = TaskCoverage(run_id="r", task_id="c1", dispatch_count=1, start_count=1, confirmed_start_count=0)
            orch.state.manifest.task_coverage["c1"] = cov_failed_start
            self.assertFalse(orch._is_zero_signal_challenge(specs[0]))
            self.assertEqual(orch._determine_macro_stage([specs[0]]), "coverage")
            orch.state.manifest.task_coverage.pop("c1", None)

            state = await orch.run()
            self.assertEqual(set(state.solved_ids), {"c1", "c2", "c3", "c4"})
            events = [e["event_type"] for e in orch.logger.read_events()]
            self.assertIn("concurrency_backoff", events)
            self.assertIn("concurrency_recovered", events)
            self.assertEqual(state.effective_concurrency, 2)
            # Only c1 had 1 failed start + 1 confirmed start -> dispatch_count=2, confirmed_start_count=1
            self.assertEqual(state.manifest.task_coverage["c1"].confirmed_start_count, 1)

    # ------------------------------------------------------------------
    # Group 6: Dynamic prompt/thinking reservation, SQLite replay, CHAP billing
    # ------------------------------------------------------------------
    async def test_6_dynamic_reservation_sqlite_replay_and_chap_billing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Subtest A: huge prompt + high effort exceeds tight global cap at reservation
            settings_tight = _make_settings(tmp, max_total_cost_usd=0.005, challenge_max_cost_usd=0.005)
            budget_a = BudgetTracker()
            router_a = LLMRouter(
                settings_tight,
                transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}], "usage": {"prompt_tokens": 100, "completion_tokens": 10}})),
                budget=budget_a,
            )
            big_msgs = [{"role": "user", "content": "A" * 60000}]
            with self.assertRaises(LLMRouterError) as ctx_err:
                await router_a.chat(
                    tier="fast",
                    messages=big_msgs,
                    reasoning_effort="high",
                    challenge_id="chal-res",
                )
            self.assertEqual(ctx_err.exception.error_category, "budget_limit")

            # Also per-challenge in-flight reservation prevents over-spending (keep global cap high)
            settings_chal_cap = _make_settings(tmp, max_total_cost_usd=1.0, challenge_max_cost_usd=0.02)
            ok1, _, _ = await budget_a.reserve_call_budget(
                settings_chal_cap, reservation_id="r1", tier="fast", challenge_id="c-par", estimated_cost_usd=0.015
            )
            self.assertTrue(ok1)
            ok2, reason2, _ = await budget_a.reserve_call_budget(
                settings_chal_cap, reservation_id="r2", tier="fast", challenge_id="c-par", estimated_cost_usd=0.01
            )
            self.assertFalse(ok2)
            self.assertIn("challenge_cost", reason2)
            budget_a.release_call_budget("r1")

            # Subtest B: Crash without saving global_state.json -> fresh Orchestrator replays SQLite receipts
            tmp_crash = Path(tmp) / "crash_ws"
            settings_crash = _make_settings(str(tmp_crash))
            settings_crash.ensure_directories()
            store = EvidenceStore(settings_crash.sqlite_db_path)
            store.record_receipt(
                UsageReceipt(
                    scope_key="old_run:chal-crash-1:g1",
                    logical_call_id="lc1",
                    attempt_id="lc1:a1",
                    role="solver",
                    model=settings_crash.llm.fast_model,
                    input_tokens=10000,
                    cached_tokens=0,
                    output_tokens=2000,
                    input_known=True,
                    output_known=True,
                    usage_known=True,
                    cache_known=True,
                    cost_usd=0.25,
                )
            )
            store.record_receipt(
                UsageReceipt(
                    scope_key="chap:chal-crash-1",
                    logical_call_id="lc2",
                    attempt_id="lc2:a1",
                    role="chap",
                    model=settings_crash.llm.fast_model,
                    input_tokens=5000,
                    cached_tokens=0,
                    output_tokens=500,
                    input_known=True,
                    output_known=True,
                    usage_known=True,
                    cache_known=True,
                    cost_usd=0.05,
                )
            )
            orch_replayed = Orchestrator(
                settings=settings_crash,
                adapter=MockAdapter(),
                llm_router=LLMRouter(settings_crash, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={}))),
                tools=[MockTool()],
            )
            self.assertAlmostEqual(orch_replayed.state.budget.total_cost_usd, 0.30, places=6)
            self.assertAlmostEqual(orch_replayed.state.budget.get_challenge_stats("chal-crash-1").cost_usd, 0.30, places=6)

            # Subtest C: CHAP distillation logs non-zero cost_usd & attributes to challenge_id
            chap_payload = {"summary_text": "S", "new_facts": [], "dead_ends": [], "next_priorities": ["Continue"]}
            budget_c = BudgetTracker()
            logger_c = TraceLogger(settings_crash.logs_dir)
            router_c = LLMRouter(
                settings_crash,
                supports_distillation=True,
                budget=budget_c,
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": json.dumps(chap_payload)}}],
                            "usage": {"prompt_tokens": 10000, "completion_tokens": 1000, "prompt_tokens_details": {"cached_tokens": 0}},
                        },
                    )
                ),
            )
            handoff = ChapHandoffManager()
            bb_c = Blackboard(challenge_id="chal-chap-bill", category="web")
            await handoff.create_handoff(
                epoch=1,
                reason="step_threshold",
                blackboard=bb_c,
                recent_messages=[{"role": "system", "content": "sys"}, {"role": "user", "content": "u"}, {"role": "assistant", "content": "a"}],
                current_step=5,
                llm_router=router_c,
                budget=budget_c,
                logger=logger_c,
            )
            chap_evs = [e for e in logger_c.read_events() if e["event_type"] == "chap_llm_call"]
            self.assertEqual(len(chap_evs), 1)
            self.assertGreater(chap_evs[0]["usage"]["cost_usd"], 0.0)
            self.assertGreater(budget_c.get_challenge_stats("chal-chap-bill").cost_usd, 0.0)

    # ------------------------------------------------------------------
    # Group 7: SubmitFlagTool already-accepted local block & SIGTERM cleanup
    # ------------------------------------------------------------------
    async def test_7_submit_flag_already_accepted_block_and_sigterm_concurrent_cleanup(self) -> None:
        # Subtest A: SubmitFlagTool blocks already-discovered flag without hitting adapter
        class _TrackSubmitAdapter(MockAdapter):
            def __init__(self) -> None:
                super().__init__()
                self.submit_count = 0

            async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
                self.submit_count += 1
                return await super().submit_answer(challenge_id, answer)

        adp_flag = _TrackSubmitAdapter()
        ctx = _SolverRuntimeContext(adp_flag)
        ctx.challenge_id = "web-easy-01"
        ctx.blackboard = Blackboard(challenge_id="web-easy-01", category="web")
        ctx.blackboard.add_flag("flag{mock_web_cookie_bypass_01}", step=1)
        tool = SubmitFlagTool(ctx)
        with _scoped_solver_ctx(ctx):
            res_dup = await tool.execute(answer="flag{mock_web_cookie_bypass_01}")
            self.assertTrue(res_dup.ok)
            self.assertIn("ALREADY accepted", res_dup.summary)
            self.assertEqual(adp_flag.submit_count, 0)
            self.assertFalse(ctx.blackboard_progressed)

        # Subtest B: IntentWorker cancellation cleans subprocesses in worker_scope before re-raising
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp, max_concurrent_challenges=2)
            started_subproc = asyncio.Event()

            class _SignalBashTool(BashTool):
                async def execute(self, *, log_dir: Path | None = None, **kwargs):
                    started_subproc.set()
                    return await super().execute(log_dir=log_dir, **kwargs)

            router_hang = LLMRouter(
                settings,
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": "",
                                        "tool_calls": [
                                            {
                                                "id": "sleep_1",
                                                "type": "function",
                                                "function": {
                                                    "name": "bash_exec",
                                                    "arguments": json.dumps(
                                                        {
                                                            "command": f'"{sys.executable}" -c "import time; time.sleep(20)"',
                                                            "timeout_sec": 20,
                                                        }
                                                    ),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 80, "completion_tokens": 15},
                        },
                    )
                ),
            )
            iw = IntentWorker(
                settings=settings,
                llm_router=router_hang,
                tools=[_SignalBashTool()],
                budget=BudgetTracker(),
            )
            chal_sig = ChallengeSpec(challenge_id="sig-01", title="Sig", description="Sig", category="web")
            worker_task = asyncio.create_task(
                iw.run_intent(
                    challenge=chal_sig,
                    skill_content="",
                    ticket=IntentTicket(intent_id="w_sig", goal="Sleep", max_steps=2),
                )
            )
            await asyncio.wait_for(started_subproc.wait(), timeout=5.0)
            await asyncio.sleep(0.15)
            worker_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await worker_task
            self.assertEqual(active_subprocess_count("sig-01"), 0)

            # Subtest C: Orchestrator stop_event releases multiple active containers concurrently
            closed_tasks: list[str] = []

            class _SlowCloseAdapter(MockAdapter):
                def __init__(self) -> None:
                    super().__init__()
                    self.run_id = "test-sigterm-run"
                    self.resource_registry = ResourceRegistry()

                async def close_challenge(self, challenge_id: str) -> None:
                    await asyncio.sleep(0.15)
                    closed_tasks.append(challenge_id)
                    await super().close_challenge(challenge_id)

            adp_close = _SlowCloseAdapter()
            orch = Orchestrator(
                settings=settings,
                adapter=adp_close,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={}))),
                tools=[MockTool()],
            )
            # Register 2 owned active resources
            for idx, cid in enumerate(("r-a", "r-b"), 1):
                adp_close.resource_registry.register_owned(
                    scope=Scope(run_id=adp_close.run_id, task_id=cid, generation=1),
                    external_ref=f"ext-{cid}",
                    owner_proof_ref=f"proof-{cid}",
                )
            t0 = asyncio.get_running_loop().time()
            await orch._cleanup_owned_active_resources()
            elapsed = asyncio.get_running_loop().time() - t0
            self.assertEqual(set(closed_tasks), {"r-a", "r-b"})
            self.assertLess(elapsed, 0.28)


if __name__ == "__main__":
    unittest.main()
