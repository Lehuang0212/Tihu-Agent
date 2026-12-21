"""Offline unit tests for v0.9.0 Sprint 1 multi-flag scaling, frozen-schema grace wrap-up, and submit caps (P0-2)."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

import httpx

from config.settings import BudgetConfig, Settings
from tihu_agent.adapters.base import ChallengeSpec, SubmitResult
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker, compute_multi_flag_multiplier
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.solver_loop import (
    ChallengeCheckpoint,
    SolverLoop,
    SubmitFlagTool,
    _SolverRuntimeContext,
    _scoped_solver_ctx,
)
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def _make_settings(ws: Path, **budget_overrides: object) -> Settings:
    settings = Settings(_env_file=None, workspace_dir=ws)
    settings.budget.solver_mode = "continuous"
    settings.budget.max_concurrent_challenges = 1
    settings.budget.small_suite_threshold = 0
    settings.budget.continuous_min_steps_before_stop = 0
    settings.budget.enable_auto_rag_on_bootstrap = False
    settings.budget.enable_auto_rag_on_stagnation = False
    for k, v in budget_overrides.items():
        setattr(settings.budget, k, v)
    settings.ensure_directories()
    return settings


class TestMultiFlagBudgetGrace(unittest.IsolatedAsyncioTestCase):
    async def test_multi_flag_proportional_scaling_respects_global_cap_first(self) -> None:
        cfg = BudgetConfig(
            max_total_cost_usd=5.0,
            challenge_max_cost_usd=2.0,
            continuous_challenge_max_steps=240,
            multi_flag_step_multiplier=3.0,
            multi_flag_max_multiplier=6.0,
        )

        # 1) Proportional multiplier scaling with multi_flag_max_multiplier ceiling
        self.assertEqual(compute_multi_flag_multiplier(cfg, total_flags=1, multi_flag_detected=False), 1.0)
        self.assertEqual(compute_multi_flag_multiplier(cfg, total_flags=1, multi_flag_detected=True), 3.0)
        self.assertEqual(compute_multi_flag_multiplier(cfg, total_flags=2, multi_flag_detected=False), 3.0)
        self.assertEqual(compute_multi_flag_multiplier(cfg, total_flags=3, multi_flag_detected=False), 3.0)
        self.assertEqual(compute_multi_flag_multiplier(cfg, total_flags=4, multi_flag_detected=False), 4.0)
        self.assertEqual(compute_multi_flag_multiplier(cfg, total_flags=6, multi_flag_detected=False), 6.0)
        self.assertEqual(compute_multi_flag_multiplier(cfg, total_flags=9, multi_flag_detected=False), 6.0)

        # 2) SolverLoop._effective_challenge_budget_caps produces exact proportional step/cost caps
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(
                ws,
                max_total_cost_usd=5.0,
                challenge_max_cost_usd=2.0,
                continuous_challenge_max_steps=240,
                multi_flag_step_multiplier=3.0,
                multi_flag_max_multiplier=6.0,
            )
            budget = BudgetTracker()
            solver = SolverLoop(
                settings=settings,
                adapter=MockAdapter(),
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={}))),
                tools=[MockTool()],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            for flag_cnt, expected_steps, expected_mult in (
                (1, 240, 1.0),
                (4, 960, 4.0),
                (6, 1440, 6.0),
                (9, 1440, 6.0),
            ):
                bb = Blackboard(challenge_id=f"mf-{flag_cnt}", category="web")
                bb.sync_platform_flag_progress(total_flags=flag_cnt)
                st = ChallengeCheckpoint(challenge_id=f"mf-{flag_cnt}", blackboard=bb)
                steps_cap, cost_mult = solver._effective_challenge_budget_caps(st, None)
                self.assertEqual(steps_cap, expected_steps)
                self.assertEqual(cost_mult, expected_mult)

            # 3) Global max_total_cost_usd MUST fire BEFORE per-challenge multi-flag scaling!
            # Challenge cap with 6x mult would be 2.0 * 6.0 = $12.0, but global cap is $5.0.
            budget.total_cost_usd = 4.95
            cstats = budget.get_challenge_stats("mf-6")
            cstats.cost_usd = 2.0
            cstats.cost_limit_multiplier = 6.0

            ok_res, reason_res, _ = await budget.reserve_call_budget(
                settings,
                reservation_id="res-global-first",
                tier="fast",
                challenge_id="mf-6",
                estimated_cost_usd=0.10,
                cost_limit_multiplier=6.0,
            )
            self.assertFalse(ok_res)
            self.assertIn("global_cost_reservation_exceeded", reason_res)

            budget.total_cost_usd = 5.0
            ok_cont, reason_cont = budget.can_continue_challenge(
                "mf-6",
                settings.budget,
                cost_limit_multiplier=6.0,
            )
            self.assertFalse(ok_cont)
            self.assertIn("global_cost_limit_reached", reason_cont)

            # Also verify RunClock / session time limit fires before per-challenge scaling
            budget.total_cost_usd = 0.0
            budget.session_elapsed_sec = settings.budget.session_hours * 3600.0 + 1.0
            ok_time, reason_time = budget.can_continue_challenge(
                "mf-6",
                settings.budget,
                cost_limit_multiplier=6.0,
            )
            self.assertFalse(ok_time)
            self.assertEqual(reason_time, "session_time_limit_reached")

    async def test_budget_grace_wrapup_rescues_last_turn_flag_with_frozen_tools(self) -> None:
        # Part A: Single-flag hits step limit -> 2-turn frozen-schema grace wrap-up rejects mock_probe
        #         with grace_wrapup_readonly_rejected, preserves tools[...] byte-for-byte, and rescues flag!
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(
                ws,
                continuous_challenge_max_steps=2,
                continuous_max_steps_per_slice=10,
                budget_grace_wrapup_steps=2,
                container_ttl_guard_sec=1560.0,
            )
            spec = ChallengeSpec(
                challenge_id="grace-single-01",
                title="Grace Wrapup Rescue",
                description="Hits step limit right before submitting flag",
                category="web",
            )
            real_flag = "flag{grace_wrapup_rescued_01}"
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag=real_flag)])

            probe_executions = 0

            class _CountingMockTool(MockTool):
                async def execute(self, *, log_dir: Path | None = None, **kwargs):
                    nonlocal probe_executions
                    probe_executions += 1
                    return await super().execute(log_dir=log_dir, **kwargs)

            wire_tools_snapshots: list[str] = []
            seen_tool_messages: list[str] = []
            turn = 0

            def handler(req: httpx.Request) -> httpx.Response:
                nonlocal turn
                turn += 1
                body = json.loads(req.content.decode("utf-8"))
                wire_tools_snapshots.append(json.dumps(body.get("tools"), sort_keys=True))
                for m in body["messages"]:
                    if m.get("role") == "tool":
                        seen_tool_messages.append(str(m.get("content") or ""))

                if turn in (1, 2):
                    # Regular turns exhaust continuous_challenge_max_steps=2
                    tc = {
                        "id": f"reg_{turn}",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "probe", "target": f"/step{turn}"}),
                        },
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 200, "completion_tokens": 20},
                        },
                    )
                if turn == 3:
                    # Grace round 1: attempt disallowed mock_probe + allowed update_blackboard
                    tcs = [
                        {
                            "id": "grace_blocked",
                            "type": "function",
                            "function": {
                                "name": "mock_probe",
                                "arguments": json.dumps({"action": "probe", "target": "/forbidden_in_grace"}),
                            },
                        },
                        {
                            "id": "grace_bb",
                            "type": "function",
                            "function": {
                                "name": "update_blackboard",
                                "arguments": json.dumps(
                                    {"entry_type": "fact", "content": "Extracted key before wrapup", "detail": "step 2"}
                                ),
                            },
                        },
                    ]
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": tcs}}],
                            "usage": {"prompt_tokens": 240, "completion_tokens": 30},
                        },
                    )
                # Grace round 2: submit the verified flag!
                tc_sub = {
                    "id": "grace_submit",
                    "type": "function",
                    "function": {
                        "name": "submit_flag",
                        "arguments": json.dumps({"answer": real_flag}),
                    },
                }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc_sub]}}],
                        "usage": {"prompt_tokens": 260, "completion_tokens": 20},
                    },
                )

            logger = TraceLogger(settings.logs_dir)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[_CountingMockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
            )
            outcome = await solver.solve_challenge(spec, macro_stage="revisit")
            self.assertTrue(outcome.solved)
            self.assertEqual(outcome.status, "solved")
            self.assertEqual(outcome.blackboard.discovered_flags, [real_flag])
            # Disallowed mock_probe in grace round 1 was NOT executed (still only 2 executions from regular turns)!
            self.assertEqual(probe_executions, 2)
            # Wire tool_schemas remained byte-for-byte identical across regular AND grace turns!
            self.assertEqual(len(wire_tools_snapshots), 4)
            for snap in wire_tools_snapshots[1:]:
                self.assertEqual(snap, wire_tools_snapshots[0])
            # Grace round 1 received readonly rejection message
            self.assertTrue(
                any("only allows submit_flag or update_blackboard" in m for m in seen_tool_messages),
                f"Missing grace rejection message in {seen_tool_messages}",
            )
            events = [e["event_type"] for e in logger.read_events()]
            self.assertEqual(events.count("budget_grace_wrapup_call"), 2)

        # Part B: Multi-flag partial rescue in grace wrap-up grants +60 emergency_step_bonus & continues to solve!
        with tempfile.TemporaryDirectory() as tmp2:
            ws2 = Path(tmp2)
            settings2 = _make_settings(
                ws2,
                continuous_challenge_max_steps=1,
                continuous_max_steps_per_slice=10,
                multi_flag_step_multiplier=2.0,
                budget_grace_wrapup_steps=2,
                container_ttl_guard_sec=1560.0,
            )
            spec2 = ChallengeSpec(
                challenge_id="grace-multi-02",
                title="Grace Multi-Flag Bonus",
                description="Partial flag rescue triggers +60 steps",
                category="web",
                total_flags=2,
            )
            adapter2 = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=spec2,
                        flags=["flag{grace_part1_alpha}", "flag{grace_part2_beta}"],
                    )
                ]
            )
            turn2 = 0

            def handler2(req: httpx.Request) -> httpx.Response:
                nonlocal turn2
                turn2 += 1
                if turn2 <= 2:
                    # 2 regular steps exhaust 1 * 2.0 = 2 step cap
                    tc = {
                        "id": f"mreg_{turn2}",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "probe", "target": f"/m{turn2}"}),
                        },
                    }
                elif turn2 == 3:
                    # Grace round 1: submit partial Flag 1 -> triggers +60 emergency_step_bonus!
                    tc = {
                        "id": "mgrace_f1",
                        "type": "function",
                        "function": {
                            "name": "submit_flag",
                            "arguments": json.dumps({"answer": "flag{grace_part1_alpha}"}),
                        },
                    }
                else:
                    # Bonus step resumes normal loop and submits Flag 2!
                    tc = {
                        "id": "mbonus_f2",
                        "type": "function",
                        "function": {
                            "name": "submit_flag",
                            "arguments": json.dumps({"answer": "flag{grace_part2_beta}"}),
                        },
                    }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 180, "completion_tokens": 20},
                    },
                )

            logger2 = TraceLogger(settings2.logs_dir)
            solver2 = SolverLoop(
                settings=settings2,
                adapter=adapter2,
                llm_router=LLMRouter(settings2, transport=httpx.MockTransport(handler2)),
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings2.evolution_db_dir),
                checkpoints=CheckpointManager(settings2.checkpoints_dir),
                logger=logger2,
            )
            out2 = await solver2.solve_challenge(spec2, macro_stage="revisit")
            self.assertTrue(out2.solved)
            self.assertEqual(
                out2.blackboard.discovered_flags,
                ["flag{grace_part1_alpha}", "flag{grace_part2_beta}"],
            )
            cp2 = solver2.checkpoints.load_challenge_state("grace-multi-02", ChallengeCheckpoint)
            assert cp2 is not None
            self.assertEqual(cp2.emergency_step_bonus, 60)
            self.assertIn("budget_grace_emergency_bonus", [e["event_type"] for e in logger2.read_events()])

            # Part C: Headroom guard blocks grace wrap-up when TTL <= 15s (0 LLM calls)
            llm_called_c = 0

            def fail_if_called(req: httpx.Request) -> httpx.Response:
                nonlocal llm_called_c
                llm_called_c += 1
                raise AssertionError("Grace wrap-up must not call LLM when TTL <= 15s")

            solver_c = SolverLoop(
                settings=settings2,
                adapter=adapter2,
                llm_router=LLMRouter(settings2, transport=httpx.MockTransport(fail_if_called)),
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings2.evolution_db_dir),
                checkpoints=CheckpointManager(settings2.checkpoints_dir),
                logger=TraceLogger(settings2.logs_dir),
            )
            st_ttl = ChallengeCheckpoint(
                challenge_id="grace-multi-02",
                blackboard=Blackboard(challenge_id="grace-multi-02", category="web"),
                container_started_mono=time.monotonic() - 1550.0,  # Only 10s left < 15s
            )
            g_status, _ = await solver_c._run_frozen_schema_grace_wrapup(
                challenge=spec2,
                state=st_ttl,
                budget_reason="challenge_step_limit_reached (2 >= 2)",
                eff_cost_mult=1.0,
                global_step_limit=None,
                messages=None,
                tool_schemas=solver_c.registry.openai_schemas(),
                round_deadline=None,
                scope_key="test:ttl",
                ctx=_SolverRuntimeContext(adapter2),
            )
            self.assertEqual(g_status, "not_eligible")
            self.assertEqual(llm_called_c, 0)

    async def test_submit_flag_per_slice_failure_cap_and_non_ascii_pre_reject(self) -> None:
        class _SpyAdapter(MockAdapter):
            def __init__(self) -> None:
                super().__init__(
                    challenges=[
                        MockChallengeRecord(
                            spec=ChallengeSpec(
                                challenge_id="cap-01",
                                title="Submit Cap Test",
                                description="Verify slice cap and non-ascii pre-reject",
                                category="web",
                                total_flags=2,
                            ),
                            flags=["flag{real_flag_one_1234}", "flag{real_flag_two_5678}"],
                        )
                    ]
                )
                self.http_submits: list[str] = []

            async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
                self.http_submits.append(answer)
                return await super().submit_answer(challenge_id, answer)

        adapter = _SpyAdapter()
        bb = Blackboard(challenge_id="cap-01", category="web")
        bb.sync_platform_flag_progress(total_flags=2)
        ctx = _SolverRuntimeContext(adapter, max_failed_flag_submits_per_slice=3)
        ctx.challenge_id = "cap-01"
        ctx.blackboard = bb
        tool = SubmitFlagTool(ctx)

        with _scoped_solver_ctx(ctx):
            # 1) Non-ASCII, control chars, and raw \x escapes are rejected pre-HTTP and do NOT burn slice cap
            for bad in (
                "flag{中文非ASCII字符}",
                "flag{ctrl\x00byte_bad}",
                "flag{bell\x07char_bad}",
                r"flag{\x89PNG\x0d\x0a}",
            ):
                res_bad = await tool.execute(answer=bad)
                self.assertFalse(res_bad.ok)
                self.assertEqual(res_bad.error, "malformed_non_ascii_flag")
            self.assertEqual(adapter.http_submits, [])
            self.assertEqual(ctx.failed_flag_submits_this_slice, 0)

            # 2) Submit 3 distinct valid-format wrong flags across 3 turns -> fills cap=3
            for i in range(1, 4):
                ctx.failed_flag_submits_this_turn = 0
                ctx.last_flag_submit_mono = 0.0
                res_wrong = await tool.execute(answer=f"flag{{wrong_candidate_alpha_{i}987}}")
                self.assertFalse(res_wrong.ok)
                self.assertEqual(ctx.failed_flag_submits_this_slice, i)
            self.assertEqual(len(adapter.http_submits), 3)

            # 3) 4th wrong flag is blocked locally with submit_slice_cap_reached (0 HTTP!)
            ctx.failed_flag_submits_this_turn = 0
            ctx.last_flag_submit_mono = 0.0
            res_capped = await tool.execute(answer="flag{fourth_guess_blocked_9999}")
            self.assertFalse(res_capped.ok)
            self.assertEqual(res_capped.error, "submit_slice_cap_reached")
            self.assertEqual(len(adapter.http_submits), 3)

            # 4) pre_close_flag_guard also skips with 0 HTTP when slice cap is exhausted
            with tempfile.TemporaryDirectory() as tmp:
                settings = _make_settings(Path(tmp))
                logger = TraceLogger(settings.logs_dir)
                solver = SolverLoop(
                    settings=settings,
                    adapter=adapter,
                    llm_router=LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={}))),
                    tools=[MockTool()],
                    budget=BudgetTracker(),
                    evolution=EvolutionMemory(settings.evolution_db_dir),
                    checkpoints=CheckpointManager(settings.checkpoints_dir),
                    logger=logger,
                )
                st = ChallengeCheckpoint(challenge_id="cap-01", blackboard=bb)
                spec = (await adapter.list_challenges())[0]
                solved_g, _ = await solver._run_pre_close_pending_flag_guard(
                    challenge=spec,
                    state=st,
                    recent_outputs=["real output flag{real_flag_one_1234}"],
                )
                self.assertFalse(solved_g)
                self.assertEqual(len(adapter.http_submits), 3)
                skip_evs = [e for e in logger.read_events() if e["event_type"] == "pre_close_flag_guard_skipped"]
                self.assertEqual(len(skip_evs), 1)
                self.assertEqual(skip_evs[0]["data"]["reason"], "submit_slice_cap_reached")

            # 5) Resetting cap for new slice and accepting a genuinely new flag resets failed counter to 0
            ctx.failed_flag_submits_this_slice = 2
            ctx.failed_flag_submits_this_turn = 0
            ctx.last_flag_submit_mono = 0.0
            res_ok = await tool.execute(answer="flag{real_flag_one_1234}")
            self.assertTrue(res_ok.ok)
            self.assertEqual(ctx.failed_flag_submits_this_slice, 0)
            self.assertEqual(len(adapter.http_submits), 4)


if __name__ == "__main__":
    unittest.main()
