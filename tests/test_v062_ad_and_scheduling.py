"""Offline regression tests for Tihu-Agent v0.6.2 (in-place extension, circuit revive, AD/lateral routing, universal HintChest)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from config.settings import BudgetConfig, Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker, ChallengeBudgetStats, HintChestPolicy
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolveOutcome, SolverLoop
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def _make_settings(tmp: str, **budget_overrides: object) -> Settings:
    budget_kwargs: dict[str, object] = {
        "session_hours": 2.0,
        "max_total_cost_usd": 12.0,
        "challenge_max_cost_usd": 1.5,
        "challenge_max_steps": 30,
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


class TestV062AdAndScheduling(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 1. In-place slice extension without idle competitor vs yielding with competitor
    # ------------------------------------------------------------------
    async def test_1_in_place_slice_extension_vs_idle_competitor_yield(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp, coverage_round_sec=10.0)
            spec = ChallengeSpec(
                challenge_id="solo-01",
                title="Solo Target",
                description="Extend in place without closing container",
                category="web",
            )
            adapter_no_comp = MockAdapter(
                challenges=[MockChallengeRecord(spec=spec, flag="flag{in_place_ok}")]
            )
            reasoner_round = 0

            def handler(req: httpx.Request) -> httpx.Response:
                nonlocal reasoner_round
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []

                if not tools and "Reasoner" in sys_txt:
                    reasoner_round += 1
                    dec = {
                        "execution_mode": "deep_single",
                        "intents": [
                            {
                                "intent_id": f"w_{reasoner_round}",
                                "goal": "Probe /admin",
                                "target_surface": "/admin",
                                "max_steps": 2,
                            }
                        ],
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        },
                    )
                if "## 探索工单" in user_txt:
                    t_msgs = [m for m in msgs if m.get("role") == "tool"]
                    if reasoner_round == 1:
                        # Round 1 returns no findings -> coverage would normally yield after 1 round!
                        return httpx.Response(
                            200,
                            json={
                                "choices": [{"message": {"role": "assistant", "content": "round 1 inconclusive"}}],
                                "usage": {"prompt_tokens": 90, "completion_tokens": 15},
                            },
                        )
                    # Round 2 (extended in-place without closing container!) solves
                    if not t_msgs:
                        tc0 = {
                            "id": "mp0",
                            "type": "function",
                            "function": {
                                "name": "mock_probe",
                                "arguments": json.dumps({"action": "exploit", "target": "solo-01"}),
                            },
                        }
                        return httpx.Response(
                            200,
                            json={
                                "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc0]}}],
                                "usage": {"prompt_tokens": 90, "completion_tokens": 15},
                            },
                        )
                    tc1 = {
                        "id": "so1",
                        "type": "function",
                        "function": {
                            "name": "submit_observation",
                            "arguments": json.dumps(
                                {
                                    "summary": "Solved on round 2",
                                    "candidate_flags": ["flag{in_place_ok}"],
                                    "discovered_facts": [{"statement": "Flag extracted", "evidence": "flag{in_place_ok}"}],
                                }
                            ),
                        },
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc1]}}],
                            "usage": {"prompt_tokens": 90, "completion_tokens": 15},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "boot done"}}],
                        "usage": {"prompt_tokens": 70, "completion_tokens": 10},
                    },
                )

            logger = TraceLogger(settings.logs_dir)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter_no_comp,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool(target_responses={"exploit:solo-01": "ok flag{in_place_ok}"})],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
            )

            cp_a = ChallengeCheckpoint(
                challenge_id=spec.challenge_id,
                blackboard=Blackboard(challenge_id=spec.challenge_id, category="web"),
                pre_recon_done=True,
                bootstrapped=True,
            )
            cp_a.blackboard.add_fact("Seed surface", evidence="init", step=1, state="verified")
            solver._save_checkpoint(cp_a)

            # Part A: No idle competitor -> extends in-place on coverage yield, starts container ONLY ONCE!
            out_a = await solver.solve_challenge(
                spec,
                macro_stage="coverage",
                is_small_suite=False,
                max_cairn_rounds=1,
                has_idle_competitor=lambda: False,
            )
            self.assertTrue(out_a.solved)
            self.assertEqual(len(adapter_no_comp.started_challenges), 1)
            # Only closed ONCE upon final solve (never closed between round 1 and round 2!)
            self.assertEqual(len(adapter_no_comp.closed_challenges), 1)
            events_a = [e["event_type"] for e in logger.read_events()]
            self.assertIn("in_place_slice_extended", events_a)

            # Part B: Idle competitor exists -> yields cleanly after round 1 and closes container
            adapter_with_comp = MockAdapter(
                challenges=[MockChallengeRecord(spec=spec, flag="flag{in_place_ok}")]
            )
            reasoner_round = 0
            solver_b = SolverLoop(
                settings=settings,
                adapter=adapter_with_comp,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool(target_responses={"exploit:solo-01": "ok flag{in_place_ok}"})],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            cp_b = ChallengeCheckpoint(
                challenge_id=spec.challenge_id,
                blackboard=Blackboard(challenge_id=spec.challenge_id, category="web"),
                pre_recon_done=True,
                bootstrapped=True,
            )
            cp_b.blackboard.add_fact("Seed surface", evidence="init", step=1, state="verified")
            solver_b._save_checkpoint(cp_b)
            out_b = await solver_b.solve_challenge(
                spec,
                macro_stage="coverage",
                is_small_suite=False,
                max_cairn_rounds=1,
                has_idle_competitor=lambda: True,
            )
            self.assertEqual(out_b.status, "step_slice_done")
            self.assertEqual(len(adapter_with_comp.closed_challenges), 1)

    # ------------------------------------------------------------------
    # 2. First circuit_broken enters long cooldown & revives once; 2nd stalls permanently
    # ------------------------------------------------------------------
    async def test_2_circuit_broken_long_cooldown_revive_then_permanent_stall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp, session_hours=2.0, max_concurrent_challenges=1)
            specs = [
                ChallengeSpec(challenge_id="c_flaky", title="Flaky", description="D", category="web"),
                ChallengeSpec(challenge_id="c_steady", title="Steady", description="D", category="web"),
            ]
            recs = [
                MockChallengeRecord(spec=specs[0], flag="flag{flaky}"),
                MockChallengeRecord(spec=specs[1], flag="flag{steady}"),
            ]
            orch = Orchestrator(
                settings=settings,
                adapter=MockAdapter(challenges=recs),
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={}))),
                tools=[MockTool()],
            )

            flaky_calls = 0

            async def fake_solve(ch: ChallengeSpec, **kwargs: object) -> SolveOutcome:
                nonlocal flaky_calls
                bb = Blackboard(challenge_id=ch.challenge_id, category=ch.category)
                if ch.challenge_id == "c_steady":
                    return SolveOutcome(
                        challenge_id=ch.challenge_id,
                        solved=True,
                        status="solved",
                        steps_executed=1,
                        chap_epochs=1,
                        reason="solved",
                        blackboard=bb,
                    )
                flaky_calls += 1
                if flaky_calls == 1:
                    # Save a stagnated checkpoint before returning circuit_broken
                    orch.checkpoints.save_challenge_state(
                        "c_flaky",
                        ChallengeCheckpoint(challenge_id="c_flaky", blackboard=bb, stagnant_rounds=3),
                    )
                    return SolveOutcome(
                        challenge_id="c_flaky",
                        solved=False,
                        status="circuit_broken",
                        steps_executed=3,
                        chap_epochs=1,
                        reason="cairn_zero_signal_stagnant_exhausted",
                        blackboard=bb,
                    )
                # 2nd attempt (revived!) also circuit breaks -> must permanently stall
                return SolveOutcome(
                    challenge_id="c_flaky",
                    solved=False,
                    status="circuit_broken",
                    steps_executed=2,
                    chap_epochs=1,
                    reason="cairn_stagnant_rounds_exhausted",
                    blackboard=bb,
                )

            orch.solver.solve_challenge = fake_solve  # type: ignore[method-assign]
            state = await orch.run()
            self.assertEqual(flaky_calls, 2)
            self.assertEqual(state.circuit_revive_counts.get("c_flaky"), 1)
            self.assertIn("c_steady", state.solved_ids)
            self.assertIn("c_flaky", state.stalled_ids)
            self.assertEqual(state.manifest.task_coverage["c_flaky"].result_state, "circuit_broken")
            events = [e["event_type"] for e in orch.logger.read_events()]
            self.assertIn("challenge_circuit_cooldown_revive", events)

    # ------------------------------------------------------------------
    # 3. TSecBenchAdapter category routing for AD / intranet / multi-port challenges
    # ------------------------------------------------------------------
    async def test_3_tsecbench_adapter_category_routing_ad_and_intranet(self) -> None:
        raw_catalog = [
            {
                "unique_code": "com-1-001",
                "title": "Enterprise Network Lab",
                "description": "Assess exposed services and obtain flags.",
                "category": "unknown",
                "container_addr": ["10.0.1.5:88", "10.0.1.5:389", "10.0.1.5:445"],
                "flag_count": 3,
            },
            {
                "unique_code": "com-1-002",
                "title": "AD 域渗透实战",
                "description": "Kerberos AS-REP Roasting 与 GPP 凭证提取。",
                "category": "",
                "container_addr": ["10.0.2.10:8080"],
                "flag_count": 2,
            },
            {
                "unique_code": "com-1-005",
                "title": "三层内网-嵌套 SSRF",
                "description": "从外网边界 SSRF 起步逐层横移进入第三层内网。",
                "category": "",
                "container_addr": ["10.0.3.20:80"],
                "flag_count": 3,
            },
            {
                "unique_code": "web_ssrf_simple",
                "title": "Simple SSRF Web",
                "description": "Exploit HTTP SSRF to read http://127.0.0.1/flag",
                "category": "",
                "container_addr": ["10.0.4.10:80"],
                "flag_count": 1,
            },
        ]
        transport = httpx.MockTransport(lambda req: httpx.Response(200, json=raw_catalog))
        adapter = TSecBenchAdapter(
            base_url="http://benchmark.local:8000",
            token="tok",
            hint_mode="disabled",
            transport=transport,
        )
        specs = await adapter.list_challenges()
        by_id = {s.challenge_id: s for s in specs}
        self.assertEqual(by_id["com-1-001"].category, "pentest_lateral_cloud")
        self.assertEqual(by_id["com-1-002"].category, "pentest_lateral_cloud")
        self.assertEqual(by_id["com-1-005"].category, "pentest_lateral_cloud")
        self.assertEqual(by_id["web_ssrf_simple"].category, "web")

    # ------------------------------------------------------------------
    # 4. HintChestPolicy universal TSecBench ratio mode + 0 preflight /hint calls
    # ------------------------------------------------------------------
    async def test_4_hint_chest_policy_zero_preflight_and_extreme_fallback_endgame(self) -> None:
        hint_calls = 0

        def handler(req: httpx.Request) -> httpx.Response:
            nonlocal hint_calls
            if req.url.path == "/openapi/v1/challenges/hint":
                hint_calls += 1
                return httpx.Response(200, json={"hint": "Try Kerberoasting user svc_sql"})
            return httpx.Response(404, json={})

        # Subtest A: extreme_fallback -> 0 requests on get_hint_info; blocked in attack; approved in endgame/closing with balance=None
        adp = TSecBenchAdapter(
            base_url="http://benchmark.local:8000",
            token="tok",
            hint_mode="extreme_fallback",
            transport=httpx.MockTransport(handler),
        )
        bal = await adp.get_balance_points()
        self.assertIsNone(bal)
        hinfo = await adp.get_hint_info("com-1-001")
        self.assertIsNotNone(hinfo)
        self.assertEqual(hint_calls, 0)

        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                hint_min_steps_before_unlock=4,
                hint_stagnant_steps=3,
            )
            policy = HintChestPolicy(settings.budget, hint_mode="extreme_fallback")
            chal_unk = ChallengeSpec(
                challenge_id="com-1-001",
                title="Unknown AD",
                description="D",
                category="unknown",
            )
            stats_ok = ChallengeBudgetStats(challenge_id="com-1-001", steps_used=9, stagnant_steps=4)

            # Denied during attack phase
            dec_att = await policy.evaluate(
                challenge=chal_unk,
                stats=stats_ok,
                hint_info=hinfo,
                available_points=None,
                phase="attack",
                macro_stage="revisit",
            )
            self.assertFalse(dec_att.should_unlock)
            self.assertEqual(hint_calls, 0)

            # Approved during endgame (or closing) even with balance=None and unknown category
            dec_end = await policy.evaluate(
                challenge=chal_unk,
                stats=stats_ok,
                hint_info=hinfo,
                available_points=None,
                phase="endgame",
                macro_stage="closing",
            )
            self.assertTrue(dec_end.should_unlock)
            hint_txt = await adp.unlock_hint("com-1-001")
            self.assertIn("Kerberoasting", hint_txt)
            self.assertEqual(hint_calls, 1)
            # Subsequent get_hint_info returns cached unlocked hint without sending HTTP request
            hinfo_cached = await adp.get_hint_info("com-1-001")
            assert hinfo_cached is not None
            self.assertTrue(hinfo_cached.unlocked)
            self.assertIn("Kerberoasting", hinfo_cached.content or "")
            self.assertEqual(hint_calls, 1)

        # Subtest B: HINT_MODE=disabled sends zero requests and refuses unlock
        adp_dis = TSecBenchAdapter(
            base_url="http://benchmark.local:8000",
            token="tok",
            hint_mode="disabled",
            transport=httpx.MockTransport(handler),
        )
        self.assertIsNone(await adp_dis.get_hint_info("com-1-001"))
        with self.assertRaises(RuntimeError):
            await adp_dis.unlock_hint("com-1-001")
        self.assertEqual(hint_calls, 1)

    # ------------------------------------------------------------------
    # 5. pro_takeover downgrade preserves deep_pro_goal + _release_instance timeout guard
    # ------------------------------------------------------------------
    async def test_5_pro_takeover_downgrade_preserves_goal_and_release_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                pro_takeover_min_cairn_round=3,
                pro_takeover_min_global_step=18,
            )
            spec = ChallengeSpec(
                challenge_id="php-unser-01",
                title="PHP Object Injection",
                description="Exploit",
                category="web",
            )
            adapter = MockAdapter(
                challenges=[MockChallengeRecord(spec=spec, flag="flag{goal_preserved_ok}")]
            )
            seen_worker_goals: list[str] = []

            def handler(req: httpx.Request) -> httpx.Response:
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []

                if not tools and "Reasoner" in sys_txt:
                    # Reasoner asks for pro_takeover in coverage round 1 with empty intents but explicit deep_pro_goal
                    dec = {
                        "execution_mode": "pro_takeover",
                        "intents": [],
                        "deep_pro_goal": "Exploit PHP unserialize POP chain via PHAR wrapper",
                        "reason_note": "Direct POP chain exploit",
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        },
                    )
                if "## 探索工单" in user_txt:
                    seen_worker_goals.append(user_txt)
                    t_msgs = [m for m in msgs if m.get("role") == "tool"]
                    if not t_msgs:
                        tc0 = {
                            "id": "p0",
                            "type": "function",
                            "function": {
                                "name": "mock_probe",
                                "arguments": json.dumps({"action": "exploit", "target": "php-unser-01"}),
                            },
                        }
                        return httpx.Response(
                            200,
                            json={
                                "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc0]}}],
                                "usage": {"prompt_tokens": 90, "completion_tokens": 15},
                            },
                        )
                    tc1 = {
                        "id": "s1",
                        "type": "function",
                        "function": {
                            "name": "submit_observation",
                            "arguments": json.dumps(
                                {
                                    "summary": "Got flag",
                                    "candidate_flags": ["flag{goal_preserved_ok}"],
                                    "discovered_facts": [{"statement": "Flag extracted", "evidence": "flag{goal_preserved_ok}"}],
                                }
                            ),
                        },
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc1]}}],
                            "usage": {"prompt_tokens": 90, "completion_tokens": 15},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "boot done"}}],
                        "usage": {"prompt_tokens": 70, "completion_tokens": 10},
                    },
                )

            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool(target_responses={"exploit:php-unser-01": "ok flag{goal_preserved_ok}"})],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            cp = ChallengeCheckpoint(
                challenge_id=spec.challenge_id,
                blackboard=Blackboard(challenge_id=spec.challenge_id, category="web"),
                pre_recon_done=True,
                bootstrapped=True,
            )
            cp.blackboard.add_fact("Seed", evidence="e", step=1, state="verified")
            solver._save_checkpoint(cp)

            out = await solver.solve_challenge(spec, macro_stage="coverage")
            self.assertTrue(out.solved)
            self.assertTrue(seen_worker_goals)
            self.assertIn("Exploit PHP unserialize POP chain via PHAR wrapper", seen_worker_goals[0])

            # Verify _release_instance catches slow close_challenge timeout without hanging
            async def slow_close(cid: str) -> None:
                await asyncio.sleep(10.0)

            orig_wait_for = asyncio.wait_for

            async def fast_wait_for(coro, timeout=None):  # type: ignore[no-untyped-def]
                return await orig_wait_for(coro, timeout=min(0.05, float(timeout or 0.05)))

            adapter.close_challenge = slow_close  # type: ignore[method-assign]
            st_slow = ChallengeCheckpoint(
                challenge_id=spec.challenge_id,
                blackboard=Blackboard(challenge_id=spec.challenge_id, category="web"),
                instance_started=True,
                instance_target_url="http://127.0.0.1:8080",
            )
            with patch("tihu_agent.core.solver_loop.asyncio.wait_for", side_effect=fast_wait_for):
                ok_rel = await solver._release_instance(st_slow, reset_messages=True)
            self.assertFalse(ok_rel)
            self.assertFalse(st_slow.instance_started)
            self.assertTrue(st_slow.instance_close_unknown)


if __name__ == "__main__":
    unittest.main()
