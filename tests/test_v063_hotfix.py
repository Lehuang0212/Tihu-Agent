"""Hotfix unit tests for Tihu-Agent v0.6.3 (404/409 hint resilience, restart re-entry guard, dispatch_seq cooldown, Pro in-place stagnant guard)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import BudgetConfig, Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolveOutcome, SolverLoop
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def _make_settings(tmp: str, *, hint_mode: str = "extreme_fallback", **budget_overrides: object) -> Settings:
    budget_kwargs: dict[str, object] = {
        "session_hours": 2.0,
        "max_total_cost_usd": 12.0,
        "challenge_max_cost_usd": 1.5,
        "challenge_max_steps": 30,
        "bootstrap_max_steps": 1,
        "intent_worker_max_steps": 6,
        "hint_min_steps_before_unlock": 2,
        "hint_stagnant_steps": 2,
    }
    budget_kwargs.update(budget_overrides)
    return Settings(
        hint_mode=hint_mode,  # type: ignore[arg-type]
        workspace_dir=Path(tmp) / "ws",
        checkpoints_dir=Path(tmp) / "ckpt",
        evolution_db_dir=Path(tmp) / "evo",
        custom_scripts_dir=Path(tmp) / "scripts",
        logs_dir=Path(tmp) / "logs",
        prompts_dir=Path("tihu_agent/prompts").resolve(),
        kb_dir=Path("tihu_agent/kb").resolve(),
        budget=BudgetConfig(**budget_kwargs),  # type: ignore[arg-type]
    )


class TestV063Hotfix(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 1. unlock_hint 404/409 caches "" cleanly and SolverLoop keeps running
    # ------------------------------------------------------------------
    async def test_1_tsecbench_unlock_hint_404_and_409_safe_fallback_in_solver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp, hint_mode="extreme_fallback")
            hint_reqs: list[str] = []
            submitted = False

            def bench_handler(req: httpx.Request) -> httpx.Response:
                nonlocal submitted
                path = req.url.path
                q_code = req.url.params.get("unique_code", "")
                if path == "/openapi/v1/challenges":
                    return httpx.Response(
                        200,
                        json=[
                            {
                                "unique_code": "no_hint_404",
                                "title": "No Hint 404",
                                "description": "HTTP lab",
                                "category": "web",
                                "flag_count": 1,
                            },
                            {
                                "unique_code": "no_hint_409",
                                "title": "No Hint 409",
                                "description": "HTTP lab",
                                "category": "web",
                                "flag_count": 1,
                            },
                        ],
                    )
                if path == "/openapi/v1/challenges/start":
                    return httpx.Response(200, json={"target_url": "http://10.0.0.5:8080"})
                if path == "/openapi/v1/challenges/hint":
                    hint_reqs.append(q_code)
                    if q_code == "no_hint_409":
                        return httpx.Response(409, json={"code": "no_hint", "message": "Hint unavailable"})
                    return httpx.Response(404, json={"code": "not_found", "message": "No hint configured"})
                if path == "/openapi/v1/challenges/submit":
                    submitted = True
                    return httpx.Response(200, json={"correct": True, "completed": True, "awarded": 100})
                if path == "/openapi/v1/challenges/close":
                    return httpx.Response(200, json={"closed": True})
                return httpx.Response(404, json={})

            adp = TSecBenchAdapter(
                base_url="http://benchmark.local:8000",
                token="tok",
                hint_mode="extreme_fallback",
                transport=httpx.MockTransport(bench_handler),
            )
            # Verify 409 directly caches "" and does not repeat HTTP call
            self.assertEqual(await adp.unlock_hint("no_hint_409"), "")
            self.assertEqual(await adp.unlock_hint("no_hint_409"), "")
            self.assertEqual(hint_reqs.count("no_hint_409"), 1)

            budget = BudgetTracker()
            cstats = budget.get_challenge_stats("no_hint_404")
            cstats.steps_used = 10
            cstats.stagnant_steps = 5

            def llm_handler(req: httpx.Request) -> httpx.Response:
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []
                if not tools and "Reasoner" in sys_txt:
                    dec = {
                        "execution_mode": "deep_single",
                        "unlock_hint": True,
                        "intents": [{"intent_id": "w1", "goal": "Continue solving despite 404 hint", "target_surface": "/", "max_steps": 3}],
                    }
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})
                if "## 探索工单" in user_txt:
                    t_msgs = [m for m in msgs if m.get("role") == "tool"]
                    if not t_msgs:
                        tc0 = {"id": "p0", "type": "function", "function": {"name": "mock_probe", "arguments": json.dumps({"action": "exploit", "target": "no_hint_404"})}}
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc0]}}], "usage": {"prompt_tokens": 90, "completion_tokens": 15}})
                    tc1 = {"id": "s1", "type": "function", "function": {"name": "submit_observation", "arguments": json.dumps({"summary": "Solved", "candidate_flags": ["flag{no_hint_still_ok}"], "discovered_facts": [{"statement": "Flag extracted", "evidence": "flag{no_hint_still_ok}"}]})}}
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc1]}}], "usage": {"prompt_tokens": 90, "completion_tokens": 15}})
                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "boot"}}], "usage": {"prompt_tokens": 70, "completion_tokens": 10}})

            solver = SolverLoop(
                settings=settings,
                adapter=adp,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(llm_handler)),
                tools=[MockTool(target_responses={"exploit:no_hint_404": "ok flag{no_hint_still_ok}"})],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            cp = ChallengeCheckpoint(
                challenge_id="no_hint_404",
                blackboard=Blackboard(challenge_id="no_hint_404", category="web"),
                pre_recon_done=True,
                bootstrapped=True,
                budget_steps_snapshot=10,
            )
            cp.blackboard.add_fact("Seed", evidence="ev", step=1, state="verified")
            solver._save_checkpoint(cp)

            spec = (await adp.list_challenges())[0]
            outcome = await solver.solve_challenge(spec, phase="endgame", macro_stage="closing")
            self.assertTrue(outcome.solved)
            self.assertTrue(submitted)
            self.assertEqual(hint_reqs.count("no_hint_404"), 1)
            self.assertEqual(adp._unlocked_hints.get("no_hint_404"), "")

    # ------------------------------------------------------------------
    # 2. _maybe_evaluate_hint blocks re-entry when unlocked_hints persisted after crash
    # ------------------------------------------------------------------
    async def test_2_maybe_evaluate_hint_blocks_reentry_from_persisted_unlocked_hints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp, hint_mode="extreme_fallback")
            hint_calls = 0

            def bench_handler(req: httpx.Request) -> httpx.Response:
                nonlocal hint_calls
                if req.url.path == "/openapi/v1/challenges/hint":
                    hint_calls += 1
                    return httpx.Response(200, json={"hint": "duplicate"})
                return httpx.Response(404, json={})

            # Fresh TSecBenchAdapter (in-memory _unlocked_hints empty, simulating crash restart)
            fresh_adp = TSecBenchAdapter(
                base_url="http://benchmark.local:8000",
                token="tok",
                hint_mode="extreme_fallback",
                transport=httpx.MockTransport(bench_handler),
            )
            budget = BudgetTracker()
            cstats = budget.get_challenge_stats("c-restart")
            cstats.steps_used = 30
            cstats.stagnant_steps = 10

            solver = SolverLoop(
                settings=settings,
                adapter=fresh_adp,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))),
                tools=[MockTool()],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            bb = Blackboard(challenge_id="c-restart", category="web", unlocked_hints=["already"])
            state = ChallengeCheckpoint(challenge_id="c-restart", blackboard=bb)
            chal = ChallengeSpec(challenge_id="c-restart", title="Restart", description="D", category="web")

            eligible, ctx = await solver._maybe_evaluate_hint(
                challenge=chal, state=state, phase="endgame", macro_stage="closing"
            )
            self.assertFalse(eligible)
            self.assertIsNone(ctx)
            self.assertEqual(hint_calls, 0)

    # ------------------------------------------------------------------
    # 3. 3-concurrency circuit_broken cooldown uses dispatch_seq + cooldown_cycles
    # ------------------------------------------------------------------
    async def test_3_three_concurrency_circuit_broken_cooldown_uses_dispatch_seq(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp, max_concurrent_challenges=3, session_hours=2.0)
            recs = [
                MockChallengeRecord(
                    spec=ChallengeSpec(challenge_id=f"c{i}", title=f"C{i}", description="D", category="web", difficulty="easy", points=500 - i * 10),
                    flag=f"flag{{c{i}}}",
                )
                for i in range(1, 6)
            ]
            orch = Orchestrator(
                settings=settings,
                adapter=MockAdapter(challenges=recs),
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))),
                tools=[MockTool()],
            )

            dispatch_order: list[str] = []
            c1_gate = asyncio.Event()
            c1_attempts = 0
            c2345_started = 0

            async def fake_solve(ch: ChallengeSpec, **kwargs: object) -> SolveOutcome:
                nonlocal c1_attempts, c2345_started
                dispatch_order.append(ch.challenge_id)
                bb = Blackboard(challenge_id=ch.challenge_id, category="web")
                if ch.challenge_id == "c1":
                    c1_attempts += 1
                    if c1_attempts == 1:
                        # Wait until c2..c5 have been dispatched (raising dispatch_seq to 5) before failing!
                        await asyncio.wait_for(c1_gate.wait(), timeout=5.0)
                        return SolveOutcome(
                            challenge_id="c1",
                            solved=False,
                            status="circuit_broken",
                            steps_executed=3,
                            chap_epochs=1,
                            reason="cairn_zero_signal_stagnant_exhausted",
                            blackboard=bb,
                        )
                    return SolveOutcome(
                        challenge_id="c1",
                        solved=True,
                        status="solved",
                        steps_executed=1,
                        chap_epochs=1,
                        reason="solved_on_revive",
                        blackboard=bb,
                    )
                c2345_started += 1
                if c2345_started >= 4:
                    c1_gate.set()
                await asyncio.sleep(0.02)
                return SolveOutcome(
                    challenge_id=ch.challenge_id,
                    solved=True,
                    status="solved",
                    steps_executed=1,
                    chap_epochs=1,
                    reason="solved",
                    blackboard=bb,
                )

            orch.solver.solve_challenge = fake_solve  # type: ignore[method-assign]
            state = await orch.run()
            self.assertEqual(set(state.solved_ids), {"c1", "c2", "c3", "c4", "c5"})
            revive_events = [e for e in orch.logger.read_events() if e["event_type"] == "challenge_circuit_cooldown_revive"]
            self.assertEqual(len(revive_events), 1)
            ev_data = revive_events[0]["data"]
            # dispatch_seq was >= 5 when c1 failed; cooldown must be based on dispatch_seq, NOT stale cycle_seq=1!
            self.assertGreaterEqual(ev_data["dispatch_seq"], 5)
            self.assertEqual(ev_data["until_cycle"], ev_data["dispatch_seq"] + ev_data["cooldown_cycles"])

    # ------------------------------------------------------------------
    # 4. pro_takeover & trigger_deep_pro in-place extension does not increment stagnant_rounds
    # ------------------------------------------------------------------
    async def test_4_pro_windows_in_place_extension_does_not_increment_stagnant_rounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                pro_takeover_min_cairn_round=1,
                pro_takeover_min_global_step=1,
                pro_takeover_max_per_challenge=2,
            )

            async def _run_case(mode: str) -> tuple[SolveOutcome, list[int]]:
                spec = ChallengeSpec(challenge_id=f"pro-{mode}", title=mode, description="D", category="web", points=300)
                adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{pro_ext_ok}")])
                seen_stagnant_at_reasoner: list[int] = []
                reasoner_calls = 0

                def handler(req: httpx.Request) -> httpx.Response:
                    nonlocal reasoner_calls
                    body = json.loads(req.content.decode("utf-8"))
                    msgs = body["messages"]
                    sys_txt = msgs[0]["content"]
                    user_txt = msgs[1]["content"]
                    tools = body.get("tools") or []

                    if not tools and "Reasoner" in sys_txt:
                        reasoner_calls += 1
                        if reasoner_calls == 1:
                            # Burn 0.65s during Reasoner call so remaining deadline (2.10 -> 1.45 <= 1.5)
                            # trips step_slice_done right inside the Pro window!
                            import time as _t
                            _t.sleep(0.65)
                            if mode == "takeover":
                                dec = {"execution_mode": "pro_takeover", "deep_pro_goal": "Run takeover"}
                            else:
                                dec = {"intents": [], "fallback_deep_pro": True, "deep_pro_goal": "Run deep pro"}
                        else:
                            dec = {
                                "execution_mode": "deep_single",
                                "intents": [{"intent_id": "w_fin", "goal": "Submit", "target_surface": "/", "max_steps": 2}],
                            }
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

                    if "Pro 王牌接管攻坚" in user_txt or "深度 Pro 专项排障" in user_txt:
                        # Should expire immediately on tight initial deadline (0.01s) -> step_slice_done -> extended in-place
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "working"}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}})

                    if "## 探索工单" in user_txt:
                        # Verify stagnant_rounds stayed 0 after previous round's Pro in-place extension!
                        cp_now = solver.checkpoints.load_challenge_state(spec.challenge_id, ChallengeCheckpoint)
                        if cp_now is not None:
                            seen_stagnant_at_reasoner.append(cp_now.stagnant_rounds)
                        t_msgs = [m for m in msgs if m.get("role") == "tool"]
                        if not t_msgs:
                            tc0 = {"id": "p0", "type": "function", "function": {"name": "mock_probe", "arguments": json.dumps({"action": "exploit", "target": spec.challenge_id})}}
                            return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc0]}}], "usage": {"prompt_tokens": 90, "completion_tokens": 15}})
                        tc1 = {"id": "s1", "type": "function", "function": {"name": "submit_observation", "arguments": json.dumps({"summary": "Solved", "candidate_flags": ["flag{pro_ext_ok}"], "discovered_facts": [{"statement": "Flag extracted", "evidence": "flag{pro_ext_ok}"}]})}}
                        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc1]}}], "usage": {"prompt_tokens": 90, "completion_tokens": 15}})

                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "boot"}}], "usage": {"prompt_tokens": 70, "completion_tokens": 10}})

                solver = SolverLoop(
                    settings=settings,
                    adapter=adapter,
                    llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                    tools=[MockTool(target_responses={f"exploit:{spec.challenge_id}": "ok flag{pro_ext_ok}"})],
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
                    stagnant_rounds=0,
                )
                cp.blackboard.add_fact("Seed", evidence="ev", step=1, state="verified")
                solver._save_checkpoint(cp)

                out = await solver.solve_challenge(
                    spec,
                    macro_stage="revisit",
                    max_duration_sec=2.1,
                    has_idle_competitor=lambda: False,
                )
                events = [e["event_type"] for e in solver.logger.read_events()]
                return out, seen_stagnant_at_reasoner, events

            out_tk, stag_tk, ev_tk = await _run_case("takeover")
            self.assertTrue(out_tk.solved)
            self.assertEqual(stag_tk, [0, 0])
            self.assertIn("in_place_slice_extended", ev_tk)

            out_dp, stag_dp, ev_dp = await _run_case("deep_pro")
            self.assertTrue(out_dp.solved)
            self.assertEqual(stag_dp, [0, 0])
            self.assertIn("in_place_slice_extended", ev_dp)


if __name__ == "__main__":
    unittest.main()
