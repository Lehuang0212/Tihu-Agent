"""Verify CHAP context handoff, atomic Checkpoint crash/restart recovery, and HintChestPolicy."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.budget import BudgetTracker, ChallengeBudgetStats, HintChestPolicy
from tihu_agent.core.llm_router import LLMRouter, _extract_json_dict
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.tools.mock_tool import MockTool


class TestChapAndCheckpoint(unittest.IsolatedAsyncioTestCase):
    async def test_mid_challenge_shutdown_and_resume_preserves_blackboard_and_chap(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            settings = Settings(workspace_dir=ws)
            settings.budget.solver_mode = "react"
            settings.budget.chap_step_threshold = 2
            settings.budget.scouting_step_budget = 3
            settings.ensure_directories()

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="resume-01",
                            title="Checkpoint Resume Test",
                            description="Requires 4 steps across CHAP and simulated restart.",
                            category="web",
                            difficulty="easy",
                            points=150,
                        ),
                        flag="flag{resumed_cleanly}",
                    )
                ]
            )

            call_idx = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal call_idx
                call_idx += 1
                if call_idx == 1:
                    tc = {
                        "id": "c1",
                        "type": "function",
                        "function": {
                            "name": "update_blackboard",
                            "arguments": json.dumps(
                                {
                                    "entry_type": "fact",
                                    "content": "Admin panel located at /secret-admin",
                                    "detail": "Observed in initial scan",
                                }
                            ),
                        },
                    }
                elif call_idx == 2:
                    tc = {
                        "id": "c2",
                        "type": "function",
                        "function": {
                            "name": "update_blackboard",
                            "arguments": json.dumps(
                                {
                                    "entry_type": "rule_out",
                                    "content": "/login SQLi",
                                    "detail": "Parameterized query verified",
                                }
                            ),
                        },
                    }
                elif call_idx == 3:
                    tc = {
                        "id": "c3",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "exploit", "target": "/secret-admin"}),
                        },
                    }
                else:
                    tc = {
                        "id": "c4",
                        "type": "function",
                        "function": {
                            "name": "submit_flag",
                            "arguments": json.dumps({"answer": "flag{resumed_cleanly}"}),
                        },
                    }

                return httpx.Response(
                    200,
                    json={
                        "id": f"cmpl_{call_idx}",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {"role": "assistant", "content": "", "tool_calls": [tc]},
                            }
                        ],
                        "usage": {"prompt_tokens": 500, "completion_tokens": 25},
                    },
                )

            transport = httpx.MockTransport(handler)

            # Phase A: Run only 1 scouting cycle (3 steps), triggering CHAP at step 2 -> step 3 in epoch 2,
            # then simulate process shutdown by discarding Orchestrator instance.
            orch1 = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=transport),
                tools=[MockTool()],
            )
            state1 = await orch1.run(max_cycles=1)
            self.assertEqual(state1.solved_ids, [])
            cp1 = orch1.inspect_challenge_checkpoint("resume-01")
            self.assertIsNotNone(cp1)
            assert cp1 is not None
            self.assertEqual(cp1.global_step, 3)
            self.assertEqual(cp1.chap_epoch, 2)
            self.assertEqual(len(cp1.blackboard.verified_facts), 1)
            self.assertEqual(len(cp1.blackboard.ruled_out), 1)

            # Phase B: Brand new Orchestrator instance restores from disk and finishes solving on step 4!
            # Advance budget phase to attack by simulating elapsed scouting time so full solve runs.
            orch2 = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=transport),
                tools=[MockTool()],
            )
            self.assertEqual(orch2.state.total_runs, 2)
            orch2.state.budget.session_elapsed_sec = settings.budget.session_hours * 3600.0 * 0.30
            state2 = await orch2.run(max_cycles=2)

            self.assertIn("resume-01", state2.solved_ids)
            cp2 = orch2.inspect_challenge_checkpoint("resume-01")
            assert cp2 is not None
            self.assertTrue(cp2.solved)
            self.assertEqual(cp2.global_step, 4)
            # Facts and ruled_out items survived restart intact
            self.assertEqual(cp2.blackboard.verified_facts[0].statement, "Admin panel located at /secret-admin")
            self.assertEqual(cp2.blackboard.ruled_out[0].item, "/login SQLi")

    async def test_hint_chest_policy_enforces_roi_gates(self) -> None:
        settings = Settings()
        policy = HintChestPolicy(settings.budget)
        adapter = MockAdapter(initial_points=200)
        chal = (await adapter.list_challenges())[0]  # cost=30
        hint_info = await adapter.get_hint_info(chal.challenge_id)

        # Gate 1: Not enough steps -> deny
        d1 = await policy.evaluate(
            challenge=chal,
            stats=ChallengeBudgetStats(challenge_id=chal.challenge_id, steps_used=3, stagnant_steps=5),
            hint_info=hint_info,
            available_points=200,
        )
        self.assertFalse(d1.should_unlock)

        # Gate 2: Not enough reserve margin (200 - 150 < 100) -> deny
        assert hint_info is not None
        expensive_hint = hint_info.model_copy(update={"cost_points": 150})
        d2 = await policy.evaluate(
            challenge=chal,
            stats=ChallengeBudgetStats(challenge_id=chal.challenge_id, steps_used=12, stagnant_steps=5),
            hint_info=expensive_hint,
            available_points=200,
        )
        self.assertFalse(d2.should_unlock)

        # Gate 3: All conditions met in roi_policy -> approve
        d3 = await policy.evaluate(
            challenge=chal,
            stats=ChallengeBudgetStats(challenge_id=chal.challenge_id, steps_used=12, stagnant_steps=5),
            hint_info=hint_info,
            available_points=200,
        )
        self.assertTrue(d3.should_unlock)

        # Gate 4: Disabled mode (TSecBench default) blocks unlocking even when all ROI gates pass
        disabled_policy = HintChestPolicy(settings.budget, hint_mode="disabled")
        d4 = await disabled_policy.evaluate(
            challenge=chal,
            stats=ChallengeBudgetStats(challenge_id=chal.challenge_id, steps_used=12, stagnant_steps=5),
            hint_info=hint_info,
            available_points=200,
        )
        self.assertFalse(d4.should_unlock)
        self.assertEqual(d4.reason, "hint_mode_disabled")

    def test_extract_json_dict_handles_raw_and_fenced_json(self) -> None:
        self.assertEqual(_extract_json_dict('{"a": 1}'), {"a": 1})
        self.assertEqual(_extract_json_dict('```json\n{"a": 2}\n```'), {"a": 2})

    async def test_scouting_rotates_to_next_challenge_after_slice(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            settings = Settings(workspace_dir=ws)
            settings.budget.solver_mode = "react"
            settings.budget.scouting_step_budget = 1
            settings.ensure_directories()

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="c1",
                            title="First Easy",
                            description="First",
                            category="web",
                            difficulty="easy",
                            points=200,
                        ),
                        flag="flag{1}",
                    ),
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="c2",
                            title="Second Easy",
                            description="Second",
                            category="web",
                            difficulty="easy",
                            points=100,
                        ),
                        flag="flag{2}",
                    ),
                ]
            )

            seen_cids: list[str] = []

            async def handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                intro = body["messages"][1]["content"]
                cid = "c1" if "- ID: `c1`" in intro else "c2"
                seen_cids.append(cid)
                tc = {
                    "id": f"call_{len(seen_cids)}",
                    "type": "function",
                    "function": {
                        "name": "mock_probe",
                        "arguments": json.dumps({"action": "inspect", "target": cid}),
                    },
                }
                return httpx.Response(
                    200,
                    json={
                        "id": "cmpl",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {"role": "assistant", "content": "", "tool_calls": [tc]},
                            }
                        ],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 10},
                    },
                )

            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
            )
            state = await orch.run(max_cycles=2)
            self.assertEqual(seen_cids, ["c1", "c2"])
            self.assertEqual(set(state.scouted_ids), {"c1", "c2"})

    async def test_stagnant_ok_tools_escalate_to_pro_and_exhausted_budget_skips_container_start(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            settings = Settings(workspace_dir=ws)
            settings.budget.solver_mode = "react"
            settings.budget.start_with_fast = False
            settings.budget.stagnant_escalate_threshold = 2
            settings.budget.challenge_max_steps = 4
            settings.ensure_directories()

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="stag-01",
                            title="Stagnation Escalation",
                            description="Probes without blackboard progress escalate to Pro.",
                            category="web",
                            difficulty="medium",
                            points=200,
                        ),
                        flag="flag{stag_ok}",
                    )
                ]
            )

            models_seen: list[str] = []

            async def handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                models_seen.append(body["model"])
                idx = len(models_seen)
                # Steps 1..3 run mock_probe (ok=True, NO update_blackboard -> stagnant_steps rises!)
                # Step 4 runs after escalation back on Pro -> submit flag
                if idx <= 3:
                    tc = {
                        "id": f"c_{idx}",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "probe", "target": f"/p{idx}"}),
                        },
                    }
                else:
                    tc = {
                        "id": f"c_{idx}",
                        "type": "function",
                        "function": {
                            "name": "submit_flag",
                            "arguments": json.dumps({"answer": "flag{stag_ok}"}),
                        },
                    }
                return httpx.Response(
                    200,
                    json={
                        "id": f"cmpl_{idx}",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {"role": "assistant", "content": "", "tool_calls": [tc]},
                            }
                        ],
                        "usage": {"prompt_tokens": 200, "completion_tokens": 20},
                    },
                )

            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
            )
            challenges = await adapter.list_challenges()
            outcome = await orch.solver.solve_challenge(challenges[0])
            self.assertTrue(outcome.solved)
            # Step 1: Pro -> Step 2: Fast (stagnant=1) -> Step 3: Fast (stagnant=2 -> escalate!) -> Step 4: Pro
            self.assertEqual(
                models_seen,
                ["deepseek-v4-pro", "deepseek-flash", "deepseek-flash", "deepseek-v4-pro"],
            )

            # Pre-start budget check: exhausted challenge must NOT call start_challenge()
            adapter.started_challenges.clear()
            exhausted_chal = ChallengeSpec(
                challenge_id="exhausted-02",
                title="Exhausted",
                description="Already out of steps",
                category="web",
            )
            orch.state.budget.get_challenge_stats("exhausted-02").steps_used = 4
            out2 = await orch.solver.solve_challenge(exhausted_chal)
            self.assertEqual(out2.status, "budget_paused")
            self.assertEqual(adapter.started_challenges, [])

    async def test_orchestrator_isolates_single_challenge_error_and_continues(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            settings = Settings(workspace_dir=ws)
            settings.ensure_directories()

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="bad-chal-01",
                            title="Broken Container",
                            description="Fails on start",
                            category="web",
                            difficulty="easy",
                            points=200,
                        ),
                        flag="flag{bad}",
                    ),
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="good-chal-02",
                            title="Working Target",
                            description="Succeeds cleanly",
                            category="web",
                            difficulty="easy",
                            points=100,
                        ),
                        flag="flag{good}",
                    ),
                ]
            )

            orig_start = adapter.start_challenge

            async def flaky_start(challenge_id: str):
                if challenge_id == "bad-chal-01":
                    raise RuntimeError("Simulated 503 container start failure")
                return await orig_start(challenge_id)

            adapter.start_challenge = flaky_start  # type: ignore[method-assign]

            async def handler(request: httpx.Request) -> httpx.Response:
                tc = {
                    "id": "c_good",
                    "type": "function",
                    "function": {
                        "name": "submit_flag",
                        "arguments": json.dumps({"answer": "flag{good}"}),
                    },
                }
                return httpx.Response(
                    200,
                    json={
                        "id": "cmpl",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {"role": "assistant", "content": "", "tool_calls": [tc]},
                            }
                        ],
                        "usage": {"prompt_tokens": 200, "completion_tokens": 10},
                    },
                )

            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
            )
            state = await orch.run(max_cycles=3)
            self.assertIn("bad-chal-01", state.stalled_ids)
            self.assertEqual(state.solved_ids, ["good-chal-02"])


if __name__ == "__main__":
    unittest.main()
