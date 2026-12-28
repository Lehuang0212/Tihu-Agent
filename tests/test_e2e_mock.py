"""End-to-End Milestone 1 acceptance test on MockAdapter + MockTool + BashTool.

Verifies the complete Milestone 1 flow from Global-Plan Chapter 6:
  Read challenge -> multi-turn tool calls (with >3000 char truncation & error escalation Fast->Pro)
  -> CHAP handoff -> simulated shutdown & restart restore -> solve Challenge 1 & distill ExperienceCard
  -> switch to Challenge 2 with Top-K historical experience injected -> solve Challenge 2 -> JSONL trace audit.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.logger import TraceLogger


class TestEndToEndMock(unittest.IsolatedAsyncioTestCase):
    async def test_full_milestone1_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            settings = Settings(workspace_dir=ws)
            settings.budget.solver_mode = "react"
            settings.budget.chap_step_threshold = 4
            settings.budget.repeat_error_threshold = 2
            settings.budget.scouting_step_budget = 2  # Force slice pause mid-challenge for restart test
            settings.ensure_directories()

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="web-cookie-01",
                            title="Cookie Admin Bypass",
                            description="Admin endpoint checks X-Admin-Token cookie.",
                            category="web",
                            difficulty="easy",
                            points=100,
                        ),
                        flag="flag{e2e_web_cookie_01}",
                    ),
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="web-cookie-02",
                            title="Cookie Admin Bypass Reloaded",
                            description="Another admin endpoint with X-Admin-Token validation and lateral pivot.",
                            category="web",
                            tags=["web", "pentest_lateral_cloud"],
                            difficulty="medium",
                            points=200,
                            total_flags=2,
                        ),
                        flags=["flag{e2e_web_cookie_02_part1}", "flag{e2e_web_cookie_02_part2}"],
                    ),
                ]
            )

            chal1_step = 0
            chal2_step = 0
            chal2_saw_experience = False
            chal2_saw_multitag_skills = False

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal chal1_step, chal2_step, chal2_saw_experience, chal2_saw_multitag_skills
                body = json.loads(request.content.decode("utf-8"))
                messages = body["messages"]
                user_intro = messages[1]["content"]
                runtime_intro = messages[2]["content"] if len(messages) > 2 else ""
                model_used = body["model"]

                if "- ID: `web-cookie-01`" in user_intro:
                    chal1_step += 1
                    # Step 1 (Pro initial): huge_output test (truncation + artifact)
                    if chal1_step == 1:
                        tc = {
                            "id": "c1_1",
                            "type": "function",
                            "function": {
                                "name": "mock_probe",
                                "arguments": json.dumps({"action": "huge_output", "target": "/debug"}),
                            },
                        }
                    # Step 2 & 3 (Fast): simulate 2 identical errors -> triggers Fast->Pro escalation!
                    elif chal1_step in (2, 3):
                        self.assertEqual(model_used, settings.llm.fast_model)
                        tc = {
                            "id": f"c1_{chal1_step}",
                            "type": "function",
                            "function": {
                                "name": "mock_probe",
                                "arguments": json.dumps({"action": "simulate_error", "target": "/legacy"}),
                            },
                        }
                    # Step 4: Pure Flash v1.2.0 stays on fast_model! Record fact & prep CHAP handoff
                    elif chal1_step == 4:
                        self.assertEqual(model_used, settings.llm.fast_model)
                        tc = {
                            "id": "c1_4",
                            "type": "function",
                            "function": {
                                "name": "update_blackboard",
                                "arguments": json.dumps(
                                    {
                                        "entry_type": "fact",
                                        "content": "X-Admin-Token header grants admin access",
                                        "detail": "Verified after Pro escalation",
                                    }
                                ),
                            },
                        }
                    # Step 5 (Epoch 2 after CHAP handoff): Submit flag for Challenge 1
                    else:
                        tc = {
                            "id": "c1_5",
                            "type": "function",
                            "function": {
                                "name": "submit_flag",
                                "arguments": json.dumps({"answer": "flag{e2e_web_cookie_01}"}),
                            },
                        }
                else:
                    chal2_step += 1
                    # Challenge 2 must receive distilled ExperienceCard from Challenge 1 (with bare challenge_id stripped) AND multi-tag skills!
                    if "X-Admin-Token" in runtime_intro and "web-cookie-01" not in runtime_intro:
                        chal2_saw_experience = True
                    if (
                        "Web Security Skill Checklist" in user_intro
                        and "Pentest Lateral Movement" in user_intro
                    ):
                        chal2_saw_multitag_skills = True
                    # Multi-flag: Step 1 submits partial flag 1, Step 2 submits final flag 2
                    answer = (
                        "flag{e2e_web_cookie_02_part1}"
                        if chal2_step == 1
                        else "flag{e2e_web_cookie_02_part2}"
                    )
                    tc = {
                        "id": f"c2_{chal2_step}",
                        "type": "function",
                        "function": {
                            "name": "submit_flag",
                            "arguments": json.dumps({"answer": answer}),
                        },
                    }

                return httpx.Response(
                    200,
                    json={
                        "id": "cmpl_e2e",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {"role": "assistant", "content": "", "tool_calls": [tc]},
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 1000,
                            "completion_tokens": 35,
                            "prompt_tokens_details": {"cached_tokens": 800},
                        },
                    },
                )

            transport = httpx.MockTransport(handler)
            logger = TraceLogger(settings.logs_dir, run_id="e2e_run")

            # Run 1: Scouting slice stops after 2 steps on web-cookie-01 (and 2 steps on web-cookie-02? No, 1 cycle = 1 challenge slice)
            orch1 = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=transport),
                tools=[MockTool(), BashTool(default_cwd=ws)],
                logger=logger,
            )
            state1 = await orch1.run(max_cycles=1)
            self.assertEqual(state1.solved_ids, [])

            # Simulated shutdown & restart: new Orchestrator picks up in attack phase
            orch2 = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=transport),
                tools=[MockTool(), BashTool(default_cwd=ws)],
                logger=logger,
            )
            orch2.state.budget.session_elapsed_sec = settings.budget.session_hours * 3600.0 * 0.35
            state2 = await orch2.run(max_cycles=4)

            self.assertEqual(set(state2.solved_ids), {"web-cookie-01", "web-cookie-02"})
            self.assertTrue(chal2_saw_experience, "Challenge 2 did not receive Challenge 1 experience!")
            self.assertTrue(chal2_saw_multitag_skills, "Challenge 2 did not load multi-tag skills!")
            self.assertEqual(set(adapter.started_challenges), {"web-cookie-01", "web-cookie-02"})
            self.assertEqual(set(adapter.closed_challenges), {"web-cookie-01", "web-cookie-02"})
            cp_c2 = orch2.inspect_challenge_checkpoint("web-cookie-02")
            assert cp_c2 is not None
            self.assertEqual(
                cp_c2.blackboard.discovered_flags,
                ["flag{e2e_web_cookie_02_part1}", "flag{e2e_web_cookie_02_part2}"],
            )

            # Verify JSONL trace captured CHAP handoff, checkpoint, and solves (tier_escalate retired in v1.2.0 Pure Flash)
            events = logger.read_events()
            event_types = {ev["event_type"] for ev in events}
            self.assertNotIn("tier_escalate", event_types)
            self.assertIn("chap_handoff", event_types)
            self.assertIn("checkpoint_restore", event_types)
            self.assertIn("challenge_solved", event_types)
            self.assertGreater(state2.budget.total_cost_usd, 0.0)


if __name__ == "__main__":
    unittest.main()
