"""Sprint 2 A4 tests: AliyunPlatformAdapter + MockAliyunGateway full E2E lifecycle & custom YAML dot-path mapping."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

import httpx
import yaml

from config.settings import Settings
from tihu_agent.adapters.aliyun_adapter import AliyunPlatformAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import ChallengeCheckpoint
from tihu_agent.evaluation.mock_aliyun_gateway import MockAliyunGateway, MockAliyunWave
from tihu_agent.tools.base import BaseTool, ToolResult


class _ReachabilityProbeTool(BaseTool):
    """Deterministic tool whose reachability can be scripted by the E2E test."""

    name = "http_client"
    description = "Simulated HTTP probe for E2E reachability/reset verification."
    parameters_schema = {
        "type": "object",
        "properties": {"url": {"type": "string"}},
        "required": ["url"],
        "additionalProperties": False,
    }

    def __init__(self, mode_fn: Any) -> None:
        self._mode_fn = mode_fn
        self.calls: list[str] = []

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        url = str(kwargs.get("url") or "")
        self.calls.append(url)
        mode = self._mode_fn(url, len(self.calls))
        if mode == "unreachable":
            return ToolResult(
                ok=False,
                summary="ConnectError: Connection refused to target",
                error="connect_error",
            )
        return ToolResult(ok=True, summary=f"HTTP 200 OK from {url} body=alive")


class TestAliyunAdapterAndMockGateway(unittest.IsolatedAsyncioTestCase):
    async def test_e2e_mock_aliyun_gateway_full_lifecycle(self) -> None:
        """Full lifecycle against pure in-memory MockAliyunGateway:
        checkin -> Wave 1 solve -> free wait-window evolution -> 51% early switch ->
        16h freeze-thaw + 30s preemption -> Day-1 bypass scouting zero-score survival hint ->
        single Pro-approved reset + 2nd reset blocked -> finals no-tool & tool-turn guidance ->
        stream_finished clean exit.
        """
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            waves = [
                MockAliyunWave(
                    challenge_id="ali-w1",
                    title="Wave 1 Web",
                    description="Solve wave 1 and trigger wait-window evolution",
                    category="web",
                    points=300,
                    flags=["flag{ali_wave1_solved_9911}"],
                    target_url="http://10.99.0.10:8080",
                ),
                MockAliyunWave(
                    challenge_id="ali-w2",
                    title="Wave 2 Preempted By 51pct",
                    description="Will be switched early by 51% teams solving",
                    category="web",
                    points=300,
                    flags=["flag{ali_wave2_never_needed}"],
                    target_url="http://10.99.0.20:8080",
                ),
                MockAliyunWave(
                    challenge_id="ali-w3",
                    title="Wave 3 Blind Hint Reset And Finals Guidance",
                    description="Blind challenge verifying hint survival, reset lock, and guidance",
                    category="unknown",
                    points=400,
                    flags=["flag{ali_wave3_final_7788}"],
                    target_url="http://10.99.0.30:8080",
                    reset_target_url="http://10.99.0.31:8080",
                    hint_cost_points=80,
                    hint_content="Use /secret-admin endpoint with finals guidance token.",
                    hint_available_after_polls=1,
                    hint_deduction_mode="score_penalty",
                ),
            ]

            w1_step = 0
            w2_step = 0
            w3_step = 0
            saw_hint_in_w3 = False
            saw_no_tool_guidance_in_w3 = False
            saw_tool_guidance_in_w3 = False
            saw_reset_url_in_w3 = False
            w3_target_dead = False
            wait_polls_after_w1 = 0

            def _probe_mode(url: str, _call_idx: int) -> str:
                if "10.99.0.30" in url and w3_target_dead:
                    return "unreachable"
                return "reachable"

            def _llm_handler(payload: dict[str, Any], call_no: int) -> httpx.Response:
                nonlocal w1_step, w2_step, w3_step, w3_target_dead
                nonlocal saw_hint_in_w3, saw_no_tool_guidance_in_w3, saw_tool_guidance_in_w3, saw_reset_url_in_w3
                msgs = payload.get("messages") or []
                blob = json.dumps(msgs, ensure_ascii=False)
                sys_txt = str(msgs[0].get("content", "")) if msgs else ""

                # Pro Reset Approval call
                if "靶机重置审批员" in sys_txt:
                    return httpx.Response(
                        200,
                        json={
                            "model": "qwen3-max",
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": json.dumps(
                                            {"approve_reset": True, "reason": "target_confirmed_down"}
                                        ),
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 120, "completion_tokens": 25},
                        },
                    )

                # Post-mortem distillation call (wait-window evolution)
                if not payload.get("tools") and ("post_mortem" in blob.lower() or "经验" in sys_txt or "复盘" in sys_txt):
                    return httpx.Response(
                        200,
                        json={
                            "model": "qwen3-flash",
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": json.dumps(
                                            {
                                                "target_signatures": ["flask", "admin-route"],
                                                "effective_tactics": [
                                                    "Inspect secondary admin endpoints after baseline check"
                                                ],
                                                "dead_ends": ["Static health route yields no state"],
                                                "signal_pattern": "flask admin route mismatch",
                                                "verification_method": "Direct HTTP probe confirms state",
                                                "boundary_pattern": "Health check returns static 200",
                                            }
                                        ),
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 180, "completion_tokens": 60},
                        },
                    )

                # Wave 1: solve immediately, then pause platform in waiting_for_next for 2 polls
                if "ali-w1" in blob:
                    w1_step += 1
                    gw.waiting_for_next = True
                    return httpx.Response(
                        200,
                        json={
                            "model": "qwen3-flash",
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": "",
                                        "tool_calls": [
                                            {
                                                "id": f"w1_{w1_step}",
                                                "type": "function",
                                                "function": {
                                                    "name": "submit_flag",
                                                    "arguments": json.dumps(
                                                        {"answer": "flag{ali_wave1_solved_9911}"}
                                                    ),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        },
                    )

                # Wave 2: trigger 51% early switch + 16h freeze socket drop on step 1 -> preempted!
                if "ali-w2" in blob:
                    w2_step += 1
                    if w2_step == 1:
                        gw.trigger_freeze_socket_drop(
                            freeze_hours=16.0, platform_drops=1, llm_drops=1, expire_active_wave=False
                        )
                        gw.trigger_51pct_early_switch()
                        # Reset team_score to 0 to also exercise Day-1 zero-score survival hint on Wave 3!
                        gw.team_score = 0
                    return httpx.Response(
                        200,
                        json={
                            "model": "qwen3-flash",
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": "",
                                        "tool_calls": [
                                            {
                                                "id": f"w2_{w2_step}",
                                                "type": "function",
                                                "function": {
                                                    "name": "http_client",
                                                    "arguments": json.dumps({"url": "http://10.99.0.20:8080/"}),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        },
                    )

                # Wave 3: exercise live -> 5x unreachable across 2 steps -> Pro reset -> delayed hint ->
                # finals no-tool + tool-turn guidance -> submit flag!
                if "ali-w3" in blob:
                    w3_step += 1
                    if "Use /secret-admin endpoint" in blob:
                        saw_hint_in_w3 = True
                    if "GUIDANCE_BEFORE_NO_TOOL" in blob:
                        saw_no_tool_guidance_in_w3 = True
                    if "GUIDANCE_ON_TOOL_TURN" in blob:
                        saw_tool_guidance_in_w3 = True
                    if "10.99.0.31:8080" in blob:
                        saw_reset_url_in_w3 = True

                    if w3_step == 1:
                        # Step 1: live probe -> target_ever_reachable = True
                        return httpx.Response(
                            200,
                            json={
                                "model": "qwen3-flash",
                                "choices": [
                                    {
                                        "message": {
                                            "role": "assistant",
                                            "content": "",
                                            "tool_calls": [
                                                {
                                                    "id": "w3_live",
                                                    "type": "function",
                                                    "function": {
                                                        "name": "http_client",
                                                        "arguments": json.dumps(
                                                            {"url": "http://10.99.0.30:8080/health"}
                                                        ),
                                                    },
                                                }
                                            ],
                                        }
                                    }
                                ],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                            },
                        )
                    if w3_step == 2:
                        # Step 2: target dies -> 3 consecutive unreachable in step 2
                        w3_target_dead = True
                        return httpx.Response(
                            200,
                            json={
                                "model": "qwen3-flash",
                                "choices": [
                                    {
                                        "message": {
                                            "role": "assistant",
                                            "content": "",
                                            "tool_calls": [
                                                {
                                                    "id": f"w3_dead_a_{i}",
                                                    "type": "function",
                                                    "function": {
                                                        "name": "http_client",
                                                        "arguments": json.dumps(
                                                            {"url": f"http://10.99.0.30:8080/p{i}"}
                                                        ),
                                                    },
                                                }
                                                for i in range(3)
                                            ],
                                        }
                                    }
                                ],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                            },
                        )
                    if w3_step == 3:
                        # Step 3: 2 more unreachable (total 5 across 2 distinct steps!) -> triggers 4-lock reset!
                        return httpx.Response(
                            200,
                            json={
                                "model": "qwen3-flash",
                                "choices": [
                                    {
                                        "message": {
                                            "role": "assistant",
                                            "content": "",
                                            "tool_calls": [
                                                {
                                                    "id": f"w3_dead_b_{i}",
                                                    "type": "function",
                                                    "function": {
                                                        "name": "http_client",
                                                        "arguments": json.dumps(
                                                            {"url": f"http://10.99.0.30:8080/q{i}"}
                                                        ),
                                                    },
                                                }
                                                for i in range(2)
                                            ],
                                        }
                                    }
                                ],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                            },
                        )
                    if w3_step == 4:
                        # Enqueue guidance for next no-tool turn & probe once more so delayed hint unlocks
                        gw.enqueue_injected_message("GUIDANCE_BEFORE_NO_TOOL")
                        return httpx.Response(
                            200,
                            json={
                                "model": "qwen3-flash",
                                "choices": [
                                    {
                                        "message": {
                                            "role": "assistant",
                                            "content": "",
                                            "tool_calls": [
                                                {
                                                    "id": "w3_probe_new",
                                                    "type": "function",
                                                    "function": {
                                                        "name": "http_client",
                                                        "arguments": json.dumps(
                                                            {"url": "http://10.99.0.31:8080/check"}
                                                        ),
                                                    },
                                                }
                                            ],
                                        }
                                    }
                                ],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                            },
                        )
                    if w3_step == 5:
                        # No-tool turn right after GUIDANCE_BEFORE_NO_TOOL was polled!
                        gw.enqueue_injected_message("GUIDANCE_ON_TOOL_TURN")
                        return httpx.Response(
                            200,
                            json={
                                "model": "qwen3-flash",
                                "choices": [
                                    {
                                        "message": {
                                            "role": "assistant",
                                            "content": "Thinking about guidance before calling tool...",
                                        }
                                    }
                                ],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                            },
                        )
                    if w3_step == 6:
                        # Tool turn to allow delayed hint poll #2 to unlock!
                        return httpx.Response(
                            200,
                            json={
                                "model": "qwen3-flash",
                                "choices": [
                                    {
                                        "message": {
                                            "role": "assistant",
                                            "content": "",
                                            "tool_calls": [
                                                {
                                                    "id": "w3_probe_hint",
                                                    "type": "function",
                                                    "function": {
                                                        "name": "http_client",
                                                        "arguments": json.dumps(
                                                            {"url": "http://10.99.0.31:8080/hintcheck"}
                                                        ),
                                                    },
                                                }
                                            ],
                                        }
                                    }
                                ],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                            },
                        )
                    # Final step: submit flag!
                    return httpx.Response(
                        200,
                        json={
                            "model": "qwen3-flash",
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": "",
                                        "tool_calls": [
                                            {
                                                "id": "w3_submit",
                                                "type": "function",
                                                "function": {
                                                    "name": "submit_flag",
                                                    "arguments": json.dumps(
                                                        {"answer": "flag{ali_wave3_final_7788}"}
                                                    ),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        },
                    )

                return httpx.Response(
                    200,
                    json={
                        "model": "qwen3-flash",
                        "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                    },
                )

            gw = MockAliyunGateway(waves=waves, initial_team_score=0, llm_handler=_llm_handler)
            gw.auto_advance_on_solve = False  # Control wave1->wait->wave2 transition explicitly

            # Wrap is_waiting_for_next_challenge to release Wave 2 after 2 waiting polls (letting wait evolution run)
            settings = Settings(workspace_dir=tmp_dir, platform_adapter="aliyun", hint_mode="roi_policy")
            settings.llm.api_key = "test-key"
            settings.llm.base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1"
            settings.llm.fast_model = "qwen3-flash"
            settings.llm.pro_model = "qwen3-max"
            settings.budget.schedule_mode = "single_challenge_stream"
            settings.budget.solver_mode = "continuous"
            settings.budget.stream_poll_interval_sec = 0.03
            settings.budget.stream_status_sync_interval_sec = 1.0
            settings.budget.hint_stagnant_steps = 2
            settings.budget.hint_min_steps_before_unlock = 2

            adapter = AliyunPlatformAdapter(
                base_url="http://aliyun.mock.local",
                token="ali-secret",
                hint_mode="roi_policy",
                transport=gw,
            )
            orig_waiting = adapter.is_waiting_for_next_challenge

            async def _paced_waiting() -> bool:
                nonlocal wait_polls_after_w1
                res = await orig_waiting()
                if gw.wave_idx == 0 and "flag{ali_wave1_solved_9911}" in waves[0].solved_flags:
                    wait_polls_after_w1 += 1
                    if wait_polls_after_w1 <= 3:
                        return True
                    gw.advance_wave()
                    return False
                if gw.wave_idx == 2 and "flag{ali_wave3_final_7788}" in waves[2].solved_flags:
                    gw.stream_finished = True
                    return False
                return res

            adapter.is_waiting_for_next_challenge = _paced_waiting  # type: ignore[method-assign]

            # Add a reusable parameterized script to Wave 1 solve_scripts to also prove wait-window evolution
            w1_scripts = settings.ensure_challenge_workspace("ali-w1")
            (w1_scripts / "helper.py").write_text(
                "import argparse\np = argparse.ArgumentParser()\np.add_argument('--url')\nif __name__ == '__main__':\n    p.parse_args()\n",
                encoding="utf-8",
            )

            router = LLMRouter(settings, transport=gw, supports_distillation=True)
            probe_tool = _ReachabilityProbeTool(_probe_mode)
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[probe_tool],
            )
            try:
                state = await orch.run()
                self.assertEqual(gw.checkin_count, 1)
                self.assertIn("ali-w1", state.solved_ids)
                self.assertIn("ali-w1", state.evolved_challenge_ids)
                self.assertIn("ali-w3", state.solved_ids)
                self.assertEqual(gw.reset_calls, ["ali-w3"], "Wave 3 must trigger exactly 1 Pro-approved reset")
                self.assertIn("ali-w3", state.reset_used_challenge_ids)
                self.assertTrue(saw_reset_url_in_w3, "Wave 3 must retarget to reset URL 10.99.0.31")
                self.assertTrue(saw_hint_in_w3, "Wave 3 Day-1 zero-score blind challenge must unlock delayed hint")
                self.assertGreaterEqual(gw.hint_unlock_count, 1)
                self.assertTrue(saw_no_tool_guidance_in_w3, "Guidance before no-tool turn must not be lost")
                self.assertTrue(saw_tool_guidance_in_w3, "Guidance on tool turn must be delivered")

                # Verify 2nd reset attempt on adapter is strictly blocked by persistent lock / 409
                with self.assertRaises(Exception):
                    await adapter.reset_challenge("ali-w3", reason="second_attempt_must_fail")

                # Verify persisted Blackboard on ali-w3 retains both Human Guidance entries & unlocked hint
                cp_w3 = orch.inspect_challenge_checkpoint("ali-w3")
                self.assertIsNotNone(cp_w3)
                assert cp_w3 is not None
                self.assertTrue(cp_w3.reset_used)
                snap = cp_w3.blackboard.to_snapshot_markdown()
                self.assertIn("GUIDANCE_BEFORE_NO_TOOL", snap)
                self.assertIn("GUIDANCE_ON_TOOL_TURN", snap)
                self.assertIn("Use /secret-admin endpoint", snap)
            finally:
                await adapter.reset_client()

    async def test_custom_yaml_dot_path_mapping(self) -> None:
        """Changing endpoints and nested dot-path keys in aliyun_protocol.yaml requires zero code edits."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            custom_yaml = tmp_dir / "custom_aliyun.yaml"
            custom_yaml.write_text(
                yaml.safe_dump(
                    {
                        "auth": {"header": "X-Team-Token", "scheme": "Token"},
                        "endpoints": {
                            "checkin": {"method": "POST", "path": "/custom/hello"},
                            "status": {"method": "GET", "path": "/custom/state"},
                            "list_challenges": {"method": "GET", "path": "/custom/tasks"},
                            "start_challenge": {"method": "POST", "path": "/custom/tasks/{challenge_id}/boot"},
                            "submit_answer": {"method": "POST", "path": "/custom/tasks/{challenge_id}/verify"},
                            "hint_info": {"method": "GET", "path": "/custom/tasks/{challenge_id}/clue"},
                            "unlock_hint": {"method": "POST", "path": "/custom/tasks/{challenge_id}/clue/buy"},
                            "injected_messages": {"method": "GET", "path": "/custom/inbox"},
                            "balance": {"method": "GET", "path": "/custom/wallet"},
                        },
                        "field_mappings": {
                            "data_envelope": "payload",
                            "status": {
                                "active_challenge_id": "current.task_id",
                                "challenge_expired": "current.is_over",
                                "challenge_remaining_sec": "current.ttl_sec",
                                "waiting_for_next": "flags.waiting",
                                "stream_finished": "flags.done",
                                "team_score": "wallet.points",
                            },
                            "challenge_list": {
                                "items": "list",
                                "challenge_id": "meta.id",
                                "title": "meta.name",
                                "points": "scoring.value",
                                "target_url": "net.url",
                            },
                            "instance": {
                                "instance_id": "box.id",
                                "target_url": "box.endpoint",
                                "remaining_sec": "box.ttl",
                            },
                            "submit": {
                                "accepted": "verdict.ok",
                                "completed": "verdict.all_done",
                                "score_delta": "verdict.delta",
                                "correct_flag_count": "progress.got",
                                "total_flag_count": "progress.total",
                                "message": "verdict.text",
                            },
                            "hint": {
                                "available": "clue.ready",
                                "cost_points": "clue.price",
                                "deduction_mode": "clue.mode",
                                "content": "clue.text",
                            },
                            "injected": {"message": "note.body"},
                            "balance": {"score": "wallet.points"},
                        },
                    }
                ),
                encoding="utf-8",
            )

            seen_auth: list[str] = []

            async def _custom_handler(req: httpx.Request) -> httpx.Response:
                seen_auth.append(req.headers.get("X-Team-Token", ""))
                p = req.url.path
                if p == "/custom/hello":
                    return httpx.Response(200, json={"payload": {"ready": True}})
                if p == "/custom/state":
                    return httpx.Response(
                        200,
                        json={
                            "payload": {
                                "current": {"task_id": "t-custom-1", "is_over": False, "ttl_sec": 1200},
                                "flags": {"waiting": False, "done": False},
                                "wallet": {"points": 550},
                            }
                        },
                    )
                if p == "/custom/tasks":
                    return httpx.Response(
                        200,
                        json={
                            "payload": {
                                "list": [
                                    {
                                        "meta": {"id": "t-custom-1", "name": "Custom Mapped Task"},
                                        "scoring": {"value": 450},
                                        "net": {"url": "http://10.1.2.3:9000"},
                                    }
                                ]
                            }
                        },
                    )
                if p == "/custom/tasks/t-custom-1/boot":
                    return httpx.Response(
                        200,
                        json={
                            "payload": {
                                "box": {"id": "inst-9", "endpoint": "http://10.1.2.3:9001", "ttl": 900}
                            }
                        },
                    )
                if p == "/custom/tasks/t-custom-1/verify":
                    return httpx.Response(
                        200,
                        json={
                            "payload": {
                                "verdict": {"ok": True, "all_done": True, "delta": 450, "text": "nice"},
                                "progress": {"got": 1, "total": 1},
                            }
                        },
                    )
                if p == "/custom/tasks/t-custom-1/clue":
                    return httpx.Response(
                        200,
                        json={"payload": {"clue": {"ready": True, "price": 75, "mode": "score_penalty"}}},
                    )
                if p == "/custom/tasks/t-custom-1/clue/buy":
                    return httpx.Response(
                        200,
                        json={"payload": {"clue": {"text": "Custom clue unlocked"}}},
                    )
                if p == "/custom/inbox":
                    return httpx.Response(200, json={"payload": {"note": {"body": "Custom finals note"}}})
                if p == "/custom/wallet":
                    return httpx.Response(200, json={"payload": {"wallet": {"points": 550}}})
                return httpx.Response(404, json={"error": p})

            settings = Settings(
                workspace_dir=tmp_dir,
                platform_adapter="aliyun",
                hint_mode="roi_policy",
                benchmark_base_url="http://custom.ali.local",
                benchmark_token="tok-xyz",
            )
            settings.aliyun_protocol_path = custom_yaml
            adapter = AliyunPlatformAdapter.from_settings(
                settings,
                transport=httpx.MockTransport(_custom_handler),
            )
            try:
                await adapter.checkin()
                sync = await adapter.sync_platform_status("t-custom-1")
                self.assertIsNotNone(sync)
                assert sync is not None
                self.assertEqual(sync.active_challenge_id, "t-custom-1")
                self.assertEqual(sync.challenge_remaining_sec, 1200.0)

                tasks = await adapter.list_challenges()
                self.assertEqual(len(tasks), 1)
                self.assertEqual(tasks[0].challenge_id, "t-custom-1")
                self.assertEqual(tasks[0].title, "Custom Mapped Task")
                self.assertEqual(tasks[0].points, 450)

                inst = await adapter.start_challenge("t-custom-1")
                self.assertEqual(inst.target_url, "http://10.1.2.3:9001")
                self.assertEqual(inst.metadata.get("remaining_sec"), 900.0)

                hint_info = await adapter.get_hint_info("t-custom-1")
                self.assertTrue(hint_info.available)
                self.assertEqual(hint_info.cost_points, 75)
                self.assertEqual(hint_info.deduction_mode, "score_penalty")
                self.assertEqual(await adapter.unlock_hint("t-custom-1"), "Custom clue unlocked")

                sub = await adapter.submit_answer("t-custom-1", "flag{custom_yaml_ok}")
                self.assertTrue(sub.is_new_flag_accepted)
                self.assertEqual(sub.correct_flag_count, 1)

                self.assertEqual(await adapter.poll_injected_message(), "Custom finals note")
                self.assertEqual(await adapter.get_balance_points(), 550)
                self.assertTrue(all(h == "Token tok-xyz" for h in seen_auth))
            finally:
                await adapter.reset_client()


if __name__ == "__main__":
    unittest.main()
