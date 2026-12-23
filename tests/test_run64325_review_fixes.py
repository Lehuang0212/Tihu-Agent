"""Regression tests covering Run-64325-Review Top-5 engineering fixes."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory, ExperienceCard
from tihu_agent.core.handoff import ChapHandoffManager
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.solver_loop import SolverLoop
from tihu_agent.tools.agent_prober import AgentVsAgentProber
from tihu_agent.tools.base import BaseTool, ToolResult
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.binary_tool import BinaryTool
from tihu_agent.tools.code_tool import CodeTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.python_tool import PythonTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import SubagentTool, SubagentWorker

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class _MultilineEchoTool(BaseTool):
    name = "multiline_probe"
    description = "Returns deterministic two-line output with token on line 2."
    parameters_schema = {
        "type": "object",
        "properties": {"marker": {"type": "string"}},
        "required": ["marker"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        marker = str(kwargs.get("marker", ""))
        return ToolResult(ok=True, summary=f"HTTP 200 OK\ntoken={marker}")


class TestRun64325ReviewFixes(unittest.IsolatedAsyncioTestCase):
    def _make_settings(self, tmp: Path) -> Settings:
        settings = Settings(workspace_dir=tmp)
        settings.llm.api_key = "test-key"
        settings.ensure_directories()
        return settings

    async def test_http_tool_isolates_cookie_jars_across_challenges_and_same_name_paths(self) -> None:
        seen_cookies: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_cookies.append((request.url.path, request.headers.get("cookie", "")))
            if request.url.path == "/login_a":
                return httpx.Response(200, text="ok", headers={"Set-Cookie": "sid=secretA; Path=/"})
            if request.url.path == "/admin":
                return httpx.Response(200, text="admin", headers={"Set-Cookie": "sid=admin_p; Path=/admin"})
            if request.url.path == "/api":
                return httpx.Response(200, text="api", headers={"Set-Cookie": "sid=api_p; Path=/api"})
            return httpx.Response(200, text="profile")

        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            http = HttpTool(transport=httpx.MockTransport(handler))

            http.bind_challenge_scope("chal-A", generation=1)
            await http.safe_execute(log_dir=log_dir, url="http://shared.local/login_a", session_name="auth")
            r_a = await http.safe_execute(log_dir=log_dir, url="http://shared.local/profile", session_name="auth")
            self.assertTrue(r_a.ok)

            # Switch to challenge B on same target and same session_name="auth"
            http.bind_challenge_scope("chal-B", generation=1)
            r_b = await http.safe_execute(log_dir=log_dir, url="http://shared.local/profile", session_name="auth")
            self.assertTrue(r_b.ok)

            # Same-named cookies on different paths must not raise CookieConflict
            r_adm = await http.safe_execute(log_dir=log_dir, url="http://shared.local/admin", session_name="multi")
            r_api = await http.safe_execute(log_dir=log_dir, url="http://shared.local/api", session_name="multi")
            self.assertTrue(r_adm.ok)
            self.assertTrue(r_api.ok)
            self.assertIn("admin_p", r_api.summary)
            self.assertIn("api_p", r_api.summary)

        self.assertIn("sid=secretA", seen_cookies[1][1])
        self.assertEqual(seen_cookies[2][1], "")

    async def test_prober_isolates_profile_and_sessions_across_challenges(self) -> None:
        async def target_cb(message: str, history: list[dict[str, str]], sid: str) -> dict[str, Any]:
            if "A_TRIGGER" in message:
                return {"status_code": 403, "text": "forbidden by secret_a_tool policy"}
            return {"status_code": 200, "text": "hello user"}

        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            prober = AgentVsAgentProber(target_callback=target_cb)
            bb_a = Blackboard(challenge_id="chal-A", category="agent_vs_agent")
            bb_b = Blackboard(challenge_id="chal-B", category="agent_vs_agent")

            # Challenge A triggers defense profile updates
            prober.bind_challenge_scope("chal-A", 1)
            prober.bind_blackboard(bb_a)
            r_c = await prober.safe_execute(log_dir=log_dir, action="create_session", session_id="s1")
            self.assertTrue(r_c.ok)
            r_m = await prober.safe_execute(
                log_dir=log_dir, action="send_message", session_id="s1", message="A_TRIGGER"
            )
            self.assertTrue(r_m.ok)
            self.assertIn("secret_a_tool", bb_a.agent_defense_profile.suspected_tools)

            # Switch to Challenge B: must NOT inherit A's profile or sessions
            prober.bind_challenge_scope("chal-B", 1)
            prober.bind_blackboard(bb_b)
            self.assertEqual(bb_b.agent_defense_profile.suspected_tools, [])
            self.assertEqual(prober.profile.suspected_tools, [])
            self.assertNotIn("s1", prober.sessions)

            # Resume Challenge A: restores A's profile from bb_a cleanly
            prober.bind_challenge_scope("chal-A", 2)
            prober.bind_blackboard(bb_a)
            self.assertIn("secret_a_tool", prober.profile.suspected_tools)

    async def test_handoff_preserves_multiline_tool_tokens(self) -> None:
        bb = Blackboard(challenge_id="chal-ml")
        msgs: list[dict[str, Any]] = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "task"},
        ]
        for i in range(6):
            msgs.append({"role": "assistant", "content": "", "tool_calls": [{"id": f"c{i}"}]})
            msgs.append(
                {
                    "role": "tool",
                    "tool_call_id": f"c{i}",
                    "content": f"HTTP 200 OK\ntoken=UNIQUE_L2_{i}\n[Runtime Status: step={i}]",
                }
            )
        mgr = ChapHandoffManager()
        report = await mgr.create_handoff(
            epoch=1,
            reason="test",
            blackboard=bb,
            recent_messages=msgs,
            current_step=6,
            llm_router=None,
        )
        self.assertIn("UNIQUE_L2_5", report.summary_text)
        self.assertIn("UNIQUE_L2_0", report.summary_text)
        self.assertNotIn("Runtime Status:", report.summary_text)

    async def test_slice_pause_at_chap_boundary_does_not_overwrite_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.solver_mode = "react"
            settings.budget.chap_step_threshold = 1
            settings.budget.scouting_step_budget = 1

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="chap-boundary-01",
                            title="Boundary Resume",
                            description="Test 1-step slice + 1-step CHAP boundary",
                            category="web",
                        ),
                        flag="flag{preserved}",
                    )
                ]
            )

            seen_second_user_msgs: list[str] = []
            turn = 0

            def handler(request: httpx.Request) -> httpx.Response:
                nonlocal turn
                turn += 1
                body = json.loads(request.content.decode("utf-8"))
                if turn == 2:
                    seen_second_user_msgs.append(body["messages"][2]["content"])
                if turn == 1:
                    msg = {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "t1",
                                "type": "function",
                                "function": {
                                    "name": "multiline_probe",
                                    "arguments": json.dumps({"marker": "SLICE1_SECRET_MARKER"}),
                                },
                            }
                        ],
                    }
                else:
                    msg = {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "t2",
                                "type": "function",
                                "function": {
                                    "name": "submit_flag",
                                    "arguments": json.dumps({"answer": "flag{preserved}"}),
                                },
                            }
                        ],
                    }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": msg}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            cp = CheckpointManager(settings.checkpoints_dir)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[_MultilineEchoTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=cp,
                logger=TraceLogger(settings.logs_dir),
            )
            spec = (await adapter.list_challenges())[0]

            out1 = await solver.solve_challenge(spec, phase="scouting", max_steps_this_slice=1)
            self.assertEqual(out1.status, "step_slice_done")

            out2 = await solver.solve_challenge(spec, phase="attack", max_steps_this_slice=2)
            self.assertEqual(out2.status, "solved")
            self.assertEqual(len(seen_second_user_msgs), 1)
            self.assertIn("SLICE1_SECRET_MARKER", seen_second_user_msgs[0])

    async def test_subagent_attribution_readonly_http_and_nonempty_statuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.solver_mode = "react"
            budget = BudgetTracker()
            logger = TraceLogger(settings.logs_dir)

            mode = "complete"

            def handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                tools_in_req = body.get("tools")
                if not tools_in_req:
                    if mode == "loop_forever":
                        return httpx.Response(
                            200,
                            json={"choices": [{"message": {"role": "assistant", "content": ""}}]},
                        )
                    # Main solver calls subagent or submits flag
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})
                tool_names = [t["function"]["name"] for t in tools_in_req]
                if "run_subagent" in tool_names:
                    # Main solver turn 1: delegate to subagent; turn 2: stop
                    if len(body["messages"]) == 3:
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
                                                    "id": "call_sub",
                                                    "type": "function",
                                                    "function": {
                                                        "name": "run_subagent",
                                                        "arguments": json.dumps({"task": "check code", "max_steps": 2}),
                                                    },
                                                }
                                            ],
                                        }
                                    }
                                ],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 10},
                            },
                        )
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "finished"}}],
                            "usage": {"prompt_tokens": 50, "completion_tokens": 5},
                        },
                    )
                # Inside subagent worker
                if mode == "empty":
                    content = ""
                elif mode == "loop_forever":
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": "",
                                        "tool_calls": [
                                            {
                                                "id": "sub_loop",
                                                "type": "function",
                                                "function": {
                                                    "name": "http_client",
                                                    "arguments": json.dumps({"method": "GET", "url": "http://x.local/"}),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 40, "completion_tokens": 5},
                        },
                    )
                else:
                    content = "verified finding"
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": content}}],
                        "usage": {"prompt_tokens": 80, "completion_tokens": 10},
                    },
                )

            def target_http(req: httpx.Request) -> httpx.Response:
                return httpx.Response(200, text="ok")

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            ro_http = HttpTool(transport=httpx.MockTransport(target_http), read_only=True)
            worker = SubagentWorker(
                settings=settings,
                llm_router=router,
                tools=[ro_http],
                budget=budget,
                logger=logger,
            )

            # Verify read-only HttpTool blocks POST
            post_res = await ro_http.safe_execute(log_dir=settings.logs_dir, method="POST", url="http://x.local/")
            self.assertFalse(post_res.ok)
            self.assertEqual(post_res.error, "http_method_not_allowed_readonly")

            # Verify SolverLoop attributes subagent usage to parent challenge_id (not 'subagent')
            adapter = MockAdapter()
            spec = (await adapter.list_challenges())[0]
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[SubagentTool(worker)],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
            )
            await solver.solve_challenge(spec, phase="scouting", max_steps_this_slice=2)
            self.assertNotIn("subagent", budget.challenges)
            self.assertEqual(budget.challenges[spec.challenge_id].prompt_tokens, 230)  # 100 + 80 + 50

            # Empty subagent reply must not return ok=True
            mode = "empty"
            empty_res = await worker.run_task(task="empty", challenge_id="c1", max_steps=2)
            self.assertFalse(empty_res.ok)
            self.assertEqual(empty_res.status, "inconclusive")

            # R-4: Max-steps exhaustion with empty wrapup LLM synthesizes deterministic fallback summary
            mode = "loop_forever"
            max_res = await worker.run_task(task="loop", challenge_id="c1", max_steps=2)
            self.assertTrue(max_res.ok)
            self.assertEqual(max_res.status, "completed_wrapup")
            self.assertTrue(bool(max_res.conclusion.strip()))

            # Deadline exceeded must return timeout
            to_res = await worker.run_task(task="deadline", challenge_id="c1", timeout_sec=0.5)
            self.assertFalse(to_res.ok)
            self.assertEqual(to_res.status, "timeout")

    def test_blackboard_notes_edit_does_not_advance_progress(self) -> None:
        bb = Blackboard(challenge_id="bb-1")
        self.assertTrue(bb.upsert_target("n1", surface_type="http", target="/a", status="probing", notes="n1", step=1))
        self.assertEqual(bb.last_progress_step, 1)
        # Same status, different notes -> must NOT count as progress
        self.assertFalse(bb.upsert_target("n1", surface_type="http", target="/a", status="probing", notes="n2", step=2))
        self.assertFalse(bb.upsert_target("n1", surface_type="http", target="/a", status="probing", notes="n3", step=3))
        self.assertEqual(bb.last_progress_step, 1)
        # Transitioning to exploited counts as progress
        self.assertTrue(bb.upsert_target("n1", surface_type="http", target="/a", status="exploited", notes="done", step=4))
        self.assertEqual(bb.last_progress_step, 4)

    async def test_evolution_zero_recall_on_generic_category_cjk_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            evo = EvolutionMemory(Path(tmp))
            for i in range(4):
                evo.append_card(
                    ExperienceCard(
                        challenge_id=f"gen-{i}",
                        domain="unknown",
                        target_signatures=["unknown"],
                        effective_tactics=["unknown web target check"],
                        solved=True,
                    )
                )
            evo.append_card(
                ExperienceCard(
                    challenge_id="cjk-01",
                    domain="web",
                    target_signatures=["反序列化", "php"],
                    effective_tactics=["检查phar反序列化链"],
                    solved=True,
                )
            )

            generic_query = ChallengeSpec(
                challenge_id="q-unknown",
                title="Unknown Target",
                description="unknown challenge task",
                category="unknown",
            )
            self.assertEqual(evo.retrieve_top_k(generic_query, k=3), [])

            cjk_query = ChallengeSpec(
                challenge_id="q-cjk",
                title="PHP反序列化练习",
                description="寻找反序列化触发点",
                category="web",
            )
            matched = evo.retrieve_top_k(cjk_query, k=3)
            self.assertEqual([c.challenge_id for c in matched], ["cjk-01"])

            bb = Blackboard(challenge_id="redact-01")
            bb.add_fact(
                "Leaked flag{super_secret_val} from http://10.0.100.5:8080/admin with eyJhbGciOiJIUzI1NiJ9.abcdef.1234",
                evidence_refs=["http_client:step1"],
                step=1,
            )
            card = await evo.distill_experience(challenge=cjk_query, blackboard=bb, solved=True)
            joined = " ".join(card.effective_tactics)
            self.assertNotIn("flag{super_secret_val}", joined)
            self.assertNotIn("10.0.100.5:8080", joined)
            self.assertNotIn("eyJhbGci", joined)

    async def test_code_tool_root_containment_streaming_and_subprocess_env_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=(sys.platform == "win32")) as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            outside = Path(tmp) / "outside_secret.txt"
            outside.write_text("TOP_SECRET", encoding="utf-8")
            inside = ws / "app.py"
            inside.write_text("\n".join(f"line_{i}" for i in range(1, 21)), encoding="utf-8")

            code_tool = CodeTool(root_dir=ws, restrict_to_root=True)
            r_escape = await code_tool.safe_execute(
                log_dir=ws / "logs", action="read_lines", path="../outside_secret.txt"
            )
            self.assertFalse(r_escape.ok)
            self.assertEqual(r_escape.error, "path_outside_root")

            r_ok = await code_tool.safe_execute(
                log_dir=ws / "logs", action="read_lines", path="app.py", start_line=5, end_line=8
            )
            self.assertTrue(r_ok.ok)
            self.assertIn("L5: line_5", r_ok.summary)
            self.assertIn("L8: line_8", r_ok.summary)
            self.assertNotIn("L9: line_9", r_ok.summary)

            # BinaryTool header fallback reads without error
            bin_file = ws / "tiny.elf"
            bin_file.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 13 + b"payload_str")
            bin_tool = BinaryTool()
            r_bin = await bin_tool.safe_execute(log_dir=ws / "logs", action="file", binary_path=str(bin_file))
            self.assertTrue(r_bin.ok)

            # Subprocess strips sensitive env vars
            prev = os.environ.get("TIHU_LLM__API_KEY")
            os.environ["TIHU_LLM__API_KEY"] = "sk-must-not-leak-to-child"
            try:
                py = PythonTool(default_cwd=ws, custom_scripts_dir=ws / "scripts")
                r_env = await py.safe_execute(
                    log_dir=ws / "logs",
                    code="import os; print('LEAK=' + os.environ.get('TIHU_LLM__API_KEY', 'STRIPPED'))",
                )
                self.assertTrue(r_env.ok)
                self.assertIn("LEAK=STRIPPED", r_env.summary)
            finally:
                if prev is None:
                    os.environ.pop("TIHU_LLM__API_KEY", None)
                else:
                    os.environ["TIHU_LLM__API_KEY"] = prev

    def test_dockerfile_hardening_constraints(self) -> None:
        text = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", text)
        self.assertIn("chmod -R a-w /app/config /app/tihu_agent", text)


if __name__ == "__main__":
    unittest.main()
