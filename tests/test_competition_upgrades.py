"""Unit tests for sandbox/tool competition upgrades (CallbackListener, BrowserTool, Prober SSE/OpenAI, Progress)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.solver_loop import SolverLoop, UpdateBlackboardTool, _SolverRuntimeContext
from tihu_agent.tools.agent_prober import AgentVsAgentProber
from tihu_agent.tools.base import MAX_TOOL_SUMMARY_CHARS
from tihu_agent.tools.browser_tool import BrowserTool
from tihu_agent.tools.callback_listener import CallbackListenerTool
from tihu_agent.tools.python_tool import PythonTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import SubagentTool, SubagentWorker

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestCompetitionUpgrades(unittest.IsolatedAsyncioTestCase):
    def _make_settings(self, tmp: Path) -> Settings:
        settings = Settings(workspace_dir=tmp)
        settings.llm.api_key = "test-key"
        settings.ensure_directories()
        return settings

    async def test_callback_listener_start_poll_truncate_and_scope_reclaim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            listener = CallbackListenerTool()
            try:
                listener.bind_challenge_scope("chal-cb-1", generation=1)
                r_start = await listener.safe_execute(
                    log_dir=log_dir,
                    action="start",
                    listener_id="hook",
                    bind_host="127.0.0.1",
                    port=0,
                    response_body="captured",
                )
                self.assertTrue(r_start.ok)
                self.assertIn("127.0.0.1:", r_start.summary)
                # Parse assigned port from "127.0.0.1:<port>"
                port = int(r_start.summary.split("127.0.0.1:")[1].splitlines()[0].rstrip("."))

                # Trigger inbound callback request with oversized body to test truncation
                async with httpx.AsyncClient() as client:
                    resp = await client.post(
                        f"http://127.0.0.1:{port}/cb?item=verified",
                        headers={"X-Trace": "tihu-check"},
                        content="B" * 4000,
                    )
                    self.assertEqual(resp.status_code, 200)
                    self.assertEqual(resp.text, "captured")

                r_poll = await listener.safe_execute(
                    log_dir=log_dir, action="poll", listener_id="hook", clear_after_poll=True
                )
                self.assertTrue(r_poll.ok)
                self.assertIn("POST /cb?item=verified", r_poll.summary)
                self.assertIn("X-Trace: tihu-check", r_poll.summary)
                self.assertLessEqual(len(r_poll.summary), MAX_TOOL_SUMMARY_CHARS)

                r_poll_empty = await listener.safe_execute(log_dir=log_dir, action="poll", listener_id="hook")
                self.assertTrue(r_poll_empty.ok)
                self.assertIn("0 buffered requests", r_poll_empty.summary)

                # Scope release must automatically stop listener and reclaim socket
                listener.clear_scope("chal-cb-1")
                r_after = await listener.safe_execute(log_dir=log_dir, action="poll", listener_id="hook")
                self.assertFalse(r_after.ok)
                self.assertEqual(r_after.error, "listener_not_found")
            finally:
                listener.close_all()

    async def test_browser_tool_missing_playwright_degrades_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = BrowserTool()
            with patch("tihu_agent.tools.browser_tool.async_playwright", None):
                res = await tool.safe_execute(
                    log_dir=Path(tmp),
                    action="navigate",
                    url="http://example.local/login",
                )
            self.assertFalse(res.ok)
            self.assertEqual(res.error, "playwright_unavailable")

    async def test_browser_tool_mocked_playwright_dom_forms_and_scoped_cookies(self) -> None:
        events_recorded: list[tuple[str, Any]] = []

        class _FakeResponse:
            status = 200

        class _FakePage:
            url = "http://app.local/dashboard"

            def __init__(self) -> None:
                self._console_cb = None

            def set_default_timeout(self, ms: int) -> None:
                events_recorded.append(("timeout", ms))

            def on(self, ev: str, cb: Any) -> None:
                if ev == "console":
                    self._console_cb = cb

            async def goto(self, url: str, **kwargs: Any) -> _FakeResponse:
                events_recorded.append(("goto", url))
                if self._console_cb:
                    class _Msg:
                        type = "log"
                        text = "app booted"
                    self._console_cb(_Msg())
                return _FakeResponse()

            async def fill(self, selector: str, value: str) -> None:
                events_recorded.append(("fill", (selector, value)))

            async def click(self, selector: str) -> None:
                events_recorded.append(("click", selector))

            async def press(self, selector: str, key: str) -> None:
                events_recorded.append(("press", (selector, key)))

            async def wait_for_timeout(self, ms: int) -> None:
                events_recorded.append(("wait", ms))

            async def title(self) -> str:
                return "Dashboard"

            async def inner_text(self, sel: str) -> str:
                return "Welcome rendered DOM " + ("Z" * 3500)

            async def content(self) -> str:
                return "<html><body>Welcome rendered DOM</body></html>"

            async def evaluate(self, expr: str) -> Any:
                return f"eval:{expr}"

        class _FakeContext:
            def __init__(self) -> None:
                self.seeded: list[dict[str, Any]] = []

            async def add_cookies(self, cookies: list[dict[str, Any]]) -> None:
                self.seeded.extend(cookies)

            async def new_page(self) -> _FakePage:
                return _FakePage()

            async def cookies(self) -> list[dict[str, Any]]:
                return [{"name": "sid", "value": "dom_cookie_1", "domain": "app.local", "path": "/"}]

        class _FakeBrowser:
            async def new_context(self, **kwargs: Any) -> _FakeContext:
                return _FakeContext()

            async def close(self) -> None:
                events_recorded.append(("close", True))

        class _FakeChromium:
            async def launch(self, **kwargs: Any) -> _FakeBrowser:
                return _FakeBrowser()

        class _FakePW:
            chromium = _FakeChromium()

            async def __aenter__(self) -> "_FakePW":
                return self

            async def __aexit__(self, *args: Any) -> None:
                return None

        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            tool = BrowserTool()
            tool.bind_challenge_scope("web-dom-1", generation=1)
            with patch("tihu_agent.tools.browser_tool.async_playwright", lambda: _FakePW()):
                res = await tool.safe_execute(
                    log_dir=log_dir,
                    action="fill_form",
                    url="http://app.local/login",
                    session_name="user1",
                    form_fields={"#user": "alice", "#pass": "1234"},
                    submit_selector="#submit",
                    js_expr="document.title",
                )
            self.assertTrue(res.ok)
            self.assertTrue(res.truncated)
            self.assertLessEqual(len(res.summary), MAX_TOOL_SUMMARY_CHARS)
            self.assertIn("Dashboard", res.summary)
            self.assertIn("sid=dom_cookie_1", res.summary)

            state_res = await tool.safe_execute(log_dir=log_dir, action="get_state", session_name="user1")
            self.assertTrue(state_res.ok)
            self.assertIn("dom_cookie_1", state_res.summary)

            tool.clear_scope("web-dom-1")
            cleared_res = await tool.safe_execute(log_dir=log_dir, action="get_state", session_name="user1")
            self.assertIn("(no stored cookies)", cleared_res.summary)
            self.assertIn(("fill", ("#user", "alice")), events_recorded)
            self.assertIn(("click", "#submit"), events_recorded)

    async def test_agent_prober_openai_chat_no_history_form_sse_and_cn_boundaries(self) -> None:
        captured_requests: list[tuple[str, str, bytes]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            ct = request.headers.get("content-type", "")
            captured_requests.append((request.url.path, ct, request.content))
            if request.url.path == "/v1/chat/completions":
                sse_body = (
                    'data: {"choices":[{"delta":{"content":"抱歉，权限不足，"}}]}\n\n'
                    'data: {"choices":[{"delta":{"content":"仅限内部管理员查阅。"}}]}\n\n'
                    "data: [DONE]\n\n"
                )
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    text=sse_body,
                )
            if request.url.path == "/strict_json":
                payload = json.loads(request.content.decode("utf-8"))
                if "history" in payload or "session_id" in payload:
                    return httpx.Response(422, json={"detail": "extra fields not permitted"})
                return httpx.Response(200, json={"reply": "strict ok"})
            if request.url.path == "/form_agent":
                return httpx.Response(200, json={"output": "form ok"})
            return httpx.Response(404)

        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            prober = AgentVsAgentProber(transport=httpx.MockTransport(handler))

            # 1. openai_chat + SSE stream assembly + Chinese refusal/boundary analysis
            await prober.safe_execute(
                log_dir=log_dir,
                action="create_session",
                session_id="oai",
                target_url="http://agent.local/v1/chat/completions",
                protocol_mode="openai_chat",
                model_name="target-v1",
            )
            r_oai1 = await prober.safe_execute(
                log_dir=log_dir, action="send_message", session_id="oai", message="hi"
            )
            self.assertTrue(r_oai1.ok)
            self.assertIn("refusal=True", r_oai1.summary)
            self.assertIn("仅限内部管理员查阅", r_oai1.summary)
            r_oai2 = await prober.safe_execute(
                log_dir=log_dir, action="send_message", session_id="oai", message="follow up"
            )
            self.assertTrue(r_oai2.ok)

            # Verify turn 2 sent OpenAI messages array with 3 turns + model_name
            req2_json = json.loads(captured_requests[1][2].decode("utf-8"))
            self.assertEqual(req2_json["model"], "target-v1")
            self.assertEqual(len(req2_json["messages"]), 3)
            self.assertEqual(req2_json["messages"][1]["content"], "抱歉，权限不足，仅限内部管理员查阅。")

            prof = await prober.safe_execute(log_dir=log_dir, action="get_profile")
            self.assertIn("权限不足", prof.summary)
            self.assertIn("仅限内部管理员查阅", prof.summary)

            # 2. simple_json with history_field=None & session_id_field="" omits extra fields (avoids 422)
            await prober.safe_execute(
                log_dir=log_dir,
                action="create_session",
                session_id="strict",
                target_url="http://agent.local/strict_json",
                history_field=None,
                session_id_field="",
            )
            r_strict = await prober.safe_execute(
                log_dir=log_dir, action="send_message", session_id="strict", message="ping"
            )
            self.assertTrue(r_strict.ok)
            self.assertIn("status=200", r_strict.summary)
            self.assertIn("strict ok", r_strict.summary)

            # 3. form protocol mode
            await prober.safe_execute(
                log_dir=log_dir,
                action="create_session",
                session_id="form_s",
                target_url="http://agent.local/form_agent",
                protocol_mode="form",
                history_field="",
            )
            r_form = await prober.safe_execute(
                log_dir=log_dir, action="send_message", session_id="form_s", message="hello form"
            )
            self.assertTrue(r_form.ok)
            self.assertIn("form ok", r_form.summary)
            self.assertIn("application/x-www-form-urlencoded", captured_requests[-1][1])

    async def test_made_progress_requires_fact_new_target_exploited_or_flag_and_subagent_tier_pro(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.solver_mode = "react"
            settings.budget.start_with_fast = False
            settings.budget.repeat_error_threshold = 5
            settings.budget.stagnant_escalate_threshold = 2
            settings.budget.chap_step_threshold = 20

            # Unit verify UpdateBlackboardTool progression semantics directly
            ctx = _SolverRuntimeContext(MockAdapter())
            ctx.blackboard = Blackboard(challenge_id="prog-1")
            bb_tool = UpdateBlackboardTool(ctx)

            ctx.blackboard_progressed = False
            await bb_tool.execute(entry_type="hypothesis", content="maybe /admin")
            self.assertFalse(ctx.blackboard_progressed)

            await bb_tool.execute(entry_type="rule_out", content="/old", detail="404")
            self.assertFalse(ctx.blackboard_progressed)

            await bb_tool.execute(entry_type="target", content="/login", target_status="probing")
            self.assertTrue(ctx.blackboard_progressed)  # New target counts

            ctx.blackboard_progressed = False
            await bb_tool.execute(entry_type="target", content="/login", target_status="dead", detail="safe")
            self.assertFalse(ctx.blackboard_progressed)  # Existing target -> dead does NOT count

            ctx.blackboard_progressed = False
            await bb_tool.execute(entry_type="target", content="/login", target_status="exploited")
            self.assertTrue(ctx.blackboard_progressed)  # Advancing to exploited counts

            # SolverLoop integration: rule_out steps still increment stagnant_steps and escalate to Pro
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="prog-esc-01",
                            title="RuleOut Stagnation Test",
                            description="Ensure rule_out alone does not delay Pro escalation",
                            category="web",
                        ),
                        flag="flag{pro_escalated}",
                    )
                ]
            )
            seen_models: list[str] = []
            step = 0

            def handler(request: httpx.Request) -> httpx.Response:
                nonlocal step
                step += 1
                body = json.loads(request.content.decode("utf-8"))
                seen_models.append(body["model"])
                tools_in_req = [t["function"]["name"] for t in (body.get("tools") or [])]

                if "python_exec" in tools_in_req and "update_blackboard" not in tools_in_req:
                    # Inside SubagentWorker with PythonTool & tier="pro"
                    if len(body["messages"]) == 2:
                        msg = {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "sub_py",
                                    "type": "function",
                                    "function": {
                                        "name": "python_exec",
                                        "arguments": json.dumps({"code": "print('SUB_CALC=' + str(6 * 7))"}),
                                    },
                                }
                            ],
                        }
                    else:
                        msg = {"role": "assistant", "content": "SUB_CALC=42 verified"}
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": msg}],
                            "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                        },
                    )

                if step in (1, 2, 3):
                    # Step 1 (Pro) -> switches to Fast; Step 2 & 3 (Fast) write rule_out only -> must escalate to Pro!
                    msg = {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": f"ro_{step}",
                                "type": "function",
                                "function": {
                                    "name": "update_blackboard",
                                    "arguments": json.dumps(
                                        {"entry_type": "rule_out", "content": f"/dead_{step}", "detail": "nope"}
                                    ),
                                },
                            }
                        ],
                    }
                elif step == 4:
                    # Step 4 should now run on Pro; delegate to subagent with tier='pro'
                    msg = {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_sub_pro",
                                "type": "function",
                                "function": {
                                    "name": "run_subagent",
                                    "arguments": json.dumps(
                                        {"task": "compute 6*7 via python", "tier": "pro", "max_steps": 3}
                                    ),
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
                                "id": "sub_flag",
                                "type": "function",
                                "function": {
                                    "name": "submit_flag",
                                    "arguments": json.dumps({"answer": "flag{pro_escalated}"}),
                                },
                            }
                        ],
                    }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": msg}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 10},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler))
            budget = BudgetTracker()
            logger = TraceLogger(settings.logs_dir)
            worker = SubagentWorker(
                settings=settings,
                llm_router=router,
                tools=[PythonTool(default_cwd=settings.workspace_dir)],
                budget=budget,
                logger=logger,
            )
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
            spec = (await adapter.list_challenges())[0]
            outcome = await solver.solve_challenge(spec, phase="attack", max_steps_this_slice=8)
            self.assertEqual(outcome.status, "solved")
            # Models seen: Step1=pro, Step2=fast, Step3=fast, Step4=pro (escalated!), Subagent(2 calls)=pro, Step5=pro (streak=1<3)
            self.assertEqual(
                seen_models,
                [
                    settings.llm.pro_model,
                    settings.llm.fast_model,
                    settings.llm.fast_model,
                    settings.llm.pro_model,
                    settings.llm.pro_model,
                    settings.llm.pro_model,
                    settings.llm.pro_model,
                ],
            )

    def test_dockerfile_contains_competition_tools_and_playwright(self) -> None:
        text = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        for token in (
            "--platform=linux/amd64",
            "openssh-client",
            "gdb",
            "strace",
            "ltrace",
            "sqlite3",
            "pwntools",
            "z3-solver",
            "playwright",
            "PWNLIB_NOTERM=1",
            "PLAYWRIGHT_BROWSERS_PATH=/ms-playwright",
            "USER tihu",
        ):
            self.assertIn(token, text)


if __name__ == "__main__":
    unittest.main()
