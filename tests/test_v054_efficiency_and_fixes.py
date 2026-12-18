"""v0.5.4 regression tests covering bare-IP retarget, forced wrap-up, fast-track, URL completion & zero-signal pruning."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from config.settings import BudgetConfig, Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.blackboard import AuthSessionRecord, Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.llm_router import LLMResponse, LLMRouter, ToolCallRequest, LLMUsage
from tihu_agent.core.orchestrator import Orchestrator, TaskCoverage
from tihu_agent.core.solver_loop import ChallengeCheckpoint, IntentTicket
from tihu_agent.tools.base import scoped_tool_context
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.browser_tool import BrowserTool
from tihu_agent.tools.code_tool import CodeTool
from tihu_agent.tools.http_tool import HttpTool


def _make_settings(workspace: Path) -> Settings:
    cfg = Settings(_env_file=None, workspace_dir=workspace, offpeak_mode=False)
    cfg.llm.base_url = "https://example.invalid/v1"
    cfg.llm.fast_base_url = "https://example.invalid/v1"
    cfg.llm.api_key = "test-key"
    cfg.llm.fast_api_key = "test-key"
    cfg.budget.max_total_cost_usd = 12.0
    return cfg


class TestV054BareIPAndCodeLog(unittest.TestCase):
    def test_retarget_endpoint_rewrites_bare_ip_without_clobbering_neighbor_or_diff_port(self) -> None:
        bb = Blackboard(challenge_id="c_ip", title="Retarget")
        bb.add_fact(
            "Observed 10.0.165.1 admin panel and http://10.0.165.1:80/api",
            evidence="Bare 10.0.165.1 returned 200; neighbor 10.0.165.10 and svc 10.0.165.1:9000 unrelated; cb 10.254.1.54:40000",
            evidence_refs=["tool:http_client:1"],
            state="verified",
        )
        bb.add_fact(
            "Candidate route on 10.0.165.1/upload",
            evidence="10.0.165.1:80/upload",
            state="candidate",
        )
        bb.upsert_target(
            "http://10.0.165.1:80/login",
            surface_type="http_route",
            target="http://10.0.165.1:80/login",
            status="probing",
            notes="Host 10.0.165.1 login",
        )
        bb.rule_out("10.0.165.1/old", reason="404 on 10.0.165.1", step=1)
        bb.upsert_auth_session(
            AuthSessionRecord(
                session_name="user",
                cookies={"sid": "old_cookie"},
                origin_url="http://10.0.165.1:80",
            )
        )

        rewrites = bb.retarget_endpoint(["http://10.0.165.1:80"], "http://10.0.165.0:80")
        self.assertGreater(rewrites, 0)
        blob = bb.model_dump_json()
        self.assertIn("http://10.0.165.0:80/api", blob)
        self.assertIn("Observed 10.0.165.0 admin panel", blob)
        self.assertIn("Candidate route on 10.0.165.0/upload", blob)
        # Neighbor .10, distinct port :9000, and VPN callback 10.254.1.54 must remain untouched!
        self.assertIn("10.0.165.10", blob)
        self.assertIn("10.0.165.1:9000", blob)
        self.assertIn("10.254.1.54:40000", blob)
        # Stale IP without other port/neighbor must be completely gone
        stale = bb.find_stale_container_hosts(["http://10.0.165.1:80"], "http://10.0.165.0:80")
        self.assertEqual(stale, [])
        self.assertEqual(bb.auth_sessions["user"].cookies, {})

    def test_code_inspect_resolves_missing_logs_subdir_safely(self) -> None:
        import asyncio

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            logs = ws / "logs"
            logs.mkdir(parents=True)
            target_log = logs / "pre_recon_demo_123.log"
            target_log.write_text("line1: status=200\nline2: form=/login\n", encoding="utf-8")

            outside = Path(tmp).parent / "outside_secret_v054.log"
            ctool = CodeTool(root_dir=ws, restrict_to_root=True)

            res = asyncio.run(
                ctool.execute(
                    action="read_lines",
                    path=str(ws / "pre_recon_demo_123.log"),
                    start_line=1,
                    end_line=10,
                )
            )
            self.assertTrue(res.ok)
            self.assertIn("form=/login", res.summary)

            res_escape = asyncio.run(
                ctool.execute(
                    action="read_lines",
                    path=str(outside),
                    start_line=1,
                    end_line=10,
                )
            )
            self.assertFalse(res_escape.ok)
            self.assertEqual(res_escape.error, "path_outside_root")


class TestV054WrapUpAndToolResilience(unittest.IsolatedAsyncioTestCase):
    async def test_intent_worker_forced_wrapup_and_deterministic_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)

            async def app_handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(200, text="Admin panel uses param ?debug=true at /debug_panel")

            http_tool = HttpTool(transport=httpx.MockTransport(app_handler))
            spec = ChallengeSpec(
                challenge_id="c_wrap",
                title="WrapTest",
                description="wrap test",
                category="web",
                target_url="http://127.0.0.1:9001",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{w}")])
            router = LLMRouter(cfg)
            orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[http_tool])
            worker = orch.solver.intent_worker

            # Case A: step 1 runs http_client (exhausts max_steps=1), Wrap-Up gets ONLY submit_observation & submits!
            captured_wrap_tools: list[list[str]] = []
            seen_tool_feedback: list[str] = []

            async def fake_chat_a(*, messages, tools=None, tier="fast", **kwargs):
                t_names = [t["function"]["name"] for t in (tools or [])]
                if len(messages) == 2:
                    return LLMResponse(
                        content="",
                        tool_calls=[ToolCallRequest(id="tc1", name="http_client", arguments={"url": "/status"})],
                        model="deepseek-flash",
                        tier="fast",
                        usage=LLMUsage(input_tokens=40, output_tokens=15, usage_known=True),
                        raw_assistant_message={"role": "assistant", "content": "", "tool_calls": [{"id": "tc1", "type": "function", "function": {"name": "http_client", "arguments": "{\"url\": \"/status\"}"}}]},
                    )
                for m in messages:
                    if m.get("role") == "tool":
                        seen_tool_feedback.append(str(m.get("content", "")))
                captured_wrap_tools.append(t_names)
                args = {
                    "summary": "发现 /debug_panel 调试开关",
                    "discovered_facts": [
                        {"statement": "/debug_panel 支持 ?debug=true", "evidence": "HTTP 200 返回参数提示"}
                    ],
                }
                return LLMResponse(
                    content="",
                    tool_calls=[ToolCallRequest(id="tc2", name="submit_observation", arguments=args)],
                    model="deepseek-flash",
                    tier="fast",
                    usage=LLMUsage(input_tokens=40, output_tokens=20, usage_known=True),
                    raw_assistant_message={"role": "assistant", "content": ""},
                )

            router.chat = AsyncMock(side_effect=fake_chat_a)  # type: ignore[method-assign]
            obs_a = await worker.run_intent(
                challenge=spec,
                skill_content="",
                ticket=IntentTicket(intent_id="w_wrap", goal="探查调试口", target_surface="/status", max_steps=1),
                log_dir=ws / "logs",
            )
            self.assertEqual(obs_a.status, "completed")
            self.assertEqual(captured_wrap_tools, [["submit_observation"]])
            self.assertTrue(any("步数将尽：下一步禁止再调探测工具" in s for s in seen_tool_feedback))
            self.assertEqual(len(obs_a.discovered_facts), 1)
            self.assertIn("/debug_panel", obs_a.discovered_facts[0]["statement"])

            # Case B: Wrap-Up fails -> deterministic wrapup_fallback still records candidate surface & summary
            async def fake_chat_b(*, messages, tools=None, tier="fast", **kwargs):
                if len(messages) == 2:
                    return LLMResponse(
                        content="",
                        tool_calls=[ToolCallRequest(id="tc1", name="http_client", arguments={"url": "/status"})],
                        model="deepseek-flash",
                        tier="fast",
                        usage=LLMUsage(input_tokens=40, output_tokens=15, usage_known=True),
                        raw_assistant_message={"role": "assistant", "content": "", "tool_calls": [{"id": "tc1", "type": "function", "function": {"name": "http_client", "arguments": "{\"url\": \"/status\"}"}}]},
                    )
                raise RuntimeError("wrapup_llm_down")

            router.chat = AsyncMock(side_effect=fake_chat_b)  # type: ignore[method-assign]
            obs_b = await worker.run_intent(
                challenge=spec,
                skill_content="",
                ticket=IntentTicket(intent_id="w_fb", goal="探查调试口", target_surface="/status", max_steps=1),
                log_dir=ws / "logs",
            )
            self.assertIn("[wrapup_fallback]", obs_b.conclusion)
            self.assertTrue(obs_b.new_surfaces)
            self.assertIn("wrapup_fallback", obs_b.new_surfaces[0]["notes"])
            self.assertEqual(obs_b.discovered_facts, [])

    async def test_pro_takeover_forced_wrapup_writes_blackboard_on_exhaust(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            http_tool = HttpTool(
                transport=httpx.MockTransport(lambda req: httpx.Response(200, text="SSTI clue: {{7*7}}=49"))
            )
            spec = ChallengeSpec(
                challenge_id="c_tkw",
                title="TakeoverWrap",
                description="tk wrap",
                category="web",
                target_url="http://127.0.0.1:9002",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{x}")])
            router = LLMRouter(cfg)
            orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[http_tool])
            solver = orch.solver

            wrap_tools_seen: list[list[str]] = []

            async def fake_chat(*, messages, tools=None, tier="pro", **kwargs):
                t_names = [t["function"]["name"] for t in (tools or [])]
                if len(messages) == 2:
                    return LLMResponse(
                        content="",
                        tool_calls=[ToolCallRequest(id="tc1", name="http_client", arguments={"url": "http://127.0.0.1:9002/render"})],
                        model="deepseek-v4-pro",
                        tier="pro",
                        usage=LLMUsage(input_tokens=50, output_tokens=20, usage_known=True),
                        raw_assistant_message={"role": "assistant", "content": "", "tool_calls": [{"id": "tc1", "type": "function", "function": {"name": "http_client", "arguments": "{\"url\": \"http://127.0.0.1:9002/render\"}"}}]},
                    )
                wrap_tools_seen.append(t_names)
                return LLMResponse(
                    content="",
                    tool_calls=[
                        ToolCallRequest(
                            id="tc2",
                            name="update_blackboard",
                            arguments={
                                "entry_type": "fact",
                                "content": "/render 确认 SSTI 回显 49",
                                "detail": "http_client GET /render -> 49",
                            },
                        )
                    ],
                    model="deepseek-v4-pro",
                    tier="pro",
                    usage=LLMUsage(input_tokens=50, output_tokens=20, usage_known=True),
                    raw_assistant_message={"role": "assistant", "content": ""},
                )

            router.chat = AsyncMock(side_effect=fake_chat)  # type: ignore[method-assign]
            st = ChallengeCheckpoint(
                challenge_id=spec.challenge_id,
                blackboard=Blackboard(challenge_id=spec.challenge_id, title=spec.title),
                global_step=1,
            )
            solver._ctx.challenge_id = spec.challenge_id
            solver._ctx.blackboard = st.blackboard

            solved, _, _ = await solver._run_react_window(
                challenge=spec,
                state=st,
                tier="pro",
                role="pro_takeover",
                messages=[{"role": "system", "content": "sys"}, {"role": "user", "content": "go"}],
                max_steps=1,
                round_deadline=None,
                phase="attack",
                global_step_limit=50,
                scope_key="r1:c_tkw:g1:pro_takeover",
                ctx=solver._ctx,
                steps_executed_ref=[0],
                force_wrapup_on_exhaust=True,
            )
            self.assertFalse(solved)
            self.assertEqual(wrap_tools_seen, [["update_blackboard"]])
            self.assertTrue(any("SSTI" in f.statement for f in st.blackboard.verified_facts))

    async def test_relative_url_completion_and_validation_error_immunity(self) -> None:
        seen_urls: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            return httpx.Response(200, text="ok")

        t = httpx.MockTransport(handler)
        http_tool = HttpTool(transport=t)
        batch_tool = BatchProbeTool(transport=t)
        browser_tool = BrowserTool()

        with scoped_tool_context("rel_scope"):
            http_tool.set_default_base_url("http://10.0.20.5:8080")
            batch_tool.set_default_base_url("http://10.0.20.5:8080")
            browser_tool.set_default_base_url("http://10.0.20.5:8080")

            r_http = await http_tool.execute(url="/login")
            self.assertTrue(r_http.ok)
            r_batch = await batch_tool.execute(action="fuzz_payloads", url="api/user?id={FUZZ}", payloads=["1"])
            self.assertTrue(r_batch.ok)

            nav_urls: list[str] = []
            fake_page = MagicMock()
            fake_page.on = MagicMock()
            fake_page.url = "http://10.0.20.5:8080/login"
            fake_page.title = AsyncMock(return_value="Login")
            fake_page.inner_text = AsyncMock(return_value="login")
            fake_page.content = AsyncMock(return_value="<html></html>")
            fake_page.wait_for_timeout = AsyncMock()

            async def fake_goto(u, **kw):
                nav_urls.append(u)
                return MagicMock(status=200)

            fake_page.goto = AsyncMock(side_effect=fake_goto)
            fake_ctx = MagicMock()
            fake_ctx.new_page = AsyncMock(return_value=fake_page)
            fake_ctx.cookies = AsyncMock(return_value=[])
            fake_browser = MagicMock()
            fake_browser.new_context = AsyncMock(return_value=fake_ctx)
            fake_browser.close = AsyncMock()
            fake_pw = MagicMock()
            fake_pw.chromium.launch = AsyncMock(return_value=fake_browser)

            class _FakePW:
                async def __aenter__(self):
                    return fake_pw

                async def __aexit__(self, *a):
                    return False

            with patch("tihu_agent.tools.browser_tool.async_playwright", lambda: _FakePW()):
                r_br = await browser_tool.execute(action="navigate", url="/login")
                self.assertTrue(r_br.ok)

        self.assertEqual(seen_urls, ["http://10.0.20.5:8080/login", "http://10.0.20.5:8080/api/user?id=1"])
        self.assertEqual(nav_urls, ["http://10.0.20.5:8080/login"])

        # Validation error (invalid_url without base_url) must NOT trip repeat_error_threshold!
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            cfg.budget.repeat_error_threshold = 2
            spec_no_url = ChallengeSpec(challenge_id="c_val", title="ValImmunity", description="v", category="web")
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec_no_url, flag="flag{v}")])
            router = LLMRouter(cfg)
            bad_http = HttpTool(transport=t)
            orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[bad_http])
            worker = orch.solver.intent_worker

            step_n = {"n": 0}

            async def val_chat(*, messages, tools=None, tier="fast", **kwargs):
                step_n["n"] += 1
                if step_n["n"] <= 3:
                    return LLMResponse(
                        content="",
                        tool_calls=[ToolCallRequest(id=f"tc{step_n['n']}", name="http_client", arguments={"url": "/bad_rel"})],
                        model="deepseek-flash",
                        tier="fast",
                        usage=LLMUsage(input_tokens=20, output_tokens=10, usage_known=True),
                        raw_assistant_message={"role": "assistant", "content": "", "tool_calls": [{"id": f"tc{step_n['n']}", "type": "function", "function": {"name": "http_client", "arguments": "{\"url\": \"/bad_rel\"}"}}]},
                    )
                return LLMResponse(
                    content='{"summary": "修正后完成", "discovered_facts": [], "new_surfaces": [], "ruled_out_paths": [], "candidate_flags": []}',
                    model="deepseek-flash",
                    tier="fast",
                    usage=LLMUsage(input_tokens=20, output_tokens=15, usage_known=True),
                    raw_assistant_message={"role": "assistant", "content": "{}"},
                )

            router.chat = AsyncMock(side_effect=val_chat)  # type: ignore[method-assign]
            obs = await worker.run_intent(
                challenge=spec_no_url,
                skill_content="",
                ticket=IntentTicket(intent_id="w_val", goal="test validation immunity", max_steps=5),
            )
            self.assertFalse(obs.repeated_error_pruned)
            self.assertEqual(obs.ruled_out_paths, [])


class TestV054FastTrackAndZeroSignal(unittest.IsolatedAsyncioTestCase):
    def test_v054_defaults_and_version_alignment(self) -> None:
        self.assertEqual(BudgetConfig().bootstrap_max_steps, 6)
        self.assertTrue(BudgetConfig().enable_fast_track_single_entry)
        self.assertEqual(BudgetConfig().zero_signal_revisit_sec, 360.0)
        self.assertEqual(BudgetConfig().zero_signal_stagnant_rounds, 3)
        self.assertEqual(Settings(_env_file=None).corpus_version, "v0.7.0")

    async def test_fast_track_single_entry_skips_pro_round1_and_restores_round2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            cfg.budget.solver_mode = "cairn"
            cfg.budget.pro_takeover_max_per_challenge = 0
            cfg.budget.challenge_max_steps = 40
            spec = ChallengeSpec(
                challenge_id="c_ft",
                title="SingleXSS",
                description="single form xss",
                category="web",
                target_url="http://127.0.0.1:9005",
            )
            spec_m = ChallengeSpec(
                challenge_id="c_multi",
                title="Multi",
                description="m",
                category="web",
                target_url="http://127.0.0.1:9006",
            )
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(spec=spec, flag="flag{ft}"),
                    MockChallengeRecord(spec=spec_m, flag="flag{m}"),
                ]
            )
            router = LLMRouter(cfg)
            orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[HttpTool()])
            solver = orch.solver

            # Seed single-entry surface (1 form node)
            st = ChallengeCheckpoint(
                challenge_id=spec.challenge_id,
                blackboard=Blackboard(challenge_id=spec.challenge_id, title=spec.title),
                pre_recon_done=True,
                bootstrapped=True,
            )
            st.blackboard.upsert_target("form:POST:/xss", surface_type="http_route", target="/xss", status="probing")
            orch.checkpoints.save_challenge_state(spec.challenge_id, st)

            reasoner_rounds: list[str] = []

            async def ft_chat(*, messages, tools=None, tier="fast", **kwargs):
                role = str(kwargs.get("role") or "")
                if role == "reasoner":
                    reasoner_rounds.append("called_pro")
                    dec = {
                        "execution_mode": "deep_single",
                        "intents": [{"intent_id": "w_r2", "goal": "二轮深入", "target_surface": "/xss", "constraints": [], "avoid_list": [], "max_steps": 1}],
                        "unlock_hint": False,
                        "fallback_deep_pro": False,
                        "deep_pro_goal": "",
                        "reason_note": "二轮接力",
                        "stop_challenge": False,
                    }
                    return LLMResponse(
                        content=json.dumps(dec),
                        model="deepseek-v4-pro",
                        tier="pro",
                        usage=LLMUsage(input_tokens=30, output_tokens=20, usage_known=True),
                        raw_assistant_message={"role": "assistant", "content": json.dumps(dec)},
                    )
                return LLMResponse(
                    content='{"summary": "首轮快通道执行", "discovered_facts": [{"statement": "/xss 存在反射", "evidence": "200"}], "new_surfaces": [], "ruled_out_paths": [], "candidate_flags": []}',
                    model="deepseek-flash",
                    tier="fast",
                    usage=LLMUsage(input_tokens=30, output_tokens=20, usage_known=True),
                    raw_assistant_message={"role": "assistant", "content": "done"},
                )

            router.chat = AsyncMock(side_effect=ft_chat)  # type: ignore[method-assign]
            await solver.solve_challenge(spec, max_cairn_rounds=1, macro_stage="revisit")
            # Round 1 skipped Pro Reasoner via Fast-Track!
            self.assertEqual(reasoner_rounds, [])
            trace_txt = orch.logger.trace_file.read_text(encoding="utf-8")
            self.assertIn("cairn_fast_track_dispatch", trace_txt)

            # Round 2 seamlessly restores normal Pro Reasoner!
            await solver.solve_challenge(spec, max_cairn_rounds=1, macro_stage="revisit")
            self.assertEqual(reasoner_rounds, ["called_pro"])

            # Multi-surface challenge (>= 2 forms) must NOT skip Pro Reasoner in Round 1
            st_m = ChallengeCheckpoint(
                challenge_id=spec_m.challenge_id,
                blackboard=Blackboard(challenge_id=spec_m.challenge_id, title=spec_m.title),
                pre_recon_done=True,
                bootstrapped=True,
            )
            st_m.blackboard.upsert_target("form:POST:/login", surface_type="http_route", target="/login", status="probing")
            st_m.blackboard.upsert_target("form:POST:/admin", surface_type="http_route", target="/admin", status="probing")
            orch.checkpoints.save_challenge_state(spec_m.challenge_id, st_m)
            reasoner_rounds.clear()
            await solver.solve_challenge(spec_m, max_cairn_rounds=1, macro_stage="revisit")
            self.assertEqual(reasoner_rounds, ["called_pro"])

    async def test_zero_signal_revisit_budget_pruning_and_auto_takeover_round_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            cfg.budget.pro_takeover_stagnant_trigger = 2
            cfg.budget.pro_takeover_min_points = 200
            spec_zero = ChallengeSpec(challenge_id="c_zero", title="Zero", description="z", category="web", points=200)
            spec_prom = ChallengeSpec(challenge_id="c_prom", title="Promising", description="p", category="web", points=200)
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(spec=spec_zero, flag="flag{0}"),
                    MockChallengeRecord(spec=spec_prom, flag="flag{p}"),
                ]
            )
            router = LLMRouter(cfg)
            orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[HttpTool()])

            # Covered once with ONLY static pre_recon fact -> zero signal!
            cp_zero = ChallengeCheckpoint(
                challenge_id="c_zero",
                blackboard=Blackboard(challenge_id="c_zero", title="Zero"),
                pre_recon_done=True,
                bootstrapped=True,
                stagnant_rounds=2,
            )
            cp_zero.blackboard.add_fact("预扫首页", evidence="200", evidence_refs=["log:pre_recon_c_zero.log"], state="verified")
            orch.checkpoints.save_challenge_state("c_zero", cp_zero)
            orch.state.manifest.task_coverage["c_zero"] = TaskCoverage(
                run_id=orch.logger.run_id, task_id="c_zero", start_count=1
            )

            # Covered once with real tool-verified breakthrough -> promising!
            cp_prom = ChallengeCheckpoint(
                challenge_id="c_prom",
                blackboard=Blackboard(challenge_id="c_prom", title="Promising"),
                pre_recon_done=True,
                bootstrapped=True,
            )
            cp_prom.blackboard.add_fact("发现 SQLi 回显", evidence="id=1'", evidence_refs=["tool:http_client:w1:s1"], state="verified")
            orch.checkpoints.save_challenge_state("c_prom", cp_prom)
            orch.state.manifest.task_coverage["c_prom"] = TaskCoverage(
                run_id=orch.logger.run_id, task_id="c_prom", start_count=1
            )

            ranked = orch._rank_challenges([spec_zero, spec_prom], "attack", set(), set(), macro_stage="revisit")
            self.assertEqual([c.challenge_id for c in ranked], ["c_prom", "c_zero"])
            self.assertEqual(
                orch._allocated_duration_for_stage(orch.state.manifest.task_coverage["c_zero"], "revisit", challenge=spec_zero),
                360.0,
            )
            self.assertEqual(
                orch._allocated_duration_for_stage(orch.state.manifest.task_coverage["c_prom"], "revisit", challenge=spec_prom),
                900.0,
            )

            # Verify zero-signal challenge breaks at 3 rounds, AND cairn_round < 2 blocks auto_pro_takeover!
            takeover_events: list[str] = []

            async def stag_chat(*, messages, tools=None, tier="fast", **kwargs):
                role = str(kwargs.get("role") or "")
                if role == "pro_takeover":
                    takeover_events.append("takeover")
                if role == "reasoner":
                    dec = {
                        "execution_mode": "parallel",
                        "intents": [{"intent_id": "w1", "goal": "无果", "target_surface": "/", "constraints": [], "avoid_list": [], "max_steps": 1}],
                        "unlock_hint": False,
                        "fallback_deep_pro": False,
                        "deep_pro_goal": "",
                        "reason_note": "retry",
                        "stop_challenge": False,
                    }
                    return LLMResponse(
                        content=json.dumps(dec),
                        model="deepseek-v4-pro",
                        tier="pro",
                        usage=LLMUsage(input_tokens=20, output_tokens=15, usage_known=True),
                        raw_assistant_message={"role": "assistant", "content": json.dumps(dec)},
                    )
                return LLMResponse(
                    content='{"summary": "无发现", "discovered_facts": [], "new_surfaces": [], "ruled_out_paths": [], "candidate_flags": []}',
                    model="deepseek-flash",
                    tier="fast",
                    usage=LLMUsage(input_tokens=20, output_tokens=15, usage_known=True),
                    raw_assistant_message={"role": "assistant", "content": "{}"},
                )

            router.chat = AsyncMock(side_effect=stag_chat)  # type: ignore[method-assign]
            # Round 1 (cairn_round becomes 1): even with stagnant_rounds=2 & verified pre_recon fact,
            # auto_pro_takeover must NOT trigger on cairn_round < 2; and reaching 3 breaks as zero_signal!
            out_zero = await orch.solver.solve_challenge(spec_zero, max_cairn_rounds=2, macro_stage="revisit")
            self.assertEqual(out_zero.status, "circuit_broken")
            self.assertEqual(out_zero.reason, "cairn_zero_signal_stagnant_exhausted")
            self.assertEqual(takeover_events, [])


if __name__ == "__main__":
    unittest.main()
