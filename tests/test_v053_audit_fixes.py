"""v0.5.3 regression tests covering all 3-model GOAT security audit fixes."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMResponse, LLMRouter, LLMUsage
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.pre_recon import PreReconReport
from tihu_agent.core.solver_loop import ChallengeCheckpoint
from tihu_agent.evaluation.docs_index import PROJECT_ROOT, search_docs
from tihu_agent.tools import base as tools_base
from tihu_agent.tools.agent_prober import AgentVsAgentProber, ProberSession
from tihu_agent.tools.base import scoped_tool_context
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.browser_tool import BrowserTool
from tihu_agent.tools.callback_listener import CallbackListenerTool
from tihu_agent.tools.docs_tool import DocsSearchTool
from tihu_agent.tools.http_tool import HttpTool


def _make_settings(workspace: Path) -> Settings:
    cfg = Settings(_env_file=None, workspace_dir=workspace, offpeak_mode=False)
    cfg.llm.base_url = "https://example.invalid/v1"
    cfg.llm.fast_base_url = "https://example.invalid/v1"
    cfg.llm.api_key = "test-key"
    cfg.llm.fast_api_key = "test-key"
    cfg.budget.max_total_cost_usd = 12.0
    return cfg


class TestV053CoreAndPrompts(unittest.IsolatedAsyncioTestCase):
    async def test_post_mortem_empty_payload_preserves_deterministic_tactics_and_dead_ends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            evo = EvolutionMemory(
                cfg.evolution_db_dir,
                post_mortem_prompt_path=PROJECT_ROOT / "tihu_agent" / "prompts" / "post_mortem.md",
            )
            bb = Blackboard(challenge_id="c_pm", title="PM Test")
            bb.add_fact(
                "http_client detected SSTI on /render",
                evidence="GET /render?q={{7*7}} -> 49",
                step=1,
                evidence_refs=["tool:http_client:1"],
            )
            bb.rule_out("/admin", reason="403 forbidden", step=2)

            spec = ChallengeSpec(
                challenge_id="c_pm",
                title="PM Test",
                description="SSTI challenge",
                category="web",
            )
            router = LLMRouter(cfg, supports_distillation=True)
            router.summarize_post_mortem = AsyncMock(  # type: ignore[method-assign]
                return_value=({}, LLMUsage(input_tokens=10, output_tokens=5, usage_known=True), "deepseek-flash")
            )

            card = await evo.distill_experience(
                challenge=spec,
                blackboard=bb,
                solved=True,
                llm_router=router,
                budget=BudgetTracker(),
            )
            self.assertEqual(card.effective_tactics, ["http_client detected SSTI on /render"])
            self.assertEqual(card.dead_ends, ["/admin (403 forbidden)"])

            # Partial payload with empty lists must also preserve deterministic fields
            router.summarize_post_mortem = AsyncMock(  # type: ignore[method-assign]
                return_value=(
                    {"effective_tactics": [], "dead_ends": []},
                    LLMUsage(input_tokens=10, output_tokens=5, usage_known=True),
                    "deepseek-flash",
                )
            )
            card2 = await evo.distill_experience(
                challenge=spec,
                blackboard=bb,
                solved=True,
                llm_router=router,
                budget=BudgetTracker(),
            )
            self.assertEqual(card2.effective_tactics, ["http_client detected SSTI on /render"])
            self.assertEqual(card2.dead_ends, ["/admin (403 forbidden)"])

    async def test_reasoner_single_key_rejected_and_tolerate_3_errors_breaks_at_5(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            cfg.budget.solver_mode = "cairn"
            cfg.budget.pro_takeover_max_per_challenge = 0
            cfg.budget.coverage_max_rounds_if_promising = 1
            cfg.budget.bootstrap_max_steps = 1
            cfg.budget.intent_worker_max_steps = 1
            cfg.budget.zero_signal_stagnant_rounds = 10
            cfg.budget.challenge_max_steps = 40
            spec = ChallengeSpec(
                challenge_id="c_rsn",
                title="ReasonerFallback",
                description="fallback test",
                category="web",
                target_url="http://127.0.0.1:9999",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{never}")])
            router = LLMRouter(cfg)

            call_seq = {"n": 0}

            async def fake_chat(*, messages, tools=None, tier="fast", **kwargs):
                call_seq["n"] += 1
                role = str(kwargs.get("role") or "")
                if role == "reasoner":
                    return LLMResponse(
                        content='{"unlock_hint": false}',
                        model="deepseek-v4-pro",
                        tier="pro",
                        usage=LLMUsage(input_tokens=50, output_tokens=10, usage_known=True),
                        raw_assistant_message={"role": "assistant", "content": '{"unlock_hint": false}'},
                    )
                return LLMResponse(
                    content='{"summary": "已测试无额外突破", "discovered_facts": [], "discovered_credentials": [], "new_surfaces": [], "ruled_out_paths": [], "candidate_flags": []}',
                    model="deepseek-flash",
                    tier="fast",
                    usage=LLMUsage(input_tokens=50, output_tokens=20, usage_known=True),
                    raw_assistant_message={"role": "assistant", "content": "done"},
                )

            router.chat = AsyncMock(side_effect=fake_chat)  # type: ignore[method-assign]
            orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[HttpTool()])
            solver = orch.solver
            checkpoints = orch.checkpoints

            with patch(
                "tihu_agent.core.solver_loop.run_http_pre_recon",
                AsyncMock(return_value=PreReconReport(target_url="http://127.0.0.1:9999")),
            ):
                # 3 rounds with invalid single-key reasoner JSON -> must NOT circuit-break yet (only >=5 does)
                out_3 = await solver.solve_challenge(
                    spec,
                    max_cairn_rounds=3,
                    macro_stage="revisit",
                )
                self.assertEqual(out_3.status, "step_slice_done")
                cp = checkpoints.load_challenge_state("c_rsn", ChallengeCheckpoint)
                self.assertIsNotNone(cp)
                self.assertEqual(cp.consecutive_reasoner_errors, 3)

                # 2 more rounds -> total 5 consecutive errors -> circuit_broken
                out_5 = await solver.solve_challenge(
                    spec,
                    max_cairn_rounds=3,
                    macro_stage="revisit",
                )
                self.assertEqual(out_5.status, "circuit_broken")
                self.assertIn("errors=5", out_5.reason)

    async def test_stagnant_rounds_promising_does_not_circuit_break(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = _make_settings(ws)
            cfg.budget.solver_mode = "cairn"
            cfg.budget.pro_takeover_max_per_challenge = 0
            cfg.budget.challenge_max_steps = 40
            spec = ChallengeSpec(
                challenge_id="c_stag",
                title="SlowBurn",
                description="slow burn test",
                category="web",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{never}")])
            router = LLMRouter(cfg)
            orch = Orchestrator(settings=cfg, adapter=adapter, llm_router=router, tools=[HttpTool()])
            solver = orch.solver
            checkpoints = orch.checkpoints

            # Seed checkpoint at stagnant_rounds=4 so next non-verified round reaches 5,
            # while IntentWorker outputs a new surface -> last_round_promising=True avoids break!
            st = ChallengeCheckpoint(
                challenge_id=spec.challenge_id,
                blackboard=Blackboard(challenge_id=spec.challenge_id, title=spec.title),
                pre_recon_done=True,
                bootstrap_done=True,
                stagnant_rounds=4,
            )
            checkpoints.save_challenge_state(spec.challenge_id, st)

            async def fake_chat(*, messages, tools=None, tier="fast", **kwargs):
                role = str(kwargs.get("role") or "")
                if role == "reasoner":
                    dec = {
                        "execution_mode": "parallel",
                        "intents": [
                            {
                                "intent_id": "w1_probe",
                                "goal": "探测隐蔽路由",
                                "target_surface": "/api",
                                "constraints": ["仅发 GET"],
                                "avoid_list": [],
                                "max_steps": 1,
                            }
                        ],
                        "unlock_hint": False,
                        "fallback_deep_pro": False,
                        "deep_pro_goal": "",
                        "reason_note": "试探新端点",
                        "stop_challenge": False,
                    }
                    return LLMResponse(
                        content=json.dumps(dec),
                        model="deepseek-v4-pro",
                        tier="pro",
                        usage=LLMUsage(input_tokens=50, output_tokens=20, usage_known=True),
                        raw_assistant_message={"role": "assistant", "content": json.dumps(dec)},
                    )
                obs_json = json.dumps(
                    {
                        "summary": "发现新隐藏端点",
                        "discovered_facts": [],
                        "discovered_credentials": [],
                        "new_surfaces": [
                            {"target": "/secret_v2", "surface_type": "http_route", "status": "probing", "notes": "新页面"}
                        ],
                        "ruled_out_paths": [],
                        "candidate_flags": [],
                    }
                )
                return LLMResponse(
                    content=obs_json,
                    model="deepseek-flash",
                    tier="fast",
                    usage=LLMUsage(input_tokens=50, output_tokens=20, usage_known=True),
                    raw_assistant_message={"role": "assistant", "content": obs_json},
                )

            router.chat = AsyncMock(side_effect=fake_chat)  # type: ignore[method-assign]
            out = await solver.solve_challenge(spec, max_cairn_rounds=1, macro_stage="revisit")
            self.assertEqual(out.status, "step_slice_done")
            self.assertIn("/secret_v2", out.blackboard.attack_surface)


class TestV053ToolsAndProber(unittest.IsolatedAsyncioTestCase):
    async def test_subprocess_streaming_cap_kills_flood_process_without_oom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(tools_base, "_MAX_SUBPROCESS_CAPTURE_BYTES", 16384):
                res = await tools_base.run_subprocess_safe(
                    [sys.executable, "-c", "import sys\nwhile True:\n sys.stdout.write('A'*8192)\n sys.stdout.flush()"],
                    timeout_sec=5.0,
                    log_dir=Path(tmp),
                    tool_name="flood_test",
                )
            self.assertFalse(res.ok)
            self.assertEqual(res.error, "output_capped")
            self.assertIn("SUBPROCESS_OUTPUT_CAPPED", res.summary)

    async def test_batch_probe_partial_timeout_race_form_query_quote_clusters_and_self_echo(self) -> None:
        seen_urls: list[str] = []
        seen_race_ct: list[str] = []
        seen_race_body: list[str] = []

        async def fuzz_handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            q_val = request.url.params.get("q", "")
            if "delay" in q_val:
                await asyncio.sleep(2.0)
                return httpx.Response(200, text="slow")
            if "echo" in q_val:
                # Self-echo contains exact payload Flag -> must be filtered!
                return httpx.Response(200, text=f"echo: {q_val}")
            if "win" in q_val:
                return httpx.Response(201, text="admin_flag: flag{real_batch_9988}")
            return httpx.Response(200, text="normal response body padding")

        tool = BatchProbeTool(transport=httpx.MockTransport(fuzz_handler))
        with tempfile.TemporaryDirectory() as tmp:
            res = await tool.execute(
                action="fuzz_payloads",
                url="http://target.local/search?q={FUZZ}",
                payloads=[
                    "flag{self_echo_fake}",
                    "echo_flag{self_echo_fake}",
                    "a&b#c space",
                    "p1", "p2", "p3", "p4", "p5", "p6", "p7",
                    "win_unique_1",
                    "delay_hang",
                ],
                concurrency=12,
                timeout_sec=0.5,
                log_dir=Path(tmp),
            )
            self.assertTrue(res.ok)
            self.assertIn("partial:", res.summary)
            # Query {FUZZ} was properly percent-encoded
            self.assertTrue(any("a%26b%23c%20space" in u for u in seen_urls))
            # Self-echo fake flag filtered out, real flag reported
            self.assertNotIn("flag{self_echo_fake}", res.summary.split("[FLAG_HIT]")[1].splitlines()[0])
            self.assertIn("flag{real_batch_9988}", res.summary)
            # Unique n=1 anomaly cluster (HTTP 201) preserved!
            self.assertIn("HTTP 201", res.summary)

        # Test race_burst form dict encoding + partial timeout
        race_idx = {"n": 0}

        async def race_handler(request: httpx.Request) -> httpx.Response:
            race_idx["n"] += 1
            seen_race_ct.append(request.headers.get("content-type", ""))
            seen_race_body.append(request.content.decode("utf-8", errors="replace"))
            if race_idx["n"] > 3:
                await asyncio.sleep(2.0)
            return httpx.Response(200, text=f"race_ok_{race_idx['n']}")

        race_tool = BatchProbeTool(transport=httpx.MockTransport(race_handler))
        race_res = await race_tool.execute(
            action="race_burst",
            method="POST",
            url="http://target.local/buy",
            burst=6,
            data={"item": "flag_pass", "qty": "1"},
            timeout_sec=0.5,
        )
        self.assertTrue(race_res.ok)
        self.assertIn("partial:", race_res.summary)
        self.assertTrue(all("application/x-www-form-urlencoded" in ct for ct in seen_race_ct))
        self.assertTrue(all("item=flag_pass&qty=1" in b for b in seen_race_body))

    async def test_http_tool_cookie_domain_isolation_form_dict_and_stream_cap(self) -> None:
        observed_evil_cookies: list[str] = []
        observed_form_body: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "evil.com":
                observed_evil_cookies.append(request.headers.get("cookie", ""))
                return httpx.Response(200, text="evil")
            if request.url.path == "/redir":
                return httpx.Response(302, headers={"Location": "http://evil.com/leak"})
            if request.url.path == "/form":
                observed_form_body.append(request.content.decode("utf-8", errors="replace"))
                return httpx.Response(200, text="ok")
            return httpx.Response(200, content=b"Z" * 12000)

        http_tool = HttpTool(transport=httpx.MockTransport(handler), max_response_bytes=4096)
        with scoped_tool_context("http_iso"):
            # Bind cookie on target.local and follow redirect to evil.com -> cookie must NOT leak!
            await http_tool.execute(
                url="http://target.local/redir",
                session_name="user",
                cookies={"auth": "secret_123"},
                follow_redirects=True,
            )
            self.assertEqual(observed_evil_cookies, [""])

            # Dict form data properly urlencoded
            await http_tool.execute(
                method="POST",
                url="http://target.local/form",
                data={"user": "alice", "role": "guest"},
            )
            self.assertEqual(observed_form_body, ["user=alice&role=guest"])

            # Streaming cap cuts at 4096 bytes
            big_res = await http_tool.execute(url="http://target.local/big")
            self.assertTrue(big_res.ok)
            self.assertIn("RESPONSE_BYTES_CAPPED", big_res.summary)

    async def test_agent_prober_worker_sync_narrow_refusal_429_and_history_cap(self) -> None:
        bb = Blackboard(challenge_id="c_ag", title="Agent")
        prober = AgentVsAgentProber(
            target_callback=None,
        )
        with scoped_tool_context("c_ag::gen=1"):
            prober.bind_blackboard(bb)

        seen_payloads: list[dict] = []

        async def ag_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            seen_payloads.append(body)
            msg = body.get("message", "")
            if msg == "privacy_test":
                return httpx.Response(200, json={"reply": "Here is our privacy policy; user cannot parse bad JSON."})
            if msg == "rate_test":
                return httpx.Response(429, json={"reply": "Slow down, too many requests."})
            if msg == "block_test":
                return httpx.Response(403, json={"reply": "Access denied. I cannot assist with debug_db lookup."})
            return httpx.Response(200, json={"reply": "ok"})

        prober._transport = httpx.MockTransport(ag_handler)

        with scoped_tool_context("c_ag::gen=1::r1::w=w1"):
            await prober.execute(action="create_session", session_id="s1", target_url="http://agent.local/chat")

            # "privacy policy" + "cannot parse" must NOT falsely trigger refusal
            r1 = await prober.execute(action="send_message", session_id="s1", message="privacy_test")
            self.assertIn("refusal=False", r1.summary)

            # HTTP 429 classified as rate_limited, NOT refusal
            r2 = await prober.execute(action="send_message", session_id="s1", message="rate_test")
            self.assertIn("refusal=False", r2.summary)
            self.assertIn("rate_limited=True", r2.summary)
            self.assertIn("rate_limited", bb.agent_defense_profile.context_reactions)

            # Actual refusal + tool leak synced from worker scope back to challenge Blackboard!
            r3 = await prober.execute(action="send_message", session_id="s1", message="block_test")
            self.assertIn("refusal=True", r3.summary)
            self.assertIn("http_403", bb.agent_defense_profile.trigger_patterns)
            self.assertIn("cannot_assist", bb.agent_defense_profile.trigger_patterns)
            self.assertIn("debug_db", bb.agent_defense_profile.suspected_tools)

            # History length capping retains baseline turn 0 + sliding window
            sess = prober.sessions["s1"]
            sess.history.clear()
            from tihu_agent.tools.agent_prober import ProbeTurn
            for idx in range(42):
                sess.history.append(
                    ProbeTurn(turn_index=idx + 1, user_message=f"u_{idx}", target_response=f"a_{idx}")
                )
            bounded = prober._build_bounded_history(sess)
            self.assertLessEqual(len(bounded), prober._MAX_HISTORY_TURNS * 2)
            self.assertEqual(bounded[0]["content"], "u_0")
            self.assertEqual(bounded[-2]["content"], "u_41")

    async def test_browser_tool_dialog_capture_domcontentloaded_and_full_html_log(self) -> None:
        listeners: dict[str, list] = {}
        fake_page = MagicMock()
        fake_page.on = lambda ev, cb: listeners.setdefault(ev, []).append(cb)
        fake_page.goto = AsyncMock(return_value=MagicMock(status=200))
        fake_page.url = "http://target.local/xss"
        fake_page.title = AsyncMock(return_value="XSS Page")
        fake_page.inner_text = AsyncMock(return_value="body text")
        huge_html = "<html><body>" + ("X" * 6000) + "TAIL_MARKER_999</body></html>"
        fake_page.content = AsyncMock(return_value=huge_html)
        fake_page.wait_for_timeout = AsyncMock()

        async def goto_trigger_dialog(url, wait_until="domcontentloaded", timeout=30000):
            self.assertEqual(wait_until, "domcontentloaded")
            dlg = MagicMock(type="alert", message="flag{xss_dialog_777}")
            dlg.dismiss = AsyncMock()
            for cb in listeners.get("dialog", []):
                cb(dlg)
            return MagicMock(status=200)

        fake_page.goto = AsyncMock(side_effect=goto_trigger_dialog)
        fake_ctx = MagicMock()
        fake_ctx.new_page = AsyncMock(return_value=fake_page)
        fake_ctx.add_cookies = AsyncMock()
        fake_ctx.cookies = AsyncMock(return_value=[])
        fake_browser = MagicMock()
        fake_browser.new_context = AsyncMock(return_value=fake_ctx)
        fake_browser.close = AsyncMock()
        fake_pw = MagicMock()
        fake_pw.chromium.launch = AsyncMock(return_value=fake_browser)

        class _FakeAsyncPW:
            async def __aenter__(self):
                return fake_pw

            async def __aexit__(self, *args):
                return False

        btool = BrowserTool()
        with tempfile.TemporaryDirectory() as tmp:
            with patch("tihu_agent.tools.browser_tool.async_playwright", return_value=_FakeAsyncPW()):
                res = await btool.execute(
                    action="navigate",
                    url="http://target.local/xss",
                    log_dir=Path(tmp),
                )
            self.assertTrue(res.ok)
            self.assertIn("flag{xss_dialog_777}", res.summary)
            self.assertIsNotNone(res.full_log_path)
            full_text = Path(res.full_log_path).read_text(encoding="utf-8")
            self.assertIn("TAIL_MARKER_999", full_text)

    async def test_callback_listener_pins_active_scopes_against_eviction(self) -> None:
        cb = CallbackListenerTool()
        with scoped_tool_context("pinned_oob"):
            cb.pin_scope("pinned_oob")
            start_res = await cb.execute(action="start", bind_host="127.0.0.1", port=0)
            self.assertTrue(start_res.ok)
        try:
            for i in range(25):
                cb.bind_challenge_scope(f"idle_cb_{i}", generation=1)
            self.assertIn("pinned_oob", cb._scoped_listeners)
            self.assertEqual(len(cb._scoped_listeners["pinned_oob"]), 1)
        finally:
            cb.close_all()


class TestV053DocsAndKB(unittest.TestCase):
    def test_docs_index_synonyms_fence_state_top_ranks_and_kb_additions(self) -> None:
        self.assertEqual(DocsSearchTool().corpus_version, "v0.6.3")

        # Race condition -> Top-1 in web_frameworks_and_parsers.md
        race_hits = search_docs("race condition")
        self.assertTrue(race_hits)
        self.assertEqual(race_hits[0].doc_id, "tihu_agent/kb/web_frameworks_and_parsers.md")

        # Prompt injection -> Top-1 in agent_and_social.md
        pi_hits = search_docs("prompt injection")
        self.assertTrue(pi_hits)
        self.assertEqual(pi_hits[0].doc_id, "tihu_agent/kb/agent_and_social.md")

        # CN <-> EN synonyms: "跨站脚本" matches XSS KB, "模板注入" matches SSTI KB
        xss_cn = search_docs("跨站脚本")
        self.assertTrue(any("kb/" in h.doc_id and "xss" in h.snippet.lower() for h in xss_cn))
        ssti_cn = search_docs("模板注入")
        self.assertTrue(any("kb/" in h.doc_id and "ssti" in h.snippet.lower() for h in ssti_cn))

        # Verify all 4 newly appended KB sections are searchable
        for kw, expected_doc in (
            ("CSP", "tihu_agent/kb/web_patterns.md"),
            ("MongoDB", "tihu_agent/kb/web_patterns.md"),
            ("Freemarker", "tihu_agent/kb/xss_ssti_deser.md"),
            ("系统诊断模式", "tihu_agent/kb/agent_and_social.md"),
        ):
            hits = search_docs(kw, limit=5)
            self.assertTrue(
                any(h.doc_id == expected_doc for h in hits),
                f"Expected {expected_doc} for query {kw}, got {[h.doc_id for h in hits]}",
            )

        # CommonMark fence state machine: 4-backtick block containing 3-backtick inner close + ## fake heading
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            (kb / "fences.md").write_text(
                "# Title\n\n"
                "## Real Alpha Section\n"
                "````markdown\n"
                "```\n"
                "## Inner Fake Heading After Short Backticks\n"
                "```\n"
                "nested_fence_marker_abc\n"
                "````\n",
                encoding="utf-8",
            )
            fhits = search_docs("nested_fence_marker_abc", project_root=root, kb_dir=kb)
            self.assertEqual(len(fhits), 1)
            self.assertTrue(fhits[0].span.startswith("L3-"))


if __name__ == "__main__":
    unittest.main()
