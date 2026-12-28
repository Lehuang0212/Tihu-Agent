"""V0.5 architecture leap verification tests (sliding pool, 0-token pre_recon, session handoff, batch_probe, pro_takeover)."""

from __future__ import annotations

import asyncio
import asyncio
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter
from tihu_agent.core.blackboard import AuthSessionRecord, Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.pre_recon import run_http_pre_recon
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop
from tihu_agent.tools.base import scoped_tool_context
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.browser_tool import BrowserTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import IntentObservation, IntentTicket, IntentWorker


class TestV05Leap(unittest.IsolatedAsyncioTestCase):
    def _make_settings(self, tmp: Path) -> Settings:
        s = Settings(workspace_dir=tmp)
        s.llm.api_key = "test-v05-key"
        s.ensure_directories()
        return s

    async def test_sliding_concurrency_pool_refills_immediately_without_batch_head_of_line_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.solver_mode = "react"
            settings.budget.max_concurrent_challenges = 2
            settings.budget.scouting_step_budget = 2

            records = [
                MockChallengeRecord(
                    spec=ChallengeSpec(challenge_id="slow-1", title="Slow", description="Slow chal", category="web", difficulty="easy", points=500),
                    flag="flag{slow_1}",
                ),
                MockChallengeRecord(
                    spec=ChallengeSpec(challenge_id="fast-2", title="Fast 2", description="Fast chal", category="web", difficulty="easy", points=400),
                    flag="flag{fast_2}",
                ),
                MockChallengeRecord(
                    spec=ChallengeSpec(challenge_id="fast-3", title="Fast 3", description="Fast chal", category="web", difficulty="easy", points=300),
                    flag="flag{fast_3}",
                ),
                MockChallengeRecord(
                    spec=ChallengeSpec(challenge_id="fast-4", title="Fast 4", description="Fast chal", category="web", difficulty="easy", points=200),
                    flag="flag{fast_4}",
                ),
            ]

            class TrackOverlapAdapter(MockAdapter):
                def __init__(self) -> None:
                    super().__init__(challenges=records)
                    self.active_set: set[str] = set()
                    self.duplicate_active = False
                    self.max_concurrent_seen = 0

                async def start_challenge(self, cid: str):
                    if cid in self.active_set:
                        self.duplicate_active = True
                    self.active_set.add(cid)
                    self.max_concurrent_seen = max(self.max_concurrent_seen, len(self.active_set))
                    return await super().start_challenge(cid)

                async def close_challenge(self, cid: str) -> None:
                    self.active_set.discard(cid)
                    await super().close_challenge(cid)

            adapter = TrackOverlapAdapter()
            finish_times: dict[str, float] = {}

            async def handler(req: httpx.Request) -> httpx.Response:
                body = json.loads(req.content.decode("utf-8"))
                intro = body["messages"][1]["content"]
                cid = "slow-1"
                for candidate in ("slow-1", "fast-2", "fast-3", "fast-4"):
                    if f"- ID: `{candidate}`" in intro:
                        cid = candidate
                        break
                if cid == "slow-1":
                    await asyncio.sleep(0.85)
                else:
                    await asyncio.sleep(0.03)
                finish_times[cid] = time.monotonic()
                flag_val = f"flag{{{cid.replace('-', '_')}}}"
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
                                            "id": f"tc_{cid}",
                                            "type": "function",
                                            "function": {
                                                "name": "submit_flag",
                                                "arguments": json.dumps({"answer": flag_val}),
                                            },
                                        }
                                    ],
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 15, "prompt_tokens_details": {"cached_tokens": 50}},
                    },
                )

            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
            )
            t0 = time.monotonic()
            state = await orch.run(max_cycles=6)
            elapsed = time.monotonic() - t0

            self.assertEqual(set(state.solved_ids), {"slow-1", "fast-2", "fast-3", "fast-4"})
            self.assertFalse(adapter.duplicate_active)
            self.assertEqual(adapter.max_concurrent_seen, 2)
            # Sliding pool: fast-2, fast-3, fast-4 ALL finish BEFORE slow-1 finishes!
            self.assertLess(finish_times["fast-2"], finish_times["slow-1"])
            self.assertLess(finish_times["fast-3"], finish_times["slow-1"])
            self.assertLess(finish_times["fast-4"], finish_times["slow-1"])
            self.assertLess(elapsed, 1.6)
            self.assertEqual(len(adapter.active_set), 0)

    async def test_zero_token_pre_recon_extracts_surface_and_solves_direct_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            self.assertEqual(settings.budget.bootstrap_max_steps, 6)

            async def site_handler(req: httpx.Request) -> httpx.Response:
                p = req.url.path
                if p == "/":
                    html = (
                        "<html><head><title>Bank Portal</title></head><body>"
                        "<!-- internal debug build v2 -->"
                        '<form action="/login" method="POST">'
                        '<input name="username" type="text">'
                        '<input name="password" type="password">'
                        "</form>"
                        '<script src="/static/app.js"></script>'
                        "</body></html>"
                    )
                    return httpx.Response(
                        200,
                        text=html,
                        headers={
                            "Content-Type": "text/html",
                            "Server": "nginx/1.25.4",
                            "Set-Cookie": "auth_jwt=eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiZ3Vlc3QifQ.sig; HttpOnly",
                        },
                    )
                if p == "/static/app.js":
                    return httpx.Response(
                        200,
                        text='// api debug todo\nfetch("/api/internal/check");\nconst u="/admin/export";',
                        headers={"Content-Type": "application/javascript"},
                    )
                if p == "/robots.txt":
                    return httpx.Response(200, text="User-agent: *\nDisallow: /secret")
                if p == "/.env":
                    return httpx.Response(
                        200,
                        text="example: flag{fake_sample_ignore}\nAPP_SECRET=flag{pre_recon_hit_01}\n",
                    )
                return httpx.Response(404, text="not found")

            site_transport = httpx.MockTransport(site_handler)
            report = await run_http_pre_recon("http://target.test", transport=site_transport, timeout_sec=5.0)
            self.assertTrue(report.executed)
            self.assertEqual(report.tech_headers.get("Server"), "nginx/1.25.4")
            self.assertEqual(len(report.forms), 1)
            self.assertEqual(report.forms[0].action, "/login")
            self.assertTrue(any(c.name == "auth_jwt" and c.has_jwt for c in report.cookies))
            self.assertIn("/api/internal/check", report.js_routes)
            self.assertIn("internal debug build v2", report.html_comments)
            self.assertEqual([h.flag for h in report.candidate_flags], ["flag{pre_recon_hit_01}"])

            # Full SolverLoop solve using 0 LLM tokens via pre_recon!
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="pre-01",
                            title="Exposed DotEnv",
                            description="Web",
                            category="web",
                            target_url="http://target.test",
                        ),
                        flag="flag{pre_recon_hit_01}",
                    )
                ]
            )
            llm_calls = 0

            def llm_fail_if_called(req: httpx.Request) -> httpx.Response:
                nonlocal llm_calls
                llm_calls += 1
                raise AssertionError("LLM should not be called when pre_recon solves with 0 tokens!")

            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(llm_fail_if_called)),
                tools=[HttpTool(transport=site_transport), MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            spec = (await adapter.list_challenges())[0]
            outcome = await solver.solve_challenge(spec)
            self.assertTrue(outcome.solved)
            self.assertEqual(llm_calls, 0)
            self.assertIn("/api/internal/check", outcome.blackboard.attack_surface)
            self.assertEqual(outcome.blackboard.discovered_flags, ["flag{pre_recon_hit_01}"])

    async def test_authenticated_session_handoff_across_bootstrap_worker_batch_and_restart(self) -> None:
        observed_panel_cookies: dict[str, str] = {}
        observed_fuzz_cookies: list[str] = []

        async def app_handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/login":
                return httpx.Response(
                    200,
                    text="Logged in",
                    headers={"Set-Cookie": "role=superadmin_tok; Path=/"},
                )
            if req.url.path == "/panel":
                cookie_hdr = req.headers.get("cookie", "")
                observed_panel_cookies["w1"] = cookie_hdr
                if "role=superadmin_tok" in cookie_hdr:
                    return httpx.Response(200, text="Admin panel: flag{session_handoff_ok}")
                return httpx.Response(403, text="Forbidden")
            if req.url.path == "/search":
                observed_fuzz_cookies.append(req.headers.get("cookie", ""))
                return httpx.Response(200, text=f"q={req.url.params.get('q', '')}")
            return httpx.Response(404, text="nf")

        transport = httpx.MockTransport(app_handler)
        http_tool = HttpTool(transport=transport)
        batch_tool = BatchProbeTool(transport=transport, http_tool=http_tool)
        browser_tool = BrowserTool()

        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.bootstrap_max_steps = 2
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="sess-01",
                            title="Session Handoff",
                            description="Login then access admin",
                            category="web",
                            target_url="http://app.test",
                        ),
                        flag="flag{session_handoff_ok}",
                    )
                ]
            )

            def llm_handler(req: httpx.Request) -> httpx.Response:
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []
                tool_msgs = [m for m in msgs if m.get("role") == "tool"]

                if not tools and "Reasoner" in sys_txt:
                    # Assert Blackboard snapshot shows saved session_name 'admin' cleanly (without raw cookie secret)
                    self.assertIn("admin", user_txt)
                    self.assertNotIn("superadmin_tok", user_txt)
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": json.dumps(
                                            {
                                                "execution_mode": "parallel",
                                                "intents": [
                                                    {
                                                        "intent_id": "w_use_sess",
                                                        "goal": "Reuse admin session on /panel and fuzz /search",
                                                        "target_surface": "/panel",
                                                        "max_steps": 4,
                                                    }
                                                ],
                                                "reason_note": "复用 Bootstrap 登录态",
                                            }
                                        ),
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 120, "completion_tokens": 30},
                        },
                    )

                if "Intent Ticket" in user_txt or "探索工单" in user_txt:
                    if len(tool_msgs) == 0:
                        tcs = [
                            {
                                "id": "w_h1",
                                "type": "function",
                                "function": {
                                    "name": "http_client",
                                    "arguments": json.dumps({"url": "http://app.test/panel", "session_name": "admin"}),
                                },
                            },
                            {
                                "id": "w_b1",
                                "type": "function",
                                "function": {
                                    "name": "batch_probe",
                                    "arguments": json.dumps(
                                        {
                                            "action": "fuzz_payloads",
                                            "url": "http://app.test/search",
                                            "param_name": "q",
                                            "payloads": ["test1"],
                                            "session_name": "admin",
                                        }
                                    ),
                                },
                            },
                        ]
                    else:
                        tcs = [
                            {
                                "id": "w_done",
                                "type": "function",
                                "function": {
                                    "name": "submit_observation",
                                    "arguments": json.dumps(
                                        {
                                            "summary": "成功复用会话拿到 Flag",
                                            "candidate_flags": ["flag{session_handoff_ok}"],
                                        }
                                    ),
                                },
                            }
                        ]
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": tcs}}],
                            "usage": {"prompt_tokens": 150, "completion_tokens": 30},
                        },
                    )

                # Bootstrap logs in via session_name='admin' and stops
                if len(tool_msgs) == 0:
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
                                                "id": "b_login",
                                                "type": "function",
                                                "function": {
                                                    "name": "http_client",
                                                    "arguments": json.dumps(
                                                        {"method": "POST", "url": "http://app.test/login", "session_name": "admin"}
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
                        "choices": [{"message": {"role": "assistant", "content": "已登录 admin"}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 10},
                    },
                )

            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(llm_handler)),
                tools=[http_tool, batch_tool, browser_tool, MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            spec = (await adapter.list_challenges())[0]
            outcome = await solver.solve_challenge(spec)
            self.assertTrue(outcome.solved)
            self.assertIn("role=superadmin_tok", observed_panel_cookies.get("w1", ""))
            self.assertTrue(any("role=superadmin_tok" in c for c in observed_fuzz_cookies))
            self.assertIn("admin", outcome.blackboard.auth_sessions)

            # Verify BrowserTool session import/export & Blackboard retarget clears obsolete container cookies
            browser_tool.import_scoped_sessions(
                "sess-01::gen=1",
                {"admin": {"role": "superadmin_tok"}},
                default_url="http://10.0.1.10:80",
            )
            self.assertEqual(browser_tool.export_scoped_sessions("sess-01::gen=1")["admin"]["role"], "superadmin_tok")
            self.assertEqual(browser_tool.export_scoped_sessions("sess-02::gen=1"), {})

            outcome.blackboard.auth_sessions["admin"].origin_url = "http://10.0.1.10:80"
            outcome.blackboard.retarget_endpoint(["http://10.0.1.10:80"], "http://10.0.1.25:80")
            self.assertEqual(outcome.blackboard.auth_sessions["admin"].cookies, {})

    async def test_batch_probe_fuzz_clustering_and_race_burst(self) -> None:
        race_counter = 0

        async def target_handler(req: httpx.Request) -> httpx.Response:
            nonlocal race_counter
            if req.url.path == "/xss":
                q = req.url.params.get("q", "")
                if "svg" in q:
                    return httpx.Response(200, text="Echo: flag{batch_xss_bypass}")
                if "script" in q:
                    return httpx.Response(403, text="WAF blocked keyword")
                return httpx.Response(200, text=f"Normal echo {len(q)}")
            if req.url.path == "/coupon":
                race_counter += 1
                if race_counter <= 2:
                    return httpx.Response(200, text="Redeemed ok! flag{race_toctou_win}")
                return httpx.Response(409, text="Already redeemed")
            return httpx.Response(404)

        probe = BatchProbeTool(transport=httpx.MockTransport(target_handler))
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "logs"
            payloads = [f"<script>{i}</script>" for i in range(6)] + ["plainA", "plainB", "plainC", "<svg onload=1>"]
            res_fuzz = await probe.safe_execute(
                log_dir=logs,
                action="fuzz_payloads",
                url="http://t.local/xss",
                param_name="q",
                payloads=payloads,
            )
            self.assertTrue(res_fuzz.ok)
            self.assertLessEqual(len(res_fuzz.summary), 3000)
            self.assertIn("[FLAG_HIT]", res_fuzz.summary)
            self.assertIn("flag{batch_xss_bypass}", res_fuzz.summary)
            self.assertIsNotNone(res_fuzz.full_log_path)
            self.assertTrue(Path(res_fuzz.full_log_path or "").is_file())

            res_race = await probe.safe_execute(
                log_dir=logs,
                action="race_burst",
                method="POST",
                url="http://t.local/coupon",
                burst=10,
            )
            self.assertTrue(res_race.ok)
            self.assertIn("200:2", res_race.summary)
            self.assertIn("409:8", res_race.summary)
            self.assertIn("flag{race_toctou_win}", res_race.summary)

    async def test_pro_takeover_three_tier_escalation_and_example_flag_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.bootstrap_max_steps = 1
            settings.budget.pro_takeover_stagnant_trigger = 2
            settings.budget.pro_takeover_min_points = 200
            settings.budget.pro_takeover_max_per_challenge = 1
            settings.budget.pro_takeover_max_steps = 8

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="tk-01",
                            title="Hard Logic Chain",
                            description="Needs Pro takeover",
                            category="web",
                            points=400,
                        ),
                        flag="flag{pro_takeover_won}",
                    )
                ]
            )
            mock_tool = MockTool(target_responses={"exploit:tk-01": "win flag{pro_takeover_won}"})
            pro_takeover_calls = 0

            def handler(req: httpx.Request) -> httpx.Response:
                nonlocal pro_takeover_calls
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                runtime_txt = msgs[2]["content"] if len(msgs) > 2 else ""
                tools = body.get("tools") or []
                tool_msgs = [m for m in msgs if m.get("role") == "tool"]

                if not tools and "Reasoner" in sys_txt:
                    # Reasoner returns parallel even on round 3 -> automatic stagnant escalation must still trigger pro_takeover!
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": json.dumps(
                                            {
                                                "execution_mode": "parallel",
                                                "intents": [
                                                    {"intent_id": "w_noop", "goal": "No-op probe", "target_surface": "/api", "max_steps": 1}
                                                ],
                                            }
                                        ),
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                        },
                    )
                if "Pro 王牌接管攻坚" in runtime_txt or "Hot Boost" in runtime_txt or "突破指令" in runtime_txt:
                    self.assertEqual(body["model"], settings.llm.fast_model)
                    pro_takeover_calls += 1
                    if len(tool_msgs) == 0:
                        tc = {
                            "id": "pt_1",
                            "type": "function",
                            "function": {"name": "mock_probe", "arguments": json.dumps({"action": "exploit", "target": "tk-01"})},
                        }
                    else:
                        tc = {
                            "id": "pt_2",
                            "type": "function",
                            "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{pro_takeover_won}"})},
                        }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 200, "completion_tokens": 25},
                        },
                    )
                if "Intent Ticket" in user_txt or "探索工单" in user_txt:
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": json.dumps({"summary": "No new progress this round"}),
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 80, "completion_tokens": 15},
                        },
                    )
                # Bootstrap seeds 1 verified fact so pro_takeover precondition (verified_only > 0) holds
                if len(tool_msgs) == 0:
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
                                                "id": "b_fact",
                                                "type": "function",
                                                "function": {
                                                    "name": "update_blackboard",
                                                    "arguments": json.dumps(
                                                        {"entry_type": "fact", "content": "Mapped /api", "detail": "HTTP 200"}
                                                    ),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 80, "completion_tokens": 15},
                        },
                    )
                return httpx.Response(
                    200,
                    json={"choices": [{"message": {"role": "assistant", "content": "Bootstrap ok"}}], "usage": {"prompt_tokens": 60, "completion_tokens": 10}},
                )

            budget = BudgetTracker()
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[mock_tool],
                budget=budget,
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            spec = (await adapter.list_challenges())[0]
            outcome = await solver.solve_challenge(spec, macro_stage="revisit", max_cairn_rounds=4)
            self.assertTrue(outcome.solved)
            self.assertGreaterEqual(pro_takeover_calls, 1)
            self.assertTrue(any(r.role in ("hot_boost", "pro_takeover") for r in budget.ledger.receipts.values()))

            # Hardened _verify_flag_candidate blocks example-prefixed pseudo flags
            obs_fake = IntentObservation(
                intent_id="w_test",
                evidence_refs=["tool:http:s1"],
                observed_tool_snippets=["// example: flag{fake_comment_flag}\nplaceholder: flag{also_ignored}"],
            )
            self.assertFalse(await solver._verify_flag_candidate(challenge=spec, flag_str="flag{fake_comment_flag}", obs=obs_fake))
            self.assertFalse(await solver._verify_flag_candidate(challenge=spec, flag_str="flag{also_ignored}", obs=obs_fake))

    async def test_docs_index_clean_subprocess_import_and_kb_precision_recall(self) -> None:
        # Clean Python subprocess must import docs_index cleanly without circular ImportError
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            "from tihu_agent.evaluation.docs_index import search_docs; "
            "from tihu_agent.evaluation import AdvisorReview; "
            "assert len(search_docs('soap')) >= 1",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=10.0)
        finally:
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                transport.close()
        self.assertEqual(
            proc.returncode,
            0,
            msg=f"Clean import failed: stdout={stdout_b.decode(errors='replace')} stderr={stderr_b.decode(errors='replace')}",
        )

        from tihu_agent.evaluation.docs_index import search_docs

        soap_hits = search_docs("soap", limit=3)
        self.assertTrue(soap_hits)
        self.assertIn("web_frameworks_and_parsers.md", soap_hits[0].doc_id)
        self.assertIn("## SOAP XXE", soap_hits[0].snippet)

        ognl_hits = search_docs("ognl", limit=3)
        self.assertTrue(ognl_hits)
        self.assertIn("xss_ssti_deser.md", ognl_hits[0].doc_id)
        self.assertIn("## Java OGNL SpEL", ognl_hits[0].snippet)
        self.assertIn("ScriptEngineManager", ognl_hits[0].snippet)

        pickle_hits = search_docs("pickle", limit=3)
        self.assertTrue(pickle_hits)
        self.assertIn("xss_ssti_deser.md", pickle_hits[0].doc_id)
        self.assertIn("## Python Pickle YAML", pickle_hits[0].snippet)

        prober_hits = search_docs("agent_prober", limit=3)
        self.assertTrue(prober_hits)
        self.assertIn("agent_and_social.md", prober_hits[0].doc_id)
        self.assertIn("## agent_prober", prober_hits[0].snippet)

    async def test_batch_probe_form_preserves_string_data_fields(self) -> None:
        captured_bodies: list[str] = []

        async def form_handler(req: httpx.Request) -> httpx.Response:
            captured_bodies.append(req.content.decode("utf-8", errors="replace"))
            return httpx.Response(200, text="ok")

        probe = BatchProbeTool(transport=httpx.MockTransport(form_handler))
        res = await probe.safe_execute(
            action="fuzz_payloads",
            method="POST",
            url="http://t.local/update",
            param_name="token",
            param_in="form",
            data="user=bob&role=user",
            payloads=["alpha", "beta"],
        )
        self.assertTrue(res.ok)
        self.assertEqual(len(captured_bodies), 2)
        for body_s in captured_bodies:
            self.assertIn("user=bob", body_s)
            self.assertIn("role=user", body_s)
        self.assertTrue(any("token=alpha" in b for b in captured_bodies))
        self.assertTrue(any("token=beta" in b for b in captured_bodies))

    async def test_pre_recon_follows_same_origin_root_redirect_and_ci_packaging(self) -> None:
        async def redir_handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/":
                return httpx.Response(302, headers={"Location": "/login.php"}, text="redirecting")
            if req.url.path == "/login.php":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html", "Set-Cookie": "PHPSESSID=abc123; Path=/"},
                    text=(
                        '<html><body><form action="/login.php" method="POST">'
                        '<input name="uname"><input name="pwd" type="password">'
                        "</form><!-- legacy auth -->flag{redir_landing_hit}</body></html>"
                    ),
                )
            return httpx.Response(404, text="nf")

        report = await run_http_pre_recon(
            "http://redir.test",
            transport=httpx.MockTransport(redir_handler),
            timeout_sec=5.0,
        )
        self.assertTrue(report.executed)
        self.assertTrue(any(ep.path == "/login.php" and ep.status_code == 200 for ep in report.endpoints))
        self.assertTrue(any(fm.action == "/login.php" and len(fm.inputs) == 2 for fm in report.forms))
        self.assertTrue(any(c.name == "PHPSESSID" for c in report.cookies))
        self.assertEqual([h.flag for h in report.candidate_flags], ["flag{redir_landing_hit}"])

        repo_root = Path(__file__).resolve().parent.parent
        df = (repo_root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("ARG USE_CN_MIRROR=1", df)
        wf = (repo_root / ".github" / "workflows" / "build-image.yml").read_text(encoding="utf-8")
        self.assertTrue(wf.startswith("name: Build Tihu-Agent Docker Image"))
        self.assertIn("USE_CN_MIRROR=0", wf)
        self.assertIn("pytest -q", wf)


if __name__ == "__main__":
    unittest.main()
