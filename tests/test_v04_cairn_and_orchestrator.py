"""Acceptance & regression tests for Tihu-Agent v0.4 Cairn DAG, multi-slot Orchestrator, KB & Ledger tools."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAPIError
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.resource_state import TaskCoverage
from tihu_agent.core.solver_loop import SolverLoop
from tihu_agent.tools.base import (
    ToolResult,
    active_subprocess_count,
    run_subprocess_safe,
    scoped_tool_context,
    terminate_scope_subprocesses,
)
from tihu_agent.tools.docs_tool import DocsSearchTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.ledger_tool import LedgerQueryTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


class TestV04CairnAndOrchestrator(unittest.IsolatedAsyncioTestCase):
    def _make_settings(self, tmp: Path) -> Settings:
        settings = Settings(workspace_dir=tmp)
        settings.llm.api_key = "test-v04-key"
        settings.ensure_directories()
        return settings

    def test_v04_settings_defaults_and_top_level_concurrency_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"TIHU_MAX_CONCURRENT_CHALLENGES": "3"}):
                s = Settings(workspace_dir=Path(tmp))
                self.assertTrue(s.enable_docs_search)
                self.assertTrue(s.enable_advisor_review)
                self.assertEqual(s.budget.solver_mode, "cairn")
                self.assertEqual(s.budget.max_concurrent_challenges, 3)
                self.assertEqual(s.budget.max_intent_workers, 3)
                self.assertEqual(s.budget.bootstrap_max_steps, 6)
                self.assertEqual(s.budget.intent_worker_max_steps, 10)
                self.assertEqual(s.budget.challenge_max_steps, 80)
                self.assertEqual(s.budget.coverage_round_sec, 360.0)
                self.assertTrue(s.budget.coverage_continue_on_signal)
                self.assertEqual(s.budget.coverage_max_rounds_if_promising, 2)
                self.assertEqual(s.budget.revisit_round_escalate_sec, [900.0, 1800.0])
                self.assertEqual(s.budget.closing_phase_ratio, 0.20)
                self.assertTrue(s.kb_dir.is_dir())

    async def test_cairn_dag_full_flow_with_prefix_hash_invariance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.bootstrap_max_steps = 3

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(
                            challenge_id="cairn-web-01",
                            title="Cairn Multi-Intent SQLi",
                            description="Exploit login and capture flag",
                            category="web",
                            points=300,
                        ),
                        flag="flag{cairn_verified_01}",
                    )
                ]
            )
            mock_tool = MockTool(
                target_responses={
                    "inspect:cairn-web-01": "nginx/1.25 detected, routes: /login /search",
                    "exploit:cairn-web-01": "SQLi dump success -> flag{cairn_verified_01}",
                }
            )

            worker_sys_hashes: list[str] = []
            worker_tool_hashes: list[str] = []
            reasoner_saw_history = False

            def handler(request: httpx.Request) -> httpx.Response:
                nonlocal reasoner_saw_history
                body = json.loads(request.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []
                tool_msgs = [m for m in msgs if m.get("role") == "tool"]

                # Phase 2: Reasoner (pure Flash v1.2.0: always fast_model, no tools)
                if not tools and "Reasoner" in sys_txt:
                    self.assertEqual(body["model"], settings.llm.fast_model)
                    if len(msgs) > 3 or any(m.get("role") in ("assistant", "tool") for m in msgs):
                        reasoner_saw_history = True
                    decision = {
                        "intents": [
                            {
                                "intent_id": "w1_sqli",
                                "goal": "Test /search injection and extract flag",
                                "target_surface": "/search",
                                "constraints": ["Return real output"],
                                "avoid_list": [],
                                "max_steps": 4,
                            },
                            {
                                "intent_id": "w2_auth",
                                "goal": "Check /login boundary and query KB",
                                "target_surface": "/login",
                                "constraints": ["Rule out if hardened"],
                                "avoid_list": [],
                                "max_steps": 3,
                            },
                        ],
                        "unlock_hint": False,
                        "fallback_deep_pro": False,
                        "reason_note": "Concurrent split of /search and /login",
                        "stop_challenge": False,
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": json.dumps(decision)}}],
                            "usage": {"prompt_tokens": 300, "completion_tokens": 60, "prompt_tokens_details": {"cached_tokens": 100}},
                        },
                    )

                # Phase 3: Stateless IntentWorker
                if "## 探索工单" in user_txt:
                    self.assertEqual(body["model"], settings.llm.fast_model)
                    worker_sys_hashes.append(hashlib.sha256(sys_txt.encode("utf-8")).hexdigest())
                    worker_tool_hashes.append(
                        hashlib.sha256(json.dumps(tools, sort_keys=True).encode("utf-8")).hexdigest()
                    )
                    if "w1_sqli" in user_txt:
                        if len(tool_msgs) == 0:
                            tc = {
                                "id": "w1_c1",
                                "type": "function",
                                "function": {
                                    "name": "mock_probe",
                                    "arguments": json.dumps({"action": "exploit", "target": "cairn-web-01"}),
                                },
                            }
                        else:
                            tc = {
                                "id": "w1_c2",
                                "type": "function",
                                "function": {
                                    "name": "submit_observation",
                                    "arguments": json.dumps(
                                        {
                                            "summary": "Extracted flag from /search SQLi",
                                            "discovered_facts": [
                                                {"statement": "/search vulnerable to SQLi", "evidence": "dump returned flag"}
                                            ],
                                            "candidate_flags": ["flag{cairn_verified_01}"],
                                        }
                                    ),
                                },
                            }
                    else:
                        tc = {
                            "id": "w2_c1",
                            "type": "function",
                            "function": {
                                "name": "submit_observation",
                                "arguments": json.dumps(
                                    {
                                        "summary": "/login enforces strict prepared statements",
                                        "ruled_out_paths": [{"item": "/login SQLi", "reason": "prepared stmt"}],
                                    }
                                ),
                            },
                        }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 500, "completion_tokens": 30, "prompt_tokens_details": {"cached_tokens": 400}},
                        },
                    )

                # Phase 1: Bootstrap (Fast)
                self.assertEqual(body["model"], settings.llm.fast_model)
                if len(tool_msgs) == 0:
                    msg = {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "b1",
                                "type": "function",
                                "function": {
                                    "name": "mock_probe",
                                    "arguments": json.dumps({"action": "inspect", "target": "cairn-web-01"}),
                                },
                            }
                        ],
                    }
                else:
                    msg = {"role": "assistant", "content": "Bootstrap complete."}
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": msg}],
                        "usage": {"prompt_tokens": 400, "completion_tokens": 20, "prompt_tokens_details": {"cached_tokens": 200}},
                    },
                )

            store = EvidenceStore(settings.sqlite_db_path)
            logger = TraceLogger(settings.logs_dir, run_id="cairn_run")
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[mock_tool, DocsSearchTool(kb_dir=settings.kb_dir), LedgerQueryTool(evidence_store=store)],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir, evidence_store=store),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
                evidence_store=store,
            )

            spec = (await adapter.list_challenges())[0]
            outcome = await solver.solve_challenge(spec)
            self.assertTrue(outcome.solved)
            self.assertEqual(outcome.status, "solved")
            self.assertFalse(reasoner_saw_history)
            self.assertGreaterEqual(len(worker_sys_hashes), 2)
            self.assertEqual(len(set(worker_sys_hashes)), 1)
            self.assertEqual(len(set(worker_tool_hashes)), 1)
            self.assertEqual(outcome.blackboard.discovered_flags, ["flag{cairn_verified_01}"])
            self.assertTrue(any(r.item == "/login SQLi" for r in outcome.blackboard.ruled_out))

    async def test_gate_blocks_unverified_promotion_hallucinated_flag_and_advisor_contradictions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(challenge_id="gate-01", title="Gate Test", description="Desc", category="web"),
                        flag="flag{only_real}",
                    )
                ]
            )
            submit_attempts: list[str] = []
            orig_submit = adapter.submit_answer

            async def spy_submit(cid: str, ans: str):
                submit_attempts.append(ans)
                return await orig_submit(cid, ans)

            adapter.submit_answer = spy_submit  # type: ignore[method-assign]

            # Note: No tool returns "flag{hallucinated_guess}", and "/dead_ep" is ruled out BEFORE fact conflict!
            async def handler(request: httpx.Request) -> httpx.Response:
                await asyncio.sleep(0.02)
                body = json.loads(request.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []

                if not tools and "Reasoner" in sys_txt:
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": json.dumps(
                                            {
                                                "intents": [
                                                    {
                                                        "intent_id": "w_hallucinate",
                                                        "goal": "Try endpoint",
                                                        "target_surface": "/api",
                                                        "max_steps": 2,
                                                    }
                                                ]
                                            }
                                        ),
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 30},
                        },
                    )
                if "## 探索工单" in user_txt:
                    # Emit unverified claim & hallucinated flag with NO tool calls at all
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": json.dumps(
                                            {
                                                "summary": "Guessed results without calling any tool",
                                                "discovered_facts": [
                                                    {"statement": "Hit /dead_ep gives admin", "evidence": ""},
                                                    {"statement": "Bare claim without tool call", "evidence": "none"},
                                                ],
                                                "ruled_out_paths": [{"item": "/dead_ep", "reason": "confirmed dead"}],
                                                "candidate_flags": ["flag{hallucinated_guess}"],
                                            }
                                        ),
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 30},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "Bootstrap ok"}}],
                        "usage": {"prompt_tokens": 80, "completion_tokens": 10},
                    },
                )

            store = EvidenceStore(settings.sqlite_db_path)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir, evidence_store=store),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
                evidence_store=store,
            )
            spec = (await adapter.list_challenges())[0]
            out = await solver.solve_challenge(spec, max_steps_this_slice=3, max_cairn_rounds=1)
            self.assertEqual(submit_attempts, [])  # Hallucinated flag blocked by Verification Gate!
            self.assertEqual(len(out.blackboard.verified_only()), 0)  # Bare facts stayed candidate, never verified!
            self.assertGreaterEqual(len(out.blackboard.candidate_only()), 1)

    async def test_concurrent_workers_contextvar_cookie_isolation(self) -> None:
        observed_cookies: dict[str, str] = {}

        async def mock_site(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/auth":
                val = req.url.params.get("u", "none")
                return httpx.Response(200, text=f"logged:{val}", headers={"Set-Cookie": f"sid={val}; Path=/"})
            who = req.url.params.get("who", "?")
            observed_cookies[who] = req.headers.get("cookie", "")
            return httpx.Response(200, text=f"profile:{who}")

        shared_http = HttpTool(transport=httpx.MockTransport(mock_site))
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))

            async def branch(wid: str, delay: float) -> None:
                with scoped_tool_context(f"chalX::gen=1::r1::w={wid}"):
                    await shared_http.safe_execute(
                        log_dir=settings.logs_dir, url=f"http://site.local/auth?u={wid}", session_name="auth"
                    )
                    await asyncio.sleep(delay)
                    await shared_http.safe_execute(
                        log_dir=settings.logs_dir, url=f"http://site.local/me?who={wid}", session_name="auth"
                    )

            await asyncio.gather(branch("W1", 0.03), branch("W2", 0.01))
        self.assertEqual(observed_cookies["W1"], "sid=W1")
        self.assertEqual(observed_cookies["W2"], "sid=W2")

    async def test_orchestrator_concurrency_409_backoff_and_three_stage_clock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.max_concurrent_challenges = 2
            settings.budget.solver_mode = "react"  # concise single-step per challenge to test Orchestrator pool cleanly
            settings.budget.scouting_step_budget = 1
            settings.budget.session_hours = 1.0  # 3600s
            settings.budget.closing_phase_ratio = 0.20

            records = [
                MockChallengeRecord(
                    spec=ChallengeSpec(challenge_id=f"c{i}", title=f"Chal {i}", description="Test", category="web", points=100 * i),
                    flag=f"flag{{{i}}}",
                )
                for i in (1, 2, 3)
            ]

            class ConcurrencyLimit409Adapter(MockAdapter):
                def __init__(self) -> None:
                    super().__init__(challenges=records)
                    self.active_now: set[str] = set()
                    self.rejected_409_once = False

                async def start_challenge(self, challenge_id: str):
                    if len(self.active_now) >= 1 and not self.rejected_409_once:
                        self.rejected_409_once = True
                        raise TSecBenchAPIError(409, "concurrency_limit", "Only 1 slot allowed", "http://x/start", "{}")
                    self.active_now.add(challenge_id)
                    return await super().start_challenge(challenge_id)

                async def close_challenge(self, challenge_id: str) -> None:
                    self.active_now.discard(challenge_id)
                    await super().close_challenge(challenge_id)

            adapter = ConcurrencyLimit409Adapter()

            async def handler(request: httpx.Request) -> httpx.Response:
                await asyncio.sleep(0.02)
                body = json.loads(request.content.decode("utf-8"))
                intro = body["messages"][1]["content"]
                cid = "c1"
                for i in (1, 2, 3):
                    if f"- ID: `c{i}`" in intro:
                        cid = f"c{i}"
                        break
                flag = f"flag{{{cid[1:]}}}"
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
                                            "function": {"name": "submit_flag", "arguments": json.dumps({"answer": flag})},
                                        }
                                    ],
                                }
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
            # Test 3-stage selection helper directly
            specs = [r.spec for r in records]
            self.assertEqual(orch._determine_macro_stage(specs), "coverage")
            for s in specs:
                orch.state.manifest.task_coverage[s.challenge_id] = TaskCoverage(
                    run_id="r", task_id=s.challenge_id, start_count=1
                )
            self.assertEqual(orch._determine_macro_stage(specs), "revisit")
            orch.state.budget.session_elapsed_sec = 3000.0  # > 80% elapsed -> closing
            self.assertEqual(orch._determine_macro_stage(specs), "closing")
            orch.state.budget.session_elapsed_sec = 0.0

            # Run orchestrator: Wave 1 starts concurrency=2, hits 409 slot limit -> degrades to 1, then recovers after 3 clean completions
            final_state = await orch.run(max_cycles=4)
            self.assertEqual(set(final_state.solved_ids), {"c1", "c2", "c3"})
            events = [ev["event_type"] for ev in orch.logger.read_events()]
            self.assertIn("concurrency_backoff", events)
            self.assertIn("concurrency_recovered", events)

    async def test_docs_tool_ledger_tool_evolution_and_subprocess_scope_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            docs_tool = DocsSearchTool(kb_dir=settings.kb_dir, enabled=settings.enable_docs_search)
            res_docs = await docs_tool.safe_execute(log_dir=settings.logs_dir, query="ffuf sqlmap", limit=3)
            self.assertTrue(res_docs.ok)
            self.assertIn("ffuf", res_docs.summary.lower())

            bb = Blackboard(challenge_id="l1", category="web")
            bb.add_fact("Verified JWT alg=none", evidence="http 200", evidence_refs=["tool:http:s1"], step=1, state="verified")
            bb.rule_out("/debug SQLi", reason="404", step=2)
            ledger = LedgerQueryTool()
            with scoped_tool_context("l1::gen=1::r1::w=w1"):
                ledger.bind_blackboard(bb)
                res_l = await ledger.safe_execute(log_dir=settings.logs_dir, section="all")
                self.assertTrue(res_l.ok)
                self.assertIn("Verified JWT alg=none", res_l.summary)
                self.assertIn("/debug SQLi", res_l.summary)

            # Subprocess timeout + scope cleanup using pure Python sleep (Windows-sandbox safe, never ping!)
            with scoped_tool_context("proc-scope::gen=1"):
                res_to = await run_subprocess_safe(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    shell=False,
                    timeout_sec=0.3,
                    log_dir=settings.logs_dir,
                )
                self.assertFalse(res_to.ok)
                self.assertEqual(res_to.error, "timeout")
                self.assertEqual(active_subprocess_count("proc-scope"), 0)
                await terminate_scope_subprocesses("proc-scope")

            # EvolutionMemory cross-restart restore via EvidenceStore
            store = EvidenceStore(settings.sqlite_db_path)
            evo1 = EvolutionMemory(settings.evolution_db_dir, evidence_store=store)
            spec = ChallengeSpec(challenge_id="evo-1", title="JWT Lab", description="JWT kid traversal", category="web")
            bb_evo = Blackboard(challenge_id="evo-1", category="web")
            bb_evo.add_fact("JWT kid path traversal", evidence="verified", evidence_refs=["r1"], state="verified")
            await evo1.distill_experience(challenge=spec, blackboard=bb_evo, solved=True)

            # Remove JSONL and verify fresh EvolutionMemory still restores pattern from EvidenceStore SQLite
            evo1.experiences_path.unlink()
            evo2 = EvolutionMemory(settings.evolution_db_dir, evidence_store=EvidenceStore(settings.sqlite_db_path))
            cards = evo2.load_all()
            self.assertEqual(len(cards), 1)
            self.assertEqual(cards[0].outcome, "solved")
            self.assertTrue(cards[0].verification_method)

    async def test_cairn_pro_deep_step_degradation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(challenge_id="deep-01", title="Deep Pro", description="Hard ELF", category="binary_reverse"),
                        flag="flag{deep_pro_ok}",
                    )
                ]
            )
            deep_pro_used = False

            def handler(request: httpx.Request) -> httpx.Response:
                nonlocal deep_pro_used
                body = json.loads(request.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                runtime_txt = msgs[2]["content"] if len(msgs) > 2 else ""
                tools = body.get("tools") or []

                if not tools and "Reasoner" in sys_txt:
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": json.dumps(
                                            {
                                                "intents": [],
                                                "fallback_deep_pro": True,
                                                "deep_pro_goal": "Run deep binary analysis and submit verified flag",
                                                "reason_note": "Complex binary requires Pro single window",
                                            }
                                        ),
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 30},
                        },
                    )
                if "## 深度 Pro 专项排障" in runtime_txt or "Hot Boost" in runtime_txt or "突破指令" in runtime_txt:
                    self.assertEqual(body["model"], settings.llm.fast_model)
                    deep_pro_used = True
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
                                                "id": "dp_1",
                                                "type": "function",
                                                "function": {
                                                    "name": "submit_flag",
                                                    "arguments": json.dumps({"answer": "flag{deep_pro_ok}"}),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"prompt_tokens": 200, "completion_tokens": 20},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "Bootstrap ok"}}],
                        "usage": {"prompt_tokens": 80, "completion_tokens": 10},
                    },
                )

            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            spec = (await adapter.list_challenges())[0]
            out = await solver.solve_challenge(spec)
            self.assertTrue(out.solved)
            self.assertTrue(deep_pro_used)

    def test_v04_dockerfile_and_kb_assets(self) -> None:
        df = (Path(__file__).resolve().parent.parent / "Dockerfile").read_text(encoding="utf-8")
        for token in ("ffuf", "sqlmap", "wordlists", "USER tihu", "--platform=linux/amd64"):
            self.assertIn(token, df)
        wl = Path(__file__).resolve().parent.parent / "wordlists" / "common_web.txt"
        self.assertTrue(wl.is_file())
        self.assertLess(wl.stat().st_size, 100 * 1024)


if __name__ == "__main__":
    unittest.main()
