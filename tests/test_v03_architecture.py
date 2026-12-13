"""Offline invariant acceptance tests for Tihu-Agent v0.3 architecture upgrades."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAPIError
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory, ExperienceCard
from tihu_agent.core.handoff import ChapHandoffManager
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.receipts import RunClock, UsageReceipt
from tihu_agent.core.solver_loop import SolverLoop
from tihu_agent.evaluation.docs_index import search_docs
from tihu_agent.evaluation.review import AdvisorReview
from tihu_agent.tools.agent_prober import AgentVsAgentProber
from tihu_agent.tools.base import scoped_tool_context
from tihu_agent.tools.callback_listener import CallbackListenerTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


class TestV03Architecture(unittest.IsolatedAsyncioTestCase):
    def _make_settings(self, tmp: Path) -> Settings:
        settings = Settings(workspace_dir=tmp)
        settings.llm.api_key = "test-key"
        settings.ensure_directories()
        return settings

    async def test_transient_error_retried_and_manifest_coverage_populated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.max_transient_retries = 3
            c1 = MockChallengeRecord(
                spec=ChallengeSpec(challenge_id="t-flaky", title="Flaky 503", description="Transient", category="web", points=300),
                flag="flag{ok1}",
            )
            c2 = MockChallengeRecord(
                spec=ChallengeSpec(challenge_id="t-steady", title="Steady", description="Easy", category="web", points=100),
                flag="flag{ok2}",
            )

            class FlakyAdapter(MockAdapter):
                def __init__(self) -> None:
                    super().__init__(challenges=[c1, c2])
                    self.flaky_starts = 0

                async def start_challenge(self, challenge_id: str):
                    if challenge_id == "t-flaky" and self.flaky_starts == 0:
                        self.flaky_starts += 1
                        raise TSecBenchAPIError(503, "busy", "Service busy", "http://x/start", "{}")
                    return await super().start_challenge(challenge_id)

            adapter = FlakyAdapter()

            def handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                intro = body["messages"][1]["content"]
                flag = "flag{ok1}" if "t-flaky" in intro else "flag{ok2}"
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
                                            "id": "tc1",
                                            "type": "function",
                                            "function": {
                                                "name": "submit_flag",
                                                "arguments": json.dumps({"answer": flag}),
                                            },
                                        }
                                    ],
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 10, "prompt_tokens_details": {"cached_tokens": 50}},
                    },
                )

            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
            )
            # Cycle 1 hits 503 on t-flaky -> NOT permanently stalled (put on cooldown, t-steady runs cycle 2)
            # Cycle 3 -> t-flaky cooldown expires -> retries & solves!
            state = await orch.run(max_cycles=3)
            self.assertEqual(state.stalled_ids, [])
            self.assertEqual(set(state.solved_ids), {"t-flaky", "t-steady"})
            self.assertEqual(state.manifest.assigned_count, 2)
            self.assertEqual(state.manifest.task_coverage["t-flaky"].result_state, "solved")
            self.assertGreaterEqual(state.manifest.task_coverage["t-flaky"].start_count, 2)

    def test_run_clock_monotonic_non_inflation_and_receipt_dedup_with_unknown_usage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            clk = RunClock(run_id="r1")
            clk.start_process(now_mono=100.0)
            self.assertEqual(clk.elapsed_ms(now_mono=170.0), 70000)
            clk.checkpoint(now_mono=170.0)
            self.assertEqual(clk.elapsed_at_checkpoint_ms, 70000)

            budget = BudgetTracker()
            budget.start_clock(run_id="r1")
            # Overlapping steps adding 60s + 60s must NOT double-count session_elapsed_sec
            budget.record_step("chal-a", made_progress=False, step_elapsed_sec=60.0)
            budget.record_step("chal-b", made_progress=False, step_elapsed_sec=60.0)
            self.assertLess(budget.session_elapsed_sec, 5.0)

            # Duplicate attempt_id ignored; missing usage marked unknown (never silent $0)
            r1 = UsageReceipt(
                scope_key="r1:c1",
                logical_call_id="lc1",
                attempt_id="att-unique-1",
                role="solver",
                model="deepseek-flash",
                input_tokens=1000,
                cached_tokens=500,
                output_tokens=100,
                usage_known=True,
                cache_known=True,
            )
            ok1, cost1 = budget.record_receipt(settings, r1, challenge_id="c1")
            ok_dup, cost_dup = budget.record_receipt(settings, r1, challenge_id="c1")
            self.assertTrue(ok1)
            self.assertFalse(ok_dup)
            self.assertEqual(cost_dup, 0.0)
            self.assertGreater(cost1 or 0.0, 0.0)
            self.assertEqual(budget.total_prompt_tokens, 1000)

            r_missing = UsageReceipt(
                scope_key="r1:c1",
                logical_call_id="lc2",
                attempt_id="att-missing-usage",
                role="solver",
                model="deepseek-flash",
                usage_known=False,
                cache_known=False,
                status="timeout",
            )
            ok_miss, cost_miss = budget.record_receipt(settings, r_missing, challenge_id="c1")
            self.assertTrue(ok_miss)
            self.assertIsNone(cost_miss)
            self.assertEqual(budget.unknown_usage_calls, 1)

    async def test_fast_first_and_pro_cooldown_prevents_pro_monopoly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.solver_mode = "react"
            # Verify defaults: start_with_fast=True, stagnant_escalate_threshold=3, pro_max_consecutive_turns=2
            self.assertTrue(settings.budget.start_with_fast)
            self.assertEqual(settings.budget.stagnant_escalate_threshold, 3)
            self.assertEqual(settings.budget.pro_max_consecutive_turns, 2)
            settings.budget.challenge_max_steps = 12
            settings.budget.chap_step_threshold = 30

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(
                        spec=ChallengeSpec(challenge_id="pacing-01", title="Pacing", description="Test", category="web"),
                        flag="flag{paced}",
                    )
                ]
            )
            models_seen: list[str] = []

            def handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                models_seen.append(body["model"])
                idx = len(models_seen)
                if idx < 11:
                    tc = {
                        "id": f"m_{idx}",
                        "type": "function",
                        "function": {"name": "mock_probe", "arguments": json.dumps({"action": "probe", "target": f"/t{idx}"})},
                    }
                else:
                    tc = {
                        "id": "m_done",
                        "type": "function",
                        "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{paced}"})},
                    }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 10, "prompt_tokens_details": {"cached_tokens": 50}},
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
            out = await solver.solve_challenge(spec, phase="attack", max_steps_this_slice=11)
            self.assertTrue(out.solved)
            # Starts on fast (3 steps -> Pro for <=2 turns -> Fast cooldown for >=4 steps -> Pro -> ...)
            self.assertEqual(models_seen[0], settings.llm.fast_model)
            pro_count = sum(1 for m in models_seen if m == settings.llm.pro_model)
            fast_count = sum(1 for m in models_seen if m == settings.llm.fast_model)
            self.assertGreater(fast_count, pro_count)
            self.assertLessEqual(pro_count, 4)

    async def test_claim_summary_first_evidence_later_upgrades_and_sqlite_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            store = EvidenceStore(settings.sqlite_db_path)

            # 1. Summary-first -> MUST enter as 'candidate', NEVER 'verified'
            bb = Blackboard(challenge_id="claim-1")

            def chap_handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": json.dumps(
                                        {
                                            "summary_text": "Summary observed /admin",
                                            "new_facts": ["Admin route is /admin"],
                                            "dead_ends": [],
                                            "next_priorities": ["Test /admin"],
                                        }
                                    ),
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 120, "completion_tokens": 30, "prompt_tokens_details": {"cached_tokens": 0}},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(chap_handler), supports_distillation=True)
            mgr = ChapHandoffManager()
            budget = BudgetTracker()
            msgs = [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "task"},
                {"role": "assistant", "content": "step1"},
                {"role": "tool", "content": "HTTP 200 /admin"},
            ]
            rep1 = await mgr.create_handoff(
                epoch=1,
                reason="step_threshold",
                blackboard=bb,
                recent_messages=msgs,
                current_step=4,
                llm_router=router,
                budget=budget,
                from_seq=0,
                through_seq=4,
                scope_key="r1:claim-1:g1",
                evidence_store=store,
            )
            self.assertTrue(rep1.committed_to_store)
            self.assertEqual(len(bb.verified_only()), 0)
            self.assertEqual(len(bb.candidate_only()), 1)
            snap_before = bb.to_snapshot_markdown()
            self.assertIn("**Candidate Claims", snap_before)
            # Statement MUST NOT sit under Verified Facts yet
            verified_section = snap_before.split("**Candidate Claims")[0]
            self.assertNotIn("Admin route is /admin", verified_section)

            # Duplicate replay of exact same handoff window MUST NOT double-charge or commit again
            rep_dup = await mgr.create_handoff(
                epoch=1,
                reason="step_threshold",
                blackboard=bb,
                recent_messages=msgs,
                current_step=4,
                llm_router=router,
                budget=budget,
                from_seq=0,
                through_seq=4,
                scope_key="r1:claim-1:g1",
                evidence_store=store,
            )
            self.assertFalse(rep_dup.committed_to_store)
            self.assertEqual(budget.total_prompt_tokens, 120)  # Never charged twice!

            # 2. Evidence-later with identical statement MUST merge refs & upgrade candidate -> verified!
            upgraded = bb.add_fact(
                "Admin route is /admin",
                evidence="Verified HTTP 200 response",
                evidence_refs=["http_client:step5:log1"],
                step=5,
            )
            self.assertTrue(upgraded)
            self.assertEqual(len(bb.candidate_only()), 0)
            self.assertEqual(len(bb.verified_only()), 1)
            self.assertIn("http_client:step5:log1", bb.verified_only()[0].evidence_refs)

            # Reverse order check: evidence first, summary second stays verified with merged evidence
            bb_rev = Blackboard(challenge_id="claim-rev")
            bb_rev.add_fact("Admin route is /admin", evidence="Tool A", evidence_refs=["ref:1"], step=1)
            bb_rev.add_fact("Admin route is /admin", evidence="CHAP summary", step=2, state="candidate")
            self.assertEqual(len(bb_rev.verified_only()), 1)
            self.assertEqual(bb_rev.verified_only()[0].evidence_refs, ["ref:1"])

    async def test_contextvar_concurrent_isolation_across_tools(self) -> None:
        observed: dict[str, str] = {}

        async def target_http(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/login":
                val = req.url.params.get("token", "none")
                return httpx.Response(200, text="ok", headers={"Set-Cookie": f"auth={val}; Path=/"})
            observed[req.url.params.get("who", "?")] = req.headers.get("cookie", "")
            return httpx.Response(200, text="profile")

        shared_http = HttpTool(transport=httpx.MockTransport(target_http))
        shared_prober = AgentVsAgentProber(
            target_callback=lambda m, h, s: asyncio.sleep(0.01, result={"status_code": 200, "text": f"echo:{m}"})  # type: ignore[arg-type]
        )
        shared_cb = CallbackListenerTool()

        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)

            async def worker_task(cid: str, secret: str, delay: float) -> None:
                with scoped_tool_context(f"{cid}::gen=1"):
                    await shared_http.safe_execute(
                        log_dir=log_dir, url=f"http://target.local/login?token={secret}", session_name="s"
                    )
                    await asyncio.sleep(delay)
                    await shared_http.safe_execute(
                        log_dir=log_dir, url=f"http://target.local/profile?who={cid}", session_name="s"
                    )
                    await shared_prober.safe_execute(log_dir=log_dir, action="create_session", session_id="p")
                    await shared_prober.safe_execute(log_dir=log_dir, action="send_message", session_id="p", message=secret)
                    r_st = await shared_cb.safe_execute(log_dir=log_dir, action="start", bind_host="127.0.0.1", port=0)
                    self.assertTrue(r_st.ok)
                    r_insp = await shared_prober.safe_execute(log_dir=log_dir, action="inspect_session", session_id="p")
                    self.assertIn(secret, r_insp.summary)
                    self.assertNotIn("SECRET_B" if cid == "A" else "SECRET_A", r_insp.summary)
                    shared_cb.clear_scope(cid)

            try:
                await asyncio.gather(
                    worker_task("A", "SECRET_A", 0.03),
                    worker_task("B", "SECRET_B", 0.01),
                )
            finally:
                shared_cb.close_all()

        self.assertEqual(observed["A"], "auth=SECRET_A")
        self.assertEqual(observed["B"], "auth=SECRET_B")

    def test_docs_search_advisor_review_and_evolution_version_ranking(self) -> None:
        # 1. search_docs works read-only on repo specs and obeys enabled=False gate
        disabled_hits = search_docs("Prefix Caching", enabled=False)
        self.assertEqual(disabled_hits, [])
        hits = search_docs("Prefix Caching", limit=3, enabled=True)
        self.assertTrue(len(hits) >= 1)
        self.assertTrue(all(".env" not in h.doc_id for h in hits))

        # 2. AdvisorReview flags missing refs & contradictions WITHOUT mutating Blackboard
        bb = Blackboard(challenge_id="adv-1")
        bb.add_fact("Secret endpoint /internal returns flag", evidence="", step=1, state="verified")
        bb.add_fact("Pending guess /maybe", evidence="model summary", step=2, state="candidate")
        bb.rule_out("/internal", reason="false alarm", step=3)
        before_json = bb.model_dump_json()

        advisor = AdvisorReview()
        verdict = advisor.review(bb, current_step=30, stale_step_window=20, enabled=True)
        self.assertEqual(verdict.verdict, "contradiction_found")
        self.assertTrue(verdict.contradictions)
        self.assertTrue(verdict.missing_refs)
        self.assertTrue(verdict.stale_refs)
        self.assertEqual(bb.model_dump_json(), before_json)

        # 3. EvolutionMemory filters expired/wrong-version cards & ranks multi-token overlap ahead of domain+solved
        with tempfile.TemporaryDirectory() as tmp:
            evo = EvolutionMemory(Path(tmp))
            # Weak 1-token overlap in same domain + solved
            evo.append_card(
                ExperienceCard(
                    challenge_id="weak-same-domain",
                    domain="web",
                    target_signatures=["cookie"],
                    effective_tactics=["check cookie flag"],
                    solved=True,
                )
            )
            # Strong 3-token direct match (different domain, unsolved)
            evo.append_card(
                ExperienceCard(
                    challenge_id="direct-strong-match",
                    domain="source_audit",
                    target_signatures=["jinja2", "ssti", "render_template_string"],
                    effective_tactics=["audit render_template_string input"],
                    solved=False,
                )
            )
            # Expired & wrong-version cards must be filtered out
            evo.append_card(
                ExperienceCard(
                    challenge_id="expired-card",
                    domain="web",
                    target_signatures=["jinja2", "ssti", "cookie"],
                    effective_tactics=["expired"],
                    expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
                )
            )
            evo.append_card(
                ExperienceCard(
                    challenge_id="old-version-card",
                    domain="web",
                    target_signatures=["jinja2", "ssti", "cookie"],
                    effective_tactics=["legacy"],
                    applicable_versions=["v0.1"],
                )
            )

            spec = ChallengeSpec(
                challenge_id="q1",
                title="Flask Jinja2 SSTI Cookie Check",
                description="Inspect render_template_string for ssti",
                category="web",
            )
            res = evo.retrieve_top_k(spec, k=3, corpus_version="v0.3")
            self.assertEqual([c.challenge_id for c in res], ["direct-strong-match", "weak-same-domain"])


if __name__ == "__main__":
    unittest.main()
