"""Deterministic offline unit tests for Tihu-Agent v1.0.0 (R-1..R-6, RAG Tier 1/2a, Evolution P0/P1)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import (
    EvolutionMemory,
    ExperienceCard,
    validate_generalizable_card,
)
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.resource_state import TaskCoverage
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop, _has_rfc1918_in_solve_scripts
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.evaluation.docs_index import (
    DocSearchHit,
    _fuse_sources_rrf,
    _passes_strict_advisory_gate,
    close_cached_kb_connections,
    search_docs,
)
from tihu_agent.tools.base import BaseTool, ToolResult, scoped_tool_context
from tihu_agent.tools.bash_tool import (
    CROSS_CHALLENGE_IP_ERROR,
    SLEEP_POLL_LOOP_ERROR,
    BashTool,
)
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.docs_tool import DocsSearchTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import SubagentTool, SubagentWorker
from scripts.build_offline_kb import build_offline_kb

PY = sys.executable


def _make_settings(ws: Path, *, solver_mode: str = "continuous") -> Settings:
    settings = Settings(_env_file=None, workspace_dir=ws)
    settings.llm.api_key = "test-key"
    settings.llm.base_url = "https://api.deepseek.com/v1"
    settings.llm.fast_model = "deepseek-chat"
    settings.llm.pro_model = "deepseek-reasoner"
    settings.budget.solver_mode = solver_mode
    settings.budget.continuous_min_steps_before_stop = 0
    settings.budget.continuous_max_steps_per_slice = 20
    settings.ensure_directories()
    return settings


class _NoOpTool(BaseTool):
    name = "noop_probe"
    description = "No-op probe returning constant output with zero blackboard progress."
    parameters_schema = {
        "type": "object",
        "properties": {"tag": {"type": "string"}},
        "required": ["tag"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        return ToolResult(ok=True, summary=f"noop:{kwargs.get('tag', '')}")


class TestV100GuardrailsRagEvo(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 1. R-1: Cross-challenge container IP hard isolation
    # ------------------------------------------------------------------
    async def test_cross_challenge_container_ip_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws)
            adapter = MockAdapter()
            router = LLMRouter(
                settings,
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})
                ),
            )
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[],
                logger=TraceLogger(settings.logs_dir),
            )
            try:
                orch.register_container_ips("B-02", ["http://198.51.100.145:8080/login"])
                orch.register_container_ips("B-03", ["http://198.51.100.203:9090/"])

                self.assertEqual(orch.get_peer_blocked_ips("B-03"), {"198.51.100.145"})
                self.assertEqual(orch.get_peer_blocked_ips("B-02"), {"198.51.100.203"})

                http_calls: list[str] = []

                def _http_handler(req: httpx.Request) -> httpx.Response:
                    http_calls.append(str(req.url))
                    return httpx.Response(200, text="ok")

                http_tool = HttpTool(transport=httpx.MockTransport(_http_handler))
                http_tool.bind_peer_blocked_ips_getter(lambda: orch.get_peer_blocked_ips("B-03"))

                batch_tool = BatchProbeTool(transport=httpx.MockTransport(_http_handler))
                batch_tool.bind_peer_blocked_ips_getter(lambda: orch.get_peer_blocked_ips("B-03"))

                bash_tool = BashTool(default_cwd=ws)
                bash_tool.bind_peer_blocked_ips_getter(lambda: orch.get_peer_blocked_ips("B-03"))

                # Peer slot IP must be hard-blocked with zero network / subprocess execution
                res_http_peer = await http_tool.execute(
                    method="GET", url="http://198.51.100.145:8080/admin", log_dir=settings.logs_dir
                )
                self.assertFalse(res_http_peer.ok)
                self.assertEqual(res_http_peer.error, CROSS_CHALLENGE_IP_ERROR)
                self.assertIn("BLOCKED", res_http_peer.summary)
                self.assertEqual(http_calls, [])

                res_batch_peer = await batch_tool.execute(
                    action="fuzz_payloads",
                    url="http://198.51.100.145:8080/item?id=FUZZ",
                    payloads=["1", "2"],
                    log_dir=settings.logs_dir,
                )
                self.assertFalse(res_batch_peer.ok)
                self.assertEqual(res_batch_peer.error, CROSS_CHALLENGE_IP_ERROR)
                self.assertEqual(http_calls, [])

                res_bash_peer = await bash_tool.execute(
                    command=f'"{PY}" -c "print(\'198.51.100.145\')"',
                    log_dir=settings.logs_dir,
                )
                self.assertFalse(res_bash_peer.ok)
                self.assertEqual(res_bash_peer.error, CROSS_CHALLENGE_IP_ERROR)

                # Own slot IP, loopback, and non-peer RFC1918 pivot IP MUST remain allowed
                res_http_own = await http_tool.execute(
                    method="GET", url="http://198.51.100.203:9090/health", log_dir=settings.logs_dir
                )
                self.assertTrue(res_http_own.ok)
                res_http_pivot = await http_tool.execute(
                    method="GET", url="http://172.18.0.5:8000/internal", log_dir=settings.logs_dir
                )
                self.assertTrue(res_http_pivot.ok)
                res_bash_loopback = await bash_tool.execute(
                    command=f'"{PY}" -c "print(\'127.0.0.1\')"',
                    log_dir=settings.logs_dir,
                )
                self.assertTrue(res_bash_loopback.ok)

                # Releasing B-02 unregisters its IP
                orch.unregister_container_ips("B-02")
                self.assertEqual(orch.get_peer_blocked_ips("B-03"), set())
            finally:
                await router.aclose()

    # ------------------------------------------------------------------
    # 2. R-2: [继续实证推进] hard-capped <=2 and aborts on 0 progress
    # ------------------------------------------------------------------
    async def test_continue_nudge_hard_capped_without_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.continuous_max_steps_per_slice = 30
            spec = ChallengeSpec(
                challenge_id="B-02-nudge",
                title="Continue Nudge Cap",
                description="Test R-2 forced continuation hard cap",
                category="web",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{never_hit}")])
            turn = 0
            continue_prompts_seen = 0

            async def _handler(req: httpx.Request) -> httpx.Response:
                nonlocal turn, continue_prompts_seen
                turn += 1
                body = json.loads(req.content.decode("utf-8"))
                last_msg = body["messages"][-1]
                if last_msg.get("role") == "user" and "[继续实证推进]" in str(last_msg.get("content", "")):
                    continue_prompts_seen += 1
                # Alternate: Turn 1 text-only -> nudge #1 -> Turn 2 zero-progress tool call -> Turn 3 text-only -> MUST stop!
                if turn == 2:
                    tc = {
                        "id": "tc_noop_1",
                        "type": "function",
                        "function": {"name": "noop_probe", "arguments": json.dumps({"tag": "idle"})},
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 10},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "Stopping without progress"}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 10},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(_handler))
            try:
                solver = SolverLoop(
                    settings=settings,
                    adapter=adapter,
                    llm_router=router,
                    tools=[_NoOpTool()],
                    budget=BudgetTracker(),
                    evolution=EvolutionMemory(settings.evolution_db_dir),
                    checkpoints=CheckpointManager(settings.checkpoints_dir),
                    logger=TraceLogger(settings.logs_dir),
                )
                out = await solver.solve_challenge(spec, schedule_mode="multi_slot_coverage")
                self.assertFalse(out.solved)
                self.assertEqual(out.reason, "continuous_model_stopped")
                # After Turn 1 nudge #1 + Turn 2 zero-progress tool call, Turn 3 MUST terminate immediately (<=1 nudge, never 28!)
                self.assertEqual(continue_prompts_seen, 1)
                self.assertLessEqual(turn, 4)
            finally:
                await router.aclose()

    # ------------------------------------------------------------------
    # 3. R-3: BashTool blocks repeated long-sleep polling loops
    # ------------------------------------------------------------------
    async def test_bash_tool_blocks_repeated_long_sleep_poll_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            bash_tool = BashTool(default_cwd=ws)

            with scoped_tool_context("run1:B-02:g1"):
                # Short sleep (<20s) is allowed
                res_short = await bash_tool.execute(
                    command=f'"{PY}" -c "print(\'short\')" # sleep 5',
                    log_dir=ws,
                )
                self.assertTrue(res_short.ok)

                # First sleep >= 25s is permitted once (simulate without actually sleeping via comment/arg)
                res_long_1 = await bash_tool.execute(
                    command=f'"{PY}" -c "print(\'poll1\')" # sleep 30',
                    log_dir=ws,
                )
                self.assertTrue(res_long_1.ok)

                # Second consecutive sleep >= 25s MUST be hard-blocked before subprocess spawn
                res_long_2 = await bash_tool.execute(
                    command=f'"{PY}" -c "print(\'poll2\')" # sleep 30',
                    log_dir=ws,
                )
                self.assertFalse(res_long_2.ok)
                self.assertEqual(res_long_2.error, SLEEP_POLL_LOOP_ERROR)
                self.assertIn("BLOCKED", res_long_2.summary)

                # Normal non-polling command resets streak
                res_normal = await bash_tool.execute(
                    command=f'"{PY}" -c "print(\'normal_work\')"',
                    log_dir=ws,
                )
                self.assertTrue(res_normal.ok)

                # After reset, one sleep >= 25s is allowed again
                res_after_reset = await bash_tool.execute(
                    command=f'"{PY}" -c "print(\'poll_again\')" # sleep 25',
                    log_dir=ws,
                )
                self.assertTrue(res_after_reset.ok)

                # Unbounded polling loop (while true; do sleep 20; done) hard-blocked immediately
                res_unbounded = await bash_tool.execute(
                    command="while true; do sleep 20; echo waiting; done",
                    log_dir=ws,
                )
                self.assertFalse(res_unbounded.ok)
                self.assertEqual(res_unbounded.error, SLEEP_POLL_LOOP_ERROR)

    # ------------------------------------------------------------------
    # 4. R-4: Subagent wrapup never empty (low reasoning + fallback) & binds blackboard
    # ------------------------------------------------------------------
    async def test_subagent_wrapup_never_empty_and_binds_blackboard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws)
            settings.llm.send_reasoning_effort = "always"
            budget = BudgetTracker()
            logger = TraceLogger(settings.logs_dir)
            wrapup_reasoning_efforts: list[Any] = []
            sub_step = 0

            async def _handler(req: httpx.Request) -> httpx.Response:
                nonlocal sub_step
                body = json.loads(req.content.decode("utf-8"))
                tools_in_req = body.get("tools")
                if not tools_in_req:
                    wrapup_reasoning_efforts.append(body.get("reasoning_effort"))
                    # Simulate high-reasoning exhaustion returning empty content
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": ""}}],
                            "usage": {"prompt_tokens": 90, "completion_tokens": 5},
                        },
                    )
                tool_names = [t["function"]["name"] for t in tools_in_req]
                if "run_subagent" in tool_names:
                    if len(body["messages"]) == 3:
                        tc = {
                            "id": "call_sub_1",
                            "type": "function",
                            "function": {
                                "name": "run_subagent",
                                "arguments": json.dumps({"task": "inspect service", "tier": "pro", "max_steps": 1}),
                            },
                        }
                        return httpx.Response(
                            200,
                            json={
                                "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 10},
                            },
                        )
                    # Turn 2: call update_blackboard & query_ledger to verify active scope binding
                    if len(body["messages"]) == 5:
                        tc2 = {
                            "id": "call_bb_1",
                            "type": "function",
                            "function": {
                                "name": "update_blackboard",
                                "arguments": json.dumps(
                                    {
                                        "entry_type": "fact",
                                        "content": "Subagent confirmed /metrics endpoint",
                                        "detail": "HTTP 200 JSON response",
                                    }
                                ),
                            },
                        }
                        return httpx.Response(
                            200,
                            json={
                                "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc2]}}],
                                "usage": {"prompt_tokens": 110, "completion_tokens": 10},
                            },
                        )
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "done"}}],
                            "usage": {"prompt_tokens": 80, "completion_tokens": 5},
                        },
                    )
                # Inside subagent: step 1 calls noop_probe, hitting capped_steps=1 -> triggers wrapup
                sub_step += 1
                tc_sub = {
                    "id": f"sub_tc_{sub_step}",
                    "type": "function",
                    "function": {"name": "noop_probe", "arguments": json.dumps({"tag": "metrics_200_ok"})},
                }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc_sub]}}],
                        "usage": {"prompt_tokens": 60, "completion_tokens": 10},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(_handler))
            try:
                worker = SubagentWorker(
                    settings=settings,
                    llm_router=router,
                    tools=[_NoOpTool()],
                    budget=budget,
                    logger=logger,
                )
                sub_tool = SubagentTool(worker)
                adapter = MockAdapter()
                spec = (await adapter.list_challenges())[0]
                solver = SolverLoop(
                    settings=settings,
                    adapter=adapter,
                    llm_router=router,
                    tools=[sub_tool, _NoOpTool()],
                    budget=budget,
                    evolution=EvolutionMemory(settings.evolution_db_dir),
                    checkpoints=CheckpointManager(settings.checkpoints_dir),
                    logger=logger,
                )
                out = await solver.solve_challenge(spec, schedule_mode="multi_slot_coverage", max_steps_this_slice=4)
                # Wrapup call MUST request reasoning_effort="low"
                self.assertIn("low", wrapup_reasoning_efforts)
                # Direct worker test: empty wrapup LLM still returns non-empty deterministic fallback
                direct = await worker.run_task(task="check metrics", challenge_id=spec.challenge_id, max_steps=1)
                self.assertTrue(direct.ok)
                self.assertEqual(direct.status, "completed_wrapup")
                self.assertIn("metrics_200_ok", direct.conclusion)
                # Blackboard fact written via update_blackboard after subagent call MUST succeed
                self.assertTrue(
                    any("metrics" in f.statement.lower() for f in out.blackboard.verified_only())
                )
            finally:
                await router.aclose()

    # ------------------------------------------------------------------
    # 5. R-5 & R-6: is_partial_multi recent-progress gating + pivot_edges + add_fact default candidate + gen>1 warning
    # ------------------------------------------------------------------
    async def test_partial_multi_boost_requires_recent_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws)
            settings.budget.container_ttl_guard_sec = 1560.0
            settings.budget.revisit_round_escalate_sec = [600.0, 900.0]
            adapter = MockAdapter()
            router = LLMRouter(
                settings,
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})
                ),
            )
            try:
                orch = Orchestrator(
                    settings=settings,
                    adapter=adapter,
                    llm_router=router,
                    tools=[],
                    logger=TraceLogger(settings.logs_dir),
                )
                spec = ChallengeSpec(
                    challenge_id="B-02",
                    title="Multi Stage Lab",
                    description="6 flags",
                    category="pentest_lateral_cloud",
                    total_flags=6,
                    correct_flags=2,
                )
                cp = ChallengeCheckpoint(
                    challenge_id="B-02",
                    blackboard=Blackboard(
                        challenge_id="B-02",
                        category="pentest_lateral_cloud",
                        platform_correct_flags=2,
                        platform_total_flags=6,
                    ),
                )
                orch.checkpoints.save_challenge_state("B-02", cp)
                cov = TaskCoverage(run_id="r1", task_id="B-02", confirmed_start_count=2)

                # With recent progress -> gets elevated partial_multi duration (1500s)
                orch.state.recent_slice_progress["B-02"] = [False, True]
                self.assertTrue(orch._has_recent_partial_multi_progress("B-02"))
                dur_boosted = orch._allocated_duration_for_stage(
                    cov, "revisit", challenge=spec, runnable_count=4, effective_concurrency=2
                )
                self.assertGreaterEqual(dur_boosted, 1490.0)

                # After 2 consecutive 0-progress slices -> boost gated off, falls back to normal escalate cap (900s)
                orch.state.recent_slice_progress["B-02"] = [True, False, False]
                self.assertFalse(orch._has_recent_partial_multi_progress("B-02"))
                dur_normal = orch._allocated_duration_for_stage(
                    cov, "revisit", challenge=spec, runnable_count=4, effective_concurrency=2
                )
                self.assertLessEqual(dur_normal, 900.0)

                # R-6 Blackboard: add_fact without evidence_refs defaults to candidate; pivot_edges round-trip
                bb = Blackboard(challenge_id="B-02", category="pentest_lateral_cloud")
                bb.add_fact("Unverified guess about host", evidence="model guess", step=1)
                self.assertEqual(len(bb.verified_only()), 0)
                self.assertEqual(len(bb.candidate_only()), 1)

                bb.add_fact(
                    "Confirmed internal service",
                    evidence="banner",
                    evidence_refs=["bash_exec:step2"],
                    step=2,
                )
                self.assertEqual(len(bb.verified_only()), 1)

                self.assertTrue(
                    bb.add_pivot_edge(
                        from_role="entry",
                        to_role="pivot_1",
                        service="ssh",
                        auth_ref="cred:svc_ops",
                        gen=1,
                        verified=True,
                    )
                )
                self.assertEqual(len(bb.pivot_edges), 1)
                self.assertIn("entry", bb.to_snapshot_markdown())

                # R-6 gen > 1 STATE.md / manifest.json RFC1918 detection
                sdir = ws / "solve_scripts"
                sdir.mkdir(parents=True, exist_ok=True)
                self.assertFalse(_has_rfc1918_in_solve_scripts(sdir))
                (sdir / "STATE.md").write_text("Internal pivot was 172.20.0.14:8080\n", encoding="utf-8")
                self.assertTrue(_has_rfc1918_in_solve_scripts(sdir))
            finally:
                await router.aclose()

    # ------------------------------------------------------------------
    # 6. RAG Tier 1: Contextual breadcrumbs, intro retention, true TF, kb_doc_meta/kb_toc, RRF, DocsSearchTool
    # ------------------------------------------------------------------
    async def test_docs_index_rrf_fusion_and_contextual_tf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            # Doc A: high-signal intro + repeated TF term "kerberoast"
            (kb / "ad_guide.md").write_text(
                "# Active Directory Lateral Guide\n\n"
                "Overview and fingerprint for Windows Kerberos version 5 domain controller.\n\n"
                "## Ticket Harvesting\n"
                "kerberoast kerberoast kerberoast spn service ticket extraction workflow.\n",
                encoding="utf-8",
            )
            # Doc B: single mention of "kerberoast"
            (kb / "misc_guide.md").write_text(
                "# General Notes\n\n"
                "## Single Mention\n"
                "Brief mention of kerberoast in passing without details.\n",
                encoding="utf-8",
            )
            db_path = kb / "prebuilt_kb.sqlite"
            summary = build_offline_kb(
                kb_dir=kb,
                output_path=db_path,
                project_root=root,
                corpus_version="v1.0.0",
                with_vectors=False,
            )
            self.assertEqual(summary["corpus_version"], "v1.0.0")
            self.assertGreaterEqual(summary["total_entries"], 3)

            conn = sqlite3.connect(str(db_path))
            try:
                # 10-column kb_fts preserved + kb_doc_meta & kb_toc created
                cols = [r[1] for r in conn.execute("PRAGMA table_info(kb_fts)").fetchall()]
                self.assertEqual(len(cols), 10)
                meta_rows = conn.execute("SELECT doc_id, domain_group, product_tags FROM kb_doc_meta").fetchall()
                self.assertGreaterEqual(len(meta_rows), 2)
                toc_rows = conn.execute("SELECT doc_id, domain_group, summary_headings FROM kb_toc").fetchall()
                self.assertGreaterEqual(len(toc_rows), 2)
                # Contextual breadcrumb present in title & TF preserved in search_tokens
                ad_row = conn.execute(
                    "SELECT title, search_tokens FROM kb_fts WHERE doc_id LIKE '%ad_guide.md' AND is_intro = 0"
                ).fetchone()
                assert ad_row is not None
                self.assertTrue(str(ad_row[0]).startswith("["))
                self.assertGreaterEqual(str(ad_row[1]).lower().count("kerberoast"), 3)
                # Intro with overview/fingerprint/version retained!
                intro_row = conn.execute(
                    "SELECT COUNT(*) FROM kb_fts WHERE doc_id LIKE '%ad_guide.md' AND is_intro = 1"
                ).fetchone()
                self.assertEqual(int(intro_row[0]), 1)
            finally:
                conn.close()

            # Higher-TF document ranks #1 via search_docs RRF
            hits = search_docs("kerberoast", project_root=root, kb_dir=kb, prebuilt_db_path=db_path)
            self.assertTrue(hits)
            self.assertTrue(hits[0].doc_id.endswith("ad_guide.md"))

            # DocsSearchTool wires strict_advisory_gate / exclude_doc_spans / verified_stack and rejects mode="topic"
            tool = DocsSearchTool(project_root=root, kb_dir=kb, prebuilt_db_path=db_path)
            res_topic = await tool.execute(query="kerberoast", mode="topic")
            self.assertFalse(res_topic.ok)
            self.assertEqual(res_topic.error, "invalid_mode")

            res_ok = await tool.execute(
                query="kerberoast",
                mode="all",
                verified_stack=["kerberos"],
                strict_advisory_gate=True,
                exclude_doc_spans=[f"{hits[0].doc_id}#{hits[0].span}"],
            )
            self.assertTrue(res_ok.ok)
            self.assertNotIn("ad_guide.md", res_ok.summary)
            close_cached_kb_connections()

    # ------------------------------------------------------------------
    # 7. RAG Tier 2a: sqlite-vec/fastembed graceful fallback + RRF & advisory gate on vector hits
    # ------------------------------------------------------------------
    async def test_docs_index_hybrid_sqlite_vec_graceful_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            (kb / "web.md").write_text(
                "# Web Playbook\n\n## Template Injection\nJinja2 SSTI verification checklist.\n",
                encoding="utf-8",
            )
            db_path = kb / "prebuilt_kb.sqlite"

            # Force missing sqlite_vec / fastembed during build --with-vectors -> must gracefully succeed Tier 1!
            with mock.patch.dict(sys.modules, {"sqlite_vec": None, "fastembed": None}):
                summary = build_offline_kb(
                    kb_dir=kb,
                    output_path=db_path,
                    project_root=root,
                    corpus_version="v1.0.0",
                    with_vectors=True,
                )
            self.assertFalse(summary["vectors_built"])
            self.assertGreaterEqual(summary["total_entries"], 1)

            # Query also gracefully falls back to Tier 1 FTS5 when optional vector deps are unavailable
            with mock.patch.dict(sys.modules, {"sqlite_vec": None, "fastembed": None}):
                hits = search_docs("jinja2 ssti", project_root=root, kb_dir=kb, prebuilt_db_path=db_path)
            self.assertTrue(hits)
            self.assertIn("Jinja2", hits[0].snippet)

            # Verify RRF fusion combines FTS + Vector lists and advisory gate filters mismatched CVEs
            fts_item = (
                (2.0, 2, 2, 1),
                "sec_a",
                "technique",
                DocSearchHit(doc_id="tihu_agent/kb/web.md", revision="v1.0.0:1", span="L1-L5", score=2.0, snippet="a"),
            )
            vec_item_same = (
                (0.9, 1, 1, 1),
                "sec_a",
                "technique",
                DocSearchHit(doc_id="tihu_agent/kb/web.md", revision="vec", span="L1-L5", score=0.9, snippet="a"),
            )
            vec_item_only = (
                (0.85, 1, 1, 1),
                "sec_b",
                "technique",
                DocSearchHit(doc_id="tihu_agent/kb/other.md", revision="vec", span="L1-L5", score=0.85, snippet="b"),
            )
            fused = _fuse_sources_rrf([(1.0, [fts_item]), (0.9, [vec_item_same, vec_item_only])])
            self.assertEqual(fused[0][3].doc_id, "tihu_agent/kb/web.md")
            self.assertGreater(fused[0][0][0], fused[1][0][0])

            # Advisory gate rejects unrelated Craft CMS CVE when verified stack is Flask/Jinja2
            self.assertFalse(
                _passes_strict_advisory_gate(
                    doc_id="tihu_agent/kb/cve_advisories.md",
                    cat_mode="advisory",
                    heading="Craft CMS CVE-2025-32432 RCE",
                    chunk="Craft CMS Yii PHP template RCE",
                    cve_tokens=set(),
                    product_tokens={"flask", "jinja2"},
                )
            )
            close_cached_kb_connections()

    # ------------------------------------------------------------------
    # 8. Evolution P0/P1: Gate default ON, well-known ports allowed, ACE merge/invalidation, script promotion, wait-window hard caps
    # ------------------------------------------------------------------
    async def test_evolution_gate_default_on_and_wait_window_hard_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            evo = EvolutionMemory(ws / "evo")
            self.assertEqual(ExperienceCard(challenge_id="c1", domain="web").corpus_version, "v1.0.0")

            # Well-known service ports (3306, 6379, 8080) allowed; ephemeral port :18443 still rejected
            ok_std, reason_std = validate_generalizable_card(
                ExperienceCard(
                    challenge_id="c-std",
                    domain="web",
                    target_signatures=["redis", "mysql"],
                    effective_tactics=["Check unauthenticated Redis on :6379 and MySQL on :3306 for config access"],
                    solved=True,
                )
            )
            self.assertTrue(ok_std, f"Well-known service ports must pass Gate 1, got {reason_std}")
            ok_eph, reason_eph = validate_generalizable_card(
                ExperienceCard(
                    challenge_id="c-eph",
                    domain="web",
                    effective_tactics=["Connect to container service on :18443 for status check"],
                    solved=True,
                )
            )
            self.assertFalse(ok_eph)
            self.assertEqual(reason_eph, "contains_ephemeral_port")

            # Gate 1 is ON by default in distill_experience -> low-signal/unverified card rejected -> None
            bb_empty = Blackboard(challenge_id="c-leak", category="web")
            spec_leak = ChallengeSpec(challenge_id="c-leak", title="Leak", description="desc", category="web")
            self.assertIsNone(await evo.distill_experience(challenge=spec_leak, blackboard=bb_empty, solved=True))

            # ACE incremental merge + auto-invalidation when hurts >= 2 + markdown strips challenge_id & solve_scripts/
            c_base = evo.append_card(
                ExperienceCard(
                    challenge_id="chal-alpha-01",
                    domain="web",
                    target_signatures=["werkzeug", "jinja2"],
                    effective_tactics=["Verify template reflection on chal-alpha-01 preview endpoint"],
                    reusable_script_paths=["solve_scripts/local_only.py", "evolution_db/custom_scripts/clean_tool.py"],
                    solved=True,
                    helps=1,
                )
            )
            self.assertGreater(c_base.confidence, 0.5)
            md = evo.format_experiences_markdown([c_base])
            self.assertNotIn("chal-alpha-01", md)
            self.assertNotIn("solve_scripts/local_only.py", md)
            self.assertLessEqual(len(md), 1200)

            # Invalidate via ACE hurts >= 2
            evo.append_card(
                ExperienceCard(
                    challenge_id="chal-alpha-02",
                    domain="web",
                    target_signatures=["werkzeug", "jinja2"],
                    effective_tactics=["Verify template reflection on chal-alpha-01 preview endpoint"],
                    solved=True,
                    hurts=2,
                )
            )
            q_spec = ChallengeSpec(
                challenge_id="chal-new",
                title="Werkzeug Jinja2 App",
                description="Template preview",
                category="web",
            )
            self.assertEqual(evo.retrieve_top_k(q_spec, k=3), [])

            # Script promotion: rejects hardcoded IPv4/flag, promotes clean parameterized script + sidecar manifest
            sdir = ws / "solve_scripts"
            sdir.mkdir(parents=True)
            (sdir / "bad_ip.py").write_text(
                "import argparse\nTARGET = '10.20.30.40'\nprint(TARGET)\n", encoding="utf-8"
            )
            (sdir / "clean_helper.py").write_text(
                "import argparse\n"
                "def main():\n"
                "    p = argparse.ArgumentParser(description='Clean parameterized helper')\n"
                "    p.add_argument('--url', required=True)\n"
                "    p.parse_args()\n"
                "if __name__ == '__main__':\n"
                "    main()\n",
                encoding="utf-8",
            )
            promoted = evo.promote_verified_scripts(
                challenge_id="c-promo",
                solve_scripts_dir=sdir,
                solved=True,
                category="web",
            )
            self.assertEqual(len(promoted), 1)
            self.assertTrue(promoted[0].name.endswith("clean_helper.py"))
            manifest_path = promoted[0].with_suffix(promoted[0].suffix + ".manifest.json")
            self.assertTrue(manifest_path.is_file())
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertTrue(manifest_data["dry_run_ok"])
            self.assertTrue(bool(manifest_data["sha256"]))
            self.assertEqual(manifest_data["category"], "web")

            # Wait-window pre-LLM hard caps (max_calls=0 / max_cost_usd exhausted -> 0 LLM calls, total_cost_usd untouched)
            settings = _make_settings(ws)
            llm_hits = 0

            async def _spy(req: httpx.Request) -> httpx.Response:
                nonlocal llm_hits
                llm_hits += 1
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "{}"}}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(_spy))
            budget = BudgetTracker()
            bb_ok = Blackboard(challenge_id="c-wait", category="web")
            bb_ok.add_fact(
                "Confirmed parameterized JSON parser behavior",
                evidence="HTTP 200",
                evidence_refs=["http_client:step1"],
                step=1,
            )
            try:
                res_calls0 = await evo.run_wait_window_evolution(
                    challenge=ChallengeSpec(challenge_id="c-wait", title="Parser", description="JSON", category="web"),
                    blackboard=bb_ok,
                    solved=True,
                    llm_router=router,
                    budget=budget,
                    max_calls=0,
                    max_cost_usd=0.05,
                )
                self.assertEqual(llm_hits, 0)
                self.assertEqual(res_calls0["calls_used"], 0)
                self.assertEqual(res_calls0.get("skipped_reason"), "wait_window_max_calls_reached")

                res_cost_cap = await evo.run_wait_window_evolution(
                    challenge=ChallengeSpec(challenge_id="c-wait", title="Parser", description="JSON", category="web"),
                    blackboard=bb_ok,
                    solved=True,
                    llm_router=router,
                    budget=budget,
                    max_calls=2,
                    max_cost_usd=0.0001,
                    estimated_call_cost_usd=0.01,
                )
                self.assertEqual(llm_hits, 0)
                self.assertEqual(res_cost_cap["calls_used"], 0)
                self.assertEqual(res_cost_cap.get("skipped_reason"), "wait_window_cost_reservation_exceeded")
                self.assertEqual(budget.total_cost_usd, 0.0)
            finally:
                await router.aclose()


if __name__ == "__main__":
    unittest.main()
