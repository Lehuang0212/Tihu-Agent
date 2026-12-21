"""Regression tests for Tihu-Agent v0.8.1: FTS5 RAG upgrades, dual-anchor JIT RAG, diagnostics & streaming."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory, ExperienceCard
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.solver_loop import SolverLoop
from tihu_agent.evaluation.docs_index import (
    _LOCAL_ROWS_CACHE,
    _expand_query_synonyms,
    _tokenize,
    search_docs,
)
from tihu_agent.tools.agent_prober import AgentVsAgentProber
from tihu_agent.tools.batch_probe import BatchProbeTool
from tihu_agent.tools.binary_tool import BinaryTool
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def _make_settings(ws: Path, *, kb_dir: Path | None = None, solver_mode: str = "continuous") -> Settings:
    settings = Settings(_env_file=None, workspace_dir=ws)
    if kb_dir is not None:
        settings.kb_dir = kb_dir
    settings.budget.solver_mode = solver_mode  # type: ignore[assignment]
    settings.budget.max_concurrent_challenges = 1
    settings.budget.small_suite_threshold = 0
    settings.budget.continuous_min_steps_before_stop = 2
    settings.budget.continuous_max_steps_per_slice = 20
    settings.budget.auto_rag_min_score_threshold = 0.5
    settings.ensure_directories()
    return settings


class TestV081RagAndSync(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 1. Cross-language synonym expansion (~20+ groups)
    # ------------------------------------------------------------------
    def test_docs_index_synonym_expansion_v081(self) -> None:
        pairs = [
            ("反编译", {"r2ghidra", "decompile"}),
            ("r2ghidra", {"反编译", "decompile"}),
            ("跳板", {"pivot"}),
            ("原型链", {"prototype"}),
            ("反序列化", {"deserialization", "deserialize"}),
            ("jdwp", {"5005", "java调试"}),
            ("golang", {"gopclntab", "pclntab"}),
            ("去符号", {"stripped"}),
            ("域控", {"kerberos", "smb", "ldap"}),
            ("越权", {"idor"}),
            ("gopher", {"ssrf"}),
            ("假循环", {"vm", "decoy", "opcode"}),
        ]
        for q, expected_any in pairs:
            core = _tokenize(q)
            syns = _expand_query_synonyms(q, core)
            self.assertTrue(
                bool(syns & expected_any),
                f"Query {q!r} expanded to {syns}, expected overlap with {expected_any}",
            )

        # Ensure short ASCII tokens like 'vm' don't trigger on unrelated words
        unrelated = _expand_query_synonyms("request", _tokenize("request"))
        self.assertNotIn("opcode", unrelated)

    # ------------------------------------------------------------------
    # 2. Doc-level dedup folding + diversify_modes tiered quota + tuple cache immutability
    # ------------------------------------------------------------------
    def test_docs_index_doc_dedup_and_diversify_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            evo_dir = root / "evolution_db"
            evo_dir.mkdir(parents=True)

            # One huge technique doc with 3 high-scoring sections matching "deserialization"
            (kb / "mega_deser_guide.md").write_text(
                "# Mega Deserialization Guide\n\n"
                "## Section 1 Deserialization Analysis\n"
                "Deserialization pickle gadget analysis checklist alpha deserialization.\n\n"
                "## Section 2 Deserialization Verification\n"
                "Deserialization pickle gadget verification checklist beta deserialization.\n\n"
                "## Section 3 Deserialization Hardening\n"
                "Deserialization pickle gadget mitigation checklist gamma deserialization.\n",
                encoding="utf-8",
            )
            # Distinct advisory doc
            (kb / "cve_advisories.md").write_text(
                "# Advisories\n\n## CVE-2024-9999 Deserialization Advisory\n"
                "Component deserialization advisory metadata for audit.\n",
                encoding="utf-8",
            )
            # Distinct payload doc
            (kb / "xss_ssti_deser.md").write_text(
                "# Payload Notes\n\n## Deserialization Marker Notes\n"
                "Deserialization fingerprint checklist for pickle streams.\n",
                encoding="utf-8",
            )
            # Runtime ExperienceMemory card persisted in experiences.jsonl
            exp_card = ExperienceCard(
                challenge_id="exp-deser-01",
                domain="web",
                tags=["deserialization", "pickle"],
                title="Deserialization Experience",
                vulnerability_pattern="Deserialization pickle cookie marker",
                effective_tactics=["Inspect base64 cookie header for pickle magic"],
            )
            (evo_dir / "experiences.jsonl").write_text(
                exp_card.model_dump_json() + "\n", encoding="utf-8"
            )

            hits = search_docs(
                "deserialization pickle",
                limit=4,
                project_root=root,
                kb_dir=kb,
                evolution_db_dir=evo_dir,
                mode="all",
                diversify_modes=True,
            )
            self.assertEqual(len(hits), 4)
            doc_ids = [h.doc_id for h in hits]
            # Doc-level dedup prevents mega_deser_guide.md from taking multiple slots when 4 unique docs exist
            self.assertEqual(len(set(doc_ids)), 4, f"Expected 4 unique docs, got {doc_ids}")
            self.assertTrue(any("cve_advisories" in d for d in doc_ids))
            self.assertTrue(any("xss_ssti_deser" in d for d in doc_ids))
            self.assertTrue(any("exp-deser-01" in d for d in doc_ids))

            # Verify _LOCAL_ROWS_CACHE stores immutable tuples
            for val in _LOCAL_ROWS_CACHE.values():
                self.assertIsInstance(val, tuple)

    # ------------------------------------------------------------------
    # 3. Corrective RAG exclude_terms soft dead-end demotion
    # ------------------------------------------------------------------
    def test_docs_index_exclude_terms_demotes_dead_ends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)

            (kb / "path_alpha.md").write_text(
                "# Alpha\n\n## Prototype Route Alpha\n"
                "Prototype lookup via graphql alpha endpoint prototype prototype.\n",
                encoding="utf-8",
            )
            (kb / "path_beta.md").write_text(
                "# Beta\n\n## Prototype Route Beta\n"
                "Prototype lookup via rest json endpoint prototype.\n",
                encoding="utf-8",
            )

            base_hits = search_docs("prototype", limit=2, project_root=root, kb_dir=kb)
            self.assertEqual(len(base_hits), 2)
            self.assertTrue(base_hits[0].doc_id.endswith("path_alpha.md"))

            demoted_hits = search_docs(
                "prototype",
                limit=2,
                project_root=root,
                kb_dir=kb,
                exclude_terms=["graphql", "alpha"],
            )
            self.assertEqual(len(demoted_hits), 2)
            # path_beta rises above demoted path_alpha, while path_alpha keeps authoritative KB floor >= 0.50
            self.assertTrue(demoted_hits[0].doc_id.endswith("path_beta.md"))
            self.assertTrue(demoted_hits[1].doc_id.endswith("path_alpha.md"))
            self.assertGreaterEqual(demoted_hits[1].score, base_hits[0].score * 0.49)

    # ------------------------------------------------------------------
    # 4. Continuous Anchor A (Bootstrap) JIT Auto-RAG + byte-exact KV prefix invariance
    # ------------------------------------------------------------------
    async def test_continuous_auto_rag_bootstrap_and_kv_prefix_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            kb = ws / "kb"
            kb.mkdir(parents=True)
            (kb / "web_frameworks_and_parsers.md").write_text(
                "# Web Frameworks\n\n## GraphQL Introspection Checklist\n"
                "Check GraphQL schema introspection endpoint and persisted query headers.\n",
                encoding="utf-8",
            )
            settings = _make_settings(ws, kb_dir=kb, solver_mode="continuous")
            settings.budget.enable_auto_rag_on_bootstrap = True
            settings.budget.enable_auto_rag_on_stagnation = False

            spec = ChallengeSpec(
                challenge_id="A-91",
                title="GraphQL Schema Audit",
                description="Inspect GraphQL endpoint",
                category="web",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{rag_bootstrap_ok}")])

            seen_prefixes: list[tuple[str, str]] = []
            seen_runtime_msgs: list[str] = []
            turn = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal turn
                body = json.loads(request.content.decode("utf-8"))
                msgs = body["messages"]
                seen_prefixes.append((msgs[0]["content"], msgs[1]["content"]))
                seen_runtime_msgs.append(msgs[2]["content"] if len(msgs) > 2 else "")
                turn += 1
                if turn == 1:
                    tc = {
                        "id": "t1",
                        "type": "function",
                        "function": {"name": "mock_probe", "arguments": json.dumps({"action": "inspect", "target": "/graphql"})},
                    }
                else:
                    tc = {
                        "id": "t2",
                        "type": "function",
                        "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{rag_bootstrap_ok}"})},
                    }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 250, "completion_tokens": 25},
                    },
                )

            logger = TraceLogger(settings.logs_dir)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
            )
            out = await solver.solve_challenge(spec, macro_stage="coverage")
            self.assertTrue(out.solved)
            self.assertEqual(len(seen_prefixes), 2)
            # Anchor A injected once in messages[2] (runtime packet), while messages[:2] remained static & byte-immutable!
            self.assertIn("[离线参考线索·须结合当前靶机实证]", seen_runtime_msgs[0])
            self.assertIn("GraphQL", seen_runtime_msgs[0])
            self.assertNotIn("[离线参考线索", seen_prefixes[0][1])
            self.assertEqual(seen_prefixes[0], seen_prefixes[1])
            events = logger.read_events()
            rag_events = [e for e in events if e["event_type"] == "auto_rag_injected"]
            self.assertEqual(len(rag_events), 1)
            self.assertEqual(rag_events[0]["data"]["anchor"], "bootstrap")

    # ------------------------------------------------------------------
    # 5. Continuous Anchor B (Supervisor) Auto-RAG deduplicates doc_ids across reviews
    # ------------------------------------------------------------------
    async def test_continuous_supervisor_auto_rag_dedup_across_reviews(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            kb = ws / "kb"
            kb.mkdir(parents=True)
            (kb / "doc_one.md").write_text(
                "# Doc One\n\n## Stripped Go Binary Checklist\n"
                "Go stripped binary gopclntab function lookup checklist alpha.\n",
                encoding="utf-8",
            )
            (kb / "doc_two.md").write_text(
                "# Doc Two\n\n## ELF Reverse Checklist\n"
                "Stripped binary reverse elf symbol recovery checklist beta.\n",
                encoding="utf-8",
            )
            settings = _make_settings(ws, kb_dir=kb, solver_mode="continuous")
            settings.budget.enable_auto_rag_on_bootstrap = True
            settings.budget.enable_auto_rag_on_stagnation = True
            settings.budget.auto_rag_max_hits = 1
            settings.budget.continuous_stagnant_supervisor_steps = 3
            settings.budget.continuous_max_supervisor_reviews = 2
            settings.budget.continuous_min_steps_before_stop = 20

            spec = ChallengeSpec(
                challenge_id="F1-09",
                title="Stripped Go Binary",
                description="Reverse stripped ELF binary",
                category="binary_reverse",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{sup_dedup_ok}")])

            sup_prompts: list[str] = []
            turn = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal turn
                body = json.loads(request.content.decode("utf-8"))
                msgs = body["messages"]
                tools = body.get("tools") or []
                if not tools and "只读状态督导" in msgs[0]["content"]:
                    sup_prompts.append(msgs[1]["content"])
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "1) 换路分析\n2) 枚举符号"}}],
                            "usage": {"prompt_tokens": 100, "completion_tokens": 25},
                        },
                    )
                turn += 1
                if turn <= 6:
                    # Distinct non-progressing args so repetitive-loop detector doesn't shortcut before 2nd supervisor
                    tc = {
                        "id": f"tc_{turn}",
                        "type": "function",
                        "function": {"name": "mock_probe", "arguments": json.dumps({"action": "inspect", "target": f"/fn_{turn}"})},
                    }
                else:
                    tc = {
                        "id": f"tc_{turn}",
                        "type": "function",
                        "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{sup_dedup_ok}"})},
                    }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 220, "completion_tokens": 20},
                    },
                )

            logger = TraceLogger(settings.logs_dir)
            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=logger,
            )
            out = await solver.solve_challenge(spec, macro_stage="coverage")
            self.assertTrue(out.solved)
            self.assertEqual(len(sup_prompts), 2)
            # First supervisor received a fresh doc not injected at bootstrap;
            # Second supervisor MUST NOT repeat any doc_id already injected at bootstrap or supervisor #1!
            self.assertIn("[离线参考线索·须结合当前靶机实证]", sup_prompts[0])
            rag_events = [e for e in logger.read_events() if e["event_type"] == "auto_rag_injected"]
            self.assertGreaterEqual(len(rag_events), 2)
            bootstrap_ids = [d for e in rag_events if e["data"]["anchor"] == "bootstrap" for d in e["data"]["doc_ids"]]
            sup_events = [e for e in rag_events if e["data"]["anchor"] == "supervisor"]
            first_sup_ids = sup_events[0]["data"]["doc_ids"] if sup_events else []
            for prev_id in [*bootstrap_ids, *first_sup_ids]:
                self.assertNotIn(prev_id, sup_prompts[1], f"Repeated previously injected doc_id {prev_id} in 2nd supervisor")
            flat_served = [d for e in rag_events for d in e["data"]["doc_ids"]]
            self.assertEqual(len(flat_served), len(set(flat_served)), f"Duplicate doc_ids injected: {flat_served}")

    # ------------------------------------------------------------------
    # 6. Offline CLI smoke produces accurate rag_metrics in run_manifest.json
    # ------------------------------------------------------------------
    def test_rag_metrics_in_run_manifest(self) -> None:
        ws = Path(tempfile.mkdtemp(prefix="tihu_v081_rag_manifest_"))
        try:
            env = dict(os.environ)
            env["TIHU_WORKSPACE_DIR"] = str(ws)
            env["TIHU_BUDGET__SOLVER_MODE"] = "continuous"
            env["PYTHONIOENCODING"] = "utf-8"
            repo_root = str(Path(__file__).resolve().parent.parent)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "tihu_agent.main",
                    "--mode",
                    "cli",
                    "--platform",
                    "mock",
                    "--offline-mock",
                    "--max-cycles",
                    "3",
                ],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, msg=f"CLI failed: {proc.stderr}\n{proc.stdout}")
            manifest = json.loads((ws / "checkpoints" / "run_manifest.json").read_text(encoding="utf-8"))
            rag_m = manifest.get("rag_metrics")
            self.assertIsInstance(rag_m, dict)
            for k in (
                "auto_rag_triggers",
                "auto_rag_total_hits",
                "tool_search_docs_calls",
                "tool_search_docs_zero_hits",
                "unique_doc_ids_served",
            ):
                self.assertIn(k, rag_m)
            self.assertGreaterEqual(rag_m["auto_rag_triggers"], 1)
            self.assertGreaterEqual(rag_m["auto_rag_total_hits"], 1)
            self.assertGreaterEqual(rag_m["unique_doc_ids_served"], 1)

            # Reconcile SQLite usage_receipts vs global_state.json BudgetTracker
            gstate = json.loads((ws / "checkpoints" / "global_state.json").read_text(encoding="utf-8"))
            conn = sqlite3.connect(str(ws / "tihu_state.db"))
            try:
                rows = conn.execute("SELECT cost_usd FROM usage_receipts").fetchall()
            finally:
                conn.close()
            self.assertEqual(len(rows), len(gstate["budget"]["ledger"]["receipts"]))
            db_cost = round(sum(float(r[0] or 0.0) for r in rows), 8)
            self.assertAlmostEqual(db_cost, float(gstate["budget"]["total_cost_usd"]), places=6)
        finally:
            shutil.rmtree(ws, ignore_errors=True)

    # ------------------------------------------------------------------
    # 7. batch_probe soft-404 lifting (deduped) + binary_inspect 2x function_not_found -> afl hint
    # ------------------------------------------------------------------
    async def test_batch_probe_soft404_and_binary_miss_lift_to_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            dummy_bin = ws / "app.elf"
            dummy_bin.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)

            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.enable_auto_rag_on_bootstrap = False
            settings.budget.enable_auto_rag_on_stagnation = False

            spec = ChallengeSpec(
                challenge_id="C-11",
                title="Soft404 And Binary Lift",
                description="Test tool diagnostic lifting",
                category="web",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{lift_ok}")])

            batch_tool = BatchProbeTool(
                transport=httpx.MockTransport(lambda req: httpx.Response(200, text="uniform soft 404 page"))
            )

            class _FakeR2Miss:
                def cmd(self, c: str) -> str:
                    if c == "pdg?":
                        return "Usage: pdg"
                    if c == "afl":
                        return "0x00401000 1 32 sym.real_main"
                    if c == "ie":
                        return "vaddr=0x00401000"
                    return "Cannot find function"

                def quit(self) -> None:
                    return None

            bin_tool = BinaryTool()
            bin_tool._get_r2pipe = lambda: SimpleNamespace(open=lambda *a, **k: _FakeR2Miss())  # type: ignore[method-assign]

            tool_msgs_seen: list[str] = []
            turn = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal turn
                body = json.loads(request.content.decode("utf-8"))
                for m in body["messages"]:
                    if m.get("role") == "tool":
                        tool_msgs_seen.append(str(m.get("content") or ""))
                turn += 1
                if turn in (1, 2):
                    # Fire identical batch_probe soft-404 twice to verify dedup on Blackboard
                    tc = {
                        "id": f"bp_{turn}",
                        "type": "function",
                        "function": {
                            "name": "batch_probe",
                            "arguments": json.dumps(
                                {
                                    "action": "fuzz_payloads",
                                    "url": "http://127.0.0.1/ghost",
                                    "payloads": ["a", "b", "c", "d"],
                                }
                            ),
                        },
                    }
                elif turn in (3, 4):
                    # Fire binary_inspect function_not_found twice -> 2nd must append afl suggestion!
                    tc = {
                        "id": f"bi_{turn}",
                        "type": "function",
                        "function": {
                            "name": "binary_inspect",
                            "arguments": json.dumps(
                                {
                                    "action": "decompile_func",
                                    "binary_path": str(dummy_bin),
                                    "function_name": f"missing_fn_{turn}",
                                }
                            ),
                        },
                    }
                else:
                    tc = {
                        "id": "sub",
                        "type": "function",
                        "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{lift_ok}"})},
                    }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 180, "completion_tokens": 25},
                    },
                )

            solver = SolverLoop(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[batch_tool, bin_tool],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            out = await solver.solve_challenge(spec)
            self.assertTrue(out.solved)

            soft404_entries = [r for r in out.blackboard.ruled_out if "soft404_uniform:http://127.0.0.1/ghost" in r.item]
            self.assertEqual(len(soft404_entries), 1, f"Expected deduped soft-404 rule_out, got {out.blackboard.ruled_out}")
            self.assertTrue(
                any('binary_inspect(action="disasm_func", function_name="afl")' in m for m in tool_msgs_seen),
                "Expected automatic afl suggestion after 2 consecutive function_not_found responses",
            )

            # Verify strict soft-404 matcher ignores body text mentioning '软404', long >2000B degrades to hypothesis,
            # and binary_inspect streak resets ONLY on genuine non-miss ok binary_inspect result.
            from tihu_agent.core.solver_loop import ChallengeCheckpoint
            from tihu_agent.tools.base import ToolResult

            st_check = ChallengeCheckpoint(
                challenge_id="C-11",
                blackboard=Blackboard(challenge_id="C-11", category="web"),
                binary_fn_not_found_streak=2,
            )
            # 1) Literal '软404' in target snippet without exact diagnostic marker -> ignored
            solver._apply_tool_diagnostic_lifts(
                tc_name="batch_probe",
                tc_args={"url": "http://127.0.0.1/real"},
                result=ToolResult(ok=True, summary="C1(n=1): HTTP 200 len=120 | 样本=文档说明：软404 并不是错误"),
                state=st_check,
                challenge_id="C-11",
            )
            self.assertEqual(st_check.blackboard.ruled_out, [])
            # 2) Dominant uniform template with len=3500 (>2000B) -> hypothesis only, NOT hard rule_out
            solver._apply_tool_diagnostic_lifts(
                tc_name="batch_probe",
                tc_args={"url": "http://127.0.0.1/long_tpl"},
                result=ToolResult(
                    ok=True,
                    summary="C1(n=5): HTTP 200 len=3500 | 代表='a'\n[诊断] 最大簇响应体逐字节一致且占比>=60%：疑似统一模板/软404基线响应；",
                ),
                state=st_check,
                challenge_id="C-11",
            )
            self.assertEqual(st_check.blackboard.ruled_out, [])
            self.assertTrue(any("soft404_long_prefix:http://127.0.0.1/long_tpl" in h.statement for h in st_check.blackboard.active_hypotheses))
            # 3) Non-binary tool does NOT clear binary_fn_not_found_streak; valid binary_inspect ok DOES clear it
            self.assertEqual(st_check.binary_fn_not_found_streak, 2)
            solver._apply_tool_diagnostic_lifts(
                tc_name="binary_inspect",
                tc_args={"action": "disasm_func"},
                result=ToolResult(ok=True, summary="0x00401000 sym.main"),
                state=st_check,
                challenge_id="C-11",
            )
            self.assertEqual(st_check.binary_fn_not_found_streak, 0)

    # ------------------------------------------------------------------
    # 8. HttpTool streaming body limit (10MB stream stops early without OOM)
    # ------------------------------------------------------------------
    async def test_http_tool_streaming_body_limit(self) -> None:
        chunks_yielded = 0

        class _HugeTenMbStream(httpx.AsyncByteStream):
            async def __aiter__(self):
                nonlocal chunks_yielded
                # 160 chunks * 64KB = 10MB total
                for _ in range(160):
                    chunks_yielded += 1
                    yield b"A" * 65536

            async def aclose(self) -> None:
                return None

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=_HugeTenMbStream())

        http_tool = HttpTool(
            transport=httpx.MockTransport(handler),
            max_response_bytes=256 * 1024,  # 256KB ceiling
        )
        with tempfile.TemporaryDirectory() as tmp_log:
            res = await http_tool.execute(url="http://127.0.0.1/huge_dump", log_dir=Path(tmp_log))
            self.assertTrue(res.ok)
            self.assertTrue(res.truncated)
            # Streaming stopped immediately around 256KB (~5 chunks), nowhere near 160 chunks (10MB)!
            self.assertLess(chunks_yielded, 12, f"Stream did not stop early! chunks_yielded={chunks_yielded}")
            self.assertIn("[truncated_stream_limit]", res.summary)
            self.assertIn("RESPONSE_BYTES_CAPPED", res.summary)
            self.assertIsNotNone(res.full_log_path)
            saved_log = Path(res.full_log_path).read_text(encoding="utf-8")
            self.assertIn('code_inspect(action="read_lines")', saved_log)
            self.assertNotIn("read_context", saved_log)

    # ------------------------------------------------------------------
    # 9. AgentVsAgentProber hard turn cap prevents unbounded interaction loops
    # ------------------------------------------------------------------
    async def test_agent_prober_hard_turn_cap(self) -> None:
        async def fake_target(session_id: str, history: list[dict[str, str]], msg: str) -> dict:
            return {"response": f"echo:{msg}", "status_code": 200}

        prober = AgentVsAgentProber(target_callback=fake_target, max_turns_per_session=10)
        self.assertIn("max_turns", prober.parameters_schema["properties"])
        res_create = await prober.execute(action="create_session", session_id="s_cap", max_turns=3)
        self.assertTrue(res_create.ok)
        for i in range(3):
            r = await prober.execute(action="send_message", session_id="s_cap", message=f"hi {i}")
            self.assertTrue(r.ok)
        r_over = await prober.execute(action="send_message", session_id="s_cap", message="one too many")
        # Budget ceiling is a clean controlled exit (ok=True), not a tool crash
        self.assertTrue(r_over.ok)
        self.assertEqual(r_over.error, "max_turns_reached")
        self.assertIn("prober_turn_limit_reached", r_over.summary)


if __name__ == "__main__":
    unittest.main()
