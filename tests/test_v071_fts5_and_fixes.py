"""Regression tests for Tihu-Agent v0.7.1 (Step 1 P1/P2 fixes, SQLite FTS5+BM25 engine, build_offline_kb)."""

from __future__ import annotations

import asyncio
import gc
import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx

from config.settings import BudgetConfig, LLMConfig, Settings
from scripts.build_offline_kb import build_offline_kb
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory, ExperienceCard
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolveOutcome
from tihu_agent.evaluation.docs_index import search_docs
from tihu_agent.tools import binary_tool
from tihu_agent.tools.base import ToolResult
from tihu_agent.tools.binary_tool import BinaryTool
from tihu_agent.tools.docs_tool import DocsSearchTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager


def _make_settings(tmp: str, **budget_overrides: object) -> Settings:
    budget_kwargs: dict[str, object] = {
        "session_hours": 2.0,
        "max_total_cost_usd": 12.0,
        "challenge_max_cost_usd": 1.5,
        "challenge_max_steps": 30,
        "bootstrap_max_steps": 1,
        "intent_worker_max_steps": 4,
    }
    budget_kwargs.update(budget_overrides)
    return Settings(
        _env_file=None,
        hint_mode="disabled",
        workspace_dir=Path(tmp) / "ws",
        prompts_dir=Path("tihu_agent/prompts").resolve(),
        kb_dir=Path("tihu_agent/kb").resolve(),
        llm=LLMConfig(max_inflight_requests=3),
        budget=BudgetConfig(**budget_kwargs),  # type: ignore[arg-type]
    )


class TestV071Fts5AndFixes(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. WeakKeyDictionary semaphore survives sequential asyncio.run loops
    # ------------------------------------------------------------------
    def test_1_llm_router_semaphore_across_two_sequential_asyncio_run_loops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(tmp)

            async def handler(req: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 2},
                    },
                )

            router = LLMRouter(settings, transport=httpx.MockTransport(handler), record_payloads=False)

            async def _run_once() -> str:
                resp = await router.chat(
                    tier="fast",
                    messages=[{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}],
                    record_payload=False,
                )
                return resp.content

            self.assertEqual(asyncio.run(_run_once()), "ok")
            gc.collect()
            self.assertEqual(asyncio.run(_run_once()), "ok")


class TestV071AsyncFeatures(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 2. BinaryTool kills r2 process on Task.cancel & short-circuits CLI timeout
    # ------------------------------------------------------------------
    async def test_2_binary_tool_r2pipe_cancel_kills_process_and_cli_timeout_shortcircuits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "target.elf"
            bin_path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56)
            tool = BinaryTool()

            entered_evt = threading.Event()
            release_evt = threading.Event()
            kill_calls = 0

            class _FakeProc:
                def kill(self) -> None:
                    nonlocal kill_calls
                    kill_calls += 1
                    release_evt.set()

            class _BlockingR2:
                def __init__(self) -> None:
                    self.process = _FakeProc()

                def cmd(self, command: str) -> str:
                    entered_evt.set()
                    release_evt.wait(timeout=3.0)
                    return ""

                def quit(self) -> None:
                    pass

            class _BlockingR2Pipe:
                def open(self, target: str, flags: list[str] | None = None) -> _BlockingR2:
                    return _BlockingR2()

            try:
                with patch.object(binary_tool, "r2pipe", _BlockingR2Pipe()):
                    task = asyncio.create_task(
                        tool.execute(
                            log_dir=Path(tmp),
                            action="decompile_func",
                            binary_path=str(bin_path),
                            function_name="main",
                            timeout_sec=10.0,
                        )
                    )
                    for _ in range(50):
                        if entered_evt.is_set():
                            break
                        await asyncio.sleep(0.01)
                    self.assertTrue(entered_evt.is_set())
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                    self.assertGreaterEqual(kill_calls, 1)
            finally:
                release_evt.set()

            # CLI fallback short-circuits immediately when `pdg` returns error="timeout"
            cli_mock = AsyncMock(
                return_value=ToolResult(ok=False, summary="timed out", error="timeout")
            )
            with (
                patch.object(binary_tool, "r2pipe", None),
                patch.object(binary_tool.importlib, "import_module", side_effect=ImportError("no r2pipe")),
                patch.object(binary_tool.shutil, "which", return_value="/usr/bin/r2"),
                patch.object(binary_tool, "run_subprocess_safe", cli_mock),
            ):
                res_to = await tool.execute(
                    log_dir=Path(tmp),
                    action="decompile_func",
                    binary_path=str(bin_path),
                    function_name="main",
                    timeout_sec=2.0,
                )
                self.assertFalse(res_to.ok)
                self.assertEqual(res_to.error, "timeout")
                self.assertEqual(cli_mock.await_count, 1)

    # ------------------------------------------------------------------
    # 3. stream_mode circuit_broken triggers cooldown backoff & resets reasoner errors
    # ------------------------------------------------------------------
    async def test_3_stream_mode_circuit_broken_cooldown_backoff_and_graceful_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                schedule_mode="single_challenge_stream",
                stream_poll_interval_sec=0.02,
            )
            spec = ChallengeSpec(
                challenge_id="stream-cd-01",
                title="Stream Cooldown Target",
                description="Test cooldown backoff",
                category="web",
            )
            adapter = MockAdapter(
                challenges=[MockChallengeRecord(spec=spec, flag="flag{ok}")]
            )
            router = LLMRouter(settings, record_payloads=False)
            orch = Orchestrator(settings=settings, adapter=adapter, llm_router=router, tools=[MockTool()])

            cp_mgr = CheckpointManager(settings.checkpoints_dir)
            cp_mgr.save_challenge_state(
                spec.challenge_id,
                ChallengeCheckpoint(
                    challenge_id=spec.challenge_id,
                    consecutive_reasoner_errors=4,
                    stagnant_rounds=2,
                    blackboard=Blackboard(challenge_id=spec.challenge_id),
                ),
            )

            call_num = 0
            observed_cooldowns: list[int] = []

            async def _fake_solve(chal: ChallengeSpec, **kwargs: Any) -> SolveOutcome:
                nonlocal call_num
                call_num += 1
                if call_num == 1:
                    return SolveOutcome(
                        challenge_id=chal.challenge_id,
                        solved=False,
                        status="circuit_broken",
                        steps_executed=3,
                        chap_epochs=1,
                        reason="cairn_stagnant_rounds_exhausted",
                        blackboard=Blackboard(challenge_id=chal.challenge_id),
                    )
                observed_cooldowns.append(
                    orch.state.transient_cooldown_until_cycle.get(chal.challenge_id, -1)
                )
                cp_after_cd = cp_mgr.load_challenge_state(chal.challenge_id, ChallengeCheckpoint)
                assert cp_after_cd is not None
                self.assertEqual(cp_after_cd.consecutive_reasoner_errors, 0)
                await adapter.submit_answer(chal.challenge_id, "flag{ok}")
                return SolveOutcome(
                    challenge_id=chal.challenge_id,
                    solved=True,
                    status="solved",
                    steps_executed=1,
                    chap_epochs=1,
                    reason="Flag accepted",
                    blackboard=Blackboard(challenge_id=chal.challenge_id),
                )

            with patch.object(orch.solver, "solve_challenge", side_effect=_fake_solve):
                final_state = await orch.run()

            self.assertEqual(final_state.solved_ids, ["stream-cd-01"])
            self.assertEqual(final_state.stalled_ids, [])
            # First dispatch_seq=1 -> transient_cooldown_until_cycle set to 1+2 = 3 before backoff
            self.assertTrue(observed_cooldowns)
            events = orch.logger.read_events()
            cd_ev = [e for e in events if e["event_type"] == "stream_circuit_retry"]
            self.assertEqual(cd_ev[0]["data"]["until_cycle"], 3)
            self.assertIn("scheduler_cooldown_backoff", [e["event_type"] for e in events])

            # Sub-test B: when remaining session <= 180s on circuit_broken, stop cleanly instead of spinning
            tmp_b = Path(tmp) / "sub_b"
            settings_low = _make_settings(
                str(tmp_b),
                schedule_mode="single_challenge_stream",
                session_hours=2.0,
                enforce_local_session_timeout=True,
            )
            adapter_low = MockAdapter(
                challenges=[MockChallengeRecord(spec=spec.model_copy(), flag="flag{ok}")]
            )
            budget_low = BudgetTracker()
            budget_low.run_clock.elapsed_at_checkpoint_ms = int((2.0 * 3600.0 - 120.0) * 1000)
            orch_low = Orchestrator(
                settings=settings_low,
                adapter=adapter_low,
                llm_router=LLMRouter(settings_low, record_payloads=False),
                tools=[MockTool()],
                budget=budget_low,
            )
            low_calls = 0

            async def _fake_solve_low(chal: ChallengeSpec, **kwargs: Any) -> SolveOutcome:
                nonlocal low_calls
                low_calls += 1
                return SolveOutcome(
                    challenge_id=chal.challenge_id,
                    solved=False,
                    status="circuit_broken",
                    steps_executed=1,
                    chap_epochs=1,
                    reason="stalled_near_end",
                    blackboard=Blackboard(challenge_id=chal.challenge_id),
                )

            with patch.object(orch_low.solver, "solve_challenge", side_effect=_fake_solve_low):
                low_state = await orch_low.run()
            self.assertEqual(low_calls, 1)
            self.assertEqual(low_state.manifest.stop_reason, "session_time_limit")

    # ------------------------------------------------------------------
    # 4. SQLite FTS5 special-char escaping, mode filter & read-only isolation
    # ------------------------------------------------------------------
    async def test_4_sqlite_fts5_special_chars_modes_and_experience_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            evo_dir = root / "evo"
            kb.mkdir(parents=True)
            (kb / "cve_advisories.md").write_text(
                "# Advisories\n\n## Spring Framework Path Traversal (CVE-2024-38816)\n"
                "Craft /static/%2e%2e/etc/passwd against Spring WebMVC.\n",
                encoding="utf-8",
            )
            (kb / "web_patterns.md").write_text(
                "# Web\n\n## PHP Wrapper LFI\nUse php://filter/convert.base64-encode/resource=index.php.\n",
                encoding="utf-8",
            )
            prebuilt_path = kb / "prebuilt_kb.sqlite"
            build_offline_kb(
                kb_dir=kb,
                output_path=prebuilt_path,
                project_root=root,
                corpus_version="v0.7.1",
            )
            before_sha = hashlib.sha256(prebuilt_path.read_bytes()).hexdigest()

            evo = EvolutionMemory(evo_dir)
            evo.append_card(
                ExperienceCard(
                    challenge_id="chal-spring-99",
                    domain="web",
                    target_signatures=["spring", "webmvc", "cve-2024-38816"],
                    effective_tactics=["Exploit /static/link/%2e%2e/ traversal to read /flag"],
                    dead_ends=["Direct /etc/passwd rejected"],
                    solved=True,
                    corpus_version="v0.7.1",
                    applicable_versions=["v0.7.1", "*"],
                )
            )

            # Special FTS5 syntax edge queries must NEVER raise OperationalError
            for tricky_q in ("CVE-2024-38816", "php://filter/convert.base64", 'a"b*c AND OR', "NOT (a OR b)"):
                hits = search_docs(
                    tricky_q,
                    project_root=root,
                    kb_dir=kb,
                    prebuilt_db_path=prebuilt_path,
                    evolution_db_dir=evo_dir,
                )
                self.assertIsInstance(hits, list)

            adv_hits = search_docs(
                "CVE-2024-38816",
                project_root=root,
                kb_dir=kb,
                mode="advisory",
                prebuilt_db_path=prebuilt_path,
                evolution_db_dir=evo_dir,
            )
            self.assertTrue(adv_hits)
            self.assertTrue(all("cve_advisories" in h.doc_id or "advisory" in h.doc_id for h in adv_hits))

            tech_hits = search_docs(
                "php://filter/convert.base64",
                project_root=root,
                kb_dir=kb,
                mode="technique",
                prebuilt_db_path=prebuilt_path,
                evolution_db_dir=evo_dir,
            )
            self.assertTrue(tech_hits)
            self.assertEqual(tech_hits[0].doc_id, "tihu_agent/kb/web_patterns.md")

            # Experience mode searches dynamic EvolutionMemory without modifying prebuilt_kb.sqlite
            tool = DocsSearchTool(
                project_root=root,
                kb_dir=kb,
                prebuilt_db_path=prebuilt_path,
                evolution_db_dir=evo_dir,
            )
            exp_res = await tool.execute(log_dir=root / "logs", query="CVE-2024-38816 spring", mode="experience")
            self.assertTrue(exp_res.ok)
            self.assertIn("experience:chal-spring-99", exp_res.summary)

            after_sha = hashlib.sha256(prebuilt_path.read_bytes()).hexdigest()
            self.assertEqual(before_sha, after_sha)

    # ------------------------------------------------------------------
    # 5. build_offline_kb.py filters noisy WP dumps & compiles all sources
    # ------------------------------------------------------------------
    async def test_5_build_offline_kb_filters_noisy_wp_and_compiles_authoritative_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            (kb / "core.md").write_text("# Core\n\n## Core Rule\nVerify exploit locally.\n", encoding="utf-8")

            sources = root / "sources"
            # 1. nuclei-templates CVE YAML vs low-signal info template
            nuclei_cve = sources / "nuclei-templates" / "http" / "cves" / "CVE-2024-38816.yaml"
            nuclei_cve.parent.mkdir(parents=True)
            nuclei_cve.write_text(
                "id: CVE-2024-38816\n"
                "info:\n"
                "  name: Spring Framework Directory Traversal\n"
                "  severity: high\n"
                "  tags: cve,spring,lfi\n"
                "  metadata:\n"
                "    product: spring_framework\n"
                "http:\n"
                "  - path:\n"
                "      - '{{BaseURL}}/static/%2e%2e/etc/passwd'\n",
                encoding="utf-8",
            )
            nuclei_info = sources / "nuclei-templates" / "http" / "info" / "noise.yaml"
            nuclei_info.parent.mkdir(parents=True)
            nuclei_info.write_text(
                "id: generic-noise-info\n"
                "info:\n"
                "  name: UniqueNoisyInfoMarker_XYZ\n"
                "  severity: info\n",
                encoding="utf-8",
            )

            # 2. GTFOBins frontmatter markdown
            gtfo = sources / "GTFOBins" / "_gtfobins" / "python.md"
            gtfo.parent.mkdir(parents=True)
            gtfo.write_text(
                "---\n"
                "functions:\n"
                "  suid:\n"
                "    - code: ./python -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'\n"
                "---\n",
                encoding="utf-8",
            )

            # 3. Des-CTF-Knowledge: valid `techniques/` vs skipped `CTF大赛WP集合/` & generic `writeups/`
            des_tech = sources / "Des-CTF-Knowledge" / "techniques" / "php_phar_chain.md"
            des_tech.parent.mkdir(parents=True)
            des_tech.write_text(
                "## PHP Phar Deserialization\nTrigger phar:// wrapper on file_exists/stat sinks. flag{fake_strip_me}\n",
                encoding="utf-8",
            )
            des_wp = sources / "Des-CTF-Knowledge" / "CTF大赛WP集合" / "2023_finals_wp.md"
            des_wp.parent.mkdir(parents=True)
            des_wp.write_text(
                "## 2023 Finals WP\nUniqueNoisyWPMarker_ABC_999\n",
                encoding="utf-8",
            )
            other_wp = sources / "PayloadsAllTheThings" / "writeups" / "old_ctf_wp.md"
            other_wp.parent.mkdir(parents=True)
            other_wp.write_text(
                "## Old Writeup\nUniqueNoisyWriteupDirMarker_ZZZ\n",
                encoding="utf-8",
            )

            out_db = kb / "prebuilt_kb.sqlite"
            stats = build_offline_kb(
                kb_dir=kb,
                output_path=out_db,
                project_root=root,
                sources_dir=sources,
                corpus_version="v0.7.1",
            )
            self.assertTrue(out_db.is_file())
            self.assertGreaterEqual(stats["total_entries"], 4)
            self.assertGreaterEqual(stats["skipped_noisy_files"], 2)

            # Verify community results carry the hypothesis prefix & advisories/techniques match
            cve_hits = search_docs("CVE-2024-38816", project_root=root, kb_dir=kb, mode="advisory", prebuilt_db_path=out_db)
            self.assertTrue(cve_hits)
            self.assertTrue(cve_hits[0].snippet.startswith("[参考假设·须结合靶机实证]"))

            gtfo_hits = search_docs("gtfobins python suid", project_root=root, kb_dir=kb, mode="payload", prebuilt_db_path=out_db)
            self.assertTrue(gtfo_hits)
            self.assertIn("os.execl", gtfo_hits[0].snippet)

            phar_hits = search_docs("phar file_exists", project_root=root, kb_dir=kb, mode="technique", prebuilt_db_path=out_db)
            self.assertTrue(phar_hits)
            self.assertNotIn("flag{fake_strip_me}", phar_hits[0].snippet)

            # Ensure noisy WP directories & info templates were strictly excluded!
            self.assertEqual(search_docs("UniqueNoisyWPMarker_ABC_999", project_root=root, kb_dir=kb, prebuilt_db_path=out_db), [])
            self.assertEqual(search_docs("UniqueNoisyWriteupDirMarker_ZZZ", project_root=root, kb_dir=kb, prebuilt_db_path=out_db), [])
            self.assertEqual(search_docs("UniqueNoisyInfoMarker_XYZ", project_root=root, kb_dir=kb, prebuilt_db_path=out_db), [])


if __name__ == "__main__":
    unittest.main()
