"""Regression tests for Tihu-Agent v0.7.2 (10-col BM25 weights, symlink/blacklist guards, caching, stream backoff)."""

from __future__ import annotations

import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from config.settings import BudgetConfig, LLMConfig, Settings
from scripts.build_offline_kb import build_offline_kb, main as build_kb_main
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.evolution import ExperienceCard
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import SolveOutcome
from tihu_agent.evaluation.docs_index import (
    _PREBUILT_DOC_IDS_CACHE,
    _create_fts5_table,
    _tokens_to_fts_text,
    search_docs,
)
from tihu_agent.tools import binary_tool
from tihu_agent.tools.binary_tool import BinaryTool
from tihu_agent.tools.docs_tool import DocsSearchTool
from tihu_agent.tools.mock_tool import MockTool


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


class TestV072CiRagAndPolish(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 1. 10-column BM25 weight vector ranks title match strictly above body match
    # ------------------------------------------------------------------
    async def test_1_bm25_ten_column_weights_prefer_title_over_body(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            db_path = kb / "prebuilt_kb.sqlite"

            conn = sqlite3.connect(str(db_path))
            try:
                _create_fts5_table(conn, "kb_fts")
                title_hit_body = "Technique card describing general enumeration steps cleanly."
                body_hit_body = "Technique card mentioning alpha parameter in fallback notes."
                conn.executemany(
                    "INSERT INTO kb_fts (doc_id, category_mode, title, content, search_tokens, span, "
                    "source_priority, is_community, revision, is_intro) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            "community/doc_body_only.md",
                            "technique",
                            "Generic Reference",
                            body_hit_body,
                            _tokens_to_fts_text(f"Generic Reference {body_hit_body}"),
                            "L1-L5",
                            3,
                            1,
                            "v0.7.2",
                            0,
                        ),
                        (
                            "community/doc_title_hit.md",
                            "technique",
                            "Alpha Vector Guide",
                            title_hit_body,
                            _tokens_to_fts_text(f"Alpha Vector Guide {title_hit_body}"),
                            "L1-L5",
                            3,
                            1,
                            "v0.7.2",
                            0,
                        ),
                    ],
                )
                # Direct SQL check on raw 10-arg bm25 ranking
                raw_order = conn.execute(
                    "SELECT doc_id, bm25(kb_fts, 0.0, 0.0, 2.5, 1.0, 0.8, 0.0, 0.0, 0.0, 0.0, 0.0) "
                    'FROM kb_fts WHERE kb_fts MATCH \'"alpha"\' ORDER BY 2 ASC'
                ).fetchall()
                conn.commit()
            finally:
                conn.close()

            self.assertEqual([r[0] for r in raw_order], ["community/doc_title_hit.md", "community/doc_body_only.md"])
            hits = search_docs("alpha", project_root=root, kb_dir=kb, prebuilt_db_path=db_path)
            self.assertEqual(len(hits), 2)
            self.assertEqual(hits[0].doc_id, "community/doc_title_hit.md")

    # ------------------------------------------------------------------
    # 2. build_offline_kb symlink escape guard, blacklist-first techniques filter, CLI & payload mode
    # ------------------------------------------------------------------
    async def test_2_build_offline_kb_blocks_symlink_escape_and_nested_techniques_writeups(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            (kb / "core.md").write_text("# Core\n\n## Core Rule\nLocal verify.\n", encoding="utf-8")

            outside = root / "outside_secret.md"
            outside.write_text("## Secret Outside\nUniqueOutsideSymlinkMarker_777\n", encoding="utf-8")

            sources = root / "sources"
            des_good = sources / "Des-CTF-Knowledge" / "techniques" / "good_card.md"
            des_good.parent.mkdir(parents=True)
            des_good.write_text("## Deserialization Sink\nDetect unserialize/phar gadget chains.\n", encoding="utf-8")

            # Nested blacklist inside techniques/ MUST still be skipped!
            des_bad_wu = sources / "Des-CTF-Knowledge" / "techniques" / "writeups" / "bad_wp.md"
            des_bad_wu.parent.mkdir(parents=True)
            des_bad_wu.write_text("## WP Leak\nUniqueNestedTechniquesWPMarker_111\n", encoding="utf-8")

            des_bad_wps = sources / "Des-CTF-Knowledge" / "techniques" / "wps" / "bad2.md"
            des_bad_wps.parent.mkdir(parents=True)
            des_bad_wps.write_text("## WP Leak 2\nUniqueNestedTechniquesWPsMarker_222\n", encoding="utf-8")

            gtfo_find = sources / "GTFOBins" / "_gtfobins" / "find.md"
            gtfo_find.parent.mkdir(parents=True)
            gtfo_find.write_text("---\nfunctions:\n  suid:\n    - code: ./find . -exec /bin/sh -p \\; -quit\n---\n", encoding="utf-8")

            wad_imp = sources / "WADComs" / "_wadcoms" / "impacket-psexec.md"
            wad_imp.parent.mkdir(parents=True)
            wad_imp.write_text("---\ndescription: PsExec via impacket\ncommand: impacket-psexec DOMAIN/user:pass@IP\n---\n", encoding="utf-8")

            # PayloadsAllTheThings root README.md skipped, nested category README.md kept with folder context
            pat_root_readme = sources / "PayloadsAllTheThings" / "README.md"
            pat_root_readme.parent.mkdir(parents=True, exist_ok=True)
            pat_root_readme.write_text("## Root Index\nUniqueTopReadmeSkippedMarker_333\n", encoding="utf-8")

            pat_sqli_readme = sources / "PayloadsAllTheThings" / "SQL Injection" / "README.md"
            pat_sqli_readme.parent.mkdir(parents=True, exist_ok=True)
            pat_sqli_readme.write_text(
                "## Time Based Blind\nVerify blind SQL injection via `SLEEP(5)` or `WAITFOR DELAY`.\n",
                encoding="utf-8",
            )

            # Test symlink escape (or simulate non-relative resolved target on restricted Windows hosts)
            escape_candidate = sources / "Des-CTF-Knowledge" / "techniques" / "symlink_escape.md"
            symlink_created = False
            try:
                escape_candidate.symlink_to(outside)
                symlink_created = True
            except (OSError, NotImplementedError):
                escape_candidate.write_text("## Simulated Escape\nUniqueOutsideSymlinkMarker_777\n", encoding="utf-8")

            out_db = kb / "prebuilt_kb.sqlite"
            if symlink_created:
                rc = build_kb_main(
                    [
                        "--kb-dir", str(kb),
                        "--project-root", str(root),
                        "--sources-dir", str(sources),
                        "--output", str(out_db),
                        "--max-db-mb", "120",
                    ]
                )
                self.assertEqual(rc, 0)
            else:
                orig_resolve = Path.resolve

                def _fake_resolve(self_p: Path, strict: bool = False) -> Path:
                    if self_p.name == "symlink_escape.md":
                        return orig_resolve(outside, strict=strict)
                    return orig_resolve(self_p, strict=strict)

                with patch.object(Path, "resolve", _fake_resolve):
                    rc = build_kb_main(
                        [
                            "--kb-dir", str(kb),
                            "--project-root", str(root),
                            "--sources-dir", str(sources),
                            "--output", str(out_db),
                            "--max-db-mb", "120",
                        ]
                    )
                    self.assertEqual(rc, 0)

            self.assertEqual(search_docs("UniqueNestedTechniquesWPMarker_111", project_root=root, kb_dir=kb, prebuilt_db_path=out_db), [])
            self.assertEqual(search_docs("UniqueNestedTechniquesWPsMarker_222", project_root=root, kb_dir=kb, prebuilt_db_path=out_db), [])
            self.assertEqual(search_docs("UniqueOutsideSymlinkMarker_777", project_root=root, kb_dir=kb, prebuilt_db_path=out_db), [])
            self.assertEqual(search_docs("UniqueTopReadmeSkippedMarker_333", project_root=root, kb_dir=kb, prebuilt_db_path=out_db), [])

            # Nested PayloadsAllTheThings/<Category>/README.md keeps category name in title
            sqli_hits = search_docs("SQL Injection SLEEP", project_root=root, kb_dir=kb, mode="payload", prebuilt_db_path=out_db)
            self.assertTrue(sqli_hits)
            conn_chk = sqlite3.connect(str(out_db))
            try:
                titles = [
                    r[0]
                    for r in conn_chk.execute(
                        "SELECT title FROM kb_fts WHERE doc_id = ?",
                        ("community/PayloadsAllTheThings/SQL Injection/README.md",),
                    ).fetchall()
                ]
            finally:
                conn_chk.close()
            self.assertTrue(any("SQL Injection" in t for t in titles))

            # Payload mode hits GTFOBins (`suid find`) & WADComs (`impacket`)
            self.assertTrue(search_docs("suid find", project_root=root, kb_dir=kb, mode="payload", prebuilt_db_path=out_db))
            self.assertTrue(search_docs("impacket", project_root=root, kb_dir=kb, mode="payload", prebuilt_db_path=out_db))
            self.assertTrue(search_docs("phar gadget", project_root=root, kb_dir=kb, mode="technique", prebuilt_db_path=out_db))

    # ------------------------------------------------------------------
    # 3. Concurrent DocsSearchTool.execute, prebuilt doc_ids cache & >512-char query cap
    # ------------------------------------------------------------------
    async def test_3_docs_tool_concurrent_async_cache_and_long_query_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)
            (kb / "web.md").write_text("# Web\n\n## SSTI Cheat\nJinja2 cycler lipsum rce payload.\n", encoding="utf-8")
            db_path = kb / "prebuilt_kb.sqlite"
            build_offline_kb(kb_dir=kb, output_path=db_path, project_root=root, corpus_version="v0.7.2")

            self.assertEqual(ExperienceCard(challenge_id="c1", domain="web").corpus_version, "v0.9.1")
            _PREBUILT_DOC_IDS_CACHE.clear()

            tool = DocsSearchTool(project_root=root, kb_dir=kb, prebuilt_db_path=db_path)
            long_q = "jinja2 cycler " + ("overflowtoken " * 200)
            results = await asyncio.gather(
                tool.execute(log_dir=root / "logs", query="jinja2", mode="technique"),
                tool.execute(log_dir=root / "logs", query=long_q, mode="all"),
                tool.execute(log_dir=root / "logs", query="lipsum", mode="all"),
                tool.execute(log_dir=root / "logs", query="cycler rce", mode="technique"),
            )
            self.assertTrue(all(r.ok for r in results))
            self.assertIn("Jinja2", results[0].summary)
            self.assertIn("Jinja2", results[1].summary)
            self.assertLessEqual(len(results[1].summary), 3000)
            self.assertIn(str(db_path.resolve()), [k[0] for k in _PREBUILT_DOC_IDS_CACHE])

            # BinaryTool P2-2: KeyboardInterrupt must propagate rather than being swallowed
            bin_file = root / "p.elf"
            bin_file.write_bytes(b"\x7fELF" + b"\x00" * 32)
            btool = BinaryTool()

            class _InterruptR2Pipe:
                def open(self, target: str, flags: list[str] | None = None) -> Any:
                    raise KeyboardInterrupt("user interrupt")

            with patch.object(binary_tool, "r2pipe", _InterruptR2Pipe()):
                with self.assertRaises(KeyboardInterrupt):
                    await btool.execute(log_dir=root / "logs", action="decompile_func", binary_path=str(bin_file))

    # ------------------------------------------------------------------
    # 4. stream_mode consecutive circuit_broken preserves backoff_streak exponential growth
    # ------------------------------------------------------------------
    async def test_4_stream_mode_consecutive_circuit_broken_increases_backoff_streak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = _make_settings(
                tmp,
                schedule_mode="single_challenge_stream",
                stream_poll_interval_sec=0.01,
                stream_max_circuit_retries=3,
            )
            spec = ChallengeSpec(
                challenge_id="stream-exp-01",
                title="Stream Exp Backoff",
                description="Verify exponential cooldown streak on repeated circuit_broken",
                category="web",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{exp_ok}")])
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, record_payloads=False),
                tools=[MockTool()],
            )

            attempts = 0

            async def _fake_solve(chal: ChallengeSpec, **kwargs: Any) -> SolveOutcome:
                nonlocal attempts
                attempts += 1
                if attempts <= 3:
                    return SolveOutcome(
                        challenge_id=chal.challenge_id,
                        solved=False,
                        status="circuit_broken",
                        steps_executed=1,
                        chap_epochs=1,
                        reason=f"stalled_attempt_{attempts}",
                        blackboard=Blackboard(challenge_id=chal.challenge_id),
                    )
                await adapter.submit_answer(chal.challenge_id, "flag{exp_ok}")
                return SolveOutcome(
                    challenge_id=chal.challenge_id,
                    solved=True,
                    status="solved",
                    steps_executed=1,
                    chap_epochs=1,
                    reason="solved",
                    blackboard=Blackboard(challenge_id=chal.challenge_id),
                )

            with patch.object(orch.solver, "solve_challenge", side_effect=_fake_solve):
                final_state = await orch.run()

            self.assertEqual(final_state.solved_ids, ["stream-exp-01"])
            self.assertEqual(attempts, 4)
            bo_events = [e for e in orch.logger.read_events() if e["event_type"] == "scheduler_cooldown_backoff"]
            streaks = [e["data"]["streak"] for e in bo_events]
            delays = [e["data"]["delay_sec"] for e in bo_events]
            self.assertEqual(streaks, [1, 2, 3])
            self.assertTrue(delays[0] < delays[1] < delays[2])

    # ------------------------------------------------------------------
    # 5. BinaryTool & Dockerfile r2pipe.open must NOT pass `-q` (avoids `-qq` immediate exit)
    # ------------------------------------------------------------------
    async def test_5_r2pipe_flags_omit_duplicate_q_in_binary_tool_and_docker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_file = Path(tmp) / "sample.elf"
            bin_file.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56)
            captured_flags: list[list[str]] = []

            class _FakeR2:
                def cmd(self, command: str) -> str:
                    if command.startswith("pdg"):
                        return "void main(void) { return; }"
                    return ""

                def quit(self) -> None:
                    pass

            class _CaptureR2Pipe:
                def open(self, target: str, flags: list[str] | None = None) -> _FakeR2:
                    captured_flags.append(list(flags or []))
                    return _FakeR2()

            tool = BinaryTool()
            with patch.object(binary_tool, "r2pipe", _CaptureR2Pipe()):
                res = await tool.execute(
                    log_dir=Path(tmp),
                    action="decompile_func",
                    binary_path=str(bin_file),
                    function_name="main",
                )
            self.assertTrue(res.ok)
            self.assertEqual(captured_flags, [["-N"]])
            self.assertNotIn("-q", captured_flags[0])

            dockerfile_text = Path("Dockerfile").read_text(encoding="utf-8")
            self.assertNotIn("flags=['-N','-q']", dockerfile_text)
            self.assertNotIn('flags=["-N","-q"]', dockerfile_text)
            self.assertNotIn('flags=["-N", "-q"]', dockerfile_text)
            self.assertIn("r2pipe.open", dockerfile_text)

            workflow_text = Path(".github/workflows/build-image.yml").read_text(encoding="utf-8")
            self.assertIn('flags=["-N"]', workflow_text)
            self.assertNotIn('flags=["-N", "-q"]', workflow_text)


if __name__ == "__main__":
    unittest.main()
