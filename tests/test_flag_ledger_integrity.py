"""Offline unit tests for v0.9.0 Sprint 1 authoritative Flag-Ledger integrity (P0-1)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec, SubmitResult
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.resource_state import TaskCoverage
from tihu_agent.core.solver_loop import (
    ChallengeCheckpoint,
    SubmitFlagTool,
    _SolverRuntimeContext,
    _scoped_solver_ctx,
)
from tihu_agent.tools.base import scoped_tool_context
from tihu_agent.tools.ledger_tool import LedgerQueryTool
from tihu_agent.tools.mock_tool import MockTool


def _make_settings(ws: Path) -> Settings:
    settings = Settings(_env_file=None, workspace_dir=ws)
    settings.budget.solver_mode = "continuous"
    settings.budget.max_concurrent_challenges = 1
    settings.ensure_directories()
    return settings


class TestFlagLedgerIntegrity(unittest.IsolatedAsyncioTestCase):
    async def test_tsecbench_409_duplicate_does_not_inflate_ledger_or_progress(self) -> None:
        submit_requests: list[dict[str, str]] = []
        flag_1 = "flag{slot0_gen1_alpha99}"
        dup_flags = [f"flag{{slot0_gen{i}_rotated99}}" for i in range(2, 37)]

        async def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/openapi/v1/challenges":
                return httpx.Response(
                    200,
                    json={
                        "challenges": [
                            {
                                "unique_code": "B-02",
                                "title": "Three-Stage Pivot",
                                "description": "3-flag intranet target",
                                "category": "pentest_lateral_cloud",
                                "flag_count": 3,
                                "correct_flag_count": 0,
                                "total_score": 300,
                            }
                        ]
                    },
                )
            if req.url.path == "/openapi/v1/challenges/submit":
                body = json.loads(req.content.decode("utf-8"))
                submit_requests.append(body)
                submitted = body["flag"]
                if submitted == flag_1:
                    return httpx.Response(
                        200,
                        json={
                            "correct": True,
                            "awarded": 100.0,
                            "correct_flag_count": 1,
                            "total_flag_count": 3,
                            "flag_index": 0,
                            "message": "Flag 1 accepted",
                        },
                    )
                # Simulate TSecBench HTTP 409 duplicate without explicit counts on odd calls
                # and with detail counts on even calls to verify both paths.
                if len(submit_requests) % 2 == 0:
                    return httpx.Response(
                        409,
                        json={"code": "duplicate", "message": "Flag slot already accepted"},
                    )
                return httpx.Response(
                    409,
                    json={
                        "code": "duplicate",
                        "message": "Flag slot already accepted",
                        "detail": {
                            "correct_flag_count": 1,
                            "total_flag_count": 3,
                            "flag_index": 0,
                        },
                    },
                )
            return httpx.Response(404, json={"code": "not_found", "message": "unknown path"})

        adapter = TSecBenchAdapter(
            "http://tsec.local",
            token="tok-test",
            hint_mode="disabled",
            transport=httpx.MockTransport(handler),
        )
        specs = await adapter.list_challenges()
        self.assertEqual(len(specs), 1)
        self.assertEqual(specs[0].total_flags, 3)
        self.assertEqual(specs[0].correct_flags, 0)

        bb = Blackboard(challenge_id="B-02", category="pentest_lateral_cloud")
        bb.sync_platform_flag_progress(
            correct_flags=specs[0].correct_flags,
            total_flags=specs[0].total_flags,
        )

        ctx = _SolverRuntimeContext(adapter)
        ctx.challenge_id = "B-02"
        ctx.blackboard = bb
        ctx.current_step = 5
        tool = SubmitFlagTool(ctx)

        with _scoped_solver_ctx(ctx):
            # 1) First real flag accepted -> authoritative 1/3, progress=True
            res1 = await tool.execute(answer=flag_1)
            self.assertTrue(res1.ok)
            self.assertTrue(ctx.blackboard_progressed)
            self.assertEqual(bb.discovered_flags, [flag_1])
            self.assertEqual(bb.effective_correct_flags, 1)
            self.assertEqual(bb.effective_total_flags, 3)
            self.assertEqual(bb.remaining_flags, 2)
            self.assertEqual(bb.accepted_flag_indices, [0])
            self.assertEqual(bb.last_progress_step, 5)
            verified_count_after_first = len(bb.verified_only())
            self.assertEqual(verified_count_after_first, 1)

            # 2) Submit a rotated duplicate flag hitting HTTP 409 -> must NOT inflate ledger or progress
            ctx.blackboard_progressed = False
            ctx.current_step = 12
            ctx.last_flag_submit_mono = 0.0
            res_dup = await tool.execute(answer=dup_flags[0])
            self.assertTrue(res_dup.ok)
            self.assertIn("[409 重复槽位·非新进度]", res_dup.summary)
            self.assertIn("1/3", res_dup.summary)
            self.assertIn("仍缺 2", res_dup.summary)
            self.assertFalse(ctx.blackboard_progressed)
            self.assertEqual(bb.discovered_flags, [flag_1])
            self.assertEqual(bb.duplicate_flags, [dup_flags[0]])
            self.assertEqual(bb.effective_correct_flags, 1)
            self.assertEqual(bb.effective_total_flags, 3)
            self.assertEqual(bb.remaining_flags, 2)
            self.assertEqual(bb.last_progress_step, 5)
            self.assertEqual(len(bb.verified_only()), verified_count_after_first)

            # 3) Resubmitting the same cached duplicate string must short-circuit locally (0 HTTP)
            req_before = len(submit_requests)
            res_dup_cached = await tool.execute(answer=dup_flags[0])
            self.assertTrue(res_dup_cached.ok)
            self.assertIn("[409 重复槽位·非新进度]", res_dup_cached.summary)
            self.assertEqual(len(submit_requests), req_before)

        # 4) Flood 34 more distinct 409 duplicate strings via Blackboard ledger directly -> capped at 30, 0 inflation
        for idx, df in enumerate(dup_flags[1:], start=13):
            dup_res = SubmitResult(
                accepted=True,
                challenge_completed=False,
                score_delta=0.0,
                is_duplicate=True,
                correct_flag_count=1,
                total_flag_count=3,
                flag_index=0,
                message="Duplicate flag (already accepted)",
            )
            self.assertFalse(dup_res.is_new_flag_accepted)
            changed = bb.record_flag_submission_result(df, dup_res, step=idx)
            self.assertFalse(changed)

        self.assertEqual(bb.discovered_flags, [flag_1])
        self.assertEqual(bb.effective_correct_flags, 1)
        self.assertEqual(bb.effective_total_flags, 3)
        self.assertEqual(bb.remaining_flags, 2)
        self.assertEqual(len(bb.duplicate_flags), 30)
        self.assertEqual(bb.duplicate_flags[-1], dup_flags[-1])
        self.assertEqual(bb.last_progress_step, 5)
        self.assertEqual(len(bb.verified_only()), verified_count_after_first)

        # 5) Snapshot markdown & LedgerQueryTool reflect authoritative 1/3 progress without inflation
        snap = bb.to_snapshot_markdown()
        self.assertIn("**已验收 Flag（勿重提）**", snap)
        self.assertIn("权威进度 1/3", snap)
        self.assertIn("仍缺 2", snap)

        ledger = LedgerQueryTool()
        with scoped_tool_context("B-02::gen=1"):
            ledger.bind_blackboard(bb)
            qres = await ledger.execute(section="flags")
            self.assertTrue(qres.ok)
            self.assertIn("Flags 1/3", qres.summary)
            self.assertIn("remaining=2", qres.summary)
            self.assertIn("duplicates=30", qres.summary)

    async def test_orchestrator_partial_multi_flag_priority_preserved_after_ttl_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws)

            spec_partial = ChallengeSpec(
                challenge_id="B-01",
                title="Partial Multi-Flag Target",
                description="4-flag lateral target",
                category="pentest_lateral_cloud",
                points=400,
                total_flags=4,
                correct_flags=1,
            )
            spec_other = ChallengeSpec(
                challenge_id="A-99",
                title="High Points Unsolved Web",
                description="1-flag web target",
                category="web",
                points=900,
                total_flags=1,
                correct_flags=0,
            )
            spec_zero_multi = ChallengeSpec(
                challenge_id="B-09",
                title="Unsolved Multi-Flag",
                description="4-flag lateral target with 0 progress",
                category="pentest_lateral_cloud",
                points=600,
                total_flags=4,
                correct_flags=0,
            )
            spec_platform_only = ChallengeSpec(
                challenge_id="B-10",
                title="Platform Synced Progress",
                description="Platform already reports 1/3 solved before local checkpoint",
                category="pentest_lateral_cloud",
                points=300,
                total_flags=3,
                correct_flags=1,
            )

            adapter = MockAdapter(
                challenges=[
                    MockChallengeRecord(spec=spec_partial, flags=[f"flag{{p_{i}}}" for i in range(4)]),
                    MockChallengeRecord(spec=spec_other, flag="flag{a_99}"),
                    MockChallengeRecord(spec=spec_zero_multi, flags=[f"flag{{z_{i}}}" for i in range(4)]),
                    MockChallengeRecord(spec=spec_platform_only, flags=[f"flag{{s_{i}}}" for i in range(3)]),
                ]
            )
            router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=router,
                tools=[MockTool()],
                budget=BudgetTracker(),
            )

            for s in (spec_partial, spec_other, spec_zero_multi, spec_platform_only):
                orch.state.manifest.task_coverage[s.challenge_id] = TaskCoverage(
                    run_id=orch.logger.run_id,
                    task_id=s.challenge_id,
                    confirmed_start_count=1,
                    start_count=1,
                )

            # Seed B-01 with 1 real accepted flag + 5 409 TTL-rotated duplicates
            bb_partial = Blackboard(challenge_id="B-01", category="pentest_lateral_cloud")
            bb_partial.sync_platform_flag_progress(correct_flags=1, total_flags=4)
            bb_partial.record_flag_submission_result(
                "flag{p_0}",
                SubmitResult(
                    accepted=True,
                    challenge_completed=False,
                    score_delta=100.0,
                    is_duplicate=False,
                    correct_flag_count=1,
                    total_flag_count=4,
                    flag_index=0,
                    message="Accepted 1/4",
                ),
                step=4,
            )
            for k in range(5):
                bb_partial.record_flag_submission_result(
                    f"flag{{p_0_ttl_dup_{k}}}",
                    SubmitResult(
                        accepted=True,
                        challenge_completed=False,
                        score_delta=0.0,
                        is_duplicate=True,
                        correct_flag_count=1,
                        total_flag_count=4,
                        flag_index=0,
                        message="Duplicate flag (already accepted)",
                    ),
                    step=10 + k,
                )
            self.assertEqual(bb_partial.effective_correct_flags, 1)
            self.assertEqual(bb_partial.effective_total_flags, 4)
            self.assertEqual(bb_partial.remaining_flags, 3)

            cp_partial = ChallengeCheckpoint(
                challenge_id="B-01",
                blackboard=bb_partial,
                multi_flag_detected=True,
                pre_recon_done=True,
                bootstrapped=True,
            )
            orch.checkpoints.save_challenge_state("B-01", cp_partial)

            # Seed A-99 with high points and interactive verified facts, but 0 flags
            bb_other = Blackboard(challenge_id="A-99", category="web")
            bb_other.add_fact("Found SQLi", evidence="error-based", evidence_refs=["tool:http:1"], step=2, state="verified")
            bb_other.add_fact("Found admin route", evidence="200", evidence_refs=["tool:http:2"], step=3, state="verified")
            orch.checkpoints.save_challenge_state(
                "A-99",
                ChallengeCheckpoint(challenge_id="A-99", blackboard=bb_other, pre_recon_done=True, bootstrapped=True),
            )

            # Even when B-01 has 1 more slice than A-99, partial-multi priority (1-slice bonus) keeps B-01 first!
            orch.state.slice_count["B-01"] = 2
            orch.state.slice_count["A-99"] = 1
            orch.state.slice_count["B-09"] = 1

            ranked_revisit = orch._rank_challenges(
                [spec_other, spec_zero_multi, spec_partial],
                phase="attack",
                stalled_ids=set(),
                scouted_ids=set(),
                macro_stage="revisit",
            )
            self.assertEqual(ranked_revisit[0].challenge_id, "B-01")

            ranked_closing = orch._rank_challenges(
                [spec_other, spec_zero_multi, spec_partial],
                phase="endgame",
                stalled_ids=set(),
                scouted_ids=set(),
                macro_stage="closing",
            )
            self.assertEqual(ranked_closing[0].challenge_id, "B-01")

            # B-10 has no local checkpoint yet, but platform reports correct_flags=1 -> NOT zero-signal!
            self.assertFalse(orch._is_zero_signal_challenge(spec_platform_only))
            self.assertFalse(orch._is_zero_signal_challenge(spec_partial))

            # Manifest observability must report authoritative flags=1, total_flags=4 (not inflated to 6!)
            orch._refresh_manifest_observability()
            b01_summary = orch.state.manifest.per_challenge_summary["B-01"]
            self.assertEqual(b01_summary["flags"], 1)
            self.assertEqual(b01_summary["total_flags"], 4)

    async def test_submit_result_authoritative_counts_tsecbench_and_mock(self) -> None:
        # 1) SubmitResult.is_new_flag_accepted heuristic & explicit flags
        r_new = SubmitResult(
            accepted=True,
            challenge_completed=False,
            score_delta=50.0,
            is_duplicate=False,
            correct_flag_count=1,
            total_flag_count=2,
            flag_index=0,
            message="ok",
        )
        self.assertTrue(r_new.is_new_flag_accepted)

        r_dup_flag = SubmitResult(
            accepted=True,
            challenge_completed=False,
            score_delta=50.0,
            is_duplicate=True,
            message="ok",
        )
        self.assertFalse(r_dup_flag.is_new_flag_accepted)

        r_dup_heuristic = SubmitResult(
            accepted=True,
            challenge_completed=False,
            score_delta=0.0,
            is_duplicate=False,
            message="Flag already accepted earlier",
        )
        self.assertFalse(r_dup_heuristic.is_new_flag_accepted)

        r_rejected = SubmitResult(accepted=False, challenge_completed=False, score_delta=0.0, message="Wrong")
        self.assertFalse(r_rejected.is_new_flag_accepted)

        # 2) MockAdapter authoritative counts, 0-based flag_index, duplicate detection, list_challenges sync
        mock_spec = ChallengeSpec(
            challenge_id="mock-mf-01",
            title="Mock Multi-Flag",
            description="2 flags",
            category="web",
            points=200,
            total_flags=2,
        )
        mock_adapter = MockAdapter(
            challenges=[
                MockChallengeRecord(
                    spec=mock_spec,
                    flags=["flag{mock_alpha_001}", "flag{mock_beta_002}"],
                )
            ]
        )
        initial_list = await mock_adapter.list_challenges()
        self.assertEqual(initial_list[0].correct_flags, 0)
        self.assertEqual(initial_list[0].total_flags, 2)

        res_wrong = await mock_adapter.submit_answer("mock-mf-01", "flag{wrong_guess_999}")
        self.assertFalse(res_wrong.accepted)
        self.assertFalse(res_wrong.is_duplicate)
        self.assertFalse(res_wrong.is_new_flag_accepted)
        self.assertEqual(res_wrong.correct_flag_count, 0)
        self.assertEqual(res_wrong.total_flag_count, 2)
        self.assertIsNone(res_wrong.flag_index)

        # Submit second flag first to verify exact 0-based index=1
        res_f2 = await mock_adapter.submit_answer("mock-mf-01", "flag{mock_beta_002}")
        self.assertTrue(res_f2.accepted)
        self.assertFalse(res_f2.challenge_completed)
        self.assertFalse(res_f2.is_duplicate)
        self.assertTrue(res_f2.is_new_flag_accepted)
        self.assertEqual(res_f2.correct_flag_count, 1)
        self.assertEqual(res_f2.total_flag_count, 2)
        self.assertEqual(res_f2.flag_index, 1)

        mid_list = await mock_adapter.list_challenges()
        self.assertEqual(mid_list[0].correct_flags, 1)

        res_f2_dup = await mock_adapter.submit_answer("mock-mf-01", "flag{mock_beta_002}")
        self.assertTrue(res_f2_dup.accepted)
        self.assertFalse(res_f2_dup.challenge_completed)
        self.assertTrue(res_f2_dup.is_duplicate)
        self.assertFalse(res_f2_dup.is_new_flag_accepted)
        self.assertEqual(res_f2_dup.score_delta, 0.0)
        self.assertEqual(res_f2_dup.correct_flag_count, 1)
        self.assertEqual(res_f2_dup.total_flag_count, 2)
        self.assertEqual(res_f2_dup.flag_index, 1)

        res_f1 = await mock_adapter.submit_answer("mock-mf-01", "flag{mock_alpha_001}")
        self.assertTrue(res_f1.accepted)
        self.assertTrue(res_f1.challenge_completed)
        self.assertFalse(res_f1.is_duplicate)
        self.assertTrue(res_f1.is_new_flag_accepted)
        self.assertEqual(res_f1.correct_flag_count, 2)
        self.assertEqual(res_f1.total_flag_count, 2)
        self.assertEqual(res_f1.flag_index, 0)

        done_list = await mock_adapter.list_challenges()
        self.assertEqual(done_list[0].correct_flags, 2)
        self.assertTrue(done_list[0].solved)

        # 3) TSecBenchAdapter authoritative counts, alias parsing, 409 backfill & completion derivation
        async def tsec_handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/openapi/v1/challenges":
                return httpx.Response(
                    200,
                    json={
                        "challenges": [
                            {
                                "unique_code": "D-02",
                                "title": "Cloud Multi",
                                "description": "2-flag cloud target",
                                "flag_count": 2,
                                "solved_flag_count": 1,
                            }
                        ]
                    },
                )
            if req.url.path == "/openapi/v1/challenges/submit":
                body = json.loads(req.content.decode("utf-8"))
                ans = body["flag"]
                if ans == "flag{dup_before_done}":
                    # 409 without counts -> must backfill (1, 2) from list_challenges cache -> completed=False
                    return httpx.Response(409, json={"code": "duplicate", "message": "already submitted"})
                if ans == "flag{final_slot}":
                    return httpx.Response(
                        200,
                        json={
                            "correct": True,
                            "awarded": 150.0,
                            "correct_flags": 2,
                            "total_flags": 2,
                            "matched_flag_index": 1,
                        },
                    )
                if ans == "flag{dup_after_done}":
                    # 409 without counts -> must backfill (2, 2) from previous 200 -> completed=True
                    return httpx.Response(409, json={"code": "duplicate", "message": "already completed"})
                return httpx.Response(200, json={"correct": False, "correct_flag_count": 1, "total_flag_count": 2})
            return httpx.Response(404)

        tsec = TSecBenchAdapter(
            "http://tsec.local",
            token="tok",
            hint_mode="disabled",
            transport=httpx.MockTransport(tsec_handler),
        )
        tsec_specs = await tsec.list_challenges()
        self.assertEqual(tsec_specs[0].correct_flags, 1)
        self.assertEqual(tsec_specs[0].total_flags, 2)

        t_dup1 = await tsec.submit_answer("D-02", "flag{dup_before_done}")
        self.assertTrue(t_dup1.accepted)
        self.assertTrue(t_dup1.is_duplicate)
        self.assertFalse(t_dup1.is_new_flag_accepted)
        self.assertFalse(t_dup1.challenge_completed)
        self.assertEqual(t_dup1.correct_flag_count, 1)
        self.assertEqual(t_dup1.total_flag_count, 2)

        t_fin = await tsec.submit_answer("D-02", "flag{final_slot}")
        self.assertTrue(t_fin.accepted)
        self.assertTrue(t_fin.challenge_completed)
        self.assertFalse(t_fin.is_duplicate)
        self.assertTrue(t_fin.is_new_flag_accepted)
        self.assertEqual(t_fin.correct_flag_count, 2)
        self.assertEqual(t_fin.total_flag_count, 2)
        self.assertEqual(t_fin.flag_index, 1)

        t_dup2 = await tsec.submit_answer("D-02", "flag{dup_after_done}")
        self.assertTrue(t_dup2.accepted)
        self.assertTrue(t_dup2.is_duplicate)
        self.assertFalse(t_dup2.is_new_flag_accepted)
        self.assertTrue(t_dup2.challenge_completed)
        self.assertEqual(t_dup2.correct_flag_count, 2)
        self.assertEqual(t_dup2.total_flag_count, 2)


if __name__ == "__main__":
    unittest.main()
