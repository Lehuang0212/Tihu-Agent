"""Verification tests for Tihu-Agent v0.4.1 fixes (IP retargeting, coverage continuation, deep_single, P0 metering, P1 finality)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAPIError
from tihu_agent.core.blackboard import Blackboard, filter_stale_host_items, shorten_evidence_ref
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator
from tihu_agent.core.solver_loop import SolverLoop
from tihu_agent.tools.base import BaseTool, ToolResult
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import IntentTicket, IntentWorker


class _SequentialVaryingTool(BaseTool):
    name = "step_probe"
    description = "Returns distinct responses per step to test multi-step deep_single continuation."
    parameters_schema = {
        "type": "object",
        "properties": {"step_hint": {"type": "string"}},
        "required": ["step_hint"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        hint = str(kwargs.get("step_hint", ""))
        return ToolResult(ok=True, summary=f"probe_stage_ok:{hint}")


class TestV041Fixes(unittest.IsolatedAsyncioTestCase):
    def _make_settings(self, tmp: Path) -> Settings:
        s = Settings(workspace_dir=tmp)
        s.llm.api_key = "test-v041-key"
        s.ensure_directories()
        return s

    async def test_old_ip_ghost_retargeting_on_restart_and_avoid_list_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.solver_mode = "cairn"

            bb = Blackboard(challenge_id="xben-061-24", category="web")
            bb.add_fact(
                "Login form at http://10.0.175.122:80/login",
                evidence="Found on 10.0.175.122:80",
                evidence_refs=["log:http_1.log"],
                step=1,
            )
            bb.upsert_target(
                "http://10.0.175.122:80/admin",
                surface_type="http_route",
                target="http://10.0.175.122:80/admin",
                status="probing",
                notes="Check auth on 10.0.175.122:80",
            )
            bb.rule_out("http://10.0.175.122:80/robots.txt SQLi", reason="404 on http://10.0.175.122:80", step=2)
            # Ensure partial-prefix IP (10.0.175.12) would NOT corrupt 10.0.175.122 -> test exact digit boundary
            rewrites = bb.retarget_endpoint(["http://10.0.175.122:80"], "http://10.0.175.120:80")
            self.assertGreater(rewrites, 0)
            snap = bb.to_snapshot_markdown()
            self.assertNotIn("10.0.175.122", snap)
            self.assertIn("http://10.0.175.120:80/login", snap)
            self.assertIn("http://10.0.175.120:80/admin", snap)
            self.assertIn("http://10.0.175.120:80/robots.txt SQLi", snap)

            # Explicit stale-host avoid_list filter also strips obsolete internal container IPs
            filtered = filter_stale_host_items(
                [
                    "http://10.0.175.99:80/old_dead",
                    "http://10.0.175.120:80/current_dead",
                    "127.0.0.1 local SSRF",
                    "/relative/path SQLi",
                ],
                "http://10.0.175.120:80",
            )
            self.assertEqual(
                filtered,
                [
                    "http://10.0.175.120:80/current_dead",
                    "127.0.0.1 local SSRF",
                    "/relative/path SQLi",
                ],
            )

    def test_blackboard_short_ref_and_priority_preserving_snapshot(self) -> None:
        self.assertEqual(shorten_evidence_ref("log:/app/workspace_data/logs/http_client_20261214_1234.log"), "log:http_client_20261214_1234.log")

        bb = Blackboard(challenge_id="trim-01", category="web")
        for i in range(30):
            bb.add_fact(
                f"Verbose discovered path #{i} payload response pattern " + ("X" * 180),
                evidence=f"Observed long response snippet #{i} " + ("Y" * 100),
                evidence_refs=[
                    "log:/app/workspace_data/logs/http_client_very_long_prefix_001.log",
                    "log:/app/workspace_data/logs/http_client_very_long_prefix_002.log",
                ],
                step=i + 1,
                state="verified",
            )
            bb.add_artifact(f"/app/workspace_data/logs/artifact_log_{i}.log")
        bb.upsert_target("/critical_admin", surface_type="http_route", target="/critical_admin", status="probing")
        bb.rule_out("/static_dead_end", reason="404 verified dead")
        bb.unlocked_hints.append("Check X-Custom-Bypass header")

        snap = bb.to_snapshot_markdown(max_chars=6000)
        self.assertLessEqual(len(snap), 6000)
        # Never cut off Attack Surface, Ruled Out, or Unlocked Hints!
        self.assertIn("/critical_admin", snap)
        self.assertIn("/static_dead_end", snap)
        self.assertIn("Check X-Custom-Bypass header", snap)
        self.assertNotIn("/app/workspace_data/logs/", snap)
        self.assertIn("[ref:log:http_client_very_long_prefix_001.log+1]", snap)

    async def test_coverage_continues_round2_in_place_on_signal_and_stops_if_silent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            settings.budget.coverage_continue_on_signal = True
            settings.budget.coverage_max_rounds_if_promising = 2
            settings.budget.bootstrap_max_steps = 1

            class TrackAdapter(MockAdapter):
                def __init__(self) -> None:
                    super().__init__(
                        challenges=[
                            MockChallengeRecord(
                                spec=ChallengeSpec(challenge_id="cov-sig-01", title="Promising", description="Desc", category="web"),
                                flag="flag{cov_round2_solved}",
                            )
                        ]
                    )
                    self.starts = 0
                    self.closes = 0

                async def start_challenge(self, cid: str):
                    self.starts += 1
                    return await super().start_challenge(cid)

                async def close_challenge(self, cid: str):
                    self.closes += 1
                    return await super().close_challenge(cid)

            adapter = TrackAdapter()
            mock_tool = MockTool(target_responses={"exploit:cov-sig-01": "round2 flag{cov_round2_solved}"})
            reasoner_round = 0

            def handler(req: httpx.Request) -> httpx.Response:
                nonlocal reasoner_round
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                sys_txt = msgs[0]["content"]
                user_txt = msgs[1]["content"]
                tools = body.get("tools") or []
                tool_msgs = [m for m in msgs if m.get("role") == "tool"]

                if not tools and "Reasoner" in sys_txt:
                    self.assertIn("【语言要求】", user_txt)
                    reasoner_round += 1
                    if reasoner_round == 1:
                        dec = {
                            "execution_mode": "parallel",
                            "intents": [{"intent_id": "w_r1", "goal": "探测 /admin", "target_surface": "/admin", "max_steps": 3}],
                            "reason_note": "首轮探测",
                        }
                    else:
                        dec = {
                            "execution_mode": "deep_single",
                            "intents": [{"intent_id": "w_r2", "goal": "利用 /admin 拿 Flag", "target_surface": "/admin", "max_steps": 8}],
                            "reason_note": "首轮发现线索，原地续打第二轮",
                        }
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps(dec)}}], "usage": {"prompt_tokens": 200, "completion_tokens": 50, "prompt_tokens_details": {"cached_tokens": 100}}})

                if "## 探索工单（Intent Ticket）" in user_txt:
                    self.assertIn("【语言要求】", user_txt)
                    if "w_r1" in user_txt:
                        if len(tool_msgs) == 0:
                            tc = {"id": "c1", "type": "function", "function": {"name": "mock_probe", "arguments": json.dumps({"action": "probe", "target": "/admin"})}}
                        else:
                            tc = {
                                "id": "c2",
                                "type": "function",
                                "function": {
                                    "name": "submit_observation",
                                    "arguments": json.dumps({"summary": "发现管理端 /admin", "discovered_facts": [{"statement": "/admin 存在管理口", "evidence": "probe ok"}]}),
                                },
                            }
                    else:
                        if len(tool_msgs) == 0:
                            tc = {"id": "c3", "type": "function", "function": {"name": "mock_probe", "arguments": json.dumps({"action": "exploit", "target": "cov-sig-01"})}}
                        else:
                            tc = {
                                "id": "c4",
                                "type": "function",
                                "function": {
                                    "name": "submit_observation",
                                    "arguments": json.dumps({"summary": "提取到 Flag", "candidate_flags": ["flag{cov_round2_solved}"]}),
                                },
                            }
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 200, "completion_tokens": 30, "prompt_tokens_details": {"cached_tokens": 100}}})

                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "Bootstrap ok"}}], "usage": {"prompt_tokens": 100, "completion_tokens": 10}})

            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[mock_tool],
            )
            state = await orch.run(max_cycles=1)
            self.assertEqual(state.solved_ids, ["cov-sig-01"])
            # Solved on Round 2 IN PLACE with ONLY ONE start_challenge and ONE close_challenge!
            self.assertEqual(adapter.starts, 1)
            self.assertEqual(adapter.closes, 1)
            self.assertEqual(reasoner_round, 2)

    async def test_deep_single_runs_9_distinct_steps_and_blocks_placeholder_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            self.assertGreaterEqual(settings.budget.intent_worker_max_steps, 10)
            worker_calls = 0

            def handler(req: httpx.Request) -> httpx.Response:
                nonlocal worker_calls
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                tool_msgs = [m for m in msgs if m.get("role") == "tool"]
                worker_calls += 1
                step_num = len(tool_msgs) + 1
                if step_num <= 8:
                    tc = {
                        "id": f"ds_{step_num}",
                        "type": "function",
                        "function": {"name": "step_probe", "arguments": json.dumps({"step_hint": f"stage_{step_num}"})},
                    }
                else:
                    tc = {
                        "id": "ds_done",
                        "type": "function",
                        "function": {
                            "name": "submit_observation",
                            "arguments": json.dumps(
                                {
                                    "summary": "Completed 8-step deep chain cleanly",
                                    "candidate_flags": ["flag{example}", "flag{real_8step_flag}"],
                                }
                            ),
                        },
                    }
                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 20, "prompt_tokens_details": {"cached_tokens": 50}}})

            worker = IntentWorker(
                settings=settings,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[_SequentialVaryingTool()],
                budget=BudgetTracker(),
            )
            spec = ChallengeSpec(challenge_id="ds-01", title="Deep Chain", description="Multi step", category="web")
            obs = await worker.run_intent(
                challenge=spec,
                skill_content="## Skill",
                ticket=IntentTicket(intent_id="deep1", goal="8-step XSS bypass chain", max_steps=10),
                execution_mode="deep_single",
            )
            self.assertEqual(obs.steps_used, 9)
            self.assertEqual(obs.tool_calls_count, 9)

            # Verification gate rejects placeholder "flag{example}" even if somehow observed in snippet
            obs.observed_tool_snippets.append("example snippet flag{example}")
            solver = SolverLoop(
                settings=settings,
                adapter=MockAdapter(),
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[_SequentialVaryingTool()],
                budget=BudgetTracker(),
                evolution=EvolutionMemory(settings.evolution_db_dir),
                checkpoints=CheckpointManager(settings.checkpoints_dir),
                logger=TraceLogger(settings.logs_dir),
            )
            self.assertFalse(await solver._verify_flag_candidate(challenge=spec, flag_str="flag{example}", obs=obs))
            self.assertFalse(await solver._verify_flag_candidate(challenge=spec, flag_str="flag{test}", obs=obs))

    async def test_p0_1_2_3_metering_started_at_sqlite_cost_and_partial_usage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            store = EvidenceStore(settings.sqlite_db_path)
            budget = BudgetTracker()

            async def slow_handler(req: httpx.Request) -> httpx.Response:
                body = json.loads(req.content.decode("utf-8"))
                marker = body["messages"][0]["content"]
                await asyncio.sleep(0.085)  # 85ms delay for P0-1 timestamp test
                if marker == "PARTIAL_OUT_MISSING":
                    usage = {"prompt_tokens": 1000}
                elif marker == "UPPER_BOUND_NO_CACHE":
                    usage = {"prompt_tokens": 1000, "completion_tokens": 100}
                elif marker == "OBSERVED_FULL":
                    usage = {"prompt_tokens": 1000, "completion_tokens": 100, "prompt_tokens_details": {"cached_tokens": 800}}
                else:
                    usage = None
                resp_json: dict[str, Any] = {
                    "choices": [{"message": {"role": "assistant", "content": "ok"}}]
                }
                if usage is not None:
                    resp_json["usage"] = usage
                return httpx.Response(200, json=resp_json)

            router = LLMRouter(
                settings,
                transport=httpx.MockTransport(slow_handler),
                on_receipt=store.record_receipt,
            )

            # P0-1 + P0-2: OBSERVED_FULL under 85ms latency
            t_before = datetime.now(timezone.utc)
            resp_obs = await router.chat(
                tier="fast",
                messages=[{"role": "system", "content": "OBSERVED_FULL"}],
                scope_key="r1:c1",
            )
            t_after = datetime.now(timezone.utc)
            rec_obs = resp_obs.receipts[0]
            # started_at recorded BEFORE HTTP request (NOT ~85ms later!)
            self.assertLess((rec_obs.started_at - t_before).total_seconds(), 0.03)
            self.assertIsNotNone(rec_obs.finished_at)
            self.assertGreaterEqual((rec_obs.finished_at - rec_obs.started_at).total_seconds(), 0.075)
            self.assertGreaterEqual(rec_obs.elapsed_ms, 75.0)
            self.assertTrue(rec_obs.input_known)
            self.assertTrue(rec_obs.output_known)
            self.assertTrue(rec_obs.cache_known)
            self.assertEqual(rec_obs.cost_estimate_basis, "observed")
            self.assertIsNotNone(rec_obs.cost_usd)

            # P0-2: DB cost_usd MUST NOT be NULL when on_receipt fired before budget.record_receipt!
            db_rows = store.load_receipts("r1:c1")
            self.assertEqual(len(db_rows), 1)
            self.assertIsNotNone(db_rows[0].cost_usd)

            accepted1, cost1 = budget.record_receipt(settings, rec_obs, challenge_id="c1", tier="fast")
            self.assertTrue(accepted1)
            self.assertAlmostEqual(float(cost1 or 0.0), float(db_rows[0].cost_usd or 0.0), places=8)

            # Replay exact same attempt_id twice -> DB and memory remain completely invariant!
            self.assertFalse(store.record_receipt(rec_obs))
            accepted2, cost2 = budget.record_receipt(settings, rec_obs, challenge_id="c1", tier="fast")
            self.assertFalse(accepted2)
            self.assertEqual(cost2, 0.0)
            self.assertEqual(budget.ledger.duplicate_ignored_count, 1)
            self.assertEqual(len(store.load_receipts("r1:c1")), 1)

            # P0-3: Missing completion_tokens -> partial, usage_known=False, cost_usd=None (never silent bill!)
            resp_part = await router.chat(
                tier="fast",
                messages=[{"role": "system", "content": "PARTIAL_OUT_MISSING"}],
                scope_key="r1:c2",
            )
            rec_part = resp_part.receipts[0]
            self.assertTrue(rec_part.input_known)
            self.assertFalse(rec_part.output_known)
            self.assertFalse(rec_part.usage_known)
            self.assertEqual(rec_part.cost_estimate_basis, "partial")
            self.assertIsNone(rec_part.cost_usd)
            budget.record_receipt(settings, rec_part, challenge_id="c2", tier="fast")
            self.assertEqual(budget.partial_usage_calls, 1)

            # P0-3: Input + output without cache -> upper_bound, cache_known=False
            resp_ub = await router.chat(
                tier="fast",
                messages=[{"role": "system", "content": "UPPER_BOUND_NO_CACHE"}],
                scope_key="r1:c3",
            )
            rec_ub = resp_ub.receipts[0]
            self.assertTrue(rec_ub.input_known)
            self.assertTrue(rec_ub.output_known)
            self.assertFalse(rec_ub.cache_known)
            self.assertEqual(rec_ub.cost_estimate_basis, "upper_bound")
            self.assertIsNotNone(rec_ub.cost_usd)

    async def test_p1_lifecycle_separation_and_full_catalog_finality(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._make_settings(Path(tmp))
            records = [
                MockChallengeRecord(spec=ChallengeSpec(challenge_id="fail-start", title="Failing Start", description="D", category="web", points=500), flag="flag{1}"),
                MockChallengeRecord(spec=ChallengeSpec(challenge_id="fail-close", title="Failing Close", description="D", category="web", points=200), flag="flag{2}"),
                MockChallengeRecord(spec=ChallengeSpec(challenge_id="never-run", title="Unreached", description="D", category="web", points=100), flag="flag{3}"),
            ]

            class LifecycleFailAdapter(MockAdapter):
                def __init__(self) -> None:
                    super().__init__(challenges=records)

                async def start_challenge(self, cid: str):
                    if cid == "fail-start":
                        raise TSecBenchAPIError(503, "down", "Start rejected", "http://x/start", "{}")
                    return await super().start_challenge(cid)

                async def close_challenge(self, cid: str) -> None:
                    if cid == "fail-close":
                        raise TSecBenchAPIError(500, "close_err", "Close lost", "http://x/close", "{}")
                    await super().close_challenge(cid)

            adapter = LifecycleFailAdapter()

            def handler(req: httpx.Request) -> httpx.Response:
                body = json.loads(req.content.decode("utf-8"))
                msgs = body["messages"]
                tools = body.get("tools") or []
                if not tools and "Reasoner" in msgs[0]["content"]:
                    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": json.dumps({"stop_challenge": True, "reason_note": "halt"})}}], "usage": {"prompt_tokens": 50, "completion_tokens": 20}})
                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "done"}}], "usage": {"prompt_tokens": 50, "completion_tokens": 10}})

            orch = Orchestrator(
                settings=settings,
                adapter=adapter,
                llm_router=LLMRouter(settings, transport=httpx.MockTransport(handler)),
                tools=[MockTool()],
            )
            state = await orch.run(max_cycles=2)

            cov_start_fail = state.manifest.task_coverage["fail-start"]
            self.assertEqual(cov_start_fail.dispatch_count, 1)
            self.assertEqual(cov_start_fail.confirmed_start_count, 0)
            self.assertIsNone(cov_start_fail.first_start)

            cov_close_fail = state.manifest.task_coverage["fail-close"]
            self.assertEqual(cov_close_fail.confirmed_start_count, 1)
            self.assertGreaterEqual(cov_close_fail.close_requested_count, 1)
            self.assertEqual(cov_close_fail.close_confirmed_count, 0)
            self.assertIs(cov_close_fail.close_confirmed, False)

            cov_unreached = state.manifest.task_coverage["never-run"]
            self.assertEqual(cov_unreached.result_state, "not_started")
            self.assertTrue(bool(cov_unreached.absence_reason))

            self.assertTrue(state.manifest.record_complete)
            self.assertEqual(state.manifest.corpus_version, settings.corpus_version)
            self.assertGreater(state.manifest.last_event_seq, 0)
            self.assertEqual(state.manifest.config_summary["solver_mode"], "cairn")


if __name__ == "__main__":
    unittest.main()
