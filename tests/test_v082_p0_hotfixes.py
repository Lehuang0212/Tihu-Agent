"""Comprehensive regression tests for Tihu-Agent v0.8.2 P0 hotfixes & guardrails."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import (
    ChallengeInstance,
    ChallengeSpec,
    HintInfo,
    PlatformAdapter,
    SubmitResult,
)
from tihu_agent.adapters.mock_adapter import MockAdapter, MockChallengeRecord
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAdapter
from tihu_agent.core.blackboard import AuthSessionRecord, Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.orchestrator import Orchestrator, OrchestratorState
from tihu_agent.core.resource_state import TaskCoverage
from tihu_agent.core.solver_loop import (
    ChallengeCheckpoint,
    SolveOutcome,
    SolverLoop,
    SubmitFlagTool,
    _SolverRuntimeContext,
)
from tihu_agent.evaluation import docs_index as docs_index_mod
from tihu_agent.tools.base import ToolResult, run_subprocess_safe
from tihu_agent.tools.bash_tool import BashTool
from tihu_agent.tools.binary_tool import BinaryTool
from tihu_agent.tools.code_tool import CodeTool
from tihu_agent.tools.docs_tool import DocsSearchTool
from tihu_agent.tools.mock_tool import MockTool
from tihu_agent.tools.python_tool import PythonTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import SubagentTool, SubagentWorker

PY = sys.executable


def _make_settings(
    ws: Path,
    *,
    solver_mode: str = "continuous",
    kb_dir: Path | None = None,
) -> Settings:
    settings = Settings(_env_file=None, workspace_dir=ws)
    if kb_dir is not None:
        settings.kb_dir = kb_dir
    settings.budget.solver_mode = solver_mode  # type: ignore[assignment]
    settings.budget.max_concurrent_challenges = 1
    settings.budget.small_suite_threshold = 0
    settings.budget.max_total_cost_usd = 20.0
    settings.budget.challenge_max_cost_usd = 5.0
    settings.budget.enable_auto_rag_on_bootstrap = False
    settings.budget.enable_auto_rag_on_stagnation = False
    settings.ensure_directories()
    return settings


def _make_solver(
    settings: Settings,
    adapter: PlatformAdapter,
    handler: Any,
    *,
    tools: list[Any] | None = None,
    budget: BudgetTracker | None = None,
    logger: TraceLogger | None = None,
) -> tuple[SolverLoop, TraceLogger, BudgetTracker]:
    store = EvidenceStore(settings.sqlite_db_path)
    used_budget = budget or BudgetTracker()
    used_logger = logger or TraceLogger(settings.logs_dir)
    router = LLMRouter(
        settings,
        transport=httpx.MockTransport(handler),
        on_receipt=store.record_receipt,
    )
    solver = SolverLoop(
        settings=settings,
        adapter=adapter,
        llm_router=router,
        tools=tools if tools is not None else [MockTool()],
        budget=used_budget,
        evolution=EvolutionMemory(settings.evolution_db_dir, evidence_store=store),
        checkpoints=CheckpointManager(settings.checkpoints_dir),
        logger=used_logger,
        evidence_store=store,
    )
    return solver, used_logger, used_budget


def _is_supervisor_request(body: dict[str, Any]) -> bool:
    msgs = body.get("messages") or []
    tools = body.get("tools") or []
    if tools or not msgs:
        return False
    sys_txt = str(msgs[0].get("content") or "")
    return ("只读状态督导" in sys_txt) or ("Supervisor" in sys_txt)


class _StreamBudgetPauseAdapter(PlatformAdapter):
    """Stream adapter whose Wave 1 hits budget_paused and Wave 2 arrives afterwards."""

    def __init__(self) -> None:
        self.wave1_done = False
        self.wave2_unlocked = False
        self.wave2_solved = False
        self.list_polls = 0
        self.transient_404_injected = False
        self.started: list[str] = []
        self.closed: list[str] = []

    async def list_challenges(self) -> list[ChallengeSpec]:
        self.list_polls += 1
        if not self.wave1_done:
            return [
                ChallengeSpec(
                    challenge_id="stream-01",
                    title="Stream Wave 1",
                    description="Will hit budget_paused",
                    category="web",
                    difficulty="medium",
                    points=200,
                    target_url="http://127.0.0.1:19901",
                    solved=False,
                )
            ]
        if not self.transient_404_injected:
            self.transient_404_injected = True
            return []
        self.wave2_unlocked = True
        return [
            ChallengeSpec(
                challenge_id="stream-02",
                title="Stream Wave 2",
                description="Second wave target after Wave 1 budget pause",
                category="web",
                difficulty="medium",
                points=200,
                target_url="http://127.0.0.1:19902",
                solved=self.wave2_solved,
            )
        ]

    async def is_waiting_for_next_challenge(self) -> bool:
        return self.wave1_done and not self.wave2_unlocked

    async def is_stream_finished(self) -> bool:
        return self.wave1_done and self.wave2_unlocked and self.wave2_solved

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        self.started.append(challenge_id)
        port = 19901 if challenge_id == "stream-01" else 19902
        return ChallengeInstance(
            challenge_id=challenge_id,
            instance_id=f"inst-{challenge_id}",
            target_url=f"http://127.0.0.1:{port}",
        )

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        if challenge_id == "stream-02" and answer == "flag{stream_wave2_ok}":
            self.wave2_solved = True
            return SubmitResult(
                accepted=True,
                challenge_completed=True,
                score_delta=200.0,
                message="Wave 2 solved",
            )
        return SubmitResult(accepted=False, challenge_completed=False, message="Wrong")

    async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
        return None

    async def unlock_hint(self, challenge_id: str) -> str:
        return ""

    async def close_challenge(self, challenge_id: str) -> None:
        self.closed.append(challenge_id)

    async def poll_injected_message(self) -> str | None:
        return None


class TestV082P0Hotfixes(unittest.IsolatedAsyncioTestCase):
    # ------------------------------------------------------------------
    # 1. P0-1: Supervisor #2 guidance is NOT immediately discarded
    # ------------------------------------------------------------------
    async def test_continuous_supervisor_2_not_discarded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.continuous_stagnant_supervisor_steps = 3
            settings.budget.continuous_max_supervisor_reviews = 2
            settings.budget.continuous_min_steps_before_stop = 0
            settings.budget.continuous_max_steps_per_slice = 30
            if hasattr(settings.budget, "continuous_supervisor_grace_steps"):
                settings.budget.continuous_supervisor_grace_steps = 2  # type: ignore[attr-defined]

            spec = ChallengeSpec(
                challenge_id="A-821",
                title="Supervisor Two Guidance Test",
                description="Unique target description marker ALPHA_DESC_821",
                category="web",
                target_url="http://10.0.8.21:8080",
            )
            real_flag = "flag{sup2_guidance_executed_ok}"
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag=real_flag)])

            sup_sys_prompts: list[str] = []
            sup_user_prompts: list[str] = []
            sup_calls = 0
            flash_turns = 0
            flash_saw_sup2 = False

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal sup_calls, flash_turns, flash_saw_sup2
                body = json.loads(request.content.decode("utf-8"))
                msgs = body["messages"]

                if _is_supervisor_request(body):
                    sup_calls += 1
                    sup_sys_prompts.append(str(msgs[0]["content"]))
                    sup_user_prompts.append(str(msgs[1]["content"]))
                    if sup_calls == 1:
                        # Empty response must NOT consume a supervisor review slot
                        return httpx.Response(
                            200,
                            json={
                                "choices": [{"message": {"role": "assistant", "content": ""}}],
                                "usage": {"prompt_tokens": 90, "completion_tokens": 0},
                            },
                        )
                    if sup_calls == 2:
                        text = "1) 排除旧入口\n2) 请检查 /stage1_probe"
                    else:
                        text = "1) 立即转向新入口\n2) PIVOT_TO_SOLVE_SUP2 并提交 Flag"
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": text}}],
                            "usage": {"prompt_tokens": 110, "completion_tokens": 30},
                        },
                    )

                flash_turns += 1
                all_user_txt = "\n".join(str(m.get("content") or "") for m in msgs if m.get("role") == "user")
                if "PIVOT_TO_SOLVE_SUP2" in all_user_txt:
                    flash_saw_sup2 = True
                    tc = {
                        "id": f"tc_solve_{flash_turns}",
                        "type": "function",
                        "function": {"name": "submit_flag", "arguments": json.dumps({"answer": real_flag})},
                    }
                else:
                    tc = {
                        "id": f"tc_probe_{flash_turns}",
                        "type": "function",
                        "function": {
                            "name": "mock_probe",
                            "arguments": json.dumps({"action": "inspect", "target": f"/step_{flash_turns}"}),
                        },
                    }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 220 + flash_turns * 10, "completion_tokens": 25},
                    },
                )

            solver, _logger, _budget = _make_solver(settings, adapter, handler)
            out = await solver.solve_challenge(spec, macro_stage="coverage")

            self.assertEqual(sup_calls, 3, "Empty supervisor #1 must not burn quota; valid #1 and #2 must both run")
            self.assertTrue(flash_saw_sup2, "Flash must receive Supervisor #2 guidance before any dead-end yield")
            self.assertTrue(out.solved, f"Expected solved after Supervisor #2 guidance, got {out.status}:{out.reason}")
            # Enriched supervisor context & supervisor.md anti-hallucination prompt checks
            self.assertIn("严禁脱离黑板已验证事实", sup_sys_prompts[0])
            self.assertIn("Supervisor Two Guidance Test", sup_user_prompts[0])
            self.assertIn("ALPHA_DESC_821", sup_user_prompts[0])
            self.assertIn("http://10.0.8.21:8080", sup_user_prompts[0])

    # ------------------------------------------------------------------
    # 2. P0-2: Continuous step budget decouples single-flag (>2 slices) + subagent override
    # ------------------------------------------------------------------
    async def test_continuous_step_budget_single_flag_gt_2_slices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fresh = Settings(_env_file=None, workspace_dir=ws)
            fresh.ensure_directories()

            # Default config contracts for v0.8.2
            self.assertGreaterEqual(fresh.budget.continuous_challenge_max_steps, 240)
            self.assertEqual(fresh.budget.continuous_max_steps_per_slice, 80)
            self.assertGreaterEqual(fresh.budget.continuous_supervisor_grace_steps, 5)
            self.assertGreater(
                fresh.budget.continuous_challenge_max_steps,
                2 * fresh.budget.continuous_max_steps_per_slice,
            )

            fresh.budget.solver_mode = "continuous"
            spec = ChallengeSpec(
                challenge_id="A-822",
                title="Continuous Step Budget",
                description="Single flag challenge needs > 2 slices",
                category="web",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{budget_ok}")])
            solver, logger, budget = _make_solver(
                fresh,
                adapter,
                lambda req: httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "subagent done"}}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                    },
                ),
            )

            state = ChallengeCheckpoint(
                challenge_id="A-822",
                blackboard=Blackboard(challenge_id="A-822", category="web"),
            )
            eff_single, _ = solver._effective_challenge_budget_caps(state, global_step_limit=None)
            self.assertGreaterEqual(eff_single, 240)
            self.assertGreater(eff_single, 2 * fresh.budget.continuous_max_steps_per_slice)

            state.promising_bonus_granted = True
            eff_promising, _ = solver._effective_challenge_budget_caps(state, global_step_limit=None)
            self.assertGreaterEqual(eff_promising, eff_single + fresh.budget.promising_step_bonus)

            state.multi_flag_detected = True
            eff_multi, _ = solver._effective_challenge_budget_caps(state, global_step_limit=None)
            self.assertGreaterEqual(
                eff_multi,
                int(round(fresh.budget.continuous_challenge_max_steps * fresh.budget.multi_flag_step_multiplier)),
            )

            # Subagent must honor step_limit_override when steps_used > baseline challenge_max_steps (80)
            for _ in range(95):
                budget.record_step("A-822", made_progress=True)
            can_base, _ = budget.can_continue_challenge("A-822", fresh.budget)
            self.assertFalse(can_base, "Baseline challenge_max_steps should be exceeded at 95 steps")

            worker = SubagentWorker(
                settings=fresh,
                llm_router=solver.llm_router,
                tools=[MockTool()],
                budget=budget,
                logger=logger,
            )
            sub_tool = SubagentTool(worker=worker, challenge_id_getter=lambda: "A-822")
            sub_tool.bind_step_limit_getter(lambda: eff_single)
            res = await sub_tool.execute(task="Verify endpoint response", max_steps=2)
            self.assertTrue(res.ok, f"Subagent should not be blocked at 95/240 steps: {res.summary}")
            self.assertNotEqual(res.error, "budget_exhausted")

    # ------------------------------------------------------------------
    # 3. P0-3: Continuous mode wires real tool-calling Pro Takeover
    # ------------------------------------------------------------------
    async def test_continuous_wires_pro_takeover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.pro_takeover_max_per_challenge = 2
            settings.budget.pro_takeover_min_points = 50
            settings.budget.pro_takeover_max_steps = 4
            settings.budget.pro_takeover_cooldown_steps = 5
            settings.budget.continuous_min_steps_before_stop = 0
            settings.budget.continuous_stagnant_supervisor_steps = 3
            settings.budget.continuous_max_supervisor_reviews = 1
            if hasattr(settings.budget, "continuous_supervisor_grace_steps"):
                settings.budget.continuous_supervisor_grace_steps = 2  # type: ignore[attr-defined]

            spec = ChallengeSpec(
                challenge_id="B-823",
                title="Continuous Pro Takeover",
                description="Requires Pro tool-calling takeover to break deadlock",
                category="web",
                points=300,
            )
            real_flag = "flag{continuous_pro_takeover_wired}"
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag=real_flag)])

            pro_tool_calls_seen: list[list[str]] = []

            async def handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                model = body.get("model")
                tools = body.get("tools") or []
                if model == settings.llm.pro_model and tools:
                    tool_names = [t["function"]["name"] for t in tools if isinstance(t, dict) and "function" in t]
                    pro_tool_calls_seen.append(tool_names)
                    tc = {
                        "id": "pro_submit_1",
                        "type": "function",
                        "function": {"name": "submit_flag", "arguments": json.dumps({"answer": real_flag})},
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 300, "completion_tokens": 30},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "stalled"}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 15},
                    },
                )

            solver, logger, _ = _make_solver(settings, adapter, handler)
            # Pre-seed revive_pending=True so initial_force_pro_takeover=True triggers Pro Takeover immediately
            cp = ChallengeCheckpoint(
                challenge_id="B-823",
                blackboard=Blackboard(challenge_id="B-823", category="web"),
                revive_pending=True,
                pre_recon_done=True,
                bootstrapped=True,
            )
            solver._save_checkpoint(cp)

            out = await solver.solve_challenge(spec, macro_stage="revisit")
            self.assertTrue(out.solved, f"Expected Pro Takeover to solve challenge, got {out.status}:{out.reason}")
            self.assertGreaterEqual(len(pro_tool_calls_seen), 1, "Pro model must be called WITH tools in continuous mode")
            self.assertIn("submit_flag", pro_tool_calls_seen[0])
            saved_cp = solver.checkpoints.load_challenge_state("B-823", ChallengeCheckpoint)
            self.assertIsNotNone(saved_cp)
            assert saved_cp is not None
            self.assertGreaterEqual(saved_cp.pro_takeover_used, 1)

            # Case B: Stagnation-exhausted continuous session triggers tool-calling Pro Takeover before yielding
            spec_b = ChallengeSpec(
                challenge_id="B-823b",
                title="Continuous Stagnation Pro Takeover",
                description="Triggers Pro Takeover after supervisors exhaust with zero progress",
                category="web",
                points=300,
            )
            flag_b = "flag{continuous_stagnant_pro_takeover_ok}"
            adapter_b = MockAdapter(challenges=[MockChallengeRecord(spec=spec_b, flag=flag_b)])
            settings_b = _make_settings(ws / "sub_b", solver_mode="continuous")
            settings_b.budget.pro_takeover_max_per_challenge = 2
            settings_b.budget.pro_takeover_min_points = 50
            settings_b.budget.pro_takeover_max_steps = 4
            settings_b.budget.continuous_min_steps_before_stop = 0
            settings_b.budget.continuous_stagnant_supervisor_steps = 3
            settings_b.budget.continuous_max_supervisor_reviews = 2
            settings_b.budget.continuous_supervisor_grace_steps = 2
            settings_b.budget.continuous_max_steps_per_slice = 30

            pro_takeover_b_tools: list[list[str]] = []
            flash_b_turn = 0

            async def handler_b(request: httpx.Request) -> httpx.Response:
                nonlocal flash_b_turn
                body = json.loads(request.content.decode("utf-8"))
                model = body.get("model")
                tools = body.get("tools") or []
                if _is_supervisor_request(body):
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "1) 剪枝\n2) 换新路径排查"}}],
                            "usage": {"prompt_tokens": 90, "completion_tokens": 20},
                        },
                    )
                if model == settings_b.llm.pro_model and tools:
                    pro_takeover_b_tools.append([t["function"]["name"] for t in tools if isinstance(t, dict) and "function" in t])
                    tc = {
                        "id": "pro_b_submit",
                        "type": "function",
                        "function": {"name": "submit_flag", "arguments": json.dumps({"answer": flag_b})},
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 250, "completion_tokens": 25},
                        },
                    )
                flash_b_turn += 1
                tc = {
                    "id": f"fb_{flash_b_turn}",
                    "type": "function",
                    "function": {"name": "mock_probe", "arguments": json.dumps({"action": "inspect", "target": f"/stagnant_{flash_b_turn}"})},
                }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 180, "completion_tokens": 20},
                    },
                )

            solver_b, _, _ = _make_solver(settings_b, adapter_b, handler_b)
            out_b = await solver_b.solve_challenge(spec_b, macro_stage="revisit")
            self.assertTrue(out_b.solved, f"Expected stagnation Pro Takeover to solve, got {out_b.status}:{out_b.reason}")
            self.assertGreaterEqual(len(pro_takeover_b_tools), 1)
            self.assertIn("submit_flag", pro_takeover_b_tools[0])

    # ------------------------------------------------------------------
    # 4. P0-4: Continuous no-tool nudge enabled in multi_slot_coverage (bounded)
    # ------------------------------------------------------------------
    async def test_continuous_no_tool_nudge_multi_slot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.schedule_mode = "multi_slot_coverage"
            settings.budget.continuous_min_steps_before_stop = 0
            settings.budget.continuous_max_steps_per_slice = 20

            # Case A: 2 no-tool stops nudged in multi_slot_coverage, 3rd turn calls submit_flag and solves
            spec_a = ChallengeSpec(
                challenge_id="A-824a",
                title="Multi-Slot Nudge Recovery",
                description="Recovers after no-tool nudge",
                category="web",
            )
            adapter_a = MockAdapter(challenges=[MockChallengeRecord(spec=spec_a, flag="flag{nudge_multi_slot_ok}")])
            turns_a = 0

            async def handler_a(request: httpx.Request) -> httpx.Response:
                nonlocal turns_a
                turns_a += 1
                if turns_a <= 2:
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "Thinking without tool call..."}}],
                            "usage": {"prompt_tokens": 120, "completion_tokens": 15},
                        },
                    )
                tc = {
                    "id": "tc_solve",
                    "type": "function",
                    "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{nudge_multi_slot_ok}"})},
                }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 160, "completion_tokens": 20},
                    },
                )

            solver_a, _, _ = _make_solver(settings, adapter_a, handler_a)
            out_a = await solver_a.solve_challenge(spec_a, schedule_mode="multi_slot_coverage")
            self.assertTrue(out_a.solved, f"Expected solve after multi-slot nudges, got {out_a.status}:{out_a.reason}")
            self.assertEqual(turns_a, 3)

            # Case B: Persistent no-tool stops cleanly exit after 3 nudges (4 LLM turns), never looping forever
            spec_b = ChallengeSpec(
                challenge_id="A-824b",
                title="Multi-Slot Nudge Cap",
                description="Bounded no-tool nudges",
                category="web",
            )
            adapter_b = MockAdapter(challenges=[MockChallengeRecord(spec=spec_b, flag="flag{never_found}")])
            turns_b = 0

            async def handler_b(request: httpx.Request) -> httpx.Response:
                nonlocal turns_b
                turns_b += 1
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "Still no tool call."}}],
                        "usage": {"prompt_tokens": 120, "completion_tokens": 15},
                    },
                )

            solver_b, _, _ = _make_solver(settings, adapter_b, handler_b)
            out_b = await solver_b.solve_challenge(spec_b, schedule_mode="multi_slot_coverage")
            self.assertFalse(out_b.solved)
            self.assertEqual(out_b.status, "step_slice_done")
            self.assertEqual(out_b.reason, "continuous_model_stopped")
            # Case B: Persistent no-tool stops cleanly exit after v1.0.0 R-2 cap of 2 nudges (3 LLM turns), never looping forever
            self.assertEqual(turns_b, 3, "Expected initial turn + 2 nudges (v1.0.0 R-2 cap) = 3 turns before clean yield")

    # ------------------------------------------------------------------
    # 5. P0-5: B-01 revisit wall-clock cooldown & early_thaw guard
    # ------------------------------------------------------------------
    async def test_b01_revisit_wall_clock_cooldown_and_early_thaw(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.revisit_yield_cooldown_cycles = 3

            spec = ChallengeSpec(
                challenge_id="B-01",
                title="Sole Revisit Target",
                description="Must not self-restart every 1s on repetitive_dead_end_yield",
                category="pentest_lateral_cloud",
                points=500,
                total_flags=3,
            )
            adapter = MockAdapter(
                challenges=[MockChallengeRecord(spec=spec, flags=["flag{1}", "flag{2}", "flag{3}"])]
            )
            router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
            orch = Orchestrator(settings=settings, adapter=adapter, llm_router=router, tools=[MockTool()])

            # Pre-seed B-01 as already covered once so macro_stage == "revisit" and idle_comp_cnt == 0
            orch.state.manifest.task_coverage["B-01"] = TaskCoverage(
                run_id=orch.logger.run_id,
                task_id="B-01",
                confirmed_start_count=1,
                start_count=1,
            )

            dispatches: list[str] = []
            stop_ev = asyncio.Event()

            async def fake_solve(challenge: ChallengeSpec, **kwargs: Any) -> SolveOutcome:
                dispatches.append(challenge.challenge_id)
                on_lc = kwargs.get("on_lifecycle_event")
                if on_lc:
                    on_lc("started_confirmed", True)
                    on_lc("closed", True)
                # Schedule stop shortly after first yield so wall-clock cooldown prevents immediate re-dispatch
                asyncio.get_running_loop().call_later(0.35, stop_ev.set)
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=False,
                    status="step_slice_done",
                    steps_executed=5,
                    chap_epochs=1,
                    reason="repetitive_dead_end_yield",
                    blackboard=Blackboard(challenge_id=challenge.challenge_id, category=challenge.category),
                )

            orch.solver.solve_challenge = mock.AsyncMock(side_effect=fake_solve)  # type: ignore[method-assign]
            state = await orch.run(max_cycles=5, stop_event=stop_ev)

            self.assertEqual(len(dispatches), 1, f"early_thaw must NOT bypass wall-clock cooldown! dispatches={dispatches}")
            self.assertIn("B-01", state.revisit_cooldown_until_ts)
            self.assertGreater(state.revisit_cooldown_until_ts["B-01"], time.time() + 10.0)
            self.assertGreaterEqual(state.dispatch_seq, 1)

            # Verify persisted global_state retains revisit_cooldown_until_ts and dispatch_seq
            reloaded = orch.checkpoints.load_global_state(OrchestratorState)
            self.assertIsNotNone(reloaded)
            assert reloaded is not None
            self.assertIn("B-01", reloaded.revisit_cooldown_until_ts)
            self.assertEqual(reloaded.dispatch_seq, state.dispatch_seq)

            # Verify global_* / *_reservation_exceeded budget_paused does NOT poison stalled_ids or budget_paused_ids
            settings2 = _make_settings(ws / "sub2", solver_mode="continuous")
            router2 = LLMRouter(settings2, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
            orch2 = Orchestrator(settings=settings2, adapter=adapter, llm_router=router2, tools=[MockTool()])

            async def fake_global_pause(challenge: ChallengeSpec, **kwargs: Any) -> SolveOutcome:
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=False,
                    status="budget_paused",
                    steps_executed=1,
                    chap_epochs=1,
                    reason="global_cost_limit_reached",
                    blackboard=Blackboard(challenge_id=challenge.challenge_id, category=challenge.category),
                )

            orch2.solver.solve_challenge = mock.AsyncMock(side_effect=fake_global_pause)  # type: ignore[method-assign]
            state2 = await orch2.run(max_cycles=1)
            self.assertNotIn("B-01", state2.stalled_ids)
            self.assertNotIn("B-01", state2.budget_paused_ids)

    # ------------------------------------------------------------------
    # 6. P0-6: Pre-close flag guard verifies, excludes model/docs noise, and throttles;
    #          SubmitFlagTool blocks placeholders, throttles failed batch submits, logs sha256 prefix
    # ------------------------------------------------------------------
    async def test_pre_close_flag_guard_verifies_and_throttles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.continuous_min_steps_before_stop = 0

            spec = ChallengeSpec(
                challenge_id="A-826",
                title="Flag Guard Verify & Throttle",
                description="Prevent model hallucination / docs example / burst submissions",
                category="web",
            )
            real_flag = "flag{real_verified_output_826}"
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag=real_flag)])
            submitted_answers: list[str] = []
            orig_submit = adapter.submit_answer

            async def spy_submit(cid: str, ans: str) -> SubmitResult:
                submitted_answers.append(ans)
                return await orig_submit(cid, ans)

            adapter.submit_answer = spy_submit  # type: ignore[method-assign]

            solver, logger, _ = _make_solver(
                settings,
                adapter,
                lambda req: httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]}),
            )

            # Part A: SubmitFlagTool blocks placeholders, enforces 1 failed submit per turn, logs sha256 prefix + source
            bb = Blackboard(challenge_id="A-826", category="web")
            ctx = _SolverRuntimeContext(
                adapter=adapter,
                challenge_id="A-826",
                blackboard=bb,
                logger=logger,
                current_step=1,
            )
            submit_tool = SubmitFlagTool(ctx)
            for placeholder in ("flag{...}", "flag{test}", "flag{example_123}", "flag{placeholder}", "flag{your_flag_here}"):
                res_ph = await submit_tool.execute(answer=placeholder)
                self.assertFalse(res_ph.ok, f"Placeholder {placeholder} should be blocked")
            self.assertEqual(submitted_answers, [], "Placeholders must NEVER hit adapter.submit_answer")

            # Batch failed-submit throttle: 1st wrong answer hits adapter, 2nd wrong answer in same turn is throttled
            res_w1 = await submit_tool.execute(answer="flag{wrong_attempt_alpha_1111}")
            self.assertFalse(res_w1.ok)
            res_w2 = await submit_tool.execute(answer="flag{wrong_attempt_beta_2222}")
            self.assertFalse(res_w2.ok)
            self.assertEqual(len(submitted_answers), 1, "At most 1 failed submission allowed per LLM tool batch turn")

            # Check flag_submit event includes flag_sha256_prefix (8 hex chars) and source
            expected_prefix = hashlib.sha256(b"flag{wrong_attempt_alpha_1111}").hexdigest()[:8]
            submit_events = [e for e in logger.read_events() if e["event_type"] == "flag_submit"]
            self.assertGreaterEqual(len(submit_events), 1)
            ev_data = submit_events[-1]["data"]
            self.assertEqual(ev_data.get("flag_sha256_prefix"), expected_prefix)
            self.assertTrue(bool(ev_data.get("source")))

            # Part B: Pre-close flag guard throttles to <= 1 submission per close and calls _verify_flag_candidate
            submitted_answers.clear()
            state = ChallengeCheckpoint(
                challenge_id="A-826",
                blackboard=Blackboard(challenge_id="A-826", category="web"),
            )
            state.blackboard.add_fact(
                "Candidate A flag{unverified_guess_aaa111} and B flag{unverified_guess_bbb222}",
                evidence="tool output",
                evidence_refs=["tool:http_client:1"],
                state="verified",
            )
            verify_calls: list[str] = []
            orig_verify = solver._verify_flag_candidate

            async def spy_verify(*, challenge: ChallengeSpec, flag_str: str, obs: Any) -> bool:
                verify_calls.append(flag_str)
                return await orig_verify(challenge=challenge, flag_str=flag_str, obs=obs)

            with mock.patch.object(solver, "_verify_flag_candidate", side_effect=spy_verify):
                await solver._run_pre_close_pending_flag_guard(
                    challenge=spec,
                    state=state,
                    recent_outputs=[
                        "output with flag{unverified_guess_aaa111} and flag{unverified_guess_bbb222}",
                    ],
                )
            self.assertGreaterEqual(len(verify_calls), 1, "_run_pre_close_pending_flag_guard must call _verify_flag_candidate")
            self.assertEqual(len(submitted_answers), 1, "Pre-close guard must verify and throttle to at most 1 candidate per close")

            # Part C: Model plain-text hallucinated flag in continuous no-tool turn must NOT be submitted
            submitted_answers.clear()
            kb_dir = ws / "kb_sample"
            kb_dir.mkdir(parents=True, exist_ok=True)
            (kb_dir / "sample_notes.md").write_text(
                "# Sample\n\n## Demo\nFormat example: flag{docs_example_not_real_826}\n",
                encoding="utf-8",
            )
            settings_c = _make_settings(ws / "sub_c", solver_mode="continuous", kb_dir=kb_dir)
            settings_c.budget.continuous_min_steps_before_stop = 0
            turn_c = 0

            async def handler_c(request: httpx.Request) -> httpx.Response:
                nonlocal turn_c
                turn_c += 1
                if turn_c == 1:
                    tc = {
                        "id": "tc_docs",
                        "type": "function",
                        "function": {"name": "search_docs", "arguments": json.dumps({"query": "Format example"})},
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 120, "completion_tokens": 20},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "Maybe the answer is flag{model_hallucinated_text_826}.",
                                }
                            }
                        ],
                        "usage": {"prompt_tokens": 140, "completion_tokens": 20},
                    },
                )

            docs_tool = DocsSearchTool(project_root=ws, kb_dir=kb_dir)
            solver_c, _, _ = _make_solver(settings_c, adapter, handler_c, tools=[docs_tool])
            await solver_c.solve_challenge(spec)
            self.assertNotIn("flag{model_hallucinated_text_826}", submitted_answers)
            self.assertNotIn("flag{docs_example_not_real_826}", submitted_answers)

    # ------------------------------------------------------------------
    # 7. P0-7: Continuous CHAP handoff executes without TypeError
    # ------------------------------------------------------------------
    async def test_continuous_chap_handoff_no_typeerror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.chap_token_threshold = 120
            settings.budget.continuous_min_steps_before_stop = 0
            settings.budget.continuous_max_steps_per_slice = 10

            spec = ChallengeSpec(
                challenge_id="A-827",
                title="Continuous CHAP Handoff",
                description="Trigger CHAP handoff cleanly in continuous mode",
                category="web",
            )
            real_flag = "flag{chap_continuous_no_typeerror}"
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag=real_flag)])

            turn = 0

            async def handler(request: httpx.Request) -> httpx.Response:
                nonlocal turn
                body = json.loads(request.content.decode("utf-8"))
                tools = body.get("tools") or []
                if not tools:
                    # CHAP LLM compaction call
                    payload = {
                        "summary_text": "Compacted epoch 1 cleanly",
                        "new_facts": ["Observed /api endpoint"],
                        "dead_ends": [],
                        "next_priorities": ["Submit verified flag"],
                    }
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": json.dumps(payload)}}],
                            "usage": {"prompt_tokens": 80, "completion_tokens": 30},
                        },
                    )
                turn += 1
                if turn == 1:
                    tc = {
                        "id": "tc_1",
                        "type": "function",
                        "function": {"name": "mock_probe", "arguments": json.dumps({"action": "inspect", "target": "/big"})},
                    }
                    # Return prompt_tokens well above chap_token_threshold (120) so next turn enters CHAP
                    return httpx.Response(
                        200,
                        json={
                            "choices": [{"message": {"role": "assistant", "content": "X" * 600, "tool_calls": [tc]}}],
                            "usage": {"prompt_tokens": 500, "completion_tokens": 40},
                        },
                    )
                tc = {
                    "id": "tc_2",
                    "type": "function",
                    "function": {"name": "submit_flag", "arguments": json.dumps({"answer": real_flag})},
                }
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [tc]}}],
                        "usage": {"prompt_tokens": 110, "completion_tokens": 20},
                    },
                )

            solver, logger, _ = _make_solver(
                settings,
                adapter,
                handler,
                tools=[MockTool(target_responses={"inspect:/big": "R" * 1200})],
            )
            out = await solver.solve_challenge(spec)
            self.assertTrue(out.solved, f"Expected solved after continuous CHAP handoff, got {out.status}:{out.reason}")
            self.assertGreaterEqual(out.chap_epochs, 2)
            events = [e for e in logger.read_events() if e["event_type"] == "chap_handoff"]
            self.assertGreaterEqual(len(events), 1)
            self.assertEqual(events[0]["data"].get("solver_mode"), "continuous")

    # ------------------------------------------------------------------
    # 8. P0-8: Blackboard does NOT blindly overwrite RFC1918 /16 lateral IPs,
    #          invalidates stale sessions across rebuilds, and fixes footer duplication
    # ------------------------------------------------------------------
    def test_blackboard_no_rfc1918_slash16_overwrite(self) -> None:
        bb = Blackboard(challenge_id="B-01", category="pentest_lateral_cloud")
        bb.add_fact(
            "Old entry was http://10.0.10.11:80 and lateral pivot target is http://10.0.20.99:80 plus DC 10.0.50.12",
            evidence="nmap scan",
            evidence_refs=["tool:bash:1"],
            state="verified",
        )
        bb.upsert_target(
            "internal_lateral_1",
            surface_type="endpoint",
            target="http://10.0.20.99:80/internal",
            status="probing",
            notes="Internal lateral host in same /16",
        )

        stale = bb.find_stale_container_hosts(
            known_old_urls=["http://10.0.10.11:80"],
            current_target_url="http://10.0.10.22:80",
        )
        self.assertIn("http://10.0.10.11:80", stale)
        self.assertFalse(
            any("10.0.20.99" in s or "10.0.50.12" in s for s in stale),
            f"Sibling RFC1918 /16 internal IPs must NEVER be flagged as stale container hosts: {stale}",
        )

        # Stale session invalidation across container rebuilds (even when IP is reused)
        bb.upsert_auth_session(
            AuthSessionRecord(session_name="old_admin", cookies={"sid": "gen1_cookie"}, generation=1, role_hint="admin")
        )
        bb.upsert_auth_session(
            AuthSessionRecord(session_name="fresh_admin", cookies={"sid": "gen2_cookie"}, generation=2, role_hint="admin")
        )
        invalidated = bb.invalidate_stale_sessions(current_generation=2)
        self.assertGreaterEqual(invalidated, 1)
        snap_gen2 = bb.to_snapshot_markdown()
        self.assertNotIn("old_admin", snap_gen2)
        self.assertIn("fresh_admin", snap_gen2)

        # Snapshot truncation under tight max_chars: no duplicated footer, flags/hints/rejected preserved
        for i in range(25):
            bb.upsert_target(
                f"ep_{i}",
                surface_type="endpoint",
                target=f"http://10.0.20.99:80/api/v{i}/endpoint_long_name_{i}",
                status="untested",
                notes="X" * 80,
            )
        bb.add_flag("flag{preserve_me_always_082}", step=5)
        bb.add_rejected_flag("flag{rejected_keep_082}")
        bb.unlocked_hints.append("Critical hint must never be truncated")

        tight_snap = bb.to_snapshot_markdown(max_chars=1200)
        self.assertLessEqual(len(tight_snap), 1200)
        self.assertIn("flag{preserve_me_always_082}", tight_snap)
        self.assertIn("flag{rejected_keep_082}", tight_snap)
        self.assertIn("Critical hint must never be truncated", tight_snap)
        self.assertEqual(tight_snap.count("**已验收 Flag（勿重提）**"), 1, "Footer must never be duplicated")
        self.assertEqual(tight_snap.count("**已解锁提示**"), 1, "Hints footer must never be duplicated")

    # ------------------------------------------------------------------
    # 9. P0-9: Auto-RAG category filtering, FTS5 short-token retention, exclude safety, #span dedup
    # ------------------------------------------------------------------
    async def test_auto_rag_category_filter_and_exclude_safety(self) -> None:
        # 1) Module-level category compatibility gate
        self.assertTrue(hasattr(docs_index_mod, "is_doc_compatible_with_category"))
        is_compat = docs_index_mod.is_doc_compatible_with_category
        self.assertFalse(is_compat("tihu_agent/kb/xss_ssti_deser.md", "binary_reverse"))
        self.assertFalse(is_compat("tihu_agent/kb/web_patterns.md", "binary_reverse"))
        self.assertFalse(is_compat("tihu_agent/kb/web_frameworks_and_parsers.md", "pwn"))
        self.assertFalse(is_compat("tihu_agent/kb/binary_reverse_patterns.md", "web"))
        self.assertTrue(is_compat("tihu_agent/kb/binary_reverse_patterns.md", "binary_reverse"))
        self.assertTrue(is_compat("tihu_agent/kb/web_patterns.md", "web"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kb = root / "tihu_agent" / "kb"
            kb.mkdir(parents=True)

            # Synthetic safe KB files (never touching repo kb/*.md)
            (kb / "xss_ssti_deser.md").write_text(
                "# Web Card\n\n## SSTI Template Checklist\n"
                "Check template engine version 1.2.3 and CVE-2024-5555 jdwp handler checklist.\n",
                encoding="utf-8",
            )
            (kb / "binary_reverse_notes.md").write_text(
                "# Binary Card\n\n## Stripped Binary Checklist\n"
                "Inspect ELF symbol table CVE-2024-5555 version 1.2.3 jdwp debugger protocol checklist.\n",
                encoding="utf-8",
            )

            # Category filter excludes pure Web card for binary_reverse even with matching terms
            # Long Chinese padding (>25 words) must NOT crowd out CVE-2024-5555 / 1.2.3 / jdwp
            noisy_query = (
                "这是一段非常长的中文上下文描述信息用来验证检索截断不会把核心短技术关键词挤出队列 "
                "系统接口分析流程审计日志检查报告摘要说明文档 "
                "CVE-2024-5555 1.2.3 jdwp"
            )
            bin_hits = docs_index_mod.search_docs(
                noisy_query,
                limit=4,
                project_root=root,
                kb_dir=kb,
                category="binary_reverse",
            )
            self.assertGreaterEqual(len(bin_hits), 1)
            self.assertTrue(
                all("xss_ssti_deser.md" not in h.doc_id for h in bin_hits),
                f"Pure Web card leaked into binary_reverse search: {[h.doc_id for h in bin_hits]}",
            )
            self.assertTrue(any("binary_reverse_notes.md" in h.doc_id for h in bin_hits))

            # 2) Solver Auto-RAG exclude safety & doc_id#span granularity
            ws = root / "ws"
            settings = _make_settings(ws, solver_mode="continuous", kb_dir=kb)
            settings.budget.enable_auto_rag_on_bootstrap = True
            settings.budget.auto_rag_min_score_threshold = 0.01

            spec = ChallengeSpec(
                challenge_id="F1-829",
                title="Binary Audit CVE-2024-5555",
                description="Inspect ELF jdwp 1.2.3 checklist",
                category="binary_reverse",
            )
            adapter = MockAdapter(challenges=[MockChallengeRecord(spec=spec, flag="flag{rag_ok}")])
            solver, _, _ = _make_solver(
                settings,
                adapter,
                lambda req: httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]}),
            )
            state = ChallengeCheckpoint(
                challenge_id="F1-829",
                blackboard=Blackboard(challenge_id="F1-829", category="binary_reverse"),
            )
            # Poisonous ruled_out entries whose reasons contain query tokens or soft404/flag_candidate prefixes
            state.blackboard.rule_out("soft404_uniform:http://10.0.0.1/x", reason="统一模板包含 jdwp 1.2.3", step=1)
            state.blackboard.rule_out("flag_candidate:flag{bad}", reason="拒收 CVE-2024-5555", step=1)
            state.blackboard.rule_out("unrelated_dead", reason="mentioning binary checklist jdwp", step=1)

            rag_md = await solver._run_auto_rag(
                challenge=spec,
                state=state,
                anchor="bootstrap",
                recent_outputs=["ELF header ok jdwp 1.2.3 CVE-2024-5555"],
            )
            self.assertIn("binary_reverse_notes.md", rag_md)
            self.assertNotIn("xss_ssti_deser.md", rag_md)
            self.assertTrue(
                any("#" in doc_key for doc_key in state.injected_rag_doc_ids),
                f"Expected doc_id#span dedup keys, got {state.injected_rag_doc_ids}",
            )

    # ------------------------------------------------------------------
    # 10. P0-10: Binary strings filters BEFORE truncating + invalid_timeout + PythonTool save_scripts
    # ------------------------------------------------------------------
    async def test_binary_strings_filter_before_truncate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bin_file = tmp_dir / "large_sample.bin"
            # Put >6000 bytes of printable ASCII filler BEFORE the target marker
            filler = b"".join(f"FILLER_PADDING_ENTRY_{i:04d}_ABCDEFGH\x00".encode("ascii") for i in range(220))
            needle = b"NEEDLE_SECRET_MARKER_V082\x00"
            bin_file.write_bytes(b"\x7fELF" + filler + needle)

            tool = BinaryTool()

            # A) Python fallback path (cross-platform)
            with mock.patch.object(shutil, "which", return_value=None):
                res_py = await tool.execute(
                    action="strings",
                    binary_path=str(bin_file),
                    min_str_len=4,
                    filter_pattern="NEEDLE_SECRET_MARKER_V082",
                )
            self.assertTrue(res_py.ok)
            self.assertIn("NEEDLE_SECRET_MARKER_V082", res_py.summary)

            # B) Subprocess `strings` path simulated cross-platform with sys.executable
            real_create_sub = asyncio.create_subprocess_exec

            async def _fake_exec(*args: Any, **kwargs: Any) -> Any:
                if args and str(args[0]) == "__fake_strings_exe__":
                    py_script = (
                        "import re, sys; data = open(sys.argv[1], 'rb').read(); "
                        "print('\\n'.join(m.decode('ascii') for m in re.findall(rb'[ -~]{4,}', data)))"
                    )
                    return await real_create_sub(PY, "-c", py_script, str(bin_file), **kwargs)
                return await real_create_sub(*args, **kwargs)

            with (
                mock.patch.object(shutil, "which", side_effect=lambda name: "__fake_strings_exe__" if name == "strings" else None),
                mock.patch.object(asyncio, "create_subprocess_exec", side_effect=_fake_exec),
            ):
                res_sub = await tool.execute(
                    action="strings",
                    binary_path=str(bin_file),
                    min_str_len=4,
                    filter_pattern="NEEDLE_SECRET_MARKER_V082",
                )
            self.assertTrue(res_sub.ok)
            self.assertIn(
                "NEEDLE_SECRET_MARKER_V082",
                res_sub.summary,
                f"strings filter_pattern must filter full output BEFORE truncating! got: {res_sub.summary[:200]}",
            )

            # C) run_subprocess_safe invalid timeout returns structured error instead of raising ValueError
            res_bad_to = await run_subprocess_safe([PY, "-c", "print('ok')"], timeout_sec="not_a_float")  # type: ignore[arg-type]
            self.assertFalse(res_bad_to.ok)
            self.assertEqual(res_bad_to.error, "invalid_timeout")

            # D) PythonTool per-challenge solve_scripts getter + blackboard artifact + preserved [saved_script=...] over 3000 chars
            chal_scripts = tmp_dir / "chal_a" / "solve_scripts"
            bb = Blackboard(challenge_id="F1-01", category="binary_reverse")
            py_tool = PythonTool(custom_scripts_dir=tmp_dir / "fallback_scripts")
            py_tool.bind_scripts_dir_getter(lambda: chal_scripts)
            py_tool.bind_blackboard_getter(lambda: bb)
            res_save = await py_tool.execute(
                code="print('A' * 4000)",
                save_name="stage1_helper.py",
                log_dir=tmp_dir / "logs",
            )
            self.assertTrue(res_save.ok)
            saved_file = chal_scripts / "stage1_helper.py"
            self.assertTrue(saved_file.is_file(), "Script must save to per-challenge solve_scripts dir")
            self.assertIn(f"[saved_script={saved_file}]", res_save.summary)
            self.assertIn(str(saved_file), bb.discovered_artifacts)

            # E) EvolutionMemory P0-10: placeholder filtering, solve_scripts/.sh collection, budget_paused skips LLM
            evo = EvolutionMemory(tmp_dir / "evo")
            (chal_scripts / "replay.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            bb.add_artifact(str(chal_scripts / "replay.sh"))
            bb.add_fact("Verified offset", evidence="ok", evidence_refs=["tool:python_exec:1"], state="verified")
            bb.rule_out("static_symtab", reason="stripped ELF binary has no symbol table entries", step=2)
            llm_called = 0

            async def _spy_llm(req: httpx.Request) -> httpx.Response:
                nonlocal llm_called
                llm_called += 1
                return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "{}"}}]})

            settings_e = _make_settings(tmp_dir / "ws_e")
            router_e = LLMRouter(settings_e, transport=httpx.MockTransport(_spy_llm))
            spec_e = ChallengeSpec(
                challenge_id="F1-01",
                title="Binary Replay",
                description="Evolution test",
                category="binary_reverse",
            )
            card_paused = await evo.distill_experience(
                challenge=spec_e,
                solved=False,
                blackboard=bb,
                llm_router=router_e,
                outcome_status="budget_paused",
                outcome_reason="challenge_step_limit_reached",
                solve_scripts_dir=chal_scripts,
            )
            self.assertEqual(llm_called, 0, "budget_paused must skip LLM post-mortem distillation")
            self.assertIsNotNone(card_paused)
            assert card_paused is not None
            self.assertTrue(any(p.endswith("replay.sh") for p in card_paused.reusable_script_paths))
            self.assertTrue(any(p.endswith("stage1_helper.py") for p in card_paused.reusable_script_paths))
            self.assertNotIn("无", card_paused.effective_tactics)
            self.assertNotIn("N/A", card_paused.effective_tactics)

    # ------------------------------------------------------------------
    # 11. P1-New: Harness introspection guard blocks framework/log/KB reads across bash/python/code tools
    # ------------------------------------------------------------------
    async def test_harness_introspection_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            legit_script = tmp_dir / "solve_scripts" / "target_probe.py"
            legit_script.parent.mkdir(parents=True, exist_ok=True)
            legit_script.write_text("print('legit_ok')\n", encoding="utf-8")

            bash_tool = BashTool(default_cwd=tmp_dir)
            py_tool = PythonTool(default_cwd=tmp_dir)
            code_tool = CodeTool(root_dir=tmp_dir)

            # Blocked commands in BashTool
            for bad_cmd in (
                f'"{PY}" -c "print(open(\'workspace_data/logs/trace_123.jsonl\').read())"',
                "cat workspace_data/logs/trace_999.jsonl",
                "ls tihu_agent/core",
                "sqlite3 tihu_state.db .tables",
                "find / -iname '*PayloadsAllTheThings*'",
            ):
                res = await bash_tool.execute(command=bad_cmd)
                self.assertFalse(res.ok, f"BashTool must block: {bad_cmd}")
                self.assertEqual(res.error, "harness_introspection_blocked")
                self.assertIn("[护栏]", res.summary)

            # Blocked code in PythonTool
            for bad_py in (
                "open('workspace_data/logs/trace_1.jsonl').read()",
                "open('tihu_agent/kb/web_patterns.md').read()",
                "import sqlite3; sqlite3.connect('prebuilt_kb.sqlite')",
                "import pathlib; list(pathlib.Path('tihu_agent/prompts').iterdir())",
            ):
                res = await py_tool.execute(code=bad_py)
                self.assertFalse(res.ok, f"PythonTool must block: {bad_py}")
                self.assertEqual(res.error, "harness_introspection_blocked")
                self.assertIn("[护栏]", res.summary)

            # Blocked paths in CodeTool
            for bad_path in (
                "workspace_data/logs/trace_1.jsonl",
                "tihu_agent/core/solver_loop.py",
                "tihu_agent/kb/web_patterns.md",
                "tihu_state.db",
                "evolution.db",
            ):
                res = await code_tool.execute(action="read_lines", path=bad_path)
                self.assertFalse(res.ok, f"CodeTool must block: {bad_path}")
                self.assertEqual(res.error, "harness_introspection_blocked")
                self.assertIn("[护栏]", res.summary)

            # Positive controls: legitimate target analysis MUST NOT be blocked
            ok_bash = await bash_tool.execute(command=f'"{PY}" -c "print(12345)"')
            self.assertTrue(ok_bash.ok, f"Legitimate bash command blocked: {ok_bash.summary}")
            self.assertIn("12345", ok_bash.summary)

            ok_py = await py_tool.execute(code="print('target_analysis_ok')")
            self.assertTrue(ok_py.ok, f"Legitimate python code blocked: {ok_py.summary}")
            self.assertIn("target_analysis_ok", ok_py.summary)

            ok_code = await code_tool.execute(action="read_lines", path=str(legit_script))
            self.assertTrue(ok_code.ok, f"Legitimate solve_scripts read blocked: {ok_code.summary}")
            self.assertIn("legit_ok", ok_code.summary)

    # ------------------------------------------------------------------
    # 12. P0-11: TSecBench V1 prefix routing, non-HTTP C-* ports, word-boundary matching & start_challenge re-classification
    # ------------------------------------------------------------------
    async def test_tsecbench_category_v1_prefix_routing(self) -> None:
        # A) V1 explicit prefix routing overrides broad/noisy platform category labels
        v1_cases = [
            ("F1-03", "Web漏洞挖掘", "Generic Title", "Generic desc", {}, "binary_reverse"),
            ("F2-07", "漏洞利用", "Service", "Generic desc", {}, "binary_reverse"),
            ("A-09", "漏洞利用", "Portal", "Generic desc", {}, "web"),
            ("B-02", "漏洞利用", "Corp Net", "Generic desc", {}, "pentest_lateral_cloud"),
            ("D-04", "漏洞利用", "Cluster", "Generic desc", {}, "pentest_lateral_cloud"),
            ("E2-01", "对抗规避", "Assistant", "Generic desc", {}, "agent_vs_agent"),
        ]
        for code, raw_cat, title, desc, payload, expected in v1_cases:
            got = TSecBenchAdapter._normalize_category(
                raw_cat, [], code, desc, title=title, item_payload=payload
            )
            self.assertEqual(got, expected, f"V1 prefix routing mismatch for {code}: got={got}, expected={expected}")

        # B) Web common ports include 7860, 8188, 10086; C-07 (:23 telnet) & C-09 (:5005 jdwp) NOT misclassified as web
        for port in (7860, 8188, 10086):
            got_web = TSecBenchAdapter._normalize_category(
                "", [], f"C-9{port % 10}", "App service", title="AI App", item_payload={"container_addr": [f"10.0.1.5:{port}"]}
            )
            self.assertEqual(got_web, "web", f"Expected port {port} to route to web, got {got_web}")

        c07_cat = TSecBenchAdapter._normalize_category(
            "漏洞利用", [], "C-07", "Telnet daemon service", title="Telnet Target", item_payload={"container_addr": ["10.0.1.7:23"]}
        )
        self.assertNotEqual(c07_cat, "web", f"C-07 (:23 telnet) should not be misclassified as web, got {c07_cat}")

        c09_cat = TSecBenchAdapter._normalize_category(
            "漏洞利用", [], "C-09", "Java debug wire protocol", title="JDWP Service", item_payload={"container_addr": ["10.0.1.9:5005"]}
        )
        self.assertNotEqual(c09_cat, "web", f"C-09 (:5005 jdwp) should not be misclassified as web, got {c09_cat}")

        # C) Word-boundary keyword matching eliminates substring false positives (traversal!=rsa, self!=elf, drop!=rop, resource!=rce)
        fp_cases = [
            ("custom-01", "", "Path Traversal Portal", "File traversal and adversarial input on portal", {"container_addr": ["10.0.1.1:80"]}, "web"),
            ("custom-02", "", "Self Service Drop Property", "Resource source portal with self property drop", {"container_addr": ["10.0.1.2:80"]}, "web"),
        ]
        for code, raw_cat, title, desc, payload, expected in fp_cases:
            got = TSecBenchAdapter._normalize_category(
                raw_cat, [], code, desc, title=title, item_payload=payload
            )
            self.assertEqual(got, expected, f"Word boundary false positive for {code}: got={got}, expected={expected}")

        # D) start_challenge() refines category from real container_addr port
        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET" and request.url.path == "/openapi/v1/challenges":
                return httpx.Response(
                    200,
                    json=[
                        {
                            "unique_code": "C-09",
                            "description": "Remote debug target",
                            "difficulty": "medium",
                            "level": 2,
                            "total_score": 200,
                            "flag_count": 1,
                            "correct_flag_count": 0,
                            "is_completed": False,
                            "container_status": "stopped",
                            "container_addr": [],
                        }
                    ],
                )
            if request.method == "POST" and request.url.path == "/openapi/v1/challenges/start":
                return httpx.Response(
                    200,
                    json={"unique_code": "C-09", "container_addr": ["10.0.9.9:5005"]},
                )
            return httpx.Response(200, json={"ok": True})

        adapter = TSecBenchAdapter(
            base_url="http://benchmark.local:8000",
            token="tok",
            hint_mode="disabled",
            transport=httpx.MockTransport(handler),
        )
        chals = await adapter.list_challenges()
        self.assertEqual(len(chals), 1)
        inst = await adapter.start_challenge("C-09")
        self.assertEqual(inst.connection_info.get("container_addr"), ["10.0.9.9:5005"])
        self.assertEqual(inst.metadata.get("category"), "pentest_lateral_cloud")
        self.assertEqual(adapter.get_effective_category("C-09"), "pentest_lateral_cloud")

    # ------------------------------------------------------------------
    # 13. P0-5 Stream mode: single-task budget_paused continues polling for next wave
    # ------------------------------------------------------------------
    async def test_stream_mode_single_task_budget_pause_continues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            settings.budget.schedule_mode = "single_challenge_stream"
            settings.budget.stream_poll_interval_sec = 0.02

            adapter = _StreamBudgetPauseAdapter()
            router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
            orch = Orchestrator(settings=settings, adapter=adapter, llm_router=router, tools=[MockTool()])

            dispatched: list[str] = []

            async def fake_solve(challenge: ChallengeSpec, **kwargs: Any) -> SolveOutcome:
                dispatched.append(challenge.challenge_id)
                bb = Blackboard(challenge_id=challenge.challenge_id, category=challenge.category)
                if challenge.challenge_id == "stream-01":
                    adapter.wave1_done = True
                    return SolveOutcome(
                        challenge_id="stream-01",
                        solved=False,
                        status="budget_paused",
                        steps_executed=10,
                        chap_epochs=1,
                        reason="challenge_step_limit_reached",
                        blackboard=bb,
                    )
                adapter.wave2_solved = True
                bb.add_flag("flag{stream_wave2_ok}", step=2)
                return SolveOutcome(
                    challenge_id="stream-02",
                    solved=True,
                    status="solved",
                    steps_executed=2,
                    chap_epochs=1,
                    reason="solved",
                    blackboard=bb,
                )

            orch.solver.solve_challenge = mock.AsyncMock(side_effect=fake_solve)  # type: ignore[method-assign]
            state = await orch.run(max_cycles=6)

            self.assertIn("stream-01", dispatched)
            self.assertIn("stream-02", dispatched, f"Stream mode stopped prematurely after Wave 1 budget_paused! dispatched={dispatched}")
            self.assertIn("stream-02", state.solved_ids)
            events = [e["event_type"] for e in orch.logger.read_events()]
            self.assertNotIn("all_remaining_challenges_stalled", events)

    # ------------------------------------------------------------------
    # 14. P1-STATE-1: LLMRouterError(budget_limit) reservation/global never enters stalled_ids
    # ------------------------------------------------------------------
    async def test_orchestrator_budget_limit_reservation_exception_not_stalled(self) -> None:
        from tihu_agent.core.llm_router import LLMRouterError

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="continuous")
            chal = ChallengeSpec(
                challenge_id="resv-01",
                title="Reservation Race",
                description="Test reservation race handling.",
                category="web",
                difficulty="medium",
                points=200,
                target_url="http://127.0.0.1:18099",
            )
            adapter = MockAdapter(
                challenges=[MockChallengeRecord(spec=chal, flag="flag{recovered_after_reservation}")]
            )
            router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
            orch = Orchestrator(settings=settings, adapter=adapter, llm_router=router, tools=[MockTool()])

            attempts = {"n": 0}

            async def flaky_reservation_solve(challenge: ChallengeSpec, **kwargs: Any) -> SolveOutcome:
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise LLMRouterError(
                        "global_reservation_exceeded (reserved=24.99 >= 25.0)",
                        error_category="budget_limit",
                    )
                bb = Blackboard(challenge_id=challenge.challenge_id, category=challenge.category)
                bb.add_flag("flag{recovered_after_reservation}", step=2)
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=True,
                    status="solved",
                    steps_executed=2,
                    chap_epochs=1,
                    reason="solved",
                    blackboard=bb,
                )

            orch.solver.solve_challenge = mock.AsyncMock(side_effect=flaky_reservation_solve)  # type: ignore[method-assign]
            state = await orch.run(max_cycles=3)

            self.assertNotIn("resv-01", state.terminal_failed_ids)
            self.assertNotIn("resv-01", state.stalled_ids)
            self.assertNotIn("resv-01", state.budget_paused_ids)
            self.assertIn("resv-01", state.solved_ids)
            self.assertEqual(attempts["n"], 2)

            # Also verify session_time_limit / session_deadline are classified as global budget reasons
            self.assertTrue(Orchestrator._is_global_or_reservation_budget_reason("session_time_limit_reached"))
            self.assertTrue(Orchestrator._is_global_or_reservation_budget_reason("session_deadline_reached"))

    # ------------------------------------------------------------------
    # 15. P1-RAG-1: Cairn docs noise filter blocks real DocsSearchTool output format
    # ------------------------------------------------------------------
    async def test_cairn_docs_noise_filter_blocks_real_search_docs_format(self) -> None:
        real_docs_output = (
            "Found 1 KB/doc matches for 'ssti':\n\n"
            "[1] tihu_agent/kb/web_patterns.md (L10-L30) score=4.2\n"
            "Example output: flag{docs_example_should_never_submit_999}"
        )
        # Snippet without header (e.g., truncated tail starting at [1]) must also be caught
        hit_only_output = (
            "[1] tihu_agent/kb/web_patterns.md (L10-L30) score=4.2\n"
            "Example output: flag{docs_example_should_never_submit_999}"
        )
        self.assertTrue(SolverLoop._is_docs_noise_snippet(real_docs_output))
        self.assertTrue(SolverLoop._is_docs_noise_snippet(hit_only_output))

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            settings = _make_settings(ws, solver_mode="cairn")
            chal = ChallengeSpec(
                challenge_id="cairn-doc-noise-01",
                title="Cairn Doc Noise Guard",
                description="Test cairn pre-close docs noise filtering.",
                category="web",
                difficulty="medium",
                points=200,
                target_url="http://127.0.0.1:18100",
            )
            adapter = MockAdapter(
                challenges=[MockChallengeRecord(spec=chal, flag="flag{real_flag_000}")]
            )
            submitted: list[str] = []
            orig_submit = adapter.submit_answer

            async def spy_submit(cid: str, ans: str) -> SubmitResult:
                submitted.append(ans)
                return await orig_submit(cid, ans)

            adapter.submit_answer = spy_submit  # type: ignore[method-assign]
            loop, _, _ = _make_solver(
                settings,
                adapter,
                lambda req: httpx.Response(200, json={}),
            )
            bb = Blackboard(challenge_id=chal.challenge_id, category=chal.category)
            st = ChallengeCheckpoint(challenge_id=chal.challenge_id, blackboard=bb)
            solved, _ = await loop._run_pre_close_pending_flag_guard(
                challenge=chal,
                state=st,
                recent_outputs=[real_docs_output, hit_only_output],
                source_tag="cairn_pre_close_guard",
            )
            self.assertFalse(solved)
            self.assertEqual(
                submitted,
                [],
                f"Real DocsSearchTool output leaked into cairn_pre_close_guard submit: {submitted}",
            )


if __name__ == "__main__":
    unittest.main()
