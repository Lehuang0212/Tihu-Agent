"""Offline tests for P1-3 TargetHealthMonitor, Stall Coach [STALE], and stream points=100 Pro Takeover."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.core.blackboard import AuthSessionRecord, Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop
from tihu_agent.core.target_health import TargetHealthMonitor
from tihu_agent.tools.base import BaseTool, ToolResult
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def test_blackboard_stale_hypothesis_renders_in_trimmable_body_not_crowding_footer() -> None:
    bb = Blackboard(challenge_id="stall-bb", category="web")
    for i in range(18):
        bb.add_hypothesis(
            f"Hypothesis path #{i}: probing long endpoint /api/v1/resource_{i}/subpath",
            related_target=f"/api/v1/resource_{i}/subpath",
        )
        hid = bb.active_hypotheses[-1].hypothesis_id
        bb.mark_hypothesis_stale(hid, reason=f"Repeated 404 after {i + 3} probes on path #{i}", step=i + 2)

    bb.upsert_auth_session(AuthSessionRecord(session_name="admin_sess", cookies={"session": "secret_cookie_val"}, generation=1))
    bb.add_flag("flag{must_keep_footer_flag_001}")
    bb.add_rejected_flag("flag{bad_candidate_keep_me}")
    bb.unlocked_hints.append("Critical platform hint must survive trimming.")

    full_snap = bb.to_snapshot_markdown(max_chars=12000)
    assert "[STALE]" in full_snap

    tight_snap = bb.to_snapshot_markdown(max_chars=900)
    assert "flag{must_keep_footer_flag_001}" in tight_snap
    assert "flag{bad_candidate_keep_me}" in tight_snap
    assert "Critical platform hint must survive trimming." in tight_snap
    assert "admin_sess" in tight_snap


def test_target_health_monitor_degrade_and_recover() -> None:
    mon = TargetHealthMonitor(
        window_size=10,
        degrade_consecutive_failures=3,
        degrade_failure_rate=0.40,
        recover_consecutive_successes=3,
    )
    assert mon.is_degraded() is False
    assert mon.backoff_sec() == 0.0
    assert mon.allowed_subagent_concurrency(2) == 2

    # 3 consecutive 502/timeout -> degraded
    mon.record_outcome(status_code=502, ok=False)
    mon.record_outcome(status_code=503, ok=False)
    assert mon.is_degraded() is False
    mon.record_outcome(error="ConnectTimeout", ok=False)
    assert mon.is_degraded() is True
    assert mon.backoff_sec() > 0.0
    assert mon.allowed_subagent_concurrency(3) == 1

    # 2 successes not enough to recover; 3rd consecutive success recovers
    mon.record_outcome(status_code=200, ok=True)
    mon.record_outcome(status_code=200, ok=True)
    assert mon.is_degraded() is True
    mon.record_outcome(status_code=200, ok=True)
    assert mon.is_degraded() is False
    assert mon.backoff_sec() == 0.0

    # Rate-based degradation (>=40% in window of 10 without 3 consecutive failures or 3 trailing successes)
    mon2 = TargetHealthMonitor(window_size=10)
    for idx in range(10):
        if idx in (0, 3, 6, 9):
            mon2.record_outcome(status_code=429, ok=False)
        else:
            mon2.record_outcome(status_code=200, ok=True)
    assert mon2.failure_rate() >= 0.40
    assert mon2.is_degraded() is True


def test_stall_coach_json_evidence_gated_stale_and_plaintext_fallback(tmp_path: Path) -> None:
    settings = Settings(workspace_dir=tmp_path / "ws")
    logger = TraceLogger(settings.logs_dir, run_id="test-coach")
    router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
    solver = SolverLoop(
        settings=settings,
        adapter=_MinimalStreamAdapter(),
        llm_router=router,
        tools=[],
        budget=BudgetTracker(),
        evolution=EvolutionMemory(settings.evolution_db_dir),
        checkpoints=CheckpointManager(settings.checkpoints_dir),
        logger=logger,
    )
    bb = Blackboard(challenge_id="coach-01", category="web")
    bb.add_hypothesis("Test /admin/login SQLi", related_target="/admin/login")
    h1 = bb.active_hypotheses[-1].hypothesis_id
    bb.add_hypothesis("Test /debug/metrics", related_target="/debug/metrics")
    h2 = bb.active_hypotheses[-1].hypothesis_id
    bb.add_fact("Verified /admin/login returns HTTP 404 consistently", evidence="HTTP 404", step=3, state="verified")
    state = ChallengeCheckpoint(challenge_id="coach-01", blackboard=bb, global_step=5)

    structured_reply = json.dumps(
        {
            "stale_paths": [
                {"hypothesis_id": h1, "reason": "Confirmed 404 on /admin/login", "evidence": "HTTP 404"},
                {"hypothesis_id": "H999", "reason": "Imaginary unverified path", "evidence": ""},
            ],
            "anti_overgeneralization_note": "Do not assume /api fails just because /admin/login returned 404.",
            "next_hypotheses": [
                {"statement": "Inspect /api/v2/export endpoint", "action_plan": "GET /api/v2/export"}
            ],
            "escalate_pro_takeover": True,
            "escalation_reason": "Stalled after repeated 404s; need Pro pivot.",
        },
        ensure_ascii=False,
    )
    guidance, escalate, esc_reason, meta = solver._apply_stall_coach_payload(
        raw_guidance=structured_reply,
        state=state,
        recent_outputs=["GET /admin/login -> HTTP 404"],
    )
    assert meta["structured"] is True
    assert meta["stale_marked"] == 1
    assert escalate is True
    assert "Pro pivot" in esc_reason
    assert "Do not assume /api fails" in guidance
    assert any(h.hypothesis_id == h1 and h.status == "stale" for h in bb.active_hypotheses)
    assert any(h.hypothesis_id == h2 and h.status == "active" for h in bb.active_hypotheses)
    assert any("/api/v2/export" in h.statement for h in bb.active_hypotheses)

    # Plain-text fallback preserves backward compatibility
    plain_guidance, plain_esc, _, plain_meta = solver._apply_stall_coach_payload(
        raw_guidance="Switch to inspecting GraphQL schema directly.",
        state=state,
        recent_outputs=[],
    )
    assert plain_meta["structured"] is False
    assert plain_esc is False
    assert "GraphQL schema" in plain_guidance


class _MinimalStreamAdapter(PlatformAdapter):
    def __init__(self) -> None:
        self.submitted: list[str] = []

    async def list_challenges(self) -> list[ChallengeSpec]:
        return []

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        return ChallengeInstance(challenge_id=challenge_id, target_url=None)

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        self.submitted.append(answer)
        ok = answer == "flag{pro_takeover_stream_win_100}"
        return SubmitResult(
            accepted=ok,
            challenge_completed=ok,
            score_delta=100.0 if ok else 0.0,
            correct_flag_count=1 if ok else 0,
            total_flag_count=1,
            message="Correct!" if ok else "Wrong",
        )

    async def close_challenge(self, challenge_id: str) -> None:
        return None

    async def get_hint_info(self, challenge_id: str) -> Any:
        return None

    async def unlock_hint(self, challenge_id: str) -> str:
        return ""

    async def poll_injected_message(self, challenge_id: str | None = None) -> str | None:
        return None


class _NoopProbeTool(BaseTool):
    name = "noop_probe"
    description = "No-op probe returning neutral output."
    parameters_schema = {
        "type": "object",
        "properties": {"tag": {"type": "string"}},
        "required": ["tag"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        return ToolResult(ok=True, summary=f"probe_ok:{kwargs.get('tag', '')}")


def _openai_resp(content: str = "", tool_calls: list[dict[str, Any]] | None = None, model: str = "fast-m") -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {
        "id": "chatcmpl-test",
        "model": model,
        "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if tool_calls else "stop"}],
        "usage": {
            "prompt_tokens": 120,
            "completion_tokens": 35,
            "total_tokens": 155,
            "prompt_tokens_details": {"cached_tokens": 60},
        },
    }


def test_stream_mode_points_100_triggers_pro_takeover_in_continuous_and_cairn(tmp_path: Path) -> None:
    async def _run() -> None:
        # --- Part A: Continuous mode with points=100 < pro_takeover_min_points=200 ---
        pro_calls_cont: list[dict[str, Any]] = []
        fast_calls_cont = 0

        def _cont_handler(request: httpx.Request) -> httpx.Response:
            nonlocal fast_calls_cont
            body = json.loads(request.content.decode("utf-8"))
            model = str(body.get("model", ""))
            tools = body.get("tools")
            # Supervisor call (tools=None)
            if not tools:
                sup_json = json.dumps(
                    {
                        "stale_paths": [],
                        "anti_overgeneralization_note": "Escalate to Pro for stream task.",
                        "next_hypotheses": [],
                        "escalate_pro_takeover": True,
                        "escalation_reason": "stream_blind_stall",
                    }
                )
                return httpx.Response(200, json=_openai_resp(content=sup_json, model=model))
            # Tool-calling Pro Takeover call
            if "pro" in model.lower() or model == settings_cont.llm.pro_model:
                pro_calls_cont.append(body)
                return httpx.Response(
                    200,
                    json=_openai_resp(
                        tool_calls=[
                            {
                                "id": "tc_pro_sub",
                                "type": "function",
                                "function": {
                                    "name": "submit_flag",
                                    "arguments": json.dumps({"answer": "flag{pro_takeover_stream_win_100}"}),
                                },
                            }
                        ],
                        model=model,
                    ),
                )
            # Flash turns stagnating until supervisor triggers (sup_thresh=3)
            fast_calls_cont += 1
            return httpx.Response(
                200,
                json=_openai_resp(
                    tool_calls=[
                        {
                            "id": f"tc_fast_{fast_calls_cont}",
                            "type": "function",
                            "function": {"name": "noop_probe", "arguments": json.dumps({"tag": f"p{fast_calls_cont}"})},
                        }
                    ],
                    model=model,
                ),
            )

        settings_cont = Settings(workspace_dir=tmp_path / "ws_cont")
        settings_cont.budget.solver_mode = "continuous"
        settings_cont.budget.schedule_mode = "single_challenge_stream"
        settings_cont.budget.pro_takeover_min_points = 200
        settings_cont.budget.continuous_stagnant_supervisor_steps = 3
        settings_cont.budget.enable_auto_rag_on_bootstrap = False
        settings_cont.budget.enable_auto_rag_on_stagnation = False
        settings_cont.enable_docs_search = False

        adapter_cont = _MinimalStreamAdapter()
        solver_cont = SolverLoop(
            settings=settings_cont,
            adapter=adapter_cont,
            llm_router=LLMRouter(settings_cont, transport=httpx.MockTransport(_cont_handler)),
            tools=[_NoopProbeTool()],
            budget=BudgetTracker(),
            evolution=EvolutionMemory(settings_cont.evolution_db_dir),
            checkpoints=CheckpointManager(settings_cont.checkpoints_dir),
            logger=TraceLogger(settings_cont.logs_dir, run_id="test-stream-cont"),
        )
        chal_100 = ChallengeSpec(
            challenge_id="ali-blind-100",
            title="Aliyun Blind Task",
            category="web",
            points=100,
            description="Blind stream task",
        )
        out_cont = await solver_cont.solve_challenge(
            chal_100,
            schedule_mode="single_challenge_stream",
            max_steps_this_slice=10,
        )
        assert out_cont.solved is True
        assert len(pro_calls_cont) >= 1, "Expected tool-calling Pro Takeover to fire for points=100 in continuous stream mode"

        # --- Part B: Cairn mode with points=100 < pro_takeover_min_points=200 ---
        pro_takeover_cairn_calls = 0

        def _cairn_handler(request: httpx.Request) -> httpx.Response:
            nonlocal pro_takeover_cairn_calls
            body = json.loads(request.content.decode("utf-8"))
            model = str(body.get("model", ""))
            tools = body.get("tools")
            # Reasoner call (tools=None): return parallel/deep_single (NOT requesting pro_takeover explicitly),
            # so auto_pro_takeover MUST fire due to single_challenge_stream bypassing pro_takeover_min_points=200!
            if not tools:
                dec = {
                    "execution_mode": "deep_single",
                    "intents": [
                        {
                            "intent_id": "i1",
                            "goal": "probe",
                            "target_surface": "/",
                            "max_steps": 2,
                        }
                    ],
                    "reason_note": "keep probing",
                }
                return httpx.Response(200, json=_openai_resp(content=json.dumps(dec), model=model))
            if model == settings_cairn.llm.pro_model:
                pro_takeover_cairn_calls += 1
                return httpx.Response(
                    200,
                    json=_openai_resp(
                        tool_calls=[
                            {
                                "id": "tc_cairn_pro",
                                "type": "function",
                                "function": {
                                    "name": "submit_flag",
                                    "arguments": json.dumps({"answer": "flag{pro_takeover_stream_win_100}"}),
                                },
                            }
                        ],
                        model=model,
                    ),
                )
            return httpx.Response(200, json=_openai_resp(content="done", model=model))

        settings_cairn = Settings(workspace_dir=tmp_path / "ws_cairn")
        settings_cairn.budget.solver_mode = "cairn"
        settings_cairn.budget.schedule_mode = "single_challenge_stream"
        settings_cairn.budget.pro_takeover_min_points = 200
        settings_cairn.budget.pro_takeover_stagnant_trigger = 2
        settings_cairn.budget.enable_auto_rag_on_bootstrap = False
        settings_cairn.budget.enable_auto_rag_on_stagnation = False
        settings_cairn.enable_docs_search = False

        ckpt_cairn = CheckpointManager(settings_cairn.checkpoints_dir)
        pre_bb = Blackboard(challenge_id="ali-cairn-100", category="web")
        pre_bb.add_fact("Verified service banner", evidence="HTTP 200", step=1, state="verified")
        pre_state = ChallengeCheckpoint(
            challenge_id="ali-cairn-100",
            blackboard=pre_bb,
            pre_recon_done=True,
            bootstrap_done=True,
            cairn_round=2,
            stagnant_rounds=2,
            global_step=6,
        )
        ckpt_cairn.save_challenge_state("ali-cairn-100", pre_state)

        solver_cairn = SolverLoop(
            settings=settings_cairn,
            adapter=_MinimalStreamAdapter(),
            llm_router=LLMRouter(settings_cairn, transport=httpx.MockTransport(_cairn_handler)),
            tools=[_NoopProbeTool()],
            budget=BudgetTracker(),
            evolution=EvolutionMemory(settings_cairn.evolution_db_dir),
            checkpoints=ckpt_cairn,
            logger=TraceLogger(settings_cairn.logs_dir, run_id="test-stream-cairn"),
        )
        chal_cairn = ChallengeSpec(
            challenge_id="ali-cairn-100",
            title="Aliyun Cairn Blind Task",
            category="web",
            points=100,
            description="Blind stream task",
        )
        out_cairn = await solver_cairn.solve_challenge(
            chal_cairn,
            macro_stage="coverage",
            schedule_mode="single_challenge_stream",
            max_cairn_rounds=2,
        )
        assert out_cairn.solved is True
        assert pro_takeover_cairn_calls >= 1, "Expected auto_pro_takeover to fire for points=100 in cairn stream mode"

    asyncio.run(_run())


def test_solver_loop_binds_cwd_getter_and_target_health_to_tools_and_subagent(tmp_path: Path) -> None:
    from tihu_agent.tools.bash_tool import BashTool
    from tihu_agent.tools.batch_probe import BatchProbeTool
    from tihu_agent.tools.http_tool import HttpTool
    from tihu_agent.tools.python_tool import PythonTool
    from tihu_agent.workers.subagent import SubagentTool, SubagentWorker

    settings = Settings(workspace_dir=tmp_path / "ws")
    router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
    sub_py, sub_http = PythonTool(default_cwd=settings.workspace_dir), HttpTool(read_only=True)
    sub_tool = SubagentTool(SubagentWorker(settings=settings, llm_router=router, tools=[sub_py, sub_http]))
    py_t, bash_t, http_t = PythonTool(default_cwd=settings.workspace_dir), BashTool(default_cwd=settings.workspace_dir), HttpTool()
    batch_t = BatchProbeTool(http_tool=http_t)
    solver = SolverLoop(
        settings=settings,
        adapter=_MinimalStreamAdapter(),
        llm_router=router,
        tools=[py_t, bash_t, http_t, batch_t, sub_tool],
        budget=BudgetTracker(),
        evolution=EvolutionMemory(settings.evolution_db_dir),
        checkpoints=CheckpointManager(settings.checkpoints_dir),
        logger=TraceLogger(settings.logs_dir, run_id="test-tool-bind"),
    )
    assert callable(py_t._cwd_getter) and callable(bash_t._cwd_getter) and callable(sub_py._cwd_getter)
    assert http_t._target_health is solver.target_health_proxy
    assert batch_t._target_health is solver.target_health_proxy
    assert sub_http._target_health is solver.target_health_proxy
    solver._ctx.challenge_id = "bind-01"
    assert py_t._cwd_getter() == settings.ensure_challenge_workspace("bind-01").parent
