"""Deterministic offline unit tests for Tihu-Agent v0.9.1 (N-1 through N-7)."""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path
from typing import Any

import httpx

from config.settings import Settings, apply_aliyun_profile
from scripts import aliyun_preflight
from tihu_agent.adapters.aliyun_adapter import AliyunPlatformAdapter
from tihu_agent.adapters.aliyun_gateway_spec import (
    APPENDIX_B_ENDPOINT_COUNT,
    APPENDIX_B_VENDOR_COUNT,
    APPENDIX_B_VENDOR_ENDPOINTS,
    is_appendix_b_endpoint_url,
    supports_reasoning_effort,
)
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, HintInfo, PlatformAdapter, PlatformTimeSync, SubmitResult
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter, coalesce_adjacent_user_messages
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop, _append_user_message_folding
from tihu_agent.core.target_health import TargetHealthMonitor
from tihu_agent.tools.base import BaseTool, ToolResult
from tihu_agent.tools.context_tool import estimate_messages_tokens
from tihu_agent.tools.http_tool import HttpTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import SubagentWorker


def _chat_resp(
    content: str = "",
    tool_calls: list[dict[str, Any]] | None = None,
    model: str = "test-model",
    prompt_tokens: int = 100,
    completion_tokens: int = 25,
) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {
        "id": "chatcmpl-v091",
        "model": model,
        "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if tool_calls else "stop"}],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


class _EchoTool(BaseTool):
    name = "echo_probe"
    description = "Deterministic probe tool."
    parameters_schema = {
        "type": "object",
        "properties": {"tag": {"type": "string"}},
        "required": ["tag"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        return ToolResult(ok=True, summary=f"observed_fact:{kwargs.get('tag', '')}")


def test_subagent_final_step_forces_synthesis_without_tools(tmp_path: Path) -> None:
    async def _run() -> None:
        seen_tools_flags: list[bool] = []
        call_idx = 0

        def _handler(req: httpx.Request) -> httpx.Response:
            nonlocal call_idx
            call_idx += 1
            body = json.loads(req.content.decode("utf-8"))
            has_tools = bool(body.get("tools"))
            seen_tools_flags.append(has_tools)
            if call_idx <= 2:
                return httpx.Response(
                    200,
                    json=_chat_resp(
                        tool_calls=[
                            {
                                "id": f"tc_{call_idx}",
                                "type": "function",
                                "function": {"name": "echo_probe", "arguments": json.dumps({"tag": f"step{call_idx}"})},
                            }
                        ]
                    ),
                )
            # Final wrapup call must have tools=None
            assert not has_tools
            return httpx.Response(
                200,
                json=_chat_resp(content="结构化结论：已确认 step1 与 step2 事实，下一步建议核查服务配置。"),
            )

        settings = Settings(workspace_dir=tmp_path / "ws")
        budget = BudgetTracker()
        router = LLMRouter(settings, transport=httpx.MockTransport(_handler))
        logger = TraceLogger(settings.logs_dir, run_id="test-sub-wrapup")
        worker = SubagentWorker(
            settings=settings,
            llm_router=router,
            tools=[_EchoTool()],
            budget=budget,
            logger=logger,
        )
        res = await worker.run_task(
            task="Inspect step1 and step2 outputs",
            challenge_id="b-02",
            tier="pro",
            max_steps=2,
            timeout_sec=30.0,
        )
        await router.aclose()
        assert res.ok is True
        assert res.status == "completed_wrapup"
        assert "已确认 step1 与 step2" in res.conclusion
        assert seen_tools_flags == [True, True, False]
        assert budget.total_cost_usd > 0.0

    asyncio.run(_run())


def test_aliyun_appendix_b_vendors_and_conditional_reasoning_effort(tmp_path: Path) -> None:
    assert APPENDIX_B_VENDOR_COUNT == 10
    assert APPENDIX_B_ENDPOINT_COUNT == 34
    expected_vendors = {
        "aliyun_bailian",
        "deepseek",
        "volcengine_ark",
        "zhipu_bigmodel",
        "moonshot_kimi",
        "siliconflow",
        "minimax",
        "stepfun",
        "jdcloud_joymaas",
        "xiaomi_mimo",
    }
    assert set(APPENDIX_B_VENDOR_ENDPOINTS.keys()) == expected_vendors
    for forbidden in ("openai", "anthropic", "google", "baichuan"):
        assert forbidden not in APPENDIX_B_VENDOR_ENDPOINTS

    assert is_appendix_b_endpoint_url("https://api.stepfun.com/step_plan/v1/chat/completions") is True
    assert is_appendix_b_endpoint_url("https://api.siliconflow.cn/v1/chat/completions") is True
    assert is_appendix_b_endpoint_url("https://modelservice.jdcloud.com/coding/openai/v1/chat/completions") is True
    assert is_appendix_b_endpoint_url("https://token-plan-cn.xiaomimimo.com/v1/chat/completions") is True
    assert is_appendix_b_endpoint_url("https://api.openai.com/v1/chat/completions") is False
    assert is_appendix_b_endpoint_url("https://api.stepfun.com/v1/search") is False

    assert supports_reasoning_effort("https://api.deepseek.com/v1", "deepseek-chat") is True
    assert supports_reasoning_effort("https://api.stepfun.com/v1", "step-2-mini") is False
    assert supports_reasoning_effort("https://api.siliconflow.cn/v1", "Qwen/Qwen3-32B") is False

    async def _run() -> None:
        captured: list[dict[str, Any]] = []

        def _handler(req: httpx.Request) -> httpx.Response:
            captured.append(json.loads(req.content.decode("utf-8")))
            return httpx.Response(200, json=_chat_resp(content="ok"))

        # Incompatible vendor (StepFun standard model) with send_reasoning_effort="auto" -> omits reasoning_effort
        s_step = Settings(workspace_dir=tmp_path / "ws_step")
        s_step.llm.base_url = "https://api.stepfun.com/v1"
        s_step.llm.fast_model = "step-2-mini"
        s_step.llm.fast_reasoning_effort = "high"
        s_step.llm.send_reasoning_effort = "auto"
        r_step = LLMRouter(s_step, transport=httpx.MockTransport(_handler))
        resp_step = await r_step.chat(tier="fast", messages=[{"role": "user", "content": "hi"}])
        await r_step.aclose()
        assert "reasoning_effort" not in captured[-1]
        assert resp_step.reasoning_effort_sent is None

        # DeepSeek with send_reasoning_effort="auto" -> includes reasoning_effort
        s_ds = Settings(workspace_dir=tmp_path / "ws_ds")
        s_ds.llm.base_url = "https://api.deepseek.com/v1"
        s_ds.llm.fast_model = "deepseek-chat"
        s_ds.llm.fast_reasoning_effort = "medium"
        s_ds.llm.send_reasoning_effort = "auto"
        r_ds = LLMRouter(s_ds, transport=httpx.MockTransport(_handler))
        resp_ds = await r_ds.chat(tier="fast", messages=[{"role": "user", "content": "hi"}])
        await r_ds.aclose()
        assert captured[-1].get("reasoning_effort") == "medium"
        assert resp_ds.reasoning_effort_sent == "medium"

    asyncio.run(_run())


def test_llm_router_coalesces_adjacent_user_messages_for_strict_vendor(tmp_path: Path) -> None:
    original = [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "STATIC_ARCHIVE"},
        {"role": "user", "content": "DYNAMIC_PACKET"},
        {"role": "assistant", "content": "ACK"},
        {"role": "user", "content": "NEXT_1"},
        {"role": "user", "content": "NEXT_2"},
    ]
    merged = coalesce_adjacent_user_messages(original)
    # Must never mutate caller list
    assert len(original) == 6
    assert [m["role"] for m in merged] == ["system", "user", "assistant", "user"]
    assert merged[1]["content"] == "STATIC_ARCHIVE\n\nDYNAMIC_PACKET"
    assert merged[3]["content"] == "NEXT_1\n\nNEXT_2"

    async def _run() -> None:
        sent_payloads: list[dict[str, Any]] = []

        def _handler(req: httpx.Request) -> httpx.Response:
            sent_payloads.append(json.loads(req.content.decode("utf-8")))
            return httpx.Response(200, json=_chat_resp(content="ok"))

        # DeepSeek default preserves 3-part [system, user, user] prefix for KV-Cache
        s_ds = Settings(workspace_dir=tmp_path / "ws_ds2")
        s_ds.llm.base_url = "https://api.deepseek.com/v1"
        s_ds.llm.fast_model = "deepseek-chat"
        r_ds = LLMRouter(s_ds, transport=httpx.MockTransport(_handler))
        await r_ds.chat(tier="fast", messages=original)
        await r_ds.aclose()
        assert [m["role"] for m in sent_payloads[-1]["messages"]] == [
            "system",
            "user",
            "user",
            "assistant",
            "user",
            "user",
        ]

        # Strict vendor (Moonshot / Kimi) automatically coalesces adjacent user turns
        s_strict = Settings(workspace_dir=tmp_path / "ws_kimi")
        s_strict.llm.base_url = "https://api.moonshot.cn/v1"
        s_strict.llm.fast_model = "kimi-k2"
        r_strict = LLMRouter(s_strict, transport=httpx.MockTransport(_handler))
        await r_strict.chat(tier="fast", messages=original)
        await r_strict.aclose()
        assert [m["role"] for m in sent_payloads[-1]["messages"]] == [
            "system",
            "user",
            "assistant",
            "user",
        ]
        assert len(original) == 6

    asyncio.run(_run())


def test_stream_mode_defers_close_on_non_terminal_and_guards_expiry(tmp_path: Path) -> None:
    async def _run() -> None:
        # Part A: Non-terminal step_slice_done in single_challenge_stream MUST NOT call close_challenge()
        class _StreamDeferAdapter(PlatformAdapter):
            def __init__(self, *, expire_on_sync: bool = False) -> None:
                self.close_calls: list[str] = []
                self.submitted: list[str] = []
                self.expire_on_sync = expire_on_sync

            async def list_challenges(self) -> list[ChallengeSpec]:
                return []

            async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
                return ChallengeInstance(challenge_id=challenge_id, target_url=None)

            async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
                self.submitted.append(answer)
                ok = answer == "flag{expiry_rescue_token_91a2}"
                return SubmitResult(
                    accepted=ok,
                    challenge_completed=ok,
                    score_delta=100.0 if ok else 0.0,
                    correct_flag_count=1 if ok else 0,
                    total_flag_count=1,
                    message="ok" if ok else "wrong",
                )

            async def close_challenge(self, challenge_id: str) -> None:
                self.close_calls.append(challenge_id)

            async def get_hint_info(self, challenge_id: str) -> HintInfo:
                return HintInfo(available=False)

            async def unlock_hint(self, challenge_id: str) -> str:
                return ""

            async def poll_injected_message(self) -> str | None:
                return None

            async def sync_platform_status(self, active_challenge_id: str | None = None) -> PlatformTimeSync | None:
                if self.expire_on_sync:
                    return PlatformTimeSync(
                        active_challenge_id=active_challenge_id,
                        challenge_expired=True,
                        challenge_remaining_sec=0.0,
                    )
                return None

        settings = Settings(workspace_dir=tmp_path / "ws_defer")
        settings.budget.solver_mode = "continuous"
        settings.budget.schedule_mode = "single_challenge_stream"
        settings.budget.enable_auto_rag_on_bootstrap = False
        settings.budget.enable_auto_rag_on_stagnation = False
        settings.enable_docs_search = False

        adapter_defer = _StreamDeferAdapter(expire_on_sync=False)
        step_n = 0

        def _defer_handler(req: httpx.Request) -> httpx.Response:
            nonlocal step_n
            step_n += 1
            return httpx.Response(
                200,
                json=_chat_resp(
                    tool_calls=[
                        {
                            "id": f"tc_{step_n}",
                            "type": "function",
                            "function": {"name": "echo_probe", "arguments": json.dumps({"tag": f"s{step_n}"})},
                        }
                    ]
                ),
            )

        router_defer = LLMRouter(settings, transport=httpx.MockTransport(_defer_handler))
        solver_defer = SolverLoop(
            settings=settings,
            adapter=adapter_defer,
            llm_router=router_defer,
            tools=[_EchoTool()],
            budget=BudgetTracker(),
            evolution=EvolutionMemory(settings.evolution_db_dir),
            checkpoints=CheckpointManager(settings.checkpoints_dir),
            logger=TraceLogger(settings.logs_dir, run_id="test-stream-defer"),
        )
        out_defer = await solver_defer.solve_challenge(
            ChallengeSpec(challenge_id="ali-defer-1", title="Defer Test", category="web", description="Desc"),
            max_steps_this_slice=1,
            schedule_mode="single_challenge_stream",
        )
        await router_defer.aclose()
        assert out_defer.status == "step_slice_done"
        assert adapter_defer.close_calls == [], "Non-terminal stream slice must defer close_challenge()"

        # Part B: On platform_challenge_expired, pre_close_pending_flag_guard still runs & rescues verified flag
        class _FlagEchoTool(BaseTool):
            name = "flag_probe"
            description = "Returns verified output containing a flag."
            parameters_schema = {"type": "object", "properties": {}, "additionalProperties": False}

            async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
                return ToolResult(ok=True, summary="Service output: flag{expiry_rescue_token_91a2}")

        settings_exp = Settings(workspace_dir=tmp_path / "ws_exp")
        settings_exp.budget.solver_mode = "continuous"
        settings_exp.budget.schedule_mode = "single_challenge_stream"
        settings_exp.budget.stream_status_sync_interval_sec = 0.001
        settings_exp.budget.enable_auto_rag_on_bootstrap = False
        settings_exp.budget.enable_auto_rag_on_stagnation = False
        settings_exp.enable_docs_search = False

        adapter_exp = _StreamDeferAdapter(expire_on_sync=False)
        exp_turn = 0

        def _exp_handler(req: httpx.Request) -> httpx.Response:
            nonlocal exp_turn
            exp_turn += 1
            # After turn 1 produces the flag output, flip platform sync to expired before turn 2
            if exp_turn == 1:
                adapter_exp.expire_on_sync = True
            return httpx.Response(
                200,
                json=_chat_resp(
                    tool_calls=[
                        {"id": f"fp_{exp_turn}", "type": "function", "function": {"name": "flag_probe", "arguments": "{}"}}
                    ]
                ),
            )

        router_exp = LLMRouter(settings_exp, transport=httpx.MockTransport(_exp_handler))
        solver_exp = SolverLoop(
            settings=settings_exp,
            adapter=adapter_exp,
            llm_router=router_exp,
            tools=[_FlagEchoTool()],
            budget=BudgetTracker(),
            evolution=EvolutionMemory(settings_exp.evolution_db_dir),
            checkpoints=CheckpointManager(settings_exp.checkpoints_dir),
            logger=TraceLogger(settings_exp.logs_dir, run_id="test-stream-exp"),
        )
        out_exp = await solver_exp.solve_challenge(
            ChallengeSpec(challenge_id="ali-exp-1", title="Expiry Guard", category="web", description="Desc"),
            max_steps_this_slice=5,
            schedule_mode="single_challenge_stream",
        )
        await router_exp.aclose()
        assert "flag{expiry_rescue_token_91a2}" in adapter_exp.submitted
        assert out_exp.solved is True

    asyncio.run(_run())


def test_poll_injected_message_drains_batch_and_folds_user_turn() -> None:
    async def _run() -> None:
        calls = 0

        def _handler(req: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            if calls == 1:
                return httpx.Response(
                    200,
                    json={
                        "messages": [
                            {"content": "Guidance A: check port 8080"},
                            {"content": "Guidance B: inspect /health"},
                            {"content": "Guidance A: check port 8080"},  # duplicate filtered
                        ]
                    },
                )
            return httpx.Response(204)

        adapter = AliyunPlatformAdapter(
            base_url="https://mock.aliyun.local",
            token="tok",
            transport=httpx.MockTransport(_handler),
        )
        combined = await adapter.poll_injected_message()
        await adapter.reset_client()
        assert combined is not None
        assert "Guidance A: check port 8080" in combined
        assert "Guidance B: inspect /health" in combined
        assert combined.count("Guidance A") == 1

    asyncio.run(_run())

    # Folding helper must fold into trailing user turn when len > 2, without mutating messages[:2]
    msgs = [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "STATIC"},
        {"role": "user", "content": "DYNAMIC"},
    ]
    _append_user_message_folding(msgs, "[Human Guidance]: Focus on service B")
    assert len(msgs) == 3
    assert msgs[1]["content"] == "STATIC"
    assert "[Human Guidance]: Focus on service B" in msgs[2]["content"]


def test_ttl_renewal_archives_before_resume_check_and_marks_pivot_stale(tmp_path: Path) -> None:
    bb = Blackboard(challenge_id="b-02", category="pentest_lateral_cloud")
    bb.record_credential(kind="ssh_key", principal="ops", secret_ref="solve_scripts/id_rsa", notes="cross-gen", step=5)
    bb.upsert_target("entry", surface_type="http_route", target="http://10.0.1.5:8080", status="exploited", notes="entry", step=2)
    bb.upsert_target("pivot_db", surface_type="service", target="10.0.2.99:3306", status="probing", notes="internal db", step=6)
    bb.host_roles["entry"] = {"addr": "10.0.1.5:8080", "generation": 1}
    bb.host_roles["pivot_1"] = {"addr": "10.0.2.99:3306", "generation": 1}

    marked = bb.mark_rfc1918_pivots_stale(
        new_generation=2,
        current_entry_url="http://10.0.1.5:8080",
        step=10,
    )
    assert any("10.0.2.99" in m for m in marked)
    # Must NOT overwrite the RFC1918 IP itself, only mark stale/re-probe
    assert bb.attack_surface["pivot_db"].target == "10.0.2.99:3306"
    assert bb.attack_surface["pivot_db"].status == "untested"
    assert "[需重探 gen=2]" in bb.attack_surface["pivot_db"].notes
    assert bb.host_roles["pivot_1"].get("stale") is True
    assert len(bb.found_credentials) == 1
    snap = bb.to_snapshot_markdown(max_chars=1200)
    assert "solve_scripts/id_rsa" in snap

    # Verify resume archives overflow messages BEFORE evaluating can_resume_history so messages[:2] stays intact
    async def _run() -> None:
        settings = Settings(workspace_dir=tmp_path / "ws_ttl")
        settings.budget.solver_mode = "continuous"
        settings.budget.context_archive_max_tokens = 200
        settings.budget.context_archive_low_watermark_tokens = 120
        settings.budget.context_archive_keep_recent_turns = 2
        settings.budget.enable_auto_rag_on_bootstrap = False
        settings.budget.enable_auto_rag_on_stagnation = False
        settings.enable_docs_search = False

        class _TtlAdapter(PlatformAdapter):
            async def list_challenges(self) -> list[ChallengeSpec]:
                return []

            async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
                return ChallengeInstance(challenge_id=challenge_id, target_url=None)

            async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
                return SubmitResult(accepted=True, challenge_completed=True, score_delta=100.0, message="ok")

            async def close_challenge(self, challenge_id: str) -> None:
                return None

            async def get_hint_info(self, challenge_id: str) -> HintInfo:
                return HintInfo(available=False)

            async def unlock_hint(self, challenge_id: str) -> str:
                return ""

            async def poll_injected_message(self) -> str | None:
                return None

        def _handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json=_chat_resp(
                    tool_calls=[
                        {
                            "id": "tc_sub",
                            "type": "function",
                            "function": {"name": "submit_flag", "arguments": json.dumps({"answer": "flag{ttl_archived_resume_ok}"})},
                        }
                    ]
                ),
            )

        router = LLMRouter(settings, transport=httpx.MockTransport(_handler))
        ckpt = CheckpointManager(settings.checkpoints_dir)
        logger = TraceLogger(settings.logs_dir, run_id="test-ttl-archive")
        solver = SolverLoop(
            settings=settings,
            adapter=_TtlAdapter(),
            llm_router=router,
            tools=[_EchoTool()],
            budget=BudgetTracker(),
            evolution=EvolutionMemory(settings.evolution_db_dir),
            checkpoints=ckpt,
            logger=logger,
        )
        # Seed checkpoint with gen=1 oversized history (> archive_max_tokens) and valid static messages[:2]
        seed_msgs: list[dict[str, Any]] = [
            {"role": "system", "content": solver.system_prompt},
            {"role": "user", "content": "STATIC_BRIEF_LOCK"},
            {"role": "user", "content": "DYNAMIC_INIT"},
        ]
        prefix_toks = estimate_messages_tokens(seed_msgs)
        settings.budget.context_archive_keep_recent_turns = 1
        settings.budget.context_archive_max_tokens = prefix_toks + 700
        settings.budget.context_archive_low_watermark_tokens = prefix_toks + 350
        for i in range(10):
            seed_msgs.append(
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": f"old_{i}", "type": "function", "function": {"name": "echo_probe", "arguments": "{}"}}],
                }
            )
            seed_msgs.append({"role": "tool", "tool_call_id": f"old_{i}", "content": "X" * 600})
        assert estimate_messages_tokens(seed_msgs) > settings.budget.context_archive_max_tokens

        pre_state = ChallengeCheckpoint(
            challenge_id="b-02",
            blackboard=bb,
            instance_generation=1,
            instance_started=False,
            pre_recon_done=True,
            messages=seed_msgs,
        )
        ckpt.save_challenge_state("b-02", pre_state)

        out = await solver.solve_challenge(
            ChallengeSpec(challenge_id="b-02", title="Pivot TTL", category="pentest_lateral_cloud", description="Pivot"),
            max_steps_this_slice=3,
        )
        await router.aclose()
        assert out.solved is True
        events = [e.get("event_type") for e in logger.read_events()]
        assert "continuous_history_preserved" in events
        assert "rfc1918_pivots_marked_stale" in events

    asyncio.run(_run())


def test_target_health_isolated_per_host_port() -> None:
    mon = TargetHealthMonitor(window_size=10, degrade_consecutive_failures=3, recover_consecutive_successes=3)
    mon.set_primary_host_port("10.0.1.5:8080")
    mon.record_outcome(ok=True, status_code=200, host_port="10.0.1.5:8080")

    # Probing an unreachable lateral internal port 4 times MUST NOT degrade primary entry!
    for _ in range(4):
        mon.record_outcome(ok=False, error="ConnectError", host_port="10.0.2.99:445")

    assert mon.is_degraded("10.0.2.99:445") is True
    assert mon.is_degraded("10.0.1.5:8080") is False
    assert mon.is_degraded() is False
    assert mon.allowed_subagent_concurrency(default_max=2) == 2

    # HttpTool passes extracted host:port into mounted monitor
    async def _run_http() -> None:
        def _http_handler(req: httpx.Request) -> httpx.Response:
            if req.url.host == "10.0.2.99":
                return httpx.Response(503, text="unavailable")
            return httpx.Response(200, text="ok")

        tool = HttpTool(transport=httpx.MockTransport(_http_handler))
        tool.bind_target_health(mon)
        for _ in range(3):
            await tool.execute(url="http://10.0.2.99:9000/check")
        assert mon.is_degraded("10.0.2.99:9000") is True
        assert mon.is_degraded("10.0.1.5:8080") is False
        assert mon.is_degraded() is False

    asyncio.run(_run_http())


def test_wait_window_evolution_excluded_from_global_cost_budget(tmp_path: Path) -> None:
    async def _run() -> None:
        settings = Settings(workspace_dir=tmp_path / "ws_evo")
        apply_aliyun_profile(settings)
        assert settings.budget.context_archive_max_tokens == 72000
        assert settings.budget.chap_token_threshold == 112000
        assert settings.budget.continuous_challenge_max_steps == 180
        assert settings.budget.multi_flag_max_multiplier == 4.0

        def _handler(req: httpx.Request) -> httpx.Response:
            card_json = json.dumps(
                {
                    "target_signatures": ["flask", "jinja2", "cookie_auth"],
                    "effective_tactics": ["Inspect response headers and template boundary safely"],
                    "dead_ends": ["Unrelated static asset endpoints"],
                    "signal_pattern": "Flask Werkzeug header with template error",
                    "verification_method": "Confirm deterministic diagnostic marker",
                    "boundary_pattern": "Single-service HTTP endpoint",
                }
            )
            return httpx.Response(200, json=_chat_resp(content=card_json, prompt_tokens=1000, completion_tokens=200))

        budget = BudgetTracker()
        # Set global cost cap very tight so any leak into total_cost_usd would exceed it
        settings.budget.max_total_cost_usd = 0.0001
        router = LLMRouter(
            settings,
            transport=httpx.MockTransport(_handler),
            supports_distillation=True,
            budget=budget,
        )
        evo = EvolutionMemory(settings.evolution_db_dir)
        bb = Blackboard(challenge_id="ali-w1", category="web")
        bb.add_fact("Confirmed Werkzeug Flask header on service", evidence="Server: Werkzeug", step=2, state="verified")
        chal = ChallengeSpec(challenge_id="ali-w1", title="Flask Service", category="web", description="Web app")

        res = await evo.run_wait_window_evolution(
            challenge=chal,
            blackboard=bb,
            solved=True,
            corpus_version="v0.9.1",
            llm_router=router,
            budget=budget,
            max_calls=2,
            max_cost_usd=0.05,
        )
        await router.aclose()
        assert res["cost_usd"] > 0.0
        assert budget.wait_window_cost_usd > 0.0
        assert budget.total_cost_usd == 0.0, "Wait-window evolution must NOT charge global total_cost_usd"

    asyncio.run(_run())


def test_aliyun_preflight_crlf_check_reports_real_flag(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    fake_root = tmp_path / "repo"
    (fake_root / "scripts").mkdir(parents=True)
    (fake_root / "config").mkdir(parents=True)
    (fake_root / "tihu_agent" / "tools").mkdir(parents=True)
    (fake_root / ".github" / "workflows").mkdir(parents=True)

    # Copy minimal required files, then inject real CRLF into entrypoint_supervisor.sh
    shutil.copy2(repo_root / "Dockerfile", fake_root / "Dockerfile")
    shutil.copy2(repo_root / "pyproject.toml", fake_root / "pyproject.toml")
    shutil.copy2(repo_root / "config" / "aliyun_protocol.yaml", fake_root / "config" / "aliyun_protocol.yaml")
    shutil.copy2(repo_root / "tihu_agent" / "tools" / "binary_tool.py", fake_root / "tihu_agent" / "tools" / "binary_tool.py")
    shutil.copy2(
        repo_root / ".github" / "workflows" / "build-image.yml",
        fake_root / ".github" / "workflows" / "build-image.yml",
    )
    crlf_bytes = (repo_root / "scripts" / "entrypoint_supervisor.sh").read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    (fake_root / "scripts" / "entrypoint_supervisor.sh").write_bytes(crlf_bytes)

    checks = aliyun_preflight.run_static_checks(project_root=fake_root)
    sup_check = next(c for c in checks if c["name"] == "supervisor_script_exists_and_lf")
    assert sup_check["passed"] is False
    assert "crlf=True" in sup_check["detail"]

    # Real repo must pass 10/10 with crlf=False
    real_checks = aliyun_preflight.run_static_checks(project_root=repo_root)
    real_sup = next(c for c in real_checks if c["name"] == "supervisor_script_exists_and_lf")
    assert real_sup["passed"] is True
    assert "crlf=False" in real_sup["detail"]
    assert all(c["passed"] for c in real_checks)


def test_llm_router_pooled_client_evict_defers_close_until_inflight_zero(tmp_path: Path) -> None:
    async def _run() -> None:
        req_b_started = asyncio.Event()
        req_a_retired_old = asyncio.Event()
        req_a_attempts = 0
        req_b_attempts = 0
        closed_client_ids: list[int] = []
        built_client_ids: list[int] = []

        async def _handler(req: httpx.Request) -> httpx.Response:
            nonlocal req_a_attempts, req_b_attempts
            body = json.loads(req.content.decode("utf-8"))
            tag = str(body["messages"][-1]["content"])
            if tag == "REQ_A":
                req_a_attempts += 1
                if req_a_attempts == 1:
                    await req_b_started.wait()
                    raise httpx.ReadTimeout("Simulated timeout on slot A")
                return httpx.Response(200, json=_chat_resp(content="A_RECOVERED"))
            # REQ_B: attempt 1 returns 503 AFTER REQ_A has retired the shared client, forcing retry path!
            req_b_attempts += 1
            if req_b_attempts == 1:
                req_b_started.set()
                await req_a_retired_old.wait()
                # Shared client MUST NOT be closed while REQ_B is still in-flight!
                assert built_client_ids[0] not in closed_client_ids
                return httpx.Response(503, text="transient upstream 503")
            return httpx.Response(200, json=_chat_resp(content="B_RECOVERED"))

        settings = Settings(workspace_dir=tmp_path / "ws_pool_race")
        settings.llm.retry_backoff_sec = 0.01
        router = LLMRouter(settings, transport=httpx.MockTransport(_handler))

        orig_build = router._build_client

        def _tracked_build(timeout: float) -> httpx.AsyncClient:
            cli = orig_build(timeout)
            cid = id(cli)
            built_client_ids.append(cid)
            orig_aclose = cli.aclose

            async def _wrapped_aclose() -> None:
                closed_client_ids.append(cid)
                await orig_aclose()

            cli.aclose = _wrapped_aclose  # type: ignore[method-assign]
            return cli

        router._build_client = _tracked_build  # type: ignore[method-assign]

        orig_retire = router._retire_pooled_client

        def _tracked_retire(cli: httpx.AsyncClient) -> None:
            orig_retire(cli)
            req_a_retired_old.set()

        router._retire_pooled_client = _tracked_retire  # type: ignore[method-assign]

        res_a, res_b = await asyncio.gather(
            router.chat(tier="fast", messages=[{"role": "user", "content": "REQ_A"}]),
            router.chat(tier="fast", messages=[{"role": "user", "content": "REQ_B"}]),
        )
        assert res_a.content == "A_RECOVERED"
        assert res_b.content == "B_RECOVERED"
        assert len(built_client_ids) >= 2
        # Old retired client MUST have been closed cleanly once REQ_B finished its in-flight post!
        assert built_client_ids[0] in closed_client_ids
        await router.aclose()
        assert built_client_ids[1] in closed_client_ids

    asyncio.run(_run())


def test_cairn_stream_mode_defers_close_on_non_terminal(tmp_path: Path) -> None:
    async def _run() -> None:
        class _CairnStreamAdapter(PlatformAdapter):
            def __init__(self) -> None:
                self.close_calls: list[str] = []

            async def list_challenges(self) -> list[ChallengeSpec]:
                return []

            async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
                return ChallengeInstance(challenge_id=challenge_id, target_url=None)

            async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
                return SubmitResult(accepted=False, challenge_completed=False, score_delta=0.0, message="no")

            async def close_challenge(self, challenge_id: str) -> None:
                self.close_calls.append(challenge_id)

            async def get_hint_info(self, challenge_id: str) -> HintInfo:
                return HintInfo(available=False)

            async def unlock_hint(self, challenge_id: str) -> str:
                return ""

            async def poll_injected_message(self) -> str | None:
                return None

        def _handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8"))
            if not body.get("tools"):
                dec = {
                    "execution_mode": "deep_single",
                    "intents": [{"intent_id": "w1", "goal": "probe", "target_surface": "/", "max_steps": 1}],
                    "reason_note": "single round",
                }
                return httpx.Response(200, json=_chat_resp(content=json.dumps(dec)))
            return httpx.Response(200, json=_chat_resp(content='{"summary": "no flag yet"}'))

        settings = Settings(workspace_dir=tmp_path / "ws_cairn_defer")
        settings.budget.solver_mode = "cairn"
        settings.budget.schedule_mode = "single_challenge_stream"
        settings.budget.enable_auto_rag_on_bootstrap = False
        settings.budget.enable_auto_rag_on_stagnation = False
        settings.enable_docs_search = False

        adapter = _CairnStreamAdapter()
        router = LLMRouter(settings, transport=httpx.MockTransport(_handler))
        ckpt = CheckpointManager(settings.checkpoints_dir)
        pre_bb = Blackboard(challenge_id="ali-cairn-defer", category="web")
        ckpt.save_challenge_state(
            "ali-cairn-defer",
            ChallengeCheckpoint(
                challenge_id="ali-cairn-defer",
                blackboard=pre_bb,
                pre_recon_done=True,
                bootstrap_done=True,
            ),
        )
        solver = SolverLoop(
            settings=settings,
            adapter=adapter,
            llm_router=router,
            tools=[_EchoTool()],
            budget=BudgetTracker(),
            evolution=EvolutionMemory(settings.evolution_db_dir),
            checkpoints=ckpt,
            logger=TraceLogger(settings.logs_dir, run_id="test-cairn-defer"),
        )
        out = await solver.solve_challenge(
            ChallengeSpec(challenge_id="ali-cairn-defer", title="Cairn Stream", category="web", description="Desc"),
            max_cairn_rounds=1,
            schedule_mode="single_challenge_stream",
        )
        await router.aclose()
        assert out.status == "step_slice_done"
        assert adapter.close_calls == [], "Cairn non-terminal yield in stream mode must defer close_challenge()"

    asyncio.run(_run())
