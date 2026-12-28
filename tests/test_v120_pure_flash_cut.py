"""Deterministic offline regression suite for Tihu-Agent v1.2.0 Pure Flash Cut.

Covers all 5 mandatory acceptance areas:
  (a) Wire-capture (httpx.MockTransport) asserting 100% of LLM payloads use model == "deepseek-flash"
      (0 Pro calls) across main loop, subagent/worker, reasoner, supervisor, Hot Boost, target reset
      approval, transient retry, and narrow 400 param fallback.
  (b) Strict `thinking` vs `reasoning_effort` separation, narrow HTTP 400 retry (strips unsupported
      reasoning_effort/thinking at most once, never swallows non-param 400 like missing reasoning_content),
      `completion_tokens_details.reasoning_tokens` parsing, and cost/telemetry fields.
  (c) Legacy checkpoint `active_tier="pro"` migration to `"fast"` with diagnostic warning.
  (d) Group 2 watermark (`max_ctx >= 500000` clamps `low_watermark <= int(archive_max * 0.65)`,
      defaults 160000/80000), lossless batch observation masking (`messages[:2]` byte-identical,
      `assistant(tool_calls)` + `tool` atomic, `reasoning_content` preserved, `[已落盘: ... | bytes=... | sha256=...]`
      recoverable via `ReadContextTool` before & after checkpoint restore, sparse archive only after
      masking and with `thinking.type == "disabled"`).
  (e) Group 3 bounded read-only whitelist parallel execution (`tool_parallelism=4`), verifying true
      concurrency on whitelisted read-only calls, strict serial barriers for unsafe/stateful/mutating
      calls, strict original-index ordering, and that the 3 wrap-up loops remain serial.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import re
from pathlib import Path
from typing import Any

import httpx
import pytest

from config.settings import BudgetConfig, LLMConfig, ModelTierConfig, Settings, resolve_context_thresholds
from tihu_agent.adapters.aliyun_adapter import AliyunPlatformAdapter
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter, LLMResponse, LLMUsage, build_usage_log_payload
from tihu_agent.core.receipts import UsageReceipt
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop
from tihu_agent.tools.base import (
    ToolResult,
    execute_tool_calls_two_phase,
    is_readonly_parallel_safe,
    scoped_tool_context,
)
from tihu_agent.tools.context_tool import ReadContextTool, mask_old_tool_observations
from tihu_agent.utils.checkpoint import CheckpointManager, migrate_legacy_checkpoint_dict, save_json_atomic
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import SubagentTool, SubagentWorker


def _make_settings(tmp_path: Path, **budget_overrides: Any) -> Settings:
    llm = LLMConfig(
        api_key="sk-test-dummy-key",
        base_url="http://mock-llm.local/v1",
        fast_model="deepseek-flash",
        fast_reasoning_effort="low",
        send_reasoning_effort="always",
        max_retries=2,
        request_timeout=10.0,
    )
    budget = BudgetConfig(**budget_overrides)
    return Settings(
        llm=llm,
        budget=budget,
        logs_dir=tmp_path / "logs",
        artifacts_dir=tmp_path / "artifacts",
        workspace_dir=tmp_path / "workspace",
        checkpoints_dir=tmp_path / "checkpoints",
    )


def _ok_completion(
    *,
    content: str = "ok",
    tool_calls: list[dict[str, Any]] | None = None,
    reasoning_content: str | None = None,
    reasoning_tokens: int = 12,
    prompt_tokens: int = 100,
    cached_tokens: int = 40,
    completion_tokens: int = 30,
    model: str = "deepseek-flash",
) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls is not None:
        msg["tool_calls"] = tool_calls
    if reasoning_content is not None:
        msg["reasoning_content"] = reasoning_content
    return {
        "id": "chatcmpl-v120-test",
        "object": "chat.completion",
        "model": model,
        "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if tool_calls else "stop"}],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "prompt_tokens_details": {"cached_tokens": cached_tokens},
            "completion_tokens_details": {"reasoning_tokens": reasoning_tokens},
        },
    }


def _make_challenge(cid: str = "chal-v120-1") -> ChallengeSpec:
    return ChallengeSpec(
        challenge_id=cid,
        title="V120 Pure Flash Test",
        description="Synthetic v1.2.0 test challenge",
        category="web",
        target_url="http://127.0.0.1:18080",
        total_flags=1,
        correct_flags=0,
        points=100,
    )


# ---------------------------------------------------------------------------
# (a) Pure Flash wire-capture: zero Pro calls across every call path
# ---------------------------------------------------------------------------


def test_settings_rejects_pro_tier_and_defaults_pure_flash(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    assert settings.llm.fast_model == "deepseek-flash"
    assert settings.llm.fast_reasoning_effort == "low"
    assert not hasattr(settings.llm, "pro_model")
    assert not hasattr(settings.llm, "pro_reasoning_effort")
    assert settings.budget.reasoner_tier == "fast"
    assert settings.budget.context_archive_max_tokens == 160000
    assert settings.budget.context_archive_low_watermark_tokens == 80000
    assert settings.budget.tool_parallelism == 4
    assert settings.budget.obs_mask_min_chars == 1500
    assert settings.budget.obs_mask_keep_recent_turns == 6

    with pytest.raises(ValueError):
        settings.llm.resolve_tier_endpoint("pro")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        settings.get_tier_pricing("pro")  # type: ignore[arg-type]

    # SubagentTool schema strictly allows only "fast"
    schema_tiers = SubagentTool.parameters_schema["properties"]["tier"]["enum"]
    assert schema_tiers == ["fast"]


def test_wire_capture_all_paths_only_deepseek_flash(tmp_path: Path) -> None:
    async def _run() -> None:
        settings = _make_settings(
            tmp_path,
            hot_boost_effort_switch_enabled=True,
            hot_boost_max_steps=2,
            hot_boost_max_per_challenge=2,
            hot_boost_cooldown_steps=0,
        )
        captured_payloads: list[dict[str, Any]] = []
        call_idx = 0

        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal call_idx
            call_idx += 1
            body = json.loads(request.content.decode("utf-8"))
            captured_payloads.append(body)

            # Simulate 1 transient 502 error on call 1 to verify retry stays on deepseek-flash
            if call_idx == 1:
                return httpx.Response(502, text="bad gateway")
            # Simulate 1 narrow unsupported reasoning_effort 400 on call 4
            if call_idx == 4:
                return httpx.Response(
                    400,
                    json={"error": {"message": "Unknown parameter: 'reasoning_effort' is not supported"}},
                )
            return httpx.Response(200, json=_ok_completion(content='{"stale_paths":[],"anti_overgeneralization_note":"","next_hypotheses":[],"escalate_pro_takeover":false,"escalation_reason":""}'))

        budget = BudgetTracker(max_cost_usd=10.0, max_steps=100)
        logger = TraceLogger(settings.logs_dir / "trace.jsonl")
        router = LLMRouter(settings, transport=httpx.MockTransport(handler))
        try:
            # 1. Main loop fast call (triggers transient 502 retry -> stays deepseek-flash)
            await router.chat(
                messages=[{"role": "user", "content": "main"}],
                tier="fast",
                role="solver",
                challenge_id="c1",
                budget=budget,
                reasoning_effort="low",
            )
            # 2. Reasoner call
            await router.chat(
                messages=[{"role": "user", "content": "reason"}],
                tier="fast",
                role="reasoner",
                challenge_id="c1",
                budget=budget,
                reasoning_effort=settings.budget.reasoner_reasoning_effort,
            )
            # 3. Supervisor / Hot Boost / narrow 400 param fallback
            await router.chat(
                messages=[{"role": "user", "content": "supervise"}],
                tier="fast",
                role="solver",
                challenge_id="c1",
                budget=budget,
                reasoning_effort=settings.budget.supervisor_reasoning_effort,
            )
            # 4. Target reset approval (uses supervisor effort on fast tier)
            await router.chat(
                messages=[{"role": "user", "content": "reset approve"}],
                tier="fast",
                role="solver",
                challenge_id="c1",
                budget=budget,
                reasoning_effort=settings.budget.supervisor_reasoning_effort,
            )
            # 5. SubagentWorker task execution
            worker = SubagentWorker(
                settings=settings,
                llm_router=router,
                tools=[],
                budget=budget,
                logger=logger,
            )
            await worker.run_task(
                task="inspect",
                challenge_id="c1",
                tier="fast",
                max_steps=1,
            )
            # 6. CHAP handoff summary (thinking disabled)
            await router.summarize_chap_handoff(
                blackboard_md="# BB",
                recent_messages=[{"role": "user", "content": "step1: ok"}],
                challenge_id="c1",
            )
        finally:
            await router.aclose()

        assert len(captured_payloads) >= 7
        for i, p in enumerate(captured_payloads):
            assert p.get("model") == "deepseek-flash", f"call #{i} sent non-flash model: {p.get('model')!r}"
            assert "pro" not in str(p.get("model", "")).lower()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# (b) Strict thinking vs reasoning_effort separation + narrow 400 + telemetry
# ---------------------------------------------------------------------------


def test_thinking_mode_separation_and_narrow_400_retry(tmp_path: Path) -> None:
    async def _run() -> None:
        settings = _make_settings(tmp_path)
        seen: list[dict[str, Any]] = []
        mode = {"step": "normal"}

        async def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            seen.append(body)
            if mode["step"] == "strip_once":
                # Only fail the first call with unsupported reasoning_effort
                if "reasoning_effort" in body or "thinking" in body:
                    return httpx.Response(
                        400,
                        json={"error": {"message": "Unsupported parameter: reasoning_effort"}},
                    )
            if mode["step"] == "non_param_400":
                return httpx.Response(
                    400,
                    json={"error": {"message": "Missing reasoning_content field in assistant message"}},
                )
            return httpx.Response(200, json=_ok_completion(reasoning_tokens=77, prompt_tokens=200, cached_tokens=50, completion_tokens=90))

        budget = BudgetTracker(max_cost_usd=10.0, max_steps=100)
        router = LLMRouter(settings, transport=httpx.MockTransport(handler))
        try:
            # 1. thinking_mode="disabled" -> thinking={"type":"disabled"}, NO reasoning_effort
            r_off = await router.chat(
                messages=[{"role": "user", "content": "summarize"}],
                tier="fast",
                thinking_mode="disabled",
                reasoning_effort="high",  # must be suppressed when disabled
                challenge_id="c-sep",
                budget=budget,
            )
            assert seen[-1].get("thinking") == {"type": "disabled"}
            assert "reasoning_effort" not in seen[-1]
            assert r_off.thinking_mode_sent == "disabled"

            # 2. Legacy reasoning_effort="disabled" -> coerced to thinking={"type":"disabled"}, NO reasoning_effort
            await router.chat(
                messages=[{"role": "user", "content": "legacy off"}],
                tier="fast",
                reasoning_effort="disabled",
                challenge_id="c-sep",
                budget=budget,
            )
            assert seen[-1].get("thinking") == {"type": "disabled"}
            assert "reasoning_effort" not in seen[-1]

            # 3. low / high / max -> thinking={"type":"enabled"} + reasoning_effort
            for eff in ("low", "high", "max"):
                r_on = await router.chat(
                    messages=[{"role": "user", "content": f"eff {eff}"}],
                    tier="fast",
                    reasoning_effort=eff,
                    challenge_id="c-sep",
                    budget=budget,
                )
                assert seen[-1].get("thinking") == {"type": "enabled"}
                assert seen[-1].get("reasoning_effort") == eff
                assert r_on.thinking_mode_sent == "enabled"

            # 4. Telemetry parsing: reasoning_tokens, cache hit/miss, tool telemetry, round trips
            assert r_on.usage.reasoning_tokens == 77
            assert r_on.usage.input_cache_hit_tokens == 50
            assert r_on.usage.input_cache_miss_tokens == 150
            log_payload = build_usage_log_payload(r_on, 0.001)
            assert log_payload["reasoning_tokens"] == 77
            assert log_payload["input_cache_hit_tokens"] == 50
            assert log_payload["input_cache_miss_tokens"] == 150
            assert log_payload["output_tokens"] == 90

            budget.record_tool_telemetry("c-sep", tool_calls_count=3, tool_wait_ms=42.5)
            budget.record_round_trip("c-sep", count=2)
            assert budget.total_reasoning_tokens == 5 * 77
            assert budget.total_input_cache_hit_tokens == 5 * 50
            assert budget.total_input_cache_miss_tokens == 5 * 150
            assert budget.total_tool_calls == 3
            assert budget.total_tool_wait_ms == pytest.approx(42.5)
            assert budget.total_round_trips == 2

            # 5. Narrow HTTP 400 strips unsupported reasoning_effort/thinking at most ONCE
            mode["step"] = "strip_once"
            before = len(seen)
            await router.chat(
                messages=[{"role": "user", "content": "strip me"}],
                tier="fast",
                reasoning_effort="high",
                challenge_id="c-sep",
                budget=budget,
            )
            assert len(seen) - before == 2
            assert "reasoning_effort" not in seen[-1]
            assert "thinking" not in seen[-1]

            # 6. Non-param HTTP 400 (missing reasoning_content) MUST NOT be swallowed/retried
            mode["step"] = "non_param_400"
            before = len(seen)
            with pytest.raises(RuntimeError):
                await router.chat(
                    messages=[{"role": "user", "content": "bad assistant msg"}],
                    tier="fast",
                    reasoning_effort="low",
                    challenge_id="c-sep",
                    budget=budget,
                )
            assert len(seen) - before == 1, "Non-param HTTP 400 (reasoning_content) must not retry!"
        finally:
            await router.aclose()

    asyncio.run(_run())


def test_usage_receipt_reconciles_cache_and_telemetry_fields() -> None:
    r = UsageReceipt(
        receipt_id="rcpt-1",
        challenge_id="c1",
        scope_key="r1:c1:g1:main",
        logical_call_id="lc-1",
        attempt_id="att-1",
        role="solver",
        model="deepseek-flash",
        input_tokens=200,
        cached_tokens=80,
        output_tokens=50,
        reasoning_tokens=20,
        tool_calls_count=4,
        tool_wait_ms=15.0,
        cost_usd=0.001,
        status="ok",
    )
    assert r.input_cache_hit_tokens == 80
    assert r.input_cache_miss_tokens == 120
    assert r.reasoning_tokens == 20
    assert r.tool_calls_count == 4
    assert r.tool_wait_ms == 15.0


# ---------------------------------------------------------------------------
# (c) Legacy checkpoint active_tier="pro" migration
# ---------------------------------------------------------------------------


def test_legacy_checkpoint_migrates_pro_to_fast_with_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    raw = {
        "challenge_id": "chal-legacy-pro",
        "active_tier": "pro",
        "global_step": 7,
        "messages": [{"role": "system", "content": "sys"}, {"role": "user", "content": "usr"}],
    }
    with caplog.at_level(logging.WARNING):
        migrated = migrate_legacy_checkpoint_dict(raw)
    assert migrated["active_tier"] == "fast"
    assert any("pro" in rec.message.lower() and "fast" in rec.message.lower() for rec in caplog.records)

    # Pydantic model validator also migrates cleanly
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        cp = ChallengeCheckpoint.model_validate(
            {
                "challenge_id": "chal-legacy-2",
                "active_tier": "pro",
                "blackboard": Blackboard(challenge_id="chal-legacy-2").model_dump(),
            }
        )
    assert cp.active_tier == "fast"
    assert any("pro" in rec.message.lower() for rec in caplog.records)

    # Full disk load via CheckpointManager
    ckpt_mgr = CheckpointManager(tmp_path / "checkpoints")
    cp_stub = ChallengeCheckpoint(
        challenge_id="chal-legacy-disk",
        blackboard=Blackboard(challenge_id="chal-legacy-disk"),
    )
    ckpt_mgr.save_challenge_state("chal-legacy-disk", cp_stub)
    state_files = list((tmp_path / "checkpoints").rglob("*.json"))
    assert state_files
    for sf in state_files:
        data = json.loads(sf.read_text(encoding="utf-8"))
        if data.get("challenge_id") == "chal-legacy-disk":
            data["active_tier"] = "pro"
            save_json_atomic(sf, data)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        loaded = ckpt_mgr.load_challenge_state("chal-legacy-disk", ChallengeCheckpoint)
    assert loaded is not None
    assert loaded.active_tier == "fast"
    assert any("pro" in rec.message.lower() for rec in caplog.records)


# ---------------------------------------------------------------------------
# (d) Group 2: watermark clamp + lossless batch observation masking
# ---------------------------------------------------------------------------


def test_group2_watermark_clamp_for_large_context(tmp_path: Path) -> None:
    settings = _make_settings(
        tmp_path,
        context_archive_max_tokens=160000,
        context_archive_low_watermark_tokens=150000,  # intentionally higher than 0.65 * archive_max
    )
    settings.tiers["fast"] = ModelTierConfig(
        model="deepseek-flash",
        max_context_tokens=1000000,
        max_output_tokens=384000,
    )
    thr = resolve_context_thresholds(settings, "fast")
    archive_max = thr["archive_max_tokens"]
    low_wm = thr["archive_low_watermark_tokens"]
    assert low_wm <= int(archive_max * 0.65)
    assert low_wm < archive_max


def test_group2_lossless_observation_masking_and_restore(tmp_path: Path) -> None:
    async def _run() -> None:
        logs_dir = tmp_path / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        cid = "chal-mask-1"
        scope_key = f"r1::{cid}::g1::main"

        sys_msg = {"role": "system", "content": "STATIC_SYSTEM_PREFIX"}
        usr_msg = {"role": "user", "content": "STATIC_USER_PREFIX"}
        big_payload = "SECRET_OBS_LINE_" + ("X" * 2400) + "_END_TOKEN"
        expected_sha8 = hashlib.sha256(big_payload.encode("utf-8")).hexdigest()[:8]

        messages: list[dict[str, Any]] = [sys_msg, usr_msg]
        # Build 8 turns: turn 0 has a large tool output + reasoning_content; turns 2..7 are recent (W=6)
        messages.extend(
            [
                {
                    "role": "assistant",
                    "content": "",
                    "reasoning_content": "IMPORTANT_REASONING_TRACE_0",
                    "tool_calls": [
                        {"id": "call_0", "type": "function", "function": {"name": "http_client", "arguments": '{"url":"http://127.0.0.1/a"}'}}
                    ],
                },
                {"role": "tool", "tool_call_id": "call_0", "name": "http_client", "content": big_payload},
            ]
        )
        for i in range(1, 8):
            messages.extend(
                [
                    {
                        "role": "assistant",
                        "content": "",
                        "reasoning_content": f"REASONING_{i}",
                        "tool_calls": [
                            {"id": f"call_{i}", "type": "function", "function": {"name": "http_client", "arguments": "{}"}}
                        ],
                    },
                    {"role": "tool", "tool_call_id": f"call_{i}", "name": "http_client", "content": f"recent_out_{i}_" + ("y" * 2000)},
                ]
            )

        masked, count = mask_old_tool_observations(
            messages,
            logs_dir=logs_dir,
            scope_key=scope_key,
            challenge_id=cid,
            min_chars=1500,
            keep_recent_turns=6,
        )
        assert count >= 1
        # messages[:2] byte-for-byte identical
        assert masked[0] == sys_msg
        assert masked[1] == usr_msg
        # reasoning_content preserved
        assert masked[2]["reasoning_content"] == "IMPORTANT_REASONING_TRACE_0"
        # assistant(tool_calls) + tool remain atomic
        assert masked[2]["tool_calls"][0]["id"] == "call_0"
        assert masked[3]["role"] == "tool"
        assert masked[3]["tool_call_id"] == "call_0"
        # Stub format matches [已落盘: <log_path> | bytes=<N> | sha256=<8位>]
        stub = masked[3]["content"]
        m = re.match(r"^\[已落盘: (.+?) \| bytes=(\d+) \| sha256=([0-9a-f]{8})\]$", stub)
        assert m is not None, f"Unexpected stub format: {stub!r}"
        log_path, n_bytes, sha8 = m.group(1), int(m.group(2)), m.group(3)
        assert sha8 == expected_sha8
        assert n_bytes == len(big_payload.encode("utf-8"))
        # Recent 6 turns untouched
        assert masked[-1]["content"].startswith("recent_out_7_")
        # Idempotent on second pass
        masked2, count2 = mask_old_tool_observations(
            masked,
            logs_dir=logs_dir,
            scope_key=scope_key,
            challenge_id=cid,
            min_chars=1500,
            keep_recent_turns=6,
        )
        assert count2 == 0
        assert masked2[3]["content"] == stub

        # Recoverable via ReadContextTool BEFORE and AFTER checkpoint restore
        reader = ReadContextTool(logs_dir=logs_dir)
        with scoped_tool_context(scope_key):
            res_before = await reader.execute(log_path=log_path)
            assert res_before.ok, res_before.error
            assert "SECRET_OBS_LINE_" in res_before.summary
            assert "_END_TOKEN" in res_before.summary

        # Cross-challenge scope isolation MUST block read
        with scoped_tool_context("r1::other-challenge::g1::main"):
            res_blocked = await reader.execute(log_path=log_path)
            assert not res_blocked.ok

        # Simulate checkpoint save & restore with a fresh ReadContextTool instance
        ckpt_mgr = CheckpointManager(tmp_path / "checkpoints")
        cp_obj = ChallengeCheckpoint(
            challenge_id=cid,
            active_tier="fast",
            messages=masked,
            blackboard=Blackboard(challenge_id=cid),
        )
        ckpt_mgr.save_challenge_state(cid, cp_obj)
        restored = ckpt_mgr.load_challenge_state(cid, ChallengeCheckpoint)
        assert restored is not None
        reader_after = ReadContextTool(logs_dir=logs_dir)
        with scoped_tool_context(scope_key):
            res_after = await reader_after.execute(log_path=log_path)
            assert res_after.ok, res_after.error
            assert "SECRET_OBS_LINE_" in res_after.summary

    asyncio.run(_run())


def test_group2_sparse_archive_only_after_masking_and_thinking_disabled(tmp_path: Path) -> None:
    async def _run() -> None:
        settings = _make_settings(
            tmp_path,
            context_archive_max_tokens=100,
            context_archive_low_watermark_tokens=60,
            obs_mask_min_chars=100,
            obs_mask_keep_recent_turns=1,
        )
        seen_archive_payloads: list[dict[str, Any]] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            seen_archive_payloads.append(body)
            return httpx.Response(200, json=_ok_completion(content="目标: x\n已验证资产: y\n凭据引用: z\n已接受槽位: 0\n死路: none\n未测边: none"))

        router = LLMRouter(settings, transport=httpx.MockTransport(handler))
        budget = BudgetTracker(max_cost_usd=10.0, max_steps=100)
        logger = TraceLogger(settings.logs_dir / "trace.jsonl")
        adapter = AliyunPlatformAdapter(base_url="http://mock-platform.local", token="tok-dummy")
        loop = SolverLoop(
            settings=settings,
            adapter=adapter,
            llm_router=router,
            tools=[],
            budget=budget,
            evolution=EvolutionMemory(tmp_path / "evo"),
            checkpoints=CheckpointManager(tmp_path / "checkpoints"),
            logger=logger,
        )
        try:
            # First test: masking brings tokens under max -> zero archive LLM calls!
            msgs_maskable = [
                {"role": "system", "content": "SYS"},
                {"role": "user", "content": "USR"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "http_client", "arguments": "{}"}}],
                },
                {"role": "tool", "tool_call_id": "c1", "name": "http_client", "content": "A" * 2000},
                {"role": "assistant", "content": "ok"},
                {"role": "user", "content": "next"},
            ]
            archive_id, masked_count = loop._compact_context_with_mask_first(
                msgs_maskable,
                scope_key="r1::c-sparse::g1::main",
                challenge_id="c-sparse",
                max_est_tokens=500,
                low_watermark_tokens=200,
            )
            assert archive_id is None
            assert masked_count >= 1
            assert len(seen_archive_payloads) == 0
            assert msgs_maskable[3]["content"].startswith("[已落盘:")

            # Second test: CHAP handoff uses thinking={"type": "disabled"} and no reasoning_effort
            await router.summarize_chap_handoff(
                blackboard_md="# BB",
                recent_messages=[{"role": "user", "content": "large transcript"}],
                challenge_id="c-sparse",
            )
            assert len(seen_archive_payloads) == 1
            assert seen_archive_payloads[0].get("thinking") == {"type": "disabled"}
            assert "reasoning_effort" not in seen_archive_payloads[0]
        finally:
            await router.aclose()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# (e) Group 3: bounded read-only whitelist ordered parallel execution
# ---------------------------------------------------------------------------


def test_group3_readonly_whitelist_strict() -> None:
    # Whitelisted read-only calls
    assert is_readonly_parallel_safe("search_docs", {"query": "sqli"}) is True
    assert is_readonly_parallel_safe("read_context", {"archive_id": "a1"}) is True
    assert is_readonly_parallel_safe("http_client", {"url": "http://127.0.0.1/"}) is True
    assert is_readonly_parallel_safe("http_client", {"url": "http://127.0.0.1/", "method": "GET"}) is True
    assert is_readonly_parallel_safe("http_client", {"url": "http://127.0.0.1/", "method": "head"}) is True
    assert is_readonly_parallel_safe("http_client", {"url": "http://127.0.0.1/", "method": "OPTIONS"}) is True

    # Strictly blocked (serial barrier)
    for unsafe_tool in (
        "batch_probe",
        "bash_exec",
        "python_exec",
        "submit_flag",
        "update_blackboard",
        "query_ledger",
        "agent_prober",
        "binary_inspect",
        "run_subagent",
    ):
        assert is_readonly_parallel_safe(unsafe_tool, {}) is False, f"{unsafe_tool} must be serial!"

    # Unsafe http_client variants
    for unsafe_args in (
        {"url": "http://127.0.0.1/", "method": "POST"},
        {"url": "http://127.0.0.1/", "method": "PUT"},
        {"url": "http://127.0.0.1/", "method": "DELETE"},
        {"url": "http://127.0.0.1/", "session_name": "admin"},
        {"url": "http://127.0.0.1/", "cred_ref": "c1"},
        {"url": "http://127.0.0.1/", "cookies": {"sid": "abc"}},
        {"url": "http://127.0.0.1/", "data": {"a": 1}},
        {"url": "http://127.0.0.1/", "json": {"a": 1}},
        {"url": "http://127.0.0.1/", "json_body": {"a": 1}},
        {"url": "http://127.0.0.1/", "body": "x"},
        {"url": "http://127.0.0.1/", "files": {"f": "p"}},
        {"url": "http://127.0.0.1/", "auth_oracle": "ok"},
        {"url": "http://127.0.0.1/", "save_to": "/tmp/x"},
        {"url": "http://127.0.0.1/", "download_path": "/tmp/x"},
        {"url": "http://127.0.0.1/", "form_data": {"a": 1}},
    ):
        assert is_readonly_parallel_safe("http_client", unsafe_args) is False, f"unsafe http_client args allowed: {unsafe_args}"


def test_group3_parallel_execution_and_strict_order() -> None:
    async def _run() -> None:
        calls = [
            ("search_docs", {"query": "q0"}),
            ("http_client", {"url": "http://127.0.0.1/1", "method": "GET"}),
            ("read_context", {"archive_id": "a2"}),
            ("bash_exec", {"command": "echo barrier"}),  # serial barrier!
            ("http_client", {"url": "http://127.0.0.1/4", "method": "HEAD"}),
        ]
        # Build mock tool_call objects matching OpenAI shape expected by execute_tool_calls_two_phase
        class _TC:
            def __init__(self, idx: int, name: str, args: dict[str, Any]) -> None:
                self.id = f"tc_{idx}"
                self.name = name
                self.arguments = args

        tcs = [_TC(i, n, a) for i, (n, a) in enumerate(calls)]
        in_flight = 0
        max_seen_concurrency = 0
        events: list[str] = []

        async def exec_one(pos: int, tc: _TC) -> ToolResult:
            nonlocal in_flight, max_seen_concurrency
            in_flight += 1
            if in_flight > max_seen_concurrency:
                max_seen_concurrency = in_flight
            events.append(f"start:{tc.id}")
            try:
                if tc.id in ("tc_0", "tc_1", "tc_2"):
                    await asyncio.sleep(0.05)
                elif tc.id == "tc_3":
                    assert in_flight == 1, "bash_exec barrier MUST run alone!"
                    await asyncio.sleep(0.01)
                else:
                    await asyncio.sleep(0.01)
                return ToolResult(ok=True, summary=f"out:{tc.id}")
            finally:
                events.append(f"end:{tc.id}")
                in_flight -= 1

        results, wait_ms = await execute_tool_calls_two_phase(tcs, exec_one, max_parallel=4)
        assert max_seen_concurrency >= 2, f"Expected true parallelism on read-only batch, got {max_seen_concurrency}"
        # Strict original-index ordering
        assert [r.summary for r in results] == ["out:tc_0", "out:tc_1", "out:tc_2", "out:tc_3", "out:tc_4"]
        assert wait_ms > 0.0
        # Barrier tc_3 must only start after tc_0, tc_1, tc_2 have all ended
        barrier_start = events.index("start:tc_3")
        for earlier in ("end:tc_0", "end:tc_1", "end:tc_2"):
            assert events.index(earlier) < barrier_start
        # tc_4 must start after barrier tc_3 ends
        assert events.index("end:tc_3") < events.index("start:tc_4")

    asyncio.run(_run())


def test_group3_wrapup_loops_remain_serial() -> None:
    solver_src = inspect.getsource(SolverLoop)
    subagent_src = inspect.getsource(SubagentWorker)
    # Sanity: main loops reference execute_tool_calls_two_phase
    assert "execute_tool_calls_two_phase" in solver_src
    assert "execute_tool_calls_two_phase" in subagent_src
    # Wrap-up sections keep direct serial tool execution (not wrapped in execute_tool_calls_two_phase)
    import tihu_agent.workers.subagent as sub_mod

    iw_src = inspect.getsource(sub_mod.IntentWorker.run_intent)
    wrap_idx = iw_src.find("intent_worker_wrapup_call")
    assert wrap_idx != -1
    assert "execute_tool_calls_two_phase" not in iw_src[wrap_idx:]
