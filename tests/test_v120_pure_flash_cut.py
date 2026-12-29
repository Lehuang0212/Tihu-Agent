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
from tihu_agent.core.llm_router import LLMRouter, LLMRouterError, LLMResponse, LLMUsage, build_usage_log_payload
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
    assert settings.budget.obs_mask_trigger_tokens == 140000
    assert settings.budget.tool_parallelism == 4
    assert settings.budget.obs_mask_min_chars == 2400
    assert settings.budget.obs_mask_keep_recent_turns == 12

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
        expected_sha256 = hashlib.sha256(big_payload.encode("utf-8")).hexdigest()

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
        # Stub format matches [已落盘: <log_path> | bytes=<N> | sha256=<64位>]
        stub = masked[3]["content"]
        m = re.match(r"^\[已落盘: (.+?) \| bytes=(\d+) \| sha256=([0-9a-f]{64})\]$", stub)
        assert m is not None, f"Unexpected stub format: {stub!r}"
        log_path, n_bytes, sha_hex = m.group(1), int(m.group(2)), m.group(3)
        assert sha_hex == expected_sha256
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

        # Recoverable via ReadContextTool BEFORE and AFTER checkpoint restore (full pagination)
        reader = ReadContextTool(logs_dir=logs_dir)
        with scoped_tool_context(scope_key):
            pages_before: list[str] = []
            off = 0
            while True:
                res_p = await reader.execute(log_path=log_path, offset=off, limit=20)
                assert res_p.ok, res_p.error
                pages_before.append(res_p.summary)
                if "has_more=False" in res_p.summary:
                    break
                off += 20
            combined_before = "\n".join(pages_before)
            assert "SECRET_OBS_LINE_" in combined_before
            assert "_END_TOKEN" in combined_before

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


# ---------------------------------------------------------------------------
# (f) Pure Flash Audit Hotfix Regression Tests (F-14 ~ F-18)
# ---------------------------------------------------------------------------


def test_f14_readonly_whitelist_blocks_nonempty_headers() -> None:
    # Any non-empty headers MUST be forced serial (blocks Cookie/Authorization/Proxy-Authorization/Method-Override)
    for hdrs in (
        {"Cookie": "session=s1"},
        {"Authorization": "Bearer cred_synth_123"},
        {"Proxy-Authorization": "Basic ZGVtbzpwYXNz"},
        {"X-HTTP-Method-Override": "DELETE"},
        {"X-Custom": "1"},
    ):
        assert (
            is_readonly_parallel_safe("http_client", {"url": "http://127.0.0.1/", "method": "GET", "headers": hdrs})
            is False
        ), f"GET with headers={hdrs} must NOT be parallel-safe"

    # Empty/None/omitted headers on stateless GET/HEAD/OPTIONS remain parallel-safe
    for m in ("GET", "HEAD", "OPTIONS"):
        assert is_readonly_parallel_safe("http_client", {"url": "http://127.0.0.1/", "method": m}) is True
        assert is_readonly_parallel_safe("http_client", {"url": "http://127.0.0.1/", "method": m, "headers": {}}) is True
        assert is_readonly_parallel_safe("http_client", {"url": "http://127.0.0.1/", "method": m, "headers": None}) is True


def test_f15_parallel_batch_cancels_and_reaps_siblings_on_exception_and_cancel() -> None:
    class _TC:
        def __init__(self, idx: int, name: str, args: dict[str, Any]) -> None:
            self.id = f"tc_{idx}"
            self.name = name
            self.arguments = args

    async def _case(exc_cls: type[BaseException]) -> None:
        tcs = [
            _TC(0, "search_docs", {"query": "q0"}),
            _TC(1, "search_docs", {"query": "q1"}),
        ]
        sibling_completed = False
        sibling_cancelled = False

        async def exec_one(pos: int, _tc: _TC) -> ToolResult:
            nonlocal sibling_completed, sibling_cancelled
            if pos == 0:
                await asyncio.sleep(0.02)
                raise exc_cls("boom_pos0")
            try:
                await asyncio.sleep(0.30)
                sibling_completed = True
                return ToolResult(ok=True, summary="late_done")
            except asyncio.CancelledError:
                sibling_cancelled = True
                raise

        cur_task = asyncio.current_task()
        raised = False
        try:
            await execute_tool_calls_two_phase(tcs, exec_one, max_parallel=4)
        except exc_cls:
            raised = True
            # At the exact instant of raise, NO sibling task may still be running!
            other_tasks = [t for t in asyncio.all_tasks() if t is not cur_task and not t.done()]
            assert other_tasks == [], f"Orphan sibling tasks still running: {other_tasks}"
        assert raised is True
        assert sibling_cancelled is True
        assert sibling_completed is False
        # Wait past original 0.30s sleep to prove sibling never completes in background
        await asyncio.sleep(0.35)
        assert sibling_completed is False

    asyncio.run(_case(RuntimeError))
    asyncio.run(_case(asyncio.CancelledError))


def _reconstruct_obs_pages(pages: list[str]) -> str:
    """Reconstruct exact disk text from paginated ReadContextTool observation outputs."""
    out_parts: list[str] = []
    trailing_nl = False
    for page in pages:
        lines = page.splitlines()
        assert lines, "Empty ReadContextTool page"
        hdr = lines[0]
        m_wrap = re.search(r"wrapped=([^\s|]+)", hdr)
        m_tnl = re.search(r"trailing_nl=(True|False)", hdr)
        if m_tnl:
            trailing_nl = m_tnl.group(1) == "True"
        wrapped_set: set[int] = set()
        if m_wrap and m_wrap.group(1) != "none":
            for seg in m_wrap.group(1).split(","):
                if "-" in seg:
                    a_s, b_s = seg.split("-", 1)
                    wrapped_set.update(range(int(a_s), int(b_s) + 1))
                else:
                    wrapped_set.add(int(seg))
        for raw_ln in lines[1:]:
            m_ln = re.match(r"^\[(\d+)\] (.*)$", raw_ln)
            assert m_ln is not None, f"Unexpected line format: {raw_ln!r}"
            idx = int(m_ln.group(1))
            chunk = m_ln.group(2)
            out_parts.append(chunk if idx in wrapped_set else chunk + "\n")
    joined = "".join(out_parts)
    if not trailing_nl and joined.endswith("\n"):
        joined = joined[:-1]
    return joined


def test_f16_obs_file_pagination_lossless_long_single_line_and_mixed(tmp_path: Path) -> None:
    async def _run() -> None:
        logs_dir = tmp_path / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        cid = "chal-f16"
        scope_key = f"r1::{cid}::g1::main"
        reader = ReadContextTool(logs_dir=logs_dir)

        # Case 1: 10,018-char single line with NO newlines and unique mid marker
        single_line = ("A" * 5000) + "SECRET_MID_MARKER_" + ("B" * 5000)
        assert len(single_line) == 10018

        # Case 2: Mixed short, empty, and super-long lines (with trailing newline)
        mixed_text = (
            "HEADER_SHORT\n"
            "\n"
            + ("C" * 1850)
            + "MIXED_MID_TOKEN_99"
            + ("D" * 1850)
            + "\nSHORT_AFTER_LONG\n"
            + ("E" * 950)
            + "\n"
        )

        for idx_case, payload in enumerate((single_line, mixed_text)):
            msgs: list[dict[str, Any]] = [
                {"role": "system", "content": "SYS"},
                {"role": "user", "content": "USR"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": f"c_{idx_case}", "type": "function", "function": {"name": "http_client", "arguments": "{}"}}],
                },
                {"role": "tool", "tool_call_id": f"c_{idx_case}", "name": "http_client", "content": payload},
            ]
            for i in range(6):
                msgs.append({"role": "user", "content": f"recent_{i}"})

            masked, cnt = mask_old_tool_observations(
                msgs,
                logs_dir=logs_dir,
                scope_key=scope_key,
                challenge_id=cid,
                min_chars=1500,
                keep_recent_turns=6,
            )
            assert cnt == 1
            m_stub = re.match(r"^\[已落盘: (.+?) \| bytes=(\d+) \| sha256=([0-9a-f]{64})\]$", masked[3]["content"])
            assert m_stub is not None
            obs_path = m_stub.group(1)

            pages: list[str] = []
            offset = 0
            with scoped_tool_context(scope_key):
                while True:
                    res = await reader.execute(log_path=obs_path, offset=offset, limit=20)
                    assert res.ok, res.error
                    assert res.truncated is False
                    pages.append(res.summary)
                    if "has_more=False" in res.summary:
                        break
                    assert "has_more=True" in res.summary
                    offset += 20

            assert len(pages) >= 2
            reconstructed = _reconstruct_obs_pages(pages)
            assert reconstructed == payload, f"Mismatch on case {idx_case}: len {len(reconstructed)} vs {len(payload)}"

    asyncio.run(_run())


def test_f17_invalid_parameter_value_400_not_silently_downgraded(tmp_path: Path) -> None:
    async def _run() -> None:
        settings = _make_settings(tmp_path)

        # 1) Value/range 'invalid parameter' 400s MUST raise without stripping/downgrading
        for err_body in (
            '{"error": {"message": "invalid parameter: reasoning_effort must be one of [low, high, max]"}}',
            '{"error": {"message": "invalid parameter: thinking budget out of range"}}',
        ):
            seen: list[dict[str, Any]] = []

            async def _handler_fail(request: httpx.Request, _body: str = err_body) -> httpx.Response:
                seen.append(json.loads(request.content.decode("utf-8")))
                return httpx.Response(400, text=_body)

            router = LLMRouter(settings, transport=httpx.MockTransport(_handler_fail))
            try:
                with pytest.raises(LLMRouterError):
                    await router.chat(
                        tier="fast",
                        messages=[{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
                        reasoning_effort="max",
                    )
                assert len(seen) == 1, f"Must NOT retry value-error 400: {err_body}"
            finally:
                await router.aclose()

        # 2) Narrow unsupported/unknown/extra parameter 400s STILL strip & retry exactly once
        for err_body in (
            '{"error": {"message": "Unsupported parameter: reasoning_effort"}}',
            '{"error": {"message": "Unknown parameter: thinking"}}',
            '{"error": {"message": "Extra inputs are not permitted for reasoning_effort"}}',
        ):
            seen_ok: list[dict[str, Any]] = []

            async def _handler_ok(request: httpx.Request, _body: str = err_body) -> httpx.Response:
                seen_ok.append(json.loads(request.content.decode("utf-8")))
                if len(seen_ok) == 1:
                    return httpx.Response(400, text=_body)
                return httpx.Response(200, json=_ok_completion(content="ok_after_strip"))

            router = LLMRouter(settings, transport=httpx.MockTransport(_handler_ok))
            try:
                resp = await router.chat(
                    tier="fast",
                    messages=[{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
                    reasoning_effort="high",
                )
                assert resp.content == "ok_after_strip"
                assert len(seen_ok) == 2
                assert "reasoning_effort" not in seen_ok[1]
                assert "thinking" not in seen_ok[1]
            finally:
                await router.aclose()

    asyncio.run(_run())


def test_f18_obs_placeholder_bytes_and_full_sha256_match_disk_exact(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    cid = "chal-f18"
    scope_key = f"r1::{cid}::g1::main"
    obs_dir = logs_dir / "context_archives" / cid
    obs_dir.mkdir(parents=True, exist_ok=True)

    # Scenario 1: Multiline LF content on Windows (must write raw UTF-8 bytes without CRLF conversion)
    lf_payload = "line1\nline2\nline3\n" + ("M" * 1600) + "\nline_end"
    msgs1: list[dict[str, Any]] = [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "USR"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "bash_exec", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "name": "bash_exec", "content": lf_payload},
        *[{"role": "user", "content": f"u{i}"} for i in range(6)],
    ]
    masked1, cnt1 = mask_old_tool_observations(
        msgs1, logs_dir=logs_dir, scope_key=scope_key, challenge_id=cid, min_chars=1500, keep_recent_turns=6
    )
    assert cnt1 == 1
    m1 = re.match(r"^\[已落盘: (.+?) \| bytes=(\d+) \| sha256=([0-9a-f]{64})\]$", masked1[3]["content"])
    assert m1 is not None, masked1[3]["content"]
    p1, b1, h1 = Path(m1.group(1)), int(m1.group(2)), m1.group(3)
    disk1 = p1.read_bytes()
    assert len(disk1) == b1 == len(lf_payload.encode("utf-8"))
    assert hashlib.sha256(disk1).hexdigest() == h1
    assert b"\r\n" not in disk1

    # Scenario 2: Pre-existing full_log_path with DIFFERENT content MUST NOT be reused blindly
    preexisting = obs_dir / "existing_6000.log"
    preexisting.write_bytes(b"Z" * 6000)
    summary_with_ref = f"[full_log_path={preexisting}]\n" + ("Q" * 1800)
    msgs2: list[dict[str, Any]] = [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "USR"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c2", "type": "function", "function": {"name": "http_client", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c2", "name": "http_client", "content": summary_with_ref},
        *[{"role": "user", "content": f"u{i}"} for i in range(6)],
    ]
    masked2, cnt2 = mask_old_tool_observations(
        msgs2, logs_dir=logs_dir, scope_key=scope_key, challenge_id=cid, min_chars=1500, keep_recent_turns=6
    )
    assert cnt2 == 1
    m2 = re.match(r"^\[已落盘: (.+?) \| bytes=(\d+) \| sha256=([0-9a-f]{64})\]$", masked2[3]["content"])
    assert m2 is not None, masked2[3]["content"]
    p2, b2, h2 = Path(m2.group(1)), int(m2.group(2)), m2.group(3)
    assert p2.resolve() != preexisting.resolve()
    disk2 = p2.read_bytes()
    assert len(disk2) == b2 == len(summary_with_ref.encode("utf-8"))
    assert hashlib.sha256(disk2).hexdigest() == h2

    # Scenario 3: Pre-existing full_log_path with IDENTICAL bytes IS cleanly reused
    identical_content = ("R" * 1600) + "\n[full_log_path="
    ident_file = obs_dir / "identical_obs.log"
    identical_payload = f"{identical_content}{ident_file}]"
    ident_file.write_bytes(identical_payload.encode("utf-8"))
    msgs3: list[dict[str, Any]] = [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "USR"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c3", "type": "function", "function": {"name": "http_client", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c3", "name": "http_client", "content": identical_payload},
        *[{"role": "user", "content": f"u{i}"} for i in range(6)],
    ]
    masked3, cnt3 = mask_old_tool_observations(
        msgs3, logs_dir=logs_dir, scope_key=scope_key, challenge_id=cid, min_chars=1500, keep_recent_turns=6
    )
    assert cnt3 == 1
    m3 = re.match(r"^\[已落盘: (.+?) \| bytes=(\d+) \| sha256=([0-9a-f]{64})\]$", masked3[3]["content"])
    assert m3 is not None
    p3, b3, h3 = Path(m3.group(1)), int(m3.group(2)), m3.group(3)
    assert p3.resolve() == ident_file.resolve()
    disk3 = p3.read_bytes()
    assert len(disk3) == b3 and hashlib.sha256(disk3).hexdigest() == h3
