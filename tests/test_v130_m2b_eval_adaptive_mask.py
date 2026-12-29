"""v1.3.0-M2B deterministic verification tests:
  1. WP-F: Real Live Campaign Eval (missing key fails non-zero, MockTransport real LLMRouter+SolverLoop
     asserts llm_calls > 0 and all 10 behavioral scenarios pass, strict live vs scripted schema).
  2. WP-E1: Zero-history Observer defaults to high effort with 2-3 falsifiable alternative hypotheses;
     Hot Boost 4-condition gate rejects missing any single condition and runs 5 steps at high then returns to low.
  3. WP-E2: Independent obs_mask_trigger_tokens=140000 (append-only below 140k even above 80k low watermark,
     TSG-before-mask ordering, min_chars=2400 / keep_recent_turns=12, 4 read-back telemetry counters).
  4. WP-E2: Per-request reasoning_effort_sent paired with input_cache_hit/miss tokens in UsageReceipt & log payload.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from config.settings import Settings, resolve_context_thresholds
from scripts.eval_v120_multistage_live import (
    TEN_SCENARIO_KEYS,
    _run_live_seed,
    _run_scripted_seed,
    build_eval_report,
)
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.core.blackboard import Blackboard, FrontierItem
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter, build_usage_log_payload
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolverLoop
from tihu_agent.core.target_health import clear_target_health_monitor
from tihu_agent.tools.base import BaseTool, ToolResult
from tihu_agent.tools.context_tool import ReadContextTool, estimate_messages_tokens
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


def _ok_completion(
    *,
    content: str = "ok",
    tool_calls: list[dict[str, Any]] | None = None,
    prompt_tokens: int = 300,
    cached_tokens: int = 180,
    completion_tokens: int = 60,
    reasoning_tokens: int = 24,
) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {
        "id": "chatcmpl-m2b-test",
        "object": "chat.completion",
        "model": "deepseek-flash",
        "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if tool_calls else "stop"}],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "prompt_cache_hit_tokens": cached_tokens,
            "prompt_cache_miss_tokens": prompt_tokens - cached_tokens,
            "completion_tokens_details": {"reasoning_tokens": reasoning_tokens},
        },
    }


class _StubAdapter(PlatformAdapter):
    def __init__(self, target_url: str = "http://10.99.40.10:8080") -> None:
        self.run_id = "m2b-test"
        self._url = target_url

    async def list_challenges(self) -> list[ChallengeSpec]:
        return []

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        return ChallengeInstance(challenge_id=challenge_id, target_url=self._url)

    async def close_challenge(self, challenge_id: str) -> bool:
        return True

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        return SubmitResult(accepted=False, challenge_completed=False, message="wrong")

    async def request_hint(self, challenge_id: str) -> str | None:
        return None

    async def get_hint_info(self, challenge_id: str) -> Any:
        return None

    async def unlock_hint(self, challenge_id: str, hint_id: str = "") -> Any:
        return None

    async def poll_injected_message(self, challenge_id: str) -> str | None:
        return None


class _EchoTool(BaseTool):
    name = "bash_exec"
    description = "Deterministic echo tool for M2B tests"
    parameters_schema = {
        "type": "object",
        "properties": {"command": {"type": "string"}},
        "required": ["command"],
    }

    def __init__(self, payload_map: dict[str, str] | None = None) -> None:
        self.payload_map = dict(payload_map or {})
        self.commands: list[str] = []

    async def execute(self, command: str = "", **kwargs: Any) -> ToolResult:
        self.commands.append(command)
        return ToolResult(ok=True, summary=self.payload_map.get(command, f"exit_code=0\n[stdout]\nok:{command}"))


def _make_settings(tmp_path: Path) -> Settings:
    s = Settings(workspace_dir=tmp_path / "ws")
    s.llm.api_key = "sk-m2b-test"
    s.budget.solver_mode = "continuous"
    s.budget.enable_auto_rag_on_bootstrap = False
    s.budget.enable_auto_rag_on_stagnation = False
    s.budget.campaign_parallel_enabled = False
    s.ensure_directories()
    return s


# ---------------------------------------------------------------------------
# 1. WP-F: Live Campaign Eval (missing key error, real LLMRouter+SolverLoop, 10 scenarios)
# ---------------------------------------------------------------------------


def test_wp_f_live_eval_missing_key_fails_and_mock_transport_runs_real_solver() -> None:
    # 1) CLI --mode live WITHOUT API key MUST fail non-zero (never silently fall back to scripted!)
    env_no_key = {
        k: v
        for k, v in os.environ.items()
        if k not in ("TIHU_LLM__API_KEY", "OPENAI_API_KEY")
    }
    proc = subprocess.run(
        [sys.executable, "scripts/eval_v120_multistage_live.py", "--mode", "live", "--seeds", "5"],
        env=env_no_key,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode != 0
    assert "TIHU_LLM__API_KEY" in proc.stderr or "OPENAI_API_KEY" in proc.stderr

    # 2) _run_live_seed with MockTransport drives REAL LLMRouter + SolverLoop -> llm_calls > 0 & all 10 scenarios pass
    wire_calls = 0

    async def _live_handler(request: httpx.Request) -> httpx.Response:
        nonlocal wire_calls
        wire_calls += 1
        if wire_calls == 1:
            tc = [
                {
                    "id": "call_dump_1",
                    "type": "function",
                    "function": {"name": "bash_exec", "arguments": json.dumps({"command": "cat dump"})},
                }
            ]
            return httpx.Response(200, json=_ok_completion(content="probing dump", tool_calls=tc))
        return httpx.Response(200, json=_ok_completion(content="probed"))

    live_res = asyncio.run(
        _run_live_seed(1301, transport=httpx.MockTransport(_live_handler), max_steps=1)
    )
    assert wire_calls >= 1
    assert live_res["mode"] == "live"
    assert live_res["live_verified"] is True
    assert live_res["llm_calls"] >= 1
    assert live_res["tokens"] > 0
    assert live_res["reasoning_tokens"] > 0
    assert live_res["old_ip_requests"] == 0
    assert live_res["duplicate_submits"] == 0
    assert 1 <= live_res["recovery_calls"] <= 5
    assert live_res["parallel_branches_launched"] >= 2
    assert live_res["masked_observations"] >= 1
    assert live_res["read_context_calls"] >= 1
    for skey in TEN_SCENARIO_KEYS:
        assert live_res["scenario_results"].get(skey) is True, f"Scenario failed in live mode: {skey}"

    live_report = build_eval_report("live", [live_res])
    assert live_report["mode"] == "live"
    assert live_report["status"] == "ok"
    assert "scripted_only" not in live_report
    for field in (
        "mode",
        "seed_count",
        "llm_calls",
        "flags",
        "generations",
        "duration_sec",
        "tokens",
        "reasoning_tokens",
        "cache_hit_ratio",
        "parallel_branches_launched",
        "recovery_calls",
        "old_ip_requests",
        "duplicate_submits",
        "masked_observations",
        "read_context_calls",
        "scenario_results",
    ):
        assert field in live_report, f"Missing live schema field: {field}"

    # 3) Zero llm_calls in live report MUST produce live_verification_failed!
    fake_zero_live = dict(live_res, llm_calls=0, live_verified=False)
    bad_live_report = build_eval_report("live", [fake_zero_live])
    assert bad_live_report["status"] == "live_verification_failed"

    # 4) Scripted mode strictly separated schema & llm_calls == 0
    scripted_res = asyncio.run(_run_scripted_seed(1302))
    scripted_report = build_eval_report("scripted", [scripted_res])
    assert scripted_report["mode"] == "scripted"
    assert scripted_report["scripted_only"] is True
    assert scripted_report["llm_calls"] == 0
    assert scripted_report["status"] == "ok"
    assert all(scripted_report["scenario_results"].values())


# ---------------------------------------------------------------------------
# 2. WP-E1: Observer high effort + Hot Boost 4-Condition Gate + 5 steps -> low
# ---------------------------------------------------------------------------


def test_wp_e1_observer_high_and_hot_boost_four_condition_gate(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    assert settings.budget.observer_reasoning_effort == "high"
    assert settings.budget.hot_boost_max_steps == 5
    assert settings.budget.hot_boost_zero_growth_trigger == 8
    assert settings.llm.fast_reasoning_effort == "low"

    captured_efforts: list[tuple[str, str | None]] = []

    async def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        msgs = body.get("messages") or []
        sys_txt = str(msgs[0].get("content") or "") if msgs else ""
        eff = body.get("reasoning_effort")
        if "对抗观察员" in sys_txt:
            captured_efforts.append(("observer", eff))
            obs_json = {
                "hypotheses": [
                    {
                        "hypothesis": "Inspect internal RPC service on port 9000",
                        "falsifiable_test": "Connect to 127.0.0.1:9000 and verify banner",
                        "target": "port:9000",
                    },
                    {
                        "hypothesis": "Check SUID helper binary for PATH hijack",
                        "falsifiable_test": "Run strings on /usr/local/bin/helper",
                        "target": "/usr/local/bin/helper",
                    },
                    {
                        "hypothesis": "Already ruled out path",
                        "falsifiable_test": "skip",
                        "target": "/dead_route",
                    },
                ]
            }
            return httpx.Response(200, json=_ok_completion(content=json.dumps(obs_json, ensure_ascii=False)))

        is_hot_boost = any("[Hot Boost 同上下文破局" in str(m.get("content") or "") for m in msgs)
        role_tag = "hot_boost" if is_hot_boost else "main"
        captured_efforts.append((role_tag, eff))
        idx = len(captured_efforts)
        tc = [
            {
                "id": f"tc_{idx}",
                "type": "function",
                "function": {"name": "bash_exec", "arguments": json.dumps({"command": f"step_{idx}"})},
            }
        ]
        return httpx.Response(200, json=_ok_completion(content=f"step {idx}", tool_calls=tc))

    cid = "m2b-e1-gate"
    clear_target_health_monitor(cid)
    router = LLMRouter(settings, transport=httpx.MockTransport(_handler))
    logger = TraceLogger(settings.logs_dir)
    solver = SolverLoop(
        settings=settings,
        adapter=_StubAdapter(),
        llm_router=router,
        tools=[_EchoTool()],
        budget=BudgetTracker(),
        evolution=EvolutionMemory(settings.evolution_db_dir),
        checkpoints=CheckpointManager(settings.checkpoints_dir),
        logger=logger,
    )
    challenge = ChallengeSpec(
        challenge_id=cid,
        title="M2B Adaptive Gate",
        description="Test Observer high & 4-gate Hot Boost.",
        category="web",
        points=300,
        total_flags=2,
        target_url="http://10.99.40.10:8080",
    )
    bb = Blackboard(challenge_id=cid, category="web", platform_total_flags=2, instance_generation=1)
    bb.rule_out("/dead_route", reason="404", step=1)
    state = ChallengeCheckpoint(
        challenge_id=cid,
        category="web",
        blackboard=bb,
        instance_generation=1,
        instance_started=True,
        instance_target_url="http://10.99.40.10:8080",
        container_started_mono=time.monotonic(),
        pre_recon_done=True,
    )

    async def _run_e1() -> None:
        try:
            # 1) Observer defaults to reasoning_effort="high", parses 2-3 falsifiable hypotheses & filters /dead_route
            hyps = await solver.run_adversarial_observer(
                challenge=challenge,
                state=state,
                scope_key=f"{cid}:g1",
            )
            assert ("observer", "high") in captured_efforts
            assert 2 <= len(hyps) <= 3
            assert all("/dead_route" not in h for h in hyps)
            assert any("可证伪验证" in h for h in hyps)
            assert len(state.observer_alt_hypotheses) == len(hyps)

            # 2) 4-Condition Gate: missing ANY single condition MUST block Hot Boost!
            # Missing Condition 1 (zero_growth_steps < 8)
            bb.add_frontier_item(FrontierItem(frontier_id="f_ready_1", kind="service", target="127.0.0.1:9000", observed_gen=1))
            ok1, r1, _ = solver._evaluate_hot_boost_gate(challenge=challenge, state=state, zero_growth_steps=7, last_step_state_growth=0)
            assert ok1 is False and r1 == "gate_zero_growth_not_met"

            # Missing Condition 1b (last_step_state_growth > 0)
            ok1b, r1b, _ = solver._evaluate_hot_boost_gate(challenge=challenge, state=state, zero_growth_steps=8, last_step_state_growth=1)
            assert ok1b is False and r1b == "gate_zero_growth_not_met"

            # Missing Condition 2 (no Ready Frontier)
            bb.frontiers.clear()
            ok2, r2, _ = solver._evaluate_hot_boost_gate(challenge=challenge, state=state, zero_growth_steps=8, last_step_state_growth=0)
            assert ok2 is False and r2 == "gate_no_ready_frontier"

            # Missing Condition 3 (no Observer alternative hypothesis)
            bb.add_frontier_item(FrontierItem(frontier_id="f_ready_1", kind="service", target="127.0.0.1:9000", observed_gen=1))
            saved_hyps = list(state.observer_alt_hypotheses)
            state.observer_alt_hypotheses = []
            ok3, r3, _ = solver._evaluate_hot_boost_gate(challenge=challenge, state=state, zero_growth_steps=8, last_step_state_growth=0)
            assert ok3 is False and r3 == "gate_no_observer_alt_hypothesis"
            state.observer_alt_hypotheses = saved_hyps

            # Missing Condition 4 (quota exhausted)
            state.pro_takeover_used = settings.budget.hot_boost_max_per_challenge
            ok4, r4, _ = solver._evaluate_hot_boost_gate(challenge=challenge, state=state, zero_growth_steps=8, last_step_state_growth=0)
            assert ok4 is False and r4 == "gate_quota_or_cooldown_blocked"

            # ALL 4 Conditions satisfied -> PASS!
            state.pro_takeover_used = 0
            ok_all, r_all, _ = solver._evaluate_hot_boost_gate(challenge=challenge, state=state, zero_growth_steps=8, last_step_state_growth=0)
            assert ok_all is True and r_all == "all_4_hot_boost_gates_passed"

            # 3) End-to-end continuous loop: 8 zero-growth steps at low -> triggers 5-step Hot Boost at high -> back to low!
            captured_efforts.clear()
            settings.budget.hot_boost_zero_growth_trigger = 2  # keep test fast while verifying exact gate transition
            settings.budget.hot_boost_max_steps = 5
            settings.budget.continuous_stagnant_supervisor_steps = 99
            state.observer_alt_hypotheses = []  # force proactive Observer high call inside loop!
            solver.checkpoints.save_challenge_state(cid, state)

            await solver.solve_challenge(challenge, max_steps_this_slice=8)
            # Sequence: 2 main recon steps at "low" -> 1 Observer at "high" -> 5 Hot Boost steps at "high" -> post-boost main step back at "low"!
            efforts_seq = [eff for _, eff in captured_efforts]
            obs_indices = [i for i, (r, _) in enumerate(captured_efforts) if r == "observer"]
            assert len(obs_indices) == 1
            obs_i = obs_indices[0]
            assert captured_efforts[obs_i][1] == "high"
            assert obs_i >= 2 and all(e == "low" for e in efforts_seq[:obs_i])
            after_obs = efforts_seq[obs_i + 1 :]
            assert len(after_obs) >= 6  # 5 hot_boost + >=1 post-boost main step
            assert after_obs[:5] == ["high", "high", "high", "high", "high"]
            assert all(e == "low" for e in after_obs[5:])
        finally:
            await router.aclose()

    asyncio.run(_run_e1())


# ---------------------------------------------------------------------------
# 3. WP-E2: Independent 140k obs_mask high watermark + 4 read-back telemetry counters
# ---------------------------------------------------------------------------


def test_wp_e2_obs_mask_high_watermark_and_readback_telemetry(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    assert settings.budget.context_archive_max_tokens == 160000
    assert settings.budget.context_archive_low_watermark_tokens == 80000
    assert settings.budget.obs_mask_trigger_tokens == 140000
    assert settings.budget.obs_mask_min_chars == 2400
    assert settings.budget.obs_mask_keep_recent_turns == 12
    # Default 500k+ model window keeps 140k trigger strictly above 80k low watermark
    settings.load_models_yaml()
    settings.tiers["fast"].max_context_tokens = 512000
    thr = resolve_context_thresholds(settings, "fast")
    assert thr["archive_max_tokens"] == 160000
    assert thr["archive_low_watermark_tokens"] == 80000
    assert thr["obs_mask_trigger_tokens"] == 140000

    cid = "m2b-e2-mask"
    clear_target_health_monitor(cid)
    router = LLMRouter(settings, transport=httpx.MockTransport(lambda req: httpx.Response(200, json=_ok_completion())))
    read_tool = ReadContextTool(logs_dir=settings.logs_dir)
    echo_tool = _EchoTool({"cat /var/log/big.log": "BIG_LOG_MARKER\n" + ("B" * 2800)})
    solver = SolverLoop(
        settings=settings,
        adapter=_StubAdapter(),
        llm_router=router,
        tools=[echo_tool, read_tool],
        budget=BudgetTracker(),
        evolution=EvolutionMemory(settings.evolution_db_dir),
        checkpoints=CheckpointManager(settings.checkpoints_dir),
        logger=TraceLogger(settings.logs_dir),
    )

    # Build message list (~95k tokens: > 80k low_watermark, STRICTLY < 140k obs_mask_trigger_tokens)
    # estimate_messages_tokens uses ~chars/3 + overhead -> ~285k chars ~ 95k tokens
    msgs_95k: list[dict[str, Any]] = [
        {"role": "system", "content": "SYS_PREFIX_FIXED"},
        {"role": "user", "content": "USER_PREFIX_FIXED"},
    ]
    for i in range(16):
        msgs_95k.append(
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": f"m95_{i}", "type": "function", "function": {"name": "bash_exec", "arguments": json.dumps({"command": f"cmd_{i}"})}}
                ],
            }
        )
        msgs_95k.append(
            {"role": "tool", "tool_call_id": f"m95_{i}", "name": "bash_exec", "content": f"TURN_{i}_" + ("X" * 17500)}
        )
    est_95k = estimate_messages_tokens(msgs_95k)
    assert 80000 < est_95k < 140000
    snapshot_before = json.dumps(msgs_95k, ensure_ascii=False)
    bb = Blackboard(challenge_id=cid, category="web", instance_generation=1)
    state = ChallengeCheckpoint(challenge_id=cid, category="web", blackboard=bb, instance_generation=1)

    # Below 140k (even >80k!): MUST stay strictly append-only (0 masked, byte-identical messages)
    arch_below, masked_below = solver._compact_context_with_mask_first(
        msgs_95k,
        scope_key=f"{cid}::gen=1",
        challenge_id=cid,
        max_est_tokens=160000,
        low_watermark_tokens=80000,
        mask_trigger_tokens=140000,
        tsg_ingested=True,
        state=state,
    )
    assert arch_below is None and masked_below == 0
    assert json.dumps(msgs_95k, ensure_ascii=False) == snapshot_before
    assert state.masked_observations == 0

    # Push over 140k tokens (~148k tokens, 20 turns > keep_recent_turns=12)
    for i in range(16, 25):
        msgs_95k.append(
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": f"m140_{i}", "type": "function", "function": {"name": "bash_exec", "arguments": json.dumps({"command": f"cmd_{i}"})}}
                ],
            }
        )
        msgs_95k.append(
            {"role": "tool", "tool_call_id": f"m140_{i}", "name": "bash_exec", "content": f"TURN_{i}_" + ("Y" * 17500)}
        )
    est_140k = estimate_messages_tokens(msgs_95k)
    assert est_140k >= 140000

    # TSG-before-mask guard: tsg_ingested=False MUST refuse masking!
    arch_not_ing, masked_not_ing = solver._compact_context_with_mask_first(
        msgs_95k,
        scope_key=f"{cid}::gen=1",
        challenge_id=cid,
        max_est_tokens=160000,
        low_watermark_tokens=80000,
        mask_trigger_tokens=140000,
        tsg_ingested=False,
        state=state,
    )
    assert arch_not_ing is None and masked_not_ing == 0

    # With tsg_ingested=True at >=140k: masks old turns while preserving messages[:2] & recent 12 turns!
    prefix_before = (msgs_95k[0]["content"], msgs_95k[1]["content"])
    arch_over, masked_over = solver._compact_context_with_mask_first(
        msgs_95k,
        scope_key=f"{cid}::gen=1",
        challenge_id=cid,
        max_est_tokens=160000,
        low_watermark_tokens=80000,
        mask_trigger_tokens=140000,
        tsg_ingested=True,
        state=state,
    )
    assert masked_over == 25 - 12  # 13 old turns masked, 12 recent turns untouched
    assert (msgs_95k[0]["content"], msgs_95k[1]["content"]) == prefix_before
    assert state.masked_observations == 13
    assert solver.get_obs_mask_telemetry(cid)["masked_observations"] == 13
    # Verify masked command signatures recorded for rerun detection
    assert any("cmd_0" in s for s in state.masked_tool_signatures)

    # Verify read_context_calls, post_read_new_evidence & masked_command_rerun_count inside continuous loop
    masked_tool_content = str(msgs_95k[3]["content"])
    import re as _re

    m_path = _re.search(r"\[已落盘:\s*([^|\]]+?)\s*\|", masked_tool_content)
    assert m_path is not None
    masked_log_path = m_path.group(1).strip()

    step_idx = 0

    async def _tel_handler(request: httpx.Request) -> httpx.Response:
        nonlocal step_idx
        step_idx += 1
        if step_idx == 1:
            # Step 1: call read_context on masked log
            tc = [{"id": "rc1", "type": "function", "function": {"name": "read_context", "arguments": json.dumps({"log_path": masked_log_path, "offset": 0, "limit": 5})}}]
            return httpx.Response(200, json=_ok_completion(content="read masked", tool_calls=tc))
        if step_idx == 2:
            # Step 2: discover new service -> post_read_new_evidence += 1
            tc = [{"id": "ev2", "type": "function", "function": {"name": "bash_exec", "arguments": json.dumps({"command": "scan_new"})}}]
            return httpx.Response(200, json=_ok_completion(content="scan new", tool_calls=tc))
        # Step 3: re-run exact previously masked command cmd_0 -> masked_command_rerun_count += 1
        tc = [{"id": "rr3", "type": "function", "function": {"name": "bash_exec", "arguments": json.dumps({"command": "cmd_0"})}}]
        return httpx.Response(200, json=_ok_completion(content="rerun cmd_0", tool_calls=tc))

    router_tel = LLMRouter(settings, transport=httpx.MockTransport(_tel_handler))
    solver_tel = SolverLoop(
        settings=settings,
        adapter=_StubAdapter(),
        llm_router=router_tel,
        tools=[_EchoTool({"scan_new": "10.99.40.99:5432 OPEN"}), read_tool],
        budget=BudgetTracker(),
        evolution=EvolutionMemory(settings.evolution_db_dir),
        checkpoints=CheckpointManager(settings.checkpoints_dir),
        logger=TraceLogger(settings.logs_dir),
    )
    state.instance_started = True
    state.instance_target_url = "http://10.99.40.10:8080"
    state.pre_recon_done = True
    solver_tel.checkpoints.save_challenge_state(cid, state)
    chal_tel = ChallengeSpec(
        challenge_id=cid,
        title="Telemetry Check",
        description="Test 4 obs_mask telemetry counters.",
        category="web",
        points=200,
        total_flags=1,
        target_url="http://10.99.40.10:8080",
    )

    async def _run_tel() -> None:
        try:
            await solver_tel.solve_challenge(chal_tel, max_steps_this_slice=3)
        finally:
            await router.aclose()
            await router_tel.aclose()

    asyncio.run(_run_tel())
    cp_tel = solver_tel.checkpoints.load_challenge_state(cid, ChallengeCheckpoint)
    assert cp_tel is not None
    assert cp_tel.masked_observations == 13
    assert cp_tel.read_context_calls >= 1
    assert cp_tel.post_read_new_evidence >= 1
    assert cp_tel.masked_command_rerun_count >= 1


# ---------------------------------------------------------------------------
# 4. WP-E2: Per-request reasoning_effort_sent + cache_hit/miss telemetry
# ---------------------------------------------------------------------------


def test_wp_e2_per_request_reasoning_effort_and_cache_telemetry(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    budget = BudgetTracker()

    async def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        eff = body.get("reasoning_effort")
        hit = 500 if eff == "low" else (120 if eff == "high" else 0)
        return httpx.Response(
            200,
            json=_ok_completion(
                prompt_tokens=600,
                cached_tokens=hit,
                completion_tokens=80,
                reasoning_tokens=40 if eff else 0,
            ),
        )

    router = LLMRouter(settings, budget=budget, transport=httpx.MockTransport(_handler))

    async def _run_req() -> None:
        try:
            r_low = await router.chat(
                messages=[{"role": "user", "content": "q1"}],
                tier="fast",
                reasoning_effort="low",
                challenge_id="c-tel",
                budget=budget,
            )
            r_high = await router.chat(
                messages=[{"role": "user", "content": "q2"}],
                tier="fast",
                reasoning_effort="high",
                challenge_id="c-tel",
                budget=budget,
            )
            r_off = await router.chat(
                messages=[{"role": "user", "content": "q3"}],
                tier="fast",
                thinking_mode="disabled",
                reasoning_effort="high",
                challenge_id="c-tel",
                budget=budget,
            )
            assert r_low.receipts[-1].reasoning_effort_sent == "low"
            assert r_low.receipts[-1].input_cache_hit_tokens == 500
            assert r_low.receipts[-1].input_cache_miss_tokens == 100
            assert r_high.receipts[-1].reasoning_effort_sent == "high"
            assert r_high.receipts[-1].input_cache_hit_tokens == 120
            assert r_high.receipts[-1].input_cache_miss_tokens == 480
            assert r_off.receipts[-1].reasoning_effort_sent is None
            assert r_off.receipts[-1].input_cache_hit_tokens == 0
            assert r_off.receipts[-1].input_cache_miss_tokens == 600

            p_low = build_usage_log_payload(r_low, 0.001)
            p_high = build_usage_log_payload(r_high, 0.002)
            assert p_low["reasoning_effort_sent"] == "low"
            assert p_low["input_cache_hit_tokens"] == 500
            assert p_low["input_cache_miss_tokens"] == 100
            assert p_high["reasoning_effort_sent"] == "high"
            assert p_high["input_cache_hit_tokens"] == 120
            assert p_high["input_cache_miss_tokens"] == 480
        finally:
            await router.aclose()

    asyncio.run(_run_req())
