"""Lightweight context-isolated Subagent worker (CyberStrike / Shannon inspired)."""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import re
import secrets
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

import config.settings as _settings_mod
from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.core.blackboard import shorten_evidence_ref
import tihu_agent.core.budget as _budget_mod
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.llm_router import (
    _CHINESE_LANGUAGE_DIRECTIVE,
    LLMRouter,
    ModelTier,
    _extract_json_dict,
    build_usage_log_payload,
)
import tihu_agent.tools.base as _tools_base_mod
from tihu_agent.tools.base import (
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolRegistry,
    ToolResult,
    execute_tool_calls_two_phase,
    scoped_tool_context,
    terminate_scope_subprocesses,
    truncate_output,
)
from tihu_agent.tools.context_tool import (
    archive_overflow_messages,
    estimate_messages_tokens,
    mask_old_tool_observations,
)
from tihu_agent.utils.logger import TraceLogger

_WORKER_SNIPPET_EXCLUDED_TOOLS: frozenset[str] = frozenset(
    ("submit_observation", "query_ledger", "search_docs", "read_context", "update_blackboard", "submit_flag")
)

_SHARED_TUNNEL_MUTATION_RE = re.compile(
    r"(?i)(?:"
    r"\bssh\b[^\n;|&]*\s-(?:[A-Za-z]*[DLRw])\b"
    r"|\b(?:chisel|frpc|frps|gost|ligolo|sshuttle|socat)\b"
    r"|\b(?:ip\s+route|route\s+(?:add|del|change)|iptables|nft\s+add)\b"
    r"|proxychains(?:4)?\.conf\b"
    r"|\b(?:pkill|killall)\b[^\n;|&]*\b(?:ssh|chisel|gost|frpc|ligolo|socat)\b"
    r")"
)


def _compute_multi_flag_multiplier(
    budget_cfg: Any,
    *,
    total_flags: int = 1,
    multi_flag_detected: bool = False,
) -> float:
    fn = getattr(_budget_mod, "compute_multi_flag_multiplier", None)
    if callable(fn):
        return float(
            fn(
                budget_cfg,
                total_flags=total_flags,
                multi_flag_detected=multi_flag_detected,
            )
        )
    max_mult = float(getattr(budget_cfg, "multi_flag_max_multiplier", 6.0) or 6.0)
    base_mult = float(getattr(budget_cfg, "multi_flag_step_multiplier", 3.0) or 3.0)
    eff_total = max(1, int(total_flags or 1))
    if eff_total > 1:
        return float(min(max_mult, max(1.0, float(eff_total))))
    if multi_flag_detected:
        return float(min(max_mult, max(1.0, base_mult)))
    return 1.0


def _resolve_context_thresholds(settings: Settings, tier: ModelTier = "fast") -> dict[str, int]:
    fn = getattr(_settings_mod, "resolve_context_thresholds", None)
    if callable(fn):
        raw = fn(settings, tier)
        if isinstance(raw, dict):
            return {
                "archive_max_tokens": int(
                    raw["archive_max_tokens"]
                    if raw.get("archive_max_tokens") is not None
                    else (
                        raw["max_est_tokens"]
                        if raw.get("max_est_tokens") is not None
                        else getattr(settings.budget, "context_archive_max_tokens", 160000)
                    )
                ),
                "low_watermark_tokens": int(
                    raw["low_watermark_tokens"]
                    if raw.get("low_watermark_tokens") is not None
                    else (
                        raw["archive_low_watermark_tokens"]
                        if raw.get("archive_low_watermark_tokens") is not None
                        else getattr(settings.budget, "context_archive_low_watermark_tokens", 100000)
                    )
                ),
                "keep_recent_turns": int(
                    raw["keep_recent_turns"]
                    if raw.get("keep_recent_turns") is not None
                    else (
                        raw["archive_keep_recent_turns"]
                        if raw.get("archive_keep_recent_turns") is not None
                        else getattr(settings.budget, "context_archive_keep_recent_turns", 8)
                    )
                ),
                "chap_token_threshold": int(
                    raw["chap_token_threshold"]
                    if raw.get("chap_token_threshold") is not None
                    else getattr(settings.budget, "chap_token_threshold", 220000)
                ),
            }
    return {
        "archive_max_tokens": int(getattr(settings.budget, "context_archive_max_tokens", 160000) or 160000),
        "low_watermark_tokens": int(
            getattr(settings.budget, "context_archive_low_watermark_tokens", 100000) or 100000
        ),
        "keep_recent_turns": int(getattr(settings.budget, "context_archive_keep_recent_turns", 8) or 8),
        "chap_token_threshold": int(getattr(settings.budget, "chap_token_threshold", 220000) or 220000),
    }


def _wrap_untrusted_tool_output(tool_name: str, text: str, *, nonce: str) -> str:
    fn = getattr(_tools_base_mod, "wrap_untrusted_tool_output", None)
    if callable(fn):
        return str(fn(tool_name, text, nonce=nonce))
    return text


SUBAGENT_SYSTEM_PROMPT = (
    "You are a focused read-only verification and audit subagent of Tihu-Agent. "
    "Use only the provided tools to investigate the narrow task given by the parent solver. "
    "Do not speculate; return a concise, evidence-backed summary as soon as the task is answered."
)


def build_subagent_contract(
    objective: str,
    *,
    scope_bounds: list[str] | None = None,
    evidence_rules: list[str] | None = None,
    stop_conditions: list[str] | None = None,
) -> str:
    """Build the unified 4-section subagent contract prompt block."""
    bounds = [str(s).strip() for s in (scope_bounds or []) if str(s).strip()] or [
        "Operate strictly inside the assigned target scope and tool allowlist."
    ]
    rules = [str(s).strip() for s in (evidence_rules or []) if str(s).strip()] or [
        "Cite only verbatim tool outputs and include evidence_ref for verified claims."
    ]
    stops = [str(s).strip() for s in (stop_conditions or []) if str(s).strip()] or [
        "Stop immediately once objective is verified, ruled out, or tool budget is reached."
    ]
    lines = [
        "## Objective",
        str(objective or "").strip() or "Complete the assigned narrow verification task.",
        "",
        "## Scope Bounds",
        *[f"- {b}" for b in bounds],
        "",
        "## Evidence Rules",
        *[f"- {r}" for r in rules],
        "",
        "## Stop Conditions",
        *[f"- {s}" for s in stops],
    ]
    return "\n".join(lines)


SubagentStatus = Literal[
    "completed",
    "completed_wrapup",
    "inconclusive",
    "timeout",
    "cancelled",
    "budget_exhausted",
]


class SubagentResult(BaseModel):
    """Compact conclusion returned to the main SolverLoop without polluting main history."""

    ok: bool
    status: SubagentStatus = "completed"
    conclusion: str
    steps_used: int = 0
    tool_calls_count: int = 0
    cost_usd: float = 0.0
    full_log_path: str | None = None


class SubagentWorker:
    """Runs a short, isolated ReAct loop with a restricted tool subset."""

    def __init__(
        self,
        *,
        settings: Settings,
        llm_router: LLMRouter,
        tools: list[BaseTool],
        budget: BudgetTracker | None = None,
        logger: TraceLogger | None = None,
        tool_call_budget: int | None = None,
        grace_wrapup_steps: int = 5,
    ) -> None:
        self.settings = settings
        self.llm_router = llm_router
        self.registry = ToolRegistry(tools)
        self.registry.freeze_schemas()
        self.budget = budget or BudgetTracker()
        self.logger = logger
        self.tool_call_budget: int | None = (
            max(25, min(40, int(tool_call_budget))) if tool_call_budget is not None else None
        )
        self.grace_wrapup_steps: int = max(0, int(grace_wrapup_steps))
        self._broker: Any = None
        self._lease_manager: Any = None

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        """Bind stateful tools inside SubagentWorker to active challenge scope."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_challenge_scope") and callable(getattr(tobj, "bind_challenge_scope")):
                tobj.bind_challenge_scope(challenge_id, generation)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "clear_scope") and callable(getattr(tobj, "clear_scope")):
                tobj.clear_scope(challenge_id)

    def bind_scripts_dir_getter(self, getter: Any) -> None:
        """Forward per-challenge solve_scripts directory getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_scripts_dir_getter") and callable(getattr(tobj, "bind_scripts_dir_getter")):
                tobj.bind_scripts_dir_getter(getter)

    def bind_blackboard_getter(self, getter: Any) -> None:
        """Forward active Blackboard getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_blackboard_getter") and callable(getattr(tobj, "bind_blackboard_getter")):
                tobj.bind_blackboard_getter(getter)

    def bind_challenge_getter(self, getter: Any) -> None:
        """Forward active challenge_id getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_challenge_getter") and callable(getattr(tobj, "bind_challenge_getter")):
                tobj.bind_challenge_getter(getter)

    def bind_category_getter(self, getter: Any) -> None:
        """Forward active effective category getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_category_getter") and callable(getattr(tobj, "bind_category_getter")):
                tobj.bind_category_getter(getter)

    def bind_cwd_getter(self, getter: Any) -> None:
        """Forward per-challenge working directory getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_cwd_getter") and callable(getattr(tobj, "bind_cwd_getter")):
                tobj.bind_cwd_getter(getter)

    def bind_target_health(self, monitor: Any) -> None:
        """Forward TargetHealthMonitor (or scoped proxy) to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_target_health") and callable(getattr(tobj, "bind_target_health")):
                tobj.bind_target_health(monitor)

    def bind_peer_blocked_ips_getter(self, getter: Any) -> None:
        """Forward peer challenge blocked IP getter to inner tools."""
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_peer_blocked_ips_getter") and callable(
                getattr(tobj, "bind_peer_blocked_ips_getter")
            ):
                tobj.bind_peer_blocked_ips_getter(getter)

    def bind_broker(self, broker: Any) -> None:
        """Bind optional InternalTypedBroker and forward to duck-typed inner tools."""
        self._broker = broker
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_broker") and callable(getattr(tobj, "bind_broker")):
                tobj.bind_broker(broker)

    def bind_lease_manager(self, lease_manager: Any) -> None:
        """Bind optional IntentLeaseManager and forward to duck-typed inner tools."""
        self._lease_manager = lease_manager
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_lease_manager") and callable(getattr(tobj, "bind_lease_manager")):
                tobj.bind_lease_manager(lease_manager)

    @staticmethod
    def _synthesize_wrapup_fallback(
        messages: list[dict[str, Any]],
        *,
        capped_steps: int,
        last_text: str,
    ) -> str:
        snippets: list[str] = []
        for msg in reversed(messages):
            if msg.get("role") != "tool":
                continue
            raw_content = str(msg.get("content") or "").strip()
            if not raw_content:
                continue
            compact = " ".join(raw_content.split())
            snippets.append(compact[:500])
            if len(snippets) >= 3:
                break
        snippets.reverse()
        parts: list[str] = [f"[Subagent wrapup fallback | max_steps={capped_steps}]"]
        if last_text:
            parts.append(f"Last note: {last_text[:400]}")
        if snippets:
            parts.append("Recent tool outputs:")
            for i, snip in enumerate(snippets, 1):
                parts.append(f"{i}. {snip}")
        else:
            parts.append("No non-empty tool output captured before wrapup.")
        return "\n".join(parts)

    async def run_task(
        self,
        *,
        task: str,
        challenge_id: str = "subagent",
        context: str = "",
        tier: ModelTier = "fast",
        max_steps: int = 6,
        timeout_sec: float | None = None,
        log_dir: Path | None = None,
        step_limit_override: int | None = None,
        state_growth_fn: Any = None,
    ) -> SubagentResult:
        """Execute an isolated sub-task with parent budget, deadline, and strict result status."""
        capped_steps = max(1, min(int(max_steps), 12))
        deadline = (time.monotonic() + float(timeout_sec)) if timeout_sec is not None else None
        eff_tool_call_budget: int | None = self.tool_call_budget
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SUBAGENT_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"## Task\n{task.strip()}\n\n"
                    + (f"## Context\n{context.strip()}" if context.strip() else "")
                ).strip(),
            },
        ]
        tool_schemas = self.registry.openai_schemas()
        total_cost = 0.0
        tool_calls_count = 0
        steps_used = 0
        last_text = ""

        try:
            for step in range(1, capped_steps + 1):
                if deadline is not None and (deadline - time.monotonic()) <= 1.0:
                    summary, _, full_log = truncate_output(
                        f"Subagent deadline reached before step {step}/{capped_steps}. Last observation: "
                        + (last_text or "(none)"),
                        max_chars=MAX_TOOL_SUMMARY_CHARS,
                        log_dir=log_dir or self.settings.logs_dir,
                        tool_name="subagent",
                    )
                    return SubagentResult(
                        ok=False,
                        status="timeout",
                        conclusion=summary,
                        steps_used=steps_used,
                        tool_calls_count=tool_calls_count,
                        cost_usd=total_cost,
                        full_log_path=full_log,
                    )

                effective_step_limit = step_limit_override
                if effective_step_limit is None and self.settings.budget.solver_mode == "continuous":
                    effective_step_limit = int(self.settings.budget.continuous_challenge_max_steps)
                can_go, budget_reason = self.budget.can_continue_challenge(
                    challenge_id,
                    self.settings.budget,
                    step_limit_override=effective_step_limit,
                )
                if not can_go:
                    summary, _, full_log = truncate_output(
                        f"Subagent stopped due to budget limit ({budget_reason}). Last observation: "
                        + (last_text or "(none)"),
                        max_chars=MAX_TOOL_SUMMARY_CHARS,
                        log_dir=log_dir or self.settings.logs_dir,
                        tool_name="subagent",
                    )
                    return SubagentResult(
                        ok=False,
                        status="budget_exhausted",
                        conclusion=summary,
                        steps_used=steps_used,
                        tool_calls_count=tool_calls_count,
                        cost_usd=total_cost,
                        full_log_path=full_log,
                    )

                steps_used = step
                tier = "fast"
                worker_effort = getattr(self.settings.budget, "worker_reasoning_effort", "low")
                resp = await self.llm_router.chat(
                    tier="fast",
                    messages=messages,
                    tools=tool_schemas or None,
                    record_payload=False,
                    scope_key=f"{self.budget.run_clock.run_id}:{challenge_id}:subagent",
                    role="subagent",
                    challenge_id=challenge_id,
                    reasoning_effort=worker_effort,
                )
                if hasattr(self.budget, "record_round_trip"):
                    self.budget.record_round_trip(challenge_id)
                call_cost = 0.0
                if resp.receipts:
                    for rec in resp.receipts:
                        accepted, c_delta = self.budget.record_receipt(
                            self.settings, rec, challenge_id=challenge_id, tier="fast"
                        )
                        if accepted and c_delta is not None:
                            call_cost = round(call_cost + c_delta, 8)
                        elif not accepted and rec.cost_usd is not None:
                            call_cost = round(call_cost + float(rec.cost_usd), 8)
                else:
                    call_cost = self.budget.record_llm_usage(
                        self.settings,
                        challenge_id=challenge_id,
                        tier="fast",
                        prompt_tokens=resp.usage.prompt_tokens,
                        cached_tokens=resp.usage.cached_tokens,
                        completion_tokens=resp.usage.completion_tokens,
                        usage_known=resp.usage_known,
                        cache_known=resp.cache_known,
                        role="subagent",
                        model=resp.model,
                        reasoning_tokens=int(getattr(resp.usage, "reasoning_tokens", 0) or 0),
                    )
                total_cost = round(total_cost + call_cost, 8)
                if self.logger is not None:
                    self.logger.log_event(
                        "subagent_llm_call",
                        challenge_id=challenge_id,
                        model=resp.model,
                        tier="fast",
                        usage=build_usage_log_payload(resp, call_cost),
                        data={"step": step, "tools": [tc.name for tc in resp.tool_calls]},
                    )

                messages.append(resp.raw_assistant_message)
                current_text = (resp.content or "").strip()
                if current_text:
                    last_text = current_text

                if not resp.tool_calls:
                    if not current_text:
                        summary, _, full_log = truncate_output(
                            "Subagent returned an empty final response without verified conclusion.",
                            max_chars=MAX_TOOL_SUMMARY_CHARS,
                            log_dir=log_dir or self.settings.logs_dir,
                            tool_name="subagent",
                        )
                        return SubagentResult(
                            ok=False,
                            status="inconclusive",
                            conclusion=summary,
                            steps_used=steps_used,
                            tool_calls_count=tool_calls_count,
                            cost_usd=total_cost,
                            full_log_path=full_log,
                        )
                    summary, _, full_log = truncate_output(
                        current_text,
                        max_chars=MAX_TOOL_SUMMARY_CHARS,
                        log_dir=log_dir or self.settings.logs_dir,
                        tool_name="subagent",
                    )
                    return SubagentResult(
                        ok=True,
                        status="completed",
                        conclusion=summary,
                        steps_used=steps_used,
                        tool_calls_count=tool_calls_count,
                        cost_usd=total_cost,
                        full_log_path=full_log,
                    )

                async def _exec_one_sub(_pos: int, tc_item: Any) -> ToolResult:
                    tool = self.registry.get(tc_item.name)
                    if tool is None:
                        return ToolResult(
                            ok=False,
                            summary=f"Tool '{tc_item.name}' is not enabled in this subagent.",
                            error="tool_not_allowed",
                        )
                    exec_kwargs = dict(tc_item.arguments)
                    if deadline is not None:
                        rem = max(0.5, deadline - time.monotonic())
                        exec_kwargs.setdefault("timeout_sec", rem)
                    return await tool.safe_execute(
                        log_dir=log_dir or self.settings.logs_dir,
                        **exec_kwargs,
                    )

                _sub_parallel = max(1, int(getattr(self.settings.budget, "tool_parallelism", 1) or 1))
                sub_results, sub_wait_ms = await execute_tool_calls_two_phase(
                    resp.tool_calls,
                    _exec_one_sub,
                    max_parallel=_sub_parallel,
                )
                tool_calls_count += len(resp.tool_calls)
                if hasattr(self.budget, "record_tool_telemetry"):
                    self.budget.record_tool_telemetry(challenge_id, len(resp.tool_calls), sub_wait_ms)

                # Phase 2: strictly serial ordered post-processing
                for idx, tc in enumerate(resp.tool_calls):
                    res = sub_results[idx]
                    content = res.summary
                    if self._broker is not None and hasattr(self._broker, "scrub_secrets") and content:
                        try:
                            content = str(self._broker.scrub_secrets(content, challenge_id=challenge_id))
                        except Exception:
                            pass
                    if res.full_log_path and res.full_log_path not in content:
                        content += f"\n[full_log_path={res.full_log_path}]"
                    if idx == len(resp.tool_calls) - 1:
                        content += f"\n[Subagent step {step}/{capped_steps}]"
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "content": content,
                        }
                    )

                if (
                    eff_tool_call_budget is not None
                    and callable(state_growth_fn)
                ):
                    try:
                        if int(state_growth_fn() or 0) > 0:
                            eff_tool_call_budget = min(eff_tool_call_budget + 25, tool_calls_count + 40)
                    except Exception:
                        pass

                if step == capped_steps or (
                    eff_tool_call_budget is not None and tool_calls_count >= eff_tool_call_budget
                ):
                    deadline_ok = deadline is None or (deadline - time.monotonic()) > 1.0
                    wrap_can_go = False
                    if deadline_ok:
                        wrap_step_limit = step_limit_override
                        if wrap_step_limit is None and self.settings.budget.solver_mode == "continuous":
                            wrap_step_limit = int(self.settings.budget.continuous_challenge_max_steps)
                        wrap_can_go, _ = self.budget.can_continue_challenge(
                            challenge_id,
                            self.settings.budget,
                            step_limit_override=wrap_step_limit,
                        )
                    if deadline_ok and wrap_can_go:
                        try:
                            wrap_resp = await self.llm_router.chat(
                                tier=tier,
                                messages=messages
                                + [
                                    {
                                        "role": "user",
                                        "content": (
                                            "步数预算已用尽，禁止再调用工具，请基于已有工具输出直接给出"
                                            "结构化结论、已确认事实与下一步建议。"
                                        ),
                                    }
                                ],
                                tools=None,
                                reasoning_effort="low",
                                record_payload=False,
                                scope_key=f"{self.budget.run_clock.run_id}:{challenge_id}:subagent",
                                role="subagent",
                                challenge_id=challenge_id,
                            )
                            wrap_cost = 0.0
                            if wrap_resp.receipts:
                                for rec in wrap_resp.receipts:
                                    accepted, c_delta = self.budget.record_receipt(
                                        self.settings, rec, challenge_id=challenge_id, tier=tier
                                    )
                                    if accepted and c_delta is not None:
                                        wrap_cost = round(wrap_cost + c_delta, 8)
                                    elif not accepted and rec.cost_usd is not None:
                                        wrap_cost = round(wrap_cost + float(rec.cost_usd), 8)
                            else:
                                wrap_cost = self.budget.record_llm_usage(
                                    self.settings,
                                    challenge_id=challenge_id,
                                    tier=tier,
                                    prompt_tokens=wrap_resp.usage.prompt_tokens,
                                    cached_tokens=wrap_resp.usage.cached_tokens,
                                    completion_tokens=wrap_resp.usage.completion_tokens,
                                    usage_known=wrap_resp.usage_known,
                                    cache_known=wrap_resp.cache_known,
                                    role="subagent",
                                    model=wrap_resp.model,
                                )
                            total_cost = round(total_cost + wrap_cost, 8)
                            if self.logger is not None:
                                self.logger.log_event(
                                    "subagent_final_wrapup",
                                    challenge_id=challenge_id,
                                    model=wrap_resp.model,
                                    tier=tier,
                                    usage=build_usage_log_payload(wrap_resp, wrap_cost),
                                    data={"step": step, "capped_steps": capped_steps},
                                )
                            wrap_text = (wrap_resp.content or "").strip()
                            if wrap_text:
                                summary, _, full_log = truncate_output(
                                    wrap_text,
                                    max_chars=MAX_TOOL_SUMMARY_CHARS,
                                    log_dir=log_dir or self.settings.logs_dir,
                                    tool_name="subagent",
                                )
                                return SubagentResult(
                                    ok=True,
                                    status="completed_wrapup",
                                    conclusion=summary,
                                    steps_used=steps_used,
                                    tool_calls_count=tool_calls_count,
                                    cost_usd=total_cost,
                                    full_log_path=full_log,
                                )
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            pass

                    if tool_calls_count > 0:
                        fallback_text = self._synthesize_wrapup_fallback(
                            messages,
                            capped_steps=capped_steps,
                            last_text=last_text,
                        )
                        summary, _, full_log = truncate_output(
                            fallback_text,
                            max_chars=MAX_TOOL_SUMMARY_CHARS,
                            log_dir=log_dir or self.settings.logs_dir,
                            tool_name="subagent",
                        )
                        return SubagentResult(
                            ok=True,
                            status="completed_wrapup",
                            conclusion=summary,
                            steps_used=steps_used,
                            tool_calls_count=tool_calls_count,
                            cost_usd=total_cost,
                            full_log_path=full_log,
                        )
        except asyncio.CancelledError:
            return SubagentResult(
                ok=False,
                status="cancelled",
                conclusion="Subagent task was cancelled before completion.",
                steps_used=steps_used,
                tool_calls_count=tool_calls_count,
                cost_usd=total_cost,
            )

        fallback_summary = (
            f"Subagent reached max_steps={capped_steps} without conclusive completion. Last observation: "
            + (last_text or "see tool outputs.")
        )
        summary, _, full_log = truncate_output(
            fallback_summary,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir or self.settings.logs_dir,
            tool_name="subagent",
        )
        return SubagentResult(
            ok=False,
            status="inconclusive",
            conclusion=summary,
            steps_used=steps_used,
            tool_calls_count=tool_calls_count,
            cost_usd=total_cost,
            full_log_path=full_log,
        )


class SubagentTool(BaseTool):
    """Tool wrapper allowing SolverLoop to delegate isolated verification/audit tasks."""

    name = "run_subagent"
    default_timeout_sec = 120.0
    description = "Run an isolated audit/verification sub-task and return a concise conclusion."
    parameters_schema = {
        "type": "object",
        "properties": {
            "task": {"type": "string", "description": "Investigation task."},
            "context": {"type": "string", "description": "Paths, URLs, or facts."},
            "tier": {"type": "string", "enum": ["fast"], "description": "Model tier (pure Flash: fast only)."},
            "max_steps": {"type": "integer", "description": "Max steps (1-12, default 6)."},
        },
        "required": ["task"],
        "additionalProperties": False,
    }

    def __init__(
        self,
        worker: SubagentWorker,
        challenge_id_getter: Any = None,
        step_limit_getter: Any = None,
        scripts_dir_getter: Any = None,
        blackboard_getter: Any = None,
    ) -> None:
        self.worker = worker
        self._challenge_id_getter = challenge_id_getter
        self._step_limit_getter = step_limit_getter
        if scripts_dir_getter is not None:
            self.bind_scripts_dir_getter(scripts_dir_getter)
        if blackboard_getter is not None:
            self.bind_blackboard_getter(blackboard_getter)

    def bind_challenge_getter(self, getter: Any) -> None:
        self._challenge_id_getter = getter
        self.worker.bind_challenge_getter(getter)

    def bind_category_getter(self, getter: Any) -> None:
        self.worker.bind_category_getter(getter)

    def bind_step_limit_getter(self, getter: Any) -> None:
        self._step_limit_getter = getter

    def bind_scripts_dir_getter(self, getter: Any) -> None:
        self.worker.bind_scripts_dir_getter(getter)

    def bind_blackboard_getter(self, getter: Any) -> None:
        self.worker.bind_blackboard_getter(getter)

    def bind_cwd_getter(self, getter: Any) -> None:
        self.worker.bind_cwd_getter(getter)

    def bind_target_health(self, monitor: Any) -> None:
        self.worker.bind_target_health(monitor)

    def bind_peer_blocked_ips_getter(self, getter: Any) -> None:
        self.worker.bind_peer_blocked_ips_getter(getter)

    def bind_broker(self, broker: Any) -> None:
        self.worker.bind_broker(broker)

    def bind_lease_manager(self, lease_manager: Any) -> None:
        self.worker.bind_lease_manager(lease_manager)

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        self.worker.bind_challenge_scope(challenge_id, generation)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        self.worker.clear_scope(challenge_id)

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        task = str(kwargs.get("task", "")).strip()
        if not task:
            return ToolResult(ok=False, summary="Empty subagent task.", error="empty_task")
        context = str(kwargs.get("context", ""))
        tier: ModelTier = "fast"
        max_steps = int(kwargs.get("max_steps", 6))
        timeout_sec = kwargs.get("timeout_sec")
        inner_timeout = max(5.0, float(timeout_sec) - 2.0) if timeout_sec is not None else self.default_timeout_sec - 2.0
        chal_id = (
            (self._challenge_id_getter() if callable(self._challenge_id_getter) else "") or "subagent"
        )
        step_limit_override: int | None = None
        if callable(self._step_limit_getter):
            try:
                raw_limit = self._step_limit_getter()
                if raw_limit is not None and not isinstance(raw_limit, bool):
                    parsed_limit = int(raw_limit)
                    if parsed_limit > 0:
                        step_limit_override = parsed_limit
            except (TypeError, ValueError):
                step_limit_override = None

        res = await self.worker.run_task(
            task=task,
            challenge_id=chal_id,
            context=context,
            tier=tier,
            max_steps=max_steps,
            timeout_sec=inner_timeout,
            log_dir=log_dir,
            step_limit_override=step_limit_override,
        )
        formatted = (
            f"[Subagent status={res.status}, challenge={chal_id}, steps={res.steps_used}, "
            f"tool_calls={res.tool_calls_count}, cost=${res.cost_usd:.6f}]\n{res.conclusion}"
        )
        summary, truncated, full_log = truncate_output(
            formatted,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        return ToolResult(
            ok=res.ok,
            summary=summary,
            full_log_path=res.full_log_path or full_log,
            truncated=truncated,
            error=None if res.ok else res.status,
        )


INTENT_WORKER_SYSTEM_PROMPT = (
    "You are a stateless, short-horizon IntentWorker in Tihu-Agent. "
    "Investigate strictly the assigned IntentTicket using provided tools. "
    "Never repeat ruled-out paths, cite only observed tool outputs, "
    "and converge via submit_observation or structured JSON as soon as credentials, flags, or dead ends are confirmed."
)


class IntentTicket(BaseModel):
    """Orthogonal exploration work order issued by the Pro Reasoner."""

    intent_id: str
    goal: str
    target_surface: str = ""
    constraints: list[str] = Field(default_factory=list)
    avoid_list: list[str] = Field(default_factory=list)
    max_steps: int = 7


class IntentObservation(BaseModel):
    """Structured delta returned by an IntentWorker to Phase 4 Conclude & Verification Gate."""

    intent_id: str
    ok: bool = True
    status: SubagentStatus = "completed"
    conclusion: str = ""
    discovered_facts: list[dict[str, Any]] = Field(default_factory=list)
    discovered_credentials: list[str] = Field(default_factory=list)
    new_surfaces: list[dict[str, str]] = Field(default_factory=list)
    ruled_out_paths: list[dict[str, str]] = Field(default_factory=list)
    candidate_flags: list[str] = Field(default_factory=list)
    captured_sessions: list[dict[str, Any]] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    observed_tool_snippets: list[str] = Field(default_factory=list)
    steps_used: int = 0
    tool_calls_count: int = 0
    cost_usd: float = 0.0
    repeated_error_pruned: bool = False
    full_log_path: str | None = None


class _ObservationBuffer:
    def __init__(self) -> None:
        self.submitted: bool = False
        self.should_stop_early: bool = False
        self.summary: str = ""
        self.discovered_facts: list[dict[str, Any]] = []
        self.discovered_credentials: list[str] = []
        self.new_surfaces: list[dict[str, str]] = []
        self.ruled_out_paths: list[dict[str, str]] = []
        self.candidate_flags: list[str] = []
        self.session_name: str = ""
        self.role_hint: str = ""


_ACTIVE_OBS_BUF: contextvars.ContextVar[_ObservationBuffer | None] = contextvars.ContextVar(
    "tihu_intent_obs_buf", default=None
)


class SubmitObservationTool(BaseTool):
    """ContextVar-isolated structured observation submission tool for concurrent IntentWorkers."""

    name = "submit_observation"
    default_timeout_sec = 5.0
    description = "Report verified facts, credentials, surfaces, ruled-out paths, sessions, or candidate flags."
    parameters_schema = {
        "type": "object",
        "properties": {
            "summary": {"type": "string", "description": "Concise Chinese factual summary."},
            "discovered_facts": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "statement": {"type": "string"},
                        "evidence": {"type": "string"},
                    },
                    "required": ["statement"],
                },
            },
            "discovered_credentials": {"type": "array", "items": {"type": "string"}},
            "session_name": {
                "type": "string",
                "description": "Active http/browser session_name to persist (optional).",
            },
            "role_hint": {
                "type": "string",
                "description": "Role label for saved session (e.g. admin, user).",
            },
            "new_surfaces": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "surface_type": {"type": "string"},
                        "status": {"type": "string"},
                        "notes": {"type": "string"},
                    },
                    "required": ["target"],
                },
            },
            "ruled_out_paths": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "item": {"type": "string"},
                        "reason": {"type": "string"},
                        "tried": {"type": "string"},
                        "observed": {"type": "string"},
                        "excluded": {"type": "string"},
                    },
                    "required": ["item"],
                },
            },
            "candidate_flags": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["summary"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        buf = _ACTIVE_OBS_BUF.get()
        if buf is None:
            return ToolResult(ok=False, summary="No active observation buffer in ContextVar.", error="no_buffer")
        buf.submitted = True
        buf.summary = str(kwargs.get("summary", "")).strip()
        for item in kwargs.get("discovered_facts") or []:
            if isinstance(item, dict) and str(item.get("statement", "")).strip():
                buf.discovered_facts.append(
                    {
                        "statement": str(item["statement"]).strip(),
                        "evidence": str(item.get("evidence", "")).strip(),
                    }
                )
        for cred in kwargs.get("discovered_credentials") or []:
            c_str = str(cred).strip()
            if c_str and c_str not in buf.discovered_credentials:
                buf.discovered_credentials.append(c_str)
        for surf in kwargs.get("new_surfaces") or []:
            if isinstance(surf, dict) and str(surf.get("target", "")).strip():
                buf.new_surfaces.append(
                    {
                        "target": str(surf["target"]).strip(),
                        "surface_type": str(surf.get("surface_type", "endpoint") or "endpoint"),
                        "status": str(surf.get("status", "probing") or "probing"),
                        "notes": str(surf.get("notes", "")),
                    }
                )
        for dead in kwargs.get("ruled_out_paths") or []:
            if isinstance(dead, dict):
                item_s = str(dead.get("item") or dead.get("tried") or "").strip()
                if item_s:
                    entry: dict[str, str] = {
                        "item": item_s,
                        "reason": str(dead.get("reason") or dead.get("observed") or "confirmed dead end").strip(),
                    }
                    for fk in ("tried", "observed", "excluded"):
                        fv = str(dead.get(fk, "") or "").strip()
                        if fv:
                            entry[fk] = fv
                    buf.ruled_out_paths.append(entry)
        for fl in kwargs.get("candidate_flags") or []:
            f_str = str(fl).strip()
            if f_str and f_str not in buf.candidate_flags:
                buf.candidate_flags.append(f_str)
        if kwargs.get("session_name"):
            buf.session_name = str(kwargs["session_name"]).strip()
        if kwargs.get("role_hint"):
            buf.role_hint = str(kwargs["role_hint"]).strip()
        if buf.candidate_flags or buf.discovered_credentials:
            buf.should_stop_early = True
        return ToolResult(
            ok=True,
            summary=(
                f"Observation captured (facts={len(buf.discovered_facts)}, "
                f"creds={len(buf.discovered_credentials)}, flags={len(buf.candidate_flags)})."
            ),
        )


def _load_intent_worker_system_prompt(prompts_dir: Path) -> str:
    path = Path(prompts_dir) / "intent_worker.md"
    if path.exists():
        text = path.read_text(encoding="utf-8").strip()
        if text:
            return text
    return INTENT_WORKER_SYSTEM_PROMPT


class IntentWorker:
    """Stateless, short-horizon Flash worker isolated by ContextVar per (challenge, gen, round, intent)."""

    def __init__(
        self,
        *,
        settings: Settings,
        llm_router: LLMRouter,
        tools: list[BaseTool],
        budget: BudgetTracker | None = None,
        logger: TraceLogger | None = None,
        prompt_fence_nonce: str | None = None,
        tool_call_budget: int | None = None,
        grace_wrapup_steps: int = 5,
    ) -> None:
        self.settings = settings
        self.llm_router = llm_router
        self.budget = budget or BudgetTracker()
        self.logger = logger
        self.prompt_fence_nonce: str = (prompt_fence_nonce or "").strip() or secrets.token_hex(16)
        self.tool_call_budget: int | None = (
            max(25, min(40, int(tool_call_budget))) if tool_call_budget is not None else None
        )
        self.grace_wrapup_steps: int = max(0, int(grace_wrapup_steps))
        self._broker: Any = None
        self._lease_manager: Any = None
        self.system_prompt = _load_intent_worker_system_prompt(settings.prompts_dir)
        self.registry = ToolRegistry()
        for t in tools:
            if t.name in ("submit_flag", "run_subagent"):
                continue
            self.registry.register(t)
        if self.registry.get("submit_observation") is None:
            self.registry.register(SubmitObservationTool())
        self.registry.freeze_schemas()

    def bind_broker(self, broker: Any) -> None:
        """Bind optional InternalTypedBroker and forward to duck-typed inner tools."""
        self._broker = broker
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_broker") and callable(getattr(tobj, "bind_broker")):
                tobj.bind_broker(broker)

    def bind_lease_manager(self, lease_manager: Any) -> None:
        """Bind optional IntentLeaseManager and forward to duck-typed inner tools."""
        self._lease_manager = lease_manager
        for tname in self.registry.list_names():
            tobj = self.registry.get(tname)
            if hasattr(tobj, "bind_lease_manager") and callable(getattr(tobj, "bind_lease_manager")):
                tobj.bind_lease_manager(lease_manager)

    @staticmethod
    def _merge_obs_json(obs_buf: _ObservationBuffer, parsed: dict[str, Any]) -> bool:
        expected_obs_keys = {
            "summary",
            "discovered_facts",
            "discovered_credentials",
            "new_surfaces",
            "ruled_out_paths",
            "candidate_flags",
        }
        has_valid_obs = (
            isinstance(parsed, dict)
            and bool(set(parsed.keys()) & expected_obs_keys)
            and (
                bool(str(parsed.get("summary") or "").strip())
                or bool(parsed.get("discovered_facts"))
                or bool(parsed.get("candidate_flags"))
                or bool(parsed.get("new_surfaces"))
                or bool(parsed.get("ruled_out_paths"))
            )
        )
        if not has_valid_obs:
            return False
        if not obs_buf.summary and parsed.get("summary"):
            obs_buf.summary = str(parsed["summary"]).strip()
        for f_item in parsed.get("discovered_facts") or []:
            if isinstance(f_item, dict) and f_item.get("statement"):
                obs_buf.discovered_facts.append(
                    {
                        "statement": str(f_item["statement"]).strip(),
                        "evidence": str(f_item.get("evidence", "")).strip(),
                    }
                )
        for cred in parsed.get("discovered_credentials") or []:
            c_s = str(cred).strip()
            if c_s and c_s not in obs_buf.discovered_credentials:
                obs_buf.discovered_credentials.append(c_s)
        for surf in parsed.get("new_surfaces") or []:
            if isinstance(surf, dict) and surf.get("target"):
                obs_buf.new_surfaces.append(
                    {
                        "target": str(surf["target"]).strip(),
                        "surface_type": str(surf.get("surface_type", "endpoint")),
                        "status": str(surf.get("status", "probing")),
                        "notes": str(surf.get("notes", "")),
                    }
                )
        for dead in parsed.get("ruled_out_paths") or []:
            if isinstance(dead, dict):
                item_s = str(dead.get("item") or dead.get("tried") or "").strip()
                if item_s:
                    entry = {
                        "item": item_s,
                        "reason": str(dead.get("reason") or dead.get("observed") or "dead end").strip(),
                    }
                    for fk in ("tried", "observed", "excluded"):
                        fv = str(dead.get(fk, "") or "").strip()
                        if fv:
                            entry[fk] = fv
                    obs_buf.ruled_out_paths.append(entry)
        for fl in parsed.get("candidate_flags") or []:
            fl_s = str(fl).strip()
            if fl_s and fl_s not in obs_buf.candidate_flags:
                obs_buf.candidate_flags.append(fl_s)
        if parsed.get("session_name") and not obs_buf.session_name:
            obs_buf.session_name = str(parsed["session_name"]).strip()
        if parsed.get("role_hint") and not obs_buf.role_hint:
            obs_buf.role_hint = str(parsed["role_hint"]).strip()
        return True

    @staticmethod
    def _populate_wrapup_fallback(
        obs_buf: _ObservationBuffer,
        *,
        ticket: IntentTicket,
        tool_snippets: list[str],
        last_text: str,
        real_evidence_refs: list[str],
    ) -> None:
        raw_src = last_text or (tool_snippets[-1] if tool_snippets else "")
        condensed = " ".join(raw_src.split())[:220] if raw_src else f"已围绕 {ticket.target_surface or ticket.goal[:40]} 完成探测"
        if not obs_buf.summary:
            obs_buf.summary = f"[wrapup_fallback] {condensed}"
        joined = "\n".join(tool_snippets[-4:])
        found_paths: list[str] = []
        for m in re.findall(r"(?<![a-zA-Z0-9._-])(/[a-zA-Z0-9_.-]{2,48})", joined):
            low = m.lower()
            if any(low.startswith(p) for p in ("/app/", "/tmp/", "/usr/", "/etc/", "/var/", "/ms-")):
                continue
            if low.endswith((".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".log")):
                continue
            if m not in found_paths:
                found_paths.append(m)
            if len(found_paths) >= 3:
                break
        if found_paths:
            for rp in found_paths:
                obs_buf.new_surfaces.append(
                    {
                        "target": rp,
                        "surface_type": "http_route",
                        "status": "probing",
                        "notes": "wrapup_fallback 候选线索（工具返回末步路径提取）",
                    }
                )
        elif ticket.target_surface:
            obs_buf.new_surfaces.append(
                {
                    "target": ticket.target_surface[:120],
                    "surface_type": "endpoint",
                    "status": "probing",
                    "notes": f"wrapup_fallback 候选线索（已积累 {len(real_evidence_refs)} 份工具输出日志）",
                }
            )

    async def run_intent(
        self,
        *,
        challenge: ChallengeSpec,
        skill_content: str,
        ticket: IntentTicket,
        execution_mode: Literal["parallel", "deep_single"] = "parallel",
        generation: int = 1,
        cairn_round: int = 1,
        deadline_mono: float | None = None,
        log_dir: Path | None = None,
        initial_sessions: dict[str, dict[str, str]] | None = None,
        blackboard: Any = None,
        step_limit_override: int | None = None,
        experiences_md: str = "",
        state_growth_fn: Any = None,
        restrict_shared_tunnel_mutation: bool = False,
    ) -> IntentObservation:
        """Execute a bounded stateless exploration branch inside an isolated ContextVar scope."""
        max_steps_cap = max(1, min(int(ticket.max_steps), int(self.settings.budget.intent_worker_max_steps), 10))
        eff_tool_call_budget: int | None = self.tool_call_budget
        worker_scope = f"{challenge.challenge_id}::gen={generation}::r{cairn_round}::w={ticket.intent_id}"
        scope_key = f"{self.budget.run_clock.run_id}:{worker_scope}"

        sections: list[str] = []
        if skill_content.strip():
            sections.append(f"## 领域技能引导（{challenge.category}）\n{skill_content.strip()}")
        conn_info = challenge.metadata.get("connection_info")
        conn_line = f"\n- 连接信息: {json.dumps(conn_info, ensure_ascii=False)}" if conn_info else ""
        sections.append(
            f"## 题目简报\n"
            f"- 输出语言: 精炼中文\n"
            f"- ID: `{challenge.challenge_id}` | 标题: {challenge.title}\n"
            f"- 分类: `{challenge.category}` | 目标地址: {challenge.target_url or '暂无'}{conn_line}"
        )
        constraints_txt = "\n".join(f"  - {c}" for c in ticket.constraints) if ticket.constraints else "  - 严格限定在当前目标范围内操作，禁止臆测。"
        avoid_txt = "\n".join(f"  - {a}" for a in ticket.avoid_list[:20]) if ticket.avoid_list else "  - （无）"
        mode_note = (
            "单兵纵深连续探索（用足 8~10 步连续验证，持续推进即可深入）"
            if (execution_mode == "deep_single" or max_steps_cap >= 8)
            else "并行单点探索（短步快探，确认或证伪后立即交回）"
        )
        sections.append(
            f"## 探索工单\n"
            f"- 工单 ID: `{ticket.intent_id}` | 模式: `{execution_mode}` ({mode_note})\n"
            f"- 目标面: `{ticket.target_surface or '主入口'}` | 步数上限: {max_steps_cap}\n"
            f"- 核心目标: {ticket.goal}\n"
            f"- 约束:\n{constraints_txt}\n"
            f"- 避坑清单（勿重试）:\n{avoid_txt}"
        )
        if experiences_md and experiences_md.strip():
            sections.append(experiences_md.strip())

        # Static messages[0] + skill-first messages[1] for Prefix Caching invariance across concurrent workers
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": "\n\n".join(sections)},
        ]
        tool_schemas = self.registry.openai_schemas()

        obs_buf = _ObservationBuffer()
        token_buf = _ACTIVE_OBS_BUF.set(obs_buf)
        steps_used = 0
        tool_calls_count = 0
        total_cost = 0.0
        last_text = ""
        real_evidence_refs: list[str] = []
        tool_snippets: list[str] = []
        error_streak = 0
        last_error_sig: str | None = None
        identical_resp_streak = 0
        last_resp_sig: str | None = None
        pruned_for_error = False
        final_status: SubagentStatus = "completed"
        final_ok = True
        captured_sessions: list[dict[str, Any]] = []

        try:
            with scoped_tool_context(worker_scope):
                for t_name in self.registry.list_names():
                    tobj = self.registry.get(t_name)
                    if blackboard is not None and hasattr(tobj, "bind_blackboard") and callable(getattr(tobj, "bind_blackboard")):
                        try:
                            tobj.bind_blackboard(blackboard)
                        except Exception:
                            pass
                    if hasattr(tobj, "pin_scope") and callable(getattr(tobj, "pin_scope")):
                        try:
                            tobj.pin_scope(worker_scope)
                        except Exception:
                            pass
                    if hasattr(tobj, "set_default_base_url") and callable(getattr(tobj, "set_default_base_url")):
                        try:
                            tobj.set_default_base_url(challenge.target_url, scope=worker_scope)
                        except Exception:
                            pass
                if initial_sessions:
                    for t_name in self.registry.list_names():
                        tobj = self.registry.get(t_name)
                        if hasattr(tobj, "import_scoped_sessions") and callable(getattr(tobj, "import_scoped_sessions")):
                            try:
                                if t_name in ("browser_inspect", "http_client"):
                                    tobj.import_scoped_sessions(
                                        worker_scope,
                                        initial_sessions,
                                        default_url=challenge.target_url or "",
                                    )
                                else:
                                    tobj.import_scoped_sessions(worker_scope, initial_sessions)
                            except Exception:
                                pass
                for step in range(1, max_steps_cap + 1):
                    if deadline_mono is not None and (deadline_mono - time.monotonic()) <= 1.5:
                        final_status = "timeout"
                        final_ok = False
                        break
                    step_override = step_limit_override
                    if step_override is None:
                        base_steps = (
                            int(self.settings.budget.continuous_challenge_max_steps)
                            if self.settings.budget.solver_mode == "continuous"
                            else int(self.settings.budget.challenge_max_steps)
                        )
                        bb_total = max(
                            int(challenge.total_flags or 1),
                            int(getattr(blackboard, "effective_total_flags", 1) or 1)
                            if blackboard is not None
                            else 1,
                        )
                        bb_correct = (
                            int(
                                getattr(
                                    blackboard,
                                    "effective_correct_flags",
                                    len(getattr(blackboard, "discovered_flags", []) or []),
                                )
                                or 0
                            )
                            if blackboard is not None
                            else 0
                        )
                        mf_detected = bb_total > 1 or bb_correct > 0
                        mult = _compute_multi_flag_multiplier(
                            self.settings.budget,
                            total_flags=bb_total,
                            multi_flag_detected=mf_detected,
                        )
                        if mult > 1.0:
                            step_override = int(round(base_steps * mult))
                        elif self.settings.budget.solver_mode == "continuous":
                            step_override = base_steps
                    can_go, _ = self.budget.can_continue_challenge(
                        challenge.challenge_id,
                        self.settings.budget,
                        step_limit_override=step_override,
                    )
                    if not can_go:
                        final_status = "budget_exhausted"
                        final_ok = False
                        break

                    steps_used = step
                    ctx_thr = _resolve_context_thresholds(self.settings, "fast")
                    messages[:], _masked_iw = mask_old_tool_observations(
                        messages,
                        logs_dir=log_dir or self.settings.logs_dir,
                        scope_key=worker_scope,
                        challenge_id=challenge.challenge_id,
                        min_chars=int(getattr(self.settings.budget, "obs_mask_min_chars", 1500) or 1500),
                        keep_recent_turns=int(getattr(self.settings.budget, "obs_mask_keep_recent_turns", 6) or 6),
                    )
                    if estimate_messages_tokens(messages) > ctx_thr["archive_max_tokens"]:
                        messages[:], _arch_id = archive_overflow_messages(
                            messages,
                            logs_dir=log_dir or self.settings.logs_dir,
                            scope_key=worker_scope,
                            challenge_id=challenge.challenge_id,
                            max_est_tokens=ctx_thr["archive_max_tokens"],
                            low_watermark_tokens=ctx_thr["low_watermark_tokens"],
                            keep_recent_turns=ctx_thr["keep_recent_turns"],
                        )
                    worker_effort_iw = getattr(self.settings.budget, "worker_reasoning_effort", "low")
                    resp = await self.llm_router.chat(
                        tier="fast",
                        messages=messages,
                        tools=tool_schemas,
                        record_payload=False,
                        scope_key=scope_key,
                        role="intent_worker",
                        challenge_id=challenge.challenge_id,
                        reasoning_effort=worker_effort_iw,
                    )
                    if hasattr(self.budget, "record_round_trip"):
                        self.budget.record_round_trip(challenge.challenge_id)
                    call_cost = 0.0
                    if resp.receipts:
                        for rec in resp.receipts:
                            accepted, c_delta = self.budget.record_receipt(
                                self.settings, rec, challenge_id=challenge.challenge_id, tier="fast"
                            )
                            if accepted and c_delta is not None:
                                call_cost = round(call_cost + c_delta, 8)
                            elif not accepted and rec.cost_usd is not None:
                                call_cost = round(call_cost + float(rec.cost_usd), 8)
                    else:
                        call_cost = self.budget.record_llm_usage(
                            self.settings,
                            challenge_id=challenge.challenge_id,
                            tier="fast",
                            prompt_tokens=resp.usage.prompt_tokens,
                            cached_tokens=resp.usage.cached_tokens,
                            completion_tokens=resp.usage.completion_tokens,
                            usage_known=resp.usage_known,
                            cache_known=resp.cache_known,
                            role="intent_worker",
                            model=resp.model,
                            reasoning_tokens=int(getattr(resp.usage, "reasoning_tokens", 0) or 0),
                        )
                    total_cost = round(total_cost + call_cost, 8)
                    if self.logger is not None:
                        self.logger.log_event(
                            "intent_worker_llm_call",
                            challenge_id=challenge.challenge_id,
                            model=resp.model,
                            tier="fast",
                            usage=build_usage_log_payload(resp, call_cost),
                            data={
                                "intent_id": ticket.intent_id,
                                "execution_mode": execution_mode,
                                "round": cairn_round,
                                "step": step,
                                "tools": [tc.name for tc in resp.tool_calls],
                            },
                        )

                    messages.append(resp.raw_assistant_message)
                    current_text = (resp.content or "").strip()
                    if current_text:
                        last_text = current_text

                    if not resp.tool_calls:
                        parsed = _extract_json_dict(current_text) if current_text else None
                        if parsed is not None and self._merge_obs_json(obs_buf, parsed):
                            pass
                        elif not obs_buf.submitted:
                            final_status = "inconclusive"
                            final_ok = False
                        break

                    step_had_err = False
                    step_err_sig: str | None = None
                    step_resp_sigs: list[str] = []

                    async def _exec_one_iw(_pos: int, tc_item: Any) -> ToolResult:
                        if tc_item.name == "submit_flag":
                            return ToolResult(
                                ok=False,
                                summary="Tool 'submit_flag' is strictly forbidden in IntentWorker; report candidate_flags to main loop.",
                                error="worker_submit_flag_forbidden",
                            )
                        tool = self.registry.get(tc_item.name)
                        if tool is None:
                            return ToolResult(
                                ok=False,
                                summary=f"Tool '{tc_item.name}' is not allowed in IntentWorker.",
                                error="tool_not_allowed",
                            )
                        exec_kwargs = dict(tc_item.arguments)
                        if restrict_shared_tunnel_mutation and tc_item.name in ("bash_exec", "python_exec"):
                            cmd_blob = str(exec_kwargs.get("command") or exec_kwargs.get("code") or "")
                            if cmd_blob and _SHARED_TUNNEL_MUTATION_RE.search(cmd_blob):
                                return ToolResult(
                                    ok=False,
                                    summary=(
                                        "[BLOCKED: Campaign 并行分支禁止修改共享隧道/全局路由/代理配置，"
                                        "请仅执行局部只读探索并将凭据或跳板线索交回主循环统一调度]"
                                    ),
                                    error="campaign_shared_tunnel_mutation_blocked",
                                )
                        if deadline_mono is not None:
                            rem = max(0.5, deadline_mono - time.monotonic())
                            exec_kwargs.setdefault("timeout_sec", rem)
                        return await tool.safe_execute(
                            log_dir=log_dir or self.settings.logs_dir,
                            **exec_kwargs,
                        )

                    _iw_parallel = max(1, int(getattr(self.settings.budget, "tool_parallelism", 1) or 1))
                    iw_results, iw_wait_ms = await execute_tool_calls_two_phase(
                        resp.tool_calls,
                        _exec_one_iw,
                        max_parallel=_iw_parallel,
                    )
                    tool_calls_count += len(resp.tool_calls)
                    if hasattr(self.budget, "record_tool_telemetry"):
                        self.budget.record_tool_telemetry(
                            challenge.challenge_id, len(resp.tool_calls), iw_wait_ms
                        )

                    # Phase 2: strictly serial ordered post-processing
                    for idx, tc in enumerate(resp.tool_calls):
                        res = iw_results[idx]

                        _validation_errors = {
                            "invalid_url",
                            "empty_url",
                            "invalid_action",
                            "empty_payloads",
                            "tool_not_allowed",
                            "missing_path",
                        }
                        is_validation_err = (not res.ok) and (str(res.error or "") in _validation_errors)

                        if tc.name not in ("submit_observation", "query_ledger"):
                            if res.full_log_path and tc.name != "search_docs":
                                real_evidence_refs.append(f"log:{res.full_log_path}")
                            elif res.ok and tc.name != "search_docs":
                                real_evidence_refs.append(f"tool:{tc.name}:{ticket.intent_id}:s{step}")
                            if res.summary and not is_validation_err and tc.name not in _WORKER_SNIPPET_EXCLUDED_TOOLS:
                                tool_snippets.append(res.summary[:1500])
                            if not is_validation_err:
                                sig_raw = f"{tc.name}:{res.ok}:{res.error or ''}:{res.summary[:240]}"
                                step_resp_sigs.append(hashlib.sha256(sig_raw.encode("utf-8")).hexdigest()[:12])

                        if not res.ok and not is_validation_err:
                            step_had_err = True
                            step_err_sig = f"{tc.name}:{res.error or res.summary[:80]}"

                        safe_summary = res.summary
                        if self._broker is not None and hasattr(self._broker, "scrub_secrets") and safe_summary:
                            try:
                                safe_summary = str(
                                    self._broker.scrub_secrets(safe_summary, challenge_id=challenge.challenge_id)
                                )
                            except Exception:
                                pass
                        content = _wrap_untrusted_tool_output(
                            tc.name, safe_summary, nonce=self.prompt_fence_nonce
                        )
                        if is_validation_err:
                            content += "\n[参数校验提示：此错误为工具入参格式问题，请修正 URL/参数重试，不代表目标死路]"
                        if res.full_log_path and res.full_log_path not in res.summary:
                            content += f"\n[full_log_path={res.full_log_path}]"
                        if idx == len(resp.tool_calls) - 1:
                            rem_sec_w = (
                                int(max(0.0, deadline_mono - time.monotonic()))
                                if deadline_mono is not None
                                else -1
                            )
                            v_cnt_w = (
                                len(blackboard.verified_only())
                                if blackboard is not None and hasattr(blackboard, "verified_only")
                                else 0
                            )
                            content += (
                                f"\n[工单进度: 步 {step}/{max_steps_cap} | "
                                f"剩余时间: {rem_sec_w}s | 已验证Facts: {v_cnt_w} | 模式={execution_mode}]"
                            )
                            if (max_steps_cap - step) <= 2 and step < max_steps_cap and not obs_buf.submitted:
                                content += (
                                    "\n[收口提示: 剩余步数不足 2 步，请优先验证关键发现并准备 submit_observation]"
                                )
                            if step == max_steps_cap and not obs_buf.submitted:
                                content += "\n[步数将尽：下一步禁止再调探测工具，必须立即 submit_observation 汇总交差]"
                        messages.append({"role": "tool", "tool_call_id": tc.id, "content": content})

                    if obs_buf.should_stop_early:
                        break
                    if eff_tool_call_budget is not None and callable(state_growth_fn):
                        try:
                            if int(state_growth_fn() or 0) > 0:
                                eff_tool_call_budget = min(eff_tool_call_budget + 25, tool_calls_count + 40)
                        except Exception:
                            pass
                    if eff_tool_call_budget is not None and tool_calls_count >= eff_tool_call_budget:
                        break

                    # Identical-response anti-spin check: deep_single / >=8 steps tolerates diverse multi-step probing
                    if step_resp_sigs:
                        combined_sig = "|".join(step_resp_sigs)
                        if combined_sig == last_resp_sig:
                            identical_resp_streak += 1
                        else:
                            identical_resp_streak = 1
                            last_resp_sig = combined_sig
                    noop_limit = 4 if (execution_mode == "deep_single" or max_steps_cap >= 8) else 3
                    if identical_resp_streak >= noop_limit and not obs_buf.submitted:
                        obs_buf.ruled_out_paths.append(
                            {
                                "item": ticket.target_surface or ticket.goal[:80],
                                "reason": f"连续 {identical_resp_streak} 步工具返回完全相同结果，停止原地重复",
                            }
                        )
                        break

                    if step_had_err:
                        if step_err_sig == last_error_sig:
                            error_streak += 1
                        else:
                            error_streak = 1
                            last_error_sig = step_err_sig
                        if error_streak >= max(2, self.settings.budget.repeat_error_threshold):
                            pruned_for_error = True
                            obs_buf.ruled_out_paths.append(
                                {
                                    "item": ticket.target_surface or ticket.goal[:80],
                                    "reason": f"连续相同报错剪枝: {last_error_sig}",
                                }
                            )
                            final_status = "inconclusive"
                            final_ok = False
                            break
                    else:
                        error_streak = 0
                        last_error_sig = None

                # Forced Wrap-Up Turn when worker exhausted steps after calling tools without submitting observations
                if (
                    steps_used >= max_steps_cap
                    and tool_calls_count > 0
                    and not obs_buf.submitted
                    and not obs_buf.candidate_flags
                    and not obs_buf.discovered_facts
                    and final_status not in ("cancelled", "budget_exhausted")
                    and (deadline_mono is None or (deadline_mono - time.monotonic()) > 1.0)
                ):
                    wrap_schemas = [
                        s
                        for s in tool_schemas
                        if s.get("function", {}).get("name") == "submit_observation"
                    ]
                    wrap_messages = list(messages)
                    wrap_messages.append(
                        {
                            "role": "user",
                            "content": (
                                "[强制收官交差步] 主探测步数已用尽。本步仅允许调用 submit_observation，"
                                "禁止调用任何探测/执行工具。请立即整理并提交你已经验证出的事实、新增接口、"
                                "已排除死路、登录 session_name 与精炼结论！"
                            ),
                        }
                    )
                    try:
                        wrap_resp = await self.llm_router.chat(
                            tier="fast",
                            messages=wrap_messages,
                            tools=wrap_schemas or None,
                            record_payload=False,
                            scope_key=scope_key,
                            role="intent_worker",
                            challenge_id=challenge.challenge_id,
                        )
                        w_cost = 0.0
                        if wrap_resp.receipts:
                            for rec in wrap_resp.receipts:
                                acc, c_delta = self.budget.record_receipt(
                                    self.settings, rec, challenge_id=challenge.challenge_id, tier="fast"
                                )
                                if acc and c_delta is not None:
                                    w_cost = round(w_cost + c_delta, 8)
                                elif not acc and rec.cost_usd is not None:
                                    w_cost = round(w_cost + float(rec.cost_usd), 8)
                        else:
                            w_cost = self.budget.record_llm_usage(
                                self.settings,
                                challenge_id=challenge.challenge_id,
                                tier="fast",
                                prompt_tokens=wrap_resp.usage.prompt_tokens,
                                cached_tokens=wrap_resp.usage.cached_tokens,
                                completion_tokens=wrap_resp.usage.completion_tokens,
                                usage_known=wrap_resp.usage_known,
                                cache_known=wrap_resp.cache_known,
                                role="intent_worker",
                                model=wrap_resp.model,
                            )
                        total_cost = round(total_cost + w_cost, 8)
                        if self.logger is not None:
                            self.logger.log_event(
                                "intent_worker_wrapup_call",
                                challenge_id=challenge.challenge_id,
                                model=wrap_resp.model,
                                tier="fast",
                                usage=build_usage_log_payload(wrap_resp, w_cost),
                                data={
                                    "intent_id": ticket.intent_id,
                                    "round": cairn_round,
                                    "tools": [tc.name for tc in wrap_resp.tool_calls],
                                },
                            )
                        for tc in wrap_resp.tool_calls:
                            if tc.name == "submit_observation":
                                tool = self.registry.get("submit_observation")
                                if tool is not None:
                                    await tool.safe_execute(
                                        log_dir=log_dir or self.settings.logs_dir,
                                        **dict(tc.arguments),
                                    )
                                    tool_calls_count += 1
                        if not obs_buf.submitted and wrap_resp.content:
                            w_parsed = _extract_json_dict(wrap_resp.content)
                            if w_parsed is not None:
                                self._merge_obs_json(obs_buf, w_parsed)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass

                    # Final deterministic wrapup_fallback if wrap-up still produced zero structured findings
                    has_any_struct = (
                        obs_buf.submitted
                        or bool(obs_buf.discovered_facts)
                        or bool(obs_buf.candidate_flags)
                        or bool(obs_buf.new_surfaces)
                        or bool(obs_buf.ruled_out_paths)
                    )
                    if not has_any_struct and (tool_snippets or last_text or real_evidence_refs):
                        self._populate_wrapup_fallback(
                            obs_buf,
                            ticket=ticket,
                            tool_snippets=tool_snippets,
                            last_text=last_text,
                            real_evidence_refs=real_evidence_refs,
                        )

                has_effective_obs = (
                    obs_buf.submitted
                    or bool(obs_buf.discovered_facts)
                    or bool(obs_buf.candidate_flags)
                    or bool(obs_buf.new_surfaces)
                    or bool(obs_buf.ruled_out_paths)
                )
                if steps_used >= max_steps_cap and not has_effective_obs:
                    final_status = "inconclusive"
                    final_ok = bool(real_evidence_refs)
                elif has_effective_obs and final_status not in ("cancelled", "budget_exhausted", "timeout"):
                    final_status = "completed"
                    final_ok = True

                # Auto-harvest any new/updated non-empty cookie jars before leaving worker_scope
                merged_exports: dict[str, dict[str, str]] = {}
                for t_name in self.registry.list_names():
                    tobj = self.registry.get(t_name)
                    if hasattr(tobj, "export_scoped_sessions") and callable(getattr(tobj, "export_scoped_sessions")):
                        try:
                            exp = tobj.export_scoped_sessions(worker_scope)
                            for s_k, c_dict in exp.items():
                                if c_dict:
                                    merged_exports.setdefault(s_k, {}).update(c_dict)
                        except Exception:
                            pass
                seed_map = initial_sessions or {}
                for s_k, c_dict in merged_exports.items():
                    if not c_dict:
                        continue
                    if s_k in seed_map and seed_map[s_k] == c_dict and obs_buf.session_name != s_k:
                        continue
                    captured_sessions.append(
                        {
                            "session_name": s_k,
                            "role_hint": obs_buf.role_hint if (not obs_buf.session_name or obs_buf.session_name == s_k) else "",
                            "cookies": c_dict,
                            "origin_url": challenge.target_url or "",
                            "notes": f"worker:{ticket.intent_id}",
                        }
                    )

        except asyncio.CancelledError:
            final_status = "cancelled"
            final_ok = False
            raise
        finally:
            for t_name in self.registry.list_names():
                tobj = self.registry.get(t_name)
                if hasattr(tobj, "unpin_scope") and callable(getattr(tobj, "unpin_scope")):
                    try:
                        tobj.unpin_scope(worker_scope)
                    except Exception:
                        pass
            _ACTIVE_OBS_BUF.reset(token_buf)
            await terminate_scope_subprocesses(worker_scope)

        conclusion_raw = obs_buf.summary or last_text or "(no textual conclusion)"
        conc_summary, _, full_log = truncate_output(
            conclusion_raw,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir or self.settings.logs_dir,
            tool_name=f"worker_{ticket.intent_id}",
        )
        dedup_refs = list(dict.fromkeys(real_evidence_refs))
        short_primary_ref = shorten_evidence_ref(dedup_refs[-1]) if dedup_refs else ""
        # Gate: Preserve FULL refs for EvidenceStore auditability, while Blackboard gets 1 compact ref tag!
        gated_facts: list[dict[str, Any]] = []
        for f_item in obs_buf.discovered_facts:
            stmt = str(f_item.get("statement", "")).strip()
            if not stmt:
                continue
            ev_txt = str(f_item.get("evidence", "")).strip()
            has_proof = bool(dedup_refs and ev_txt)
            gated_facts.append(
                {
                    "statement": stmt,
                    "evidence": ev_txt,
                    "evidence_refs": [short_primary_ref] if (has_proof and short_primary_ref) else [],
                    "full_evidence_refs": list(dedup_refs[:5]) if has_proof else [],
                }
            )

        return IntentObservation(
            intent_id=ticket.intent_id,
            ok=final_ok,
            status=final_status,
            conclusion=conc_summary,
            discovered_facts=gated_facts,
            discovered_credentials=obs_buf.discovered_credentials,
            new_surfaces=obs_buf.new_surfaces,
            ruled_out_paths=obs_buf.ruled_out_paths,
            candidate_flags=obs_buf.candidate_flags,
            captured_sessions=captured_sessions,
            evidence_refs=dedup_refs,
            observed_tool_snippets=tool_snippets[-10:],
            steps_used=steps_used,
            tool_calls_count=tool_calls_count,
            cost_usd=total_cost,
            repeated_error_pruned=pruned_for_error,
            full_log_path=full_log,
        )
