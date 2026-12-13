"""Lightweight context-isolated Subagent worker (CyberStrike / Shannon inspired)."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from config.settings import Settings
from tihu_agent.core.budget import BudgetTracker
from tihu_agent.core.llm_router import LLMRouter, ModelTier
from tihu_agent.tools.base import (
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolRegistry,
    ToolResult,
    truncate_output,
)
from tihu_agent.utils.logger import TraceLogger

SUBAGENT_SYSTEM_PROMPT = (
    "You are a focused read-only verification and audit subagent of Tihu-Agent. "
    "Use only the provided tools to investigate the narrow task given by the parent solver. "
    "Do not speculate; return a concise, evidence-backed summary as soon as the task is answered."
)


SubagentStatus = Literal["completed", "inconclusive", "timeout", "cancelled", "budget_exhausted"]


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
    ) -> None:
        self.settings = settings
        self.llm_router = llm_router
        self.registry = ToolRegistry(tools)
        self.registry.freeze_schemas()
        self.budget = budget or BudgetTracker()
        self.logger = logger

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
    ) -> SubagentResult:
        """Execute an isolated sub-task with parent budget, deadline, and strict result status."""
        capped_steps = max(1, min(int(max_steps), 12))
        deadline = (time.monotonic() + float(timeout_sec)) if timeout_sec is not None else None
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

                can_go, budget_reason = self.budget.can_continue_challenge(
                    challenge_id, self.settings.budget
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
                resp = await self.llm_router.chat(
                    tier=tier,
                    messages=messages,
                    tools=tool_schemas or None,
                    record_payload=False,
                    scope_key=f"{self.budget.run_clock.run_id}:{challenge_id}:subagent",
                    role="subagent",
                )
                call_cost = 0.0
                if resp.receipts:
                    for rec in resp.receipts:
                        _, c_delta = self.budget.record_receipt(
                            self.settings, rec, challenge_id=challenge_id, tier=tier
                        )
                        if c_delta is not None:
                            call_cost = round(call_cost + c_delta, 8)
                else:
                    call_cost = self.budget.record_llm_usage(
                        self.settings,
                        challenge_id=challenge_id,
                        tier=tier,
                        prompt_tokens=resp.usage.prompt_tokens,
                        cached_tokens=resp.usage.cached_tokens,
                        completion_tokens=resp.usage.completion_tokens,
                        usage_known=resp.usage_known,
                        cache_known=resp.cache_known,
                        role="subagent",
                        model=resp.model,
                    )
                total_cost = round(total_cost + call_cost, 8)
                if self.logger is not None:
                    self.logger.log_event(
                        "subagent_llm_call",
                        challenge_id=challenge_id,
                        model=resp.model,
                        tier=tier,
                        usage={
                            "prompt_tokens": resp.usage.prompt_tokens if resp.usage_known else None,
                            "cached_tokens": resp.usage.cached_tokens if resp.cache_known else None,
                            "completion_tokens": resp.usage.completion_tokens if resp.usage_known else None,
                            "usage_known": resp.usage_known,
                            "cost_usd": call_cost if resp.usage_known else None,
                        },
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

                for idx, tc in enumerate(resp.tool_calls):
                    tool_calls_count += 1
                    tool = self.registry.get(tc.name)
                    if tool is None:
                        res = ToolResult(
                            ok=False,
                            summary=f"Tool '{tc.name}' is not enabled in this subagent.",
                            error="tool_not_allowed",
                        )
                    else:
                        exec_kwargs = dict(tc.arguments)
                        if deadline is not None:
                            rem = max(0.5, deadline - time.monotonic())
                            exec_kwargs.setdefault("timeout_sec", rem)
                        res = await tool.safe_execute(
                            log_dir=log_dir or self.settings.logs_dir,
                            **exec_kwargs,
                        )
                    content = res.summary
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
    description = (
        "Delegate a focused, context-isolated audit or single-target verification sub-task "
        "to a lightweight worker and receive only its concise conclusion."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "task": {"type": "string", "description": "Specific investigation task."},
            "context": {"type": "string", "description": "Relevant file paths, URLs, or facts."},
            "tier": {
                "type": "string",
                "enum": ["fast", "pro"],
                "description": "Model tier for the subagent (default fast).",
            },
            "max_steps": {
                "type": "integer",
                "description": "Max steps for the subagent (1 to 12, default 6).",
            },
        },
        "required": ["task"],
        "additionalProperties": False,
    }

    def __init__(self, worker: SubagentWorker, challenge_id_getter: Any = None) -> None:
        self.worker = worker
        self._challenge_id_getter = challenge_id_getter

    def bind_challenge_getter(self, getter: Any) -> None:
        self._challenge_id_getter = getter

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        self.worker.bind_challenge_scope(challenge_id, generation)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        self.worker.clear_scope(challenge_id)

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        task = str(kwargs.get("task", "")).strip()
        if not task:
            return ToolResult(ok=False, summary="Empty subagent task.", error="empty_task")
        context = str(kwargs.get("context", ""))
        tier: ModelTier = "pro" if kwargs.get("tier") == "pro" else "fast"
        max_steps = int(kwargs.get("max_steps", 6))
        timeout_sec = kwargs.get("timeout_sec")
        inner_timeout = max(5.0, float(timeout_sec) - 2.0) if timeout_sec is not None else self.default_timeout_sec - 2.0
        chal_id = (
            (self._challenge_id_getter() if callable(self._challenge_id_getter) else "") or "subagent"
        )

        res = await self.worker.run_task(
            task=task,
            challenge_id=chal_id,
            context=context,
            tier=tier,
            max_steps=max_steps,
            timeout_sec=inner_timeout,
            log_dir=log_dir,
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
