"""Lightweight context-isolated Subagent worker (CyberStrike / Shannon inspired)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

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


class SubagentResult(BaseModel):
    """Compact conclusion returned to the main SolverLoop without polluting main history."""

    ok: bool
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

    async def run_task(
        self,
        *,
        task: str,
        challenge_id: str = "subagent",
        context: str = "",
        tier: ModelTier = "fast",
        max_steps: int = 6,
        log_dir: Path | None = None,
    ) -> SubagentResult:
        """Execute an isolated sub-task and return only a <=3000 char conclusion."""
        capped_steps = max(1, min(int(max_steps), 12))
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

        for step in range(1, capped_steps + 1):
            steps_used = step
            resp = await self.llm_router.chat(
                tier=tier,
                messages=messages,
                tools=tool_schemas or None,
                record_payload=False,
            )
            call_cost = self.budget.record_llm_usage(
                self.settings,
                challenge_id=challenge_id,
                tier=tier,
                prompt_tokens=resp.usage.prompt_tokens,
                cached_tokens=resp.usage.cached_tokens,
                completion_tokens=resp.usage.completion_tokens,
            )
            total_cost = round(total_cost + call_cost, 8)
            if self.logger is not None:
                self.logger.log_event(
                    "subagent_llm_call",
                    challenge_id=challenge_id,
                    model=resp.model,
                    tier=tier,
                    usage={
                        "prompt_tokens": resp.usage.prompt_tokens,
                        "cached_tokens": resp.usage.cached_tokens,
                        "completion_tokens": resp.usage.completion_tokens,
                        "cost_usd": call_cost,
                    },
                    data={"step": step, "tools": [tc.name for tc in resp.tool_calls]},
                )

            messages.append(resp.raw_assistant_message)
            if resp.content:
                last_text = resp.content.strip()

            if not resp.tool_calls:
                summary, _, full_log = truncate_output(
                    last_text or "(subagent completed with empty response)",
                    max_chars=MAX_TOOL_SUMMARY_CHARS,
                    log_dir=log_dir or self.settings.logs_dir,
                    tool_name="subagent",
                )
                return SubagentResult(
                    ok=True,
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
                    res = await tool.safe_execute(
                        log_dir=log_dir or self.settings.logs_dir,
                        **tc.arguments,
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

        fallback_summary = (
            f"Subagent reached max_steps={capped_steps}. Last observation: "
            + (last_text or "see tool outputs.")
        )
        summary, _, full_log = truncate_output(
            fallback_summary,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir or self.settings.logs_dir,
            tool_name="subagent",
        )
        return SubagentResult(
            ok=True,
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

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        task = str(kwargs.get("task", "")).strip()
        if not task:
            return ToolResult(ok=False, summary="Empty subagent task.", error="empty_task")
        context = str(kwargs.get("context", ""))
        tier: ModelTier = "pro" if kwargs.get("tier") == "pro" else "fast"
        max_steps = int(kwargs.get("max_steps", 6))
        chal_id = self._challenge_id_getter() if callable(self._challenge_id_getter) else "subagent"

        res = await self.worker.run_task(
            task=task,
            challenge_id=chal_id,
            context=context,
            tier=tier,
            max_steps=max_steps,
            log_dir=log_dir,
        )
        formatted = (
            f"[Subagent steps={res.steps_used}, tool_calls={res.tool_calls_count}, "
            f"cost=${res.cost_usd:.6f}]\n{res.conclusion}"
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
        )
