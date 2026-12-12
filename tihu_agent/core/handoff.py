"""CHAP (Context Handoff Protocol) manager (marvang/ctf-agent & NYU D-CIPHER inspired)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

from tihu_agent.core.blackboard import Blackboard

if TYPE_CHECKING:
    from tihu_agent.core.llm_router import LLMRouter


class HandoffReport(BaseModel):
    """Compact handoff state transferred into the next clean CHAP epoch."""

    epoch: int
    reason: str
    summary_text: str
    new_facts: list[str] = Field(default_factory=list)
    next_priorities: list[str] = Field(default_factory=list)
    dead_ends: list[str] = Field(default_factory=list)


class ChapHandoffManager:
    """Triggers context handoff and compacts epoch history into Blackboard + HandoffReport."""

    def __init__(
        self,
        *,
        step_threshold: int = 12,
        token_threshold: int = 48000,
        handoff_prompt_path: Path | None = None,
    ) -> None:
        self.step_threshold = step_threshold
        self.token_threshold = token_threshold
        self.handoff_prompt_path = handoff_prompt_path

    def should_handoff(
        self,
        *,
        steps_in_epoch: int,
        last_prompt_tokens: int,
    ) -> tuple[bool, str]:
        """Decide whether current CHAP epoch must close and reset conversation history."""
        if steps_in_epoch >= self.step_threshold:
            return True, f"step_threshold_reached ({steps_in_epoch} >= {self.step_threshold})"
        if last_prompt_tokens >= self.token_threshold:
            return True, f"token_threshold_reached ({last_prompt_tokens} >= {self.token_threshold})"
        return False, "ok"

    async def create_handoff(
        self,
        *,
        epoch: int,
        reason: str,
        blackboard: Blackboard,
        recent_messages: list[dict[str, Any]],
        current_step: int,
        llm_router: LLMRouter | None = None,
    ) -> HandoffReport:
        """Compact recent epoch messages into Blackboard updates and a clean HandoffReport."""
        new_facts: list[str] = []
        dead_ends: list[str] = []
        next_priorities: list[str] = []

        # Deterministic extraction from recent assistant/tool messages as baseline
        tool_snippets: list[str] = []
        for msg in recent_messages[2:]:
            role = msg.get("role")
            content = str(msg.get("content") or "").strip()
            if not content:
                continue
            if role == "tool":
                tool_snippets.append(content.splitlines()[0][:180])
            elif role == "assistant" and not msg.get("tool_calls"):
                next_priorities.append(content[:200])

        # Optional LLM compaction if router supports it
        summary_text = ""
        if llm_router is not None and llm_router.supports_distillation:
            try:
                compacted = await llm_router.summarize_chap_handoff(
                    blackboard_md=blackboard.to_snapshot_markdown(),
                    recent_messages=recent_messages[2:],
                    template_path=self.handoff_prompt_path,
                )
                if compacted:
                    summary_text = str(compacted.get("summary_text") or "").strip()
                    new_facts.extend(compacted.get("new_facts") or [])
                    dead_ends.extend(compacted.get("dead_ends") or [])
                    next_priorities = compacted.get("next_priorities") or next_priorities
            except Exception:
                summary_text = ""

        for fact in new_facts:
            blackboard.add_fact(fact, evidence=f"CHAP epoch {epoch}", step=current_step)
        for dead in dead_ends:
            blackboard.rule_out(dead, reason=f"Ruled out in CHAP epoch {epoch}", step=current_step)

        if not summary_text:
            active_hyps = [h.statement for h in blackboard.active_hypotheses if h.status == "active"][:3]
            if not next_priorities:
                next_priorities = active_hyps or ["Continue probing untested attack surface nodes."]
            recent_obs = "; ".join(tool_snippets[-4:]) or "No tool outputs recorded."
            summary_text = (
                f"CHAP Epoch {epoch} closed ({reason}) at global step {current_step}. "
                f"Verified facts: {len(blackboard.verified_facts)}, "
                f"Ruled out: {len(blackboard.ruled_out)}. "
                f"Recent observations: {recent_obs}"
            )

        return HandoffReport(
            epoch=epoch,
            reason=reason,
            summary_text=summary_text,
            new_facts=new_facts,
            next_priorities=next_priorities[:5],
            dead_ends=dead_ends,
        )
