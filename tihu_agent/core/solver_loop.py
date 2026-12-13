"""Single-challenge ReAct + CHAP handoff + circuit breaker + Fast/Pro escalation loop."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.budget import BudgetTracker, HintChestPolicy, SchedulePhase
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.handoff import ChapHandoffManager
from tihu_agent.core.llm_router import LLMRouter, ModelTier, build_epoch_initial_messages
from tihu_agent.tools.base import BaseTool, ToolRegistry, ToolResult, scoped_tool_context
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


class ChallengeCheckpoint(BaseModel):
    """Serializable checkpoint for resuming a challenge mid-flight across shutdowns."""

    challenge_id: str
    solved: bool = False
    instance_started: bool = False
    instance_generation: int = 0
    instance_close_unknown: bool = False
    instance_target_url: str | None = None
    instance_connection_info: dict[str, Any] = Field(default_factory=dict)
    blackboard: Blackboard
    chap_epoch: int = 1
    steps_in_epoch: int = 0
    handoff_covered_step: int = 0
    global_step: int = 0
    active_tier: ModelTier = "pro"
    error_streak: int = 0
    pro_error_streak: int = 0
    pro_turns_in_streak: int = 0
    last_pro_handoff_step: int = -999
    last_error_signature: str | None = None
    last_prompt_tokens: int = 0
    current_handoff_summary: str | None = None
    messages: list[dict[str, Any]] = Field(default_factory=list)


class SolveOutcome(BaseModel):
    """Result returned by SolverLoop.solve_challenge()."""

    challenge_id: str
    solved: bool
    status: Literal["solved", "budget_paused", "circuit_broken", "step_slice_done", "no_action"]
    steps_executed: int
    chap_epochs: int
    reason: str
    blackboard: Blackboard


class _SolverRuntimeContext:
    """Mutable binding for static platform/blackboard tools so schemas never change."""

    def __init__(self, adapter: PlatformAdapter, logger: TraceLogger | None = None) -> None:
        self.adapter = adapter
        self.logger = logger
        self.challenge_id: str = ""
        self.blackboard: Blackboard | None = None
        self.current_step: int = 0
        self.solved_result: SubmitResult | None = None
        self.blackboard_progressed: bool = False


class SubmitFlagTool(BaseTool):
    """Static tool allowing the agent to submit a verified flag to PlatformAdapter."""

    name = "submit_flag"
    description = "Submit a verified flag/answer to the competition platform."
    parameters_schema = {
        "type": "object",
        "properties": {
            "answer": {"type": "string", "description": "Verified flag or answer string."}
        },
        "required": ["answer"],
        "additionalProperties": False,
    }

    def __init__(self, ctx: _SolverRuntimeContext) -> None:
        self._ctx = ctx

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        answer = str(kwargs.get("answer", "")).strip()
        if not answer:
            return ToolResult(ok=False, summary="Empty answer cannot be submitted.", error="empty_answer")
        res = await self._ctx.adapter.submit_answer(self._ctx.challenge_id, answer)
        if self._ctx.logger is not None:
            self._ctx.logger.log_event(
                "flag_submit",
                challenge_id=self._ctx.challenge_id,
                data={
                    "accepted": res.accepted,
                    "completed": res.challenge_completed,
                    "score_delta": res.score_delta,
                    "msg": res.message[:120],
                },
            )
        if res.accepted:
            added = False
            if self._ctx.blackboard is not None:
                added = self._ctx.blackboard.add_flag(answer, step=self._ctx.current_step)
                self._ctx.blackboard.add_fact(
                    f"Accepted flag: {answer}",
                    evidence=res.message,
                    step=self._ctx.current_step,
                )
                if added:
                    self._ctx.blackboard_progressed = True
            self._ctx.solved_result = res
            if res.challenge_completed:
                return ToolResult(
                    ok=True,
                    summary=f"CHALLENGE COMPLETED! {res.message} (score_delta={res.score_delta})",
                )
            if not added and "Duplicate" in res.message:
                return ToolResult(
                    ok=True,
                    summary=f"Flag already recorded earlier ({res.message}). Continue hunting remaining flags.",
                )
            return ToolResult(
                ok=True,
                summary=f"PARTIAL FLAG ACCEPTED! {res.message} (score_delta={res.score_delta}) — continue for remaining flags.",
            )
        return ToolResult(
            ok=False,
            summary=f"Incorrect submission: {res.message}",
            error="incorrect_flag",
        )


class UpdateBlackboardTool(BaseTool):
    """Static tool for recording verified facts, attack surface nodes, and ruled-out paths."""

    name = "update_blackboard"
    description = (
        "Record a verified fact, attack surface node status, hypothesis, or ruled-out dead end "
        "into the persistent challenge Blackboard."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "entry_type": {
                "type": "string",
                "enum": ["fact", "target", "hypothesis", "rule_out"],
                "description": "Type of blackboard entry to record.",
            },
            "content": {"type": "string", "description": "Fact statement, target path, or dead end."},
            "detail": {"type": "string", "description": "Evidence, notes, or reason."},
            "target_status": {
                "type": "string",
                "enum": ["untested", "probing", "exploited", "dead"],
                "description": "Status when entry_type='target'.",
            },
            "surface_type": {
                "type": "string",
                "description": "Surface type when entry_type='target' (e.g. http_route, agent_tool).",
            },
        },
        "required": ["entry_type", "content"],
        "additionalProperties": False,
    }

    def __init__(self, ctx: _SolverRuntimeContext) -> None:
        self._ctx = ctx

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        bb = self._ctx.blackboard
        if bb is None:
            return ToolResult(ok=False, summary="No active blackboard bound.", error="no_blackboard")
        entry_type = str(kwargs.get("entry_type", "fact"))
        content = str(kwargs.get("content", "")).strip()
        detail = str(kwargs.get("detail", "")).strip()
        step = self._ctx.current_step

        changed = False
        progressed = False
        if entry_type == "fact":
            refs = [f"step:{step}:tool_observed"] if detail else []
            changed = bb.add_fact(
                content,
                evidence=detail,
                evidence_refs=refs,
                step=step,
                state="verified" if detail else "candidate",
            )
            progressed = bool(changed and detail)
        elif entry_type == "target":
            status = kwargs.get("target_status", "probing")
            surface_type = str(kwargs.get("surface_type", "endpoint"))
            is_new_target = content not in bb.attack_surface
            changed = bb.upsert_target(
                content,
                surface_type=surface_type,
                target=content,
                status=status,
                notes=detail,
                step=step,
            )
            progressed = bool(changed and (is_new_target or status == "exploited"))
        elif entry_type == "hypothesis":
            changed = bb.add_hypothesis(content)
        elif entry_type == "rule_out":
            changed = bb.rule_out(content, reason=detail or "confirmed dead end", step=step)

        if progressed:
            self._ctx.blackboard_progressed = True
        return ToolResult(
            ok=True,
            summary=f"Blackboard updated ({entry_type}, changed={changed}).",
        )


def load_static_system_prompt(prompts_dir: Path) -> str:
    """Load system_core.md deterministically so messages[0] never changes across turns."""
    path = Path(prompts_dir) / "system_core.md"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    return (
        "You are Tihu-Agent, an autonomous security research and CTF problem solver. "
        "Verify every finding empirically via tools, record facts on the Blackboard, "
        "avoid repeating ruled-out paths, and only submit flags backed by tool evidence."
    )


SKILL_FILE_MAPPING = {
    "web": "web_security.md",
    "source_audit": "source_audit.md",
    "binary_reverse": "binary_reverse.md",
    "pentest_lateral_cloud": "pentest_lateral_cloud.md",
    "simulated_social": "simulated_social.md",
    "agent_vs_agent": "agent_vs_agent.md",
}


def load_skill_prompts(prompts_dir: Path, challenge: ChallengeSpec) -> str:
    """Load multi-tag domain skill markdown files for messages[1] without polluting messages[0]."""
    labels: list[str] = []
    for raw_label in [challenge.category, *challenge.tags]:
        norm = str(raw_label).strip().lower()
        if norm and norm != "unknown" and norm not in labels:
            labels.append(norm)

    if not labels and challenge.target_url and challenge.target_url.startswith(("http://", "https://")):
        labels.append("web")

    sections: list[str] = []
    seen_files: set[str] = set()
    for label in labels:
        filename = SKILL_FILE_MAPPING.get(label)
        if not filename or filename in seen_files:
            continue
        seen_files.add(filename)
        path = Path(prompts_dir) / "skills" / filename
        if path.exists():
            content = path.read_text(encoding="utf-8").strip()
            if content:
                sections.append(content)
    return "\n\n".join(sections)


class SolverLoop:
    """Executes single-challenge ReAct loop with CHAP handoffs, escalation, and checkpointing."""

    def __init__(
        self,
        *,
        settings: Settings,
        adapter: PlatformAdapter,
        llm_router: LLMRouter,
        tools: list[BaseTool],
        budget: BudgetTracker,
        evolution: EvolutionMemory,
        checkpoints: CheckpointManager,
        logger: TraceLogger,
        evidence_store: EvidenceStore | None = None,
    ) -> None:
        self.settings = settings
        self.adapter = adapter
        self.llm_router = llm_router
        self.budget = budget
        self.evolution = evolution
        self.checkpoints = checkpoints
        self.logger = logger
        self.evidence_store = evidence_store

        self._ctx = _SolverRuntimeContext(adapter, logger=logger)
        self.registry = ToolRegistry()
        for tool in tools:
            if hasattr(tool, "bind_challenge_getter") and callable(getattr(tool, "bind_challenge_getter")):
                tool.bind_challenge_getter(lambda: self._ctx.challenge_id)
            self.registry.register(tool)
        if self.registry.get("update_blackboard") is None:
            self.registry.register(UpdateBlackboardTool(self._ctx))
        if self.registry.get("submit_flag") is None:
            self.registry.register(SubmitFlagTool(self._ctx))
        # Freeze tool schemas immediately for strict Prefix Caching stability
        self.registry.freeze_schemas()

        self.system_prompt = load_static_system_prompt(settings.prompts_dir)
        self.handoff_mgr = ChapHandoffManager(
            step_threshold=settings.budget.chap_step_threshold,
            token_threshold=settings.budget.chap_token_threshold,
            handoff_prompt_path=settings.prompts_dir / "planner_handoff.md",
        )
        self.hint_policy = HintChestPolicy(settings.budget, hint_mode=settings.hint_mode)

    def _build_fresh_epoch_messages(
        self,
        challenge: ChallengeSpec,
        blackboard: Blackboard,
        handoff_summary: str | None,
    ) -> list[dict[str, Any]]:
        skill_content = load_skill_prompts(self.settings.prompts_dir, challenge)
        experiences = self.evolution.retrieve_top_k(challenge, k=3)
        experiences_md = self.evolution.format_experiences_markdown(experiences)
        return build_epoch_initial_messages(
            system_prompt=self.system_prompt,
            challenge=challenge,
            skill_content=skill_content,
            blackboard_snapshot=blackboard.to_snapshot_markdown(),
            experiences_md=experiences_md,
            handoff_summary=handoff_summary,
        )

    def _save_checkpoint(self, state: ChallengeCheckpoint) -> None:
        self.checkpoints.save_challenge_state(state.challenge_id, state)
        self.logger.log_event(
            "checkpoint_save",
            challenge_id=state.challenge_id,
            tier=state.active_tier,
            data={"global_step": state.global_step, "chap_epoch": state.chap_epoch, "solved": state.solved},
        )

    async def _release_instance(self, state: ChallengeCheckpoint, *, reset_messages: bool) -> None:
        """Close active challenge container so active slots (<=3) are freed cleanly."""
        if state.instance_started:
            close_ok = True
            try:
                await self.adapter.close_challenge(state.challenge_id)
            except Exception as exc:
                close_ok = False
                self.logger.log_event(
                    "close_challenge_warn",
                    challenge_id=state.challenge_id,
                    data={"error": f"{type(exc).__name__}: {str(exc)[:200]}", "close_ok": False},
                )
            state.instance_started = False
            state.instance_close_unknown = not close_ok
            state.instance_target_url = None
            state.instance_connection_info = {}
            for tool_name in self.registry.list_names():
                t_obj = self.registry.get(tool_name)
                if hasattr(t_obj, "clear_scope") and callable(getattr(t_obj, "clear_scope")):
                    t_obj.clear_scope(state.challenge_id)
            if reset_messages:
                # Force fresh Challenge Brief with new container_addr upon next start_challenge()
                state.messages = []

    async def solve_challenge(
        self,
        challenge: ChallengeSpec,
        *,
        phase: SchedulePhase = "attack",
        max_steps_this_slice: int | None = None,
        global_step_limit: int | None = None,
    ) -> SolveOutcome:
        """Run or resume solving a single challenge until solved, paused, or circuit-broken."""
        loaded: ChallengeCheckpoint | None = self.checkpoints.load_challenge_state(
            challenge.challenge_id, ChallengeCheckpoint
        )
        if loaded is not None and loaded.challenge_id == challenge.challenge_id:
            state = loaded
            cstats_restore = self.budget.get_challenge_stats(challenge.challenge_id)
            if state.global_step > cstats_restore.steps_used:
                cstats_restore.steps_used = state.global_step
            self.logger.log_event(
                "checkpoint_restore",
                challenge_id=challenge.challenge_id,
                tier=state.active_tier,
                data={"global_step": state.global_step, "chap_epoch": state.chap_epoch},
            )
            if state.solved:
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=True,
                    status="solved",
                    steps_executed=0,
                    chap_epochs=state.chap_epoch,
                    reason="already_solved_in_checkpoint",
                    blackboard=state.blackboard,
                )
        else:
            initial_tier: ModelTier = "fast" if self.settings.budget.start_with_fast else "pro"
            state = ChallengeCheckpoint(
                challenge_id=challenge.challenge_id,
                blackboard=Blackboard(
                    challenge_id=challenge.challenge_id,
                    category=challenge.category,
                ),
                active_tier=initial_tier,
            )

        # Check budget BEFORE starting container so exhausted challenges never spin up for 3-5s
        can_go_initial, budget_reason_initial = self.budget.can_continue_challenge(
            challenge.challenge_id,
            self.settings.budget,
            step_limit_override=global_step_limit,
        )
        if not can_go_initial:
            return SolveOutcome(
                challenge_id=challenge.challenge_id,
                solved=False,
                status="budget_paused",
                steps_executed=0,
                chap_epochs=state.chap_epoch,
                reason=budget_reason_initial,
                blackboard=state.blackboard,
            )

        if not state.instance_started:
            instance: ChallengeInstance = await self.adapter.start_challenge(challenge.challenge_id)
            state.instance_started = True
            state.instance_generation += 1
            state.instance_close_unknown = False
            state.instance_target_url = instance.target_url or challenge.target_url
            state.instance_connection_info = dict(instance.connection_info or {})

        scope_str = f"{challenge.challenge_id}::gen={state.instance_generation}"
        scope_key = f"{self.budget.run_clock.run_id}:{challenge.challenge_id}:g{state.instance_generation}"

        with scoped_tool_context(scope_str):
            return await self._solve_in_scope(
                challenge=challenge,
                state=state,
                phase=phase,
                max_steps_this_slice=max_steps_this_slice,
                global_step_limit=global_step_limit,
                scope_key=scope_key,
            )

    async def _solve_in_scope(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        phase: SchedulePhase,
        max_steps_this_slice: int | None,
        global_step_limit: int | None,
        scope_key: str,
    ) -> SolveOutcome:
        # Isolate stateful tools (HttpTool CookieJars, AgentVsAgentProber, CallbackListener, BrowserTool, SubagentTool)
        for tool_name in self.registry.list_names():
            t_obj = self.registry.get(tool_name)
            if hasattr(t_obj, "bind_challenge_scope") and callable(getattr(t_obj, "bind_challenge_scope")):
                t_obj.bind_challenge_scope(challenge.challenge_id, state.instance_generation)
            if hasattr(t_obj, "bind_blackboard") and callable(getattr(t_obj, "bind_blackboard")):
                t_obj.bind_blackboard(state.blackboard)

        updates: dict[str, Any] = {}
        if state.instance_target_url and state.instance_target_url != challenge.target_url:
            updates["target_url"] = state.instance_target_url
        if state.instance_connection_info:
            updates["metadata"] = {
                **challenge.metadata,
                "connection_info": state.instance_connection_info,
            }
        if updates:
            challenge = challenge.model_copy(update=updates)

        if len(state.messages) < 2 or state.messages[0].get("content") != self.system_prompt:
            state.messages = self._build_fresh_epoch_messages(
                challenge, state.blackboard, state.current_handoff_summary
            )

        self._ctx.challenge_id = challenge.challenge_id
        self._ctx.blackboard = state.blackboard
        self._ctx.solved_result = None

        steps_this_slice = 0
        tool_schemas = self.registry.openai_schemas()

        while True:
            cstats = self.budget.get_challenge_stats(challenge.challenge_id)

            if max_steps_this_slice is not None and steps_this_slice >= max_steps_this_slice:
                state.error_streak = 0
                state.pro_error_streak = 0
                if len(state.messages) > 2:
                    slice_report = await self.handoff_mgr.create_handoff(
                        epoch=state.chap_epoch,
                        reason="slice_pause_compaction",
                        blackboard=state.blackboard,
                        recent_messages=state.messages,
                        current_step=state.global_step,
                        llm_router=None,
                        from_seq=state.handoff_covered_step,
                        through_seq=state.global_step,
                        scope_key=scope_key,
                        evidence_store=self.evidence_store,
                    )
                    state.current_handoff_summary = slice_report.summary_text
                    state.handoff_covered_step = state.global_step
                await self._release_instance(state, reset_messages=True)
                self._save_checkpoint(state)
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=False,
                    status="step_slice_done",
                    steps_executed=steps_this_slice,
                    chap_epochs=state.chap_epoch,
                    reason=f"slice_limit_reached ({steps_this_slice})",
                    blackboard=state.blackboard,
                )

            can_go, budget_reason = self.budget.can_continue_challenge(
                challenge.challenge_id,
                self.settings.budget,
                step_limit_override=global_step_limit,
            )
            if not can_go:
                await self._release_instance(state, reset_messages=True)
                self._save_checkpoint(state)
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=False,
                    status="budget_paused",
                    steps_executed=steps_this_slice,
                    chap_epochs=state.chap_epoch,
                    reason=budget_reason,
                    blackboard=state.blackboard,
                )

            # Check CHAP handoff BEFORE calling LLM if current epoch reached threshold
            should_chap, chap_reason = self.handoff_mgr.should_handoff(
                steps_in_epoch=state.steps_in_epoch,
                last_prompt_tokens=state.last_prompt_tokens,
            )
            if should_chap:
                if len(state.messages) <= 2 and state.current_handoff_summary:
                    state.chap_epoch += 1
                    state.steps_in_epoch = 0
                    state.last_prompt_tokens = 0
                    self.logger.log_event(
                        "chap_empty_skipped",
                        challenge_id=challenge.challenge_id,
                        data={"epoch": state.chap_epoch, "reason": chap_reason},
                    )
                else:
                    report = await self.handoff_mgr.create_handoff(
                        epoch=state.chap_epoch,
                        reason=chap_reason,
                        blackboard=state.blackboard,
                        recent_messages=state.messages,
                        current_step=state.global_step,
                        llm_router=self.llm_router,
                        budget=self.budget,
                        logger=self.logger,
                        from_seq=state.handoff_covered_step,
                        through_seq=state.global_step,
                        scope_key=scope_key,
                        evidence_store=self.evidence_store,
                    )
                    self.logger.log_event(
                        "chap_handoff",
                        challenge_id=challenge.challenge_id,
                        data={
                            "closed_epoch": state.chap_epoch,
                            "reason": chap_reason,
                            "from_seq": report.from_seq,
                            "through_seq": report.through_seq,
                            "committed": report.committed_to_store,
                            "summary": report.summary_text[:300],
                        },
                    )
                    state.chap_epoch += 1
                    state.steps_in_epoch = 0
                    state.last_prompt_tokens = 0
                    state.handoff_covered_step = state.global_step
                    state.current_handoff_summary = report.summary_text
                    cooldown_elapsed = (
                        (state.global_step - state.last_pro_handoff_step)
                        >= self.settings.budget.pro_escalate_cooldown_steps
                    )
                    if cstats.stagnant_steps < self.settings.budget.stagnant_escalate_threshold or not cooldown_elapsed:
                        state.active_tier = "fast"
                        state.pro_turns_in_streak = 0
                    state.messages = self._build_fresh_epoch_messages(
                        challenge, state.blackboard, state.current_handoff_summary
                    )
                    self._save_checkpoint(state)

            # Evaluate HintChestPolicy gates BEFORE querying get_hint_info() so disabled/ineligible
            # paths make zero side-effectful HTTP requests to /hint.
            if (
                self.settings.hint_mode != "disabled"
                and phase in ("attack", "endgame")
                and cstats.stagnant_steps >= self.settings.budget.hint_stagnant_steps
            ):
                min_steps_gate = (
                    self.settings.budget.hint_min_steps_before_unlock * 2
                    if self.settings.hint_mode == "extreme_fallback"
                    else self.settings.budget.hint_min_steps_before_unlock
                )
                balance = await self.adapter.get_balance_points()
                if (
                    cstats.steps_used >= min_steps_gate
                    and balance is not None
                    and challenge.category in self.settings.budget.hint_high_stall_categories
                    and not (self.settings.hint_mode == "extreme_fallback" and phase != "endgame")
                ):
                    hint_info = await self.adapter.get_hint_info(challenge.challenge_id)
                    decision = await self.hint_policy.evaluate(
                        challenge=challenge,
                        stats=cstats,
                        hint_info=hint_info,
                        available_points=balance,
                        phase=phase,
                    )
                    self.logger.log_event(
                        "hint_decision",
                        challenge_id=challenge.challenge_id,
                        data={"should_unlock": decision.should_unlock, "reason": decision.reason},
                    )
                    if decision.should_unlock:
                        hint_text = await self.adapter.unlock_hint(challenge.challenge_id)
                        if hint_text not in state.blackboard.unlocked_hints:
                            state.blackboard.unlocked_hints.append(hint_text)
                        state.messages.append(
                            {"role": "user", "content": f"[Unlocked Platform Hint]: {hint_text}"}
                        )

            t0 = time.monotonic()
            state.global_step += 1
            state.steps_in_epoch += 1
            steps_this_slice += 1
            self._ctx.current_step = state.global_step
            self._ctx.blackboard_progressed = False

            # Route first turn of a brand new challenge on Pro, then hand off routine turns to Fast
            tier_to_use: Literal["fast", "pro"] = state.active_tier
            try:
                resp = await self.llm_router.chat(
                    tier=tier_to_use,
                    messages=state.messages,
                    tools=tool_schemas,
                    scope_key=scope_key,
                    role="solver",
                )
            except Exception as llm_exc:
                for failed_rec in getattr(llm_exc, "receipts", []):
                    self.budget.record_receipt(
                        self.settings, failed_rec, challenge_id=challenge.challenge_id, tier=tier_to_use
                    )
                if tier_to_use == "pro":
                    self.logger.log_event(
                        "pro_fallback_to_fast",
                        challenge_id=challenge.challenge_id,
                        tier="fast",
                        data={
                            "error_category": getattr(llm_exc, "error_category", type(llm_exc).__name__),
                            "attempts": getattr(llm_exc, "attempts", 1),
                            "latency_ms": getattr(llm_exc, "latency_ms", None),
                            "error": f"{type(llm_exc).__name__}: {str(llm_exc)[:200]}",
                        },
                    )
                    tier_to_use = "fast"
                    state.active_tier = "fast"
                    state.pro_turns_in_streak = 0
                    state.last_pro_handoff_step = state.global_step
                    try:
                        resp = await self.llm_router.chat(
                            tier="fast",
                            messages=state.messages,
                            tools=tool_schemas,
                            scope_key=scope_key,
                            role="solver",
                        )
                    except Exception as fast_exc:
                        for failed_rec in getattr(fast_exc, "receipts", []):
                            self.budget.record_receipt(
                                self.settings, failed_rec, challenge_id=challenge.challenge_id, tier="fast"
                            )
                        raise
                else:
                    raise
            state.last_prompt_tokens = resp.usage.prompt_tokens
            call_cost = 0.0
            if resp.receipts:
                for rec in resp.receipts:
                    _, c_delta = self.budget.record_receipt(
                        self.settings, rec, challenge_id=challenge.challenge_id, tier=tier_to_use
                    )
                    if c_delta is not None:
                        call_cost = round(call_cost + c_delta, 8)
            else:
                call_cost = self.budget.record_llm_usage(
                    self.settings,
                    challenge_id=challenge.challenge_id,
                    tier=tier_to_use,
                    prompt_tokens=resp.usage.prompt_tokens,
                    cached_tokens=resp.usage.cached_tokens,
                    completion_tokens=resp.usage.completion_tokens,
                    usage_known=resp.usage_known,
                    cache_known=resp.cache_known,
                    role="solver",
                    model=resp.model,
                )
            self.logger.log_event(
                "llm_call",
                challenge_id=challenge.challenge_id,
                model=resp.model,
                tier=tier_to_use,
                usage={
                    "prompt_tokens": resp.usage.prompt_tokens if resp.usage_known else None,
                    "cached_tokens": resp.usage.cached_tokens if resp.cache_known else None,
                    "completion_tokens": resp.usage.completion_tokens if resp.usage_known else None,
                    "usage_known": resp.usage_known,
                    "cache_known": resp.cache_known,
                    "cost_usd": call_cost if resp.usage_known else None,
                },
                data={
                    "global_step": state.global_step,
                    "chap_epoch": state.chap_epoch,
                    "attempts": resp.attempts,
                    "latency_ms": resp.latency_ms,
                    "reasoning_effort": resp.reasoning_effort_sent,
                    "tool_calls": [tc.name for tc in resp.tool_calls],
                },
            )

            # Append assistant message monotonically (never mutate earlier messages!)
            state.messages.append(resp.raw_assistant_message)

            # Poll optional finals injected human guidance
            injected_msg = await self.adapter.poll_injected_message()
            step_had_error = False
            step_error_sig: str | None = None
            made_progress = False

            if resp.tool_calls:
                for idx, tc in enumerate(resp.tool_calls):
                    tool = self.registry.get(tc.name)
                    if tool is None:
                        result = ToolResult(
                            ok=False,
                            summary=f"Unknown tool '{tc.name}'.",
                            error=f"unknown_tool:{tc.name}",
                        )
                    else:
                        result = await tool.safe_execute(
                            log_dir=self.settings.logs_dir,
                            **tc.arguments,
                        )

                    if result.full_log_path:
                        state.blackboard.add_artifact(result.full_log_path)

                    self.logger.log_event(
                        "tool_call",
                        challenge_id=challenge.challenge_id,
                        data={
                            "tool": tc.name,
                            "ok": result.ok,
                            "truncated": result.truncated,
                            "error": result.error,
                            "summary_len": len(result.summary),
                        },
                    )

                    if not result.ok:
                        step_had_error = True
                        step_error_sig = f"{tc.name}:{result.error or result.summary[:80]}"

                    tool_content = result.summary
                    if result.full_log_path and result.full_log_path not in tool_content:
                        tool_content += f"\n[full_log_path={result.full_log_path}]"

                    # Attach dynamic status footer ONLY to the last tool message of this turn
                    if idx == len(resp.tool_calls) - 1:
                        status_footer = (
                            f"\n[Runtime Status: step={state.global_step}, "
                            f"epoch={state.chap_epoch}, epoch_step={state.steps_in_epoch}, "
                            f"phase={phase}, tier={tier_to_use}, cost=${cstats.cost_usd:.4f}]"
                        )
                        if injected_msg:
                            status_footer += f"\n[Human Guidance]: {injected_msg}"
                        tool_content += status_footer

                    state.messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "content": tool_content,
                        }
                    )
            else:
                # Assistant emitted text with no tool call -> append a tail User prompt or finish check
                tail_text = (
                    f"[Runtime Status: step={state.global_step}, epoch={state.chap_epoch}, "
                    f"phase={phase}, tier={tier_to_use}] Continue using tools to verify findings or submit_flag."
                )
                if injected_msg:
                    tail_text += f"\n[Human Guidance]: {injected_msg}"
                state.messages.append({"role": "user", "content": tail_text})

            if self._ctx.blackboard_progressed or (
                self._ctx.solved_result is not None and self._ctx.solved_result.accepted
            ):
                made_progress = True

            elapsed_step = max(0.001, time.monotonic() - t0)
            self.budget.record_step(
                challenge.challenge_id,
                made_progress=made_progress,
                step_elapsed_sec=elapsed_step,
            )

            # Check if ALL flags for this challenge are completed
            if self._ctx.solved_result is not None and self._ctx.solved_result.challenge_completed:
                state.solved = True
                await self._release_instance(state, reset_messages=False)
                self._save_checkpoint(state)
                self.logger.log_event(
                    "challenge_solved",
                    challenge_id=challenge.challenge_id,
                    data={
                        "global_step": state.global_step,
                        "chap_epoch": state.chap_epoch,
                        "flags_collected": state.blackboard.discovered_flags,
                    },
                )
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=True,
                    status="solved",
                    steps_executed=steps_this_slice,
                    chap_epochs=state.chap_epoch,
                    reason=self._ctx.solved_result.message,
                    blackboard=state.blackboard,
                )
            self._ctx.solved_result = None

            # Escalation & repeated-error circuit breaker
            if step_had_error:
                if step_error_sig == state.last_error_signature:
                    state.error_streak += 1
                else:
                    state.error_streak = 1
                    state.last_error_signature = step_error_sig
                if tier_to_use == "pro":
                    state.pro_error_streak += 1
            else:
                state.error_streak = 0
                state.pro_error_streak = 0
                state.last_error_signature = None

            # Tier routing: Step 1 uses Pro for planning -> Fast for routine execution ->
            # Escalate to Pro when stagnant or error-streaked -> Return to Fast once Pro makes real progress.
            if tier_to_use == "pro":
                state.pro_turns_in_streak += 1
            else:
                state.pro_turns_in_streak = 0

            if state.global_step == 1 and not step_had_error and state.active_tier == "pro":
                state.active_tier = "fast"
                state.pro_turns_in_streak = 0
                cstats.stagnant_steps = 0
            elif state.active_tier == "fast":
                cooldown_ok = (
                    (state.global_step - state.last_pro_handoff_step)
                    >= self.settings.budget.pro_escalate_cooldown_steps
                )
                err_escalate = state.error_streak >= self.settings.budget.repeat_error_threshold
                stag_escalate = (
                    cstats.stagnant_steps >= self.settings.budget.stagnant_escalate_threshold
                    and cooldown_ok
                )
                if err_escalate or stag_escalate:
                    state.active_tier = "pro"
                    state.pro_turns_in_streak = 0
                    self.logger.log_event(
                        "tier_escalate",
                        challenge_id=challenge.challenge_id,
                        tier="pro",
                        data={
                            "error_streak": state.error_streak,
                            "stagnant_steps": cstats.stagnant_steps,
                        },
                    )
            elif state.active_tier == "pro" and (
                (made_progress and not step_had_error)
                or state.pro_turns_in_streak >= self.settings.budget.pro_max_consecutive_turns
            ):
                state.active_tier = "fast"
                state.pro_turns_in_streak = 0
                state.last_pro_handoff_step = state.global_step

            # Circuit break if Pro also hits repeat_error_threshold consecutive errors (min 3)
            cb_threshold = max(3, self.settings.budget.repeat_error_threshold)
            if state.pro_error_streak >= cb_threshold:
                state.blackboard.rule_out(
                    state.last_error_signature or "repeated_pro_failure",
                    reason="Circuit breaker triggered after repeated Pro-tier errors.",
                    step=state.global_step,
                )
                await self._release_instance(state, reset_messages=True)
                self._save_checkpoint(state)
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=False,
                    status="circuit_broken",
                    steps_executed=steps_this_slice,
                    chap_epochs=state.chap_epoch,
                    reason=f"circuit_breaker_triggered ({state.last_error_signature})",
                    blackboard=state.blackboard,
                )

            self._save_checkpoint(state)
