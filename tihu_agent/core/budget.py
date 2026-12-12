"""Budget accounting, 8-hour phase scheduling, and HintChestPolicy (Chapter 5.4)."""

from __future__ import annotations

from typing import Awaitable, Callable, Literal

from pydantic import BaseModel, Field

from config.settings import BudgetConfig, HintMode, Settings
from tihu_agent.adapters.base import ChallengeSpec, HintInfo

SchedulePhase = Literal["scouting", "attack", "endgame"]


class ChallengeBudgetStats(BaseModel):
    """Per-challenge resource usage counters."""

    challenge_id: str
    steps_used: int = 0
    stagnant_steps: int = 0
    prompt_tokens: int = 0
    cached_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    elapsed_sec: float = 0.0


class HintDecision(BaseModel):
    """Decision output of HintChestPolicy."""

    should_unlock: bool
    reason: str


class BudgetTracker(BaseModel):
    """Tracks global and per-challenge tokens, USD cost, time, and 3-phase competition pacing."""

    session_elapsed_sec: float = 0.0
    total_prompt_tokens: int = 0
    total_cached_tokens: int = 0
    total_completion_tokens: int = 0
    total_cost_usd: float = 0.0
    challenges: dict[str, ChallengeBudgetStats] = Field(default_factory=dict)

    def get_challenge_stats(self, challenge_id: str) -> ChallengeBudgetStats:
        if challenge_id not in self.challenges:
            self.challenges[challenge_id] = ChallengeBudgetStats(challenge_id=challenge_id)
        return self.challenges[challenge_id]

    def estimate_call_cost(
        self,
        settings: Settings,
        tier: Literal["fast", "pro"],
        prompt_tokens: int,
        cached_tokens: int,
        completion_tokens: int,
    ) -> float:
        """Compute USD cost applying 1/50 cache discount and optional off-peak discount."""
        pricing, offpeak_discount = settings.get_tier_pricing(tier)
        uncached_prompt = max(0, prompt_tokens - cached_tokens)
        cost = (
            (uncached_prompt / 1_000_000.0) * pricing.input
            + (cached_tokens / 1_000_000.0) * pricing.cached_input
            + (completion_tokens / 1_000_000.0) * pricing.output
        )
        if settings.offpeak_mode:
            cost *= offpeak_discount
        return round(cost, 8)

    def record_llm_usage(
        self,
        settings: Settings,
        *,
        challenge_id: str,
        tier: Literal["fast", "pro"],
        prompt_tokens: int,
        cached_tokens: int,
        completion_tokens: int,
    ) -> float:
        cost = self.estimate_call_cost(settings, tier, prompt_tokens, cached_tokens, completion_tokens)
        self.total_prompt_tokens += prompt_tokens
        self.total_cached_tokens += cached_tokens
        self.total_completion_tokens += completion_tokens
        self.total_cost_usd = round(self.total_cost_usd + cost, 8)

        cstats = self.get_challenge_stats(challenge_id)
        cstats.prompt_tokens += prompt_tokens
        cstats.cached_tokens += cached_tokens
        cstats.completion_tokens += completion_tokens
        cstats.cost_usd = round(cstats.cost_usd + cost, 8)
        return cost

    def record_step(self, challenge_id: str, *, made_progress: bool, step_elapsed_sec: float = 0.0) -> None:
        cstats = self.get_challenge_stats(challenge_id)
        cstats.steps_used += 1
        cstats.elapsed_sec += step_elapsed_sec
        self.session_elapsed_sec += step_elapsed_sec
        if made_progress:
            cstats.stagnant_steps = 0
        else:
            cstats.stagnant_steps += 1

    def current_phase(self, budget_cfg: BudgetConfig) -> SchedulePhase:
        """Determine active 8-hour phase: scouting (0-25%), attack (25-80%), endgame (80-100%)."""
        total_sec = max(1.0, budget_cfg.session_hours * 3600.0)
        ratio = self.session_elapsed_sec / total_sec
        if ratio < budget_cfg.scouting_phase_ratio:
            return "scouting"
        if ratio < (budget_cfg.scouting_phase_ratio + budget_cfg.attack_phase_ratio):
            return "attack"
        return "endgame"

    def can_continue_global(self, budget_cfg: BudgetConfig) -> tuple[bool, str]:
        if self.total_cost_usd >= budget_cfg.max_total_cost_usd:
            return False, f"global_cost_limit_reached ({self.total_cost_usd:.4f} >= {budget_cfg.max_total_cost_usd})"
        if self.session_elapsed_sec >= budget_cfg.session_hours * 3600.0:
            return False, "session_time_limit_reached"
        return True, "ok"

    def can_continue_challenge(
        self,
        challenge_id: str,
        budget_cfg: BudgetConfig,
        *,
        step_limit_override: int | None = None,
    ) -> tuple[bool, str]:
        ok_global, reason = self.can_continue_global(budget_cfg)
        if not ok_global:
            return False, reason
        cstats = self.get_challenge_stats(challenge_id)
        step_cap = step_limit_override if step_limit_override is not None else budget_cfg.challenge_max_steps
        if cstats.steps_used >= step_cap:
            return False, f"challenge_step_limit_reached ({cstats.steps_used} >= {step_cap})"
        if cstats.cost_usd >= budget_cfg.challenge_max_cost_usd:
            return False, f"challenge_cost_limit_reached ({cstats.cost_usd:.4f})"
        return True, "ok"


class HintChestPolicy:
    """ROI gating policy for unlocking paid hint chests (Global-Plan Chapter 5.4 rule 2)."""

    def __init__(self, budget_cfg: BudgetConfig, hint_mode: HintMode = "roi_policy") -> None:
        self.cfg = budget_cfg
        self.hint_mode = hint_mode

    async def evaluate(
        self,
        *,
        challenge: ChallengeSpec,
        stats: ChallengeBudgetStats,
        hint_info: HintInfo | None,
        available_points: int | None,
        phase: SchedulePhase = "attack",
        pro_approver: Callable[[ChallengeSpec, ChallengeBudgetStats, HintInfo], Awaitable[bool]] | None = None,
    ) -> HintDecision:
        if self.hint_mode == "disabled":
            return HintDecision(should_unlock=False, reason="hint_mode_disabled")
        if hint_info is None:
            return HintDecision(should_unlock=False, reason="no_hint_available")
        if hint_info.unlocked:
            return HintDecision(should_unlock=False, reason="hint_already_unlocked")

        min_steps = (
            self.cfg.hint_min_steps_before_unlock * 2
            if self.hint_mode == "extreme_fallback"
            else self.cfg.hint_min_steps_before_unlock
        )
        if self.hint_mode == "extreme_fallback" and phase != "endgame":
            return HintDecision(
                should_unlock=False,
                reason=f"extreme_fallback_waits_for_endgame (phase={phase})",
            )

        # Condition 1: Enough rounds invested AND consecutive stagnant rounds with no new Fact
        if stats.steps_used < min_steps:
            return HintDecision(
                should_unlock=False,
                reason=f"insufficient_steps ({stats.steps_used} < {min_steps})",
            )
        if stats.stagnant_steps < self.cfg.hint_stagnant_steps:
            return HintDecision(
                should_unlock=False,
                reason=f"not_stagnant ({stats.stagnant_steps} < {self.cfg.hint_stagnant_steps})",
            )

        # Condition 2: Points balance preserves safety reserve after deducting cost
        if available_points is None:
            return HintDecision(should_unlock=False, reason="unknown_points_balance")
        remaining = available_points - hint_info.cost_points
        if remaining < self.cfg.hint_min_reserve_points:
            return HintDecision(
                should_unlock=False,
                reason=f"insufficient_margin (remaining {remaining} < {self.cfg.hint_min_reserve_points})",
            )

        # Condition 3: High-stall category check + optional Pro approval
        if challenge.category not in self.cfg.hint_high_stall_categories:
            return HintDecision(
                should_unlock=False,
                reason=f"category_not_high_stall ({challenge.category})",
            )

        if pro_approver is not None:
            approved = await pro_approver(challenge, stats, hint_info)
            if not approved:
                return HintDecision(should_unlock=False, reason="rejected_by_pro_approver")

        return HintDecision(should_unlock=True, reason="all_hint_conditions_met")
