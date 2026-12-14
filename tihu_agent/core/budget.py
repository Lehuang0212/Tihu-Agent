"""Budget accounting, 8-hour phase scheduling, and HintChestPolicy (Chapter 5.4)."""

from __future__ import annotations

from typing import Awaitable, Callable, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from config.settings import BudgetConfig, HintMode, Settings
from tihu_agent.adapters.base import ChallengeSpec, HintInfo
from tihu_agent.core.receipts import ReceiptLedger, RunClock, UsageReceipt, UsageRole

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
    """Tracks global/per-challenge tokens, deduplicated receipts, USD cost, and RunClock pacing."""

    session_elapsed_sec: float = 0.0
    total_prompt_tokens: int = 0
    total_cached_tokens: int = 0
    total_completion_tokens: int = 0
    total_cost_usd: float = 0.0
    upper_bound_cost_usd: float = 0.0
    unknown_usage_calls: int = 0
    partial_usage_calls: int = 0
    upper_bound_calls: int = 0
    challenges: dict[str, ChallengeBudgetStats] = Field(default_factory=dict)
    run_clock: RunClock = Field(default_factory=lambda: RunClock(run_id="default"))
    ledger: ReceiptLedger = Field(default_factory=ReceiptLedger)

    def start_clock(self, run_id: str | None = None) -> None:
        if run_id and self.run_clock.run_id == "default":
            self.run_clock.run_id = run_id
        if self.session_elapsed_sec > 0 and self.run_clock.elapsed_at_checkpoint_ms == 0:
            self.run_clock.elapsed_at_checkpoint_ms = int(round(self.session_elapsed_sec * 1000.0))
        self.run_clock.start_process()

    def checkpoint_clock(self) -> None:
        if self.session_elapsed_sec > self.run_clock.elapsed_sec():
            self.run_clock.elapsed_at_checkpoint_ms = int(round(self.session_elapsed_sec * 1000.0))
        self.run_clock.checkpoint()
        self.session_elapsed_sec = max(self.session_elapsed_sec, self.run_clock.elapsed_sec())

    def effective_elapsed_sec(self) -> float:
        return max(self.session_elapsed_sec, self.run_clock.elapsed_sec())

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

    def record_receipt(
        self,
        settings: Settings,
        receipt: UsageReceipt,
        *,
        challenge_id: str,
        tier: Literal["fast", "pro"] | None = None,
    ) -> tuple[bool, float | None]:
        """Record a physical HTTP attempt receipt idempotently (deduped by attempt_id).

        Returns (accepted_new, cost_usd_or_none). Missing/partial usage stays usage_known=False,
        cost_usd=None and is NEVER silently recorded as $0.
        """
        inferred_tier: Literal["fast", "pro"] = tier or (
            "pro" if "pro" in receipt.model.lower() else "fast"
        )
        full_known = bool(receipt.input_known and receipt.output_known)
        if full_known and receipt.cost_usd is None:
            receipt.cost_usd = self.estimate_call_cost(
                settings,
                inferred_tier,
                int(receipt.input_tokens or 0),
                int(receipt.cached_tokens or 0) if receipt.cache_known else 0,
                int(receipt.output_tokens or 0),
            )
            receipt.cost_estimate_basis = "observed" if receipt.cache_known else "upper_bound"
            receipt.usage_known = True
        elif not full_known:
            receipt.usage_known = False
            receipt.cost_usd = None
            receipt.cost_estimate_basis = "partial" if (receipt.input_known or receipt.output_known) else "unknown"

        accepted = self.ledger.record(receipt)
        if not accepted:
            return False, 0.0

        if not receipt.usage_known:
            self.unknown_usage_calls += 1
            if receipt.cost_estimate_basis == "partial":
                self.partial_usage_calls += 1
            return True, None

        pt = int(receipt.input_tokens or 0)
        ct = int(receipt.cached_tokens or 0) if receipt.cache_known else 0
        ot = int(receipt.output_tokens or 0)
        cost = float(receipt.cost_usd or 0.0)
        if receipt.cost_estimate_basis == "upper_bound":
            self.upper_bound_calls += 1
            self.upper_bound_cost_usd = round(self.upper_bound_cost_usd + cost, 8)
        self.total_prompt_tokens += pt
        self.total_cached_tokens += ct
        self.total_completion_tokens += ot
        self.total_cost_usd = round(self.total_cost_usd + cost, 8)

        cstats = self.get_challenge_stats(challenge_id)
        cstats.prompt_tokens += pt
        cstats.cached_tokens += ct
        cstats.completion_tokens += ot
        cstats.cost_usd = round(cstats.cost_usd + cost, 8)
        return True, cost

    def record_llm_usage(
        self,
        settings: Settings,
        *,
        challenge_id: str,
        tier: Literal["fast", "pro"],
        prompt_tokens: int,
        cached_tokens: int,
        completion_tokens: int,
        usage_known: bool = True,
        cache_known: bool = True,
        attempt_id: str | None = None,
        logical_call_id: str | None = None,
        role: UsageRole = "solver",
        model: str | None = None,
    ) -> float:
        aid = attempt_id or f"att_{uuid4().hex[:12]}"
        lcid = logical_call_id or f"call_{uuid4().hex[:10]}"
        resolved_model = model or (settings.llm.pro_model if tier == "pro" else settings.llm.fast_model)
        rec = UsageReceipt(
            scope_key=f"{self.run_clock.run_id}:{challenge_id}",
            logical_call_id=lcid,
            attempt_id=aid,
            role=role,
            model=resolved_model,
            input_tokens=prompt_tokens if usage_known else None,
            cached_tokens=cached_tokens if (usage_known and cache_known) else None,
            output_tokens=completion_tokens if usage_known else None,
            usage_known=usage_known,
            cache_known=cache_known,
            status="ok",
        )
        _, cost = self.record_receipt(settings, rec, challenge_id=challenge_id, tier=tier)
        return float(cost or 0.0)

    def record_step(self, challenge_id: str, *, made_progress: bool, step_elapsed_sec: float = 0.0) -> None:
        cstats = self.get_challenge_stats(challenge_id)
        cstats.steps_used += 1
        cstats.elapsed_sec += step_elapsed_sec
        if self.run_clock._mono_start is not None:
            # Wall-clock time comes strictly from RunClock monotonic delta (no concurrent sum inflation)
            self.session_elapsed_sec = max(self.session_elapsed_sec, self.run_clock.elapsed_sec())
        else:
            self.session_elapsed_sec += step_elapsed_sec
        if made_progress:
            cstats.stagnant_steps = 0
        else:
            cstats.stagnant_steps += 1

    def current_phase(self, budget_cfg: BudgetConfig) -> SchedulePhase:
        """Determine active 8-hour phase: scouting (0-25%), attack (25-80%), endgame (80-100%)."""
        total_sec = max(1.0, budget_cfg.session_hours * 3600.0)
        ratio = self.effective_elapsed_sec() / total_sec
        if ratio < budget_cfg.scouting_phase_ratio:
            return "scouting"
        if ratio < (budget_cfg.scouting_phase_ratio + budget_cfg.attack_phase_ratio):
            return "attack"
        return "endgame"

    def can_continue_global(self, budget_cfg: BudgetConfig) -> tuple[bool, str]:
        if self.total_cost_usd >= budget_cfg.max_total_cost_usd:
            return False, f"global_cost_limit_reached ({self.total_cost_usd:.4f} >= {budget_cfg.max_total_cost_usd})"
        if self.effective_elapsed_sec() >= budget_cfg.session_hours * 3600.0:
            return False, "session_time_limit_reached"
        if self.run_clock.deadline_utc is not None:
            if self.run_clock.remaining_ms(session_hours=budget_cfg.session_hours) <= 0:
                return False, "session_deadline_reached"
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
