"""Budget accounting, 8-hour phase scheduling, and HintChestPolicy (Chapter 5.4)."""

from __future__ import annotations

import asyncio
import threading
import weakref
from typing import Awaitable, Callable, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, PrivateAttr

from config.settings import BudgetConfig, HintMode, Settings
from tihu_agent.adapters.base import ChallengeSpec, HintInfo
from tihu_agent.core.receipts import ReceiptLedger, RunClock, UsageReceipt, UsageRole

SchedulePhase = Literal["scouting", "attack", "endgame"]


def compute_multi_flag_multiplier(
    budget_cfg: BudgetConfig,
    total_flags: int = 1,
    multi_flag_detected: bool = False,
) -> float:
    """Scale per-challenge budget multiplier proportionally to flag count, capped at multi_flag_max_multiplier."""
    flags = int(total_flags or 1)
    if flags <= 1 and not multi_flag_detected:
        return 1.0
    base_mult = float(getattr(budget_cfg, "multi_flag_step_multiplier", 3.0))
    max_mult = float(getattr(budget_cfg, "multi_flag_max_multiplier", 6.0))
    return max(1.0, min(max_mult, max(base_mult, float(max(1, flags)))))


class ChallengeBudgetStats(BaseModel):
    """Per-challenge resource usage counters."""

    challenge_id: str
    steps_used: int = 0
    stagnant_steps: int = 0
    prompt_tokens: int = 0
    cached_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    input_cache_hit_tokens: int = 0
    input_cache_miss_tokens: int = 0
    tool_calls_count: int = 0
    tool_wait_ms: float = 0.0
    round_trips: int = 0
    cost_usd: float = 0.0
    elapsed_sec: float = 0.0
    cost_limit_multiplier: float = 1.0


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
    total_reasoning_tokens: int = 0
    total_input_cache_hit_tokens: int = 0
    total_input_cache_miss_tokens: int = 0
    total_tool_calls: int = 0
    total_tool_wait_ms: float = 0.0
    total_round_trips: int = 0
    total_cost_usd: float = 0.0
    wait_window_cost_usd: float = 0.0
    reserved_usd: float = 0.0
    upper_bound_cost_usd: float = 0.0
    unknown_usage_calls: int = 0
    partial_usage_calls: int = 0
    upper_bound_calls: int = 0
    challenges: dict[str, ChallengeBudgetStats] = Field(default_factory=dict)
    run_clock: RunClock = Field(default_factory=lambda: RunClock(run_id="default"))
    ledger: ReceiptLedger = Field(default_factory=ReceiptLedger)
    _reservations: dict[str, float] = PrivateAttr(default_factory=dict)
    _reservation_challenges: dict[str, str] = PrivateAttr(default_factory=dict)
    _reserve_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = PrivateAttr(
        default_factory=weakref.WeakKeyDictionary
    )
    _sync_lock: threading.Lock = PrivateAttr(default_factory=threading.Lock)

    def _get_async_reserve_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._reserve_locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._reserve_locks[loop] = lock
        return lock

    def effective_committed_cost_usd(self) -> float:
        return round(self.total_cost_usd + self.reserved_usd, 8)

    def record_wait_window_cost(self, cost_usd: float) -> float:
        """Track wait-window distillation cost separately without mutating total_cost_usd or ledger."""
        delta = max(0.0, round(float(cost_usd), 8))
        with self._sync_lock:
            self.wait_window_cost_usd = round(self.wait_window_cost_usd + delta, 8)
            return self.wait_window_cost_usd

    def estimate_reservation_usd(
        self,
        settings: Settings,
        tier: Literal["fast"] = "fast",
        *,
        estimated_prompt_tokens: int = 4000,
        estimated_output_tokens: int = 800,
    ) -> float:
        """Conservative upper-bound cost reservation assuming zero cache hits."""
        return self.estimate_call_cost(
            settings,
            tier,
            max(100, int(estimated_prompt_tokens)),
            0,
            max(64, int(estimated_output_tokens)),
        )

    async def reserve_call_budget(
        self,
        settings: Settings,
        *,
        reservation_id: str,
        tier: Literal["fast"] = "fast",
        challenge_id: str | None = None,
        estimated_cost_usd: float | None = None,
        cost_limit_multiplier: float | None = None,
    ) -> tuple[bool, str, float]:
        """Atomically check & reserve global/challenge budget before dispatching an LLM call."""
        reserve_amt = (
            max(0.0, round(float(estimated_cost_usd), 8))
            if estimated_cost_usd is not None
            else self.estimate_reservation_usd(settings, tier)
        )
        lock = self._get_async_reserve_lock()
        async with lock:
            committed = self.effective_committed_cost_usd()
            if committed >= settings.budget.max_total_cost_usd:
                return (
                    False,
                    f"global_cost_limit_reached ({committed:.4f} >= {settings.budget.max_total_cost_usd})",
                    0.0,
                )
            if round(committed + reserve_amt, 8) > settings.budget.max_total_cost_usd:
                return (
                    False,
                    f"global_cost_reservation_exceeded ({committed + reserve_amt:.4f} > {settings.budget.max_total_cost_usd})",
                    0.0,
                )
            if settings.budget.local_session_timeout_enabled():
                if self.effective_elapsed_sec() >= settings.budget.session_hours * 3600.0:
                    return False, "session_time_limit_reached", 0.0
                if self.run_clock.deadline_utc is not None:
                    if self.run_clock.remaining_ms(session_hours=settings.budget.session_hours) <= 0:
                        return False, "session_deadline_reached", 0.0
            if challenge_id:
                cstats = self.get_challenge_stats(challenge_id)
                mult = max(
                    1.0,
                    float(
                        cost_limit_multiplier
                        if cost_limit_multiplier is not None
                        else cstats.cost_limit_multiplier
                    ),
                )
                eff_chal_cap = min(
                    float(settings.budget.max_total_cost_usd),
                    round(settings.budget.challenge_max_cost_usd * mult, 6),
                )
                in_flight_chal = sum(
                    amt
                    for rid, amt in self._reservations.items()
                    if self._reservation_challenges.get(rid) == challenge_id
                )
                if cstats.cost_usd >= eff_chal_cap:
                    return False, f"challenge_cost_limit_reached ({cstats.cost_usd:.4f} >= {eff_chal_cap:.4f})", 0.0
                if round(cstats.cost_usd + in_flight_chal + reserve_amt, 8) > eff_chal_cap:
                    return (
                        False,
                        f"challenge_cost_reservation_exceeded ({cstats.cost_usd + in_flight_chal + reserve_amt:.4f} > {eff_chal_cap:.4f})",
                        0.0,
                    )

            with self._sync_lock:
                self._reservations[reservation_id] = reserve_amt
                if challenge_id:
                    self._reservation_challenges[reservation_id] = challenge_id
                self.reserved_usd = round(sum(self._reservations.values()), 8)
            return True, "ok", reserve_amt

    def release_call_budget(self, reservation_id: str) -> float:
        """Release a prior LLM cost reservation synchronously (safe in finally/cancel paths)."""
        with self._sync_lock:
            released = self._reservations.pop(reservation_id, 0.0)
            self._reservation_challenges.pop(reservation_id, None)
            self.reserved_usd = round(sum(self._reservations.values()), 8)
            return released

    def settle_reservation(
        self,
        settings: Settings,
        *,
        reservation_id: str,
        receipt: UsageReceipt,
        challenge_id: str,
        tier: Literal["fast"] | None = None,
    ) -> tuple[bool, float | None]:
        """Atomically record receipt and release its reservation with zero gap."""
        with self._sync_lock:
            res = self.record_receipt(settings, receipt, challenge_id=challenge_id, tier=tier)
            self._reservations.pop(reservation_id, None)
            self._reservation_challenges.pop(reservation_id, None)
            self.reserved_usd = round(sum(self._reservations.values()), 8)
            return res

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
        tier: Literal["fast"] = "fast",
        prompt_tokens: int = 0,
        cached_tokens: int = 0,
        completion_tokens: int = 0,
        *,
        model: str | None = None,
    ) -> float:
        """Compute USD cost applying 1/50 cache discount and optional off-peak discount."""
        if model:
            pricing, offpeak_discount = settings.get_model_pricing(model)
        else:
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

    def _apply_receipt_delta(self, receipt: UsageReceipt, challenge_id: str, sign: int) -> None:
        if not receipt.usage_known:
            self.unknown_usage_calls = max(0, self.unknown_usage_calls + sign)
            if receipt.cost_estimate_basis == "partial":
                self.partial_usage_calls = max(0, self.partial_usage_calls + sign)
            return
        pt = int(receipt.input_tokens or 0) * sign
        ct = (int(receipt.cached_tokens or 0) if receipt.cache_known else 0) * sign
        ot = int(receipt.output_tokens or 0) * sign
        rt = int(getattr(receipt, "reasoning_tokens", 0) or 0) * sign
        hit = (
            int(receipt.input_cache_hit_tokens)
            if receipt.input_cache_hit_tokens is not None
            else (int(receipt.cached_tokens or 0) if receipt.cache_known else 0)
        ) * sign
        miss = (
            int(receipt.input_cache_miss_tokens)
            if receipt.input_cache_miss_tokens is not None
            else max(0, int(receipt.input_tokens or 0) - (int(receipt.cached_tokens or 0) if receipt.cache_known else 0))
        ) * sign
        cost = float(receipt.cost_usd or 0.0) * sign
        if receipt.cost_estimate_basis == "upper_bound":
            self.upper_bound_calls = max(0, self.upper_bound_calls + sign)
            self.upper_bound_cost_usd = round(max(0.0, self.upper_bound_cost_usd + cost), 8)
        self.total_prompt_tokens = max(0, self.total_prompt_tokens + pt)
        self.total_cached_tokens = max(0, self.total_cached_tokens + ct)
        self.total_completion_tokens = max(0, self.total_completion_tokens + ot)
        self.total_reasoning_tokens = max(0, self.total_reasoning_tokens + rt)
        if receipt.cache_known:
            self.total_input_cache_hit_tokens = max(0, self.total_input_cache_hit_tokens + hit)
            self.total_input_cache_miss_tokens = max(0, self.total_input_cache_miss_tokens + miss)
        self.total_cost_usd = round(max(0.0, self.total_cost_usd + cost), 8)

        cstats = self.get_challenge_stats(challenge_id)
        cstats.prompt_tokens = max(0, cstats.prompt_tokens + pt)
        cstats.cached_tokens = max(0, cstats.cached_tokens + ct)
        cstats.completion_tokens = max(0, cstats.completion_tokens + ot)
        cstats.reasoning_tokens = max(0, cstats.reasoning_tokens + rt)
        if receipt.cache_known:
            cstats.input_cache_hit_tokens = max(0, cstats.input_cache_hit_tokens + hit)
            cstats.input_cache_miss_tokens = max(0, cstats.input_cache_miss_tokens + miss)
        cstats.cost_usd = round(max(0.0, cstats.cost_usd + cost), 8)

    def record_tool_telemetry(
        self,
        challenge_id: str,
        tool_calls_count: int,
        tool_wait_ms: float,
    ) -> None:
        """Record tool invocation counts and wall-clock wait time for a challenge."""
        calls = max(0, int(tool_calls_count))
        wait_ms = max(0.0, float(tool_wait_ms))
        with self._sync_lock:
            self.total_tool_calls += calls
            self.total_tool_wait_ms = round(self.total_tool_wait_ms + wait_ms, 2)
            cstats = self.get_challenge_stats(challenge_id)
            cstats.tool_calls_count += calls
            cstats.tool_wait_ms = round(cstats.tool_wait_ms + wait_ms, 2)

    def record_round_trip(self, challenge_id: str, count: int = 1) -> None:
        """Record LLM round trips for a challenge."""
        inc = max(0, int(count))
        with self._sync_lock:
            self.total_round_trips += inc
            cstats = self.get_challenge_stats(challenge_id)
            cstats.round_trips += inc

    def record_receipt(
        self,
        settings: Settings,
        receipt: UsageReceipt,
        *,
        challenge_id: str,
        tier: Literal["fast"] | None = None,
    ) -> tuple[bool, float | None]:
        """Record a physical HTTP attempt receipt idempotently or upgrade a partial/unknown one.

        Returns (accepted_or_upgraded, cost_delta_or_none). Missing/partial usage stays
        usage_known=False, cost_usd=None and is NEVER silently recorded as $0.
        """
        full_known = bool(receipt.input_known and receipt.output_known)
        if full_known and receipt.cost_usd is None:
            receipt.cost_usd = self.estimate_call_cost(
                settings,
                tier or "fast",
                int(receipt.input_tokens or 0),
                int(receipt.cached_tokens or 0) if receipt.cache_known else 0,
                int(receipt.output_tokens or 0),
                model=receipt.model,
            )
            receipt.cost_estimate_basis = "observed" if receipt.cache_known else "upper_bound"
            receipt.usage_known = True
        elif not full_known:
            receipt.usage_known = False
            receipt.cost_usd = None
            receipt.cost_estimate_basis = "partial" if (receipt.input_known or receipt.output_known) else "unknown"

        accepted, prev = self.ledger.record_or_upgrade(receipt)
        if not accepted:
            return False, 0.0

        prev_cost = float(prev.cost_usd or 0.0) if (prev is not None and prev.usage_known) else 0.0
        if prev is not None:
            self._apply_receipt_delta(prev, challenge_id, -1)
        stored_rec = self.ledger.receipts[receipt.attempt_id]
        self._apply_receipt_delta(stored_rec, challenge_id, +1)

        if not stored_rec.usage_known:
            return True, None
        new_cost = float(stored_rec.cost_usd or 0.0)
        return True, round(new_cost - prev_cost, 8)

    def record_llm_usage(
        self,
        settings: Settings,
        *,
        challenge_id: str,
        tier: Literal["fast"] = "fast",
        prompt_tokens: int,
        cached_tokens: int,
        completion_tokens: int,
        reasoning_tokens: int = 0,
        usage_known: bool = True,
        cache_known: bool = True,
        attempt_id: str | None = None,
        logical_call_id: str | None = None,
        role: UsageRole = "solver",
        model: str | None = None,
    ) -> float:
        aid = attempt_id or f"att_{uuid4().hex[:12]}"
        lcid = logical_call_id or f"call_{uuid4().hex[:10]}"
        resolved_model = model or settings.llm.fast_model
        rec = UsageReceipt(
            scope_key=f"{self.run_clock.run_id}:{challenge_id}",
            logical_call_id=lcid,
            attempt_id=aid,
            role=role,
            model=resolved_model,
            input_tokens=prompt_tokens if usage_known else None,
            cached_tokens=cached_tokens if (usage_known and cache_known) else None,
            output_tokens=completion_tokens if usage_known else None,
            reasoning_tokens=max(0, int(reasoning_tokens or 0)),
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
        """Determine active 8-hour phase; stream mode stays in 'attack' to avoid scouting/endgame lock."""
        if budget_cfg.schedule_mode == "single_challenge_stream":
            return "attack"
        total_sec = max(1.0, budget_cfg.session_hours * 3600.0)
        ratio = self.effective_elapsed_sec() / total_sec
        if ratio < budget_cfg.scouting_phase_ratio:
            return "scouting"
        if ratio < (budget_cfg.scouting_phase_ratio + budget_cfg.attack_phase_ratio):
            return "attack"
        return "endgame"

    def can_continue_global(self, budget_cfg: BudgetConfig) -> tuple[bool, str]:
        committed = self.effective_committed_cost_usd()
        if committed >= budget_cfg.max_total_cost_usd:
            return False, f"global_cost_limit_reached ({committed:.4f} >= {budget_cfg.max_total_cost_usd})"
        if budget_cfg.local_session_timeout_enabled():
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
        cost_limit_multiplier: float | None = None,
    ) -> tuple[bool, str]:
        ok_global, reason = self.can_continue_global(budget_cfg)
        if not ok_global:
            return False, reason
        cstats = self.get_challenge_stats(challenge_id)
        step_cap = step_limit_override if step_limit_override is not None else budget_cfg.challenge_max_steps
        if cstats.steps_used >= step_cap:
            return False, f"challenge_step_limit_reached ({cstats.steps_used} >= {step_cap})"
        mult = max(
            1.0,
            float(
                cost_limit_multiplier
                if cost_limit_multiplier is not None
                else cstats.cost_limit_multiplier
            ),
        )
        eff_cost_cap = min(
            float(budget_cfg.max_total_cost_usd),
            round(budget_cfg.challenge_max_cost_usd * mult, 6),
        )
        if cstats.cost_usd >= eff_cost_cap:
            return False, f"challenge_cost_limit_reached ({cstats.cost_usd:.4f} >= {eff_cost_cap:.4f})"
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
        macro_stage: str | None = None,
        pro_approver: Callable[[ChallengeSpec, ChallengeBudgetStats, HintInfo], Awaitable[bool]] | None = None,
        schedule_mode: str | None = None,
        solved_challenges_count: int | None = None,
    ) -> HintDecision:
        if self.hint_mode == "disabled":
            return HintDecision(should_unlock=False, reason="hint_mode_disabled")
        if hint_info is None:
            return HintDecision(should_unlock=False, reason="no_hint_available")
        if not hint_info.available:
            return HintDecision(should_unlock=False, reason="hint_not_yet_available")
        if hint_info.unlocked:
            return HintDecision(should_unlock=False, reason="hint_already_unlocked")

        is_stream_mode = (schedule_mode or self.cfg.schedule_mode) == "single_challenge_stream"
        is_endgame_or_closing = (phase == "endgame") or (macro_stage == "closing")
        has_positive_net_gain = int(challenge.points) - int(hint_info.cost_points) > 0
        is_zero_score_survival = is_stream_mode and has_positive_net_gain and (
            (available_points is not None and int(available_points) <= 0)
            or (
                available_points is None
                and solved_challenges_count == 0
                and is_endgame_or_closing
            )
        )
        min_steps = (
            self.cfg.hint_min_steps_before_unlock * 2
            if self.hint_mode == "extreme_fallback" and not is_zero_score_survival
            else self.cfg.hint_min_steps_before_unlock
        )
        if self.hint_mode == "extreme_fallback" and not is_endgame_or_closing and not is_zero_score_survival:
            return HintDecision(
                should_unlock=False,
                reason=f"extreme_fallback_waits_for_endgame (phase={phase}, stage={macro_stage})",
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

        # Condition 2: Points / net-score ROI check (supports wallet vs score_penalty + Day-1 survival)
        if hint_info.deduction_mode == "score_penalty":
            remaining_potential = max(1, int(challenge.points))
            net_gain = remaining_potential - int(hint_info.cost_points)
            if net_gain <= 0:
                return HintDecision(
                    should_unlock=False,
                    reason=f"negative_net_score (points={remaining_potential}, cost={hint_info.cost_points})",
                )
            if not is_zero_score_survival and int(hint_info.cost_points) > int(remaining_potential * 0.35):
                return HintDecision(
                    should_unlock=False,
                    reason=(
                        f"score_penalty_roi_too_high "
                        f"(cost={hint_info.cost_points} > 35% of {remaining_potential})"
                    ),
                )
        elif available_points is not None:
            remaining = available_points - hint_info.cost_points
            if not is_zero_score_survival and remaining < self.cfg.hint_min_reserve_points:
                return HintDecision(
                    should_unlock=False,
                    reason=f"insufficient_margin (remaining {remaining} < {self.cfg.hint_min_reserve_points})",
                )

        # Condition 3: High-stall category check (stream mode allows blind 'unknown' challenges too)
        if (
            challenge.category not in self.cfg.hint_high_stall_categories
            and not (is_stream_mode and challenge.category == "unknown")
            and not (self.hint_mode == "extreme_fallback" and is_endgame_or_closing)
            and not is_zero_score_survival
        ):
            return HintDecision(
                should_unlock=False,
                reason=f"category_not_high_stall ({challenge.category})",
            )

        if pro_approver is not None:
            approved = await pro_approver(challenge, stats, hint_info)
            if not approved:
                return HintDecision(should_unlock=False, reason="rejected_by_pro_approver")

        return HintDecision(
            should_unlock=True,
            reason="day1_zero_score_survival_hint" if is_zero_score_survival else "all_hint_conditions_met",
        )
