"""Multi-challenge Orchestrator: 8-hour pacing, cross-day Checkpoint restore, EvolutionMemory."""

from __future__ import annotations

import time
import traceback

from pydantic import BaseModel, Field

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec, PlatformAdapter
from tihu_agent.adapters.tsecbench_adapter import TSecBenchAPIError
from tihu_agent.core.budget import BudgetTracker, SchedulePhase
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolveOutcome, SolverLoop
from tihu_agent.tools.base import BaseTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger


class OrchestratorState(BaseModel):
    """Global competition state persisted across day boundaries and shutdowns."""

    budget: BudgetTracker = Field(default_factory=BudgetTracker)
    solved_ids: list[str] = Field(default_factory=list)
    stalled_ids: list[str] = Field(default_factory=list)
    scouted_ids: list[str] = Field(default_factory=list)
    distilled_ids: list[str] = Field(default_factory=list)
    current_challenge_id: str | None = None
    total_runs: int = 0


class Orchestrator:
    """Top-level autonomous competition scheduler (Global-Plan Chapter 5.4)."""

    def __init__(
        self,
        *,
        settings: Settings,
        adapter: PlatformAdapter,
        llm_router: LLMRouter,
        tools: list[BaseTool],
        logger: TraceLogger | None = None,
        budget: BudgetTracker | None = None,
    ) -> None:
        self.settings = settings
        self.settings.ensure_directories()
        self.adapter = adapter
        self.llm_router = llm_router
        self.tools = tools

        self.checkpoints = CheckpointManager(settings.checkpoints_dir)
        self.logger = logger or TraceLogger(settings.logs_dir)
        self.evolution = EvolutionMemory(
            settings.evolution_db_dir,
            post_mortem_prompt_path=settings.prompts_dir / "post_mortem.md",
        )

        restored: OrchestratorState | None = self.checkpoints.load_global_state(OrchestratorState)
        if restored is not None:
            self.state = restored
            if budget is not None:
                budget.session_elapsed_sec = max(budget.session_elapsed_sec, self.state.budget.session_elapsed_sec)
                budget.total_prompt_tokens = max(budget.total_prompt_tokens, self.state.budget.total_prompt_tokens)
                budget.total_cached_tokens = max(budget.total_cached_tokens, self.state.budget.total_cached_tokens)
                budget.total_completion_tokens = max(
                    budget.total_completion_tokens, self.state.budget.total_completion_tokens
                )
                budget.total_cost_usd = max(budget.total_cost_usd, self.state.budget.total_cost_usd)
                for cid, cstat in self.state.budget.challenges.items():
                    if cid not in budget.challenges:
                        budget.challenges[cid] = cstat
                self.state.budget = budget
        else:
            self.state = OrchestratorState(budget=budget or BudgetTracker())
        self.state.total_runs += 1

        self.solver = SolverLoop(
            settings=self.settings,
            adapter=self.adapter,
            llm_router=self.llm_router,
            tools=self.tools,
            budget=self.state.budget,
            evolution=self.evolution,
            checkpoints=self.checkpoints,
            logger=self.logger,
        )

    def save_global_state(self) -> None:
        self.checkpoints.save_global_state(self.state)

    def _rank_challenges(
        self,
        challenges: list[ChallengeSpec],
        phase: SchedulePhase,
        stalled_ids: set[str],
        scouted_ids: set[str],
        solved_ids: set[str] | None = None,
    ) -> list[ChallengeSpec]:
        diff_rank = {"easy": 0, "medium": 1, "hard": 2}
        solved_set = solved_ids or set()
        runnable = [
            c
            for c in challenges
            if not c.solved
            and c.challenge_id not in solved_set
            and c.challenge_id not in stalled_ids
        ]
        if not runnable:
            return []
        if phase == "scouting":
            runnable.sort(
                key=lambda c: (
                    1 if c.challenge_id in scouted_ids else 0,
                    diff_rank.get(c.difficulty, 1),
                    self.state.budget.get_challenge_stats(c.challenge_id).steps_used,
                    -c.points,
                )
            )
        elif phase == "attack":
            runnable.sort(
                key=lambda c: (
                    diff_rank.get(c.difficulty, 1),
                    self.state.budget.get_challenge_stats(c.challenge_id).steps_used,
                    -c.points,
                )
            )
        else:  # endgame
            runnable.sort(key=lambda c: (-c.points, diff_rank.get(c.difficulty, 1)))
        return runnable

    async def _maybe_distill(self, challenge: ChallengeSpec, outcome: SolveOutcome) -> None:
        if outcome.reason == "already_solved_in_checkpoint":
            return
        if outcome.solved or outcome.status in ("circuit_broken", "budget_paused"):
            if challenge.challenge_id not in self.state.distilled_ids or outcome.solved:
                try:
                    await self.evolution.distill_experience(
                        challenge=challenge,
                        blackboard=outcome.blackboard,
                        solved=outcome.solved,
                        llm_router=self.llm_router,
                        budget=self.state.budget,
                        logger=self.logger,
                    )
                    if challenge.challenge_id not in self.state.distilled_ids:
                        self.state.distilled_ids.append(challenge.challenge_id)
                except Exception as exc:
                    self.logger.log_event(
                        "post_mortem_error",
                        challenge_id=challenge.challenge_id,
                        data={"error": f"{type(exc).__name__}: {str(exc)[:200]}"},
                    )

    async def run(self, *, max_cycles: int | None = None) -> OrchestratorState:
        """Execute multi-challenge scheduling cycles until all solved or budget/cycles exhausted."""
        self.save_global_state()

        cycle = 0
        should_stop = False
        while not should_stop and (max_cycles is None or cycle < max_cycles):
            cycle += 1
            cycle_t0 = time.monotonic()
            prev_session_elapsed = self.state.budget.session_elapsed_sec

            try:
                can_global, global_reason = self.state.budget.can_continue_global(self.settings.budget)
                if not can_global:
                    self.logger.log_event("orchestrator_stop", data={"reason": global_reason})
                    should_stop = True
                    continue

                try:
                    challenges = await self.adapter.list_challenges()
                except TSecBenchAPIError as exc:
                    if exc.status_code in (200, 404, 409):
                        self.logger.log_event(
                            "orchestrator_stop",
                            data={"reason": f"platform_list_failed ({exc.status_code} {exc.code}): {exc.api_message[:120]}"},
                        )
                        should_stop = True
                        continue
                    raise

                unsolved_count = sum(1 for c in challenges if not c.solved)
                if cycle == 1:
                    sample_keys = getattr(self.adapter, "last_sample_keys", None) or None
                    self.logger.log_event(
                        "challenges_loaded",
                        data={
                            "total": len(challenges),
                            "unsolved": unsolved_count,
                            "sample_keys": sample_keys,
                        },
                    )
                for chal in challenges:
                    if chal.solved and chal.challenge_id not in self.state.solved_ids:
                        self.state.solved_ids.append(chal.challenge_id)

                if not challenges:
                    self.logger.log_event("orchestrator_stop", data={"reason": "empty_challenge_catalog"})
                    should_stop = True
                    continue

                phase = self.state.budget.current_phase(self.settings.budget)
                ranked = self._rank_challenges(
                    challenges,
                    phase,
                    set(self.state.stalled_ids),
                    set(self.state.scouted_ids),
                    set(self.state.solved_ids),
                )
                if not ranked:
                    remaining_unsolved = [
                        c for c in challenges
                        if not c.solved and c.challenge_id not in self.state.solved_ids
                    ]
                    if not remaining_unsolved:
                        self.logger.log_event("all_challenges_solved", data={"solved": self.state.solved_ids})
                    else:
                        self.logger.log_event(
                            "orchestrator_stop",
                            data={"reason": "all_remaining_challenges_stalled", "stalled": self.state.stalled_ids},
                        )
                    should_stop = True
                    continue

                # Resume active challenge first if it's still runnable
                target = ranked[0]
                if self.state.current_challenge_id:
                    for cand in ranked:
                        if cand.challenge_id == self.state.current_challenge_id:
                            target = cand
                            break

                self.state.current_challenge_id = target.challenge_id
                self.logger.log_event(
                    "challenge_switch",
                    challenge_id=target.challenge_id,
                    data={"phase": phase, "difficulty": target.difficulty, "points": target.points},
                )
                self.save_global_state()

                slice_limit = (
                    self.settings.budget.scouting_step_budget
                    if phase == "scouting"
                    else None
                )
                try:
                    outcome = await self.solver.solve_challenge(
                        target,
                        phase=phase,
                        max_steps_this_slice=slice_limit,
                    )
                except TSecBenchAPIError as exc:
                    if exc.status_code == 404 and exc.code == "task_not_found":
                        self.logger.log_event(
                            "orchestrator_stop",
                            data={"reason": f"task_not_found: {exc.api_message}"},
                        )
                        should_stop = True
                        continue
                    self.logger.log_event(
                        "challenge_error",
                        challenge_id=target.challenge_id,
                        data={"status": exc.status_code, "code": exc.code, "error": str(exc)[:240]},
                    )
                    try:
                        await self.adapter.close_challenge(target.challenge_id)
                    except Exception:
                        pass
                    if target.challenge_id not in self.state.stalled_ids:
                        self.state.stalled_ids.append(target.challenge_id)
                    self.state.current_challenge_id = None
                    continue
                except Exception as exc:
                    self.logger.log_event(
                        "challenge_error",
                        challenge_id=target.challenge_id,
                        data={
                            "error": f"{type(exc).__name__}: {str(exc)[:240]}",
                            "trace": traceback.format_exc()[-400:],
                        },
                    )
                    try:
                        await self.adapter.close_challenge(target.challenge_id)
                    except Exception:
                        pass
                    if target.challenge_id not in self.state.stalled_ids:
                        self.state.stalled_ids.append(target.challenge_id)
                    self.state.current_challenge_id = None
                    continue

                if outcome.solved:
                    if target.challenge_id not in self.state.solved_ids:
                        self.state.solved_ids.append(target.challenge_id)
                    if target.challenge_id in self.state.stalled_ids:
                        self.state.stalled_ids.remove(target.challenge_id)
                    self.state.current_challenge_id = None
                elif outcome.status in ("circuit_broken", "budget_paused"):
                    if target.challenge_id not in self.state.stalled_ids:
                        self.state.stalled_ids.append(target.challenge_id)
                    self.state.current_challenge_id = None
                else:
                    # step_slice_done -> mark scouted and rotate to next challenge while keeping checkpoint
                    if phase == "scouting" and target.challenge_id not in self.state.scouted_ids:
                        self.state.scouted_ids.append(target.challenge_id)
                    self.state.current_challenge_id = None

                await self._maybe_distill(target, outcome)
            finally:
                cycle_wall = time.monotonic() - cycle_t0
                self.state.budget.session_elapsed_sec = max(
                    self.state.budget.session_elapsed_sec,
                    prev_session_elapsed + cycle_wall,
                )
                self.save_global_state()

        self.save_global_state()
        return self.state

    def inspect_challenge_checkpoint(self, challenge_id: str) -> ChallengeCheckpoint | None:
        return self.checkpoints.load_challenge_state(challenge_id, ChallengeCheckpoint)
