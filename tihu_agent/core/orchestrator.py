"""Multi-challenge Orchestrator: 3-stage real-clock pacing, controlled concurrency, cross-day Checkpoint."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import ipaddress
import json
import os
import random
import re
import secrets
import subprocess
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

from config.settings import Settings
from tihu_agent.adapters.base import ChallengeSpec, PlatformAPIError, PlatformAdapter
from tihu_agent.core.budget import BudgetTracker, SchedulePhase
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.llm_router import LLMRouter, LLMRouterError
from tihu_agent.core.resource_state import RunManifest, TaskCoverage
from tihu_agent.core.solver_loop import ChallengeCheckpoint, SolveOutcome, SolverLoop
from tihu_agent.tools.base import BaseTool
from tihu_agent.utils.checkpoint import CheckpointManager, save_json_atomic
from tihu_agent.utils.logger import TraceLogger

MacroStage = Literal["coverage", "revisit", "closing"]


def _bb_effective_correct_flags(bb: Any) -> int:
    if bb is None:
        return 0
    if hasattr(bb, "effective_correct_flags"):
        try:
            return max(0, int(bb.effective_correct_flags))
        except (TypeError, ValueError):
            pass
    return len(getattr(bb, "discovered_flags", []) or [])


def _bb_effective_total_flags(bb: Any, fallback_total: int = 1) -> int:
    base = max(1, int(fallback_total or 1))
    if bb is None:
        return base
    if hasattr(bb, "effective_total_flags"):
        try:
            return max(base, int(bb.effective_total_flags))
        except (TypeError, ValueError):
            pass
    return base


_LOOPBACK_IPS: frozenset[str] = frozenset({"127.0.0.1", "0.0.0.0", "::1"})
_IPV4_LITERAL_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _extract_ipv4_literals_from_item(item: Any) -> set[str]:
    """Extract non-loopback IPv4 literals from URLs, strings, lists, tuples, or dicts."""
    found: set[str] = set()
    if item is None:
        return found
    if isinstance(item, dict):
        for v in item.values():
            found.update(_extract_ipv4_literals_from_item(v))
        return found
    if isinstance(item, (list, tuple, set, frozenset)):
        for v in item:
            found.update(_extract_ipv4_literals_from_item(v))
        return found
    text = str(item).strip()
    if not text:
        return found
    candidates: list[str] = []
    if "://" in text:
        try:
            host = urlparse(text).hostname
            if host:
                candidates.append(host)
        except Exception:
            pass
    for m in _IPV4_LITERAL_RE.finditer(text):
        candidates.append(m.group(1))
    for cand in candidates:
        if cand in _LOOPBACK_IPS:
            continue
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if ip.version != 4:
            continue
        if ip.is_loopback or ip.is_unspecified or str(ip) in _LOOPBACK_IPS:
            continue
        found.add(str(ip))
    return found


def _reset_poll_streak_safe(scope: str) -> None:
    """Safely invoke reset_poll_streak(scope) from tihu_agent.tools.base if available."""
    try:
        import tihu_agent.tools.base as _tb_mod

        fn = getattr(_tb_mod, "reset_poll_streak", None)
        if callable(fn):
            fn(scope)
    except Exception:
        pass


def _bb_progress_snapshot(
    bb: Any, fallback_correct: int = 0
) -> tuple[int, int, int, int, int, int, int, int]:
    """Return 8-tuple progress snapshot:
    (effective_correct_flags, total_evidence_refs, len(host_roles), len(found_credentials),
     len(attack_surface), len(ruled_out), len(auth_sessions), solve_scripts_cnt).
    """
    if bb is None:
        return (max(0, int(fallback_correct or 0)), 0, 0, 0, 0, 0, 0, 0)
    eff_flags = max(max(0, int(fallback_correct or 0)), _bb_effective_correct_flags(bb))
    facts = getattr(bb, "verified_facts", None) or ()
    total_ev_refs = 0
    for f in facts:
        refs = getattr(f, "evidence_refs", None)
        if refs:
            total_ev_refs += len(refs)
    host_roles = getattr(bb, "host_roles", None) or ()
    found_creds = getattr(bb, "found_credentials", None) or ()
    attack_surface = getattr(bb, "attack_surface", None) or ()
    ruled_out = getattr(bb, "ruled_out", None) or ()
    auth_sessions = getattr(bb, "auth_sessions", None) or ()
    artifacts = getattr(bb, "discovered_artifacts", None) or ()
    solve_scripts_cnt = 0
    for art in artifacts:
        art_s = str(art or "").replace("\\", "/")
        if art_s.endswith(".py") or art_s.endswith(".sh") or "solve_scripts/" in art_s:
            solve_scripts_cnt += 1
    return (
        eff_flags,
        total_ev_refs,
        len(host_roles),
        len(found_creds),
        len(attack_surface),
        len(ruled_out),
        len(auth_sessions),
        solve_scripts_cnt,
    )


class OrchestratorState(BaseModel):
    """Global competition state persisted across day boundaries and shutdowns."""

    budget: BudgetTracker = Field(default_factory=BudgetTracker)
    solved_ids: list[str] = Field(default_factory=list)
    stalled_ids: list[str] = Field(default_factory=list)
    budget_paused_ids: list[str] = Field(default_factory=list)
    circuit_broken_ids: list[str] = Field(default_factory=list)
    terminal_failed_ids: list[str] = Field(default_factory=list)
    transient_error_counts: dict[str, int] = Field(default_factory=dict)
    transient_cooldown_until_cycle: dict[str, int] = Field(default_factory=dict)
    last_closed_cycle: dict[str, int] = Field(default_factory=dict)
    revisit_cooldown_until_cycle: dict[str, int] = Field(default_factory=dict)
    revisit_cooldown_until_ts: dict[str, float] = Field(default_factory=dict)
    slice_count: dict[str, int] = Field(default_factory=dict)
    recent_slice_progress: dict[str, list[bool]] = Field(default_factory=dict)
    last_progress_cycle: dict[str, int] = Field(default_factory=dict)
    challenge_categories: dict[str, str] = Field(default_factory=dict)
    circuit_revive_counts: dict[str, int] = Field(default_factory=dict)
    slot_409_counts: dict[str, int] = Field(default_factory=dict)
    scouted_ids: list[str] = Field(default_factory=list)
    distilled_ids: list[str] = Field(default_factory=list)
    evolved_challenge_ids: list[str] = Field(default_factory=list)
    reset_used_challenge_ids: list[str] = Field(default_factory=list)
    stream_circuit_retry_counts: dict[str, int] = Field(default_factory=dict)
    current_challenge_id: str | None = None
    effective_concurrency: int = 1
    dispatch_seq: int = 0
    total_runs: int = 0
    prompt_fence_nonce: str = Field(default_factory=lambda: secrets.token_hex(16))
    manifest: RunManifest = Field(default_factory=lambda: RunManifest(run_id="default"))


class Orchestrator:
    """Top-level autonomous competition scheduler (v0.4 3-stage real-clock + controlled concurrency)."""

    DEFAULT_REVISIT_WALL_CLOCK_COOLDOWN_SEC: float = 30.0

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
        self.active_container_ips: dict[str, set[str]] = {}
        self._hot_leased_challenges: dict[str, dict[str, Any]] = {}
        self._hot_lease_telemetry: dict[str, int] = {
            "lease_reused": 0,
            "close_avoided": 0,
            "forced_ttl": 0,
            "adapter_close_called": 0,
            "recovery_calls": 0,
        }

        self.checkpoints = CheckpointManager(settings.checkpoints_dir)
        self.logger = logger or TraceLogger(settings.logs_dir)
        self.evidence_store = EvidenceStore(settings.sqlite_db_path)
        self.evolution = EvolutionMemory(
            settings.evolution_db_dir,
            post_mortem_prompt_path=settings.prompts_dir / "post_mortem.md",
            evidence_store=self.evidence_store,
        )
        if getattr(self.adapter, "run_id", None) == "default":
            try:
                setattr(self.adapter, "run_id", self.logger.run_id)
            except Exception:
                pass

        restored: OrchestratorState | None = self.checkpoints.load_global_state(OrchestratorState)
        if restored is not None:
            self.state = restored
            if budget is not None:
                budget.session_elapsed_sec = max(budget.session_elapsed_sec, self.state.budget.session_elapsed_sec)
                if self.state.budget.run_clock.run_id != "default" and budget.run_clock.run_id == "default":
                    budget.run_clock.run_id = self.state.budget.run_clock.run_id
                budget.run_clock.elapsed_at_checkpoint_ms = max(
                    budget.run_clock.elapsed_at_checkpoint_ms,
                    self.state.budget.run_clock.elapsed_at_checkpoint_ms,
                )
                if budget.run_clock.deadline_utc is None and self.state.budget.run_clock.deadline_utc is not None:
                    budget.run_clock.deadline_utc = self.state.budget.run_clock.deadline_utc
                if budget.run_clock.checkpoint_utc is None and self.state.budget.run_clock.checkpoint_utc is not None:
                    budget.run_clock.checkpoint_utc = self.state.budget.run_clock.checkpoint_utc
                budget.total_prompt_tokens = max(budget.total_prompt_tokens, self.state.budget.total_prompt_tokens)
                budget.total_cached_tokens = max(budget.total_cached_tokens, self.state.budget.total_cached_tokens)
                budget.total_completion_tokens = max(
                    budget.total_completion_tokens, self.state.budget.total_completion_tokens
                )
                budget.total_cost_usd = max(budget.total_cost_usd, self.state.budget.total_cost_usd)
                budget.unknown_usage_calls = max(budget.unknown_usage_calls, self.state.budget.unknown_usage_calls)
                budget.partial_usage_calls = max(budget.partial_usage_calls, self.state.budget.partial_usage_calls)
                budget.upper_bound_calls = max(budget.upper_bound_calls, self.state.budget.upper_bound_calls)
                budget.upper_bound_cost_usd = max(budget.upper_bound_cost_usd, self.state.budget.upper_bound_cost_usd)
                for cid, cstat in self.state.budget.challenges.items():
                    if cid not in budget.challenges:
                        budget.challenges[cid] = cstat
                for aid, rec in self.state.budget.ledger.receipts.items():
                    budget.ledger.record(rec)
                self.state.budget = budget
        else:
            self.state = OrchestratorState(budget=budget or BudgetTracker())

        if not (self.state.prompt_fence_nonce or "").strip():
            self.state.prompt_fence_nonce = secrets.token_hex(16)

        self.state.budget.reserved_usd = 0.0
        self.state.total_runs += 1
        self.state.effective_concurrency = (
            1
            if settings.budget.schedule_mode == "single_challenge_stream"
            else max(1, int(settings.budget.max_concurrent_challenges))
        )
        self.state.budget.start_clock(run_id=self.logger.run_id)
        if self.llm_router.budget is None:
            self.llm_router.budget = self.state.budget

        # Replay durable SQLite usage_receipts missing from global_state.json (crash recovery)
        def _extract_receipt_cid(rec_scope: str) -> str:
            if rec_scope.startswith("chap:") or rec_scope.startswith("post_mortem:"):
                return rec_scope.split(":", 1)[1].split("::", 1)[0] or "global"
            if ":" in rec_scope:
                return rec_scope.split(":", 2)[1].split("::", 1)[0] or "global"
            return rec_scope.split("::", 1)[0] or "global"

        try:
            persisted_receipts = self.evidence_store.load_receipts()
        except Exception:
            persisted_receipts = []
        replayed_receipts = 0
        for rec in persisted_receipts:
            if rec.attempt_id not in self.state.budget.ledger.receipts:
                rec_cid = _extract_receipt_cid(rec.scope_key)
                accepted, _ = self.state.budget.record_receipt(
                    self.settings, rec, challenge_id=rec_cid
                )
                if accepted:
                    replayed_receipts += 1
        if replayed_receipts > 0:
            self.logger.log_event(
                "receipts_replayed_from_sqlite",
                data={
                    "count": replayed_receipts,
                    "total_cost_usd": self.state.budget.total_cost_usd,
                },
            )

        cfg_blob = json.dumps(
            {
                "fast": settings.llm.fast_model,
                "fast_reasoning_effort": settings.llm.fast_reasoning_effort,
                "budget": settings.budget.model_dump(),
                "hint_mode": settings.hint_mode,
                "corpus_version": settings.corpus_version,
            },
            sort_keys=True,
        )
        self.state.manifest.run_id = self.logger.run_id
        self.state.manifest.solver_mode = settings.budget.solver_mode
        self.state.manifest.config_digest = hashlib.sha256(cfg_blob.encode("utf-8")).hexdigest()[:16]
        self.state.manifest.corpus_version = settings.corpus_version
        self.state.manifest.timezone = "UTC"
        self.state.manifest.git_commit = self._detect_git_commit()
        self.state.manifest.config_summary = {
            "solver_mode": settings.budget.solver_mode,
            "schedule_mode": settings.budget.schedule_mode,
            "max_inflight_requests": self.llm_router.effective_max_inflight,
            "max_concurrent_challenges": settings.budget.max_concurrent_challenges,
            "max_intent_workers": settings.budget.max_intent_workers,
            "bootstrap_max_steps": settings.budget.bootstrap_max_steps,
            "intent_worker_max_steps": settings.budget.intent_worker_max_steps,
            "challenge_max_steps": settings.budget.challenge_max_steps,
            "coverage_round_sec": settings.budget.coverage_round_sec,
            "coverage_continue_on_signal": settings.budget.coverage_continue_on_signal,
            "coverage_max_rounds_if_promising": settings.budget.coverage_max_rounds_if_promising,
            "revisit_yield_cooldown_cycles": settings.budget.revisit_yield_cooldown_cycles,
            "container_ttl_guard_sec": settings.budget.container_ttl_guard_sec,
            "stick_until_solved_in_coverage": settings.budget.stick_until_solved_in_coverage,
            "stick_round_sec": settings.budget.stick_round_sec,
            "continuous_max_steps_per_slice": settings.budget.continuous_max_steps_per_slice,
            "hot_boost_effort_switch_enabled": settings.budget.hot_boost_effort_switch_enabled,
            "hot_boost_max_steps": settings.budget.hot_boost_max_steps,
            "hot_boost_effort": settings.budget.hot_boost_effort,
            "hot_boost_max_per_challenge": settings.budget.hot_boost_max_per_challenge,
            "hot_boost_cooldown_steps": settings.budget.hot_boost_cooldown_steps,
            "reasoner_reasoning_effort": settings.budget.reasoner_reasoning_effort,
            "supervisor_reasoning_effort": settings.budget.supervisor_reasoning_effort,
            "worker_reasoning_effort": settings.budget.worker_reasoning_effort,
            "tool_parallelism": settings.budget.tool_parallelism,
            "obs_mask_min_chars": settings.budget.obs_mask_min_chars,
            "obs_mask_keep_recent_turns": settings.budget.obs_mask_keep_recent_turns,
            "offpeak_mode": settings.offpeak_mode,
            "hint_mode": settings.hint_mode,
            "enable_docs_search": settings.enable_docs_search,
            "enable_advisor_review": settings.enable_advisor_review,
            "fast_model": settings.llm.fast_model,
            "fast_reasoning_effort": settings.llm.fast_reasoning_effort,
        }

        if self.llm_router.on_receipt is None:
            self.llm_router.on_receipt = self.evidence_store.record_receipt
        if getattr(self.llm_router, "on_gateway_event", None) is None:
            self.llm_router.on_gateway_event = (
                lambda ev_type, ev_data: self.logger.log_event(ev_type, data=ev_data)
            )

        self.solver = SolverLoop(
            settings=self.settings,
            adapter=self.adapter,
            llm_router=self.llm_router,
            tools=self.tools,
            budget=self.state.budget,
            evolution=self.evolution,
            checkpoints=self.checkpoints,
            logger=self.logger,
            evidence_store=self.evidence_store,
            prompt_fence_nonce=self.state.prompt_fence_nonce,
            reset_used_challenge_ids=self.state.reset_used_challenge_ids,
        )

    @staticmethod
    def _detect_git_commit() -> str:
        try:
            res = subprocess.run(
                ["git", "rev-parse", "--short", "HEAD"],
                cwd=str(Path(__file__).resolve().parent.parent.parent),
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if res.returncode == 0:
                return res.stdout.strip()[:16]
        except Exception:
            pass
        return os.environ.get("TIHU_GIT_COMMIT", "").strip()[:16]

    def _refresh_manifest_observability(self) -> None:
        """Aggregate v0.8.2 run-level, RAG, and per-challenge observability metrics into RunManifest."""
        manifest = self.state.manifest
        manifest.solver_mode = self.settings.budget.solver_mode
        manifest.total_llm_calls = len(self.state.budget.ledger.receipts)

        total_sessions = 0
        total_starts = 0
        total_hints = 0
        auto_rag_triggers = 0
        auto_rag_total_hits = 0
        tool_search_docs_calls = 0
        tool_search_docs_zero_hits = 0
        unique_docs: set[str] = set()
        per_summary: dict[str, dict[str, Any]] = {}

        all_cids = sorted(
            set(manifest.task_coverage.keys()) | set(self.state.budget.challenges.keys())
        )
        for cid in all_cids:
            cov = manifest.task_coverage.get(cid)
            cstats = self.state.budget.challenges.get(cid)
            cp = self.inspect_challenge_checkpoint(cid)
            starts = self._effective_confirmed_starts(cov)
            total_starts += starts
            if cp is not None:
                sessions = max(
                    int(getattr(cp, "sessions_used", 0) or 0),
                    int(cp.chap_epoch) if starts > 0 else 0,
                )
                flags_cnt = _bb_effective_correct_flags(cp.blackboard)
                total_flags_cnt = _bb_effective_total_flags(cp.blackboard)
                hints_cnt = len(cp.blackboard.unlocked_hints)
                auto_rag_triggers += int(getattr(cp, "auto_rag_triggers", 0) or 0)
                auto_rag_total_hits += int(getattr(cp, "auto_rag_total_hits", 0) or 0)
                tool_search_docs_calls += int(getattr(cp, "tool_search_docs_calls", 0) or 0)
                tool_search_docs_zero_hits += int(getattr(cp, "tool_search_docs_zero_hits", 0) or 0)
                for did in getattr(cp, "served_rag_doc_ids", []) or []:
                    if did:
                        base_did = str(did).split("#", 1)[0].strip()
                        if base_did:
                            unique_docs.add(base_did)
                for did in getattr(cp, "injected_rag_doc_ids", []) or []:
                    if did:
                        base_did = str(did).split("#", 1)[0].strip()
                        if base_did:
                            unique_docs.add(base_did)
            else:
                sessions = 0
                flags_cnt = 0
                total_flags_cnt = 1
                hints_cnt = 0
            total_sessions += sessions
            total_hints += hints_cnt
            per_summary[cid] = {
                "starts": starts,
                "steps": int(cstats.steps_used) if cstats is not None else 0,
                "sessions": sessions,
                "flags": flags_cnt,
                "total_flags": total_flags_cnt,
                "cost_usd": round(float(cstats.cost_usd), 6) if cstats is not None else 0.0,
                "category": self.state.challenge_categories.get(cid, "unknown"),
                "stop_reason": (cov.absence_reason if cov is not None else None) or "",
                "result_state": (cov.result_state if cov is not None else "not_started"),
                "slice_count": int(self.state.slice_count.get(cid, 0)),
            }

        manifest.total_sessions = total_sessions
        manifest.total_container_starts = total_starts
        manifest.total_hints_unlocked = total_hints
        manifest.rag_metrics = {
            "auto_rag_triggers": auto_rag_triggers,
            "auto_rag_total_hits": auto_rag_total_hits,
            "tool_search_docs_calls": tool_search_docs_calls,
            "tool_search_docs_zero_hits": tool_search_docs_zero_hits,
            "unique_doc_ids_served": len(unique_docs),
        }
        manifest.per_challenge_summary = per_summary

    def save_global_state(self) -> None:
        self.state.budget.checkpoint_clock()
        reg = getattr(self.adapter, "resource_registry", None)
        if reg is not None:
            self.state.manifest.pending_reconcile = list(reg.pending_reconcile)
        self._refresh_manifest_observability()
        self.state.manifest.observed_until = datetime.now(timezone.utc).isoformat()
        self.state.manifest.last_event_seq = max(self.state.manifest.last_event_seq, self.logger.last_seq)
        self.checkpoints.save_global_state(self.state)
        save_json_atomic(self.checkpoints.checkpoints_dir / "run_manifest.json", self.state.manifest)

    @staticmethod
    def _effective_confirmed_starts(cov: TaskCoverage | None) -> int:
        if cov is None:
            return 0
        if cov.confirmed_start_count > 0:
            return cov.confirmed_start_count
        # Preserve legacy unit-test fixtures that construct TaskCoverage(start_count=1) directly
        if cov.dispatch_count == 0 and cov.start_count > 0:
            return cov.start_count
        return 0

    def _is_zero_signal_challenge(self, challenge: ChallengeSpec) -> bool:
        """Identify challenges already covered once yet showing zero interactive breakthrough."""
        cov = self.state.manifest.task_coverage.get(challenge.challenge_id)
        if self._effective_confirmed_starts(cov) < 1:
            return False
        cp = self.inspect_challenge_checkpoint(challenge.challenge_id)
        if cp is None:
            return int(getattr(challenge, "correct_flags", 0) or 0) <= 0
        bb = cp.blackboard
        if _bb_effective_correct_flags(bb) > 0 or int(getattr(challenge, "correct_flags", 0) or 0) > 0:
            return False
        if any(s.cookies or s.headers for s in bb.auth_sessions.values()):
            return False
        if bb.candidate_only():
            return False
        if any(n.status == "exploited" for n in bb.attack_surface.values()):
            return False
        for f in bb.verified_only():
            if not (f.evidence_refs and all("pre_recon" in r for r in f.evidence_refs)):
                return False
        return True

    def _challenge_signal_score(self, challenge: ChallengeSpec) -> tuple[int, int, int, int, int, int]:
        """Compute priority tuple from Blackboard progress for Revisit / Closing stages."""
        cp = self.inspect_challenge_checkpoint(challenge.challenge_id)
        cstats = self.state.budget.get_challenge_stats(challenge.challenge_id)
        spec_correct = max(0, int(getattr(challenge, "correct_flags", 0) or 0))
        if cp is None:
            return (spec_correct, 0, 0, 0, -cstats.steps_used, challenge.points)
        bb = cp.blackboard
        interactive_verified = sum(
            1
            for f in bb.verified_only()
            if not (f.evidence_refs and all("pre_recon" in r for r in f.evidence_refs))
        )
        exploited_cnt = sum(1 for n in bb.attack_surface.values() if n.status == "exploited")
        session_cnt = sum(1 for s in bb.auth_sessions.values() if s.cookies or s.headers)
        promising_flag = 0 if self._is_zero_signal_challenge(challenge) else 1
        return (
            max(spec_correct, _bb_effective_correct_flags(bb)),
            interactive_verified + exploited_cnt,
            len(bb.candidate_only()) + session_cnt,
            promising_flag,
            -cstats.steps_used,
            challenge.points,
        )

    def _determine_macro_stage(self, runnable: list[ChallengeSpec]) -> MacroStage:
        """Select 3-stage real-clock strategy: coverage -> revisit -> closing."""
        total_sec = max(1.0, self.settings.budget.session_hours * 3600.0)
        elapsed_ratio = self.state.budget.effective_elapsed_sec() / total_sec
        remaining_ratio = max(0.0, 1.0 - elapsed_ratio)
        if remaining_ratio <= self.settings.budget.closing_phase_ratio:
            return "closing"
        for ch in runnable:
            cov = self.state.manifest.task_coverage.get(ch.challenge_id)
            if self._effective_confirmed_starts(cov) == 0:
                return "coverage"
        return "revisit"

    def _rank_challenges(
        self,
        challenges: list[ChallengeSpec],
        phase: SchedulePhase,
        stalled_ids: set[str],
        scouted_ids: set[str],
        solved_ids: set[str] | None = None,
        *,
        macro_stage: MacroStage | None = None,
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

        if macro_stage == "coverage":
            runnable.sort(
                key=lambda c: (
                    1 if self.state.circuit_revive_counts.get(c.challenge_id, 0) > 0 else 0,
                    0 if self._effective_confirmed_starts(self.state.manifest.task_coverage.get(c.challenge_id)) == 0 else 1,
                    1 if c.challenge_id in scouted_ids else 0,
                    diff_rank.get(c.difficulty, 1),
                    self.state.budget.get_challenge_stats(c.challenge_id).steps_used,
                    -c.points,
                )
            )
            return runnable
        if macro_stage == "revisit":
            def _revisit_key(c: ChallengeSpec) -> tuple[int, int, int, int, int, int, int, int, int]:
                cid = c.challenge_id
                sig = self._challenge_signal_score(c)
                cp_r = self.inspect_challenge_checkpoint(cid)
                bb_r = cp_r.blackboard if cp_r is not None else None
                eff_correct = max(sig[0], _bb_effective_correct_flags(bb_r))
                eff_total = _bb_effective_total_flags(bb_r, c.total_flags)
                is_partial_multi = 1 if (eff_total > 1 and 0 < eff_correct < eff_total) else 0
                raw_slices = self.state.slice_count.get(cid, 0)
                # Partial multi-flag tasks get a 1-slice priority bonus while still decaying fairly
                effective_slices = max(0, raw_slices - is_partial_multi)
                revive_priority = 0 if self.state.circuit_revive_counts.get(cid, 0) > 0 else 1
                return (
                    revive_priority,
                    -effective_slices,
                    is_partial_multi,
                    *sig,
                )

            runnable.sort(key=_revisit_key, reverse=True)
            return runnable
        if macro_stage == "closing":
            # In closing phase, focus on targets showing partial progress / high verified density
            promising = [
                c for c in runnable
                if self._challenge_signal_score(c)[:3] > (0, 0, 0)
            ]
            pool = promising or runnable

            def _closing_key(c: ChallengeSpec) -> tuple[int, int, int, int, int, int, int, int, int]:
                cid = c.challenge_id
                sig = self._challenge_signal_score(c)
                cp_c = self.inspect_challenge_checkpoint(cid)
                bb_c = cp_c.blackboard if cp_c is not None else None
                eff_correct = max(sig[0], _bb_effective_correct_flags(bb_c))
                eff_total = _bb_effective_total_flags(bb_c, c.total_flags)
                is_partial_multi = 1 if (eff_total > 1 and 0 < eff_correct < eff_total) else 0
                raw_slices = self.state.slice_count.get(cid, 0)
                effective_slices = max(0, raw_slices - is_partial_multi)
                revive_priority = 0 if self.state.circuit_revive_counts.get(cid, 0) > 0 else 1
                return (
                    revive_priority,
                    is_partial_multi,
                    -effective_slices,
                    *sig,
                )

            pool.sort(key=_closing_key, reverse=True)
            return pool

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

    def register_container_ips(self, cid: str, urls_or_ips: Any) -> set[str]:
        """Extract and register active non-loopback IPv4 literals owned by challenge `cid`."""
        ips = _extract_ipv4_literals_from_item(urls_or_ips)
        if not ips:
            return set(self.active_container_ips.get(cid, set()))
        cur = self.active_container_ips.setdefault(cid, set())
        cur.update(ips)
        return set(cur)

    def unregister_container_ips(self, cid: str) -> None:
        """Remove registered active container IPs for challenge `cid`."""
        self.active_container_ips.pop(cid, None)

    def get_peer_blocked_ips(self, cid: str) -> set[str]:
        """Return IPs belonging to OTHER active challenges minus own IPs and loopbacks."""
        own_ips = self.active_container_ips.get(cid, set())
        blocked: set[str] = set()
        for other_cid, ips in self.active_container_ips.items():
            if other_cid == cid:
                continue
            blocked.update(ips)
        blocked.difference_update(own_ips)
        blocked.difference_update(_LOOPBACK_IPS)
        return blocked

    def _has_recent_partial_multi_progress(self, cid: str) -> bool:
        """True if fewer than 2 slices recorded or any of the last 2 slices made progress."""
        hist = self.state.recent_slice_progress.get(cid) or []
        if len(hist) < 2:
            return True
        return any(hist[-2:])

    def _local_session_timeout_enabled(self) -> bool:
        fn = getattr(self.settings.budget, "local_session_timeout_enabled", None)
        if callable(fn):
            return bool(fn())
        return self.settings.budget.schedule_mode != "single_challenge_stream"

    def _allocated_duration_for_stage(
        self,
        cov: TaskCoverage,
        macro_stage: MacroStage,
        *,
        challenge: ChallengeSpec | None = None,
        is_small_suite: bool = False,
        runnable_count: int = 1,
        effective_concurrency: int = 1,
    ) -> float:
        if self.settings.budget.schedule_mode == "single_challenge_stream" or is_small_suite:
            if self.settings.budget.schedule_mode == "single_challenge_stream" and not self._local_session_timeout_enabled():
                if challenge is not None and isinstance(challenge.metadata, dict):
                    rem_meta = challenge.metadata.get("remaining_sec")
                    if rem_meta is not None:
                        try:
                            val = float(rem_meta)
                            if val > 0.0:
                                return max(30.0, val)
                        except (TypeError, ValueError):
                            pass
                return 86400.0
            rem_session_sec = max(
                30.0,
                (self.settings.budget.session_hours * 3600.0) - self.state.budget.effective_elapsed_sec(),
            )
            if self.settings.budget.schedule_mode == "single_challenge_stream":
                return rem_session_sec
            active_slots = max(1, min(max(1, int(effective_concurrency)), max(1, int(runnable_count))))
            if runnable_count <= active_slots:
                return rem_session_sec
            wave_slice = (rem_session_sec * active_slots) / max(1, int(runnable_count)) * 0.6
            return max(
                float(self.settings.budget.coverage_round_sec),
                min(1800.0, wave_slice),
            )
        escalate = self.settings.budget.revisit_round_escalate_sec or [900.0, 1800.0]
        ttl_guard = float(self.settings.budget.container_ttl_guard_sec or 0.0)
        if macro_stage == "coverage":
            if self.settings.budget.solver_mode == "continuous":
                cov_base = max(
                    float(self.settings.budget.coverage_round_sec),
                    float(self.settings.budget.stick_round_sec),
                )
            else:
                cov_base = float(self.settings.budget.coverage_round_sec)
            if ttl_guard > 0:
                cov_base = min(cov_base, ttl_guard)
            return max(5.0, cov_base)
        if macro_stage == "closing":
            closing_base = max(5.0, float(escalate[-1]))
            if ttl_guard > 0:
                closing_base = min(closing_base, ttl_guard)
            return closing_base
        revisit_idx = max(0, self._effective_confirmed_starts(cov) - 1)
        is_partial_multi = False
        if challenge is not None:
            cp_dur = self.inspect_challenge_checkpoint(challenge.challenge_id)
            bb_dur = cp_dur.blackboard if cp_dur is not None else None
            eff_correct_d = max(
                int(getattr(challenge, "correct_flags", 0) or 0),
                _bb_effective_correct_flags(bb_dur),
            )
            eff_total_d = _bb_effective_total_flags(bb_dur, challenge.total_flags)
            is_partial_multi = (
                eff_total_d > 1
                and 0 < eff_correct_d < eff_total_d
                and self._has_recent_partial_multi_progress(challenge.challenge_id)
            )
        base_dur = max(5.0, float(escalate[min(revisit_idx, len(escalate) - 1)]))
        if is_partial_multi:
            partial_cap = (
                max(60.0, ttl_guard - 60.0)
                if ttl_guard > 0
                else max(base_dur, 1500.0)
            )
            base_dur = max(base_dur, partial_cap)
        if ttl_guard > 0:
            base_dur = min(base_dur, ttl_guard)
        if challenge is not None and self._is_zero_signal_challenge(challenge):
            return max(5.0, min(base_dur, float(self.settings.budget.zero_signal_revisit_sec)))
        return base_dur

    @staticmethod
    def _now_wall_ts() -> float:
        wall_fn = getattr(time, "time", None)
        if callable(wall_fn):
            return float(wall_fn())
        return datetime.now(timezone.utc).timestamp()

    @staticmethod
    def _is_global_or_reservation_budget_reason(reason: str | None) -> bool:
        r = (reason or "").lower()
        return (
            ("global_" in r)
            or ("_reservation_exceeded" in r)
            or ("session_time_limit" in r)
            or ("session_deadline" in r)
        )

    @staticmethod
    def _is_rapid_stop_yield_reason(reason: str | None) -> bool:
        r = (reason or "").lower()
        return ("continuous_model_stopped" in r) or ("repetitive_dead_end_yield" in r)

    def _revisit_wall_clock_cooldown_sec(self) -> float:
        raw = getattr(
            self.settings.budget,
            "revisit_wall_clock_cooldown_sec",
            self.DEFAULT_REVISIT_WALL_CLOCK_COOLDOWN_SEC,
        )
        try:
            val = float(raw)
        except (TypeError, ValueError):
            val = self.DEFAULT_REVISIT_WALL_CLOCK_COOLDOWN_SEC
        return max(0.0, val)

    async def _maybe_distill(self, challenge: ChallengeSpec, outcome: SolveOutcome) -> None:
        if outcome.reason == "already_solved_in_checkpoint":
            return
        if outcome.status == "budget_paused" and self._is_global_or_reservation_budget_reason(outcome.reason):
            return
        # On Aliyun stream mode, defer solved post-mortem distillation to the free wait-window evolution
        if (
            self.settings.platform_adapter == "aliyun"
            and self.settings.budget.schedule_mode == "single_challenge_stream"
            and bool(getattr(self.settings.budget, "stream_wait_evolution_enabled", True))
            and outcome.solved
        ):
            return
        if outcome.solved or outcome.status in ("circuit_broken", "budget_paused"):
            if challenge.challenge_id not in self.state.distilled_ids or outcome.solved:
                try:
                    await self.evolution.distill_experience(
                        challenge=challenge,
                        blackboard=outcome.blackboard,
                        solved=outcome.solved,
                        corpus_version=self.settings.corpus_version,
                        llm_router=self.llm_router,
                        budget=self.state.budget,
                        logger=self.logger,
                        outcome_status=outcome.status,
                        outcome_reason=outcome.reason,
                    )
                    if challenge.challenge_id not in self.state.distilled_ids:
                        self.state.distilled_ids.append(challenge.challenge_id)
                except Exception as exc:
                    self.logger.log_event(
                        "post_mortem_error",
                        challenge_id=challenge.challenge_id,
                        data={"error": f"{type(exc).__name__}: {str(exc)[:200]}"},
                    )

    def _record_hot_lease_metric(self, key: str, delta: int = 1) -> None:
        if not hasattr(self, "_hot_lease_telemetry") or not isinstance(self._hot_lease_telemetry, dict):
            self._hot_lease_telemetry = {
                "lease_reused": 0,
                "close_avoided": 0,
                "forced_ttl": 0,
                "adapter_close_called": 0,
                "recovery_calls": 0,
            }
        self._hot_lease_telemetry[key] = int(self._hot_lease_telemetry.get(key, 0) or 0) + int(delta)

    def get_hot_lease_telemetry(self) -> dict[str, int]:
        tel = getattr(self, "_hot_lease_telemetry", None)
        if not isinstance(tel, dict):
            return {
                "lease_reused": 0,
                "close_avoided": 0,
                "forced_ttl": 0,
                "adapter_close_called": 0,
                "recovery_calls": 0,
            }
        return {k: int(v or 0) for k, v in tel.items()}

    def can_retain_hot_lease(self, challenge_id: str, reason: str = "") -> tuple[bool, str]:
        """Check real slot quota & challenge value before retaining a warm container lease (WP-D2)."""
        cid = str(challenge_id or "").strip()
        if not cid:
            return False, "empty_challenge_id"
        if not bool(getattr(self.settings.budget, "hot_instance_lease_enabled", True)):
            return False, "hot_lease_disabled"
        stream_mode = self.settings.budget.schedule_mode == "single_challenge_stream"
        max_slots = 1 if stream_mode else min(3, max(1, int(self.settings.budget.max_concurrent_challenges)))
        now_mono = time.monotonic()
        # Prune expired lease entries locally (actual close happens on release/reap)
        active_other_leases = sum(
            1
            for k, v in self._hot_leased_challenges.items()
            if k != cid and float(v.get("expires_mono", 0.0) or 0.0) > now_mono
        )
        running_other = sum(
            1
            for k, cov in self.state.manifest.task_coverage.items()
            if k != cid and getattr(cov, "result_state", "") == "running"
        )
        if (running_other + active_other_leases + 1) > max_slots:
            return False, f"slot_quota_full:{running_other}+{active_other_leases}>={max_slots}"

        free_after_retain = max_slots - (running_other + active_other_leases + 1)
        if free_after_retain >= 1:
            # Concurrency headroom exists for other unvisited/pending challenges to run while keeping this container warm
            return True, f"slot_quota_headroom:free={free_after_retain}"

        # Last slot (free_after_retain == 0): only yield if a runnable competitor actually needs this slot now
        now_ts = self._now_wall_ts() if hasattr(self, "_now_wall_ts") else time.time()
        next_seq = int(getattr(self.state, "dispatch_seq", 0) or 0) + 1
        for k, cov in self.state.manifest.task_coverage.items():
            if k == cid:
                continue
            if k in self.state.solved_ids or k in self.state.terminal_failed_ids or k in self.state.stalled_ids:
                continue
            if getattr(cov, "result_state", "") == "running":
                continue
            if k in self._hot_leased_challenges:
                continue
            if next_seq < self.state.transient_cooldown_until_cycle.get(k, 0):
                continue
            if now_ts < self.state.revisit_cooldown_until_ts.get(k, 0.0):
                continue
            if next_seq < self.state.revisit_cooldown_until_cycle.get(k, 0):
                continue
            return False, f"last_slot_needed_by_competitor:{k}"
        return True, "slot_available_no_waiting_competitor"

    async def _release_hot_lease(self, challenge_id: str, *, reason: str = "") -> bool:
        """Explicitly close a hot-leased container (respecting resource_registry/owner_proof_ref)."""
        cid = str(challenge_id or "").strip()
        meta = self._hot_leased_challenges.pop(cid, None)
        if meta is None:
            return False
        reg = getattr(self.adapter, "resource_registry", None)
        run_id = getattr(self.adapter, "run_id", self.logger.run_id)
        if reg is not None and reg.get_active_for_task(run_id, cid) is None:
            return False
        forced_ttl = "ttl" in str(reason or "").lower()
        try:
            await asyncio.wait_for(self.adapter.close_challenge(cid), timeout=5.0)
            self._record_hot_lease_metric("adapter_close_called", 1)
            if forced_ttl:
                self._record_hot_lease_metric("forced_ttl", 1)
            # Keep checkpoint consistent with closed container so next slice starts cleanly
            cp_mgr = getattr(self, "checkpoints", None)
            if cp_mgr is not None:
                try:
                    cp_closed = cp_mgr.load_challenge_state(cid, ChallengeCheckpoint)
                    if cp_closed is not None and cp_closed.instance_started:
                        cp_closed.instance_started = False
                        cp_closed.hot_lease_active = False
                        cp_closed.hot_lease_expires_mono = 0.0
                        cp_closed.container_started_mono = None
                        cp_mgr.save_challenge_state(cid, cp_closed)
                except Exception:
                    pass
            self.logger.log_event(
                "hot_lease_released",
                challenge_id=cid,
                data={
                    "reason": reason[:120],
                    "generation": meta.get("generation", 0),
                    "forced_ttl": forced_ttl,
                    "adapter_close_called": True,
                },
            )
            return True
        except Exception as exc:
            self.logger.log_event(
                "hot_lease_release_warn",
                challenge_id=cid,
                data={
                    "reason": reason[:120],
                    "forced_ttl": forced_ttl,
                    "error": f"{type(exc).__name__}: {str(exc)[:160]}",
                },
            )
            return False
        finally:
            self.unregister_container_ips(cid)

    async def _reap_expired_hot_leases(self) -> list[str]:
        now_mono = time.monotonic()
        expired = [
            cid
            for cid, meta in list(self._hot_leased_challenges.items())
            if float(meta.get("expires_mono", 0.0) or 0.0) <= now_mono
        ]
        reaped: list[str] = []
        for cid in expired:
            if await self._release_hot_lease(cid, reason="hot_lease_ttl_expired"):
                reaped.append(cid)
        return reaped

    async def _ensure_slot_capacity_for_dispatch(
        self,
        incoming_cid: str,
        *,
        active_cids: set[str],
        max_slots: int,
    ) -> list[str]:
        """Reap expired leases and evict lowest-value hot lease only if slot quota is full."""
        await self._reap_expired_hot_leases()
        if incoming_cid in self._hot_leased_challenges:
            return []
        evicted: list[str] = []
        while (len(active_cids) + len(self._hot_leased_challenges) + 1) > max(1, int(max_slots)):
            candidates = [
                (k, v)
                for k, v in self._hot_leased_challenges.items()
                if k != incoming_cid and k not in active_cids
            ]
            if not candidates:
                break
            candidates.sort(
                key=lambda kv: (
                    int(kv[1].get("remaining_flags", 1) or 1),
                    float(kv[1].get("expires_mono", 0.0) or 0.0),
                    kv[0],
                )
            )
            evict_cid = candidates[0][0]
            if await self._release_hot_lease(evict_cid, reason=f"slot_preempted_for:{incoming_cid}"):
                evicted.append(evict_cid)
            else:
                break
        return evicted

    async def _cleanup_owned_active_resources(self) -> None:
        """Guarantee owned active containers are cleanly released concurrently within SIGTERM window."""
        for cid in list(self._hot_leased_challenges.keys()):
            await self._release_hot_lease(cid, reason="orchestrator_shutdown")
        reg = getattr(self.adapter, "resource_registry", None)
        run_id = getattr(self.adapter, "run_id", self.logger.run_id)
        if reg is None:
            return
        task_ids = [rec.scope.task_id for rec in reg.find_reclaimable_owned(run_id)]
        if not task_ids:
            return

        async def _close_one(task_id: str) -> None:
            try:
                await asyncio.wait_for(self.adapter.close_challenge(task_id), timeout=5.0)
            except Exception:
                pass
            finally:
                self.unregister_container_ips(task_id)

        await asyncio.gather(*(_close_one(tid) for tid in task_ids), return_exceptions=True)

    @staticmethod
    def _is_concurrency_slot_limit_error(exc: PlatformAPIError) -> bool:
        if exc.status_code != 409:
            return False
        blob = f"{exc.code} {exc.api_message}".lower()
        return any(
            k in blob for k in ("invalid_state", "concurrent", "concurrency", "slot", "limit", "max_active")
        )

    async def run(
        self,
        *,
        max_cycles: int | None = None,
        stop_event: asyncio.Event | None = None,
    ) -> OrchestratorState:
        """Execute continuous sliding async worker pool with 3-stage real-clock pacing."""
        self.save_global_state()
        state_lock = asyncio.Lock()

        dispatch_seq = int(self.state.dispatch_seq)
        cycles_this_run = 0
        should_stop = False
        stop_reason: str | None = None
        stream_mode = self.settings.budget.schedule_mode == "single_challenge_stream"
        effective_concurrency = (
            1 if stream_mode else max(1, int(self.settings.budget.max_concurrent_challenges))
        )
        self.state.effective_concurrency = effective_concurrency

        active_tasks: dict[asyncio.Task[None], str] = {}
        active_cids: set[str] = set()
        preempted_for_wave_switch: set[str] = set()
        challenges: list[ChallengeSpec] = []
        need_catalog_refresh = True
        platform_waiting_wave = False
        waiting_logged = False
        logged_loaded = False
        backoff_streak = 0
        stream_list_error_streak = 0
        clean_completions_since_409 = 0
        cancelled_exc: asyncio.CancelledError | None = None
        stream_cost_hold = False
        stream_cost_hold_logged = False
        evolution_task: asyncio.Task[Any] | None = None
        last_outer_sync_mono = time.monotonic()

        async def _cancel_wait_evolution(reason_tag: str) -> None:
            nonlocal evolution_task
            if evolution_task is None:
                return
            if not evolution_task.done():
                evolution_task.cancel()
                try:
                    await evolution_task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    pass
                self.logger.log_event(
                    "wait_window_evolution_preempted",
                    data={"reason": reason_tag},
                )
            else:
                try:
                    await evolution_task
                except Exception:
                    pass
            evolution_task = None

        async def _run_bg_wait_evolution(evo_spec: ChallengeSpec) -> None:
            cp_evo = self.inspect_challenge_checkpoint(evo_spec.challenge_id)
            if cp_evo is None:
                return
            sdir = self.settings.ensure_challenge_workspace(evo_spec.challenge_id)
            try:
                res_evo = await self.evolution.run_wait_window_evolution(
                    challenge=evo_spec,
                    blackboard=cp_evo.blackboard,
                    solved=True,
                    solve_scripts_dir=sdir,
                    corpus_version=self.settings.corpus_version,
                    llm_router=self.llm_router,
                    budget=self.state.budget,
                    logger=self.logger,
                    max_calls=int(getattr(self.settings.budget, "stream_wait_evolution_max_calls", 2) or 2),
                    max_cost_usd=float(
                        getattr(self.settings.budget, "stream_wait_evolution_max_cost_usd", 0.05) or 0.05
                    ),
                )
                evo_cost = float(res_evo.get("cost_usd", 0.0) or 0.0)
                async with state_lock:
                    self.state.manifest.wait_window_evolution_cost_usd = round(
                        float(self.state.manifest.wait_window_evolution_cost_usd) + evo_cost, 8
                    )
                    if evo_spec.challenge_id not in self.state.distilled_ids:
                        self.state.distilled_ids.append(evo_spec.challenge_id)
                    self.save_global_state()
                self.logger.log_event(
                    "wait_window_evolution_completed",
                    challenge_id=evo_spec.challenge_id,
                    data={
                        "cost_usd": evo_cost,
                        "promoted_scripts": res_evo.get("promoted_scripts", []),
                        "card_saved": res_evo.get("card") is not None,
                    },
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.logger.log_event(
                    "wait_window_evolution_warning",
                    challenge_id=evo_spec.challenge_id,
                    data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
                )

        # A2: Optional stream startup checkin with bounded retries (never crashes stream startup)
        if stream_mode:
            checkin_fn = getattr(self.adapter, "checkin", None)
            if callable(checkin_fn):
                for chk_attempt in range(1, 4):
                    try:
                        chk_res = await checkin_fn()
                        self.logger.log_event(
                            "stream_checkin_ok",
                            data={"attempt": chk_attempt, "info": str(chk_res)[:160]},
                        )
                        break
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        self.logger.log_event(
                            "stream_checkin_warning",
                            data={
                                "attempt": chk_attempt,
                                "error": f"{type(exc).__name__}: {str(exc)[:180]}",
                            },
                        )
                        if chk_attempt < 3:
                            await asyncio.sleep(min(2.0, 0.2 * chk_attempt))

        def _has_idle_competitor(exclude_cid: str) -> bool:
            if stream_mode:
                return False
            next_c = dispatch_seq + 1
            now_ts = self._now_wall_ts()
            for ch_item in challenges:
                if ch_item.solved:
                    continue
                ch_id = ch_item.challenge_id
                if ch_id == exclude_cid:
                    continue
                if (
                    ch_id in self.state.solved_ids
                    or ch_id in self.state.stalled_ids
                    or ch_id in active_cids
                ):
                    continue
                if next_c < self.state.transient_cooldown_until_cycle.get(ch_id, 0):
                    continue
                if now_ts < self.state.revisit_cooldown_until_ts.get(ch_id, 0.0):
                    continue
                return True
            return False

        def _has_uncovered_coverage_competitor(exclude_cid: str) -> bool:
            if stream_mode:
                return False
            next_c = dispatch_seq + 1
            now_ts = self._now_wall_ts()
            for ch_item in challenges:
                if ch_item.solved:
                    continue
                ch_id = ch_item.challenge_id
                if ch_id == exclude_cid:
                    continue
                if (
                    ch_id in self.state.solved_ids
                    or ch_id in self.state.stalled_ids
                    or ch_id in active_cids
                ):
                    continue
                if next_c < self.state.transient_cooldown_until_cycle.get(ch_id, 0):
                    continue
                if now_ts < self.state.revisit_cooldown_until_ts.get(ch_id, 0.0):
                    continue
                cov_other = self.state.manifest.task_coverage.get(ch_id)
                if self._effective_confirmed_starts(cov_other) == 0:
                    return True
            return False

        async def _execute_target(
            target: ChallengeSpec,
            *,
            cycle_seq: int,
            slot_phase: SchedulePhase,
            slot_stage: MacroStage,
            is_small_suite: bool = False,
            runnable_count: int = 1,
            remaining_unsolved_count: int | None = None,
        ) -> None:
            nonlocal effective_concurrency, should_stop, stop_reason, backoff_streak, clean_completions_since_409, stream_cost_hold, stream_cost_hold_logged
            cid = target.challenge_id
            cov = self.state.manifest.task_coverage[cid]

            def _lifecycle_cb(ev_type: str, ok: bool) -> None:
                now_ts = datetime.now(timezone.utc).isoformat()
                if ev_type == "started_confirmed" and ok:
                    cov.confirmed_start_count += 1
                    cov.close_confirmed = False
                    if cov.first_start is None:
                        cov.first_start = now_ts
                elif ev_type == "closed":
                    cov.close_requested_count += 1
                    if ok:
                        cov.close_confirmed_count += 1
                        cov.close_confirmed = True
                        cov.last_close = now_ts
                    else:
                        cov.close_confirmed = False

            if self.settings.budget.solver_mode == "react":
                slice_limit: int | None = (
                    self.settings.budget.scouting_step_budget if slot_phase == "scouting" else None
                )
                max_dur: float | None = None
                max_rounds: int | None = None
            else:
                max_dur = self._allocated_duration_for_stage(
                    cov,
                    slot_stage,
                    challenge=target,
                    is_small_suite=is_small_suite,
                    runnable_count=runnable_count,
                    effective_concurrency=effective_concurrency,
                )
                if stream_mode or is_small_suite:
                    max_rounds = None
                elif slot_stage == "coverage":
                    max_rounds = (
                        self.settings.budget.coverage_max_rounds_if_promising
                        if self.settings.budget.coverage_continue_on_signal
                        else 1
                    )
                else:
                    max_rounds = None
                slice_limit = None

            def _category_refined_cb(refined_cid: str, refined_cat: str) -> None:
                if refined_cat and refined_cat != "unknown":
                    self.state.challenge_categories[refined_cid] = refined_cat
                    if refined_cid == cid:
                        target.category = refined_cat  # type: ignore[assignment]

            # R-1: Pre-register known IPv4 literals for this challenge & expose dynamic callbacks
            initial_ip_sources: list[Any] = [target.target_url]
            if isinstance(target.metadata, dict):
                for meta_k in ("extra_targets", "service_urls", "connection_info"):
                    if meta_k in target.metadata:
                        initial_ip_sources.append(target.metadata[meta_k])
            self.register_container_ips(cid, initial_ip_sources)

            def _on_container_ips_change(ips: set[str], _cid: str = cid) -> None:
                if ips:
                    self.active_container_ips[_cid] = {
                        ip for ip in _extract_ipv4_literals_from_item(ips)
                    }
                else:
                    self.unregister_container_ips(_cid)

            def _peer_blocked_ips_getter(_cid: str = cid) -> set[str]:
                return self.get_peer_blocked_ips(_cid)

            # R-5: Capture baseline progress snapshot before this slice
            cp_before_slice = self.inspect_challenge_checkpoint(cid)
            bb_before_slice = cp_before_slice.blackboard if cp_before_slice is not None else None
            baseline_prog_snap = _bb_progress_snapshot(
                bb_before_slice,
                fallback_correct=int(getattr(target, "correct_flags", 0) or 0),
            )

            try:
                solve_kwargs: dict[str, Any] = {
                    "phase": slot_phase,
                    "max_steps_this_slice": slice_limit,
                    "max_duration_sec": max_dur,
                    "macro_stage": slot_stage,
                    "max_cairn_rounds": max_rounds,
                    "continue_on_signal": self.settings.budget.coverage_continue_on_signal,
                    "is_small_suite": is_small_suite,
                    "remaining_unsolved_count": remaining_unsolved_count,
                    "has_idle_competitor": (lambda _cid=cid: _has_idle_competitor(_cid)),
                    "has_uncovered_coverage": (lambda _cid=cid: _has_uncovered_coverage_competitor(_cid)),
                    "schedule_mode": self.settings.budget.schedule_mode,
                    "on_lifecycle_event": _lifecycle_cb,
                }
                solver_params = inspect.signature(self.solver.solve_challenge).parameters
                if "on_category_refined" in solver_params:
                    solve_kwargs["on_category_refined"] = _category_refined_cb
                if "solved_challenges_count" in solver_params:
                    solve_kwargs["solved_challenges_count"] = len(self.state.solved_ids)
                if "peer_blocked_ips_getter" in solver_params:
                    solve_kwargs["peer_blocked_ips_getter"] = _peer_blocked_ips_getter
                if "on_container_ips_change" in solver_params:
                    solve_kwargs["on_container_ips_change"] = _on_container_ips_change
                if "can_retain_hot_lease" in solver_params:
                    solve_kwargs["can_retain_hot_lease"] = self.can_retain_hot_lease
                outcome = await self.solver.solve_challenge(target, **solve_kwargs)
            except PlatformAPIError as exc:
                if exc.status_code == 404 and exc.code == "task_not_found":
                    async with state_lock:
                        if stream_mode:
                            if cid not in self.state.terminal_failed_ids:
                                self.state.terminal_failed_ids.append(cid)
                            if cid not in self.state.stalled_ids:
                                self.state.stalled_ids.append(cid)
                            cov.result_state = "terminal_failed"
                            cov.absence_reason = f"stream_task_not_found: {exc.api_message}"
                            self.logger.log_event(
                                "stream_task_not_found",
                                challenge_id=cid,
                                data={"error": exc.api_message[:200]},
                            )
                            if self.state.current_challenge_id == cid:
                                self.state.current_challenge_id = None
                        else:
                            stop_reason = f"task_not_found: {exc.api_message}"
                            self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                            cov.result_state = "terminal_failed"
                            cov.absence_reason = stop_reason
                            should_stop = True
                    return

                is_slot_409 = self._is_concurrency_slot_limit_error(exc)
                is_transient = exc.status_code in (409, 429, 500, 502, 503, 504)
                async with state_lock:
                    if is_slot_409:
                        clean_completions_since_409 = 0
                        if effective_concurrency > 1:
                            old_c = effective_concurrency
                            effective_concurrency = max(1, effective_concurrency - 1)
                            self.state.effective_concurrency = effective_concurrency
                            self.logger.log_event(
                                "concurrency_backoff",
                                challenge_id=cid,
                                data={
                                    "old_concurrency": old_c,
                                    "new_concurrency": effective_concurrency,
                                    "code": exc.code,
                                },
                            )
                    self.logger.log_event(
                        "challenge_error",
                        challenge_id=cid,
                        data={
                            "status": exc.status_code,
                            "code": exc.code,
                            "transient": is_transient,
                            "slot_limit_409": is_slot_409,
                            "error": str(exc)[:240],
                        },
                    )
                reg = getattr(self.adapter, "resource_registry", None)
                run_id = getattr(self.adapter, "run_id", self.logger.run_id)
                if reg is None or reg.get_active_for_task(run_id, cid) is not None:
                    cov.close_requested_count += 1
                    try:
                        await self.adapter.close_challenge(cid)
                        cov.close_confirmed_count += 1
                        cov.close_confirmed = True
                        cov.last_close = datetime.now(timezone.utc).isoformat()
                    except Exception:
                        cov.close_confirmed = False
                self.unregister_container_ips(cid)
                async with state_lock:
                    if is_slot_409:
                        c_409 = self.state.slot_409_counts.get(cid, 0) + 1
                        self.state.slot_409_counts[cid] = c_409
                        limit_409 = max(3, self.settings.budget.max_transient_retries)
                        if c_409 >= limit_409:
                            if cid not in self.state.stalled_ids:
                                self.state.stalled_ids.append(cid)
                            cov.result_state = "pending_reconcile"
                            cov.absence_reason = f"repeated_409_slot_conflict ({exc.code})"
                            if stream_mode:
                                self.logger.log_event(
                                    "stream_challenge_stalled_wait_next",
                                    challenge_id=cid,
                                    data={"reason": cov.absence_reason, "result_state": "pending_reconcile"},
                                )
                        else:
                            self.state.transient_cooldown_until_cycle[cid] = max(cycle_seq, dispatch_seq) + 2
                            cov.result_state = "transient_error"
                            cov.absence_reason = f"409_slot_backoff ({exc.code})"
                    else:
                        self._record_challenge_exception(
                            cid,
                            cov=cov,
                            cycle=max(cycle_seq, dispatch_seq),
                            is_transient=is_transient,
                            reason=f"tsecbench_{exc.status_code}_{exc.code}",
                        )
                    if self.state.current_challenge_id == cid:
                        self.state.current_challenge_id = None
                return
            except asyncio.CancelledError:
                async with state_lock:
                    if cid in preempted_for_wave_switch:
                        preempted_for_wave_switch.discard(cid)
                        self.logger.log_event(
                            "stream_preempt_skip_close",
                            challenge_id=cid,
                            data={"reason": "wave_switch_preemption"},
                        )
                    if cov.result_state == "running":
                        cov.result_state = "paused"
                        cov.absence_reason = stop_reason or "cancelled"
                    if self.state.current_challenge_id == cid:
                        self.state.current_challenge_id = None
                raise
            except Exception as exc:
                is_budget_limit_exc = (
                    isinstance(exc, LLMRouterError) and exc.error_category == "budget_limit"
                )
                is_transient = (
                    isinstance(exc, LLMRouterError)
                    and exc.error_category in ("timeout", "http_5xx", "rate_limit", "network_error")
                ) or isinstance(exc, TimeoutError)
                self.logger.log_event(
                    "challenge_budget_limit_exception" if is_budget_limit_exc else "challenge_error",
                    challenge_id=cid,
                    data={
                        "transient": is_transient,
                        "budget_limit": is_budget_limit_exc,
                        "error": f"{type(exc).__name__}: {str(exc)[:240]}",
                        "trace": traceback.format_exc()[-400:],
                    },
                )
                reg = getattr(self.adapter, "resource_registry", None)
                run_id = getattr(self.adapter, "run_id", self.logger.run_id)
                if reg is None or reg.get_active_for_task(run_id, cid) is not None:
                    cov.close_requested_count += 1
                    try:
                        await self.adapter.close_challenge(cid)
                        cov.close_confirmed_count += 1
                        cov.close_confirmed = True
                        cov.last_close = datetime.now(timezone.utc).isoformat()
                    except Exception:
                        cov.close_confirmed = False
                self.unregister_container_ips(cid)
                async with state_lock:
                    if is_budget_limit_exc:
                        reason_str = str(exc) or "budget_limit"
                        if self._is_global_or_reservation_budget_reason(reason_str):
                            if "_reservation_exceeded" in reason_str.lower():
                                cur_cd = self.state.transient_cooldown_until_cycle.get(cid, 0)
                                self.state.transient_cooldown_until_cycle[cid] = max(
                                    cur_cd, max(cycle_seq, dispatch_seq) + 2
                                )
                                cov.result_state = "transient_error"
                            else:
                                cov.result_state = "paused"
                            cov.absence_reason = reason_str[:200]
                            can_global_bp, global_bp_reason = self.state.budget.can_continue_global(
                                self.settings.budget
                            )
                            if not can_global_bp:
                                if (
                                    stream_mode
                                    and bool(
                                        getattr(
                                            self.settings.budget,
                                            "stream_hold_on_global_cost_exhausted",
                                            True,
                                        )
                                    )
                                    and "global_cost" in (global_bp_reason or "").lower()
                                ):
                                    stream_cost_hold = True
                                    if not stream_cost_hold_logged:
                                        stream_cost_hold_logged = True
                                        self.logger.log_event(
                                            "stream_global_cost_hold",
                                            challenge_id=cid,
                                            data={"reason": global_bp_reason},
                                        )
                                else:
                                    stop_reason = stop_reason or global_bp_reason
                                    should_stop = True
                                    self.logger.log_event(
                                        "orchestrator_stop",
                                        challenge_id=cid,
                                        data={"reason": stop_reason},
                                    )
                        else:
                            if cid not in self.state.budget_paused_ids:
                                self.state.budget_paused_ids.append(cid)
                            if cid not in self.state.stalled_ids:
                                self.state.stalled_ids.append(cid)
                            cov.result_state = "budget_paused"
                            cov.absence_reason = reason_str[:200]
                            if stream_mode:
                                self.logger.log_event(
                                    "stream_challenge_stalled_wait_next",
                                    challenge_id=cid,
                                    data={"reason": reason_str[:200], "result_state": "budget_paused"},
                                )
                    else:
                        self._record_challenge_exception(
                            cid,
                            cov=cov,
                            cycle=max(cycle_seq, dispatch_seq),
                            is_transient=is_transient,
                            reason=f"{type(exc).__name__}",
                        )
                    if self.state.current_challenge_id == cid:
                        self.state.current_challenge_id = None
                return
            finally:
                if hasattr(self.adapter, "mark_in_flight"):
                    self.adapter.mark_in_flight(cid, False)  # type: ignore[attr-defined]

            async with state_lock:
                if outcome.blackboard.category and outcome.blackboard.category != "unknown":
                    self.state.challenge_categories[cid] = outcome.blackboard.category
                self.state.slot_409_counts.pop(cid, None)
                if outcome.status != "circuit_broken":
                    backoff_streak = 0
                clean_completions_since_409 += 1
                max_cfg_conc = 1 if stream_mode else max(1, int(self.settings.budget.max_concurrent_challenges))
                if clean_completions_since_409 >= 3 and effective_concurrency < max_cfg_conc:
                    old_c = effective_concurrency
                    effective_concurrency = min(max_cfg_conc, effective_concurrency + 1)
                    clean_completions_since_409 = 0
                    self.state.effective_concurrency = effective_concurrency
                    self.logger.log_event(
                        "concurrency_recovered",
                        challenge_id=cid,
                        data={"old_concurrency": old_c, "new_concurrency": effective_concurrency},
                    )
                # WP-D2: Decouple hot-lease bookkeeping & telemetry from outcome state transition
                if getattr(outcome, "lease_reused", False):
                    self._record_hot_lease_metric("lease_reused", 1)
                if getattr(outcome, "close_avoided", False):
                    self._record_hot_lease_metric("close_avoided", 1)
                if getattr(outcome, "forced_ttl", False):
                    self._record_hot_lease_metric("forced_ttl", 1)
                if getattr(outcome, "adapter_close_called", False):
                    self._record_hot_lease_metric("adapter_close_called", 1)
                rec_calls_out = int(getattr(outcome, "recovery_calls", 0) or 0)
                if rec_calls_out > 0:
                    self._record_hot_lease_metric("recovery_calls", rec_calls_out)

                if outcome.solved:
                    if cid in self._hot_leased_challenges:
                        if getattr(outcome, "adapter_close_called", False) or getattr(outcome, "close_confirmed", None) is True:
                            self._hot_leased_challenges.pop(cid, None)
                        else:
                            await self._release_hot_lease(cid, reason="challenge_solved")
                elif getattr(outcome, "hot_lease_active", False):
                    eff_tot_hl = _bb_effective_total_flags(outcome.blackboard, target.total_flags)
                    eff_cor_hl = _bb_effective_correct_flags(outcome.blackboard)
                    self._hot_leased_challenges[cid] = {
                        "expires_mono": float(
                            getattr(outcome, "hot_lease_expires_mono", 0.0)
                            or (
                                time.monotonic()
                                + float(
                                    getattr(self.settings.budget, "hot_instance_lease_max_duration_sec", 1800.0)
                                    or 1800.0
                                )
                            )
                        ),
                        "generation": int(getattr(outcome.blackboard, "instance_generation", 1) or 1),
                        "remaining_flags": max(0, eff_tot_hl - eff_cor_hl),
                        "total_flags": eff_tot_hl,
                        "reason": str(outcome.reason or "")[:120],
                    }
                elif cid in self._hot_leased_challenges:
                    if getattr(outcome, "adapter_close_called", False) or getattr(outcome, "close_confirmed", None) is True:
                        self._hot_leased_challenges.pop(cid, None)
                    else:
                        await self._release_hot_lease(cid, reason=str(outcome.reason or outcome.status)[:120])

                if outcome.solved:
                    if cid not in self.state.solved_ids:
                        self.state.solved_ids.append(cid)
                    if cid in self.state.stalled_ids:
                        self.state.stalled_ids.remove(cid)
                    self.state.revisit_cooldown_until_cycle.pop(cid, None)
                    self.state.revisit_cooldown_until_ts.pop(cid, None)
                    cov.result_state = "solved"
                    cov.absence_reason = outcome.reason[:200]
                elif outcome.status == "budget_paused":
                    reason_str = outcome.reason or ""
                    if self._is_global_or_reservation_budget_reason(reason_str):
                        if "_reservation_exceeded" in reason_str.lower():
                            self.state.transient_cooldown_until_cycle[cid] = dispatch_seq + 2
                            cov.result_state = "transient_error"
                        else:
                            cov.result_state = "paused"
                        cov.absence_reason = reason_str
                        can_global_bp, global_bp_reason = self.state.budget.can_continue_global(self.settings.budget)
                        if not can_global_bp:
                            if (
                                stream_mode
                                and bool(
                                    getattr(
                                        self.settings.budget,
                                        "stream_hold_on_global_cost_exhausted",
                                        True,
                                    )
                                )
                                and "global_cost" in (global_bp_reason or "").lower()
                            ):
                                stream_cost_hold = True
                                if not stream_cost_hold_logged:
                                    stream_cost_hold_logged = True
                                    self.logger.log_event(
                                        "stream_global_cost_hold",
                                        challenge_id=cid,
                                        data={"reason": global_bp_reason},
                                    )
                            else:
                                stop_reason = stop_reason or global_bp_reason
                                should_stop = True
                                self.logger.log_event(
                                    "orchestrator_stop",
                                    challenge_id=cid,
                                    data={"reason": stop_reason},
                                )
                    else:
                        if cid not in self.state.budget_paused_ids:
                            self.state.budget_paused_ids.append(cid)
                        if cid not in self.state.stalled_ids:
                            self.state.stalled_ids.append(cid)
                        cov.result_state = "budget_paused"
                        cov.absence_reason = reason_str
                        if stream_mode:
                            self.logger.log_event(
                                "stream_challenge_stalled_wait_next",
                                challenge_id=cid,
                                data={"reason": reason_str[:200], "result_state": "budget_paused"},
                            )
                elif outcome.status == "circuit_broken":
                    rem_sess_cb = (
                        (self.settings.budget.session_hours * 3600.0) - self.state.budget.effective_elapsed_sec()
                        if self._local_session_timeout_enabled()
                        else 86400.0
                    )
                    can_global_cb, global_cb_reason = self.state.budget.can_continue_global(self.settings.budget)
                    revive_cnt = self.state.circuit_revive_counts.get(cid, 0)
                    is_fatal_cb = "reasoner_stopped_or_failed (errors=" in (outcome.reason or "")
                    if stream_mode:
                        # A2: Stream mode disables local rem_sess_cb <= 180s stop by default; caps retries per task & keeps stream alive
                        if (self._local_session_timeout_enabled() and rem_sess_cb <= 180.0) or not can_global_cb:
                            if (
                                not (self._local_session_timeout_enabled() and rem_sess_cb <= 180.0)
                                and bool(getattr(self.settings.budget, "stream_hold_on_global_cost_exhausted", True))
                                and "global_cost" in (global_cb_reason or "").lower()
                            ):
                                stream_cost_hold = True
                                cov.result_state = "paused"
                                cov.absence_reason = f"stream_global_cost_hold: {outcome.reason[:120]}"
                                if not stream_cost_hold_logged:
                                    stream_cost_hold_logged = True
                                    self.logger.log_event(
                                        "stream_global_cost_hold",
                                        challenge_id=cid,
                                        data={"reason": global_cb_reason},
                                    )
                            else:
                                cov.result_state = "paused"
                                cov.absence_reason = f"stream_time_or_budget_exhausted: {outcome.reason[:100]}"
                                stop_reason = stop_reason or (
                                    "session_time_limit"
                                    if (self._local_session_timeout_enabled() and rem_sess_cb <= 180.0)
                                    else (global_cb_reason or "global_budget_exhausted")
                                )
                                should_stop = True
                                self.logger.log_event(
                                    "orchestrator_stop",
                                    challenge_id=cid,
                                    data={"reason": stop_reason},
                                )
                        else:
                            cb_retries = self.state.stream_circuit_retry_counts.get(cid, 0) + 1
                            self.state.stream_circuit_retry_counts[cid] = cb_retries
                            max_cb_retries = max(
                                1, int(getattr(self.settings.budget, "stream_max_circuit_retries", 2) or 2)
                            )
                            if cb_retries > max_cb_retries:
                                if cid not in self.state.circuit_broken_ids:
                                    self.state.circuit_broken_ids.append(cid)
                                if cid not in self.state.stalled_ids:
                                    self.state.stalled_ids.append(cid)
                                cov.result_state = "circuit_broken"
                                cov.absence_reason = (
                                    f"stream_circuit_retries_exhausted ({cb_retries - 1}/{max_cb_retries}): "
                                    f"{outcome.reason[:120]}"
                                )
                                self.logger.log_event(
                                    "stream_challenge_stalled_wait_next",
                                    challenge_id=cid,
                                    data={
                                        "reason": cov.absence_reason,
                                        "result_state": "circuit_broken",
                                        "retries": cb_retries - 1,
                                    },
                                )
                            else:
                                self.state.transient_cooldown_until_cycle[cid] = dispatch_seq + 2
                                cov.result_state = "transient_error"
                                cov.absence_reason = (
                                    f"stream_circuit_retry ({cb_retries}/{max_cb_retries}): {outcome.reason[:140]}"
                                )
                                cp_rev = self.checkpoints.load_challenge_state(cid, ChallengeCheckpoint)
                                if cp_rev is not None:
                                    cp_rev.revive_pending = True
                                    cp_rev.stagnant_rounds = 0
                                    cp_rev.consecutive_reasoner_errors = 0
                                    self.checkpoints.save_challenge_state(cid, cp_rev)
                                self.logger.log_event(
                                    "stream_circuit_retry",
                                    challenge_id=cid,
                                    data={
                                        "dispatch_seq": dispatch_seq,
                                        "until_cycle": dispatch_seq + 2,
                                        "retry": cb_retries,
                                        "max_retries": max_cb_retries,
                                        "reason": outcome.reason[:160],
                                    },
                                )
                    elif not is_fatal_cb and revive_cnt < 1 and rem_sess_cb > 300.0 and can_global_cb:
                        self.state.circuit_revive_counts[cid] = revive_cnt + 1
                        cooldown_cycles = max(4, runnable_count)
                        until_cycle = dispatch_seq + cooldown_cycles
                        self.state.transient_cooldown_until_cycle[cid] = until_cycle
                        cov.result_state = "transient_error"
                        cov.absence_reason = (
                            f"circuit_broken_long_cooldown (revive=1/1, until_cycle={until_cycle}): "
                            f"{outcome.reason[:120]}"
                        )
                        cp_rev = self.checkpoints.load_challenge_state(cid, ChallengeCheckpoint)
                        if cp_rev is not None:
                            cp_rev.revive_pending = True
                            cp_rev.stagnant_rounds = 0
                            self.checkpoints.save_challenge_state(cid, cp_rev)
                        self.logger.log_event(
                            "challenge_circuit_cooldown_revive",
                            challenge_id=cid,
                            data={
                                "revive_count": revive_cnt + 1,
                                "cooldown_cycles": cooldown_cycles,
                                "dispatch_seq": dispatch_seq,
                                "until_cycle": until_cycle,
                                "rem_session_sec": round(rem_sess_cb, 1),
                                "reason": outcome.reason[:160],
                            },
                        )
                    else:
                        if cid not in self.state.circuit_broken_ids:
                            self.state.circuit_broken_ids.append(cid)
                        if cid not in self.state.stalled_ids:
                            self.state.stalled_ids.append(cid)
                        cov.result_state = "circuit_broken"
                        cov.absence_reason = outcome.reason
                else:
                    if (slot_phase == "scouting" or slot_stage == "coverage") and cid not in self.state.scouted_ids:
                        self.state.scouted_ids.append(cid)
                    cov.result_state = "paused"
                    cov.absence_reason = outcome.reason
                    # v0.8.0: Revisit yield cooldown & fair slice rotation (eliminate close -> 1s self-restart)
                    self.state.slice_count[cid] = self.state.slice_count.get(cid, 0) + 1
                    self.state.last_closed_cycle[cid] = dispatch_seq
                    after_prog_snap = _bb_progress_snapshot(
                        outcome.blackboard,
                        fallback_correct=int(getattr(target, "correct_flags", 0) or 0),
                    )
                    slice_had_progress = any(
                        after_prog_snap[i] > baseline_prog_snap[i]
                        for i in range(min(len(after_prog_snap), len(baseline_prog_snap)))
                    )
                    hist_p = list(self.state.recent_slice_progress.get(cid) or [])
                    hist_p.append(slice_had_progress)
                    self.state.recent_slice_progress[cid] = hist_p[-4:]
                    if _bb_effective_correct_flags(outcome.blackboard) > 0 or outcome.blackboard.verified_only():
                        self.state.last_progress_cycle[cid] = dispatch_seq
                    now_ts = self._now_wall_ts()
                    idle_comp_cnt = (
                        0
                        if stream_mode
                        else sum(
                            1
                            for ch_item in challenges
                            if not ch_item.solved
                            and ch_item.challenge_id != cid
                            and ch_item.challenge_id not in self.state.solved_ids
                            and ch_item.challenge_id not in self.state.stalled_ids
                            and ch_item.challenge_id not in active_cids
                            and (dispatch_seq + 1)
                            >= self.state.transient_cooldown_until_cycle.get(ch_item.challenge_id, 0)
                            and now_ts >= self.state.revisit_cooldown_until_ts.get(ch_item.challenge_id, 0.0)
                        )
                    )
                    if (
                        not stream_mode
                        and self.settings.budget.solver_mode in ("cairn", "continuous")
                        and slot_stage in ("revisit", "closing")
                        and self.settings.budget.revisit_yield_cooldown_cycles > 0
                        and idle_comp_cnt > 0
                    ):
                        eff_c_cd = max(
                            int(getattr(target, "correct_flags", 0) or 0),
                            _bb_effective_correct_flags(outcome.blackboard),
                        )
                        eff_t_cd = _bb_effective_total_flags(outcome.blackboard, target.total_flags)
                        is_partial_multi_cd = (
                            eff_t_cd > 1
                            and 0 < eff_c_cd < eff_t_cd
                            and self._has_recent_partial_multi_progress(cid)
                        )
                        if is_partial_multi_cd:
                            applied_cd = 1
                        else:
                            base_cd = max(
                                int(self.settings.budget.revisit_yield_cooldown_cycles),
                                effective_concurrency,
                            )
                            applied_cd = max(1, min(idle_comp_cnt, base_cd))
                        until_revisit = dispatch_seq + applied_cd + 1
                        self.state.revisit_cooldown_until_cycle[cid] = until_revisit
                        self.logger.log_event(
                            "revisit_yield_cooldown_set",
                            challenge_id=cid,
                            data={
                                "dispatch_seq": dispatch_seq,
                                "until_cycle": until_revisit,
                                "applied_cd": applied_cd,
                                "idle_competitors": idle_comp_cnt,
                                "slice_count": self.state.slice_count[cid],
                                "reason": outcome.reason[:120],
                            },
                        )
                    elif idle_comp_cnt == 0 and self._is_rapid_stop_yield_reason(outcome.reason):
                        wall_cd_sec = self._revisit_wall_clock_cooldown_sec()
                        if wall_cd_sec > 0.0:
                            until_ts = max(
                                self.state.revisit_cooldown_until_ts.get(cid, 0.0),
                                now_ts + wall_cd_sec,
                            )
                            self.state.revisit_cooldown_until_ts[cid] = until_ts
                            self.logger.log_event(
                                "revisit_wall_clock_cooldown_set",
                                challenge_id=cid,
                                data={
                                    "dispatch_seq": dispatch_seq,
                                    "cooldown_sec": round(wall_cd_sec, 3),
                                    "until_ts": round(until_ts, 3),
                                    "idle_competitors": 0,
                                    "slice_count": self.state.slice_count[cid],
                                    "reason": outcome.reason[:120],
                                },
                            )
                if self.state.current_challenge_id == cid:
                    self.state.current_challenge_id = None

            await self._maybe_distill(target, outcome)

        try:
            while not should_stop:
                if stop_event is not None and stop_event.is_set():
                    stop_reason = stop_reason or "stop_requested"
                    self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                    should_stop = True
                    break

                # Sole authoritative wall-clock update from RunClock (no concurrent/loop delta double counting)
                self.state.budget.session_elapsed_sec = self.state.budget.effective_elapsed_sec()

                # A1: Detect sandbox freeze-thaw jump without mutating monotonic elapsed_sec
                jumped_top, jump_delta_top = self.state.budget.run_clock.detect_freeze_jump()
                if jumped_top:
                    self.logger.log_event(
                        "sandbox_freeze_resume_detected",
                        data={"jump_sec": round(jump_delta_top, 2), "scope": "orchestrator"},
                    )
                    _reset_poll_streak_safe("orchestrator")
                    for active_cid_rst in list(active_tasks.values()):
                        _reset_poll_streak_safe(active_cid_rst)
                    reset_cli_top = getattr(self.adapter, "reset_client", None)
                    if callable(reset_cli_top):
                        try:
                            await reset_cli_top()
                        except Exception:
                            pass

                can_global, global_reason = self.state.budget.can_continue_global(self.settings.budget)
                if not can_global:
                    if (
                        stream_mode
                        and bool(
                            getattr(self.settings.budget, "stream_hold_on_global_cost_exhausted", True)
                        )
                        and "global_cost" in (global_reason or "").lower()
                    ):
                        stream_cost_hold = True
                        await _cancel_wait_evolution("global_cost_hold")
                        if not stream_cost_hold_logged:
                            stream_cost_hold_logged = True
                            self.logger.log_event(
                                "stream_global_cost_hold",
                                data={"reason": global_reason},
                            )
                        if not active_tasks:
                            if max_cycles is not None and cycles_this_run >= max_cycles:
                                stop_reason = f"max_cycles_reached ({max_cycles})"
                                should_stop = True
                                break
                            stream_done_hold = False
                            try:
                                stream_done_hold = await self.adapter.is_stream_finished()
                            except Exception as exc:
                                self.logger.log_event(
                                    "stream_status_check_warning",
                                    data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
                                )
                            if stream_done_hold:
                                stop_reason = "stream_finished_after_cost_hold"
                                self.logger.log_event(
                                    "orchestrator_stop",
                                    data={"reason": stop_reason, "solved": self.state.solved_ids},
                                )
                                should_stop = True
                                break
                            hold_poll = max(0.01, float(self.settings.budget.stream_poll_interval_sec))
                            if stop_event is not None:
                                try:
                                    await asyncio.wait_for(stop_event.wait(), timeout=hold_poll)
                                    stop_reason = stop_reason or "stop_requested"
                                    self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                                    should_stop = True
                                    break
                                except asyncio.TimeoutError:
                                    pass
                            else:
                                await asyncio.sleep(hold_poll)
                            continue
                    else:
                        stop_reason = global_reason
                        self.logger.log_event("orchestrator_stop", data={"reason": global_reason})
                        should_stop = True
                        break

                if need_catalog_refresh:
                    try:
                        fetched_challenges = await self.adapter.list_challenges()
                        if not isinstance(fetched_challenges, list):
                            raise PlatformAPIError(
                                200,
                                "invalid_payload",
                                f"Expected list from list_challenges(), got {type(fetched_challenges).__name__}",
                                "list_challenges",
                                str(fetched_challenges)[:200],
                            )
                        challenges = fetched_challenges
                        platform_waiting_wave = (
                            await self.adapter.is_waiting_for_next_challenge() if stream_mode else False
                        )
                        stream_list_error_streak = 0
                    except (
                        PlatformAPIError,
                        httpx.HTTPError,
                        OSError,
                        asyncio.TimeoutError,
                        ValueError,
                        RuntimeError,
                    ) as exc:
                        if stream_mode:
                            stream_list_error_streak += 1
                            is_transport_err = (not isinstance(exc, PlatformAPIError)) or (
                                exc.status_code in (408, 429, 500, 502, 503, 504)
                            )
                            if is_transport_err:
                                reset_cli_err = getattr(self.adapter, "reset_client", None)
                                if callable(reset_cli_err):
                                    try:
                                        await reset_cli_err()
                                    except Exception:
                                        pass
                            base_poll = max(0.01, float(self.settings.budget.stream_poll_interval_sec))
                            base_delay = min(30.0, base_poll * (2 ** min(stream_list_error_streak - 1, 3)))
                            retry_delay = base_delay + random.uniform(0.0, 0.25 * base_delay)
                            if self._local_session_timeout_enabled():
                                rem_sess_list = (
                                    self.settings.budget.session_hours * 3600.0
                                ) - self.state.budget.effective_elapsed_sec()
                                retry_delay = min(retry_delay, max(0.01, rem_sess_list))
                            self.logger.log_event(
                                "stream_catalog_refresh_warning",
                                data={
                                    "status_code": getattr(exc, "status_code", None),
                                    "code": getattr(exc, "code", type(exc).__name__),
                                    "message": str(getattr(exc, "api_message", str(exc)))[:200],
                                    "retry_streak": stream_list_error_streak,
                                    "delay_sec": round(retry_delay, 3),
                                },
                            )
                            stream_done_on_err = False
                            try:
                                stream_done_on_err = await self.adapter.is_stream_finished()
                            except Exception:
                                stream_done_on_err = False
                            if stream_done_on_err:
                                await _cancel_wait_evolution("stream_finished")
                                stop_reason = "stream_finished"
                                self.logger.log_event(
                                    "orchestrator_stop",
                                    data={"reason": stop_reason, "solved": self.state.solved_ids},
                                )
                                should_stop = True
                                break
                            if stop_event is not None:
                                try:
                                    await asyncio.wait_for(stop_event.wait(), timeout=retry_delay)
                                    stop_reason = stop_reason or "stop_requested"
                                    self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                                    should_stop = True
                                    break
                                except asyncio.TimeoutError:
                                    pass
                            else:
                                await asyncio.sleep(retry_delay)
                            continue
                        if isinstance(exc, PlatformAPIError) and exc.status_code in (200, 404, 409):
                            stop_reason = f"platform_list_failed ({exc.status_code} {exc.code}): {exc.api_message[:120]}"
                            self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                            should_stop = True
                            break
                        raise
                    need_catalog_refresh = False

                    async with state_lock:
                        for chal in challenges:
                            self.state.challenge_categories[chal.challenge_id] = chal.category
                            cov = self.state.manifest.task_coverage.get(chal.challenge_id)
                            if cov is None:
                                cov = TaskCoverage(run_id=self.state.manifest.run_id, task_id=chal.challenge_id)
                                self.state.manifest.task_coverage[chal.challenge_id] = cov
                            if chal.solved:
                                cov.result_state = "solved"
                                if chal.challenge_id not in self.state.solved_ids:
                                    self.state.solved_ids.append(chal.challenge_id)
                        if stream_mode:
                            self.state.manifest.assigned_count = max(
                                self.state.manifest.assigned_count,
                                len(self.state.manifest.task_coverage),
                            )
                        else:
                            self.state.manifest.assigned_count = len(challenges)

                        if not logged_loaded:
                            logged_loaded = True
                            unsolved_count = sum(1 for c in challenges if not c.solved)
                            sample_keys = getattr(self.adapter, "last_sample_keys", None) or None
                            self.logger.log_event(
                                "challenges_loaded",
                                data={
                                    "total": len(challenges),
                                    "unsolved": unsolved_count,
                                    "effective_concurrency": effective_concurrency,
                                    "sample_keys": sample_keys,
                                },
                            )

                if not challenges and not stream_mode:
                    stop_reason = "empty_challenge_catalog"
                    self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                    should_stop = True
                    break

                # Continuous sliding fill: refill every open concurrency slot immediately
                need_cooldown_backoff = False
                cooldown_target_cid: str | None = None
                need_wall_clock_wait = False
                wall_clock_target_cid: str | None = None
                wall_clock_wait_sec = 0.0
                while (
                    not should_stop
                    and not stream_cost_hold
                    and not (stream_mode and platform_waiting_wave)
                    and len(active_tasks) < effective_concurrency
                    and (max_cycles is None or cycles_this_run < max_cycles)
                ):
                    if stop_event is not None and stop_event.is_set():
                        stop_reason = stop_reason or "stop_requested"
                        self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                        should_stop = True
                        break

                    can_global, global_reason = self.state.budget.can_continue_global(self.settings.budget)
                    if not can_global:
                        if (
                            stream_mode
                            and bool(
                                getattr(self.settings.budget, "stream_hold_on_global_cost_exhausted", True)
                            )
                            and "global_cost" in (global_reason or "").lower()
                        ):
                            stream_cost_hold = True
                            if not stream_cost_hold_logged:
                                stream_cost_hold_logged = True
                                self.logger.log_event(
                                    "stream_global_cost_hold",
                                    data={"reason": global_reason},
                                )
                            break
                        stop_reason = global_reason
                        self.logger.log_event("orchestrator_stop", data={"reason": global_reason})
                        should_stop = True
                        break

                    async with state_lock:
                        phase = self.state.budget.current_phase(self.settings.budget)
                        unsolved_total = sum(
                            1
                            for c in challenges
                            if not c.solved and c.challenge_id not in self.state.solved_ids
                        )
                        is_small_suite = 0 < unsolved_total <= self.settings.budget.small_suite_threshold
                        runnable_pool = [
                            c
                            for c in challenges
                            if not c.solved
                            and c.challenge_id not in self.state.solved_ids
                            and c.challenge_id not in self.state.stalled_ids
                        ]
                        runnable_count = max(1, len(runnable_pool))
                        macro_stage = self._determine_macro_stage(runnable_pool) if runnable_pool else "coverage"
                        ranked_all = self._rank_challenges(
                            challenges,
                            phase,
                            set(self.state.stalled_ids),
                            set(self.state.scouted_ids),
                            set(self.state.solved_ids),
                            macro_stage=(
                                macro_stage
                                if self.settings.budget.solver_mode in ("cairn", "continuous")
                                else None
                            ),
                        )
                        idle_ranked = [c for c in ranked_all if c.challenge_id not in active_cids]
                        next_seq = dispatch_seq + 1
                        now_ts = self._now_wall_ts()
                        transient_ready = [
                            c
                            for c in idle_ranked
                            if next_seq >= self.state.transient_cooldown_until_cycle.get(c.challenge_id, 0)
                        ]
                        transient_blocked = [
                            c
                            for c in idle_ranked
                            if next_seq < self.state.transient_cooldown_until_cycle.get(c.challenge_id, 0)
                        ]
                        wall_clock_ready = [
                            c
                            for c in transient_ready
                            if now_ts >= self.state.revisit_cooldown_until_ts.get(c.challenge_id, 0.0)
                        ]
                        ready = [
                            c
                            for c in wall_clock_ready
                            if next_seq >= self.state.revisit_cooldown_until_cycle.get(c.challenge_id, 0)
                        ]
                        if not ready and wall_clock_ready:
                            # Early thaw ONLY candidates whose wall-clock cooldown has already expired
                            # Never thaw any task while revisit_cooldown_until_ts is still active
                            ready = sorted(
                                wall_clock_ready,
                                key=lambda c: (
                                    self.state.last_closed_cycle.get(c.challenge_id, -1),
                                    self.state.slice_count.get(c.challenge_id, 0),
                                ),
                            )
                            self.state.revisit_cooldown_until_cycle.pop(ready[0].challenge_id, None)

                        if not ready:
                            if idle_ranked and not active_tasks:
                                if transient_blocked:
                                    need_cooldown_backoff = True
                                    cooldown_target_cid = transient_blocked[0].challenge_id
                                    if transient_ready:
                                        earliest_ts = min(
                                            self.state.revisit_cooldown_until_ts.get(c.challenge_id, 0.0)
                                            for c in transient_ready
                                        )
                                        wall_clock_wait_sec = max(0.01, earliest_ts - now_ts)
                                elif transient_ready:
                                    earliest_cid, earliest_ts = min(
                                        (
                                            (
                                                c.challenge_id,
                                                self.state.revisit_cooldown_until_ts.get(c.challenge_id, 0.0),
                                            )
                                            for c in transient_ready
                                        ),
                                        key=lambda kv: kv[1],
                                    )
                                    need_wall_clock_wait = True
                                    wall_clock_target_cid = earliest_cid
                                    wall_clock_wait_sec = max(0.01, earliest_ts - now_ts)
                                else:
                                    need_cooldown_backoff = True
                                    cooldown_target_cid = idle_ranked[0].challenge_id
                            break

                        if effective_concurrency == 1 and self.state.current_challenge_id:
                            for idx, cand in enumerate(ready):
                                if cand.challenge_id == self.state.current_challenge_id and idx > 0:
                                    ready.insert(0, ready.pop(idx))
                                    break

                        target = ready[0]
                        cid = target.challenge_id

                    # WP-D2: Reap expired hot leases & evict lowest-value lease only when slot quota is full
                    max_slots_eff = 1 if stream_mode else min(3, max(1, int(effective_concurrency)))
                    await self._ensure_slot_capacity_for_dispatch(
                        cid,
                        active_cids=active_cids,
                        max_slots=max_slots_eff,
                    )

                    async with state_lock:
                        dispatch_seq += 1
                        cycles_this_run += 1
                        self.state.dispatch_seq = dispatch_seq
                        self.state.revisit_cooldown_until_ts.pop(cid, None)
                        active_cids.add(cid)
                        cov = self.state.manifest.task_coverage[cid]
                        cov.dispatch_count += 1
                        cov.start_count += 1
                        cov.close_confirmed = False
                        cov.result_state = "running"
                        if effective_concurrency == 1:
                            self.state.current_challenge_id = cid

                        self.logger.log_event(
                            "challenge_switch",
                            challenge_id=cid,
                            data={
                                "phase": phase,
                                "macro_stage": macro_stage,
                                "concurrency": effective_concurrency,
                                "active_slots": len(active_cids),
                                "hot_leases_active": len(self._hot_leased_challenges),
                                "reusing_hot_lease": cid in self._hot_leased_challenges,
                                "difficulty": target.difficulty,
                                "points": target.points,
                            },
                        )
                        if hasattr(self.adapter, "mark_in_flight"):
                            self.adapter.mark_in_flight(cid, True)  # type: ignore[attr-defined]
                        self.save_global_state()

                    # A5: Preempt any background wait-window evolution immediately (<50ms) when new wave starts
                    if evolution_task is not None:
                        await _cancel_wait_evolution(f"new_challenge_dispatch:{cid}")
                    task = asyncio.create_task(
                        _execute_target(
                            target,
                            cycle_seq=dispatch_seq,
                            slot_phase=phase,
                            slot_stage=macro_stage,
                            is_small_suite=is_small_suite,
                            runnable_count=runnable_count,
                            remaining_unsolved_count=len(runnable_pool),
                        )
                    )
                    waiting_logged = False
                    last_outer_sync_mono = time.monotonic()
                    active_tasks[task] = cid

                if should_stop:
                    break

                if need_wall_clock_wait and not active_tasks:
                    if self._local_session_timeout_enabled():
                        rem_sess_wc = (
                            self.settings.budget.session_hours * 3600.0
                        ) - self.state.budget.effective_elapsed_sec()
                        if rem_sess_wc <= 0.0:
                            continue
                        wait_sec = min(wall_clock_wait_sec, max(0.01, rem_sess_wc))
                    else:
                        wait_sec = max(0.01, wall_clock_wait_sec)
                    if stream_mode:
                        wait_sec = min(
                            wait_sec,
                            max(0.01, float(self.settings.budget.stream_poll_interval_sec)),
                        )
                    self.logger.log_event(
                        "revisit_wall_clock_cooldown_wait",
                        challenge_id=wall_clock_target_cid,
                        data={
                            "wait_sec": round(wait_sec, 3),
                            "remaining_cooldown_sec": round(wall_clock_wait_sec, 3),
                        },
                    )
                    if stop_event is not None:
                        try:
                            await asyncio.wait_for(stop_event.wait(), timeout=wait_sec)
                            stop_reason = stop_reason or "stop_requested"
                            self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                            should_stop = True
                            break
                        except asyncio.TimeoutError:
                            pass
                    else:
                        await asyncio.sleep(wait_sec)
                    if stream_mode:
                        need_catalog_refresh = True
                    continue

                if need_cooldown_backoff and not active_tasks:
                    delay_sec = min(4.0, 0.05 * (2 ** min(backoff_streak, 7)))
                    if wall_clock_wait_sec > 0.0:
                        delay_sec = min(delay_sec, wall_clock_wait_sec)
                    backoff_streak += 1
                    self.logger.log_event(
                        "scheduler_cooldown_backoff",
                        challenge_id=cooldown_target_cid,
                        data={"delay_sec": round(delay_sec, 3), "streak": backoff_streak},
                    )
                    if stop_event is not None:
                        try:
                            await asyncio.wait_for(stop_event.wait(), timeout=delay_sec)
                            stop_reason = stop_reason or "stop_requested"
                            self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                            should_stop = True
                            break
                        except asyncio.TimeoutError:
                            pass
                    else:
                        await asyncio.sleep(delay_sec)
                    if cooldown_target_cid is not None:
                        async with state_lock:
                            existing_until = self.state.transient_cooldown_until_cycle.get(
                                cooldown_target_cid, 0
                            )
                            if existing_until <= dispatch_seq + 1:
                                self.state.transient_cooldown_until_cycle[cooldown_target_cid] = (
                                    dispatch_seq + 1
                                )
                            else:
                                # Never shorten multi-cycle cooldown or stream_mode backoff; advance idle cycle by 1
                                dispatch_seq += 1
                                self.state.dispatch_seq = dispatch_seq
                    if stream_mode:
                        need_catalog_refresh = True
                    continue

                if not active_tasks:
                    async with state_lock:
                        remaining_unsolved = [
                            c
                            for c in challenges
                            if not c.solved and c.challenge_id not in self.state.solved_ids
                        ]
                        runnable_left = [
                            c
                            for c in remaining_unsolved
                            if c.challenge_id not in self.state.stalled_ids
                        ]
                    if stream_mode and (platform_waiting_wave or not remaining_unsolved or not runnable_left):
                        stream_finished = False
                        try:
                            stream_finished = await self.adapter.is_stream_finished()
                        except Exception as exc:
                            self.logger.log_event(
                                "stream_status_check_warning",
                                data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
                            )
                        if max_cycles is not None and cycles_this_run >= max_cycles:
                            if not remaining_unsolved and stream_finished:
                                stop_reason = "all_challenges_solved"
                                self.logger.log_event(
                                    "all_challenges_solved", data={"solved": self.state.solved_ids}
                                )
                            else:
                                stop_reason = f"max_cycles_reached ({max_cycles})"
                            should_stop = True
                            break
                        if stream_finished:
                            await _cancel_wait_evolution("stream_finished")
                            if not remaining_unsolved:
                                stop_reason = "all_challenges_solved"
                                self.logger.log_event(
                                    "all_challenges_solved", data={"solved": self.state.solved_ids}
                                )
                            else:
                                stop_reason = "stream_finished_with_stalled_challenges"
                                self.logger.log_event(
                                    "orchestrator_stop",
                                    data={
                                        "reason": stop_reason,
                                        "solved": self.state.solved_ids,
                                        "stalled": self.state.stalled_ids,
                                    },
                                )
                            should_stop = True
                            break
                        if not waiting_logged:
                            waiting_logged = True
                            self.logger.log_event(
                                "stream_waiting_next_challenge",
                                data={
                                    "solved_count": len(self.state.solved_ids),
                                    "stalled_count": len(self.state.stalled_ids),
                                    "platform_waiting": platform_waiting_wave,
                                    "empty_catalog": not challenges,
                                    "poll_interval_sec": self.settings.budget.stream_poll_interval_sec,
                                },
                            )
                        # A5: Trigger at-most-once preemptible wait-window self-evolution for newly solved challenges
                        if (
                            not stream_cost_hold
                            and bool(getattr(self.settings.budget, "stream_wait_evolution_enabled", True))
                            and (evolution_task is None or evolution_task.done())
                        ):
                            if evolution_task is not None and evolution_task.done():
                                try:
                                    await evolution_task
                                except Exception:
                                    pass
                                evolution_task = None
                            next_evo_cid = next(
                                (
                                    scid
                                    for scid in self.state.solved_ids
                                    if scid not in self.state.evolved_challenge_ids
                                    and scid not in self.state.distilled_ids
                                ),
                                None,
                            )
                            if next_evo_cid is not None:
                                async with state_lock:
                                    if next_evo_cid not in self.state.evolved_challenge_ids:
                                        self.state.evolved_challenge_ids.append(next_evo_cid)
                                        self.save_global_state()
                                evo_spec = next(
                                    (c for c in challenges if c.challenge_id == next_evo_cid),
                                    ChallengeSpec(
                                        challenge_id=next_evo_cid,
                                        title=next_evo_cid,
                                        description="",
                                        category=self.state.challenge_categories.get(next_evo_cid, "unknown"),
                                        solved=True,
                                    ),
                                )
                                evolution_task = asyncio.create_task(_run_bg_wait_evolution(evo_spec))
                        poll_delay = max(0.01, float(self.settings.budget.stream_poll_interval_sec))
                        if self._local_session_timeout_enabled():
                            rem_sess_poll = (
                                self.settings.budget.session_hours * 3600.0
                            ) - self.state.budget.effective_elapsed_sec()
                            poll_delay = min(poll_delay, max(0.01, rem_sess_poll))
                        if stop_event is not None:
                            try:
                                await asyncio.wait_for(stop_event.wait(), timeout=poll_delay)
                                stop_reason = stop_reason or "stop_requested"
                                self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                                should_stop = True
                                break
                            except asyncio.TimeoutError:
                                pass
                        else:
                            await asyncio.sleep(poll_delay)
                        need_catalog_refresh = True
                        continue
                    if max_cycles is not None and cycles_this_run >= max_cycles and runnable_left:
                        break
                    if not remaining_unsolved:
                        stop_reason = "all_challenges_solved"
                        self.logger.log_event("all_challenges_solved", data={"solved": self.state.solved_ids})
                    elif not runnable_left:
                        stop_reason = "all_remaining_challenges_stalled"
                        self.logger.log_event(
                            "orchestrator_stop",
                            data={"reason": stop_reason, "stalled": self.state.stalled_ids},
                        )
                    else:
                        stop_reason = "no_runnable_challenges"
                    should_stop = True
                    break

                wait_targets: list[asyncio.Task[Any]] = list(active_tasks.keys())
                stop_wait_task: asyncio.Task[bool] | None = None
                if stop_event is not None:
                    stop_wait_task = asyncio.create_task(stop_event.wait())
                    wait_targets.append(stop_wait_task)

                done, _ = await asyncio.wait(
                    wait_targets,
                    timeout=1.0,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if stop_wait_task is not None and not stop_wait_task.done():
                    stop_wait_task.cancel()
                    try:
                        await stop_wait_task
                    except asyncio.CancelledError:
                        pass

                completed_challenge_task = False
                if done:
                    for finished_task in done:
                        if finished_task is stop_wait_task:
                            continue
                        completed_challenge_task = True
                        done_cid = active_tasks.pop(finished_task, "")  # type: ignore[arg-type]
                        active_cids.discard(done_cid)
                        try:
                            await finished_task
                        except asyncio.CancelledError:
                            pass
                if stop_event is not None and stop_event.is_set():
                    stop_reason = stop_reason or "stop_requested"
                    self.logger.log_event("orchestrator_stop", data={"reason": stop_reason})
                    should_stop = True
                    break

                # A1: Outer 30s / freeze-thaw watchdog preemption for stream_mode (cancels blocked tools too)
                if stream_mode and active_tasks:
                    sync_interval_outer = max(
                        1.0,
                        float(getattr(self.settings.budget, "stream_status_sync_interval_sec", 30.0) or 30.0),
                    )
                    jumped_outer, jump_delta_outer = self.state.budget.run_clock.detect_freeze_jump()
                    if jumped_outer:
                        self.logger.log_event(
                            "sandbox_freeze_resume_detected",
                            data={"jump_sec": round(jump_delta_outer, 2), "scope": "outer_watchdog"},
                        )
                        _reset_poll_streak_safe("outer_watchdog")
                        for active_cid_rst_w in list(active_tasks.values()):
                            _reset_poll_streak_safe(active_cid_rst_w)
                        reset_cli_w = getattr(self.adapter, "reset_client", None)
                        if callable(reset_cli_w):
                            try:
                                await reset_cli_w()
                            except Exception:
                                pass
                    now_outer = time.monotonic()
                    if jumped_outer or (now_outer - last_outer_sync_mono) >= sync_interval_outer:
                        last_outer_sync_mono = now_outer
                        sync_fn_outer = getattr(self.adapter, "sync_platform_status", None)
                        if callable(sync_fn_outer):
                            for active_task_w, active_cid_w in list(active_tasks.items()):
                                if active_task_w.done():
                                    continue
                                try:
                                    sync_w = await sync_fn_outer(active_cid_w)
                                except asyncio.CancelledError:
                                    raise
                                except Exception as exc:
                                    self.logger.log_event(
                                        "stream_outer_watchdog_warning",
                                        challenge_id=active_cid_w,
                                        data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
                                    )
                                    continue
                                if sync_w is not None and (
                                    sync_w.challenge_expired
                                    or (
                                        sync_w.active_challenge_id
                                        and sync_w.active_challenge_id != active_cid_w
                                    )
                                ):
                                    self.logger.log_event(
                                        "stream_challenge_preempted",
                                        challenge_id=active_cid_w,
                                        data={
                                            "expired": bool(sync_w.challenge_expired),
                                            "active_challenge_id": sync_w.active_challenge_id,
                                            "reason": sync_w.reason[:160],
                                        },
                                    )
                                    preempted_for_wave_switch.add(active_cid_w)
                                    active_task_w.cancel()
                                    try:
                                        await active_task_w
                                    except asyncio.CancelledError:
                                        pass
                                    except Exception:
                                        pass
                                    active_tasks.pop(active_task_w, None)
                                    active_cids.discard(active_cid_w)
                                    need_catalog_refresh = True
                                    completed_challenge_task = True

                if completed_challenge_task:
                    need_catalog_refresh = True
                    async with state_lock:
                        self.save_global_state()
        except asyncio.CancelledError as exc:
            cancelled_exc = exc
            if stop_reason is None:
                stop_reason = "cancelled_externally"
        finally:
            await _cancel_wait_evolution("orchestrator_shutdown")
            if active_tasks:
                for pending_task in list(active_tasks.keys()):
                    if not pending_task.done():
                        pending_task.cancel()
                await asyncio.gather(*active_tasks.keys(), return_exceptions=True)
                active_tasks.clear()
                active_cids.clear()
            self.active_container_ips.clear()
            try:
                await self._cleanup_owned_active_resources()
            except Exception:
                pass
            if hasattr(self.llm_router, "aclose") and callable(getattr(self.llm_router, "aclose")):
                try:
                    await self.llm_router.aclose()
                except Exception:
                    pass

            if stop_reason is None and max_cycles is not None and cycles_this_run >= max_cycles:
                stop_reason = f"max_cycles_reached ({max_cycles})"
            self.state.manifest.stop_reason = stop_reason
            self.state.manifest.record_complete = True
            for cov in self.state.manifest.task_coverage.values():
                if cov.result_state == "running":
                    cov.result_state = "paused"
                    if not cov.absence_reason:
                        cov.absence_reason = stop_reason or "interrupted_during_run"
                elif cov.result_state != "solved" and not cov.absence_reason:
                    cov.absence_reason = stop_reason or f"ended_in_state:{cov.result_state}"
            self.logger.log_event(
                "run_finalized",
                data={
                    "stop_reason": stop_reason,
                    "assigned_count": self.state.manifest.assigned_count,
                    "solved_count": len(self.state.solved_ids),
                    "unknown_usage_calls": self.state.budget.unknown_usage_calls,
                    "partial_usage_calls": self.state.budget.partial_usage_calls,
                },
            )
            self.save_global_state()

        if cancelled_exc is not None:
            raise cancelled_exc
        return self.state

    def _record_challenge_exception(
        self,
        challenge_id: str,
        *,
        cov: TaskCoverage,
        cycle: int,
        is_transient: bool,
        reason: str,
    ) -> None:
        if is_transient:
            count = self.state.transient_error_counts.get(challenge_id, 0) + 1
            self.state.transient_error_counts[challenge_id] = count
            if count < self.settings.budget.max_transient_retries:
                self.state.transient_cooldown_until_cycle[challenge_id] = cycle + 2
                cov.result_state = "transient_error"
                cov.absence_reason = f"{reason} (attempt {count}/{self.settings.budget.max_transient_retries})"
                return
        if challenge_id not in self.state.terminal_failed_ids:
            self.state.terminal_failed_ids.append(challenge_id)
        if challenge_id not in self.state.stalled_ids:
            self.state.stalled_ids.append(challenge_id)
        cov.result_state = "terminal_failed"
        cov.absence_reason = reason
        if self.settings.budget.schedule_mode == "single_challenge_stream":
            self.logger.log_event(
                "stream_challenge_stalled_wait_next",
                challenge_id=challenge_id,
                data={"reason": reason, "result_state": "terminal_failed"},
            )

    def inspect_challenge_checkpoint(self, challenge_id: str) -> ChallengeCheckpoint | None:
        return self.checkpoints.load_challenge_state(challenge_id, ChallengeCheckpoint)
