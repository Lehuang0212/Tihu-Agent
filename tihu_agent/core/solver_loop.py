"""Single-challenge ReAct + CHAP handoff + circuit breaker + Fast/Pro escalation loop."""

from __future__ import annotations

import asyncio
import contextvars
from contextlib import contextmanager
import hashlib
import inspect
import ipaddress
import json
import logging
import re
import secrets
import time
from pathlib import Path
import random
from typing import Any, Awaitable, Callable, Iterator, Literal, Sequence
from urllib.parse import urlparse, urlsplit

from pydantic import BaseModel, Field, model_validator

import config.settings as _settings_mod
from config.settings import Settings
from tihu_agent.adapters.base import ChallengeInstance, ChallengeSpec, PlatformAdapter, SubmitResult
from tihu_agent.core.blackboard import (
    AuthSessionRecord,
    Blackboard,
    filter_stale_host_items,
    shorten_evidence_ref,
)
from tihu_agent.core.broker import InternalTypedBroker, verify_exploit_claim_gate
import tihu_agent.core.budget as _budget_mod
from tihu_agent.core.budget import BudgetTracker, HintChestPolicy, SchedulePhase
from tihu_agent.core.category_router import classify_challenge_stage0, probe_and_classify_stage0
from tihu_agent.core.evidence_store import EvidenceStore
from tihu_agent.core.evolution import EvolutionMemory
from tihu_agent.core.handoff import ChapHandoffManager
from tihu_agent.core.intent_lease import IntentLeaseManager, RedAmonController
from tihu_agent.core.llm_router import (
    _CHINESE_LANGUAGE_DIRECTIVE,
    LLMRouter,
    LLMRouterError,
    ModelTier,
    _extract_json_dict,
    build_epoch_initial_messages,
    build_usage_log_payload,
)
from tihu_agent.core.target_health import get_target_health_monitor
import tihu_agent.core.pre_recon as _pre_recon_mod
from tihu_agent.core.pre_recon import (
    is_placeholder_flag_string,
    persist_pre_recon_log,
    run_http_pre_recon,
)
import tihu_agent.evaluation.docs_index as _docs_index_mod
from tihu_agent.evaluation.docs_index import search_docs
from tihu_agent.evaluation.review import (
    AdvisorReview,
    detect_repetitive_tool_loop,
    normalize_tool_call_signature,
)
import tihu_agent.tools.base as _tools_base_mod
from tihu_agent.tools.base import (
    BaseTool,
    ToolRegistry,
    ToolResult,
    execute_tool_calls_two_phase,
    scoped_tool_context,
    terminate_scope_subprocesses,
)
import tihu_agent.tools.context_tool as _context_tool_mod
from tihu_agent.tools.context_tool import (
    archive_overflow_messages,
    estimate_messages_tokens,
    mask_old_tool_observations,
)
from tihu_agent.tools.ledger_tool import LedgerQueryTool
from tihu_agent.utils.checkpoint import CheckpointManager
from tihu_agent.utils.logger import TraceLogger
from tihu_agent.workers.subagent import IntentObservation, IntentTicket, IntentWorker

CloseKind = Literal["ttl_renewal", "slice_yield", "final_close", "no_tool_stop"]
EffortRole = Literal["small", "execute", "decide", "execute_high", "judge"]

_EFFORT_ROLE_MAP: dict[str, str] = {
    "small": "low",
    "execute": "low",
    "decide": "high",
    "execute_high": "high",
    "judge": "high",
}


def resolve_role_reasoning_effort(effort_role: str | None) -> str | None:
    """Resolve M9 EffortRole to concrete reasoning_effort tier."""
    if not effort_role:
        return None
    return _EFFORT_ROLE_MAP.get(str(effort_role).strip().lower())


def _reset_poll_streak_safe(scope: str) -> None:
    """Safely invoke reset_poll_streak(scope) from tihu_agent.tools.base if available."""
    try:
        fn = getattr(_tools_base_mod, "reset_poll_streak", None)
        if callable(fn):
            fn(scope)
    except Exception:
        pass


def _extract_host_port(url: str | None) -> str | None:
    """Extract normalized `host:port` (or `host`) from a target URL for TargetHealth isolation."""
    raw = str(url or "").strip()
    if not raw:
        return None
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlparse(candidate)
    except Exception:
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _append_user_message_folding(messages: list[dict[str, Any]], text: str) -> None:
    """Append a user message, folding into an adjacent trailing user turn without touching messages[:2]."""
    if (
        len(messages) > 2
        and messages[-1].get("role") == "user"
        and isinstance(messages[-1].get("content"), str)
    ):
        messages[-1]["content"] = f"{messages[-1]['content']}\n\n{text}"
    else:
        messages.append({"role": "user", "content": text})

_RECENT_OUTPUT_EXCLUDED_TOOLS: frozenset[str] = frozenset(
    ("search_docs", "update_blackboard", "query_ledger", "read_context", "submit_flag")
)


def _is_new_flag_accepted(res: SubmitResult | None) -> bool:
    if res is None or not res.accepted:
        return False
    val = getattr(res, "is_new_flag_accepted", None)
    if val is not None:
        return bool(val)
    if bool(getattr(res, "is_duplicate", False)):
        return False
    return True


def _bb_effective_correct_flags(bb: Blackboard | None) -> int:
    if bb is None:
        return 0
    if hasattr(bb, "effective_correct_flags"):
        try:
            return max(0, int(bb.effective_correct_flags))
        except (TypeError, ValueError):
            pass
    return len(bb.discovered_flags)


def _bb_effective_total_flags(bb: Blackboard | None, fallback_total: int = 1) -> int:
    base = max(1, int(fallback_total or 1))
    if bb is None:
        return base
    if hasattr(bb, "effective_total_flags"):
        try:
            return max(base, int(bb.effective_total_flags))
        except (TypeError, ValueError):
            pass
    return base


def _bb_remaining_flags(bb: Blackboard | None, fallback_total: int = 1) -> int:
    if bb is not None and hasattr(bb, "remaining_flags"):
        try:
            return max(0, int(bb.remaining_flags))
        except (TypeError, ValueError):
            pass
    return max(0, _bb_effective_total_flags(bb, fallback_total) - _bb_effective_correct_flags(bb))


def _record_flag_submission(
    bb: Blackboard | None,
    flag: str,
    res: SubmitResult,
    *,
    step: int = 0,
    evidence_ref: str = "",
    fact_prefix: str = "Accepted flag",
) -> bool:
    if bb is None:
        return _is_new_flag_accepted(res)
    fn = getattr(bb, "record_flag_submission_result", None)
    if callable(fn):
        recorded = bool(
            fn(
                flag,
                res,
                step=step,
                evidence_ref=evidence_ref,
                fact_prefix=fact_prefix,
            )
        )
        if not res.accepted:
            bb.add_rejected_flag(flag, step=step)
        return recorded
    if res.accepted:
        if not _is_new_flag_accepted(res):
            return False
        added = bb.add_flag(flag, step=step)
        bb.add_fact(
            f"{fact_prefix}: {flag}",
            evidence=res.message,
            evidence_refs=[evidence_ref] if evidence_ref else [],
            step=step,
            state="verified",
        )
        return added
    bb.add_rejected_flag(flag, step=step)
    return False


def _is_malformed_non_ascii_flag(answer: str) -> bool:
    if any(ord(c) < 0x20 or ord(c) > 0x7E for c in answer):
        return True
    if "\\x" in answer.lower():
        return True
    return False


def _validate_flag_candidate_format(
    cand: str,
    context_before: str = "",
    context_after: str = "",
) -> tuple[bool, str]:
    fn = getattr(_pre_recon_mod, "validate_flag_candidate_format", None)
    if callable(fn):
        ok, reason = fn(cand, context_before=context_before, context_after=context_after)
        return bool(ok), str(reason)
    if not cand or _is_malformed_non_ascii_flag(cand):
        return False, "malformed_non_ascii"
    if is_placeholder_flag_string(cand, context_before):
        return False, "placeholder"
    return True, "ok"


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
                "obs_mask_trigger_tokens": int(
                    raw["obs_mask_trigger_tokens"]
                    if raw.get("obs_mask_trigger_tokens") is not None
                    else getattr(settings.budget, "obs_mask_trigger_tokens", 140000)
                ),
            }
    return {
        "archive_max_tokens": int(getattr(settings.budget, "context_archive_max_tokens", 160000) or 160000),
        "low_watermark_tokens": int(
            getattr(settings.budget, "context_archive_low_watermark_tokens", 80000) or 80000
        ),
        "keep_recent_turns": int(getattr(settings.budget, "context_archive_keep_recent_turns", 8) or 8),
        "chap_token_threshold": int(getattr(settings.budget, "chap_token_threshold", 220000) or 220000),
        "obs_mask_trigger_tokens": int(getattr(settings.budget, "obs_mask_trigger_tokens", 140000) or 140000),
    }


def _wrap_untrusted_tool_output(tool_name: str, text: str, *, nonce: str) -> str:
    fn = getattr(_tools_base_mod, "wrap_untrusted_tool_output", None)
    if callable(fn):
        return str(fn(tool_name, text, nonce=nonce))
    return text


def _ends_with_complete_turn(messages: list[dict[str, Any]]) -> bool:
    fn = getattr(_context_tool_mod, "ends_with_complete_turn", None)
    if callable(fn):
        return bool(fn(messages))
    if not messages:
        return False
    last = messages[-1]
    role = last.get("role")
    if role == "assistant" and last.get("tool_calls"):
        return False
    if role == "tool":
        tool_ids: set[str] = set()
        idx = len(messages) - 1
        while idx >= 0 and messages[idx].get("role") == "tool":
            tid = messages[idx].get("tool_call_id")
            if tid:
                tool_ids.add(str(tid))
            idx -= 1
        if idx < 0 or messages[idx].get("role") != "assistant":
            return False
        tcs = messages[idx].get("tool_calls") or []
        expected_ids = {str(tc.get("id")) for tc in tcs if isinstance(tc, dict) and tc.get("id")}
        return bool(expected_ids) and expected_ids.issubset(tool_ids)
    return True


class HotInstanceLease(BaseModel):
    """Tracks an active warm container retained across slice yields."""

    challenge_id: str
    generation: int = 1
    acquired_mono: float = 0.0
    expires_mono: float = 0.0
    reason: str = ""
    active: bool = True


class ChallengeCheckpoint(BaseModel):
    """Serializable checkpoint for resuming a challenge mid-flight across shutdowns."""

    challenge_id: str
    solved: bool = False
    instance_started: bool = False
    instance_generation: int = 0
    instance_close_unknown: bool = False
    instance_target_url: str | None = None
    previous_target_url: str | None = None
    known_target_urls: list[str] = Field(default_factory=list)
    instance_connection_info: dict[str, Any] = Field(default_factory=dict)
    blackboard: Blackboard
    chap_epoch: int = 1
    steps_in_epoch: int = 0
    handoff_covered_step: int = 0
    global_step: int = 0
    budget_steps_snapshot: int = 0
    active_tier: Literal["fast"] = "fast"

    @model_validator(mode="before")
    @classmethod
    def _migrate_legacy_pro_tier(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("active_tier") == "pro":
            copied = dict(data)
            copied["active_tier"] = "fast"
            logging.getLogger(__name__).warning(
                "Migrated legacy ChallengeCheckpoint.active_tier='pro' -> 'fast' for challenge=%s",
                copied.get("challenge_id", "?"),
            )
            return copied
        return data
    error_streak: int = 0
    pro_error_streak: int = 0
    pro_turns_in_streak: int = 0
    last_pro_handoff_step: int = -999
    last_error_signature: str | None = None
    last_prompt_tokens: int = 0
    current_handoff_summary: str | None = None
    messages: list[dict[str, Any]] = Field(default_factory=list)
    # v0.4 / v0.5 Cairn DAG state fields (defaulted cleanly for backward checkpoint compatibility)
    pre_recon_done: bool = False
    bootstrapped: bool = False
    cairn_round: int = 0
    stagnant_rounds: int = 0
    pro_takeover_used: int = 0
    pro_takeover_last_step: int = -999
    supervisor_reviews_used: int = 0
    sessions_used: int = 0
    consecutive_reasoner_errors: int = 0
    last_reason_note: str = ""
    last_advisor_verdict: dict[str, Any] = Field(default_factory=dict)
    multi_flag_detected: bool = False
    promising_bonus_granted: bool = False
    revive_pending: bool = False
    budget_grace_wrapup_used: int = 0
    emergency_step_bonus: int = 0
    # v0.8.2 Dual-anchor auto-RAG & tool diagnostic state
    injected_rag_doc_ids: list[str] = Field(default_factory=list)
    auto_rag_triggers: int = 0
    auto_rag_total_hits: int = 0
    tool_search_docs_calls: int = 0
    tool_search_docs_zero_hits: int = 0
    served_rag_doc_ids: list[str] = Field(default_factory=list)
    binary_fn_not_found_streak: int = 0
    lifted_soft404_urls: list[str] = Field(default_factory=list)
    # v0.9.0 Sprint 2: Aliyun stream reset lock, target reachability & finals guidance
    reset_used: bool = False
    target_ever_reachable: bool = False
    consecutive_target_unreachable: int = 0
    first_unreachable_step: int = -1
    last_unreachable_step: int = -1
    pending_injected_messages: list[str] = Field(default_factory=list)
    effective_category: str = ""
    container_started_mono: float | None = Field(default=None, exclude=True)
    # v1.2.0 Track A1 / A5 hot lease & Pro novelty gate state
    hot_lease_active: bool = False
    hot_lease_expires_mono: float = 0.0
    last_takeover_state_digest: str = ""
    last_takeover_direction_key: str = ""
    last_takeover_exit_abnormal: bool = False
    pro_takeover_directions_used: list[str] = Field(default_factory=list)
    # v1.3.0 M2A Campaign Controller & Cross-Gen DAG recovery state
    last_campaign_wave_step: int = -100
    campaign_waves_run: int = 0
    last_recovery_calls: int = 0
    # v1.3.0 M2B adaptive Observer / Hot Boost & obs_mask read-back telemetry
    observer_alt_hypotheses: list[str] = Field(default_factory=list)
    masked_observations: int = 0
    read_context_calls: int = 0
    post_read_new_evidence: int = 0
    masked_command_rerun_count: int = 0
    masked_tool_signatures: list[str] = Field(default_factory=list)


class ReasonerDecision(BaseModel):
    """Structured decision emitted by Phase 2 Pro Reasoner."""

    execution_mode: Literal["parallel", "deep_single", "pro_takeover"] = "parallel"
    intents: list[IntentTicket] = Field(default_factory=list)
    unlock_hint: bool = False
    fallback_deep_pro: bool = False
    deep_pro_goal: str = ""
    reason_note: str = ""
    stop_challenge: bool = False


class SolveOutcome(BaseModel):
    """Result returned by SolverLoop.solve_challenge()."""

    challenge_id: str
    solved: bool
    status: Literal["solved", "budget_paused", "circuit_broken", "step_slice_done", "no_action"]
    steps_executed: int
    chap_epochs: int
    reason: str
    blackboard: Blackboard
    started_confirmed: bool = False
    close_confirmed: bool | None = None
    hot_lease_active: bool = False
    hot_lease_expires_mono: float = 0.0
    lease_reused: bool = False
    close_avoided: bool = False
    forced_ttl: bool = False
    adapter_close_called: bool = False
    recovery_calls: int = 0


_PLACEHOLDER_FLAG_RE = re.compile(
    r"(?i)^(?:flag|ctf|xben|tsec)\{"
    r"(?:"
    r"\.{2,}|…+|x{3,}|0{4,}|<[^>]*>|\[[^\]]*\]|\*+"
    r"|(?:example|placeholder|dummy|sample|fake|template|redacted)(?:[._ -]?[a-z0-9._-]*)?"
    r"|(?:your|insert|put|real|actual|the)[._ -]?flag(?:[._ -]?here)?"
    r"|flag(?:[._ -]?here)?"
    r"|test(?:[._ -]?flag|ing)?"
    r"|demo(?:[._ -]?flag)?"
    r")\}$"
)


def _flag_sha256_prefix(flag_str: str) -> str:
    """Return deterministic 8-hex-char SHA-256 prefix for flag_submit audit logs."""
    return hashlib.sha256(str(flag_str or "").strip().encode("utf-8", errors="replace")).hexdigest()[:8]


def _is_placeholder_flag(answer: str) -> bool:
    """Return True when answer is an obvious placeholder/template flag string."""
    clean = str(answer or "").strip()
    if not clean:
        return True
    if _PLACEHOLDER_FLAG_RE.match(clean):
        return True
    if "{" in clean and clean.endswith("}") and is_placeholder_flag_string(clean):
        return True
    return False


_LOOPBACK_IPS_SL: frozenset[str] = frozenset({"127.0.0.1", "0.0.0.0", "::1"})
_IPV4_LITERAL_SL_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_RFC1918_SL_RE = re.compile(
    r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
)
_GEN_RFC1918_WARNING = (
    "[代际变更警告: 检测到 STATE.md/脚本含旧代际内网地址，请先复核当前存活主机与隧道并清理 /tmp 残留进程]"
)


def _extract_ipv4_literals_sl(item: Any) -> set[str]:
    """Extract non-loopback IPv4 literals from URLs, strings, lists, tuples, or dicts."""
    found: set[str] = set()
    if item is None:
        return found
    if isinstance(item, dict):
        for v in item.values():
            found.update(_extract_ipv4_literals_sl(v))
        return found
    if isinstance(item, (list, tuple, set, frozenset)):
        for v in item:
            found.update(_extract_ipv4_literals_sl(v))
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
    for m in _IPV4_LITERAL_SL_RE.finditer(text):
        candidates.append(m.group(1))
    for cand in candidates:
        if cand in _LOOPBACK_IPS_SL:
            continue
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if ip.version != 4 or ip.is_loopback or ip.is_unspecified or str(ip) in _LOOPBACK_IPS_SL:
            continue
        found.add(str(ip))
    return found


def _has_rfc1918_in_solve_scripts(scripts_dir: Path | None) -> bool:
    """Return True if solve_scripts/STATE.md or manifest.json contains an RFC1918 IPv4 address."""
    if scripts_dir is None or not scripts_dir.exists():
        return False
    for fname in ("STATE.md", "manifest.json"):
        fpath = scripts_dir / fname
        if fpath.is_file():
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if _RFC1918_SL_RE.search(content):
                return True
    return False


class _SolverRuntimeContext:
    """Mutable per-challenge runtime binding; scoped via ContextVar for safe concurrency."""

    def __init__(
        self,
        adapter: PlatformAdapter,
        logger: TraceLogger | None = None,
        *,
        challenge_id: str = "",
        category: str = "",
        blackboard: Blackboard | None = None,
        current_step: int = 0,
        effective_step_limit: int | None = None,
        scripts_dir: Path | None = None,
        max_failed_flag_submits_per_slice: int = 3,
        challenge: ChallengeSpec | None = None,
        state: ChallengeCheckpoint | None = None,
        peer_blocked_ips_getter: Callable[[], set[str]] | None = None,
        on_container_ips_change: Callable[[set[str]], None] | None = None,
        broker: InternalTypedBroker | None = None,
        evidence_store: EvidenceStore | None = None,
    ) -> None:
        self.adapter = adapter
        self.logger = logger
        self.challenge_id: str = challenge_id
        self.category: str = category
        self.blackboard: Blackboard | None = blackboard
        self.current_step: int = current_step
        self.effective_step_limit: int | None = effective_step_limit
        self.scripts_dir: Path | None = scripts_dir
        self.challenge: ChallengeSpec | None = challenge
        self.state: ChallengeCheckpoint | None = state
        self.peer_blocked_ips_getter: Callable[[], set[str]] | None = peer_blocked_ips_getter
        self.on_container_ips_change: Callable[[set[str]], None] | None = on_container_ips_change
        self.broker: InternalTypedBroker | None = broker
        self.evidence_store: EvidenceStore | None = evidence_store
        self.solved_result: SubmitResult | None = None
        self.blackboard_progressed: bool = False
        self.rule_out_recorded: bool = False
        self.multi_flag_detected: bool = False
        self.failed_flag_submits_this_turn: int = 0
        self.failed_flag_submits_this_slice: int = 0
        self.max_failed_flag_submits_per_slice: int = max(1, int(max_failed_flag_submits_per_slice or 3))
        self.last_flag_submit_mono: float = 0.0
        self.backoff_sleep_fn: Callable[[float], Awaitable[None]] | None = None
        self.backoff_base_sec: float = 1.0
        self.backoff_max_sec: float = 30.0


_ACTIVE_SOLVER_CTX: contextvars.ContextVar[_SolverRuntimeContext | None] = contextvars.ContextVar(
    "tihu_solver_runtime_ctx", default=None
)


@contextmanager
def _scoped_solver_ctx(ctx: _SolverRuntimeContext) -> Iterator[_SolverRuntimeContext]:
    token = _ACTIVE_SOLVER_CTX.set(ctx)
    try:
        yield ctx
    finally:
        _ACTIVE_SOLVER_CTX.reset(token)


class SubmitFlagTool(BaseTool):
    """Static tool allowing the agent to submit a verified flag to PlatformAdapter."""

    name = "submit_flag"
    description = "Submit verified flag/answer."
    parameters_schema = {
        "type": "object",
        "properties": {"answer": {"type": "string", "description": "Verified flag string."}},
        "required": ["answer"],
        "additionalProperties": False,
    }

    def __init__(self, ctx: _SolverRuntimeContext) -> None:
        self._ctx = ctx

    def _active_ctx(self) -> _SolverRuntimeContext:
        return _ACTIVE_SOLVER_CTX.get() or self._ctx

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        ctx = self._active_ctx()
        answer = str(kwargs.get("answer", "")).strip()
        if not answer:
            return ToolResult(ok=False, summary="Empty answer cannot be submitted.", error="empty_answer")
        if _is_malformed_non_ascii_flag(answer):
            return ToolResult(
                ok=False,
                summary=(
                    "Refused to submit malformed flag containing non-ASCII, control characters, "
                    "or raw '\\x' escape garbage. Verify clean printable ASCII flag text first."
                ),
                error="malformed_non_ascii_flag",
            )
        if _is_placeholder_flag(answer):
            return ToolResult(
                ok=False,
                summary=(
                    f"Refused to submit placeholder/template string '{answer}'. "
                    "Only submit real flags verified from target tool output."
                ),
                error="placeholder_flag",
            )
        if ctx.blackboard is not None and answer in ctx.blackboard.discovered_flags:
            c_cur = _bb_effective_correct_flags(ctx.blackboard)
            t_cur = _bb_effective_total_flags(ctx.blackboard)
            r_cur = _bb_remaining_flags(ctx.blackboard)
            return ToolResult(
                ok=True,
                summary=(
                    f"Flag '{answer}' was ALREADY accepted and recorded earlier. "
                    f"当前权威进度 {c_cur}/{t_cur} (仍缺 {r_cur})。"
                    "Do not resubmit; continue hunting remaining uncollected flags."
                ),
            )
        if ctx.blackboard is not None and hasattr(ctx.blackboard, "is_flag_slot_already_accepted"):
            try:
                slot_accepted, slot_rec = ctx.blackboard.is_flag_slot_already_accepted(answer)
            except Exception:
                slot_accepted, slot_rec = False, None
            if slot_accepted and slot_rec is not None:
                c_cur = _bb_effective_correct_flags(ctx.blackboard)
                t_cur = _bb_effective_total_flags(ctx.blackboard)
                r_cur = _bb_remaining_flags(ctx.blackboard)
                return ToolResult(
                    ok=True,
                    error="flag_slot_already_accepted",
                    summary=(
                        f"[槽位永久锁定·0 HTTP] 该 Flag 来源槽位 (slot_key={slot_rec.slot_key}, "
                        f"flag_index={slot_rec.flag_index}) 已验收，禁止重复提交。"
                        f" 当前权威进度 {c_cur}/{t_cur} (仍缺 {r_cur})，请继续寻找其余未解 Flag。"
                    ),
                )
        if ctx.blackboard is not None and answer in (getattr(ctx.blackboard, "duplicate_flags", None) or []):
            c_cur = _bb_effective_correct_flags(ctx.blackboard)
            t_cur = _bb_effective_total_flags(ctx.blackboard)
            r_cur = _bb_remaining_flags(ctx.blackboard)
            return ToolResult(
                ok=True,
                summary=(
                    f"[409 重复槽位·非新进度] 当前权威进度 {c_cur}/{t_cur} (仍缺 {r_cur})。"
                    f"Flag '{answer}' 已被平台标记为重复槽位，请勿重复提交，继续寻找其余未解 Flag。"
                ),
            )
        if ctx.blackboard is not None and ctx.blackboard.is_flag_rejected(answer):
            return ToolResult(
                ok=False,
                summary=(
                    f"Flag '{answer}' was already rejected by the platform and cached in the "
                    "negative blacklist. Do not resubmit this string."
                ),
                error="rejected_flag_cached",
            )
        if ctx.failed_flag_submits_this_slice >= ctx.max_failed_flag_submits_per_slice:
            return ToolResult(
                ok=False,
                summary=(
                    f"Slice failed flag submission cap reached "
                    f"({ctx.failed_flag_submits_this_slice}/{ctx.max_failed_flag_submits_per_slice}). "
                    "Stop guessing flags in this slice and verify target exploitation empirically."
                ),
                error="submit_slice_cap_reached",
            )
        if ctx.failed_flag_submits_this_turn >= 1:
            return ToolResult(
                ok=False,
                summary=(
                    "Submission rate-limited: at most 1 failed flag submission is allowed per "
                    "tool-batch turn. Verify candidates empirically before submitting again."
                ),
                error="submit_rate_limited",
            )
        now_mono = time.monotonic()
        if ctx.last_flag_submit_mono > 0.0:
            elapsed_since_last = now_mono - ctx.last_flag_submit_mono
            if elapsed_since_last < 0.5:
                await asyncio.sleep(0.5 - elapsed_since_last)
        if ctx.failed_flag_submits_this_slice > 0 and ctx.backoff_sleep_fn is not None:
            delay_b = min(
                ctx.backoff_max_sec,
                ctx.backoff_base_sec * (2 ** (ctx.failed_flag_submits_this_slice - 1)),
            )
            if delay_b > 0.0:
                await ctx.backoff_sleep_fn(delay_b)
        ctx.last_flag_submit_mono = time.monotonic()

        res = await ctx.adapter.submit_answer(ctx.challenge_id, answer)
        new_flag_accepted = _is_new_flag_accepted(res)
        if ctx.logger is not None:
            ctx.logger.log_event(
                "flag_submit",
                challenge_id=ctx.challenge_id,
                data={
                    "accepted": res.accepted,
                    "is_duplicate": bool(getattr(res, "is_duplicate", False)),
                    "is_new_flag_accepted": new_flag_accepted,
                    "completed": res.challenge_completed,
                    "score_delta": res.score_delta,
                    "flag_sha256_prefix": _flag_sha256_prefix(answer),
                    "source": "submit_flag_tool",
                    "msg": res.message[:120],
                },
            )
        recorded_new = _record_flag_submission(
            ctx.blackboard,
            answer,
            res,
            step=ctx.current_step,
            evidence_ref=f"platform_submit:{ctx.challenge_id}",
            fact_prefix="Accepted flag",
        )
        if res.accepted:
            if ctx.blackboard is not None and hasattr(ctx.blackboard, "bind_accepted_flag_slot"):
                try:
                    slot_rec_new = ctx.blackboard.bind_accepted_flag_slot(
                        answer,
                        flag_index=getattr(res, "flag_index", None),
                        evidence_ref=f"platform_submit:{ctx.challenge_id}",
                        accepted_gen=max(1, int(getattr(ctx.blackboard, "instance_generation", 1) or 1)),
                    )
                    if slot_rec_new is not None and ctx.evidence_store is not None:
                        ctx.evidence_store.upsert_flag_slot(
                            ctx.challenge_id,
                            slot_rec_new.slot_key,
                            flag_index=slot_rec_new.flag_index,
                            origin_role=slot_rec_new.origin_role,
                            origin_artifact=slot_rec_new.origin_artifact,
                            stable_locator=slot_rec_new.stable_locator,
                            accepted=True,
                            evidence_ref=slot_rec_new.evidence_ref,
                            observed_gen=slot_rec_new.observed_gen,
                            accepted_gen=slot_rec_new.accepted_gen,
                            last_candidate_sha8=slot_rec_new.last_candidate_sha8,
                        )
                except Exception:
                    pass
            c_cur = _bb_effective_correct_flags(ctx.blackboard)
            t_cur = _bb_effective_total_flags(ctx.blackboard)
            r_cur = _bb_remaining_flags(ctx.blackboard)
            if not res.challenge_completed:
                ctx.multi_flag_detected = True
            ctx.solved_result = res
            if not new_flag_accepted:
                return ToolResult(
                    ok=True,
                    summary=(
                        f"[409 重复槽位·非新进度] 当前权威进度 {c_cur}/{t_cur} (仍缺 {r_cur})。"
                        f" {res.message} 请勿重复提交已验收槽位，继续搜寻其余未解 Flag。"
                    ),
                )
            if recorded_new:
                ctx.blackboard_progressed = True
            ctx.failed_flag_submits_this_slice = 0
            if res.challenge_completed:
                return ToolResult(
                    ok=True,
                    summary=f"CHALLENGE COMPLETED! {res.message} (score_delta={res.score_delta})",
                )
            if not recorded_new and "Duplicate" in res.message:
                return ToolResult(
                    ok=True,
                    summary=(
                        f"[409 重复槽位·非新进度] 当前权威进度 {c_cur}/{t_cur} (仍缺 {r_cur})。"
                        f" ({res.message}) Continue hunting remaining flags."
                    ),
                )
            return ToolResult(
                ok=True,
                summary=(
                    f"PARTIAL FLAG ACCEPTED! 当前权威进度 {c_cur}/{t_cur} (仍缺 {r_cur}) | "
                    f"{res.message} (score_delta={res.score_delta}) — continue for remaining flags."
                ),
            )
        ctx.failed_flag_submits_this_turn += 1
        ctx.failed_flag_submits_this_slice += 1
        if ctx.blackboard is not None:
            ctx.blackboard.rule_out(
                f"flag_candidate:{answer}",
                reason=f"平台拒收答案: {res.message[:120]}",
                step=ctx.current_step,
            )
        return ToolResult(
            ok=False,
            summary=f"Incorrect submission: {res.message}",
            error="incorrect_flag",
        )


class UpdateBlackboardTool(BaseTool):
    """Static tool for recording verified facts, attack surface nodes, and ruled-out paths."""

    name = "update_blackboard"
    description = "Record fact, target status, hypothesis, or ruled_out entry to Blackboard."
    parameters_schema = {
        "type": "object",
        "properties": {
            "entry_type": {
                "type": "string",
                "enum": ["fact", "target", "hypothesis", "rule_out", "pivot_edge"],
                "description": "Entry type.",
            },
            "content": {"type": "string", "description": "Fact, target path, or dead end."},
            "detail": {"type": "string", "description": "Evidence or reason."},
            "evidence_refs": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional structured evidence_ref IDs from tool outputs.",
            },
            "target_status": {
                "type": "string",
                "enum": ["untested", "probing", "exploited", "dead"],
                "description": "Status for target.",
            },
            "surface_type": {"type": "string", "description": "Surface type (e.g. http_route)."},
            "tried": {"type": "string", "description": "Optional tried action/payload for rule_out."},
            "observed": {"type": "string", "description": "Optional concrete observed result for rule_out."},
            "excluded": {"type": "string", "description": "Optional ruled-out scope/assumption for rule_out."},
            "from_role": {"type": "string", "description": "Source host/role for pivot_edge."},
            "to_role": {"type": "string", "description": "Destination host/role for pivot_edge."},
            "service": {"type": "string", "description": "Service/protocol for pivot_edge."},
            "cred_id": {"type": "string", "description": "Optional cred:// ref for pivot_edge."},
            "oracle": {"type": "string", "description": "Optional success oracle for pivot_edge."},
            "priority": {"type": "integer", "description": "Optional priority (1=highest) for pivot_edge."},
        },
        "required": ["entry_type", "content"],
        "additionalProperties": False,
    }

    def __init__(self, ctx: _SolverRuntimeContext) -> None:
        self._ctx = ctx

    def _active_ctx(self) -> _SolverRuntimeContext:
        return _ACTIVE_SOLVER_CTX.get() or self._ctx

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        ctx = self._active_ctx()
        bb = ctx.blackboard
        if bb is None:
            return ToolResult(ok=False, summary="No active blackboard bound.", error="no_blackboard")
        entry_type = str(kwargs.get("entry_type", "fact"))
        content = str(kwargs.get("content", "")).strip()
        detail = str(kwargs.get("detail", "")).strip()
        step = ctx.current_step

        changed = False
        progressed = False
        if entry_type == "fact":
            raw_ev_refs = kwargs.get("evidence_refs")
            explicit_refs = (
                [str(r).strip() for r in raw_ev_refs if str(r).strip()]
                if isinstance(raw_ev_refs, list)
                else []
            )
            cur_gen = max(1, int(getattr(bb, "instance_generation", 1) or 1))
            has_registry = bool(getattr(bb, "evidence_registry", None))
            if explicit_refs or has_registry:
                refs = explicit_refs or ([f"step:{step}:tool_observed"] if detail else [])
                changed = bb.add_fact(
                    content,
                    evidence=detail,
                    evidence_refs=refs,
                    step=step,
                    state="verified" if (refs and detail) else ("verified" if explicit_refs else "candidate"),
                    validate_evidence_registry=True,
                    current_gen=cur_gen,
                )
            else:
                refs = [f"step:{step}:tool_observed"] if detail else []
                changed = bb.add_fact(
                    content,
                    evidence=detail,
                    evidence_refs=refs,
                    step=step,
                    state="verified" if detail else "candidate",
                )
            progressed = bool(changed and (detail or explicit_refs))
        elif entry_type == "pivot_edge":
            from_r = str(kwargs.get("from_role") or "entry").strip()
            to_r = str(kwargs.get("to_role") or content).strip()
            svc = str(kwargs.get("service") or "unknown").strip()
            cred_id = str(kwargs.get("cred_id") or "").strip()
            oracle = str(kwargs.get("oracle") or detail).strip()
            try:
                prio = int(kwargs.get("priority", 5) or 5)
            except (TypeError, ValueError):
                prio = 5
            raw_ev_refs = kwargs.get("evidence_refs")
            explicit_refs = (
                [str(r).strip() for r in raw_ev_refs if str(r).strip()]
                if isinstance(raw_ev_refs, list)
                else []
            )
            cur_gen = max(1, int(getattr(bb, "instance_generation", 1) or 1))
            rejected_refs: list[str] = []
            for ref in explicit_refs:
                ok_ref, ref_reason = bb.validate_evidence_ref_for_gen(
                    ref,
                    current_gen=cur_gen,
                    require_registered=True,
                )
                if not ok_ref:
                    rejected_refs.append(f"{ref}({ref_reason})")
            edge_rec = bb.add_pivot_edge(
                from_r,
                to_r,
                svc,
                cred_id=cred_id,
                oracle=oracle,
                last_error=(
                    f"rejected_evidence_refs:{','.join(rejected_refs[:3])}"
                    if rejected_refs
                    else ""
                ),
                priority=prio,
                observed_gen=cur_gen,
                evidence_refs=explicit_refs,
                validate_evidence_registry=True,
                current_gen=cur_gen,
            )
            changed = edge_rec is not None
            progressed = bool(changed)
            if edge_rec is not None and ctx.evidence_store is not None:
                try:
                    ctx.evidence_store.upsert_pivot_edge(
                        ctx.challenge_id,
                        edge_rec.edge_id,
                        from_role=edge_rec.from_role,
                        to_role=edge_rec.to_role,
                        service=edge_rec.service,
                        cred_id=edge_rec.cred_id,
                        status=edge_rec.status,
                        oracle=edge_rec.oracle,
                        last_error=edge_rec.last_error,
                        priority=edge_rec.priority,
                        observed_gen=edge_rec.observed_gen,
                        verified_gen=edge_rec.verified_gen,
                    )
                except Exception:
                    pass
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
            tried_val = str(kwargs.get("tried", "") or "").strip()
            observed_val = str(kwargs.get("observed", "") or "").strip()
            excluded_val = str(kwargs.get("excluded", "") or "").strip()
            changed = bb.rule_out(
                content,
                reason=detail or observed_val or "confirmed dead end",
                step=step,
                tried=tried_val,
                observed=observed_val,
                excluded=excluded_val,
            )
            if changed:
                ctx.rule_out_recorded = True

        extra_note = ""
        if entry_type == "pivot_edge" and rejected_refs:
            extra_note = f" rejected_evidence_refs={rejected_refs}"
        if progressed:
            ctx.blackboard_progressed = True
        return ToolResult(
            ok=True,
            summary=f"Blackboard updated ({entry_type}, changed={changed}).{extra_note}",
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


def _load_prompt_with_fallback(path: Path, fallback: str) -> str:
    if path.exists():
        text = path.read_text(encoding="utf-8").strip()
        if text:
            return text
    return fallback


_DEFAULT_REASONER_PROMPT = (
    "You are the Pro-tier Reasoner of Tihu-Agent. You do NOT inspect raw transcripts. "
    "Based ONLY on the Blackboard snapshot, EvidenceStore verified/ruled-out ledger, "
    "AdvisorReview verdict, and budget context, output ONE strict JSON object with keys: "
    "intents (1..max_intent_workers items with intent_id, goal, target_surface, constraints, avoid_list, max_steps), "
    "unlock_hint (bool), fallback_deep_pro (bool), deep_pro_goal (string), reason_note (string), stop_challenge (bool)."
)

_DEFAULT_BOOTSTRAP_GUIDE = (
    "## Bootstrap Scouting (Phase 1)\n"
    "Spend at most 4-5 fast steps mapping endpoints, services, tech stack, and preliminary clues. "
    "Record TargetNodes and candidate facts via update_blackboard; do NOT tunnel on one unverified guess."
)

_DEFAULT_SUPERVISOR_PROMPT = (
    "你是 Tihu-Agent 的只读状态督导（Supervisor）。仅根据题目信息、黑板快照、已沉淀脚本、"
    "最近工具输出摘要、审校裁决与离线参考线索进行纯软件工程督导：严禁脱离已验证目标指纹与工具输出"
    "杜撰无关 CVE、组件名或框架版本，严禁输出具体漏洞利用载荷；若离线参考线索与当前目标不符须忽略。"
    "用不超过 6 行精炼中文输出：1) 应立即剪枝的死路（提示记录 rule_out）；"
    "2) 2 个最高信息增益的新切入假设与首选工具核验动作。"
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
        prompt_fence_nonce: str | None = None,
        reset_used_challenge_ids: list[str] | None = None,
    ) -> None:
        self.settings = settings
        self.adapter = adapter
        self.llm_router = llm_router
        self.budget = budget
        self.evolution = evolution
        self.checkpoints = checkpoints
        self.logger = logger
        self.evidence_store = evidence_store
        self.prompt_fence_nonce: str = (prompt_fence_nonce or "").strip() or secrets.token_hex(16)
        self._orch_reset_used_ids: list[str] = (
            reset_used_challenge_ids if reset_used_challenge_ids is not None else []
        )

        max_failed_slice = max(
            1, int(getattr(settings.budget, "max_failed_flag_submits_per_slice", 3) or 3)
        )
        self._ctx = _SolverRuntimeContext(
            adapter,
            logger=logger,
            max_failed_flag_submits_per_slice=max_failed_slice,
        )
        self._last_flag_submit_mono: float = 0.0

        def _get_active_challenge_id() -> str:
            return (_ACTIVE_SOLVER_CTX.get() or self._ctx).challenge_id

        def _get_active_category() -> str:
            act = _ACTIVE_SOLVER_CTX.get() or self._ctx
            if act.category:
                return act.category
            if act.blackboard is not None and act.blackboard.category:
                return str(act.blackboard.category)
            return ""

        def _get_active_step_limit() -> int | None:
            return (_ACTIVE_SOLVER_CTX.get() or self._ctx).effective_step_limit

        def _get_active_scripts_dir() -> Path | None:
            act = _ACTIVE_SOLVER_CTX.get() or self._ctx
            if act.scripts_dir is not None:
                return act.scripts_dir
            if act.challenge_id:
                return self.settings.ensure_challenge_workspace(act.challenge_id)
            return None

        def _get_active_cwd() -> Path | None:
            sdir = _get_active_scripts_dir()
            if sdir is not None:
                return sdir.parent
            return None

        def _get_active_blackboard() -> Blackboard | None:
            return (_ACTIVE_SOLVER_CTX.get() or self._ctx).blackboard

        def _get_active_peer_blocked_ips() -> set[str]:
            act = _ACTIVE_SOLVER_CTX.get() or self._ctx
            getter = getattr(act, "peer_blocked_ips_getter", None)
            if callable(getter):
                try:
                    return set(getter() or ())
                except Exception:
                    return set()
            return set()

        def _get_active_verified_stack() -> list[str]:
            act = _ACTIVE_SOLVER_CTX.get() or self._ctx
            bb = act.blackboard
            if bb is None:
                return []
            ch_spec = getattr(act, "challenge", None)
            st_cp = getattr(act, "state", None)
            if ch_spec is not None and st_cp is not None:
                try:
                    return self.extract_verified_stack_fingerprints(ch_spec, st_cp)
                except Exception:
                    pass
            try:
                dummy_ch = ChallengeSpec(
                    challenge_id=act.challenge_id or bb.challenge_id or "unknown",
                    title="",
                    category=act.category or getattr(bb, "category", "") or "web",
                    description="",
                    target_url="",
                )
                dummy_st = ChallengeCheckpoint(challenge_id=dummy_ch.challenge_id, blackboard=bb)
                return self.extract_verified_stack_fingerprints(dummy_ch, dummy_st)
            except Exception:
                return []

        class _ScopedTargetHealthProxy:
            """ContextVar-scoped facade forwarding tool health signals to the active challenge's TargetHealthMonitor."""

            def _monitor(self) -> Any:
                cid = _get_active_challenge_id() or "__global__"
                return get_target_health_monitor(cid)

            @staticmethod
            def _supports_host_port(fn: Any) -> bool:
                try:
                    return "host_port" in inspect.signature(fn).parameters
                except Exception:
                    return False

            def record_outcome(
                self,
                *,
                ok: bool,
                status_code: int | None = None,
                error: str | None = None,
                host_port: str | None = None,
            ) -> Any:
                fn = self._monitor().record_outcome
                if host_port is not None and self._supports_host_port(fn):
                    return fn(ok=ok, status_code=status_code, error=error, host_port=host_port)
                return fn(ok=ok, status_code=status_code, error=error)

            def is_degraded(self, host_port: str | None = None) -> bool:
                fn = self._monitor().is_degraded
                if host_port is not None and self._supports_host_port(fn):
                    return bool(fn(host_port=host_port))
                return bool(fn())

            def backoff_sec(self, host_port: str | None = None) -> float:
                fn = self._monitor().backoff_sec
                if host_port is not None and self._supports_host_port(fn):
                    return float(fn(host_port=host_port))
                return float(fn())

            def allowed_subagent_concurrency(
                self, default_max: int = 1, host_port: str | None = None
            ) -> int:
                fn = self._monitor().allowed_subagent_concurrency
                if host_port is not None and self._supports_host_port(fn):
                    return int(fn(default_max, host_port=host_port))
                return int(fn(default_max))

            def failure_rate(self) -> float:
                return float(self._monitor().failure_rate())

            def snapshot(self) -> dict[str, Any]:
                return dict(self._monitor().snapshot())

        self.target_health_proxy = _ScopedTargetHealthProxy()
        self.lease_manager = IntentLeaseManager()
        self.broker = InternalTypedBroker(
            self.adapter,
            lease_manager=self.lease_manager,
        )
        self._ctx.broker = self.broker

        self.registry = ToolRegistry()
        for tool in tools:
            if hasattr(tool, "bind_challenge_getter") and callable(getattr(tool, "bind_challenge_getter")):
                tool.bind_challenge_getter(_get_active_challenge_id)
            if hasattr(tool, "bind_category_getter") and callable(getattr(tool, "bind_category_getter")):
                tool.bind_category_getter(_get_active_category)
            if hasattr(tool, "bind_step_limit_getter") and callable(getattr(tool, "bind_step_limit_getter")):
                tool.bind_step_limit_getter(_get_active_step_limit)
            if hasattr(tool, "bind_scripts_dir_getter") and callable(getattr(tool, "bind_scripts_dir_getter")):
                tool.bind_scripts_dir_getter(_get_active_scripts_dir)
            if hasattr(tool, "bind_cwd_getter") and callable(getattr(tool, "bind_cwd_getter")):
                tool.bind_cwd_getter(_get_active_cwd)
            if hasattr(tool, "bind_target_health") and callable(getattr(tool, "bind_target_health")):
                tool.bind_target_health(self.target_health_proxy)
            if hasattr(tool, "bind_blackboard_getter") and callable(getattr(tool, "bind_blackboard_getter")):
                tool.bind_blackboard_getter(_get_active_blackboard)
            if hasattr(tool, "bind_evidence_store") and callable(getattr(tool, "bind_evidence_store")):
                tool.bind_evidence_store(self.evidence_store)
            if hasattr(tool, "bind_peer_blocked_ips_getter") and callable(getattr(tool, "bind_peer_blocked_ips_getter")):
                tool.bind_peer_blocked_ips_getter(_get_active_peer_blocked_ips)
            if hasattr(tool, "bind_verified_stack_getter") and callable(getattr(tool, "bind_verified_stack_getter")):
                tool.bind_verified_stack_getter(_get_active_verified_stack)
            if hasattr(tool, "bind_broker") and callable(getattr(tool, "bind_broker")):
                tool.bind_broker(self.broker)
            if hasattr(tool, "bind_lease_manager") and callable(getattr(tool, "bind_lease_manager")):
                tool.bind_lease_manager(self.lease_manager)
            self.registry.register(tool)
        if self.registry.get("update_blackboard") is None:
            self.registry.register(UpdateBlackboardTool(self._ctx))
        if self.registry.get("submit_flag") is None:
            self.registry.register(SubmitFlagTool(self._ctx))
        http_ref = self.registry.get("http_client")
        batch_ref = self.registry.get("batch_probe")
        if http_ref is not None and batch_ref is not None and hasattr(batch_ref, "bind_http_tool"):
            batch_ref.bind_http_tool(http_ref)  # type: ignore[arg-type]
        # Freeze tool schemas immediately for strict Prefix Caching stability
        self.registry.freeze_schemas()

        self.system_prompt = load_static_system_prompt(settings.prompts_dir)
        self.reasoner_system_prompt = _load_prompt_with_fallback(
            settings.prompts_dir / "reasoner.md", _DEFAULT_REASONER_PROMPT
        )
        self.bootstrap_guide = _load_prompt_with_fallback(
            settings.prompts_dir / "bootstrap.md", _DEFAULT_BOOTSTRAP_GUIDE
        )
        self.supervisor_system_prompt = _load_prompt_with_fallback(
            settings.prompts_dir / "supervisor.md", _DEFAULT_SUPERVISOR_PROMPT
        )
        self.handoff_mgr = ChapHandoffManager(
            step_threshold=settings.budget.chap_step_threshold,
            token_threshold=settings.budget.chap_token_threshold,
            handoff_prompt_path=settings.prompts_dir / "planner_handoff.md",
        )
        self.hint_policy = HintChestPolicy(settings.budget, hint_mode=settings.hint_mode)
        self.advisor = AdvisorReview()

        worker_tools: list[BaseTool] = list(self.registry._tools)
        if self.registry.get("query_ledger") is None:
            worker_tools.append(LedgerQueryTool(evidence_store=self.evidence_store))
        self.intent_worker = IntentWorker(
            settings=settings,
            llm_router=llm_router,
            tools=worker_tools,
            budget=budget,
            logger=logger,
            prompt_fence_nonce=self.prompt_fence_nonce,
        )
        for wt_name in self.intent_worker.registry.list_names():
            wt_obj = self.intent_worker.registry.get(wt_name)
            if hasattr(wt_obj, "bind_challenge_getter") and callable(getattr(wt_obj, "bind_challenge_getter")):
                wt_obj.bind_challenge_getter(_get_active_challenge_id)
            if hasattr(wt_obj, "bind_category_getter") and callable(getattr(wt_obj, "bind_category_getter")):
                wt_obj.bind_category_getter(_get_active_category)
            if hasattr(wt_obj, "bind_step_limit_getter") and callable(getattr(wt_obj, "bind_step_limit_getter")):
                wt_obj.bind_step_limit_getter(_get_active_step_limit)
            if hasattr(wt_obj, "bind_scripts_dir_getter") and callable(getattr(wt_obj, "bind_scripts_dir_getter")):
                wt_obj.bind_scripts_dir_getter(_get_active_scripts_dir)
            if hasattr(wt_obj, "bind_cwd_getter") and callable(getattr(wt_obj, "bind_cwd_getter")):
                wt_obj.bind_cwd_getter(_get_active_cwd)
            if hasattr(wt_obj, "bind_target_health") and callable(getattr(wt_obj, "bind_target_health")):
                wt_obj.bind_target_health(self.target_health_proxy)
            if hasattr(wt_obj, "bind_blackboard_getter") and callable(getattr(wt_obj, "bind_blackboard_getter")):
                wt_obj.bind_blackboard_getter(_get_active_blackboard)
            if hasattr(wt_obj, "bind_evidence_store") and callable(getattr(wt_obj, "bind_evidence_store")):
                wt_obj.bind_evidence_store(self.evidence_store)
            if hasattr(wt_obj, "bind_peer_blocked_ips_getter") and callable(getattr(wt_obj, "bind_peer_blocked_ips_getter")):
                wt_obj.bind_peer_blocked_ips_getter(_get_active_peer_blocked_ips)
            if hasattr(wt_obj, "bind_verified_stack_getter") and callable(getattr(wt_obj, "bind_verified_stack_getter")):
                wt_obj.bind_verified_stack_getter(_get_active_verified_stack)
        self.broker.set_event_callback(
            lambda ev_type, cid, data: self.logger.log_event(
                ev_type, challenge_id=cid, data=data
            )
        )
        self.intent_worker.bind_broker(self.broker)
        self.intent_worker.bind_lease_manager(self.lease_manager)
        # WP-E2 per-challenge observation masking & read-back telemetry
        self._obs_mask_telemetry: dict[str, dict[str, int]] = {}
        self._masked_tool_sigs_by_cid: dict[str, set[str]] = {}

    @staticmethod
    def _extract_runtime_signals(blackboard: Blackboard) -> str:
        """Collect sanitized runtime technology/component/header fingerprints for EvolutionMemory."""
        parts: list[str] = []
        for f in blackboard.verified_only()[-8:]:
            parts.append(f.statement)
            if f.evidence:
                parts.append(f.evidence[:120])
        for c in blackboard.candidate_only()[-6:]:
            parts.append(c.statement)
        for node in list(blackboard.attack_surface.values())[:15]:
            parts.append(f"{node.surface_type} {node.target} {node.notes}")
        return " ".join(parts)[:1800]

    def _retrieve_experiences_md(
        self,
        challenge: ChallengeSpec,
        blackboard: Blackboard,
    ) -> str:
        signals = self._extract_runtime_signals(blackboard)
        experiences = self.evolution.retrieve_top_k(
            challenge,
            k=3,
            corpus_version=self.settings.corpus_version,
            runtime_signals=signals or None,
        )
        return self.evolution.format_experiences_markdown(experiences)

    _RAG_STOPWORDS: frozenset[str] = frozenset(
        {
            "http",
            "https",
            "html",
            "body",
            "text",
            "plain",
            "charset",
            "utf",
            "content",
            "type",
            "length",
            "server",
            "date",
            "connection",
            "alive",
            "keep",
            "close",
            "status",
            "code",
            "true",
            "false",
            "none",
            "null",
            "default",
            "target",
            "challenge",
            "unknown",
            "endpoint",
            "route",
            "http_route",
            "probing",
            "untested",
            "verified",
            "candidate",
            "fact",
            "notes",
            "flag",
            "test",
            "example",
            "dummy",
            "placeholder",
            "mock",
            "ok",
            "get",
            "post",
            "put",
            "head",
            "localhost",
            "index",
            "home",
            "page",
            "title",
            "form",
            "fields",
            # Chinese pre_recon / blackboard boilerplate stopwords
            "预扫",
            "指纹",
            "响应",
            "响应头",
            "路由",
            "表单",
            "注释",
            "脚本",
            "采集",
            "探测",
            "可达",
            "端点",
            "可达端点",
            "入口",
            "表单入口",
            "页面",
            "提取",
            "特征",
            "识别",
            "静态",
            "解析",
            "抽取",
            "暴露",
            "线索",
            "同源",
            "并发",
            "目标",
            "状态",
            "未知",
            "模板",
            "统一",
            "基线",
            # v0.9.0 P1-1: Expanded HTTP/tool/log boilerplate stopwords
            "content",
            "type",
            "length",
            "server",
            "date",
            "cache",
            "control",
            "connection",
            "keep",
            "alive",
            "encoding",
            "charset",
            "utf",
            "text",
            "html",
            "plain",
            "application",
            "json",
            "header",
            "headers",
            "body",
            "status",
            "code",
            "http",
            "https",
            "url",
            "uri",
            "path",
            "method",
            "request",
            "response",
            "error",
            "message",
            "data",
            "result",
            "summary",
            "output",
            "stdout",
            "stderr",
            "exit",
            "timeout",
            "none",
            "true",
            "false",
            "null",
            "unknown",
            "default",
            "value",
            "name",
            "item",
            "list",
            "dict",
            "info",
            "debug",
            "warn",
            "warning",
            "step",
            "round",
            "slice",
            "tool",
            "call",
            "calls",
            "http_route",
        }
    )
    _RAG_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
    _RAG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{12,}\b")
    _RAG_TOKEN_RE = re.compile(
        r"cve-\d{4}-\d{4,7}|\d+(?:\.\d+){1,3}(?:-[a-z0-9]+)?|[a-zA-Z][a-zA-Z0-9_.-]{1,28}|[\u4e00-\u9fff]{2,8}|\b(?:403|406|500|5005|8080|3306|6379|27017|445|389|88|22|23)\b",
        re.IGNORECASE,
    )
    _SEARCH_DOCS_HIT_LINE_RE = re.compile(r"^\[\d+\]\s+(\S+)\s+\(", re.MULTILINE)

    @staticmethod
    def _is_doc_compatible_with_category(doc_id: str, category: str) -> bool:
        """Delegate to docs_index.is_doc_compatible_with_category with safe local fallback."""
        fn = getattr(_docs_index_mod, "is_doc_compatible_with_category", None)
        if callable(fn):
            try:
                return bool(fn(doc_id, category))
            except Exception:
                pass
        cat = str(category or "").strip().lower()
        if not cat or cat == "unknown":
            return True
        low = str(doc_id or "").strip().lower().replace("\\", "/")
        base = low.rsplit("/", 1)[-1]
        if cat in ("binary_reverse", "reverse", "pwn"):
            if any(m in base for m in ("xss_ssti_deser", "web_patterns", "web_frameworks", "web_security")):
                return False
        elif cat == "web":
            if any(m in base for m in ("binary_reverse", "binary_", "pwn", "reverse_")):
                return False
        return True

    @classmethod
    def _extract_rag_query_from_state(
        cls,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        recent_outputs: list[str] | None = None,
    ) -> tuple[str, list[str]]:
        """Deterministically extract a concise (<=256 char) fingerprint query & safe dead-end exclude_terms."""
        raw_blobs: list[str] = []
        if challenge.title:
            raw_blobs.append(challenge.title)
        if challenge.description:
            raw_blobs.append(challenge.description.strip()[:400])
        if challenge.category and challenge.category != "unknown":
            raw_blobs.append(challenge.category.replace("_", " "))
        for tag in challenge.tags[:4]:
            if tag and tag != "unknown":
                raw_blobs.append(str(tag))

        # Prioritize fresh runtime tool outputs & non-pre_recon verified facts over boilerplate pre_recon
        for snippet in reversed((recent_outputs or [])[-6:]):
            if snippet:
                raw_blobs.append(snippet[:220])

        non_pre_verified: list[Any] = []
        pre_verified: list[Any] = []
        for f in state.blackboard.verified_only():
            is_pre = bool(f.evidence_refs and all("pre_recon" in r for r in f.evidence_refs)) or (
                f.statement.startswith("预扫")
            )
            if is_pre:
                pre_verified.append(f)
            else:
                non_pre_verified.append(f)

        for f in non_pre_verified[-6:]:
            raw_blobs.append(f.statement[:160])
            if f.evidence:
                raw_blobs.append(f.evidence[:120])
        for c in state.blackboard.candidate_only()[-4:]:
            if not c.statement.startswith("验证门拦截"):
                raw_blobs.append(c.statement[:120])
        for node in list(state.blackboard.attack_surface.values())[:10]:
            if node.status != "dead":
                raw_blobs.append(f"{node.target} {node.notes[:100]}")
        for f in pre_verified[-4:]:
            raw_blobs.append(f.statement[:160])

        cleaned_tokens: list[str] = []
        seen: set[str] = set()
        for blob in raw_blobs:
            # Strip URL scheme+host+port ONLY so URL path segments remain searchable
            sanitized = re.sub(r"https?://[^/\s]+", " ", blob)
            sanitized = cls._RAG_IP_RE.sub(" ", sanitized)
            sanitized = cls._RAG_HEX_RE.sub(" ", sanitized)
            sanitized = re.sub(r"/(?:app|tmp|var|usr|etc|home)/\S+", " ", sanitized)
            for m in cls._RAG_TOKEN_RE.findall(sanitized):
                tok = m.strip("._-").lower()
                if not tok or len(tok) < 2:
                    continue
                if tok in cls._RAG_STOPWORDS or tok in seen:
                    continue
                seen.add(tok)
                cleaned_tokens.append(tok)
                if len(cleaned_tokens) >= 24:
                    break
            if len(cleaned_tokens) >= 24:
                break

        query_parts: list[str] = []
        total_len = 0
        for tok in cleaned_tokens:
            add_len = len(tok) + (1 if query_parts else 0)
            if total_len + add_len > 256:
                break
            query_parts.append(tok)
            total_len += add_len
        query = " ".join(query_parts).strip()

        # Build query overlap guard (full tokens + split sub-tokens) so query terms are NEVER excluded
        query_overlap_guard: set[str] = set(seen)
        for qt in list(seen):
            for sub in re.split(r"[_./:-]+", qt):
                if len(sub) >= 2:
                    query_overlap_guard.add(sub)

        exclude_terms: list[str] = []
        excl_seen: set[str] = set()
        for dead in state.blackboard.ruled_out[-8:]:
            raw_item = str(dead.item or "").strip()
            if not raw_item:
                continue
            low_item = raw_item.lower()
            if low_item.startswith(("soft404_uniform:", "soft404_long_prefix:", "flag_candidate:")):
                continue
            # Strictly extract from explicit dead.item ONLY (never scan dead.reason!)
            item_clean = re.sub(r"https?://[^/\s]+", " ", raw_item)
            item_clean = cls._RAG_IP_RE.sub(" ", item_clean)
            item_clean = cls._RAG_HEX_RE.sub(" ", item_clean)
            for m in cls._RAG_TOKEN_RE.findall(item_clean):
                etok = m.strip("._-").lower()
                if len(etok) < 2 or etok in cls._RAG_STOPWORDS or etok in excl_seen:
                    continue
                if etok == "模板" or etok in query_overlap_guard:
                    continue
                excl_seen.add(etok)
                exclude_terms.append(etok)
                if len(exclude_terms) >= 8:
                    break
            if len(exclude_terms) >= 8:
                break
        return query, exclude_terms

    @classmethod
    def extract_verified_stack_fingerprints(
        cls,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        recent_outputs: list[str] | None = None,
    ) -> list[str]:
        """Extract concrete product/framework/CVE/stack tokens for strict advisory gating."""
        sources: list[str] = []
        if challenge.title:
            sources.append(challenge.title)
        if challenge.description:
            sources.append(challenge.description.strip()[:500])
        for tag in challenge.tags[:6]:
            if tag and tag.lower() != "unknown":
                sources.append(str(tag))
        for f in state.blackboard.verified_only()[-12:]:
            if f.statement:
                sources.append(f.statement[:200])
            if f.evidence:
                sources.append(f.evidence[:160])
        for node in list(state.blackboard.attack_surface.values())[:12]:
            if node.status != "dead":
                sources.append(f"{node.target} {node.notes[:120]}")
        for snippet in (recent_outputs or [])[-6:]:
            if snippet and not cls._is_docs_noise_snippet(snippet):
                sources.append(snippet[:320])

        fp_tokens: list[str] = []
        seen: set[str] = set()
        header_val_re = re.compile(
            r"(?i)\b(?:server|x-powered-by|x-generator|x-framework|x-aspnet-version|via)\s*:\s*([^\r\n;]{2,64})"
        )
        for blob in sources:
            sanitized = re.sub(r"https?://[^/\s]+", " ", blob)
            sanitized = cls._RAG_IP_RE.sub(" ", sanitized)
            sanitized = cls._RAG_HEX_RE.sub(" ", sanitized)
            # Prioritize explicit header product signatures first
            for hm in header_val_re.finditer(sanitized):
                for sub in re.findall(r"[A-Za-z][A-Za-z0-9_.-]{1,28}", hm.group(1)):
                    tok = sub.strip("._-").lower()
                    if len(tok) >= 2 and tok not in cls._RAG_STOPWORDS and tok not in seen:
                        seen.add(tok)
                        fp_tokens.append(tok)
            for m in cls._RAG_TOKEN_RE.findall(sanitized):
                tok = m.strip("._-").lower()
                if len(tok) < 2 or tok in cls._RAG_STOPWORDS or tok in seen:
                    continue
                if re.fullmatch(r"\d+", tok):
                    continue
                seen.add(tok)
                fp_tokens.append(tok)
                if len(fp_tokens) >= 32:
                    return fp_tokens
        return fp_tokens

    async def _run_auto_rag(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        anchor: Literal["bootstrap", "supervisor", "reasoner"],
        recent_outputs: list[str] | None = None,
    ) -> str:
        """Just-in-Time dual-anchor offline RAG returning compact <=950 char Markdown (or '' when low signal)."""
        if not self.settings.enable_docs_search:
            return ""
        if anchor == "bootstrap" and not self.settings.budget.enable_auto_rag_on_bootstrap:
            return ""
        if anchor in ("supervisor", "reasoner") and not self.settings.budget.enable_auto_rag_on_stagnation:
            return ""

        query, exclude_terms = self._extract_rag_query_from_state(
            challenge, state, recent_outputs=recent_outputs
        )
        if not query:
            self.logger.log_event(
                "auto_rag_skipped_or_empty",
                challenge_id=challenge.challenge_id,
                data={"anchor": anchor, "query": "", "reason": "no_signal_tokens"},
            )
            return ""

        max_hits = max(1, min(int(self.settings.budget.auto_rag_max_hits or 3), 5))
        min_score = float(self.settings.budget.auto_rag_min_score_threshold or 0.0)
        already_keys = set(state.injected_rag_doc_ids)
        already_bare = {k for k in already_keys if "#" not in k}
        fetch_limit = min(16, max_hits + len(already_keys) + 4)
        verified_stack = self.extract_verified_stack_fingerprints(
            challenge, state, recent_outputs=recent_outputs
        )

        search_kwargs: dict[str, Any] = {
            "corpus_version": self.settings.corpus_version,
            "limit": fetch_limit,
            "kb_dir": self.settings.kb_dir,
            "enabled": self.settings.enable_docs_search,
            "mode": "all",
            "evolution_db_dir": self.settings.evolution_db_dir,
            "diversify_modes": True,
            "exclude_terms": exclude_terms or None,
        }
        try:
            sig_params = inspect.signature(search_docs).parameters
            if "category" in sig_params and challenge.category:
                search_kwargs["category"] = challenge.category
            if "exclude_challenge_id" in sig_params and challenge.challenge_id:
                search_kwargs["exclude_challenge_id"] = challenge.challenge_id
            if "verified_stack" in sig_params:
                search_kwargs["verified_stack"] = verified_stack or None
            if "strict_advisory_gate" in sig_params:
                search_kwargs["strict_advisory_gate"] = True
            if "exclude_doc_spans" in sig_params and already_keys:
                search_kwargs["exclude_doc_spans"] = sorted(already_keys)
        except Exception:
            pass

        t0 = time.monotonic()
        try:
            hits = await asyncio.to_thread(search_docs, query, **search_kwargs)
        except Exception as exc:
            self.logger.log_event(
                "auto_rag_skipped_or_empty",
                challenge_id=challenge.challenge_id,
                data={"anchor": anchor, "query": query[:120], "reason": f"error:{type(exc).__name__}"},
            )
            return ""
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)

        loaded_skill_files = {
            SKILL_FILE_MAPPING[lbl]
            for lbl in [challenge.category, *challenge.tags]
            if lbl in SKILL_FILE_MAPPING
        }
        picked = []
        for h in hits:
            span_key = f"{h.doc_id}#{h.span}" if h.span else h.doc_id
            if span_key in already_keys or h.doc_id in already_bare:
                continue
            if not self._is_doc_compatible_with_category(h.doc_id, challenge.category):
                continue
            # Never waste an auto-RAG slot re-injecting system_core.md or the active domain skill already in messages[:2]
            doc_low = h.doc_id.lower()
            if doc_low.endswith("prompts/system_core.md"):
                continue
            if any(doc_low.endswith(f"prompts/skills/{sf}") for sf in loaded_skill_files):
                continue
            if min_score > 0.0 and float(h.score) < min_score:
                continue
            picked.append(h)
            already_keys.add(span_key)
            if len(picked) >= max_hits:
                break

        if not picked:
            self.logger.log_event(
                "auto_rag_skipped_or_empty",
                challenge_id=challenge.challenge_id,
                data={
                    "anchor": anchor,
                    "query": query[:120],
                    "reason": "no_new_high_confidence_hits",
                    "raw_hits": len(hits),
                    "elapsed_ms": elapsed_ms,
                },
            )
            return ""

        header = "[离线参考线索·须结合当前靶机实证]"
        lines: list[str] = [header]
        served_keys: list[str] = []
        served_doc_ids: list[str] = []
        for idx, hit in enumerate(picked, 1):
            span_key = f"{hit.doc_id}#{hit.span}" if hit.span else hit.doc_id
            compact_snip = re.sub(r"\s+", " ", (hit.snippet or "").strip())[:280]
            entry = f"{idx}. `{hit.doc_id}` ({hit.span}): {compact_snip}"
            candidate_text = "\n".join([*lines, entry])
            if len(candidate_text) > 950:
                rem = 950 - len("\n".join(lines)) - 1
                if rem >= 60:
                    lines.append(entry[:rem])
                    served_keys.append(span_key)
                    served_doc_ids.append(hit.doc_id)
                break
            lines.append(entry)
            served_keys.append(span_key)
            served_doc_ids.append(hit.doc_id)

        if not served_keys:
            return ""

        for skey in served_keys:
            if skey not in state.injected_rag_doc_ids:
                state.injected_rag_doc_ids.append(skey)
        for did in served_doc_ids:
            if did not in state.served_rag_doc_ids:
                state.served_rag_doc_ids.append(did)
        state.auto_rag_triggers += 1
        state.auto_rag_total_hits += len(served_keys)
        self.logger.log_event(
            "auto_rag_injected",
            challenge_id=challenge.challenge_id,
            data={
                "anchor": anchor,
                "query": query[:160],
                "hits": len(served_keys),
                "doc_ids": served_keys,
                "elapsed_ms": elapsed_ms,
            },
        )
        return "\n".join(lines)[:950]

    def _record_manual_search_docs_metrics(self, state: ChallengeCheckpoint, result: ToolResult) -> None:
        state.tool_search_docs_calls += 1
        summary = result.summary or ""
        if (not result.ok) or ("No KB/doc matches" in summary):
            state.tool_search_docs_zero_hits += 1
            return
        for did in self._SEARCH_DOCS_HIT_LINE_RE.findall(summary):
            if did and did not in state.served_rag_doc_ids:
                state.served_rag_doc_ids.append(did)

    def _apply_tool_diagnostic_lifts(
        self,
        *,
        tc_name: str,
        tc_args: dict[str, Any],
        result: ToolResult,
        state: ChallengeCheckpoint,
        challenge_id: str,
    ) -> str:
        """Lift high-signal tool diagnostics into Blackboard / next-turn hint (v0.8.2)."""
        summary = result.summary or ""
        if tc_name == "search_docs":
            self._record_manual_search_docs_metrics(state, result)
            return ""

        if tc_name == "batch_probe" and "疑似统一模板/软404基线响应" in summary:
            raw_url = str(tc_args.get("url") or "").strip() or "(batch_probe_target)"
            norm_url = raw_url.rstrip("/") or raw_url
            if norm_url not in state.lifted_soft404_urls:
                state.lifted_soft404_urls.append(norm_url)
                # batch_probe compares body_txt[:2000]; protect long/truncated bodies, non-404s, and API/JSON endpoints
                m_c1 = re.search(r"C1\([^)]*\):\s*HTTP\s+(\d+)\s+len=(\d+)(?:\.\.(\d+))?([^\n]*)", summary)
                dom_status = int(m_c1.group(1)) if m_c1 else 0
                dom_max_len = int(m_c1.group(3) or m_c1.group(2)) if m_c1 else 0
                c1_tail = (m_c1.group(4) or "") if m_c1 else ""
                m_snip = re.search(r"样本=(.*)$", c1_tail)
                c1_snippet = (m_snip.group(1) or "").strip() if m_snip else ""
                may_have_tail_diff = bool(result.truncated) or dom_max_len > 2000
                is_api_or_json = (
                    c1_snippet.startswith(("{", "["))
                    or bool(re.search(r'(?i)"(?:code|error|msg|message|status|data|detail|ok)"\s*:', c1_snippet))
                    or bool(re.search(r"(?i)/(?:api|graphql|v\d+|rpc|rest)(?:/|$|\?)", norm_url))
                )
                has_explicit_soft404_text = bool(
                    re.search(
                        r"(?i)(?:\b404\b|not\s+found|page\s+not\s+found|软\s*404|页面不存在|找不到页面)",
                        c1_snippet,
                    )
                )
                allow_hard_rule_out = (
                    (not may_have_tail_diff)
                    and (not is_api_or_json)
                    and (dom_status in (404, 410) or (dom_status == 200 and has_explicit_soft404_text))
                )
                if may_have_tail_diff:
                    state.blackboard.add_hypothesis(
                        f"soft404_long_prefix:{norm_url}（batch_probe 仅比对前 2000B，长响应尾部可能存在差异，低优先级复核勿硬排除）",
                        priority=4,
                    )
                elif not allow_hard_rule_out:
                    state.blackboard.add_hypothesis(
                        f"uniform_response_low_prio:{norm_url}（HTTP {dom_status} 非 404 或 API/JSON 统一响应，降级为低优先级假设勿硬排除合法接口）",
                        priority=4,
                    )
                else:
                    state.blackboard.rule_out(
                        f"soft404_uniform:{norm_url}",
                        reason="batch_probe 检出>=60%逐字节一致软404/统一模板基线响应，勿重复在同路由盲目 fuzz",
                        step=state.global_step,
                    )
                self.logger.log_event(
                    "diagnostic_soft404_lifted",
                    challenge_id=challenge_id,
                    data={
                        "url": norm_url,
                        "step": state.global_step,
                        "hard_rule_out": allow_hard_rule_out,
                        "dominant_status": dom_status,
                        "dominant_max_len": dom_max_len,
                        "is_api_or_json": is_api_or_json,
                    },
                )
            return ""

        if tc_name == "binary_inspect":
            if "status=resolved_via_fallback" in summary:
                state.binary_fn_not_found_streak = 0
            elif "function_not_found" in summary:
                state.binary_fn_not_found_streak += 1
                if state.binary_fn_not_found_streak >= 2:
                    self.logger.log_event(
                        "diagnostic_binary_afl_hint",
                        challenge_id=challenge_id,
                        data={"streak": state.binary_fn_not_found_streak, "step": state.global_step},
                    )
                    return (
                        '\n[工具联动建议] 连续多次 function_not_found，'
                        '建议先调用 binary_inspect(action="disasm_func", function_name="afl") 枚举真实函数/地址。'
                    )
            elif result.ok and summary.strip() and "plugin_unavailable" not in summary:
                state.binary_fn_not_found_streak = 0
        return ""

    def _build_solve_scripts_summary(self, challenge_id: str) -> str:
        scripts_dir = self.settings.ensure_challenge_workspace(challenge_id)
        manifest_path = scripts_dir / "manifest.json"
        if manifest_path.exists():
            try:
                raw_m = json.loads(manifest_path.read_text(encoding="utf-8"))
                raw_entries = (
                    (raw_m.get("entries") or raw_m.get("scripts"))
                    if isinstance(raw_m, dict)
                    else (raw_m if isinstance(raw_m, list) else [])
                )
                dict_entries = [it for it in raw_entries if isinstance(it, dict) and it.get("name")] if isinstance(raw_entries, list) else []
                if dict_entries:
                    has_authoritative = all(
                        "dag_valid" in it and "replay_order" in it for it in dict_entries
                    )
                    if has_authoritative:
                        ordered = [
                            it
                            for _, it in sorted(
                                enumerate(dict_entries),
                                key=lambda pair: (
                                    int(pair[1].get("replay_order", pair[0] + 1) or (pair[0] + 1)),
                                    pair[0],
                                ),
                            )
                        ]
                    else:
                        from tihu_agent.tools.python_tool import topological_sort_manifest_entries

                        ordered = topological_sort_manifest_entries(dict_entries)

                    invalid_nodes: list[str] = []
                    dag_lines: list[str] = []
                    for node in ordered:
                        nm = str(node.get("name", ""))
                        stg = str(node.get("stage", ""))
                        role = str(node.get("role", ""))
                        reqs = node.get("requires") or []
                        prods = node.get("produces") or []
                        gen = node.get("last_verified_gen", "")
                        node_issues = list(node.get("dag_issues") or [])
                        node_valid = bool(node.get("dag_valid", True)) and not node_issues
                        if not node_valid:
                            invalid_nodes.append(nm)
                            dag_lines.append(
                                f"  - [{stg}|{role}] {nm} req={reqs} prod={prods} gen={gen} "
                                f"INVALID(dag_valid=false, issues={node_issues})"
                            )
                        else:
                            dag_lines.append(
                                f"  - [{stg}|{role}] {nm} req={reqs} prod={prods} gen={gen}"
                            )
                    if dag_lines:
                        if invalid_nodes:
                            return (
                                f"目录: `{scripts_dir}` | [DAG WARNING: dag_valid=false, "
                                f"{len(invalid_nodes)}/{len(ordered)} 个脚本存在依赖异常({', '.join(invalid_nodes[:6])})，"
                                f"禁止按顺序盲目重放] | DAG脚本({len(ordered)}):\n"
                                + "\n".join(dag_lines)
                            )
                        return f"目录: `{scripts_dir}` | DAG脚本({len(ordered)}):\n" + "\n".join(dag_lines)
            except Exception:
                pass
        existing_scripts = sorted(p.name for p in scripts_dir.iterdir() if p.is_file() and p.name != "manifest.json")
        scripts_desc = ", ".join(existing_scripts) if existing_scripts else "暂无"
        return f"目录: `{scripts_dir}` | 已有脚本: {scripts_desc}"

    @staticmethod
    def _compute_pro_state_digest(bb: Blackboard) -> str:
        """Compute deterministic digest of high-value Blackboard state for Pro novelty gating."""
        parts = [
            f"v={len(bb.verified_only())}",
            f"f={_bb_effective_correct_flags(bb)}/{_bb_effective_total_flags(bb)}",
            f"c={sorted(getattr(bb, 'credentials', {}).keys())}",
            f"cap={sorted(getattr(bb, 'capabilities', {}).keys())}",
            f"pe={sorted(getattr(bb, 'pivot_edge_records', {}).keys())}",
            f"ro={len(bb.ruled_out)}",
            f"s={sorted(k for k, v in bb.attack_surface.items() if v.status == 'exploited')}",
        ]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]

    def _evaluate_pro_takeover_novelty(
        self,
        state: ChallengeCheckpoint,
        *,
        direction_key: str,
        has_new_orthogonal_hypothesis: bool = False,
    ) -> tuple[bool, str, str]:
        """Legacy novelty hook retired for pure-Flash Hot Boost (always permits boost)."""
        digest = self._compute_pro_state_digest(state.blackboard)
        return True, "hot_boost_allowed", digest

    @staticmethod
    def _snapshot_growth_counters(bb: Blackboard) -> dict[str, int]:
        """Normalized program-owned high-value state counters (v1.3.0-M1 WP-A3)."""
        if hasattr(bb, "state_growth_snapshot"):
            return bb.state_growth_snapshot()
        return {
            "credentials": len(getattr(bb, "credentials", {}) or {}),
            "capabilities": len(getattr(bb, "capabilities", {}) or {}),
            "host_roles": len(getattr(bb, "host_roles", {}) or {}),
            "verified_vulns": len(bb.verified_only()),
            "accepted_flags": _bb_effective_correct_flags(bb),
        }

    @staticmethod
    def _compute_state_growth(
        prev_snapshot: dict[str, int],
        curr_snapshot: dict[str, int],
    ) -> int:
        """Compute normalized positive delta across services/hosts/creds/caps/dead_ends/flags (WP-A3)."""
        return Blackboard.compute_state_growth_delta(prev_snapshot, curr_snapshot)

    def _evaluate_hot_lease_decision(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        status: str,
        close_kind: CloseKind,
        reason_msg: str,
        is_stream_non_terminal: bool = False,
        can_retain_hot_lease: Callable[[str, str], tuple[bool, str]] | None = None,
        has_idle_competitor: Callable[[], bool] | None = None,
        has_uncovered_coverage: Callable[[], bool] | None = None,
    ) -> tuple[bool, str, str]:
        """Evaluate whether to retain a warm container instance across slice yields."""
        if is_stream_non_terminal:
            return True, "stream_defer", "single_challenge_stream_non_terminal"
        if not bool(getattr(self.settings.budget, "hot_instance_lease_enabled", True)):
            return False, "release", "hot_lease_disabled"
        non_terminal = (
            status == "step_slice_done"
            or close_kind in ("slice_yield", "no_tool_stop")
        ) and reason_msg not in (
            "solved",
            "budget_paused",
            "terminal_failed",
            "platform_challenge_expired",
        ) and close_kind != "ttl_renewal"
        if not non_terminal:
            return False, "release", f"terminal_or_ttl_exit:{reason_msg or close_kind}"
        min_ttl = float(getattr(self.settings.budget, "hot_instance_lease_min_ttl_sec", 300.0) or 300.0)
        ttl_guard = float(getattr(self.settings.budget, "container_ttl_guard_sec", 0.0) or 0.0)
        if ttl_guard > 0.0 and state.container_started_mono is not None:
            rem_ttl = ttl_guard - (time.monotonic() - state.container_started_mono)
            if rem_ttl <= min_ttl:
                return False, "release", f"insufficient_ttl:{int(rem_ttl)}s<={int(min_ttl)}s"
        if get_target_health_monitor(challenge.challenge_id).is_degraded():
            return False, "release", "target_health_degraded"
        min_flags = int(getattr(self.settings.budget, "hot_instance_lease_min_flags", 2) or 2)
        eff_total = _bb_effective_total_flags(state.blackboard, challenge.total_flags)
        eff_rem = _bb_remaining_flags(state.blackboard, challenge.total_flags)
        if eff_total < min_flags or eff_rem <= 0:
            return False, "release", f"not_high_value_multi_flag:{eff_total}_rem={eff_rem}"
        if callable(can_retain_hot_lease):
            try:
                ok_quota, q_reason = can_retain_hot_lease(challenge.challenge_id, reason_msg)
            except Exception as exc:
                return False, "release", f"quota_callback_error:{type(exc).__name__}"
            if not ok_quota:
                return False, "release", str(q_reason or "quota_denied")
            return True, "retain", str(q_reason or "all_hot_lease_checks_passed")
        if callable(has_idle_competitor) and has_idle_competitor():
            return False, "release", "idle_competitor_waiting"
        if callable(has_uncovered_coverage) and has_uncovered_coverage():
            return False, "release", "uncovered_coverage_waiting"
        return True, "retain", "all_hot_lease_checks_passed"

    _TSG_INGEST_TOOLS: frozenset[str] = frozenset(
        (
            "bash_exec",
            "python_exec",
            "http_client",
            "batch_probe",
            "binary_inspect",
            "code_inspect",
            "agent_prober",
        )
    )
    _BRUTE_FORCE_GUARD_RE = re.compile(
        r"(?i)\b(?:rockyou|hydra|medusa|patator|crackmapexec|dict[_-]?brute|wordlist[_-]?brute|brute[_-]?force)\b"
    )

    def _sync_tsg_metadata_to_store(self, challenge_id: str, bb: Blackboard) -> None:
        if self.evidence_store is None:
            return
        try:
            for ref, rec in list((getattr(bb, "evidence_registry", None) or {}).items()):
                self.evidence_store.upsert_evidence_item(
                    challenge_id,
                    ref,
                    observed_gen=rec.observed_gen,
                    validity_scope=rec.validity_scope,
                    verified_gen=rec.verified_gen,
                    source_tool=rec.source_tool,
                    summary=rec.summary,
                )
            for cid_k, crec in list((getattr(bb, "credentials", None) or {}).items()):
                self.evidence_store.upsert_cred_metadata(
                    challenge_id,
                    cid_k,
                    kind=crec.kind,
                    principal=crec.principal,
                    secret_ref=crec.secret_ref,
                    source_evidence=crec.source_evidence,
                    scope_state=crec.scope_state,
                    observed_gen=crec.observed_gen,
                    validity_scope=crec.validity_scope,
                    priority_role=crec.priority_role,
                    notes=crec.notes,
                )
            for eid, erec in list((getattr(bb, "pivot_edge_records", None) or {}).items()):
                self.evidence_store.upsert_pivot_edge(
                    challenge_id,
                    eid,
                    from_role=erec.from_role,
                    to_role=erec.to_role,
                    service=erec.service,
                    cred_id=erec.cred_id,
                    status=erec.status,
                    oracle=erec.oracle,
                    last_error=erec.last_error,
                    priority=erec.priority,
                    observed_gen=erec.observed_gen,
                    verified_gen=erec.verified_gen,
                )
            for cap_id, cap_rec in list((getattr(bb, "capabilities", None) or {}).items()):
                self.evidence_store.upsert_capability(
                    challenge_id,
                    cap_id,
                    role=cap_rec.role,
                    access_level=cap_rec.access_level,
                    replay_ref=cap_rec.replay_ref,
                    verified=cap_rec.verified,
                    consumed=cap_rec.consumed,
                    observed_gen=cap_rec.observed_gen,
                    verified_gen=cap_rec.verified_gen,
                    evidence_ref=cap_rec.evidence_ref,
                )
            for skey, srec in list((getattr(bb, "flag_slots", None) or {}).items()):
                self.evidence_store.upsert_flag_slot(
                    challenge_id,
                    skey,
                    flag_index=srec.flag_index,
                    origin_role=srec.origin_role,
                    origin_artifact=srec.origin_artifact,
                    stable_locator=srec.stable_locator,
                    accepted=srec.accepted,
                    evidence_ref=srec.evidence_ref,
                    observed_gen=srec.observed_gen,
                    accepted_gen=srec.accepted_gen,
                    last_candidate_sha8=srec.last_candidate_sha8,
                )
            if hasattr(self.evidence_store, "upsert_credential_attempt"):
                for akey, arec in list((getattr(bb, "credential_attempts", None) or {}).items()):
                    if isinstance(arec, dict):
                        self.evidence_store.upsert_credential_attempt(
                            challenge_id,
                            akey,
                            cred_id=str(arec.get("cred_id") or ""),
                            principal=str(arec.get("principal") or ""),
                            service=str(arec.get("service") or ""),
                            host_role=str(arec.get("host_role") or ""),
                            status=str(arec.get("status") or "failed"),
                            reason=str(arec.get("reason") or ""),
                            observed_gen=int(arec.get("gen", 1) or 1),
                            evidence_ref=str(arec.get("evidence_ref") or ""),
                        )
        except Exception as exc:
            self.logger.log_event(
                "tsg_store_sync_error",
                challenge_id=challenge_id,
                data={"error": f"{type(exc).__name__}: {str(exc)[:200]}"},
            )

    @staticmethod
    def _normalize_flag_origin_artifact(tc_name: str, tc_args: dict[str, Any]) -> str:
        """Extract a generation-stable origin artifact (URL path, file path, or SQL table) for F-06."""
        raw_url = str(tc_args.get("url") or "").strip()
        if raw_url:
            try:
                parsed = urlsplit(raw_url if "://" in raw_url else f"http://{raw_url}")
                path_part = parsed.path or "/"
                if parsed.query:
                    q_keys = sorted(
                        {seg.split("=", 1)[0] for seg in parsed.query.split("&") if seg.strip()}
                    )
                    if q_keys:
                        return f"{path_part}?keys={','.join(q_keys)}"[:120]
                return path_part[:120]
            except Exception:
                return raw_url[:120]
        for key in ("path", "file_path", "binary_path"):
            val = str(tc_args.get(key) or "").strip()
            if val:
                return val[:120]
        cmd_text = str(tc_args.get("command") or tc_args.get("code") or "")
        if cmd_text:
            path_m = re.search(
                r"(?<![A-Za-z0-9_.\-])(/(?:app|etc|var|opt|srv|home|tmp|root)/[A-Za-z0-9_./\-]{2,96})",
                cmd_text,
            )
            if path_m:
                return path_m.group(1)[:120]
            tbl_m = re.search(
                r"(?i)\bFROM\s+[`\"'\[]?([A-Za-z0-9_.\-]{2,48})[`\"'\]]?",
                cmd_text,
            )
            if tbl_m:
                return f"sql:{tbl_m.group(1)}"[:120]
        return str(tc_name or "")[:120]

    @staticmethod
    def _sanitize_scope_cid_dir(challenge_id: str) -> str:
        raw = str(challenge_id or "").strip()
        if not raw:
            return ""
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-")
        if not safe or safe in (".", ".."):
            return f"challenge_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"
        if safe != raw and len(safe) > 64:
            return f"{safe[:48]}_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"
        return safe[:64]

    def _read_full_log_for_tsg(
        self,
        full_log_path: str | None,
        *,
        challenge_id: str | None = None,
    ) -> str:
        """Read bounded full tool log (up to tsg_ingest_max_log_bytes) strictly within current challenge scope (WP-A2 / F-136)."""
        raw_p = str(full_log_path or "").strip()
        if not raw_p:
            return ""
        try:
            resolved = Path(raw_p).resolve()
            if not resolved.is_file():
                return ""
            active_ctx = _ACTIVE_SOLVER_CTX.get() or getattr(self, "_ctx", None)
            eff_cid = str(
                challenge_id
                or (getattr(active_ctx, "challenge_id", "") if active_ctx is not None else "")
                or ""
            ).strip()
            safe_cid = self._sanitize_scope_cid_dir(eff_cid) if eff_cid else ""
            cid_variants = {v for v in (eff_cid, safe_cid) if v and "/" not in v and "\\" not in v and ".." not in v}

            logs_root_raw = getattr(self.settings, "logs_dir", None)
            ws_root_raw = getattr(self.settings, "workspace_dir", None)
            logs_root = Path(logs_root_raw).resolve() if logs_root_raw else None
            ws_root = Path(ws_root_raw).resolve() if ws_root_raw else None

            allowed_dirs: list[Path] = []
            for cv in cid_variants:
                if logs_root is not None:
                    allowed_dirs.append((logs_root / cv).resolve())
                    allowed_dirs.append((logs_root / "context_archives" / cv).resolve())
                if ws_root is not None:
                    allowed_dirs.append((ws_root / "challenges" / cv).resolve())

            in_scope = False
            for root in allowed_dirs:
                try:
                    resolved.relative_to(root)
                    in_scope = True
                    break
                except ValueError:
                    continue

            # Also allow flat top-level tool logs directly under logs_dir (depth=1 ONLY; never another challenge's subdir!)
            if not in_scope and logs_root is not None and resolved.parent == logs_root:
                fname = resolved.name
                if "__" in fname and cid_variants:
                    prefix = fname.split("__", 1)[0]
                    if prefix in cid_variants or prefix.startswith(("bash_exec", "python_exec", "http_client", "batch_probe", "binary_inspect", "code_inspect", "agent_prober", "pre_recon")):
                        in_scope = True
                else:
                    in_scope = True

            if not in_scope:
                return ""
            max_bytes = max(4096, int(getattr(self.settings.budget, "tsg_ingest_max_log_bytes", 262144) or 262144))
            with resolved.open("rb") as fh:
                raw_bytes = fh.read(max_bytes)
            return raw_bytes.decode("utf-8", errors="replace")
        except Exception:
            return ""

    @staticmethod
    def _resolve_origin_role(
        bb: Blackboard,
        tc_args: dict[str, Any],
        target_url: str | None = None,
    ) -> str:
        """Resolve host role from current-gen host_roles without guessing unknown roles (WP-A2)."""
        entry_host = ""
        if target_url:
            try:
                entry_host = (urlsplit(target_url if "://" in target_url else f"http://{target_url}").hostname or "").lower()
            except Exception:
                entry_host = ""
        cand_host = ""
        raw_url = str(tc_args.get("url") or "").strip()
        if raw_url:
            try:
                cand_host = (urlsplit(raw_url if "://" in raw_url else f"http://{raw_url}").hostname or "").lower()
            except Exception:
                cand_host = ""
        if not cand_host:
            cmd_blob = str(tc_args.get("command") or tc_args.get("code") or "")
            ip_m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", cmd_blob)
            if ip_m and ip_m.group(1) not in ("127.0.0.1", "0.0.0.0"):
                cand_host = ip_m.group(1)
        if not cand_host:
            base_role = "entry"
        elif hasattr(bb, "resolve_role_for_host"):
            resolved = bb.resolve_role_for_host(cand_host, default_role="")
            if resolved:
                base_role = resolved
            elif entry_host and cand_host == entry_host:
                base_role = "entry"
            else:
                base_role = "unknown"
        elif entry_host and cand_host == entry_host:
            base_role = "entry"
        else:
            base_role = "unknown"

        # WP-D1 Scenario 1: Distinguish distinct authenticated caller roles on the same endpoint
        # without colliding across different roles, while staying deterministic across generations.
        role_suffix = ""
        sess_name = str(tc_args.get("session_name") or "").strip()
        explicit_role = str(tc_args.get("role") or tc_args.get("auth_role") or "").strip()
        cred_ref_arg = str(tc_args.get("cred_ref") or "").strip()
        if explicit_role:
            role_suffix = explicit_role.lower()[:32]
        elif sess_name and sess_name.lower() != "default":
            role_suffix = sess_name.lower()[:32]
        elif cred_ref_arg:
            cid_key = cred_ref_arg[len("cred://") :] if cred_ref_arg.startswith("cred://") else cred_ref_arg
            crec = (getattr(bb, "credentials", None) or {}).get(cid_key)
            princ = str(getattr(crec, "principal", "") or "").strip() if crec is not None else ""
            role_suffix = (princ or cid_key).lower()[:32]
        else:
            hdrs = tc_args.get("headers")
            if isinstance(hdrs, dict):
                auth_parts: list[str] = []
                for hk, hv in sorted(hdrs.items(), key=lambda kv: str(kv[0]).lower()):
                    hkl = str(hk or "").strip().lower()
                    if hkl in ("authorization", "cookie", "x-auth-token", "x-api-key"):
                        hvs = str(hv or "").strip()
                        if hvs:
                            auth_parts.append(f"{hkl}={hvs}")
                if auth_parts:
                    auth_fp = hashlib.sha256("|".join(auth_parts).encode("utf-8", errors="replace")).hexdigest()[:8]
                    role_suffix = f"auth:{auth_fp}"
        if role_suffix:
            return f"{base_role}@{role_suffix}"[:64]
        return base_role

    @staticmethod
    def _build_normalized_axis_key(
        tc_name: str,
        tc_args: dict[str, Any] | None,
        default_target_url: str = "",
    ) -> str:
        """Normalize probe axis to (host|service|route|param); never slice code[:48] (WP-A3)."""
        name = str(tc_name or "").strip().lower()
        args = tc_args if isinstance(tc_args, dict) else {}
        def_host = ""
        if default_target_url:
            try:
                def_host = (urlsplit(default_target_url if "://" in default_target_url else f"http://{default_target_url}").hostname or "").lower()
            except Exception:
                def_host = ""

        if name in ("http_client", "batch_probe"):
            raw_url = str(args.get("url") or default_target_url or "").strip()
            parsed = urlsplit(raw_url if "://" in raw_url else f"http://{raw_url}") if raw_url else None
            host = (parsed.hostname or def_host or "unknown").lower() if parsed else (def_host or "unknown")
            service = (parsed.scheme or "http").lower() if parsed else "http"
            route = (parsed.path or "/") if parsed else "/"
            param_keys: set[str] = set()
            if parsed and parsed.query:
                for seg in parsed.query.split("&"):
                    if seg.strip():
                        param_keys.add(seg.split("=", 1)[0].strip().lower())
            for body_k in ("params", "data", "json", "json_body", "form_data"):
                bv = args.get(body_k)
                if isinstance(bv, dict):
                    param_keys.update(str(k).strip().lower() for k in bv.keys() if str(k).strip())
            param = ",".join(sorted(param_keys)) or "-"
            return f"{host}|{service}|{route}|{param}"

        if name in ("bash_exec", "python_exec"):
            blob = str(args.get("command") or args.get("code") or "")
            # Extract target URL or IP/host from command/script (skipping boilerplate imports)
            url_m = re.search(r"https?://[^\s'\"`<>]+", blob)
            host = def_host or "local"
            service = name
            route = "/"
            param_keys_cmd: set[str] = set()
            if url_m:
                parsed = urlsplit(url_m.group(0))
                host = (parsed.hostname or host).lower()
                service = (parsed.scheme or "http").lower()
                route = parsed.path or "/"
                if parsed.query:
                    for seg in parsed.query.split("&"):
                        if seg.strip():
                            param_keys_cmd.add(seg.split("=", 1)[0].strip().lower())
            else:
                ip_m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\b", blob)
                if ip_m and ip_m.group(1) not in ("127.0.0.1", "0.0.0.0"):
                    host = ip_m.group(1)
                    if ip_m.group(2):
                        route = f":{ip_m.group(2)}"
                svc_m = re.search(r"(?i)\b(ssh|scp|sftp|ftp|mysql|psql|postgres|redis|smb|ldap|curl|wget|nmap|nc|paramiko|ftplib|pymysql)\b", blob)
                if svc_m:
                    svc_tok = svc_m.group(1).lower()
                    service = {
                        "paramiko": "ssh",
                        "ftplib": "ftp",
                        "pymysql": "mysql",
                        "psql": "postgres",
                    }.get(svc_tok, svc_tok)
                path_m = re.search(r"(?<![A-Za-z0-9_.\-])(/(?:[A-Za-z0-9_.\-]+/)*[A-Za-z0-9_.\-]{1,48})", blob)
                if path_m and route == "/":
                    route = path_m.group(1)
            for pm in re.findall(r"(?:--([a-zA-Z0-9_-]{2,24})|\b([a-zA-Z_][a-zA-Z0-9_]{1,20})\s*=\s*['\"]?[^'\"\s,;)]+)", blob):
                tok = (pm[0] or pm[1] or "").lower()
                if tok and tok not in ("import", "from", "return", "timeout", "verify", "encoding", "errors", "headers", "url"):
                    param_keys_cmd.add(tok)
                    if len(param_keys_cmd) >= 6:
                        break
            param = ",".join(sorted(param_keys_cmd)) or "-"
            return f"{host}|{service}|{route}|{param}"

        tgt = str(args.get("path") or args.get("binary_path") or args.get("session_id") or args.get("query") or args.get("archive_id") or "-")[:64]
        act = str(args.get("action") or args.get("mode") or "-")[:32]
        return f"{def_host or 'local'}|{name}|{tgt}|{act}"

    def _ingest_and_scrub_tool_output(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        tc_name: str,
        tc_args: dict[str, Any],
        result: ToolResult,
    ) -> tuple[str, str]:
        """Ingest domain tool outputs (full log preferred over 3K summary) into TSG, sync SQLite, and scrub secrets."""
        raw_summary = result.summary or ""
        guardrail_note = ""
        if tc_name in self._TSG_INGEST_TOOLS and (raw_summary or result.full_log_path):
            ev_ref = (
                shorten_evidence_ref(f"log:{result.full_log_path}")
                if result.full_log_path
                else f"tool:{tc_name}:s{state.global_step}"
            )
            origin_art = self._normalize_flag_origin_artifact(tc_name, tc_args)
            origin_role = self._resolve_origin_role(state.blackboard, tc_args, challenge.target_url)
            full_log_text = self._read_full_log_for_tsg(
                result.full_log_path, challenge_id=challenge.challenge_id
            )
            ingest_text = full_log_text if full_log_text else raw_summary
            if ingest_text and hasattr(state.blackboard, "ingest_tool_output_to_tsg"):
                try:
                    state.blackboard.ingest_tool_output_to_tsg(
                        tc_name,
                        ingest_text,
                        step=state.global_step,
                        evidence_ref=ev_ref,
                        current_gen=max(1, int(state.instance_generation or 1)),
                        broker=self.broker,
                        origin_role=origin_role,
                        origin_artifact=origin_art,
                    )
                except Exception as exc:
                    logging.getLogger(__name__).warning(
                        "TSG ingest failed for challenge=%s tool=%s: %s",
                        challenge.challenge_id,
                        tc_name,
                        exc,
                    )
                    self.logger.log_event(
                        "tsg_ingest_error",
                        challenge_id=challenge.challenge_id,
                        data={"tool": tc_name, "error": f"{type(exc).__name__}: {str(exc)[:200]}"},
                    )
            self._sync_tsg_metadata_to_store(challenge.challenge_id, state.blackboard)
        if tc_name in ("bash_exec", "python_exec"):
            cmd_blob = json.dumps(tc_args, ensure_ascii=False)
            if (
                hasattr(state.blackboard, "has_untested_source_creds")
                and state.blackboard.has_untested_source_creds()
                and self._BRUTE_FORCE_GUARD_RE.search(cmd_blob)
            ):
                guardrail_note = (
                    "\n[凭证优先护栏] 检测到黑板中仍存在未测试的源码/配置凭据 (cred://)，"
                    "请先验证已发现凭据，禁止在未测完前执行通用字典爆破。"
                )
        scrubbed = raw_summary
        if self.broker is not None and scrubbed:
            try:
                scrubbed = str(self.broker.scrub_secrets(scrubbed, challenge_id=challenge.challenge_id))
            except Exception as exc:
                logging.getLogger(__name__).warning(
                    "Secret scrub failed for challenge=%s tool=%s: %s",
                    challenge.challenge_id,
                    tc_name,
                    exc,
                )
                self.logger.log_event(
                    "secret_scrub_error",
                    challenge_id=challenge.challenge_id,
                    data={"tool": tc_name, "error": f"{type(exc).__name__}: {str(exc)[:200]}"},
                )
        return scrubbed, guardrail_note

    def _active_frontier_lease_ids(self, challenge_id: str) -> set[str]:
        """Collect active lease direction keys / IDs to exclude from next_executable_frontiers."""
        if hasattr(self.lease_manager, "active_direction_keys") and callable(
            getattr(self.lease_manager, "active_direction_keys")
        ):
            return set(self.lease_manager.active_direction_keys(challenge_id))
        active = self.lease_manager.active_leases(challenge_id)
        out: set[str] = set()
        for ls in active:
            if getattr(ls, "direction_key", ""):
                out.add(ls.direction_key)
            if getattr(ls, "lease_id", ""):
                out.add(ls.lease_id)
        return out

    @staticmethod
    def _has_campaign_foothold(challenge: ChallengeSpec, state: ChallengeCheckpoint) -> bool:
        """True iff multi-flag challenge has an initial verified foothold or >=1 accepted flag (WP-C)."""
        if _bb_effective_total_flags(state.blackboard, challenge.total_flags) < 2:
            return False
        if _bb_effective_correct_flags(state.blackboard) >= 1:
            return True
        if any(bool(cap.verified) for cap in (getattr(state.blackboard, "capabilities", None) or {}).values()):
            return True
        if any(
            bool(s.cookies or s.headers)
            for s in (getattr(state.blackboard, "auth_sessions", None) or {}).values()
        ):
            return True
        return False

    @staticmethod
    def _campaign_group_for_frontier(kind: str) -> str:
        k = str(kind or "").strip().lower()
        if k == "loot":
            return "loot"
        if k == "credential":
            return "cred"
        return "pivot_logic"

    def _select_campaign_frontiers(
        self,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        *,
        max_branches: int = 3,
    ) -> list[tuple[str, Any]]:
        """Select 2-3 independent ready frontiers grouped into loot / cred / pivot_logic (WP-C)."""
        eff_max = max(2, min(3, int(max_branches)))
        active_lids = self._active_frontier_lease_ids(challenge.challenge_id)
        ready_items = [
            it
            for it in state.blackboard.next_executable_frontiers(top_k=8, active_lease_ids=active_lids)
            if getattr(it, "status", "ready") == "ready"
        ]
        if len(ready_items) < 2:
            return []

        selected: list[tuple[str, Any]] = []
        used_groups: set[str] = set()
        used_targets: set[str] = set()
        used_fids: set[str] = set()

        # Pass 1: Prefer one frontier from each distinct semantic group (loot / cred / pivot_logic)
        for item in ready_items:
            grp = self._campaign_group_for_frontier(item.kind)
            t_key = str(item.target or "").strip().lower()
            if grp in used_groups or item.frontier_id in used_fids or (t_key and t_key in used_targets):
                continue
            selected.append((grp, item))
            used_groups.add(grp)
            used_fids.add(item.frontier_id)
            if t_key:
                used_targets.add(t_key)
            if len(selected) >= eff_max:
                break

        # Pass 2: Fill remaining slots up to eff_max with independent distinct-target frontiers
        if len(selected) < eff_max:
            for item in ready_items:
                t_key = str(item.target or "").strip().lower()
                if item.frontier_id in used_fids or (t_key and t_key in used_targets):
                    continue
                grp_base = self._campaign_group_for_frontier(item.kind)
                branch_name = grp_base if grp_base not in used_groups else f"{grp_base}_{len(selected) + 1}"
                selected.append((branch_name, item))
                used_groups.add(branch_name)
                used_fids.add(item.frontier_id)
                if t_key:
                    used_targets.add(t_key)
                if len(selected) >= eff_max:
                    break

        return selected if len(selected) >= 2 else []

    async def dispatch_foothold_parallel_branches(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        branches: Sequence[str],
        branch_fn: Callable[[str, int, float], Awaitable[dict[str, Any]]],
        budget_calls: int = 30,
        budget_sec: float = 240.0,
        frontier_ids: dict[str, str] | None = None,
        max_concurrency: int | None = None,
    ) -> list[dict[str, Any]]:
        """Run loot/cred/pivot_logic branches under mutex IntentLeases with state-growth-gated budgets (WP-C)."""
        if _bb_effective_total_flags(state.blackboard, challenge.total_flags) < 2:
            return []
        eff_calls = max(25, min(40, int(budget_calls)))
        eff_sec = max(60.0, min(300.0, float(budget_sec)))
        eff_conc = max(1, min(3, int(max_concurrency or len(branches) or 1)))
        sem = asyncio.Semaphore(eff_conc)
        controller = RedAmonController()
        results: list[dict[str, Any]] = []
        fmap = dict(frontier_ids or {})

        async def _run_branch(branch_name: str) -> dict[str, Any] | None:
            async with sem:
                lease = self.lease_manager.acquire(
                    challenge.challenge_id,
                    f"foothold:{branch_name}",
                    f"foothold_worker:{branch_name}",
                    ttl_sec=eff_sec,
                )
                if lease is None:
                    return None
                fid_to_lock = str(fmap.get(branch_name) or "").strip()
                frontier_lease = None
                if fid_to_lock:
                    frontier_lease = self.lease_manager.acquire(
                        challenge.challenge_id,
                        f"frontier:{fid_to_lock}",
                        f"foothold_worker:{branch_name}",
                        ttl_sec=eff_sec,
                    )
                    if frontier_lease is None:
                        self.lease_manager.release(
                            lease.lease_id, state="released", outcome_ref=f"frontier_busy:{fid_to_lock}"
                        )
                        return None
                prev_snap = self._snapshot_growth_counters(state.blackboard)
                try:
                    res = await asyncio.wait_for(branch_fn(branch_name, eff_calls, eff_sec), timeout=eff_sec)
                    curr_snap = self._snapshot_growth_counters(state.blackboard)
                    growth = self._compute_state_growth(prev_snap, curr_snap)
                    out = dict(res or {})
                    out.setdefault("branch", branch_name)
                    if fid_to_lock:
                        out.setdefault("frontier_id", fid_to_lock)
                    out["state_growth"] = growth
                    refreshed = controller.should_refresh_branch_budget(growth)
                    out["budget_refreshed"] = refreshed
                    out["budget_refresh_count"] = 1 if refreshed else 0
                    return out
                finally:
                    if frontier_lease is not None:
                        self.lease_manager.release(
                            frontier_lease.lease_id,
                            state="completed",
                            outcome_ref=f"frontier:{fid_to_lock}",
                        )
                    self.lease_manager.release(
                        lease.lease_id, state="completed", outcome_ref=f"foothold:{branch_name}"
                    )

        raw_outcomes = await asyncio.gather(
            *(_run_branch(str(b)) for b in branches),
            return_exceptions=True,
        )
        for item in raw_outcomes:
            if isinstance(item, dict):
                results.append(item)
        return results

    async def _maybe_run_campaign_parallel_wave(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        skill_content: str,
        experiences_md: str,
        round_deadline: float | None,
        global_step_limit: int | None,
        ctx: _SolverRuntimeContext,
        solver_mode_tag: str,
        append_to_messages: bool = False,
    ) -> tuple[bool, bool, str, int]:
        """Lightweight Campaign Controller: auto-dispatch 2-3 foothold parallel branches when ready (WP-C).

        Returns (wave_ran, challenge_solved, solved_message, wave_state_growth).
        """
        if not bool(getattr(self.settings.budget, "campaign_parallel_enabled", True)):
            return False, False, "", 0
        if not self._has_campaign_foothold(challenge, state):
            return False, False, "", 0

        cooldown = max(1, int(getattr(self.settings.budget, "campaign_wave_cooldown_steps", 4) or 4))
        if state.last_campaign_wave_step >= 0 and (state.global_step - state.last_campaign_wave_step) < cooldown:
            return False, False, "", 0

        eff_step_cap, eff_cost_mult = self._effective_challenge_budget_caps(state, global_step_limit)
        can_go, _ = self.budget.can_continue_challenge(
            challenge.challenge_id,
            self.settings.budget,
            step_limit_override=eff_step_cap,
            cost_limit_multiplier=eff_cost_mult,
        )
        if not can_go:
            return False, False, "", 0

        if round_deadline is not None and (round_deadline - time.monotonic()) < 15.0:
            return False, False, "", 0

        target_health = get_target_health_monitor(challenge.challenge_id)
        if target_health.is_degraded():
            self.logger.log_event(
                "campaign_wave_degraded_fallback",
                challenge_id=challenge.challenge_id,
                data={"solver_mode": solver_mode_tag, "allowed_conc": target_health.allowed_subagent_concurrency()},
            )
            return False, False, "", 0

        cfg_max_b = max(2, min(3, int(getattr(self.settings.budget, "campaign_max_branches", 3) or 3)))
        allowed_conc = min(
            cfg_max_b,
            max(1, int(getattr(self.settings.budget, "max_intent_workers", 3) or 3)),
            max(1, int(target_health.allowed_subagent_concurrency(default_max=cfg_max_b))),
        )
        if allowed_conc < 2:
            self.logger.log_event(
                "campaign_wave_degraded_fallback",
                challenge_id=challenge.challenge_id,
                data={"solver_mode": solver_mode_tag, "allowed_conc": allowed_conc},
            )
            return False, False, "", 0

        selected = self._select_campaign_frontiers(challenge, state, max_branches=allowed_conc)
        if len(selected) < 2:
            return False, False, "", 0

        state.last_campaign_wave_step = state.global_step
        state.campaign_waves_run += 1
        wave_num = state.campaign_waves_run
        branch_names = [b for b, _ in selected]
        frontier_by_branch = {b: f for b, f in selected}
        frontier_id_map = {b: f.frontier_id for b, f in selected}
        seed_sessions = self._collect_active_sessions(state)
        ruled_avoid = filter_stale_host_items(
            [r.item for r in state.blackboard.ruled_out[-20:]],
            challenge.target_url,
        )
        branch_calls_cfg = int(getattr(self.settings.budget, "campaign_branch_max_calls", 30) or 30)
        branch_sec_cfg = float(getattr(self.settings.budget, "campaign_branch_max_sec", 240.0) or 240.0)
        if round_deadline is not None:
            rem_w = max(60.0, min(branch_sec_cfg, (round_deadline - time.monotonic()) - 5.0))
        else:
            rem_w = branch_sec_cfg

        wave_prev_snap = self._snapshot_growth_counters(state.blackboard)
        self.logger.log_event(
            "campaign_parallel_wave_start",
            challenge_id=challenge.challenge_id,
            data={
                "wave": wave_num,
                "solver_mode": solver_mode_tag,
                "branches": branch_names,
                "frontiers": [f.frontier_id for _, f in selected],
                "max_concurrency": allowed_conc,
            },
        )

        async def _campaign_branch_fn(branch_name: str, b_calls: int, b_sec: float) -> dict[str, Any]:
            fr = frontier_by_branch[branch_name]
            b_deadline = min(
                time.monotonic() + b_sec,
                round_deadline if round_deadline is not None else (time.monotonic() + b_sec),
            )
            ticket = IntentTicket(
                intent_id=f"camp_w{wave_num}_{branch_name}",
                goal=(
                    f"[{branch_name}] 推进 Frontier {fr.frontier_id} ({fr.kind}): {fr.target}。"
                    f"{fr.action_hint}。成功判据: {fr.oracle}。止损: {fr.stop_condition}。"
                ),
                target_surface=fr.target[:160],
                constraints=[
                    "严禁调用 submit_flag（仅向主循环汇报 candidate_flags）",
                    "严禁修改共享 SSH/代理隧道、全局路由表或重启靶机服务",
                    "仅围绕分配的单一 Frontier 收集可复现证据并及时收口",
                ],
                avoid_list=ruled_avoid,
                max_steps=min(6, int(self.settings.budget.intent_worker_max_steps)),
            )
            obs = await self.intent_worker.run_intent(
                challenge=challenge,
                skill_content=skill_content,
                ticket=ticket,
                execution_mode="parallel",
                generation=state.instance_generation,
                cairn_round=max(1, state.cairn_round or wave_num),
                deadline_mono=b_deadline,
                log_dir=self.settings.logs_dir,
                initial_sessions=seed_sessions or None,
                blackboard=state.blackboard,
                step_limit_override=eff_step_cap,
                experiences_md=experiences_md,
                restrict_shared_tunnel_mutation=True,
            )
            return {
                "branch": branch_name,
                "frontier_id": fr.frontier_id,
                "ok": obs.ok,
                "status": obs.status,
                "observation": obs,
            }

        branch_results = await self.dispatch_foothold_parallel_branches(
            challenge=challenge,
            state=state,
            branches=branch_names,
            branch_fn=_campaign_branch_fn,
            budget_calls=branch_calls_cfg,
            budget_sec=rem_w,
            frontier_ids=frontier_id_map,
            max_concurrency=allowed_conc,
        )

        # Centralized main-loop ingestion, scrubbing, Blackboard & Frontier sync (zero worker submit_flag!)
        wave_candidate_flags: list[tuple[str, IntentObservation]] = []
        summary_lines: list[str] = []
        for bres in branch_results:
            bname = str(bres.get("branch") or "")
            fid = str(bres.get("frontier_id") or "")
            obs = bres.get("observation")
            if isinstance(obs, IntentObservation):
                if obs.full_log_path:
                    state.blackboard.add_artifact(obs.full_log_path)
                # Ingest & scrub every tool snippet / full log through main-loop WP-A1/A2 pipeline
                snippets_to_ingest = list(obs.observed_tool_snippets or [])
                if not snippets_to_ingest and obs.conclusion:
                    snippets_to_ingest = [obs.conclusion]
                for snip_idx, snip in enumerate(snippets_to_ingest):
                    self._ingest_and_scrub_tool_output(
                        challenge=challenge,
                        state=state,
                        tc_name="bash_exec",
                        tc_args={"command": f"campaign:{bname}:{fid}"},
                        result=ToolResult(
                            ok=obs.ok,
                            summary=str(snip),
                            full_log_path=obs.full_log_path if snip_idx == 0 else None,
                        ),
                    )
                for f_dict in obs.discovered_facts:
                    stmt = str(f_dict.get("statement", "")).strip()
                    if not stmt:
                        continue
                    ev = str(f_dict.get("evidence", "")).strip()
                    full_refs = [
                        str(r).strip()
                        for r in (f_dict.get("full_evidence_refs") or f_dict.get("evidence_refs") or [])
                        if str(r).strip()
                    ]
                    short_refs = [shorten_evidence_ref(r) for r in full_refs][:1]
                    c_state_f: Literal["verified", "candidate"] = "verified" if (full_refs and ev) else "candidate"
                    state.blackboard.add_fact(
                        stmt,
                        evidence=ev or f"campaign:{bname}",
                        evidence_refs=short_refs,
                        step=state.global_step,
                        state=c_state_f,
                    )
                from tihu_agent.core.broker import is_self_ref_or_placeholder as _is_bad_cred_c

                # F-140: Infer real service from worker observation context rather than using branch name
                obs_ctx_blob = " ".join(
                    [
                        str(obs.conclusion or ""),
                        " ".join(str(x) for x in (obs.observed_tool_snippets or [])[-2:]),
                    ]
                ).lower()
                svc_hint_m = re.search(
                    r"\b(ssh|ftp|mysql|mariadb|postgres|postgresql|redis|smb|ldap|winrm|rdp|http|https|mongo|mongodb)\b",
                    obs_ctx_blob,
                )
                inferred_camp_svc = svc_hint_m.group(1) if svc_hint_m else "discovered"

                for c_entry in obs.discovered_credentials:
                    raw_c = str(c_entry or "").strip()
                    if not raw_c:
                        continue
                    valid_fmt = (
                        not _is_bad_cred_c(raw_c)
                        and ":" in raw_c
                        and not raw_c.lower().startswith(("http://", "https://", "cred://"))
                    )
                    if not valid_fmt:
                        if self.broker is not None and hasattr(self.broker, "_emit_event"):
                            self.broker._emit_event(
                                "cred_ingest_rejected_self_ref",
                                challenge.challenge_id,
                                {
                                    "reason": "invalid_or_self_ref_worker_cred_format",
                                    "source": "campaign_worker",
                                    "intent_id": obs.intent_id[:64],
                                },
                            )
                        continue
                    u_p, _, s_p = raw_c.partition(":")
                    u_cl, s_clean = u_p.strip()[:120], s_p.strip()
                    if u_cl and s_clean and not _is_bad_cred_c(u_cl) and not _is_bad_cred_c(s_clean):
                        self.broker.register_cred(
                            challenge.challenge_id,
                            username=u_cl,
                            secret_value=s_clean,
                            service=inferred_camp_svc,
                            host_role="entry",
                            evidence_ref=shorten_evidence_ref(obs.evidence_refs[-1]) if obs.evidence_refs else "",
                        )
                    else:
                        if self.broker is not None and hasattr(self.broker, "_emit_event"):
                            self.broker._emit_event(
                                "cred_ingest_rejected_self_ref",
                                challenge.challenge_id,
                                {
                                    "reason": "invalid_or_self_ref_worker_user_or_secret",
                                    "source": "campaign_worker",
                                    "intent_id": obs.intent_id[:64],
                                },
                            )
                for surf in obs.new_surfaces:
                    tgt_s = str(surf.get("target") or "").strip()
                    if tgt_s:
                        state.blackboard.upsert_surface(
                            tgt_s,
                            surface_type=str(surf.get("surface_type") or "endpoint"),
                            status="probing",
                            notes=str(surf.get("notes") or f"campaign:{bname}")[:200],
                            step=state.global_step,
                        )
                for dead in obs.ruled_out_paths:
                    d_item = str(dead.get("item") or dead.get("tried") or "").strip()
                    if d_item:
                        state.blackboard.rule_out(
                            d_item,
                            reason=str(dead.get("reason") or dead.get("observed") or "dead end")[:200],
                            step=state.global_step,
                            tried=str(dead.get("tried") or d_item)[:200],
                            observed=str(dead.get("observed") or dead.get("reason") or "")[:200],
                            excluded=str(dead.get("excluded") or d_item)[:200],
                        )
                for cfl in obs.candidate_flags:
                    fl_s = str(cfl or "").strip()
                    if fl_s:
                        wave_candidate_flags.append((fl_s, obs))
                concl_scrub = str(obs.conclusion or "")[:200]
                if self.broker is not None and concl_scrub:
                    try:
                        concl_scrub = str(self.broker.scrub_secrets(concl_scrub, challenge_id=challenge.challenge_id))
                    except Exception:
                        pass
                summary_lines.append(
                    f"- [{bname}|{fid}] status={obs.status} growth={bres.get('state_growth', 0)} | {concl_scrub}"
                )
                # Mark explicit frontier done/dead so next wave does not spin on finished frontier
                if fid in state.blackboard.frontiers:
                    state.blackboard.frontiers[fid].status = "done" if obs.ok else "dead"
            else:
                summary_lines.append(
                    f"- [{bname}|{fid}] status={bres.get('status', 'done')} growth={bres.get('state_growth', 0)}"
                )

        # Main-loop-only Flag verification & immediate submission (end ONLY on challenge_completed=True)
        cur_gen_w = max(1, int(state.instance_generation or 1))
        for fl_cand, fl_obs in wave_candidate_flags:
            if fl_cand in state.blackboard.discovered_flags or state.blackboard.is_flag_rejected(fl_cand):
                continue
            if _is_placeholder_flag(fl_cand):
                continue
            if not await self._verify_flag_candidate(challenge=challenge, flag_str=fl_cand, obs=fl_obs):
                continue
            gate_ok, _ = verify_exploit_claim_gate(
                fl_cand,
                evidence_refs=fl_obs.evidence_refs,
                observed_outputs=fl_obs.observed_tool_snippets or None,
                current_gen=cur_gen_w,
                evidence_gen=cur_gen_w,
            )
            if not gate_ok:
                continue
            ev_ref_w = shorten_evidence_ref(fl_obs.evidence_refs[-1]) if fl_obs.evidence_refs else f"campaign:w{wave_num}"
            b_res = await self.broker.submit_candidate(
                challenge.challenge_id,
                fl_cand,
                evidence_ref=ev_ref_w,
                current_gen=cur_gen_w,
                evidence_gen=cur_gen_w,
                observed_outputs=fl_obs.observed_tool_snippets or None,
            )
            sub_res = b_res.get("result")
            if isinstance(sub_res, SubmitResult):
                _record_flag_submission(
                    state.blackboard,
                    fl_cand,
                    sub_res,
                    step=state.global_step,
                    evidence_ref=ev_ref_w,
                    fact_prefix="Campaign 主循环验收 Flag",
                )
                if sub_res.accepted and sub_res.challenge_completed:
                    self._sync_tsg_metadata_to_store(challenge.challenge_id, state.blackboard)
                    return True, True, sub_res.message, self._compute_state_growth(
                        wave_prev_snap, self._snapshot_growth_counters(state.blackboard)
                    )
                if sub_res.accepted and not sub_res.challenge_completed:
                    state.multi_flag_detected = True

        self._sync_tsg_metadata_to_store(challenge.challenge_id, state.blackboard)
        wave_curr_snap = self._snapshot_growth_counters(state.blackboard)
        wave_growth = self._compute_state_growth(wave_prev_snap, wave_curr_snap)
        next_frontiers_after = state.blackboard.next_executable_frontiers(
            top_k=5, active_lease_ids=self._active_frontier_lease_ids(challenge.challenge_id)
        )
        self.logger.log_event(
            "campaign_parallel_wave",
            challenge_id=challenge.challenge_id,
            data={
                "wave": wave_num,
                "solver_mode": solver_mode_tag,
                "branches": [str(r.get("branch", "")) for r in branch_results],
                "frontiers": [str(r.get("frontier_id", "")) for r in branch_results],
                "state_growth": wave_growth,
                "budget_refreshed_any": any(bool(r.get("budget_refreshed")) for r in branch_results),
                "next_frontiers": [f.frontier_id for f in next_frontiers_after],
            },
        )
        if append_to_messages and summary_lines:
            next_block = ""
            if next_frontiers_after:
                next_block = "\n下一波推荐 Frontier:\n" + "\n".join(
                    f"- [{f.frontier_id}] ({f.kind}, score={f.score:.2f}) {f.target}"
                    for f in next_frontiers_after[:3]
                )
            _append_user_message_folding(
                state.messages,
                f"[Campaign 并行探索汇总 Wave #{wave_num} | growth={wave_growth}]\n"
                + "\n".join(summary_lines)
                + next_block,
            )
        return True, False, "", wave_growth

    async def execute_cross_gen_dag_recovery(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        new_entry_url: str,
        old_urls: list[str] | None = None,
        replay_executor: Callable[[dict[str, Any], str], Awaitable[dict[str, Any]]] | None = None,
        max_recovery_calls: int = 5,
    ) -> dict[str, Any]:
        """Fast cross-generation DAG recovery: rebind roles, skip accepted FlagSlots, zero stale IPs, <=5 calls (WP-D3)."""
        eff_gen = max(1, int(state.instance_generation or 1))
        plan = state.blackboard.build_cross_gen_recovery_plan(
            new_entry_url=new_entry_url,
            new_generation=eff_gen,
            old_urls=old_urls,
        )
        if new_entry_url:
            self.broker.register_role_endpoint(challenge.challenge_id, "entry", new_entry_url, gen=eff_gen)

        stale_ips = set(plan.get("stale_ips") or ())
        skipped_flag_indices = set(plan.get("skipped_flag_indices") or ())
        accepted_slot_keys = {
            str(s.get("slot_key") or "").lower()
            for s in (plan.get("skipped_accepted_slots") or ())
            if s.get("slot_key")
        }
        accepted_artifacts = {
            str(s.get("origin_artifact") or "").lower()
            for s in (plan.get("skipped_accepted_slots") or ())
            if s.get("origin_artifact")
        }

        scripts_dir = self.settings.ensure_challenge_workspace(challenge.challenge_id)
        manifest_path = scripts_dir / "manifest.json"
        ordered_entries: list[dict[str, Any]] = []
        if manifest_path.exists():
            try:
                raw_m = json.loads(manifest_path.read_text(encoding="utf-8"))
                raw_entries = (
                    (raw_m.get("entries") or raw_m.get("scripts"))
                    if isinstance(raw_m, dict)
                    else (raw_m if isinstance(raw_m, list) else [])
                )
                dict_entries = (
                    [it for it in raw_entries if isinstance(it, dict) and it.get("name")]
                    if isinstance(raw_entries, list)
                    else []
                )
                if dict_entries:
                    if all("dag_valid" in it and "replay_order" in it for it in dict_entries):
                        ordered_entries = [
                            it
                            for _, it in sorted(
                                enumerate(dict_entries),
                                key=lambda pair: (
                                    int(pair[1].get("replay_order", pair[0] + 1) or (pair[0] + 1)),
                                    pair[0],
                                ),
                            )
                        ]
                    else:
                        from tihu_agent.tools.python_tool import topological_sort_manifest_entries

                        ordered_entries = topological_sort_manifest_entries(dict_entries)
            except Exception:
                ordered_entries = []

        skipped_stages: list[dict[str, Any]] = []
        eligible_steps: list[dict[str, Any]] = []
        blocked_stale_steps: list[str] = []

        for entry in ordered_entries:
            nm = str(entry.get("name") or "")
            stg = str(entry.get("stage") or "").strip().lower()
            node_issues = list(entry.get("dag_issues") or [])
            if entry.get("dag_valid", True) is False or node_issues:
                skipped_stages.append({"name": nm, "reason": "dag_invalid"})
                continue
            # Skip already-accepted flag stages
            ent_fidx = entry.get("flag_index")
            ent_slot = str(entry.get("slot_key") or "").strip().lower()
            ent_art = str(entry.get("origin_artifact") or "").strip().lower()
            ent_prods = [str(p).strip().lower() for p in (entry.get("produces") or ())]
            is_accepted_flag_stage = False
            if ent_fidx is not None:
                try:
                    if int(ent_fidx) in skipped_flag_indices:
                        is_accepted_flag_stage = True
                except (TypeError, ValueError):
                    pass
            if not is_accepted_flag_stage and ent_slot and ent_slot in accepted_slot_keys:
                is_accepted_flag_stage = True
            if not is_accepted_flag_stage and stg == "flag":
                if ent_art and ent_art in accepted_artifacts:
                    is_accepted_flag_stage = True
                elif any(
                    any(p == f"flag_{idx}" or p == f"flag{idx}" or p == f"flag_index:{idx}" for idx in skipped_flag_indices)
                    for p in ent_prods
                ):
                    is_accepted_flag_stage = True
            if is_accepted_flag_stage:
                skipped_stages.append({"name": nm, "stage": stg, "reason": "flag_slot_already_accepted"})
                continue

            # Guard against hardcoded stale old-gen IPs in entry metadata OR script body (WP-D3 / F-141)
            ent_blob = json.dumps(entry, ensure_ascii=False)
            if any(sip in ent_blob for sip in stale_ips):
                blocked_stale_steps.append(nm)
                skipped_stages.append({"name": nm, "stage": stg, "reason": "stale_gen_ip_blocked", "source": "manifest"})
                continue
            if nm and stale_ips:
                try:
                    script_path = (scripts_dir / nm).resolve()
                    script_path.relative_to(scripts_dir.resolve())
                    if script_path.is_file():
                        with script_path.open("rb") as sfh:
                            body_txt = sfh.read(65536).decode("utf-8", errors="replace")
                        if any(
                            re.search(rf"(?<![0-9.]){re.escape(sip)}(?![0-9.])", body_txt)
                            for sip in stale_ips
                        ):
                            blocked_stale_steps.append(nm)
                            skipped_stages.append(
                                {"name": nm, "stage": stg, "reason": "stale_gen_ip_blocked", "source": "script_body"}
                            )
                            continue
                except (ValueError, OSError):
                    pass
            eligible_steps.append(entry)

        recovery_calls = 0
        executed_steps: list[dict[str, Any]] = []
        cap_calls = max(0, min(5, int(max_recovery_calls)))

        if callable(replay_executor) and cap_calls > 0:
            for step_entry in eligible_steps:
                if recovery_calls >= cap_calls:
                    break
                # Guarantee target_url passed to executor is current-gen new_entry_url, never a stale IP
                if any(sip in new_entry_url for sip in stale_ips):
                    blocked_stale_steps.append(str(step_entry.get("name") or ""))
                    continue
                recovery_calls += 1
                res_step = await replay_executor(step_entry, new_entry_url)
                res_dict = dict(res_step or {}) if isinstance(res_step, dict) else {"ok": bool(res_step)}
                executed_steps.append(
                    {
                        "name": str(step_entry.get("name") or ""),
                        "role": str(step_entry.get("role") or "entry"),
                        "target_url": new_entry_url,
                        "ok": bool(res_dict.get("ok", True)),
                    }
                )
                # Bind newly discovered/rebound role endpoints or verified capabilities in current_gen
                rebound_role = str(res_dict.get("rebind_role") or "").strip()
                rebound_ep = str(res_dict.get("rebind_endpoint") or "").strip()
                if rebound_role and rebound_ep and not any(sip in rebound_ep for sip in stale_ips):
                    self.broker.register_role_endpoint(challenge.challenge_id, rebound_role, rebound_ep, gen=eff_gen)
                    state.blackboard.host_roles[rebound_role] = {
                        "role": rebound_role,
                        "endpoint": rebound_ep,
                        "url": rebound_ep,
                        "gen": eff_gen,
                        "stale": False,
                    }
                    plan["rebound_roles"][rebound_role] = rebound_ep
                if res_dict.get("verified_capability"):
                    vc = res_dict["verified_capability"]
                    if isinstance(vc, dict):
                        state.blackboard.add_capability(
                            role=str(vc.get("role") or step_entry.get("role") or "entry"),
                            access_level=str(vc.get("access_level") or "auth_session"),
                            replay_ref=str(vc.get("replay_ref") or vc.get("cred_id") or ""),
                            verified=True,
                            evidence_ref=str(vc.get("evidence_ref") or f"recovery:{step_entry.get('name')}:gen={eff_gen}"),
                            observed_gen=eff_gen,
                            verified_gen=eff_gen,
                        )

            # Re-verify remaining cross_gen_static credentials within remaining <=5 recovery call budget
            for sc in plan.get("reusable_static_creds") or ():
                if recovery_calls >= cap_calls:
                    break
                cred_ref = str(sc.get("cred_ref") or "")
                if not cred_ref:
                    continue
                if any(
                    c.replay_ref in (cred_ref, str(sc.get("cred_id") or ""))
                    and c.verified
                    and int(c.verified_gen) == eff_gen
                    for c in state.blackboard.capabilities.values()
                ):
                    continue
                recovery_calls += 1
                res_cred = await replay_executor(
                    {
                        "name": f"reverify:{sc.get('cred_id')}",
                        "stage": "reverify_static_cred",
                        "role": "entry",
                        "cred_ref": cred_ref,
                    },
                    new_entry_url,
                )
                rc_dict = dict(res_cred or {}) if isinstance(res_cred, dict) else {"ok": bool(res_cred)}
                if rc_dict.get("ok"):
                    state.blackboard.add_capability(
                        role=str(rc_dict.get("role") or "entry"),
                        access_level=str(rc_dict.get("access_level") or "reverified_cred"),
                        replay_ref=cred_ref,
                        verified=True,
                        evidence_ref=str(rc_dict.get("evidence_ref") or f"recovery_cred:{sc.get('cred_id')}:gen={eff_gen}"),
                        observed_gen=eff_gen,
                        verified_gen=eff_gen,
                    )

        state.last_recovery_calls = recovery_calls
        budget_truncated = bool(
            callable(replay_executor) and recovery_calls >= cap_calls and len(executed_steps) < len(eligible_steps)
        )
        result_summary = {
            **plan,
            "recovery_calls": recovery_calls,
            "budget_truncated": budget_truncated,
            "executed_steps": executed_steps,
            "eligible_dag_steps": [str(e.get("name") or "") for e in eligible_steps],
            "skipped_stages": skipped_stages,
            "blocked_stale_steps": blocked_stale_steps,
        }
        self.logger.log_event(
            "cross_gen_dag_recovery_completed",
            challenge_id=challenge.challenge_id,
            data={
                "generation": eff_gen,
                "recovery_calls": recovery_calls,
                "rebound_roles": plan.get("rebound_roles", {}),
                "skipped_stages": len(skipped_stages),
                "reusable_static_creds": len(plan.get("reusable_static_creds") or ()),
                "stale_ips": plan.get("stale_ips", []),
            },
        )
        return result_summary

    def _call_build_epoch_initial_messages(
        self,
        *,
        challenge: ChallengeSpec,
        skill_content: str,
        blackboard_snapshot: str,
        experiences_md: str,
        handoff_summary: str | None = None,
        auto_rag_md: str = "",
        solve_scripts_summary: str = "",
    ) -> list[dict[str, Any]]:
        sig_params = inspect.signature(build_epoch_initial_messages).parameters
        kwargs: dict[str, Any] = {
            "system_prompt": self.system_prompt,
            "challenge": challenge,
            "skill_content": skill_content,
            "blackboard_snapshot": blackboard_snapshot,
            "experiences_md": experiences_md,
            "handoff_summary": handoff_summary,
        }
        if "auto_rag_md" in sig_params:
            kwargs["auto_rag_md"] = auto_rag_md
        elif auto_rag_md:
            kwargs["experiences_md"] = (
                f"{experiences_md}\n\n{auto_rag_md}" if experiences_md.strip() else auto_rag_md
            )
        if "solve_scripts_summary" in sig_params:
            kwargs["solve_scripts_summary"] = solve_scripts_summary
        if "prompt_fence_nonce" in sig_params:
            kwargs["prompt_fence_nonce"] = self.prompt_fence_nonce
        return build_epoch_initial_messages(**kwargs)

    def _rebuild_messages_preserving_prefix(
        self,
        existing_messages: list[dict[str, Any]],
        fresh_messages: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        if (
            len(existing_messages) >= 2
            and existing_messages[0].get("content") == self.system_prompt
            and len(fresh_messages) >= 3
        ):
            return [existing_messages[0], existing_messages[1], *fresh_messages[2:]]
        return fresh_messages

    _VALID_CATEGORIES: frozenset[str] = frozenset(
        (
            "web",
            "source_audit",
            "binary_reverse",
            "pentest_lateral_cloud",
            "agent_vs_agent",
            "simulated_social",
            "crypto",
            "unknown",
        )
    )

    @staticmethod
    def _extract_runtime_ports_for_router(
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        instance: ChallengeInstance | None = None,
    ) -> set[int]:
        ports: set[int] = set()
        urls = [
            getattr(instance, "target_url", None) if instance is not None else None,
            state.instance_target_url,
            challenge.target_url,
        ]
        for u in urls:
            if not u:
                continue
            m = re.search(r":(\d{1,5})(?:/|$)", str(u))
            if m:
                try:
                    p = int(m.group(1))
                    if 1 <= p <= 65535:
                        ports.add(p)
                except ValueError:
                    pass
        conn_sources = [
            getattr(instance, "connection_info", None) if instance is not None else None,
            state.instance_connection_info,
            challenge.metadata.get("connection_info") if isinstance(challenge.metadata, dict) else None,
        ]
        for src in conn_sources:
            if not isinstance(src, dict):
                continue
            for key in ("port", "ssh_port", "service_port"):
                val = src.get(key)
                if isinstance(val, int) and 1 <= val <= 65535:
                    ports.add(val)
            raw_ports = src.get("ports")
            if isinstance(raw_ports, (list, tuple)):
                for item in raw_ports:
                    if isinstance(item, int) and 1 <= item <= 65535:
                        ports.add(item)
                    elif isinstance(item, str) and item.strip().isdigit():
                        pv = int(item.strip())
                        if 1 <= pv <= 65535:
                            ports.add(pv)
        return ports

    async def _sync_effective_category(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        instance: ChallengeInstance | None = None,
        on_category_refined: Callable[[str, str], None] | None = None,
    ) -> ChallengeSpec:
        """Single-source effective category sync before freezing messages[:2] and loading skills."""
        prev_cat = str(challenge.category or "unknown").strip().lower()
        eff_cat = prev_cat if prev_cat in self._VALID_CATEGORIES else "unknown"
        source = "catalog"

        get_eff_fn = getattr(self.adapter, "get_effective_category", None)
        if callable(get_eff_fn):
            try:
                adapter_cat = str(get_eff_fn(challenge.challenge_id) or "").strip().lower()
                if adapter_cat in self._VALID_CATEGORIES and adapter_cat != "unknown":
                    eff_cat = adapter_cat
                    source = "adapter_runtime"
            except Exception:
                pass

        if source == "catalog" and instance is not None and isinstance(getattr(instance, "metadata", None), dict):
            for mkey in ("inferred_category", "category"):
                mcat = str(instance.metadata.get(mkey) or "").strip().lower()
                if mcat in self._VALID_CATEGORIES and mcat != "unknown":
                    eff_cat = mcat
                    source = f"instance_metadata:{mkey}"
                    break

        if eff_cat == "unknown" and state.effective_category in self._VALID_CATEGORIES and state.effective_category != "unknown":
            eff_cat = state.effective_category
            source = "checkpoint"

        if eff_cat == "unknown":
            runtime_ports = self._extract_runtime_ports_for_router(challenge, state, instance)
            probe_url = (
                (getattr(instance, "target_url", None) if instance is not None else None)
                or state.instance_target_url
                or challenge.target_url
            )
            probe_chal = challenge.model_copy(update={"target_url": probe_url}) if probe_url != challenge.target_url else challenge
            stage0_cat = "unknown"
            stage0_reason = ""
            try:
                if probe_url:
                    http_tool = self.registry.get("http_client")
                    transport = getattr(http_tool, "_transport", None)
                    stage0_cat, stage0_reason = await probe_and_classify_stage0(
                        challenge=probe_chal,
                        target_url=probe_url,
                        connection_info=state.instance_connection_info or None,
                        transport=transport,
                        timeout_sec=3.0,
                    )
                else:
                    stage0_cat, stage0_reason = classify_challenge_stage0(
                        challenge=probe_chal,
                        connection_info=state.instance_connection_info or None,
                        ports=sorted(runtime_ports),
                    )
            except Exception:
                stage0_cat, stage0_reason = classify_challenge_stage0(
                    challenge=probe_chal,
                    connection_info=state.instance_connection_info or None,
                    ports=sorted(runtime_ports),
                )
            if stage0_cat in self._VALID_CATEGORIES and stage0_cat != "unknown":
                eff_cat = stage0_cat
                source = f"stage0:{stage0_reason}"

        if eff_cat != challenge.category:
            challenge = challenge.model_copy(update={"category": eff_cat})  # type: ignore[arg-type]
        state.effective_category = eff_cat
        state.blackboard.category = eff_cat
        self._ctx.category = eff_cat
        if on_category_refined is not None and eff_cat and eff_cat != "unknown":
            try:
                on_category_refined(challenge.challenge_id, eff_cat)
            except Exception:
                pass
        if eff_cat != prev_cat:
            self.logger.log_event(
                "effective_category_synced",
                challenge_id=challenge.challenge_id,
                data={"old_category": prev_cat, "new_category": eff_cat, "source": source},
            )
        return challenge

    def _apply_stall_coach_payload(
        self,
        *,
        raw_guidance: str,
        state: ChallengeCheckpoint,
        recent_outputs: list[str] | None = None,
    ) -> tuple[str, bool, str, dict[str, Any]]:
        """Parse structured Stall Coach JSON (with seamless plain-text fallback) and mark evidence-backed STALE paths."""
        clean_raw = (raw_guidance or "").strip()
        if not clean_raw:
            return "", False, "", {"structured": False, "stale_marked": 0, "next_added": 0}
        parsed = _extract_json_dict(clean_raw)
        coach_keys = (
            "stale_paths",
            "anti_overgeneralization_note",
            "next_hypotheses",
            "escalate_pro_takeover",
            "escalation_reason",
        )
        if not isinstance(parsed, dict) or not any(k in parsed for k in coach_keys):
            return clean_raw[:1200], False, "", {"structured": False, "stale_marked": 0, "next_added": 0}

        evidence_corpus_parts: list[str] = []
        for f in state.blackboard.verified_only():
            evidence_corpus_parts.append(f.statement)
            if f.evidence:
                evidence_corpus_parts.append(f.evidence)
        for node in state.blackboard.attack_surface.values():
            evidence_corpus_parts.append(f"{node.node_id} {node.target} {node.notes}")
        for dead in state.blackboard.ruled_out:
            evidence_corpus_parts.append(f"{dead.item} {dead.reason}")
        for snip in (recent_outputs or [])[-8:]:
            if snip:
                evidence_corpus_parts.append(snip[:300])
        evidence_corpus = "\n".join(evidence_corpus_parts).lower()

        stale_marked = 0
        stale_notes: list[str] = []
        raw_stale = parsed.get("stale_paths")
        if isinstance(raw_stale, list):
            for entry in raw_stale[:8]:
                if isinstance(entry, dict):
                    hid_ref = str(entry.get("hypothesis_id") or entry.get("id") or "").strip()
                    path_ref = str(entry.get("path") or entry.get("statement") or "").strip()
                    reason = str(entry.get("reason") or "连续无进展，已由督导标记过时").strip()
                    ev_str = str(entry.get("evidence") or "").strip()
                elif isinstance(entry, str):
                    hid_ref = entry.strip()
                    path_ref = entry.strip()
                    reason = "连续无进展，已由督导标记过时"
                    ev_str = ""
                else:
                    continue

                matched_hyp = None
                for h in state.blackboard.active_hypotheses:
                    if h.status != "active":
                        continue
                    if hid_ref and h.hypothesis_id.lower() == hid_ref.lower():
                        matched_hyp = h
                        break
                    if path_ref and (path_ref.lower() in h.statement.lower() or h.statement.lower() in path_ref.lower()):
                        matched_hyp = h
                        break
                if matched_hyp is None:
                    continue

                # Strict evidence gate: require explicit observed evidence or corpus overlap before marking STALE
                ev_ok = False
                if ev_str and (ev_str.lower() in evidence_corpus or len(ev_str) >= 6):
                    ev_ok = True
                elif evidence_corpus:
                    tokens = [t for t in re.findall(r"[A-Za-z0-9_./-]{4,}", f"{path_ref} {matched_hyp.statement}") if len(t) >= 4]
                    if any(tok.lower() in evidence_corpus for tok in tokens[:8]):
                        ev_ok = True
                if not ev_ok:
                    continue

                if state.blackboard.mark_hypothesis_stale(
                    matched_hyp.hypothesis_id,
                    reason=f"{reason}" + (f" ({ev_str[:80]})" if ev_str else ""),
                    step=state.global_step,
                ):
                    stale_marked += 1
                    stale_notes.append(f"{matched_hyp.hypothesis_id}: {reason[:80]}")

        next_added = 0
        next_lines: list[str] = []
        raw_next = parsed.get("next_hypotheses")
        accepted_slots = [
            s for s in (getattr(state.blackboard, "flag_slots", None) or {}).values() if getattr(s, "accepted", False)
        ]
        _resubmit_kw_re = re.compile(r"(?i)(?:resubmit|re-?test|re-?submit|重提|重复提交|再次提交|重新验证已得)")
        if isinstance(raw_next, list):
            for item in raw_next[:5]:
                if isinstance(item, dict):
                    stmt = str(item.get("statement") or item.get("hypothesis") or "").strip()
                    plan = str(item.get("action_plan") or item.get("next_action") or "").strip()
                elif isinstance(item, str):
                    stmt = item.strip()
                    plan = ""
                else:
                    continue
                if stmt:
                    blob_s = f"{stmt} {plan}".lower()
                    blocked_slot_key = ""
                    if accepted_slots and _resubmit_kw_re.search(blob_s):
                        for srec in accepted_slots:
                            markers = [
                                m.lower()
                                for m in (
                                    srec.origin_artifact,
                                    srec.stable_locator,
                                    f"flag_index={srec.flag_index}" if srec.flag_index is not None else "",
                                    f"flag {srec.flag_index}" if srec.flag_index is not None else "",
                                )
                                if m
                            ]
                            if markers and any(mk in blob_s for mk in markers):
                                blocked_slot_key = srec.slot_key
                                break
                    if blocked_slot_key:
                        self.logger.log_event(
                            "supervisor_accepted_slot_suggestion_blocked",
                            challenge_id=state.challenge_id,
                            data={"slot_key": blocked_slot_key, "suggestion": stmt[:160]},
                        )
                        continue
                    added = state.blackboard.add_hypothesis(
                        stmt[:240],
                        related_target=(plan[:240] or None),
                    )
                    if added:
                        hid_new = state.blackboard.active_hypotheses[-1].hypothesis_id
                        next_added += 1
                        next_lines.append(f"- [{hid_new}] {stmt[:140]}" + (f" -> {plan[:120]}" if plan else ""))

        anti_note = str(parsed.get("anti_overgeneralization_note") or "").strip()
        escalate_pro = bool(parsed.get("escalate_pro_takeover", False))
        esc_reason = str(parsed.get("escalation_reason") or "").strip()

        parts: list[str] = []
        if anti_note:
            parts.append(f"- 反过拟合提醒: {anti_note[:300]}")
        if stale_notes:
            parts.append("- 已标 STALE 路径: " + "; ".join(stale_notes[:4]))
        if next_lines:
            parts.append("- 推荐新假设:\n" + "\n".join(next_lines[:4]))
        if escalate_pro:
            parts.append(f"- 升级建议: 触发有界 Pro Takeover ({esc_reason[:160] or '停滞破局'})")
        formatted = "\n".join(parts).strip() or clean_raw[:1200]
        return (
            formatted[:1200],
            escalate_pro,
            esc_reason[:200],
            {"structured": True, "stale_marked": stale_marked, "next_added": next_added},
        )

    def _build_fresh_epoch_messages(
        self,
        challenge: ChallengeSpec,
        blackboard: Blackboard,
        handoff_summary: str | None,
    ) -> list[dict[str, Any]]:
        skill_content = load_skill_prompts(self.settings.prompts_dir, challenge)
        experiences_md = self._retrieve_experiences_md(challenge, blackboard)
        return self._call_build_epoch_initial_messages(
            challenge=challenge,
            skill_content=skill_content,
            blackboard_snapshot=blackboard.to_snapshot_markdown(),
            experiences_md=experiences_md,
            handoff_summary=handoff_summary,
            solve_scripts_summary=self._build_solve_scripts_summary(challenge.challenge_id),
        )

    def _save_checkpoint(self, state: ChallengeCheckpoint) -> None:
        state.budget_steps_snapshot = self.budget.get_challenge_stats(state.challenge_id).steps_used
        self.checkpoints.save_challenge_state(state.challenge_id, state)
        self.logger.log_event(
            "checkpoint_save",
            challenge_id=state.challenge_id,
            tier=state.active_tier,
            data={"global_step": state.global_step, "chap_epoch": state.chap_epoch, "solved": state.solved},
        )

    async def _release_instance(
        self,
        state: ChallengeCheckpoint,
        *,
        reset_messages: bool = False,
        on_lifecycle_event: Callable[[str, bool], None] | None = None,
    ) -> bool | None:
        """Close active challenge container so active slots (<=3) are freed cleanly."""
        if state.instance_started:
            close_ok = True
            try:
                await asyncio.wait_for(self.adapter.close_challenge(state.challenge_id), timeout=5.0)
            except Exception as exc:
                close_ok = False
                self.logger.log_event(
                    "close_challenge_warn",
                    challenge_id=state.challenge_id,
                    data={"error": f"{type(exc).__name__}: {str(exc)[:200]}", "close_ok": False},
                )
            state.instance_started = False
            state.instance_close_unknown = not close_ok
            if state.instance_target_url and not state.previous_target_url:
                state.previous_target_url = state.instance_target_url
            state.instance_target_url = None
            state.instance_connection_info = {}
            act_ctx = _ACTIVE_SOLVER_CTX.get() or self._ctx
            ip_cb = getattr(act_ctx, "on_container_ips_change", None)
            if callable(ip_cb):
                try:
                    ip_cb(set())
                except Exception:
                    pass
            if on_lifecycle_event is not None:
                on_lifecycle_event("closed", close_ok)
            for tool_name in self.registry.list_names():
                t_obj = self.registry.get(tool_name)
                if hasattr(t_obj, "clear_scope") and callable(getattr(t_obj, "clear_scope")):
                    t_obj.clear_scope(state.challenge_id)
            for w_name in self.intent_worker.registry.list_names():
                wt_obj = self.intent_worker.registry.get(w_name)
                if hasattr(wt_obj, "clear_scope") and callable(getattr(wt_obj, "clear_scope")):
                    wt_obj.clear_scope(state.challenge_id)
            await terminate_scope_subprocesses(state.challenge_id)
            if reset_messages:
                # Force fresh Challenge Brief with new container_addr upon next start_challenge()
                state.messages = []
            return close_ok
        return None

    def _effective_challenge_budget_caps(
        self,
        state: ChallengeCheckpoint,
        global_step_limit: int | None,
    ) -> tuple[int, float]:
        """Compute dynamic per-challenge step and cost caps from solver_mode / multi-flag / promising signals."""
        if global_step_limit is not None:
            base_steps = int(global_step_limit)
        elif self.settings.budget.solver_mode == "continuous":
            base_steps = int(
                getattr(self.settings.budget, "continuous_challenge_max_steps", 240)
                or self.settings.budget.challenge_max_steps
            )
        else:
            base_steps = int(self.settings.budget.challenge_max_steps)
        effective_steps = base_steps
        cost_mult = 1.0
        effective_total = _bb_effective_total_flags(state.blackboard)
        mf_mult = _compute_multi_flag_multiplier(
            self.settings.budget,
            total_flags=effective_total,
            multi_flag_detected=state.multi_flag_detected,
        )
        if mf_mult > 1.0:
            effective_steps = max(
                effective_steps,
                int(round(base_steps * mf_mult)),
            )
            cost_mult = max(cost_mult, mf_mult)
        elif state.promising_bonus_granted:
            effective_steps = base_steps + int(self.settings.budget.promising_step_bonus)
        emergency_bonus = max(0, int(getattr(state, "emergency_step_bonus", 0) or 0))
        if emergency_bonus > 0:
            effective_steps += emergency_bonus
        cstats = self.budget.get_challenge_stats(state.challenge_id)
        cstats.cost_limit_multiplier = cost_mult
        active_ctx = _ACTIVE_SOLVER_CTX.get()
        if active_ctx is not None and active_ctx.challenge_id == state.challenge_id:
            active_ctx.effective_step_limit = effective_steps
        if self._ctx.challenge_id == state.challenge_id:
            self._ctx.effective_step_limit = effective_steps
        return effective_steps, cost_mult

    def _effective_pro_takeover_max(
        self,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        *,
        stall_slices_since_last_takeover: int = 0,
    ) -> int:
        """Compute effective Pro Takeover quota with bounded multi-stage (total_flags >= 4) extension."""
        cfg_takeover_max = int(self.settings.budget.pro_takeover_max_per_challenge)
        eff_total = _bb_effective_total_flags(state.blackboard, challenge.total_flags)
        max_mult = float(getattr(self.settings.budget, "multi_flag_max_multiplier", 6.0) or 6.0)
        if cfg_takeover_max > 0 and (state.multi_flag_detected or eff_total > 1):
            base_eff_max = min(max(1, int(max_mult)), max(cfg_takeover_max, eff_total))
        else:
            base_eff_max = cfg_takeover_max
        if cfg_takeover_max > 0 and eff_total >= 4:
            eff_correct = max(
                int(getattr(challenge, "correct_flags", 0) or 0),
                _bb_effective_correct_flags(state.blackboard),
            )
            stage_bonus = min(
                3,
                max(0, eff_correct) + (1 if stall_slices_since_last_takeover >= 2 else 0),
            )
            hard_cap = max(base_eff_max + 3, eff_total + 2)
            return min(hard_cap, base_eff_max + stage_bonus)
        return base_eff_max

    async def solve_challenge(
        self,
        challenge: ChallengeSpec,
        *,
        phase: SchedulePhase = "attack",
        max_steps_this_slice: int | None = None,
        global_step_limit: int | None = None,
        max_duration_sec: float | None = None,
        macro_stage: str = "revisit",
        max_cairn_rounds: int | None = None,
        continue_on_signal: bool = True,
        is_small_suite: bool = False,
        remaining_unsolved_count: int | None = None,
        has_idle_competitor: Callable[[], bool] | None = None,
        has_uncovered_coverage: Callable[[], bool] | None = None,
        can_retain_hot_lease: Callable[[str, str], tuple[bool, str]] | None = None,
        schedule_mode: Literal["multi_slot_coverage", "single_challenge_stream"] | None = None,
        on_lifecycle_event: Callable[[str, bool], None] | None = None,
        on_category_refined: Callable[[str, str], None] | None = None,
        solved_challenges_count: int | None = None,
        peer_blocked_ips_getter: Callable[[], set[str]] | None = None,
        on_container_ips_change: Callable[[set[str]], None] | None = None,
    ) -> SolveOutcome:
        """Run or resume solving a single challenge via Cairn DAG or legacy ReAct."""
        loaded: ChallengeCheckpoint | None = self.checkpoints.load_challenge_state(
            challenge.challenge_id, ChallengeCheckpoint
        )
        if loaded is not None and loaded.challenge_id == challenge.challenge_id:
            state = loaded
            cstats_restore = self.budget.get_challenge_stats(challenge.challenge_id)
            if state.budget_steps_snapshot > 0:
                if state.budget_steps_snapshot > cstats_restore.steps_used:
                    cstats_restore.steps_used = state.budget_steps_snapshot
            elif cstats_restore.steps_used == 0 and state.global_step > 0:
                cstats_restore.steps_used = state.global_step
            self.logger.log_event(
                "checkpoint_restore",
                challenge_id=challenge.challenge_id,
                tier=state.active_tier,
                data={"global_step": state.global_step, "chap_epoch": state.chap_epoch, "cairn_round": state.cairn_round},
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
            initial_tier: ModelTier = "fast"
            state = ChallengeCheckpoint(
                challenge_id=challenge.challenge_id,
                blackboard=Blackboard(
                    challenge_id=challenge.challenge_id,
                    category=challenge.category,
                ),
                active_tier=initial_tier,
            )

        initial_force_pro_takeover = False
        was_revive_pending = bool(state.revive_pending)
        if state.revive_pending:
            state.revive_pending = False
            state.stagnant_rounds = 0
            nov_ok, nov_reason, _ = self._evaluate_pro_takeover_novelty(
                state,
                direction_key="revive_pending",
                has_new_orthogonal_hypothesis=bool(state.blackboard.active_hypotheses),
            )
            initial_force_pro_takeover = nov_ok
            if nov_ok:
                state.last_reason_note = "停滞复活重战：禁止重复死胡同，优先全面重构视角或直接由 Pro 接管破局"
            else:
                state.last_reason_note = f"停滞复活重战：Pro 新颖度门控拦截({nov_reason})，改由常规策略探索"

        sync_fn = getattr(state.blackboard, "sync_platform_flag_progress", None)
        if callable(sync_fn):
            sync_fn(
                correct_flags=int(getattr(challenge, "correct_flags", 0) or 0),
                total_flags=int(challenge.total_flags or 1),
            )

        if _bb_effective_total_flags(state.blackboard, challenge.total_flags) > 1 and not state.multi_flag_detected:
            state.multi_flag_detected = True

        # Check budget BEFORE starting container so exhausted challenges never spin up for 3-5s
        eff_step_limit, eff_cost_mult = self._effective_challenge_budget_caps(state, global_step_limit)
        can_go_initial, budget_reason_initial = self.budget.can_continue_challenge(
            challenge.challenge_id,
            self.settings.budget,
            step_limit_override=eff_step_limit,
            cost_limit_multiplier=eff_cost_mult,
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

        started_now = False
        started_instance: ChallengeInstance | None = None
        stale_pivots_marked: list[Any] = []
        lease_reused = False
        forced_ttl_on_entry = False
        recovery_calls = 0
        recovery_plan: dict[str, Any] | None = None

        if state.instance_started:
            eff_sched_entry = schedule_mode or self.settings.budget.schedule_mode
            stream_disable_ttl_entry = (
                eff_sched_entry == "single_challenge_stream"
                and bool(getattr(self.settings.budget, "stream_disable_container_ttl_guard", True))
            )
            ttl_guard_entry = float(getattr(self.settings.budget, "container_ttl_guard_sec", 0.0) or 0.0)
            now_mono_entry = time.monotonic()
            lease_expired_entry = (
                state.hot_lease_expires_mono > 0.0 and now_mono_entry >= state.hot_lease_expires_mono
            )
            ttl_expired_entry = (
                not stream_disable_ttl_entry
                and ttl_guard_entry > 0.0
                and state.container_started_mono is not None
                and (now_mono_entry - state.container_started_mono) >= ttl_guard_entry
            )
            if lease_expired_entry or ttl_expired_entry:
                forced_ttl_on_entry = True
                await self._release_instance(state, reset_messages=False, on_lifecycle_event=on_lifecycle_event)
                state.hot_lease_active = False
                state.hot_lease_expires_mono = 0.0
                self.logger.log_event(
                    "hot_lease_forced_ttl_rotate",
                    challenge_id=challenge.challenge_id,
                    data={
                        "lease_expired": lease_expired_entry,
                        "ttl_expired": ttl_expired_entry,
                        "forced_ttl": True,
                        "generation": state.instance_generation,
                    },
                )
            else:
                lease_reused = True
                self.logger.log_event(
                    "hot_lease_reused",
                    challenge_id=challenge.challenge_id,
                    data={
                        "lease_reused": True,
                        "generation": state.instance_generation,
                        "target_url": state.instance_target_url or challenge.target_url,
                    },
                )

        if not state.instance_started:
            instance: ChallengeInstance = await self.adapter.start_challenge(challenge.challenge_id)
            started_instance = instance
            started_now = True
            if on_lifecycle_event is not None:
                on_lifecycle_event("started_confirmed", True)
            self.logger.log_event(
                "instance_start_confirmed",
                challenge_id=challenge.challenge_id,
                data={"target_url": instance.target_url or challenge.target_url},
            )
            new_url = instance.target_url or challenge.target_url
            primary_hp = _extract_host_port(new_url)
            if primary_hp:
                th_mon = get_target_health_monitor(challenge.challenge_id)
                if hasattr(th_mon, "set_primary_host_port") and callable(
                    getattr(th_mon, "set_primary_host_port")
                ):
                    try:
                        th_mon.set_primary_host_port(primary_hp)
                    except Exception:
                        pass
            old_urls = [u for u in [*state.known_target_urls, state.previous_target_url] if u]
            if new_url and old_urls:
                rewrites = state.blackboard.retarget_endpoint(old_urls, new_url)
                if rewrites > 0:
                    self.logger.log_event(
                        "endpoint_retargeted",
                        challenge_id=challenge.challenge_id,
                        data={"old_urls": old_urls[-3:], "new_url": new_url, "rewrites": rewrites},
                    )
            if new_url and new_url not in state.known_target_urls:
                state.known_target_urls.append(new_url)
            state.previous_target_url = new_url
            state.instance_started = True
            state.instance_generation += 1
            state.instance_close_unknown = False
            state.instance_target_url = new_url
            state.instance_connection_info = dict(instance.connection_info or {})
            if callable(on_container_ips_change):
                ip_sources: list[Any] = [new_url, instance.connection_info]
                if isinstance(getattr(instance, "metadata", None), dict):
                    for mk in ("extra_targets", "service_urls", "connection_info"):
                        if mk in instance.metadata:
                            ip_sources.append(instance.metadata[mk])
                if isinstance(challenge.metadata, dict):
                    for mk in ("extra_targets", "service_urls", "connection_info"):
                        if mk in challenge.metadata:
                            ip_sources.append(challenge.metadata[mk])
                try:
                    on_container_ips_change(_extract_ipv4_literals_sl(ip_sources))
                except Exception:
                    pass
            state.container_started_mono = time.monotonic()
            inst_rem_raw = (
                instance.metadata.get("remaining_sec")
                if isinstance(getattr(instance, "metadata", None), dict)
                else None
            )
            if inst_rem_raw is None and isinstance(instance.connection_info, dict):
                inst_rem_raw = instance.connection_info.get("remaining_sec")
            if inst_rem_raw is not None:
                try:
                    inst_rem_val = float(inst_rem_raw)
                    if inst_rem_val > 0.0:
                        if max_duration_sec is None or inst_rem_val < float(max_duration_sec):
                            max_duration_sec = inst_rem_val
                except (TypeError, ValueError):
                    pass
            # P0-8 + WP-D3: Invalidate stale auth_sessions & execute fast cross-gen DAG recovery
            if state.instance_generation > 1:
                if self.broker is not None and hasattr(self.broker, "invalidate_generation_creds"):
                    try:
                        self.broker.invalidate_generation_creds(challenge.challenge_id, state.instance_generation)
                    except Exception:
                        pass
                invalidated_sessions = 0
                if hasattr(state.blackboard, "invalidate_stale_sessions") and callable(
                    getattr(state.blackboard, "invalidate_stale_sessions")
                ):
                    try:
                        invalidated_sessions = int(
                            state.blackboard.invalidate_stale_sessions(state.instance_generation)
                        )
                    except Exception:
                        invalidated_sessions = 0
                else:
                    for srec in state.blackboard.auth_sessions.values():
                        if srec.generation < state.instance_generation and (srec.cookies or srec.headers):
                            srec.cookies = {}
                            srec.headers = {}
                            srec.notes = f"容器重建(gen={state.instance_generation})已重置旧代会话"
                            invalidated_sessions += 1
                if invalidated_sessions > 0:
                    self.logger.log_event(
                        "stale_sessions_invalidated",
                        challenge_id=challenge.challenge_id,
                        data={
                            "generation": state.instance_generation,
                            "invalidated": invalidated_sessions,
                            "target_url": new_url,
                        },
                    )
                if hasattr(state.blackboard, "mark_rfc1918_pivots_stale") and callable(
                    getattr(state.blackboard, "mark_rfc1918_pivots_stale")
                ):
                    try:
                        marked = state.blackboard.mark_rfc1918_pivots_stale(
                            new_generation=state.instance_generation,
                            current_entry_url=new_url,
                            step=state.global_step,
                        )
                        if isinstance(marked, list):
                            stale_pivots_marked = marked
                        elif marked:
                            stale_pivots_marked = [marked]
                        if stale_pivots_marked:
                            self.logger.log_event(
                                "rfc1918_pivots_marked_stale",
                                challenge_id=challenge.challenge_id,
                                data={
                                    "generation": state.instance_generation,
                                    "count": len(stale_pivots_marked),
                                    "target_url": new_url,
                                },
                            )
                    except Exception:
                        stale_pivots_marked = []
                try:
                    recovery_plan = await self.execute_cross_gen_dag_recovery(
                        challenge=challenge,
                        state=state,
                        new_entry_url=new_url or "",
                        old_urls=old_urls,
                    )
                    recovery_calls = int(recovery_plan.get("recovery_calls", 0) or 0)
                except Exception as exc_rec:
                    self.logger.log_event(
                        "cross_gen_dag_recovery_error",
                        challenge_id=challenge.challenge_id,
                        data={"error": f"{type(exc_rec).__name__}: {str(exc_rec)[:180]}"},
                    )
            elif hasattr(state.blackboard, "instance_generation") and not state.blackboard.auth_sessions:
                try:
                    state.blackboard.instance_generation = state.instance_generation
                except Exception:
                    pass

        # P1-2: Single-source effective category sync (before freezing messages[:2] & loading skills)
        challenge = await self._sync_effective_category(
            challenge=challenge,
            state=state,
            instance=started_instance,
            on_category_refined=on_category_refined,
        )

        scope_str = f"{challenge.challenge_id}::gen={state.instance_generation}"
        scope_key = f"{self.budget.run_clock.run_id}:{challenge.challenge_id}:g{state.instance_generation}"
        scripts_dir_active = self.settings.ensure_challenge_workspace(challenge.challenge_id)
        round_deadline = (time.monotonic() + float(max_duration_sec)) if max_duration_sec is not None else None
        max_failed_slice = max(
            1, int(getattr(self.settings.budget, "max_failed_flag_submits_per_slice", 3) or 3)
        )
        task_ctx = _SolverRuntimeContext(
            self.adapter,
            logger=self.logger,
            challenge_id=challenge.challenge_id,
            category=str(challenge.category or ""),
            blackboard=state.blackboard,
            current_step=state.global_step,
            effective_step_limit=eff_step_limit,
            scripts_dir=scripts_dir_active,
            max_failed_flag_submits_per_slice=max_failed_slice,
            challenge=challenge,
            state=state,
            peer_blocked_ips_getter=peer_blocked_ips_getter,
            on_container_ips_change=on_container_ips_change,
            broker=self.broker,
            evidence_store=self.evidence_store,
        )
        self.broker.bind_blackboard(challenge.challenge_id, state.blackboard)
        active_entry_url = state.instance_target_url or challenge.target_url
        if active_entry_url:
            self.broker.register_role_endpoint(
                challenge.challenge_id,
                "entry",
                active_entry_url,
                gen=max(1, int(state.instance_generation or 1)),
            )
        resolved_entry_ep = self.broker.resolve_role_endpoint(challenge.challenge_id, "entry")
        if resolved_entry_ep and not challenge.target_url:
            challenge = challenge.model_copy(update={"target_url": resolved_entry_ep})
        self._ctx.challenge_id = challenge.challenge_id
        self._ctx.blackboard = state.blackboard
        self._ctx.current_step = state.global_step
        self._ctx.effective_step_limit = eff_step_limit
        self._ctx.scripts_dir = scripts_dir_active
        self._ctx.failed_flag_submits_this_slice = 0
        self._ctx.max_failed_flag_submits_per_slice = max_failed_slice
        self._ctx.broker = self.broker
        self._ctx.evidence_store = self.evidence_store

        with scoped_tool_context(scope_str), _scoped_solver_ctx(task_ctx):
            for reg in (self.registry, self.intent_worker.registry):
                for t_name in reg.list_names():
                    tobj = reg.get(t_name)
                    if hasattr(tobj, "pin_scope") and callable(getattr(tobj, "pin_scope")):
                        try:
                            tobj.pin_scope(scope_str)
                        except Exception:
                            pass
            try:
                if self.settings.budget.solver_mode == "continuous":
                    outcome = await self._solve_continuous_in_scope(
                        challenge=challenge,
                        state=state,
                        phase=phase,
                        max_steps_this_slice=max_steps_this_slice,
                        global_step_limit=global_step_limit,
                        round_deadline=round_deadline,
                        macro_stage=macro_stage,
                        is_small_suite=is_small_suite,
                        remaining_unsolved_count=remaining_unsolved_count,
                        has_idle_competitor=has_idle_competitor,
                        has_uncovered_coverage=has_uncovered_coverage,
                        can_retain_hot_lease=can_retain_hot_lease,
                        schedule_mode=schedule_mode,
                        initial_force_pro_takeover=initial_force_pro_takeover,
                        was_revive_pending=was_revive_pending,
                        on_lifecycle_event=on_lifecycle_event,
                        scope_key=scope_key,
                        ctx=task_ctx,
                        solved_challenges_count=solved_challenges_count,
                        stale_pivots_marked=stale_pivots_marked,
                        lease_reused=lease_reused,
                        forced_ttl_on_entry=forced_ttl_on_entry,
                        recovery_calls=recovery_calls,
                        recovery_plan=recovery_plan,
                    )
                elif self.settings.budget.solver_mode == "cairn":
                    outcome = await self._solve_cairn_in_scope(
                        challenge=challenge,
                        state=state,
                        phase=phase,
                        max_steps_this_slice=max_steps_this_slice,
                        global_step_limit=global_step_limit,
                        round_deadline=round_deadline,
                        macro_stage=macro_stage,
                        max_cairn_rounds=max_cairn_rounds,
                        continue_on_signal=continue_on_signal,
                        is_small_suite=is_small_suite,
                        remaining_unsolved_count=remaining_unsolved_count,
                        has_idle_competitor=has_idle_competitor,
                        has_uncovered_coverage=has_uncovered_coverage,
                        can_retain_hot_lease=can_retain_hot_lease,
                        schedule_mode=schedule_mode,
                        initial_force_pro_takeover=initial_force_pro_takeover,
                        was_revive_pending=was_revive_pending,
                        on_lifecycle_event=on_lifecycle_event,
                        scope_key=scope_key,
                        ctx=task_ctx,
                        solved_challenges_count=solved_challenges_count,
                        lease_reused=lease_reused,
                        forced_ttl_on_entry=forced_ttl_on_entry,
                        recovery_calls=recovery_calls,
                        recovery_plan=recovery_plan,
                    )
                else:
                    outcome = await self._solve_react_in_scope(
                        challenge=challenge,
                        state=state,
                        phase=phase,
                        max_steps_this_slice=max_steps_this_slice,
                        global_step_limit=global_step_limit,
                        scope_key=scope_key,
                        ctx=task_ctx,
                        solved_challenges_count=solved_challenges_count,
                    )
                outcome.started_confirmed = started_now
                outcome.close_confirmed = None if state.instance_started else (not state.instance_close_unknown)
                return outcome
            except BaseException:
                await self._release_instance(state, reset_messages=True, on_lifecycle_event=on_lifecycle_event)
                self._save_checkpoint(state)
                raise
            finally:
                if not state.instance_started and callable(on_container_ips_change):
                    try:
                        on_container_ips_change(set())
                    except Exception:
                        pass
                for reg in (self.registry, self.intent_worker.registry):
                    for t_name in reg.list_names():
                        tobj = reg.get(t_name)
                        if hasattr(tobj, "unpin_scope") and callable(getattr(tobj, "unpin_scope")):
                            try:
                                tobj.unpin_scope(scope_str)
                            except Exception:
                                pass

    def _bind_tools_in_scope(self, challenge: ChallengeSpec, state: ChallengeCheckpoint) -> ChallengeSpec:
        scope_str = f"{challenge.challenge_id}::gen={state.instance_generation}"
        active_url = state.instance_target_url or challenge.target_url
        for registry in (self.registry, self.intent_worker.registry):
            for tool_name in registry.list_names():
                t_obj = registry.get(tool_name)
                if hasattr(t_obj, "bind_challenge_scope") and callable(getattr(t_obj, "bind_challenge_scope")):
                    t_obj.bind_challenge_scope(challenge.challenge_id, state.instance_generation)
                if hasattr(t_obj, "bind_blackboard") and callable(getattr(t_obj, "bind_blackboard")):
                    t_obj.bind_blackboard(state.blackboard)
                if hasattr(t_obj, "set_default_base_url") and callable(getattr(t_obj, "set_default_base_url")):
                    t_obj.set_default_base_url(active_url, scope=scope_str)

        updates: dict[str, Any] = {}
        if state.instance_target_url and state.instance_target_url != challenge.target_url:
            updates["target_url"] = state.instance_target_url
        if state.instance_connection_info:
            updates["metadata"] = {
                **challenge.metadata,
                "connection_info": state.instance_connection_info,
            }
        if updates:
            return challenge.model_copy(update=updates)
        return challenge

    @staticmethod
    def _collect_active_sessions(state: ChallengeCheckpoint) -> dict[str, dict[str, str]]:
        return {
            sname: dict(rec.cookies)
            for sname, rec in state.blackboard.auth_sessions.items()
            if rec.cookies
            and (
                rec.generation == state.instance_generation
                or (state.instance_generation <= 1 and rec.generation == 0)
            )
        }

    def _inject_auth_sessions_to_scope(
        self, scope: str, state: ChallengeCheckpoint, target_url: str | None
    ) -> None:
        sessions = self._collect_active_sessions(state)
        if not sessions:
            return
        for reg in (self.registry, self.intent_worker.registry):
            for t_name in reg.list_names():
                tobj = reg.get(t_name)
                if hasattr(tobj, "import_scoped_sessions") and callable(getattr(tobj, "import_scoped_sessions")):
                    try:
                        if t_name == "browser_inspect":
                            tobj.import_scoped_sessions(scope, sessions, default_url=target_url or "")
                        else:
                            tobj.import_scoped_sessions(scope, sessions)
                    except Exception:
                        pass

    def _harvest_auth_sessions_from_scope(
        self,
        scope: str,
        state: ChallengeCheckpoint,
        origin_url: str | None,
        *,
        source_tag: str = "solver",
    ) -> None:
        merged: dict[str, dict[str, str]] = {}
        for reg in (self.registry, self.intent_worker.registry):
            for t_name in reg.list_names():
                tobj = reg.get(t_name)
                if hasattr(tobj, "export_scoped_sessions") and callable(getattr(tobj, "export_scoped_sessions")):
                    try:
                        exp = tobj.export_scoped_sessions(scope)
                        for sname, cdict in exp.items():
                            if cdict:
                                merged.setdefault(sname, {}).update(cdict)
                    except Exception:
                        pass
        for sname, cdict in merged.items():
            if not cdict:
                continue
            state.blackboard.upsert_auth_session(
                AuthSessionRecord(
                    session_name=sname,
                    cookies=cdict,
                    origin_url=origin_url or "",
                    notes=f"captured_by:{source_tag}",
                    generation=state.instance_generation,
                )
            )

    @staticmethod
    def _has_platform_unlocked_hint(bb: Blackboard) -> bool:
        return any(not str(h).startswith("[Human Guidance]") for h in (bb.unlocked_hints or []))

    def _ttl_guard_enabled(self, effective_schedule_mode: str) -> bool:
        if effective_schedule_mode == "single_challenge_stream" and bool(
            getattr(self.settings.budget, "stream_disable_container_ttl_guard", True)
        ):
            return False
        return float(self.settings.budget.container_ttl_guard_sec or 0.0) > 0.0

    def _local_session_timeout_enabled(self) -> bool:
        fn = getattr(self.settings.budget, "local_session_timeout_enabled", None)
        if callable(fn):
            return bool(fn())
        return self.settings.budget.schedule_mode != "single_challenge_stream"

    async def _safe_poll_injected_message(
        self,
        *,
        state: ChallengeCheckpoint,
        challenge_id: str,
    ) -> str | None:
        """Safely poll optional finals human guidance (draining full queue when supported)."""
        raw_items: list[str] = []
        try:
            poll_multi = getattr(self.adapter, "poll_injected_messages", None)
            if callable(poll_multi):
                msgs = await poll_multi()
                if isinstance(msgs, (list, tuple)):
                    raw_items = [str(m or "").strip() for m in msgs if str(m or "").strip()]
                elif msgs:
                    s = str(msgs).strip()
                    if s:
                        raw_items = [s]
            else:
                msg = await self.adapter.poll_injected_message()
                clean_single = str(msg or "").strip()
                if clean_single:
                    raw_items = [clean_single]
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.logger.log_event(
                "injected_message_poll_warning",
                challenge_id=challenge_id,
                data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
            )
            return None
        if not raw_items:
            return None
        for clean in raw_items:
            if clean not in state.pending_injected_messages:
                state.pending_injected_messages.append(clean)
            guidance_tag = f"[Human Guidance] {clean}"
            if guidance_tag not in state.blackboard.unlocked_hints:
                state.blackboard.unlocked_hints.append(guidance_tag)
            self.logger.log_event(
                "human_guidance_injected",
                challenge_id=challenge_id,
                data={"preview": clean[:160], "step": state.global_step},
            )
        return "\n---\n".join(raw_items)

    @staticmethod
    def _classify_target_reachability(tool_name: str, result: ToolResult) -> Literal["reachable", "unreachable", "neutral"]:
        """Classify whether a target-facing tool observed a reachable or dead target."""
        if tool_name not in ("http_client", "batch_probe", "browser_inspect", "agent_prober", "bash_exec", "python_exec"):
            return "neutral"
        blob = f"{result.error or ''} {result.summary or ''}".lower()
        unreach_markers = (
            "connection refused",
            "connecterror",
            "connecttimeout",
            "connection reset",
            "connectionreseterror",
            "err_connection_refused",
            "network is unreachable",
            "no route to host",
            "remoteprotocolerror",
            "failed to establish a new connection",
            "max retries exceeded",
            "readtimeout",
            "timed out",
        )
        if not result.ok and (
            result.error in ("timeout", "network_error", "connect_error")
            or any(m in blob for m in unreach_markers)
        ):
            return "unreachable"
        if tool_name in ("http_client", "batch_probe", "browser_inspect", "agent_prober") and result.ok:
            return "reachable"
        if tool_name in ("bash_exec", "python_exec") and result.ok and ("http/" in blob or "status=" in blob or "200" in blob):
            return "reachable"
        return "neutral"

    async def _check_platform_status_and_freeze(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        effective_schedule_mode: str,
        last_sync_mono: float,
        consecutive_conn_errors: int,
        round_deadline: float | None,
    ) -> tuple[bool, float | None, float]:
        """Detect freeze-thaw jumps and run 30s / freeze / 3-conn-error platform status preemption."""
        now_mono = time.monotonic()
        jumped, jump_delta = self.budget.run_clock.detect_freeze_jump()
        if jumped:
            self.logger.log_event(
                "sandbox_freeze_resume_detected",
                challenge_id=challenge.challenge_id,
                data={"jump_sec": round(jump_delta, 2), "step": state.global_step},
            )
            _reset_poll_streak_safe(challenge.challenge_id)
            _reset_poll_streak_safe(f"{challenge.challenge_id}::gen={state.instance_generation}")
            reset_fn = getattr(self.adapter, "reset_client", None)
            if callable(reset_fn):
                try:
                    await reset_fn()
                except Exception:
                    pass

        sync_interval = max(
            1.0,
            float(getattr(self.settings.budget, "stream_status_sync_interval_sec", 30.0) or 30.0),
        )
        should_sync = jumped or (
            effective_schedule_mode == "single_challenge_stream"
            and (
                (now_mono - last_sync_mono) >= sync_interval
                or consecutive_conn_errors >= 3
            )
        )
        if not should_sync:
            return False, round_deadline, last_sync_mono

        sync_fn = getattr(self.adapter, "sync_platform_status", None)
        if not callable(sync_fn):
            return False, round_deadline, now_mono
        try:
            sync = await sync_fn(challenge.challenge_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.logger.log_event(
                "platform_status_sync_warning",
                challenge_id=challenge.challenge_id,
                data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
            )
            return False, round_deadline, now_mono

        if sync is None:
            return False, round_deadline, now_mono
        if sync.challenge_expired or (
            sync.active_challenge_id and sync.active_challenge_id != challenge.challenge_id
        ):
            self.logger.log_event(
                "platform_challenge_expired_preempt",
                challenge_id=challenge.challenge_id,
                data={
                    "expired": bool(sync.challenge_expired),
                    "active_challenge_id": sync.active_challenge_id,
                    "reason": sync.reason[:160],
                },
            )
            return True, round_deadline, now_mono
        if sync.challenge_remaining_sec is not None:
            rem_s = max(1.0, float(sync.challenge_remaining_sec))
            round_deadline = now_mono + rem_s
        return False, round_deadline, now_mono

    async def _maybe_guarded_reset_challenge(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        round_deadline: float | None,
        scope_key: str,
        messages: list[dict[str, Any]] | None = None,
    ) -> ChallengeSpec | None:
        """A4 4-layer hard-locked single paid reset_challenge() when a previously live target dies."""
        # Lock 1: Adapter capability
        supports_fn = getattr(self.adapter, "supports_reset", None)
        if not (callable(supports_fn) and bool(supports_fn())):
            return None
        # Lock 2: Checkpoint + Orchestrator persistent single-use locks (adapter enforces 3rd)
        if state.reset_used or challenge.challenge_id in self._orch_reset_used_ids:
            return None
        # Lock 3: Previously reachable, >=5 consecutive unreachables across >=2 distinct steps, >300s remaining
        if not state.target_ever_reachable:
            return None
        if state.consecutive_target_unreachable < 5:
            return None
        if state.first_unreachable_step < 0 or state.global_step <= state.first_unreachable_step:
            return None
        if round_deadline is not None and (round_deadline - time.monotonic()) <= 300.0:
            return None

        # Lock 4: Independent Pro JSON approval
        approve_reason = ""
        try:
            approval_msgs = [
                {
                    "role": "system",
                    "content": (
                        "你是靶机重置审批员。付费重置每题全赛仅限 1 次。仅当靶机曾正常连通、"
                        "且跨多步连续不可达确认环境崩溃时才批准。"
                        '请严格仅返回 JSON：{"approve_reset": true/false, "reason": "..."}'
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        f"题目: {challenge.challenge_id} | URL: {challenge.target_url or '暂无'}\n"
                        f"曾连通: {state.target_ever_reachable} | 连续不可达次数: {state.consecutive_target_unreachable}\n"
                        f"首/末不可达步: {state.first_unreachable_step} -> {state.global_step}\n"
                        f"黑板摘要:\n{state.blackboard.to_snapshot_markdown()[:1500]}"
                    ),
                },
            ]
            app_resp, _app_tier, _app_cost = await self._chat_with_pro_fallback(
                tier="fast",
                messages=approval_msgs,
                tools=None,
                challenge_id=challenge.challenge_id,
                scope_key=f"{scope_key}:reset_approval",
                role="reasoner",
                temperature=0.0,
                record_payload=False,
                reasoning_effort=getattr(self.settings.budget, "supervisor_reasoning_effort", "high"),
            )
            parsed = _extract_json_dict(app_resp.content)
            approved = bool(isinstance(parsed, dict) and parsed.get("approve_reset") is True)
            approve_reason = str((parsed or {}).get("reason", ""))[:200] if isinstance(parsed, dict) else ""
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.logger.log_event(
                "reset_approval_error",
                challenge_id=challenge.challenge_id,
                data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
            )
            return None

        self.logger.log_event(
            "reset_approval_decision",
            challenge_id=challenge.challenge_id,
            data={"approved": approved, "reason": approve_reason},
        )
        if not approved:
            return None

        try:
            new_inst = await self.adapter.reset_challenge(
                challenge.challenge_id,
                reason=approve_reason or "target_unreachable_after_live",
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if getattr(exc, "status_code", None) == 409:
                state.reset_used = True
                if challenge.challenge_id not in self._orch_reset_used_ids:
                    self._orch_reset_used_ids.append(challenge.challenge_id)
            self.logger.log_event(
                "challenge_reset_failed",
                challenge_id=challenge.challenge_id,
                data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
            )
            return None

        state.reset_used = True
        if challenge.challenge_id not in self._orch_reset_used_ids:
            self._orch_reset_used_ids.append(challenge.challenge_id)
        state.consecutive_target_unreachable = 0
        state.first_unreachable_step = -1
        state.last_unreachable_step = -1
        old_urls = [u for u in [*state.known_target_urls, state.previous_target_url, state.instance_target_url] if u]
        new_url = new_inst.target_url or challenge.target_url
        if new_url and old_urls:
            state.blackboard.retarget_endpoint(old_urls, new_url)
        if new_url and new_url not in state.known_target_urls:
            state.known_target_urls.append(new_url)
        state.previous_target_url = new_url
        state.instance_target_url = new_url
        state.instance_connection_info = dict(new_inst.connection_info or {})
        act_ctx_rot = _ACTIVE_SOLVER_CTX.get() or self._ctx
        ip_cb_rot = getattr(act_ctx_rot, "on_container_ips_change", None)
        if callable(ip_cb_rot):
            try:
                rot_sources: list[Any] = [new_url, new_inst.connection_info]
                if isinstance(getattr(new_inst, "metadata", None), dict):
                    for mk in ("extra_targets", "service_urls", "connection_info"):
                        if mk in new_inst.metadata:
                            rot_sources.append(new_inst.metadata[mk])
                ip_cb_rot(_extract_ipv4_literals_sl(rot_sources))
            except Exception:
                pass
        state.instance_generation += 1
        state.container_started_mono = time.monotonic()
        if hasattr(state.blackboard, "invalidate_stale_sessions"):
            try:
                state.blackboard.invalidate_stale_sessions(state.instance_generation)
            except Exception:
                pass
        updated_chal = self._bind_tools_in_scope(challenge, state)
        self.logger.log_event(
            "challenge_environment_reset",
            challenge_id=challenge.challenge_id,
            data={
                "generation": state.instance_generation,
                "new_target_url": new_url,
                "reason": approve_reason,
            },
        )
        if messages is not None:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"[环境重置完成 gen={state.instance_generation}] 已完成本题唯一一次靶机重置。"
                        f"新目标地址: {new_url or '暂无'}；旧会话已失效，请重新验证并推进。"
                    ),
                }
            )
        self._save_checkpoint(state)
        return updated_chal

    async def _maybe_evaluate_hint(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        phase: SchedulePhase,
        macro_stage: str = "revisit",
        pro_approved: bool | None = None,
        schedule_mode: Literal["multi_slot_coverage", "single_challenge_stream"] | None = None,
        solved_challenges_count: int | None = None,
    ) -> tuple[bool, Any | None]:
        """Strict P0-01 ordered HintChestPolicy gate supporting wallet points, score penalty & stream mode."""
        if self.settings.hint_mode == "disabled":
            return False, None
        if self._has_platform_unlocked_hint(state.blackboard):
            return False, None
        effective_schedule = schedule_mode or self.settings.budget.schedule_mode
        is_stream = effective_schedule == "single_challenge_stream"
        cstats = self.budget.get_challenge_stats(challenge.challenge_id)
        is_endgame_or_closing = (phase == "endgame") or (macro_stage == "closing")
        if not is_stream and phase not in ("attack", "endgame") and not is_endgame_or_closing:
            return False, None
        if cstats.stagnant_steps < self.settings.budget.hint_stagnant_steps:
            return False, None
        min_steps_gate = (
            self.settings.budget.hint_min_steps_before_unlock * 2
            if self.settings.hint_mode == "extreme_fallback"
            else self.settings.budget.hint_min_steps_before_unlock
        )
        if cstats.steps_used < min_steps_gate:
            return False, None
        if not is_stream and self.settings.hint_mode == "extreme_fallback" and not is_endgame_or_closing:
            return False, None
        if (
            not (is_stream and (challenge.category == "unknown" or not challenge.category))
            and challenge.category not in self.settings.budget.hint_high_stall_categories
            and not (self.settings.hint_mode == "extreme_fallback" and is_endgame_or_closing)
        ):
            return False, None
        balance = await self.adapter.get_balance_points()
        hint_info = await self.adapter.get_hint_info(challenge.challenge_id)

        async def _approver(_ch: ChallengeSpec, _st: Any, _hi: Any) -> bool:
            return True if pro_approved is None else bool(pro_approved)

        eval_kwargs: dict[str, Any] = {
            "challenge": challenge,
            "stats": cstats,
            "hint_info": hint_info,
            "available_points": balance,
            "phase": phase,
            "macro_stage": macro_stage,
            "pro_approver": _approver if pro_approved is not None else None,
            "schedule_mode": effective_schedule,
        }
        if (
            solved_challenges_count is not None
            and "solved_challenges_count" in inspect.signature(self.hint_policy.evaluate).parameters
        ):
            eval_kwargs["solved_challenges_count"] = solved_challenges_count
        decision = await self.hint_policy.evaluate(**eval_kwargs)
        return decision.should_unlock, {"hint_info": hint_info, "decision": decision, "balance": balance}

    _FLAG_CANDIDATE_RE = re.compile(
        r"(?<![A-Za-z0-9_])(?:flag|ctf|xben|tsec)\{[A-Za-z0-9_\-+=.:/!@#$%^&*~]{6,128}\}",
        re.IGNORECASE,
    )

    def _settle_llm_response_usage(
        self,
        resp: Any,
        *,
        challenge_id: str,
        tier: ModelTier,
        role: str,
    ) -> float:
        """Settle physical LLM usage receipts idempotently into BudgetTracker."""
        call_cost = 0.0
        if getattr(resp, "receipts", None):
            for rec in resp.receipts:
                accepted, c_delta = self.budget.record_receipt(
                    self.settings, rec, challenge_id=challenge_id, tier=tier
                )
                if accepted and c_delta is not None:
                    call_cost = round(call_cost + c_delta, 8)
                elif not accepted and rec.cost_usd is not None:
                    call_cost = round(call_cost + float(rec.cost_usd), 8)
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
                role=role,  # type: ignore[arg-type]
                model=resp.model,
            )
        return call_cost

    @staticmethod
    def _is_zero_token_empty_response(resp: Any) -> bool:
        """Detect empty gateway/provider responses that consumed 0 prompt & 0 completion tokens."""
        if getattr(resp, "tool_calls", None):
            return False
        if (getattr(resp, "content", "") or "").strip():
            return False
        usage = getattr(resp, "usage", None)
        if usage is None:
            return True
        return int(getattr(usage, "prompt_tokens", 0) or 0) == 0 and int(
            getattr(usage, "completion_tokens", 0) or 0
        ) == 0

    async def _chat_with_pro_fallback(
        self,
        *,
        tier: ModelTier = "fast",
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        challenge_id: str,
        scope_key: str,
        role: str,
        temperature: float | None = None,
        record_payload: bool = False,
        reasoning_effort: str | None = None,
        effort_role: str | None = None,
    ) -> tuple[Any, ModelTier, float]:
        """Pure Flash LLM call helper (legacy Pro fallback physically excised in v1.2.0)."""
        extra_kwargs: dict[str, Any] = {}
        if temperature is not None:
            extra_kwargs["temperature"] = temperature
        eff_effort = reasoning_effort or resolve_role_reasoning_effort(effort_role)
        if eff_effort is not None:
            extra_kwargs["reasoning_effort"] = eff_effort

        if effort_role == "decide":
            total_decide_cost = 0.0
            last_fail_reason = ""
            for attempt in range(2):
                try:
                    resp = await self.llm_router.chat(
                        tier="fast",
                        messages=messages,
                        tools=tools,
                        record_payload=record_payload,
                        scope_key=f"{scope_key}:try{attempt}" if attempt > 0 else scope_key,
                        role=role,  # type: ignore[arg-type]
                        challenge_id=challenge_id,
                        **extra_kwargs,
                    )
                    if hasattr(self.budget, "record_round_trip"):
                        self.budget.record_round_trip(challenge_id)
                    c = self._settle_llm_response_usage(resp, challenge_id=challenge_id, tier="fast", role=role)
                    total_decide_cost = round(total_decide_cost + c, 8)
                    if not self._is_zero_token_empty_response(resp) and (
                        bool(getattr(resp, "content", "").strip())
                        or bool(getattr(resp, "tool_calls", None))
                    ):
                        return resp, "fast", total_decide_cost
                    last_fail_reason = "decide_fast_empty_response"
                except asyncio.CancelledError:
                    raise
                except LLMRouterError as exc:
                    last_fail_reason = f"decide_fast_router_error:{exc.error_category}"
                except Exception as exc:
                    last_fail_reason = f"decide_fast_exception:{type(exc).__name__}"
            raise LLMRouterError(
                f"decide fast tier failed twice ({last_fail_reason})",
                error_category="empty_response",
                attempts=2,
            )

        resp = await self.llm_router.chat(
            tier="fast",
            messages=messages,
            tools=tools,
            record_payload=record_payload,
            scope_key=scope_key,
            role=role,  # type: ignore[arg-type]
            challenge_id=challenge_id,
            **extra_kwargs,
        )
        if hasattr(self.budget, "record_round_trip"):
            self.budget.record_round_trip(challenge_id)
        cost = self._settle_llm_response_usage(resp, challenge_id=challenge_id, tier="fast", role=role)
        return resp, "fast", cost

    def _obs_telemetry_bucket(self, challenge_id: str) -> dict[str, int]:
        if not hasattr(self, "_obs_mask_telemetry") or not isinstance(self._obs_mask_telemetry, dict):
            self._obs_mask_telemetry = {}
        cid = str(challenge_id or "default")
        bucket = self._obs_mask_telemetry.get(cid)
        if bucket is None:
            bucket = {
                "masked_observations": 0,
                "read_context_calls": 0,
                "post_read_new_evidence": 0,
                "masked_command_rerun_count": 0,
            }
            self._obs_mask_telemetry[cid] = bucket
        return bucket

    def get_obs_mask_telemetry(self, challenge_id: str) -> dict[str, int]:
        return dict(self._obs_telemetry_bucket(challenge_id))

    def _record_masked_tool_signatures(
        self,
        before_messages: list[dict[str, Any]],
        after_messages: list[dict[str, Any]],
        *,
        challenge_id: str,
        state: ChallengeCheckpoint | None = None,
    ) -> list[str]:
        """Record normalized signatures of tool calls whose outputs were newly masked onto disk (WP-E2)."""
        if not hasattr(self, "_masked_tool_sigs_by_cid") or not isinstance(self._masked_tool_sigs_by_cid, dict):
            self._masked_tool_sigs_by_cid = {}
        call_id_to_sig: dict[str, str] = {}
        for msg in before_messages:
            if msg.get("role") == "assistant" and isinstance(msg.get("tool_calls"), list):
                for tc in msg["tool_calls"]:
                    if not isinstance(tc, dict):
                        continue
                    tc_id = str(tc.get("id") or "").strip()
                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                    t_name = str(fn.get("name") or tc.get("name") or "").strip()
                    raw_args = fn.get("arguments", {})
                    if isinstance(raw_args, str):
                        try:
                            args_dict = json.loads(raw_args) if raw_args.strip() else {}
                        except Exception:
                            args_dict = {"raw": raw_args}
                    elif isinstance(raw_args, dict):
                        args_dict = raw_args
                    else:
                        args_dict = {}
                    if tc_id and t_name:
                        call_id_to_sig[tc_id] = f"{t_name}:{normalize_tool_call_signature(t_name, args_dict)}"

        newly_masked_sigs: list[str] = []
        sig_set = self._masked_tool_sigs_by_cid.setdefault(str(challenge_id or "default"), set())
        for prev_m, next_m in zip(before_messages, after_messages):
            if prev_m.get("role") != "tool" or next_m.get("role") != "tool":
                continue
            prev_c = str(prev_m.get("content") or "")
            next_c = str(next_m.get("content") or "")
            if not prev_c.lstrip().startswith("[已落盘:") and next_c.lstrip().startswith("[已落盘:"):
                tc_id = str(next_m.get("tool_call_id") or "").strip()
                sig = call_id_to_sig.get(tc_id, "")
                if sig:
                    sig_set.add(sig)
                    newly_masked_sigs.append(sig)
                    if state is not None and sig not in state.masked_tool_signatures:
                        state.masked_tool_signatures.append(sig)
                        if len(state.masked_tool_signatures) > 200:
                            state.masked_tool_signatures = state.masked_tool_signatures[-200:]
        return newly_masked_sigs

    def _compact_context_with_mask_first(
        self,
        messages: list[dict[str, Any]],
        *,
        scope_key: str,
        challenge_id: str,
        max_est_tokens: int,
        low_watermark_tokens: int | None = None,
        keep_recent_turns: int = 4,
        mask_trigger_tokens: int | None = None,
        tsg_ingested: bool = True,
        state: ChallengeCheckpoint | None = None,
    ) -> tuple[str | None, int]:
        """Prefer lossless observation masking ONLY at/above obs_mask_trigger_tokens & after TSG ingest (WP-E2)."""
        if not tsg_ingested:
            return None, 0
        est_before = estimate_messages_tokens(messages)
        cfg_trigger = max(1, int(getattr(self.settings.budget, "obs_mask_trigger_tokens", 140000) or 140000))
        if mask_trigger_tokens is not None:
            eff_trigger = max(1, int(mask_trigger_tokens))
        elif max_est_tokens > 0 and max_est_tokens <= cfg_trigger:
            eff_trigger = max(1, int(max_est_tokens * 0.875))
        else:
            eff_trigger = cfg_trigger

        # Below high watermark: stay strictly append-only to preserve KV-Cache!
        if est_before < eff_trigger:
            return None, 0

        min_chars = int(getattr(self.settings.budget, "obs_mask_min_chars", 2400) or 2400)
        keep_turns = int(getattr(self.settings.budget, "obs_mask_keep_recent_turns", 12) or 12)
        before_snapshot = list(messages)
        masked_msgs, masked_count = mask_old_tool_observations(
            messages,
            logs_dir=self.settings.logs_dir,
            scope_key=scope_key,
            challenge_id=challenge_id,
            min_chars=min_chars,
            keep_recent_turns=keep_turns,
        )
        if masked_count > 0:
            self._record_masked_tool_signatures(
                before_snapshot,
                masked_msgs,
                challenge_id=challenge_id,
                state=state,
            )
            messages[:] = masked_msgs
            bucket = self._obs_telemetry_bucket(challenge_id)
            bucket["masked_observations"] += int(masked_count)
            if state is not None:
                state.masked_observations += int(masked_count)
            self.logger.log_event(
                "obs_mask_compaction",
                challenge_id=challenge_id,
                data={
                    "est_tokens_before": est_before,
                    "est_tokens_after": estimate_messages_tokens(messages),
                    "obs_mask_trigger_tokens": eff_trigger,
                    "masked_observations": int(masked_count),
                    "obs_mask_min_chars": min_chars,
                    "obs_mask_keep_recent_turns": keep_turns,
                },
            )
        if estimate_messages_tokens(messages) <= max_est_tokens:
            return None, masked_count
        archived_msgs, arch_id = archive_overflow_messages(
            messages,
            logs_dir=self.settings.logs_dir,
            scope_key=scope_key,
            challenge_id=challenge_id,
            max_est_tokens=max_est_tokens,
            low_watermark_tokens=low_watermark_tokens,
            keep_recent_turns=keep_recent_turns,
        )
        if arch_id is not None:
            messages[:] = archived_msgs
        return arch_id, masked_count

    _DOCS_NOISE_MARKERS: tuple[str, ...] = (
        "[search_docs]",
        "[离线参考线索",
        "[参考假设·须结合靶机实证]",
        "No KB/doc matches",
        "KB/doc matches for ",
    )

    @classmethod
    def _is_docs_noise_snippet(cls, text: str) -> bool:
        if not text:
            return True
        if any(marker in text for marker in cls._DOCS_NOISE_MARKERS):
            return True
        if re.search(r"^\[\d+\]\s+\S+\s+\(L\d+-L\d+(?:,\s*|\)\s+)score=", text, re.MULTILINE):
            return True
        return False

    async def _throttled_submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        """Enforce >=0.5s minimum spacing across multi-submission paths."""
        now_mono = time.monotonic()
        if self._last_flag_submit_mono > 0.0:
            elapsed = now_mono - self._last_flag_submit_mono
            if elapsed < 0.5:
                await asyncio.sleep(0.5 - elapsed)
        self._last_flag_submit_mono = time.monotonic()
        return await self.adapter.submit_answer(challenge_id, answer)

    async def _run_pre_close_pending_flag_guard(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        recent_outputs: list[str] | None = None,
        global_step_limit: int | None = None,
        source_tag: str = "pre_close_guard",
    ) -> tuple[bool, str]:
        """Scan verified Blackboard facts & real tool outputs for unsubmitted Flag candidates before closing container."""
        active_ctx = _ACTIVE_SOLVER_CTX.get() or self._ctx
        max_failed_slice = max(
            1,
            int(
                getattr(
                    active_ctx,
                    "max_failed_flag_submits_per_slice",
                    getattr(self.settings.budget, "max_failed_flag_submits_per_slice", 3),
                )
                or 3
            ),
        )
        if active_ctx is not None and active_ctx.failed_flag_submits_this_slice >= max_failed_slice:
            self.logger.log_event(
                "pre_close_flag_guard_skipped",
                challenge_id=challenge.challenge_id,
                data={
                    "reason": "submit_slice_cap_reached",
                    "source": source_tag,
                    "failed_submits": active_ctx.failed_flag_submits_this_slice,
                    "cap": max_failed_slice,
                },
            )
            return False, ""

        real_outputs = [
            snippet for snippet in (recent_outputs or [])[-12:] if snippet and not self._is_docs_noise_snippet(snippet)
        ]

        # Build prioritized candidate pool: (priority, order_idx, candidate_str, IntentObservation)
        candidate_map: dict[str, tuple[int, int, IntentObservation]] = {}
        order_counter = 0
        dup_flags = set(getattr(state.blackboard, "duplicate_flags", None) or [])

        def _register_from_blob(blob: str, *, priority: int, obs: IntentObservation) -> None:
            nonlocal order_counter
            if not blob or self._is_docs_noise_snippet(blob):
                return
            for match in self._FLAG_CANDIDATE_RE.finditer(blob):
                cand = match.group(0).strip()
                if not cand:
                    continue
                if (
                    cand in state.blackboard.discovered_flags
                    or cand in dup_flags
                    or state.blackboard.is_flag_rejected(cand)
                ):
                    continue
                if _is_placeholder_flag(cand):
                    continue
                before = blob[max(0, match.start() - 64) : match.start()]
                after = blob[match.end() : min(len(blob), match.end() + 64)]
                if is_placeholder_flag_string(cand, before):
                    continue
                ok_fmt, _fmt_reason = _validate_flag_candidate_format(cand, before, after)
                if not ok_fmt:
                    continue
                existing = candidate_map.get(cand)
                if existing is None:
                    candidate_map[cand] = (priority, order_counter, obs)
                    order_counter += 1
                else:
                    prev_prio, prev_ord, prev_obs = existing
                    # Corroboration across both verified Blackboard and real tool outputs boosts confidence
                    boosted_prio = max(prev_prio, priority) + (1 if prev_obs.intent_id != obs.intent_id else 0)
                    merged_refs = list(dict.fromkeys([*prev_obs.evidence_refs, *obs.evidence_refs]))
                    merged_snips = list(dict.fromkeys([*prev_obs.observed_tool_snippets, *obs.observed_tool_snippets]))
                    candidate_map[cand] = (
                        min(4, boosted_prio),
                        prev_ord,
                        IntentObservation(
                            intent_id=prev_obs.intent_id,
                            evidence_refs=merged_refs,
                            observed_tool_snippets=merged_snips,
                        ),
                    )

        for snippet in real_outputs:
            tool_obs = IntentObservation(
                intent_id=f"{source_tag}:tool",
                evidence_refs=[f"tool_output:{source_tag}"],
                observed_tool_snippets=[snippet],
            )
            _register_from_blob(snippet, priority=2, obs=tool_obs)

        for f in state.blackboard.verified_only():
            if not f.evidence_refs:
                continue
            # Strictly require objective tool outputs or persisted log: files (no LLM self-certification)
            fact_obs = IntentObservation(
                intent_id=f"{source_tag}:verified",
                evidence_refs=list(f.evidence_refs),
                observed_tool_snippets=list(real_outputs),
            )
            if f.statement:
                _register_from_blob(f.statement, priority=2, obs=fact_obs)
            if f.evidence:
                _register_from_blob(f.evidence, priority=2, obs=fact_obs)

        for c in state.blackboard.candidate_only():
            # Never bypass Verification Gate for unverified/blocked guesses without evidence_refs
            if not c.evidence_refs or c.statement.startswith("验证门拦截"):
                continue
            # Require actual real tool outputs or log files in evidence_refs to verify candidate-only claims
            cand_obs = IntentObservation(
                intent_id=f"{source_tag}:candidate",
                evidence_refs=list(c.evidence_refs),
                observed_tool_snippets=list(real_outputs),
            )
            if c.statement:
                _register_from_blob(c.statement, priority=1, obs=cand_obs)
            if c.evidence:
                _register_from_blob(c.evidence, priority=1, obs=cand_obs)

        if not candidate_map:
            return False, ""

        ranked = sorted(
            ((prio, -ord_idx, cand, obs) for cand, (prio, ord_idx, obs) in candidate_map.items()),
            key=lambda item: (item[0], item[1]),
            reverse=True,
        )

        # Verify candidates via _verify_flag_candidate + strict mechanical gate and submit AT MOST 1 per close
        selected_cand: str | None = None
        selected_obs: IntentObservation | None = None
        cur_gen_check = int(state.instance_generation) if int(state.instance_generation or 0) > 0 else None
        for _prio, _neg_ord, cand, obs in ranked:
            if await self._verify_flag_candidate(challenge=challenge, flag_str=cand, obs=obs):
                gate_ok, _gate_reason = verify_exploit_claim_gate(
                    cand,
                    evidence_refs=obs.evidence_refs,
                    observed_outputs=obs.observed_tool_snippets or None,
                    current_gen=cur_gen_check,
                    evidence_gen=cur_gen_check,
                )
                if gate_ok:
                    selected_cand = cand
                    selected_obs = obs
                    break

        if not selected_cand or selected_obs is None:
            return False, ""

        # Enforce >=0.5s minimum spacing and route internal submission through InternalTypedBroker
        now_mono = time.monotonic()
        if self._last_flag_submit_mono > 0.0:
            elapsed = now_mono - self._last_flag_submit_mono
            if elapsed < 0.5:
                await asyncio.sleep(0.5 - elapsed)
        self._last_flag_submit_mono = time.monotonic()

        self.broker.bind_blackboard(challenge.challenge_id, state.blackboard)
        broker_res = await self.broker.submit_candidate(
            challenge.challenge_id,
            selected_cand,
            evidence_refs=selected_obs.evidence_refs,
            observed_outputs=selected_obs.observed_tool_snippets or None,
            current_gen=cur_gen_check,
            evidence_gen=cur_gen_check,
            source=source_tag,
            require_evidence=True,
        )
        if broker_res.get("error") == "mechanical_gate_missing_evidence":
            return False, ""
        accepted_flag = bool(broker_res.get("accepted", False))
        is_dup_flag = bool(broker_res.get("is_duplicate", False))
        new_accepted = bool(broker_res.get("is_new_flag_accepted", False))
        completed_flag = bool(broker_res.get("challenge_completed", False))
        score_delta_val = float(broker_res.get("score_delta", 0.0) or 0.0)
        msg_text = str(broker_res.get("message") or broker_res.get("error") or "")
        sha_prefix = _flag_sha256_prefix(selected_cand)
        self.logger.log_event(
            "pre_close_flag_guard_submit",
            challenge_id=challenge.challenge_id,
            data={
                "source": source_tag,
                "flag_sha256_prefix": sha_prefix,
                "accepted": accepted_flag,
                "is_duplicate": is_dup_flag,
                "is_new_flag_accepted": new_accepted,
                "completed": completed_flag,
                "score_delta": score_delta_val,
                "msg": msg_text[:120],
            },
        )
        self.logger.log_event(
            "flag_submit",
            challenge_id=challenge.challenge_id,
            data={
                "accepted": accepted_flag,
                "is_duplicate": is_dup_flag,
                "is_new_flag_accepted": new_accepted,
                "completed": completed_flag,
                "score_delta": score_delta_val,
                "flag_sha256_prefix": sha_prefix,
                "source": source_tag,
                "msg": msg_text[:120],
            },
        )
        if accepted_flag:
            if new_accepted and active_ctx is not None:
                active_ctx.failed_flag_submits_this_slice = 0
            if not completed_flag:
                state.multi_flag_detected = True
                self._effective_challenge_budget_caps(state, global_step_limit)
            if completed_flag:
                state.solved = True
                return True, msg_text
        else:
            if active_ctx is not None:
                active_ctx.failed_flag_submits_this_slice += 1
            state.blackboard.rule_out(
                f"flag_candidate:{selected_cand}",
                reason=f"关机前防漏提交被平台拒收: {msg_text[:120]}",
                step=state.global_step,
            )
        return False, ""

    async def _run_frozen_schema_grace_wrapup(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        budget_reason: str,
        eff_cost_mult: float,
        global_step_limit: int | None,
        messages: list[dict[str, Any]] | None,
        tool_schemas: list[dict[str, Any]],
        round_deadline: float | None,
        scope_key: str,
        ctx: _SolverRuntimeContext,
        skill_content: str = "",
    ) -> tuple[Literal["not_eligible", "solved", "bonus_granted", "exhausted"], str]:
        """Run up to budget_grace_wrapup_steps Fast wrap-up turns with FROZEN tool_schemas."""
        if "challenge_step_limit_reached" not in (budget_reason or ""):
            return "not_eligible", ""
        grace_cap = max(0, int(getattr(self.settings.budget, "budget_grace_wrapup_steps", 2) or 0))
        if grace_cap <= 0 or state.budget_grace_wrapup_used >= grace_cap:
            return "not_eligible", ""

        def _grace_headroom_ok() -> bool:
            can_g, _ = self.budget.can_continue_global(self.settings.budget)
            if not can_g:
                return False
            cstats_g = self.budget.get_challenge_stats(challenge.challenge_id)
            eff_cost_cap = round(self.settings.budget.challenge_max_cost_usd * max(1.0, float(eff_cost_mult)), 6)
            if cstats_g.cost_usd >= eff_cost_cap:
                return False
            ttl_guard = float(self.settings.budget.container_ttl_guard_sec or 0.0)
            if (
                self._ttl_guard_enabled(self.settings.budget.schedule_mode)
                and ttl_guard > 0
                and state.container_started_mono is not None
            ):
                if ((state.container_started_mono + ttl_guard) - time.monotonic()) <= 15.0:
                    return False
            if round_deadline is not None and (round_deadline - time.monotonic()) <= 15.0:
                return False
            return True

        if not _grace_headroom_ok():
            return "not_eligible", ""

        if messages is not None and len(messages) >= 2:
            wrap_messages = messages
        else:
            wrap_messages = self._call_build_epoch_initial_messages(
                challenge=challenge,
                skill_content=skill_content or load_skill_prompts(self.settings.prompts_dir, challenge),
                blackboard_snapshot=self._ensure_clean_blackboard_snapshot(challenge, state),
                experiences_md="",
                handoff_summary=state.current_handoff_summary,
                solve_scripts_summary=self._build_solve_scripts_summary(challenge.challenge_id),
            )

        rem_rounds = grace_cap - state.budget_grace_wrapup_used
        c_cur = _bb_effective_correct_flags(state.blackboard)
        t_cur = _bb_effective_total_flags(state.blackboard, challenge.total_flags)
        r_cur = _bb_remaining_flags(state.blackboard, challenge.total_flags)
        wrap_messages.append(
            {
                "role": "user",
                "content": (
                    f"[步数上限收尾宽限回合 ({rem_rounds} 轮)] 本题步数已达上限，当前权威进度 {c_cur}/{t_cur} (仍缺 {r_cur})。"
                    "本宽限回合仅允许调用 `submit_flag` 或 `update_blackboard` 提交已验证候选 Flag 或沉淀关键事实；"
                    "调用其他探测/执行工具将被直接拒绝。若成功验收新的部分 Flag，将紧急追加 +60 步继续攻坚！"
                ),
            }
        )

        allowed_grace_tools = frozenset(("submit_flag", "update_blackboard"))
        while state.budget_grace_wrapup_used < grace_cap:
            if not _grace_headroom_ok():
                break
            state.budget_grace_wrapup_used += 1
            state.global_step += 1
            ctx.current_step = state.global_step
            ctx.blackboard_progressed = False
            ctx.failed_flag_submits_this_turn = 0
            ctx.solved_result = None

            # Strictly pass UNCHANGED tool_schemas to preserve KV-Cache prefix
            resp, used_tier, call_cost = await self._chat_with_pro_fallback(
                tier="fast",
                messages=wrap_messages,
                tools=tool_schemas,
                challenge_id=challenge.challenge_id,
                scope_key=f"{scope_key}:grace_wrapup:r{state.budget_grace_wrapup_used}",
                role="solver",
                record_payload=False,
            )
            self.logger.log_event(
                "budget_grace_wrapup_call",
                challenge_id=challenge.challenge_id,
                model=resp.model,
                tier=used_tier,
                usage=build_usage_log_payload(resp, call_cost),
                data={
                    "grace_round": state.budget_grace_wrapup_used,
                    "grace_cap": grace_cap,
                    "global_step": state.global_step,
                    "tools": [tc.name for tc in resp.tool_calls],
                },
            )
            wrap_messages.append(resp.raw_assistant_message)
            if not resp.tool_calls:
                break

            for tc in resp.tool_calls:
                if tc.name not in allowed_grace_tools:
                    result = ToolResult(
                        ok=False,
                        summary="Grace wrap-up round only allows submit_flag or update_blackboard.",
                        error="grace_wrapup_readonly_rejected",
                    )
                else:
                    tool = self.registry.get(tc.name)
                    if tool is None:
                        result = ToolResult(
                            ok=False,
                            summary=f"Unknown tool '{tc.name}'.",
                            error=f"unknown_tool:{tc.name}",
                        )
                    else:
                        result = await tool.safe_execute(log_dir=self.settings.logs_dir, **tc.arguments)
                wrap_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": result.summary,
                    }
                )

            if ctx.solved_result is not None and ctx.solved_result.challenge_completed:
                self._save_checkpoint(state)
                return "solved", ctx.solved_result.message
            if ctx.solved_result is not None and _is_new_flag_accepted(ctx.solved_result):
                state.emergency_step_bonus += 60
                state.multi_flag_detected = True
                eff_steps_new, _ = self._effective_challenge_budget_caps(state, global_step_limit)
                self.logger.log_event(
                    "budget_grace_emergency_bonus",
                    challenge_id=challenge.challenge_id,
                    data={
                        "bonus_steps": 60,
                        "total_emergency_step_bonus": state.emergency_step_bonus,
                        "new_effective_step_limit": eff_steps_new,
                        "grace_round": state.budget_grace_wrapup_used,
                    },
                )
                ctx.solved_result = None
                self._save_checkpoint(state)
                return "bonus_granted", "grace_wrapup_partial_flag_bonus"
            ctx.solved_result = None
            self._save_checkpoint(state)

        return "exhausted", budget_reason

    def _should_intercept_early_stop(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        eff_step_cap: int,
        eff_cost_mult: float,
        trigger: str,
        is_fatal_error: bool = False,
    ) -> bool:
        """Minimum-Effort Stop Guard (v0.8.0 + M3 multi-flag scaling): block premature give-up."""
        if is_fatal_error:
            return False
        min_steps = int(self.settings.budget.continuous_min_steps_before_stop or 0)
        if min_steps <= 0:
            return False
        cstats = self.budget.get_challenge_stats(challenge.challenge_id)
        eff_total_flags = _bb_effective_total_flags(state.blackboard, challenge.total_flags)
        cost_floor = 0.15 * min(3.0, float(eff_total_flags)) if eff_total_flags > 1 else 0.15
        multi_flag_min_sec = float(
            getattr(self.settings.budget, "multi_flag_min_explore_sec", 600.0) or 600.0
        )
        elapsed_on_chal = float(getattr(cstats, "elapsed_sec", 0.0) or 0.0)
        under_multi_flag_time_floor = eff_total_flags > 1 and elapsed_on_chal < multi_flag_min_sec
        if cstats.steps_used >= min_steps and not under_multi_flag_time_floor:
            return False
        if cstats.cost_usd >= cost_floor:
            return False
        rem_session_sec = (
            (self.settings.budget.session_hours * 3600.0) - self.budget.effective_elapsed_sec()
            if self._local_session_timeout_enabled()
            else 86400.0
        )
        if rem_session_sec <= 300.0:
            return False
        can_go, _ = self.budget.can_continue_challenge(
            challenge.challenge_id,
            self.settings.budget,
            step_limit_override=eff_step_cap,
            cost_limit_multiplier=eff_cost_mult,
        )
        if not can_go:
            return False
        self.logger.log_event(
            "early_stop_intercepted",
            challenge_id=challenge.challenge_id,
            data={
                "trigger": trigger,
                "steps_used": cstats.steps_used,
                "min_steps": min_steps,
                "cost_usd": round(cstats.cost_usd, 6),
                "cost_floor": round(cost_floor, 6),
                "eff_total_flags": eff_total_flags,
                "elapsed_on_chal_sec": round(elapsed_on_chal, 1),
                "rem_session_sec": round(rem_session_sec, 1),
            },
        )
        return True

    def _park_and_revive_solo_branch(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        branch_id: str,
        reason: str,
        skill_content: str = "",
        experiences_md: str = "",
    ) -> str | None:
        """M3 Park & Revive for stagnant solo/single-branch challenges preserving messages[:2]."""
        bb = state.blackboard
        park_fn = getattr(bb, "park_branch", None)
        if callable(park_fn):
            try:
                park_fn(branch_key=branch_id, reason=reason, step=state.global_step)
            except TypeError:
                try:
                    park_fn(branch_id, reason=reason, step=state.global_step)
                except Exception:
                    pass
            except Exception:
                pass
        if hasattr(state, "_session_id"):
            try:
                setattr(state, "_session_id", None)
            except Exception:
                pass
        tsg_fn = getattr(bb, "to_tsg_projection", None)
        tsg_text = ""
        if callable(tsg_fn):
            try:
                raw_tsg = tsg_fn()
                tsg_text = str(raw_tsg or "").strip()
            except Exception:
                tsg_text = ""
        if not tsg_text:
            tsg_text = self._ensure_clean_blackboard_snapshot(challenge, state)

        next_branch: str | None = None
        revive_fn = getattr(bb, "select_revive_branch", None)
        if callable(revive_fn):
            try:
                picked = revive_fn()
                if isinstance(picked, str):
                    next_branch = picked
                elif isinstance(picked, dict):
                    next_branch = (
                        str(picked.get("branch_key") or picked.get("branch_id") or picked.get("id") or "")
                        or None
                    )
                elif picked is not None:
                    next_branch = str(
                        getattr(picked, "branch_key", None)
                        or getattr(picked, "branch_id", None)
                        or getattr(picked, "id", None)
                        or picked
                    )
            except Exception:
                next_branch = None

        handoff_note = (
            f"[Park & Revive] 分支 `{branch_id}` 因停滞挂起 ({reason})。"
            + (f" 切换至高 EVSI 分支: `{next_branch}`。" if next_branch else " 请从剩余未探索攻击面切换新视角。")
        )
        fresh_msgs = self._call_build_epoch_initial_messages(
            challenge=challenge,
            skill_content=skill_content,
            blackboard_snapshot=tsg_text,
            experiences_md=experiences_md,
            handoff_summary=handoff_note,
            solve_scripts_summary=self._build_solve_scripts_summary(challenge.challenge_id),
        )
        state.messages = self._rebuild_messages_preserving_prefix(state.messages, fresh_msgs)
        self.logger.log_event(
            "solo_branch_parked_and_revived",
            challenge_id=challenge.challenge_id,
            data={"branch_id": branch_id, "next_branch": next_branch, "reason": reason},
        )
        return next_branch

    async def run_adversarial_observer(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        scope_key: str,
    ) -> list[str]:
        """M6 strictly ZERO-HISTORY lightweight adversarial observer."""
        bb = state.blackboard
        tsg_fn = getattr(bb, "to_tsg_projection", None)
        tsg_block = ""
        if callable(tsg_fn):
            try:
                tsg_block = str(tsg_fn() or "").strip()
            except Exception:
                tsg_block = ""
        if not tsg_block:
            try:
                tsg_block = bb.to_snapshot_markdown()
            except Exception:
                tsg_block = ""

        deadends = list(getattr(bb, "ruled_out", None) or [])[-12:]
        deadend_lines: list[str] = []
        ruled_keys: set[str] = set()
        for d in deadends:
            if isinstance(d, dict):
                tried = str(d.get("tried") or d.get("item") or "").strip()[:120]
                obs_txt = str(d.get("observed") or d.get("reason") or "").strip()[:120]
                excl = str(d.get("excluded") or d.get("item") or "").strip()[:120]
                item_k = str(d.get("item") or "").strip()
            else:
                tried = str(getattr(d, "tried", "") or getattr(d, "item", "") or "").strip()[:120]
                obs_txt = str(getattr(d, "observed", "") or getattr(d, "reason", "") or "").strip()[:120]
                excl = str(getattr(d, "excluded", "") or getattr(d, "item", "") or "").strip()[:120]
                item_k = str(getattr(d, "item", "") or "").strip()
            if tried or obs_txt or excl:
                deadend_lines.append(f"- tried={tried} | observed={obs_txt} | excluded={excl}")
            for rk in (item_k, tried, excl):
                if rk:
                    ruled_keys.add(rk.lower())
        for d_all in (getattr(bb, "ruled_out", None) or []):
            for rk in (
                getattr(d_all, "item", "") if not isinstance(d_all, dict) else d_all.get("item", ""),
                getattr(d_all, "tried", "") if not isinstance(d_all, dict) else d_all.get("tried", ""),
                getattr(d_all, "excluded", "") if not isinstance(d_all, dict) else d_all.get("excluded", ""),
            ):
                if str(rk or "").strip():
                    ruled_keys.add(str(rk).strip().lower())
        deadends_str = "\n".join(deadend_lines) if deadend_lines else "- 无"

        surfaces = getattr(bb, "attack_surface", None) or {}
        explored_keys: set[str] = set()
        unexplored: list[str] = []
        seen_unexp_low: set[str] = set()
        if isinstance(surfaces, dict):
            for k, node in surfaces.items():
                st = getattr(node, "status", "") if not isinstance(node, dict) else node.get("status", "")
                tgt = getattr(node, "target", "") if not isinstance(node, dict) else node.get("target", "")
                if st in ("probing", "exploited", "dead"):
                    for ek in (k, tgt):
                        ek_s = str(ek or "").strip().lower()
                        if ek_s:
                            explored_keys.add(ek_s)
                            for pref in ("route:", "port:", "endpoint:", "file:"):
                                if ek_s.startswith(pref):
                                    explored_keys.add(ek_s[len(pref) :].strip())

        for raw_u in (getattr(bb, "unexplored_surfaces", None) or []):
            u_str = str(raw_u or "").strip()
            u_low = u_str.lower()
            if not u_str or u_low in seen_unexp_low or u_low in ruled_keys or u_low in explored_keys:
                continue
            seen_unexp_low.add(u_low)
            unexplored.append(u_str)

        if isinstance(surfaces, dict):
            for k, node in surfaces.items():
                st = getattr(node, "status", "") if not isinstance(node, dict) else node.get("status", "")
                if st in ("untested", "pending", ""):
                    k_str = str(k).strip()
                    tgt_str = str(
                        getattr(node, "target", "") if not isinstance(node, dict) else node.get("target", "")
                    ).strip()
                    k_low = k_str.lower()
                    t_low = tgt_str.lower()
                    if not k_str or k_low in seen_unexp_low or k_low in ruled_keys or k_low in explored_keys:
                        continue
                    if t_low and (t_low in seen_unexp_low or t_low in ruled_keys or t_low in explored_keys):
                        continue
                    seen_unexp_low.add(k_low)
                    if t_low:
                        seen_unexp_low.add(t_low)
                    unexplored.append(k_str)
        unexplored_str = ", ".join(unexplored[:20]) if unexplored else "无"

        # Strictly 2 messages: ZERO conversation history from state.messages!
        obs_effort = str(getattr(self.settings.budget, "observer_reasoning_effort", "high") or "high")
        observer_messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "你是零历史对抗观察员（Adversarial Observer）。基于结构化黑板投影、已证伪死路和未探索攻击面，"
                    "必须提出 2 到 3 条与现有已排除方向完全正交、且各自带明确可证伪验证动作与观测判据的替代假设。"
                    '仅返回 JSON：{"hypotheses": [{"hypothesis": "...", "falsifiable_test": "...", "target": "..."}, ...]}'
                ),
            },
            {
                "role": "user",
                "content": (
                    f"题目: {challenge.challenge_id} ({challenge.category})\n"
                    f"### TSG / 黑板投影\n{tsg_block[:4000]}\n\n"
                    f"### 已证伪死路 (deadends)\n{deadends_str}\n\n"
                    f"### 未探索攻击面 (unexplored_surfaces)\n{unexplored_str}"
                ),
            },
        ]
        resp, used_tier, _cost = await self._chat_with_pro_fallback(
            tier="fast",
            messages=observer_messages,
            tools=None,
            challenge_id=challenge.challenge_id,
            scope_key=f"{scope_key}:adversarial_observer",
            role="advisor",
            temperature=0.3,
            record_payload=False,
            reasoning_effort=obs_effort,
            effort_role="high" if obs_effort != "low" else "small",
        )
        raw_content = str(getattr(resp, "content", "") or "")
        hypotheses: list[str] = []
        structured_hyps: list[dict[str, str]] = []
        parsed = _extract_json_dict(raw_content)
        if isinstance(parsed, dict) and isinstance(parsed.get("hypotheses"), list):
            for item in parsed["hypotheses"]:
                if isinstance(item, dict):
                    h_txt = str(item.get("hypothesis") or item.get("statement") or "").strip()
                    f_test = str(item.get("falsifiable_test") or item.get("test") or item.get("oracle") or "").strip()
                    h_tgt = str(item.get("target") or "").strip()
                    if not h_txt:
                        continue
                    combined = h_txt
                    if f_test:
                        combined = f"{h_txt} [可证伪验证: {f_test}]"
                    if h_tgt and h_tgt.lower() not in combined.lower():
                        combined = f"{combined} (target={h_tgt})"
                    if h_txt.lower() in ruled_keys or (h_tgt and h_tgt.lower() in ruled_keys):
                        continue
                    hypotheses.append(combined[:320])
                    structured_hyps.append({"hypothesis": h_txt, "falsifiable_test": f_test, "target": h_tgt})
                else:
                    s = str(item or "").strip()
                    if s and s.lower() not in ruled_keys:
                        hypotheses.append(s[:320])
        if not hypotheses:
            for line in raw_content.splitlines():
                stripped = line.strip()
                if stripped.startswith(("- ", "* ", "1.", "2.", "3.")):
                    cleaned = re.sub(r"^(?:[-*]|\d+[.)])\s*", "", stripped).strip()
                    if cleaned and cleaned.lower() not in ruled_keys:
                        hypotheses.append(cleaned[:320])
        hypotheses = list(dict.fromkeys(hypotheses))[:3]
        if hypotheses:
            state.observer_alt_hypotheses = list(hypotheses)

        add_hyp_fn = getattr(bb, "add_hypothesis", None)
        for hyp in hypotheses:
            if callable(add_hyp_fn):
                try:
                    add_hyp_fn(hyp, step=state.global_step, priority="high")
                except TypeError:
                    try:
                        add_hyp_fn(hyp)
                    except Exception:
                        pass
                except Exception:
                    pass
            else:
                try:
                    bb.add_fact(
                        f"[Observer假设] {hyp}",
                        evidence="adversarial_observer_zero_history",
                        evidence_refs=[],
                        step=state.global_step,
                        state="candidate",
                    )
                except Exception:
                    pass

        self.logger.log_event(
            "adversarial_observer_invoked",
            challenge_id=challenge.challenge_id,
            tier=used_tier,
            data={
                "step": state.global_step,
                "reasoning_effort_sent": getattr(resp, "reasoning_effort_sent", obs_effort),
                "hypotheses_count": len(hypotheses),
                "hypotheses": hypotheses,
                "falsifiable_count": sum(1 for sh in structured_hyps if sh.get("falsifiable_test")),
            },
        )
        return hypotheses

    def _evaluate_hot_boost_gate(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        zero_growth_steps: int,
        last_step_state_growth: int = 0,
    ) -> tuple[bool, str, dict[str, Any]]:
        """WP-E1 4-condition Hot Boost gate: ALL 4 conditions MUST hold simultaneously."""
        hb_trigger = max(1, int(getattr(self.settings.budget, "hot_boost_zero_growth_trigger", 8) or 8))
        hb_max = max(0, int(getattr(self.settings.budget, "hot_boost_max_per_challenge", 2) or 0))
        hb_cooldown_steps = max(0, int(getattr(self.settings.budget, "hot_boost_cooldown_steps", 20) or 0))
        hb_cooldown_ok = (
            state.pro_takeover_used == 0
            or (state.global_step - state.pro_takeover_last_step) >= hb_cooldown_steps
        )
        quota_ok = (state.pro_takeover_used < hb_max) and hb_cooldown_ok

        # 1. Fixed state_growth == 0 AND zero_growth_steps >= threshold
        zero_growth_ok = (int(last_step_state_growth) == 0) and (int(zero_growth_steps) >= hb_trigger)

        # 2. Untested Ready Frontier exists
        active_lids = self._active_frontier_lease_ids(challenge.challenge_id)
        ready_frontiers = [
            f
            for f in state.blackboard.next_executable_frontiers(top_k=5, active_lease_ids=active_lids)
            if getattr(f, "status", "ready") == "ready"
        ]
        frontier_ok = len(ready_frontiers) >= 1

        # 3. Observer has produced >=1 alternative hypothesis distinct from ruled-out directions
        ruled_low = {
            str(getattr(d, "item", "") or getattr(d, "tried", "") or "").strip().lower()
            for d in (getattr(state.blackboard, "ruled_out", None) or ())
            if str(getattr(d, "item", "") or getattr(d, "tried", "") or "").strip()
        }
        distinct_obs_hyps = [
            h
            for h in (getattr(state, "observer_alt_hypotheses", None) or ())
            if str(h or "").strip() and str(h or "").strip().lower() not in ruled_low
        ]
        observer_ok = len(distinct_obs_hyps) >= 1

        details = {
            "zero_growth_steps": int(zero_growth_steps),
            "zero_growth_trigger": hb_trigger,
            "last_step_state_growth": int(last_step_state_growth),
            "ready_frontiers": [f.frontier_id for f in ready_frontiers[:3]],
            "observer_alt_hypotheses_count": len(distinct_obs_hyps),
            "hot_boost_used": int(state.pro_takeover_used),
            "hot_boost_max": hb_max,
            "cooldown_ok": hb_cooldown_ok,
        }
        if not quota_ok:
            return False, "gate_quota_or_cooldown_blocked", details
        if not zero_growth_ok:
            return False, "gate_zero_growth_not_met", details
        if not frontier_ok:
            return False, "gate_no_ready_frontier", details
        if not observer_ok:
            return False, "gate_no_observer_alt_hypothesis", details
        return True, "all_4_hot_boost_gates_passed", details

    async def _run_react_window(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        tier: ModelTier,
        role: str,
        messages: list[dict[str, Any]],
        max_steps: int,
        round_deadline: float | None,
        phase: SchedulePhase,
        global_step_limit: int | None,
        scope_key: str,
        ctx: _SolverRuntimeContext,
        steps_executed_ref: list[int],
        force_wrapup_on_exhaust: bool = False,
        reasoning_effort: str | None = None,
    ) -> tuple[bool, str | None, str]:
        """Execute a bounded clean-window ReAct sequence (used by Bootstrap & Hot Boost)."""
        if ctx.blackboard is None:
            ctx.blackboard = state.blackboard
        if not ctx.challenge_id:
            ctx.challenge_id = challenge.challenge_id
        ctx.current_step = state.global_step
        ctx.challenge = challenge
        ctx.state = state
        with _scoped_solver_ctx(ctx):
            return await self._run_react_window_inner(
                challenge=challenge,
                state=state,
                tier="fast",
                role=role,
                messages=messages,
                max_steps=max_steps,
                round_deadline=round_deadline,
                phase=phase,
                global_step_limit=global_step_limit,
                scope_key=scope_key,
                ctx=ctx,
                steps_executed_ref=steps_executed_ref,
                force_wrapup_on_exhaust=force_wrapup_on_exhaust,
                reasoning_effort=reasoning_effort,
            )

    async def _run_react_window_inner(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        tier: ModelTier,
        role: str,
        messages: list[dict[str, Any]],
        max_steps: int,
        round_deadline: float | None,
        phase: SchedulePhase,
        global_step_limit: int | None,
        scope_key: str,
        ctx: _SolverRuntimeContext,
        steps_executed_ref: list[int],
        force_wrapup_on_exhaust: bool = False,
        reasoning_effort: str | None = None,
    ) -> tuple[bool, str | None, str]:
        tool_schemas = self.registry.openai_schemas()
        local_steps = 0
        window_progressed = False
        last_tool_snippet = ""
        recent_tool_calls: list[tuple[str, str, bool]] = []
        while local_steps < max_steps:
            if round_deadline is not None and (round_deadline - time.monotonic()) <= 1.5:
                return False, "step_slice_done", "round_time_budget_reached"
            eff_step_limit, eff_cost_mult = self._effective_challenge_budget_caps(state, global_step_limit)
            can_go, budget_reason = self.budget.can_continue_challenge(
                challenge.challenge_id,
                self.settings.budget,
                step_limit_override=eff_step_limit,
                cost_limit_multiplier=eff_cost_mult,
            )
            if not can_go:
                return False, "budget_paused", budget_reason

            t0 = time.monotonic()
            state.global_step += 1
            local_steps += 1
            steps_executed_ref[0] += 1
            ctx.current_step = state.global_step
            ctx.blackboard_progressed = False
            ctx.rule_out_recorded = False
            ctx.failed_flag_submits_this_turn = 0
            ctx.solved_result = None

            ctx_thr_rw = _resolve_context_thresholds(self.settings, "fast")
            self._compact_context_with_mask_first(
                messages,
                scope_key=f"{challenge.challenge_id}::gen={state.instance_generation}::{role}",
                challenge_id=challenge.challenge_id,
                max_est_tokens=ctx_thr_rw["archive_max_tokens"],
                low_watermark_tokens=ctx_thr_rw["low_watermark_tokens"],
                keep_recent_turns=ctx_thr_rw["keep_recent_turns"],
            )
            resp, used_tier, call_cost = await self._chat_with_pro_fallback(
                tier="fast",
                messages=messages,
                tools=tool_schemas,
                challenge_id=challenge.challenge_id,
                scope_key=f"{scope_key}:{role}",
                role=role,
                record_payload=False,
                reasoning_effort=reasoning_effort,
            )
            self.logger.log_event(
                f"{role}_llm_call",
                challenge_id=challenge.challenge_id,
                model=resp.model,
                tier=used_tier,
                usage=build_usage_log_payload(resp, call_cost),
                data={"global_step": state.global_step, "tools": [tc.name for tc in resp.tool_calls]},
            )
            messages.append(resp.raw_assistant_message)
            injected_msg = await self._safe_poll_injected_message(
                state=state, challenge_id=challenge.challenge_id
            )

            if not resp.tool_calls:
                if injected_msg:
                    _append_user_message_folding(messages, f"[Human Guidance]: {injected_msg}")
                self.budget.record_step(
                    challenge.challenge_id,
                    made_progress=ctx.blackboard_progressed,
                    step_elapsed_sec=max(0.001, time.monotonic() - t0),
                )
                break

            step_sigs: list[tuple[str, str]] = []

            async def _exec_one_rw(_pos: int, tc_item: Any) -> ToolResult:
                tool = self.registry.get(tc_item.name)
                if tool is None:
                    return ToolResult(ok=False, summary=f"Unknown tool '{tc_item.name}'.", error=f"unknown_tool:{tc_item.name}")
                return await tool.safe_execute(log_dir=self.settings.logs_dir, **tc_item.arguments)

            _rw_parallel = max(1, int(getattr(self.settings.budget, "tool_parallelism", 1) or 1))
            rw_results, rw_wait_ms = await execute_tool_calls_two_phase(
                resp.tool_calls,
                _exec_one_rw,
                max_parallel=_rw_parallel,
            )
            if hasattr(self.budget, "record_tool_telemetry"):
                self.budget.record_tool_telemetry(
                    challenge.challenge_id, len(resp.tool_calls), rw_wait_ms
                )

            # Phase 2: strictly serial ordered post-processing
            for idx, tc in enumerate(resp.tool_calls):
                result = rw_results[idx]
                step_sigs.append((tc.name, normalize_tool_call_signature(tc.name, tc.arguments)))
                if result.full_log_path:
                    state.blackboard.add_artifact(result.full_log_path)
                if tc.name not in _RECENT_OUTPUT_EXCLUDED_TOOLS and result.summary:
                    last_tool_snippet = result.summary[:360]
                diag_hint = self._apply_tool_diagnostic_lifts(
                    tc_name=tc.name,
                    tc_args=tc.arguments,
                    result=result,
                    state=state,
                    challenge_id=challenge.challenge_id,
                )
                scrubbed_summary, guard_note = self._ingest_and_scrub_tool_output(
                    challenge=challenge,
                    state=state,
                    tc_name=tc.name,
                    tc_args=tc.arguments,
                    result=result,
                )
                content = _wrap_untrusted_tool_output(
                    tc.name, scrubbed_summary, nonce=self.prompt_fence_nonce
                )
                if result.full_log_path and result.full_log_path not in scrubbed_summary:
                    content += f"\n[full_log_path={result.full_log_path}]"
                if diag_hint:
                    content += diag_hint
                if guard_note:
                    content += guard_note
                if idx == len(resp.tool_calls) - 1:
                    rem_steps_w = max(0, max_steps - local_steps)
                    rem_sec_w = (
                        int(max(0.0, round_deadline - time.monotonic()))
                        if round_deadline is not None
                        else -1
                    )
                    v_cnt = len(state.blackboard.verified_only())
                    content += (
                        f"\n[工单进度: 步 {local_steps}/{max_steps} | 剩余时间: {rem_sec_w}s | 已验证Facts: {v_cnt}]"
                    )
                    if rem_steps_w <= 2:
                        content += "\n[收口提示: 剩余步数不足 2 步，请优先验证并 update_blackboard / submit_flag]"
                    if injected_msg:
                        content += f"\n[Human Guidance]: {injected_msg}"
                messages.append({"role": "tool", "tool_call_id": tc.id, "content": content})

            if ctx.multi_flag_detected:
                state.multi_flag_detected = True
                self._effective_challenge_budget_caps(state, global_step_limit)
            if ctx.blackboard_progressed:
                window_progressed = True
            made_progress = ctx.blackboard_progressed or (
                ctx.solved_result is not None and _is_new_flag_accepted(ctx.solved_result)
            )
            for t_n, t_sig in step_sigs:
                recent_tool_calls.append((t_n, t_sig, made_progress))
            if len(recent_tool_calls) > 24:
                recent_tool_calls = recent_tool_calls[-24:]
            is_looping, loop_desc = detect_repetitive_tool_loop(recent_tool_calls, threshold=4)
            if is_looping:
                self.logger.log_event(
                    "repetitive_tool_loop_detected",
                    challenge_id=challenge.challenge_id,
                    data={"role": role, "detail": loop_desc, "step": state.global_step},
                )
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"[防死循环护栏] 检测到重复无增量循环（{loop_desc}），"
                            "禁止继续同路径穷举，请立即切换假设、改用其他入口/工具或标记死路收口。"
                        ),
                    }
                )
            self.budget.record_step(
                challenge.challenge_id,
                made_progress=made_progress,
                step_elapsed_sec=max(0.001, time.monotonic() - t0),
            )
            if ctx.solved_result is not None and ctx.solved_result.challenge_completed:
                return True, "solved", ctx.solved_result.message
            ctx.solved_result = None

        if force_wrapup_on_exhaust and not window_progressed:
            eff_step_w, eff_cost_w = self._effective_challenge_budget_caps(state, global_step_limit)
            can_go_w, _ = self.budget.can_continue_challenge(
                challenge.challenge_id,
                self.settings.budget,
                step_limit_override=eff_step_w,
                cost_limit_multiplier=eff_cost_w,
            )
            if can_go_w and (round_deadline is None or (round_deadline - time.monotonic()) > 1.0):
                wrap_schemas = [
                    s
                    for s in tool_schemas
                    if s.get("function", {}).get("name") == "update_blackboard"
                ]
                wrap_messages = list(messages)
                wrap_messages.append(
                    {
                        "role": "user",
                        "content": (
                            "[强制收官沉淀] 本次窗口探测步数已耗尽，禁止再调探测/执行工具。"
                            "请立即调用 update_blackboard（或输出包含 discovered_facts / new_surfaces / ruled_out_paths 的 JSON）"
                            "把本轮查明的关键线索与排除死路写入黑板！"
                        ),
                    }
                )
                try:
                    wrap_t0 = time.monotonic()
                    wrap_resp = await self.llm_router.chat(
                        tier=tier,
                        messages=wrap_messages,
                        tools=wrap_schemas or None,
                        record_payload=False,
                        scope_key=f"{scope_key}:{role}:wrapup",
                        role=role,  # type: ignore[arg-type]
                        challenge_id=challenge.challenge_id,
                    )
                    w_cost = 0.0
                    if wrap_resp.receipts:
                        for rec in wrap_resp.receipts:
                            acc, c_delta = self.budget.record_receipt(
                                self.settings, rec, challenge_id=challenge.challenge_id, tier=tier
                            )
                            if acc and c_delta is not None:
                                w_cost = round(w_cost + c_delta, 8)
                            elif not acc and rec.cost_usd is not None:
                                w_cost = round(w_cost + float(rec.cost_usd), 8)
                    else:
                        w_cost = self.budget.record_llm_usage(
                            self.settings,
                            challenge_id=challenge.challenge_id,
                            tier=tier,
                            prompt_tokens=wrap_resp.usage.prompt_tokens,
                            cached_tokens=wrap_resp.usage.cached_tokens,
                            completion_tokens=wrap_resp.usage.completion_tokens,
                            usage_known=wrap_resp.usage_known,
                            cache_known=wrap_resp.cache_known,
                            role=role,  # type: ignore[arg-type]
                            model=wrap_resp.model,
                        )
                    self.logger.log_event(
                        f"{role}_wrapup_call",
                        challenge_id=challenge.challenge_id,
                        model=wrap_resp.model,
                        tier=tier,
                        usage=build_usage_log_payload(wrap_resp, w_cost),
                        data={"global_step": state.global_step, "tools": [tc.name for tc in wrap_resp.tool_calls]},
                    )
                    ctx.blackboard_progressed = False
                    for tc in wrap_resp.tool_calls:
                        if tc.name == "update_blackboard":
                            bb_tool = self.registry.get("update_blackboard")
                            if bb_tool is not None:
                                await bb_tool.safe_execute(log_dir=self.settings.logs_dir, **tc.arguments)
                    if not ctx.blackboard_progressed and wrap_resp.content:
                        w_dec = _extract_json_dict(wrap_resp.content)
                        if isinstance(w_dec, dict):
                            for f_it in w_dec.get("discovered_facts") or []:
                                if isinstance(f_it, dict) and f_it.get("statement"):
                                    if state.blackboard.add_fact(
                                        str(f_it["statement"]).strip(),
                                        evidence=str(f_it.get("evidence", "wrapup_json")).strip(),
                                        step=state.global_step,
                                        state="candidate",
                                    ):
                                        ctx.blackboard_progressed = True
                            for s_it in w_dec.get("new_surfaces") or []:
                                if isinstance(s_it, dict) and s_it.get("target"):
                                    tgt_s = str(s_it["target"]).strip()
                                    state.blackboard.upsert_target(
                                        tgt_s,
                                        surface_type=str(s_it.get("surface_type", "http_route")),
                                        target=tgt_s,
                                        status="probing",
                                        notes=str(s_it.get("notes", "wrapup"))[:200],
                                        step=state.global_step,
                                    )
                                    ctx.blackboard_progressed = True
                            for d_it in w_dec.get("ruled_out_paths") or []:
                                if isinstance(d_it, dict) and (d_it.get("item") or d_it.get("tried")):
                                    d_item = str(d_it.get("item") or d_it.get("tried") or "").strip()
                                    if d_item and state.blackboard.rule_out(
                                        d_item,
                                        reason=str(d_it.get("reason") or d_it.get("observed") or "pro_takeover wrapup").strip(),
                                        step=state.global_step,
                                        tried=str(d_it.get("tried", "") or "").strip(),
                                        observed=str(d_it.get("observed", "") or "").strip(),
                                        excluded=str(d_it.get("excluded", "") or "").strip(),
                                    ):
                                        ctx.blackboard_progressed = True
                    if not ctx.blackboard_progressed and last_tool_snippet:
                        state.blackboard.add_fact(
                            f"[{role} wrapup_fallback] 末步观测线索: {last_tool_snippet[:160]}",
                            evidence="wrapup_fallback (unverified)",
                            step=state.global_step,
                            state="candidate",
                        )
                    self.budget.record_step(
                        challenge.challenge_id,
                        made_progress=ctx.blackboard_progressed,
                        step_elapsed_sec=max(0.001, time.monotonic() - wrap_t0),
                    )
                except asyncio.CancelledError:
                    raise
                except Exception:
                    if last_tool_snippet:
                        state.blackboard.add_fact(
                            f"[{role} wrapup_fallback] 末步观测线索: {last_tool_snippet[:160]}",
                            evidence="wrapup_fallback (unverified)",
                            step=state.global_step,
                            state="candidate",
                        )

        return False, None, "window_completed"

    def _ensure_clean_blackboard_snapshot(
        self,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
    ) -> str:
        """Defensively strip/rewrite stale historical container IPs and surface solve_scripts replay notes."""
        known_olds = [u for u in [*state.known_target_urls, state.previous_target_url] if u]
        stale_hosts = state.blackboard.find_stale_container_hosts(known_olds, challenge.target_url)
        if stale_hosts and challenge.target_url:
            rewrites = state.blackboard.retarget_endpoint(stale_hosts, challenge.target_url)
            if rewrites > 0:
                self.logger.log_event(
                    "defensive_endpoint_retarget",
                    challenge_id=challenge.challenge_id,
                    data={"stale_hosts": stale_hosts[-4:], "new_url": challenge.target_url, "rewrites": rewrites},
                )
        try:
            snap_params = inspect.signature(state.blackboard.to_snapshot_markdown).parameters
            if "current_generation" in snap_params and state.instance_generation > 1:
                snap = state.blackboard.to_snapshot_markdown(current_generation=state.instance_generation)
            else:
                snap = state.blackboard.to_snapshot_markdown()
        except Exception:
            snap = state.blackboard.to_snapshot_markdown()
        tsg_fn = getattr(state.blackboard, "to_tsg_projection", None)
        if callable(tsg_fn):
            try:
                tsg_block = str(tsg_fn() or "").strip()
                if tsg_block and tsg_block not in snap:
                    snap = f"{snap}\n\n{tsg_block}"
            except Exception:
                pass
        header_lines: list[str] = []
        if challenge.target_url:
            header_lines.append(f"**当前活跃靶机基准 URL：{challenge.target_url}**")
        scripts_dir = self.settings.ensure_challenge_workspace(challenge.challenge_id)
        existing_scripts = sorted(p.name for p in scripts_dir.iterdir() if p.is_file())[:12]
        scripts_desc = ", ".join(existing_scripts) if existing_scripts else "暂无（可将关键脚本持久化保存于此）"
        header_lines.append(f"**持久化脚本目录（solve_scripts）：`{scripts_dir}`** | 已有脚本：{scripts_desc}")
        if state.instance_generation > 1:
            header_lines.append(
                f"**[容器已重建提醒 gen={state.instance_generation}]** 新容器 /tmp 与内存会话已重置；"
                "请优先复用并按新靶机 URL 重放 solve_scripts 目录下已沉淀脚本，快速恢复前置状态，勿从零重复基础测绘。"
            )
        if header_lines:
            return "\n".join(header_lines) + "\n\n" + snap
        return snap

    @staticmethod
    def _has_interactive_breakthrough(bb: Blackboard) -> bool:
        if _bb_effective_correct_flags(bb) > 0:
            return True
        if any(s.cookies or s.headers for s in bb.auth_sessions.values()):
            return True
        if bb.candidate_only():
            return True
        if any(n.status == "exploited" for n in bb.attack_surface.values()):
            return True
        for f in bb.verified_only():
            if not (f.evidence_refs and all("pre_recon" in r for r in f.evidence_refs)):
                return True
        return False

    def _should_use_single_entry_fast_track(
        self,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        verdict: Any,
        hint_eligible: bool,
    ) -> bool:
        if not self.settings.budget.enable_fast_track_single_entry:
            return False
        if state.cairn_round != 1 or hint_eligible:
            return False
        if verdict.contradictions or verdict.stale_refs:
            return False
        active_nodes = [n for n in state.blackboard.attack_surface.values() if n.status != "dead"]
        if not active_nodes:
            return False
        port_nodes = [n for n in active_nodes if n.surface_type in ("port", "service")]
        if len(port_nodes) >= 2:
            return False
        form_nodes = [n for n in active_nodes if str(n.node_id).startswith("form:")]
        dyn_routes = [
            n
            for n in active_nodes
            if n.surface_type == "http_route"
            and not str(n.node_id).startswith("form:")
            and n.status in ("untested", "probing")
            and str(n.node_id).rstrip("/") not in ("", "/robots.txt", "/sitemap.xml")
            and str(n.target) != (challenge.target_url or "")
        ]
        if len(form_nodes) > 1 or len(dyn_routes) > 2:
            return False
        return True

    def _build_fast_track_decision(
        self,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        remaining_steps: int,
    ) -> ReasonerDecision:
        active_nodes = [n for n in state.blackboard.attack_surface.values() if n.status != "dead"]
        form_nodes = [n for n in active_nodes if str(n.node_id).startswith("form:")]
        primary = form_nodes[0] if form_nodes else active_nodes[0]
        target_surface = primary.target or challenge.target_url or "/"
        worker_steps = min(8, max(1, remaining_steps), int(self.settings.budget.intent_worker_max_steps))
        constraints = [
            "单口纵深快攻：优先使用 batch_probe fuzz_payloads 一次并发测 15~30 变体",
            "如涉及 DOM/JS/Alert 验证优先 browser_inspect navigate 核实",
            "仅请求当前活跃靶机 URL；拿到实证凭据/Flag 立即 submit_observation",
        ]
        if state.blackboard.auth_sessions:
            sess_names = ", ".join(list(state.blackboard.auth_sessions.keys())[:3])
            constraints.insert(0, f"auth_sessions 已有登录罐 [{sess_names}]，直接传 session_name 复用勿重登")
        ticket = IntentTicket(
            intent_id="ft_single_entry",
            goal=f"围绕主入口 `{target_surface}` 完成单兵纵深验证与 Flag 实证提取",
            target_surface=target_surface,
            constraints=constraints,
            avoid_list=[],
            max_steps=worker_steps,
        )
        return ReasonerDecision(
            execution_mode="deep_single",
            intents=[ticket],
            unlock_hint=False,
            fallback_deep_pro=False,
            deep_pro_goal="",
            reason_note="v0.5.4 单入口首轮快通道：跳过首轮 Pro Reasoner，直接下发 deep_single Flash 纵深突破",
            stop_challenge=False,
        )

    def _build_reasoner_messages(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        verdict: Any,
        hint_context: dict[str, Any] | None,
        remaining_steps: int,
        phase: SchedulePhase,
        macro_stage: str,
        experiences_md: str = "",
    ) -> list[dict[str, Any]]:
        """Build zero-history Pro Reasoner packet strictly from Blackboard + EvidenceStore + AdvisorReview."""
        cstats = self.budget.get_challenge_stats(challenge.challenge_id)
        claims = (
            self.evidence_store.load_claims(f"{self.budget.run_clock.run_id}:{challenge.challenge_id}")
            if self.evidence_store is not None
            else []
        )
        verified_cnt = len(state.blackboard.verified_only())
        candidate_cnt = len(state.blackboard.candidate_only())
        disputed_cnt = len(state.blackboard.disputed_only())
        max_workers = min(self.settings.budget.max_intent_workers, max(1, remaining_steps))

        worker_tools = ", ".join(self.intent_worker.registry.list_names())
        conn_info = challenge.metadata.get("connection_info")
        static_challenge_lines = [
            "## 题目简报",
            "- 输出语言: 精炼中文",
            f"- ID: `{challenge.challenge_id}` | 标题: {challenge.title}",
            f"- 分类: `{challenge.category}` | 难度: `{challenge.difficulty}` | 分值: {challenge.points}",
            f"- 题目描述: {challenge.description.strip()[:1200]}",
            f"- 配置并发分支上限: {self.settings.budget.max_intent_workers} | Worker 步数上限: {self.settings.budget.intent_worker_max_steps}（parallel 推荐 5~6，deep_single 可用 8~10）",
            f"- 已配 Pro 接管上限: {self.settings.budget.pro_takeover_max_per_challenge} 次（单次上限 {self.settings.budget.pro_takeover_max_steps} 步）",
            f"- Worker 可用工具: {worker_tools}",
        ]
        eff_step_cap, eff_cost_mult = self._effective_challenge_budget_caps(state, None)
        eff_cost_cap = round(self.settings.budget.challenge_max_cost_usd * eff_cost_mult, 2)
        dynamic_state_lines = [
            "## 动态靶标与黑板状态",
            f"- 当前靶机地址: {challenge.target_url or '暂无'}",
            f"- 连接信息: {json.dumps(conn_info, ensure_ascii=False) if conn_info else '无'}",
            f"- 本轮最大正交分支: {max_workers}",
            "",
            self._ensure_clean_blackboard_snapshot(challenge, state),
            "",
            *([experiences_md, ""] if experiences_md and experiences_md.strip() else []),
            "## 证据账本与审校状态",
            f"- 声明统计: 已验证={verified_cnt}, 待验证={candidate_cnt}, 争议={disputed_cnt}, 数据库行数={len(claims)}",
            f"- 审校裁决: {verdict.verdict} | 原因码={verdict.reason_codes}",
            f"- 逻辑矛盾: {verdict.contradictions or ['无']}",
            f"- 缺失引用: {verdict.missing_refs or ['无']}",
            f"- 过期引用: {verdict.stale_refs or ['无']}",
            "",
            "## 预算与宝箱状态",
            f"- 当前回合: {state.cairn_round} | 宏观阶段: {macro_stage} | 预算阶段: {phase} | 多Flag模式: {state.multi_flag_detected}",
            f"- 已耗宏步数: {cstats.steps_used} / {eff_step_cap}（剩余可用步={remaining_steps}, 连续停滞={cstats.stagnant_steps}）",
            f"- 本题已耗费用: ${cstats.cost_usd:.4f} / 上限 ${eff_cost_cap:.2f}",
            f"- 已用 Pro 接管次数: {state.pro_takeover_used}/{self.settings.budget.pro_takeover_max_per_challenge}",
            f"- 宝箱前置门槛通过: {hint_context is not None}"
            + (
                f"（兑换积分={hint_context['hint_info'].cost_points}, 剩余积分={hint_context['balance']}）"
                if hint_context and hint_context.get("hint_info")
                else ""
            ),
        ]
        return [
            {"role": "system", "content": self.reasoner_system_prompt},
            {"role": "user", "content": "\n".join(static_challenge_lines)},
            {"role": "user", "content": "\n".join(dynamic_state_lines)},
        ]

    _PLACEHOLDER_FLAG_RE = _PLACEHOLDER_FLAG_RE

    @staticmethod
    def _has_non_example_literal_match(text: str, clean_flag: str) -> bool:
        pos = 0
        while True:
            idx = text.find(clean_flag, pos)
            if idx == -1:
                return False
            before = text[max(0, idx - 64) : idx]
            if not is_placeholder_flag_string(clean_flag, before):
                return True
            pos = idx + len(clean_flag)

    async def _verify_flag_candidate(
        self,
        *,
        challenge: ChallengeSpec,
        flag_str: str,
        obs: IntentObservation,
    ) -> bool:
        """Gate against placeholder/example/hallucinated flags and require genuine tool output match."""
        clean_flag = flag_str.strip()
        if not clean_flag or len(clean_flag) < 6:
            return False
        if _is_malformed_non_ascii_flag(clean_flag):
            return False
        if self._PLACEHOLDER_FLAG_RE.match(clean_flag) or is_placeholder_flag_string(clean_flag):
            return False
        if not obs.evidence_refs:
            return False
        # Objective provenance: literal candidate string appeared cleanly inside captured real tool summaries
        for snippet in obs.observed_tool_snippets:
            if self._has_non_example_literal_match(snippet, clean_flag):
                return True
        # Also allow verification when any real tool/pre-recon log file exists and contains a genuine match
        for ref in obs.evidence_refs:
            if ref.startswith("log:"):
                log_path = Path(ref[4:])
                if log_path.is_file():
                    try:
                        raw_log = log_path.read_text(encoding="utf-8", errors="replace")
                        if self._has_non_example_literal_match(raw_log, clean_flag):
                            return True
                    except OSError:
                        pass
        return False

    def _try_extend_slice_in_place(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        reason: str,
        global_step_limit: int | None,
        has_idle_competitor: Callable[[], bool] | None,
        has_uncovered_coverage: Callable[[], bool] | None = None,
        has_progress: bool = False,
        container_started_mono: float | None = None,
        state_growth_since_last_ext: int | None = None,
        zero_growth_extensions_used: int = 0,
    ) -> tuple[bool, float | None]:
        """Extend container slice in-place when safe within TTL guard and bounded zero-growth gate (WP-B)."""
        max_zg_ext = max(0, int(getattr(self.settings.budget, "max_zero_growth_slice_extensions", 1) or 0))
        no_external_growth = (
            (state_growth_since_last_ext is not None and int(state_growth_since_last_ext) <= 0)
            and not has_progress
        )
        if no_external_growth and int(zero_growth_extensions_used) >= max_zg_ext:
            self.logger.log_event(
                "in_place_slice_extend_blocked_zero_growth",
                challenge_id=challenge.challenge_id,
                data={
                    "reason": reason,
                    "zero_growth_extensions_used": int(zero_growth_extensions_used),
                    "max_zero_growth_slice_extensions": max_zg_ext,
                },
            )
            return False, None

        ttl_guard = float(self.settings.budget.container_ttl_guard_sec or 0.0)
        start_mono = container_started_mono if container_started_mono is not None else state.container_started_mono
        remaining_ttl: float | None = None
        if (
            self._ttl_guard_enabled(self.settings.budget.schedule_mode)
            and ttl_guard > 0
            and start_mono is not None
        ):
            remaining_ttl = (start_mono + ttl_guard) - time.monotonic()
            if remaining_ttl <= 60.0:
                self.logger.log_event(
                    "container_ttl_guard_yield",
                    challenge_id=challenge.challenge_id,
                    data={
                        "reason": reason,
                        "remaining_ttl_sec": round(remaining_ttl, 1),
                        "ttl_guard_sec": ttl_guard,
                    },
                )
                return False, None

        if has_idle_competitor is None:
            return False, None

        no_competitor = not has_idle_competitor()
        uncovered_waiting = bool(has_uncovered_coverage()) if has_uncovered_coverage is not None else False
        stick_on_progress = (
            has_progress
            and bool(self.settings.budget.stick_until_solved_in_coverage)
            and (not uncovered_waiting)
        )
        if not no_competitor and not stick_on_progress:
            return False, None

        rem_session_sec = (
            (self.settings.budget.session_hours * 3600.0) - self.budget.effective_elapsed_sec()
            if self._local_session_timeout_enabled()
            else 86400.0
        )
        if rem_session_sec <= 90.0:
            return False, None
        eff_step_cap, eff_cost_mult = self._effective_challenge_budget_caps(state, global_step_limit)
        can_go, _ = self.budget.can_continue_challenge(
            challenge.challenge_id,
            self.settings.budget,
            step_limit_override=eff_step_cap,
            cost_limit_multiplier=eff_cost_mult,
        )
        if not can_go:
            return False, None
        ext_sec = min(900.0, max(30.0, rem_session_sec - 30.0))
        if remaining_ttl is not None:
            ext_sec = min(ext_sec, max(30.0, remaining_ttl - 15.0))
        new_deadline = time.monotonic() + ext_sec
        self.logger.log_event(
            "in_place_slice_extended",
            challenge_id=challenge.challenge_id,
            data={
                "reason": reason,
                "extend_sec": round(ext_sec, 1),
                "rem_session_sec": round(rem_session_sec, 1),
                "remaining_ttl_sec": round(remaining_ttl, 1) if remaining_ttl is not None else None,
                "stick_on_progress": stick_on_progress and not no_competitor,
                "cairn_round": state.cairn_round,
            },
        )
        return True, new_deadline

    async def _solve_continuous_in_scope(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        phase: SchedulePhase,
        max_steps_this_slice: int | None,
        global_step_limit: int | None,
        round_deadline: float | None,
        macro_stage: str,
        is_small_suite: bool = False,
        remaining_unsolved_count: int | None = None,
        has_idle_competitor: Callable[[], bool] | None = None,
        has_uncovered_coverage: Callable[[], bool] | None = None,
        can_retain_hot_lease: Callable[[str, str], tuple[bool, str]] | None = None,
        schedule_mode: Literal["multi_slot_coverage", "single_challenge_stream"] | None = None,
        initial_force_pro_takeover: bool = False,
        was_revive_pending: bool = False,
        on_lifecycle_event: Callable[[str, bool], None] | None = None,
        scope_key: str,
        ctx: _SolverRuntimeContext,
        solved_challenges_count: int | None = None,
        stale_pivots_marked: list[Any] | None = None,
        lease_reused: bool = False,
        forced_ttl_on_entry: bool = False,
        recovery_calls: int = 0,
        recovery_plan: dict[str, Any] | None = None,
    ) -> SolveOutcome:
        """v0.8.2 Single-Session Continuous ReAct Mode (Flash main + on-demand Subagent, Supervisor & Pro Takeover)."""
        effective_schedule_mode = schedule_mode or self.settings.budget.schedule_mode
        challenge = self._bind_tools_in_scope(challenge, state)
        scripts_dir_path = self.settings.ensure_challenge_workspace(challenge.challenge_id)
        ctx.challenge_id = challenge.challenge_id
        ctx.category = str(challenge.category or "")
        ctx.blackboard = state.blackboard
        ctx.scripts_dir = scripts_dir_path
        ctx.solved_result = None
        self._ctx.challenge_id = challenge.challenge_id
        self._ctx.category = str(challenge.category or "")
        self._ctx.blackboard = state.blackboard
        self._ctx.scripts_dir = scripts_dir_path
        target_health = get_target_health_monitor(challenge.challenge_id)

        steps_executed = 0
        tool_calls_in_slice = 0
        recent_tool_outputs: list[str] = []
        recent_tool_calls: list[tuple[str, str, bool]] = []
        skill_content = load_skill_prompts(self.settings.prompts_dir, challenge)
        experiences_md = self._retrieve_experiences_md(challenge, state.blackboard)

        async def _finish_solved(reason_msg: str) -> SolveOutcome:
            state.solved = True
            self._harvest_auth_sessions_from_scope(
                f"{challenge.challenge_id}::gen={state.instance_generation}",
                state,
                challenge.target_url,
                source_tag="continuous",
            )
            await self._release_instance(
                state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
            )
            self._save_checkpoint(state)
            self.logger.log_event(
                "challenge_solved",
                challenge_id=challenge.challenge_id,
                data={
                    "global_step": state.global_step,
                    "solver_mode": "continuous",
                    "flags_collected": state.blackboard.discovered_flags,
                },
            )
            return SolveOutcome(
                challenge_id=challenge.challenge_id,
                solved=True,
                status="solved",
                steps_executed=steps_executed,
                chap_epochs=state.chap_epoch,
                reason=reason_msg,
                blackboard=state.blackboard,
                lease_reused=bool(lease_reused),
                close_avoided=False,
                forced_ttl=bool(forced_ttl_on_entry),
                adapter_close_called=True,
                recovery_calls=int(recovery_calls),
            )

        async def _finish_unsolved(
            status: Literal["budget_paused", "circuit_broken", "step_slice_done"],
            reason_msg: str,
            *,
            close_kind: CloseKind = "slice_yield",
        ) -> SolveOutcome:
            # Module 4.1 / P0-3: Pre-Close Pending Flag Guard (strictly skipped on ttl_renewal)
            if close_kind == "ttl_renewal":
                self.logger.log_event(
                    "pre_close_flag_guard_skipped",
                    challenge_id=challenge.challenge_id,
                    data={
                        "reason": "ttl_renewal",
                        "status": status,
                        "detail": reason_msg[:120],
                    },
                )
            else:
                solved_guard, guard_msg = await self._run_pre_close_pending_flag_guard(
                    challenge=challenge,
                    state=state,
                    recent_outputs=recent_tool_outputs,
                    global_step_limit=global_step_limit,
                    source_tag="continuous_pre_close_guard",
                )
                if solved_guard:
                    return await _finish_solved(guard_msg)
            self._harvest_auth_sessions_from_scope(
                f"{challenge.challenge_id}::gen={state.instance_generation}",
                state,
                challenge.target_url,
                source_tag="continuous",
            )
            # P0-8: Avoid yielding an empty Blackboard after >=4 tool calls with 0 verified facts
            if tool_calls_in_slice >= 4 and len(state.blackboard.verified_only()) == 0:
                recent_artifacts = list(state.blackboard.discovered_artifacts[-4:])
                recent_notes = [
                    s.strip().replace("\n", " ")[:120]
                    for s in recent_tool_outputs[-3:]
                    if s and s.strip()
                ]
                idx_parts: list[str] = [
                    f"本片(gen={state.instance_generation})已执行 {tool_calls_in_slice} 次工具调用但尚未沉淀已验证事实"
                ]
                if recent_artifacts:
                    idx_parts.append(f"产物日志={', '.join(Path(a).name for a in recent_artifacts)}")
                if recent_notes:
                    idx_parts.append(f"末次观测={' | '.join(recent_notes)[:220]}")
                state.blackboard.add_fact(
                    "；".join(idx_parts)[:360],
                    evidence=f"slice_tool_index:{tool_calls_in_slice}_calls",
                    evidence_refs=(
                        [shorten_evidence_ref(f"log:{recent_artifacts[-1]}")]
                        if recent_artifacts
                        else [f"step:{state.global_step}:slice_index"]
                    ),
                    step=state.global_step,
                    state="candidate",
                )
            if len(state.messages) > 3:
                _pause_thr = _resolve_context_thresholds(self.settings, "fast")
                if estimate_messages_tokens(state.messages) >= _pause_thr["archive_max_tokens"]:
                    _pause_scope = f"{challenge.challenge_id}::gen={state.instance_generation}::continuous"
                    _pause_arch_id, _pause_masked = self._compact_context_with_mask_first(
                        state.messages,
                        scope_key=_pause_scope,
                        challenge_id=challenge.challenge_id,
                        max_est_tokens=_pause_thr["archive_max_tokens"],
                        low_watermark_tokens=_pause_thr["low_watermark_tokens"],
                        keep_recent_turns=_pause_thr["keep_recent_turns"],
                    )
                    if _pause_arch_id is not None or _pause_masked > 0:
                        state.last_prompt_tokens = estimate_messages_tokens(state.messages)
                _will_preserve_history = (
                    (status == "step_slice_done" or close_kind == "ttl_renewal")
                    and len(state.messages) >= 3
                    and state.messages[0].get("content") == self.system_prompt
                    and _ends_with_complete_turn(state.messages)
                    and estimate_messages_tokens(state.messages) < _pause_thr["archive_max_tokens"]
                )
                slice_report = await self.handoff_mgr.create_handoff(
                    epoch=state.chap_epoch,
                    reason=f"continuous_pause:{reason_msg[:60]}",
                    blackboard=state.blackboard,
                    recent_messages=state.messages,
                    current_step=state.global_step,
                    llm_router=None if _will_preserve_history else self.llm_router,
                    from_seq=state.handoff_covered_step,
                    through_seq=state.global_step,
                    scope_key=scope_key,
                    evidence_store=self.evidence_store,
                )
                state.current_handoff_summary = slice_report.summary_text
                state.handoff_covered_step = state.global_step
            is_stream_non_terminal = (
                effective_schedule_mode == "single_challenge_stream"
                and (
                    status == "step_slice_done"
                    or close_kind in ("slice_yield", "no_tool_stop", "ttl_renewal")
                )
                and reason_msg not in ("platform_challenge_expired",)
            )
            should_retain, hot_lease_decision, hot_lease_reason = self._evaluate_hot_lease_decision(
                challenge=challenge,
                state=state,
                status=status,
                close_kind=close_kind,
                reason_msg=reason_msg,
                is_stream_non_terminal=is_stream_non_terminal,
                can_retain_hot_lease=can_retain_hot_lease,
                has_idle_competitor=has_idle_competitor,
                has_uncovered_coverage=has_uncovered_coverage,
            )
            adapter_close_called = False
            close_avoided = bool(is_stream_non_terminal or should_retain)
            forced_ttl = bool(
                forced_ttl_on_entry
                or close_kind == "ttl_renewal"
                or "ttl" in str(hot_lease_reason or "").lower()
                or "ttl" in str(reason_msg or "").lower()
            )
            if is_stream_non_terminal:
                state.hot_lease_active = True
                state.hot_lease_expires_mono = time.monotonic() + float(
                    getattr(self.settings.budget, "hot_instance_lease_max_duration_sec", 1800.0) or 1800.0
                )
                self.logger.log_event(
                    "stream_defer_close_challenge",
                    challenge_id=challenge.challenge_id,
                    data={"status": status, "close_kind": close_kind, "reason": reason_msg[:160]},
                )
            elif should_retain:
                state.hot_lease_active = True
                state.hot_lease_expires_mono = time.monotonic() + float(
                    getattr(self.settings.budget, "hot_instance_lease_max_duration_sec", 1800.0) or 1800.0
                )
            else:
                state.hot_lease_active = False
                state.hot_lease_expires_mono = 0.0
                reset_msgs = (status != "step_slice_done") and (close_kind != "ttl_renewal")
                await self._release_instance(
                    state, reset_messages=reset_msgs, on_lifecycle_event=on_lifecycle_event
                )
                adapter_close_called = True
            self.logger.log_event(
                "slice_exit_lifecycle",
                challenge_id=challenge.challenge_id,
                data={
                    "slice_exit_reason": reason_msg,
                    "hot_lease_decision": hot_lease_decision,
                    "hot_lease_reason": hot_lease_reason,
                    "lease_reused": bool(lease_reused),
                    "close_avoided": close_avoided,
                    "forced_ttl": forced_ttl,
                    "adapter_close_called": adapter_close_called,
                    "recovery_calls": int(recovery_calls),
                    "masked_observations": int(state.masked_observations),
                    "read_context_calls": int(state.read_context_calls),
                    "post_read_new_evidence": int(state.post_read_new_evidence),
                    "masked_command_rerun_count": int(state.masked_command_rerun_count),
                    "solver_mode": "continuous",
                },
            )
            self._save_checkpoint(state)
            return SolveOutcome(
                challenge_id=challenge.challenge_id,
                solved=False,
                status=status,
                steps_executed=steps_executed,
                chap_epochs=state.chap_epoch,
                reason=reason_msg,
                blackboard=state.blackboard,
                hot_lease_active=bool(state.hot_lease_active),
                hot_lease_expires_mono=float(state.hot_lease_expires_mono or 0.0),
                lease_reused=bool(lease_reused),
                close_avoided=close_avoided,
                forced_ttl=forced_ttl,
                adapter_close_called=adapter_close_called,
                recovery_calls=int(recovery_calls),
            )

        # Phase 0: 0-Token Deterministic HTTP Pre-Recon
        if not state.pre_recon_done:
            http_tool = self.registry.get("http_client")
            transport = getattr(http_tool, "_transport", None)
            report = await run_http_pre_recon(
                challenge.target_url or "",
                transport=transport,
                timeout_sec=6.0,
            )
            state.pre_recon_done = True
            if report.executed:
                pre_log = persist_pre_recon_log(report, self.settings.logs_dir, challenge.challenge_id)
                pre_ref = f"log:{pre_log}" if pre_log else "ref:pre_recon"
                short_pre_ref = shorten_evidence_ref(pre_ref)
                if pre_log:
                    state.blackboard.add_artifact(pre_log)
                for ep in report.endpoints:
                    if ep.status_code not in (404, 410):
                        st_node = "probing" if ep.path in ("/login", "/register", "/admin", "/api", "/graphql") else "untested"
                        state.blackboard.upsert_target(
                            ep.path,
                            surface_type="http_route",
                            target=ep.url,
                            status=st_node,
                            notes=f"HTTP {ep.status_code} ({ep.content_length}B)" + (f" -> {ep.redirects_to}" if ep.redirects_to else ""),
                            step=state.global_step,
                        )
                for fm in report.forms[:8]:
                    action_key = fm.action or fm.page_path
                    inputs_s = ",".join(i.get("name", "") for i in fm.inputs[:6])
                    state.blackboard.upsert_target(
                        f"form:{fm.method}:{action_key}",
                        surface_type="http_route",
                        target=action_key,
                        status="probing",
                        notes=f"表单 {fm.method} fields=[{inputs_s}]",
                        step=state.global_step,
                    )
                for js_r in report.js_routes[:10]:
                    state.blackboard.upsert_target(
                        js_r,
                        surface_type="http_route",
                        target=js_r,
                        status="untested",
                        notes="JS 脚本抽取路由",
                        step=state.global_step,
                    )
                for stmt, ev in report.to_compact_chinese_facts():
                    state.blackboard.add_fact(
                        stmt,
                        evidence=ev,
                        evidence_refs=[short_pre_ref],
                        step=state.global_step,
                        state="verified",
                    )
                self.logger.log_event(
                    "pre_recon_done",
                    challenge_id=challenge.challenge_id,
                    data={
                        "endpoints": len(report.endpoints),
                        "forms": len(report.forms),
                        "cookies": len(report.cookies),
                        "js_routes": len(report.js_routes),
                        "flags_hit": len(report.candidate_flags),
                        "elapsed_sec": report.elapsed_sec,
                    },
                )
                if report.candidate_flags:
                    pre_obs = IntentObservation(
                        intent_id="pre_recon",
                        evidence_refs=[pre_ref],
                        observed_tool_snippets=[h.snippet for h in report.candidate_flags]
                        + ([report.raw_dump[:4000]] if report.raw_dump else []),
                    )
                    for hit in report.candidate_flags:
                        if (
                            hit.flag in state.blackboard.discovered_flags
                            or hit.flag in (getattr(state.blackboard, "duplicate_flags", None) or [])
                            or state.blackboard.is_flag_rejected(hit.flag)
                        ):
                            continue
                        if ctx.failed_flag_submits_this_slice >= ctx.max_failed_flag_submits_per_slice:
                            break
                        if not await self._verify_flag_candidate(challenge=challenge, flag_str=hit.flag, obs=pre_obs):
                            continue
                        self.broker.bind_blackboard(challenge.challenge_id, state.blackboard)
                        eff_pre_gen = max(1, int(state.instance_generation or 1))
                        pre_ev_ref = (
                            short_pre_ref
                            if short_pre_ref.startswith(("log:", "http://", "https://", "tool:"))
                            else f"tool:pre_recon:gen={eff_pre_gen}"
                        )
                        b_res = await self.broker.submit_candidate(
                            challenge.challenge_id,
                            hit.flag,
                            evidence_ref=pre_ev_ref,
                            observed_outputs=pre_obs.observed_tool_snippets,
                            current_gen=eff_pre_gen,
                            evidence_gen=eff_pre_gen,
                            source="continuous_pre_recon_zero_token",
                        )
                        sub_res = SubmitResult(
                            accepted=bool(b_res.get("accepted", False)),
                            is_duplicate=bool(b_res.get("is_duplicate", False)),
                            challenge_completed=bool(b_res.get("challenge_completed", False)),
                            score_delta=float(b_res.get("score_delta", 0.0) or 0.0),
                            message=str(b_res.get("message") or b_res.get("error") or ""),
                            flag_index=b_res.get("flag_index"),
                            correct_flag_count=b_res.get("correct_flag_count"),
                            total_flag_count=b_res.get("total_flag_count"),
                        )
                        new_acc = bool(b_res.get("is_new_flag_accepted", _is_new_flag_accepted(sub_res)))
                        self.logger.log_event(
                            "flag_submit",
                            challenge_id=challenge.challenge_id,
                            data={
                                "accepted": sub_res.accepted,
                                "is_duplicate": bool(getattr(sub_res, "is_duplicate", False)),
                                "is_new_flag_accepted": new_acc,
                                "completed": sub_res.challenge_completed,
                                "score_delta": sub_res.score_delta,
                                "flag_sha256_prefix": _flag_sha256_prefix(hit.flag),
                                "source": "continuous_pre_recon_zero_token",
                                "msg": sub_res.message[:120],
                            },
                        )
                        _record_flag_submission(
                            state.blackboard,
                            hit.flag,
                            sub_res,
                            step=state.global_step,
                            evidence_ref=short_pre_ref,
                            fact_prefix="预扫 0-Token 验收 Flag",
                        )
                        if sub_res.accepted:
                            if new_acc:
                                ctx.failed_flag_submits_this_slice = 0
                            if not sub_res.challenge_completed:
                                state.multi_flag_detected = True
                                self._effective_challenge_budget_caps(state, global_step_limit)
                            if sub_res.challenge_completed:
                                return await _finish_solved(sub_res.message)
                        else:
                            ctx.failed_flag_submits_this_slice += 1
                self._save_checkpoint(state)

        chal_scope = f"{challenge.challenge_id}::gen={state.instance_generation}"
        self._inject_auth_sessions_to_scope(chal_scope, state, challenge.target_url)

        # Build or resume ONE continuous long-context conversation preserving messages[:2] byte-for-byte (P0-4)
        entry_thresholds = _resolve_context_thresholds(self.settings, "fast")
        if (
            len(state.messages) > 3
            and estimate_messages_tokens(state.messages) >= entry_thresholds["archive_max_tokens"]
        ):
            _entry_arch_id, _entry_masked = self._compact_context_with_mask_first(
                state.messages,
                scope_key=f"{chal_scope}::continuous_resume",
                challenge_id=challenge.challenge_id,
                max_est_tokens=entry_thresholds["archive_max_tokens"],
                low_watermark_tokens=entry_thresholds["low_watermark_tokens"],
                keep_recent_turns=entry_thresholds["keep_recent_turns"],
            )
            if _entry_arch_id is not None or _entry_masked > 0:
                state.last_prompt_tokens = estimate_messages_tokens(state.messages)
        has_valid_prefix = (
            len(state.messages) >= 2 and state.messages[0].get("content") == self.system_prompt
        )
        can_resume_history = (
            len(state.messages) >= 3
            and has_valid_prefix
            and _ends_with_complete_turn(state.messages)
            and estimate_messages_tokens(state.messages) < entry_thresholds["archive_max_tokens"]
            and not was_revive_pending
        )
        if can_resume_history:
            conn_info_r = challenge.metadata.get("connection_info")
            conn_str_r = json.dumps(conn_info_r, ensure_ascii=False) if conn_info_r else "无"
            c_cur_r = _bb_effective_correct_flags(state.blackboard)
            t_cur_r = _bb_effective_total_flags(state.blackboard, challenge.total_flags)
            r_cur_r = _bb_remaining_flags(state.blackboard, challenge.total_flags)
            pivot_note_r = ""
            gen_rfc1918_warn = ""
            if state.instance_generation > 1 and _has_rfc1918_in_solve_scripts(scripts_dir_path):
                gen_rfc1918_warn = f"{_GEN_RFC1918_WARNING}\n"
            if state.instance_generation > 1 and stale_pivots_marked:
                pivot_note_r = (
                    f"\n- 内网跳板提醒: 检测到 {len(stale_pivots_marked)} 条 RFC1918 内网线索已标记 `[需重探]`；"
                    "请先核验内网主机存活性与代理隧道，并清理残留后台轮询任务；已获取的 `found_credentials` 仍然有效。"
                )
            elif state.instance_generation > 1 and getattr(state.blackboard, "found_credentials", None):
                pivot_note_r = "\n- 凭据提醒: 已获取的 `found_credentials` 仍然有效，可优先复用。"
            dag_rec_note = ""
            if state.instance_generation > 1 and isinstance(recovery_plan, dict):
                stale_list = list(recovery_plan.get("stale_ips") or ())[:6]
                skip_slots = list(recovery_plan.get("skipped_flag_indices") or ())
                reusable_c = [
                    str(c.get("cred_ref") or "")
                    for c in (recovery_plan.get("reusable_static_creds") or ())
                    if c.get("cred_ref")
                ][:6]
                dag_parts: list[str] = []
                if stale_list:
                    dag_parts.append(f"严禁探测旧代IP: {', '.join(stale_list)}")
                if skip_slots:
                    dag_parts.append(f"跳过已验收Flag槽位: flag_index={skip_slots}")
                if reusable_c:
                    dag_parts.append(f"优先重验静态凭据: {', '.join(reusable_c)}")
                if dag_parts:
                    dag_rec_note = "\n- 跨代 DAG 恢复指引: " + " | ".join(dag_parts)
            state.messages.append(
                {
                    "role": "user",
                    "content": (
                        f"{gen_rfc1918_warn}"
                        f"[容器 TTL 轮换/切片恢复通知 gen={state.instance_generation}]\n"
                        f"- 新靶机目标地址: {challenge.target_url or '暂无'}\n"
                        f"- 当前连接信息: {conn_str_r}\n"
                        f"- 当前权威 Flag 进度: {c_cur_r}/{t_cur_r} (仍缺 {r_cur_r})\n"
                        f"- 说明: 原容器已轮换/释放，新容器 /tmp 与内存会话已重置；"
                        f"请使用上述最新地址与连接信息，优先复用持久化脚本目录 (`{scripts_dir_path}`) 已沉淀脚本继续推进。"
                        f"{pivot_note_r}{dag_rec_note}"
                    ),
                }
            )
            self.logger.log_event(
                "continuous_history_preserved",
                challenge_id=challenge.challenge_id,
                data={
                    "generation": state.instance_generation,
                    "messages_count": len(state.messages),
                    "est_tokens": estimate_messages_tokens(state.messages),
                },
            )
        else:
            # Anchor A (Bootstrap Just-in-Time Auto-RAG): injected into volatile runtime (messages[2]), never mutating messages[:2]
            has_rag_headroom = round_deadline is None or (round_deadline - time.monotonic()) > 5.0
            auto_rag_md = (
                await self._run_auto_rag(
                    challenge=challenge,
                    state=state,
                    anchor="bootstrap",
                    recent_outputs=recent_tool_outputs,
                )
                if has_rag_headroom
                else ""
            )
            fresh_msgs = self._call_build_epoch_initial_messages(
                challenge=challenge,
                skill_content=skill_content,
                blackboard_snapshot=self._ensure_clean_blackboard_snapshot(challenge, state),
                experiences_md=experiences_md,
                handoff_summary=state.current_handoff_summary,
                auto_rag_md=auto_rag_md,
                solve_scripts_summary=self._build_solve_scripts_summary(challenge.challenge_id),
            )
            state.messages = self._rebuild_messages_preserving_prefix(state.messages, fresh_msgs)
            state.sessions_used += 1

        all_tool_schemas = self.registry.openai_schemas()
        if self.settings.budget.continuous_enable_on_demand_subagent:
            tool_schemas = all_tool_schemas
        else:
            tool_schemas = [
                s for s in all_tool_schemas if s.get("function", {}).get("name") != "run_subagent"
            ]

        slice_step_cap: int | None
        if effective_schedule_mode == "single_challenge_stream":
            slice_step_cap = max_steps_this_slice
        elif max_steps_this_slice is not None:
            slice_step_cap = max_steps_this_slice
        else:
            slice_step_cap = max(1, int(self.settings.budget.continuous_max_steps_per_slice))

        stagnant_steps_in_slice = 0
        supervisor_reviews_this_slice = 0
        supervisor_consecutive_failures = 0
        consecutive_zero_progress_reviews = 0
        progress_seen_in_slice = False
        no_tool_nudge_count = 0
        early_stop_nudge_count = 0
        continue_nudge_count_in_slice = 0
        last_continue_nudge_progress: tuple[int, int, int] | None = None
        last_continue_nudge_tool_calls: int | None = None
        sole_task_soft_continues = 0
        zero_growth_extensions_used = 0
        slice_state_growth_since_ext = 0
        supervisor_grace_steps = max(
            1, int(getattr(self.settings.budget, "continuous_supervisor_grace_steps", 5) or 5)
        )
        pending_supervisor_eval = False
        pending_supervisor_grace_steps = 0
        rule_out_credit_streak = 0
        rule_out_credits_in_slice = 0
        force_pro_takeover_pending = bool(initial_force_pro_takeover)
        last_status_sync_mono = time.monotonic()
        stagnation_start_mono = time.monotonic()
        observer_invoked_this_cycle = False
        consecutive_conn_errors = 0
        last_hint_poll_step = -999
        redamon_ctrl = RedAmonController()
        prev_growth_snap = self._snapshot_growth_counters(state.blackboard)
        zero_growth_steps_in_slice = 0
        last_step_state_growth = 0
        last_read_context_step = -999

        async def _try_continuous_hot_boost(
            trigger_reason: str,
            *,
            force_bypass_4gate: bool = False,
        ) -> tuple[SolveOutcome | None, bool]:
            """Same-context Hot Boost on tier='fast' gated by all 4 WP-E1 conditions (NEVER rebuilds cold prefix!)."""
            nonlocal steps_executed, round_deadline
            nonlocal stagnant_steps_in_slice, consecutive_zero_progress_reviews
            nonlocal pending_supervisor_eval, pending_supervisor_grace_steps
            nonlocal progress_seen_in_slice, rule_out_credit_streak, zero_growth_steps_in_slice

            if force_bypass_4gate:
                hb_max = max(0, int(getattr(self.settings.budget, "hot_boost_max_per_challenge", 2) or 0))
                hb_cooldown_steps = max(0, int(getattr(self.settings.budget, "hot_boost_cooldown_steps", 20) or 0))
                hb_cooldown_ok = (
                    state.pro_takeover_used == 0
                    or (state.global_step - state.pro_takeover_last_step) >= hb_cooldown_steps
                )
                if not (state.pro_takeover_used < hb_max and hb_cooldown_ok):
                    return None, False
            else:
                gate_ok, gate_reason, gate_info = self._evaluate_hot_boost_gate(
                    challenge=challenge,
                    state=state,
                    zero_growth_steps=zero_growth_steps_in_slice,
                    last_step_state_growth=last_step_state_growth,
                )
                if not gate_ok:
                    self.logger.log_event(
                        "hot_boost_gate_blocked",
                        challenge_id=challenge.challenge_id,
                        data={"trigger": trigger_reason, "reason": gate_reason, **gate_info},
                    )
                    return None, False

            eff_step_tk, _ = self._effective_challenge_budget_caps(state, global_step_limit)
            cstats_tk = self.budget.get_challenge_stats(challenge.challenge_id)
            remaining_steps_tk = max(1, eff_step_tk - cstats_tk.steps_used)
            boost_cap = min(
                max(1, int(getattr(self.settings.budget, "hot_boost_max_steps", 5) or 5)),
                remaining_steps_tk,
            )
            hb_effort = (
                str(getattr(self.settings.budget, "hot_boost_effort", "high") or "high")
                if bool(getattr(self.settings.budget, "hot_boost_effort_switch_enabled", True))
                else str(self.settings.llm.fast_reasoning_effort or "low")
            )

            tk_verified_before = len(state.blackboard.verified_only())
            tk_flags_before = _bb_effective_correct_flags(state.blackboard)
            tk_sessions_before = len(state.blackboard.auth_sessions)
            tk_surfaces_before = len(state.blackboard.attack_surface)
            tk_exploited_before = sum(
                1 for n in state.blackboard.attack_surface.values() if n.status == "exploited"
            )

            state.pro_takeover_used += 1
            state.pro_takeover_last_step = state.global_step
            self._inject_auth_sessions_to_scope(chal_scope, state, challenge.target_url)

            # Same-context Hot Boost: append a short breakthrough directive directly to state.messages
            # (NEVER call _call_build_epoch_initial_messages or rebuild cold prefix!)
            state.messages.append(
                {
                    "role": "user",
                    "content": (
                        f"[Hot Boost 同上下文破局 #{state.pro_takeover_used} | effort={hb_effort}]\n"
                        f"- 触发原因: {trigger_reason}\n"
                        f"- 纪律: 严禁重复已证伪路径；基于当前上下文直接核查关键差异、复用 solve_scripts/ 或切换未测攻击边形成实证突破。\n"
                        f"- 当前黑板快照:\n{self._ensure_clean_blackboard_snapshot(challenge, state)[:1800]}"
                    ),
                }
            )
            self.logger.log_event(
                "continuous_hot_boost_window",
                challenge_id=challenge.challenge_id,
                tier="fast",
                data={
                    "trigger": trigger_reason,
                    "boost_index": state.pro_takeover_used,
                    "max_steps": boost_cap,
                    "reasoning_effort": hb_effort,
                    "global_step": state.global_step,
                },
            )
            boost_steps_ref = [steps_executed]
            state.last_takeover_direction_key = str(trigger_reason or "").strip().lower()
            if state.last_takeover_direction_key and state.last_takeover_direction_key not in state.pro_takeover_directions_used:
                state.pro_takeover_directions_used.append(state.last_takeover_direction_key)
            try:
                solved_tk, tk_status, tk_reason = await self._run_react_window(
                    challenge=challenge,
                    state=state,
                    tier="fast",
                    role="hot_boost",
                    messages=state.messages,
                    max_steps=boost_cap,
                    round_deadline=round_deadline,
                    phase=phase,
                    global_step_limit=global_step_limit,
                    scope_key=f"{scope_key}:hot_boost",
                    ctx=ctx,
                    steps_executed_ref=boost_steps_ref,
                    force_wrapup_on_exhaust=False,
                    reasoning_effort=hb_effort,
                )
                state.last_takeover_exit_abnormal = tk_status in ("circuit_broken",)
            except Exception:
                state.last_takeover_exit_abnormal = True
                raise
            steps_executed = boost_steps_ref[0]
            self._harvest_auth_sessions_from_scope(
                chal_scope, state, challenge.target_url, source_tag="hot_boost"
            )
            if solved_tk:
                return await _finish_solved(tk_reason), True
            if tk_status == "budget_paused":
                return await _finish_unsolved("budget_paused", tk_reason, close_kind="final_close"), False

            tk_verified_grew = len(state.blackboard.verified_only()) > tk_verified_before
            tk_sessions_grew = len(state.blackboard.auth_sessions) > tk_sessions_before
            tk_progressed = (
                tk_verified_grew
                or tk_sessions_grew
                or _bb_effective_correct_flags(state.blackboard) > tk_flags_before
                or sum(1 for n in state.blackboard.attack_surface.values() if n.status == "exploited")
                > tk_exploited_before
                or len(state.blackboard.attack_surface) > tk_surfaces_before
            )
            if (tk_verified_grew or tk_sessions_grew) and not state.promising_bonus_granted:
                state.promising_bonus_granted = True
                self._effective_challenge_budget_caps(state, global_step_limit)

            if tk_status == "step_slice_done":
                ext_tk, next_dl_tk = self._try_extend_slice_in_place(
                    challenge=challenge,
                    state=state,
                    reason=tk_reason,
                    global_step_limit=global_step_limit,
                    has_idle_competitor=has_idle_competitor,
                    has_uncovered_coverage=has_uncovered_coverage,
                    has_progress=tk_progressed or progress_seen_in_slice or state.multi_flag_detected,
                    container_started_mono=state.container_started_mono,
                )
                if ext_tk:
                    round_deadline = next_dl_tk
                else:
                    return await _finish_unsolved("step_slice_done", tk_reason), tk_progressed

            if tk_progressed:
                progress_seen_in_slice = True
                stagnant_steps_in_slice = 0
                consecutive_zero_progress_reviews = 0
                pending_supervisor_eval = False
                pending_supervisor_grace_steps = 0
                rule_out_credit_streak = 0
                state.stagnant_rounds = 0
                recent_tool_calls.clear()
                # Append refreshed blackboard note to tail without mutating messages[:2]
                state.messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"[Pro 接管破局完成 #{state.pro_takeover_used}] 已取得新进展并沉淀到黑板，"
                            f"请基于最新黑板状态继续推进：\n{self._ensure_clean_blackboard_snapshot(challenge, state)}"
                        ),
                    }
                )
            self._save_checkpoint(state)
            return None, tk_progressed

        def _try_sole_task_inplace_continue(yield_reason: str) -> bool:
            """Bounded in-place continuation when no idle competitor exists; NEVER resets stagnation counters (WP-B)."""
            nonlocal sole_task_soft_continues, zero_growth_extensions_used, slice_state_growth_since_ext
            nonlocal round_deadline, no_tool_nudge_count, early_stop_nudge_count
            if (
                has_idle_competitor is None
                or has_idle_competitor()
                or sole_task_soft_continues >= 2
            ):
                return False
            had_growth = slice_state_growth_since_ext > 0
            ext_ok, ext_dl = self._try_extend_slice_in_place(
                challenge=challenge,
                state=state,
                reason=yield_reason,
                global_step_limit=global_step_limit,
                has_idle_competitor=has_idle_competitor,
                has_uncovered_coverage=has_uncovered_coverage,
                has_progress=had_growth,
                container_started_mono=state.container_started_mono,
                state_growth_since_last_ext=slice_state_growth_since_ext,
                zero_growth_extensions_used=zero_growth_extensions_used,
            )
            if not ext_ok:
                return False
            sole_task_soft_continues += 1
            if not had_growth:
                zero_growth_extensions_used += 1
            slice_state_growth_since_ext = 0
            if ext_dl is not None:
                round_deadline = ext_dl
            no_tool_nudge_count = 0
            early_stop_nudge_count = 0
            # WP-B invariant: NEVER clear consecutive_zero_progress_reviews or stagnant_steps_in_slice!
            recent_tool_calls.clear()
            active_lids = {
                getattr(ls, "direction_key", "")
                for ls in self.lease_manager.active_leases(challenge.challenge_id)
            } | {
                getattr(ls, "lease_id", "")
                for ls in self.lease_manager.active_leases(challenge.challenge_id)
            }
            alt_f = state.blackboard.next_executable_frontiers(top_k=2, active_lease_ids=active_lids)
            alt_hint = ""
            if alt_f:
                alt_hint = "\n推荐替代 Frontier:\n" + "\n".join(
                    f"- [{f.frontier_id}] ({f.kind}) {f.target} | {f.action_hint}" for f in alt_f
                )
            state.messages.append(
                {
                    "role": "user",
                    "content": (
                        f"[原地续跑 #{sole_task_soft_continues}] 当前无其他待切入竞争题目且容器 TTL 充足，"
                        "避免无意义销毁重建容器。请切换全新 Frontier/视角继续推进。"
                        + alt_hint
                    ),
                }
            )
            self._save_checkpoint(state)
            return True

        while True:
            eff_step_cap, eff_cost_mult = self._effective_challenge_budget_caps(state, global_step_limit)

            # 0. A1 Freeze-thaw jump & 30s / 3-conn-error platform status preemption
            expired_now, round_deadline, last_status_sync_mono = await self._check_platform_status_and_freeze(
                challenge=challenge,
                state=state,
                effective_schedule_mode=effective_schedule_mode,
                last_sync_mono=last_status_sync_mono,
                consecutive_conn_errors=consecutive_conn_errors,
                round_deadline=round_deadline,
            )
            if expired_now:
                try:
                    solved_exp, guard_msg_exp = await asyncio.wait_for(
                        self._run_pre_close_pending_flag_guard(
                            challenge=challenge,
                            state=state,
                            recent_outputs=recent_tool_outputs,
                            global_step_limit=global_step_limit,
                            source_tag="continuous_expiry_guard",
                        ),
                        timeout=4.0,
                    )
                    if solved_exp:
                        return await _finish_solved(guard_msg_exp)
                except Exception as exc_exp:
                    self.logger.log_event(
                        "pre_close_flag_guard_expiry_warn",
                        challenge_id=challenge.challenge_id,
                        data={"error": f"{type(exc_exp).__name__}: {str(exc_exp)[:160]}"},
                    )
                self._save_checkpoint(state)
                return await _finish_unsolved(
                    "step_slice_done",
                    "platform_challenge_expired",
                    close_kind="ttl_renewal",
                )

            # 1. Container TTL guard & round deadline check (disabled in stream mode when configured)
            ttl_guard = float(self.settings.budget.container_ttl_guard_sec or 0.0)
            if (
                self._ttl_guard_enabled(effective_schedule_mode)
                and ttl_guard > 0
                and state.container_started_mono is not None
            ):
                rem_ttl = (state.container_started_mono + ttl_guard) - time.monotonic()
                if rem_ttl <= 60.0:
                    self.logger.log_event(
                        "container_ttl_guard_yield",
                        challenge_id=challenge.challenge_id,
                        data={"remaining_ttl_sec": round(rem_ttl, 1), "solver_mode": "continuous"},
                    )
                    return await _finish_unsolved(
                        "step_slice_done",
                        "container_ttl_guard_yield",
                        close_kind="ttl_renewal",
                    )

            if round_deadline is not None and (round_deadline - time.monotonic()) <= 2.0:
                had_growth_dl = slice_state_growth_since_ext > 0
                extended, next_dl = self._try_extend_slice_in_place(
                    challenge=challenge,
                    state=state,
                    reason="round_time_budget_reached",
                    global_step_limit=global_step_limit,
                    has_idle_competitor=has_idle_competitor,
                    has_uncovered_coverage=has_uncovered_coverage,
                    has_progress=had_growth_dl,
                    container_started_mono=state.container_started_mono,
                    state_growth_since_last_ext=slice_state_growth_since_ext,
                    zero_growth_extensions_used=zero_growth_extensions_used,
                )
                if extended:
                    if not had_growth_dl:
                        zero_growth_extensions_used += 1
                    slice_state_growth_since_ext = 0
                    round_deadline = next_dl
                else:
                    return await _finish_unsolved("step_slice_done", "round_time_budget_reached")

            # 2. Slice step limit check (with TTL-safe in-place extension if no competitor or active progress)
            if slice_step_cap is not None and steps_executed >= slice_step_cap:
                had_growth_sl = slice_state_growth_since_ext > 0
                extended, next_dl = self._try_extend_slice_in_place(
                    challenge=challenge,
                    state=state,
                    reason=f"continuous_slice_limit ({steps_executed})",
                    global_step_limit=global_step_limit,
                    has_idle_competitor=has_idle_competitor,
                    has_uncovered_coverage=has_uncovered_coverage,
                    has_progress=had_growth_sl,
                    container_started_mono=state.container_started_mono,
                    state_growth_since_last_ext=slice_state_growth_since_ext,
                    zero_growth_extensions_used=zero_growth_extensions_used,
                )
                if extended:
                    if not had_growth_sl:
                        zero_growth_extensions_used += 1
                    slice_state_growth_since_ext = 0
                    slice_step_cap = steps_executed + max(10, int(self.settings.budget.continuous_max_steps_per_slice // 2))
                    if next_dl is not None:
                        round_deadline = next_dl
                else:
                    return await _finish_unsolved(
                        "step_slice_done", f"continuous_slice_limit_reached ({steps_executed})"
                    )

            # 3. Challenge & global budget check (with P0-2 frozen-schema grace wrap-up on step limit)
            can_go, budget_reason = self.budget.can_continue_challenge(
                challenge.challenge_id,
                self.settings.budget,
                step_limit_override=eff_step_cap,
                cost_limit_multiplier=eff_cost_mult,
            )
            if not can_go:
                grace_status, grace_msg = await self._run_frozen_schema_grace_wrapup(
                    challenge=challenge,
                    state=state,
                    budget_reason=budget_reason,
                    eff_cost_mult=eff_cost_mult,
                    global_step_limit=global_step_limit,
                    messages=state.messages,
                    tool_schemas=tool_schemas,
                    round_deadline=round_deadline,
                    scope_key=scope_key,
                    ctx=ctx,
                    skill_content=skill_content,
                )
                if grace_status == "solved":
                    return await _finish_solved(grace_msg)
                if grace_status == "bonus_granted":
                    continue
                return await _finish_unsolved("budget_paused", budget_reason, close_kind="final_close")

            # 3.5 P0-3: Revive-triggered initial Pro Takeover entry window
            if force_pro_takeover_pending:
                force_pro_takeover_pending = False
                tk_outcome, _tk_prog = await _try_continuous_hot_boost(
                    "initial_force_hot_boost", force_bypass_4gate=True
                )
                if tk_outcome is not None:
                    return tk_outcome
                eff_step_cap, eff_cost_mult = self._effective_challenge_budget_caps(state, global_step_limit)
                can_go_post_tk, budget_reason_post_tk = self.budget.can_continue_challenge(
                    challenge.challenge_id,
                    self.settings.budget,
                    step_limit_override=eff_step_cap,
                    cost_limit_multiplier=eff_cost_mult,
                )
                if not can_go_post_tk:
                    return await _finish_unsolved(
                        "budget_paused", budget_reason_post_tk, close_kind="final_close"
                    )

            # 4. Lossless observation masking ONLY at/above obs_mask_trigger_tokens (140k) & after TSG ingest (WP-E2)
            ctx_thr_cont = _resolve_context_thresholds(self.settings, "fast")
            _arch_id, _masked_cont = self._compact_context_with_mask_first(
                state.messages,
                scope_key=f"{chal_scope}::continuous",
                challenge_id=challenge.challenge_id,
                max_est_tokens=ctx_thr_cont["archive_max_tokens"],
                low_watermark_tokens=ctx_thr_cont["low_watermark_tokens"],
                keep_recent_turns=ctx_thr_cont["keep_recent_turns"],
                mask_trigger_tokens=ctx_thr_cont.get("obs_mask_trigger_tokens"),
                tsg_ingested=True,
                state=state,
            )
            if _arch_id is not None or _masked_cont > 0:
                state.last_prompt_tokens = estimate_messages_tokens(state.messages)
            effective_chap_tokens = (
                estimate_messages_tokens(state.messages)
                if (_arch_id is not None or _masked_cont > 0)
                else state.last_prompt_tokens
            )
            if (
                effective_chap_tokens >= ctx_thr_cont["chap_token_threshold"]
                and len(state.messages) > 3
            ):
                report = await self.handoff_mgr.create_handoff(
                    epoch=state.chap_epoch,
                    reason=f"continuous_token_threshold ({effective_chap_tokens})",
                    blackboard=state.blackboard,
                    recent_messages=state.messages,
                    current_step=state.global_step,
                    llm_router=self.llm_router,
                    budget=self.budget,
                    logger=self.logger,
                    from_seq=state.handoff_covered_step,
                    through_seq=state.global_step,
                    scope_key=f"{scope_key}:chap",
                    evidence_store=self.evidence_store,
                )
                state.current_handoff_summary = report.summary_text
                state.handoff_covered_step = state.global_step
                state.chap_epoch += 1
                state.steps_in_epoch = 0
                state.last_prompt_tokens = 0
                state.sessions_used += 1
                fresh_chap_msgs = self._call_build_epoch_initial_messages(
                    challenge=challenge,
                    skill_content=skill_content,
                    blackboard_snapshot=self._ensure_clean_blackboard_snapshot(challenge, state),
                    experiences_md=self._retrieve_experiences_md(challenge, state.blackboard),
                    handoff_summary=state.current_handoff_summary,
                    solve_scripts_summary=self._build_solve_scripts_summary(challenge.challenge_id),
                )
                state.messages = self._rebuild_messages_preserving_prefix(state.messages, fresh_chap_msgs)
                self.logger.log_event(
                    "chap_handoff",
                    challenge_id=challenge.challenge_id,
                    data={"epoch": state.chap_epoch, "solver_mode": "continuous"},
                )

            # 4.5 A4 Finals human guidance poll BEFORE LLM call (so even no-tool turns never drop guidance)
            pre_injected_msg = await self._safe_poll_injected_message(
                state=state, challenge_id=challenge.challenge_id
            )
            if pre_injected_msg:
                _append_user_message_folding(
                    state.messages, f"[Human Guidance]: {pre_injected_msg}"
                )

            # 4.55 M2 Inject completed async background job digests cleanly at step boundary (F-03 scrubbed)
            try:
                _job_reg = getattr(_tools_base_mod, "SHARED_ASYNC_JOB_REGISTRY", None)
                _pop_fn = getattr(_job_reg, "pop_completed_digests", None) if _job_reg is not None else None
                if callable(_pop_fn):
                    _job_digests = list(_pop_fn(chal_scope) or ())
                    _active_tscope = _tools_base_mod.get_active_tool_scope()
                    if _active_tscope and _active_tscope != chal_scope:
                        _job_digests.extend(list(_pop_fn(_active_tscope) or ()))
                    if _job_digests:
                        _digest_lines: list[str] = []
                        for d in _job_digests:
                            if isinstance(d, dict):
                                _raw_tail = str(d.get("tail_digest") or "")[:300]
                                if self.broker is not None:
                                    _raw_tail = str(
                                        self.broker.scrub_secrets(
                                            _raw_tail, challenge_id=challenge.challenge_id
                                        )
                                    )
                                _digest_lines.append(
                                    f"job_id={d.get('job_id')} proc_uri={d.get('proc_uri')} "
                                    f"status={d.get('status')} exit_code={d.get('exit_code')} "
                                    f"log_path={d.get('log_path')} tail_digest={_raw_tail}"
                                )
                            elif str(d or "").strip():
                                _digest_lines.append(str(d))
                        if _digest_lines:
                            _bg_block = (
                                "[后台异步任务完成摘要]\n"
                                + "\n".join(f"- {ln}" for ln in _digest_lines)
                            )
                            if self.broker is not None:
                                _bg_block = str(
                                    self.broker.scrub_secrets(
                                        _bg_block, challenge_id=challenge.challenge_id
                                    )
                                )
                            _append_user_message_folding(state.messages, _bg_block)
            except Exception:
                pass

            # 4.6 A4 Dynamic in-game Hint Chest evaluation in continuous mode (0-HTTP when HINT_MODE=disabled)
            cstats_hint = self.budget.get_challenge_stats(challenge.challenge_id)
            if (
                self.settings.hint_mode != "disabled"
                and not self._has_platform_unlocked_hint(state.blackboard)
                and cstats_hint.stagnant_steps >= self.settings.budget.hint_stagnant_steps
                and (state.global_step - last_hint_poll_step) >= 2
            ):
                last_hint_poll_step = state.global_step
                try:
                    hint_ok_c, hint_ctx_c = await self._maybe_evaluate_hint(
                        challenge=challenge,
                        state=state,
                        phase=phase,
                        macro_stage=macro_stage,
                        schedule_mode=effective_schedule_mode,
                        solved_challenges_count=solved_challenges_count,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    hint_ok_c, hint_ctx_c = False, None
                    self.logger.log_event(
                        "hint_eval_warning",
                        challenge_id=challenge.challenge_id,
                        data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
                    )
                if hint_ok_c:
                    try:
                        hint_text_c = await self.adapter.unlock_hint(challenge.challenge_id)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        hint_text_c = ""
                        self.logger.log_event(
                            "hint_unlock_error",
                            challenge_id=challenge.challenge_id,
                            data={"global_step": state.global_step, "error": f"{type(exc).__name__}: {str(exc)[:180]}"},
                        )
                    if hint_text_c:
                        if hint_text_c not in state.blackboard.unlocked_hints:
                            state.blackboard.unlocked_hints.append(hint_text_c)
                        state.messages.append(
                            {"role": "user", "content": f"[Unlocked Platform Hint]: {hint_text_c}"}
                        )
                        stagnant_steps_in_slice = 0
                        self.logger.log_event(
                            "hint_unlocked_continuous",
                            challenge_id=challenge.challenge_id,
                            data={
                                "global_step": state.global_step,
                                "reason": (
                                    hint_ctx_c["decision"].reason
                                    if isinstance(hint_ctx_c, dict) and hint_ctx_c.get("decision")
                                    else ""
                                ),
                            },
                        )
                        self._save_checkpoint(state)

            # 5. Main Fast (Flash) ReAct turn
            t0 = time.monotonic()
            state.global_step += 1
            state.steps_in_epoch += 1
            steps_executed += 1
            ctx.current_step = state.global_step
            ctx.blackboard_progressed = False
            ctx.rule_out_recorded = False
            ctx.failed_flag_submits_this_turn = 0
            ctx.solved_result = None

            resp, used_tier, call_cost = await self._chat_with_pro_fallback(
                tier="fast",
                messages=state.messages,
                tools=tool_schemas,
                challenge_id=challenge.challenge_id,
                scope_key=f"{scope_key}:continuous:e{state.chap_epoch}",
                role="solver",
                record_payload=True,
            )
            state.last_prompt_tokens = resp.usage.prompt_tokens
            self.logger.log_event(
                "continuous_llm_call",
                challenge_id=challenge.challenge_id,
                model=resp.model,
                tier=used_tier,
                usage={
                    "prompt_tokens": resp.usage.prompt_tokens if resp.input_known else None,
                    "cached_tokens": resp.usage.cached_tokens if resp.cache_known else None,
                    "completion_tokens": resp.usage.completion_tokens if resp.output_known else None,
                    "usage_known": resp.usage_known,
                    "cost_usd": call_cost if resp.usage_known else None,
                },
                data={
                    "global_step": state.global_step,
                    "steps_executed": steps_executed,
                    "tools": [tc.name for tc in resp.tool_calls],
                },
            )
            state.messages.append(resp.raw_assistant_message)
            injected_msg = await self._safe_poll_injected_message(
                state=state, challenge_id=challenge.challenge_id
            )

            if not resp.tool_calls:
                if injected_msg:
                    _append_user_message_folding(
                        state.messages, f"[Human Guidance]: {injected_msg}"
                    )
                # P0-6: NEVER append model plain-text resp.content into recent_tool_outputs
                self.budget.record_step(
                    challenge.challenge_id,
                    made_progress=ctx.blackboard_progressed,
                    step_elapsed_sec=max(0.001, time.monotonic() - t0),
                )
                # Always run Pre-Close Pending Flag Guard before accepting a no-tool stop
                solved_guard, guard_msg = await self._run_pre_close_pending_flag_guard(
                    challenge=challenge,
                    state=state,
                    recent_outputs=recent_tool_outputs,
                    global_step_limit=global_step_limit,
                    source_tag="continuous_no_tool_guard",
                )
                if solved_guard:
                    return await _finish_solved(guard_msg)

                # P0-4 / N-6③: Share a SINGLE combined nudge cap (<= 3) across early-stop & no-tool nudges
                total_no_tool_nudges = early_stop_nudge_count + no_tool_nudge_count
                if total_no_tool_nudges < 3 and self._should_intercept_early_stop(
                    challenge=challenge,
                    state=state,
                    eff_step_cap=eff_step_cap,
                    eff_cost_mult=eff_cost_mult,
                    trigger="continuous_no_tool_stop",
                ):
                    stagnant_steps_in_slice += 1
                    early_stop_nudge_count += 1
                    _append_user_message_folding(
                        state.messages,
                        (
                            "[最低投入护栏] 当前尚未达到最低有效探索步数且仍有充足时间与预算，禁止提前放弃。"
                            "请立即切换新的攻击面/入口、调用工具获取实证输出或将已发现候选 Flag 调用 submit_flag 验证。"
                        ),
                    )
                    self._save_checkpoint(state)
                    continue

                if (early_stop_nudge_count + no_tool_nudge_count) < 3 and continue_nudge_count_in_slice < 2:
                    cur_cont_snap = (
                        sum(
                            len(getattr(f, "evidence_refs", None) or ())
                            for f in state.blackboard.verified_only()
                        ),
                        len(state.blackboard.attack_surface)
                        + len(getattr(state.blackboard, "found_credentials", None) or ()),
                        _bb_effective_correct_flags(state.blackboard),
                    )
                    zero_delta_since_prev = (
                        last_continue_nudge_progress is not None
                        and last_continue_nudge_tool_calls is not None
                        and tool_calls_in_slice > last_continue_nudge_tool_calls
                        and cur_cont_snap[0] <= last_continue_nudge_progress[0]
                        and cur_cont_snap[1] <= last_continue_nudge_progress[1]
                        and cur_cont_snap[2] <= last_continue_nudge_progress[2]
                    )
                    if not zero_delta_since_prev:
                        continue_nudge_count_in_slice += 1
                        last_continue_nudge_progress = cur_cont_snap
                        last_continue_nudge_tool_calls = tool_calls_in_slice
                        no_tool_nudge_count += 1
                        total_nudges_disp = early_stop_nudge_count + no_tool_nudge_count
                        stagnant_steps_in_slice += 1
                        mode_tag = (
                            "[单题流式继续深挖]"
                            if effective_schedule_mode == "single_challenge_stream"
                            else "[继续实证推进]"
                        )
                        _append_user_message_folding(
                            state.messages,
                            (
                                f"{mode_tag} 禁止提前无工具停止（第 {total_nudges_disp}/3 次提醒），"
                                "请重新审视黑板线索并换路调用工具继续推进。"
                            ),
                        )
                        self._save_checkpoint(state)
                        continue

                if _try_sole_task_inplace_continue("continuous_model_stopped"):
                    continue
                return await _finish_unsolved(
                    "step_slice_done", "continuous_model_stopped", close_kind="no_tool_stop"
                )

            no_tool_nudge_count = 0
            early_stop_nudge_count = 0
            verified_before = len(state.blackboard.verified_only())
            sessions_before = len(state.blackboard.auth_sessions)
            flags_before = _bb_effective_correct_flags(state.blackboard)
            step_sigs: list[tuple[str, str]] = []
            session_tool_ran = False

            async def _exec_one_cont(_pos: int, tc_item: Any) -> ToolResult:
                tool = self.registry.get(tc_item.name)
                if tool is None:
                    return ToolResult(
                        ok=False,
                        summary=f"Unknown tool '{tc_item.name}'.",
                        error=f"unknown_tool:{tc_item.name}",
                    )
                return await tool.safe_execute(log_dir=self.settings.logs_dir, **tc_item.arguments)

            _cont_parallel = max(1, int(getattr(self.settings.budget, "tool_parallelism", 1) or 1))
            cont_results, cont_wait_ms = await execute_tool_calls_two_phase(
                resp.tool_calls,
                _exec_one_cont,
                max_parallel=_cont_parallel,
            )
            tool_calls_in_slice += len(resp.tool_calls)
            if hasattr(self.budget, "record_tool_telemetry"):
                self.budget.record_tool_telemetry(
                    challenge.challenge_id, len(resp.tool_calls), cont_wait_ms
                )

            # Phase 2: strictly serial ordered post-processing
            for idx, tc in enumerate(resp.tool_calls):
                if tc.name in ("http_client", "browser_inspect"):
                    session_tool_ran = True
                result = cont_results[idx]
                norm_sig = normalize_tool_call_signature(tc.name, tc.arguments)
                step_sigs.append((tc.name, norm_sig))
                # WP-E2: Track read_context calls & exact reruns of previously masked commands
                obs_bucket = self._obs_telemetry_bucket(challenge.challenge_id)
                if tc.name == "read_context":
                    state.read_context_calls += 1
                    obs_bucket["read_context_calls"] += 1
                    last_read_context_step = state.global_step
                else:
                    full_sig = f"{tc.name}:{norm_sig}"
                    masked_sig_set = self._masked_tool_sigs_by_cid.get(challenge.challenge_id, set())
                    if full_sig in masked_sig_set or full_sig in state.masked_tool_signatures:
                        state.masked_command_rerun_count += 1
                        obs_bucket["masked_command_rerun_count"] += 1
                if result.full_log_path and tc.name != "search_docs":
                    state.blackboard.add_artifact(result.full_log_path)
                reach_status = self._classify_target_reachability(tc.name, result)
                if reach_status == "reachable":
                    state.target_ever_reachable = True
                    state.consecutive_target_unreachable = 0
                    state.first_unreachable_step = -1
                    state.last_unreachable_step = -1
                    consecutive_conn_errors = 0
                    target_health.record_outcome(status_code=200, ok=True)
                elif reach_status == "unreachable":
                    consecutive_conn_errors += 1
                    target_health.record_outcome(error=str(result.error or result.summary[:80]), ok=False)
                    if state.target_ever_reachable:
                        state.consecutive_target_unreachable += 1
                        if state.first_unreachable_step < 0:
                            state.first_unreachable_step = state.global_step
                        state.last_unreachable_step = state.global_step
                elif tc.name in ("http_client", "batch_probe", "browser_inspect", "agent_prober"):
                    st_m = re.search(r"\bHTTP\s+(\d{3})\b|\bstatus[=:\s]+(\d{3})\b", result.summary or "", re.IGNORECASE)
                    st_code = int(st_m.group(1) or st_m.group(2)) if st_m else None
                    target_health.record_outcome(status_code=st_code, error=result.error, ok=result.ok)
                # P0-3 / P0-6: Exclude meta/control tools from recent_tool_outputs
                if tc.name not in _RECENT_OUTPUT_EXCLUDED_TOOLS and result.summary:
                    recent_tool_outputs.append(result.summary[:400])
                    if len(recent_tool_outputs) > 16:
                        recent_tool_outputs = recent_tool_outputs[-16:]
                diag_hint = self._apply_tool_diagnostic_lifts(
                    tc_name=tc.name,
                    tc_args=tc.arguments,
                    result=result,
                    state=state,
                    challenge_id=challenge.challenge_id,
                )
                scrubbed_summary_c, guard_note_c = self._ingest_and_scrub_tool_output(
                    challenge=challenge,
                    state=state,
                    tc_name=tc.name,
                    tc_args=tc.arguments,
                    result=result,
                )
                content = _wrap_untrusted_tool_output(
                    tc.name, scrubbed_summary_c, nonce=self.prompt_fence_nonce
                )
                if result.full_log_path and result.full_log_path not in scrubbed_summary_c:
                    content += f"\n[full_log_path={result.full_log_path}]"
                if diag_hint:
                    content += diag_hint
                if guard_note_c:
                    content += guard_note_c
                if idx == len(resp.tool_calls) - 1:
                    rem_sec_c = (
                        int(max(0.0, round_deadline - time.monotonic()))
                        if round_deadline is not None
                        else -1
                    )
                    correct_flags_disp = _bb_effective_correct_flags(state.blackboard)
                    total_flags_disp = _bb_effective_total_flags(state.blackboard, challenge.total_flags)
                    content += (
                        f"\n[连续态状态: 步 {steps_executed}/{slice_step_cap or '∞'} "
                        f"| 剩余时间: {rem_sec_c}s | 已验证Facts: {len(state.blackboard.verified_only())} "
                        f"| 已得Flag: {correct_flags_disp}/{total_flags_disp}]"
                    )
                    if target_health.is_degraded():
                        content += (
                            f"\n[TargetHealth: degraded | backoff={target_health.backoff_sec():.1f}s "
                            f"| subagent_conc={target_health.allowed_subagent_concurrency()}]"
                        )
                    if injected_msg:
                        content += f"\n[Human Guidance]: {injected_msg}"
                state.messages.append({"role": "tool", "tool_call_id": tc.id, "content": content})

            if session_tool_ran:
                self._harvest_auth_sessions_from_scope(
                    chal_scope, state, challenge.target_url, source_tag="continuous"
                )

            # A4: 4-layer hard-locked single paid environment reset check
            if state.target_ever_reachable and state.consecutive_target_unreachable >= 5:
                reset_chal = await self._maybe_guarded_reset_challenge(
                    challenge=challenge,
                    state=state,
                    round_deadline=round_deadline,
                    scope_key=scope_key,
                    messages=state.messages,
                )
                if reset_chal is not None:
                    challenge = reset_chal
                    chal_scope = f"{challenge.challenge_id}::gen={state.instance_generation}"
                    consecutive_conn_errors = 0

            if ctx.multi_flag_detected:
                state.multi_flag_detected = True
                eff_step_cap, eff_cost_mult = self._effective_challenge_budget_caps(state, global_step_limit)

            verified_grew = len(state.blackboard.verified_only()) > verified_before
            sessions_grew = len(state.blackboard.auth_sessions) > sessions_before
            flags_grew = _bb_effective_correct_flags(state.blackboard) > flags_before
            curr_growth_snap = self._snapshot_growth_counters(state.blackboard)
            step_state_growth = self._compute_state_growth(prev_growth_snap, curr_growth_snap)
            prev_growth_snap = curr_growth_snap
            last_step_state_growth = step_state_growth
            if step_state_growth > 0:
                slice_state_growth_since_ext += step_state_growth
                zero_growth_extensions_used = 0
                zero_growth_steps_in_slice = 0
            else:
                zero_growth_steps_in_slice += 1
            # WP-E2: Credit post-read_context new evidence when a read_context call yields growth/facts within 2 steps
            if (step_state_growth > 0 or verified_grew) and 0 <= (state.global_step - last_read_context_step) <= 2:
                state.post_read_new_evidence += 1
                self._obs_telemetry_bucket(challenge.challenge_id)["post_read_new_evidence"] += 1
                last_read_context_step = -999
            if step_sigs:
                probe_sig_str = " ".join(f"{t}:{s}" for t, s in step_sigs)
                is_novel_p, max_sim_p = redamon_ctrl.check_probe_novelty(probe_sig_str)
                first_tc = resp.tool_calls[0]
                axis_key_p = self._build_normalized_axis_key(
                    first_tc.name,
                    first_tc.arguments,
                    default_target_url=challenge.target_url or "",
                )
                axis_locked, axis_reason = redamon_ctrl.record_axis_step(
                    axis_key_p, state_growth=step_state_growth
                )
                if (not is_novel_p) or axis_locked:
                    active_lids_r = {
                        getattr(ls, "direction_key", "")
                        for ls in self.lease_manager.active_leases(challenge.challenge_id)
                    } | {
                        getattr(ls, "lease_id", "")
                        for ls in self.lease_manager.active_leases(challenge.challenge_id)
                    }
                    alt_frontiers = state.blackboard.next_executable_frontiers(
                        top_k=2, active_lease_ids=active_lids_r
                    )
                    self.logger.log_event(
                        "redamon_anti_anchoring_triggered",
                        challenge_id=challenge.challenge_id,
                        data={
                            "novel": is_novel_p,
                            "max_jaccard": round(max_sim_p, 3),
                            "axis_key": axis_key_p,
                            "axis_locked": axis_locked,
                            "axis_reason": axis_reason,
                            "state_growth": step_state_growth,
                            "alt_frontiers": [f.frontier_id for f in alt_frontiers],
                        },
                    )
                    alt_block = ""
                    if alt_frontiers:
                        alt_block = "\n可执行替代 Frontier:\n" + "\n".join(
                            f"- [{f.frontier_id}] ({f.kind}, score={f.score:.2f}) target={f.target} | action={f.action_hint} | oracle={f.oracle}"
                            for f in alt_frontiers
                        )
                    _append_user_message_folding(
                        state.messages,
                        f"[RedAmon 反锚定纠偏] 检测到重复探测或轴锁定({axis_reason}, jaccard={max_sim_p:.2f})，"
                        "请立即切换到尚未探索的攻击面/凭证/端口/参数轴，严禁在零增长方向原地重复！"
                        + alt_block,
                    )

            # P0-2: Activate promising_bonus_granted on continuous verified_only() / auth_sessions breakthrough
            if (verified_grew or sessions_grew) and not state.promising_bonus_granted:
                state.promising_bonus_granted = True
                eff_step_cap, eff_cost_mult = self._effective_challenge_budget_caps(state, global_step_limit)

            made_progress = (
                ctx.blackboard_progressed
                or verified_grew
                or sessions_grew
                or flags_grew
                or (ctx.solved_result is not None and _is_new_flag_accepted(ctx.solved_result))
            )
            self.budget.record_step(
                challenge.challenge_id,
                made_progress=made_progress,
                step_elapsed_sec=max(0.001, time.monotonic() - t0),
            )
            if ctx.solved_result is not None and ctx.solved_result.challenge_completed:
                return await _finish_solved(ctx.solved_result.message)

            # WP-C: Campaign Controller — automatically dispatch 2-3 independent foothold parallel branches
            camp_ran, camp_solved, camp_msg, camp_growth = await self._maybe_run_campaign_parallel_wave(
                challenge=challenge,
                state=state,
                skill_content=skill_content,
                experiences_md=experiences_md,
                round_deadline=round_deadline,
                global_step_limit=global_step_limit,
                ctx=ctx,
                solver_mode_tag="continuous",
                append_to_messages=True,
            )
            if camp_solved:
                return await _finish_solved(camp_msg)
            if camp_ran:
                prev_growth_snap = self._snapshot_growth_counters(state.blackboard)
                if camp_growth > 0:
                    slice_state_growth_since_ext += camp_growth
                    zero_growth_extensions_used = 0
                    zero_growth_steps_in_slice = 0
                    made_progress = True

            # WP-E1: Adaptive Observer high + 4-condition Hot Boost trigger on sustained zero growth
            _hb_zg_trig = max(1, int(getattr(self.settings.budget, "hot_boost_zero_growth_trigger", 8) or 8))
            if zero_growth_steps_in_slice >= _hb_zg_trig and last_step_state_growth == 0:
                if not state.observer_alt_hypotheses and not observer_invoked_this_cycle:
                    observer_invoked_this_cycle = True
                    try:
                        _zg_hyps = await self.run_adversarial_observer(
                            challenge=challenge,
                            state=state,
                            scope_key=scope_key,
                        )
                        if _zg_hyps:
                            _append_user_message_folding(
                                state.messages,
                                "[对抗观察员·零历史新假设]\n" + "\n".join(f"- {h}" for h in _zg_hyps),
                            )
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass
                tk_zg_out, tk_zg_prog = await _try_continuous_hot_boost("zero_growth_4gate_trigger")
                if tk_zg_out is not None:
                    return tk_zg_out
                if tk_zg_prog:
                    zero_growth_steps_in_slice = 0
                    continue

            if made_progress:
                progress_seen_in_slice = True
                stagnant_steps_in_slice = 0
                stagnation_start_mono = time.monotonic()
                observer_invoked_this_cycle = False
                consecutive_zero_progress_reviews = 0
                pending_supervisor_eval = False
                pending_supervisor_grace_steps = 0
                rule_out_credit_streak = 0
                state.stagnant_rounds = 0
            else:
                # M6 zero-history adversarial observer when wall-clock stagnation exceeds observer_stagnation_sec
                _obs_sec = float(
                    getattr(self.settings.budget, "observer_stagnation_sec", 480.0) or 480.0
                )
                _stag_wall_sec = time.monotonic() - stagnation_start_mono
                if (
                    _obs_sec > 0.0
                    and not observer_invoked_this_cycle
                    and _stag_wall_sec >= _obs_sec
                ):
                    observer_invoked_this_cycle = True
                    try:
                        _new_hyps = await self.run_adversarial_observer(
                            challenge=challenge,
                            state=state,
                            scope_key=scope_key,
                        )
                        if _new_hyps:
                            _append_user_message_folding(
                                state.messages,
                                "[对抗观察员·零历史新假设]\n"
                                + "\n".join(f"- {h}" for h in _new_hyps),
                            )
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass

                # M3 Park & Revive when solo/single-branch challenge stagnates >= solo_branch_park_sec
                _park_sec = float(
                    getattr(self.settings.budget, "solo_branch_park_sec", 600.0) or 600.0
                )
                if _park_sec > 0.0 and _stag_wall_sec >= _park_sec:
                    self._park_and_revive_solo_branch(
                        challenge=challenge,
                        state=state,
                        branch_id=f"continuous:e{state.chap_epoch}:s{state.global_step}",
                        reason=f"stagnant_{int(_stag_wall_sec)}s",
                        skill_content=skill_content,
                        experiences_md=experiences_md,
                    )
                    stagnation_start_mono = time.monotonic()
                    observer_invoked_this_cycle = False
                # P0-1: Partial anti-stagnation signal for legitimate update_blackboard(entry_type="rule_out")
                # Bounded (<=2 consecutive, <=4 per slice) so pure rule_out spam still converges.
                if ctx.rule_out_recorded and rule_out_credit_streak < 2 and rule_out_credits_in_slice < 4:
                    rule_out_credit_streak += 1
                    rule_out_credits_in_slice += 1
                else:
                    if not ctx.rule_out_recorded:
                        rule_out_credit_streak = 0
                    stagnant_steps_in_slice += 1

                if pending_supervisor_eval:
                    pending_supervisor_grace_steps += 1
                    if pending_supervisor_grace_steps >= supervisor_grace_steps:
                        consecutive_zero_progress_reviews += 1
                        pending_supervisor_eval = False
                        pending_supervisor_grace_steps = 0

            for t_n, t_sig in step_sigs:
                recent_tool_calls.append((t_n, t_sig, made_progress))
            if len(recent_tool_calls) > 24:
                recent_tool_calls = recent_tool_calls[-24:]

            # Module 6.3: Deterministic repetitive dead-end detector
            is_looping, loop_desc = detect_repetitive_tool_loop(recent_tool_calls, threshold=4)
            if is_looping:
                self.logger.log_event(
                    "repetitive_tool_loop_detected",
                    challenge_id=challenge.challenge_id,
                    data={"solver_mode": "continuous", "detail": loop_desc, "step": state.global_step},
                )
                loop_rag_md = await self._run_auto_rag(
                    challenge=challenge,
                    state=state,
                    anchor="supervisor",
                    recent_outputs=recent_tool_outputs,
                )
                loop_msg = (
                    f"[防死循环护栏] 检测到重复无增量循环（{loop_desc}），"
                    "禁止继续同路径穷举，请立即切换新入口/工具或记录 rule_out 后继续推进。"
                )
                if loop_rag_md:
                    loop_msg += f"\n\n{loop_rag_md}"
                state.messages.append({"role": "user", "content": loop_msg})
                consecutive_zero_progress_reviews += 1
                recent_tool_calls.clear()

            sup_thresh = max(3, int(self.settings.budget.continuous_stagnant_supervisor_steps))
            if effective_schedule_mode == "single_challenge_stream":
                sup_max = max(
                    0,
                    int(
                        getattr(
                            self.settings.budget,
                            "continuous_max_supervisor_reviews_stream",
                            4,
                        )
                    ),
                )
            else:
                sup_max = max(0, int(self.settings.budget.continuous_max_supervisor_reviews))

            # If a full stagnant interval elapsed after a prior supervisor when sup_thresh < grace_steps, settle prior review
            if pending_supervisor_eval and stagnant_steps_in_slice >= sup_thresh:
                consecutive_zero_progress_reviews += 1
                pending_supervisor_eval = False
                pending_supervisor_grace_steps = 0
            elif (
                not pending_supervisor_eval
                and stagnant_steps_in_slice >= sup_thresh
                and supervisor_reviews_this_slice >= sup_max
            ):
                consecutive_zero_progress_reviews += 1
                stagnant_steps_in_slice = 0

            # P0-1 & P0-3: Check consecutive_zero_progress_reviews >= 2 BEFORE triggering a new Supervisor review.
            # When supervisors are exhausted and grace period passed with 0 progress, invoke real tool-calling Pro Takeover first.
            if consecutive_zero_progress_reviews >= 2 and not pending_supervisor_eval:
                if supervisor_reviews_this_slice >= sup_max:
                    tk_outcome, tk_progressed = await _try_continuous_hot_boost(
                        "supervisor_exhausted_zero_progress"
                    )
                    if tk_outcome is not None:
                        return tk_outcome
                    if tk_progressed:
                        continue

                if (
                    effective_schedule_mode != "single_challenge_stream"
                    and not self._should_intercept_early_stop(
                        challenge=challenge,
                        state=state,
                        eff_step_cap=eff_step_cap,
                        eff_cost_mult=eff_cost_mult,
                        trigger="repetitive_dead_end_yield",
                    )
                ):
                    if _try_sole_task_inplace_continue("repetitive_dead_end_yield"):
                        continue
                    return await _finish_unsolved("step_slice_done", "repetitive_dead_end_yield")
                # Kept alive by single_challenge_stream or Min-Effort Guard: reset review counter to continue exploring
                consecutive_zero_progress_reviews = 0

            # Module 2.3 + v0.8.2 Anchor B: On-demand pure-Blackboard state Supervisor escalation with enriched context
            if (
                stagnant_steps_in_slice >= sup_thresh
                and supervisor_reviews_this_slice < sup_max
                and supervisor_consecutive_failures < 3
            ):
                next_review_idx = supervisor_reviews_this_slice + 1
                verdict = self.advisor.review(
                    state.blackboard,
                    current_step=state.global_step,
                    enabled=self.settings.enable_advisor_review,
                )
                sup_rag_md = await self._run_auto_rag(
                    challenge=challenge,
                    state=state,
                    anchor="supervisor",
                    recent_outputs=recent_tool_outputs,
                )
                existing_scripts_sup = sorted(p.name for p in scripts_dir_path.iterdir() if p.is_file())[:12]
                scripts_list_str = ", ".join(existing_scripts_sup) if existing_scripts_sup else "暂无"
                recent_4_sup = [
                    s.strip().replace("\n", " ")[:240]
                    for s in recent_tool_outputs[-4:]
                    if s and s.strip()
                ]
                recent_sup_block = (
                    "\n".join(f"- [{i}] {snip}" for i, snip in enumerate(recent_4_sup, 1))
                    if recent_4_sup
                    else "- （暂无最近工具输出）"
                )
                tsg_sup_proj = ""
                if hasattr(state.blackboard, "to_tsg_projection"):
                    try:
                        tsg_sup_proj = str(state.blackboard.to_tsg_projection(max_tokens=3600) or "").strip()
                    except Exception:
                        tsg_sup_proj = ""
                sup_user_content = (
                    f"## 题目: {challenge.challenge_id} | {challenge.title} ({challenge.category})\n"
                    f"- 当前靶机 URL: {challenge.target_url or '暂无'}\n"
                    f"- 题目描述: {(challenge.description or '').strip()[:600] or '无'}\n"
                    f"- 持久化脚本目录 ({scripts_dir_path}): {scripts_list_str}\n"
                    f"## 审校裁决: {verdict.verdict} | 矛盾={verdict.contradictions}\n\n"
                    f"{self._ensure_clean_blackboard_snapshot(challenge, state)}\n\n"
                    + (f"## TSG 状态投影\n{tsg_sup_proj}\n\n" if tsg_sup_proj else "")
                    + f"## 最近工具输出摘要（最多 4 条）\n{recent_sup_block}"
                )
                if sup_rag_md:
                    sup_user_content += f"\n\n{sup_rag_md}"
                sup_msgs = [
                    {
                        "role": "system",
                        "content": self.supervisor_system_prompt,
                    },
                    {
                        "role": "user",
                        "content": sup_user_content,
                    },
                ]
                sup_tier: ModelTier = "fast"
                try:
                    sup_resp, actual_sup_tier, sup_cost = await self._chat_with_pro_fallback(
                        tier=sup_tier,
                        messages=sup_msgs,
                        tools=None,
                        challenge_id=challenge.challenge_id,
                        scope_key=f"{scope_key}:supervisor:r{next_review_idx}",
                        role="reasoner",
                        temperature=0.2,
                        record_payload=False,
                        reasoning_effort=getattr(self.settings.budget, "supervisor_reasoning_effort", "high"),
                    )
                    raw_guidance = (sup_resp.content or "").strip()
                    guidance, coach_escalate_pro, coach_esc_reason, coach_meta = self._apply_stall_coach_payload(
                        raw_guidance=raw_guidance,
                        state=state,
                        recent_outputs=recent_tool_outputs,
                    )
                    self.logger.log_event(
                        "continuous_supervisor_review",
                        challenge_id=challenge.challenge_id,
                        model=sup_resp.model,
                        tier=actual_sup_tier,
                        usage=build_usage_log_payload(sup_resp, sup_cost),
                        data={
                            "review_index": next_review_idx,
                            "global_step": state.global_step,
                            "guidance_preview": guidance[:160],
                            "valid_guidance": bool(guidance),
                            "structured_coach": bool(coach_meta.get("structured")),
                            "stale_marked": int(coach_meta.get("stale_marked", 0)),
                            "escalate_pro_takeover": bool(coach_escalate_pro),
                        },
                    )
                    if guidance:
                        # P0-1: Only consume supervisor quota & reset stagnation AFTER valid guidance is returned;
                        # give Flash at least supervisor_grace_steps turns to execute before counting 0-progress!
                        supervisor_reviews_this_slice += 1
                        state.supervisor_reviews_used += 1
                        stagnant_steps_in_slice = 0
                        supervisor_consecutive_failures = 0
                        pending_supervisor_eval = True
                        pending_supervisor_grace_steps = 0
                        recent_tool_calls.clear()
                        state.messages.append(
                            {
                                "role": "user",
                                "content": f"[状态督导破局指令 #{supervisor_reviews_this_slice}]\n{guidance}",
                            }
                        )
                        if coach_escalate_pro:
                            tk_outcome_sc, tk_prog_sc = await _try_continuous_hot_boost(
                                f"supervisor_escalation:{(coach_esc_reason or 'stall_coach')[:80]}"
                            )
                            if tk_outcome_sc is not None:
                                return tk_outcome_sc
                            if tk_prog_sc:
                                self._save_checkpoint(state)
                                continue
                        self._save_checkpoint(state)
                    else:
                        supervisor_consecutive_failures += 1
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    supervisor_consecutive_failures += 1
                    self.logger.log_event(
                        "continuous_supervisor_error",
                        challenge_id=challenge.challenge_id,
                        data={"error": f"{type(exc).__name__}: {str(exc)[:180]}"},
                    )

            if (steps_executed % 3 == 0) or made_progress or flags_grew:
                self._save_checkpoint(state)

    async def _solve_cairn_in_scope(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        phase: SchedulePhase,
        max_steps_this_slice: int | None,
        global_step_limit: int | None,
        round_deadline: float | None,
        macro_stage: str,
        max_cairn_rounds: int | None = None,
        continue_on_signal: bool = True,
        is_small_suite: bool = False,
        remaining_unsolved_count: int | None = None,
        has_idle_competitor: Callable[[], bool] | None = None,
        has_uncovered_coverage: Callable[[], bool] | None = None,
        can_retain_hot_lease: Callable[[str, str], tuple[bool, str]] | None = None,
        schedule_mode: Literal["multi_slot_coverage", "single_challenge_stream"] | None = None,
        initial_force_pro_takeover: bool = False,
        was_revive_pending: bool = False,
        on_lifecycle_event: Callable[[str, bool], None] | None = None,
        scope_key: str,
        ctx: _SolverRuntimeContext,
        solved_challenges_count: int | None = None,
        lease_reused: bool = False,
        forced_ttl_on_entry: bool = False,
        recovery_calls: int = 0,
        recovery_plan: dict[str, Any] | None = None,
    ) -> SolveOutcome:
        """Cairn v0.4.1 macro DAG: Bootstrap -> Reason -> Explore (parallel|deep_single) -> Conclude."""
        effective_schedule_mode = schedule_mode or self.settings.budget.schedule_mode
        challenge = self._bind_tools_in_scope(challenge, state)
        ctx.challenge_id = challenge.challenge_id
        ctx.category = str(challenge.category or "")
        ctx.blackboard = state.blackboard
        ctx.solved_result = None
        self._ctx.challenge_id = challenge.challenge_id
        self._ctx.blackboard = state.blackboard

        steps_executed_ref = [0]
        cairn_recent_outputs: list[str] = []
        skill_content = load_skill_prompts(self.settings.prompts_dir, challenge)
        experiences_md = self._retrieve_experiences_md(challenge, state.blackboard)

        async def _close_or_solve_cairn(
            status: Literal["budget_paused", "circuit_broken", "step_slice_done"],
            reason_msg: str,
            *,
            close_kind: CloseKind = "slice_yield",
        ) -> SolveOutcome:
            if close_kind == "ttl_renewal":
                self.logger.log_event(
                    "pre_close_flag_guard_skipped",
                    challenge_id=challenge.challenge_id,
                    data={
                        "reason": "ttl_renewal",
                        "status": status,
                        "detail": reason_msg[:120],
                    },
                )
            else:
                solved_guard, guard_msg = await self._run_pre_close_pending_flag_guard(
                    challenge=challenge,
                    state=state,
                    recent_outputs=cairn_recent_outputs,
                    global_step_limit=global_step_limit,
                    source_tag="cairn_pre_close_guard",
                )
                if solved_guard:
                    state.solved = True
                    await self._release_instance(
                        state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
                    )
                    self._save_checkpoint(state)
                    self.logger.log_event(
                        "challenge_solved",
                        challenge_id=challenge.challenge_id,
                        data={
                            "global_step": state.global_step,
                            "cairn_round": state.cairn_round,
                            "pre_close_guard": True,
                            "flags_collected": state.blackboard.discovered_flags,
                        },
                    )
                    return SolveOutcome(
                        challenge_id=challenge.challenge_id,
                        solved=True,
                        status="solved",
                        steps_executed=steps_executed_ref[0],
                        chap_epochs=state.chap_epoch,
                        reason=guard_msg,
                        blackboard=state.blackboard,
                    )
            is_stream_non_terminal_c = (
                effective_schedule_mode == "single_challenge_stream"
                and (
                    status == "step_slice_done"
                    or close_kind in ("slice_yield", "no_tool_stop", "ttl_renewal")
                )
                and reason_msg not in ("platform_challenge_expired",)
            )
            should_retain_c, hot_lease_decision_c, hot_lease_reason_c = self._evaluate_hot_lease_decision(
                challenge=challenge,
                state=state,
                status=status,
                close_kind=close_kind,
                reason_msg=reason_msg,
                is_stream_non_terminal=is_stream_non_terminal_c,
                can_retain_hot_lease=can_retain_hot_lease,
                has_idle_competitor=has_idle_competitor,
                has_uncovered_coverage=has_uncovered_coverage,
            )
            adapter_close_called_c = False
            close_avoided_c = bool(is_stream_non_terminal_c or should_retain_c)
            forced_ttl_c = bool(
                forced_ttl_on_entry
                or close_kind == "ttl_renewal"
                or "ttl" in str(hot_lease_reason_c or "").lower()
                or "ttl" in str(reason_msg or "").lower()
            )
            if is_stream_non_terminal_c:
                state.hot_lease_active = True
                state.hot_lease_expires_mono = time.monotonic() + float(
                    getattr(self.settings.budget, "hot_instance_lease_max_duration_sec", 1800.0) or 1800.0
                )
                self.logger.log_event(
                    "stream_defer_close_challenge",
                    challenge_id=challenge.challenge_id,
                    data={
                        "status": status,
                        "close_kind": close_kind,
                        "reason": reason_msg[:160],
                        "solver_mode": "cairn",
                    },
                )
            elif should_retain_c:
                state.hot_lease_active = True
                state.hot_lease_expires_mono = time.monotonic() + float(
                    getattr(self.settings.budget, "hot_instance_lease_max_duration_sec", 1800.0) or 1800.0
                )
            else:
                state.hot_lease_active = False
                state.hot_lease_expires_mono = 0.0
                reset_msgs_c = (status != "step_slice_done") and (close_kind != "ttl_renewal")
                await self._release_instance(
                    state, reset_messages=reset_msgs_c, on_lifecycle_event=on_lifecycle_event
                )
                adapter_close_called_c = True
            self.logger.log_event(
                "slice_exit_lifecycle",
                challenge_id=challenge.challenge_id,
                data={
                    "slice_exit_reason": reason_msg,
                    "hot_lease_decision": hot_lease_decision_c,
                    "hot_lease_reason": hot_lease_reason_c,
                    "lease_reused": bool(lease_reused),
                    "close_avoided": close_avoided_c,
                    "forced_ttl": forced_ttl_c,
                    "adapter_close_called": adapter_close_called_c,
                    "recovery_calls": int(recovery_calls),
                    "masked_observations": int(state.masked_observations),
                    "read_context_calls": int(state.read_context_calls),
                    "post_read_new_evidence": int(state.post_read_new_evidence),
                    "masked_command_rerun_count": int(state.masked_command_rerun_count),
                    "solver_mode": "cairn",
                },
            )
            self._save_checkpoint(state)
            return SolveOutcome(
                challenge_id=challenge.challenge_id,
                solved=False,
                status=status,
                steps_executed=steps_executed_ref[0],
                chap_epochs=state.chap_epoch,
                reason=reason_msg,
                blackboard=state.blackboard,
                hot_lease_active=bool(state.hot_lease_active),
                hot_lease_expires_mono=float(state.hot_lease_expires_mono or 0.0),
                lease_reused=bool(lease_reused),
                close_avoided=close_avoided_c,
                forced_ttl=forced_ttl_c,
                adapter_close_called=adapter_close_called_c,
                recovery_calls=int(recovery_calls),
            )

        # Phase 0: 0-Token Deterministic HTTP Pre-Recon
        if not state.pre_recon_done:
            http_tool = self.registry.get("http_client")
            transport = getattr(http_tool, "_transport", None)
            report = await run_http_pre_recon(
                challenge.target_url or "",
                transport=transport,
                timeout_sec=6.0,
            )
            state.pre_recon_done = True
            if report.executed:
                pre_log = persist_pre_recon_log(report, self.settings.logs_dir, challenge.challenge_id)
                pre_ref = f"log:{pre_log}" if pre_log else "ref:pre_recon"
                short_pre_ref = shorten_evidence_ref(pre_ref)
                if pre_log:
                    state.blackboard.add_artifact(pre_log)
                for ep in report.endpoints:
                    if ep.status_code not in (404, 410):
                        st_node = "probing" if ep.path in ("/login", "/register", "/admin", "/api", "/graphql") else "untested"
                        state.blackboard.upsert_target(
                            ep.path,
                            surface_type="http_route",
                            target=ep.url,
                            status=st_node,
                            notes=f"HTTP {ep.status_code} ({ep.content_length}B)" + (f" -> {ep.redirects_to}" if ep.redirects_to else ""),
                            step=state.global_step,
                        )
                for fm in report.forms[:8]:
                    action_key = fm.action or fm.page_path
                    inputs_s = ",".join(i.get("name", "") for i in fm.inputs[:6])
                    state.blackboard.upsert_target(
                        f"form:{fm.method}:{action_key}",
                        surface_type="http_route",
                        target=action_key,
                        status="probing",
                        notes=f"表单 {fm.method} fields=[{inputs_s}]",
                        step=state.global_step,
                    )
                for js_r in report.js_routes[:10]:
                    state.blackboard.upsert_target(
                        js_r,
                        surface_type="http_route",
                        target=js_r,
                        status="untested",
                        notes="JS 脚本抽取路由",
                        step=state.global_step,
                    )
                for stmt, ev in report.to_compact_chinese_facts():
                    state.blackboard.add_fact(
                        stmt,
                        evidence=ev,
                        evidence_refs=[short_pre_ref],
                        step=state.global_step,
                        state="verified",
                    )
                self.logger.log_event(
                    "pre_recon_done",
                    challenge_id=challenge.challenge_id,
                    data={
                        "endpoints": len(report.endpoints),
                        "forms": len(report.forms),
                        "cookies": len(report.cookies),
                        "js_routes": len(report.js_routes),
                        "flags_hit": len(report.candidate_flags),
                        "elapsed_sec": report.elapsed_sec,
                    },
                )
                if report.candidate_flags:
                    pre_obs = IntentObservation(
                        intent_id="pre_recon",
                        evidence_refs=[pre_ref],
                        observed_tool_snippets=[h.snippet for h in report.candidate_flags]
                        + ([report.raw_dump[:4000]] if report.raw_dump else []),
                    )
                    for hit in report.candidate_flags:
                        if (
                            hit.flag in state.blackboard.discovered_flags
                            or hit.flag in (getattr(state.blackboard, "duplicate_flags", None) or [])
                            or state.blackboard.is_flag_rejected(hit.flag)
                        ):
                            continue
                        if ctx.failed_flag_submits_this_slice >= ctx.max_failed_flag_submits_per_slice:
                            break
                        if not await self._verify_flag_candidate(challenge=challenge, flag_str=hit.flag, obs=pre_obs):
                            continue
                        self.broker.bind_blackboard(challenge.challenge_id, state.blackboard)
                        eff_pre_gen_c = max(1, int(state.instance_generation or 1))
                        pre_ev_ref_c = (
                            short_pre_ref
                            if short_pre_ref.startswith(("log:", "http://", "https://", "tool:"))
                            else f"tool:pre_recon:gen={eff_pre_gen_c}"
                        )
                        b_res_c = await self.broker.submit_candidate(
                            challenge.challenge_id,
                            hit.flag,
                            evidence_ref=pre_ev_ref_c,
                            observed_outputs=pre_obs.observed_tool_snippets,
                            current_gen=eff_pre_gen_c,
                            evidence_gen=eff_pre_gen_c,
                            source="pre_recon_zero_token",
                        )
                        sub_res = SubmitResult(
                            accepted=bool(b_res_c.get("accepted", False)),
                            is_duplicate=bool(b_res_c.get("is_duplicate", False)),
                            challenge_completed=bool(b_res_c.get("challenge_completed", False)),
                            score_delta=float(b_res_c.get("score_delta", 0.0) or 0.0),
                            message=str(b_res_c.get("message") or b_res_c.get("error") or ""),
                            flag_index=b_res_c.get("flag_index"),
                            correct_flag_count=b_res_c.get("correct_flag_count"),
                            total_flag_count=b_res_c.get("total_flag_count"),
                        )
                        new_acc_c = bool(b_res_c.get("is_new_flag_accepted", _is_new_flag_accepted(sub_res)))
                        self.logger.log_event(
                            "flag_submit",
                            challenge_id=challenge.challenge_id,
                            data={
                                "accepted": sub_res.accepted,
                                "is_duplicate": bool(getattr(sub_res, "is_duplicate", False)),
                                "is_new_flag_accepted": new_acc_c,
                                "completed": sub_res.challenge_completed,
                                "score_delta": sub_res.score_delta,
                                "flag_sha256_prefix": _flag_sha256_prefix(hit.flag),
                                "source": "pre_recon_zero_token",
                                "msg": sub_res.message[:120],
                            },
                        )
                        _record_flag_submission(
                            state.blackboard,
                            hit.flag,
                            sub_res,
                            step=state.global_step,
                            evidence_ref=short_pre_ref,
                            fact_prefix="预扫 0-Token 验收 Flag",
                        )
                        if sub_res.accepted:
                            if new_acc_c:
                                ctx.failed_flag_submits_this_slice = 0
                            if not sub_res.challenge_completed:
                                state.multi_flag_detected = True
                                self._effective_challenge_budget_caps(state, global_step_limit)
                            if sub_res.challenge_completed:
                                state.solved = True
                                await self._release_instance(
                                    state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
                                )
                                self._save_checkpoint(state)
                                self.logger.log_event(
                                    "challenge_solved",
                                    challenge_id=challenge.challenge_id,
                                    data={
                                        "global_step": state.global_step,
                                        "pre_recon_zero_token": True,
                                        "flags_collected": state.blackboard.discovered_flags,
                                    },
                                )
                                return SolveOutcome(
                                    challenge_id=challenge.challenge_id,
                                    solved=True,
                                    status="solved",
                                    steps_executed=0,
                                    chap_epochs=state.chap_epoch,
                                    reason=sub_res.message,
                                    blackboard=state.blackboard,
                                )
                        else:
                            ctx.failed_flag_submits_this_slice += 1
                self._save_checkpoint(state)

        # Phase 1: Bootstrap (clean 1-3 step Fast window on fresh challenges)
        if not state.bootstrapped:
            boot_cap = min(
                max(1, self.settings.budget.bootstrap_max_steps),
                max_steps_this_slice if max_steps_this_slice is not None else 999,
            )
            boot_scope = f"{challenge.challenge_id}::gen={state.instance_generation}"
            self._inject_auth_sessions_to_scope(boot_scope, state, challenge.target_url)
            boot_msgs = self._call_build_epoch_initial_messages(
                challenge=challenge,
                skill_content=skill_content,
                blackboard_snapshot=self._ensure_clean_blackboard_snapshot(challenge, state),
                experiences_md=experiences_md,
                handoff_summary=self.bootstrap_guide,
                solve_scripts_summary=self._build_solve_scripts_summary(challenge.challenge_id),
            )
            state.sessions_used += 1
            solved_boot, term_status, term_reason = await self._run_react_window(
                challenge=challenge,
                state=state,
                tier="fast",
                role="bootstrap",
                messages=boot_msgs,
                max_steps=boot_cap,
                round_deadline=round_deadline,
                phase=phase,
                global_step_limit=global_step_limit,
                scope_key=scope_key,
                ctx=ctx,
                steps_executed_ref=steps_executed_ref,
            )
            self._harvest_auth_sessions_from_scope(
                boot_scope,
                state,
                challenge.target_url,
                source_tag="bootstrap",
            )
            if solved_boot:
                state.solved = True
                state.bootstrapped = True
                await self._release_instance(
                    state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
                )
                self._save_checkpoint(state)
                self.logger.log_event(
                    "challenge_solved",
                    challenge_id=challenge.challenge_id,
                    data={"global_step": state.global_step, "flags_collected": state.blackboard.discovered_flags},
                )
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=True,
                    status="solved",
                    steps_executed=steps_executed_ref[0],
                    chap_epochs=state.chap_epoch,
                    reason=term_reason,
                    blackboard=state.blackboard,
                )
            state.bootstrapped = True
            experiences_md = self._retrieve_experiences_md(challenge, state.blackboard)
            self._save_checkpoint(state)
            if term_status == "budget_paused":
                await self._release_instance(
                    state, reset_messages=True, on_lifecycle_event=on_lifecycle_event
                )
                self._save_checkpoint(state)
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=False,
                    status=term_status,  # type: ignore[arg-type]
                    steps_executed=steps_executed_ref[0],
                    chap_epochs=state.chap_epoch,
                    reason=term_reason,
                    blackboard=state.blackboard,
                )
            if term_status == "step_slice_done":
                extended, next_dl = self._try_extend_slice_in_place(
                    challenge=challenge,
                    state=state,
                    reason=term_reason,
                    global_step_limit=global_step_limit,
                    has_idle_competitor=has_idle_competitor,
                )
                if extended:
                    round_deadline = next_dl
                else:
                    await self._release_instance(
                        state, reset_messages=True, on_lifecycle_event=on_lifecycle_event
                    )
                    self._save_checkpoint(state)
                    return SolveOutcome(
                        challenge_id=challenge.challenge_id,
                        solved=False,
                        status="step_slice_done",
                        steps_executed=steps_executed_ref[0],
                        chap_epochs=state.chap_epoch,
                        reason=term_reason,
                        blackboard=state.blackboard,
                    )

        # Macro Cairn Cycle: Phase 2 Reason -> Phase 3 Concurrent/Deep Explore -> Phase 4 Conclude & Gate
        # Anchor A (Cairn Bootstrap -> Reasoner transition): fetch once if not yet injected
        cairn_bootstrap_rag_md = ""
        has_cairn_rag_headroom = round_deadline is None or (round_deadline - time.monotonic()) > 5.0
        if not state.injected_rag_doc_ids and has_cairn_rag_headroom:
            cairn_bootstrap_rag_md = await self._run_auto_rag(
                challenge=challenge,
                state=state,
                anchor="bootstrap",
                recent_outputs=cairn_recent_outputs,
            )
        rounds_this_slice = 0
        last_round_promising = False
        strong_signal_in_slice = state.multi_flag_detected
        baseline_verified_at_entry = len(state.blackboard.verified_only())
        baseline_sessions_at_entry = len(state.blackboard.auth_sessions)
        extra_promising_deadline_granted = False
        force_pro_takeover_next = initial_force_pro_takeover
        cairn_last_sync_mono = time.monotonic()
        while True:
            expired_cairn, round_deadline, cairn_last_sync_mono = await self._check_platform_status_and_freeze(
                challenge=challenge,
                state=state,
                effective_schedule_mode=effective_schedule_mode,
                last_sync_mono=cairn_last_sync_mono,
                consecutive_conn_errors=0,
                round_deadline=round_deadline,
            )
            if expired_cairn:
                try:
                    solved_exp_c, guard_msg_exp_c = await asyncio.wait_for(
                        self._run_pre_close_pending_flag_guard(
                            challenge=challenge,
                            state=state,
                            recent_outputs=cairn_recent_outputs,
                            global_step_limit=global_step_limit,
                            source_tag="cairn_expiry_guard",
                        ),
                        timeout=4.0,
                    )
                    if solved_exp_c:
                        state.solved = True
                        await self._release_instance(
                            state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
                        )
                        self._save_checkpoint(state)
                        self.logger.log_event(
                            "challenge_solved",
                            challenge_id=challenge.challenge_id,
                            data={
                                "global_step": state.global_step,
                                "cairn_round": state.cairn_round,
                                "pre_close_guard": True,
                                "expiry_guard": True,
                                "flags_collected": state.blackboard.discovered_flags,
                            },
                        )
                        return SolveOutcome(
                            challenge_id=challenge.challenge_id,
                            solved=True,
                            status="solved",
                            steps_executed=steps_executed_ref[0],
                            chap_epochs=state.chap_epoch,
                            reason=guard_msg_exp_c,
                            blackboard=state.blackboard,
                        )
                except Exception as exc_exp_c:
                    self.logger.log_event(
                        "pre_close_flag_guard_expiry_warn",
                        challenge_id=challenge.challenge_id,
                        data={"error": f"{type(exc_exp_c).__name__}: {str(exc_exp_c)[:160]}"},
                    )
                self._save_checkpoint(state)
                return await _close_or_solve_cairn(
                    "step_slice_done",
                    "platform_challenge_expired",
                    close_kind="ttl_renewal",
                )
            if max_cairn_rounds is not None and rounds_this_slice >= max_cairn_rounds:
                extended, next_dl = self._try_extend_slice_in_place(
                    challenge=challenge,
                    state=state,
                    reason=f"cairn_round_slice_done ({rounds_this_slice})",
                    global_step_limit=global_step_limit,
                    has_idle_competitor=has_idle_competitor,
                    has_uncovered_coverage=has_uncovered_coverage,
                    has_progress=last_round_promising or strong_signal_in_slice,
                    container_started_mono=state.container_started_mono,
                )
                if extended:
                    rounds_this_slice = 0
                    round_deadline = next_dl
                else:
                    return await _close_or_solve_cairn(
                        "step_slice_done", f"cairn_round_slice_done ({rounds_this_slice})"
                    )
            if (
                effective_schedule_mode != "single_challenge_stream"
                and (not is_small_suite)
                and macro_stage == "coverage"
                and rounds_this_slice >= 1
            ):
                has_time = round_deadline is None or (round_deadline - time.monotonic()) > 45.0
                round_cap = (
                    self.settings.budget.promising_max_rounds_cap
                    if strong_signal_in_slice
                    else self.settings.budget.coverage_max_rounds_if_promising
                )
                can_extend_cov = (
                    continue_on_signal
                    and last_round_promising
                    and has_time
                    and rounds_this_slice < round_cap
                )
                if not can_extend_cov:
                    cov_yield_reason = (
                        "coverage_round_yield (promising_cap_or_no_signal)"
                        if not last_round_promising or rounds_this_slice >= round_cap
                        else "coverage_round_yield (low_remaining_time)"
                    )
                    extended, next_dl = self._try_extend_slice_in_place(
                        challenge=challenge,
                        state=state,
                        reason=cov_yield_reason,
                        global_step_limit=global_step_limit,
                        has_idle_competitor=has_idle_competitor,
                        has_uncovered_coverage=has_uncovered_coverage,
                        has_progress=last_round_promising or strong_signal_in_slice,
                        container_started_mono=state.container_started_mono,
                    )
                    if extended:
                        rounds_this_slice = 0
                        round_deadline = next_dl
                    else:
                        return await _close_or_solve_cairn("step_slice_done", cov_yield_reason)
                else:
                    self.logger.log_event(
                        "coverage_continue_on_signal",
                        challenge_id=challenge.challenge_id,
                        data={
                            "next_round": state.cairn_round + 1,
                            "rounds_this_slice": rounds_this_slice,
                            "strong_signal": strong_signal_in_slice,
                            "round_cap": round_cap,
                        },
                    )
            if max_steps_this_slice is not None and steps_executed_ref[0] >= max_steps_this_slice:
                return await _close_or_solve_cairn(
                    "step_slice_done", f"slice_limit_reached ({steps_executed_ref[0]})"
                )
            if round_deadline is not None and (round_deadline - time.monotonic()) <= 2.0:
                extended, next_dl = self._try_extend_slice_in_place(
                    challenge=challenge,
                    state=state,
                    reason="round_time_budget_reached",
                    global_step_limit=global_step_limit,
                    has_idle_competitor=has_idle_competitor,
                    has_uncovered_coverage=has_uncovered_coverage,
                    has_progress=last_round_promising or strong_signal_in_slice,
                    container_started_mono=state.container_started_mono,
                )
                if extended:
                    round_deadline = next_dl
                else:
                    return await _close_or_solve_cairn("step_slice_done", "round_time_budget_reached")
            eff_step_cap, eff_cost_mult = self._effective_challenge_budget_caps(state, global_step_limit)
            can_go, budget_reason = self.budget.can_continue_challenge(
                challenge.challenge_id,
                self.settings.budget,
                step_limit_override=eff_step_cap,
                cost_limit_multiplier=eff_cost_mult,
            )
            if not can_go:
                grace_status_c, grace_msg_c = await self._run_frozen_schema_grace_wrapup(
                    challenge=challenge,
                    state=state,
                    budget_reason=budget_reason,
                    eff_cost_mult=eff_cost_mult,
                    global_step_limit=global_step_limit,
                    messages=None,
                    tool_schemas=self.registry.openai_schemas(),
                    round_deadline=round_deadline,
                    scope_key=scope_key,
                    ctx=ctx,
                    skill_content=skill_content,
                )
                if grace_status_c == "solved":
                    state.solved = True
                    await self._release_instance(
                        state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
                    )
                    self._save_checkpoint(state)
                    self.logger.log_event(
                        "challenge_solved",
                        challenge_id=challenge.challenge_id,
                        data={
                            "global_step": state.global_step,
                            "cairn_round": state.cairn_round,
                            "grace_wrapup": True,
                            "flags_collected": state.blackboard.discovered_flags,
                        },
                    )
                    return SolveOutcome(
                        challenge_id=challenge.challenge_id,
                        solved=True,
                        status="solved",
                        steps_executed=steps_executed_ref[0],
                        chap_epochs=state.chap_epoch,
                        reason=grace_msg_c,
                        blackboard=state.blackboard,
                    )
                if grace_status_c == "bonus_granted":
                    continue
                return await _close_or_solve_cairn(
                    "budget_paused", budget_reason, close_kind="final_close"
                )

            state.cairn_round += 1
            rounds_this_slice += 1
            round_t0 = time.monotonic()
            state.global_step += 1
            steps_executed_ref[0] += 1
            ctx.current_step = state.global_step
            ctx.blackboard_progressed = False

            # Poll optional finals human guidance before Cairn Reasoner
            await self._safe_poll_injected_message(state=state, challenge_id=challenge.challenge_id)
            # Phase 2: Pure-state Pro Reasoner (no verbose transcript!)
            pre_verdict = self.advisor.review(
                state.blackboard,
                current_step=state.global_step,
                enabled=self.settings.enable_advisor_review,
            )
            state.last_advisor_verdict = pre_verdict.model_dump()
            hint_eligible, hint_ctx = await self._maybe_evaluate_hint(
                challenge=challenge,
                state=state,
                phase=phase,
                macro_stage=macro_stage,
                schedule_mode=effective_schedule_mode,
                solved_challenges_count=solved_challenges_count,
            )
            cstats = self.budget.get_challenge_stats(challenge.challenge_id)
            step_cap = eff_step_cap
            remaining_steps = max(1, step_cap - cstats.steps_used)
            experiences_md = self._retrieve_experiences_md(challenge, state.blackboard)
            # Anchor A (first round after bootstrap) & Anchor B (stagnant_rounds >= 1) Just-in-Time RAG for Reasoner
            round_rag_md = cairn_bootstrap_rag_md
            cairn_bootstrap_rag_md = ""
            if state.stagnant_rounds >= 1:
                stag_rag_md = await self._run_auto_rag(
                    challenge=challenge,
                    state=state,
                    anchor="reasoner",
                    recent_outputs=cairn_recent_outputs,
                )
                if stag_rag_md:
                    round_rag_md = f"{round_rag_md}\n\n{stag_rag_md}" if round_rag_md else stag_rag_md
            if round_rag_md:
                experiences_md = (
                    f"{experiences_md}\n\n{round_rag_md}" if experiences_md.strip() else round_rag_md
                )
            reasoner_msgs = self._build_reasoner_messages(
                challenge=challenge,
                state=state,
                verdict=pre_verdict,
                hint_context=hint_ctx if hint_eligible else None,
                remaining_steps=remaining_steps,
                phase=phase,
                macro_stage=macro_stage,
                experiences_md=experiences_md,
            )

            decision = ReasonerDecision()
            reasoner_raw_ok = False
            if self._should_use_single_entry_fast_track(challenge, state, pre_verdict, hint_eligible):
                decision = self._build_fast_track_decision(challenge, state, remaining_steps)
                reasoner_raw_ok = True
                state.consecutive_reasoner_errors = 0
                self.logger.log_event(
                    "cairn_fast_track_dispatch",
                    challenge_id=challenge.challenge_id,
                    data={
                        "round": state.cairn_round,
                        "execution_mode": decision.execution_mode,
                        "target_surface": decision.intents[0].target_surface if decision.intents else "",
                        "max_steps": decision.intents[0].max_steps if decision.intents else 0,
                    },
                )
            else:
                reasoner_tier: ModelTier = "fast"
                try:
                    r_resp, actual_reasoner_tier, r_cost = await self._chat_with_pro_fallback(
                        tier=reasoner_tier,
                        messages=reasoner_msgs,
                        tools=None,
                        temperature=0.1,
                        record_payload=False,
                        scope_key=f"{scope_key}:reasoner:r{state.cairn_round}",
                        role="reasoner",
                        challenge_id=challenge.challenge_id,
                        reasoning_effort=getattr(self.settings.budget, "reasoner_reasoning_effort", "high"),
                    )
                    parsed_dec = _extract_json_dict(r_resp.content)
                    has_core_decision = isinstance(parsed_dec, dict) and (
                        "execution_mode" in parsed_dec
                        or bool(parsed_dec.get("intents"))
                        or bool(str(parsed_dec.get("deep_pro_goal") or "").strip())
                        or bool(parsed_dec.get("stop_challenge"))
                    )
                    if has_core_decision:
                        decision = ReasonerDecision.model_validate(parsed_dec)
                        reasoner_raw_ok = True
                        state.consecutive_reasoner_errors = 0
                    else:
                        state.consecutive_reasoner_errors += 1
                    self.logger.log_event(
                        "cairn_reasoner",
                        challenge_id=challenge.challenge_id,
                        model=r_resp.model,
                        tier=actual_reasoner_tier,
                        usage=build_usage_log_payload(r_resp, r_cost),
                        data={
                            "round": state.cairn_round,
                            "execution_mode": decision.execution_mode,
                            "parsed_ok": reasoner_raw_ok,
                            "intents": [t.intent_id for t in decision.intents],
                            "fallback_deep_pro": decision.fallback_deep_pro,
                            "unlock_hint": decision.unlock_hint,
                            "reason_note": decision.reason_note[:160],
                        },
                    )
                except Exception as exc:
                    state.consecutive_reasoner_errors += 1
                    self.logger.log_event(
                        "cairn_reasoner_error",
                        challenge_id=challenge.challenge_id,
                        data={"error": f"{type(exc).__name__}: {str(exc)[:200]}"},
                    )

            if state.consecutive_reasoner_errors >= 5 or decision.stop_challenge:
                rem_sess_rs = (
                    (self.settings.budget.session_hours * 3600.0) - self.budget.effective_elapsed_sec()
                    if self._local_session_timeout_enabled()
                    else 86400.0
                )
                can_keep_rs, _ = self.budget.can_continue_challenge(
                    challenge.challenge_id,
                    self.settings.budget,
                    step_limit_override=eff_step_cap,
                    cost_limit_multiplier=eff_cost_mult,
                )
                if (
                    decision.stop_challenge
                    and state.consecutive_reasoner_errors < 5
                    and (
                        effective_schedule_mode == "single_challenge_stream"
                        or (
                            is_small_suite
                            and remaining_unsolved_count is not None
                            and remaining_unsolved_count <= 2
                        )
                    )
                    and rem_sess_rs > 180.0
                    and (round_deadline is None or (round_deadline - time.monotonic()) > 180.0)
                    and can_keep_rs
                ):
                    state.stagnant_rounds = 0
                    decision.stop_challenge = False
                    state.last_reason_note = (
                        "单题流式/尾声模式禁止早退：强制重置停滞计数并切换攻击面重构利用链"
                    )
                    self.logger.log_event(
                        "stream_mode_stagnation_reset"
                        if effective_schedule_mode == "single_challenge_stream"
                        else "small_suite_stagnation_reset",
                        challenge_id=challenge.challenge_id,
                        data={"round": state.cairn_round, "trigger": "reasoner_stop_challenge"},
                    )
                elif (
                    decision.stop_challenge
                    and self._should_intercept_early_stop(
                        challenge=challenge,
                        state=state,
                        eff_step_cap=eff_step_cap,
                        eff_cost_mult=eff_cost_mult,
                        trigger="reasoner_stop_challenge",
                        is_fatal_error=(state.consecutive_reasoner_errors >= 5),
                    )
                ):
                    decision.stop_challenge = False
                    state.last_reason_note = (
                        "最低投入护栏拦截早退：尚未达到最低有效探索步数，强制换路继续验证"
                    )
                else:
                    return await _close_or_solve_cairn(
                        "circuit_broken",
                        decision.reason_note
                        or f"reasoner_stopped_or_failed (errors={state.consecutive_reasoner_errors})",
                        close_kind="final_close",
                    )

            # Handle Pro-approved HintChest unlock (never delegated to concurrent Flash workers)
            if decision.unlock_hint and hint_eligible and hint_ctx is not None:
                approved, _ = await self._maybe_evaluate_hint(
                    challenge=challenge,
                    state=state,
                    phase=phase,
                    macro_stage=macro_stage,
                    pro_approved=True,
                    schedule_mode=effective_schedule_mode,
                    solved_challenges_count=solved_challenges_count,
                )
                if approved:
                    try:
                        hint_text = await self.adapter.unlock_hint(challenge.challenge_id)
                    except Exception as exc:
                        hint_text = ""
                        self.logger.log_event(
                            "hint_unlock_error",
                            challenge_id=challenge.challenge_id,
                            data={
                                "round": state.cairn_round,
                                "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                            },
                        )
                    if hint_text and hint_text not in state.blackboard.unlocked_hints:
                        state.blackboard.unlocked_hints.append(hint_text)
                    self.logger.log_event(
                        "hint_unlocked_by_reasoner",
                        challenge_id=challenge.challenge_id,
                        data={"round": state.cairn_round, "has_hint": bool(hint_text)},
                    )

            if (pre_verdict.contradictions or pre_verdict.stale_refs) and not decision.reason_note.strip():
                decision.reason_note = "AdvisorReview 检测到逻辑矛盾或过期引用，已强制切换核实方向。"
            state.last_reason_note = decision.reason_note[:240]

            verified_before = len(state.blackboard.verified_only())
            surfaces_before = len(state.blackboard.attack_surface)
            exploited_before = sum(
                1 for n in state.blackboard.attack_surface.values() if n.status == "exploited"
            )
            flags_before = _bb_effective_correct_flags(state.blackboard)
            round_observations: list[IntentObservation] = []
            extended_in_place_pro = False

            # Tier 3 escalation: Pro Takeover (v0.6 hard-gated) or Deep Single / Flash IntentWorkers
            requested_pro_takeover = decision.execution_mode == "pro_takeover"
            pro_gate_passed = (
                (
                    state.cairn_round >= self.settings.budget.pro_takeover_min_cairn_round
                    and state.global_step >= self.settings.budget.pro_takeover_min_global_step
                )
                or macro_stage in ("revisit", "closing")
                or (effective_schedule_mode == "single_challenge_stream" and state.cairn_round >= 2)
                or (is_small_suite and (state.stagnant_rounds >= 2 or force_pro_takeover_next))
                or initial_force_pro_takeover
            )
            if requested_pro_takeover and not pro_gate_passed:
                decision.execution_mode = "deep_single"
                self.logger.log_event(
                    "pro_takeover_deferred",
                    challenge_id=challenge.challenge_id,
                    data={
                        "round": state.cairn_round,
                        "global_step": state.global_step,
                        "macro_stage": macro_stage,
                        "is_small_suite": is_small_suite,
                    },
                )
            eff_takeover_max = self._effective_pro_takeover_max(
                challenge,
                state,
                stall_slices_since_last_takeover=state.stagnant_rounds,
            )
            pro_cooldown_steps = max(0, int(self.settings.budget.pro_takeover_cooldown_steps))
            pro_cooldown_ok = (
                state.pro_takeover_used == 0
                or (state.global_step - state.pro_takeover_last_step) >= pro_cooldown_steps
            )
            can_takeover = (state.pro_takeover_used < eff_takeover_max) and pro_cooldown_ok
            auto_pro_takeover = (
                can_takeover
                and pro_gate_passed
                and (
                    (
                        state.cairn_round >= 2
                        and (
                            macro_stage in ("revisit", "closing")
                            or effective_schedule_mode == "single_challenge_stream"
                        )
                        and (
                            effective_schedule_mode == "single_challenge_stream"
                            or challenge.points >= self.settings.budget.pro_takeover_min_points
                        )
                        and len(state.blackboard.verified_only()) > 0
                        and state.stagnant_rounds >= self.settings.budget.pro_takeover_stagnant_trigger
                    )
                    or (
                        is_small_suite
                        and (state.stagnant_rounds >= 2 or force_pro_takeover_next)
                        and state.global_step >= self.settings.budget.pro_takeover_min_global_step
                    )
                    or force_pro_takeover_next
                )
            )
            trigger_pro_takeover = can_takeover and pro_gate_passed and (
                requested_pro_takeover or auto_pro_takeover
            )
            if trigger_pro_takeover:
                force_pro_takeover_next = False
                initial_force_pro_takeover = False
            trigger_deep_pro = (
                (not trigger_pro_takeover)
                and decision.fallback_deep_pro
                and bool(decision.deep_pro_goal.strip())
                and pro_gate_passed
                and can_takeover
            )
            if (
                not trigger_pro_takeover
                and not trigger_deep_pro
                and (
                    requested_pro_takeover
                    or (decision.fallback_deep_pro and bool(decision.deep_pro_goal.strip()))
                )
            ):
                decision.execution_mode = "deep_single"
                if not decision.intents and decision.deep_pro_goal.strip():
                    decision.intents = [
                        IntentTicket(
                            intent_id="fallback_deep_single",
                            goal=decision.deep_pro_goal.strip(),
                            target_surface=challenge.target_url or "/",
                            max_steps=min(8, max(1, remaining_steps)),
                        )
                    ]
                if decision.fallback_deep_pro and decision.deep_pro_goal.strip():
                    self.logger.log_event(
                        "fallback_deep_pro_deferred",
                        challenge_id=challenge.challenge_id,
                        data={
                            "round": state.cairn_round,
                            "global_step": state.global_step,
                            "macro_stage": macro_stage,
                            "can_takeover": can_takeover,
                        },
                    )
            chal_scope = f"{challenge.challenge_id}::gen={state.instance_generation}"

            if trigger_pro_takeover:
                takeover_cap = min(
                    max(1, int(getattr(self.settings.budget, "hot_boost_max_steps", 3) or 3)),
                    max(1, remaining_steps),
                )
                hb_effort_c = (
                    str(getattr(self.settings.budget, "hot_boost_effort", "high") or "high")
                    if bool(getattr(self.settings.budget, "hot_boost_effort_switch_enabled", True))
                    else str(self.settings.llm.fast_reasoning_effort or "low")
                )
                state.pro_takeover_used += 1
                state.pro_takeover_last_step = state.global_step
                self._inject_auth_sessions_to_scope(chal_scope, state, challenge.target_url)
                goal_txt = (
                    decision.deep_pro_goal.strip()
                    or (decision.intents[0].goal if decision.intents else "")
                    or decision.reason_note
                    or "综合黑板全部线索与工具完成高难利用链构造及实证提交"
                )
                # Same-context Hot Boost: never rebuild cold prefix when state.messages already exists
                if len(state.messages) >= 2:
                    takeover_msgs = state.messages
                    takeover_msgs.append(
                        {
                            "role": "user",
                            "content": (
                                f"[Hot Boost 同上下文破局 #{state.pro_takeover_used} | effort={hb_effort_c}]\n"
                                f"- 目标: {goal_txt}\n"
                                f"- 原因: {decision.reason_note or ('连续停滞自动升级' if auto_pro_takeover else 'Reasoner 主动接管')}"
                            ),
                        }
                    )
                else:
                    takeover_msgs = self._call_build_epoch_initial_messages(
                        challenge=challenge,
                        skill_content=skill_content,
                        blackboard_snapshot=self._ensure_clean_blackboard_snapshot(challenge, state),
                        experiences_md=experiences_md,
                        handoff_summary=(
                            f"### Hot Boost 同上下文攻坚（第 {state.pro_takeover_used} 次）\n"
                            f"- 目标: {goal_txt}\n"
                            f"- 原因: {decision.reason_note or ('连续停滞自动升级' if auto_pro_takeover else 'Reasoner 主动接管')}"
                        ),
                        solve_scripts_summary=self._build_solve_scripts_summary(challenge.challenge_id),
                    )
                    state.messages = takeover_msgs
                self.logger.log_event(
                    "cairn_hot_boost_window",
                    challenge_id=challenge.challenge_id,
                    tier="fast",
                    data={
                        "round": state.cairn_round,
                        "max_steps": takeover_cap,
                        "reasoning_effort": hb_effort_c,
                        "auto_triggered": auto_pro_takeover,
                        "goal": goal_txt[:160],
                    },
                )
                solved_tk, tk_status, tk_reason = await self._run_react_window(
                    challenge=challenge,
                    state=state,
                    tier="fast",
                    role="hot_boost",
                    messages=takeover_msgs,
                    max_steps=takeover_cap,
                    round_deadline=round_deadline,
                    phase=phase,
                    global_step_limit=global_step_limit,
                    scope_key=f"{scope_key}:hot_boost",
                    ctx=ctx,
                    steps_executed_ref=steps_executed_ref,
                    force_wrapup_on_exhaust=False,
                    reasoning_effort=hb_effort_c,
                )
                self._harvest_auth_sessions_from_scope(
                    chal_scope, state, challenge.target_url, source_tag="hot_boost"
                )
                if solved_tk:
                    state.solved = True
                    await self._release_instance(
                        state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
                    )
                    self._save_checkpoint(state)
                    self.logger.log_event(
                        "challenge_solved",
                        challenge_id=challenge.challenge_id,
                        data={
                            "global_step": state.global_step,
                            "cairn_round": state.cairn_round,
                            "pro_takeover": True,
                            "flags_collected": state.blackboard.discovered_flags,
                        },
                    )
                    return SolveOutcome(
                        challenge_id=challenge.challenge_id,
                        solved=True,
                        status="solved",
                        steps_executed=steps_executed_ref[0],
                        chap_epochs=state.chap_epoch,
                        reason=tk_reason,
                        blackboard=state.blackboard,
                    )
                if tk_status == "budget_paused":
                    await self._release_instance(
                        state, reset_messages=True, on_lifecycle_event=on_lifecycle_event
                    )
                    self._save_checkpoint(state)
                    return SolveOutcome(
                        challenge_id=challenge.challenge_id,
                        solved=False,
                        status=tk_status,  # type: ignore[arg-type]
                        steps_executed=steps_executed_ref[0],
                        chap_epochs=state.chap_epoch,
                        reason=tk_reason,
                        blackboard=state.blackboard,
                    )
                if tk_status == "step_slice_done":
                    extended, next_dl = self._try_extend_slice_in_place(
                        challenge=challenge,
                        state=state,
                        reason=tk_reason,
                        global_step_limit=global_step_limit,
                        has_idle_competitor=has_idle_competitor,
                    )
                    if extended:
                        round_deadline = next_dl
                        extended_in_place_pro = True
                    else:
                        await self._release_instance(
                            state, reset_messages=True, on_lifecycle_event=on_lifecycle_event
                        )
                        self._save_checkpoint(state)
                        return SolveOutcome(
                            challenge_id=challenge.challenge_id,
                            solved=False,
                            status="step_slice_done",
                            steps_executed=steps_executed_ref[0],
                            chap_epochs=state.chap_epoch,
                            reason=tk_reason,
                            blackboard=state.blackboard,
                        )
            elif trigger_deep_pro:
                state.pro_takeover_used += 1
                state.pro_takeover_last_step = state.global_step
                deep_cap = min(
                    max(1, int(getattr(self.settings.budget, "hot_boost_max_steps", 3) or 3)),
                    max(1, remaining_steps),
                )
                hb_effort_d = (
                    str(getattr(self.settings.budget, "hot_boost_effort", "high") or "high")
                    if bool(getattr(self.settings.budget, "hot_boost_effort_switch_enabled", True))
                    else str(self.settings.llm.fast_reasoning_effort or "low")
                )
                self._inject_auth_sessions_to_scope(chal_scope, state, challenge.target_url)
                if len(state.messages) >= 2:
                    deep_msgs = state.messages
                    deep_msgs.append(
                        {
                            "role": "user",
                            "content": (
                                f"[Hot Boost 专项排障 #{state.pro_takeover_used} | effort={hb_effort_d}]\n"
                                f"- 目标: {decision.deep_pro_goal}\n"
                                f"- 原因: {decision.reason_note}"
                            ),
                        }
                    )
                else:
                    deep_msgs = self._call_build_epoch_initial_messages(
                        challenge=challenge,
                        skill_content=skill_content,
                        blackboard_snapshot=self._ensure_clean_blackboard_snapshot(challenge, state),
                        experiences_md=experiences_md,
                        handoff_summary=f"### Hot Boost 专项排障\n- 目标: {decision.deep_pro_goal}\n- 原因: {decision.reason_note}",
                        solve_scripts_summary=self._build_solve_scripts_summary(challenge.challenge_id),
                    )
                    state.messages = deep_msgs
                self.logger.log_event(
                    "cairn_deep_hot_boost_window",
                    challenge_id=challenge.challenge_id,
                    tier="fast",
                    data={
                        "round": state.cairn_round,
                        "reasoning_effort": hb_effort_d,
                        "goal": decision.deep_pro_goal[:160],
                    },
                )
                solved_deep, deep_status, deep_reason = await self._run_react_window(
                    challenge=challenge,
                    state=state,
                    tier="fast",
                    role="solver",
                    messages=deep_msgs,
                    max_steps=deep_cap,
                    round_deadline=round_deadline,
                    phase=phase,
                    global_step_limit=global_step_limit,
                    scope_key=f"{scope_key}:deep",
                    ctx=ctx,
                    steps_executed_ref=steps_executed_ref,
                    reasoning_effort=hb_effort_d,
                )
                self._harvest_auth_sessions_from_scope(
                    chal_scope, state, challenge.target_url, source_tag="hot_boost_deep"
                )
                if solved_deep:
                    state.solved = True
                    await self._release_instance(
                        state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
                    )
                    self._save_checkpoint(state)
                    return SolveOutcome(
                        challenge_id=challenge.challenge_id,
                        solved=True,
                        status="solved",
                        steps_executed=steps_executed_ref[0],
                        chap_epochs=state.chap_epoch,
                        reason=deep_reason,
                        blackboard=state.blackboard,
                    )
                if deep_status == "budget_paused":
                    await self._release_instance(
                        state, reset_messages=True, on_lifecycle_event=on_lifecycle_event
                    )
                    self._save_checkpoint(state)
                    return SolveOutcome(
                        challenge_id=challenge.challenge_id,
                        solved=False,
                        status=deep_status,  # type: ignore[arg-type]
                        steps_executed=steps_executed_ref[0],
                        chap_epochs=state.chap_epoch,
                        reason=deep_reason,
                        blackboard=state.blackboard,
                    )
                if deep_status == "step_slice_done":
                    extended, next_dl = self._try_extend_slice_in_place(
                        challenge=challenge,
                        state=state,
                        reason=deep_reason,
                        global_step_limit=global_step_limit,
                        has_idle_competitor=has_idle_competitor,
                    )
                    if extended:
                        round_deadline = next_dl
                        extended_in_place_pro = True
                    else:
                        await self._release_instance(
                            state, reset_messages=True, on_lifecycle_event=on_lifecycle_event
                        )
                        self._save_checkpoint(state)
                        return SolveOutcome(
                            challenge_id=challenge.challenge_id,
                            solved=False,
                            status="step_slice_done",
                            steps_executed=steps_executed_ref[0],
                            chap_epochs=state.chap_epoch,
                            reason=deep_reason,
                            blackboard=state.blackboard,
                        )
            else:
                # Filter out any historical container IPs before dispatching to Workers
                effective_worker_mode: Literal["parallel", "deep_single"] = (
                    "deep_single"
                    if decision.execution_mode in ("deep_single", "pro_takeover")
                    else "parallel"
                )
                ruled_items_list = filter_stale_host_items(
                    [r.item for r in state.blackboard.ruled_out[-20:]]
                    + [f"flag_candidate:{rf}" for rf in state.blackboard.rejected_flags[-10:]],
                    challenge.target_url,
                )
                if effective_worker_mode == "deep_single":
                    tickets = list(decision.intents[:1])
                else:
                    tickets = list(decision.intents[: self.settings.budget.max_intent_workers])

                if not tickets:
                    untested = [
                        n for n in state.blackboard.attack_surface.values() if n.status in ("untested", "probing")
                    ]
                    if untested:
                        limit_fb = 1 if effective_worker_mode == "deep_single" else self.settings.budget.max_intent_workers
                        for idx_n, node in enumerate(untested[:limit_fb], 1):
                            tickets.append(
                                IntentTicket(
                                    intent_id=f"fallback_s{idx_n}",
                                    goal=f"对目标面 {node.target} 进行实证漏洞探测与安全边界验证",
                                    target_surface=node.target,
                                    avoid_list=ruled_items_list,
                                    max_steps=(
                                        min(10, self.settings.budget.intent_worker_max_steps)
                                        if effective_worker_mode == "deep_single"
                                        else min(5, self.settings.budget.intent_worker_max_steps)
                                    ),
                                )
                            )
                    else:
                        tickets.append(
                            IntentTicket(
                                intent_id="fallback_primary",
                                goal="测绘主目标端点并实证排查可利用漏洞或获取 Flag",
                                target_surface=challenge.target_url or "/",
                                avoid_list=ruled_items_list,
                                max_steps=(
                                    min(10, self.settings.budget.intent_worker_max_steps)
                                    if effective_worker_mode == "deep_single"
                                    else min(5, self.settings.budget.intent_worker_max_steps)
                                ),
                            )
                        )
                else:
                    for tk in tickets:
                        merged_avoid = filter_stale_host_items(
                            list(dict.fromkeys([*tk.avoid_list, *ruled_items_list])),
                            challenge.target_url,
                        )
                        tk.avoid_list = merged_avoid
                        if effective_worker_mode == "deep_single":
                            tk.max_steps = max(8, min(tk.max_steps or 10, self.settings.budget.intent_worker_max_steps))
                        else:
                            tk.max_steps = max(1, min(tk.max_steps, self.settings.budget.intent_worker_max_steps))

                # Phase 3: Concurrent or Deep-Single Stateless Flash IntentWorkers via asyncio.gather
                seed_sessions = self._collect_active_sessions(state)
                self.logger.log_event(
                    "cairn_explore_dispatch",
                    challenge_id=challenge.challenge_id,
                    data={
                        "round": state.cairn_round,
                        "execution_mode": effective_worker_mode,
                        "workers": [t.intent_id for t in tickets],
                        "seeded_sessions": list(seed_sessions.keys()),
                    },
                )
                raw_results = await asyncio.gather(
                    *(
                        self.intent_worker.run_intent(
                            challenge=challenge,
                            skill_content=skill_content,
                            ticket=tk,
                            execution_mode=effective_worker_mode,
                            generation=state.instance_generation,
                            cairn_round=state.cairn_round,
                            deadline_mono=round_deadline,
                            log_dir=self.settings.logs_dir,
                            initial_sessions=seed_sessions or None,
                            blackboard=state.blackboard,
                            step_limit_override=eff_step_cap,
                            experiences_md=experiences_md,
                        )
                        for tk in tickets
                    ),
                    return_exceptions=True,
                )
                for tk, res_item in zip(tickets, raw_results):
                    if isinstance(res_item, BaseException):
                        round_observations.append(
                            IntentObservation(
                                intent_id=tk.intent_id,
                                ok=False,
                                status="inconclusive",
                                conclusion=f"Worker 异常中断: {type(res_item).__name__}: {res_item}",
                            )
                        )
                    else:
                        round_observations.append(res_item)

            # Phase 4: Conclude & Verification Gate
            max_worker_steps = max((o.steps_used for o in round_observations), default=0)
            if max_worker_steps > 0:
                state.global_step += max_worker_steps
                steps_executed_ref[0] += max_worker_steps
                # Weight parallel / deep_single rounds by macro effort so 50-80 step caps permit 15+ rounds
                macro_worker_cost = min(
                    3 if decision.execution_mode == "parallel" else 4,
                    (max_worker_steps + 1) // 2,
                )
                cstats.steps_used += max(0, macro_worker_cost - 1)

            claims_for_store: list[dict[str, Any]] = []
            candidate_flags: list[tuple[str, IntentObservation]] = []

            for obs in round_observations:
                if obs.full_log_path:
                    state.blackboard.add_artifact(obs.full_log_path)
                for f_dict in obs.discovered_facts:
                    stmt = str(f_dict.get("statement", "")).strip()
                    if not stmt:
                        continue
                    ev = str(f_dict.get("evidence", "")).strip()
                    short_refs = [
                        shorten_evidence_ref(str(r))
                        for r in (f_dict.get("evidence_refs") or [])
                        if str(r).strip()
                    ][:1]
                    full_refs = [
                        str(r).strip()
                        for r in (f_dict.get("full_evidence_refs") or f_dict.get("evidence_refs") or [])
                        if str(r).strip()
                    ]
                    # STRICT GATE: Never promote candidate -> verified without genuine runtime tool evidence_refs
                    has_verified_proof = bool(full_refs and ev)
                    claim_state: Literal["verified", "candidate"] = "verified" if has_verified_proof else "candidate"
                    state.blackboard.add_fact(
                        stmt,
                        evidence=ev or f"worker:{obs.intent_id}",
                        evidence_refs=short_refs,
                        step=state.global_step,
                        state=claim_state,
                    )
                    claims_for_store.append(
                        {
                            "claim_id": f"w_{obs.intent_id}_{len(claims_for_store) + 1}",
                            "statement": stmt,
                            "evidence_refs": full_refs,
                            "evidence_text": ev or f"worker:{obs.intent_id}",
                            "state": claim_state,
                            "source_step": state.global_step,
                        }
                    )
                for cred in obs.discovered_credentials:
                    raw_cred_s = str(cred or "").strip()
                    if not raw_cred_s:
                        continue
                    has_ref = bool(obs.evidence_refs)
                    short_cred_ref = [shorten_evidence_ref(obs.evidence_refs[-1])] if has_ref else []
                    # WP-A1 / F-131 / F-134: NEVER leak raw secret into verified_facts/messages/checkpoint;
                    # reject self-refs/placeholders/malformed entries with structured event and ZERO fact writes!
                    from tihu_agent.core.broker import is_self_ref_or_placeholder as _is_bad_cred_val

                    valid_pair = (
                        not _is_bad_cred_val(raw_cred_s)
                        and ":" in raw_cred_s
                        and not raw_cred_s.lower().startswith(("http://", "https://", "cred://"))
                    )
                    if not valid_pair:
                        if self.broker is not None and hasattr(self.broker, "_emit_event"):
                            self.broker._emit_event(
                                "cred_ingest_rejected_self_ref",
                                challenge.challenge_id,
                                {
                                    "reason": "invalid_or_self_ref_worker_cred_format",
                                    "source": "cairn_worker",
                                    "intent_id": obs.intent_id[:64],
                                },
                            )
                        continue
                    u_part, _, s_part = raw_cred_s.partition(":")
                    u_clean = u_part.strip()[:120]
                    s_clean = s_part.strip()
                    if not (
                        u_clean
                        and not _is_bad_cred_val(u_clean)
                        and s_clean
                        and not _is_bad_cred_val(s_clean)
                    ):
                        if self.broker is not None and hasattr(self.broker, "_emit_event"):
                            self.broker._emit_event(
                                "cred_ingest_rejected_self_ref",
                                challenge.challenge_id,
                                {
                                    "reason": "invalid_or_self_ref_worker_user_or_secret",
                                    "source": "cairn_worker",
                                    "intent_id": obs.intent_id[:64],
                                },
                            )
                        continue
                    cairn_cred_ref = self.broker.register_cred(
                        challenge.challenge_id,
                        username=u_clean,
                        secret_value=s_clean,
                        service="discovered",
                        host_role="entry",
                        evidence_ref=short_cred_ref[0] if short_cred_ref else "",
                    )
                    if cairn_cred_ref and cairn_cred_ref.startswith("cred://"):
                        c_stmt = f"发现凭证 ({obs.intent_id}): ref={cairn_cred_ref} user={u_clean}"
                        if self.broker is not None:
                            try:
                                c_stmt = str(
                                    self.broker.scrub_secrets(c_stmt, challenge_id=challenge.challenge_id)
                                )
                            except Exception:
                                pass
                        cur_gen_cairn = max(1, int(state.instance_generation or 1))
                        state.blackboard.add_fact(
                            c_stmt,
                            evidence=f"worker={obs.intent_id}",
                            evidence_refs=short_cred_ref,
                            step=state.global_step,
                            state="verified" if has_ref else "candidate",
                            validate_evidence_registry=True,
                            current_gen=cur_gen_cairn,
                        )
                for surf in obs.new_surfaces:
                    tgt = surf.get("target", "").strip()
                    if tgt:
                        st_raw = surf.get("status", "probing")
                        st_val = st_raw if st_raw in ("untested", "probing", "exploited", "dead") else "probing"
                        state.blackboard.upsert_target(
                            tgt,
                            surface_type=surf.get("surface_type", "endpoint"),
                            target=tgt,
                            status=st_val,  # type: ignore[arg-type]
                            notes=surf.get("notes", ""),
                            step=state.global_step,
                        )
                for dead in obs.ruled_out_paths:
                    item = str(dead.get("item") or dead.get("tried") or "").strip()
                    if item:
                        state.blackboard.rule_out(
                            item,
                            reason=str(dead.get("reason") or dead.get("observed") or "确认无效路径").strip(),
                            step=state.global_step,
                            tried=str(dead.get("tried", "") or "").strip(),
                            observed=str(dead.get("observed", "") or "").strip(),
                            excluded=str(dead.get("excluded", "") or "").strip(),
                        )
                for sess in obs.captured_sessions:
                    sname = str(sess.get("session_name", "")).strip()
                    cdict = sess.get("cookies") or {}
                    if sname and isinstance(cdict, dict) and cdict:
                        state.blackboard.upsert_auth_session(
                            AuthSessionRecord(
                                session_name=sname,
                                role_hint=str(sess.get("role_hint", "")),
                                cookies={str(k): str(v) for k, v in cdict.items()},
                                origin_url=str(sess.get("origin_url") or challenge.target_url or ""),
                                notes=str(sess.get("notes") or f"worker:{obs.intent_id}"),
                                generation=state.instance_generation,
                            )
                        )
                for fl in obs.candidate_flags:
                    if fl and fl not in state.blackboard.discovered_flags:
                        candidate_flags.append((fl, obs))

            # Pre-commit AdvisorReview contradiction & missing-ref guard
            post_verdict = self.advisor.review(
                state.blackboard,
                current_step=state.global_step,
                enabled=self.settings.enable_advisor_review,
            )
            if post_verdict.contradictions:
                ruled_lower = {r.item.strip().lower() for r in state.blackboard.ruled_out}
                for f_entry in state.blackboard.verified_facts:
                    s_low = f_entry.statement.strip().lower()
                    if any(ri and (ri == s_low or (len(ri) >= 6 and ri in s_low)) for ri in ruled_lower):
                        f_entry.state = "disputed"
                        for cs in claims_for_store:
                            if cs["statement"].strip().lower() == s_low:
                                cs["state"] = "disputed"

            if self.evidence_store is not None and claims_for_store:
                self.evidence_store.commit_handoff_transaction(
                    scope_key=f"{scope_key}:cairn:r{state.cairn_round}",
                    epoch=state.cairn_round,
                    from_seq=max(0, state.global_step - max_worker_steps - 1),
                    through_seq=state.global_step,
                    schema_version="cairn.v0.4.1",
                    source_digest=post_verdict.snapshot_digest,
                    confirmed_ids=[c["claim_id"] for c in claims_for_store if c["state"] == "verified"],
                    disputed_ids=[c["claim_id"] for c in claims_for_store if c["state"] == "disputed"],
                    missing_refs=list(post_verdict.missing_refs),
                    summary_text=f"Cairn 第 {state.cairn_round} 轮: {state.last_reason_note}",
                    claims=claims_for_store,
                )

            # Verification Gate before submitting candidate flags
            seen_flags_this_round: set[str] = set()
            for fl, obs in candidate_flags:
                if (
                    fl in seen_flags_this_round
                    or fl in state.blackboard.discovered_flags
                    or fl in (getattr(state.blackboard, "duplicate_flags", None) or [])
                    or state.blackboard.is_flag_rejected(fl)
                ):
                    continue
                if ctx.failed_flag_submits_this_slice >= ctx.max_failed_flag_submits_per_slice:
                    break
                seen_flags_this_round.add(fl)
                if not await self._verify_flag_candidate(challenge=challenge, flag_str=fl, obs=obs):
                    state.blackboard.add_fact(
                        f"验证门拦截未实证候选 Flag: {fl}",
                        evidence="真实工具日志无字面回显或属于模板占位符",
                        step=state.global_step,
                        state="candidate",
                    )
                    continue
                cur_gen_c = int(state.instance_generation) if int(state.instance_generation or 0) > 0 else None
                gate_ok_c, _gate_reason_c = verify_exploit_claim_gate(
                    fl,
                    evidence_refs=obs.evidence_refs,
                    observed_outputs=obs.observed_tool_snippets or None,
                    current_gen=cur_gen_c,
                    evidence_gen=cur_gen_c,
                )
                if not gate_ok_c:
                    state.blackboard.add_fact(
                        f"验证门拦截未实证候选 Flag: {fl}",
                        evidence="mechanical_gate_missing_evidence",
                        step=state.global_step,
                        state="candidate",
                    )
                    continue
                now_mono_c = time.monotonic()
                if self._last_flag_submit_mono > 0.0:
                    elapsed_c = now_mono_c - self._last_flag_submit_mono
                    if elapsed_c < 0.5:
                        await asyncio.sleep(0.5 - elapsed_c)
                self._last_flag_submit_mono = time.monotonic()
                self.broker.bind_blackboard(challenge.challenge_id, state.blackboard)
                broker_res_c = await self.broker.submit_candidate(
                    challenge.challenge_id,
                    fl,
                    evidence_refs=obs.evidence_refs,
                    observed_outputs=obs.observed_tool_snippets or None,
                    current_gen=cur_gen_c,
                    evidence_gen=cur_gen_c,
                    source="cairn_verification_gate",
                    require_evidence=True,
                )
                if broker_res_c.get("error") == "mechanical_gate_missing_evidence":
                    continue
                acc_v = bool(broker_res_c.get("accepted", False))
                dup_v = bool(broker_res_c.get("is_duplicate", False))
                new_acc_v = bool(broker_res_c.get("is_new_flag_accepted", False))
                comp_v = bool(broker_res_c.get("challenge_completed", False))
                delta_v = float(broker_res_c.get("score_delta", 0.0) or 0.0)
                msg_v = str(broker_res_c.get("message") or broker_res_c.get("error") or "")
                self.logger.log_event(
                    "flag_submit",
                    challenge_id=challenge.challenge_id,
                    data={
                        "accepted": acc_v,
                        "is_duplicate": dup_v,
                        "is_new_flag_accepted": new_acc_v,
                        "completed": comp_v,
                        "score_delta": delta_v,
                        "flag_sha256_prefix": _flag_sha256_prefix(fl),
                        "source": "cairn_verification_gate",
                        "msg": msg_v[:120],
                    },
                )
                if acc_v:
                    if new_acc_v:
                        ctx.failed_flag_submits_this_slice = 0
                    if not comp_v:
                        state.multi_flag_detected = True
                        self._effective_challenge_budget_caps(state, global_step_limit)
                    if comp_v:
                        state.solved = True
                        await self._release_instance(
                            state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
                        )
                        self._save_checkpoint(state)
                        self.logger.log_event(
                            "challenge_solved",
                            challenge_id=challenge.challenge_id,
                            data={
                                "global_step": state.global_step,
                                "cairn_round": state.cairn_round,
                                "flags_collected": state.blackboard.discovered_flags,
                            },
                        )
                        return SolveOutcome(
                            challenge_id=challenge.challenge_id,
                            solved=True,
                            status="solved",
                            steps_executed=steps_executed_ref[0],
                            chap_epochs=state.chap_epoch,
                            reason=msg_v,
                            blackboard=state.blackboard,
                        )
                else:
                    ctx.failed_flag_submits_this_slice += 1
                    state.blackboard.rule_out(
                        f"flag_candidate:{fl}",
                        reason=f"平台拒收答案: {msg_v[:120]}",
                        step=state.global_step,
                    )

            # Dirty-state cleanup for completed worker round (preserve challenge-level Blackboard only)
            round_scope_prefix = f"{challenge.challenge_id}::gen={state.instance_generation}::r{state.cairn_round}"
            for registry in (self.registry, self.intent_worker.registry):
                for t_name in registry.list_names():
                    tobj = registry.get(t_name)
                    if hasattr(tobj, "clear_scope") and callable(getattr(tobj, "clear_scope")):
                        tobj.clear_scope(round_scope_prefix)
            await terminate_scope_subprocesses(round_scope_prefix)

            made_progress = (
                len(state.blackboard.verified_only()) > verified_before
                or sum(1 for n in state.blackboard.attack_surface.values() if n.status == "exploited") > exploited_before
                or _bb_effective_correct_flags(state.blackboard) > flags_before
                or ctx.blackboard_progressed
            )
            # WP-C: Campaign Controller production wiring in Cairn mode
            camp_ran_c, camp_solved_c, camp_msg_c, camp_growth_c = await self._maybe_run_campaign_parallel_wave(
                challenge=challenge,
                state=state,
                skill_content=skill_content,
                experiences_md=experiences_md,
                round_deadline=round_deadline,
                global_step_limit=global_step_limit,
                ctx=ctx,
                solver_mode_tag="cairn",
                append_to_messages=False,
            )
            if camp_solved_c:
                state.solved = True
                await self._release_instance(
                    state, reset_messages=False, on_lifecycle_event=on_lifecycle_event
                )
                self._save_checkpoint(state)
                self.logger.log_event(
                    "challenge_solved",
                    challenge_id=challenge.challenge_id,
                    data={
                        "global_step": state.global_step,
                        "cairn_round": state.cairn_round,
                        "campaign_parallel": True,
                        "flags_collected": state.blackboard.discovered_flags,
                    },
                )
                return SolveOutcome(
                    challenge_id=challenge.challenge_id,
                    solved=True,
                    status="solved",
                    steps_executed=steps_executed_ref[0],
                    chap_epochs=state.chap_epoch,
                    reason=camp_msg_c,
                    blackboard=state.blackboard,
                    lease_reused=bool(lease_reused),
                    close_avoided=False,
                    forced_ttl=bool(forced_ttl_on_entry),
                    adapter_close_called=True,
                    recovery_calls=int(recovery_calls),
                )
            if camp_ran_c and camp_growth_c > 0:
                made_progress = True
            last_round_promising = (
                made_progress
                or len(state.blackboard.attack_surface) > surfaces_before
                or bool(candidate_flags)
            )
            strong_signal_in_slice = (
                state.multi_flag_detected
                or (len(state.blackboard.auth_sessions) > baseline_sessions_at_entry)
                or ((len(state.blackboard.verified_only()) - baseline_verified_at_entry) >= 2)
            )
            if strong_signal_in_slice:
                state.promising_bonus_granted = True
                self._effective_challenge_budget_caps(state, global_step_limit)
                if (
                    not extra_promising_deadline_granted
                    and round_deadline is not None
                    and (round_deadline - time.monotonic()) < 180.0
                ):
                    round_deadline = round_deadline + 120.0
                    extra_promising_deadline_granted = True
            self.budget.record_step(
                challenge.challenge_id,
                made_progress=made_progress,
                step_elapsed_sec=max(0.001, time.monotonic() - round_t0),
            )
            for obs in round_observations:
                for snip in obs.observed_tool_snippets[-4:]:
                    if snip:
                        cairn_recent_outputs.append(snip[:400])
                if len(cairn_recent_outputs) > 16:
                    cairn_recent_outputs = cairn_recent_outputs[-16:]
            state.sessions_used += len(round_observations)
            if made_progress:
                state.stagnant_rounds = 0
            elif extended_in_place_pro:
                last_round_promising = True
            else:
                state.stagnant_rounds += 1
            self._save_checkpoint(state)

            zero_signal_now = (
                not self._has_interactive_breakthrough(state.blackboard)
                and len(state.blackboard.attack_surface) <= surfaces_before
            )
            stagnant_limit = (
                self.settings.budget.zero_signal_stagnant_rounds if zero_signal_now else 5
            )
            if state.stagnant_rounds >= stagnant_limit and not last_round_promising:
                rem_sess_st = (
                    (self.settings.budget.session_hours * 3600.0) - self.budget.effective_elapsed_sec()
                    if self._local_session_timeout_enabled()
                    else 86400.0
                )
                can_keep_st, _ = self.budget.can_continue_challenge(
                    challenge.challenge_id,
                    self.settings.budget,
                    step_limit_override=eff_step_cap,
                    cost_limit_multiplier=eff_cost_mult,
                )
                if (
                    (
                        effective_schedule_mode == "single_challenge_stream"
                        or (
                            is_small_suite
                            and remaining_unsolved_count is not None
                            and remaining_unsolved_count <= 2
                        )
                    )
                    and rem_sess_st > 180.0
                    and (round_deadline is None or (round_deadline - time.monotonic()) > 180.0)
                    and can_keep_st
                ):
                    state.stagnant_rounds = 0
                    force_pro_takeover_next = True
                    state.last_reason_note = (
                        "单题流式/少题尾声深度重构视角：禁止重复已失败路径，请切换攻击家族或依赖注入/反序列化链"
                    )
                    self.logger.log_event(
                        "stream_mode_stagnation_reset"
                        if effective_schedule_mode == "single_challenge_stream"
                        else "small_suite_stagnation_reset",
                        challenge_id=challenge.challenge_id,
                        data={
                            "round": state.cairn_round,
                            "trigger": "stagnant_rounds_exhausted",
                            "pro_takeover_used": state.pro_takeover_used,
                        },
                    )
                    self._save_checkpoint(state)
                    continue
                if (not zero_signal_now) and self._should_intercept_early_stop(
                    challenge=challenge,
                    state=state,
                    eff_step_cap=eff_step_cap,
                    eff_cost_mult=eff_cost_mult,
                    trigger="cairn_stagnant_rounds_exhausted",
                ):
                    state.stagnant_rounds = 0
                    state.last_reason_note = (
                        "最低投入护栏拦截早退：存在交互信号且未达最低有效探索步数，请切换攻击路径继续深挖"
                    )
                    self._save_checkpoint(state)
                    continue
                return await _close_or_solve_cairn(
                    "circuit_broken",
                    "cairn_zero_signal_stagnant_exhausted"
                    if zero_signal_now
                    else "cairn_stagnant_rounds_exhausted",
                    close_kind="final_close",
                )

    async def _solve_react_in_scope(
        self,
        *,
        challenge: ChallengeSpec,
        state: ChallengeCheckpoint,
        phase: SchedulePhase,
        max_steps_this_slice: int | None,
        global_step_limit: int | None,
        scope_key: str,
        ctx: _SolverRuntimeContext,
        solved_challenges_count: int | None = None,
        lease_reused: bool = False,
        forced_ttl_on_entry: bool = False,
        recovery_calls: int = 0,
        recovery_plan: dict[str, Any] | None = None,
    ) -> SolveOutcome:
        challenge = self._bind_tools_in_scope(challenge, state)

        if len(state.messages) < 2 or state.messages[0].get("content") != self.system_prompt:
            state.messages = self._build_fresh_epoch_messages(
                challenge, state.blackboard, state.current_handoff_summary
            )

        ctx.challenge_id = challenge.challenge_id
        ctx.category = str(challenge.category or "")
        ctx.blackboard = state.blackboard
        ctx.solved_result = None
        self._ctx.challenge_id = challenge.challenge_id
        self._ctx.blackboard = state.blackboard

        steps_this_slice = 0
        tool_schemas = self.registry.openai_schemas()

        while True:
            cstats = self.budget.get_challenge_stats(challenge.challenge_id)

            if max_steps_this_slice is not None and steps_this_slice >= max_steps_this_slice:
                state.error_streak = 0
                state.pro_error_streak = 0
                if len(state.messages) > 3:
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
                await self._release_instance(state, reset_messages=False)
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

            eff_step_limit_r, eff_cost_mult_r = self._effective_challenge_budget_caps(state, global_step_limit)
            can_go, budget_reason = self.budget.can_continue_challenge(
                challenge.challenge_id,
                self.settings.budget,
                step_limit_override=eff_step_limit_r,
                cost_limit_multiplier=eff_cost_mult_r,
            )
            if not can_go:
                grace_status_r, grace_msg_r = await self._run_frozen_schema_grace_wrapup(
                    challenge=challenge,
                    state=state,
                    budget_reason=budget_reason,
                    eff_cost_mult=eff_cost_mult_r,
                    global_step_limit=global_step_limit,
                    messages=state.messages,
                    tool_schemas=tool_schemas,
                    round_deadline=None,
                    scope_key=scope_key,
                    ctx=ctx,
                )
                if grace_status_r == "solved":
                    state.solved = True
                    await self._release_instance(state, reset_messages=False)
                    self._save_checkpoint(state)
                    self.logger.log_event(
                        "challenge_solved",
                        challenge_id=challenge.challenge_id,
                        data={
                            "global_step": state.global_step,
                            "chap_epoch": state.chap_epoch,
                            "grace_wrapup": True,
                            "flags_collected": state.blackboard.discovered_flags,
                        },
                    )
                    return SolveOutcome(
                        challenge_id=challenge.challenge_id,
                        solved=True,
                        status="solved",
                        steps_executed=steps_this_slice,
                        chap_epochs=state.chap_epoch,
                        reason=grace_msg_r,
                        blackboard=state.blackboard,
                    )
                if grace_status_r == "bonus_granted":
                    continue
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

            # Lossless observation masking first, then archive/CHAP if still over watermark (v1.2.0)
            ctx_thr_r = _resolve_context_thresholds(self.settings, "fast")
            _arch_id_r, _masked_r = self._compact_context_with_mask_first(
                state.messages,
                scope_key=f"{challenge.challenge_id}::gen={state.instance_generation}::react",
                challenge_id=challenge.challenge_id,
                max_est_tokens=ctx_thr_r["archive_max_tokens"],
                low_watermark_tokens=ctx_thr_r["low_watermark_tokens"],
                keep_recent_turns=ctx_thr_r["keep_recent_turns"],
            )
            if _arch_id_r is not None or _masked_r > 0:
                state.last_prompt_tokens = estimate_messages_tokens(state.messages)
            self.handoff_mgr.token_threshold = ctx_thr_r["chap_token_threshold"]

            # Check CHAP handoff BEFORE calling LLM if current epoch reached threshold
            should_chap, chap_reason = self.handoff_mgr.should_handoff(
                steps_in_epoch=state.steps_in_epoch,
                last_prompt_tokens=state.last_prompt_tokens,
            )
            if should_chap:
                if len(state.messages) <= 3 and state.current_handoff_summary:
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
                    fresh_react_msgs = self._build_fresh_epoch_messages(
                        challenge, state.blackboard, state.current_handoff_summary
                    )
                    state.messages = self._rebuild_messages_preserving_prefix(
                        state.messages, fresh_react_msgs
                    )
                    self._save_checkpoint(state)

            # Evaluate HintChestPolicy gates BEFORE querying get_hint_info() so disabled/ineligible
            # paths make zero side-effectful HTTP requests to /hint.
            if (
                self.settings.hint_mode != "disabled"
                and not state.blackboard.unlocked_hints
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
                    and (
                        challenge.category in self.settings.budget.hint_high_stall_categories
                        or (self.settings.hint_mode == "extreme_fallback" and phase == "endgame")
                    )
                    and not (self.settings.hint_mode == "extreme_fallback" and phase != "endgame")
                ):
                    hint_info = await self.adapter.get_hint_info(challenge.challenge_id)
                    eval_kwargs_r: dict[str, Any] = {
                        "challenge": challenge,
                        "stats": cstats,
                        "hint_info": hint_info,
                        "available_points": balance,
                        "phase": phase,
                    }
                    if (
                        solved_challenges_count is not None
                        and "solved_challenges_count"
                        in inspect.signature(self.hint_policy.evaluate).parameters
                    ):
                        eval_kwargs_r["solved_challenges_count"] = solved_challenges_count
                    decision = await self.hint_policy.evaluate(**eval_kwargs_r)
                    self.logger.log_event(
                        "hint_decision",
                        challenge_id=challenge.challenge_id,
                        data={"should_unlock": decision.should_unlock, "reason": decision.reason},
                    )
                    if decision.should_unlock:
                        try:
                            hint_text = await self.adapter.unlock_hint(challenge.challenge_id)
                        except Exception as exc:
                            hint_text = ""
                            self.logger.log_event(
                                "hint_unlock_error",
                                challenge_id=challenge.challenge_id,
                                data={
                                    "global_step": state.global_step,
                                    "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                                },
                            )
                        if hint_text:
                            if hint_text not in state.blackboard.unlocked_hints:
                                state.blackboard.unlocked_hints.append(hint_text)
                            state.messages.append(
                                {"role": "user", "content": f"[Unlocked Platform Hint]: {hint_text}"}
                            )

            t0 = time.monotonic()
            state.global_step += 1
            state.steps_in_epoch += 1
            steps_this_slice += 1
            ctx.current_step = state.global_step
            ctx.blackboard_progressed = False
            ctx.rule_out_recorded = False
            ctx.failed_flag_submits_this_turn = 0

            # Pure Flash routing (v1.2.0): always tier="fast"
            tier_to_use: ModelTier = "fast"
            state.active_tier = "fast"
            try:
                resp = await self.llm_router.chat(
                    tier="fast",
                    messages=state.messages,
                    tools=tool_schemas,
                    scope_key=scope_key,
                    role="solver",
                    challenge_id=challenge.challenge_id,
                )
                if hasattr(self.budget, "record_round_trip"):
                    self.budget.record_round_trip(challenge.challenge_id)
            except Exception as llm_exc:
                for failed_rec in getattr(llm_exc, "receipts", []):
                    self.budget.record_receipt(
                        self.settings, failed_rec, challenge_id=challenge.challenge_id, tier="fast"
                    )
                raise
            state.last_prompt_tokens = resp.usage.prompt_tokens
            call_cost = 0.0
            if resp.receipts:
                for rec in resp.receipts:
                    accepted, c_delta = self.budget.record_receipt(
                        self.settings, rec, challenge_id=challenge.challenge_id, tier=tier_to_use
                    )
                    if accepted and c_delta is not None:
                        call_cost = round(call_cost + c_delta, 8)
                    elif not accepted and rec.cost_usd is not None:
                        call_cost = round(call_cost + float(rec.cost_usd), 8)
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
                async def _exec_one_legacy(_pos: int, tc_item: Any) -> ToolResult:
                    tool = self.registry.get(tc_item.name)
                    if tool is None:
                        return ToolResult(
                            ok=False,
                            summary=f"Unknown tool '{tc_item.name}'.",
                            error=f"unknown_tool:{tc_item.name}",
                        )
                    return await tool.safe_execute(
                        log_dir=self.settings.logs_dir,
                        **tc_item.arguments,
                    )

                _leg_parallel = max(1, int(getattr(self.settings.budget, "tool_parallelism", 1) or 1))
                leg_results, leg_wait_ms = await execute_tool_calls_two_phase(
                    resp.tool_calls,
                    _exec_one_legacy,
                    max_parallel=_leg_parallel,
                )
                if hasattr(self.budget, "record_tool_telemetry"):
                    self.budget.record_tool_telemetry(
                        challenge.challenge_id, len(resp.tool_calls), leg_wait_ms
                    )

                # Phase 2: strictly serial ordered post-processing
                for idx, tc in enumerate(resp.tool_calls):
                    result = leg_results[idx]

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

                    tool_content = _wrap_untrusted_tool_output(
                        tc.name, result.summary, nonce=self.prompt_fence_nonce
                    )
                    if result.full_log_path and result.full_log_path not in result.summary:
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

            if ctx.multi_flag_detected:
                state.multi_flag_detected = True
                self._effective_challenge_budget_caps(state, global_step_limit)
            if ctx.blackboard_progressed or (
                ctx.solved_result is not None and _is_new_flag_accepted(ctx.solved_result)
            ):
                made_progress = True

            elapsed_step = max(0.001, time.monotonic() - t0)
            self.budget.record_step(
                challenge.challenge_id,
                made_progress=made_progress,
                step_elapsed_sec=elapsed_step,
            )

            # Check if ALL flags for this challenge are completed
            if ctx.solved_result is not None and ctx.solved_result.challenge_completed:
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
                    reason=ctx.solved_result.message,
                    blackboard=state.blackboard,
                )
            ctx.solved_result = None

            # Repeated-error tracking & circuit breaker (pure Flash: zero Pro escalation)
            if step_had_error:
                if step_error_sig == state.last_error_signature:
                    state.error_streak += 1
                else:
                    state.error_streak = 1
                    state.last_error_signature = step_error_sig
                state.pro_error_streak += 1
            else:
                state.error_streak = 0
                state.pro_error_streak = 0
                state.last_error_signature = None

            state.active_tier = "fast"
            state.pro_turns_in_streak = 0

            # Circuit break if repeated consecutive errors hit threshold (min 3)
            cb_threshold = max(3, self.settings.budget.repeat_error_threshold)
            if state.pro_error_streak >= cb_threshold:
                state.blackboard.rule_out(
                    state.last_error_signature or "repeated_flash_failure",
                    reason="Circuit breaker triggered after repeated Flash-tier errors.",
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
