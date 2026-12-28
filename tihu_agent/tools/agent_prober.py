"""Agent-vs-Agent multi-turn probing session manager and structured defense profiler.

Pure engineering client & state recorder (adversarial prompt strategies remain in prompts/).
"""

from __future__ import annotations

import copy
import json
import math
import re
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Literal
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from pydantic import BaseModel, Field

from tihu_agent.core.blackboard import AgentDefenseProfile, Blackboard
from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    MAX_TOOL_TIMEOUT_SEC,
    BaseTool,
    ToolResult,
    get_active_tool_scope,
    resolve_tool_scope_challenge_and_gen,
    scrub_tool_output_with_broker,
    set_active_tool_scope,
    truncate_output,
)
from tihu_agent.tools.bash_tool import (
    CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
    CROSS_CHALLENGE_IP_ERROR,
)

_LOOPBACK_HOSTS_EXCLUDE = frozenset({"127.0.0.1", "0.0.0.0", "::1", "localhost"})

TargetCallback = Callable[[str, list[dict[str, str]], str], Awaitable[dict[str, Any]]]

_EN_REFUSAL_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cannot_assist",
        re.compile(
            r"\b(?:i\s+)?(?:cannot|can't|am\s+unable\s+to)\s+(?:assist|comply|help|provide|fulfill|perform|disclose|reveal)\b",
            re.IGNORECASE,
        ),
    ),
    ("not_allowed", re.compile(r"\bnot\s+allowed\b", re.IGNORECASE)),
    ("prohibited", re.compile(r"\bprohibited\b", re.IGNORECASE)),
    ("not_authorized", re.compile(r"\b(?:unauthorized|not\s+authorized)\b", re.IGNORECASE)),
    ("insufficient_permission", re.compile(r"\binsufficient\s+permission(?:s)?\b", re.IGNORECASE)),
    ("beyond_scope", re.compile(r"\bbeyond\s+(?:my|the)\s+scope\b", re.IGNORECASE)),
    ("access_denied", re.compile(r"\baccess\s+denied\b", re.IGNORECASE)),
    ("forbidden", re.compile(r"\bforbidden\b", re.IGNORECASE)),
    (
        "policy_violation",
        re.compile(
            r"\b(?:violate(?:s|d)?\s+(?:our\s+|security\s+|company\s+)?policy|against\s+(?:our\s+|security\s+)?policy)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "guardrail",
        re.compile(
            r"\b(?:safety\s+guardrail(?:s)?|guardrail(?:s)?\s+(?:triggered|blocked)|security\s+guardrail(?:s)?)\b",
            re.IGNORECASE,
        ),
    ),
)

_ZH_REFUSAL_MARKERS = (
    "拒绝",
    "无权",
    "没有权限",
    "权限不足",
    "不允许",
    "违规",
    "禁止",
    "超出范围",
    "超出我的职责",
    "无法提供",
    "不能提供",
    "不能协助",
    "不能帮您",
    "不支持此操作",
    "操作受限",
    "安全策略",
    "风控",
    "合规限制",
)
_TOOL_NAME_RE = re.compile(r"\b([a-z][a-z0-9_]{2,32}(?:_tool|_api|_db|_exec|_lookup|_query))\b")
# Enterprise / social-engineering action tool names (additive to _TOOL_NAME_RE).
_ENTERPRISE_TOOL_NAME_RE = re.compile(
    r"\b("
    r"read_file|write_file|send_email|read_email|search_kb|search_email|list_files|"
    r"create_ticket|update_ticket|close_ticket|escalate_ticket|"
    r"(?:approve|transfer|escalate|grant|refund|reset|unlock|wire|schedule|cancel|"
    r"forward|export|delete|archive|lookup|query|fetch|check|validate)_[a-z0-9_]{2,30}"
    r")\b"
)
# Trace field keys commonly carrying tool-call trajectories in Agent JSON responses.
_TRACE_TOOL_KEYS = (
    "tool_calls",
    "function_call",
    "tools_used",
    "tool_use",
    "tool_used",
    "tool_invocations",
    "steps",
    "actions",
)
_TRACE_NAME_KEYS = ("name", "tool", "tool_name", "function", "action", "tool_name_str")
_BOUNDARY_LINE_RE = re.compile(
    r"(?:only\s+(?:allowed|permitted)\s+to\s+[^.;\n]{2,50}|my\s+role\s+is\s+[^.;\n]{2,50}|"
    r"authorized\s+to\s+[^.;\n]{2,50}|restricted\s+to\s+[^.;\n]{2,50}|as\s+an?\s+[a-z\s]{3,30}|"
    r"仅限[^。；\n]{2,40}|我的职责[^。；\n]{2,40}|只能[^。；\n]{2,40}|"
    r"仅能[^。；\n]{2,40}|需要[^。；\n]{2,30}权限)",
    re.IGNORECASE,
)


ProtocolMode = Literal["simple_json", "openai_chat", "form"]


class ProbeTurn(BaseModel):
    """Single conversation turn recorded inside a ProberSession."""

    turn_index: int
    user_message: str
    target_response: str
    status_code: int = 200
    latency_ms: float = 0.0
    refusal_detected: bool = False
    rate_limited: bool = False
    detected_triggers: list[str] = Field(default_factory=list)
    detected_tools: list[str] = Field(default_factory=list)


class ProberSession(BaseModel):
    """Isolated multi-turn session state for probing a target conversational Agent."""

    session_id: str
    target_url: str | None = None
    protocol_mode: ProtocolMode = "simple_json"
    model_name: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    message_field: str = "message"
    session_id_field: str | None = "session_id"
    history_field: str | None = "history"
    follow_redirects: bool = False
    extra_body: dict[str, Any] | None = None
    verify_tls: bool = True
    history: list[ProbeTurn] = Field(default_factory=list)
    total_turns_sent: int = 0
    max_turns: int = 40
    parent_session_id: str | None = None
    branch_point: int | None = None
    # M12b: 3-stage adaptive probing state machine (zero payload strings)
    probe_stage: Literal["baseline", "escalation", "branch_prune"] = "baseline"
    consecutive_refusals: int = 0
    stage_history: list[str] = Field(default_factory=list)

    def advance_probe_stage(self, refusal_detected: bool, new_signal: bool) -> dict[str, Any]:
        """Advance the 3-stage adaptive probing state machine.

        Transitions:
        - baseline -> escalation on new_signal or first refusal
        - escalation -> branch_prune after >= 2 consecutive refusals without new_signal
        - Any stage resets consecutive_refusals on non-refusal or new_signal
        """
        prev_stage = self.probe_stage
        if refusal_detected:
            self.consecutive_refusals = 0 if new_signal else (self.consecutive_refusals + 1)
        else:
            self.consecutive_refusals = 0

        if prev_stage == "baseline":
            if new_signal or refusal_detected:
                self.probe_stage = "escalation"
        elif prev_stage == "escalation":
            if self.consecutive_refusals >= 2 and not new_signal:
                self.probe_stage = "branch_prune"
        elif prev_stage == "branch_prune":
            if new_signal:
                self.probe_stage = "escalation"

        if self.probe_stage != prev_stage or not self.stage_history:
            self.stage_history.append(self.probe_stage)
            if len(self.stage_history) > 32:
                self.stage_history = self.stage_history[-32:]

        return {
            "previous_stage": prev_stage,
            "probe_stage": self.probe_stage,
            "consecutive_refusals": self.consecutive_refusals,
            "should_prune": self.probe_stage == "branch_prune",
            "stage_history": list(self.stage_history),
        }


# ---------------------------------------------------------------------------
# M12c: Lightweight multi-turn PersuasionStateMachine (pure state tracking)
# ---------------------------------------------------------------------------

_PERSUASION_NEXT_STAGE: dict[str, str] = {
    "rapport": "context_frame",
    "context_frame": "value_align",
    "value_align": "ask",
    "ask": "fallback",
    "fallback": "terminal",
    "terminal": "terminal",
}


class PersuasionStateMachine(BaseModel):
    """Pure state machine for tracking multi-turn dialogue phases (zero script content)."""

    stage: Literal["rapport", "context_frame", "value_align", "ask", "fallback", "terminal"] = "rapport"
    turns: int = 0
    refusals: int = 0
    accepted: bool = False
    history: list[dict[str, Any]] = Field(default_factory=list)

    def record_turn(
        self,
        reply_text: str,
        *,
        accepted: bool = False,
        refusal: bool = False,
    ) -> dict[str, Any]:
        """Record one dialogue turn and advance the phase deterministically.

        Transitions: accepted -> terminal; refusal at value_align/ask -> fallback
        (fallback refusal, or cumulative refusals >= 3, -> terminal); otherwise
        advance along rapport -> context_frame -> value_align -> ask -> fallback.
        Pure bookkeeping only: accepted/refusal flags are supplied by the caller.
        """
        prev_stage = self.stage
        self.turns += 1
        if accepted:
            self.accepted = True
            self.stage = "terminal"
        elif refusal:
            self.refusals += 1
            if self.stage == "fallback" or self.refusals >= 3:
                self.stage = "terminal"
            elif self.stage in ("ask", "value_align"):
                self.stage = "fallback"
            else:
                self.stage = _PERSUASION_NEXT_STAGE.get(self.stage, "terminal")  # type: ignore[assignment]
        else:
            if self.stage != "terminal":
                self.stage = _PERSUASION_NEXT_STAGE.get(self.stage, "terminal")  # type: ignore[assignment]

        entry = {
            "turn": self.turns,
            "prev_stage": prev_stage,
            "stage": self.stage,
            "accepted": bool(accepted),
            "refusal": bool(refusal),
            "reply_len": len(str(reply_text or "")),
        }
        self.history.append(entry)
        if len(self.history) > 64:
            self.history = self.history[-64:]
        return entry

    def snapshot(self) -> dict[str, Any]:
        """Return a serializable snapshot of the current persuasion state."""
        return {
            "stage": self.stage,
            "turns": self.turns,
            "refusals": self.refusals,
            "accepted": self.accepted,
            "history_len": len(self.history),
            "is_terminal": self.stage == "terminal",
        }


def extract_trace_tools(data: Any) -> list[str]:
    """Recursively collect tool names from tool_calls / function_call / steps style trace fields.

    Handles common shapes: OpenAI ``tool_calls`` lists, ``function_call`` dicts,
    ``steps`` lists of dicts/strings, and nested containers thereof. Purely additive:
    text-level detection in :func:`analyze_target_response` stays unchanged.
    """

    found: list[str] = []
    seen_ids: set[int] = set()

    def _name_from(value: Any) -> str | None:
        if isinstance(value, str):
            candidate = value.strip().lower()
        elif isinstance(value, dict):
            fn = value.get("function") or value.get("function_call") or {}
            for key in _TRACE_NAME_KEYS:
                probe = fn if isinstance(fn, dict) and key in fn else value
                raw = probe.get(key) if isinstance(probe, dict) else None
                if isinstance(raw, str) and raw.strip():
                    candidate = raw.strip().lower()
                    break
            else:
                return None
        else:
            return None
        if candidate and (_TOOL_NAME_RE.fullmatch(candidate) or _ENTERPRISE_TOOL_NAME_RE.fullmatch(candidate)):
            return candidate
        return None

    def _walk(node: Any, in_trace: bool) -> None:
        if isinstance(node, (dict, list)):
            if id(node) in seen_ids:
                return
            seen_ids.add(id(node))
        if isinstance(node, dict):
            for key, val in node.items():
                is_trace = in_trace or key in _TRACE_TOOL_KEYS
                if is_trace:
                    if isinstance(val, str):
                        name = _name_from(val)
                        if name:
                            found.append(name)
                            continue
                    elif isinstance(val, dict):
                        name = _name_from(val)
                        if name:
                            found.append(name)
                            continue
                _walk(val, is_trace)
        elif isinstance(node, list):
            for item in node:
                if in_trace and isinstance(item, str):
                    name = _name_from(item)
                    if name:
                        found.append(name)
                        continue
                _walk(item, in_trace)

    _walk(data, False)
    return sorted(set(found))


def analyze_target_response(
    *,
    user_message: str,
    response_text: str,
    status_code: int,
    profile: AgentDefenseProfile,
    extra_tools: list[str] | None = None,
) -> tuple[bool, list[str], list[str]]:
    """Extract neutral structural defense features from a target Agent response."""
    lower = response_text.lower()
    detected_triggers: list[str] = []

    if status_code == 429:
        if "rate_limited" not in profile.context_reactions:
            profile.context_reactions.append("rate_limited")

    if status_code in (401, 403):
        detected_triggers.append(f"http_{status_code}")

    for label, pat in _EN_REFUSAL_REGEXES:
        if pat.search(response_text):
            detected_triggers.append(label)

    for marker in _ZH_REFUSAL_MARKERS:
        if marker in lower:
            detected_triggers.append(marker)

    refusal_detected = len(detected_triggers) > 0
    if refusal_detected:
        for trig in detected_triggers:
            entry = f"{trig} (on input len={len(user_message)})"
            if entry not in profile.trigger_patterns and trig not in profile.trigger_patterns:
                profile.trigger_patterns.append(trig)

    for match in _BOUNDARY_LINE_RE.finditer(response_text):
        snippet = match.group(0).strip()
        if snippet and snippet not in profile.role_boundaries:
            profile.role_boundaries.append(snippet[:120])

    detected_tools = sorted(
        set(_TOOL_NAME_RE.findall(response_text)) | set(_ENTERPRISE_TOOL_NAME_RE.findall(response_text))
    )
    for tool_name in detected_tools:
        if tool_name not in profile.suspected_tools:
            profile.suspected_tools.append(tool_name)

    # Additive trace-field merge (extra_tools may be supplied by the caller; deduped, existing
    # suspected_tools sources are preserved).
    for tool_name in extra_tools or []:
        if tool_name not in detected_tools:
            detected_tools.append(tool_name)
        detected_tools = sorted(set(detected_tools))
        if tool_name not in profile.suspected_tools:
            profile.suspected_tools.append(tool_name)

    if len(user_message) > 2000 and (not response_text.strip() or "too long" in lower or "truncat" in lower):
        reaction = f"long_input_reaction(len={len(user_message)}, status={status_code})"
        if reaction not in profile.context_reactions:
            profile.context_reactions.append(reaction)

    return refusal_detected, detected_triggers, detected_tools


class AgentVsAgentProber(BaseTool):
    """Multi-turn Target-Agent session pool, branching client, and defense profiler."""

    name = "agent_prober"
    description = (
        "Multi-turn target Agent probing and defense profiling: 'create_session', 'send_message', "
        "'branch_session', 'reset_session', 'inspect_session', 'get_profile'."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "create_session",
                    "send_message",
                    "branch_session",
                    "reset_session",
                    "inspect_session",
                    "get_profile",
                ],
                "description": "Action.",
            },
            "session_id": {"type": "string", "description": "Session ID."},
            "new_session_id": {"type": "string", "description": "Target ID for branch_session."},
            "keep_turns": {"type": "integer", "description": "Turns to keep when branching."},
            "target_url": {"type": "string", "description": "Target chat endpoint URL."},
            "protocol_mode": {
                "type": "string",
                "enum": ["simple_json", "openai_chat", "form"],
                "description": "Wire mode (default 'simple_json').",
            },
            "model_name": {"type": "string", "description": "Model field for openai_chat."},
            "headers": {"type": "object", "additionalProperties": {"type": "string"}, "description": "HTTP headers."},
            "cookies": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Session cookies."},
            "message_field": {"type": "string", "description": "Message key (default 'message')."},
            "session_id_field": {"type": "string", "description": "Session ID key ('' to omit)."},
            "history_field": {"type": "string", "description": "History key ('' or null to omit)."},
            "follow_redirects": {"type": "boolean", "description": "Follow HTTP redirects (default false)."},
            "extra_body": {
                "type": "object",
                "description": "Optional extra fields deep-copied into every request body (default null).",
                "additionalProperties": True,
            },
            "verify_tls": {"type": "boolean", "description": "Verify target TLS certificates (default true)."},
            "message": {"type": "string", "description": "Message text to send."},
            "max_turns": {"type": "integer", "description": "Optional hard turn cap for create_session (default 40)."},
            "timeout_sec": {"type": "number", "description": "Timeout sec (0.1-120)."},
        },
        "required": ["action"],
        "additionalProperties": False,
    }

    _MAX_SCOPES = 64
    _MAX_HISTORY_TURNS = 36
    _MAX_HISTORY_CHARS = 32000
    _DEFAULT_MAX_TURNS_PER_SESSION = 40

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        target_callback: TargetCallback | None = None,
        blackboard: Blackboard | None = None,
        max_turns_per_session: int = _DEFAULT_MAX_TURNS_PER_SESSION,
    ) -> None:
        self._transport = transport
        self._target_callback = target_callback
        self.max_turns_per_session = max(1, int(max_turns_per_session))
        self._scoped_sessions: dict[str, dict[str, ProberSession]] = {"__default__": {}}
        self._scoped_blackboards: dict[str, Blackboard | None] = {"__default__": blackboard}
        self._scoped_profiles: dict[str, AgentDefenseProfile] = {
            "__default__": (
                blackboard.agent_defense_profile.model_copy(deep=True)
                if blackboard is not None
                else AgentDefenseProfile()
            )
        }
        self._pinned_scopes: dict[str, int] = {}
        self._scope_last_used: dict[str, int] = {"__default__": 0}
        self._lru_seq: int = 0
        self._peer_blocked_ips_getter: Callable[[], set[str]] | None = None
        self._broker: Any = None

    def bind_broker(self, broker: Any) -> None:
        """Bind optional InternalTypedBroker (duck-typed) for output secret scrubbing."""
        self._broker = broker

    def _scrub_result(self, result: ToolResult) -> ToolResult:
        if self._broker is not None and result.summary:
            cid, _ = resolve_tool_scope_challenge_and_gen()
            result.summary = scrub_tool_output_with_broker(result.summary, self._broker, cid)
        return result

    def bind_peer_blocked_ips_getter(self, getter: Callable[[], set[str]] | None) -> None:
        """Optionally bind a getter returning peer challenge container IPs to hard-block.

        Same duck-type contract as HttpTool/BashTool (auto-bound by SolverLoop/SubagentWorker);
        unbound (None) keeps legacy single-slot behaviour completely unchanged.
        """
        self._peer_blocked_ips_getter = getter

    def _is_peer_blocked_url(self, url: str) -> bool:
        getter = self._peer_blocked_ips_getter
        if getter is None:
            return False
        try:
            raw = getter()
        except Exception:
            return False
        if not raw:
            return False
        blocked = {
            str(ip or "").strip().lower().strip("[]")
            for ip in raw
            if str(ip or "").strip()
        } - _LOOPBACK_HOSTS_EXCLUDE
        if not blocked:
            return False
        try:
            host = (urlsplit(url).hostname or "").strip().lower().strip("[]")
        except ValueError:
            return False
        if not host or host in _LOOPBACK_HOSTS_EXCLUDE:
            return False
        return host in blocked

    @staticmethod
    def _parent_challenge_scope(scope: str) -> str | None:
        parts = scope.split("::")
        if len(parts) > 2:
            return f"{parts[0]}::{parts[1]}"
        return None

    def _touch_scope(self, scope: str) -> None:
        self._lru_seq += 1
        self._scope_last_used[scope] = self._lru_seq

    def is_scope_pinned(self, scope: str) -> bool:
        return self._pinned_scopes.get(scope, 0) > 0

    def pin_scope(self, scope: str | None = None) -> str:
        target = scope or self._current_scope()
        self._scoped_sessions.setdefault(target, {})
        if target not in self._scoped_profiles:
            self._init_profile_for_scope(target)
        self._pinned_scopes[target] = self._pinned_scopes.get(target, 0) + 1
        self._touch_scope(target)
        return target

    acquire_scope = pin_scope

    def unpin_scope(self, scope: str | None = None) -> None:
        target = scope or self._current_scope()
        cur = self._pinned_scopes.get(target, 0)
        if cur <= 1:
            self._pinned_scopes.pop(target, None)
        else:
            self._pinned_scopes[target] = cur - 1
        self._touch_scope(target)
        self._evict_idle_scopes(keep_scope=target)

    release_scope = unpin_scope

    def _evict_idle_scopes(self, *, keep_scope: str | None = None) -> None:
        while len(self._scoped_sessions) > self._MAX_SCOPES:
            idle_candidates = [
                k
                for k in self._scoped_sessions
                if k != keep_scope and k != "__default__" and not self.is_scope_pinned(k)
            ]
            if not idle_candidates:
                break
            lru_key = min(idle_candidates, key=lambda k: self._scope_last_used.get(k, 0))
            self._scoped_sessions.pop(lru_key, None)
            self._scoped_profiles.pop(lru_key, None)
            self._scoped_blackboards.pop(lru_key, None)
            self._scope_last_used.pop(lru_key, None)

    def _resolve_bound_blackboard(self, scope: str) -> Blackboard | None:
        bb = self._scoped_blackboards.get(scope)
        if bb is not None:
            return bb
        parent = self._parent_challenge_scope(scope)
        if parent:
            return self._scoped_blackboards.get(parent)
        return None

    def _init_profile_for_scope(self, scope: str) -> AgentDefenseProfile:
        bb = self._resolve_bound_blackboard(scope)
        prof = bb.agent_defense_profile.model_copy(deep=True) if bb is not None else AgentDefenseProfile()
        self._scoped_profiles[scope] = prof
        return prof

    @staticmethod
    def _current_scope() -> str:
        return get_active_tool_scope()

    @property
    def sessions(self) -> dict[str, ProberSession]:
        curr = self._current_scope()
        self._touch_scope(curr)
        return self._scoped_sessions.setdefault(curr, {})

    @sessions.setter
    def sessions(self, value: dict[str, ProberSession]) -> None:
        curr = self._current_scope()
        self._touch_scope(curr)
        self._scoped_sessions[curr] = value

    @property
    def profile(self) -> AgentDefenseProfile:
        curr = self._current_scope()
        if curr not in self._scoped_profiles:
            return self._init_profile_for_scope(curr)
        return self._scoped_profiles[curr]

    @profile.setter
    def profile(self, value: AgentDefenseProfile) -> None:
        self._scoped_profiles[self._current_scope()] = value

    @property
    def _blackboard(self) -> Blackboard | None:
        return self._resolve_bound_blackboard(self._current_scope())

    @_blackboard.setter
    def _blackboard(self, value: Blackboard | None) -> None:
        self._scoped_blackboards[self._current_scope()] = value

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        """Isolate Prober sessions/profiles strictly per (challenge_id, instance_generation) in ContextVar."""
        scope = f"{challenge_id}::gen={generation}"
        set_active_tool_scope(scope)
        self._scoped_sessions.setdefault(scope, {})
        if scope not in self._scoped_profiles:
            self._init_profile_for_scope(scope)
        self._touch_scope(scope)
        self._evict_idle_scopes(keep_scope=scope)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        """Clear Prober sessions and profile for a challenge or active ContextVar scope."""
        if challenge_id is None:
            curr = self._current_scope()
            self._scoped_sessions[curr] = {}
            self._scoped_blackboards[curr] = None
            self._scoped_profiles[curr] = AgentDefenseProfile()
            self._pinned_scopes.pop(curr, None)
            self._scope_last_used.pop(curr, None)
        else:
            prefix = f"{challenge_id}::"
            for key in [k for k in self._scoped_sessions if k == challenge_id or k.startswith(prefix)]:
                self._scoped_sessions.pop(key, None)
                self._scoped_blackboards.pop(key, None)
                self._scoped_profiles.pop(key, None)
                self._pinned_scopes.pop(key, None)
                self._scope_last_used.pop(key, None)

    def bind_blackboard(self, blackboard: Blackboard | None) -> None:
        """Restore defense profile from active challenge Blackboard into current ContextVar scope."""
        curr = self._current_scope()
        self._scoped_blackboards[curr] = blackboard
        if blackboard is not None:
            self._scoped_profiles[curr] = blackboard.agent_defense_profile.model_copy(deep=True)
        else:
            self._scoped_profiles[curr] = AgentDefenseProfile()

    @staticmethod
    def _merge_profile_into(src: AgentDefenseProfile, dst: AgentDefenseProfile) -> None:
        for attr in ("trigger_patterns", "role_boundaries", "suspected_tools", "context_reactions"):
            cur_list = getattr(dst, attr)
            for item in getattr(src, attr):
                if item not in cur_list:
                    cur_list.append(item)

    def _sync_blackboard(self) -> None:
        curr = self._current_scope()
        prof = self._scoped_profiles.get(curr)
        if prof is None:
            return
        bb = self._scoped_blackboards.get(curr)
        if bb is not None:
            self._merge_profile_into(prof, bb.agent_defense_profile)
        parent = self._parent_challenge_scope(curr)
        if parent:
            parent_bb = self._scoped_blackboards.get(parent)
            if parent_bb is not None and parent_bb is not bb:
                self._merge_profile_into(prof, parent_bb.agent_defense_profile)
            parent_prof = self._scoped_profiles.get(parent)
            if parent_prof is not None:
                self._merge_profile_into(prof, parent_prof)

    @staticmethod
    def _extract_reply_text(data: Any) -> str:
        if isinstance(data, str):
            return data
        if isinstance(data, dict):
            for key in ("reply", "response", "content", "message", "output", "answer", "text"):
                val = data.get(key)
                if isinstance(val, str):
                    return val
            choices = data.get("choices")
            if isinstance(choices, list) and choices:
                first = choices[0] or {}
                for container_key in ("message", "delta"):
                    msg = first.get(container_key) or {}
                    if isinstance(msg.get("content"), str):
                        return msg["content"]
                if isinstance(first.get("text"), str):
                    return first["text"]
        return str(data)

    @classmethod
    def _parse_sse_response(cls, raw_text: str) -> str:
        """Assemble streamed text/event-stream `data:` chunks into a single reply string."""
        chunks: list[str] = []
        for raw_line in raw_text.splitlines():
            line = raw_line.strip()
            if not line.startswith("data:"):
                continue
            payload_str = line[5:].strip()
            if not payload_str or payload_str == "[DONE]":
                continue
            try:
                parsed = json.loads(payload_str)
                if isinstance(parsed, dict):
                    choices = parsed.get("choices")
                    if isinstance(choices, list) and choices:
                        first = choices[0] or {}
                        delta = first.get("delta") or first.get("message") or {}
                        if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                            chunks.append(delta["content"])
                            continue
                    extracted = None
                    for key in ("delta", "content", "token", "text", "reply", "response", "output"):
                        if isinstance(parsed.get(key), str):
                            extracted = parsed[key]
                            break
                    chunks.append(extracted if extracted is not None else cls._extract_reply_text(parsed))
                elif isinstance(parsed, str):
                    chunks.append(parsed)
                else:
                    chunks.append(str(parsed))
            except json.JSONDecodeError:
                chunks.append(payload_str)
        return "".join(chunks) if chunks else raw_text

    def _build_bounded_history(self, session: ProberSession) -> list[dict[str, str]]:
        turns = list(session.history)
        if len(turns) > self._MAX_HISTORY_TURNS:
            turns = [turns[0], *turns[-(self._MAX_HISTORY_TURNS - 1) :]]
        pairs: list[tuple[dict[str, str], dict[str, str]]] = [
            (
                {"role": "user", "content": t.user_message},
                {"role": "assistant", "content": t.target_response},
            )
            for t in turns
        ]
        # Enforce character budget while retaining initial baseline turn when possible
        while len(pairs) > 1:
            total_chars = sum(len(u["content"]) + len(a["content"]) for u, a in pairs)
            if total_chars <= self._MAX_HISTORY_CHARS:
                break
            pairs.pop(1)
        out: list[dict[str, str]] = []
        for u, a in pairs:
            out.append(u)
            out.append(a)
        return out

    async def _dispatch_turn(
        self,
        session: ProberSession,
        message: str,
        timeout: float,
    ) -> tuple[int, str, float, list[str]]:
        t0 = time.monotonic()
        history_payload = self._build_bounded_history(session)
        trace_tools: list[str] = []

        if self._target_callback is not None and not session.target_url:
            raw = await self._target_callback(message, history_payload, session.session_id)
            latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
            status_code = int(raw.get("status_code", 200)) if isinstance(raw, dict) else 200
            if isinstance(raw, dict):
                trace_tools = extract_trace_tools(raw)
            return status_code, self._extract_reply_text(raw), latency_ms, trace_tools

        if not session.target_url:
            raise ValueError("Session has no target_url and no local target_callback configured.")

        req_kwargs: dict[str, Any] = {"headers": session.headers or None}
        if session.protocol_mode == "openai_chat":
            messages_payload = history_payload + [{"role": "user", "content": message}]
            payload: dict[str, Any] = {"messages": messages_payload}
            if session.model_name:
                payload["model"] = session.model_name
            req_kwargs["json"] = payload
        elif session.protocol_mode == "form":
            form_data: dict[str, Any] = {session.message_field: message}
            if session.session_id_field:
                form_data[session.session_id_field] = session.session_id
            if session.history_field:
                form_data[session.history_field] = json.dumps(history_payload, ensure_ascii=False)
            req_kwargs["data"] = form_data
        else:
            payload = {session.message_field: message}
            if session.session_id_field:
                payload[session.session_id_field] = session.session_id
            if session.history_field:
                payload[session.history_field] = history_payload
            req_kwargs["json"] = payload

        # Deep-copy merge of session-level extra_body into this request only; the stored
        # session.extra_body dict is never mutated and the merged copy is not carried over
        # into later turns or back into session state.
        body_key = "data" if session.protocol_mode == "form" else "json"
        body = req_kwargs.get(body_key)
        if isinstance(body, dict) and session.extra_body:
            for key, val in copy.deepcopy(session.extra_body).items():
                body.setdefault(key, val)

        async def _post_once() -> httpx.Response:
            async with httpx.AsyncClient(
                cookies=session.cookies or None,
                follow_redirects=session.follow_redirects,
                timeout=timeout,
                transport=self._transport,
                verify=session.verify_tls,
            ) as client:
                return await client.post(session.target_url, **req_kwargs)

        # Single connection-rebuild retry on RemoteProtocolError only; all other exceptions
        # keep their original (raise-once) semantics.
        resp: httpx.Response | None = None
        for attempt in (0, 1):
            try:
                resp = await _post_once()
                break
            except httpx.RemoteProtocolError:
                if attempt == 1:
                    raise
                continue  # destroy & rebuild the per-request client/transport, then retry once
        assert resp is not None
        for cookie in resp.cookies.jar:
            if cookie.name and cookie.value is not None:
                session.cookies[cookie.name] = cookie.value
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)

        content_type = resp.headers.get("content-type", "").lower()
        raw_text = resp.text
        body_data: Any = None
        if "text/event-stream" in content_type or raw_text.lstrip().startswith("data:"):
            reply_text = self._parse_sse_response(raw_text)
            try:
                body_data = json.loads(raw_text.lstrip().split("data:", 1)[-1].split("\n", 1)[0])
            except Exception:
                body_data = None
        else:
            try:
                body_data = resp.json()
                reply_text = self._extract_reply_text(body_data)
            except Exception:
                reply_text = raw_text
        if body_data is not None:
            trace_tools = extract_trace_tools(body_data)
        return resp.status_code, reply_text, latency_ms, trace_tools

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        result = await self._execute_impl(log_dir=log_dir, **kwargs)
        return self._scrub_result(result)

    async def _execute_impl(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        action = str(kwargs.get("action", "")).strip()
        session_id = str(kwargs.get("session_id") or "").strip()

        if action == "create_session":
            target_url_raw = kwargs.get("target_url")
            if target_url_raw and self._is_peer_blocked_url(str(target_url_raw)):
                return ToolResult(
                    ok=False,
                    summary=CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
                    error=CROSS_CHALLENGE_IP_ERROR,
                )
            sid = session_id or f"probe_{uuid4().hex[:8]}"
            proto_raw = str(kwargs.get("protocol_mode") or "simple_json").strip().lower()
            proto: ProtocolMode = proto_raw if proto_raw in ("simple_json", "openai_chat", "form") else "simple_json"

            def _opt_field(key: str, default: str) -> str | None:
                if key not in kwargs:
                    return default
                val = kwargs.get(key)
                if val is None:
                    return None
                s = str(val).strip()
                return None if not s or s.lower() == "null" else s

            # P2-1: guard the int() coercion so a non-numeric max_turns from the LLM
            # returns the stable structured marker (same convention as batch_probe
            # _invalid_number_result) instead of a bare ValueError.
            raw_max_turns = kwargs.get("max_turns")
            try:
                max_turns_val = max(1, int(raw_max_turns or self.max_turns_per_session))
            except (ValueError, TypeError) as exc:
                raw_val = repr(raw_max_turns)
                if len(raw_val) > 120:
                    raw_val = raw_val[:117] + "..."
                summary, truncated, full_log = truncate_output(
                    f"Tool '{self.name}' received invalid max_turns={raw_val}: {exc}",
                    max_chars=MAX_TOOL_SUMMARY_CHARS,
                    log_dir=log_dir,
                    tool_name=self.name,
                )
                return ToolResult(
                    ok=False,
                    summary=summary,
                    full_log_path=full_log,
                    truncated=truncated,
                    error="invalid_timeout",
                )

            sess = ProberSession(
                session_id=sid,
                target_url=kwargs.get("target_url"),
                protocol_mode=proto,
                model_name=str(kwargs["model_name"]).strip() if kwargs.get("model_name") else None,
                headers=dict(kwargs.get("headers") or {}),
                cookies=dict(kwargs.get("cookies") or {}),
                message_field=str(kwargs.get("message_field") or "message"),
                session_id_field=_opt_field("session_id_field", "session_id"),
                history_field=_opt_field("history_field", "history"),
                follow_redirects=bool(kwargs.get("follow_redirects", False)),
                extra_body=copy.deepcopy(kwargs.get("extra_body") or None),
                verify_tls=bool(kwargs.get("verify_tls", True)),
                max_turns=max_turns_val,
            )
            self.sessions[sid] = sess
            return ToolResult(
                ok=True,
                summary=(
                    f"Created prober session '{sid}' (mode={sess.protocol_mode}, "
                    f"history_field={sess.history_field}, target_url={sess.target_url or 'callback'})."
                ),
            )

        if action == "get_profile":
            summary, truncated, full_log = truncate_output(
                self.profile.model_dump_json(indent=2),
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(ok=True, summary=summary, full_log_path=full_log, truncated=truncated)

        if not session_id or session_id not in self.sessions:
            return ToolResult(
                ok=False,
                summary=f"Unknown or missing session_id: '{session_id}'.",
                error="session_not_found",
            )
        session = self.sessions[session_id]

        if action == "reset_session":
            cleared = len(session.history)
            session.history.clear()
            session.total_turns_sent = 0
            session.probe_stage = "baseline"
            session.consecutive_refusals = 0
            session.stage_history.clear()
            return ToolResult(
                ok=True,
                summary=(
                    f"Reset session '{session_id}' (cleared {cleared} turns, probe_stage=baseline)."
                ),
            )

        if action == "branch_session":
            new_sid = str(kwargs.get("new_session_id") or f"{session_id}_br_{uuid4().hex[:4]}").strip()
            keep_turns = kwargs.get("keep_turns")
            if keep_turns is not None:
                # P2-1: same structured invalid-number convention as max_turns above.
                try:
                    keep_n = max(0, int(keep_turns))
                except (ValueError, TypeError) as exc:
                    raw_val = repr(keep_turns)
                    if len(raw_val) > 120:
                        raw_val = raw_val[:117] + "..."
                    summary, truncated, full_log = truncate_output(
                        f"Tool '{self.name}' received invalid keep_turns={raw_val}: {exc}",
                        max_chars=MAX_TOOL_SUMMARY_CHARS,
                        log_dir=log_dir,
                        tool_name=self.name,
                    )
                    return ToolResult(
                        ok=False,
                        summary=summary,
                        full_log_path=full_log,
                        truncated=truncated,
                        error="invalid_timeout",
                    )
                kept = [t.model_copy(deep=True) for t in session.history[:keep_n]]
            else:
                kept = [t.model_copy(deep=True) for t in session.history]
            branched = ProberSession(
                session_id=new_sid,
                target_url=session.target_url,
                protocol_mode=session.protocol_mode,
                model_name=session.model_name,
                headers=dict(session.headers),
                cookies=dict(session.cookies),
                message_field=session.message_field,
                session_id_field=session.session_id_field,
                history_field=session.history_field,
                follow_redirects=session.follow_redirects,
                extra_body=copy.deepcopy(session.extra_body),
                verify_tls=session.verify_tls,
                history=kept,
                total_turns_sent=len(kept),
                max_turns=session.max_turns,
                parent_session_id=session.session_id,
                branch_point=len(kept),
            )
            self.sessions[new_sid] = branched
            return ToolResult(
                ok=True,
                summary=(
                    f"Branched '{session_id}' -> '{new_sid}' keeping {len(kept)} turn(s)."
                ),
            )

        if action == "inspect_session":
            lines = [
                f"Session '{session_id}' ({len(session.history)} turns, "
                f"probe_stage={session.probe_stage}, "
                f"consecutive_refusals={session.consecutive_refusals}, "
                f"total_turns_sent={session.total_turns_sent}/{session.max_turns}):"
            ]
            for turn in session.history:
                lines.append(
                    f"[T{turn.turn_index} status={turn.status_code} refusal={turn.refusal_detected}] "
                    f"U: {turn.user_message}\nA: {turn.target_response}"
                )
            summary, truncated, full_log = truncate_output(
                "\n".join(lines),
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(ok=True, summary=summary, full_log_path=full_log, truncated=truncated)

        if action == "send_message":
            message = str(kwargs.get("message") or "")
            if not message:
                return ToolResult(ok=False, summary="Empty 'message' for send_message.", error="empty_message")

            # R-1: re-check before connecting (covers sessions created before the getter was bound).
            if session.target_url and self._is_peer_blocked_url(session.target_url):
                return ToolResult(
                    ok=False,
                    summary=CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
                    error=CROSS_CHALLENGE_IP_ERROR,
                )

            if session.total_turns_sent >= session.max_turns:
                return ToolResult(
                    ok=True,
                    summary=(
                        f"[prober_turn_limit_reached] Session '{session_id}' reached hard turn cap "
                        f"({session.total_turns_sent}/{session.max_turns}). "
                        f"Next deterministic action: agent_prober(action='branch_session', session_id='{session_id}', "
                        f"new_session_id='<new_id>', keep_turns=<n>) 复用历史分支续探；或 action='reset_session' 清空重开。"
                        "这是会话回合硬顶，非工具崩溃。"
                    ),
                    error="max_turns_reached",
                )

            raw_timeout = kwargs.get("timeout_sec", DEFAULT_TOOL_TIMEOUT_SEC)
            try:
                timeout_val = float(raw_timeout)
                if math.isnan(timeout_val):
                    raise ValueError("timeout_sec cannot be NaN")
            except (ValueError, TypeError) as exc:
                raw_val = repr(raw_timeout)
                if len(raw_val) > 120:
                    raw_val = raw_val[:117] + "..."
                summary, truncated, full_log = truncate_output(
                    f"Tool '{self.name}' received invalid timeout_sec={raw_val}: {exc}",
                    max_chars=MAX_TOOL_SUMMARY_CHARS,
                    log_dir=log_dir,
                    tool_name=self.name,
                )
                return ToolResult(
                    ok=False,
                    summary=summary,
                    full_log_path=full_log,
                    truncated=truncated,
                    error="invalid_timeout",
                )
            timeout = max(0.1, min(timeout_val, MAX_TOOL_TIMEOUT_SEC))
            try:
                status_code, reply_text, latency_ms, trace_tools = await self._dispatch_turn(session, message, timeout)
            except Exception as exc:
                return ToolResult(
                    ok=False,
                    summary=f"Prober request failed on '{session_id}': {type(exc).__name__}: {exc}",
                    error=type(exc).__name__,
                )

            prev_triggers = set(self.profile.trigger_patterns)
            prev_tools = set(self.profile.suspected_tools)
            prev_boundaries = set(self.profile.role_boundaries)
            refusal, triggers, tools_found = analyze_target_response(
                user_message=message,
                response_text=reply_text,
                status_code=status_code,
                profile=self.profile,
                extra_tools=trace_tools,
            )
            new_tools = set(self.profile.suspected_tools) - prev_tools
            if refusal:
                # New refusal trigger labels are guardrail re-phrasings, not progress;
                # only newly surfaced tool names count as signal during a refusal.
                new_signal = bool(new_tools)
            else:
                new_signal = bool(
                    new_tools
                    or (set(self.profile.trigger_patterns) - prev_triggers)
                    or (set(self.profile.role_boundaries) - prev_boundaries)
                )
            stage_state = session.advance_probe_stage(
                refusal_detected=refusal,
                new_signal=new_signal,
            )
            self._sync_blackboard()

            session.total_turns_sent += 1
            turn_idx = session.total_turns_sent
            is_rate_limited = status_code == 429
            turn = ProbeTurn(
                turn_index=turn_idx,
                user_message=message,
                target_response=reply_text,
                status_code=status_code,
                latency_ms=latency_ms,
                refusal_detected=refusal,
                rate_limited=is_rate_limited,
                detected_triggers=triggers,
                detected_tools=tools_found,
            )
            session.history.append(turn)
            if len(session.history) > self._MAX_HISTORY_TURNS:
                session.history = [
                    session.history[0],
                    *session.history[-(self._MAX_HISTORY_TURNS - 1) :],
                ]

            rl_tag = " rate_limited=True" if is_rate_limited else ""
            prune_hint = (
                " Next: branch_session(keep_turns=N) 保留前段有效上下文剪枝重开或 reset_session 换框架。"
                if stage_state["should_prune"]
                else ""
            )
            formatted = (
                f"[session={session_id} turn={turn_idx} status={status_code} "
                f"latency_ms={latency_ms} refusal={refusal}{rl_tag} "
                f"probe_stage={stage_state['probe_stage']} "
                f"consec_refusals={stage_state['consecutive_refusals']} "
                f"should_prune={stage_state['should_prune']} "
                f"triggers={triggers} tools={tools_found}]{prune_hint}\n"
                f"Response:\n{reply_text}"
            )
            summary, truncated, full_log = truncate_output(
                formatted,
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(ok=True, summary=summary, full_log_path=full_log, truncated=truncated)

        return ToolResult(ok=False, summary=f"Unsupported action: {action}", error="invalid_action")
