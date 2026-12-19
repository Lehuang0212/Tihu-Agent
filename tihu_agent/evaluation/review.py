"""Read-only AdvisorReview operating on frozen Blackboard snapshots without mutating verified facts."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from tihu_agent.core.blackboard import Blackboard

ReviewVerdictCode = Literal["pass", "needs_verification", "contradiction_found"]


class ReviewVerdict(BaseModel):
    """Structured read-only Advisor review output."""

    snapshot_digest: str
    reviewer_version: str = "advisor.v0.3"
    contradictions: list[str] = Field(default_factory=list)
    missing_refs: list[str] = Field(default_factory=list)
    stale_refs: list[str] = Field(default_factory=list)
    verdict: ReviewVerdictCode = "pass"
    reason_codes: list[str] = Field(default_factory=list)


class AdvisorReview:
    """Stateless read-only reviewer inspecting frozen Blackboard snapshots for consistency gaps."""

    reviewer_version: str = "advisor.v0.3"

    def review(
        self,
        snapshot: Blackboard,
        *,
        current_step: int | None = None,
        stale_step_window: int = 20,
        enabled: bool = True,
    ) -> ReviewVerdict:
        """Inspect a deep-copied Blackboard snapshot; NEVER mutates snapshot or writes verified facts."""
        frozen = snapshot.model_copy(deep=True)
        digest = hashlib.sha256(frozen.model_dump_json().encode("utf-8")).hexdigest()[:16]
        if not enabled:
            return ReviewVerdict(
                snapshot_digest=digest,
                reviewer_version=self.reviewer_version,
                verdict="pass",
                reason_codes=["advisor_disabled"],
            )

        contradictions: list[str] = []
        missing_refs: list[str] = []
        stale_refs: list[str] = []
        reason_codes: list[str] = []

        ruled_items = {r.item.strip().lower(): r for r in frozen.ruled_out}

        for fact in frozen.verified_only():
            if not fact.evidence_refs and not fact.evidence.strip():
                missing_refs.append(f"{fact.fact_id}: '{fact.statement[:80]}' lacks evidence_refs")
            stmt_l = fact.statement.strip().lower()
            for r_item in ruled_items:
                if r_item and (r_item == stmt_l or (len(r_item) >= 6 and r_item in stmt_l)):
                    contradictions.append(
                        f"{fact.fact_id} overlaps ruled_out '{r_item}'"
                    )
            if current_step is not None and (current_step - fact.source_step) > stale_step_window:
                stale_refs.append(
                    f"{fact.fact_id} from step {fact.source_step} (age={current_step - fact.source_step})"
                )

        for hyp in frozen.active_hypotheses:
            if hyp.status == "active" and hyp.statement.strip().lower() in ruled_items:
                contradictions.append(
                    f"{hyp.hypothesis_id} is still 'active' despite matching ruled_out"
                )

        for node_id, node in frozen.attack_surface.items():
            if node.status == "exploited" and node_id.strip().lower() in ruled_items:
                contradictions.append(f"Target '{node_id}' marked 'exploited' also in ruled_out")

        verdict: ReviewVerdictCode = "pass"
        if contradictions:
            verdict = "contradiction_found"
            reason_codes.append("contradiction_detected")
        elif missing_refs or stale_refs or frozen.candidate_only():
            verdict = "needs_verification"
            if missing_refs:
                reason_codes.append("missing_evidence_refs")
            if stale_refs:
                reason_codes.append("stale_claims")
            if frozen.candidate_only():
                reason_codes.append("pending_candidate_claims")
        else:
            reason_codes.append("all_checks_clean")

        return ReviewVerdict(
            snapshot_digest=digest,
            reviewer_version=self.reviewer_version,
            contradictions=contradictions,
            missing_refs=missing_refs,
            stale_refs=stale_refs,
            verdict=verdict,
            reason_codes=reason_codes,
        )


_VOLATILE_ARG_KEYS = {"timeout_sec", "timeout", "max_chars", "log_dir"}


def normalize_tool_call_signature(tool_name: str, arguments: dict[str, Any] | None) -> str:
    """Build a deterministic signature for (tool_name, args) ignoring volatile timing knobs."""
    clean_args: dict[str, Any] = {}
    if isinstance(arguments, dict):
        for k in sorted(arguments.keys()):
            if k in _VOLATILE_ARG_KEYS:
                continue
            clean_args[k] = arguments[k]
    try:
        serialized = json.dumps(clean_args, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        serialized = str(clean_args)
    if len(serialized) > 160:
        digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:12]
        serialized = f"{serialized[:120]}#{digest}"
    return f"{tool_name}:{serialized}"


def detect_repetitive_tool_loop(
    recent_calls: list[tuple[str, str, bool]],
    *,
    threshold: int = 4,
) -> tuple[bool, str]:
    """Deterministically detect >=threshold non-progressing repeated tool calls (v0.8.0).

    Each item in `recent_calls` is `(tool_name, normalized_signature, made_progress)`.
    Returns `(is_looping, description)`.
    """
    eff_thresh = max(2, int(threshold))
    if len(recent_calls) < eff_thresh:
        return False, ""

    # 1. Exact tail consecutive check
    tail = recent_calls[-eff_thresh:]
    if all((not prog) for _, _, prog in tail):
        first_sig = tail[0][1]
        if all(sig == first_sig for _, sig, _ in tail):
            return True, f"{tail[0][0]} 连续无增量重复 {eff_thresh} 次 ({first_sig[:80]})"

    # 2. Short sliding window check (catches alternating A-B-A-B or 4-of-6 identical no-progress retries)
    window = recent_calls[-(eff_thresh + 2) :]
    if all((not prog) for _, _, prog in window):
        counts: dict[str, tuple[str, int]] = {}
        for tname, sig, _ in window:
            prev_t, prev_c = counts.get(sig, (tname, 0))
            counts[sig] = (prev_t, prev_c + 1)
        for sig, (tname, cnt) in counts.items():
            if cnt >= eff_thresh:
                return True, f"{tname} 在近 {len(window)} 步内无增量重复 {cnt} 次 ({sig[:80]})"
    return False, ""
