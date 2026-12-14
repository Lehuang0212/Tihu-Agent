"""Read-only AdvisorReview operating on frozen Blackboard snapshots without mutating verified facts."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Literal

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
