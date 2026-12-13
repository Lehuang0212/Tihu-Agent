"""Structured per-challenge Blackboard (Cairn Facts/Hypotheses/RuledOut + ARTEX Attack Surface)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Literal

from pydantic import BaseModel, Field

TargetStatus = Literal["untested", "probing", "exploited", "dead"]
HypothesisStatus = Literal["active", "confirmed", "rejected"]
ClaimState = Literal["candidate", "verified", "disputed"]


class TargetNode(BaseModel):
    """Attack surface node tracked across the challenge lifecycle."""

    node_id: str
    surface_type: str  # e.g., http_route, port, code_module, agent_tool, binary_func
    target: str
    status: TargetStatus = "untested"
    notes: str = ""
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class FactEntry(BaseModel):
    """Structured claim/fact with evidence grading (candidate | verified | disputed) and refs."""

    fact_id: str
    statement: str
    evidence: str = ""
    evidence_refs: list[str] = Field(default_factory=list)
    state: ClaimState = "verified"
    text_digest: str = ""
    source_step: int = 0
    confidence: float = 1.0


Claim = FactEntry


class HypothesisEntry(BaseModel):
    """Exploit or investigation hypothesis awaiting verification."""

    hypothesis_id: str
    statement: str
    priority: int = 1
    status: HypothesisStatus = "active"
    related_target: str | None = None


class RuledOutEntry(BaseModel):
    """Explicitly ruled-out path to prevent duplicate probing across CHAP epochs."""

    item: str
    reason: str
    step: int = 0


class AgentDefenseProfile(BaseModel):
    """Structured defense fingerprint for Agent-vs-Agent challenges (Chapter 5.4)."""

    trigger_patterns: list[str] = Field(default_factory=list)
    role_boundaries: list[str] = Field(default_factory=list)
    suspected_tools: list[str] = Field(default_factory=list)
    context_reactions: list[str] = Field(default_factory=list)


class Blackboard(BaseModel):
    """Serializable per-challenge working memory shared across CHAP epochs and restarts."""

    challenge_id: str
    category: str = "unknown"
    verified_facts: list[FactEntry] = Field(default_factory=list)
    attack_surface: dict[str, TargetNode] = Field(default_factory=dict)
    active_hypotheses: list[HypothesisEntry] = Field(default_factory=list)
    ruled_out: list[RuledOutEntry] = Field(default_factory=list)
    agent_defense_profile: AgentDefenseProfile = Field(default_factory=AgentDefenseProfile)
    discovered_artifacts: list[str] = Field(default_factory=list)
    discovered_flags: list[str] = Field(default_factory=list)
    unlocked_hints: list[str] = Field(default_factory=list)
    last_progress_step: int = 0

    def verified_only(self) -> list[FactEntry]:
        return [f for f in self.verified_facts if f.state == "verified"]

    def candidate_only(self) -> list[FactEntry]:
        return [f for f in self.verified_facts if f.state == "candidate"]

    def disputed_only(self) -> list[FactEntry]:
        return [f for f in self.verified_facts if f.state == "disputed"]

    def add_fact(
        self,
        statement: str,
        *,
        evidence: str = "",
        evidence_refs: list[str] | None = None,
        step: int = 0,
        confidence: float = 1.0,
        state: ClaimState | None = None,
    ) -> bool:
        """Add or upgrade a Claim. Merges evidence_refs and promotes candidate -> verified."""
        normalized = statement.strip()
        if not normalized:
            return False

        clean_refs = [str(r).strip() for r in (evidence_refs or []) if str(r).strip()]
        ev_lower = evidence.lower()
        if state is not None:
            target_state: ClaimState = state
        elif clean_refs:
            target_state = "verified"
        elif "unverified" in ev_lower or "model summary" in ev_lower:
            target_state = "candidate"
        else:
            target_state = "verified"

        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]
        for existing in self.verified_facts:
            if existing.statement.strip() != normalized:
                continue
            added_refs = [r for r in clean_refs if r not in existing.evidence_refs]
            if added_refs:
                existing.evidence_refs.extend(added_refs)
            if evidence and evidence[:500] not in existing.evidence:
                existing.evidence = (
                    f"{existing.evidence}; {evidence}".strip("; ")[:500]
                    if existing.evidence
                    else evidence[:500]
                )
            if not existing.text_digest:
                existing.text_digest = digest

            upgraded = False
            if target_state == "disputed":
                existing.state = "disputed"
                upgraded = True
            elif existing.state == "candidate" and (target_state == "verified" or bool(clean_refs)):
                existing.state = "verified"
                existing.confidence = max(existing.confidence, confidence)
                existing.source_step = max(existing.source_step, step)
                self.last_progress_step = max(self.last_progress_step, step)
                upgraded = True
            return bool(upgraded or added_refs)

        fact_id = f"F{len(self.verified_facts) + 1}"
        self.verified_facts.append(
            FactEntry(
                fact_id=fact_id,
                statement=normalized,
                evidence=evidence[:500],
                evidence_refs=list(dict.fromkeys(clean_refs)),
                state=target_state,
                text_digest=digest,
                source_step=step,
                confidence=0.5 if target_state == "candidate" and confidence == 1.0 else confidence,
            )
        )
        if target_state == "verified":
            self.last_progress_step = max(self.last_progress_step, step)
        return True

    def upsert_target(
        self,
        node_id: str,
        *,
        surface_type: str,
        target: str,
        status: TargetStatus = "untested",
        notes: str = "",
        step: int = 0,
    ) -> bool:
        """Create or update an attack surface node. Returns True if newly added or status changed."""
        existing = self.attack_surface.get(node_id)
        status_changed = existing is None or existing.status != status
        self.attack_surface[node_id] = TargetNode(
            node_id=node_id,
            surface_type=surface_type,
            target=target,
            status=status,
            notes=notes[:400],
            updated_at=datetime.now(timezone.utc),
        )
        if status_changed and status in ("probing", "exploited"):
            self.last_progress_step = max(self.last_progress_step, step)
        return status_changed

    def add_hypothesis(
        self,
        statement: str,
        *,
        priority: int = 1,
        related_target: str | None = None,
    ) -> bool:
        """Register a hypothesis if not duplicated."""
        normalized = statement.strip()
        if not normalized:
            return False
        if any(h.statement.strip() == normalized for h in self.active_hypotheses):
            return False
        hid = f"H{len(self.active_hypotheses) + 1}"
        self.active_hypotheses.append(
            HypothesisEntry(
                hypothesis_id=hid,
                statement=normalized,
                priority=priority,
                related_target=related_target,
            )
        )
        return True

    def rule_out(self, item: str, *, reason: str, step: int = 0) -> bool:
        """Mark a path/hypothesis/target as dead so future epochs never retry it."""
        normalized = item.strip()
        if not normalized:
            return False
        if any(r.item.strip() == normalized for r in self.ruled_out):
            return False
        self.ruled_out.append(RuledOutEntry(item=normalized, reason=reason[:300], step=step))
        for hyp in self.active_hypotheses:
            if hyp.statement.strip() == normalized or hyp.hypothesis_id == normalized:
                hyp.status = "rejected"
        if normalized in self.attack_surface:
            self.attack_surface[normalized].status = "dead"
            self.attack_surface[normalized].notes = reason[:400]
        return True

    def add_artifact(self, path_or_label: str) -> None:
        item = path_or_label.strip()
        if item and item not in self.discovered_artifacts:
            self.discovered_artifacts.append(item)

    def add_flag(self, flag: str, *, step: int = 0) -> bool:
        normalized = flag.strip()
        if not normalized or normalized in self.discovered_flags:
            return False
        self.discovered_flags.append(normalized)
        self.last_progress_step = max(self.last_progress_step, step)
        return True

    def to_snapshot_markdown(self) -> str:
        """Render deterministic compact snapshot for injection into CHAP epoch UserMessage."""
        lines: list[str] = [f"### Blackboard Snapshot ({self.challenge_id} | {self.category})"]

        verified_items = self.verified_only()
        candidate_items = self.candidate_only()
        disputed_items = self.disputed_only()

        lines.append("\n**Verified Facts:**")
        if verified_items:
            for fact in verified_items[-15:]:
                refs = f" refs={fact.evidence_refs}" if fact.evidence_refs else ""
                ev = f" (evidence: {fact.evidence})" if fact.evidence else ""
                lines.append(f"- [{fact.fact_id}] {fact.statement}{ev}{refs}")
        else:
            lines.append("- (none yet)")

        lines.append("\n**Candidate Claims (Pending Verification):**")
        if candidate_items:
            for cand in candidate_items[-10:]:
                ev = f" (source: {cand.evidence})" if cand.evidence else ""
                lines.append(f"- [{cand.fact_id}] {cand.statement}{ev}")
        else:
            lines.append("- (none)")

        if disputed_items:
            lines.append("\n**Disputed Claims:**")
            for disp in disputed_items[-5:]:
                lines.append(f"- [{disp.fact_id}] {disp.statement} ({disp.evidence})")

        lines.append("\n**Attack Surface:**")
        if self.attack_surface:
            for node_id in sorted(self.attack_surface):
                node = self.attack_surface[node_id]
                note = f" — {node.notes}" if node.notes else ""
                lines.append(
                    f"- `{node.node_id}` [{node.surface_type}] {node.target} :: status={node.status}{note}"
                )
        else:
            lines.append("- (unmapped)")

        active = [h for h in self.active_hypotheses if h.status == "active"]
        lines.append("\n**Active Hypotheses:**")
        if active:
            for hyp in sorted(active, key=lambda h: h.priority)[:10]:
                lines.append(f"- [{hyp.hypothesis_id} p={hyp.priority}] {hyp.statement}")
        else:
            lines.append("- (none)")

        lines.append("\n**Ruled Out (Do NOT Retry):**")
        if self.ruled_out:
            for dead in self.ruled_out[-12:]:
                lines.append(f"- {dead.item}: {dead.reason}")
        else:
            lines.append("- (none)")

        if self.discovered_flags:
            lines.append("\n**Accepted Flags (Do NOT Re-Submit):**")
            for fl in self.discovered_flags:
                lines.append(f"- `{fl}`")

        if self.unlocked_hints:
            lines.append("\n**Unlocked Hints:**")
            for idx, hint in enumerate(self.unlocked_hints, 1):
                lines.append(f"- Hint {idx}: {hint}")

        if self.discovered_artifacts:
            lines.append("\n**Artifacts / Log Paths:**")
            for art in self.discovered_artifacts[-10:]:
                lines.append(f"- {art}")

        rendered = "\n".join(lines)
        if len(rendered) > 6000:
            rendered = rendered[:5940] + "\n... [BLACKBOARD_SNAPSHOT_TRIMMED]"
        return rendered
