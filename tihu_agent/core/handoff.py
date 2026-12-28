"""CHAP (Context Handoff Protocol) manager (marvang/ctf-agent & NYU D-CIPHER inspired)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

from tihu_agent.core.blackboard import Blackboard

if TYPE_CHECKING:
    from tihu_agent.core.budget import BudgetTracker
    from tihu_agent.core.evidence_store import EvidenceStore
    from tihu_agent.core.llm_router import LLMRouter
    from tihu_agent.utils.logger import TraceLogger


_CHAP_3FIELD_RE = re.compile(
    r"(?i)tried\s*=\s*(?P<tried>[^|]+?)\s*\|\s*observed\s*=\s*(?P<observed>[^|]+?)(?:\s*\|\s*excluded\s*=\s*(?P<excluded>.+))?$"
)


def _parse_chap_dead_end(raw: Any, *, epoch: int) -> tuple[str, str, str, str]:
    """Parse CHAP dead_end (dict or string) into (item, tried, observed, excluded) preserving real observed."""
    fallback_obs = f"Ruled out in CHAP epoch {epoch}"
    if isinstance(raw, dict):
        item = str(raw.get("item") or raw.get("tried") or raw.get("excluded") or "").strip()[:300]
        tried = str(raw.get("tried") or item).strip()[:300]
        observed = str(raw.get("observed") or raw.get("reason") or "").strip()[:300]
        excluded = str(raw.get("excluded") or item).strip()[:300]
        return item, tried, (observed or fallback_obs), excluded

    text = str(raw or "").strip()[:300]
    if not text:
        return "", "", "", ""

    m3 = _CHAP_3FIELD_RE.match(text)
    if m3:
        tried = (m3.group("tried") or "").strip()[:300]
        observed = (m3.group("observed") or "").strip()[:300]
        excluded = (m3.group("excluded") or tried).strip()[:300]
        item = tried or excluded
        return item, tried, (observed or fallback_obs), excluded

    for sep in (" -> ", " — ", " => ", " | ", ": "):
        if sep in text:
            left, right = text.split(sep, 1)
            left_s = left.strip()[:300]
            right_s = right.strip()[:300]
            if left_s and right_s:
                return left_s, left_s, right_s, left_s

    return text, text, fallback_obs, text


class ChapCompactionPayload(BaseModel):
    """Strict schema for CHAP compaction JSON returned by LLMRouter."""

    summary_text: str = ""
    new_facts: list[str] = Field(default_factory=list)
    dead_ends: list[Any] = Field(default_factory=list)
    next_priorities: list[str] = Field(default_factory=list)


class HandoffReport(BaseModel):
    """Compact handoff state transferred into the next clean CHAP epoch with explicit bounds."""

    epoch: int
    reason: str
    summary_text: str
    new_facts: list[str] = Field(default_factory=list)
    next_priorities: list[str] = Field(default_factory=list)
    dead_ends: list[str] = Field(default_factory=list)
    from_seq: int = 0
    through_seq: int = 0
    schema_version: str = "chap.v3"
    source_digest: str = ""
    confirmed_ids: list[str] = Field(default_factory=list)
    disputed_ids: list[str] = Field(default_factory=list)
    missing_refs: list[str] = Field(default_factory=list)
    committed_to_store: bool = True


class ChapHandoffManager:
    """Triggers context handoff and compacts epoch history into Blackboard + HandoffReport."""

    def __init__(
        self,
        *,
        step_threshold: int = 12,
        token_threshold: int = 48000,
        handoff_prompt_path: Path | None = None,
    ) -> None:
        self.step_threshold = step_threshold
        self.token_threshold = token_threshold
        self.handoff_prompt_path = handoff_prompt_path

    def should_handoff(
        self,
        *,
        steps_in_epoch: int,
        last_prompt_tokens: int,
    ) -> tuple[bool, str]:
        """Decide whether current CHAP epoch must close and reset conversation history."""
        if steps_in_epoch >= self.step_threshold:
            return True, f"step_threshold_reached ({steps_in_epoch} >= {self.step_threshold})"
        if last_prompt_tokens >= self.token_threshold:
            return True, f"token_threshold_reached ({last_prompt_tokens} >= {self.token_threshold})"
        return False, "ok"

    async def create_handoff(
        self,
        *,
        epoch: int,
        reason: str,
        blackboard: Blackboard,
        recent_messages: list[dict[str, Any]],
        current_step: int,
        llm_router: LLMRouter | None = None,
        budget: BudgetTracker | None = None,
        logger: TraceLogger | None = None,
        from_seq: int = 0,
        through_seq: int | None = None,
        scope_key: str | None = None,
        evidence_store: EvidenceStore | None = None,
    ) -> HandoffReport:
        """Compact recent epoch messages into candidate Claims and a bounded HandoffReport."""
        seq_end = current_step if through_seq is None else through_seq
        digest_input = json.dumps(
            {
                "from_seq": from_seq,
                "through_seq": seq_end,
                "msgs": [
                    {"role": m.get("role"), "content": str(m.get("content") or "")[:400]}
                    for m in recent_messages[2:]
                ],
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        src_digest = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:24]
        schema_version = "chap.v3"

        # Prevent duplicate handoff execution/billing across checkpoint rollbacks
        if (
            evidence_store is not None
            and scope_key
            and evidence_store.has_handoff_window(
                scope_key=scope_key,
                from_seq=from_seq,
                through_seq=seq_end,
                schema_version=schema_version,
                source_digest=src_digest,
            )
        ):
            existing = evidence_store.load_handoffs(scope_key)
            prior_summary = existing[-1]["summary_text"] if existing else f"Handoff window {from_seq}-{seq_end} already committed."
            return HandoffReport(
                epoch=epoch,
                reason=f"duplicate_window_skipped ({reason})",
                summary_text=prior_summary,
                from_seq=from_seq,
                through_seq=seq_end,
                schema_version=schema_version,
                source_digest=src_digest,
                confirmed_ids=[f.fact_id for f in blackboard.verified_only()],
                disputed_ids=[f.fact_id for f in blackboard.disputed_only()],
                committed_to_store=False,
            )

        new_facts: list[str] = []
        dead_ends_raw: list[Any] = []
        dead_ends: list[str] = []
        next_priorities: list[str] = []

        # Deterministic extraction from recent assistant/tool messages as baseline (preserving multi-line content)
        tool_snippets: list[str] = []
        for msg in recent_messages[2:]:
            role = msg.get("role")
            content = str(msg.get("content") or "").strip()
            if not content:
                continue
            if role == "tool":
                cleaned_lines = [
                    ln.strip()
                    for ln in content.splitlines()
                    if ln.strip()
                    and not ln.strip().startswith("[Runtime Status:")
                    and not ln.strip().startswith("[Subagent step ")
                    and not ln.strip().startswith("[Human Guidance]:")
                ]
                joined = " | ".join(cleaned_lines)
                if len(joined) > 280:
                    joined = f"{joined[:140]} ... {joined[-130:]}"
                if joined:
                    tool_snippets.append(joined)
            elif role == "assistant" and not msg.get("tool_calls"):
                next_priorities.append(content[:200])

        # Optional LLM compaction with strict Pydantic schema validation before mutating Blackboard
        summary_text = ""
        distill_receipts = []
        if llm_router is not None and llm_router.supports_distillation:
            try:
                compacted, usage, model_name = await llm_router.summarize_chap_handoff(
                    blackboard_md=blackboard.to_snapshot_markdown(),
                    recent_messages=recent_messages[2:],
                    template_path=self.handoff_prompt_path,
                    challenge_id=blackboard.challenge_id,
                )
                distill_receipts = list(usage.receipts)
                if budget is not None:
                    if usage.receipts:
                        cost = 0.0
                        for rec in usage.receipts:
                            acc, c_delta = budget.record_receipt(
                                llm_router.settings,
                                rec,
                                challenge_id=blackboard.challenge_id,
                                tier="fast",
                            )
                            if acc and c_delta is not None:
                                cost = round(cost + c_delta, 8)
                            elif not acc and rec.usage_known and rec.cost_usd is not None:
                                cost = round(cost + float(rec.cost_usd), 8)
                    else:
                        cost = budget.record_llm_usage(
                            llm_router.settings,
                            challenge_id=blackboard.challenge_id,
                            tier="fast",
                            prompt_tokens=usage.prompt_tokens,
                            cached_tokens=usage.cached_tokens,
                            completion_tokens=usage.completion_tokens,
                            usage_known=usage.usage_known,
                            cache_known=usage.cache_known,
                            role="chap",
                            model=model_name,
                        )
                    if logger is not None:
                        logger.log_event(
                            "chap_llm_call",
                            challenge_id=blackboard.challenge_id,
                            model=model_name,
                            tier="fast",
                            usage={
                                "prompt_tokens": usage.prompt_tokens if usage.usage_known else None,
                                "cached_tokens": usage.cached_tokens if usage.cache_known else None,
                                "completion_tokens": usage.completion_tokens if usage.usage_known else None,
                                "usage_known": usage.usage_known,
                                "cost_usd": cost if usage.usage_known else None,
                            },
                        )
                if compacted is not None:
                    validated = ChapCompactionPayload.model_validate(compacted)
                    summary_text = validated.summary_text.strip()[:1200]
                    new_facts.extend(s.strip()[:300] for s in validated.new_facts[:10] if s.strip())
                    for raw_dead in validated.dead_ends[:10]:
                        if isinstance(raw_dead, dict) or str(raw_dead or "").strip():
                            dead_ends_raw.append(raw_dead)
                    if validated.next_priorities:
                        next_priorities = [
                            s.strip()[:300] for s in validated.next_priorities[:5] if s.strip()
                        ]
            except Exception:
                summary_text = ""

        # Model-generated handoff facts MUST enter strictly as 'candidate' (never 'verified')
        for fact in new_facts:
            blackboard.add_fact(
                fact,
                evidence=f"CHAP model summary (epoch {epoch})",
                step=current_step,
                state="candidate",
                confidence=0.5,
            )
        for raw_dead in dead_ends_raw:
            item, tried, observed, excluded = _parse_chap_dead_end(raw_dead, epoch=epoch)
            if not item:
                continue
            dead_ends.append(
                f"tried={tried} | observed={observed} | excluded={excluded}"
                if observed and observed != f"Ruled out in CHAP epoch {epoch}"
                else item
            )
            blackboard.rule_out(
                item,
                reason=observed,
                step=current_step,
                tried=tried,
                observed=observed,
                excluded=excluded,
            )

        if not summary_text:
            active_hyps = [h.statement for h in blackboard.active_hypotheses if h.status == "active"][:3]
            if not next_priorities:
                next_priorities = active_hyps or ["Continue probing untested attack surface nodes."]
            recent_obs = "; ".join(tool_snippets[-6:]) or "No tool outputs recorded."
            extra_state_parts: list[str] = []
            if blackboard.flag_slots:
                accepted_n = sum(1 for s in blackboard.flag_slots.values() if s.accepted)
                extra_state_parts.append(f"FlagSlots: {accepted_n}/{len(blackboard.flag_slots)}")
            if blackboard.capabilities:
                unconsumed_n = sum(1 for c in blackboard.capabilities.values() if not c.consumed)
                extra_state_parts.append(f"Capabilities(unconsumed): {unconsumed_n}/{len(blackboard.capabilities)}")
            if blackboard.credentials:
                cred_refs = [c.cred_ref for c in list(blackboard.credentials.values())[:5]]
                extra_state_parts.append(f"Credentials: [{', '.join(cred_refs)}]")
            if blackboard.pivot_edge_records:
                untested_edges = sum(1 for e in blackboard.pivot_edge_records.values() if e.status == "untested")
                extra_state_parts.append(f"PivotEdges(untested): {untested_edges}/{len(blackboard.pivot_edge_records)}")
            extra_suffix = (" " + ", ".join(extra_state_parts) + ".") if extra_state_parts else ""
            summary_text = (
                f"CHAP Epoch {epoch} closed ({reason}) at step {current_step}. "
                f"Verified facts: {len(blackboard.verified_only())}, "
                f"Candidate claims: {len(blackboard.candidate_only())}, "
                f"Ruled out: {len(blackboard.ruled_out)}.{extra_suffix} "
                f"Recent observations: {recent_obs}"
            )
            tsg_snippet = blackboard.to_tsg_projection(max_tokens=1200)
            if tsg_snippet:
                summary_text += f"\n{tsg_snippet}"

        if next_priorities and "Next priorities:" not in summary_text:
            summary_text += "\nNext priorities: " + "; ".join(next_priorities[:5])

        confirmed_ids = [f.fact_id for f in blackboard.verified_only()]
        disputed_ids = [f.fact_id for f in blackboard.disputed_only()]
        missing_refs = [f.fact_id for f in blackboard.verified_only() if not f.evidence_refs and not f.evidence]

        committed = True
        if evidence_store is not None and scope_key:
            claim_rows = [
                {
                    "claim_id": f.fact_id,
                    "statement": f.statement,
                    "evidence_refs": f.evidence_refs,
                    "evidence_text": f.evidence,
                    "state": f.state,
                    "source_step": f.source_step,
                }
                for f in blackboard.verified_facts
            ]
            committed = evidence_store.commit_handoff_transaction(
                scope_key=scope_key,
                epoch=epoch,
                from_seq=from_seq,
                through_seq=seq_end,
                schema_version=schema_version,
                source_digest=src_digest,
                confirmed_ids=confirmed_ids,
                disputed_ids=disputed_ids,
                missing_refs=missing_refs,
                summary_text=summary_text,
                claims=claim_rows,
                receipts=distill_receipts,
            )

        return HandoffReport(
            epoch=epoch,
            reason=reason,
            summary_text=summary_text,
            new_facts=new_facts,
            next_priorities=next_priorities[:5],
            dead_ends=dead_ends,
            from_seq=from_seq,
            through_seq=seq_end,
            schema_version=schema_version,
            source_digest=src_digest,
            confirmed_ids=confirmed_ids,
            disputed_ids=disputed_ids,
            missing_refs=missing_refs,
            committed_to_store=committed,
        )
