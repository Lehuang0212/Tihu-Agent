"""Cross-challenge & cross-day EvolutionMemory (Global-Plan Chapter 5.4 rule 3)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

from pydantic import BaseModel, Field, ValidationError

from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.core.blackboard import Blackboard

if TYPE_CHECKING:
    from tihu_agent.core.budget import BudgetTracker
    from tihu_agent.core.llm_router import LLMRouter
    from tihu_agent.utils.logger import TraceLogger


class PostMortemPayload(BaseModel):
    """Strict schema for Flash post-mortem distillation JSON."""

    target_signatures: list[str] = Field(default_factory=list)
    effective_tactics: list[str] = Field(default_factory=list)
    dead_ends: list[str] = Field(default_factory=list)


_GENERIC_STOPWORDS = frozenset(
    {
        "unknown",
        "web",
        "http",
        "https",
        "flag",
        "target",
        "challenge",
        "task",
        "test",
        "none",
        "null",
        "true",
        "false",
        "server",
        "service",
    }
)
_SECRET_REDACT_RES = (
    re.compile(r"(?i)\b(?:flag|ctf|xben|tsec)\{[^}\r\n]{1,200}\}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\b"),
    re.compile(r"(?i)\b(?:sk-[A-Za-z0-9_-]{12,}|bearer\s+[A-Za-z0-9._-]{12,})\b"),
    re.compile(r"https?://[0-9a-zA-Z._-]+:\d+(/[^\s)]*)?"),
)


def _sanitize_cross_challenge_text(text: str) -> str:
    cleaned = text
    for pat in _SECRET_REDACT_RES:
        cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned


def _tokenize_keywords(text: str) -> set[str]:
    tokens: set[str] = set()
    for tok in re.findall(r"[a-zA-Z0-9_]{3,}", text.lower()):
        if tok not in _GENERIC_STOPWORDS and not tok.isdigit():
            tokens.add(tok)
    for run in re.findall(r"[\u4e00-\u9fff]{2,}", text):
        tokens.add(run)
        if len(run) > 2:
            for i in range(len(run) - 1):
                tokens.add(run[i : i + 2])
    return tokens


class ExperienceCard(BaseModel):
    """Structured cross-challenge experience record persisted in experiences.jsonl."""

    card_id: str = Field(default_factory=lambda: f"exp_{uuid4().hex[:10]}")
    challenge_id: str
    domain: str
    target_signatures: list[str] = Field(default_factory=list)
    effective_tactics: list[str] = Field(default_factory=list)
    dead_ends: list[str] = Field(default_factory=list)
    reusable_script_paths: list[str] = Field(default_factory=list)
    solved: bool = False
    corpus_version: str = "v0.3"
    applicable_versions: list[str] = Field(default_factory=lambda: ["v0.3"])
    expires_at: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EvolutionMemory:
    """Persists and retrieves reusable experience cards across challenges and restarts."""

    def __init__(self, evolution_db_dir: Path, post_mortem_prompt_path: Path | None = None) -> None:
        self.db_dir = Path(evolution_db_dir)
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.scripts_dir = self.db_dir / "custom_scripts"
        self.scripts_dir.mkdir(parents=True, exist_ok=True)
        self.experiences_path = self.db_dir / "experiences.jsonl"
        self.post_mortem_prompt_path = post_mortem_prompt_path

    def load_all(self) -> list[ExperienceCard]:
        if not self.experiences_path.exists():
            return []
        cards: list[ExperienceCard] = []
        with self.experiences_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    cards.append(ExperienceCard.model_validate_json(stripped))
                except (ValidationError, ValueError):
                    continue
        return cards

    def append_card(self, card: ExperienceCard) -> ExperienceCard:
        line = card.model_dump_json()
        with self.experiences_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
        return card

    async def distill_experience(
        self,
        *,
        challenge: ChallengeSpec,
        blackboard: Blackboard,
        solved: bool,
        llm_router: LLMRouter | None = None,
        budget: BudgetTracker | None = None,
        logger: TraceLogger | None = None,
    ) -> ExperienceCard:
        """Distill a compact experience card when a challenge ends (solved or switched)."""
        signatures = sorted(
            _tokenize_keywords(f"{challenge.title} {challenge.description}")
        )[:12]
        effective_tactics = [
            _sanitize_cross_challenge_text(f.statement)[:200]
            for f in blackboard.verified_only()[-6:]
        ]
        dead_ends = [
            _sanitize_cross_challenge_text(f"{r.item} ({r.reason})")[:200]
            for r in blackboard.ruled_out[-6:]
        ]
        reusable = [
            p for p in blackboard.discovered_artifacts if "custom_scripts" in p or p.endswith(".py")
        ]

        # Optional Flash-tier distillation when llm_router is enabled and live
        if llm_router is not None and llm_router.supports_distillation:
            try:
                distilled, usage, model_name = await llm_router.summarize_post_mortem(
                    challenge=challenge,
                    blackboard_md=blackboard.to_snapshot_markdown(),
                    solved=solved,
                    template_path=self.post_mortem_prompt_path,
                )
                if budget is not None:
                    if usage.receipts:
                        cost = 0.0
                        for rec in usage.receipts:
                            _, c_delta = budget.record_receipt(
                                llm_router.settings,
                                rec,
                                challenge_id=challenge.challenge_id,
                                tier="fast",
                            )
                            if c_delta is not None:
                                cost += c_delta
                    else:
                        cost = budget.record_llm_usage(
                            llm_router.settings,
                            challenge_id=challenge.challenge_id,
                            tier="fast",
                            prompt_tokens=usage.prompt_tokens,
                            cached_tokens=usage.cached_tokens,
                            completion_tokens=usage.completion_tokens,
                            usage_known=usage.usage_known,
                            cache_known=usage.cache_known,
                            role="post_mortem",
                            model=model_name,
                        )
                    if logger is not None:
                        logger.log_event(
                            "post_mortem_llm_call",
                            challenge_id=challenge.challenge_id,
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
                if distilled is not None:
                    validated = PostMortemPayload.model_validate(distilled)
                    effective_tactics = [
                        _sanitize_cross_challenge_text(s)[:200] for s in validated.effective_tactics[:8]
                    ]
                    dead_ends = [
                        _sanitize_cross_challenge_text(s)[:200] for s in validated.dead_ends[:8]
                    ]
                    if validated.target_signatures:
                        signatures = [
                            _sanitize_cross_challenge_text(s)[:80] for s in validated.target_signatures[:12]
                        ]
            except Exception:
                # Deterministic blackboard extraction remains reliable fallback
                pass

        card = ExperienceCard(
            challenge_id=challenge.challenge_id,
            domain=challenge.category,
            target_signatures=signatures,
            effective_tactics=effective_tactics,
            dead_ends=dead_ends,
            reusable_script_paths=reusable,
            solved=solved,
        )
        return self.append_card(card)

    def retrieve_top_k(
        self,
        challenge: ChallengeSpec,
        k: int = 3,
        *,
        corpus_version: str | None = "v0.3",
        now: datetime | None = None,
    ) -> list[ExperienceCard]:
        """Retrieve Top-K relevant, non-expired, version-compatible experience cards."""
        cards = self.load_all()
        if not cards:
            return []
        query_tokens = _tokenize_keywords(f"{challenge.title} {challenge.description}")
        if not query_tokens:
            return []
        curr_time = now or datetime.now(timezone.utc)
        scored: list[tuple[float, ExperienceCard]] = []
        for card in cards:
            if card.challenge_id == challenge.challenge_id:
                continue
            if card.expires_at is not None and card.expires_at <= curr_time:
                continue
            if (
                corpus_version
                and corpus_version != "*"
                and card.applicable_versions
                and corpus_version not in card.applicable_versions
            ):
                continue
            if not card.effective_tactics and not card.dead_ends:
                continue
            card_tokens = _tokenize_keywords(" ".join(card.target_signatures)) | _tokenize_keywords(
                " ".join(card.effective_tactics)
            )
            overlap = len(query_tokens & card_tokens)
            # Require real non-generic keyword overlap so category-only cards are never injected
            if overlap == 0:
                continue
            # Direct overlap strictly dominates domain/solved bonuses
            score = float(overlap) * 10.0
            if card.domain == challenge.category:
                score += 2.0
            if card.solved:
                score += 1.5
            scored.append((score, card))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [card for _, card in scored[:k]]

    @staticmethod
    def format_experiences_markdown(cards: list[ExperienceCard]) -> str:
        if not cards:
            return "### Relevant Past Experiences\n- (none retrieved)"
        lines = ["### Relevant Past Experiences (Top Matches)"]
        for idx, card in enumerate(cards, 1):
            status = "SOLVED" if card.solved else "UNSOLVED"
            tactics = "; ".join(card.effective_tactics[:3]) or "none"
            dead = "; ".join(card.dead_ends[:2]) or "none"
            lines.append(
                f"- **{idx}. [{card.domain} | {status}]** (from `{card.challenge_id}`): "
                f"Tactics: {tactics} | Avoid: {dead}"
            )
            if card.reusable_script_paths:
                lines.append(f"  Reusable scripts: {', '.join(card.reusable_script_paths)}")
        return "\n".join(lines)
