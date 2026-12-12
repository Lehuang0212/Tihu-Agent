"""Cross-challenge & cross-day EvolutionMemory (Global-Plan Chapter 5.4 rule 3)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

from pydantic import BaseModel, Field

from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.core.blackboard import Blackboard

if TYPE_CHECKING:
    from tihu_agent.core.llm_router import LLMRouter


def _tokenize_keywords(text: str) -> set[str]:
    return {tok for tok in re.findall(r"[a-zA-Z0-9_]{3,}", text.lower())}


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
                if stripped:
                    cards.append(ExperienceCard.model_validate_json(stripped))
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
    ) -> ExperienceCard:
        """Distill a compact experience card when a challenge ends (solved or switched)."""
        signatures = sorted(
            _tokenize_keywords(f"{challenge.title} {challenge.description} {challenge.category}")
        )[:12]
        effective_tactics = [f.statement for f in blackboard.verified_facts[-6:]]
        dead_ends = [f"{r.item} ({r.reason})" for r in blackboard.ruled_out[-6:]]
        reusable = [
            p for p in blackboard.discovered_artifacts if "custom_scripts" in p or p.endswith(".py")
        ]

        # Optional Flash-tier distillation when llm_router is enabled and live
        if llm_router is not None and llm_router.supports_distillation:
            try:
                distilled = await llm_router.summarize_post_mortem(
                    challenge=challenge,
                    blackboard_md=blackboard.to_snapshot_markdown(),
                    solved=solved,
                    template_path=self.post_mortem_prompt_path,
                )
                if distilled:
                    effective_tactics = distilled.get("effective_tactics") or effective_tactics
                    dead_ends = distilled.get("dead_ends") or dead_ends
                    signatures = distilled.get("target_signatures") or signatures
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

    def retrieve_top_k(self, challenge: ChallengeSpec, k: int = 3) -> list[ExperienceCard]:
        """Retrieve Top-K relevant historical experience cards by domain + signature overlap."""
        cards = self.load_all()
        if not cards:
            return []
        query_tokens = _tokenize_keywords(f"{challenge.title} {challenge.description} {challenge.category}")
        scored: list[tuple[float, ExperienceCard]] = []
        for card in cards:
            if card.challenge_id == challenge.challenge_id:
                continue
            score = 0.0
            if card.domain == challenge.category:
                score += 3.0
            card_tokens = {t.lower() for t in card.target_signatures} | _tokenize_keywords(
                " ".join(card.effective_tactics)
            )
            overlap = len(query_tokens & card_tokens)
            score += float(overlap)
            if card.solved:
                score += 1.5
            if score > 0:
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
