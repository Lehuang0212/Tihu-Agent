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
    from tihu_agent.core.evidence_store import EvidenceStore
    from tihu_agent.core.llm_router import LLMRouter
    from tihu_agent.utils.logger import TraceLogger


class PostMortemPayload(BaseModel):
    """Strict schema for Flash post-mortem distillation JSON."""

    target_signatures: list[str] = Field(default_factory=list)
    effective_tactics: list[str] = Field(default_factory=list)
    dead_ends: list[str] = Field(default_factory=list)
    signal_pattern: str = ""
    verification_method: str = ""
    boundary_pattern: str = ""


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
    re.compile(
        r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}(?::\d{1,5})?\b"
    ),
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
    signal_pattern: str = ""
    verification_method: str = ""
    boundary_pattern: str = ""
    outcome: str = ""
    corpus_version: str = "v0.7.2"
    applicable_versions: list[str] = Field(default_factory=lambda: ["*"])
    expires_at: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EvolutionMemory:
    """Persists and retrieves reusable experience cards across challenges and restarts."""

    def __init__(
        self,
        evolution_db_dir: Path,
        post_mortem_prompt_path: Path | None = None,
        evidence_store: EvidenceStore | None = None,
    ) -> None:
        self.db_dir = Path(evolution_db_dir)
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.scripts_dir = self.db_dir / "custom_scripts"
        self.scripts_dir.mkdir(parents=True, exist_ok=True)
        self.experiences_path = self.db_dir / "experiences.jsonl"
        self.post_mortem_prompt_path = post_mortem_prompt_path
        self.evidence_store = evidence_store

    def load_all(self) -> list[ExperienceCard]:
        by_id: dict[str, ExperienceCard] = {}
        order: list[str] = []
        if self.experiences_path.exists():
            with self.experiences_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        c = ExperienceCard.model_validate_json(stripped)
                        if c.card_id not in by_id:
                            order.append(c.card_id)
                        by_id[c.card_id] = c
                    except (ValidationError, ValueError):
                        continue
        if self.evidence_store is not None:
            for raw_json in self.evidence_store.load_strategy_patterns():
                try:
                    c = ExperienceCard.model_validate_json(raw_json)
                    if c.card_id not in by_id:
                        order.append(c.card_id)
                        by_id[c.card_id] = c
                except (ValidationError, ValueError):
                    continue
        return [by_id[cid] for cid in order]

    @staticmethod
    def _dedup_preserve(items: list[str], *, limit: int | None = None, case_insensitive: bool = False) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for raw in items:
            cleaned = str(raw or "").strip()
            if not cleaned:
                continue
            key = cleaned.lower() if case_insensitive else cleaned
            if key in seen:
                continue
            seen.add(key)
            out.append(cleaned)
            if limit is not None and len(out) >= limit:
                break
        return out

    @classmethod
    def _sanitize_card(cls, card: ExperienceCard) -> ExperienceCard:
        updates = {
            "target_signatures": cls._dedup_preserve(
                [_sanitize_cross_challenge_text(s)[:80] for s in card.target_signatures],
                limit=16,
                case_insensitive=True,
            ),
            "effective_tactics": cls._dedup_preserve(
                [_sanitize_cross_challenge_text(s)[:200] for s in card.effective_tactics],
                limit=12,
            ),
            "dead_ends": cls._dedup_preserve(
                [_sanitize_cross_challenge_text(s)[:200] for s in card.dead_ends],
                limit=12,
            ),
            "reusable_script_paths": cls._dedup_preserve(card.reusable_script_paths),
            "signal_pattern": _sanitize_cross_challenge_text(card.signal_pattern)[:240],
            "verification_method": _sanitize_cross_challenge_text(card.verification_method)[:240],
            "boundary_pattern": _sanitize_cross_challenge_text(card.boundary_pattern)[:240],
        }
        return card.model_copy(update=updates)

    def _rewrite_experiences_atomic(self, cards: list[ExperienceCard]) -> None:
        tmp_path = self.experiences_path.with_suffix(".jsonl.tmp")
        with tmp_path.open("w", encoding="utf-8") as fh:
            for item in cards:
                fh.write(item.model_dump_json() + "\n")
            fh.flush()
        tmp_path.replace(self.experiences_path)

    def _persist_to_evidence_store(self, card: ExperienceCard) -> None:
        if self.evidence_store is not None:
            self.evidence_store.save_strategy_pattern(
                card_id=card.card_id,
                challenge_id=card.challenge_id,
                domain=card.domain,
                corpus_version=card.corpus_version,
                solved=card.solved,
                signal_pattern=card.signal_pattern,
                verification_method=card.verification_method,
                boundary_pattern=card.boundary_pattern,
                outcome=card.outcome or ("solved" if card.solved else "partial"),
                payload_json=card.model_dump_json(),
                created_at=card.created_at.isoformat(),
            )

    def append_card(self, card: ExperienceCard) -> ExperienceCard:
        sanitized = self._sanitize_card(card)
        existing_cards = self.load_all()
        new_sigs = {s.strip().lower() for s in sanitized.target_signatures if s.strip()}

        match_idx: int | None = None
        best_jaccard = 0.0
        for idx, ex in enumerate(existing_cards):
            if ex.card_id == sanitized.card_id:
                match_idx = idx
                best_jaccard = 1.0
                break
            if ex.domain != sanitized.domain or not new_sigs:
                continue
            old_sigs = {s.strip().lower() for s in ex.target_signatures if s.strip()}
            if not old_sigs:
                continue
            union_size = len(new_sigs | old_sigs)
            if union_size <= 0:
                continue
            jaccard = len(new_sigs & old_sigs) / union_size
            if jaccard >= 0.7 and jaccard > best_jaccard:
                best_jaccard = jaccard
                match_idx = idx

        if match_idx is not None:
            ex = existing_cards[match_idx]
            merged_solved = bool(ex.solved or sanitized.solved)
            merged_versions = self._dedup_preserve(
                [*(ex.applicable_versions or []), *(sanitized.applicable_versions or [])]
            ) or ["*"]
            merged = ex.model_copy(
                update={
                    "target_signatures": self._dedup_preserve(
                        [*ex.target_signatures, *sanitized.target_signatures],
                        limit=16,
                        case_insensitive=True,
                    ),
                    "effective_tactics": self._dedup_preserve(
                        [*ex.effective_tactics, *sanitized.effective_tactics],
                        limit=12,
                    ),
                    "dead_ends": self._dedup_preserve(
                        [*ex.dead_ends, *sanitized.dead_ends],
                        limit=12,
                    ),
                    "reusable_script_paths": self._dedup_preserve(
                        [*sanitized.reusable_script_paths, *ex.reusable_script_paths]
                    ),
                    "solved": merged_solved,
                    "outcome": "solved" if merged_solved else (sanitized.outcome or ex.outcome),
                    "corpus_version": sanitized.corpus_version or ex.corpus_version,
                    "applicable_versions": merged_versions,
                    "signal_pattern": sanitized.signal_pattern or ex.signal_pattern,
                    "verification_method": sanitized.verification_method or ex.verification_method,
                    "boundary_pattern": sanitized.boundary_pattern or ex.boundary_pattern,
                    "created_at": sanitized.created_at,
                }
            )
            existing_cards[match_idx] = merged
            self._rewrite_experiences_atomic(existing_cards)
            self._persist_to_evidence_store(merged)
            return merged

        line = sanitized.model_dump_json()
        with self.experiences_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
        self._persist_to_evidence_store(sanitized)
        return sanitized

    async def distill_experience(
        self,
        *,
        challenge: ChallengeSpec,
        blackboard: Blackboard,
        solved: bool,
        corpus_version: str = "*",
        llm_router: LLMRouter | None = None,
        budget: BudgetTracker | None = None,
        logger: TraceLogger | None = None,
    ) -> ExperienceCard:
        """Distill a compact experience card when a challenge ends (solved or switched)."""
        effective_ver = (corpus_version or "*").strip() or "*"
        applicable_versions = (
            ["*"] if effective_ver == "*" else list(dict.fromkeys([effective_ver, "*"]))
        )
        runtime_surface_text = " ".join(
            [
                *[f.statement for f in blackboard.verified_only()[-6:]],
                *[f"{n.surface_type} {n.target} {n.notes}" for n in list(blackboard.attack_surface.values())[:12]],
            ]
        )
        sanitized_runtime = _sanitize_cross_challenge_text(runtime_surface_text)
        title_desc_tokens = sorted(
            _tokenize_keywords(f"{challenge.title} {challenge.description}")
        )
        runtime_tokens = sorted(_tokenize_keywords(sanitized_runtime) - set(title_desc_tokens))
        signatures = (title_desc_tokens + runtime_tokens)[:12]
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

        signal_pattern = "; ".join(signatures[:4])
        verification_method = effective_tactics[0] if effective_tactics else ""
        boundary_pattern = dead_ends[0] if dead_ends else ""
        outcome_lbl = "solved" if solved else ("partial" if blackboard.discovered_flags else "stalled")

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
                            acc, c_delta = budget.record_receipt(
                                llm_router.settings,
                                rec,
                                challenge_id=challenge.challenge_id,
                                tier="fast",
                            )
                            if acc and c_delta is not None:
                                cost = round(cost + c_delta, 8)
                            elif not acc and rec.usage_known and rec.cost_usd is not None:
                                cost = round(cost + float(rec.cost_usd), 8)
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
                if distilled is not None and isinstance(distilled, dict) and len(distilled) > 0:
                    validated = PostMortemPayload.model_validate(distilled)
                    sanitized_tactics = [
                        clean
                        for s in validated.effective_tactics[:8]
                        if (clean := _sanitize_cross_challenge_text(s)[:200])
                    ]
                    if sanitized_tactics:
                        effective_tactics = sanitized_tactics
                    sanitized_dead_ends = [
                        clean
                        for s in validated.dead_ends[:8]
                        if (clean := _sanitize_cross_challenge_text(s)[:200])
                    ]
                    if sanitized_dead_ends:
                        dead_ends = sanitized_dead_ends
                    if validated.target_signatures:
                        signatures = [
                            _sanitize_cross_challenge_text(s)[:80] for s in validated.target_signatures[:12]
                        ]
                    if validated.signal_pattern:
                        signal_pattern = _sanitize_cross_challenge_text(validated.signal_pattern)[:240]
                    if validated.verification_method:
                        verification_method = _sanitize_cross_challenge_text(validated.verification_method)[:240]
                    if validated.boundary_pattern:
                        boundary_pattern = _sanitize_cross_challenge_text(validated.boundary_pattern)[:240]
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
            signal_pattern=signal_pattern,
            verification_method=verification_method,
            boundary_pattern=boundary_pattern,
            outcome=outcome_lbl,
            corpus_version=effective_ver,
            applicable_versions=applicable_versions,
        )
        return self.append_card(card)

    def retrieve_top_k(
        self,
        challenge: ChallengeSpec,
        k: int = 3,
        *,
        corpus_version: str | None = "*",
        runtime_signals: str | None = None,
        now: datetime | None = None,
    ) -> list[ExperienceCard]:
        """Retrieve Top-K relevant, non-expired, version-compatible experience cards."""
        cards = self.load_all()
        if not cards:
            return []
        query_blob = f"{challenge.title} {challenge.description}"
        if runtime_signals:
            query_blob = f"{query_blob} {_sanitize_cross_challenge_text(runtime_signals)}"
        query_tokens = _tokenize_keywords(query_blob)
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
                and "*" not in card.applicable_versions
                and corpus_version not in card.applicable_versions
            ):
                continue
            if not card.effective_tactics and not card.dead_ends:
                continue
            card_tokens = (
                _tokenize_keywords(" ".join(card.target_signatures))
                | _tokenize_keywords(" ".join(card.effective_tactics))
                | _tokenize_keywords(card.signal_pattern)
            )
            overlap = len(query_tokens & card_tokens)
            # Require real non-generic keyword overlap so category-only cards are never injected
            if overlap == 0:
                continue
            # Direct overlap strictly dominates domain/solved/version bonuses
            score = float(overlap) * 10.0
            if card.domain == challenge.category:
                score += 2.0
            if card.solved:
                score += 1.5
            if corpus_version and corpus_version != "*" and (
                card.corpus_version == corpus_version
                or (card.applicable_versions and corpus_version in card.applicable_versions)
            ):
                score += 1.0
            scored.append((score, card))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [card for _, card in scored[:k]]

    @staticmethod
    def format_experiences_markdown(cards: list[ExperienceCard]) -> str:
        if not cards:
            return "### 历史相似经验\n- （暂未检索到强匹配经验）"
        lines = ["### 历史相似经验（Top 匹配）"]
        for idx, card in enumerate(cards, 1):
            status = "已解出" if card.solved else "未解出"
            tactics = "; ".join(card.effective_tactics[:3]) or "无"
            dead = "; ".join(card.dead_ends[:2]) or "无"
            lines.append(
                f"- **{idx}. [{card.domain} | {status}]**（来自 `{card.challenge_id}`）："
                f"有效策略: {tactics} | 避坑死路: {dead}"
            )
            if card.reusable_script_paths:
                lines.append(f"  可复用脚本: {', '.join(card.reusable_script_paths)}")
        return "\n".join(lines)
