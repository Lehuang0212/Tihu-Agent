"""Cross-challenge & cross-day EvolutionMemory (Global-Plan Chapter 5.4 rule 3)."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from pydantic import BaseModel, Field, ValidationError

from tihu_agent.adapters.base import ChallengeSpec
from tihu_agent.core.blackboard import Blackboard
from tihu_agent.evaluation.docs_index import is_doc_compatible_with_category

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


_PLACEHOLDER_VALUES = frozenset(
    {
        "",
        "无",
        "暂无",
        "没有",
        "未发现",
        "none",
        "n/a",
        "na",
        "null",
        "nil",
        "undefined",
        "-",
        "--",
        "—",
        "[]",
        "()",
    }
)
_REUSABLE_SCRIPT_DIR_TOKENS = ("custom_scripts", "solve_scripts")
_REUSABLE_SCRIPT_EXTENSIONS = (".py", ".sh")
_EXCLUDED_SCRIPT_FILENAMES = frozenset({"manifest.json"})
_EPHEMERAL_PORT_RE = re.compile(r"(?<![A-Za-z0-9_]):(?:[1-9]\d{3,4})\b")
_IPV4_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b"
)
_FLAG_LITERAL_RE = re.compile(r"(?i)(?:flag|ctf|xben|tsec)\{[^}\r\n]{1,200}\}")
_HARNESS_INTROSPECTION_PATTERNS = (
    re.compile(r"(?i)workspace_data[/\\]logs[/\\]trace_"),
    re.compile(r"(?i)\btihu_state\.db\b"),
    re.compile(r"(?i)\bprebuilt_kb\.sqlite\b"),
    re.compile(r"(?i)site-packages[/\\]tihu_agent"),
    re.compile(r"(?i)\btihu_agent[/\\](?:core|kb|prompts|tools|adapters|workers|evaluation)\b"),
    re.compile(r"(?i)payloadsallthethings"),
    re.compile(r"(?i)(?:^|[\s'\"/\\])\.env(?:\.local|\.prod)?(?:$|[\s'\"])"),
)
_MAX_PROMOTABLE_SCRIPT_BYTES = 16 * 1024


def _is_placeholder_text(value: str | None) -> bool:
    """Return True if value is empty or a null/placeholder token (case-insensitive)."""
    cleaned = str(value or "").strip()
    if not cleaned:
        return True
    low = cleaned.lower()
    if low in _PLACEHOLDER_VALUES:
        return True
    stripped_punct = low.strip(" .。;；,，:：()（）[]【】")
    return not stripped_punct or stripped_punct in _PLACEHOLDER_VALUES


def _is_reusable_script_path(path_str: str) -> bool:
    """Return True if path points to a reusable .py/.sh script (excluding manifest.json/metadata)."""
    cleaned = str(path_str or "").strip()
    if not cleaned or _is_placeholder_text(cleaned):
        return False
    norm = cleaned.replace("\\", "/").lower()
    basename = norm.rsplit("/", 1)[-1]
    if not basename or basename.startswith(".") or basename in _EXCLUDED_SCRIPT_FILENAMES:
        return False
    if basename.endswith((".json", ".jsonl", ".log", ".txt", ".pyc", ".tmp", ".sqlite", ".db")):
        return False
    if basename.endswith(_REUSABLE_SCRIPT_EXTENSIONS):
        return True
    parts = [seg for seg in norm.split("/") if seg]
    if any(seg in _REUSABLE_SCRIPT_DIR_TOKENS for seg in parts):
        return "." not in basename or basename.endswith(_REUSABLE_SCRIPT_EXTENSIONS)
    return False


def _has_harness_introspection(source: str) -> bool:
    """Return True if script source references internal framework paths, logs, or databases."""
    return any(pat.search(source) for pat in _HARNESS_INTROSPECTION_PATTERNS)


def _script_is_parameterized(tree: ast.AST) -> bool:
    """Return True if AST imports/uses argparse or accesses sys.argv."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "argparse" or alias.name.startswith("argparse."):
                    return True
        elif isinstance(node, ast.ImportFrom):
            if node.module and (node.module == "argparse" or node.module.startswith("argparse.")):
                return True
        elif isinstance(node, ast.Attribute):
            if (
                node.attr == "argv"
                and isinstance(node.value, ast.Name)
                and node.value.id == "sys"
            ):
                return True
            if node.attr == "ArgumentParser":
                return True
        elif isinstance(node, ast.Name) and node.id == "ArgumentParser":
            return True
    return False


def validate_generalizable_card(card: ExperienceCard) -> tuple[bool, str]:
    """A5 Gate 1: Reject challenge-specific, leaky, placeholder, or low-signal experience cards."""
    cid = (card.challenge_id or "").strip()
    list_fields = {
        "target_signatures": card.target_signatures,
        "effective_tactics": card.effective_tactics,
        "dead_ends": card.dead_ends,
    }
    scalar_fields = {
        "signal_pattern": card.signal_pattern,
        "verification_method": card.verification_method,
        "boundary_pattern": card.boundary_pattern,
    }

    all_texts: list[str] = []
    for fname, items in list_fields.items():
        for raw_item in items:
            item = str(raw_item or "").strip()
            if _is_placeholder_text(item):
                return False, f"placeholder_in_{fname}"
            all_texts.append(item)
    for fname, raw_val in scalar_fields.items():
        val = str(raw_val or "").strip()
        if val:
            if _is_placeholder_text(val):
                return False, f"placeholder_in_{fname}"
            all_texts.append(val)

    combined = "\n".join(all_texts)
    if cid and len(cid) >= 3:
        cid_pat = re.compile(rf"(?i)(?<![A-Za-z0-9_]){re.escape(cid)}(?![A-Za-z0-9_])")
        if cid_pat.search(combined):
            return False, "contains_challenge_id"
    if _FLAG_LITERAL_RE.search(combined):
        return False, "contains_flag_literal"
    if _IPV4_RE.search(combined):
        return False, "contains_ipv4_address"
    if _EPHEMERAL_PORT_RE.search(combined):
        return False, "contains_ephemeral_port"

    if not card.solved and card.effective_tactics:
        return False, "unsolved_card_must_not_contain_effective_tactics"

    actionable_items = list(card.effective_tactics) + list(card.dead_ends)
    if not actionable_items:
        return False, "no_actionable_tactics_or_dead_ends"

    info_blob = " ".join(
        [
            *actionable_items,
            card.signal_pattern or "",
            card.verification_method or "",
            card.boundary_pattern or "",
        ]
    ).strip()
    non_ws_len = len(re.sub(r"\s+", "", info_blob))
    if non_ws_len < 12 or len(_tokenize_keywords(info_blob)) < 2:
        return False, "low_information_density"

    return True, "ok"


def _safe_challenge_dirname(challenge_id: str) -> str:
    """Mirror Settings.ensure_challenge_workspace directory name sanitization."""
    import hashlib

    raw = str(challenge_id or "default").strip()
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-")
    if not safe:
        safe = f"challenge_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"
    elif safe != raw and len(safe) > 64:
        safe = f"{safe[:48]}_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"
    return safe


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
    corpus_version: str = "v0.9.1"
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
    def _dedup_preserve(
        items: list[str],
        *,
        limit: int | None = None,
        case_insensitive: bool = False,
        drop_placeholders: bool = False,
    ) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for raw in items:
            cleaned = str(raw or "").strip()
            if not cleaned:
                continue
            if drop_placeholders and _is_placeholder_text(cleaned):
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
        sig_pat = _sanitize_cross_challenge_text(card.signal_pattern).strip()[:240]
        ver_met = _sanitize_cross_challenge_text(card.verification_method).strip()[:240]
        bnd_pat = _sanitize_cross_challenge_text(card.boundary_pattern).strip()[:240]
        updates = {
            "target_signatures": cls._dedup_preserve(
                [_sanitize_cross_challenge_text(s)[:80] for s in card.target_signatures],
                limit=16,
                case_insensitive=True,
                drop_placeholders=True,
            ),
            "effective_tactics": cls._dedup_preserve(
                [_sanitize_cross_challenge_text(s)[:200] for s in card.effective_tactics],
                limit=12,
                drop_placeholders=True,
            ),
            "dead_ends": cls._dedup_preserve(
                [_sanitize_cross_challenge_text(s)[:200] for s in card.dead_ends],
                limit=12,
                drop_placeholders=True,
            ),
            "reusable_script_paths": cls._dedup_preserve(
                card.reusable_script_paths,
                drop_placeholders=True,
            ),
            "signal_pattern": "" if _is_placeholder_text(sig_pat) else sig_pat,
            "verification_method": "" if _is_placeholder_text(ver_met) else ver_met,
            "boundary_pattern": "" if _is_placeholder_text(bnd_pat) else bnd_pat,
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
                        drop_placeholders=True,
                    ),
                    "effective_tactics": self._dedup_preserve(
                        [*ex.effective_tactics, *sanitized.effective_tactics],
                        limit=12,
                        drop_placeholders=True,
                    ),
                    "dead_ends": self._dedup_preserve(
                        [*ex.dead_ends, *sanitized.dead_ends],
                        limit=12,
                        drop_placeholders=True,
                    ),
                    "reusable_script_paths": self._dedup_preserve(
                        [*sanitized.reusable_script_paths, *ex.reusable_script_paths],
                        drop_placeholders=True,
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
        outcome_status: str | None = None,
        outcome_reason: str | None = None,
        status: str | None = None,
        reason: str | None = None,
        solve_scripts_dir: Path | None = None,
        enforce_generalizable_gate: bool = False,
        exclude_from_global_cost: bool = False,
    ) -> ExperienceCard | None:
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
            clean
            for f in blackboard.verified_only()[-6:]
            if not _is_placeholder_text(f.statement)
            and (clean := _sanitize_cross_challenge_text(f.statement).strip()[:200])
            and not _is_placeholder_text(clean)
        ]
        dead_ends = [
            clean
            for r in blackboard.ruled_out[-6:]
            if not _is_placeholder_text(r.item)
            and (
                clean := _sanitize_cross_challenge_text(
                    f"{r.item} ({r.reason})" if not _is_placeholder_text(r.reason) else r.item
                ).strip()[:200]
            )
            and not _is_placeholder_text(clean)
        ]
        reusable = [
            str(p).strip()
            for p in blackboard.discovered_artifacts
            if _is_reusable_script_path(p)
        ]
        candidate_script_dirs: list[Path] = []
        if solve_scripts_dir is not None:
            candidate_script_dirs.append(Path(solve_scripts_dir))
        inferred_scripts_dir = (
            self.db_dir.parent
            / "challenges"
            / _safe_challenge_dirname(challenge.challenge_id)
            / "solve_scripts"
        )
        if inferred_scripts_dir not in candidate_script_dirs:
            candidate_script_dirs.append(inferred_scripts_dir)

        seen_reusable_keys: set[str] = set()
        for existing_path in reusable:
            seen_reusable_keys.add(existing_path.replace("\\", "/").lower())
            try:
                seen_reusable_keys.add(str(Path(existing_path).resolve()).replace("\\", "/").lower())
            except OSError:
                pass
        for sdir in candidate_script_dirs:
            if not sdir.is_dir():
                continue
            try:
                for item in sorted(sdir.iterdir()):
                    if not item.is_file():
                        continue
                    name_low = item.name.lower()
                    if (
                        item.name.startswith(".")
                        or name_low in _EXCLUDED_SCRIPT_FILENAMES
                        or item.suffix.lower() not in _REUSABLE_SCRIPT_EXTENSIONS
                    ):
                        continue
                    item_str = str(item)
                    norm_key = item_str.replace("\\", "/").lower()
                    try:
                        resolved_key = str(item.resolve()).replace("\\", "/").lower()
                    except OSError:
                        resolved_key = norm_key
                    if norm_key not in seen_reusable_keys and resolved_key not in seen_reusable_keys:
                        seen_reusable_keys.add(norm_key)
                        seen_reusable_keys.add(resolved_key)
                        reusable.append(item_str)
            except OSError:
                continue

        status_norm = str(outcome_status or status or "").strip().lower()
        reason_norm = str(outcome_reason or reason or "").strip().lower()
        is_budget_paused = status_norm == "budget_paused" or "budget_paused" in reason_norm
        budget_exhausted = False
        if not solved and not exclude_from_global_cost and budget is not None and llm_router is not None:
            router_settings = getattr(llm_router, "settings", None)
            budget_cfg = getattr(router_settings, "budget", None) if router_settings is not None else None
            if budget_cfg is not None:
                ok_global, _ = budget.can_continue_global(budget_cfg)
                if not ok_global:
                    budget_exhausted = True
                else:
                    cstats = budget.get_challenge_stats(challenge.challenge_id)
                    mult = max(1.0, float(getattr(cstats, "cost_limit_multiplier", 1.0)))
                    eff_cost_cap = round(budget_cfg.challenge_max_cost_usd * mult, 6)
                    if cstats.cost_usd >= eff_cost_cap:
                        budget_exhausted = True
        skip_llm_distillation = is_budget_paused or budget_exhausted

        signal_pattern = "; ".join(signatures[:4])
        verification_method = effective_tactics[0] if effective_tactics else ""
        boundary_pattern = dead_ends[0] if dead_ends else ""
        outcome_lbl = (
            "solved"
            if solved
            else (
                "partial"
                if blackboard.discovered_flags
                else ("budget_paused" if is_budget_paused else "stalled")
            )
        )

        # Optional Flash-tier distillation when llm_router is enabled and live;
        # skip invalid LLM calls when ended by budget_paused / budget exhaustion.
        if llm_router is not None and llm_router.supports_distillation and not skip_llm_distillation:
            try:
                prev_router_budget = getattr(llm_router, "budget", None) if exclude_from_global_cost else None
                prev_on_receipt = getattr(llm_router, "on_receipt", None) if exclude_from_global_cost else None
                if exclude_from_global_cost:
                    if hasattr(llm_router, "budget"):
                        llm_router.budget = None
                    if hasattr(llm_router, "on_receipt"):
                        llm_router.on_receipt = None
                try:
                    distilled, usage, model_name = await llm_router.summarize_post_mortem(
                        challenge=challenge,
                        blackboard_md=blackboard.to_snapshot_markdown(),
                        solved=solved,
                        template_path=self.post_mortem_prompt_path,
                    )
                finally:
                    if exclude_from_global_cost:
                        if hasattr(llm_router, "budget"):
                            llm_router.budget = prev_router_budget
                        if hasattr(llm_router, "on_receipt"):
                            llm_router.on_receipt = prev_on_receipt
                if budget is not None:
                    if exclude_from_global_cost:
                        cost = 0.0
                        if usage.receipts:
                            for rec in usage.receipts:
                                if rec.usage_known and rec.cost_usd is not None:
                                    cost = round(cost + float(rec.cost_usd), 8)
                        elif usage.usage_known:
                            cost = budget.estimate_call_cost(
                                llm_router.settings,
                                "fast",
                                int(usage.prompt_tokens),
                                int(usage.cached_tokens) if usage.cache_known else 0,
                                int(usage.completion_tokens),
                            )
                        budget.record_wait_window_cost(cost)
                    elif usage.receipts:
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
                        if not _is_placeholder_text(s)
                        and (clean := _sanitize_cross_challenge_text(s).strip()[:200])
                        and not _is_placeholder_text(clean)
                    ]
                    if sanitized_tactics:
                        effective_tactics = sanitized_tactics
                    sanitized_dead_ends = [
                        clean
                        for s in validated.dead_ends[:8]
                        if not _is_placeholder_text(s)
                        and (clean := _sanitize_cross_challenge_text(s).strip()[:200])
                        and not _is_placeholder_text(clean)
                    ]
                    if sanitized_dead_ends:
                        dead_ends = sanitized_dead_ends
                    sanitized_signatures = [
                        clean
                        for s in validated.target_signatures[:12]
                        if not _is_placeholder_text(s)
                        and (clean := _sanitize_cross_challenge_text(s).strip()[:80])
                        and not _is_placeholder_text(clean)
                    ]
                    if sanitized_signatures:
                        signatures = sanitized_signatures
                    if not _is_placeholder_text(validated.signal_pattern):
                        clean_sig = _sanitize_cross_challenge_text(validated.signal_pattern).strip()[:240]
                        if not _is_placeholder_text(clean_sig):
                            signal_pattern = clean_sig
                    if not _is_placeholder_text(validated.verification_method):
                        clean_ver = _sanitize_cross_challenge_text(validated.verification_method).strip()[:240]
                        if not _is_placeholder_text(clean_ver):
                            verification_method = clean_ver
                    if not _is_placeholder_text(validated.boundary_pattern):
                        clean_bnd = _sanitize_cross_challenge_text(validated.boundary_pattern).strip()[:240]
                        if not _is_placeholder_text(clean_bnd):
                            boundary_pattern = clean_bnd
            except Exception:
                # Deterministic blackboard extraction remains reliable fallback
                pass
        elif llm_router is not None and llm_router.supports_distillation and skip_llm_distillation:
            if logger is not None:
                logger.log_event(
                    "post_mortem_llm_skipped",
                    challenge_id=challenge.challenge_id,
                    data={
                        "reason": "budget_paused" if is_budget_paused else "budget_exhausted",
                        "outcome_status": status_norm or None,
                        "outcome_reason": reason_norm or None,
                    },
                )

        if not solved:
            # Unsolved challenges only retain dead_ends + target_signatures + boundary/signal patterns
            effective_tactics = []
            verification_method = ""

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
        sanitized_card = self._sanitize_card(card)
        if enforce_generalizable_gate:
            ok_gate, gate_reason = validate_generalizable_card(sanitized_card)
            if not ok_gate:
                if logger is not None:
                    logger.log_event(
                        "evolution_card_rejected_by_gate",
                        challenge_id=challenge.challenge_id,
                        data={"reason": gate_reason, "solved": solved},
                    )
                return None
        if is_budget_paused and not solved and not effective_tactics and not dead_ends and not reusable:
            return sanitized_card
        return self.append_card(sanitized_card)

    def promote_verified_scripts(
        self,
        *,
        challenge_id: str,
        solve_scripts_dir: Path,
        solved: bool,
        custom_scripts_dir: Path | None = None,
        dry_run_timeout_sec: float = 5.0,
        logger: TraceLogger | None = None,
    ) -> list[Path]:
        """A5 Gate 2: Validate & atomically promote parameterized Python scripts from solved challenges."""
        if not solved:
            return []
        sdir = Path(solve_scripts_dir)
        if not sdir.is_dir():
            return []
        dest_dir = Path(custom_scripts_dir) if custom_scripts_dir is not None else self.scripts_dir
        dest_dir.mkdir(parents=True, exist_ok=True)
        promoted: list[Path] = []
        safe_cid = _safe_challenge_dirname(challenge_id)

        for item in sorted(sdir.iterdir()):
            if not item.is_file():
                continue
            name_low = item.name.lower()
            if (
                item.name.startswith(".")
                or name_low in _EXCLUDED_SCRIPT_FILENAMES
                or item.suffix.lower() != ".py"
            ):
                continue
            try:
                raw_bytes = item.read_bytes()
            except OSError:
                continue
            if not raw_bytes or len(raw_bytes) > _MAX_PROMOTABLE_SCRIPT_BYTES:
                if logger is not None:
                    logger.log_event(
                        "script_promotion_rejected",
                        challenge_id=challenge_id,
                        data={"script": item.name, "reason": "size_limit", "bytes": len(raw_bytes)},
                    )
                continue
            try:
                src = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if _has_harness_introspection(src):
                if logger is not None:
                    logger.log_event(
                        "script_promotion_rejected",
                        challenge_id=challenge_id,
                        data={"script": item.name, "reason": "harness_introspection"},
                    )
                continue
            try:
                tree = ast.parse(src, filename=item.name)
            except SyntaxError:
                if logger is not None:
                    logger.log_event(
                        "script_promotion_rejected",
                        challenge_id=challenge_id,
                        data={"script": item.name, "reason": "syntax_error"},
                    )
                continue
            if not _script_is_parameterized(tree):
                if logger is not None:
                    logger.log_event(
                        "script_promotion_rejected",
                        challenge_id=challenge_id,
                        data={"script": item.name, "reason": "not_parameterized"},
                    )
                continue
            try:
                proc = subprocess.run(
                    [sys.executable, str(item), "--help"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=max(0.5, float(dry_run_timeout_sec)),
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError):
                if logger is not None:
                    logger.log_event(
                        "script_promotion_rejected",
                        challenge_id=challenge_id,
                        data={"script": item.name, "reason": "dry_run_timeout_or_error"},
                    )
                continue
            if proc.returncode != 0:
                if logger is not None:
                    logger.log_event(
                        "script_promotion_rejected",
                        challenge_id=challenge_id,
                        data={
                            "script": item.name,
                            "reason": f"dry_run_exit_{proc.returncode}",
                        },
                    )
                continue

            dest_name = f"{safe_cid}_{item.name}"
            dest_path = dest_dir / dest_name
            tmp_path = dest_dir / f".{dest_name}.{uuid4().hex[:8]}.tmp"
            try:
                with tmp_path.open("wb") as fh:
                    fh.write(raw_bytes)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, dest_path)
                promoted.append(dest_path)
                if logger is not None:
                    logger.log_event(
                        "script_promoted",
                        challenge_id=challenge_id,
                        data={"source": str(item), "dest": str(dest_path)},
                    )
            except OSError:
                try:
                    if tmp_path.exists():
                        tmp_path.unlink()
                except OSError:
                    pass
                continue
        return promoted

    async def run_wait_window_evolution(
        self,
        *,
        challenge: ChallengeSpec,
        blackboard: Blackboard,
        solved: bool,
        solve_scripts_dir: Path | None = None,
        corpus_version: str = "*",
        llm_router: LLMRouter | None = None,
        budget: BudgetTracker | None = None,
        logger: TraceLogger | None = None,
        max_calls: int = 2,
        max_cost_usd: float = 0.05,
    ) -> dict[str, Any]:
        """Preemptible wait-window self-evolution bounded by call count & USD cap."""
        wait_cost_before = float(getattr(budget, "wait_window_cost_usd", 0.0)) if budget is not None else 0.0
        allow_llm = (
            llm_router is not None
            and max_calls >= 1
            and max_cost_usd > 0.0
        )

        effective_router = llm_router if allow_llm else None
        card = await self.distill_experience(
            challenge=challenge,
            blackboard=blackboard,
            solved=solved,
            corpus_version=corpus_version,
            llm_router=effective_router,
            budget=budget,
            logger=logger,
            solve_scripts_dir=solve_scripts_dir,
            enforce_generalizable_gate=True,
            exclude_from_global_cost=True,
        )
        # Check cancellation cleanly before Gate 2 subprocess work
        await asyncio.sleep(0)
        promoted: list[Path] = []
        if solved and solve_scripts_dir is not None:
            promoted = await asyncio.to_thread(
                self.promote_verified_scripts,
                challenge_id=challenge.challenge_id,
                solve_scripts_dir=solve_scripts_dir,
                solved=solved,
                logger=logger,
            )
            if promoted and card is not None:
                merged_paths = self._dedup_preserve(
                    [*card.reusable_script_paths, *(str(p) for p in promoted)],
                    drop_placeholders=True,
                )
                card = self.append_card(card.model_copy(update={"reusable_script_paths": merged_paths}))
        wait_cost_after = float(getattr(budget, "wait_window_cost_usd", 0.0)) if budget is not None else wait_cost_before
        cost_delta = max(0.0, round(wait_cost_after - wait_cost_before, 8))
        return {
            "card": card,
            "promoted_scripts": [str(p) for p in promoted],
            "cost_usd": cost_delta,
            "within_cap": cost_delta <= max_cost_usd + 1e-9,
        }

    def retrieve_top_k(
        self,
        challenge: ChallengeSpec,
        k: int = 3,
        *,
        corpus_version: str | None = "*",
        runtime_signals: str | None = None,
        now: datetime | None = None,
        exclude_challenge_id: str | None = None,
    ) -> list[ExperienceCard]:
        """Retrieve Top-K relevant, non-expired, domain- & version-compatible experience cards."""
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
        excl_low = str(exclude_challenge_id or challenge.challenge_id or "").strip().lower()
        scored: list[tuple[float, ExperienceCard]] = []
        for card in cards:
            if excl_low and card.challenge_id.strip().lower() == excl_low:
                continue
            if challenge.category and card.domain:
                if not is_doc_compatible_with_category(f"exp:{card.domain}", challenge.category):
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
