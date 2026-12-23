"""Cross-challenge & cross-day EvolutionMemory (Global-Plan Chapter 5.4 rule 3)."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter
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
_EPHEMERAL_PORT_RE = re.compile(r"(?<![A-Za-z0-9_]):([1-9]\d{3,4})\b")
_WELL_KNOWN_PORTS: frozenset[str] = frozenset(
    {
        "21",
        "22",
        "25",
        "53",
        "80",
        "88",
        "135",
        "139",
        "389",
        "443",
        "445",
        "636",
        "1433",
        "1521",
        "2375",
        "3000",
        "3306",
        "3389",
        "5000",
        "5432",
        "5985",
        "6379",
        "8000",
        "8080",
        "8443",
        "9000",
        "9200",
        "11211",
        "27017",
    }
)
_IPV4_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b"
)
_FLAG_LITERAL_RE = re.compile(r"(?i)(?:flag|ctf|xben|tsec)\{[^}\r\n]{1,200}\}")
_SECRET_LITERAL_RE = re.compile(
    r"(?i)(?:\bsk-[A-Za-z0-9_-]{12,}\b|\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\b|\bbearer\s+[A-Za-z0-9._-]{12,}\b|\b(?:api_key|secret_key|password|access_token)\s*=\s*['\"][^'\"]{8,}['\"])"
)


def _has_ephemeral_port(text: str) -> bool:
    """Return True if text contains a non-well-known high port literal like :43123."""
    for m in _EPHEMERAL_PORT_RE.finditer(text):
        port = m.group(1)
        if port not in _WELL_KNOWN_PORTS:
            return True
    return False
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
    if _has_ephemeral_port(combined):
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
    corpus_version: str = "v1.0.0"
    applicable_versions: list[str] = Field(default_factory=lambda: ["*"])
    tier: str = "tactical"
    provenance: str = "post_mortem"
    replay_verified: bool = False
    hits: int = 0
    helps: int = 0
    hurts: int = 0
    valid_from: str = ""
    invalidated_at: str | None = None
    expires_at: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def confidence(self) -> float:
        return (self.helps + 1.0) / (self.helps + self.hurts + 2.0)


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

    def append_card(
        self,
        card: ExperienceCard,
        *,
        ace_action: str | None = None,
    ) -> ExperienceCard:
        """Persist a card using ACE incremental merge (ADD / SUPPORT / REFINE / INVALIDATE)."""
        sanitized = self._sanitize_card(card)
        if not sanitized.valid_from:
            sanitized = sanitized.model_copy(
                update={"valid_from": sanitized.created_at.isoformat()}
            )
        existing_cards = self.load_all()
        new_sigs = {s.strip().lower() for s in sanitized.target_signatures if s.strip()}
        new_tactics = {t.strip().lower() for t in sanitized.effective_tactics if t.strip()}
        action_norm = str(ace_action or "").strip().upper()

        match_idx: int | None = None
        best_score = 0.0
        for idx, ex in enumerate(existing_cards):
            if ex.card_id == sanitized.card_id:
                match_idx = idx
                best_score = 1.0
                break
            if ex.domain != sanitized.domain:
                continue
            old_sigs = {s.strip().lower() for s in ex.target_signatures if s.strip()}
            sig_jaccard = 0.0
            if new_sigs and old_sigs:
                union_size = len(new_sigs | old_sigs)
                if union_size > 0:
                    sig_jaccard = len(new_sigs & old_sigs) / union_size
            old_tactics = {t.strip().lower() for t in ex.effective_tactics if t.strip()}
            tactic_overlap = bool(new_tactics and old_tactics and (new_tactics & old_tactics))
            if sig_jaccard >= 0.7 or tactic_overlap:
                cand_score = max(sig_jaccard, 0.75 if tactic_overlap else 0.0)
                if cand_score > best_score:
                    best_score = cand_score
                    match_idx = idx

        if match_idx is not None and action_norm != "ADD":
            ex = existing_cards[match_idx]
            merged_solved = bool(ex.solved or sanitized.solved)
            merged_versions = self._dedup_preserve(
                [*(ex.applicable_versions or []), *(sanitized.applicable_versions or [])]
            ) or ["*"]
            merged_tactics = self._dedup_preserve(
                [*ex.effective_tactics, *sanitized.effective_tactics],
                limit=12,
                drop_placeholders=True,
            )
            merged_dead_ends = self._dedup_preserve(
                [*ex.dead_ends, *sanitized.dead_ends],
                limit=12,
                drop_placeholders=True,
            )
            merged_sigs = self._dedup_preserve(
                [*ex.target_signatures, *sanitized.target_signatures],
                limit=16,
                case_insensitive=True,
                drop_placeholders=True,
            )

            eff_action = action_norm
            if not eff_action:
                if (
                    merged_tactics != ex.effective_tactics
                    or merged_dead_ends != ex.dead_ends
                    or merged_sigs != ex.target_signatures
                ):
                    eff_action = "REFINE"
                else:
                    eff_action = "SUPPORT"

            new_hits = max(ex.hits, sanitized.hits) + 1
            new_helps = ex.helps + sanitized.helps
            new_hurts = ex.hurts + sanitized.hurts
            if eff_action == "SUPPORT" and sanitized.helps == 0:
                new_helps += 1
            elif eff_action == "INVALIDATE" and sanitized.hurts == 0:
                new_hurts += 1

            new_invalidated_at = ex.invalidated_at or sanitized.invalidated_at
            if eff_action == "INVALIDATE" or new_hurts >= 2:
                new_invalidated_at = datetime.now(timezone.utc).isoformat()

            merged = ex.model_copy(
                update={
                    "target_signatures": merged_sigs,
                    "effective_tactics": merged_tactics,
                    "dead_ends": merged_dead_ends,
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
                    "replay_verified": bool(ex.replay_verified or sanitized.replay_verified),
                    "hits": new_hits,
                    "helps": new_helps,
                    "hurts": new_hurts,
                    "valid_from": ex.valid_from or sanitized.valid_from or sanitized.created_at.isoformat(),
                    "invalidated_at": new_invalidated_at,
                    "created_at": sanitized.created_at,
                }
            )
            existing_cards[match_idx] = merged
            self._rewrite_experiences_atomic(existing_cards)
            self._persist_to_evidence_store(merged)
            return merged

        if action_norm == "INVALIDATE" or sanitized.hurts >= 2:
            sanitized = sanitized.model_copy(
                update={"invalidated_at": sanitized.invalidated_at or datetime.now(timezone.utc).isoformat()}
            )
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
        enforce_generalizable_gate: bool = True,
        exclude_from_global_cost: bool = False,
        causal_flag_index: int | None = None,
    ) -> ExperienceCard | None:
        """Distill a compact experience card when a challenge ends (solved or switched)."""
        effective_ver = (corpus_version or "*").strip() or "*"
        applicable_versions = (
            ["*"] if effective_ver == "*" else list(dict.fromkeys([effective_ver, "*"]))
        )
        all_verified = blackboard.verified_only()
        if causal_flag_index is not None and 0 <= int(causal_flag_index) < len(all_verified):
            causal_verified = all_verified[: int(causal_flag_index) + 1][-6:]
        else:
            causal_verified = all_verified[-6:]
        runtime_surface_text = " ".join(
            [
                *[f.statement for f in causal_verified],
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
            for f in causal_verified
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
        category: str = "",
        purpose: str = "",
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

        # Minimal isolated environment for dry-run verification (cross-platform)
        minimal_env: dict[str, str] = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }
        for win_key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
            if win_key in os.environ:
                minimal_env[win_key] = os.environ[win_key]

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
            if _IPV4_RE.search(src):
                if logger is not None:
                    logger.log_event(
                        "script_promotion_rejected",
                        challenge_id=challenge_id,
                        data={"script": item.name, "reason": "hardcoded_ipv4"},
                    )
                continue
            if _FLAG_LITERAL_RE.search(src):
                if logger is not None:
                    logger.log_event(
                        "script_promotion_rejected",
                        challenge_id=challenge_id,
                        data={"script": item.name, "reason": "flag_literal"},
                    )
                continue
            if _SECRET_LITERAL_RE.search(src):
                if logger is not None:
                    logger.log_event(
                        "script_promotion_rejected",
                        challenge_id=challenge_id,
                        data={"script": item.name, "reason": "secret_literal"},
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
                    env=minimal_env,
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
            manifest_path = dest_dir / f"{dest_name}.manifest.json"
            manifest_tmp = dest_dir / f".{dest_name}.manifest.{uuid4().hex[:8]}.tmp"
            script_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            help_text = (proc.stdout or "").strip()
            cli_args = list(
                dict.fromkeys(re.findall(r"--[a-zA-Z0-9][a-zA-Z0-9_-]*", help_text))
            )[:16]
            inferred_purpose = purpose.strip() or (
                ast.get_docstring(tree).splitlines()[0].strip()[:160]
                if ast.get_docstring(tree)
                else item.stem
            )
            manifest_obj = {
                "sha256": script_sha256,
                "category": category or "unknown",
                "cli_args": cli_args,
                "purpose": inferred_purpose,
                "dry_run_ok": True,
            }
            try:
                with tmp_path.open("wb") as fh:
                    fh.write(raw_bytes)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, dest_path)
                with manifest_tmp.open("w", encoding="utf-8") as mfh:
                    json.dump(manifest_obj, mfh, ensure_ascii=False, indent=2)
                    mfh.flush()
                    os.fsync(mfh.fileno())
                os.replace(manifest_tmp, manifest_path)
                promoted.append(dest_path)
                if logger is not None:
                    logger.log_event(
                        "script_promoted",
                        challenge_id=challenge_id,
                        data={
                            "source": str(item),
                            "dest": str(dest_path),
                            "manifest": str(manifest_path),
                            "sha256": script_sha256,
                        },
                    )
            except OSError:
                for leftover in (tmp_path, manifest_tmp):
                    try:
                        if leftover.exists():
                            leftover.unlink()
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
        estimated_call_cost_usd: float | None = None,
    ) -> dict[str, Any]:
        """Preemptible wait-window self-evolution bounded by pre-LLM call count & USD caps."""
        wait_cost_before = float(getattr(budget, "wait_window_cost_usd", 0.0)) if budget is not None else 0.0
        calls_used = 0
        skipped_reason: str | None = None

        # Pre-LLM hard caps: enforce BOTH calls_used < max_calls AND cost reservation before calling LLM
        allow_llm = False
        if llm_router is not None:
            if calls_used >= int(max_calls):
                skipped_reason = "wait_window_max_calls_reached"
            elif max_cost_usd <= 0.0:
                skipped_reason = "wait_window_max_cost_exhausted"
            else:
                remaining_cost = max(0.0, float(max_cost_usd) - wait_cost_before)
                if remaining_cost <= 0.0:
                    skipped_reason = "wait_window_budget_exhausted"
                else:
                    est_cost = 0.0
                    if estimated_call_cost_usd is not None:
                        est_cost = max(0.0, float(estimated_call_cost_usd))
                    elif budget is not None and getattr(llm_router, "settings", None) is not None:
                        est_cost = budget.estimate_reservation_usd(llm_router.settings, "fast")
                    if est_cost > remaining_cost:
                        skipped_reason = "wait_window_cost_reservation_exceeded"
                    else:
                        allow_llm = True
                        calls_used += 1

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
                category=challenge.category,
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
        result: dict[str, Any] = {
            "card": card,
            "promoted_scripts": [str(p) for p in promoted],
            "calls_used": calls_used,
            "cost_usd": cost_delta,
            "within_cap": cost_delta <= max_cost_usd + 1e-9,
        }
        if skipped_reason is not None:
            result["skipped_reason"] = skipped_reason
        return result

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
        """Retrieve Top-K relevant, non-expired, non-invalidated cards via BM25/RRF + confidence."""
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

        eligible: list[tuple[ExperienceCard, int, list[str]]] = []
        df_counts: Counter[str] = Counter()
        for card in cards:
            if card.invalidated_at:
                continue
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
            card_blob = " ".join(
                [
                    " ".join(card.target_signatures),
                    " ".join(card.effective_tactics),
                    card.signal_pattern,
                ]
            )
            doc_tokens_list = list(_tokenize_keywords(card_blob))
            card_token_set = set(doc_tokens_list)
            overlap = len(query_tokens & card_token_set)
            # Require real non-generic keyword overlap so category-only cards are never injected
            if overlap == 0:
                continue
            for tok in card_token_set:
                df_counts[tok] += 1
            eligible.append((card, overlap, doc_tokens_list))

        if not eligible:
            return []

        n_docs = len(eligible)
        avgdl = sum(len(toks) for _, _, toks in eligible) / max(1, n_docs)
        k1 = 1.2
        b = 0.75

        bm25_ranked: list[tuple[float, int]] = []
        overlap_ranked: list[tuple[float, int]] = []
        for idx, (card, overlap, doc_tokens_list) in enumerate(eligible):
            tf_map = Counter(doc_tokens_list)
            dl = max(1, len(doc_tokens_list))
            bm25_score = 0.0
            for qtok in query_tokens:
                tf = tf_map.get(qtok, 0)
                if tf <= 0:
                    continue
                df = df_counts.get(qtok, 0)
                idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                denom = tf + k1 * (1.0 - b + b * (dl / max(1.0, avgdl)))
                bm25_score += idf * ((tf * (k1 + 1.0)) / max(1e-6, denom))
            ov_score = float(overlap) * 10.0
            if card.domain == challenge.category:
                ov_score += 2.0
            if card.solved:
                ov_score += 1.5
            if corpus_version and corpus_version != "*" and (
                card.corpus_version == corpus_version
                or (card.applicable_versions and corpus_version in card.applicable_versions)
            ):
                ov_score += 1.0
            bm25_ranked.append((bm25_score, idx))
            overlap_ranked.append((ov_score, idx))

        bm25_ranked.sort(key=lambda item: item[0], reverse=True)
        overlap_ranked.sort(key=lambda item: item[0], reverse=True)
        rrf_scores: dict[int, float] = {}
        rrf_k = 60.0
        for rank, (_, idx) in enumerate(bm25_ranked, 1):
            rrf_scores[idx] = rrf_scores.get(idx, 0.0) + (1.0 / (rrf_k + float(rank)))
        for rank, (_, idx) in enumerate(overlap_ranked, 1):
            rrf_scores[idx] = rrf_scores.get(idx, 0.0) + (1.0 / (rrf_k + float(rank)))

        final_scored: list[tuple[float, int, ExperienceCard]] = []
        for idx, (card, _, _) in enumerate(eligible):
            weighted = rrf_scores.get(idx, 0.0) * (0.5 + card.confidence)
            final_scored.append((weighted, idx, card))
        final_scored.sort(key=lambda item: (item[0], item[2].confidence, item[2].solved), reverse=True)
        return [card for _, _, card in final_scored[:k]]

    @staticmethod
    def format_experiences_markdown(cards: list[ExperienceCard], *, max_chars: int = 1200) -> str:
        """Render experience cards deterministically with challenge_id and unpromoted paths stripped."""
        if not cards:
            return "### 历史相似经验\n- （暂未检索到强匹配经验）"

        def _strip_cid(text: str, cid: str) -> str:
            cleaned = text
            c = (cid or "").strip()
            if c and len(c) >= 3:
                cleaned = re.sub(
                    rf"(?i)(?<![A-Za-z0-9_]){re.escape(c)}(?![A-Za-z0-9_])",
                    "[TARGET]",
                    cleaned,
                )
            return cleaned

        ordered = sorted(
            cards,
            key=lambda c: (-round(c.confidence, 4), not c.solved, c.domain, c.card_id),
        )
        lines = ["### 历史相似经验（Top 匹配）"]
        for idx, card in enumerate(ordered, 1):
            status = "已解出" if card.solved else "未解出"
            tactics = "; ".join(
                _strip_cid(t, card.challenge_id) for t in card.effective_tactics[:3]
            ) or "无"
            dead = "; ".join(
                _strip_cid(d, card.challenge_id) for d in card.dead_ends[:2]
            ) or "无"
            entry_lines = [
                f"- **{idx}. [{card.domain} | {status}]**：有效策略: {tactics} | 避坑死路: {dead}"
            ]
            promoted_scripts = [
                p
                for p in card.reusable_script_paths
                if "solve_scripts/" not in p.replace("\\", "/").lower()
                and not p.replace("\\", "/").lower().endswith("/solve_scripts")
            ]
            if promoted_scripts:
                entry_lines.append(f"  可复用脚本: {', '.join(promoted_scripts[:3])}")
            block = "\n".join(entry_lines)
            candidate_out = "\n".join([*lines, block])
            if len(candidate_out) > max_chars:
                if len(lines) == 1:
                    remaining = max(0, max_chars - len(lines[0]) - 4)
                    if remaining > 0:
                        lines.append(block[:remaining].rstrip() + "...")
                break
            lines.append(block)
        out = "\n".join(lines)
        if len(out) > max_chars:
            out = out[: max(0, max_chars - 3)].rstrip() + "..."
        return out
