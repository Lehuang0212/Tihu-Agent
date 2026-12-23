"""Read-only documentation and knowledge-base search tool (wraps evaluation.docs_index)."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path
from typing import Any, Callable

from tihu_agent.evaluation.docs_index import PROJECT_ROOT, CategoryMode, search_docs
from tihu_agent.tools.base import MAX_TOOL_SUMMARY_CHARS, BaseTool, ToolResult, truncate_output

_VALID_MODES: frozenset[str] = frozenset({"all", "technique", "advisory", "payload", "experience"})


class DocsSearchTool(BaseTool):
    """Search Tihu-Agent KB playbooks, prompt guides, advisories, and ExperienceMemory (read-only)."""

    name = "search_docs"
    default_timeout_sec = 10.0
    description = (
        "Search read-only FTS5 offline KB, CVE advisories, payloads, docs, and runtime experiences."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Keywords (e.g. 'CVE-2024-38816', 'sqli blind', 'ffuf')."},
            "limit": {"type": "integer", "description": "Max hits (1-8, default 4; values out of range are clamped)."},
            "mode": {
                "type": "string",
                "enum": ["all", "technique", "advisory", "payload", "experience"],
                "description": "Category filter (default 'all'; invalid values fall back to 'all').",
            },
            "exclude_terms": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional dead-end terms to demote in ranking.",
            },
            "verified_stack": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional verified tech stack / product tokens for advisory gating.",
            },
            "strict_advisory_gate": {
                "type": "boolean",
                "description": "Optional flag requiring exact CVE or verified stack match for advisories.",
            },
            "exclude_doc_spans": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional doc_id#span entries to exclude from results.",
            },
        },
        "required": ["query"],
        "additionalProperties": False,
    }

    def __init__(
        self,
        *,
        project_root: Path | None = None,
        kb_dir: Path | None = None,
        corpus_version: str = "v1.0.0",
        enabled: bool = True,
        prebuilt_db_path: Path | None = None,
        evolution_db_dir: Path | None = None,
        category: str | None = None,
        exclude_challenge_id: str | None = None,
    ) -> None:
        self.project_root = Path(project_root) if project_root else PROJECT_ROOT
        self.kb_dir = Path(kb_dir) if kb_dir else (self.project_root / "tihu_agent" / "kb")
        self.corpus_version = corpus_version
        self.enabled = enabled
        self.prebuilt_db_path = Path(prebuilt_db_path) if prebuilt_db_path else None
        self.evolution_db_dir = Path(evolution_db_dir) if evolution_db_dir else None
        self.category = category
        self.exclude_challenge_id = exclude_challenge_id
        # Optional runtime bindings (duck typing; unset = legacy behaviour unchanged)
        self._challenge_getter: Callable[[], Any] | None = None
        self._category_getter: Callable[[], Any] | None = None
        self._verified_stack_getter: Callable[[], Any] | None = None
        self._search_supports: set[str] | None = None

    def bind_challenge_getter(self, getter: Callable[[], Any] | None) -> None:
        """Bind a per-challenge id getter used to auto-fill exclude_challenge_id when unset."""
        self._challenge_getter = getter

    def bind_category_getter(self, getter: Callable[[], Any] | None) -> None:
        """Bind a per-challenge category getter used to auto-fill category when unset."""
        self._category_getter = getter

    def bind_verified_stack_getter(self, getter: Callable[[], Any] | None) -> None:
        """Bind a per-challenge verified_stack getter used to auto-fill verified_stack when unset."""
        self._verified_stack_getter = getter

    def _search_supports_param(self, param: str) -> bool:
        """Duck-type check whether the wrapped search_docs callable accepts `param`."""
        if self._search_supports is None:
            supported: set[str] = set()
            try:
                sig = inspect.signature(search_docs)
                supported = {
                    p.name
                    for p in sig.parameters.values()
                    if p.kind in (p.KEYWORD_ONLY, p.POSITIONAL_OR_KEYWORD)
                }
            except (TypeError, ValueError):
                supported = {"category", "exclude_challenge_id"}
            self._search_supports = supported
        return param in self._search_supports

    @staticmethod
    def _clean_getter_value(value: Any) -> str | None:
        text = str(value).strip() if value is not None else ""
        return text or None

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        query = str(kwargs.get("query", "")).strip()
        if not query:
            return ToolResult(ok=False, summary="Query cannot be empty.", error="empty_query")
        if not self.enabled:
            return ToolResult(ok=False, summary="search_docs is disabled by configuration.", error="disabled")

        limit = max(1, min(int(kwargs.get("limit", 4) or 4), 8))
        raw_mode = str(kwargs.get("mode", "all") or "all").strip().lower()
        if raw_mode == "topic":
            return ToolResult(
                ok=False,
                summary="Invalid mode: 'topic'. Allowed values: all, technique, advisory, payload, experience.",
                error="invalid_mode",
            )
        mode: CategoryMode = raw_mode if raw_mode in _VALID_MODES else "all"  # type: ignore[assignment]
        raw_exclude = kwargs.get("exclude_terms")
        exclude_terms: list[str] | None = (
            [str(t).strip() for t in raw_exclude if str(t).strip()]
            if isinstance(raw_exclude, (list, tuple))
            else None
        )
        raw_verified_stack = kwargs.get("verified_stack")
        if raw_verified_stack is None and self._verified_stack_getter is not None:
            try:
                raw_verified_stack = self._verified_stack_getter()
            except Exception:
                raw_verified_stack = None
        verified_stack: list[str] | None = (
            [str(t).strip() for t in raw_verified_stack if str(t).strip()]
            if isinstance(raw_verified_stack, (list, tuple, set))
            else None
        )
        raw_strict_adv = kwargs.get("strict_advisory_gate")
        strict_advisory_gate: bool | None = (
            bool(raw_strict_adv) if raw_strict_adv is not None else None
        )
        raw_exclude_spans = kwargs.get("exclude_doc_spans")
        exclude_doc_spans: list[str] | None = (
            [str(s).strip() for s in raw_exclude_spans if str(s).strip()]
            if isinstance(raw_exclude_spans, (list, tuple, set))
            else None
        )
        raw_category = kwargs.get("category")
        if raw_category is None and self._category_getter is not None:
            try:
                raw_category = self._category_getter()
            except Exception:
                raw_category = None
        category = (
            str(raw_category).strip()
            if raw_category is not None and str(raw_category).strip()
            else self.category
        )
        raw_exclude_cid = kwargs.get("exclude_challenge_id")
        if raw_exclude_cid is None and self._challenge_getter is not None:
            try:
                raw_exclude_cid = self._challenge_getter()
            except Exception:
                raw_exclude_cid = None
        exclude_challenge_id = (
            str(raw_exclude_cid).strip()
            if raw_exclude_cid is not None and str(raw_exclude_cid).strip()
            else self.exclude_challenge_id
        )
        search_kwargs: dict[str, Any] = {
            "query": query,
            "corpus_version": self.corpus_version,
            "limit": limit,
            "project_root": self.project_root,
            "kb_dir": self.kb_dir,
            "enabled": self.enabled,
            "mode": mode,
            "prebuilt_db_path": self.prebuilt_db_path,
            "evolution_db_dir": self.evolution_db_dir,
            "diversify_modes": True,
            "exclude_terms": exclude_terms,
            # Duck typing: silently omit params the wrapped callable does not accept.
            **(
                {"category": category}
                if category is not None and self._search_supports_param("category")
                else {}
            ),
            **(
                {"exclude_challenge_id": exclude_challenge_id}
                if exclude_challenge_id is not None and self._search_supports_param("exclude_challenge_id")
                else {}
            ),
            **(
                {"verified_stack": verified_stack}
                if verified_stack is not None and self._search_supports_param("verified_stack")
                else {}
            ),
            **(
                {"strict_advisory_gate": strict_advisory_gate}
                if strict_advisory_gate is not None and self._search_supports_param("strict_advisory_gate")
                else {}
            ),
            **(
                {"exclude_doc_spans": exclude_doc_spans}
                if exclude_doc_spans is not None and self._search_supports_param("exclude_doc_spans")
                else {}
            ),
        }
        hits = await asyncio.to_thread(search_docs, **search_kwargs)
        if not hits:
            return ToolResult(ok=True, summary=f"No KB/doc matches found for query: {query!r}")

        lines: list[str] = [f"Found {len(hits)} KB/doc matches for {query!r}:"]
        for idx, hit in enumerate(hits, 1):
            lines.append(f"\n[{idx}] {hit.doc_id} ({hit.span}) score={hit.score}\n{hit.snippet}")

        summary, truncated, full_log = truncate_output(
            "\n".join(lines),
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        return ToolResult(ok=True, summary=summary, full_log_path=full_log, truncated=truncated)
