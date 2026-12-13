"""Read-only documentation and knowledge-base search tool (wraps evaluation.docs_index)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tihu_agent.evaluation.docs_index import PROJECT_ROOT, search_docs
from tihu_agent.tools.base import MAX_TOOL_SUMMARY_CHARS, BaseTool, ToolResult, truncate_output


class DocsSearchTool(BaseTool):
    """Search Tihu-Agent KB playbooks, prompt guides, and API specifications (read-only)."""

    name = "search_docs"
    default_timeout_sec = 10.0
    description = (
        "Search read-only local KB playbooks (tihu_agent/kb/) and project documentation for "
        "exploitation techniques, ffuf/sqlmap CLI flags, or platform rules."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "query": {
                "type": "string",
                "description": "Search keywords (e.g. 'sqli blind', 'jwt', 'ffuf', 'agent_vs_agent').",
            },
            "limit": {
                "type": "integer",
                "description": "Max hits to return (1 to 8, default 4).",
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
        corpus_version: str = "v0.4",
        enabled: bool = True,
    ) -> None:
        self.project_root = Path(project_root) if project_root else PROJECT_ROOT
        self.kb_dir = Path(kb_dir) if kb_dir else (self.project_root / "tihu_agent" / "kb")
        self.corpus_version = corpus_version
        self.enabled = enabled

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        query = str(kwargs.get("query", "")).strip()
        if not query:
            return ToolResult(ok=False, summary="Query cannot be empty.", error="empty_query")
        if not self.enabled:
            return ToolResult(ok=False, summary="search_docs is disabled by configuration.", error="disabled")

        limit = max(1, min(int(kwargs.get("limit", 4) or 4), 8))
        hits = search_docs(
            query,
            corpus_version=self.corpus_version,
            limit=limit,
            project_root=self.project_root,
            kb_dir=self.kb_dir,
            enabled=self.enabled,
        )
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
