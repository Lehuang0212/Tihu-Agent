"""Source code & truncated-log inspection tool (directory tree, search, line-range read)."""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Any

from tihu_agent.tools.base import (
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolResult,
    truncate_output,
)
from tihu_agent.tools.bash_tool import (
    build_harness_introspection_blocked_result,
    detect_harness_introspection,
    is_blocked_harness_path,
)

_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache", ".pytest_cache"}


class CodeTool(BaseTool):
    """Read-only source navigation, regex/keyword search, and line-numbered file/log reader."""

    name = "code_inspect"
    description = "Read-only file/log inspection: 'tree', 'search', 'read_lines'. 选用铁律：查工作区源码/原始日志用本工具；读归档历史上下文用 read_context。"
    parameters_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["tree", "search", "read_lines"],
                "description": "Action.",
            },
            "path": {"type": "string", "description": "File/dir path (supports full_log_path)."},
            "pattern": {"type": "string", "description": "Search pattern (for 'search')."},
            "regex": {"type": "boolean", "description": "Regex mode (default true)."},
            "include_glob": {"type": "string", "description": "Filename glob (e.g. '*.py')."},
            "start_line": {"type": "integer", "description": "1-indexed start line (default 1)."},
            "end_line": {"type": "integer", "description": "1-indexed end line (default start+120)."},
            "max_depth": {"type": "integer", "description": "Tree depth (default 3)."},
            "max_results": {"type": "integer", "description": "Max search hits (default 60)."},
        },
        "required": ["action", "path"],
        "additionalProperties": False,
    }

    _MAX_READ_FILE_BYTES = 20 * 1024 * 1024

    def __init__(self, root_dir: Path | None = None, *, restrict_to_root: bool = False) -> None:
        self.root_dir = (Path(root_dir) if root_dir else Path.cwd()).resolve()
        self.restrict_to_root = restrict_to_root

    def _resolve_path(self, raw_path: str) -> Path:
        p = Path(raw_path)
        if not p.is_absolute():
            p = self.root_dir / p
        resolved = p.resolve()
        if self.restrict_to_root and not resolved.is_relative_to(self.root_dir):
            raise PermissionError(f"Path escapes workspace root {self.root_dir}: {resolved}")
        if not resolved.exists() and (
            resolved.suffix.lower() in (".log", ".jsonl", ".txt", ".out", ".err")
            or resolved.name.startswith("pre_recon_")
        ):
            alt = (self.root_dir / "logs" / resolved.name).resolve()
            if (not self.restrict_to_root or alt.is_relative_to(self.root_dir)) and alt.exists():
                return alt
        return resolved

    def _build_tree(self, base: Path, max_depth: int) -> str:
        lines: list[str] = [f"{base.name}/"]

        def walk(curr: Path, prefix: str, depth: int) -> None:
            if depth > max_depth or len(lines) >= 250:
                return
            try:
                entries = sorted(
                    [
                        e
                        for e in curr.iterdir()
                        if e.name not in _SKIP_DIRS
                        and not is_blocked_harness_path(e, allow_tool_log_file=False)
                    ],
                    key=lambda p: (not p.is_dir(), p.name.lower()),
                )
            except OSError:
                return
            for idx, entry in enumerate(entries):
                is_last = idx == len(entries) - 1
                connector = "`-- " if is_last else "|-- "
                suffix = "/" if entry.is_dir() else f" ({entry.stat().st_size}B)"
                lines.append(f"{prefix}{connector}{entry.name}{suffix}")
                if entry.is_dir() and depth < max_depth:
                    child_prefix = prefix + ("    " if is_last else "|   ")
                    walk(entry, child_prefix, depth + 1)

        walk(base, "", 1)
        return "\n".join(lines)

    def _search(
        self,
        target: Path,
        pattern: str,
        *,
        use_regex: bool,
        include_glob: str | None,
        max_results: int,
    ) -> list[str]:
        compiled = re.compile(pattern) if use_regex else None
        files_to_scan: list[Path] = []
        if target.is_file():
            files_to_scan.append(target)
        else:
            for root, dirs, files in os.walk(target):
                root_path = Path(root)
                dirs[:] = [
                    d
                    for d in sorted(dirs)
                    if d not in _SKIP_DIRS
                    and not is_blocked_harness_path(root_path / d, allow_tool_log_file=False)
                ]
                for fname in sorted(files):
                    if include_glob and not fnmatch.fnmatch(fname, include_glob):
                        continue
                    candidate = root_path / fname
                    if is_blocked_harness_path(candidate, allow_tool_log_file=False):
                        continue
                    files_to_scan.append(candidate)

        matches: list[str] = []
        for fpath in files_to_scan:
            if len(matches) >= max_results:
                break
            try:
                if fpath.stat().st_size > 2 * 1024 * 1024:
                    continue
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for lineno, line in enumerate(content.splitlines(), 1):
                hit = bool(compiled.search(line)) if compiled is not None else (pattern in line)
                if hit:
                    rel = str(fpath)
                    matches.append(f"{rel}:L{lineno}: {line[:240]}")
                    if len(matches) >= max_results:
                        break
        return matches

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        action = str(kwargs.get("action", "")).strip()
        raw_path = str(kwargs.get("path", "")).strip()
        if not raw_path:
            return ToolResult(ok=False, summary="Missing required 'path'.", error="missing_path")

        allow_tool_log = action in ("read_lines", "search")
        if is_blocked_harness_path(raw_path, base_dir=self.root_dir, allow_tool_log_file=allow_tool_log):
            return build_harness_introspection_blocked_result()

        if action == "search":
            raw_pattern = str(kwargs.get("pattern", ""))
            raw_glob = kwargs.get("include_glob")
            if (raw_pattern and detect_harness_introspection(raw_pattern)) or (
                raw_glob and detect_harness_introspection(str(raw_glob))
            ):
                return build_harness_introspection_blocked_result()

        try:
            target = self._resolve_path(raw_path)
        except PermissionError as exc:
            return ToolResult(ok=False, summary=str(exc), error="path_outside_root")
        if is_blocked_harness_path(target, base_dir=self.root_dir, allow_tool_log_file=allow_tool_log):
            return build_harness_introspection_blocked_result()
        if not target.exists():
            return ToolResult(ok=False, summary=f"Path not found: {target}", error="path_not_found")

        if action == "tree":
            if not target.is_dir():
                return ToolResult(ok=False, summary=f"Not a directory: {target}", error="not_a_directory")
            max_depth = max(1, min(int(kwargs.get("max_depth", 3)), 6))
            raw_out = self._build_tree(target, max_depth)

        elif action == "search":
            pattern = str(kwargs.get("pattern", ""))
            if not pattern:
                return ToolResult(ok=False, summary="Missing 'pattern' for search.", error="missing_pattern")
            use_regex = bool(kwargs.get("regex", True))
            include_glob = kwargs.get("include_glob")
            max_results = max(1, min(int(kwargs.get("max_results", 60)), 200))
            try:
                hits = self._search(
                    target,
                    pattern,
                    use_regex=use_regex,
                    include_glob=str(include_glob) if include_glob else None,
                    max_results=max_results,
                )
            except re.error as exc:
                return ToolResult(ok=False, summary=f"Invalid regex '{pattern}': {exc}", error="invalid_regex")
            raw_out = "\n".join(hits) if hits else f"No matches for {pattern!r} in {target}."

        elif action == "read_lines":
            if not target.is_file():
                return ToolResult(ok=False, summary=f"Not a file: {target}", error="not_a_file")
            file_size = target.stat().st_size
            if file_size > self._MAX_READ_FILE_BYTES:
                return ToolResult(
                    ok=False,
                    summary=f"File exceeds safe read limit ({file_size} > {self._MAX_READ_FILE_BYTES} bytes).",
                    error="file_too_large",
                )
            start_line = max(1, int(kwargs.get("start_line", 1)))
            end_line = int(kwargs.get("end_line", start_line + 120))
            if end_line < start_line:
                end_line = start_line
            end_line = min(end_line, start_line + 400)
            numbered: list[str] = []
            last_seen = 0
            with target.open("r", encoding="utf-8", errors="replace") as fh:
                for idx, raw_ln in enumerate(fh, 1):
                    last_seen = idx
                    if idx < start_line:
                        continue
                    if idx > end_line:
                        break
                    numbered.append(f"L{idx}: {raw_ln.rstrip(chr(10)).rstrip(chr(13))}")
            header = f"File: {target} (lines {start_line}-{min(end_line, last_seen)}, size={file_size}B)\n"
            raw_out = header + "\n".join(numbered)

        else:
            return ToolResult(ok=False, summary=f"Unsupported action: {action}", error="invalid_action")

        summary, truncated, full_log_path = truncate_output(
            raw_out,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        return ToolResult(
            ok=True,
            summary=summary,
            full_log_path=full_log_path,
            truncated=truncated,
        )
