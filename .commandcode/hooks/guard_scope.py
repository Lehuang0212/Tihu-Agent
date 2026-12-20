#!/usr/bin/env python3
"""Command Code PreToolUse guard for the CMDC workspace.

This is a guardrail, not a sandbox. It enforces the CMDC writable surface for
file tools and blocks obvious shell writes into protected paths. Human diff
review and the main-session verification gate remain mandatory.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ALLOWED_WRITE_PREFIXES = (
    "tihu_agent/prompts/",
    "tihu_agent/kb/",
    "tihu_agent/tools/",
    "tests/",
    "review-cmdc/",
)

PROTECTED_WRITE_PARTS = (
    "tihu_agent/core/",
    "tihu_agent/workers/",
    "tihu_agent/adapters/",
    "tihu_agent/evaluation/",
    "config/",
    "scripts/",
    "dockerfile",
    ".github/",
    ".commandcode/",
    "agents.md",
    ".env",
    "workspace_data/",
    ".git/",
    ".dsh-meow/",
)

NOISE_REDIRECT_RE = re.compile(r"(?i)2>\s*&?\s*1|2>\s*(?:/dev/null|\$null)")

SHELL_WRITE_RE = re.compile(
    r"""(?:>>?|"""
    r"""\b(?:set|add|out|clear)-content\b|"""
    r"""\bout-file\b|\bnew-item\b|\bremove-item\b|\bmove-item\b|"""
    r"""\bcopy-item\b|\brename-item\b|"""
    r"""\bgit\s+(?:checkout|restore|reset|clean|rm|apply|am)\b|"""
    r"""\bsed\s+-i\b|\bperl\s+-i\b|"""
    r"""\b(?:write_text|write_bytes|shutil\.(?:copy|move|rmtree)|"""
    r"""os\.(?:replace|remove|unlink))\b|"""
    r"""\bopen\s*\([^)]*["'](?:w|a|x))""",
    re.IGNORECASE,
)


def _deny(reason: str) -> None:
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }
        )
    )


def _project_root(payload: dict) -> Path:
    raw = (
        os.environ.get("COMMANDCODE_PROJECT_DIR")
        or payload.get("cwd")
        or os.getcwd()
    )
    return Path(str(raw)).resolve()


def _inside_project(raw_path: str, root: Path) -> tuple[str | None, str | None]:
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve()
        rel = resolved.relative_to(root).as_posix()
    except (OSError, ValueError):
        return None, None
    return rel, resolved.as_posix()


def handle_write(tool_input: dict, payload: dict) -> None:
    raw_path = str(tool_input.get("file_path") or tool_input.get("path") or "")
    if not raw_path:
        return

    root = _project_root(payload)
    rel, resolved = _inside_project(raw_path, root)
    if rel is None:
        _deny(
            "CMDC write scope: the file path resolves outside the project root. "
            "Do not modify files outside the workspace."
        )
        return

    rel_cmp = rel.lower()
    if rel_cmp.endswith((".sqlite", ".sqlite3")):
        _deny(
            "CMDC write scope: do not create or overwrite SQLite artifacts in the "
            "project. Build offline KB indexes to a temporary path and delete them."
        )
        return

    if not rel_cmp.startswith(ALLOWED_WRITE_PREFIXES):
        _deny(
            "CMDC write scope forbids editing this path. Allowed surfaces are: "
            "tihu_agent/prompts/, tihu_agent/kb/, tihu_agent/tools/, tests/, "
            "Review-CMDC/. Core/adapters/config/Dockerfile/.commandcode/AGENTS.md "
            "changes need a human or Neon handoff."
        )
        return

    _ = resolved


def handle_shell(tool_input: dict) -> None:
    command = str(tool_input.get("command") or "")
    if not command:
        return

    path_probe = command.replace("\\", "/").lower()
    sanitized = NOISE_REDIRECT_RE.sub(" ", command)
    has_write_hint = bool(SHELL_WRITE_RE.search(sanitized))
    touched_protected = [part for part in PROTECTED_WRITE_PARTS if part in path_probe]
    if has_write_hint and touched_protected:
        _deny(
            "CMDC shell guard: the command appears to write into a protected path "
            f"({touched_protected[0]}). Use the owning agent surface or hand off to "
            "the main session / Neon. Shell may run tests or read-only checks only."
        )


def main() -> None:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, OSError, UnicodeError):
        return

    if not isinstance(payload, dict):
        return

    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        return

    if tool_name in {"write_file", "edit_file"}:
        handle_write(tool_input, payload)
    elif tool_name in {"shell_command", "powershell", "monitor_command"}:
        handle_shell(tool_input)


if __name__ == "__main__":
    main()
