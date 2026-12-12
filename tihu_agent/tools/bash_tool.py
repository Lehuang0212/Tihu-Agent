"""Shell execution tool with hard timeout, process-group cleanup, and truncation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    BaseTool,
    ToolResult,
    run_subprocess_safe,
)


class BashTool(BaseTool):
    """Execute shell commands safely with process-group timeout cleanup and <=3000 char summaries."""

    name = "bash_exec"
    description = (
        "Execute a shell command with a hard timeout (default 30s, max 120s), process-group "
        "termination on timeout, and automatic head/tail output truncation."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "command": {"type": "string", "description": "Shell command to execute."},
            "timeout_sec": {
                "type": "number",
                "description": "Execution timeout in seconds (0.1 to 120).",
            },
            "cwd": {"type": "string", "description": "Optional working directory."},
            "env": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional extra environment variables.",
            },
        },
        "required": ["command"],
        "additionalProperties": False,
    }

    def __init__(self, default_cwd: Path | None = None) -> None:
        self.default_cwd = default_cwd

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        command = str(kwargs.get("command", "")).strip()
        if not command:
            return ToolResult(ok=False, summary="Empty command.", error="empty_command")

        timeout_sec = float(kwargs.get("timeout_sec", DEFAULT_TOOL_TIMEOUT_SEC))
        cwd = kwargs.get("cwd") or self.default_cwd
        env = kwargs.get("env")
        if env is not None and not isinstance(env, dict):
            return ToolResult(ok=False, summary="Parameter 'env' must be an object.", error="invalid_env")

        return await run_subprocess_safe(
            command,
            shell=True,
            cwd=cwd,
            env=env,
            timeout_sec=timeout_sec,
            log_dir=log_dir,
            tool_name=self.name,
        )
