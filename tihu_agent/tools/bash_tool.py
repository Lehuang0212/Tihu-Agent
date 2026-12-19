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
    description = "Run shell command with hard timeout (default 30s, max 120s) and truncated output. 选用铁律：简单命令/系统工具/管道用本工具；多行逻辑、解析与数据处理用 python_exec。"
    parameters_schema = {
        "type": "object",
        "properties": {
            "command": {"type": "string", "description": "Shell command."},
            "timeout_sec": {"type": "number", "description": "Timeout sec (0.1-120, default 30)."},
            "cwd": {"type": "string", "description": "Working directory."},
            "env": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Extra env vars.",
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

        result = await run_subprocess_safe(
            command,
            shell=True,
            cwd=cwd,
            env=env,
            timeout_sec=timeout_sec,
            log_dir=log_dir,
            tool_name=self.name,
        )
        if result.error == "timeout" or "SUBPROCESS_OUTPUT_CAPPED" in result.summary:
            hint = (
                "\n[执行护栏提示] 命令超时或输出过载。严禁启动交互阻塞进程、死循环或全量刷屏扫包；"
                "HTTP 并发探测请优先使用 batch_probe，命令行务必带超时参数并过滤关键输出。"
            )
            if len(result.summary) + len(hint) <= 3000:
                result.summary += hint
            else:
                result.summary = result.summary[: max(0, 3000 - len(hint))] + hint
        return result
