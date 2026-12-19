"""Isolated temporary Python script executor for PoC, decryption, and automation."""

from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path
from typing import Any
from uuid import uuid4

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    BaseTool,
    ToolResult,
    run_subprocess_safe,
)


class PythonTool(BaseTool):
    """Execute Python code in an isolated temporary script with timeout and truncation."""

    name = "python_exec"
    description = "Run Python script in isolated temp dir with hard timeout and truncated output. 选用铁律：多行逻辑/解析/复用脚本(save_name)用本工具；一次性命令与系统工具用 bash_exec。"
    parameters_schema = {
        "type": "object",
        "properties": {
            "code": {"type": "string", "description": "Python code."},
            "args": {"type": "array", "items": {"type": "string"}, "description": "CLI args."},
            "timeout_sec": {"type": "number", "description": "Timeout sec (0.1-120, default 30)."},
            "cwd": {"type": "string", "description": "Working directory."},
            "save_name": {"type": "string", "description": "Optional filename to save in custom_scripts_dir."},
        },
        "required": ["code"],
        "additionalProperties": False,
    }

    def __init__(
        self,
        *,
        default_cwd: Path | None = None,
        custom_scripts_dir: Path | None = None,
    ) -> None:
        self.default_cwd = default_cwd
        self.custom_scripts_dir = custom_scripts_dir

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        code = str(kwargs.get("code", ""))
        if not code.strip():
            return ToolResult(ok=False, summary="Empty Python code.", error="empty_code")

        timeout_sec = float(kwargs.get("timeout_sec", DEFAULT_TOOL_TIMEOUT_SEC))
        raw_args = kwargs.get("args") or []
        cli_args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        save_name = kwargs.get("save_name")

        with tempfile.TemporaryDirectory(prefix="tihu_py_") as tmpdir:
            tmp_path = Path(tmpdir)
            script_path = tmp_path / f"run_{uuid4().hex[:8]}.py"
            script_path.write_text(code, encoding="utf-8")

            saved_path: Path | None = None
            if save_name and self.custom_scripts_dir is not None:
                safe_name = Path(str(save_name)).name
                if safe_name and not safe_name.startswith("."):
                    self.custom_scripts_dir.mkdir(parents=True, exist_ok=True)
                    candidate = self.custom_scripts_dir / safe_name
                    if candidate.exists():
                        try:
                            if candidate.read_text(encoding="utf-8") != code:
                                digest = hashlib.sha256(code.encode("utf-8")).hexdigest()[:8]
                                candidate = self.custom_scripts_dir / f"{candidate.stem}_{digest}{candidate.suffix}"
                        except OSError:
                            pass
                    candidate.write_text(code, encoding="utf-8")
                    if candidate.exists():
                        saved_path = candidate

            cwd = kwargs.get("cwd") or self.default_cwd or tmp_path
            result = await run_subprocess_safe(
                [sys.executable, str(script_path), *cli_args],
                shell=False,
                cwd=cwd,
                env={"PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"},
                timeout_sec=timeout_sec,
                log_dir=log_dir,
                tool_name=self.name,
            )
            if result.error == "timeout" or "SUBPROCESS_OUTPUT_CAPPED" in result.summary:
                hint = (
                    "\n[执行护栏提示] 脚本超时或输出过载。请勿编写无超时死循环或全量同步暴破；"
                    "批量fuzz/并发探测请改用 batch_probe，或为 requests/httpx 设置 <=5s 超时并仅打印命中摘要。"
                )
                if len(result.summary) + len(hint) <= 3000:
                    result.summary += hint
                else:
                    result.summary = result.summary[: max(0, 3000 - len(hint))] + hint
            if saved_path is not None and saved_path.exists() and len(result.summary) < 2850:
                result.summary = f"{result.summary}\n[saved_script={saved_path}]"
            return result
