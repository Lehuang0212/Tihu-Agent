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
    description = (
        "Run a Python script in an isolated temporary directory (for data decoding, "
        "crypto routines, or PoC verification) with hard timeout and output truncation."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "code": {"type": "string", "description": "Python source code to execute."},
            "args": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional CLI arguments passed to the script.",
            },
            "timeout_sec": {
                "type": "number",
                "description": "Execution timeout in seconds (0.1 to 120).",
            },
            "cwd": {"type": "string", "description": "Optional working directory."},
            "save_name": {
                "type": "string",
                "description": "Optional filename (e.g. helper.py) to persist in custom_scripts_dir.",
            },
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
                env={"PYTHONIOENCODING": "utf-8"},
                timeout_sec=timeout_sec,
                log_dir=log_dir,
                tool_name=self.name,
            )
            if saved_path is not None and saved_path.exists() and len(result.summary) < 2850:
                result.summary = f"{result.summary}\n[saved_script={saved_path}]"
            return result
