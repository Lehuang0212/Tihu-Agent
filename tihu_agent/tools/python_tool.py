"""Isolated temporary Python script executor for PoC, decryption, and automation."""

from __future__ import annotations

import hashlib
import math
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolResult,
    run_subprocess_safe,
    truncate_output,
)
from tihu_agent.tools.bash_tool import (
    build_harness_introspection_blocked_result,
    detect_harness_introspection,
    is_blocked_harness_path,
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
        scripts_dir_getter: Callable[[], Path | None] | None = None,
        blackboard_getter: Callable[[], Any] | None = None,
    ) -> None:
        self.default_cwd = default_cwd
        self.custom_scripts_dir = custom_scripts_dir
        self._scripts_dir_getter: Callable[[], Path | None] | None = scripts_dir_getter
        self._blackboard_getter: Callable[[], Any] | None = blackboard_getter

    def bind_scripts_dir_getter(self, getter: Callable[[], Path | None] | None) -> None:
        """Bind a per-challenge solve_scripts directory getter (used by SolverLoop/SubagentWorker)."""
        self._scripts_dir_getter = getter

    def bind_blackboard_getter(self, getter: Callable[[], Any] | None) -> None:
        """Bind a per-challenge Blackboard getter for automatic saved-script artifact recording."""
        self._blackboard_getter = getter

    def _resolve_scripts_dir(self) -> Path | None:
        if self._scripts_dir_getter is not None:
            try:
                dynamic_dir = self._scripts_dir_getter()
            except Exception:
                dynamic_dir = None
            if isinstance(dynamic_dir, Path):
                return dynamic_dir
            if isinstance(dynamic_dir, str) and dynamic_dir.strip():
                return Path(dynamic_dir)
        return self.custom_scripts_dir

    def _record_saved_artifact(self, saved_path: Path) -> None:
        if self._blackboard_getter is None:
            return
        try:
            blackboard = self._blackboard_getter()
        except Exception:
            return
        if blackboard is None:
            return
        artifact_str = str(saved_path)
        add_artifact = getattr(blackboard, "add_artifact", None)
        if callable(add_artifact):
            try:
                add_artifact(artifact_str)
                return
            except Exception:
                pass
        discovered = getattr(blackboard, "discovered_artifacts", None)
        if isinstance(discovered, list) and artifact_str not in discovered:
            discovered.append(artifact_str)

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        code = str(kwargs.get("code", ""))
        if not code.strip():
            return ToolResult(ok=False, summary="Empty Python code.", error="empty_code")

        raw_timeout = kwargs.get("timeout_sec", DEFAULT_TOOL_TIMEOUT_SEC)
        try:
            timeout_sec = float(raw_timeout)
            if math.isnan(timeout_sec):
                raise ValueError("timeout_sec cannot be NaN")
        except (ValueError, TypeError) as exc:
            raw_val = repr(raw_timeout)
            if len(raw_val) > 120:
                raw_val = raw_val[:117] + "..."
            summary, truncated, full_log = truncate_output(
                f"Tool '{self.name}' received invalid timeout_sec={raw_val}: {exc}",
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(
                ok=False,
                summary=summary,
                full_log_path=full_log,
                truncated=truncated,
                error="invalid_timeout",
            )
        raw_args = kwargs.get("args") or []
        cli_args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        save_name = kwargs.get("save_name")
        raw_cwd = kwargs.get("cwd")
        effective_cwd = raw_cwd or self.default_cwd

        if raw_cwd is not None and str(raw_cwd).strip():
            if is_blocked_harness_path(str(raw_cwd), base_dir=self.default_cwd, allow_tool_log_file=False):
                return build_harness_introspection_blocked_result()
        if detect_harness_introspection(code, cwd=effective_cwd):
            return build_harness_introspection_blocked_result()
        for arg in cli_args:
            if detect_harness_introspection(arg, cwd=effective_cwd) or is_blocked_harness_path(
                arg, base_dir=self.default_cwd, allow_tool_log_file=False
            ):
                return build_harness_introspection_blocked_result()

        with tempfile.TemporaryDirectory(prefix="tihu_py_") as tmpdir:
            tmp_path = Path(tmpdir)
            script_path = tmp_path / f"run_{uuid4().hex[:8]}.py"
            script_path.write_text(code, encoding="utf-8")

            saved_path: Path | None = None
            target_scripts_dir = self._resolve_scripts_dir()
            if save_name and target_scripts_dir is not None:
                safe_name = Path(str(save_name)).name
                if safe_name and not safe_name.startswith("."):
                    target_scripts_dir.mkdir(parents=True, exist_ok=True)
                    candidate = target_scripts_dir / safe_name
                    if candidate.exists():
                        try:
                            if candidate.read_text(encoding="utf-8") != code:
                                digest = hashlib.sha256(code.encode("utf-8")).hexdigest()[:8]
                                candidate = target_scripts_dir / f"{candidate.stem}_{digest}{candidate.suffix}"
                        except OSError:
                            pass
                    candidate.write_text(code, encoding="utf-8")
                    if candidate.exists():
                        saved_path = candidate
                        self._record_saved_artifact(saved_path)

            cwd = effective_cwd or tmp_path
            result = await run_subprocess_safe(
                [sys.executable, str(script_path), *cli_args],
                shell=False,
                cwd=cwd,
                env={"PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"},
                timeout_sec=timeout_sec,
                log_dir=log_dir,
                tool_name=self.name,
            )

            suffix_parts: list[str] = []
            if result.error == "timeout" or "SUBPROCESS_OUTPUT_CAPPED" in result.summary:
                suffix_parts.append(
                    "\n[执行护栏提示] 脚本超时或输出过载。请勿编写无超时死循环或全量同步暴破；"
                    "批量fuzz/并发探测请改用 batch_probe，或为 requests/httpx 设置 <=5s 超时并仅打印命中摘要。"
                )
            if saved_path is not None and saved_path.exists():
                if hasattr(result, "meta"):
                    meta_val = getattr(result, "meta", None)
                    if isinstance(meta_val, dict):
                        meta_val["saved_script"] = str(saved_path)
                    elif meta_val is None:
                        try:
                            setattr(result, "meta", {"saved_script": str(saved_path)})
                        except Exception:
                            pass
                suffix_parts.append(f"\n[saved_script={saved_path}]")

            if suffix_parts:
                suffix = "".join(suffix_parts)
                if len(suffix) >= MAX_TOOL_SUMMARY_CHARS:
                    result.summary = suffix[-MAX_TOOL_SUMMARY_CHARS:]
                    result.truncated = True
                elif len(result.summary) + len(suffix) <= MAX_TOOL_SUMMARY_CHARS:
                    result.summary = f"{result.summary}{suffix}"
                else:
                    keep_len = MAX_TOOL_SUMMARY_CHARS - len(suffix)
                    result.summary = f"{result.summary[:keep_len]}{suffix}"
                    result.truncated = True
            return result
