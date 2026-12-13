"""Read-only binary static inspection tool (file/checksec/strings/readelf/objdump/nm)."""

from __future__ import annotations

import re
import shutil
import struct
from pathlib import Path
from typing import Any

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolResult,
    run_subprocess_safe,
    truncate_output,
)


def _python_fallback_file_info(path: Path) -> str:
    """Lightweight cross-platform header inspection when `file` CLI is unavailable."""
    size = path.stat().st_size
    with path.open("rb") as fh:
        head = fh.read(64)
    kind = "unknown data"
    if head.startswith(b"\x7fELF") and len(head) >= 20:
        bits = "64-bit" if head[4] == 2 else "32-bit"
        endian = "LSB" if head[5] == 1 else "MSB"
        e_type = struct.unpack("<H" if head[5] == 1 else ">H", head[16:18])[0]
        type_map = {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core"}
        kind = f"ELF {bits} {endian} {type_map.get(e_type, f'type={e_type}')}"
    elif head.startswith(b"MZ"):
        kind = "PE/DOS executable (MZ)"
    elif head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        kind = "Mach-O binary"
    elif head.startswith(b"PK\x03\x04"):
        kind = "ZIP archive"
    elif head.startswith(b"#!"):
        first_line = head.splitlines()[0].decode("utf-8", errors="replace")
        kind = f"script ({first_line})"
    return f"{path}: {kind}, size={size} bytes"


def _python_fallback_strings(path: Path, min_len: int, filter_pattern: str) -> str:
    """Pure-Python printable ASCII string extraction fallback when `strings` is missing."""
    with path.open("rb") as fh:
        data = fh.read(16 * 1024 * 1024)
    pattern = re.compile(rf"[\x20-\x7e]{{{max(2, min_len)},}}".encode("ascii"))
    extracted = [m.group(0).decode("ascii", errors="ignore") for m in pattern.finditer(data)]
    if filter_pattern:
        extracted = [s for s in extracted if filter_pattern in s]
    if not extracted:
        return "(no matching printable strings found)"
    return "\n".join(extracted)


class BinaryTool(BaseTool):
    """Read-only binary static inspection tool with graceful fallback when utilities are absent."""

    name = "binary_inspect"
    description = (
        "Run read-only static inspection on a binary file. Actions: "
        "'file', 'checksec', 'strings', 'readelf', 'objdump', 'nm', 'overview'."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["file", "checksec", "strings", "readelf", "objdump", "nm", "overview"],
                "description": "Static inspection command to run.",
            },
            "binary_path": {"type": "string", "description": "Path to target binary file."},
            "min_str_len": {
                "type": "integer",
                "description": "Minimum string length for action='strings' (default 4).",
            },
            "filter_pattern": {
                "type": "string",
                "description": "Optional substring filter applied to strings/symbols output.",
            },
            "extra_args": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional safe CLI flags (e.g. ['-h'] for readelf, ['-d'] for objdump).",
            },
            "timeout_sec": {
                "type": "number",
                "description": "Execution timeout in seconds (0.1 to 120).",
            },
        },
        "required": ["action", "binary_path"],
        "additionalProperties": False,
    }

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        action = str(kwargs.get("action", "")).strip()
        raw_path = str(kwargs.get("binary_path", "")).strip()
        if not raw_path:
            return ToolResult(ok=False, summary="Missing 'binary_path'.", error="missing_path")

        path = Path(raw_path).resolve()
        if not path.is_file():
            return ToolResult(ok=False, summary=f"Binary file not found: {path}", error="file_not_found")

        timeout_sec = float(kwargs.get("timeout_sec", DEFAULT_TOOL_TIMEOUT_SEC))
        min_str_len = max(2, int(kwargs.get("min_str_len", 4)))
        filter_pattern = str(kwargs.get("filter_pattern", ""))
        extra_args = [str(a) for a in (kwargs.get("extra_args") or [])]

        if action == "file":
            exe = shutil.which("file")
            if exe:
                return await run_subprocess_safe(
                    [exe, str(path)],
                    shell=False,
                    timeout_sec=timeout_sec,
                    log_dir=log_dir,
                    tool_name=self.name,
                )
            summary, truncated, full_log = truncate_output(
                _python_fallback_file_info(path),
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(ok=True, summary=summary, full_log_path=full_log, truncated=truncated)

        if action == "strings":
            exe = shutil.which("strings")
            if exe:
                res = await run_subprocess_safe(
                    [exe, "-n", str(min_str_len), str(path)],
                    shell=False,
                    timeout_sec=timeout_sec,
                    log_dir=log_dir,
                    tool_name=self.name,
                )
                if filter_pattern and res.ok:
                    filtered = [ln for ln in res.summary.splitlines() if filter_pattern in ln]
                    summary, truncated, full_log = truncate_output(
                        "\n".join(filtered) if filtered else "(no matching strings)",
                        max_chars=MAX_TOOL_SUMMARY_CHARS,
                        log_dir=log_dir,
                        tool_name=self.name,
                    )
                    return ToolResult(
                        ok=True,
                        summary=summary,
                        full_log_path=res.full_log_path or full_log,
                        truncated=truncated,
                    )
                return res
            raw_strings = _python_fallback_strings(path, min_str_len, filter_pattern)
            summary, truncated, full_log = truncate_output(
                raw_strings,
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(ok=True, summary=summary, full_log_path=full_log, truncated=truncated)

        if action == "overview":
            parts = [f"[file] {_python_fallback_file_info(path)}"]
            for tool_name, flags in (("checksec", ["--file=" + str(path)]), ("readelf", ["-h", str(path)])):
                exe = shutil.which(tool_name)
                if exe:
                    sub = await run_subprocess_safe(
                        [exe, *flags],
                        shell=False,
                        timeout_sec=timeout_sec,
                        log_dir=log_dir,
                        tool_name=self.name,
                    )
                    parts.append(f"[{tool_name}]\n{sub.summary}")
                else:
                    parts.append(f"[{tool_name}] unavailable in current host environment")
            summary, truncated, full_log = truncate_output(
                "\n\n".join(parts),
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(ok=True, summary=summary, full_log_path=full_log, truncated=truncated)

        cmd_map: dict[str, list[str]] = {
            "checksec": ["checksec", f"--file={path}"],
            "readelf": ["readelf", *(extra_args or ["-h", "-S"]), str(path)],
            "objdump": ["objdump", *(extra_args or ["-d", "-M", "intel"]), str(path)],
            "nm": ["nm", *(extra_args or ["-D", "-C"]), str(path)],
        }
        if action not in cmd_map:
            return ToolResult(ok=False, summary=f"Unsupported action: {action}", error="invalid_action")

        cmd = cmd_map[action]
        exe = shutil.which(cmd[0])
        if not exe:
            return ToolResult(
                ok=False,
                summary=f"Binary inspection utility '{cmd[0]}' is not installed in this environment.",
                error=f"tool_not_found:{cmd[0]}",
            )
        cmd[0] = exe
        return await run_subprocess_safe(
            cmd,
            shell=False,
            timeout_sec=timeout_sec,
            log_dir=log_dir,
            tool_name=self.name,
        )
