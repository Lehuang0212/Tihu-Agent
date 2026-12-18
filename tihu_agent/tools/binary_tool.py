"""Read-only binary static inspection & decompilation tool (file/checksec/strings/readelf/objdump/nm/radare2/r2ghidra)."""

from __future__ import annotations

import asyncio
import importlib
import re
import shutil
import struct
from pathlib import Path
from typing import Any

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolResult,
    run_subprocess_safe,
    truncate_output,
)

# Optional module hook (kept overridable for offline unit testing)
r2pipe: Any = None
_SAFE_R2_FUNC_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|[a-zA-Z0-9_.:$@]{1,80})$")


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
    """Read-only binary static inspection tool with radare2/r2ghidra and graceful fallback."""

    name = "binary_inspect"
    description = (
        "Static binary analysis & decompilation: 'file', 'checksec', 'strings', 'readelf', "
        "'objdump', 'nm', 'overview', 'disasm_func', 'decompile_func'."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "file",
                    "checksec",
                    "strings",
                    "readelf",
                    "objdump",
                    "nm",
                    "overview",
                    "disasm_func",
                    "decompile_func",
                ],
                "description": "Static analysis or radare2/r2ghidra action.",
            },
            "binary_path": {"type": "string", "description": "Binary path."},
            "function_name": {
                "type": "string",
                "description": (
                    "Target function symbol or hex address for disasm_func/decompile_func "
                    "(default 'main'; use 'list' or 'afl' in disasm_func to list functions)."
                ),
            },
            "min_str_len": {"type": "integer", "description": "Min string len (default 4)."},
            "filter_pattern": {"type": "string", "description": "Substring filter."},
            "extra_args": {"type": "array", "items": {"type": "string"}, "description": "Safe CLI flags."},
            "timeout_sec": {"type": "number", "description": "Timeout sec (0.1-120)."},
        },
        "required": ["action", "binary_path"],
        "additionalProperties": False,
    }

    @staticmethod
    def _validate_function_name(raw_fn: Any) -> str | None:
        if raw_fn is None or raw_fn == "":
            return "main"
        fn = str(raw_fn)
        if not _SAFE_R2_FUNC_RE.fullmatch(fn):
            return None
        return fn

    @staticmethod
    def _get_r2pipe() -> Any | None:
        if r2pipe is not None:
            return r2pipe
        try:
            return importlib.import_module("r2pipe")
        except Exception:
            return None

    @staticmethod
    def _is_r2_lookup_failure(out: str) -> bool:
        low = out.strip().lower()
        if not low:
            return True
        return any(
            msg in low
            for msg in (
                "cannot find function",
                "cannot find symbol",
                "invalid address",
                "not a function",
            )
        )

    @staticmethod
    def _is_pdg_unavailable(out: str) -> bool:
        low = out.strip().lower()
        if not low:
            return True
        return any(
            msg in low
            for msg in (
                "invalid command",
                "unknown command",
                "cannot find pdg",
                "no languages available",
                "r2ghidra.sleighhome",
                "failed to initialize ghidra",
                "r2ghidra not",
                "r2ghidra plugin",
            )
        )

    async def _run_r2_action(
        self,
        *,
        action: str,
        path: Path,
        fn: str,
        timeout_sec: float,
        log_dir: Path | None,
    ) -> ToolResult:
        effective_timeout = max(0.1, min(float(timeout_sec), float(MAX_TOOL_TIMEOUT_SEC)))
        r2p = self._get_r2pipe()
        r2_exe = shutil.which("r2") or shutil.which("radare2")

        if r2p is not None:
            proc_holder: dict[str, Any] = {"r2": None}

            def _sync_worker() -> tuple[bool, str, str]:
                # Note: r2pipe.open() always injects `-q0`; passing `-q` here produces `-qq` (immediate exit)!
                r2 = r2p.open(str(path), flags=["-N"])
                proc_holder["r2"] = r2
                try:
                    r2.cmd("aaa")
                    if action == "disasm_func":
                        if fn.lower() in ("list", "afl"):
                            afl_out = str(r2.cmd("afl") or "").strip()
                            return True, afl_out or "(no functions discovered by afl)", ""
                        out = str(r2.cmd(f"pdf @ {fn}") or "").strip()
                        if self._is_r2_lookup_failure(out) and not fn.startswith(("0x", "sym.", "fcn.", "entry")):
                            sym_out = str(r2.cmd(f"pdf @ sym.{fn}") or "").strip()
                            if sym_out and not self._is_r2_lookup_failure(sym_out):
                                out = sym_out
                        if not out or self._is_r2_lookup_failure(out):
                            afl_out = str(r2.cmd("afl") or "").strip()
                            pd_out = str(r2.cmd(f"pd 64 @ {fn}") or "").strip()
                            combined = "\n".join(p for p in (out, pd_out, f"[functions]\n{afl_out}" if afl_out else "") if p)
                            return True, combined or f"(no disassembly output for {fn})", ""
                        return True, out, ""

                    # decompile_func
                    if fn.lower() in ("list", "afl"):
                        afl_out = str(r2.cmd("afl") or "").strip()
                        return True, afl_out or "(no functions discovered by afl)", ""
                    pdg_out = str(r2.cmd(f"pdg @ {fn}") or "").strip()
                    if (self._is_r2_lookup_failure(pdg_out) or self._is_pdg_unavailable(pdg_out)) and not fn.startswith(
                        ("0x", "sym.", "fcn.", "entry")
                    ):
                        sym_pdg = str(r2.cmd(f"pdg @ sym.{fn}") or "").strip()
                        if sym_pdg and not self._is_r2_lookup_failure(sym_pdg) and not self._is_pdg_unavailable(sym_pdg):
                            pdg_out = sym_pdg
                    if pdg_out and not self._is_pdg_unavailable(pdg_out) and not self._is_r2_lookup_failure(pdg_out):
                        return True, pdg_out, ""

                    # Graceful fallback to radare2 assembly disassembly when pdg/r2ghidra is missing
                    pdf_out = str(r2.cmd(f"pdf @ {fn}") or "").strip()
                    if self._is_r2_lookup_failure(pdf_out) and not fn.startswith(("0x", "sym.", "fcn.", "entry")):
                        sym_pdf = str(r2.cmd(f"pdf @ sym.{fn}") or "").strip()
                        if sym_pdf and not self._is_r2_lookup_failure(sym_pdf):
                            pdf_out = sym_pdf
                    if not pdf_out or self._is_r2_lookup_failure(pdf_out):
                        pdf_out = str(r2.cmd(f"pd 64 @ {fn}") or "").strip()
                    notice = "[r2ghidra pdg unavailable -> graceful fallback to radare2 pdf disassembly]"
                    if pdg_out and not self._is_pdg_unavailable(pdg_out):
                        notice = f"[r2ghidra pdg lookup fallback -> radare2 disassembly] ({pdg_out[:120]})"
                    return True, f"{notice}\n{pdf_out or '(empty disassembly output)'}", ""
                finally:
                    try:
                        r2.quit()
                    except Exception:
                        pass

            def _kill_r2_proc() -> None:
                r2_obj = proc_holder.get("r2")
                proc = getattr(r2_obj, "process", None) if r2_obj is not None else None
                if proc is not None:
                    try:
                        proc.kill()
                    except Exception:
                        pass

            try:
                ok_flag, raw_text, err_code = await asyncio.wait_for(
                    asyncio.to_thread(_sync_worker),
                    timeout=effective_timeout,
                )
            except asyncio.CancelledError:
                _kill_r2_proc()
                raise
            except asyncio.TimeoutError:
                _kill_r2_proc()
                return ToolResult(
                    ok=False,
                    summary=f"radare2 {action} timed out after {effective_timeout:.1f}s.",
                    error="timeout",
                )
            except FileNotFoundError:
                return ToolResult(
                    ok=False,
                    summary="Binary inspection utility 'radare2' (r2) is not installed in this environment.",
                    error="tool_not_found:radare2",
                )
            except Exception as exc:
                _kill_r2_proc()
                return ToolResult(
                    ok=False,
                    summary=f"radare2 {action} failed ({type(exc).__name__}): {exc}",
                    error=f"r2_error:{type(exc).__name__}",
                )

            summary, truncated, full_log = truncate_output(
                raw_text,
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(
                ok=ok_flag,
                summary=summary,
                error=err_code or None,
                full_log_path=full_log,
                truncated=truncated,
            )

        if r2_exe:
            if action == "disasm_func":
                r2_cmd = "aaa;afl" if fn.lower() in ("list", "afl") else f"aaa;pdf @ {fn}"
                return await run_subprocess_safe(
                    [r2_exe, "-N", "-q", "-c", r2_cmd, str(path)],
                    shell=False,
                    timeout_sec=effective_timeout,
                    log_dir=log_dir,
                    tool_name=self.name,
                )
            # decompile_func CLI fallback
            res = await run_subprocess_safe(
                [r2_exe, "-N", "-q", "-c", f"aaa;pdg @ {fn}", str(path)],
                shell=False,
                timeout_sec=effective_timeout,
                log_dir=log_dir,
                tool_name=self.name,
            )
            if res.error == "timeout":
                return res
            if not res.ok or self._is_pdg_unavailable(res.summary) or self._is_r2_lookup_failure(res.summary):
                pdf_res = await run_subprocess_safe(
                    [r2_exe, "-N", "-q", "-c", f"aaa;pdf @ {fn}", str(path)],
                    shell=False,
                    timeout_sec=effective_timeout,
                    log_dir=log_dir,
                    tool_name=self.name,
                )
                body = f"[r2ghidra pdg unavailable -> graceful fallback to radare2 pdf disassembly]\n{pdf_res.summary}"
                summary, truncated, full_log = truncate_output(
                    body,
                    max_chars=MAX_TOOL_SUMMARY_CHARS,
                    log_dir=log_dir,
                    tool_name=self.name,
                )
                return ToolResult(
                    ok=pdf_res.ok,
                    summary=summary,
                    error=pdf_res.error,
                    full_log_path=pdf_res.full_log_path or full_log,
                    truncated=truncated,
                )
            return res

        return ToolResult(
            ok=False,
            summary="Binary inspection utility 'radare2' / 'r2pipe' is not installed in this environment.",
            error="tool_not_found:radare2",
        )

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

        if action in ("disasm_func", "decompile_func"):
            fn = self._validate_function_name(kwargs.get("function_name"))
            if fn is None:
                return ToolResult(
                    ok=False,
                    summary=(
                        "Rejected unsafe 'function_name': must be hex address (0x...) or "
                        "alphanumeric symbol [a-zA-Z0-9_.:$@] without shell/r2 metacharacters."
                    ),
                    error="invalid_function_name",
                )
            return await self._run_r2_action(
                action=action,
                path=path,
                fn=fn,
                timeout_sec=timeout_sec,
                log_dir=log_dir,
            )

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
