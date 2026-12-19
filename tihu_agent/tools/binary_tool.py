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
            "timeout_sec": {"type": "number", "description": "Timeout sec (0.1-120, default 30)."},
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
    def _is_pdg_plugin_unavailable(out: str) -> bool:
        """Strictly identify missing r2ghidra/sleigh plugin errors (never confuse with function lookup miss)."""
        low = out.strip().lower()
        if not low:
            return False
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

    @classmethod
    def _is_pdg_unavailable(cls, out: str) -> bool:
        # Backward-compatible helper: empty output or explicit plugin-missing markers
        return (not out.strip()) or cls._is_pdg_plugin_unavailable(out)

    @staticmethod
    def _extract_entry_candidates(ie_out: str, afl_out: str, requested_fn: str) -> list[str]:
        """Derive prioritized fallback function/entrypoint candidates from ie + afl."""
        cands: list[str] = []
        seen = {requested_fn}
        if not requested_fn.startswith(("0x", "sym.", "fcn.", "entry")):
            cands.append(f"sym.{requested_fn}")
            seen.add(f"sym.{requested_fn}")
        for base in ("main", "sym.main", "sym.main.main", "entry0"):
            if base not in seen:
                cands.append(base)
                seen.add(base)
        for line in (ie_out or "").splitlines():
            m = re.search(r"0x[0-9a-fA-F]{4,16}", line)
            if m and m.group(0) not in seen:
                cands.append(m.group(0))
                seen.add(m.group(0))
                break
        for line in (afl_out or "").splitlines():
            parts = line.strip().split()
            if parts:
                fname = parts[-1]
                if ("main" in fname.lower() or fname.startswith("entry")) and fname not in seen:
                    cands.append(fname)
                    seen.add(fname)
        return cands[:8]

    async def _collect_static_elf_fallback(self, path: Path, *, timeout_sec: float) -> str:
        """Best-effort static section/symbol overview via readelf/nm/objdump when r2 disassembly is empty."""
        sections: list[str] = []
        cmd_candidates = [
            ("readelf", ["-S", str(path)]),
            ("nm", ["-C", str(path)]),
            ("objdump", ["-h", str(path)]),
        ]
        sub_timeout = max(1.0, min(5.0, timeout_sec / 3.0))
        for bin_name, args in cmd_candidates:
            exe = shutil.which(bin_name)
            if not exe:
                continue
            res = await run_subprocess_safe(
                [exe, *args],
                shell=False,
                timeout_sec=sub_timeout,
                log_dir=None,
                tool_name=self.name,
            )
            if res.ok and res.summary.strip():
                sections.append(f"[{bin_name} {' '.join(args[:-1])}]\n{res.summary[:700]}")
                if len(sections) >= 2:
                    break
        return "\n\n".join(sections)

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

            def _sync_worker() -> tuple[bool, str, str, bool]:
                # Note: r2pipe.open() always injects `-q0`; passing `-q` here produces `-qq` (immediate exit)!
                r2 = r2p.open(str(path), flags=["-N"])
                proc_holder["r2"] = r2
                try:
                    r2.cmd("aaa")
                    if action == "disasm_func":
                        if fn.lower() in ("list", "afl"):
                            afl_out = str(r2.cmd("afl") or "").strip()
                            return True, afl_out or "(no functions discovered by afl)", "", not bool(afl_out)
                        out = str(r2.cmd(f"pdf @ {fn}") or "").strip()
                        if self._is_r2_lookup_failure(out) and not fn.startswith(("0x", "sym.", "fcn.", "entry")):
                            sym_out = str(r2.cmd(f"pdf @ sym.{fn}") or "").strip()
                            if sym_out and not self._is_r2_lookup_failure(sym_out):
                                out = sym_out
                        if not out or self._is_r2_lookup_failure(out):
                            afl_out = str(r2.cmd("afl") or "").strip()
                            ie_out = str(r2.cmd("ie") or "").strip()
                            resolved_cand = ""
                            resolved_out = ""
                            for cand in self._extract_entry_candidates(ie_out, afl_out, fn):
                                c_pdf = str(r2.cmd(f"pdf @ {cand}") or "").strip()
                                if c_pdf and not self._is_r2_lookup_failure(c_pdf):
                                    resolved_cand = cand
                                    resolved_out = c_pdf
                                    break
                            pd_out = resolved_out or str(r2.cmd(f"pd 64 @ {fn}") or "").strip()
                            header = (
                                f"[status=function_not_found requested={fn} resolved={resolved_cand or 'none'}]"
                            )
                            parts = [header]
                            if pd_out and not self._is_r2_lookup_failure(pd_out):
                                parts.append(pd_out)
                            elif out:
                                parts.append(out)
                            if afl_out:
                                parts.append(f"[functions (afl)]\n{afl_out[:1200]}")
                            needs_static = not bool(pd_out and not self._is_r2_lookup_failure(pd_out))
                            return True, "\n".join(parts), "", needs_static
                        return True, out, "", False

                    # decompile_func
                    if fn.lower() in ("list", "afl"):
                        afl_out = str(r2.cmd("afl") or "").strip()
                        return True, afl_out or "(no functions discovered by afl)", "", not bool(afl_out)

                    pdg_out = str(r2.cmd(f"pdg @ {fn}") or "").strip()
                    if (
                        self._is_r2_lookup_failure(pdg_out) or not pdg_out
                    ) and not self._is_pdg_plugin_unavailable(pdg_out) and not fn.startswith(
                        ("0x", "sym.", "fcn.", "entry")
                    ):
                        sym_pdg = str(r2.cmd(f"pdg @ sym.{fn}") or "").strip()
                        if (
                            sym_pdg
                            and not self._is_r2_lookup_failure(sym_pdg)
                            and not self._is_pdg_plugin_unavailable(sym_pdg)
                        ):
                            pdg_out = sym_pdg

                    if pdg_out and not self._is_pdg_plugin_unavailable(pdg_out) and not self._is_r2_lookup_failure(pdg_out):
                        return True, pdg_out, "", False

                    # Strictly distinguish plugin_unavailable vs function_not_found via `pdg?`
                    plugin_missing = self._is_pdg_plugin_unavailable(pdg_out)
                    if not plugin_missing:
                        pdg_help = str(r2.cmd("pdg?") or "").strip()
                        if not pdg_help or self._is_pdg_plugin_unavailable(pdg_help):
                            plugin_missing = True

                    afl_out = str(r2.cmd("afl") or "").strip()
                    ie_out = str(r2.cmd("ie") or "").strip()
                    candidates = self._extract_entry_candidates(ie_out, afl_out, fn)

                    # Level 2: if plugin IS available (only symbol missed), try pdg on main/entry candidates
                    if not plugin_missing:
                        for cand in candidates:
                            c_pdg = str(r2.cmd(f"pdg @ {cand}") or "").strip()
                            if c_pdg and not self._is_pdg_plugin_unavailable(c_pdg) and not self._is_r2_lookup_failure(c_pdg):
                                notice = (
                                    f"[status=function_not_found requested={fn} resolved={cand} -> r2ghidra pdg succeeded]"
                                )
                                parts = [notice, c_pdg]
                                if afl_out:
                                    parts.append(f"[functions (afl)]\n{afl_out[:800]}")
                                return True, "\n".join(parts), "", False

                    # Level 3: fallback to radare2 pdf / pd 64 disassembly (requested symbol -> entry candidates)
                    pdf_out = ""
                    resolved_sym = fn
                    for cand in [fn, *candidates]:
                        c_pdf = str(r2.cmd(f"pdf @ {cand}") or "").strip()
                        if c_pdf and not self._is_r2_lookup_failure(c_pdf):
                            pdf_out = c_pdf
                            resolved_sym = cand
                            break
                    if not pdf_out:
                        for cand in [fn, *candidates[:3]]:
                            c_pd = str(r2.cmd(f"pd 64 @ {cand}") or "").strip()
                            if c_pd and not self._is_r2_lookup_failure(c_pd):
                                pdf_out = c_pd
                                resolved_sym = cand
                                break

                    if plugin_missing:
                        notice = (
                            f"[status=plugin_unavailable] [r2ghidra pdg unavailable -> graceful fallback to radare2 pdf disassembly (symbol={resolved_sym})]"
                        )
                    else:
                        detail_s = f" ({pdg_out[:100]})" if pdg_out else ""
                        notice = (
                            f"[status=function_not_found requested={fn} resolved={resolved_sym} -> r2ghidra plugin is available; fallback to radare2 disassembly]{detail_s}"
                        )
                    parts = [notice]
                    if pdf_out:
                        parts.append(pdf_out)
                    else:
                        parts.append("(empty disassembly output)")
                    if afl_out:
                        parts.append(f"[functions (afl)]\n{afl_out[:1000]}")
                    return True, "\n".join(parts), "", not bool(pdf_out)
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
                ok_flag, raw_text, err_code, needs_static = await asyncio.wait_for(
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
                    summary=(
                        f"radare2 {action} timed out after {effective_timeout:.1f}s.\n"
                        "[诊断] r2 分析超时：调大 timeout_sec（上限 120s），或先用 overview/nm 摸底再对指定地址 disasm。"
                    ),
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

            if needs_static:
                static_info = await self._collect_static_elf_fallback(path, timeout_sec=effective_timeout)
                if static_info:
                    raw_text = f"{raw_text}\n\n{static_info}"
            if "status=function_not_found" in raw_text:
                raw_text += (
                    "\n[hint] 符号未命中（非工具崩溃，工具自身正常返回）：可能是 stripped ELF 或 Go 二进制"
                    "（函数名在 pclntab/.gopclntab，nm 不可见）。"
                    "先用 disasm_func(function_name='afl') 列出 r2 识别的函数，或对已知地址 0x... 直接 disasm；"
                    "Go 二进制可 strings 查 'go1.x' buildinfo 辅助定位。"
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
                plugin_missing = self._is_pdg_plugin_unavailable(res.summary)
                if not plugin_missing:
                    help_res = await run_subprocess_safe(
                        [r2_exe, "-N", "-q", "-c", "pdg?", str(path)],
                        shell=False,
                        timeout_sec=min(5.0, effective_timeout),
                        log_dir=None,
                        tool_name=self.name,
                    )
                    if not help_res.ok or not help_res.summary.strip() or self._is_pdg_plugin_unavailable(help_res.summary):
                        plugin_missing = True
                pdf_res = await run_subprocess_safe(
                    [r2_exe, "-N", "-q", "-c", f"aaa;pdf @ {fn};afl", str(path)],
                    shell=False,
                    timeout_sec=effective_timeout,
                    log_dir=log_dir,
                    tool_name=self.name,
                )
                if plugin_missing:
                    tag = "[status=plugin_unavailable] [r2ghidra pdg unavailable -> graceful fallback to radare2 pdf disassembly]"
                else:
                    tag = f"[status=function_not_found requested={fn} -> r2ghidra plugin is available; fallback to radare2 disassembly]"
                body = f"{tag}\n{pdf_res.summary}"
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
