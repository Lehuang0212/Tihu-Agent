"""Read-only binary static inspection & decompilation tool (file/checksec/strings/readelf/objdump/nm/radare2/r2ghidra)."""

from __future__ import annotations

import asyncio
import importlib
import math
import os
import re
import shutil
import struct
import subprocess
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any

from tihu_agent.tools.base import (
    _ACTIVE_PROCS_BY_SCOPE,
    _MAX_SUBPROCESS_CAPTURE_BYTES,
    _SENSITIVE_ENV_KEYS,
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    MAX_TOOL_TIMEOUT_SEC,
    BaseTool,
    ToolResult,
    _close_subprocess_transport,
    _get_subprocess_semaphore,
    get_active_tool_scope,
    resolve_tool_scope_challenge_and_gen,
    run_subprocess_safe,
    scrub_tool_output_with_broker,
    strip_ansi,
    terminate_process_tree,
    truncate_output,
)

# Optional module hook (kept overridable for offline unit testing)
r2pipe: Any = None
_SAFE_R2_FUNC_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|[a-zA-Z0-9_.:$@]{1,80})$")

# LRU-16 metadata cache: afl / ie / iM / pdg_available keyed by (path|size|mtime).
_R2_METADATA_CACHE: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
_R2_METADATA_CACHE_MAX = 16
# Ids of r2pipe module objects whose open()/cmd() hung once -> permanently switch to direct CLI.
_R2PIPE_BROKEN_IDS: set[int] = set()


def _r2_cache_get(key: str | None) -> dict[str, Any] | None:
    if not key or key not in _R2_METADATA_CACHE:
        return None
    _R2_METADATA_CACHE.move_to_end(key)
    return _R2_METADATA_CACHE[key]


def _r2_cache_put(key: str | None, entry: dict[str, Any]) -> None:
    if not key:
        return
    _R2_METADATA_CACHE[key] = entry
    _R2_METADATA_CACHE.move_to_end(key)
    while len(_R2_METADATA_CACHE) > _R2_METADATA_CACHE_MAX:
        _R2_METADATA_CACHE.popitem(last=False)


def _r2_cache_invalidate(key: str | None) -> None:
    if key:
        _R2_METADATA_CACHE.pop(key, None)


def _clear_r2_metadata_cache() -> None:
    """Test helper: reset the LRU metadata cache."""
    _R2_METADATA_CACHE.clear()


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

    def __init__(self) -> None:
        self._broker: Any = None

    def bind_broker(self, broker: Any) -> None:
        """Bind optional InternalTypedBroker (duck-typed) for output secret scrubbing."""
        self._broker = broker

    def _scrub_result(self, result: ToolResult) -> ToolResult:
        if self._broker is not None and result.summary:
            cid, _ = resolve_tool_scope_challenge_and_gen()
            result.summary = scrub_tool_output_with_broker(result.summary, self._broker, cid)
        return result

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

    @staticmethod
    def _metadata_cache_key(path: Path) -> str | None:
        try:
            st = path.stat()
            return f"{path}|{st.st_size}|{int(st.st_mtime)}"
        except OSError:
            return None

    async def _run_r2_lightweight(
        self,
        *,
        action: str,
        path: Path,
        fn: str,
        big_bin: bool,
        timeout_sec: float,
    ) -> ToolResult | None:
        """Known-address/symbol fast path: `e anal.timeout=15; aa(;aac); s <fn>; af; pdg|pdf`.

        Returns None on any failure so the caller falls back to the full `aaa` analysis path.
        The r2 pipe session keeps flags=["-N"] only (the duplicate-exit switch is a
        direct-CLI-only argument; r2pipe injects its own quiet banner itself).
        """
        r2p = self._get_r2pipe()
        if r2p is None:
            return None
        proc_holder: dict[str, Any] = {"r2": None}

        def _sync_light() -> tuple[bool, str]:
            # Note: the r2 pipe session always gets ["-N"] only; r2pipe injects `-q0` itself,
            # and the duplicate-exit switch belongs to direct-CLI invocations only.
            r2 = r2p.open(str(path), flags=["-N"])
            proc_holder["r2"] = r2
            try:
                r2.cmd("e anal.timeout=15")
                r2.cmd("aa;aac" if big_bin else "aa")
                r2.cmd(f"s {fn}")
                r2.cmd("af")
                if action == "decompile_func":
                    out = str(r2.cmd(f"pdg @ {fn}") or "").strip()
                    if out and not self._is_pdg_plugin_unavailable(out) and not self._is_r2_lookup_failure(out):
                        return True, out
                else:
                    out = str(r2.cmd(f"pdf @ {fn}") or "").strip()
                    if not out or self._is_r2_lookup_failure(out):
                        out = str(r2.cmd(f"pd 64 @ {fn}") or "").strip()
                    if out and not self._is_r2_lookup_failure(out):
                        return True, out
                return False, ""
            finally:
                try:
                    r2.quit()
                except Exception:
                    pass

        def _kill_light() -> None:
            r2_obj = proc_holder.get("r2")
            proc = getattr(r2_obj, "process", None) if r2_obj is not None else None
            if proc is not None:
                try:
                    proc.kill()
                except Exception:
                    pass

        try:
            ok_flag, raw_text = await asyncio.wait_for(asyncio.to_thread(_sync_light), timeout=timeout_sec)
        except Exception:
            _kill_light()
            return None
        except BaseException:
            _kill_light()
            raise
        if not ok_flag:
            return None
        return ToolResult(
            ok=True,
            summary=f"[status=decompiled_ok] (lightweight known-symbol path)\n{raw_text}",
            error=None,
        )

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
        cache_key = self._metadata_cache_key(path)
        meta = _r2_cache_get(cache_key)
        fn_is_listing = fn.lower() in ("list", "afl")
        force_cli = False

        if (
            r2p is not None
            and not fn_is_listing
            and meta is not None
            and meta.get("analyzed")
            and (fn.startswith("0x") or fn in meta.get("functions", []))
            and (action == "disasm_func" or meta.get("pdg_available") is True)
        ):
            # Lightweight known-address/symbol path (cache hit): only falls back to `aaa` on failure.
            light_res = await self._run_r2_lightweight(
                action=action,
                path=path,
                fn=fn,
                big_bin=int(meta.get("size") or 0) > 2 * 1024 * 1024,
                timeout_sec=effective_timeout,
            )
            if light_res is not None:
                return light_res
            _r2_cache_invalidate(cache_key)  # stale metadata -> full re-analysis below

        if r2p is not None and id(r2p) not in _R2PIPE_BROKEN_IDS:
            force_cli = False
            proc_holder: dict[str, Any] = {"r2": None}

            def _sync_worker() -> tuple[bool, str, str, bool]:
                # Note: r2pipe.open() always injects `-q0`; passing `-q` here produces `-qq` (immediate exit)!
                r2 = r2p.open(str(path), flags=["-N"])
                proc_holder["r2"] = r2

                def _populate_cache(pdg_ok: bool, afl_text: str, ie_text: str) -> None:
                    """Cache afl/ie/iM/pdg_available (LRU-16) only on first full analysis per binary."""
                    if not cache_key or meta is not None:
                        return
                    try:
                        afl = afl_text or str(r2.cmd("afl") or "")
                        ie = ie_text or str(r2.cmd("ie") or "")
                        im = str(r2.cmd("iM") or "")
                        functions: list[str] = []
                        for line in afl.splitlines():
                            parts = line.strip().split()
                            if len(parts) >= 4:
                                functions.append(parts[-1])
                        _r2_cache_put(
                            cache_key,
                            {
                                "analyzed": True,
                                "afl": afl,
                                "ie": ie,
                                "iM": im,
                                "pdg_available": pdg_ok,
                                "functions": functions,
                                "size": path.stat().st_size,
                            },
                        )
                    except Exception:
                        pass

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
                            if resolved_cand:
                                header = (
                                    f"[status=resolved_via_fallback] "
                                    f"[status=function_not_found requested={fn} resolved={resolved_cand}]"
                                )
                            else:
                                layout_tag = (
                                    "[status=unsupported_layout] "
                                    if not afl_out and not pd_out and not ie_out
                                    else ""
                                )
                                header = (
                                    f"{layout_tag}[status=function_not_found requested={fn} resolved=none]"
                                )
                            parts = [header]
                            if pd_out and not self._is_r2_lookup_failure(pd_out):
                                parts.append(pd_out)
                            elif out:
                                parts.append(out)
                            if afl_out:
                                parts.append(f"[functions (afl)]\n{afl_out[:1200]}")
                            needs_static = not bool(pd_out and not self._is_r2_lookup_failure(pd_out))
                            _populate_cache(False, afl_out, ie_out)
                            return True, "\n".join(parts), "", needs_static
                        _populate_cache(False, "", "")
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
                        _populate_cache(True, "", "")
                        # Exact status contract: happy path must never contain function_not_found markers.
                        return True, f"[status=decompiled_ok]\n{pdg_out}", "", False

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
                                    f"[status=resolved_via_fallback] "
                                    f"[status=function_not_found requested={fn} resolved={cand} -> r2ghidra pdg succeeded]"
                                )
                                parts = [notice, c_pdg]
                                if afl_out:
                                    parts.append(f"[functions (afl)]\n{afl_out[:800]}")
                                return True, "\n".join(parts), "", False

                    # Level 3: fallback to radare2 pdf / pd 64 disassembly (requested symbol -> entry candidates)
                    pdf_out = ""
                    resolved_sym = fn
                    resolved_via_fallback = False
                    for cand in [fn, *candidates]:
                        c_pdf = str(r2.cmd(f"pdf @ {cand}") or "").strip()
                        if c_pdf and not self._is_r2_lookup_failure(c_pdf):
                            pdf_out = c_pdf
                            resolved_sym = cand
                            resolved_via_fallback = True
                            break
                    if not pdf_out:
                        for cand in [fn, *candidates[:3]]:
                            c_pd = str(r2.cmd(f"pd 64 @ {cand}") or "").strip()
                            if c_pd and not self._is_r2_lookup_failure(c_pd):
                                pdf_out = c_pd
                                resolved_sym = cand
                                resolved_via_fallback = cand != fn
                                break

                    if plugin_missing:
                        fb_prefix = (
                            "[status=resolved_via_fallback] "
                            if (resolved_via_fallback and resolved_sym != fn)
                            else ""
                        )
                        notice = (
                            f"{fb_prefix}[status=plugin_unavailable] [r2ghidra pdg unavailable -> graceful fallback to radare2 pdf disassembly (symbol={resolved_sym})]"
                        )
                    else:
                        detail_s = f" ({pdg_out[:100]})" if pdg_out else ""
                        fb_prefix = "[status=resolved_via_fallback] " if resolved_via_fallback else ""
                        notice = (
                            f"{fb_prefix}[status=function_not_found requested={fn} resolved={resolved_sym} -> r2ghidra plugin is available; fallback to radare2 disassembly]{detail_s}"
                        )
                    parts = [notice]
                    if pdf_out:
                        parts.append(pdf_out)
                    else:
                        parts.append("(empty disassembly output)")
                    if afl_out:
                        parts.append(f"[functions (afl)]\n{afl_out[:1000]}")
                    _populate_cache(not plugin_missing, afl_out, ie_out)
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
                if r2_exe:
                    # r2pipe.open hung once -> auto-switch to direct CLI (`-q` is a CLI arg, never r2pipe).
                    _R2PIPE_BROKEN_IDS.add(id(r2p))
                    force_cli = True
                else:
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

            if not force_cli:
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

        if r2_exe or force_cli:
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

    async def _run_filtered_strings_cli(
        self,
        exe: str,
        path: Path,
        *,
        min_str_len: int,
        filter_pattern: str,
        timeout_sec: float,
        log_dir: Path | None,
    ) -> ToolResult:
        """Stream full `strings` CLI output and filter matching lines before truncation."""
        timeout = max(0.1, min(float(timeout_sec), MAX_TOOL_TIMEOUT_SEC))
        merged_env = {k: v for k, v in os.environ.items() if k not in _SENSITIVE_ENV_KEYS}
        spawn_kwargs: dict[str, Any] = {
            "stdin": asyncio.subprocess.DEVNULL,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "env": merged_env,
        }
        if sys.platform == "win32":
            spawn_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            spawn_kwargs["start_new_session"] = True

        scope_key = get_active_tool_scope()
        sem = _get_subprocess_semaphore()
        matched_lines: list[str] = []
        err_chunks: list[bytes] = []
        cap_state: dict[str, Any] = {"matched_bytes": 0, "err_bytes": 0, "capped": False}
        cap_event = asyncio.Event()
        max_line_buf = 2 * 1024 * 1024
        overlap_bytes = max(256, len(filter_pattern.encode("utf-8", errors="ignore")) * 4)

        def _check_and_record_line(raw_line: bytes) -> None:
            if cap_state["capped"]:
                return
            line = strip_ansi(raw_line.decode("utf-8", errors="replace")).rstrip("\r")
            if filter_pattern in line:
                line_bytes = len(line) + 1
                rem = _MAX_SUBPROCESS_CAPTURE_BYTES - int(cap_state["matched_bytes"])
                if rem <= 0:
                    cap_state["capped"] = True
                    cap_event.set()
                    return
                if line_bytes > rem:
                    matched_lines.append(line[:rem])
                    cap_state["matched_bytes"] = _MAX_SUBPROCESS_CAPTURE_BYTES
                    cap_state["capped"] = True
                    cap_event.set()
                    return
                matched_lines.append(line)
                cap_state["matched_bytes"] = int(cap_state["matched_bytes"]) + line_bytes

        async def _drain_filtered_stdout(stream: asyncio.StreamReader | None) -> None:
            if stream is None:
                return
            buf = b""
            while True:
                chunk = await stream.read(65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    _check_and_record_line(raw_line)
                    if cap_state["capped"]:
                        return
                if len(buf) > max_line_buf:
                    _check_and_record_line(buf)
                    if cap_state["capped"]:
                        return
                    keep = min(len(buf), overlap_bytes)
                    buf = buf[-keep:]
            if buf and not cap_state["capped"]:
                _check_and_record_line(buf)

        async def _drain_stderr(stream: asyncio.StreamReader | None) -> None:
            if stream is None:
                return
            max_err_bytes = 64 * 1024
            while True:
                chunk = await stream.read(65536)
                if not chunk:
                    break
                rem = max_err_bytes - int(cap_state["err_bytes"])
                if rem > 0:
                    err_chunks.append(chunk[:rem])
                    cap_state["err_bytes"] = int(cap_state["err_bytes"]) + min(len(chunk), rem)

        async with sem:
            proc = await asyncio.create_subprocess_exec(
                exe, "-n", str(min_str_len), str(path), **spawn_kwargs
            )
            _ACTIVE_PROCS_BY_SCOPE.setdefault(scope_key, set()).add(proc)
            stdout_task = asyncio.create_task(_drain_filtered_stdout(proc.stdout))
            stderr_task = asyncio.create_task(_drain_stderr(proc.stderr))
            wait_task = asyncio.create_task(proc.wait())

            async def _collect_with_cap() -> None:
                all_done = asyncio.gather(stdout_task, stderr_task, wait_task)
                cap_task = asyncio.create_task(cap_event.wait())
                try:
                    await asyncio.wait(
                        [all_done, cap_task], return_when=asyncio.FIRST_COMPLETED
                    )
                    if cap_event.is_set():
                        await terminate_process_tree(proc)
                        for t in (stdout_task, stderr_task, wait_task):
                            if not t.done():
                                t.cancel()
                        await asyncio.gather(stdout_task, stderr_task, wait_task, return_exceptions=True)
                    else:
                        if not cap_task.done():
                            cap_task.cancel()
                            await asyncio.gather(cap_task, return_exceptions=True)
                        await all_done
                except BaseException:
                    if not cap_task.done():
                        cap_task.cancel()
                    if not all_done.done():
                        all_done.cancel()
                    await asyncio.gather(all_done, cap_task, return_exceptions=True)
                    raise

            try:
                await asyncio.wait_for(_collect_with_cap(), timeout=timeout)
            except asyncio.TimeoutError:
                await terminate_process_tree(proc)
                for t in (stdout_task, stderr_task, wait_task):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(stdout_task, stderr_task, wait_task, return_exceptions=True)
                return ToolResult(
                    ok=False,
                    summary=f"Command timed out after {timeout:.1f}s and process group was terminated.",
                    error="timeout",
                )
            except BaseException:
                if proc.returncode is None:
                    await terminate_process_tree(proc)
                for t in (stdout_task, stderr_task, wait_task):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(stdout_task, stderr_task, wait_task, return_exceptions=True)
                raise
            finally:
                _close_subprocess_transport(proc)
                procs = _ACTIVE_PROCS_BY_SCOPE.get(scope_key)
                if procs is not None:
                    procs.discard(proc)
                    if not procs:
                        _ACTIVE_PROCS_BY_SCOPE.pop(scope_key, None)

        if proc.returncode != 0 and not cap_state["capped"]:
            stderr_text = strip_ansi(b"".join(err_chunks).decode("utf-8", errors="replace")).strip()
            raw_err = f"exit_code={proc.returncode}"
            if stderr_text:
                raw_err += f"\n[stderr]\n{stderr_text}"
            summary, truncated, full_log = truncate_output(
                raw_err,
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(
                ok=False,
                summary=summary,
                full_log_path=full_log,
                truncated=truncated,
                error=f"exit_code={proc.returncode}",
            )

        raw_filtered = "\n".join(matched_lines) if matched_lines else "(no matching strings)"
        if cap_state["capped"]:
            raw_filtered += "\n... [FILTERED_MATCHES_CAPPED]"
        summary, truncated, full_log = truncate_output(
            raw_filtered,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        return ToolResult(
            ok=True,
            summary=summary,
            full_log_path=full_log,
            truncated=truncated,
        )

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        result = await self._execute_impl(log_dir=log_dir, **kwargs)
        return self._scrub_result(result)

    async def _execute_impl(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        action = str(kwargs.get("action", "")).strip()
        raw_path = str(kwargs.get("binary_path", "")).strip()
        if not raw_path:
            return ToolResult(ok=False, summary="Missing 'binary_path'.", error="missing_path")

        path = Path(raw_path).resolve()
        if not path.is_file():
            return ToolResult(ok=False, summary=f"Binary file not found: {path}", error="file_not_found")

        raw_timeout = kwargs.get("timeout_sec", DEFAULT_TOOL_TIMEOUT_SEC)
        if raw_timeout is None:
            raw_timeout = DEFAULT_TOOL_TIMEOUT_SEC
        try:
            timeout_sec = float(raw_timeout)
            if math.isnan(timeout_sec):
                raise ValueError("timeout_sec cannot be NaN")
        except (ValueError, TypeError) as exc:
            raw_val = repr(raw_timeout)
            if len(raw_val) > 120:
                raw_val = raw_val[:117] + "..."
            return ToolResult(
                ok=False,
                summary=f"Invalid timeout_sec={raw_val}: {exc}",
                error="invalid_timeout",
            )
        raw_min_len = kwargs.get("min_str_len")
        min_str_len = max(2, int(4 if raw_min_len is None else raw_min_len))
        raw_filter = kwargs.get("filter_pattern")
        filter_pattern = "" if raw_filter is None else str(raw_filter)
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
                if filter_pattern:
                    return await self._run_filtered_strings_cli(
                        exe,
                        path,
                        min_str_len=min_str_len,
                        filter_pattern=filter_pattern,
                        timeout_sec=timeout_sec,
                        log_dir=log_dir,
                    )
                return await run_subprocess_safe(
                    [exe, "-n", str(min_str_len), str(path)],
                    shell=False,
                    timeout_sec=timeout_sec,
                    log_dir=log_dir,
                    tool_name=self.name,
                )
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


# ---------------------------------------------------------------------------
# M12a: Pure-engineering layered binary summary & source-to-sink slicing
# ---------------------------------------------------------------------------

_DEFAULT_SOURCE_PATTERNS: tuple[str, ...] = (
    r"request\.(?:args|form|json|values|data|headers|cookies|files)",
    r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)",
    r"req\.(?:query|body|params|headers|cookies)",
    r"\b(?:input|sys\.argv|os\.environ|fgets|scanf|read|recv)\s*\(",
)
_DEFAULT_SINK_PATTERNS: tuple[str, ...] = (
    r"\b(?:eval|exec|system|popen|shell_exec|passthru|proc_open|subprocess\.\w+)\s*\(",
    r"\b(?:pickle\.loads|yaml\.load|unserialize|deserialize|readObject)\s*\(",
    r"\b(?:strcpy|strcat|sprintf|gets|memcpy|format)\s*\(",
    r"\b(?:execute|executemany|query|rawQuery)\s*\(",
    r"\b(?:open|readFile|sendFile|include|require)(?:_once)?\s*\(",
)


def build_layered_binary_summary(
    file_info: str,
    checksec: str = "",
    key_functions: list[str] | None = None,
    string_hits: list[str] | None = None,
    *,
    max_chars: int = 2400,
) -> dict[str, Any]:
    """Build a bounded, layered static binary triage summary (L1 header -> L2 protections -> L3 symbols/strings)."""
    cap = max(256, int(max_chars))
    header = str(file_info or "").strip()
    protections = str(checksec or "").strip()
    funcs = [str(f).strip() for f in (key_functions or []) if str(f).strip()][:32]
    hits = [str(s).strip() for s in (string_hits or []) if str(s).strip()][:32]

    layers: dict[str, Any] = {
        "L1_file": header[:500],
        "L2_checksec": protections[:500],
        "L3_key_functions": funcs,
        "L4_string_hits": hits,
    }
    lines: list[str] = ["[L1: File]", header[:500]]
    if protections:
        lines.extend(["[L2: Checksec]", protections[:500]])
    if funcs:
        lines.append("[L3: Key Functions]")
        lines.extend(f"- {fn}" for fn in funcs)
    if hits:
        lines.append("[L4: String Hits]")
        lines.extend(f"- {sh}" for sh in hits)

    rendered = "\n".join(lines)
    truncated = False
    if len(rendered) > cap:
        rendered = rendered[: max(0, cap - 16)].rstrip() + "\n... [TRUNCATED]"
        truncated = True
    return {
        "summary": rendered,
        "layers": layers,
        "truncated": truncated,
        "char_count": len(rendered),
    }


def extract_source_to_sink_slices(
    source_code: str,
    *,
    source_patterns: list[str] | None = None,
    sink_patterns: list[str] | None = None,
    context_lines: int = 3,
    max_slices: int = 8,
) -> list[dict[str, Any]]:
    """Extract on-demand line-window slices around source/sink pattern hits without dumping whole repos."""
    text = str(source_code or "")
    if not text.strip() or max_slices <= 0:
        return []
    lines = text.splitlines()
    ctx = max(0, int(context_lines))
    src_pats = [
        re.compile(p, re.IGNORECASE)
        for p in (source_patterns if source_patterns is not None else _DEFAULT_SOURCE_PATTERNS)
    ]
    snk_pats = [
        re.compile(p, re.IGNORECASE)
        for p in (sink_patterns if sink_patterns is not None else _DEFAULT_SINK_PATTERNS)
    ]

    matches: list[tuple[int, str, str]] = []
    for idx, line in enumerate(lines):
        for pat in snk_pats:
            if pat.search(line):
                matches.append((idx, "sink", pat.pattern))
                break
        else:
            for pat in src_pats:
                if pat.search(line):
                    matches.append((idx, "source", pat.pattern))
                    break

    # Prioritize sinks first, then sources, while deduplicating overlapping windows
    matches.sort(key=lambda item: (0 if item[1] == "sink" else 1, item[0]))
    slices: list[dict[str, Any]] = []
    used_ranges: list[tuple[int, int]] = []
    for idx, kind, matched_pattern in matches:
        if len(slices) >= max_slices:
            break
        start = max(0, idx - ctx)
        end = min(len(lines), idx + ctx + 1)
        if any(not (end <= rs or start >= re_) for rs, re_ in used_ranges):
            continue
        used_ranges.append((start, end))
        snippet = "\n".join(
            f"{ln_no}: {lines[ln_no - 1]}" for ln_no in range(start + 1, end + 1)
        )
        slices.append(
            {
                "kind": kind,
                "line": idx + 1,
                "start_line": start + 1,
                "end_line": end,
                "pattern": matched_pattern,
                "snippet": snippet,
            }
        )
    slices.sort(key=lambda s: s["start_line"])
    return slices
