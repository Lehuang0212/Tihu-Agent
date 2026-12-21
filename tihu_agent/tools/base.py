"""Tool execution contracts, head/tail output truncation, and ordered registry."""

from __future__ import annotations

import asyncio
import contextvars
import copy
import hashlib
import json
import math
import os
import re
import signal
import subprocess
import sys
from abc import ABC, abstractmethod
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit
from uuid import uuid4
import weakref

from pydantic import BaseModel, Field, field_validator

_TOOL_SCOPE_VAR: contextvars.ContextVar[str] = contextvars.ContextVar(
    "tihu_tool_scope", default="__default__"
)


def get_active_tool_scope() -> str:
    """Return the coroutine-local active tool scope from ContextVar."""
    return _TOOL_SCOPE_VAR.get()


def parent_challenge_scope(scope: str) -> str | None:
    """Return parent `challenge_id::gen=N` scope from a worker sub-scope if applicable."""
    parts = scope.split("::")
    if len(parts) > 2:
        return f"{parts[0]}::{parts[1]}"
    return None


def resolve_scoped_url(raw_url: str, default_base_url: str | None) -> str:
    """Resolve a relative path or schemeless host:port against default_base_url when valid."""
    clean = str(raw_url or "").strip()
    if not clean or clean.startswith(("http://", "https://")) or not default_base_url:
        return clean
    base = str(default_base_url).strip()
    bp = urlsplit(base if "://" in base else f"http://{base}")
    if not bp.netloc:
        return clean
    scheme = bp.scheme or "http"
    origin = f"{scheme}://{bp.netloc}".rstrip("/")
    if re.match(
        r"^(?:\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?|localhost(?::\d+)?|[a-zA-Z0-9.-]+:\d+)(?:[/?#].*)?$",
        clean,
    ):
        return f"{scheme}://{clean}"
    if clean.startswith(("?", "/")):
        return f"{origin}{clean}"
    return f"{origin}/{clean}"


def set_active_tool_scope(scope: str) -> contextvars.Token[str]:
    """Bind the coroutine-local tool scope on ContextVar without mutating shared objects."""
    return _TOOL_SCOPE_VAR.set(scope)


@contextmanager
def scoped_tool_context(scope: str) -> Iterator[str]:
    """Context manager isolating stateful tool access strictly within the current coroutine."""
    token = _TOOL_SCOPE_VAR.set(scope)
    try:
        yield scope
    finally:
        _TOOL_SCOPE_VAR.reset(token)

MAX_TOOL_SUMMARY_CHARS = 3000
DEFAULT_TOOL_TIMEOUT_SEC = 30.0
MAX_TOOL_TIMEOUT_SEC = 120.0
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
UNTRUSTED_TARGET_TOOLS: frozenset[str] = frozenset(
    {
        "http_client",
        "batch_probe",
        "browser_inspect",
        "agent_prober",
        "callback_listener",
        "bash_exec",
        "python_exec",
        "binary_inspect",
        "code_inspect",
        "mock_probe",
    }
)
_UNTRUSTED_TAG_RE = re.compile(r"(?i)<(/?untrusted_target_data\b)")


def wrap_untrusted_tool_output(tool_name: str, text: str, *, nonce: str) -> str:
    """Wrap external target tool output in a nonce-fenced spotlighting envelope against prompt injection."""
    nonce_clean = str(nonce or "").strip()
    if tool_name not in UNTRUSTED_TARGET_TOOLS or not nonce_clean:
        return text
    sanitized = text.replace(nonce_clean, "[REDACTED_NONCE]")
    if len(nonce_clean) >= 8:
        sanitized = re.sub(re.escape(nonce_clean), "[REDACTED_NONCE]", sanitized, flags=re.IGNORECASE)
    sanitized = _UNTRUSTED_TAG_RE.sub(r"&lt;\1", sanitized)
    return f'<untrusted_target_data tool="{tool_name}" nonce="{nonce_clean}">\n{sanitized}\n</untrusted_target_data>'


def strip_ansi(text: str) -> str:
    """Remove terminal ANSI color/control sequences for cleaner token usage."""
    return _ANSI_ESCAPE_RE.sub("", text)


def _close_subprocess_transport(proc: asyncio.subprocess.Process | None) -> None:
    """Close underlying asyncio subprocess transport before event loop shutdown."""
    if proc is None:
        return
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        try:
            transport.close()
        except Exception:
            pass


async def terminate_process_tree(proc: asyncio.subprocess.Process) -> None:
    """Terminate a subprocess and its entire child process group across OSes."""
    if proc.returncode is not None:
        return
    if sys.platform == "win32":
        killer: asyncio.subprocess.Process | None = None
        try:
            killer = await asyncio.create_subprocess_exec(
                "taskkill",
                "/F",
                "/T",
                "/PID",
                str(proc.pid),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(killer.wait(), timeout=1.5)
        except Exception:
            if killer is not None and killer.returncode is None:
                try:
                    killer.kill()
                except ProcessLookupError:
                    pass
        finally:
            _close_subprocess_transport(killer)
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=3.0)
    except Exception:
        pass


_SENSITIVE_ENV_KEYS = frozenset(
    {
        "TIHU_LLM__API_KEY",
        "TIHU_LLM__FAST_API_KEY",
        "TIHU_LLM__PRO_API_KEY",
        "OPENAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "BENCHMARK_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    }
)
_MAX_SUBPROCESS_CAPTURE_BYTES = 4 * 1024 * 1024
MAX_CONCURRENT_SUBPROCESSES = 8
_LOOP_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)
_ACTIVE_PROCS_BY_SCOPE: dict[str, set[asyncio.subprocess.Process]] = {}


def _get_subprocess_semaphore(limit: int = MAX_CONCURRENT_SUBPROCESSES) -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _LOOP_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(max(1, int(limit)))
        _LOOP_SEMAPHORES[loop] = sem
    return sem


def active_subprocess_count(scope_prefix: str | None = None) -> int:
    """Return active subprocess count globally or matching a challenge/worker scope prefix."""
    if scope_prefix is None:
        return sum(len(procs) for procs in _ACTIVE_PROCS_BY_SCOPE.values())
    pref = f"{scope_prefix}::"
    return sum(
        len(procs)
        for s, procs in _ACTIVE_PROCS_BY_SCOPE.items()
        if s == scope_prefix or s.startswith(pref)
    )


async def terminate_scope_subprocesses(scope_prefix: str) -> int:
    """Terminate all active subprocess trees belonging to a challenge/worker scope."""
    pref = f"{scope_prefix}::"
    targets: list[asyncio.subprocess.Process] = []
    for scope_key in list(_ACTIVE_PROCS_BY_SCOPE.keys()):
        if scope_key == scope_prefix or scope_key.startswith(pref):
            targets.extend(list(_ACTIVE_PROCS_BY_SCOPE.pop(scope_key, set())))
    killed = 0
    for proc in targets:
        if proc.returncode is None:
            await terminate_process_tree(proc)
            killed += 1
    return killed


async def run_subprocess_safe(
    cmd: str | list[str],
    *,
    shell: bool = False,
    cwd: str | Path | None = None,
    env: dict[str, str] | None = None,
    timeout_sec: float = DEFAULT_TOOL_TIMEOUT_SEC,
    log_dir: Path | None = None,
    tool_name: str = "subprocess",
) -> ToolResult:
    """Execute a subprocess with clamped hard timeout, process pool cap, group kill, and truncation."""
    try:
        raw_t = float(timeout_sec)
        if math.isnan(raw_t):
            raise ValueError("timeout_sec cannot be NaN")
    except (ValueError, TypeError) as exc:
        raw_val = repr(timeout_sec)
        if len(raw_val) > 120:
            raw_val = raw_val[:117] + "..."
        summary, truncated, full_log = truncate_output(
            f"Tool '{tool_name}' received invalid timeout_sec={raw_val}: {exc}",
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=tool_name,
        )
        return ToolResult(
            ok=False,
            summary=summary,
            full_log_path=full_log,
            truncated=truncated,
            error="invalid_timeout",
        )
    timeout = max(0.1, min(raw_t, MAX_TOOL_TIMEOUT_SEC))
    merged_env = {k: v for k, v in os.environ.items() if k not in _SENSITIVE_ENV_KEYS}
    if env:
        merged_env.update({str(k): str(v) for k, v in env.items()})

    spawn_kwargs: dict[str, Any] = {
        "stdin": asyncio.subprocess.DEVNULL,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
        "cwd": str(cwd) if cwd else None,
        "env": merged_env,
    }
    if sys.platform == "win32":
        spawn_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        spawn_kwargs["start_new_session"] = True

    scope_key = get_active_tool_scope()
    sem = _get_subprocess_semaphore()
    async with sem:
        if shell:
            proc = await asyncio.create_subprocess_shell(str(cmd), **spawn_kwargs)
        else:
            if isinstance(cmd, str):
                raise ValueError("cmd must be a list[str] when shell=False")
            proc = await asyncio.create_subprocess_exec(*cmd, **spawn_kwargs)

        _ACTIVE_PROCS_BY_SCOPE.setdefault(scope_key, set()).add(proc)
        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        cap_state: dict[str, Any] = {"total": 0, "capped": False}
        cap_event = asyncio.Event()

        async def _drain_stream(
            stream: asyncio.StreamReader | None,
            sink: list[bytes],
        ) -> None:
            if stream is None:
                return
            while True:
                chunk = await stream.read(65536)
                if not chunk:
                    break
                rem = _MAX_SUBPROCESS_CAPTURE_BYTES - int(cap_state["total"])
                if rem <= 0:
                    cap_state["capped"] = True
                    cap_event.set()
                    break
                if len(chunk) > rem:
                    sink.append(chunk[:rem])
                    cap_state["total"] = _MAX_SUBPROCESS_CAPTURE_BYTES
                    cap_state["capped"] = True
                    cap_event.set()
                    break
                sink.append(chunk)
                cap_state["total"] = int(cap_state["total"]) + len(chunk)

        stdout_task = asyncio.create_task(_drain_stream(proc.stdout, out_chunks))
        stderr_task = asyncio.create_task(_drain_stream(proc.stderr, err_chunks))
        wait_task = asyncio.create_task(proc.wait())

        async def _collect_with_cap() -> None:
            all_done = asyncio.gather(stdout_task, stderr_task, wait_task)
            cap_task = asyncio.create_task(cap_event.wait())
            try:
                done, _ = await asyncio.wait(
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

    stdout = strip_ansi(b"".join(out_chunks).decode("utf-8", errors="replace"))
    stderr = strip_ansi(b"".join(err_chunks).decode("utf-8", errors="replace"))
    combined = f"exit_code={proc.returncode}\n"
    if stdout:
        combined += f"[stdout]\n{stdout}\n"
    if stderr:
        combined += f"[stderr]\n{stderr}\n"
    if cap_state["capped"]:
        combined += "... [SUBPROCESS_OUTPUT_CAPPED]\n"

    # Diagnostic annotations: never leave ambiguous empty/vague outputs (error type + exit code + next-step hint).
    diag_lines: list[str] = []
    err_text_l = stderr.lower()
    if proc.returncode != 0:
        if not stdout and not stderr:
            diag_lines.append(
                f"[诊断] 退出码={proc.returncode} 且无任何输出：命令可能不存在/被权限拦截/静默失败；"
                f"先 `which <命令>` 或 `bash_exec command -v <命令>` 确认可用性。"
            )
        elif not stdout and stderr:
            diag_lines.append(
                f"[诊断] stdout 为空但 stderr 有信息（退出码={proc.returncode}），失败原因以 stderr 为准。"
            )
    if proc.returncode == 0 and not stdout and not stderr and not cap_state["capped"]:
        diag_lines.append("[诊断] 命令成功退出（exit_code=0）但无任何输出：考虑加 -v/-vV 或检查命令是否真的写出了结果。")
    if "connection refused" in err_text_l or "connectionreseterror" in err_text_l or "err_connection_refused" in err_text_l:
        diag_lines.append(
            "[诊断] 连接被拒：目标端口未监听或被防火墙拦截，先 nmap -sV -Pn 确认端口再重试。"
        )
    if stdout.count("\ufffd") > 32:
        diag_lines.append(
            "[诊断] stdout 含大量非 UTF-8 字节（二进制输出已被替换符降级）；"
            "如需精确字节请改用 python_exec 以 base64/hexdump 读取后再处理。"
        )
    if diag_lines:
        combined += "\n" + "\n".join(diag_lines)

    summary, truncated, full_log_path = truncate_output(
        combined.strip(),
        max_chars=MAX_TOOL_SUMMARY_CHARS,
        log_dir=log_dir,
        tool_name=tool_name,
    )
    ok = proc.returncode == 0 and not cap_state["capped"]
    err = None if ok else ("output_capped" if cap_state["capped"] else f"exit_code={proc.returncode}")
    return ToolResult(
        ok=ok,
        summary=summary,
        full_log_path=full_log_path,
        truncated=truncated,
        error=err,
    )


def truncate_output(
    raw_text: str,
    *,
    max_chars: int = MAX_TOOL_SUMMARY_CHARS,
    log_dir: Path | None = None,
    tool_name: str = "tool",
) -> tuple[str, bool, str | None]:
    """Truncate output via head+tail preservation and persist full raw text when needed.

    Strictly guarantees len(summary) <= max_chars.
    """
    if len(raw_text) <= max_chars:
        return raw_text, False, None

    full_log_path: str | None = None
    if log_dir is not None:
        log_dir_path = Path(log_dir)
        log_dir_path.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        file_path = log_dir_path / f"{tool_name}_{stamp}_{uuid4().hex[:8]}.log"
        file_path.write_text(raw_text, encoding="utf-8")
        full_log_path = str(file_path)

    omitted = len(raw_text) - max_chars
    marker = (
        f"\n... [TRUNCATED {omitted}+ chars; full_log_path={full_log_path or 'N/A'}] ...\n"
    )
    if len(marker) >= max_chars:
        return raw_text[:max_chars], True, full_log_path

    remaining = max_chars - len(marker)
    head_len = int(remaining * 0.65)
    tail_len = remaining - head_len
    summary = raw_text[:head_len] + marker + (raw_text[-tail_len:] if tail_len > 0 else "")
    if len(summary) > max_chars:
        summary = summary[:max_chars]
    return summary, True, full_log_path


class ToolResult(BaseModel):
    """Locked output contract for all Tihu-Agent tools (Global-Plan Chapter 5.1)."""

    ok: bool
    summary: str
    full_log_path: str | None = None
    truncated: bool = False
    error: str | None = None

    @field_validator("summary")
    @classmethod
    def _enforce_max_summary_len(cls, value: str) -> str:
        if len(value) > MAX_TOOL_SUMMARY_CHARS:
            raise ValueError(
                f"ToolResult.summary exceeds {MAX_TOOL_SUMMARY_CHARS} chars ({len(value)}); "
                "use truncate_output() before returning."
            )
        return value


class BaseTool(ABC):
    """Abstract base class for all tools executed by the SolverLoop."""

    name: str
    description: str
    parameters_schema: dict[str, Any]
    default_timeout_sec: float = DEFAULT_TOOL_TIMEOUT_SEC

    def to_openai_schema(self) -> dict[str, Any]:
        """Return deterministic OpenAI tool schema for Prefix Caching stability."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters_schema,
            },
        }

    @abstractmethod
    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        """Execute tool logic and return a compliant ToolResult."""

    async def safe_execute(
        self,
        *,
        log_dir: Path | None = None,
        timeout_sec: float | None = None,
        **kwargs: Any,
    ) -> ToolResult:
        """Run execute() with clamped hard timeout and automatic summary truncation."""
        clamped_timeout = max(0.1, min(float(self.default_timeout_sec), MAX_TOOL_TIMEOUT_SEC))
        try:
            try:
                requested = self.default_timeout_sec if timeout_sec is None else float(timeout_sec)
                if math.isnan(requested):
                    raise ValueError("timeout_sec cannot be NaN")
            except (ValueError, TypeError) as exc:
                raw_val = repr(timeout_sec)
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
            clamped_timeout = max(0.1, min(requested, MAX_TOOL_TIMEOUT_SEC))
            result = await asyncio.wait_for(
                self.execute(log_dir=log_dir, timeout_sec=clamped_timeout, **kwargs),
                timeout=clamped_timeout + 8.0,
            )
        except asyncio.TimeoutError:
            return ToolResult(
                ok=False,
                summary=f"Tool '{self.name}' timed out after {clamped_timeout:.1f}s.",
                error="timeout",
            )
        except Exception as exc:
            err_msg = f"Tool '{self.name}' failed: {type(exc).__name__}: {exc}"
            summary, truncated, full_log = truncate_output(
                err_msg, max_chars=MAX_TOOL_SUMMARY_CHARS, log_dir=log_dir, tool_name=self.name
            )
            return ToolResult(
                ok=False,
                summary=summary,
                full_log_path=full_log,
                truncated=truncated,
                error=f"{type(exc).__name__}: {exc}",
            )

        if len(result.summary) > MAX_TOOL_SUMMARY_CHARS:
            summary, truncated, full_log = truncate_output(
                result.summary,
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(
                ok=result.ok,
                summary=summary,
                full_log_path=result.full_log_path or full_log,
                truncated=True,
                error=result.error,
            )
        return result


class ToolRegistry:
    """Ordered registry guaranteeing identical tools[...] schema ordering across turns."""

    def __init__(self, tools: list[BaseTool] | None = None) -> None:
        self._tools: list[BaseTool] = []
        self._by_name: dict[str, BaseTool] = {}
        self._frozen_schemas: list[dict[str, Any]] | None = None
        self.schema_fingerprint: str | None = None
        if tools:
            for tool in tools:
                self.register(tool)

    def register(self, tool: BaseTool) -> None:
        if self._frozen_schemas is not None:
            raise RuntimeError("Cannot register tools after schemas are frozen for Prefix Caching.")
        if tool.name in self._by_name:
            raise ValueError(f"Duplicate tool registration: {tool.name}")
        self._tools.append(tool)
        self._by_name[tool.name] = tool

    @staticmethod
    def _compute_fingerprint(schemas: list[dict[str, Any]]) -> str:
        serialized = json.dumps(schemas, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def freeze_schemas(self) -> list[dict[str, Any]]:
        """Lock and cache deep-copied OpenAI tool definitions + SHA-256 fingerprint."""
        if self._frozen_schemas is None:
            self._frozen_schemas = copy.deepcopy([tool.to_openai_schema() for tool in self._tools])
            self.schema_fingerprint = self._compute_fingerprint(self._frozen_schemas)
        return self._frozen_schemas

    def verify_frozen_integrity(self) -> bool:
        """Verify frozen tool definitions still match their initial SHA-256 fingerprint."""
        if self._frozen_schemas is None or self.schema_fingerprint is None:
            return False
        return self._compute_fingerprint(self._frozen_schemas) == self.schema_fingerprint

    def get(self, name: str) -> BaseTool | None:
        return self._by_name.get(name)

    def list_names(self) -> list[str]:
        return [tool.name for tool in self._tools]

    def openai_schemas(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.freeze_schemas())
