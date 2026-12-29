"""Tool execution contracts, head/tail output truncation, and ordered registry."""

from __future__ import annotations

import asyncio
import base64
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
import time
from abc import ABC, abstractmethod
from collections import deque
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterator, Literal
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


def resolve_tool_scope_challenge_and_gen(scope: str | None = None) -> tuple[str, int | None]:
    """Parse `<cid>::gen=<N>...` tool scope into `(challenge_id, generation)`.

    Returns `("", None)` for empty or `"__default__"` scopes.
    """
    raw = str(scope if scope is not None else get_active_tool_scope() or "").strip()
    if not raw or raw == "__default__":
        return "", None
    parts = raw.split("::")
    cid = parts[0].strip()
    gen: int | None = None
    for part in parts[1:]:
        m = re.fullmatch(r"gen=(\d+)", part.strip())
        if m:
            gen = int(m.group(1))
            break
    return cid, gen


def scrub_tool_output_with_broker(
    text: str,
    broker: Any,
    challenge_id: str | None = None,
) -> str:
    """Safely scrub registered secrets from tool output using duck-typed Broker."""
    if not text or broker is None:
        return text
    scrubber = getattr(broker, "scrub_secrets", None)
    if not callable(scrubber):
        return text
    try:
        return str(scrubber(text, challenge_id=challenge_id))
    except Exception:
        return text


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
        "TIHU_CRED_SECRET",
        "SSHPASS",
        "FTP_PASS",
        "MYSQL_PWD",
        "PGPASSWORD",
        "TIHU_AUTH_TOKEN",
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
    """Terminate all active subprocess trees and background jobs belonging to a challenge/worker scope."""
    killed = 0
    reg = globals().get("SHARED_ASYNC_JOB_REGISTRY")
    if reg is not None and hasattr(reg, "cleanup_scope"):
        try:
            killed += int(await reg.cleanup_scope(scope_prefix))
        except Exception:
            pass
    pref = f"{scope_prefix}::"
    targets: list[asyncio.subprocess.Process] = []
    for scope_key in list(_ACTIVE_PROCS_BY_SCOPE.keys()):
        if scope_key == scope_prefix or scope_key.startswith(pref):
            targets.extend(list(_ACTIVE_PROCS_BY_SCOPE.pop(scope_key, set())))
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


# ---------------------------------------------------------------------------
# M2: Shared cross-tool PollStreakGuard (bash_exec + python_exec)
# ---------------------------------------------------------------------------

SLEEP_POLL_LOOP_ERROR = "sleep_poll_loop_blocked"
SLEEP_POLL_LOOP_BLOCKED_SUMMARY = (
    "[BLOCKED: 检测到重复长 sleep 轮询空等] "
    "请立即核查当前代际目标存活、终止旧后台任务并切换到非爆破/配置/代码面路径"
)

_SHELL_SLEEP_SEC_RE = re.compile(r"\bsleep\s+(\d+(?:\.\d+)?)\b", re.IGNORECASE)
_SHELL_POLL_LOOP_SLEEP_RE = re.compile(
    r"\b(?:while|for)\b[\s\S]{0,400}?\bsleep\s+(\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
_SHELL_BOUNDED_LOOP_RE = re.compile(
    r"(?:\bfor\s+\w+\s+in\s+(?:\{1\.\.[1-5]\}|\$\(\s*seq\s+(?:1\s+)?[1-5]\s*\)|(?:\d+\s+){0,4}\d+(?=\s*;|\s+do\b))"
    r"|\bfor\s*\(\(\s*\w+\s*=\s*0\s*;\s*\w+\s*<\s*[1-5]\s*;"
    r"|\bwhile\b[^\n;]*-(?:lt|le)\s+[1-5]\b)",
    re.IGNORECASE,
)

_PY_SLEEP_CALL_RE = re.compile(
    r"\b(?:(?:time|asyncio)\s*\.\s*sleep|sleep)\s*\(\s*(\d+(?:\.\d+)?)\s*\)"
)
_PY_WHILE_LOOP_RE = re.compile(
    r"\bwhile\b[^\n:]*:[\s\S]{0,500}?\b(?:(?:time|asyncio)\s*\.\s*sleep|sleep)\s*\(\s*(\d+(?:\.\d+)?)\s*\)"
)
_PY_WHILE_TRUE_RE = re.compile(
    r"\bwhile\s+(?:True|1)\s*:[\s\S]{0,500}?\b(?:(?:time|asyncio)\s*\.\s*sleep|sleep)\s*\(\s*(\d+(?:\.\d+)?)\s*\)"
)
_PY_BOUNDED_LOOP_RE = re.compile(
    r"\bfor\s+\w+\s+in\s+range\s*\(\s*[1-5]\s*\)"
)


class PollStreakGuard:
    """Per-challenge polling streak guard shared across bash_exec and python_exec."""

    def __init__(self, max_scopes: int = 64) -> None:
        self._max_scopes = max(8, int(max_scopes))
        self._state: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _normalize_scope(scope: str | None) -> str:
        raw = scope if scope is not None else get_active_tool_scope()
        norm = str(raw or "").strip()
        if not norm:
            return "__default__"
        parent = parent_challenge_scope(norm)
        return parent or norm

    def _get_bucket(self, scope: str | None) -> dict[str, Any]:
        key = self._normalize_scope(scope)
        bucket = self._state.get(key)
        if bucket is None:
            if len(self._state) >= self._max_scopes:
                oldest = next(iter(self._state))
                self._state.pop(oldest, None)
            bucket = {
                "long_sleep_streak": 0,
                "no_progress_streak": 0,
                "last_sleep_sec": 0.0,
                "last_output_sig": "",
            }
            self._state[key] = bucket
        return bucket

    @staticmethod
    def _max_float(matches: list[str]) -> float:
        vals: list[float] = []
        for m in matches:
            try:
                vals.append(float(m))
            except ValueError:
                continue
        return max(vals) if vals else 0.0

    def _evaluate_common(
        self,
        *,
        scope: str | None,
        cur_sleep: float,
        has_loop_sleep: bool,
        is_bounded_loop: bool,
        source_label: str,
    ) -> tuple[bool, bool, str]:
        bucket = self._get_bucket(scope)
        prev_sleep = float(bucket["last_sleep_sec"])
        long_streak = int(bucket["long_sleep_streak"])
        no_prog_streak = int(bucket["no_progress_streak"])

        consecutive_long_ge25 = cur_sleep >= 25.0 and (long_streak >= 1 or prev_sleep >= 25.0)
        unbounded_loop_block = has_loop_sleep and (not is_bounded_loop or no_prog_streak >= 2)
        if consecutive_long_ge25:
            return True, False, f"{source_label}:consecutive_long_sleep"
        if unbounded_loop_block:
            return True, False, f"{source_label}:unbounded_loop_sleep"

        consecutive_soft_warn = cur_sleep >= 20.0 and prev_sleep >= 20.0
        warn_only = consecutive_soft_warn or has_loop_sleep

        if cur_sleep < 20.0 and not has_loop_sleep:
            bucket["long_sleep_streak"] = 0
            bucket["no_progress_streak"] = 0
            bucket["last_sleep_sec"] = 0.0
            bucket["last_output_sig"] = ""
            return False, False, ""

        bucket["last_sleep_sec"] = cur_sleep
        if cur_sleep >= 25.0 or has_loop_sleep:
            bucket["long_sleep_streak"] = long_streak + 1
        reason = (
            f"{source_label}:consecutive_sleep_warn"
            if consecutive_soft_warn
            else (f"{source_label}:bounded_loop_sleep_warn" if has_loop_sleep else "")
        )
        return False, warn_only, reason

    def evaluate_shell(
        self, command: str, *, scope: str | None = None
    ) -> tuple[bool, bool, str]:
        """Evaluate a shell command. Returns (blocked, warn_only, reason)."""
        cur_sleep = self._max_float(_SHELL_SLEEP_SEC_RE.findall(command))
        has_loop_sleep = any(
            float(m) >= 15.0 for m in _SHELL_POLL_LOOP_SLEEP_RE.findall(command) if m
        )
        is_bounded_loop = bool(_SHELL_BOUNDED_LOOP_RE.search(command)) if has_loop_sleep else False
        return self._evaluate_common(
            scope=scope,
            cur_sleep=cur_sleep,
            has_loop_sleep=has_loop_sleep,
            is_bounded_loop=is_bounded_loop,
            source_label="shell",
        )

    def evaluate_python(
        self, code: str, *, scope: str | None = None
    ) -> tuple[bool, bool, str]:
        """Evaluate a Python snippet. Returns (blocked, warn_only, reason)."""
        cur_sleep, has_loop_sleep, is_bounded_loop = self._inspect_python_sleep(code)
        return self._evaluate_common(
            scope=scope,
            cur_sleep=cur_sleep,
            has_loop_sleep=has_loop_sleep,
            is_bounded_loop=is_bounded_loop,
            source_label="python",
        )

    def _inspect_python_sleep(self, code: str) -> tuple[float, bool, bool]:
        has_sleep_import = bool(
            re.search(r"\b(?:time|asyncio)\s*\.\s*sleep\b|\bfrom\s+(?:time|asyncio)\s+import\s+[^\n]*\bsleep\b", code)
        )
        if not has_sleep_import:
            return 0.0, False, False
        cur_sleep = self._max_float(_PY_SLEEP_CALL_RE.findall(code))
        loop_matches = _PY_WHILE_TRUE_RE.findall(code) + _PY_WHILE_LOOP_RE.findall(code)
        has_loop_sleep = any(float(m) >= 15.0 for m in loop_matches if m)
        is_bounded_loop = (
            bool(_PY_BOUNDED_LOOP_RE.search(code))
            and not any(float(m) >= 15.0 for m in _PY_WHILE_TRUE_RE.findall(code) if m)
            if has_loop_sleep
            else False
        )
        return cur_sleep, has_loop_sleep, is_bounded_loop

    def is_python_poll(self, code: str) -> bool:
        """Return True iff the Python snippet contains a long sleep (>=20s) or loop sleep (>=15s)."""
        cur_sleep, has_loop_sleep, _ = self._inspect_python_sleep(code)
        return cur_sleep >= 20.0 or has_loop_sleep

    def record_outcome(
        self, output_sig: str, *, was_poll: bool, scope: str | None = None
    ) -> None:
        """Record execution outcome signature to reset streak on real progress."""
        bucket = self._get_bucket(scope)
        if not was_poll:
            bucket["long_sleep_streak"] = 0
            bucket["no_progress_streak"] = 0
            bucket["last_sleep_sec"] = 0.0
            bucket["last_output_sig"] = ""
            return
        sig = str(output_sig or "").strip()
        prev_sig = str(bucket.get("last_output_sig") or "")
        if prev_sig and sig and sig != prev_sig:
            bucket["long_sleep_streak"] = 0
            bucket["no_progress_streak"] = 0
        else:
            bucket["no_progress_streak"] = int(bucket["no_progress_streak"]) + 1
        if sig:
            bucket["last_output_sig"] = sig

    def reset(self, scope: str | None = None) -> None:
        """Reset poll streak state for one normalized scope or all scopes."""
        if scope is None:
            self._state.clear()
        else:
            self._state.pop(self._normalize_scope(scope), None)


SHARED_POLL_STREAK_GUARD = PollStreakGuard()


def reset_poll_streak(scope: str | None = None) -> None:
    """Reset the shared cross-tool polling streak guard for a scope or globally."""
    SHARED_POLL_STREAK_GUARD.reset(scope)


# ---------------------------------------------------------------------------
# M2: HackSynth high-SNR long output summarizer
# ---------------------------------------------------------------------------

_HIGH_SNR_LINE_RE = re.compile(
    r"(?i)(?:\bhttp/\d\.\d\s+\d{3}\b|\bstatus(?:_code)?\s*[=:]\s*\d{3}\b|https?://[^\s\"']+|"
    r"\b(?:error|exception|traceback|fatal|failed|denied|forbidden|unauthorized|warning|flag\{)\b|"
    r"^\s*[\[{].*[\]}]\s*$|^\s*(?:set-cookie|location|content-type|www-authenticate|server|x-[\w-]+)\s*:)",
)


def summarize_long_output(
    raw_text: str,
    *,
    max_chars: int = MAX_TOOL_SUMMARY_CHARS,
    log_dir: Path | None = None,
    tool_name: str = "tool",
) -> tuple[str, bool, str | None]:
    """Summarize long tool output while preserving high-SNR lines, head, and tail.

    Respects the 4MB capture cap, optionally persists the capped full text to `log_dir`,
    and strictly guarantees len(summary) <= max_chars.
    """
    text = str(raw_text or "")
    raw_bytes = text.encode("utf-8", errors="replace")
    if len(raw_bytes) > _MAX_SUBPROCESS_CAPTURE_BYTES:
        text = raw_bytes[:_MAX_SUBPROCESS_CAPTURE_BYTES].decode("utf-8", errors="ignore")

    if len(text) <= max_chars:
        return text, False, None

    full_log_path: str | None = None
    if log_dir is not None:
        log_dir_path = Path(log_dir)
        log_dir_path.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        file_path = log_dir_path / f"{tool_name}_{stamp}_{uuid4().hex[:8]}.log"
        file_path.write_text(text, encoding="utf-8")
        full_log_path = str(file_path)

    lines = text.splitlines()
    if len(lines) <= 12:
        return truncate_output(text, max_chars=max_chars, log_dir=None, tool_name=tool_name)[0], True, full_log_path

    head_lines = lines[:5]
    tail_lines = lines[-5:]
    middle_lines = lines[5:-5]
    snr_lines: list[str] = []
    seen_snr: set[str] = set()
    for ln in middle_lines:
        stripped = ln.strip()
        if not stripped or stripped in seen_snr:
            continue
        if _HIGH_SNR_LINE_RE.search(stripped):
            seen_snr.add(stripped)
            snr_lines.append(stripped[:220])
            if len(snr_lines) >= 20:
                break

    omitted = max(0, len(text) - max_chars)
    marker = f"... [SUMMARIZED {omitted}+ chars; full_log_path={full_log_path or 'N/A'}] ..."
    sections = [*head_lines, marker]
    if snr_lines:
        sections.append("[high-snr highlights]")
        sections.extend(snr_lines)
        sections.append("[tail]")
    sections.extend(tail_lines)
    combined = "\n".join(sections)
    if len(combined) > max_chars:
        # Fallback cleanly to head+tail within max_chars preserving SNR marker
        summary, _, _ = truncate_output(combined, max_chars=max_chars, log_dir=None, tool_name=tool_name)
        return summary, True, full_log_path
    return combined, True, full_log_path


# ---------------------------------------------------------------------------
# M2: AsyncJobRecord & AsyncJobRegistry
# ---------------------------------------------------------------------------


class AsyncJobRecord(BaseModel):
    """Lifecycle snapshot of a managed background subprocess job."""

    job_id: str
    proc_uri: str
    scope: str
    command: str
    status: Literal["running", "completed", "failed", "killed", "timeout"] = "running"
    exit_code: int | None = None
    tail_digest: str = ""
    log_path: str | None = None
    started_at: float
    finished_at: float | None = None


_BG_BASIC_AUTH_RE = re.compile(
    r"(?i)\b(?:proxy-)?authorization\s*[:=]\s*basic\s+[A-Za-z0-9+/=_\-]{4,}"
)
_BG_SECRET_LEAK_RE = re.compile(
    r"(?i)(?:bearer\s+(?!\[REDACTED)[A-Za-z0-9._\-]{8,}|(?:benchmark_token|auth_token|api_key|secret)\s*[:=]\s*(?!\[REDACTED)[^\s,;\"']+)"
)
_BG_CRED_ENV_SECRET_KEYS: tuple[str, ...] = (
    "TIHU_CRED_SECRET",
    "SSHPASS",
    "FTP_PASS",
    "MYSQL_PWD",
    "PGPASSWORD",
    "TIHU_AUTH_TOKEN",
)


def _scrub_bg_env_secrets_fallback(text: str, env: dict[str, str] | None) -> str:
    """Defense-in-depth scrubbing for background job logs/digests using injected env secrets + regex."""
    out = str(text or "")
    if not out:
        return ""
    out = _BG_BASIC_AUTH_RE.sub("[REDACTED_BASIC_AUTH]", out)
    if env:
        cred_ref = str(env.get("TIHU_CRED_REF") or "").strip()
        cred_user = str(env.get("TIHU_CRED_USER") or "")
        cred_id = cred_ref[len("cred://"):] if cred_ref.startswith("cred://") else "bg"
        secrets_seen: list[str] = []
        for k in _BG_CRED_ENV_SECRET_KEYS:
            val = str(env.get(k) or "")
            if val and val not in secrets_seen:
                secrets_seen.append(val)
        secrets_seen.sort(key=len, reverse=True)
        for sec in secrets_seen:
            pair_b64 = base64.b64encode(f"{cred_user}:{sec}".encode("utf-8")).decode("ascii")
            for b64_tok in dict.fromkeys(
                [
                    pair_b64,
                    pair_b64.rstrip("="),
                    *(
                        [
                            base64.b64encode(sec.encode("utf-8")).decode("ascii"),
                            base64.b64encode(sec.encode("utf-8")).decode("ascii").rstrip("="),
                        ]
                        if len(sec) >= 4
                        else []
                    ),
                ]
            ):
                if len(b64_tok) >= 4 and b64_tok in out:
                    out = out.replace(b64_tok, f"[REDACTED_CRED_B64:{cred_id}]")
            if len(sec) >= 4:
                if sec in out:
                    out = out.replace(sec, cred_ref or "[REDACTED]")
            else:
                esc_s = re.escape(sec)
                out = re.sub(
                    rf"(?i)(\b[A-Za-z0-9_.\-]*(?:password|passwd|pass|pwd|secret|token|auth|key|"
                    rf"sshpass|ftp_pass|mysql_pwd|pgpassword|tihu_cred_secret)[A-Za-z0-9_.\-]*\s*[:=]\s*['\"]?)"
                    rf"{esc_s}(?=['\"\s,;\)\]\}}\r\n]|$)",
                    r"\1[REDACTED_SHORT_SECRET]",
                    out,
                )
                out = re.sub(
                    rf"(://[^:\s/@\"']+:){esc_s}(?=@)",
                    r"\1[REDACTED_SHORT_SECRET]",
                    out,
                )
                if cred_user:
                    out = re.sub(
                        rf"({re.escape(cred_user)}:){esc_s}(?=[@\s'\",;\)\]\}}\r\n]|$)",
                        r"\1[REDACTED_SHORT_SECRET]",
                        out,
                    )
                out = re.sub(
                    rf"(?i)(\b(?:proxy-)?authorization\s*[:=]\s*(?:[A-Za-z0-9_.\-]+\s+)?){esc_s}(?=['\"\s,;\r\n]|$)",
                    r"\1[REDACTED_SHORT_SECRET]",
                    out,
                )
    return _BG_SECRET_LEAK_RE.sub("[REDACTED]", out)


class AsyncJobRegistry:
    """Async background subprocess registry with completion inbox and zero-leak cleanup."""

    def __init__(self, max_inbox_per_scope: int = 64) -> None:
        self._jobs: dict[str, AsyncJobRecord] = {}
        self._uri_to_id: dict[str, str] = {}
        self._procs: dict[str, asyncio.subprocess.Process] = {}
        self._watchers: dict[str, asyncio.Task[None]] = {}
        self._inbox: dict[str, deque[dict[str, Any]]] = {}
        self._max_inbox = max(8, int(max_inbox_per_scope))
        self._scope_scrubbers: dict[str, Callable[[str], str]] = {}
        self._default_scrubber: Callable[[str], str] | None = None

    def register_scrubber(
        self,
        scrubber: Callable[[str], str] | None,
        *,
        scope: str | None = None,
    ) -> None:
        """Register an optional secret scrubber callback for a challenge/scope or default fallback (F-03)."""
        if scope is None:
            self._default_scrubber = scrubber
            return
        key = str(scope or "").strip()
        if not key:
            return
        if scrubber is None:
            self._scope_scrubbers.pop(key, None)
        else:
            self._scope_scrubbers[key] = scrubber

    def _resolve_scope_scrubber(self, scope_key: str) -> Callable[[str], str] | None:
        fn = self._scope_scrubbers.get(scope_key)
        if fn is not None:
            return fn
        cid, _ = resolve_tool_scope_challenge_and_gen(scope_key)
        if cid and cid in self._scope_scrubbers:
            return self._scope_scrubbers[cid]
        return self._default_scrubber

    @staticmethod
    def _normalize_scope(scope: str | None) -> str:
        raw = scope if scope is not None else get_active_tool_scope()
        return str(raw or "").strip() or "__default__"

    def _resolve_id(self, job_id_or_uri: str) -> str | None:
        key = str(job_id_or_uri or "").strip()
        if key in self._jobs:
            return key
        return self._uri_to_id.get(key)

    async def start_job(
        self,
        cmd: str | list[str],
        *,
        shell: bool = False,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: float = MAX_TOOL_TIMEOUT_SEC,
        scope: str | None = None,
        log_dir: Path | None = None,
        on_complete: Callable[[AsyncJobRecord], Awaitable[None] | None] | None = None,
        scrubber: Callable[[str], str] | None = None,
    ) -> AsyncJobRecord:
        """Spawn a background subprocess, watch it to exit, and enqueue a completion digest."""
        scope_key = self._normalize_scope(scope)
        job_id = f"job_{uuid4().hex[:10]}"
        proc_uri = f"proc://{job_id}"
        timeout = max(0.1, min(float(timeout_sec), MAX_TOOL_TIMEOUT_SEC))
        merged_env = {k: v for k, v in os.environ.items() if k not in _SENSITIVE_ENV_KEYS}
        if env:
            merged_env.update({str(k): str(v) for k, v in env.items()})
        captured_env_for_scrub = dict(env) if env else None

        def _scrub_output(text: str) -> str:
            cleaned = str(text or "")
            if not cleaned:
                return ""
            if scrubber is not None:
                try:
                    cleaned = str(scrubber(cleaned))
                except Exception:
                    pass
            scope_fn = self._resolve_scope_scrubber(scope_key)
            if scope_fn is not None and scope_fn is not scrubber:
                try:
                    cleaned = str(scope_fn(cleaned))
                except Exception:
                    pass
            return _scrub_bg_env_secrets_fallback(cleaned, captured_env_for_scrub)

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

        cmd_str = str(cmd) if shell else " ".join(str(x) for x in cmd)
        if shell:
            proc = await asyncio.create_subprocess_shell(str(cmd), **spawn_kwargs)
        else:
            if isinstance(cmd, str):
                raise ValueError("cmd must be a list[str] when shell=False")
            proc = await asyncio.create_subprocess_exec(*cmd, **spawn_kwargs)

        record = AsyncJobRecord(
            job_id=job_id,
            proc_uri=proc_uri,
            scope=scope_key,
            command=cmd_str,
            status="running",
            started_at=time.time(),
        )
        self._jobs[job_id] = record
        self._uri_to_id[proc_uri] = job_id
        self._procs[job_id] = proc
        _ACTIVE_PROCS_BY_SCOPE.setdefault(scope_key, set()).add(proc)

        async def _watch() -> None:
            chunks: list[bytes] = []
            total_bytes = 0
            capped = False

            async def _drain(stream: asyncio.StreamReader | None) -> None:
                nonlocal total_bytes, capped
                if stream is None:
                    return
                while True:
                    data = await stream.read(65536)
                    if not data:
                        break
                    rem = _MAX_SUBPROCESS_CAPTURE_BYTES - total_bytes
                    if rem <= 0:
                        capped = True
                        break
                    if len(data) > rem:
                        chunks.append(data[:rem])
                        total_bytes = _MAX_SUBPROCESS_CAPTURE_BYTES
                        capped = True
                        break
                    chunks.append(data)
                    total_bytes += len(data)

            out_task = asyncio.create_task(_drain(proc.stdout))
            err_task = asyncio.create_task(_drain(proc.stderr))
            wait_task = asyncio.create_task(proc.wait())
            try:
                await asyncio.wait_for(
                    asyncio.gather(out_task, err_task, wait_task), timeout=timeout
                )
                record.exit_code = proc.returncode
                if record.status == "running":
                    record.status = "completed" if proc.returncode == 0 else "failed"
            except asyncio.TimeoutError:
                await terminate_process_tree(proc)
                record.exit_code = proc.returncode
                if record.status == "running":
                    record.status = "timeout"
            except asyncio.CancelledError:
                if proc.returncode is None:
                    await terminate_process_tree(proc)
                record.exit_code = proc.returncode
                if record.status == "running":
                    record.status = "killed"
                raise
            finally:
                for t in (out_task, err_task, wait_task):
                    if not t.done():
                        t.cancel()
                await asyncio.gather(out_task, err_task, wait_task, return_exceptions=True)
                _close_subprocess_transport(proc)
                procs = _ACTIVE_PROCS_BY_SCOPE.get(scope_key)
                if procs is not None:
                    procs.discard(proc)
                    if not procs:
                        _ACTIVE_PROCS_BY_SCOPE.pop(scope_key, None)
                self._procs.pop(job_id, None)
                raw_text = strip_ansi(b"".join(chunks).decode("utf-8", errors="replace"))
                if capped:
                    raw_text += "\n... [SUBPROCESS_OUTPUT_CAPPED]"
                if raw_text:
                    raw_text = _scrub_output(raw_text)
                    summary_txt, _, log_path = summarize_long_output(
                        raw_text,
                        max_chars=min(800, MAX_TOOL_SUMMARY_CHARS),
                        log_dir=log_dir,
                        tool_name=f"job_{job_id}",
                    )
                    record.tail_digest = _scrub_output(summary_txt)
                    record.log_path = log_path
                record.finished_at = time.time()
                digest = {
                    "job_id": record.job_id,
                    "proc_uri": record.proc_uri,
                    "status": record.status,
                    "exit_code": record.exit_code,
                    "tail_digest": record.tail_digest,
                    "log_path": record.log_path,
                }
                inbox = self._inbox.setdefault(scope_key, deque(maxlen=self._max_inbox))
                inbox.append(digest)
                if on_complete is not None:
                    try:
                        maybe_coro = on_complete(record)
                        if asyncio.iscoroutine(maybe_coro) or isinstance(maybe_coro, Awaitable):
                            await maybe_coro
                    except Exception:
                        pass

        self._watchers[job_id] = asyncio.create_task(_watch())
        return record

    def pop_completed_digests(self, scope: str | None = None) -> list[dict[str, Any]]:
        """Drain and return completed job digests for the given (or active) scope."""
        scope_key = self._normalize_scope(scope)
        inbox = self._inbox.get(scope_key)
        if not inbox:
            return []
        items = list(inbox)
        inbox.clear()
        return items

    def get_job(self, job_id_or_uri: str) -> AsyncJobRecord | None:
        jid = self._resolve_id(job_id_or_uri)
        return self._jobs.get(jid) if jid is not None else None

    def list_jobs(self, scope: str | None = None) -> list[AsyncJobRecord]:
        if scope is None:
            return list(self._jobs.values())
        scope_key = self._normalize_scope(scope)
        return [j for j in self._jobs.values() if j.scope == scope_key]

    async def kill_job(self, job_id_or_uri: str) -> bool:
        jid = self._resolve_id(job_id_or_uri)
        if jid is None:
            return False
        record = self._jobs.get(jid)
        proc = self._procs.get(jid)
        watcher = self._watchers.get(jid)
        if record is not None and record.status == "running":
            record.status = "killed"
        killed = False
        if proc is not None and proc.returncode is None:
            await terminate_process_tree(proc)
            killed = True
        if watcher is not None and not watcher.done():
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)
            killed = True
        return killed

    async def cleanup_scope(self, scope: str) -> int:
        scope_key = self._normalize_scope(scope)
        pref = f"{scope_key}::"
        targets = [
            jid
            for jid, rec in self._jobs.items()
            if rec.scope == scope_key or rec.scope.startswith(pref)
        ]
        count = 0
        for jid in targets:
            if await self.kill_job(jid):
                count += 1
        return count

    async def aclose(self) -> None:
        """Cancel and await all running watchers and close all subprocess transports."""
        for jid in list(self._jobs.keys()):
            await self.kill_job(jid)
        for watcher in list(self._watchers.values()):
            if not watcher.done():
                watcher.cancel()
        if self._watchers:
            await asyncio.gather(*self._watchers.values(), return_exceptions=True)
        self._watchers.clear()
        self._procs.clear()


SHARED_ASYNC_JOB_REGISTRY = AsyncJobRegistry()


# ---------------------------------------------------------------------------
# v1.2.0: Bounded Read-Only Whitelist Two-Phase Ordered Parallel Executor
# ---------------------------------------------------------------------------

_READONLY_ALWAYS_SAFE_TOOLS = frozenset({"search_docs", "read_context"})
_READONLY_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_HTTP_STATEFUL_OR_MUTATING_KEYS = frozenset(
    {
        "headers",
        "session_name",
        "cred_ref",
        "cookies",
        "data",
        "json",
        "json_body",
        "body",
        "files",
        "auth_oracle",
        "save_to",
        "download_path",
        "form_data",
    }
)


def is_readonly_parallel_safe(tool_name: str, tool_args: dict[str, Any] | None) -> bool:
    """Return True ONLY for strictly read-only, stateless, side-effect-free tool calls."""
    name = (tool_name or "").strip()
    if name in _READONLY_ALWAYS_SAFE_TOOLS:
        return True
    if name != "http_client":
        return False
    args = tool_args if isinstance(tool_args, dict) else {}
    raw_method = args.get("method", "GET")
    method = str(raw_method if raw_method is not None else "GET").strip().upper() or "GET"
    if method not in _READONLY_HTTP_METHODS:
        return False
    for key in _HTTP_STATEFUL_OR_MUTATING_KEYS:
        if key in args and args[key] not in (None, "", {}, []):
            return False
    return True


async def execute_tool_calls_two_phase(
    tool_calls: list[Any],
    execute_one: Any,
    *,
    max_parallel: int = 1,
) -> tuple[list[Any], float]:
    """Execute tool calls in Phase 1 (bounded parallel read-only batches, serial barriers).

    Consecutive `is_readonly_parallel_safe(...)` calls are grouped into a parallel
    batch bounded by `asyncio.Semaphore(max(1, int(max_parallel)))`. Non-whitelisted
    calls execute strictly serially in place as barriers.

    Returns `(results_in_original_order, tool_wait_ms)` so the caller can perform
    Phase 2 post-processing (secret scrubbing, TSG ingest, Blackboard updates,
    telemetry, and appending `role="tool"` messages) STRICTLY SERIALLY in exact
    `tool_calls` index order.
    """
    n = len(tool_calls)
    if n == 0:
        return [], 0.0

    cap = max(1, int(max_parallel or 1))
    results: list[Any] = [None] * n
    t_start = time.perf_counter()

    # Build contiguous segments: ("parallel", [indices]) or ("serial", [idx])
    segments: list[tuple[bool, list[int]]] = []
    idx = 0
    while idx < n:
        tc = tool_calls[idx]
        tc_name = str(getattr(tc, "name", "") or "")
        tc_args = getattr(tc, "arguments", None)
        if cap > 1 and is_readonly_parallel_safe(tc_name, tc_args):
            batch: list[int] = [idx]
            idx += 1
            while idx < n:
                nxt = tool_calls[idx]
                if is_readonly_parallel_safe(
                    str(getattr(nxt, "name", "") or ""),
                    getattr(nxt, "arguments", None),
                ):
                    batch.append(idx)
                    idx += 1
                else:
                    break
            segments.append((len(batch) > 1, batch))
        else:
            segments.append((False, [idx]))
            idx += 1

    for is_parallel, indices in segments:
        if not is_parallel:
            i = indices[0]
            results[i] = await execute_one(i, tool_calls[i])
            continue
        sem = asyncio.Semaphore(cap)

        async def _run_bounded(pos: int) -> tuple[int, Any]:
            async with sem:
                res = await execute_one(pos, tool_calls[pos])
                return pos, res

        tasks = [asyncio.create_task(_run_bounded(i)) for i in indices]
        try:
            pairs = await asyncio.gather(*tasks)
        except BaseException:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
        for pos, res in pairs:
            results[pos] = res

    wait_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return results, wait_ms
