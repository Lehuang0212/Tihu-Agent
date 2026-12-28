"""Shell execution tool with hard timeout, process-group cleanup, and truncation."""

from __future__ import annotations

from collections import deque
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Callable

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    SHARED_ASYNC_JOB_REGISTRY,
    SHARED_POLL_STREAK_GUARD,
    SLEEP_POLL_LOOP_BLOCKED_SUMMARY,
    SLEEP_POLL_LOOP_ERROR,
    BaseTool,
    PollStreakGuard,
    ToolResult,
    get_active_tool_scope,
    resolve_tool_scope_challenge_and_gen,
    run_subprocess_safe,
    scrub_tool_output_with_broker,
    truncate_output,
)

HARNESS_INTROSPECTION_ERROR = "harness_introspection_blocked"
HARNESS_INTROSPECTION_BLOCKED_SUMMARY = (
    "[护栏] 禁止读取或枚举 Agent 自身框架/运行日志，请仅针对当前靶机目标及题内 solve_scripts/ 开展分析；"
    "查离线知识请使用 search_docs"
)

CROSS_CHALLENGE_IP_ERROR = "cross_challenge_ip_blocked"
CROSS_CHALLENGE_IP_BLOCKED_SUMMARY = "[BLOCKED: 该地址属于其他并行题目槽位，严禁跨题探测]"

_LOOPBACK_IPV4_EXCLUDE = frozenset({"127.0.0.1", "0.0.0.0"})
_IPV4_LITERAL_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b"
)

_FRAMEWORK_PKG_DIR = Path(__file__).resolve().parent.parent
_FRAMEWORK_SUBDIRS = frozenset(
    {
        "core",
        "tools",
        "kb",
        "prompts",
        "adapters",
        "workers",
        "evaluation",
        "utils",
        "main.py",
        "__init__.py",
    }
)
_BLOCKED_DB_FILENAMES = frozenset(
    {
        "tihu_state.db",
        "tihu_state.db-wal",
        "tihu_state.db-shm",
        "tihu_state.db-journal",
        "evolution.db",
        "evolution.db-wal",
        "evolution.db-shm",
        "evolution.db-journal",
        "prebuilt_kb.sqlite",
        "prebuilt_kb.sqlite-wal",
        "prebuilt_kb.sqlite-shm",
        "prebuilt_kb.sqlite-journal",
    }
)
_TRACE_JSONL_NAME_RE = re.compile(r"^trace_.*\.jsonl$", re.IGNORECASE)
_ALLOWED_TOOL_LOG_NAME_RE = re.compile(
    r"^(?:pre_recon_[A-Za-z0-9._-]+|"
    r"(?:agent_prober|bash_exec|batch_probe|binary_inspect|browser_inspect|"
    r"callback_listener|code_inspect|read_context|search_docs|http_client|"
    r"query_ledger|mock_probe|python_exec|subprocess|tool)_\d{8}_\d{6}_[0-9a-f]{8})\.log$",
    re.IGNORECASE,
)

_HARNESS_CORE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Framework trace JSONL files (exact or glob/regex patterns)
    re.compile(r"(?:^|[^a-z0-9_])trace_[^/\s'\"`\\]*\.jsonl(?=$|[^a-z0-9_])", re.IGNORECASE),
    # Internal SQLite state / evolution / offline KB databases (including bare `tihu_state` references)
    re.compile(
        r"(?:^|[^a-z0-9_])(?:tihu_state(?:\.db(?:-(?:wal|shm|journal))?)?|"
        r"(?:evolution\.db|prebuilt_kb\.sqlite)(?:-(?:wal|shm|journal))?)(?=$|[^a-z0-9_])",
        re.IGNORECASE,
    ),
    # Installed site-packages/dist-packages tihu_agent paths
    re.compile(
        r"(?:site-packages|dist-packages)(?:[/\\]+|['\"\s,+/\\()]+)tihu_agent(?=$|[^a-z0-9_])",
        re.IGNORECASE,
    ),
    # Framework package source / KB / prompt directories or dotted module references
    re.compile(
        r"(?:^|[^a-z0-9_])tihu_agent(?:[/\\.]+|['\"\s,+/\\()]+)"
        r"(?:core|tools|kb|prompts|adapters|workers|evaluation|utils|main(?:\.py)?|__init__\.py)"
        r"(?=$|[^a-z0-9_])",
        re.IGNORECASE,
    ),
    # Standalone tihu_agent directory / glob references (e.g. `ls /app/tihu_agent`, `*tihu_agent*`)
    re.compile(r"(?:^|[\s'\"`=/\\;(*])tihu_agent[/\\*]?(?=$|[\s'\"`;|&),*])", re.IGNORECASE),
    # Python import introspection of framework modules
    re.compile(
        r"(?:^|[^a-z0-9_])(?:from\s+tihu_agent(?:\.[a-z0-9_]+)*\s+import|"
        r"import\s+tihu_agent(?:\.[a-z0-9_]+)*)(?=$|[^a-z0-9_])",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:import_module|find_spec|__import__)\s*\(\s*['\"]tihu_agent(?:\.[a-z0-9_]+)*['\"]",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|[\s;&|(])python(?:\d+(?:\.\d+)?)?\s+[^\n;&|]*-m\s+tihu_agent\b", re.IGNORECASE),
    # External payload dictionaries & broad whole-disk/system scans for framework/payload repos
    re.compile(r"payloadsallthethings", re.IGNORECASE),
    re.compile(
        r"(?:^|[;&|`(\n])\s*find\s+(?:/(?:\s|$)|/app(?!/workspace_data/challenges/)\b|/usr\b|/opt\b|/var\b)[^\n;&|]*"
        r"(?:tihu(?:[_-]?(?:agent|state))?|prebuilt_kb|evolution\.db|trace_|"
        r"payloadsallthethings|payloads?\b|seclists|rockyou|prompts|skills)",
        re.IGNORECASE,
    ),
)

_WORKSPACE_LOGS_PATTERN = re.compile(
    r"(?:^|[^a-z0-9_])workspace_data(?:[/\\]+|['\"\s,+/\\()]+)logs(?=$|[^a-z0-9_])",
    re.IGNORECASE,
)
_CD_WORKSPACE_LOGS_PATTERN = re.compile(
    r"(?:^|[;&|(\n])\s*cd\s+[^\n;&|]*workspace_data[^\n;&|]*(?:&&|;|\n)[^\n]*\blogs\b",
    re.IGNORECASE,
)
_REL_LOGS_TOKEN_PATTERN = re.compile(
    r"(?:^|[\s'\"`;(|&])(?:\.[/\\])?logs(?:[/\\]|$|\s|['\"`;|&)])",
    re.IGNORECASE,
)


def build_harness_introspection_blocked_result() -> ToolResult:
    """Return the locked guardrail ToolResult when harness introspection is detected."""
    return ToolResult(
        ok=False,
        summary=HARNESS_INTROSPECTION_BLOCKED_SUMMARY,
        error=HARNESS_INTROSPECTION_ERROR,
    )


def detect_harness_introspection(text: str, *, cwd: Path | str | None = None) -> bool:
    """Return True if a shell command, Python snippet, or pattern attempts harness introspection."""
    raw = str(text or "")
    if not raw.strip():
        return False
    for pattern in _HARNESS_CORE_PATTERNS:
        if pattern.search(raw):
            return True
    if _WORKSPACE_LOGS_PATTERN.search(raw) or _CD_WORKSPACE_LOGS_PATTERN.search(raw):
        return True
    if cwd is not None:
        try:
            cwd_name = Path(cwd).resolve().name.lower()
        except (OSError, ValueError):
            cwd_name = Path(str(cwd)).name.lower()
        if cwd_name == "workspace_data" and _REL_LOGS_TOKEN_PATTERN.search(raw):
            return True
    return False


def _is_allowed_truncated_tool_log(resolved: Path, raw_str: str) -> bool:
    """Allow CodeTool read_lines/search ONLY on single truncated tool output .log files."""
    if any(ch in raw_str for ch in "*?[]"):
        return False
    if not _ALLOWED_TOOL_LOG_NAME_RE.match(resolved.name):
        return False
    try:
        if resolved.exists() and resolved.is_dir():
            return False
    except OSError:
        return False
    return resolved.parent.name.lower() == "logs"


def is_blocked_harness_path(
    raw_path: str | Path,
    *,
    base_dir: Path | None = None,
    allow_tool_log_file: bool = False,
) -> bool:
    """Return True if raw_path or its resolved target points at harness internals or audit logs."""
    raw_str = str(raw_path or "").strip()
    if not raw_str:
        return False

    for pattern in _HARNESS_CORE_PATTERNS:
        if pattern.search(raw_str):
            return True

    candidate = Path(raw_str)
    if not candidate.is_absolute() and base_dir is not None:
        candidate = Path(base_dir) / candidate
    try:
        resolved = candidate.resolve()
    except (OSError, ValueError):
        resolved = candidate

    try:
        if resolved == _FRAMEWORK_PKG_DIR or resolved.is_relative_to(_FRAMEWORK_PKG_DIR):
            return True
    except ValueError:
        pass

    name_low = resolved.name.lower()
    if name_low in _BLOCKED_DB_FILENAMES or _TRACE_JSONL_NAME_RE.match(name_low):
        return True

    parts_low = tuple(p.lower() for p in resolved.parts)
    if any("payloadsallthethings" in p for p in parts_low):
        return True

    for idx, part in enumerate(parts_low):
        if part in ("site-packages", "dist-packages") and idx + 1 < len(parts_low):
            if parts_low[idx + 1] == "tihu_agent":
                return True
        if part == "tihu_agent":
            if idx + 1 == len(parts_low) or parts_low[idx + 1] in _FRAMEWORK_SUBDIRS:
                return True
        if part == "workspace_data" and idx + 1 < len(parts_low) and parts_low[idx + 1] == "logs":
            if allow_tool_log_file and len(parts_low) == idx + 3 and _is_allowed_truncated_tool_log(resolved, raw_str):
                continue
            return True

    if _WORKSPACE_LOGS_PATTERN.search(raw_str):
        if allow_tool_log_file and _is_allowed_truncated_tool_log(resolved, raw_str):
            return False
        return True

    return False


_SLEEP_SEC_RE = re.compile(r"\bsleep\s+(\d+(?:\.\d+)?)\b", re.IGNORECASE)
_POLL_LOOP_SLEEP_RE = re.compile(
    r"\b(?:while|for)\b[\s\S]{0,400}?\bsleep\s+(\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
_BOUNDED_LOOP_RE = re.compile(
    r"(?:\bfor\s+\w+\s+in\s+(?:\{1\.\.[1-5]\}|\$\(\s*seq\s+(?:1\s+)?[1-5]\s*\)|(?:\d+\s+){0,4}\d+(?=\s*;|\s+do\b))"
    r"|\bfor\s*\(\(\s*\w+\s*=\s*0\s*;\s*\w+\s*<\s*[1-5]\s*;"
    r"|\bwhile\b[^\n;]*-(?:lt|le)\s+[1-5]\b)",
    re.IGNORECASE,
)
_POLL_WARNING_TEXT = (
    "\n[效率警告: 检测到重复 sleep 轮询；请先确认进程仍在推进且目标 IP 在当前 gen 存活，避免无边界空等]"
)


def build_cross_challenge_ip_blocked_result() -> ToolResult:
    """Return the locked ToolResult when a command/request targets a peer challenge container IP."""
    return ToolResult(
        ok=False,
        summary=CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
        error=CROSS_CHALLENGE_IP_ERROR,
    )


def build_sleep_poll_loop_blocked_result() -> ToolResult:
    """Return the locked ToolResult when repeated/unbounded long-sleep polling is detected."""
    return ToolResult(
        ok=False,
        summary=SLEEP_POLL_LOOP_BLOCKED_SUMMARY,
        error=SLEEP_POLL_LOOP_ERROR,
    )


def scrub_result_with_broker(result: ToolResult, broker: Any, challenge_id: str) -> ToolResult:
    """Scrub summary and any generated full log; suppress the path if its file cannot be sanitized."""
    result.summary = scrub_tool_output_with_broker(result.summary, broker, challenge_id)
    raw_path = str(result.full_log_path or "").strip()
    if raw_path:
        path = Path(raw_path)
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
            clean = scrub_tool_output_with_broker(raw, broker, challenge_id)
            if clean != raw:
                path.write_text(clean, encoding="utf-8")
        except OSError:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            result.full_log_path = None
    return result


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
            "background": {
                "type": "boolean",
                "description": "Run asynchronously in background and return proc://job_<id> handle (default false).",
            },
            "cred_ref": {
                "type": "string",
                "description": "Optional Broker cred://<id> reference resolved inside current challenge scope.",
            },
            "cred_purpose": {
                "type": "string",
                "description": "Optional credential usage context (ssh, ftp, db, api, http_basic, http_form).",
            },
            "auth_oracle": {
                "type": "string",
                "description": "Optional exact target-authentication marker required before recording a verified Capability.",
            },
        },
        "required": ["command"],
        "additionalProperties": False,
    }

    def __init__(
        self,
        default_cwd: Path | None = None,
        *,
        poll_guard: PollStreakGuard | None = None,
    ) -> None:
        self.default_cwd = default_cwd
        self._explicit_poll_guard: PollStreakGuard | None = poll_guard
        self._local_poll_guard: PollStreakGuard = PollStreakGuard()
        self._poll_guard: PollStreakGuard = (
            poll_guard if poll_guard is not None else SHARED_POLL_STREAK_GUARD
        )
        self._cwd_getter: Callable[[], Any] | None = None
        self._challenge_getter: Callable[[], Any] | None = None
        self._peer_blocked_ips_getter: Callable[[], set[str]] | None = None
        self._broker: Any = None
        self._recent_cmds_by_scope: dict[str, deque[str]] = {}
        self._long_sleep_streak_by_scope: dict[str, int] = {}
        self._no_progress_poll_streak_by_scope: dict[str, int] = {}
        self._last_poll_output_sig_by_scope: dict[str, str] = {}

    def bind_broker(self, broker: Any) -> None:
        """Bind optional InternalTypedBroker (duck-typed; never exposes raw adapters/tokens)."""
        self._broker = broker

    def bind_challenge_getter(self, getter: Callable[[], Any] | None) -> None:
        """Bind a per-challenge id getter (duck-typed) for Broker cred:// scoping."""
        self._challenge_getter = getter

    def _resolve_challenge_id(self, scope: str) -> str:
        if self._challenge_getter is not None:
            try:
                val = str(self._challenge_getter() or "").strip()
                if val:
                    return val
            except Exception:
                pass
        cid, _ = resolve_tool_scope_challenge_and_gen(scope)
        return cid

    def _active_poll_guard(self, scope: str) -> PollStreakGuard:
        if self._explicit_poll_guard is not None:
            return self._explicit_poll_guard
        if scope and scope != "__default__":
            return self._poll_guard
        return self._local_poll_guard

    def bind_peer_blocked_ips_getter(self, getter: Callable[[], set[str]] | None) -> None:
        """Optionally bind a getter returning peer challenge container IPs to hard-block."""
        self._peer_blocked_ips_getter = getter

    def _get_peer_blocked_ips(self) -> set[str]:
        if self._peer_blocked_ips_getter is None:
            return set()
        try:
            raw = self._peer_blocked_ips_getter()
        except Exception:
            return set()
        if not raw:
            return set()
        out: set[str] = set()
        for item in raw:
            ip = str(item or "").strip().lower().strip("[]")
            if ip and ip not in _LOOPBACK_IPV4_EXCLUDE:
                out.add(ip)
        return out

    def _command_hits_peer_blocked_ip(self, command: str) -> bool:
        blocked = self._get_peer_blocked_ips()
        if not blocked:
            return False
        for ip in _IPV4_LITERAL_RE.findall(command):
            if ip not in _LOOPBACK_IPV4_EXCLUDE and ip in blocked:
                return True
        return False

    @staticmethod
    def _max_sleep_seconds(command: str) -> float:
        vals: list[float] = []
        for match in _SLEEP_SEC_RE.findall(command):
            try:
                vals.append(float(match))
            except ValueError:
                continue
        return max(vals) if vals else 0.0

    @staticmethod
    def _has_loop_long_sleep(command: str) -> tuple[bool, bool]:
        """Return (has_loop_sleep_ge_15, is_bounded_small_counter)."""
        found_loop_sleep = False
        for m in _POLL_LOOP_SLEEP_RE.findall(command):
            try:
                if float(m) >= 15.0:
                    found_loop_sleep = True
                    break
            except ValueError:
                continue
        if not found_loop_sleep:
            return False, False
        return True, bool(_BOUNDED_LOOP_RE.search(command))

    def _evict_oldest_scope_if_needed(self, scope: str) -> None:
        if scope not in self._recent_cmds_by_scope and len(self._recent_cmds_by_scope) >= 64:
            oldest = next(iter(self._recent_cmds_by_scope))
            self._recent_cmds_by_scope.pop(oldest, None)
            self._long_sleep_streak_by_scope.pop(oldest, None)
            self._no_progress_poll_streak_by_scope.pop(oldest, None)
            self._last_poll_output_sig_by_scope.pop(oldest, None)

    def _evaluate_polling(self, command: str, *, record_history: bool = True) -> tuple[bool, bool]:
        """Return (should_block, should_warn) via shared cross-tool PollStreakGuard."""
        scope = get_active_tool_scope() or "__default__"
        self._evict_oldest_scope_if_needed(scope)
        history = self._recent_cmds_by_scope.setdefault(scope, deque(maxlen=6))

        should_block, should_warn, _reason = self._active_poll_guard(scope).evaluate_shell(command, scope=scope)
        if record_history and not should_block:
            history.append(command)
        return should_block, should_warn

    def _record_poll_outcome(self, scope: str, command: str, output_text: str) -> None:
        cur_sleep = self._max_sleep_seconds(command)
        has_loop_sleep, _ = self._has_loop_long_sleep(command)
        was_poll = cur_sleep >= 20.0 or has_loop_sleep
        norm_out = " ".join(str(output_text or "").split())
        sig = hashlib.sha256(norm_out.encode("utf-8", errors="ignore")).hexdigest()[:16] if norm_out else ""
        self._active_poll_guard(scope).record_outcome(sig, was_poll=was_poll, scope=scope)

    def _should_warn_polling(self, command: str) -> bool:
        should_block, should_warn = self._evaluate_polling(command, record_history=True)
        return should_block or should_warn

    def bind_cwd_getter(self, getter: Callable[[], Any] | None) -> None:
        """Bind a per-challenge CWD getter (Path/absolute dir string, bare challenge id, or None).

        Bare challenge id -> ``<anchor>/workspace_data/challenges/<safe_cid>``;
        unbound = legacy default_cwd behaviour unchanged.
        """
        self._cwd_getter = getter

    def _resolve_effective_cwd(self, raw_cwd: Any) -> tuple[Path | None, bool]:
        """Return (effective_cwd, challenge_derived). Explicit cwd param always wins."""
        if raw_cwd is not None and str(raw_cwd).strip():
            return Path(str(raw_cwd)), False
        if self._cwd_getter is not None:
            try:
                value = self._cwd_getter()
            except Exception:
                value = None
            if value is not None:
                text = str(value).strip()
                if text:
                    if isinstance(value, Path) or "/" in text or "\\" in text or ":" in text[:3]:
                        return Path(text), True
                    from tihu_agent.tools.python_tool import safe_challenge_dirname

                    anchor = Path(self.default_cwd) if self.default_cwd else Path.cwd()
                    return (
                        anchor / "workspace_data" / "challenges" / safe_challenge_dirname(text),
                        True,
                    )
        return self.default_cwd, False

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        command = str(kwargs.get("command", "")).strip()
        if not command:
            return ToolResult(ok=False, summary="Empty command.", error="empty_command")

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
        raw_cwd = kwargs.get("cwd")
        cwd, challenge_derived = self._resolve_effective_cwd(raw_cwd)
        if challenge_derived and cwd is not None:
            try:
                cwd.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass
        if raw_cwd is not None and str(raw_cwd).strip():
            if is_blocked_harness_path(str(raw_cwd), base_dir=self.default_cwd, allow_tool_log_file=False):
                return build_harness_introspection_blocked_result()
        if detect_harness_introspection(command, cwd=cwd):
            return build_harness_introspection_blocked_result()

        if self._command_hits_peer_blocked_ip(command):
            return build_cross_challenge_ip_blocked_result()

        env = kwargs.get("env")
        if env is not None and not isinstance(env, dict):
            return ToolResult(ok=False, summary="Parameter 'env' must be an object.", error="invalid_env")

        scope = get_active_tool_scope() or "__default__"
        cid = self._resolve_challenge_id(scope)
        _, cur_gen = resolve_tool_scope_challenge_and_gen(scope)
        cred_ref = str(kwargs.get("cred_ref") or "").strip()
        cred_purpose = str(kwargs.get("cred_purpose") or "").strip().lower()
        auth_oracle = str(kwargs.get("auth_oracle") or "").strip()
        effective_env: dict[str, str] | None = dict(env) if env is not None else None
        if cred_ref:
            if self._broker is None:
                return ToolResult(
                    ok=False,
                    error="cred_ref_unauthorized",
                    summary="[BLOCKED] cred_ref requires active InternalTypedBroker in current challenge scope.",
                )
            cred_env, _auth_params, cred_err = self._broker.inject_cred_env(
                cred_ref,
                challenge_id=cid,
                purpose=cred_purpose,
                current_gen=cur_gen,
            )
            if cred_err != "ok":
                return ToolResult(
                    ok=False,
                    error=cred_err,
                    summary=f"[BLOCKED] Credential reference {cred_ref} rejected ({cred_err}).",
                )
            effective_env = dict(effective_env or {})
            effective_env.update(cred_env)

        block_polling, warn_polling = self._evaluate_polling(command, record_history=True)
        if block_polling:
            return build_sleep_poll_loop_blocked_result()

        if bool(kwargs.get("background", False)):
            record = await SHARED_ASYNC_JOB_REGISTRY.start_job(
                command,
                shell=True,
                cwd=cwd,
                env=effective_env,
                timeout_sec=timeout_sec,
                scope=scope,
                log_dir=log_dir,
            )
            payload = {
                "job_id": record.job_id,
                "proc_uri": record.proc_uri,
                "status": record.status,
            }
            return ToolResult(
                ok=True,
                summary=json.dumps(payload, ensure_ascii=False),
            )

        result = await run_subprocess_safe(
            command,
            shell=True,
            cwd=cwd,
            env=effective_env,
            timeout_sec=timeout_sec,
            log_dir=log_dir,
            tool_name=self.name,
        )
        self._record_poll_outcome(scope, command, result.summary)
        if result.error == "timeout" or "SUBPROCESS_OUTPUT_CAPPED" in result.summary:
            hint = (
                "\n[执行护栏提示] 命令超时或输出过载。严禁启动交互阻塞进程、死循环或全量刷屏扫包；"
                "HTTP 并发探测请优先使用 batch_probe，命令行务必带超时参数并过滤关键输出。"
            )
            if len(result.summary) + len(hint) <= 3000:
                result.summary += hint
            else:
                result.summary = result.summary[: max(0, 3000 - len(hint))] + hint
        if warn_polling:
            if len(result.summary) + len(_POLL_WARNING_TEXT) <= 3000:
                result.summary += _POLL_WARNING_TEXT
            else:
                result.summary = (
                    result.summary[: max(0, 3000 - len(_POLL_WARNING_TEXT))] + _POLL_WARNING_TEXT
                )
        auth_output = str(result.summary or "")
        if self._broker is not None:
            result = scrub_result_with_broker(result, self._broker, cid)
        if (
            cred_ref
            and cred_purpose
            and auth_oracle
            and result.ok
            and self._broker is not None
            and auth_oracle in auth_output
            and cred_purpose in ("ssh", "scp", "sftp", "ftp", "db", "mysql", "postgres", "postgresql", "sql", "api", "bearer", "token")
        ):
            try:
                rec_fn = getattr(self._broker, "record_auth_capability", None)
                if callable(rec_fn):
                    rec_fn(
                        cid,
                        cred_ref=cred_ref,
                        role=cred_purpose or "exec",
                        access_level=f"{cred_purpose or 'shell'}_exec",
                        replay_ref=f"bash_exec:{cred_ref}",
                        evidence_ref=(
                            f"log:{result.full_log_path}"
                            if result.full_log_path
                            else f"bash_exec:{cred_ref}:gen={cur_gen or 1}"
                        ),
                        verified_gen=cur_gen,
                        service=cred_purpose or "shell",
                    )
            except Exception:
                pass
        return result
