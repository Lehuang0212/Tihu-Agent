"""Isolated temporary Python script executor for PoC, decryption, and automation."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    SHARED_ASYNC_JOB_REGISTRY,
    SHARED_POLL_STREAK_GUARD,
    BaseTool,
    PollStreakGuard,
    ToolResult,
    get_active_tool_scope,
    run_subprocess_safe,
    truncate_output,
)
from tihu_agent.tools.bash_tool import (
    _IPV4_LITERAL_RE,
    _LOOPBACK_IPV4_EXCLUDE,
    _POLL_WARNING_TEXT,
    build_cross_challenge_ip_blocked_result,
    build_harness_introspection_blocked_result,
    build_sleep_poll_loop_blocked_result,
    detect_harness_introspection,
    is_blocked_harness_path,
)


def safe_challenge_dirname(challenge_id: str) -> str:
    """Sanitize a challenge id into a per-challenge directory name (mirrors Settings convention)."""
    raw = str(challenge_id or "default").strip()
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._-")
    if not safe or safe in (".", ".."):
        safe = f"challenge_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"
    elif safe != raw and len(safe) > 64:
        safe = f"{safe[:48]}_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"
    return safe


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
            "background": {
                "type": "boolean",
                "description": "Run asynchronously in background and return proc://job_<id> handle (default false).",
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
        scripts_dir_getter: Callable[[], Path | None] | None = None,
        blackboard_getter: Callable[[], Any] | None = None,
        poll_guard: PollStreakGuard | None = None,
    ) -> None:
        self.default_cwd = default_cwd
        self.custom_scripts_dir = custom_scripts_dir
        self._scripts_dir_getter: Callable[[], Path | None] | None = scripts_dir_getter
        self._blackboard_getter: Callable[[], Any] | None = blackboard_getter
        self._explicit_poll_guard: PollStreakGuard | None = poll_guard
        self._local_poll_guard: PollStreakGuard = PollStreakGuard()
        self._poll_guard: PollStreakGuard = (
            poll_guard if poll_guard is not None else SHARED_POLL_STREAK_GUARD
        )
        self._cwd_getter: Callable[[], Any] | None = None
        self._challenge_getter: Callable[[], Any] | None = None
        self._peer_blocked_ips_getter: Callable[[], set[str]] | None = None
        self._broker: Any = None

    def bind_broker(self, broker: Any) -> None:
        """Bind optional InternalTypedBroker (duck-typed; never exposes raw adapters/tokens)."""
        self._broker = broker

    def _active_poll_guard(self, scope: str) -> PollStreakGuard:
        if self._explicit_poll_guard is not None:
            return self._explicit_poll_guard
        if scope and scope != "__default__":
            return self._poll_guard
        return self._local_poll_guard

    def bind_peer_blocked_ips_getter(self, getter: Callable[[], set[str]] | None) -> None:
        """Optionally bind a getter returning peer challenge container IPs to hard-block.

        Same duck-type contract as BashTool/HttpTool (auto-bound by SolverLoop/SubagentWorker);
        unbound (None) keeps legacy single-slot behaviour completely unchanged.
        """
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

    def _text_hits_peer_blocked_ip(self, text: str) -> bool:
        blocked = self._get_peer_blocked_ips()
        if not blocked:
            return False
        for ip in _IPV4_LITERAL_RE.findall(text):
            if ip not in _LOOPBACK_IPV4_EXCLUDE and ip in blocked:
                return True
        return False

    def bind_cwd_getter(self, getter: Callable[[], Any] | None) -> None:
        """Bind a per-challenge CWD getter.

        The getter may return: a Path/existing directory string (used verbatim), a bare
        challenge id string (CWD becomes ``<anchor>/workspace_data/challenges/<safe_cid>``),
        or None (fallback to default_cwd). Unbound = legacy behaviour unchanged.
        """
        self._cwd_getter = getter

    def bind_challenge_getter(self, getter: Callable[[], Any] | None) -> None:
        """Bind a per-challenge id getter (auto-bound by SolverLoop) for manifest metadata."""
        self._challenge_getter = getter

    def _resolve_challenge_id(self) -> str | None:
        if self._challenge_getter is not None:
            try:
                return str(self._challenge_getter()).strip() or None
            except Exception:
                return None
        return None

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
                    anchor = Path(self.default_cwd) if self.default_cwd else Path.cwd()
                    derived = anchor / "workspace_data" / "challenges" / safe_challenge_dirname(text)
                    return derived, True
        return self.default_cwd, False

    def _resolve_manifest_dir(self, effective_cwd: Path | None, challenge_derived: bool) -> Path | None:
        """Return the per-challenge solve_scripts directory to scan into manifest.json."""
        scripts_dir = self._resolve_scripts_dir()
        if scripts_dir is not None:
            return scripts_dir if scripts_dir.name == "solve_scripts" else scripts_dir / "solve_scripts"
        if effective_cwd is not None and challenge_derived:
            return effective_cwd / "solve_scripts"
        return None

    @staticmethod
    def _detect_target_url_arg(script_path: Path) -> str:
        """Auto-detect CLI target URL argument convention from script source."""
        try:
            src = script_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return ""
        for flag in ("--base-url", "--target", "--url"):
            if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(flag)}(?![A-Za-z0-9_-])", src):
                return flag
        if "sys.argv[1]" in src or (script_path.suffix.lower() == ".sh" and re.search(r"\$\{?1\b", src)):
            return "sys.argv[1]" if script_path.suffix.lower() == ".py" else "$1"
        return ""

    @staticmethod
    def _update_solve_scripts_manifest(
        manifest_dir: Path | None,
        challenge_id: str | None,
        replay_orders: dict[str, int] | None = None,
    ) -> None:
        """Atomically (temp + os.replace) write solve_scripts/manifest.json for *.py / *.sh scripts."""
        if manifest_dir is None:
            return
        try:
            manifest_dir.mkdir(parents=True, exist_ok=True)
            manifest_path = manifest_dir / "manifest.json"
            existing_orders: dict[str, int] = {}
            if manifest_path.is_file():
                try:
                    prev = json.loads(manifest_path.read_text(encoding="utf-8"))
                    prev_entries = prev.get("entries") if isinstance(prev, dict) else None
                    if isinstance(prev_entries, list):
                        for item in prev_entries:
                            if isinstance(item, dict) and item.get("name") and item.get("replay_order") is not None:
                                existing_orders[str(item["name"])] = int(item["replay_order"])
                except (OSError, ValueError, TypeError):
                    pass

            entries = sorted(
                p.name
                for p in manifest_dir.iterdir()
                if p.is_file() and p.suffix.lower() in (".py", ".sh")
            )
            meta_entries: list[dict[str, Any]] = []
            for idx, name in enumerate(entries, start=1):
                if replay_orders and name in replay_orders:
                    order = int(replay_orders[name])
                elif name in existing_orders:
                    order = existing_orders[name]
                else:
                    order = len(meta_entries) + 1
                meta_entries.append(
                    {
                        "name": name,
                        "replay_order": order,
                        "target_url_arg": PythonTool._detect_target_url_arg(manifest_dir / name),
                    }
                )
            payload = {
                "challenge_id": challenge_id or "",
                "updated_utc": datetime.now(timezone.utc).isoformat(),
                "scripts": entries,
                "entries": meta_entries,
            }
            tmp_path = manifest_dir / f"manifest.json.{uuid4().hex}.tmp"
            tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp_path, manifest_path)
        except OSError:
            return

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
        effective_cwd, challenge_derived = self._resolve_effective_cwd(raw_cwd)
        if challenge_derived and effective_cwd is not None:
            try:
                effective_cwd.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass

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

        # R-1 cross-slot hard isolation: same IPv4-literal scan contract as bash_exec.
        if self._text_hits_peer_blocked_ip(code) or any(
            self._text_hits_peer_blocked_ip(arg) for arg in cli_args
        ):
            return build_cross_challenge_ip_blocked_result()

        # R-3 cross-tool polling streak guard (shared with bash_exec)
        scope = get_active_tool_scope() or "__default__"
        guard = self._active_poll_guard(scope)
        block_polling, warn_polling, _poll_reason = guard.evaluate_python(code, scope=scope)
        if block_polling:
            return build_sleep_poll_loop_blocked_result()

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

        child_env: dict[str, str] = {"PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"}
        scripts_dir = self._resolve_scripts_dir()
        if scripts_dir is not None:
            child_env["TIHU_SOLVE_SCRIPTS_DIR"] = str(scripts_dir)
        target_url = os.environ.get("TIHU_TARGET_URL")
        if target_url:
            child_env["TIHU_TARGET_URL"] = target_url  # pass through only when already set

        if bool(kwargs.get("background", False)):
            bg_tmp = Path(tempfile.mkdtemp(prefix="tihu_py_bg_"))
            bg_script = bg_tmp / f"run_{uuid4().hex[:8]}.py"
            try:
                bg_script.write_text(code, encoding="utf-8")
                self._update_solve_scripts_manifest(
                    self._resolve_manifest_dir(effective_cwd, challenge_derived),
                    self._resolve_challenge_id(),
                )

                def _cleanup_bg_tmp(_rec: Any) -> None:
                    shutil.rmtree(bg_tmp, ignore_errors=True)

                record = await SHARED_ASYNC_JOB_REGISTRY.start_job(
                    [sys.executable, str(bg_script), *cli_args],
                    shell=False,
                    cwd=effective_cwd or bg_tmp,
                    env=child_env,
                    timeout_sec=timeout_sec,
                    scope=scope,
                    log_dir=log_dir,
                    on_complete=_cleanup_bg_tmp,
                )
            except Exception:
                shutil.rmtree(bg_tmp, ignore_errors=True)
                raise
            payload: dict[str, Any] = {
                "job_id": record.job_id,
                "proc_uri": record.proc_uri,
                "status": record.status,
            }
            if saved_path is not None and saved_path.exists():
                payload["saved_script"] = str(saved_path)
            return ToolResult(
                ok=True,
                summary=json.dumps(payload, ensure_ascii=False),
            )

        with tempfile.TemporaryDirectory(prefix="tihu_py_") as tmpdir:
            tmp_path = Path(tmpdir)
            script_path = tmp_path / f"run_{uuid4().hex[:8]}.py"
            script_path.write_text(code, encoding="utf-8")

            cwd = effective_cwd or tmp_path
            result = await run_subprocess_safe(
                [sys.executable, str(script_path), *cli_args],
                shell=False,
                cwd=cwd,
                env=child_env,
                timeout_sec=timeout_sec,
                log_dir=log_dir,
                tool_name=self.name,
            )

            self._update_solve_scripts_manifest(
                self._resolve_manifest_dir(effective_cwd, challenge_derived),
                self._resolve_challenge_id(),
            )
            norm_out = " ".join(str(result.summary or "").split())
            out_sig = (
                hashlib.sha256(norm_out.encode("utf-8", errors="ignore")).hexdigest()[:16]
                if norm_out
                else ""
            )
            guard.record_outcome(
                out_sig,
                was_poll=guard.is_python_poll(code),
                scope=scope,
            )

            suffix_parts: list[str] = []
            if result.error == "timeout" or "SUBPROCESS_OUTPUT_CAPPED" in result.summary:
                suffix_parts.append(
                    "\n[执行护栏提示] 脚本超时或输出过载。请勿编写无超时死循环或全量同步暴破；"
                    "批量fuzz/并发探测请改用 batch_probe，或为 requests/httpx 设置 <=5s 超时并仅打印命中摘要。"
                )
            if warn_polling:
                suffix_parts.append(_POLL_WARNING_TEXT)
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
