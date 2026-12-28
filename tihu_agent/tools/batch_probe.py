"""High-ROI batch HTTP fuzzer and synchronized TOCTOU race-condition burst tool."""

from __future__ import annotations

import asyncio
import base64
import math
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import parse_qsl, quote, urlsplit
from uuid import uuid4

import httpx

from tihu_agent.core.pre_recon import extract_non_placeholder_flags
from tihu_agent.tools.base import (
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolResult,
    get_active_tool_scope,
    parent_challenge_scope,
    resolve_scoped_url,
    resolve_tool_scope_challenge_and_gen,
    truncate_output,
)
from tihu_agent.tools.http_tool import _substitute_cred_placeholders
from tihu_agent.tools.bash_tool import (
    CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
    CROSS_CHALLENGE_IP_ERROR,
    scrub_result_with_broker,
)

_LOOPBACK_HOSTS_EXCLUDE = frozenset({"127.0.0.1", "0.0.0.0", "::1", "localhost"})

if TYPE_CHECKING:
    from tihu_agent.tools.http_tool import HttpTool

_MAX_PAYLOADS = 30
_MAX_CONCURRENCY = 16
_MAX_TOTAL_TIMEOUT_SEC = 30.0
_DEFAULT_PER_REQ_TIMEOUT_SEC = 5.0
_HINT_KEYWORDS = (
    "sql",
    "syntax",
    "sqlite",
    "mysql",
    "postgres",
    "traceback",
    "exception",
    "blocked",
    "waf",
    "forbidden",
    "error",
    "admin",
)


def _substitute_fuzz(obj: Any, payload: str) -> Any:
    if isinstance(obj, str):
        return obj.replace("{FUZZ}", payload)
    if isinstance(obj, dict):
        return {k: _substitute_fuzz(v, payload) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_substitute_fuzz(v, payload) for v in obj]
    return obj


def _extract_hint_signature(body_text: str, payload: str) -> str:
    low = body_text[:16384].lower()
    tags: list[str] = []
    if payload and len(payload) >= 3 and payload in body_text:
        tags.append("reflected")
    for kw in _HINT_KEYWORDS:
        if kw in low:
            tags.append(kw)
            if len(tags) >= 3:
                break
    return ",".join(tags)


class BatchProbeTool(BaseTool):
    """Concurrent payload fuzzer with response clustering and Barrier race-burst execution."""

    name = "batch_probe"
    default_timeout_sec = 30.0
    description = (
        "Batch HTTP probe: 'fuzz_payloads' (<=30 payloads, smart response clustering) and "
        "'race_burst' (<=30 synchronized TOCTOU requests). Auto-reuses HttpTool 'session_name' cookies."
        " 选用铁律：>=3 个载荷的批量/竞态探测用本工具；单请求用 http_client。"
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["fuzz_payloads", "race_burst"],
                "description": "Batch operation mode.",
            },
            "url": {
                "type": "string",
                "description": "Target HTTP/HTTPS URL (supports '{FUZZ}' placeholder).",
            },
            "method": {
                "type": "string",
                "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
                "description": "HTTP method (default GET).",
            },
            "payloads": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Payload list for fuzz_payloads (max 30).",
            },
            "param_name": {
                "type": "string",
                "description": "Parameter name when injecting without '{FUZZ}'.",
            },
            "param_in": {
                "type": "string",
                "enum": ["query", "form", "json", "header", "path"],
                "description": "Injection position for param_name (default 'query').",
            },
            "burst": {
                "type": "integer",
                "description": "Concurrent request count for race_burst (2-30, default 15).",
            },
            "concurrency": {
                "type": "integer",
                "description": "Max concurrent fuzz requests (1-16, default 8).",
            },
            "session_name": {
                "type": "string",
                "description": "Optional HttpTool session_name to load cookies from active scope.",
            },
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "HTTP headers.",
            },
            "params": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Query params.",
            },
            "data": {"type": "string", "description": "Raw body or form string."},
            "json_body": {"type": "object", "description": "JSON request body."},
            "follow_redirects": {"type": "boolean", "description": "Follow 3xx redirects (default false)."},
            "timeout_sec": {"type": "number", "description": "Total timeout sec (<=30)."},
            "cred_ref": {
                "type": "string",
                "description": "Optional Broker cred://<id> reference resolved inside current challenge scope.",
            },
            "cred_purpose": {
                "type": "string",
                "description": "Optional credential usage context (http_basic, api, bearer, http_form).",
            },
        },
        "required": ["action", "url"],
        "additionalProperties": False,
    }

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        http_tool: HttpTool | None = None,
    ) -> None:
        self._transport = transport
        self._http_tool = http_tool
        self._scoped_base_urls: dict[str, str] = {}
        # Optional TargetHealthMonitor binding (duck typing; unset = behaviour unchanged).
        self._target_health: Any = None
        self._peer_blocked_ips_getter: Callable[[], set[str]] | None = None
        self._broker: Any = None
        self._challenge_getter: Callable[[], Any] | None = None
        self._throttle_until: float = 0.0
        self._next_fuzz_concurrency: int | None = None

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

    def bind_target_health(self, monitor: Any | None) -> None:
        """Optionally mount a TargetHealthMonitor-like object (hasattr duck typing)."""
        self._target_health = monitor

    def bind_peer_blocked_ips_getter(self, getter: Callable[[], set[str]] | None) -> None:
        """Optionally bind a getter returning peer challenge container IPs to hard-block."""
        self._peer_blocked_ips_getter = getter

    def _is_peer_blocked_url(self, url: str) -> bool:
        getter = self._peer_blocked_ips_getter
        if getter is None:
            return False
        try:
            raw = getter()
        except Exception:
            return False
        if not raw:
            return False
        blocked = {
            str(ip or "").strip().lower().strip("[]")
            for ip in raw
            if str(ip or "").strip()
        } - _LOOPBACK_HOSTS_EXCLUDE
        if not blocked:
            return False
        try:
            host = (urlsplit(url).hostname or "").strip().lower().strip("[]")
        except ValueError:
            return False
        if not host or host in _LOOPBACK_HOSTS_EXCLUDE:
            return False
        return host in blocked

    def _record_target_health(
        self,
        *,
        ok: bool,
        status_code: int | None = None,
        error: str | None = None,
    ) -> None:
        """Record probe outcome into the mounted monitor; silently skip when unsupported."""
        monitor = getattr(self, "_target_health", None)
        if monitor is None:
            return
        record = getattr(monitor, "record_outcome", None)
        if not callable(record):
            return
        try:
            record(ok=ok, status_code=status_code, error=error)
        except Exception:
            pass

    def _is_target_degraded(self) -> bool:
        monitor = getattr(self, "_target_health", None)
        degraded = getattr(monitor, "is_degraded", None)
        if callable(degraded):
            try:
                return bool(degraded())
            except Exception:
                return False
        return False

    def _suggested_backoff_sec(self) -> float:
        monitor = getattr(self, "_target_health", None)
        backoff = getattr(monitor, "backoff_sec", None)
        value = 0.0
        if callable(backoff):
            try:
                value = float(backoff())
            except Exception:
                value = 0.0
        if value <= 0:
            value = 8.0
        return max(8.0, min(10.0, value))

    @staticmethod
    def _is_transient_probe_failure(record: dict[str, Any]) -> bool:
        status = int(record.get("status") or 0)
        if status in (502, 503, 504, 429):
            return True
        err = str(record.get("error") or "").strip()
        if not err:
            return False
        low = err.lower()
        return any(
            m in low
            for m in ("connecterror", "connecttimeout", "readtimeout", "timeoutexception", "timeout", "protocolerror")
        )

    def set_default_base_url(self, base_url: str | None, scope: str | None = None) -> None:
        target = scope or get_active_tool_scope()
        if base_url and str(base_url).strip():
            self._scoped_base_urls[target] = str(base_url).strip()
        else:
            self._scoped_base_urls.pop(target, None)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        if challenge_id is None:
            self._scoped_base_urls.pop(get_active_tool_scope(), None)
            return
        prefix = f"{challenge_id}::"
        for key in [k for k in list(self._scoped_base_urls) if k == challenge_id or k.startswith(prefix)]:
            self._scoped_base_urls.pop(key, None)

    def _get_default_base_url(self) -> str | None:
        curr = get_active_tool_scope()
        if curr in self._scoped_base_urls:
            return self._scoped_base_urls[curr]
        parent = parent_challenge_scope(curr)
        if parent and parent in self._scoped_base_urls:
            return self._scoped_base_urls[parent]
        return self._scoped_base_urls.get("__default__")

    def bind_http_tool(self, http_tool: HttpTool | None) -> None:
        self._http_tool = http_tool

    def _resolve_session_cookies(self, session_name: str, url: str = "") -> httpx.Cookies | None:
        if not session_name or self._http_tool is None:
            return None
        scope = get_active_tool_scope()
        target_host = urlsplit(url).hostname or "" if url else ""
        jar = httpx.Cookies()
        if hasattr(self._http_tool, "export_scoped_cookie_details"):
            details = self._http_tool.export_scoped_cookie_details(scope)
            cookie_items = details.get(session_name)
            if not cookie_items:
                return None
            for item in cookie_items:
                c_dom = str(item.get("domain") or target_host)
                c_path = str(item.get("path") or "/")
                jar.set(
                    str(item["name"]),
                    str(item["value"]),
                    domain=c_dom or None,
                    path=c_path,
                )
            return jar
        sessions = self._http_tool.export_scoped_sessions(scope)
        cookie_map = sessions.get(session_name)
        if not cookie_map:
            return None
        for k, v in cookie_map.items():
            jar.set(str(k), str(v), domain=target_host or None, path="/")
        return jar

    @staticmethod
    def _persist_raw_log(raw_text: str, log_dir: Path | None) -> str | None:
        if log_dir is None:
            return None
        try:
            out_dir = Path(log_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            path = out_dir / f"batch_probe_{stamp}_{uuid4().hex[:8]}.log"
            path.write_text(raw_text, encoding="utf-8")
            return str(path)
        except OSError:
            return None

    def _invalid_number_result(
        self,
        param: str,
        raw_value: Any,
        exc: Exception,
        *,
        log_dir: Path | None,
    ) -> ToolResult:
        """Structured invalid_timeout diagnostic (same stable marker as bash_exec/python_exec)."""
        raw_val = repr(raw_value)
        if len(raw_val) > 120:
            raw_val = raw_val[:117] + "..."
        summary, truncated, full_log = truncate_output(
            f"Tool '{self.name}' received invalid {param}={raw_val}: {exc}",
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

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        action = str(kwargs.get("action", "")).strip()
        url = resolve_scoped_url(str(kwargs.get("url", "")).strip(), self._get_default_base_url())
        if not url or not url.startswith(("http://", "https://")):
            return ToolResult(ok=False, summary=f"Invalid HTTP/HTTPS url: {url}", error="invalid_url")
        if self._is_peer_blocked_url(url):
            return ToolResult(
                ok=False,
                summary=CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
                error=CROSS_CHALLENGE_IP_ERROR,
            )
        if action not in ("fuzz_payloads", "race_burst"):
            return ToolResult(ok=False, summary=f"Unsupported action: {action}", error="invalid_action")

        method = str(kwargs.get("method", "GET") or "GET").upper()
        session_name = str(kwargs.get("session_name") or "").strip()
        cookies = self._resolve_session_cookies(session_name, url)
        base_headers = dict(kwargs.get("headers") or {})
        base_params = dict(kwargs.get("params") or {})
        base_data = kwargs.get("data")
        base_json = kwargs.get("json_body")
        follow_redirects = bool(kwargs.get("follow_redirects", False))

        scope = get_active_tool_scope() or "__default__"
        cid = self._resolve_challenge_id(scope)
        _, cur_gen = resolve_tool_scope_challenge_and_gen(scope)
        cred_ref = str(kwargs.get("cred_ref") or "").strip()
        cred_purpose = str(kwargs.get("cred_purpose") or "").strip().lower()
        if cred_ref:
            if self._broker is None:
                return ToolResult(
                    ok=False,
                    error="cred_ref_unauthorized",
                    summary="[BLOCKED] cred_ref requires active InternalTypedBroker in current challenge scope.",
                )
            cred_env, auth_params, cred_err = self._broker.inject_cred_env(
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
            user = str(auth_params.get("username") or cred_env.get("TIHU_CRED_USER") or "")
            secret = str(auth_params.get("secret") or cred_env.get("TIHU_CRED_SECRET") or "")
            used_placeholder = False
            if base_headers:
                base_headers, ch = _substitute_cred_placeholders(base_headers, user, secret)
                used_placeholder = used_placeholder or ch
            if base_params:
                base_params, ch = _substitute_cred_placeholders(base_params, user, secret)
                used_placeholder = used_placeholder or ch
            if base_data is not None:
                base_data, ch = _substitute_cred_placeholders(base_data, user, secret)
                used_placeholder = used_placeholder or ch
            if base_json is not None:
                base_json, ch = _substitute_cred_placeholders(base_json, user, secret)
                used_placeholder = used_placeholder or ch

            if cred_purpose in ("http_basic", "basic"):
                raw_pair = f"{user}:{secret}".encode("utf-8")
                base_headers["Authorization"] = f"Basic {base64.b64encode(raw_pair).decode('ascii')}"
            elif cred_purpose in ("api", "bearer", "token"):
                tok = str(auth_params.get("bearer_token") or secret)
                base_headers["Authorization"] = f"Bearer {tok}"
            elif cred_purpose in ("http_form", "form") and method in ("POST", "PUT", "PATCH"):
                if used_placeholder:
                    pass
                elif isinstance(base_json, dict):
                    base_json = dict(base_json)
                    base_json.setdefault("username", user)
                    base_json.setdefault("password", secret)
                elif isinstance(base_data, dict):
                    base_data = dict(base_data)
                    base_data.setdefault("username", user)
                    base_data.setdefault("password", secret)
                elif base_data is None:
                    base_data = {"username": user, "password": secret}
            elif (
                not used_placeholder
                and user
                and secret
                and not any(k.lower() == "authorization" for k in base_headers)
            ):
                raw_pair = f"{user}:{secret}".encode("utf-8")
                base_headers["Authorization"] = f"Basic {base64.b64encode(raw_pair).decode('ascii')}"
        raw_timeout = kwargs.get("timeout_sec") or _MAX_TOTAL_TIMEOUT_SEC
        try:
            timeout_val = float(raw_timeout)
            if math.isnan(timeout_val):
                raise ValueError("timeout_sec cannot be NaN")
        except (ValueError, TypeError) as exc:
            return self._invalid_number_result("timeout_sec", raw_timeout, exc, log_dir=log_dir)
        total_timeout = max(0.5, min(timeout_val, _MAX_TOTAL_TIMEOUT_SEC))
        per_req_timeout = min(_DEFAULT_PER_REQ_TIMEOUT_SEC, total_timeout)

        if action == "fuzz_payloads":
            raw_payloads = kwargs.get("payloads") or []
            if not isinstance(raw_payloads, list) or not raw_payloads:
                return ToolResult(ok=False, summary="Non-empty 'payloads' list required.", error="empty_payloads")
            payloads = [str(p) for p in raw_payloads[:_MAX_PAYLOADS]]
            raw_concurrency = kwargs.get("concurrency") or 8
            try:
                concurrency_val = int(raw_concurrency)
            except (ValueError, TypeError) as exc:
                return self._invalid_number_result("concurrency", raw_concurrency, exc, log_dir=log_dir)
            concurrency = max(1, min(concurrency_val, _MAX_CONCURRENCY))
            param_name = str(kwargs.get("param_name") or "").strip()
            param_in = str(kwargs.get("param_in") or "query").strip()

            result = await self._run_fuzz(
                url=url,
                method=method,
                payloads=payloads,
                param_name=param_name,
                param_in=param_in,
                concurrency=concurrency,
                cookies=cookies,
                session_name=session_name,
                base_headers=base_headers,
                base_params=base_params,
                base_data=base_data,
                base_json=base_json,
                follow_redirects=follow_redirects,
                per_req_timeout=per_req_timeout,
                total_timeout=total_timeout,
                log_dir=log_dir,
            )
            if self._broker is not None:
                result = scrub_result_with_broker(result, self._broker, cid)
            return result

        raw_burst = kwargs.get("burst") or 15
        try:
            burst_val = int(raw_burst)
        except (ValueError, TypeError) as exc:
            return self._invalid_number_result("burst", raw_burst, exc, log_dir=log_dir)
        burst = max(2, min(burst_val, _MAX_PAYLOADS))
        if self._is_target_degraded():
            # Overload gate: zero HTTP while the target health monitor is degraded.
            return ToolResult(
                ok=False,
                summary=(
                    "[status=target_throttled] [诊断] 目标健康监控处于 degraded（近窗 5xx/429/网络错误占比过高），"
                    "race_burst 已直接拒绝并发冲击（本次 0 个 HTTP 请求）。"
                    "请先退避 8-10 秒并用 http_client 单请求确认服务恢复（HTTP 200）后再重试竞态。"
                ),
                error="target_throttled",
            )
        result = await self._run_race(
            url=url,
            method=method,
            burst=burst,
            cookies=cookies,
            session_name=session_name,
            base_headers=base_headers,
            base_params=base_params,
            base_data=base_data,
            base_json=base_json,
            follow_redirects=follow_redirects,
            per_req_timeout=per_req_timeout,
            total_timeout=total_timeout,
            log_dir=log_dir,
        )
        if self._broker is not None:
            result = scrub_result_with_broker(result, self._broker, cid)
        return result

    async def _run_fuzz(
        self,
        *,
        url: str,
        method: str,
        payloads: list[str],
        param_name: str,
        param_in: str,
        concurrency: int,
        cookies: httpx.Cookies | None,
        session_name: str,
        base_headers: dict[str, Any],
        base_params: dict[str, Any],
        base_data: Any,
        base_json: Any,
        follow_redirects: bool,
        per_req_timeout: float,
        total_timeout: float,
        log_dir: Path | None,
    ) -> ToolResult:
        records: list[dict[str, Any]] = []
        t0 = time.monotonic()

        # Overload self-protection (independent of any mounted monitor):
        # after an abort we back off before issuing any further HTTP and keep concurrency at 1.
        now_mono = time.monotonic()
        if now_mono < self._throttle_until:
            await asyncio.sleep(min(self._throttle_until - now_mono, 10.0))
        if self._next_fuzz_concurrency is not None:
            concurrency = min(concurrency, self._next_fuzz_concurrency)
        if self._is_target_degraded():
            concurrency = 1  # degraded target: never fan out
        sem = asyncio.Semaphore(max(1, concurrency))
        consecutive_failures = 0
        aborted_overload = False
        abort_state = {"on": False}

        async def _probe_one(client: httpx.AsyncClient, idx: int, payload: str) -> dict[str, Any]:
            if "{FUZZ}" in url:
                q_pos = url.find("?")
                if q_pos != -1:
                    base_part = url[:q_pos].replace("{FUZZ}", payload)
                    query_part = url[q_pos:].replace("{FUZZ}", quote(payload, safe=""))
                    req_url = base_part + query_part
                else:
                    req_url = url.replace("{FUZZ}", payload)
            else:
                req_url = url
            req_headers = _substitute_fuzz(dict(base_headers), payload)
            req_params = _substitute_fuzz(dict(base_params), payload)
            req_data = _substitute_fuzz(base_data, payload) if base_data is not None else None
            req_json = _substitute_fuzz(dict(base_json), payload) if isinstance(base_json, dict) else None

            if "{FUZZ}" not in url and param_name:
                if param_in == "query":
                    req_params[param_name] = payload
                elif param_in == "form":
                    if isinstance(req_data, dict):
                        form_map = dict(req_data)
                    elif isinstance(req_data, str) and req_data.strip():
                        form_map = dict(parse_qsl(req_data, keep_blank_values=True))
                    else:
                        form_map = {}
                    form_map[param_name] = payload
                    req_data = form_map
                elif param_in == "json":
                    req_json = req_json if isinstance(req_json, dict) else {}
                    req_json[param_name] = payload
                elif param_in == "header":
                    req_headers[param_name] = payload
                elif param_in == "path":
                    if f"{{{param_name}}}" in req_url:
                        req_url = req_url.replace(f"{{{param_name}}}", quote(payload, safe="/._-"))
                    else:
                        req_url = f"{req_url.rstrip('/')}/{quote(payload, safe='._-')}"

            req_kwargs: dict[str, Any] = {
                "headers": req_headers or None,
                "params": req_params or None,
            }
            if req_json is not None:
                req_kwargs["json"] = req_json
            elif isinstance(req_data, dict):
                req_kwargs["data"] = req_data
            elif req_data is not None:
                req_kwargs["content"] = req_data if isinstance(req_data, (str, bytes)) else str(req_data)

            async with sem:
                if abort_state["on"]:
                    return {
                        "idx": idx,
                        "payload": payload,
                        "status": 0,
                        "length": 0,
                        "location": "",
                        "hint": "skipped_throttled",
                        "snippet": "(skipped: target throttled)",
                        "body_full": "",
                        "flags": [],
                        "error": "SkippedTargetThrottled",
                    }
                try:
                    resp = await client.request(method, req_url, **req_kwargs)
                    body_txt = resp.content[:131072].decode(resp.encoding or "utf-8", errors="replace")
                    flags = [
                        fl
                        for fl, _ in extract_non_placeholder_flags(body_txt)
                        if fl not in payload and fl not in req_url
                    ]
                    return {
                        "idx": idx,
                        "payload": payload,
                        "status": resp.status_code,
                        "length": len(resp.content),
                        "location": resp.headers.get("location", ""),
                        "hint": _extract_hint_signature(body_txt, payload),
                        "snippet": body_txt[:220].replace("\n", " "),
                        "body_full": body_txt[:2000],
                        "flags": flags,
                        "error": None,
                    }
                except Exception as exc:
                    return {
                        "idx": idx,
                        "payload": payload,
                        "status": 0,
                        "length": 0,
                        "location": "",
                        "hint": f"err:{type(exc).__name__}",
                        "snippet": str(exc)[:180],
                        "body_full": str(exc)[:400],
                        "flags": [],
                        "error": type(exc).__name__,
                    }

        timed_out = False
        async with httpx.AsyncClient(
            cookies=cookies,
            follow_redirects=follow_redirects,
            verify=False,
            timeout=per_req_timeout,
            transport=self._transport,
        ) as client:
            tasks = [asyncio.create_task(_probe_one(client, i, p)) for i, p in enumerate(payloads)]
            try:
                for fut in asyncio.as_completed(tasks, timeout=total_timeout):
                    rec = await fut
                    if rec.get("error") != "SkippedTargetThrottled":
                        records.append(rec)
                        transient = self._is_transient_probe_failure(rec)
                        self._record_target_health(
                            ok=not transient,
                            status_code=int(rec.get("status") or 0) or None,
                            error=str(rec.get("error") or "") or None,
                        )
                        consecutive_failures = consecutive_failures + 1 if transient else 0
                        if consecutive_failures >= 4:
                            # >=4 consecutive 502/503/504/429/ConnectError/Timeout: stop fanning out.
                            aborted_overload = True
                            abort_state["on"] = True
                            break
            except asyncio.TimeoutError:
                timed_out = True
            finally:
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

        if timed_out and not records:
            return ToolResult(
                ok=False,
                summary=f"batch_probe fuzz_payloads timed out after {total_timeout:.1f}s (partial: 0/{len(payloads)}).",
                error="timeout",
            )

        if aborted_overload:
            backoff_sec = self._suggested_backoff_sec()
            self._throttle_until = time.monotonic() + backoff_sec
            self._next_fuzz_concurrency = 1
        else:
            self._throttle_until = 0.0

        records.sort(key=lambda r: int(r["idx"]))
        elapsed = round(time.monotonic() - t0, 3)
        partial_tag = f" (partial: {len(records)}/{len(payloads)})" if timed_out else ""
        raw_dump_lines = [
            f"# batch_probe fuzz_payloads {method} {url} ({len(records)}/{len(payloads)} payloads{partial_tag}, {elapsed}s, session={session_name or 'none'})"
        ]
        flag_hits: list[tuple[str, str]] = []
        seen_flag_vals: set[str] = set()
        for r in records:
            raw_dump_lines.append(
                f"[{r['idx']}] payload={r['payload']!r} -> status={r['status']} len={r['length']} "
                f"loc={r['location']!r} hint={r['hint']!r}\n{r['body_full']}\n---"
            )
            for fl in r["flags"]:
                if fl not in seen_flag_vals:
                    seen_flag_vals.add(fl)
                    flag_hits.append((fl, r["payload"]))

        full_log_path = self._persist_raw_log("\n".join(raw_dump_lines), log_dir)

        # Smart clustering: exact length when <=8 distinct lengths, else 100-byte buckets
        exact_sigs = {(r["status"], r["length"], r["location"], r["hint"]) for r in records}
        use_exact = len(exact_sigs) <= 8
        clusters: dict[tuple[int, int, str, str], list[dict[str, Any]]] = {}
        for r in records:
            len_key = r["length"] if use_exact else (r["length"] // 100) * 100
            ckey = (r["status"], len_key, r["location"], r["hint"])
            clusters.setdefault(ckey, []).append(r)

        summary_lines: list[str] = []
        if flag_hits:
            hit_s = ", ".join(f"{fl} (payload={p!r})" for fl, p in flag_hits[:4])
            summary_lines.append(f"[FLAG_HIT] 实测命中 Flag: {hit_s}")
        summary_lines.append(
            f"batch_probe fuzz_payloads: {method} {url} | 载荷={len(records)}{partial_tag} | 聚类数={len(clusters)} | 耗时={elapsed}s"
            + (f" | session={session_name}" if session_name else "")
        )
        sorted_clusters = sorted(clusters.items(), key=lambda kv: len(kv[1]), reverse=True)
        top_large = sorted_clusters[:6]
        top_keys = {k for k, _ in top_large}
        small_anomalies = [
            (k, items) for k, items in sorted_clusters if len(items) <= 2 and k not in top_keys
        ]
        selected_clusters = top_large + small_anomalies
        for idx_c, ((st, l_key, loc, hint), items) in enumerate(selected_clusters, 1):
            lens = [x["length"] for x in items]
            len_desc = f"{lens[0]}" if min(lens) == max(lens) else f"{min(lens)}..{max(lens)} (bucket~{l_key})"
            samples = ", ".join(repr(x["payload"]) for x in items[:3])
            loc_tag = f" loc={loc}" if loc else ""
            hint_tag = f" 特征=[{hint}]" if hint else ""
            snip = items[0]["snippet"][:140]
            summary_lines.append(
                f"C{idx_c}(n={len(items)}): HTTP {st} len={len_desc}{loc_tag}{hint_tag} | 代表={samples} | 样本={snip}"
            )
        # Incremental diagnostics: soft-404 / uniform-template baseline & all-failure hint
        err_records = [r for r in records if r.get("error")]
        if err_records:
            summary_lines.append(
                f"[诊断] {len(err_records)}/{len(records)} 个请求网络级失败（{err_records[0]['error']}）："
                "若为 ConnectionRefused/ConnectError，先 nmap -sV -Pn 确认端口再重试。"
            )
        if aborted_overload:
            summary_lines.append(
                f"[status=target_throttled] [诊断] 连续 ≥4 次 502/503/504/429/ConnectError/Timeout（目标过载/重启中），"
                f"已提前中止剩余载荷（完成 {len(records)}/{len(payloads)}）并将并发降为 1；"
                f"退避约 {backoff_sec:.0f}s（502 重启退避 8-10 秒）后再用 http_client 单请求确认服务恢复，勿继续打满。"
            )
        # Repeated identical client-error responses: stop blind fuzzing, do deterministic recon first.
        max_repeat_client_err = 0
        repeat_client_err_status = 0
        run_status = 0
        run_len = 0
        for r in records:
            st = int(r["status"])
            if st in (400, 403, 415, 422) and st == run_status:
                run_len += 1
            else:
                run_status = st if st in (400, 403, 415, 422) else 0
                run_len = 1 if st in (400, 403, 415, 422) else 0
            if run_len > max_repeat_client_err:
                max_repeat_client_err = run_len
                repeat_client_err_status = st
        if max_repeat_client_err >= 2:
            summary_lines.append(
                f"[诊断] 连续 {max_repeat_client_err} 次相同 HTTP {repeat_client_err_status}：暂停盲目 Fuzz，"
                "先查前端 JS 与 OpenAPI 文档（/openapi.json、/swagger.json、/api-docs）或服务内置诊断端点，"
                "确认参数名/Content-Type/鉴权格式后再继续；502 重启退避 8-10 秒。"
            )
        dominant = sorted_clusters[0] if sorted_clusters else None
        if dominant and len(dominant[1]) >= max(3, int(len(records) * 0.6)):
            base_body = dominant[1][0]["body_full"]
            uniform = all(x["body_full"] == base_body for x in dominant[1])
            if uniform:
                summary_lines.append(
                    "[诊断] 最大簇响应体逐字节一致且占比>=60%：疑似统一模板/软404基线响应；"
                    "下一步确定性动作：http_client(method='GET', url=<该URL>) 抓基线逐字节对照，"
                    "仅对长度/内容偏离基线的小簇继续 fuzz，勿在软404噪音簇上空转。"
                )
        if full_log_path:
            summary_lines.append(f"[full_log_path={full_log_path}]")

        summary, truncated, trunc_log = truncate_output(
            "\n".join(summary_lines),
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        return ToolResult(
            ok=True,
            summary=summary,
            full_log_path=full_log_path or trunc_log,
            truncated=truncated,
        )

    async def _run_race(
        self,
        *,
        url: str,
        method: str,
        burst: int,
        cookies: httpx.Cookies | None,
        session_name: str,
        base_headers: dict[str, Any],
        base_params: dict[str, Any],
        base_data: Any,
        base_json: Any,
        follow_redirects: bool,
        per_req_timeout: float,
        total_timeout: float,
        log_dir: Path | None,
    ) -> ToolResult:
        ready = 0
        go_event = asyncio.Event()
        t0 = time.monotonic()

        async def _fire(client: httpx.AsyncClient, idx: int) -> dict[str, Any]:
            nonlocal ready
            ready += 1
            if ready >= burst:
                go_event.set()
            await asyncio.wait_for(go_event.wait(), timeout=min(5.0, total_timeout))

            req_kwargs: dict[str, Any] = {
                "headers": base_headers or None,
                "params": base_params or None,
            }
            if isinstance(base_json, dict):
                req_kwargs["json"] = base_json
            elif isinstance(base_data, dict):
                req_kwargs["data"] = base_data
            elif base_data is not None:
                req_kwargs["content"] = base_data if isinstance(base_data, (str, bytes)) else str(base_data)

            try:
                resp = await client.request(method, url, **req_kwargs)
                body_txt = resp.content[:65536].decode(resp.encoding or "utf-8", errors="replace")
                raw_data_str = str(base_data or "")
                raw_json_str = str(base_json or "")
                flags = [
                    fl
                    for fl, _ in extract_non_placeholder_flags(body_txt)
                    if fl not in url and fl not in raw_data_str and fl not in raw_json_str
                ]
                return {
                    "idx": idx,
                    "status": resp.status_code,
                    "length": len(resp.content),
                    "snippet": body_txt[:220].replace("\n", " "),
                    "body_full": body_txt[:1500],
                    "flags": flags,
                    "error": None,
                }
            except Exception as exc:
                return {
                    "idx": idx,
                    "status": 0,
                    "length": 0,
                    "snippet": str(exc)[:180],
                    "body_full": str(exc)[:400],
                    "flags": [],
                    "error": type(exc).__name__,
                }

        results: list[dict[str, Any]] = []
        timed_out = False
        async with httpx.AsyncClient(
            cookies=cookies,
            follow_redirects=follow_redirects,
            verify=False,
            timeout=per_req_timeout,
            transport=self._transport,
        ) as client:
            tasks = [asyncio.create_task(_fire(client, i)) for i in range(burst)]
            try:
                for fut in asyncio.as_completed(tasks, timeout=total_timeout):
                    rec = await fut
                    results.append(rec)
                    transient = self._is_transient_probe_failure(rec)
                    self._record_target_health(
                        ok=not transient,
                        status_code=int(rec.get("status") or 0) or None,
                        error=str(rec.get("error") or "") or None,
                    )
            except asyncio.TimeoutError:
                timed_out = True
            finally:
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

        if timed_out and not results:
            return ToolResult(
                ok=False,
                summary=f"batch_probe race_burst timed out after {total_timeout:.1f}s (partial: 0/{burst}).",
                error="timeout",
            )

        results.sort(key=lambda r: int(r["idx"]))
        elapsed = round(time.monotonic() - t0, 3)
        partial_tag = f" (partial: {len(results)}/{burst})" if timed_out else ""
        status_counts: dict[int, int] = {}
        diff_groups: dict[tuple[int, int, str], int] = {}
        flag_hits: list[str] = []
        raw_lines = [f"# batch_probe race_burst {method} {url} burst={len(results)}/{burst}{partial_tag} elapsed={elapsed}s"]

        for r in results:
            st = int(r["status"])
            status_counts[st] = status_counts.get(st, 0) + 1
            key = (st, int(r["length"]), str(r["snippet"])[:100])
            diff_groups[key] = diff_groups.get(key, 0) + 1
            for fl in r["flags"]:
                if fl not in flag_hits:
                    flag_hits.append(fl)
            raw_lines.append(f"[{r['idx']}] status={st} len={r['length']} -> {r['body_full']}\n---")

        full_log_path = self._persist_raw_log("\n".join(raw_lines), log_dir)
        lines: list[str] = []
        if flag_hits:
            lines.append(f"[FLAG_HIT] 并发竞态命中 Flag: {', '.join(flag_hits[:4])}")
        dist_s = ", ".join(f"{st}:{cnt}" for st, cnt in sorted(status_counts.items()))
        lines.append(
            f"batch_probe race_burst: {method} {url} | 并发={len(results)}{partial_tag} | 状态分布=[{dist_s}] | 耗时={elapsed}s"
            + (f" | session={session_name}" if session_name else "")
        )
        if status_counts.get(0) == len(results):
            lines.append(
                f"[诊断] 全部 {len(results)} 个并发请求网络级失败（{results[0].get('error')}）："
                "连接被拒则端口未监听或被防火墙拦截，先 nmap -sV -Pn 确认端口。"
            )
        sorted_groups = sorted(diff_groups.items(), key=lambda kv: kv[1], reverse=True)
        top_groups = sorted_groups[:6]
        top_gkeys = {k for k, _ in top_groups}
        small_groups = [(k, cnt) for k, cnt in sorted_groups if cnt <= 2 and k not in top_gkeys]
        for idx_g, ((st, ln, snip), cnt) in enumerate(top_groups + small_groups, 1):
            lines.append(f"G{idx_g}(x{cnt}): HTTP {st} len={ln} | {snip}")
        if full_log_path:
            lines.append(f"[full_log_path={full_log_path}]")

        summary, truncated, trunc_log = truncate_output(
            "\n".join(lines),
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        return ToolResult(
            ok=True,
            summary=summary,
            full_log_path=full_log_path or trunc_log,
            truncated=truncated,
        )
