"""Controlled HTTP client tool with optional persistent CookieJar sessions and truncation."""

from __future__ import annotations

import base64
import json
import math
import re
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit

import httpx

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    MAX_TOOL_TIMEOUT_SEC,
    BaseTool,
    ToolResult,
    get_active_tool_scope,
    parent_challenge_scope,
    resolve_scoped_url,
    resolve_tool_scope_challenge_and_gen,
    scrub_tool_output_with_broker,
    set_active_tool_scope,
    truncate_output,
)
from tihu_agent.tools.bash_tool import (
    CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
    CROSS_CHALLENGE_IP_ERROR,
)

_LOOPBACK_HOSTS_EXCLUDE = frozenset({"127.0.0.1", "0.0.0.0", "::1", "localhost"})


def _substitute_cred_placeholders(obj: Any, user: str, secret: str) -> tuple[Any, bool]:
    """Recursively substitute {{CRED_USER}} / {{CRED_SECRET}} placeholders inside request fields."""
    if isinstance(obj, str):
        updated = obj.replace("{{CRED_USER}}", user).replace("{{CRED_SECRET}}", secret)
        return updated, (updated != obj)
    if isinstance(obj, dict):
        changed = False
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            nv, ch = _substitute_cred_placeholders(v, user, secret)
            out[k] = nv
            changed = changed or ch
        return out, changed
    if isinstance(obj, list):
        changed = False
        out_list: list[Any] = []
        for item in obj:
            ni, ch = _substitute_cred_placeholders(item, user, secret)
            out_list.append(ni)
            changed = changed or ch
        return out_list, changed
    return obj, False


_AUTH_FAILURE_RE = re.compile(
    r"(?i)(?:invalid\s+password|incorrect\s+password|login\s+failed|log\s+in\s+failed|"
    r"authentication\s+failed|unauthorized|密码错误|认证失败|登录失败|未授权)"
)


def _oracle_matches(text: str, oracle: str) -> bool:
    token = str(oracle or "").strip()
    if len(token) < 4:
        return False
    return re.search(r"(?<![A-Za-z0-9_])" + re.escape(token) + r"(?![A-Za-z0-9_])", str(text or "")) is not None


def _credential_variants(user: str, secret: str) -> tuple[str, ...]:
    variants = {str(secret or "")}
    if user and secret:
        variants.add(f"{user}:{secret}")
    for raw in tuple(variants):
        variants.add(base64.b64encode(raw.encode("utf-8")).decode("ascii"))
        variants.add(quote(raw, safe=""))
    return tuple(sorted(value for value in variants if value))


def _oracle_uses_secret(oracle: str, user: str, secret: str) -> bool:
    token = str(oracle or "")
    return any(value in token for value in _credential_variants(user, secret))


def _request_contains_oracle(oracle: str, *, url: str, headers: Any, params: Any, data: Any, json_body: Any) -> bool:
    parts = [url, data]
    for value in (headers, params, json_body):
        try:
            parts.append(json.dumps(value, ensure_ascii=False, default=str))
        except (TypeError, ValueError):
            parts.append(str(value))
    return any(oracle in str(part or "") for part in parts)


def _strip_control_credentials(value: Any, secrets: tuple[str, ...] = ()) -> Any:
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if str(key).lower() in ("authorization", "proxy-authorization", "cookie"):
                continue
            cleaned = _strip_control_credentials(item, secrets)
            if cleaned is not None:
                out[key] = cleaned
        return out
    if isinstance(value, list):
        return [x for x in (_strip_control_credentials(item, secrets) for item in value) if x is not None]
    if isinstance(value, str):
        if "{{CRED_USER}}" in value or "{{CRED_SECRET}}" in value:
            return None
        if any(secret and secret in value for secret in secrets):
            return None
    return value


async def _control_shares_oracle(
    *,
    method: str,
    url: str,
    headers: Any,
    params: Any,
    data: Any,
    json_body: Any,
    follow_redirects: bool,
    verify_tls: bool,
    timeout: float,
    transport: httpx.AsyncBaseTransport | None,
    oracle: str,
    peer_check: Callable[[str], bool],
    secrets: tuple[str, ...],
) -> bool | None:
    """Return True only when an unauthenticated control also exposes the same protected marker."""
    request_kwargs: dict[str, Any] = {
        "headers": _strip_control_credentials(headers, secrets) or {},
        "params": _strip_control_credentials(params, secrets) or None,
    }
    if json_body is not None:
        request_kwargs["json"] = _strip_control_credentials(json_body, secrets)
    elif data is not None:
        clean_data = _strip_control_credentials(data, secrets)
        if isinstance(clean_data, dict):
            request_kwargs["data"] = clean_data
        elif clean_data is not None:
            request_kwargs["content"] = clean_data if isinstance(clean_data, (str, bytes)) else str(clean_data)
    try:
        async with httpx.AsyncClient(
            follow_redirects=follow_redirects,
            verify=verify_tls,
            timeout=timeout,
            transport=transport,
        ) as client:
            async with client.stream(method, url, **request_kwargs) as response:
                if peer_check(str(response.url)):
                    return None
                if int(response.status_code) >= 500:
                    return None
                response_text = (await response.aread()).decode(response.encoding or "utf-8", errors="replace")
    except httpx.HTTPError:
        return None
    return bool(200 <= int(response.status_code) < 300 and _oracle_matches(response_text, oracle))


class HttpTool(BaseTool):
    """Controlled HTTP client supporting persistent cookie sessions, redirects, and truncation."""

    name = "http_client"
    description = (
        "Send HTTP/HTTPS request with headers, cookies, query/body, redirect control, and persistent 'session_name' jar."
        " 选用铁律：单请求/取响应/维护会话用本工具；多载荷并发探测或竞态用 batch_probe。"
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "method": {
                "type": "string",
                "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
                "description": "HTTP method (default GET).",
            },
            "url": {"type": "string", "description": "Target URL."},
            "session_name": {
                "type": "string",
                "description": "Cookie-jar name (e.g. 'default', 'admin') persisted across turns.",
            },
            "reset_session": {
                "type": "boolean",
                "description": "Clear 'session_name' cookies first.",
            },
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "HTTP headers.",
            },
            "cookies": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Request cookies.",
            },
            "params": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Query params.",
            },
            "data": {"type": "string", "description": "Raw body string."},
            "json_body": {"type": "object", "description": "JSON body."},
            "follow_redirects": {"type": "boolean", "description": "Follow 3xx redirects (default false)."},
            "verify_tls": {"type": "boolean", "description": "Verify TLS (default true)."},
            "timeout_sec": {"type": "number", "description": "Timeout sec (0.1-120, default 30)."},
            "cred_ref": {
                "type": "string",
                "description": "Optional Broker cred://<id> reference resolved inside current challenge scope.",
            },
            "cred_purpose": {
                "type": "string",
                "description": "Optional credential usage context (http_basic, api, bearer, http_form).",
            },
            "auth_oracle": {
                "type": "string",
                "description": "Optional exact target-authentication marker required before recording a verified Capability.",
            },
        },
        "required": ["url"],
        "additionalProperties": False,
    }

    _READ_ONLY_METHODS = ("GET", "HEAD", "OPTIONS")
    _MAX_RESPONSE_BYTES = 512 * 1024
    _MAX_SCOPES = 64

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        read_only: bool = False,
        max_response_bytes: int = _MAX_RESPONSE_BYTES,
    ) -> None:
        self._transport = transport
        self.read_only = read_only
        self.max_response_bytes = max(4096, int(max_response_bytes))
        self._scoped_jars: dict[str, dict[str, httpx.Cookies]] = {"__default__": {}}
        self._scoped_base_urls: dict[str, str] = {}
        self._pinned_scopes: dict[str, int] = {}
        self._scope_last_used: dict[str, int] = {"__default__": 0}
        self._lru_seq: int = 0
        # Optional TargetHealthMonitor binding (duck typing; unset = behaviour unchanged).
        self._target_health: Any = None
        self._peer_blocked_ips_getter: Callable[[], set[str]] | None = None
        self._broker: Any = None
        self._challenge_getter: Callable[[], Any] | None = None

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

    @staticmethod
    def _extract_host_port(url: str) -> str | None:
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").strip().lower()
            if not host:
                return None
            port = parsed.port
            if port is None:
                port = 443 if parsed.scheme.lower() == "https" else 80
            return f"{host}:{port}"
        except ValueError:
            return None

    def _record_target_health(
        self,
        *,
        ok: bool,
        status_code: int | None = None,
        error: str | None = None,
        host_port: str | None = None,
    ) -> None:
        """Record request outcome into the mounted monitor; silently skip when unsupported."""
        monitor = getattr(self, "_target_health", None)
        if monitor is None:
            return
        record = getattr(monitor, "record_outcome", None)
        if not callable(record):
            return
        try:
            if host_port is not None:
                try:
                    record(ok=ok, status_code=status_code, error=error, host_port=host_port)
                except TypeError:
                    record(ok=ok, status_code=status_code, error=error)
            else:
                record(ok=ok, status_code=status_code, error=error)
        except Exception:
            pass

    def is_target_degraded(self) -> bool:
        monitor = getattr(self, "_target_health", None)
        degraded = getattr(monitor, "is_degraded", None)
        if callable(degraded):
            try:
                return bool(degraded())
            except Exception:
                return False
        return False

    def set_default_base_url(self, base_url: str | None, scope: str | None = None) -> None:
        target = scope or self._current_scope()
        if base_url and str(base_url).strip():
            self._scoped_base_urls[target] = str(base_url).strip()
        else:
            self._scoped_base_urls.pop(target, None)

    def _get_default_base_url(self) -> str | None:
        curr = self._current_scope()
        if curr in self._scoped_base_urls:
            return self._scoped_base_urls[curr]
        parent = parent_challenge_scope(curr)
        if parent and parent in self._scoped_base_urls:
            return self._scoped_base_urls[parent]
        return self._scoped_base_urls.get("__default__")

    @staticmethod
    def _current_scope() -> str:
        return get_active_tool_scope()

    def _touch_scope(self, scope: str) -> None:
        self._lru_seq += 1
        self._scope_last_used[scope] = self._lru_seq

    def is_scope_pinned(self, scope: str) -> bool:
        return self._pinned_scopes.get(scope, 0) > 0

    def pin_scope(self, scope: str | None = None) -> str:
        """Pin an active scope so LRU cleanup can never evict in-flight cookies."""
        target = scope or self._current_scope()
        self._scoped_jars.setdefault(target, {})
        self._pinned_scopes[target] = self._pinned_scopes.get(target, 0) + 1
        self._touch_scope(target)
        return target

    acquire_scope = pin_scope

    def unpin_scope(self, scope: str | None = None) -> None:
        """Release a prior pin on scope and reclaim excess idle scopes by LRU."""
        target = scope or self._current_scope()
        cur = self._pinned_scopes.get(target, 0)
        if cur <= 1:
            self._pinned_scopes.pop(target, None)
        else:
            self._pinned_scopes[target] = cur - 1
        self._touch_scope(target)
        self._evict_idle_scopes(keep_scope=target)

    release_scope = unpin_scope

    def _evict_idle_scopes(self, *, keep_scope: str | None = None) -> None:
        while len(self._scoped_jars) > self._MAX_SCOPES:
            idle_candidates = [
                k
                for k in self._scoped_jars
                if k != keep_scope and k != "__default__" and not self.is_scope_pinned(k)
            ]
            if not idle_candidates:
                break
            lru_key = min(idle_candidates, key=lambda k: self._scope_last_used.get(k, 0))
            self._scoped_jars.pop(lru_key, None)
            self._scoped_base_urls.pop(lru_key, None)
            self._scope_last_used.pop(lru_key, None)

    @property
    def _session_jars(self) -> dict[str, httpx.Cookies]:
        curr = self._current_scope()
        self._touch_scope(curr)
        return self._scoped_jars.setdefault(curr, {})

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        """Bind cookie jars strictly to (challenge_id, instance_generation) in ContextVar."""
        scope = f"{challenge_id}::gen={generation}"
        set_active_tool_scope(scope)
        self._scoped_jars.setdefault(scope, {})
        self._touch_scope(scope)
        self._evict_idle_scopes(keep_scope=scope)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        """Clear cookie jars for a challenge (all generations) or active ContextVar scope."""
        if challenge_id is None:
            curr = self._current_scope()
            self._scoped_jars.pop(curr, None)
            self._scoped_base_urls.pop(curr, None)
            self._pinned_scopes.pop(curr, None)
            self._scope_last_used.pop(curr, None)
            self._scoped_jars[curr] = {}
            return
        prefix = f"{challenge_id}::"
        for key in [k for k in self._scoped_jars if k == challenge_id or k.startswith(prefix)]:
            self._scoped_jars.pop(key, None)
            self._scoped_base_urls.pop(key, None)
            self._pinned_scopes.pop(key, None)
            self._scope_last_used.pop(key, None)

    def clear_sessions(self, *, all_scopes: bool = False) -> None:
        if all_scopes:
            curr = self._current_scope()
            self._scoped_jars.clear()
            self._pinned_scopes.clear()
            self._scope_last_used.clear()
            self._scoped_jars[curr] = {}
        else:
            self._session_jars.clear()

    def export_scoped_sessions(self, scope: str | None = None) -> dict[str, dict[str, str]]:
        """Export non-empty {session_name: {cookie_name: cookie_val}} for the target scope."""
        target_scope = scope or self._current_scope()
        jars = self._scoped_jars.get(target_scope, {})
        exported: dict[str, dict[str, str]] = {}
        for sess_name, jar in jars.items():
            cookies_dict = {str(c.name): str(c.value) for c in jar.jar if c.name}
            if cookies_dict:
                exported[sess_name] = cookies_dict
        return exported

    def export_scoped_cookie_details(self, scope: str | None = None) -> dict[str, list[dict[str, str]]]:
        """Export non-empty {session_name: [{name, value, domain, path}]} preserving Cookie domain/path."""
        target_scope = scope or self._current_scope()
        jars = self._scoped_jars.get(target_scope, {})
        exported: dict[str, list[dict[str, str]]] = {}
        for sess_name, jar in jars.items():
            items = [
                {
                    "name": str(c.name),
                    "value": str(c.value or ""),
                    "domain": str(getattr(c, "domain", "") or ""),
                    "path": str(getattr(c, "path", "/") or "/"),
                }
                for c in jar.jar
                if c.name
            ]
            if items:
                exported[sess_name] = items
        return exported

    def import_scoped_sessions(
        self,
        scope: str | None,
        sessions: dict[str, dict[str, str]],
        default_url: str = "",
    ) -> int:
        """Seed cookie jars for the target scope without mutating any sibling scope."""
        if not sessions:
            return 0
        target_scope = scope or self._current_scope()
        jars = self._scoped_jars.setdefault(target_scope, {})
        self._touch_scope(target_scope)
        self._evict_idle_scopes(keep_scope=target_scope)
        default_domain = urlsplit(default_url).hostname or None if default_url else None
        loaded = 0
        for sess_name, cookies_map in sessions.items():
            sname = str(sess_name).strip()
            if not sname or not cookies_map:
                continue
            jar = jars.setdefault(sname, httpx.Cookies())
            for k, v in cookies_map.items():
                jar.set(str(k), str(v), domain=default_domain, path="/")
            loaded += 1
        return loaded

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        url = resolve_scoped_url(str(kwargs.get("url", "")).strip(), self._get_default_base_url())
        if not url:
            return ToolResult(ok=False, summary="Empty URL.", error="empty_url")
        if not (url.startswith("http://") or url.startswith("https://")):
            return ToolResult(ok=False, summary=f"Invalid HTTP URL scheme: {url}", error="invalid_url")
        if self._is_peer_blocked_url(url):
            return ToolResult(
                ok=False,
                summary=CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
                error=CROSS_CHALLENGE_IP_ERROR,
            )

        method = str(kwargs.get("method", "GET")).upper()
        if self.read_only and method not in self._READ_ONLY_METHODS:
            return ToolResult(
                ok=False,
                summary=f"HTTP method '{method}' blocked in read-only subagent HttpTool.",
                error="http_method_not_allowed_readonly",
            )
        headers = dict(kwargs.get("headers") or {}) or None
        explicit_cookies = kwargs.get("cookies") or {}
        params = dict(kwargs.get("params") or {}) or None
        data = kwargs.get("data")
        json_body = kwargs.get("json_body")
        follow_redirects = bool(kwargs.get("follow_redirects", False))
        verify_tls = bool(kwargs.get("verify_tls", True))

        scope = get_active_tool_scope() or "__default__"
        cid = self._resolve_challenge_id(scope)
        _, cur_gen = resolve_tool_scope_challenge_and_gen(scope)
        cred_ref = str(kwargs.get("cred_ref") or "").strip()
        cred_purpose = str(kwargs.get("cred_purpose") or "").strip().lower()
        auth_oracle = str(kwargs.get("auth_oracle") or "").strip()
        control_headers = dict(headers or {})
        control_params = dict(params or {}) if params is not None else None
        control_data = data
        control_json = json_body
        user = ""
        secret = ""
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
            if headers:
                headers, ch = _substitute_cred_placeholders(headers, user, secret)
                used_placeholder = used_placeholder or ch
            if params:
                params, ch = _substitute_cred_placeholders(params, user, secret)
                used_placeholder = used_placeholder or ch
            if data is not None:
                data, ch = _substitute_cred_placeholders(data, user, secret)
                used_placeholder = used_placeholder or ch
            if json_body is not None:
                json_body, ch = _substitute_cred_placeholders(json_body, user, secret)
                used_placeholder = used_placeholder or ch

            req_headers = dict(headers or {})
            if cred_purpose in ("http_basic", "basic"):
                raw_pair = f"{user}:{secret}".encode("utf-8")
                req_headers["Authorization"] = f"Basic {base64.b64encode(raw_pair).decode('ascii')}"
                headers = req_headers
            elif cred_purpose in ("api", "bearer", "token"):
                tok = str(auth_params.get("bearer_token") or secret)
                req_headers["Authorization"] = f"Bearer {tok}"
                headers = req_headers
            elif cred_purpose in ("http_form", "form") and method in ("POST", "PUT", "PATCH"):
                if used_placeholder:
                    pass
                elif isinstance(json_body, dict):
                    json_body = dict(json_body)
                    json_body.setdefault("username", user)
                    json_body.setdefault("password", secret)
                elif isinstance(data, dict):
                    data = dict(data)
                    data.setdefault("username", user)
                    data.setdefault("password", secret)
                elif data is None:
                    data = {"username": user, "password": secret}
            elif (
                not used_placeholder
                and user
                and secret
                and not any(k.lower() == "authorization" for k in req_headers)
            ):
                raw_pair = f"{user}:{secret}".encode("utf-8")
                req_headers["Authorization"] = f"Basic {base64.b64encode(raw_pair).decode('ascii')}"
                headers = req_headers
        raw_timeout = kwargs.get("timeout_sec", DEFAULT_TOOL_TIMEOUT_SEC)
        try:
            timeout_val = float(raw_timeout)
            if math.isnan(timeout_val):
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
        timeout = max(0.1, min(timeout_val, MAX_TOOL_TIMEOUT_SEC))

        session_name = str(kwargs.get("session_name") or "").strip()
        if session_name and kwargs.get("reset_session"):
            self._session_jars.pop(session_name, None)

        target_domain = urlsplit(url).hostname or None
        jar: httpx.Cookies | None = None
        if session_name:
            jar = self._session_jars.setdefault(session_name, httpx.Cookies())
            for k, v in explicit_cookies.items():
                jar.set(str(k), str(v), domain=target_domain, path="/")
        elif explicit_cookies:
            jar = httpx.Cookies()
            for k, v in explicit_cookies.items():
                jar.set(str(k), str(v), domain=target_domain, path="/")

        target_host_port = self._extract_host_port(url)
        bytes_capped = False
        raw_chunks: list[bytes] = []
        total_read = 0
        try:
            async with httpx.AsyncClient(
                cookies=jar,
                follow_redirects=follow_redirects,
                verify=verify_tls,
                timeout=timeout,
                transport=self._transport,
            ) as client:
                req_kwargs: dict[str, Any] = {
                    "headers": headers,
                    "params": params,
                }
                if json_body is not None:
                    req_kwargs["json"] = json_body
                elif isinstance(data, dict):
                    req_kwargs["data"] = data
                elif data is not None:
                    req_kwargs["content"] = data if isinstance(data, (str, bytes)) else str(data)

                async with client.stream(method, url, **req_kwargs) as resp:
                    status_code = resp.status_code
                    reason_phrase = resp.reason_phrase
                    final_url = str(resp.url)
                    redirect_count = len(resp.history)
                    resp_headers = list(resp.headers.items())
                    resp_encoding = resp.encoding or "utf-8"
                    resp_cookies = resp.cookies
                    # P2-2: follow_redirects can land on a peer challenge IP after the
                    # initial-URL gate passed; re-check the final URL before reading or
                    # returning any body (early return also skips persisting peer cookies
                    # into the session jar). Unbound getter -> always False, zero change.
                    if self._is_peer_blocked_url(final_url):
                        return ToolResult(
                            ok=False,
                            summary=CROSS_CHALLENGE_IP_BLOCKED_SUMMARY,
                            error=CROSS_CHALLENGE_IP_ERROR,
                        )
                    async for chunk in resp.aiter_bytes(65536):
                        if not chunk:
                            continue
                        rem = self.max_response_bytes - total_read
                        if rem <= 0:
                            bytes_capped = True
                            break
                        if len(chunk) > rem:
                            raw_chunks.append(chunk[:rem])
                            total_read = self.max_response_bytes
                            bytes_capped = True
                            break
                        raw_chunks.append(chunk)
                        total_read += len(chunk)
                if session_name:
                    self._session_jars[session_name] = client.cookies
            self._record_target_health(
                ok=int(status_code) < 400,
                status_code=int(status_code),
                host_port=target_host_port,
            )
        except httpx.TimeoutException as exc:
            self._record_target_health(ok=False, error=type(exc).__name__, host_port=target_host_port)
            return ToolResult(
                ok=False,
                summary=(
                    f"HTTP {method} {url} timed out after {timeout:.1f}s (类型={type(exc).__name__}).\n"
                    "[诊断] 目标未响应：端口未监听/防火墙丢包/服务过慢；先 nmap -sV -Pn 确认端口，或调大 timeout_sec。"
                ),
                error="timeout",
            )
        except httpx.ConnectError as exc:
            self._record_target_health(ok=False, error=type(exc).__name__, host_port=target_host_port)
            exc_str = str(exc)
            low = exc_str.lower() + type(exc).__name__.lower()
            if "tls" in low or "ssl" in low or "certificate" in low:
                hint = "TLS 异常：可先 verify_tls=false 复测，确认是否自签证书/协议版本问题。"
            elif "refused" in low:
                hint = "连接被拒：目标端口未监听或被防火墙拦截，先 nmap -sV -Pn 确认端口。"
            else:
                hint = "连接不可达：检查目标地址/网络路由/DNS 是否正确。"
            return ToolResult(
                ok=False,
                summary=f"HTTP {method} {url} 连接失败: {type(exc).__name__}: {exc_str[:300]}\n[诊断] {hint}",
                error=type(exc).__name__,
            )
        # httpx (0.28.x) has no TLSException attribute; referencing it directly would raise
        # AttributeError during exception matching and mask the real error (e.g. ReadError).
        # getattr fallback () = never matches on such versions; TLS failures surface via the
        # ConnectError branch above, all other HTTPError types keep structured diagnostics.
        except getattr(httpx, "TLSException", ()) as exc:
            self._record_target_health(ok=False, error=type(exc).__name__, host_port=target_host_port)
            return ToolResult(
                ok=False,
                summary=(
                    f"HTTP {method} {url} TLS 握手失败: {type(exc).__name__}: {str(exc)[:300]}\n"
                    "[诊断] TLS 异常：可先 verify_tls=false 复测，确认是否自签证书/协议版本问题。"
                ),
                error=type(exc).__name__,
            )
        except httpx.HTTPError as exc:
            self._record_target_health(ok=False, error=type(exc).__name__, host_port=target_host_port)
            return ToolResult(
                ok=False,
                summary=f"HTTP {method} {url} failed: {type(exc).__name__}: {exc}",
                error=type(exc).__name__,
            )

        header_lines = "\n".join(f"  {k}: {v}" for k, v in resp_headers)
        redirect_chain = (
            "\nRedirect-Chain: " + " -> ".join(str(h.request.url) for h in resp.history)
            if resp.history
            else ""
        )
        jar_obj = self._session_jars[session_name] if session_name else resp_cookies
        cookie_entries = [
            f"{c.name}={c.value} (domain={c.domain or target_domain or ''}, path={c.path or '/'})"
            for c in jar_obj.jar
        ]
        cookie_summary = "; ".join(cookie_entries) if cookie_entries else "(none)"
        raw_bytes = b"".join(raw_chunks)
        body_text = raw_bytes.decode(resp_encoding, errors="replace")
        cap_header_tag = ""
        if bytes_capped:
            cap_header_tag = f", [truncated_stream_limit] [RESPONSE_BYTES_CAPPED >{self.max_response_bytes}]"
            body_text += (
                f"\n... [truncated_stream_limit] [RESPONSE_BYTES_CAPPED >{self.max_response_bytes}]\n"
                "[诊断] 大响应已按字节上限流式截断，非工具崩溃；full_log_path 仅保存了已读入的 "
                'max_response_bytes 截断前缀日志（用 code_inspect(action="read_lines") 读取），'
                "或改用更精确路径/参数缩小响应后重试 http_client。"
            )
        session_tag = f"Session: {session_name}\n" if session_name else ""
        formatted = (
            f"HTTP {status_code} {reason_phrase}\n"
            f"Final-URL: {final_url}\n"
            f"Redirects: {redirect_count}{redirect_chain}\n"
            f"{session_tag}"
            f"Headers:\n{header_lines}\n"
            f"Cookies: {cookie_summary}\n"
            f"Body ({len(body_text)} chars{cap_header_tag}):\n{body_text}"
        )
        if self._broker is not None:
            formatted = scrub_tool_output_with_broker(formatted, self._broker, cid)
        summary, truncated, full_log_path = truncate_output(
            formatted,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        verify_capability = bool(
            cred_ref
            and self._broker is not None
            and 200 <= int(status_code) < 300
            and cred_purpose in ("http_basic", "basic", "api", "bearer", "token", "http_form", "form")
            and _oracle_matches(summary, auth_oracle)
            and not _oracle_uses_secret(auth_oracle, user, secret)
            and not _request_contains_oracle(
                auth_oracle,
                url=url,
                headers=headers,
                params=params,
                data=data,
                json_body=json_body,
            )
            and _AUTH_FAILURE_RE.search(body_text) is None
        )
        if verify_capability:
            control_public = await _control_shares_oracle(
                method=method,
                url=url,
                headers=control_headers,
                params=control_params,
                data=control_data,
                json_body=control_json,
                follow_redirects=follow_redirects,
                verify_tls=verify_tls,
                timeout=timeout,
                transport=self._transport,
                oracle=auth_oracle,
                peer_check=self._is_peer_blocked_url,
                secrets=_credential_variants(user, secret),
            )
            verify_capability = control_public is False
        if verify_capability:
            rec_fn = getattr(self._broker, "record_auth_capability", None)
            if callable(rec_fn):
                rec_fn(
                    cid,
                    cred_ref=cred_ref,
                    role=cred_purpose,
                    access_level=f"http_{cred_purpose}",
                    replay_ref=f"http_client:{method} {url}:{cred_ref}",
                    evidence_ref=(
                        f"log:{full_log_path}"
                        if full_log_path
                        else f"http:{status_code}:{cred_ref}"
                    ),
                    verified_gen=cur_gen,
                    service=cred_purpose,
                )
        return ToolResult(
            ok=True,
            summary=summary,
            full_log_path=full_log_path,
            truncated=bool(truncated or bytes_capped),
        )
