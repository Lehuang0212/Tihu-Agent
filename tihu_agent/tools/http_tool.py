"""Controlled HTTP client tool with optional persistent CookieJar sessions and truncation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    MAX_TOOL_TIMEOUT_SEC,
    BaseTool,
    ToolResult,
    truncate_output,
)


class HttpTool(BaseTool):
    """Controlled HTTP client supporting persistent cookie sessions, redirects, and truncation."""

    name = "http_client"
    description = (
        "Send a controlled HTTP/HTTPS request with explicit header, cookie, query, body, "
        "redirect control, and optional persistent 'session_name' cookie jar across turns."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "method": {
                "type": "string",
                "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
                "description": "HTTP method (default GET).",
            },
            "url": {"type": "string", "description": "Target HTTP/HTTPS URL."},
            "session_name": {
                "type": "string",
                "description": "Optional persistent cookie-jar session name (e.g. 'default', 'admin') to keep login cookies across turns.",
            },
            "reset_session": {
                "type": "boolean",
                "description": "Clear stored cookies for 'session_name' before sending.",
            },
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional HTTP headers.",
            },
            "cookies": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional cookies to send with the request.",
            },
            "params": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional query parameters.",
            },
            "data": {
                "type": "string",
                "description": "Optional raw request body string.",
            },
            "json_body": {
                "type": "object",
                "description": "Optional JSON request body.",
            },
            "follow_redirects": {
                "type": "boolean",
                "description": "Whether to automatically follow 3xx redirects (default false).",
            },
            "verify_tls": {
                "type": "boolean",
                "description": "Whether to verify TLS certificates (default true).",
            },
            "timeout_sec": {
                "type": "number",
                "description": "Request timeout in seconds (0.1 to 120, default 30).",
            },
        },
        "required": ["url"],
        "additionalProperties": False,
    }

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport
        self._session_jars: dict[str, httpx.Cookies] = {}

    def clear_sessions(self) -> None:
        self._session_jars.clear()

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        url = str(kwargs.get("url", "")).strip()
        if not url:
            return ToolResult(ok=False, summary="Empty URL.", error="empty_url")
        if not (url.startswith("http://") or url.startswith("https://")):
            return ToolResult(ok=False, summary=f"Invalid HTTP URL scheme: {url}", error="invalid_url")

        method = str(kwargs.get("method", "GET")).upper()
        headers = kwargs.get("headers") or None
        explicit_cookies = kwargs.get("cookies") or {}
        params = kwargs.get("params") or None
        data = kwargs.get("data")
        json_body = kwargs.get("json_body")
        follow_redirects = bool(kwargs.get("follow_redirects", False))
        verify_tls = bool(kwargs.get("verify_tls", True))
        raw_timeout = float(kwargs.get("timeout_sec", DEFAULT_TOOL_TIMEOUT_SEC))
        timeout = max(0.1, min(raw_timeout, MAX_TOOL_TIMEOUT_SEC))

        session_name = str(kwargs.get("session_name") or "").strip()
        if session_name and kwargs.get("reset_session"):
            self._session_jars.pop(session_name, None)

        jar: httpx.Cookies | None = None
        if session_name:
            jar = self._session_jars.setdefault(session_name, httpx.Cookies())
            for k, v in explicit_cookies.items():
                jar.set(str(k), str(v))
        elif explicit_cookies:
            jar = httpx.Cookies()
            for k, v in explicit_cookies.items():
                jar.set(str(k), str(v))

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
                elif data is not None:
                    req_kwargs["content"] = data if isinstance(data, (str, bytes)) else str(data)

                resp = await client.request(method, url, **req_kwargs)
                if session_name:
                    self._session_jars[session_name] = client.cookies
        except httpx.TimeoutException:
            return ToolResult(
                ok=False,
                summary=f"HTTP {method} {url} timed out after {timeout:.1f}s.",
                error="timeout",
            )
        except httpx.HTTPError as exc:
            return ToolResult(
                ok=False,
                summary=f"HTTP {method} {url} failed: {type(exc).__name__}: {exc}",
                error=type(exc).__name__,
            )

        header_lines = "\n".join(f"  {k}: {v}" for k, v in resp.headers.items())
        cookie_dict = dict(self._session_jars[session_name]) if session_name else dict(resp.cookies)
        body_text = resp.text
        session_tag = f"Session: {session_name}\n" if session_name else ""
        formatted = (
            f"HTTP {resp.status_code} {resp.reason_phrase}\n"
            f"Final-URL: {resp.url}\n"
            f"Redirects: {len(resp.history)}\n"
            f"{session_tag}"
            f"Headers:\n{header_lines}\n"
            f"Cookies: {cookie_dict}\n"
            f"Body ({len(body_text)} chars):\n{body_text}"
        )
        summary, truncated, full_log_path = truncate_output(
            formatted,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir,
            tool_name=self.name,
        )
        return ToolResult(
            ok=True,
            summary=summary,
            full_log_path=full_log_path,
            truncated=truncated,
        )
