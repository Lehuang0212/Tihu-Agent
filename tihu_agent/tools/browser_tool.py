"""Headless browser inspection tool (Playwright) with timeout, truncation, and scoped cookies."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    MAX_TOOL_TIMEOUT_SEC,
    BaseTool,
    ToolResult,
    get_active_tool_scope,
    set_active_tool_scope,
    truncate_output,
)

try:  # Optional runtime dependency; graceful error returned when absent
    from playwright.async_api import async_playwright
except ImportError:  # pragma: no cover - verified explicitly via mock/import tests
    async_playwright = None  # type: ignore[assignment]


class BrowserTool(BaseTool):
    """Inspect JS-rendered web pages, submit forms, and manage scoped browser cookies via Playwright."""

    name = "browser_inspect"
    description = (
        "Render a web page in a headless Chromium browser to inspect post-JS DOM text, console logs, "
        "cookies, or fill/submit interactive HTML forms. Actions: 'navigate', 'fill_form', 'get_state'."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["navigate", "fill_form", "get_state"],
                "description": "Browser operation to perform.",
            },
            "url": {
                "type": "string",
                "description": "Target HTTP/HTTPS URL (required for 'navigate' and 'fill_form').",
            },
            "session_name": {
                "type": "string",
                "description": "Optional scoped cookie session name (default 'default') persisted across turns.",
            },
            "reset_session": {
                "type": "boolean",
                "description": "Clear stored browser cookies for 'session_name' before executing.",
            },
            "wait_until": {
                "type": "string",
                "enum": ["load", "domcontentloaded", "networkidle"],
                "description": "Page readiness event (default 'networkidle').",
            },
            "wait_ms": {
                "type": "integer",
                "description": "Extra milliseconds to wait after load/submit for client-side scripts (0-10000, default 500).",
            },
            "form_fields": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Mapping of CSS selector -> value to fill when action='fill_form'.",
            },
            "submit_selector": {
                "type": "string",
                "description": "Optional CSS selector to click to submit a form (or press Enter on last field if omitted).",
            },
            "click_selector": {
                "type": "string",
                "description": "Optional CSS selector to click after page load.",
            },
            "js_expr": {
                "type": "string",
                "description": "Optional read-only JavaScript expression to evaluate on the page.",
            },
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional extra HTTP headers for the browser context.",
            },
            "cookies": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Optional cookie key-value pairs injected for the target URL origin.",
            },
            "timeout_sec": {
                "type": "number",
                "description": "Execution timeout in seconds (0.1 to 120, default 30).",
            },
        },
        "required": ["action"],
        "additionalProperties": False,
    }

    _MAX_SCOPES = 16

    def __init__(self) -> None:
        self._scoped_cookies: dict[str, dict[str, list[dict[str, Any]]]] = {"__default__": {}}
        self._last_url_by_scope: dict[str, dict[str, str]] = {"__default__": {}}

    @staticmethod
    def _current_scope() -> str:
        return get_active_tool_scope()

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        """Isolate stored browser cookies strictly per (challenge_id, instance_generation) in ContextVar."""
        scope = f"{challenge_id}::gen={generation}"
        set_active_tool_scope(scope)
        self._scoped_cookies.setdefault(scope, {})
        self._last_url_by_scope.setdefault(scope, {})
        while len(self._scoped_cookies) > self._MAX_SCOPES:
            oldest = next((k for k in self._scoped_cookies if k != scope), None)
            if oldest is None:
                break
            self._scoped_cookies.pop(oldest, None)
            self._last_url_by_scope.pop(oldest, None)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        """Clear stored browser state for a challenge or active ContextVar scope."""
        if challenge_id is None:
            curr = self._current_scope()
            self._scoped_cookies[curr] = {}
            self._last_url_by_scope[curr] = {}
            return
        prefix = f"{challenge_id}::"
        for key in [k for k in self._scoped_cookies if k.startswith(prefix)]:
            self._scoped_cookies.pop(key, None)
            self._last_url_by_scope.pop(key, None)

    def _get_session_cookies(self, session_name: str) -> list[dict[str, Any]]:
        return self._scoped_cookies.setdefault(self._current_scope(), {}).get(session_name, [])

    def _set_session_cookies(self, session_name: str, cookies: list[dict[str, Any]], url: str) -> None:
        curr = self._current_scope()
        self._scoped_cookies.setdefault(curr, {})[session_name] = cookies
        if url:
            self._last_url_by_scope.setdefault(curr, {})[session_name] = url

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        action = str(kwargs.get("action", "")).strip()
        session_name = str(kwargs.get("session_name") or "default").strip() or "default"
        curr = self._current_scope()

        if kwargs.get("reset_session"):
            self._scoped_cookies.setdefault(curr, {}).pop(session_name, None)
            self._last_url_by_scope.setdefault(curr, {}).pop(session_name, None)

        if action == "get_state":
            stored = self._get_session_cookies(session_name)
            last_url = self._last_url_by_scope.get(curr, {}).get(session_name, "(none)")
            cookie_lines = [
                f"- {c.get('name')}={c.get('value')} (domain={c.get('domain')}, path={c.get('path')})"
                for c in stored
            ]
            raw = (
                f"Browser session '{session_name}' (last_url={last_url}):\n"
                + ("\n".join(cookie_lines) if cookie_lines else "(no stored cookies)")
            )
            summary, truncated, full_log = truncate_output(
                raw, max_chars=MAX_TOOL_SUMMARY_CHARS, log_dir=log_dir, tool_name=self.name
            )
            return ToolResult(ok=True, summary=summary, full_log_path=full_log, truncated=truncated)

        if action not in ("navigate", "fill_form"):
            return ToolResult(ok=False, summary=f"Unsupported action: {action}", error="invalid_action")

        url = str(kwargs.get("url") or "").strip()
        if not url:
            return ToolResult(ok=False, summary="Missing required 'url'.", error="empty_url")
        if not (url.startswith("http://") or url.startswith("https://")):
            return ToolResult(ok=False, summary=f"Invalid URL scheme: {url}", error="invalid_url")

        if async_playwright is None:
            return ToolResult(
                ok=False,
                summary="Playwright is not installed in this runtime environment.",
                error="playwright_unavailable",
            )

        wait_until = str(kwargs.get("wait_until") or "networkidle")
        if wait_until not in ("load", "domcontentloaded", "networkidle"):
            wait_until = "networkidle"
        wait_ms = max(0, min(int(kwargs.get("wait_ms", 500)), 10000))
        raw_timeout = float(kwargs.get("timeout_sec", DEFAULT_TOOL_TIMEOUT_SEC))
        timeout_ms = int(max(1.0, min(raw_timeout, MAX_TOOL_TIMEOUT_SEC)) * 1000)

        headers = kwargs.get("headers") or None
        explicit_cookies = kwargs.get("cookies") or {}
        form_fields = kwargs.get("form_fields") or {}
        submit_selector = kwargs.get("submit_selector")
        click_selector = kwargs.get("click_selector")
        js_expr = kwargs.get("js_expr")

        console_logs: list[str] = []
        page_errors: list[str] = []
        status_code: int | None = None

        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-dev-shm-usage"],
                )
                try:
                    ctx_kwargs: dict[str, Any] = {"ignore_https_errors": True}
                    if isinstance(headers, dict) and headers:
                        ctx_kwargs["extra_http_headers"] = {str(k): str(v) for k, v in headers.items()}
                    context = await browser.new_context(**ctx_kwargs)

                    seed_cookies = list(self._get_session_cookies(session_name))
                    if isinstance(explicit_cookies, dict):
                        for k, v in explicit_cookies.items():
                            seed_cookies.append({"name": str(k), "value": str(v), "url": url})
                    if seed_cookies:
                        await context.add_cookies(seed_cookies)

                    page = await context.new_page()
                    page.set_default_timeout(timeout_ms)
                    page.on("console", lambda msg: console_logs.append(f"[{msg.type}] {msg.text}"[:300]))
                    page.on("pageerror", lambda err: page_errors.append(str(err)[:300]))

                    resp = await page.goto(url, wait_until=wait_until, timeout=timeout_ms)
                    if resp is not None:
                        status_code = resp.status

                    if action == "fill_form" and isinstance(form_fields, dict):
                        last_selector: str | None = None
                        for sel, val in form_fields.items():
                            last_selector = str(sel)
                            await page.fill(last_selector, str(val))
                        if submit_selector:
                            await page.click(str(submit_selector))
                        elif last_selector:
                            await page.press(last_selector, "Enter")

                    if click_selector:
                        await page.click(str(click_selector))

                    if wait_ms > 0:
                        await page.wait_for_timeout(wait_ms)

                    final_url = page.url
                    title = await page.title()
                    try:
                        visible_text = await page.inner_text("body")
                    except Exception:
                        visible_text = await page.content()
                    html_snippet = await page.content()

                    js_result_str = ""
                    if js_expr:
                        try:
                            js_val = await page.evaluate(str(js_expr))
                            js_result_str = f"\nJS-Eval: {js_val!r}"
                        except Exception as js_exc:
                            js_result_str = f"\nJS-Eval-Error: {js_exc}"

                    updated_cookies = await context.cookies()
                    self._set_session_cookies(session_name, updated_cookies, final_url)
                finally:
                    await browser.close()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            msg = str(exc)
            err_code = "playwright_unavailable" if "Executable doesn't exist" in msg else type(exc).__name__
            return ToolResult(
                ok=False,
                summary=f"Browser action '{action}' on {url} failed: {type(exc).__name__}: {msg[:400]}",
                error=err_code,
            )

        cookie_summary = "; ".join(f"{c.get('name')}={c.get('value')}" for c in updated_cookies) or "(none)"
        console_block = "\n".join(console_logs[:20]) if console_logs else "(none)"
        err_block = "\n".join(page_errors[:10]) if page_errors else "(none)"
        rendered = (
            f"Browser {action} status={status_code} Final-URL: {final_url}\n"
            f"Title: {title}\n"
            f"Session: {session_name}\n"
            f"Cookies: {cookie_summary}"
            f"{js_result_str}\n"
            f"Console:\n{console_block}\n"
            f"Page-Errors:\n{err_block}\n"
            f"Visible-Text:\n{visible_text}\n"
            f"DOM-HTML ({len(html_snippet)} chars):\n{html_snippet[:4000]}"
        )
        summary, truncated, full_log = truncate_output(
            rendered, max_chars=MAX_TOOL_SUMMARY_CHARS, log_dir=log_dir, tool_name=self.name
        )
        return ToolResult(
            ok=True,
            summary=summary,
            full_log_path=full_log,
            truncated=truncated,
        )
