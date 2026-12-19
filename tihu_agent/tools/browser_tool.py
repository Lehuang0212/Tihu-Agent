"""Headless browser inspection tool (Playwright) with timeout, truncation, and scoped cookies."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

from tihu_agent.tools.base import (
    DEFAULT_TOOL_TIMEOUT_SEC,
    MAX_TOOL_SUMMARY_CHARS,
    MAX_TOOL_TIMEOUT_SEC,
    BaseTool,
    ToolResult,
    get_active_tool_scope,
    parent_challenge_scope,
    resolve_scoped_url,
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
        "Headless Chromium for JS DOM, console logs, cookies, and form submit. Actions: 'navigate', 'fill_form', 'get_state'."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["navigate", "fill_form", "get_state"],
                "description": "Browser action.",
            },
            "url": {"type": "string", "description": "Target URL."},
            "session_name": {"type": "string", "description": "Cookie session name (default 'default')."},
            "reset_session": {"type": "boolean", "description": "Clear session cookies first."},
            "wait_until": {
                "type": "string",
                "enum": ["load", "domcontentloaded", "networkidle"],
                "description": "Wait event (default 'domcontentloaded').",
            },
            "wait_ms": {"type": "integer", "description": "Post-load wait ms (0-10000, default 500)."},
            "form_fields": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "CSS selector -> value map for fill_form.",
            },
            "submit_selector": {"type": "string", "description": "CSS selector to submit form."},
            "click_selector": {"type": "string", "description": "CSS selector to click after load."},
            "js_expr": {"type": "string", "description": "Read-only JS expression to evaluate."},
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Extra HTTP headers.",
            },
            "cookies": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "description": "Cookies injected for target origin.",
            },
            "timeout_sec": {"type": "number", "description": "Timeout sec (0.1-120, default 30)."},
        },
        "required": ["action"],
        "additionalProperties": False,
    }

    _MAX_SCOPES = 64

    def __init__(self) -> None:
        self._scoped_cookies: dict[str, dict[str, list[dict[str, Any]]]] = {"__default__": {}}
        self._last_url_by_scope: dict[str, dict[str, str]] = {"__default__": {}}
        self._scoped_base_urls: dict[str, str] = {}
        self._pinned_scopes: dict[str, int] = {}
        self._scope_last_used: dict[str, int] = {"__default__": 0}
        self._lru_seq: int = 0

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
        """Pin an active browser scope so LRU cleanup never evicts running tasks."""
        target = scope or self._current_scope()
        self._scoped_cookies.setdefault(target, {})
        self._last_url_by_scope.setdefault(target, {})
        self._pinned_scopes[target] = self._pinned_scopes.get(target, 0) + 1
        self._touch_scope(target)
        return target

    acquire_scope = pin_scope

    def unpin_scope(self, scope: str | None = None) -> None:
        """Release a prior pin on browser scope and reclaim excess idle scopes by LRU."""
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
        while len(self._scoped_cookies) > self._MAX_SCOPES:
            idle_candidates = [
                k
                for k in self._scoped_cookies
                if k != keep_scope and k != "__default__" and not self.is_scope_pinned(k)
            ]
            if not idle_candidates:
                break
            lru_key = min(idle_candidates, key=lambda k: self._scope_last_used.get(k, 0))
            self._scoped_cookies.pop(lru_key, None)
            self._last_url_by_scope.pop(lru_key, None)
            self._scoped_base_urls.pop(lru_key, None)
            self._scope_last_used.pop(lru_key, None)

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        """Isolate stored browser cookies strictly per (challenge_id, instance_generation) in ContextVar."""
        scope = f"{challenge_id}::gen={generation}"
        set_active_tool_scope(scope)
        self._scoped_cookies.setdefault(scope, {})
        self._last_url_by_scope.setdefault(scope, {})
        self._touch_scope(scope)
        self._evict_idle_scopes(keep_scope=scope)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        """Clear stored browser state for a challenge or active ContextVar scope."""
        if challenge_id is None:
            curr = self._current_scope()
            self._scoped_cookies[curr] = {}
            self._last_url_by_scope[curr] = {}
            self._scoped_base_urls.pop(curr, None)
            self._pinned_scopes.pop(curr, None)
            self._scope_last_used.pop(curr, None)
            return
        prefix = f"{challenge_id}::"
        for key in [k for k in self._scoped_cookies if k == challenge_id or k.startswith(prefix)]:
            self._scoped_cookies.pop(key, None)
            self._last_url_by_scope.pop(key, None)
            self._scoped_base_urls.pop(key, None)
            self._pinned_scopes.pop(key, None)
            self._scope_last_used.pop(key, None)

    def _get_session_cookies(self, session_name: str) -> list[dict[str, Any]]:
        return self._scoped_cookies.setdefault(self._current_scope(), {}).get(session_name, [])

    def _set_session_cookies(self, session_name: str, cookies: list[dict[str, Any]], url: str) -> None:
        curr = self._current_scope()
        self._scoped_cookies.setdefault(curr, {})[session_name] = cookies
        if url:
            self._last_url_by_scope.setdefault(curr, {})[session_name] = url

    def export_scoped_sessions(self, scope: str | None = None) -> dict[str, dict[str, str]]:
        """Export non-empty {session_name: {name: value}} cookies for the requested scope."""
        target_scope = scope or self._current_scope()
        sess_map = self._scoped_cookies.get(target_scope, {})
        exported: dict[str, dict[str, str]] = {}
        for sess_name, cookie_list in sess_map.items():
            cookies_dict = {
                str(c["name"]): str(c.get("value", ""))
                for c in cookie_list
                if c.get("name")
            }
            if cookies_dict:
                exported[sess_name] = cookies_dict
        return exported

    def import_scoped_sessions(
        self,
        scope: str | None,
        sessions: dict[str, dict[str, str]],
        default_url: str = "",
    ) -> int:
        """Seed scoped browser cookies from {session_name: {name: value}} cleanly."""
        if not sessions:
            return 0
        target_scope = scope or self._current_scope()
        sess_map = self._scoped_cookies.setdefault(target_scope, {})
        url_map = self._last_url_by_scope.setdefault(target_scope, {})
        self._touch_scope(target_scope)
        self._evict_idle_scopes(keep_scope=target_scope)
        loaded = 0
        for sess_name, cookies_dict in sessions.items():
            sname = str(sess_name).strip()
            if not sname or not cookies_dict:
                continue
            existing = list(sess_map.get(sname, []))
            by_name: dict[str, dict[str, Any]] = {
                str(c["name"]): dict(c) for c in existing if c.get("name")
            }
            for k, v in cookies_dict.items():
                c_obj: dict[str, Any] = {"name": str(k), "value": str(v)}
                if default_url:
                    c_obj["url"] = default_url
                by_name[str(k)] = c_obj
            sess_map[sname] = list(by_name.values())
            if default_url:
                url_map.setdefault(sname, default_url)
            loaded += 1
        return loaded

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

        url = resolve_scoped_url(str(kwargs.get("url") or "").strip(), self._get_default_base_url())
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

        wait_until = str(kwargs.get("wait_until") or "domcontentloaded")
        if wait_until not in ("load", "domcontentloaded", "networkidle"):
            wait_until = "domcontentloaded"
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
        dialogs: list[str] = []
        status_code: int | None = None
        deadline_ms = time.monotonic() * 1000.0 + timeout_ms

        def _rem_ms() -> int:
            return max(500, int(deadline_ms - time.monotonic() * 1000.0))

        def _on_dialog(dialog: Any) -> None:
            d_type = getattr(dialog, "type", "dialog")
            d_msg = getattr(dialog, "message", "")
            dialogs.append(f"[{d_type}] {d_msg}"[:300])
            dismiss_fn = getattr(dialog, "dismiss", None)
            if callable(dismiss_fn):
                try:
                    res = dismiss_fn()
                    if asyncio.iscoroutine(res):
                        asyncio.get_running_loop().create_task(res)
                except Exception:
                    pass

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

                    seed_cookies: list[dict[str, Any]] = []
                    for c_item in self._get_session_cookies(session_name):
                        c_copy = dict(c_item)
                        if "url" not in c_copy and "domain" not in c_copy:
                            c_copy["url"] = url
                        seed_cookies.append(c_copy)
                    if isinstance(explicit_cookies, dict):
                        for k, v in explicit_cookies.items():
                            seed_cookies.append({"name": str(k), "value": str(v), "url": url})
                    if seed_cookies:
                        await context.add_cookies(seed_cookies)

                    page = await context.new_page()
                    page.set_default_timeout(timeout_ms)
                    page.on("console", lambda msg: console_logs.append(f"[{msg.type}] {msg.text}"[:300]))
                    page.on("pageerror", lambda err: page_errors.append(str(err)[:300]))
                    page.on("dialog", _on_dialog)

                    resp = await page.goto(url, wait_until=wait_until, timeout=_rem_ms())
                    if resp is not None:
                        status_code = resp.status

                    if action == "fill_form" and isinstance(form_fields, dict):
                        last_selector: str | None = None
                        for sel, val in form_fields.items():
                            last_selector = str(sel)
                            page.set_default_timeout(_rem_ms())
                            await page.fill(last_selector, str(val))
                        if submit_selector:
                            page.set_default_timeout(_rem_ms())
                            await page.click(str(submit_selector))
                        elif last_selector:
                            page.set_default_timeout(_rem_ms())
                            await page.press(last_selector, "Enter")

                    if click_selector:
                        page.set_default_timeout(_rem_ms())
                        await page.click(str(click_selector))

                    if wait_ms > 0:
                        rem_wait = min(wait_ms, _rem_ms())
                        if rem_wait > 0:
                            await page.wait_for_timeout(rem_wait)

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
            hint = ""
            low = msg.lower()
            if "refused" in low:
                hint = "\n[诊断] 连接被拒：目标端口未监听或被防火墙拦截，先 nmap -sV -Pn 确认端口。"
            elif "timeout" in low or "timed out" in low:
                hint = "\n[诊断] 页面加载超时：调大 timeout_sec 或改 wait_until='domcontentloaded' 缩短等待。"
            return ToolResult(
                ok=False,
                summary=f"Browser action '{action}' on {url} failed: {type(exc).__name__}: {msg[:400]}{hint}",
                error=err_code,
            )

        cookie_summary = "; ".join(f"{c.get('name')}={c.get('value')}" for c in updated_cookies) or "(none)"
        console_block = "\n".join(console_logs[:20]) if console_logs else "(none)"
        err_block = "\n".join(page_errors[:10]) if page_errors else "(none)"
        dialog_block = "\n".join(dialogs[:10]) if dialogs else "(none)"
        rendered = (
            f"Browser {action} status={status_code} Final-URL: {final_url}\n"
            f"Title: {title}\n"
            f"Session: {session_name}\n"
            f"Cookies: {cookie_summary}"
            f"{js_result_str}\n"
            f"Dialogs:\n{dialog_block}\n"
            f"Console:\n{console_block}\n"
            f"Page-Errors:\n{err_block}\n"
            f"Visible-Text:\n{visible_text}\n"
            f"DOM-HTML ({len(html_snippet)} chars):\n{html_snippet}"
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
