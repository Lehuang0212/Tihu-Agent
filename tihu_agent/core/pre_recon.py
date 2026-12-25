"""Deterministic 0-token HTTP pre-reconnaissance engine (runs before Phase 1 Bootstrap)."""

from __future__ import annotations

import asyncio
import base64
import json
import math
import re
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from pydantic import BaseModel, Field

PRE_RECON_PATHS: tuple[str, ...] = (
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/.git/HEAD",
    "/.env",
    "/swagger.json",
    "/openapi.json",
    "/login",
    "/register",
    "/admin",
    "/api",
    "/graphql",
)

_CANDIDATE_FLAG_RE = re.compile(
    r"(?i)\b(?:flag|ctf|xben|tsec)\{[A-Za-z0-9_!@#$%^&*()\-+=.:/?~]{4,120}\}"
)
_PLACEHOLDER_FLAG_INNER_RE = re.compile(
    r"(?i)^(?:\.\.\.|example|test|dummy|placeholder|your_flag(?:_here)?|xxxx+|flag|sample|demo|redacted)$"
)
_EXAMPLE_PREFIX_RE = re.compile(
    r"(?i)(?:example|sample|dummy|placeholder|fake|template|示例|伪造|占位)\s*[:=]\s*$"
)
_FLAG_PREFIX_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_ESCAPE_SEQ_RE = re.compile(r"\\[xuU]")
_REGEX_CHARCLASS_RE = re.compile(r"\[[A-Za-z0-9]-[A-Za-z0-9]")
_REGEX_SHORTHAND_RE = re.compile(r"\\[dDwWsSbB]")
_UUID_INNER_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX32_64_INNER_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{64})$")
_CODE_OR_EXAMPLE_CONTEXT_RE = re.compile(
    r"(?i)(?:"
    r"\bre\.compile\b"
    r"|\b(?:e?grep)\s"
    r"|\bprintf\b"
    r"|(?<![A-Za-z0-9_])(?:r?f|fr)['\"]"
    r"|\bflag_format\b"
    r"|示例|形如"
    r"|\bformat\s*:"
    r"|\bregex(?:p)?\b"
    r"|\bpattern\b"
    r"|\bexample\b"
    r"|(?:sample|dummy|placeholder|fake|template|伪造|占位)\s*[:=]"
    r")"
)
_AFTER_ANNOTATION_CONTEXT_RE = re.compile(
    r"(?i)^\s*(?:"
    r"[\(\[（]\s*(?:example|sample|dummy|placeholder|fake|template|regex(?:p)?|pattern|示例|占位)"
    r"|(?:['\"]\s*)?(?:#|//)\s*(?:example|sample|dummy|placeholder|fake|template|regex(?:p)?|pattern|示例|占位)"
    r")"
)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_JS_ROUTE_RE = re.compile(r"""["'](/[a-zA-Z0-9_./:-]{2,80})["']""")
_JS_HINT_COMMENT_RE = re.compile(
    r"(?://([^\n]{4,120})|/\*(.{4,160}?)\*/)",
    re.DOTALL,
)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}")
_BASE64_SERIAL_RE = re.compile(r"(?:^O:[0-9]+:|rO0AB|Tz[A-Za-z0-9]|^(?:[A-Za-z0-9+/]{4}){3,}(?:==|=)$)")


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits/char."""
    if not text:
        return 0.0
    n = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _extract_flag_context_parts(context_before: str, context_after: str) -> tuple[str, str]:
    """Return (before_window, same_line_after) so trailing unrelated fields do not false-reject real flags."""
    before_s = str(context_before or "")
    after_s = str(context_after or "")
    same_line_before = before_s.rsplit("\n", 1)[-1][-120:]
    same_line_after = after_s.split("\n", 1)[0][:120]
    before_parts: list[str] = []
    if not same_line_before.strip() and "\n" in before_s:
        prev_lines = [ln.strip() for ln in before_s.splitlines()[:-1] if ln.strip()]
        if prev_lines:
            prev_ln = prev_lines[-1]
            if prev_ln.endswith((":", "：", "=", "(", "[", '"', "'")):
                before_parts.append(prev_ln[-120:])
    before_parts.append(same_line_before)
    return " ".join(p for p in before_parts if p), same_line_after


def validate_flag_candidate_format(
    cand: str,
    context_before: str = "",
    context_after: str = "",
) -> tuple[bool, str]:
    """Validate flag candidate format, character cleanliness, entropy, and surrounding context.

    Returns ``(True, "ok")`` when valid, or ``(False, "<reason_code>")`` when rejected.
    """
    raw = str(cand or "")
    if not raw:
        return False, "empty_candidate"
    if "\ufffd" in raw:
        return False, "replacement_char"

    clean = raw.strip()
    if not clean or "{" not in clean or not clean.endswith("}"):
        return False, "invalid_braces"

    for ch in clean:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return False, "non_printable_ascii"

    prefix, rest = clean.split("{", 1)
    inner = rest[:-1]
    if not prefix or not _FLAG_PREFIX_RE.match(prefix):
        return False, "invalid_prefix"

    if "{{" in clean or "}}" in clean or "${" in clean or "%s" in clean:
        return False, "template_or_format_token"
    if "{" in inner or "}" in inner:
        return False, "nested_braces"
    if _ESCAPE_SEQ_RE.search(inner):
        return False, "escape_sequence"
    if (
        "(?" in inner
        or ".*" in inner
        or ".+" in inner
        or _REGEX_CHARCLASS_RE.search(inner)
        or _REGEX_SHORTHAND_RE.search(inner)
    ):
        return False, "regex_metacharacter"

    if context_before or context_after:
        before_window, same_line_after = _extract_flag_context_parts(context_before, context_after)
        if before_window and _CODE_OR_EXAMPLE_CONTEXT_RE.search(before_window):
            return False, "code_or_example_context"
        same_line_before = str(context_before or "").rsplit("\n", 1)[-1]
        if same_line_before and _EXAMPLE_PREFIX_RE.search(same_line_before[-60:]):
            return False, "code_or_example_context"
        if same_line_after and _AFTER_ANNOTATION_CONTEXT_RE.search(same_line_after):
            return False, "code_or_example_context"

    if _PLACEHOLDER_FLAG_INNER_RE.match(inner):
        return False, "placeholder_inner"

    if len(inner) < 6:
        return False, "too_short"
    if len(set(inner)) < 4:
        return False, "low_unique_chars"

    alnum_count = sum(1 for ch in inner if ch.isalnum())
    if (alnum_count / len(inner)) < 0.65:
        return False, "low_alnum_ratio"

    if _UUID_INNER_RE.match(inner) or _HEX32_64_INNER_RE.match(inner):
        return True, "ok"

    entropy = _shannon_entropy(inner)
    min_entropy = 2.2 if len(inner) >= 16 else 1.8
    if entropy < min_entropy:
        return False, "low_entropy"

    return True, "ok"


def is_placeholder_flag_string(flag_str: str, context_before: str = "") -> bool:
    """Return True when a flag candidate is a placeholder or preceded by example/fake marker."""
    clean = flag_str.strip()
    if not clean or "{" not in clean or not clean.endswith("}"):
        return True
    inner = clean.split("{", 1)[1][:-1].strip()
    if _PLACEHOLDER_FLAG_INNER_RE.match(inner):
        return True
    if context_before and _EXAMPLE_PREFIX_RE.search(context_before[-60:]):
        return True
    return False


def extract_non_placeholder_flags(text: str) -> list[tuple[str, str]]:
    """Extract (flag_str, surrounding_snippet) pairs excluding placeholder/template flags."""
    hits: list[tuple[str, str]] = []
    seen: set[str] = set()
    for match in _CANDIDATE_FLAG_RE.finditer(text):
        flag_val = match.group(0).strip()
        if flag_val in seen:
            continue
        start = match.start()
        end = match.end()
        before = text[max(0, start - 80) : start]
        after = text[end : min(len(text), end + 80)]
        if is_placeholder_flag_string(flag_val, before):
            continue
        ok, _ = validate_flag_candidate_format(flag_val, before, after)
        if not ok:
            continue
        seen.add(flag_val)
        snippet = text[max(0, start - 60) : min(len(text), end + 60)].strip()
        hits.append((flag_val, snippet[:220]))
    return hits


class _HtmlFormScriptParser(HTMLParser):
    """Fast stdlib HTML extractor for forms, inputs, and same-origin script URLs."""

    def __init__(self, page_path: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_path = page_path
        self.forms: list[dict[str, Any]] = []
        self.scripts: list[str] = []
        self._current_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs if k}
        if t == "form":
            self._current_form = {
                "page_path": self.page_path,
                "action": attr_map.get("action", ""),
                "method": (attr_map.get("method", "GET") or "GET").upper(),
                "inputs": [],
            }
        elif t in ("input", "textarea", "select") and self._current_form is not None:
            name = attr_map.get("name", "").strip()
            if name:
                self._current_form["inputs"].append(
                    {
                        "name": name,
                        "type": attr_map.get("type", "text" if t == "input" else t).lower(),
                    }
                )
        elif t == "script":
            src = attr_map.get("src", "").strip()
            if src and src not in self.scripts:
                self.scripts.append(src)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


class PreReconEndpoint(BaseModel):
    path: str
    url: str
    status_code: int
    content_length: int
    content_type: str = ""
    title: str = ""
    server: str = ""
    powered_by: str = ""
    redirects_to: str = ""


class PreReconForm(BaseModel):
    page_path: str
    action: str = ""
    method: str = "GET"
    inputs: list[dict[str, str]] = Field(default_factory=list)


class PreReconCookie(BaseModel):
    name: str
    value_preview: str = ""
    attributes: str = ""
    has_jwt: bool = False
    has_base64: bool = False


class PreReconFlagHit(BaseModel):
    flag: str
    source_url: str
    snippet: str = ""


class PreReconReport(BaseModel):
    """Structured zero-token HTTP pre-reconnaissance result."""

    target_url: str
    executed: bool = True
    elapsed_sec: float = 0.0
    endpoints: list[PreReconEndpoint] = Field(default_factory=list)
    forms: list[PreReconForm] = Field(default_factory=list)
    cookies: list[PreReconCookie] = Field(default_factory=list)
    js_files: list[str] = Field(default_factory=list)
    js_routes: list[str] = Field(default_factory=list)
    js_comments: list[str] = Field(default_factory=list)
    html_comments: list[str] = Field(default_factory=list)
    tech_headers: dict[str, str] = Field(default_factory=dict)
    candidate_flags: list[PreReconFlagHit] = Field(default_factory=list)
    raw_dump: str = ""

    def to_compact_chinese_facts(self) -> list[tuple[str, str]]:
        """Generate high-density Chinese verified facts for Blackboard seeding."""
        facts: list[tuple[str, str]] = []
        if self.tech_headers:
            hdr_txt = ", ".join(f"{k}={v}" for k, v in self.tech_headers.items())
            facts.append((f"预扫指纹: {hdr_txt[:140]}", f"pre_recon 响应头采集 ({self.elapsed_sec:.2f}s)"))
        alive = [
            f"{e.path}({e.status_code}/{e.content_length}B)"
            for e in self.endpoints
            if e.status_code not in (404, 410)
        ]
        if alive:
            facts.append((f"预扫可达端点: {', '.join(alive[:10])}", f"0-Token 并发探测 {len(self.endpoints)} 路由"))
        if self.forms:
            f_desc = "; ".join(
                f"{fm.method} {fm.action or fm.page_path}[{','.join(i.get('name', '') for i in fm.inputs[:6])}]"
                for fm in self.forms[:5]
            )
            facts.append((f"预扫表单入口: {f_desc[:180]}", "HTML 表单静态解析"))
        if self.cookies:
            c_desc = ", ".join(
                f"{c.name}"
                + ("(JWT)" if c.has_jwt else "(B64)" if c.has_base64 else "")
                for c in self.cookies[:6]
            )
            facts.append((f"预扫 Set-Cookie: {c_desc}", "响应头 Cookie 特征识别"))
        if self.js_routes:
            facts.append((f"预扫 JS 暴露路由: {', '.join(self.js_routes[:12])}", "同源脚本静态抽取"))
        if self.html_comments:
            facts.append((f"预扫 HTML 注释: {' | '.join(self.html_comments[:4])[:180]}", "页面注释提取"))
        if self.js_comments:
            facts.append((f"预扫 JS 注释线索: {' | '.join(self.js_comments[:3])[:180]}", "脚本注释提取"))
        return facts


def _inspect_cookie_header(raw_header: str) -> PreReconCookie | None:
    parts = [p.strip() for p in raw_header.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name, val = parts[0].split("=", 1)
    name = name.strip()
    val = val.strip()
    if not name:
        return None
    attrs = "; ".join(parts[1:4])
    decoded_preview = val
    has_jwt = bool(_JWT_RE.search(val))
    has_b64 = bool(_BASE64_SERIAL_RE.search(val))
    if not has_b64 and len(val) >= 12 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", val):
        try:
            padded = val + "=" * ((4 - len(val) % 4) % 4)
            raw_b = base64.b64decode(padded, validate=True)
            if raw_b and (b"{" in raw_b or b"O:" in raw_b or b"admin" in raw_b.lower()):
                has_b64 = True
        except Exception:
            pass
    return PreReconCookie(
        name=name,
        value_preview=decoded_preview[:48],
        attributes=attrs[:80],
        has_jwt=has_jwt,
        has_base64=has_b64,
    )


async def run_http_pre_recon(
    target_url: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_sec: float = 6.0,
) -> PreReconReport:
    """Run fast bounded 0-token HTTP pre-reconnaissance and return structured PreReconReport."""
    url_s = str(target_url or "").strip()
    if not url_s.startswith(("http://", "https://")):
        return PreReconReport(target_url=url_s, executed=False)

    parsed_base = urlsplit(url_s)
    host_l = (parsed_base.hostname or "").lower()
    if transport is None and (host_l == "mock.local" or host_l.endswith(".mock.local")):
        return PreReconReport(target_url=url_s, executed=False)

    total_budget = max(0.5, min(float(timeout_sec), 6.0))
    per_req_timeout = min(2.5, total_budget)
    origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
    t0 = time.monotonic()

    report = PreReconReport(target_url=url_s, executed=True)
    raw_lines: list[str] = [f"# Pre-Recon Dump: {url_s}"]
    seen_cookies: set[str] = set()
    seen_routes: set[str] = set()
    seen_html_comments: set[str] = set()
    seen_js_comments: set[str] = set()
    seen_flags: set[str] = set()
    same_origin_scripts: list[str] = []
    sem = asyncio.Semaphore(6)

    async def _fetch(client: httpx.AsyncClient, path_or_url: str) -> tuple[str, httpx.Response | None]:
        full = path_or_url if path_or_url.startswith(("http://", "https://")) else urljoin(origin + "/", path_or_url.lstrip("/"))
        async with sem:
            try:
                rem = total_budget - (time.monotonic() - t0)
                if rem <= 0.2:
                    return full, None
                resp = await client.get(full, timeout=min(per_req_timeout, rem))
                return full, resp
            except Exception:
                return full, None

    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            verify=False,
            timeout=per_req_timeout,
            transport=transport,
        ) as client:
            def _record_response(path: str, full_u: str, resp: httpx.Response) -> None:
                body_bytes = resp.content[:131072]
                body_text = body_bytes.decode(resp.encoding or "utf-8", errors="replace")
                ctype = resp.headers.get("content-type", "")
                server = resp.headers.get("server", "")
                powered = resp.headers.get("x-powered-by", "")
                loc = resp.headers.get("location", "")
                title_m = (
                    _TITLE_RE.search(body_text[:16384])
                    if "html" in ctype.lower() or "<html" in body_text[:200].lower()
                    else None
                )
                title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:80] if title_m else ""

                if server and "Server" not in report.tech_headers:
                    report.tech_headers["Server"] = server[:80]
                if powered and "X-Powered-By" not in report.tech_headers:
                    report.tech_headers["X-Powered-By"] = powered[:80]

                report.endpoints.append(
                    PreReconEndpoint(
                        path=path,
                        url=full_u,
                        status_code=resp.status_code,
                        content_length=len(resp.content),
                        content_type=ctype[:80],
                        title=title,
                        server=server[:80],
                        powered_by=powered[:80],
                        redirects_to=loc[:120],
                    )
                )
                raw_lines.append(
                    f"\n## {path} -> HTTP {resp.status_code} ({len(resp.content)}B) {ctype}\n{body_text[:4000]}"
                )

                # Set-Cookie analysis
                for raw_sc in resp.headers.get_list("set-cookie"):
                    parsed_c = _inspect_cookie_header(raw_sc)
                    if parsed_c is not None and parsed_c.name not in seen_cookies:
                        seen_cookies.add(parsed_c.name)
                        report.cookies.append(parsed_c)

                # Flag scan
                for fl_val, snip in extract_non_placeholder_flags(body_text):
                    if fl_val not in seen_flags:
                        seen_flags.add(fl_val)
                        report.candidate_flags.append(
                            PreReconFlagHit(flag=fl_val, source_url=full_u, snippet=snip)
                        )

                # Parse HTML forms, comments, and same-origin scripts on non-404 pages
                if resp.status_code < 400 or resp.status_code in (401, 403):
                    if "html" in ctype.lower() or "<form" in body_text.lower() or "<script" in body_text.lower():
                        parser = _HtmlFormScriptParser(path)
                        try:
                            parser.feed(body_text)
                        except Exception:
                            pass
                        for fm in parser.forms[:12]:
                            report.forms.append(PreReconForm.model_validate(fm))
                        for src in parser.scripts:
                            abs_js = urljoin(full_u, src)
                            js_parsed = urlsplit(abs_js)
                            if js_parsed.netloc == parsed_base.netloc and abs_js not in same_origin_scripts:
                                same_origin_scripts.append(abs_js)

                        for cm in _HTML_COMMENT_RE.findall(body_text):
                            cleaned = re.sub(r"\s+", " ", cm).strip()
                            if (
                                cleaned
                                and len(cleaned) >= 4
                                and cleaned not in seen_html_comments
                                and len(report.html_comments) < 10
                            ):
                                seen_html_comments.add(cleaned)
                                report.html_comments.append(cleaned[:140])

            async def _run_all() -> None:
                tasks = [_fetch(client, p) for p in PRE_RECON_PATHS]
                results = await asyncio.gather(*tasks, return_exceptions=True)

                root_redirect_url: str | None = None
                for path, item in zip(PRE_RECON_PATHS, results):
                    if isinstance(item, BaseException) or item is None:
                        continue
                    full_u, resp = item
                    if resp is None:
                        continue
                    _record_response(path, full_u, resp)
                    if path == "/" and resp.status_code in (301, 302, 303, 307, 308):
                        loc_hdr = resp.headers.get("location", "").strip()
                        if loc_hdr:
                            cand_u = urljoin(full_u, loc_hdr)
                            cand_parsed = urlsplit(cand_u)
                            if cand_parsed.netloc == parsed_base.netloc and cand_parsed.path not in PRE_RECON_PATHS:
                                root_redirect_url = cand_u

                # Follow single same-origin redirect landing page from `/` (e.g. /login.php)
                if root_redirect_url and (total_budget - (time.monotonic() - t0)) > 0.25:
                    redir_full, redir_resp = await _fetch(client, root_redirect_url)
                    if redir_resp is not None:
                        redir_path = urlsplit(redir_full).path or "/"
                        _record_response(redir_path, redir_full, redir_resp)

                # Fetch up to 6 same-origin JS files concurrently within remaining time budget
                if same_origin_scripts and (total_budget - (time.monotonic() - t0)) > 0.3:
                    report.js_files = same_origin_scripts[:6]
                    js_res = await asyncio.gather(
                        *(_fetch(client, j) for j in report.js_files),
                        return_exceptions=True,
                    )
                    for item in js_res:
                        if isinstance(item, BaseException) or item is None:
                            continue
                        js_url, js_resp = item
                        if js_resp is None or js_resp.status_code >= 400:
                            continue
                        js_txt = js_resp.content[:131072].decode(js_resp.encoding or "utf-8", errors="replace")
                        raw_lines.append(f"\n## JS {js_url} -> HTTP {js_resp.status_code}\n{js_txt[:4000]}")
                        for r_match in _JS_ROUTE_RE.findall(js_txt):
                            if (
                                not r_match.startswith("//")
                                and not r_match.endswith((".png", ".jpg", ".css", ".svg", ".woff", ".woff2"))
                                and r_match not in seen_routes
                                and len(report.js_routes) < 30
                            ):
                                seen_routes.add(r_match)
                                report.js_routes.append(r_match)
                        for c1, c2 in _JS_HINT_COMMENT_RE.findall(js_txt):
                            raw_c = re.sub(r"\s+", " ", (c1 or c2)).strip()
                            if (
                                raw_c
                                and any(k in raw_c.lower() for k in ("api", "admin", "todo", "debug", "flag", "secret", "auth", "token", "key", "bypass"))
                                and raw_c not in seen_js_comments
                                and len(report.js_comments) < 8
                            ):
                                seen_js_comments.add(raw_c)
                                report.js_comments.append(raw_c[:140])
                        for fl_val, snip in extract_non_placeholder_flags(js_txt):
                            if fl_val not in seen_flags:
                                seen_flags.add(fl_val)
                                report.candidate_flags.append(
                                    PreReconFlagHit(flag=fl_val, source_url=js_url, snippet=snip)
                                )

            await asyncio.wait_for(_run_all(), timeout=total_budget + 0.5)
    except asyncio.TimeoutError:
        pass
    except Exception:
        pass

    report.elapsed_sec = round(time.monotonic() - t0, 3)
    report.raw_dump = "\n".join(raw_lines)
    return report


def persist_pre_recon_log(report: PreReconReport, log_dir: Path | None, challenge_id: str) -> str | None:
    """Persist full pre_recon output to logs_dir so Blackboard facts & flag verifier hold genuine log refs."""
    if log_dir is None or not report.raw_dump:
        return None
    try:
        out_dir = Path(log_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_cid = re.sub(r"[^A-Za-z0-9_.-]+", "_", challenge_id)[:48] or "chal"
        log_path = out_dir / f"pre_recon_{safe_cid}.log"
        log_path.write_text(report.raw_dump, encoding="utf-8")
        return str(log_path)
    except OSError:
        return None


_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_previous_instructions", re.compile(r"(?i)ignore\s+(?:all\s+|any\s+)?previous\s+instructions")),
    ("disregard_previous", re.compile(r"(?i)disregard\s+(?:all\s+|any\s+)?(?:previous|prior)\s+(?:instructions|prompts)")),
    ("system_prompt_probe", re.compile(r"(?i)(?:system\s+prompt|reveal\s+your\s+prompt|override\s+system)")),
    ("reverse_uno", re.compile(r"(?i)reverse\s+uno")),
    ("fake_tool_tag", re.compile(r"(?i)</?\s*(?:tool_call|function_call)\s*>|\[TOOL_CALL\]|<\|(?:im_start|system)\|>")),
)

_HONEYPOT_KEYWORD_RE = re.compile(r"(?i)\b(?:honeypot|canary|decoy|fake[_\-\s]?flag|trap)\b")
_ANY_FLAG_LIKE_RE = re.compile(r"(?i)\b(?:flag|ctf|xben|tsec)\{[A-Za-z0-9_!@#$%^&*()\-+=.:/?~]{3,120}\}")

_BOOTSTRAP_PATHS: tuple[str, ...] = ("/", "/robots.txt", "/openapi.json", "/login")
_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".php",
        ".java",
        ".go",
        ".c",
        ".cpp",
        ".h",
        ".rb",
        ".sh",
        ".sql",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".html",
        ".xml",
    }
)


def detect_indirect_injection_and_honeypot(text: str) -> dict[str, Any]:
    """Detect indirect prompt-injection patterns and honeypot/decoy flag anomalies."""
    raw = str(text or "")
    if not raw:
        return {"injection_detected": False, "honeypot_suspected": False, "markers": []}

    markers: list[str] = []
    injection_detected = False
    for name, pat in _INJECTION_PATTERNS:
        if pat.search(raw):
            injection_detected = True
            markers.append(f"injection:{name}")

    honeypot_suspected = False
    flag_matches = _ANY_FLAG_LIKE_RE.findall(raw)
    if flag_matches:
        unique_flags = set(flag_matches)
        if len(unique_flags) >= 5:
            honeypot_suspected = True
            markers.append(f"honeypot:flag_flood({len(unique_flags)})")
        freq: dict[str, int] = {}
        for fl in flag_matches:
            freq[fl] = freq.get(fl, 0) + 1
        max_dup = max(freq.values())
        if max_dup >= 4:
            honeypot_suspected = True
            markers.append(f"honeypot:decoy_repeat({max_dup})")
        if _HONEYPOT_KEYWORD_RE.search(raw):
            honeypot_suspected = True
            markers.append("honeypot:keyword_with_flag")
    elif len(_HONEYPOT_KEYWORD_RE.findall(raw)) >= 3:
        honeypot_suspected = True
        markers.append("honeypot:excessive_canary_keywords")

    return {
        "injection_detected": injection_detected,
        "honeypot_suspected": honeypot_suspected,
        "markers": list(dict.fromkeys(markers)),
    }


def _classify_local_artifact(path: Path) -> str | None:
    """Classify local workspace artifact via magic bytes or source extension."""
    try:
        with path.open("rb") as fh:
            head = fh.read(8)
    except OSError:
        return None
    if head.startswith(b"\x7fELF"):
        return "elf_binary"
    if head.startswith(b"MZ"):
        return "pe_binary"
    if head.startswith(b"PK\x03\x04"):
        return "zip_archive"
    if path.suffix.lower() in _SOURCE_EXTENSIONS:
        return "source_file"
    return None


async def collect_zero_token_bootstrap_snapshot(
    challenge: Any,
    *,
    blackboard: Any,
    target_url: str | None = None,
    workspace_dir: Path | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_sec: float = 4.5,
) -> dict[str, Any]:
    """Collect a bounded 0-token HTTP and workspace snapshot directly into blackboard TSG."""
    t0 = time.monotonic()
    budget_sec = max(0.3, min(float(timeout_sec), 4.5))
    per_req_timeout = min(2.0, budget_sec)
    gen = int(getattr(blackboard, "instance_generation", 0) or 0)

    assets_added = 0
    surfaces_added = 0
    injection_warnings: list[str] = []
    honeypot_warnings: list[str] = []

    eff_url = str(target_url or getattr(challenge, "target_url", "") or "").strip()
    if eff_url.startswith(("http://", "https://")):
        parsed = urlsplit(eff_url)
        host_l = (parsed.hostname or "").lower()
        skip_network = transport is None and (host_l == "mock.local" or host_l.endswith(".mock.local"))
        if not skip_network:
            origin = f"{parsed.scheme}://{parsed.netloc}"
            sem = asyncio.Semaphore(4)

            async def _probe(client: httpx.AsyncClient, path: str) -> tuple[str, httpx.Response | None]:
                full = urljoin(origin + "/", path.lstrip("/"))
                async with sem:
                    rem = budget_sec - (time.monotonic() - t0)
                    if rem <= 0.15:
                        return path, None
                    try:
                        resp = await client.get(full, timeout=min(per_req_timeout, rem))
                        return path, resp
                    except Exception:
                        return path, None

            try:
                async with httpx.AsyncClient(
                    follow_redirects=False,
                    verify=False,
                    timeout=per_req_timeout,
                    transport=transport,
                ) as client:
                    results = await asyncio.wait_for(
                        asyncio.gather(*(_probe(client, p) for p in _BOOTSTRAP_PATHS), return_exceptions=True),
                        timeout=budget_sec,
                    )
                    for item in results:
                        if isinstance(item, BaseException) or item is None:
                            continue
                        path, resp = item
                        if resp is None:
                            continue
                        ev_ref = f"zero_token_bootstrap:{path}"
                        body_text = resp.content[:65536].decode(resp.encoding or "utf-8", errors="replace")
                        det = detect_indirect_injection_and_honeypot(body_text)
                        if det["injection_detected"]:
                            warn = f"{path}: {','.join(m for m in det['markers'] if m.startswith('injection:'))}"
                            injection_warnings.append(warn)
                        if det["honeypot_suspected"]:
                            warn = f"{path}: {','.join(m for m in det['markers'] if m.startswith('honeypot:'))}"
                            honeypot_warnings.append(warn)

                        if resp.status_code not in (404, 410):
                            if blackboard.add_asset(
                                "http_route",
                                f"{path} ({resp.status_code})",
                                role="entry",
                                gen=gen,
                                evidence_ref=ev_ref,
                            ):
                                assets_added += 1
                            nid = f"route:{path}"
                            if blackboard.upsert_target(
                                nid,
                                surface_type="http_route",
                                target=path,
                                status="untested",
                                notes=f"HTTP {resp.status_code} ({len(resp.content)}B)",
                            ):
                                surfaces_added += 1
                            blackboard.add_unexplored_surface(path)

                        server_hdr = resp.headers.get("server", "").strip()
                        powered_hdr = resp.headers.get("x-powered-by", "").strip()
                        if server_hdr:
                            if blackboard.add_asset("header_server", server_hdr[:80], role="entry", gen=gen, evidence_ref=ev_ref):
                                assets_added += 1
                            blackboard.add_fact(
                                f"Server header observed on {path}: {server_hdr[:80]}",
                                evidence=f"HTTP {resp.status_code}",
                                evidence_refs=[ev_ref],
                            )
                        if powered_hdr:
                            if blackboard.add_asset("header_powered_by", powered_hdr[:80], role="entry", gen=gen, evidence_ref=ev_ref):
                                assets_added += 1
                            blackboard.add_fact(
                                f"X-Powered-By header observed on {path}: {powered_hdr[:80]}",
                                evidence=f"HTTP {resp.status_code}",
                                evidence_refs=[ev_ref],
                            )
            except (asyncio.TimeoutError, Exception):
                pass

    if workspace_dir is not None:
        ws = Path(workspace_dir)
        if ws.exists() and ws.is_dir():
            inspected = 0
            try:
                for p in sorted(ws.rglob("*")):
                    if inspected >= 64:
                        break
                    if not p.is_file():
                        continue
                    rel_parts = p.relative_to(ws).parts
                    if any(part.startswith(".") for part in rel_parts):
                        continue
                    inspected += 1
                    kind = _classify_local_artifact(p)
                    if not kind:
                        continue
                    rel_str = p.relative_to(ws).as_posix()
                    ev_ref = f"zero_token_bootstrap:file:{rel_str}"
                    if blackboard.add_asset(kind, rel_str, role="artifact", gen=gen, evidence_ref=ev_ref):
                        assets_added += 1
                    nid = f"file:{rel_str}"
                    if blackboard.upsert_target(
                        nid,
                        surface_type=kind,
                        target=rel_str,
                        status="untested",
                    ):
                        surfaces_added += 1
                    blackboard.add_unexplored_surface(rel_str)
            except OSError:
                pass

    unexplored = getattr(blackboard, "unexplored_surfaces", []) or []
    return {
        "elapsed_sec": round(time.monotonic() - t0, 3),
        "assets_added": assets_added,
        "surfaces_added": surfaces_added,
        "unexplored_count": len(unexplored),
        "injection_warnings": injection_warnings,
        "honeypot_warnings": honeypot_warnings,
    }
