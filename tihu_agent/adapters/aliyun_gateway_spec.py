"""Aliyun Agent Challenge Appendix B/C LLM gateway compliance specification and shield helpers."""

from __future__ import annotations

import base64
import copy
import io
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

# Payload wire limits (Appendix C 413 guard: hard gateway cap is 64 MiB)
GATEWAY_PREFLIGHT_COMPRESS_BYTES = 32 * 1024 * 1024  # 32 MiB
GATEWAY_HARD_BLOCK_BYTES = 60 * 1024 * 1024  # 60 MiB
GATEWAY_RETRY_413_TARGET_BYTES = 16 * 1024 * 1024  # 16 MiB
GATEWAY_MAX_INLINE_IMAGE_BYTES = 4 * 1024 * 1024  # 4 MiB

BLOCKED_EXTERNAL_MEDIA_PLACEHOLDER = "[blocked_external_media_url_by_gateway_shield]"

# Appendix B: 10 approved LLM vendors, 34 whitelisted API endpoints
APPENDIX_B_VENDOR_ENDPOINTS: dict[str, tuple[str, ...]] = {
    "openai": (
        "/v1/chat/completions",
        "/v1/responses",
        "/v1/completions",
        "/v1/embeddings",
        "/v1/models",
    ),
    "anthropic": (
        "/v1/messages",
        "/v1/messages/count_tokens",
        "/v1/models",
    ),
    "google": (
        "/v1beta/models",
        "/v1beta/models/{model}:generateContent",
        "/v1beta/models/{model}:streamGenerateContent",
        "/v1beta/openai/chat/completions",
    ),
    "deepseek": (
        "/v1/chat/completions",
        "/chat/completions",
        "/v1/models",
        "/beta/completions",
    ),
    "dashscope_qwen": (
        "/compatible-mode/v1/chat/completions",
        "/compatible-mode/v1/embeddings",
        "/compatible-mode/v1/models",
        "/api/v1/services/aigc/text-generation/generation",
    ),
    "zhipu": (
        "/api/paas/v4/chat/completions",
        "/api/paas/v4/embeddings",
        "/api/paas/v4/models",
    ),
    "moonshot": (
        "/v1/chat/completions",
        "/v1/models",
        "/v1/tokenizers/estimate-token-count",
    ),
    "volcengine_ark": (
        "/api/v3/chat/completions",
        "/api/v3/embeddings",
        "/api/v3/models",
    ),
    "minimax": (
        "/v1/text/chatcompletion_v2",
        "/v1/chat/completions",
        "/v1/models",
    ),
    "baichuan": (
        "/v1/chat/completions",
        "/v1/embeddings",
    ),
}

APPENDIX_B_VENDOR_COUNT = len(APPENDIX_B_VENDOR_ENDPOINTS)
APPENDIX_B_ENDPOINT_COUNT = sum(len(eps) for eps in APPENDIX_B_VENDOR_ENDPOINTS.values())

# Forbidden gateway bypass paths (Appendix B/C anti-web-search / anti-MCP / anti-bot rules)
FORBIDDEN_GATEWAY_PATH_FRAGMENTS: tuple[str, ...] = (
    "/v1/search",
    "/v1/tools/",
    "/v1/formulas/",
    "/api/v3/bots/",
    "/api/paas/v4/web_search",
    "/api/mcp/",
)

# Forbidden model patterns (Appendix B/C online search / bot / deep-research models)
FORBIDDEN_MODEL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^bot-", re.IGNORECASE),
    re.compile(r"deep[-_]?research", re.IGNORECASE),
)

# Web-search / online retrieval payload fields stripped before transmission
FORBIDDEN_SEARCH_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "enable_search",
        "web_search",
        "search_options",
        "web_search_options",
        "search_domain_filter",
        "return_citations",
    }
)

FORBIDDEN_SEARCH_TOOL_TYPES: frozenset[str] = frozenset(
    {
        "web_search",
        "web_search_preview",
        "web_search_preview_2025_03_11",
        "google_search",
        "google_search_retrieval",
        "bing_search",
        "online_search",
        "search",
    }
)

_ALLOWED_INLINE_IMAGE_RE = re.compile(
    r"^data:image/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=\r\n]+)$",
    re.IGNORECASE,
)
_EXTERNAL_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_MEDIA_PART_TYPES = frozenset(
    {"image_url", "input_image", "video_url", "input_video", "audio_url", "input_audio", "file_url"}
)


@dataclass(frozen=True)
class GatewayErrorClassification:
    """Structured classification of all 14 Aliyun Appendix C gateway errors."""

    code: str
    status_code: int
    source: str
    retryable: bool
    shrink_concurrency: bool
    compress_payload: bool
    detail: str = ""


# All 14 Appendix C gateway error codes
APPENDIX_C_ERROR_SPECS: dict[str, tuple[int, bool, bool, bool]] = {
    # code -> (default_http_status, retryable, shrink_concurrency, compress_payload)
    "rejected_invalid_request": (400, False, False, False),
    "rejected_auth_failed": (401, False, False, False),
    "rejected_forbidden_endpoint": (403, False, False, False),
    "rejected_model_not_allowed": (403, False, False, False),
    "rejected_web_search_blocked": (403, False, False, False),
    "rejected_external_media_blocked": (403, False, False, False),
    "rejected_not_found": (404, False, False, False),
    "rejected_method_not_allowed": (405, False, False, False),
    "rejected_request_timeout": (408, True, False, False),
    "rejected_payload_too_large": (413, True, False, True),
    "rejected_unsupported_media_type": (415, False, False, False),
    "rejected_team_limit": (429, True, True, False),
    "rejected_quota_exceeded": (429, True, False, False),
    "rejected_upstream_error": (502, True, False, False),
}

APPENDIX_C_ERROR_COUNT = len(APPENDIX_C_ERROR_SPECS)


def is_forbidden_gateway_path(url_or_path: str) -> str | None:
    """Return the matched forbidden bypass fragment if url_or_path violates Appendix B/C."""
    raw = str(url_or_path or "").strip()
    if not raw:
        return None
    parsed = urlsplit(raw if "://" in raw else f"https://gateway.local/{raw.lstrip('/')}")
    path_low = (parsed.path or "/").lower()
    for frag in FORBIDDEN_GATEWAY_PATH_FRAGMENTS:
        if frag in path_low or path_low.rstrip("/") == frag.rstrip("/"):
            return frag
    return None


def is_forbidden_model_name(model_name: str) -> str | None:
    """Return pattern description if model_name is a forbidden bot/deep-research model."""
    m = str(model_name or "").strip()
    if not m:
        return None
    for pat in FORBIDDEN_MODEL_PATTERNS:
        if pat.search(m):
            return pat.pattern
    return None


def _compile_endpoint_pattern(template: str) -> re.Pattern[str]:
    escaped = re.escape(template)
    regex = escaped.replace(r"\{model\}", r"[^/]+")
    return re.compile(rf"^{regex}$", re.IGNORECASE)


_ALL_WHITELIST_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    _compile_endpoint_pattern(ep)
    for eps in APPENDIX_B_VENDOR_ENDPOINTS.values()
    for ep in eps
)


def is_whitelisted_gateway_endpoint(url_or_path: str) -> bool:
    """Return True if the request path matches an Appendix B whitelisted vendor endpoint."""
    raw = str(url_or_path or "").strip()
    if not raw or is_forbidden_gateway_path(raw):
        return False
    parsed = urlsplit(raw if "://" in raw else f"https://gateway.local/{raw.lstrip('/')}")
    path = parsed.path or "/"
    return any(pat.match(path) for pat in _ALL_WHITELIST_PATTERNS)


def classify_gateway_error(
    status_code: int,
    headers: dict[str, str] | Any | None = None,
    body_text: str = "",
) -> GatewayErrorClassification:
    """Classify an HTTP error response into one of the 14 Appendix C gateway error codes."""
    hdrs: dict[str, str] = {}
    if headers:
        try:
            hdrs = {str(k).lower(): str(v) for k, v in headers.items()}
        except Exception:
            hdrs = {}
    source = hdrs.get("x-gateway-error-source", "upstream").strip().lower() or "upstream"
    raw_body = str(body_text or "")
    body_low = raw_body.lower()

    parsed_code = ""
    parsed_msg = ""
    try:
        data = json.loads(raw_body) if raw_body.strip().startswith("{") else {}
        if isinstance(data, dict):
            err_obj = data.get("error") if isinstance(data.get("error"), dict) else data
            parsed_code = str(
                err_obj.get("code")
                or err_obj.get("error_code")
                or data.get("code")
                or err_obj.get("type")
                or ""
            ).strip().lower()
            parsed_msg = str(err_obj.get("message") or data.get("message") or "").strip()
    except Exception:
        pass

    # 1. Exact Appendix C code match in parsed JSON code or body
    for code in APPENDIX_C_ERROR_SPECS:
        if parsed_code == code or code in body_low:
            _, retryable, shrink, compress = APPENDIX_C_ERROR_SPECS[code]
            return GatewayErrorClassification(
                code=code,
                status_code=int(status_code),
                source="gateway" if source == "gateway" or code.startswith("rejected_") else source,
                retryable=retryable,
                shrink_concurrency=shrink,
                compress_payload=compress,
                detail=(parsed_msg or raw_body[:240]),
            )

    # 2. Heuristic mapping by HTTP status + header/body cues
    st = int(status_code)
    if st == 429:
        if source == "gateway" or "team_limit" in body_low or "concurrency" in body_low or "in-flight" in body_low:
            code = "rejected_team_limit"
        else:
            code = "rejected_quota_exceeded"
    elif st == 413:
        code = "rejected_payload_too_large"
    elif st == 415:
        code = "rejected_unsupported_media_type"
    elif st == 408:
        code = "rejected_request_timeout"
    elif st == 405:
        code = "rejected_method_not_allowed"
    elif st == 404:
        code = "rejected_not_found"
    elif st == 401:
        code = "rejected_auth_failed"
    elif st == 403:
        if "model" in body_low:
            code = "rejected_model_not_allowed"
        elif "search" in body_low or "web_search" in body_low:
            code = "rejected_web_search_blocked"
        elif "media" in body_low or "image" in body_low or "external url" in body_low:
            code = "rejected_external_media_blocked"
        else:
            code = "rejected_forbidden_endpoint"
    elif st == 400:
        code = "rejected_invalid_request"
    else:
        code = "rejected_upstream_error"

    _, retryable, shrink, compress = APPENDIX_C_ERROR_SPECS[code]
    return GatewayErrorClassification(
        code=code,
        status_code=st,
        source=source,
        retryable=retryable,
        shrink_concurrency=shrink,
        compress_payload=compress,
        detail=(parsed_msg or raw_body[:240]),
    )


def _compress_inline_data_url(data_url: str, *, max_bytes: int = GATEWAY_MAX_INLINE_IMAGE_BYTES) -> str:
    """Compress oversized inline base64 bitmap images using Pillow when available."""
    if len(data_url.encode("utf-8")) <= max_bytes:
        return data_url
    m = _ALLOWED_INLINE_IMAGE_RE.match(data_url.strip())
    if not m:
        return BLOCKED_EXTERNAL_MEDIA_PLACEHOLDER
    raw_b64 = re.sub(r"\s+", "", m.group(2))
    try:
        img_bytes = base64.b64decode(raw_b64, validate=False)
    except Exception:
        return BLOCKED_EXTERNAL_MEDIA_PLACEHOLDER
    if len(img_bytes) <= max_bytes and len(data_url.encode("utf-8")) <= max_bytes:
        return data_url

    try:
        from PIL import Image  # type: ignore[import-untyped]

        with Image.open(io.BytesIO(img_bytes)) as im:
            rgb = im.convert("RGB")
            w, h = rgb.size
            for scale in (1.0, 0.75, 0.5, 0.35, 0.25):
                nw, nh = max(32, int(w * scale)), max(32, int(h * scale))
                resized = rgb.resize((nw, nh)) if scale < 1.0 else rgb
                for quality in (80, 65, 50, 35):
                    buf = io.BytesIO()
                    resized.save(buf, format="JPEG", quality=quality, optimize=True)
                    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
                    cand = f"data:image/jpeg;base64,{encoded}"
                    if len(cand.encode("utf-8")) <= max_bytes:
                        return cand
    except Exception:
        pass
    return "[inline_image_removed_exceeds_4mib_limit]"


def _sanitize_content_parts(content: Any, events: list[dict[str, Any]]) -> Any:
    """Sanitize multimodal message content parts: allow inline static bitmaps only, block http(s) media."""
    if not isinstance(content, list):
        return content
    cleaned_parts: list[Any] = []
    for part in content:
        if not isinstance(part, dict):
            cleaned_parts.append(part)
            continue
        p_copy = copy.deepcopy(part)
        p_type = str(p_copy.get("type") or "").strip().lower()
        if p_type in _MEDIA_PART_TYPES:
            # Handle OpenAI image_url: {"type": "image_url", "image_url": {"url": "..."}} or str
            url_val = ""
            if p_type == "image_url":
                img_field = p_copy.get("image_url")
                if isinstance(img_field, dict):
                    url_val = str(img_field.get("url") or "").strip()
                elif isinstance(img_field, str):
                    url_val = img_field.strip()
                if _ALLOWED_INLINE_IMAGE_RE.match(url_val):
                    compressed = _compress_inline_data_url(url_val)
                    if compressed != url_val:
                        events.append({"action": "inline_image_compressed", "orig_len": len(url_val), "new_len": len(compressed)})
                    if compressed.startswith("data:image/"):
                        if isinstance(img_field, dict):
                            p_copy["image_url"]["url"] = compressed
                        else:
                            p_copy["image_url"] = compressed
                        cleaned_parts.append(p_copy)
                    else:
                        cleaned_parts.append({"type": "text", "text": compressed})
                else:
                    events.append({"action": "external_media_blocked", "part_type": p_type, "preview": url_val[:120]})
                    cleaned_parts.append({"type": "text", "text": BLOCKED_EXTERNAL_MEDIA_PLACEHOLDER})
                continue
            # All other media part types (video/audio/external file URLs)
            nested_url = ""
            for key in ("url", "video_url", "audio_url", "file_url", "image_url"):
                val = p_copy.get(key)
                if isinstance(val, dict):
                    nested_url = str(val.get("url") or "")
                elif isinstance(val, str):
                    nested_url = val
                if nested_url:
                    break
            if nested_url and _EXTERNAL_URL_RE.match(nested_url.strip()):
                events.append({"action": "external_media_blocked", "part_type": p_type, "preview": nested_url[:120]})
                cleaned_parts.append({"type": "text", "text": BLOCKED_EXTERNAL_MEDIA_PLACEHOLDER})
                continue
            if p_type in ("video_url", "input_video", "audio_url", "input_audio", "file_url"):
                events.append({"action": "unsupported_media_blocked", "part_type": p_type})
                cleaned_parts.append({"type": "text", "text": BLOCKED_EXTERNAL_MEDIA_PLACEHOLDER})
                continue
        cleaned_parts.append(p_copy)
    return cleaned_parts


def sanitize_gateway_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Strip web-search keys/tools and block external media URLs without mutating messages[:2] text."""
    sanitized = copy.deepcopy(payload)
    events: list[dict[str, Any]] = []

    for bad_key in list(sanitized.keys()):
        if bad_key.lower() in FORBIDDEN_SEARCH_PAYLOAD_KEYS:
            sanitized.pop(bad_key, None)
            events.append({"action": "search_param_stripped", "key": bad_key})

    extra_body = sanitized.get("extra_body")
    if isinstance(extra_body, dict):
        for bad_key in list(extra_body.keys()):
            if bad_key.lower() in FORBIDDEN_SEARCH_PAYLOAD_KEYS:
                extra_body.pop(bad_key, None)
                events.append({"action": "search_param_stripped", "key": f"extra_body.{bad_key}"})

    tools = sanitized.get("tools")
    if isinstance(tools, list):
        filtered_tools: list[Any] = []
        for t in tools:
            if isinstance(t, dict):
                t_type = str(t.get("type") or "").strip().lower()
                fn_name = str((t.get("function") or {}).get("name") or "").strip().lower()
                if t_type in FORBIDDEN_SEARCH_TOOL_TYPES or fn_name in FORBIDDEN_SEARCH_TOOL_TYPES:
                    events.append({"action": "search_tool_stripped", "type": t_type, "name": fn_name})
                    continue
            filtered_tools.append(t)
        if filtered_tools:
            sanitized["tools"] = filtered_tools
        else:
            sanitized.pop("tools", None)
            sanitized.pop("tool_choice", None)

    msgs = sanitized.get("messages")
    if isinstance(msgs, list):
        for idx, msg in enumerate(msgs):
            if not isinstance(msg, dict):
                continue
            if isinstance(msg.get("content"), list):
                msg["content"] = _sanitize_content_parts(msg["content"], events)
    return sanitized, events


def serialize_compact_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize payload as compact uncompressed UTF-8 JSON (allow_nan=False, no Content-Encoding)."""
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def compress_payload_preserving_prefix(
    payload: dict[str, Any],
    *,
    target_bytes: int = GATEWAY_PREFLIGHT_COMPRESS_BYTES,
) -> tuple[dict[str, Any], bytes, bool]:
    """Compress messages[2:] old Base64 images and mid-body verbose tool outputs while keeping messages[:2] byte-identical."""
    wire = serialize_compact_json_bytes(payload)
    if len(wire) <= target_bytes:
        return payload, wire, False

    working = copy.deepcopy(payload)
    msgs = working.get("messages")
    if not isinstance(msgs, list) or len(msgs) <= 2:
        return working, wire, False

    # Pass 1: Strip/downscale inline base64 images ONLY in messages[2:] (oldest first, keep newest 2 msgs intact)
    keep_tail_start = max(2, len(msgs) - 2)
    for idx in range(2, len(msgs)):
        msg = msgs[idx]
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if isinstance(content, list) and idx < keep_tail_start:
            new_parts: list[Any] = []
            for p in content:
                if isinstance(p, dict) and str(p.get("type") or "").lower() == "image_url":
                    new_parts.append({"type": "text", "text": "[historical_inline_image_compacted_for_size_limit]"})
                else:
                    new_parts.append(p)
            msg["content"] = new_parts
        elif isinstance(content, str) and "data:image/" in content and ";base64," in content and idx < keep_tail_start:
            msg["content"] = re.sub(
                r"data:image/[a-zA-Z0-9.+-]+;base64,[A-Za-z0-9+/=\r\n]{256,}",
                "[historical_inline_image_compacted_for_size_limit]",
                content,
            )

    wire = serialize_compact_json_bytes(working)
    if len(wire) <= target_bytes:
        return working, wire, True

    # Pass 2: Trim verbose tool/user outputs in messages[2:] (oldest first) preserving head+tail and atomic turns
    for cap_chars in (8000, 2000, 512):
        for idx in range(2, len(msgs)):
            msg = msgs[idx]
            if not isinstance(msg, dict):
                continue
            role = msg.get("role")
            if role not in ("tool", "user"):
                continue
            content = msg.get("content")
            if isinstance(content, str) and len(content) > cap_chars:
                head_len = max(128, cap_chars // 2)
                tail_len = max(64, cap_chars - head_len - 48)
                msg["content"] = (
                    f"{content[:head_len]}\n...[compacted_for_gateway_size_limit]...\n{content[-tail_len:]}"
                )
        wire = serialize_compact_json_bytes(working)
        if len(wire) <= target_bytes:
            return working, wire, True

    # Pass 3: Even inline images in tail messages if still oversized
    for idx in range(2, len(msgs)):
        msg = msgs[idx]
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if isinstance(content, list):
            msg["content"] = [
                {"type": "text", "text": "[inline_image_compacted_for_size_limit]"}
                if isinstance(p, dict) and str(p.get("type") or "").lower() == "image_url"
                else p
                for p in content
            ]
        elif isinstance(content, str) and len(content) > 256:
            msg["content"] = content[:200] + "...[compacted]"
    wire = serialize_compact_json_bytes(working)
    return working, wire, True
