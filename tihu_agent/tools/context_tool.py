"""Context window archiving and scoped paginated read-back tool (`v0.6.0`)."""

from __future__ import annotations

import hashlib
import itertools
import json
import re
from pathlib import Path
from typing import Any

from tihu_agent.tools.base import (
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolResult,
    get_active_tool_scope,
    truncate_output,
)

_ARCHIVE_SUBDIR = "context_archives"
_DEFAULT_KEEP_RECENT_TURNS = 4
_DEFAULT_MAX_EST_TOKENS = 42000
_MAX_READ_LIMIT = 20
_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _sanitize_component(value: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", (value or "").strip()).strip("._-")
    return cleaned[:64] or "default"


def _extract_challenge_id(scope_key: str) -> str:
    base = (scope_key or "default").split("::", 1)[0]
    return _sanitize_component(base)


_MSG_CHAR_CACHE_MAX = 2048
_MSG_CHAR_CACHE: dict[tuple[Any, ...], int] = {}


def _msg_cache_key(msg: dict[str, Any]) -> tuple[Any, ...]:
    """Build a mutation-safe cache key for an OpenAI-style message dict."""
    role = str(msg.get("role") or "")
    content = msg.get("content")
    if isinstance(content, str):
        content_key: Any = (
            ("s", content)
            if len(content) <= 256
            else ("S", len(content), content[:64], content[-64:])
        )
    elif content is None:
        content_key = ("N", 0)
    else:
        c_str = str(content)
        content_key = ("O", len(c_str), c_str[:64], c_str[-64:])
    tc_id = str(msg.get("tool_call_id") or "")
    name = str(msg.get("name") or "")
    raw_tcs = msg.get("tool_calls")
    if isinstance(raw_tcs, list) and raw_tcs:
        tcs_key: tuple[Any, ...] = tuple(
            (
                str(tc.get("id") or ""),
                str((tc.get("function") or {}).get("name") or ""),
                len(str((tc.get("function") or {}).get("arguments") or "")),
            )
            for tc in raw_tcs
            if isinstance(tc, dict)
        )
    else:
        tcs_key = ()
    extra_keys = tuple(sorted(k for k in msg.keys() if k not in ("role", "content", "tool_call_id", "name", "tool_calls")))
    return (role, content_key, tc_id, name, tcs_key, extra_keys)


def _msg_char_len(msg: dict[str, Any]) -> int:
    try:
        return len(json.dumps(msg, ensure_ascii=False))
    except TypeError:
        return len(str(msg))


def _estimate_single_message_tokens(msg: dict[str, Any]) -> int:
    """Return cached character length contribution for a single message."""
    if not isinstance(msg, dict):
        return len(str(msg))
    # Skip cache when dict contains unexpected extra keys that could mutate without changing standard fields.
    key = _msg_cache_key(msg)
    if not key[-1]:
        cached = _MSG_CHAR_CACHE.get(key)
        if cached is not None:
            return cached
        val = _msg_char_len(msg)
        if len(_MSG_CHAR_CACHE) >= _MSG_CHAR_CACHE_MAX:
            _MSG_CHAR_CACHE.clear()
        _MSG_CHAR_CACHE[key] = val
        return val
    return _msg_char_len(msg)


def estimate_messages_tokens(messages: list[dict[str, Any]]) -> int:
    """Conservatively estimate token count for an OpenAI-style message list."""
    total_chars = sum(_estimate_single_message_tokens(msg) for msg in messages)
    return max(1, total_chars // 3)


def ends_with_complete_turn(messages: list[dict[str, Any]]) -> bool:
    """Return True iff `messages` ends on a closed turn boundary without dangling tool_calls or orphan tool messages."""
    if not messages:
        return False
    last_role = messages[-1].get("role")
    if last_role not in ("user", "assistant", "tool"):
        return False

    idx = len(messages) - 1
    while idx >= 0 and messages[idx].get("role") == "user":
        idx -= 1
    if idx < 0:
        return True

    tail_msg = messages[idx]
    tail_role = tail_msg.get("role")
    if tail_role == "system":
        return True
    if tail_role == "assistant":
        return not bool(tail_msg.get("tool_calls"))
    if tail_role == "tool":
        answered_ids: set[str] = set()
        tool_count = 0
        while idx >= 0 and messages[idx].get("role") == "tool":
            tid = str(messages[idx].get("tool_call_id") or "").strip()
            if tid:
                answered_ids.add(tid)
            tool_count += 1
            idx -= 1
        if idx < 0:
            return False
        owner = messages[idx]
        if owner.get("role") != "assistant":
            return False
        raw_tcs = owner.get("tool_calls")
        if not isinstance(raw_tcs, list) or not raw_tcs:
            return False
        expected_ids = {
            str(tc.get("id") or "").strip()
            for tc in raw_tcs
            if isinstance(tc, dict) and str(tc.get("id") or "").strip()
        }
        if expected_ids and not expected_ids.issubset(answered_ids):
            return False
        if tool_count < len(raw_tcs):
            return False
        return True
    return False


def _split_into_turns(tail: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group trailing messages so assistant tool_calls stay bound to their tool responses."""
    turns: list[list[dict[str, Any]]] = []
    idx = 0
    while idx < len(tail):
        msg = tail[idx]
        role = msg.get("role")
        if role == "assistant" and msg.get("tool_calls"):
            group = [msg]
            idx += 1
            while idx < len(tail) and tail[idx].get("role") == "tool":
                group.append(tail[idx])
                idx += 1
            turns.append(group)
        else:
            turns.append([msg])
            idx += 1
    return turns


def _summarize_archived_slice(slice_msgs: list[dict[str, Any]]) -> str:
    """Produce a compact deterministic one-line index of evicted messages."""
    parts: list[str] = []
    for msg in slice_msgs:
        role = str(msg.get("role", "?"))
        if role == "assistant" and msg.get("tool_calls"):
            names = [
                str((tc.get("function") or {}).get("name", "?"))
                for tc in msg.get("tool_calls", [])
                if isinstance(tc, dict)
            ]
            parts.append(f"assistant->tools({','.join(names[:4])})")
        elif role == "tool":
            name = str(msg.get("name") or msg.get("tool_call_id") or "tool")
            parts.append(f"tool:{name}")
        else:
            content = str(msg.get("content") or "").strip().replace("\n", " ")
            parts.append(f"{role}:{content[:40]}")
        if len(parts) >= 12:
            break
    suffix = " ..." if len(slice_msgs) > 12 else ""
    return " | ".join(parts) + suffix


def _is_archive_index_msg(msg: dict[str, Any]) -> bool:
    return (
        msg.get("role") == "user"
        and isinstance(msg.get("content"), str)
        and msg["content"].startswith("[上下文归档索引]")
    )


def archive_overflow_messages(
    messages: list[dict[str, Any]],
    *,
    logs_dir: Path,
    scope_key: str,
    challenge_id: str | None = None,
    keep_recent_turns: int = _DEFAULT_KEEP_RECENT_TURNS,
    max_est_tokens: int = _DEFAULT_MAX_EST_TOKENS,
    low_watermark_tokens: int | None = None,
    min_keep_turns: int = 2,
    hysteresis_turns: int = 2,
) -> tuple[list[dict[str, Any]], str | None]:
    """Archive older turns into JSONL when estimated tokens exceed `max_est_tokens`.

    Preserves `messages[0]` (static system prefix) and `messages[1]` (task/skill card)
    byte-for-byte, keeps recent turns intact with hysteresis to prevent consecutive-step
    KV Cache thrashing, and inserts a compact archive index card referencing `archive_id`.
    """
    if len(messages) <= 3:
        return messages, None

    est_tokens = estimate_messages_tokens(messages)
    if est_tokens <= max_est_tokens:
        return messages, None

    prefix = messages[:2]
    tail = messages[2:]
    turns = _split_into_turns(tail)
    has_prior_index = bool(tail and _is_archive_index_msg(tail[0]))
    if has_prior_index:
        turns_after_index = max(0, len(turns) - 1)
        hard_ceiling = int(max_est_tokens * 1.15)
        if turns_after_index < max(1, keep_recent_turns) + max(1, hysteresis_turns) and est_tokens <= hard_ceiling:
            return messages, None

    base_keep = max(1, int(keep_recent_turns))
    if len(turns) <= base_keep:
        return messages, None

    target_keep = base_keep
    min_keep_floor = max(1, min(base_keep, int(min_keep_turns)))
    if low_watermark_tokens is not None and low_watermark_tokens > 0:
        start_keep = len(turns) - max(1, len(turns) // 4)
        target_keep = max(min_keep_floor, min(len(turns) - 1, max(base_keep, start_keep)))
        prefix_chars = sum(_msg_char_len(m) for m in prefix)
        turn_chars = [sum(_msg_char_len(m) for m in g) for g in turns]
        kept_chars = sum(turn_chars[len(turns) - target_keep :])
        while target_keep > min_keep_floor:
            if max(1, (prefix_chars + kept_chars) // 3) <= low_watermark_tokens:
                break
            kept_chars -= turn_chars[len(turns) - target_keep]
            target_keep -= 1
    elif has_prior_index:
        cand_keep_msgs = [m for g in turns[len(turns) - target_keep :] for m in g]
        if estimate_messages_tokens([*prefix, *cand_keep_msgs]) > int(max_est_tokens * 0.75):
            while target_keep > min_keep_floor:
                target_keep -= 1
                cand_keep_msgs = [m for g in turns[len(turns) - target_keep :] for m in g]
                if estimate_messages_tokens([*prefix, *cand_keep_msgs]) <= int(max_est_tokens * 0.65):
                    break

    evict_turns = turns[: len(turns) - target_keep]
    keep_turns = turns[len(turns) - target_keep :]
    evict_msgs = [m for g in evict_turns for m in g]
    keep_msgs = [m for g in keep_turns for m in g]
    if not evict_msgs:
        return messages, None

    raw_cid = (challenge_id or "").strip()
    if not raw_cid:
        if "::" in scope_key:
            raw_cid = scope_key.split("::", 1)[0]
        else:
            active_s = get_active_tool_scope()
            raw_cid = active_s.split("::", 1)[0] if active_s else scope_key
    cid_part = _sanitize_component(raw_cid)
    scope_part = _sanitize_component(scope_key)
    payload_bytes = json.dumps(evict_msgs, ensure_ascii=False).encode("utf-8", errors="replace")
    digest = hashlib.sha256(payload_bytes).hexdigest()[:8]

    archive_root = Path(logs_dir) / _ARCHIVE_SUBDIR
    archive_root.mkdir(parents=True, exist_ok=True)
    seq = len(list(archive_root.glob(f"{cid_part}__*.jsonl"))) + 1
    archive_id = f"{cid_part}__{scope_part[:24]}_{seq:03d}_{digest}"
    archive_path = archive_root / f"{archive_id}.jsonl"

    with archive_path.open("w", encoding="utf-8") as fh:
        for idx, msg in enumerate(evict_msgs):
            record = {"seq": idx, "challenge_id": cid_part, **msg}
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    digest_summary = _summarize_archived_slice(evict_msgs)
    index_msg = {
        "role": "user",
        "content": (
            f"[上下文归档索引] 已将早期 {len(evict_msgs)} 条对话消息归档至 "
            f"`archive_id={archive_id}`（总行数: {len(evict_msgs)}，原估算 Tokens: {est_tokens}，保留近期 {target_keep} 轮以维持后续 Append-Only KV 缓存）。\n"
            f"归档摘要: {digest_summary}\n"
            f"如需回查具体工具输出或历史细节，请调用 `read_context(archive_id=\"{archive_id}\", offset=0, limit=10)`，并结合黑板中记录的原始日志 `full_log_path`（使用 `code_inspect read_lines`）核对完整上下文。"
        ),
    }
    return [*prefix, index_msg, *keep_msgs], archive_id


class ReadContextTool(BaseTool):
    """Scoped read-only pagination reader for archived conversation slices."""

    name = "read_context"
    description = (
        "Read paginated historical turns from a context archive created during this challenge "
        "(read_context). Enforces challenge-scope isolation and max 20 records per call."
        " 选用铁律：只读本挑战归档历史；查工作区源码/原始日志用 code_inspect。"
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "archive_id": {
                "type": "string",
                "description": "Archive identifier shown in [上下文归档索引].",
            },
            "offset": {
                "type": "integer",
                "description": "0-based record offset to start reading from.",
                "default": 0,
            },
            "limit": {
                "type": "integer",
                "description": "Max number of records to return (1-20, default 10).",
                "default": 10,
            },
        },
        "required": ["archive_id"],
    }

    def __init__(self, logs_dir: Path | str = "workspace_data/logs") -> None:
        self._logs_dir = Path(logs_dir)

    def set_logs_dir(self, logs_dir: Path | str) -> None:
        self._logs_dir = Path(logs_dir)

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        archive_id = str(kwargs.get("archive_id") or "").strip()
        if not archive_id or "/" in archive_id or "\\" in archive_id or ".." in archive_id:
            return ToolResult(
                ok=False,
                summary="Invalid archive_id.",
                error="invalid_archive_id",
            )
        if not re.fullmatch(r"[a-zA-Z0-9._-]+", archive_id):
            return ToolResult(
                ok=False,
                summary="Invalid characters in archive_id.",
                error="invalid_archive_id",
            )

        base_logs = self._logs_dir
        archive_path = base_logs / _ARCHIVE_SUBDIR / f"{archive_id}.jsonl"
        if not archive_path.is_file() and log_dir is not None:
            alt_path = Path(log_dir) / _ARCHIVE_SUBDIR / f"{archive_id}.jsonl"
            if alt_path.is_file():
                archive_path = alt_path

        active_scope = get_active_tool_scope()
        active_cid = _extract_challenge_id(active_scope) if active_scope else None

        if not archive_path.is_file():
            if active_cid and not archive_id.startswith(f"{active_cid}__"):
                return ToolResult(
                    ok=False,
                    summary=(
                        f"Access denied: archive `{archive_id}` does not belong to "
                        f"current challenge scope `{active_cid}`."
                    ),
                    error="scope_violation",
                )
            return ToolResult(
                ok=False,
                summary=f"Archive not found: {archive_id}",
                error="archive_not_found",
            )

        try:
            offset = max(0, int(kwargs.get("offset", 0)))
        except (TypeError, ValueError):
            offset = 0
        try:
            limit = max(1, min(int(kwargs.get("limit", 10)), _MAX_READ_LIMIT))
        except (TypeError, ValueError):
            limit = 10

        with archive_path.open("r", encoding="utf-8", errors="replace") as fh:
            first_line = fh.readline()
            owner_cid = ""
            if first_line:
                try:
                    owner_cid = str(json.loads(first_line).get("challenge_id") or "")
                except Exception:
                    owner_cid = ""
            if active_cid:
                matches_owner = (
                    (owner_cid == active_cid)
                    if owner_cid
                    else archive_id.startswith(f"{active_cid}__")
                )
                if not matches_owner:
                    return ToolResult(
                        ok=False,
                        summary=(
                            f"Access denied: archive `{archive_id}` does not belong to "
                            f"current challenge scope `{active_cid}`."
                        ),
                        error="scope_violation",
                    )
            fh.seek(0)
            sliced = [ln.rstrip("\r\n") for ln in itertools.islice(fh, offset, offset + limit)]
            has_more = bool(fh.readline())

        formatted: list[str] = [
            f"Archive={archive_id} | limit={limit} | has_more={has_more} | showing={offset}..{offset + len(sliced) - 1 if sliced else offset}"
        ]
        for raw in sliced:
            try:
                rec = json.loads(raw)
                seq = rec.get("seq", "?")
                role = rec.get("role", "?")
                content = str(rec.get("content") or "")
                if len(content) > 400:
                    content = content[:397] + "..."
                tool_calls = rec.get("tool_calls")
                extra = f" tool_calls={len(tool_calls)}" if tool_calls else ""
                formatted.append(f"[{seq}] {role}{extra}: {content}")
            except Exception:
                formatted.append(raw[:300])

        summary, truncated, full_log = truncate_output(
            "\n".join(formatted),
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir or base_logs,
            tool_name=self.name,
        )
        return ToolResult(
            ok=True,
            summary=summary,
            truncated=truncated,
            full_log_path=full_log,
        )
