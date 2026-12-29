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
_DEFAULT_OBS_MASK_MIN_CHARS = 2400
_DEFAULT_OBS_MASK_KEEP_RECENT_TURNS = 12
_DEFAULT_MAX_EST_TOKENS = 42000
_MAX_READ_LIMIT = 20
_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_MASKED_OBS_PREFIX = "[已落盘:"
_FULL_LOG_PATH_RE = re.compile(r"\[full_log_path=([^\r\n\]]+)\]")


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


def _resolve_scope_cid(scope_key: str, challenge_id: str | None = None) -> str:
    raw_cid = (challenge_id or "").strip()
    if not raw_cid:
        if "::" in scope_key:
            raw_cid = scope_key.split("::", 1)[0]
        else:
            active_s = get_active_tool_scope()
            raw_cid = active_s.split("::", 1)[0] if active_s else scope_key
    return _sanitize_component(raw_cid)


def _is_within_dir(path: Path, base_dir: Path) -> bool:
    try:
        path.resolve().relative_to(base_dir.resolve())
        return True
    except (ValueError, OSError):
        return False


def mask_old_tool_observations(
    messages: list[dict[str, Any]],
    *,
    logs_dir: Path | str,
    scope_key: str,
    challenge_id: str | None = None,
    min_chars: int = _DEFAULT_OBS_MASK_MIN_CHARS,
    keep_recent_turns: int = _DEFAULT_OBS_MASK_KEEP_RECENT_TURNS,
) -> tuple[list[dict[str, Any]], int]:
    """Losslessly mask oversized old `role="tool"` observations onto disk.

    Invariants:
    - `messages[:2]` are NEVER modified (byte-for-byte identical for KV-Cache).
    - Uses `_split_into_turns(messages[2:])` so `assistant(tool_calls)` and all of
      its `role="tool"` responses remain atomic, and `reasoning_content` is preserved
      on every assistant message.
    - The most recent `keep_recent_turns` turns stay completely untouched.
    - Already-masked observations (`[已落盘:`) are skipped (idempotent).
    - Returns `(new_messages, masked_count)`.
    """
    if len(messages) <= 2:
        return messages, 0

    prefix = messages[:2]
    tail = messages[2:]
    turns = _split_into_turns(tail)
    keep_n = max(1, int(keep_recent_turns))
    if len(turns) <= keep_n:
        return messages, 0

    threshold = max(1, int(min_chars))
    cutoff = len(turns) - keep_n
    cid_part = _resolve_scope_cid(scope_key, challenge_id)
    obs_dir = Path(logs_dir) / _ARCHIVE_SUBDIR / cid_part

    masked_count = 0
    new_turns: list[list[dict[str, Any]]] = []
    obs_idx = 0

    for turn_idx, group in enumerate(turns):
        if turn_idx >= cutoff:
            new_turns.append(group)
            continue
        new_group: list[dict[str, Any]] = []
        for msg in group:
            obs_idx += 1
            if msg.get("role") != "tool":
                new_group.append(msg)
                continue
            content = msg.get("content")
            if not isinstance(content, str) or len(content) <= threshold:
                new_group.append(msg)
                continue
            if content.lstrip().startswith(_MASKED_OBS_PREFIX):
                new_group.append(msg)
                continue

            raw_bytes = content.encode("utf-8", errors="replace")
            sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
            sha8 = sha256_hex[:8]
            chosen_path: Path | None = None

            m_log = _FULL_LOG_PATH_RE.search(content)
            if m_log:
                cand_str = m_log.group(1).strip().strip('"').strip("'")
                if cand_str:
                    cand_path = Path(cand_str)
                    try:
                        if cand_path.is_file() and _is_within_dir(cand_path, obs_dir):
                            cand_bytes = cand_path.read_bytes()
                            if (
                                len(cand_bytes) == len(raw_bytes)
                                and hashlib.sha256(cand_bytes).hexdigest() == sha256_hex
                            ):
                                chosen_path = cand_path.resolve()
                    except OSError:
                        chosen_path = None

            if chosen_path is None:
                obs_dir.mkdir(parents=True, exist_ok=True)
                target_path = obs_dir / f"obs_{sha8}_{obs_idx}.log"
                if not target_path.exists() or target_path.read_bytes() != raw_bytes:
                    target_path.write_bytes(raw_bytes)
                chosen_path = target_path.resolve()

            replacement_msg = dict(msg)
            replacement_msg["content"] = (
                f"{_MASKED_OBS_PREFIX} {chosen_path} | bytes={len(raw_bytes)} | sha256={sha256_hex}]"
            )
            new_group.append(replacement_msg)
            masked_count += 1
        new_turns.append(new_group)

    if masked_count == 0:
        return messages, 0
    return [*prefix, *(m for g in new_turns for m in g)], masked_count


_NON_CID_SCOPE_SEGMENT_RE = re.compile(
    r"^(?:gen=\d+|g\d+|react|continuous|continuous_resume|supervisor|subagent|worker|deep|hot_boost|pro_takeover)$",
    re.IGNORECASE,
)


def _extract_allowed_challenge_ids(scope_key: str) -> tuple[str, ...]:
    """Extract allowed sanitized challenge_id component(s) from a `::`-delimited scope key.

    Supports both `<challenge_id>::gen=<n>` (parts[0]) and `<run_id>::<challenge_id>::g<n>::...`
    (parts[1]) while keeping strict isolation against other challenges.
    """
    parts = [p.strip() for p in (scope_key or "default").split("::") if p.strip()]
    if not parts:
        return ("default",)
    allowed: list[str] = [_sanitize_component(parts[0])]
    if len(parts) >= 2 and not _NON_CID_SCOPE_SEGMENT_RE.match(parts[1]):
        cand = _sanitize_component(parts[1])
        if cand and cand not in allowed:
            allowed.append(cand)
    return tuple(allowed)


class ReadContextTool(BaseTool):
    """Scoped read-only pagination reader for archived conversation slices and masked observations."""

    name = "read_context"
    description = (
        "Read paginated historical turns from a context archive or a masked tool observation "
        "file (`[已落盘: ...]`) created during this challenge (read_context). Enforces "
        "challenge-scope isolation and max 20 records/lines per call."
        " 选用铁律：只读本挑战归档历史或已落盘工具观察；查工作区源码/原始日志用 code_inspect。"
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "archive_id": {
                "type": "string",
                "description": "Archive identifier shown in [上下文归档索引], or obs_<sha8>_<idx>.log filename.",
            },
            "log_path": {
                "type": "string",
                "description": "Persisted observation log path shown in [已落盘: <log_path> | ...].",
            },
            "offset": {
                "type": "integer",
                "description": "0-based record/line offset to start reading from.",
                "default": 0,
            },
            "limit": {
                "type": "integer",
                "description": "Max number of records/lines to return (1-20, default 10).",
                "default": 10,
            },
        },
        "required": [],
    }

    def __init__(self, logs_dir: Path | str = "workspace_data/logs") -> None:
        self._logs_dir = Path(logs_dir)

    def set_logs_dir(self, logs_dir: Path | str) -> None:
        self._logs_dir = Path(logs_dir)

    def _read_obs_file(
        self,
        *,
        candidate_path: Path,
        base_logs: Path,
        log_dir: Path | None,
        active_cid: str | None,
        allowed_cids: tuple[str, ...] = (),
        offset: int,
        limit: int,
    ) -> ToolResult:
        try:
            resolved = candidate_path.resolve()
        except OSError:
            return ToolResult(ok=False, summary="Invalid observation log path.", error="invalid_log_path")

        roots = [base_logs / _ARCHIVE_SUBDIR]
        if log_dir is not None:
            alt_root = Path(log_dir) / _ARCHIVE_SUBDIR
            if alt_root != roots[0]:
                roots.append(alt_root)

        eff_cids = allowed_cids or ((active_cid,) if active_cid else ())
        if eff_cids:
            scoped_roots = [r / cid for r in roots for cid in eff_cids]
            in_any_archive_root = any(_is_within_dir(resolved, r) for r in roots)
            in_active_scope = any(_is_within_dir(resolved, sr) for sr in scoped_roots)
            if not in_active_scope:
                return ToolResult(
                    ok=False,
                    summary=(
                        f"Access denied: observation log `{candidate_path}` does not belong to "
                        f"current challenge scope `{eff_cids[0]}`."
                    ),
                    error="scope_violation",
                )
            if not in_any_archive_root:
                return ToolResult(
                    ok=False,
                    summary=(
                        f"Access denied: observation log `{candidate_path}` is outside the "
                        f"scoped archive directory."
                    ),
                    error="scope_violation",
                )
        else:
            if not any(_is_within_dir(resolved, r) for r in roots):
                return ToolResult(
                    ok=False,
                    summary=(
                        f"Access denied: observation log `{candidate_path}` is outside the "
                        f"archive directory."
                    ),
                    error="scope_violation",
                )

        if not resolved.is_file():
            return ToolResult(
                ok=False,
                summary=f"Observation log not found: {candidate_path}",
                error="archive_not_found",
            )

        raw_text = resolved.read_bytes().decode("utf-8", errors="replace")
        # F-16: Split physical lines wider than _OBS_LOGICAL_LINE_WIDTH (120 <= 800 chars) into
        # deterministic fixed-width logical chunks so even max limit=20 stays strictly under
        # MAX_TOOL_SUMMARY_CHARS (3000) with zero mid-page truncation and lossless reconstruction.
        obs_line_width = 120
        logical_chunks: list[tuple[str, bool]] = []  # (chunk_text, wraps_to_next)
        if raw_text:
            phys_lines = raw_text.split("\n")
            for p_idx, phys in enumerate(phys_lines):
                is_last_phys = p_idx == len(phys_lines) - 1
                if not phys:
                    # Preserve empty line (except a trailing sentinel empty string after final '\n')
                    if not is_last_phys:
                        logical_chunks.append(("", False))
                    continue
                if len(phys) <= obs_line_width:
                    logical_chunks.append((phys, False))
                else:
                    for pos in range(0, len(phys), obs_line_width):
                        part = phys[pos : pos + obs_line_width]
                        is_wrapped = (pos + obs_line_width) < len(phys)
                        logical_chunks.append((part, is_wrapped))

        total_lines = len(logical_chunks)
        sliced_pairs = logical_chunks[offset : offset + limit]
        has_more = (offset + len(sliced_pairs)) < total_lines

        # Compact range notation for wrapped continuation indices on this page
        wrapped_indices = [offset + i for i, (_, is_w) in enumerate(sliced_pairs) if is_w]
        if wrapped_indices:
            ranges: list[str] = []
            r_start = r_prev = wrapped_indices[0]
            for idx_w in wrapped_indices[1:]:
                if idx_w == r_prev + 1:
                    r_prev = idx_w
                else:
                    ranges.append(f"{r_start}-{r_prev}" if r_start != r_prev else str(r_start))
                    r_start = r_prev = idx_w
            ranges.append(f"{r_start}-{r_prev}" if r_start != r_prev else str(r_start))
            wrapped_tag = ",".join(ranges)
        else:
            wrapped_tag = "none"

        trailing_nl = raw_text.endswith("\n")
        header = (
            f"ObservationLog={resolved.name} | total_lines={total_lines} | limit={limit} | "
            f"has_more={has_more} | showing={offset}..{offset + len(sliced_pairs) - 1 if sliced_pairs else offset} | "
            f"wrapped={wrapped_tag} | trailing_nl={trailing_nl}"
        )
        body = "\n".join(f"[{offset + i}] {chunk}" for i, (chunk, _) in enumerate(sliced_pairs))
        text = f"{header}\n{body}" if body else header
        summary, truncated, full_log = truncate_output(
            text,
            max_chars=MAX_TOOL_SUMMARY_CHARS,
            log_dir=log_dir or base_logs,
            tool_name=self.name,
        )
        return ToolResult(
            ok=True,
            summary=summary,
            truncated=truncated,
            full_log_path=full_log or str(resolved),
        )

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        archive_id = str(kwargs.get("archive_id") or "").strip()
        log_path_arg = str(kwargs.get("log_path") or "").strip()

        base_logs = self._logs_dir
        active_scope = get_active_tool_scope()
        active_cid = _extract_challenge_id(active_scope) if active_scope else None
        allowed_cids = _extract_allowed_challenge_ids(active_scope) if active_scope else ()

        try:
            offset = max(0, int(kwargs.get("offset", 0)))
        except (TypeError, ValueError):
            offset = 0
        try:
            limit = max(1, min(int(kwargs.get("limit", 10)), _MAX_READ_LIMIT))
        except (TypeError, ValueError):
            limit = 10

        # Branch 1: Explicit `log_path` for masked tool observation read-back
        if log_path_arg:
            return self._read_obs_file(
                candidate_path=Path(log_path_arg),
                base_logs=base_logs,
                log_dir=log_dir,
                active_cid=active_cid,
                allowed_cids=allowed_cids,
                offset=offset,
                limit=limit,
            )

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

        # Branch 2: `archive_id` referencing a masked observation filename (`obs_*.log`)
        if archive_id.startswith("obs_") and archive_id.endswith(".log"):
            search_dirs: list[Path] = []
            if allowed_cids:
                for cid in allowed_cids:
                    search_dirs.append(base_logs / _ARCHIVE_SUBDIR / cid)
                    if log_dir is not None:
                        search_dirs.append(Path(log_dir) / _ARCHIVE_SUBDIR / cid)
            else:
                search_dirs.append(base_logs / _ARCHIVE_SUBDIR)
            for sdir in search_dirs:
                cand = sdir / archive_id
                if cand.is_file():
                    return self._read_obs_file(
                        candidate_path=cand,
                        base_logs=base_logs,
                        log_dir=log_dir,
                        active_cid=active_cid,
                        allowed_cids=allowed_cids,
                        offset=offset,
                        limit=limit,
                    )
            return ToolResult(
                ok=False,
                summary=f"Observation log not found in current scope: {archive_id}",
                error="archive_not_found",
            )

        archive_path = base_logs / _ARCHIVE_SUBDIR / f"{archive_id}.jsonl"
        if not archive_path.is_file() and log_dir is not None:
            alt_path = Path(log_dir) / _ARCHIVE_SUBDIR / f"{archive_id}.jsonl"
            if alt_path.is_file():
                archive_path = alt_path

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
