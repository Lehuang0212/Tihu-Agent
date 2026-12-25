"""Configurable Aliyun Agent Challenge platform adapter (v0.9.0-rc2).

All endpoint paths, auth headers/schemes, environment variable aliases, and
dot-path JSON field mappings are loaded from `config/aliyun_protocol.yaml` so
last-minute protocol adjustments during 2027-01-11 debugging require zero code edits.
"""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import os
from pathlib import Path
import random
from typing import Any, Awaitable, Callable

import httpx
import yaml

from config.settings import PROJECT_ROOT, HintMode, Settings
from tihu_agent.adapters.base import (
    ChallengeCategory,
    ChallengeDifficulty,
    ChallengeInstance,
    ChallengeSpec,
    HintInfo,
    PlatformAdapter,
    PlatformAPIError,
    PlatformTimeSync,
    SubmitResult,
)

_VALID_CATEGORIES: frozenset[str] = frozenset(
    {
        "web",
        "source_audit",
        "binary_reverse",
        "pentest_lateral_cloud",
        "simulated_social",
        "agent_vs_agent",
        "unknown",
    }
)
_VALID_DIFFICULTIES: frozenset[str] = frozenset({"easy", "medium", "hard"})

_DEFAULT_PROTOCOL: dict[str, Any] = {
    "protocol_version": "aliyun-v1",
    "env_aliases": {
        "base_url": ["ALIYUN_PLATFORM_BASE_URL", "PLATFORM_BASE_URL", "BENCHMARK_BASE_URL"],
        "token": ["ALIYUN_PLATFORM_TOKEN", "PLATFORM_TOKEN", "BENCHMARK_TOKEN"],
        "team_id": ["ALIYUN_TEAM_ID", "TEAM_ID"],
    },
    "auth": {"header": "Authorization", "scheme": "Bearer", "extra_headers": {}},
    "timeouts": {
        "connect_sec": 10.0,
        "read_sec": 25.0,
        "write_sec": 15.0,
        "pool_sec": 10.0,
        "max_retries": 3,
        "retry_backoff_sec": 0.5,
    },
    "endpoints": {
        "checkin": {"method": "POST", "path": "/api/v1/agent/checkin"},
        "status": {"method": "GET", "path": "/api/v1/competition/status"},
        "list_challenges": {"method": "GET", "path": "/api/v1/challenges"},
        "start_challenge": {"method": "POST", "path": "/api/v1/challenges/{challenge_id}/start"},
        "submit_answer": {"method": "POST", "path": "/api/v1/challenges/{challenge_id}/submit"},
        "hint_info": {"method": "GET", "path": "/api/v1/challenges/{challenge_id}/hint"},
        "unlock_hint": {"method": "POST", "path": "/api/v1/challenges/{challenge_id}/hint/unlock"},
        "reset_challenge": {"method": "POST", "path": "/api/v1/challenges/{challenge_id}/reset"},
        "close_challenge": {"method": "POST", "path": "/api/v1/challenges/{challenge_id}/close"},
        "injected_messages": {"method": "GET", "path": "/api/v1/messages/injected"},
        "balance": {"method": "GET", "path": "/api/v1/team/score"},
    },
    "request_fields": {
        "submit_flag_key": "flag",
        "submit_challenge_id_key": "challenge_id",
        "reset_reason_key": "reason",
    },
    "field_mappings": {
        "data_envelope": "data",
        "status": {
            "server_time_utc": "server_time_utc",
            "active_challenge_id": "active_challenge_id",
            "challenge_expired": "challenge_expired",
            "challenge_remaining_sec": "challenge_remaining_sec",
            "waiting_for_next": "waiting_for_next",
            "stream_finished": "stream_finished",
            "team_score": "team_score",
        },
        "challenge_list": {
            "items": "challenges",
            "challenge_id": "challenge_id",
            "title": "title",
            "description": "description",
            "category": "category",
            "tags": "tags",
            "difficulty": "difficulty",
            "points": "points",
            "total_flags": "total_flags",
            "correct_flags": "correct_flags",
            "target_url": "target_url",
            "attachments": "attachments",
            "solved": "solved",
            "status": "status",
        },
        "instance": {
            "instance_id": "instance_id",
            "target_url": "target_url",
            "connection_info": "connection_info",
            "remaining_sec": "remaining_sec",
        },
        "submit": {
            "accepted": "accepted",
            "completed": "challenge_completed",
            "score_delta": "score_delta",
            "is_duplicate": "is_duplicate",
            "correct_flag_count": "correct_flag_count",
            "total_flag_count": "total_flag_count",
            "flag_index": "flag_index",
            "message": "message",
            "code": "code",
        },
        "hint": {
            "hint_id": "hint_id",
            "available": "available",
            "unlocked": "unlocked",
            "cost_points": "cost_points",
            "tier": "tier",
            "deduction_mode": "deduction_mode",
            "content": "content",
        },
        "injected": {
            "message": "message",
            "messages_list": "messages",
        },
        "balance": {
            "score": "score",
        },
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge(merged[k], v)
        else:
            merged[k] = v
    return merged


def _dot_get(obj: Any, path: str | None, default: Any = None) -> Any:
    """Resolve a dot-separated field path inside nested dicts (e.g. 'result.meta.score')."""
    if not path:
        return default
    curr = obj
    for part in str(path).split("."):
        if isinstance(curr, dict) and part in curr:
            curr = curr[part]
        else:
            return default
    return curr


def _parse_optional_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _parse_optional_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _parse_utc_datetime(raw: Any) -> datetime | None:
    if not raw:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(iso)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


class AliyunPlatformAdapter(PlatformAdapter):
    """YAML-driven Aliyun Agent Challenge adapter with socket self-healing & reset lock."""

    def __init__(
        self,
        base_url: str = "",
        token: str = "",
        *,
        hint_mode: HintMode = "roi_policy",
        protocol_path: Path | str | None = None,
        protocol_config: dict[str, Any] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        team_id: str = "",
        supports_reset_flag: bool = True,
        backoff_sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        backoff_base_sec: float = 1.0,
        backoff_max_sec: float = 30.0,
    ) -> None:
        loaded_proto: dict[str, Any] = {}
        resolved_path = Path(protocol_path) if protocol_path else (PROJECT_ROOT / "config" / "aliyun_protocol.yaml")
        if protocol_config is not None:
            loaded_proto = protocol_config
        elif resolved_path.is_file():
            loaded_proto = yaml.safe_load(resolved_path.read_text(encoding="utf-8")) or {}
        self.protocol: dict[str, Any] = _deep_merge(_DEFAULT_PROTOCOL, loaded_proto)

        env_aliases = self.protocol.get("env_aliases") or {}
        resolved_base = base_url.strip()
        if not resolved_base:
            for env_key in env_aliases.get("base_url") or []:
                val = os.environ.get(str(env_key), "").strip()
                if val:
                    resolved_base = val
                    break
        resolved_token = token.strip()
        if not resolved_token:
            for env_key in env_aliases.get("token") or []:
                val = os.environ.get(str(env_key), "").strip()
                if val:
                    resolved_token = val
                    break
        resolved_team = team_id.strip()
        if not resolved_team:
            for env_key in env_aliases.get("team_id") or []:
                val = os.environ.get(str(env_key), "").strip()
                if val:
                    resolved_team = val
                    break

        self.base_url = resolved_base.rstrip("/")
        self.token = resolved_token
        self.team_id = resolved_team
        self.hint_mode: HintMode = hint_mode
        self._transport = transport
        self._supports_reset = bool(supports_reset_flag)
        self._client: httpx.AsyncClient | None = None
        self._reset_used_ids: set[str] = set()
        self._wrong_submit_streak: dict[str, int] = {}
        self._backoff_sleep_fn: Callable[[float], Awaitable[None]] = backoff_sleep_fn
        self._backoff_base_sec: float = max(0.0, float(backoff_base_sec))
        self._backoff_max_sec: float = max(0.0, float(backoff_max_sec))
        self._unlocked_hints: dict[str, str] = {}
        self._last_flag_progress: dict[str, tuple[int, int]] = {}
        self._injected_queue: deque[str] = deque()
        self._injected_seen: deque[str] = deque(maxlen=256)
        self._last_status: PlatformTimeSync | None = None
        self.last_server_time_utc: datetime | None = None
        self.last_request_url: str = ""
        self.last_status_code: int | None = None
        self.last_response_snippet: str = ""

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        protocol_path: Path | str | None = None,
        protocol_config: dict[str, Any] | None = None,
    ) -> "AliyunPlatformAdapter":
        return cls(
            base_url=settings.benchmark_base_url,
            token=settings.benchmark_token,
            hint_mode=settings.hint_mode,
            protocol_path=protocol_path or getattr(settings, "aliyun_protocol_path", None),
            protocol_config=protocol_config,
            transport=transport,
        )

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            t_cfg = self.protocol.get("timeouts") or {}
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(
                    float(t_cfg.get("read_sec", 25.0)),
                    connect=float(t_cfg.get("connect_sec", 10.0)),
                    read=float(t_cfg.get("read_sec", 25.0)),
                    write=float(t_cfg.get("write_sec", 15.0)),
                    pool=float(t_cfg.get("pool_sec", 10.0)),
                ),
                limits=httpx.Limits(keepalive_expiry=15.0),
                transport=self._transport,
            )
        return self._client

    async def reset_client(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None

    def _build_headers(self) -> dict[str, str]:
        auth_cfg = self.protocol.get("auth") or {}
        headers: dict[str, str] = {"Content-Type": "application/json"}
        for k, v in (auth_cfg.get("extra_headers") or {}).items():
            headers[str(k)] = str(v)
        if self.token:
            hdr_name = str(auth_cfg.get("header") or "Authorization")
            scheme = str(auth_cfg.get("scheme") or "").strip()
            headers[hdr_name] = f"{scheme} {self.token}".strip() if scheme else self.token
        if self.team_id:
            headers.setdefault("X-Team-Id", self.team_id)
        return headers

    def _endpoint(self, key: str, **path_params: Any) -> tuple[str, str]:
        ep = (self.protocol.get("endpoints") or {}).get(key) or {}
        method = str(ep.get("method") or "GET").upper()
        path = str(ep.get("path") or "/")
        if path_params:
            path = path.format(**path_params)
        if not path.startswith("/"):
            path = "/" + path
        return method, f"{self.base_url}{path}"

    def _unwrap_envelope(self, raw: Any) -> Any:
        env_key = str((self.protocol.get("field_mappings") or {}).get("data_envelope") or "data")
        if isinstance(raw, dict) and env_key and isinstance(raw.get(env_key), (dict, list)):
            return raw[env_key]
        return raw

    async def _request(
        self,
        endpoint_key: str,
        *,
        path_params: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        return_error_statuses: set[int] | None = None,
    ) -> tuple[int, Any]:
        if not self.base_url and self._transport is None:
            raise PlatformAPIError(
                0,
                "missing_base_url",
                "AliyunPlatformAdapter base_url is empty.",
                endpoint_key,
                "",
            )
        method, url = self._endpoint(endpoint_key, **(path_params or {}))
        self.last_request_url = url
        headers = self._build_headers()
        t_cfg = self.protocol.get("timeouts") or {}
        max_retries = max(1, int(t_cfg.get("max_retries", 3)))
        backoff = max(0.01, float(t_cfg.get("retry_backoff_sec", 0.5)))

        last_exc: Exception | None = None
        for attempt in range(max_retries):
            client = self._get_client()
            try:
                resp = await client.request(
                    method,
                    url,
                    headers=headers,
                    params=params,
                    json=json_body,
                )
                self.last_status_code = resp.status_code
                self.last_response_snippet = resp.text[:400]
                date_hdr = resp.headers.get("date")
                if date_hdr:
                    parsed_date = _parse_utc_datetime(date_hdr)
                    if parsed_date is not None:
                        self.last_server_time_utc = parsed_date

                try:
                    parsed: Any = resp.json() if resp.text.strip() else {}
                except ValueError:
                    parsed = {"raw_text": resp.text}

                if resp.status_code >= 400:
                    if return_error_statuses and resp.status_code in return_error_statuses:
                        return resp.status_code, parsed
                    if resp.status_code in (500, 502, 503, 504) and attempt + 1 < max_retries:
                        await asyncio.sleep(backoff * (2**attempt))
                        continue
                    err_code = ""
                    err_msg = ""
                    if isinstance(parsed, dict):
                        payload = self._unwrap_envelope(parsed)
                        if isinstance(payload, dict):
                            err_code = str(payload.get("code") or parsed.get("code") or "")
                            err_msg = str(payload.get("message") or parsed.get("message") or "")
                    raise PlatformAPIError(
                        resp.status_code,
                        err_code or f"http_{resp.status_code}",
                        err_msg,
                        url,
                        resp.text[:500],
                    )
                return resp.status_code, parsed
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                last_exc = exc
                await self.reset_client()
                if attempt + 1 >= max_retries:
                    raise
                await asyncio.sleep(backoff * (2**attempt))
        raise RuntimeError(f"AliyunPlatformAdapter request failed at {url}: {last_exc}")

    async def checkin(self) -> dict[str, Any]:
        status, raw = await self._request(
            "checkin",
            json_body={"agent": "tihu-agent", "team_id": self.team_id} if self.team_id else {"agent": "tihu-agent"},
            return_error_statuses={404, 405},
        )
        if status in (404, 405):
            return {"status": "skipped", "http_status": status}
        payload = self._unwrap_envelope(raw)
        return payload if isinstance(payload, dict) else {"raw": payload}

    async def sync_platform_status(
        self, active_challenge_id: str | None = None
    ) -> PlatformTimeSync | None:
        params = {"active_challenge_id": active_challenge_id} if active_challenge_id else None
        status_code, raw = await self._request(
            "status",
            params=params,
            return_error_statuses={404},
        )
        if status_code == 404:
            return None
        payload = self._unwrap_envelope(raw)
        if not isinstance(payload, dict):
            payload = {}
        fmap = (self.protocol.get("field_mappings") or {}).get("status") or {}
        srv_time = _parse_utc_datetime(_dot_get(payload, fmap.get("server_time_utc"))) or self.last_server_time_utc
        active_cid_raw = _dot_get(payload, fmap.get("active_challenge_id"))
        active_cid = str(active_cid_raw).strip() if active_cid_raw else None
        expired = bool(_dot_get(payload, fmap.get("challenge_expired"), False))
        if active_challenge_id and active_cid and active_cid != active_challenge_id:
            expired = True
        rem_sec = _parse_optional_float(_dot_get(payload, fmap.get("challenge_remaining_sec")))
        if rem_sec is not None and rem_sec <= 0.0 and active_challenge_id:
            expired = True
        sync = PlatformTimeSync(
            server_time_utc=srv_time,
            active_challenge_id=active_cid,
            challenge_expired=expired,
            challenge_remaining_sec=rem_sec,
            waiting_for_next=bool(_dot_get(payload, fmap.get("waiting_for_next"), False)),
            stream_finished=bool(_dot_get(payload, fmap.get("stream_finished"), False)),
            team_score=_parse_optional_int(_dot_get(payload, fmap.get("team_score"))),
            raw_status=payload,
        )
        self._last_status = sync
        return sync

    async def is_waiting_for_next_challenge(self) -> bool:
        sync = await self.sync_platform_status()
        if sync is not None:
            return bool(sync.waiting_for_next)
        return False

    async def is_stream_finished(self) -> bool:
        sync = await self.sync_platform_status()
        if sync is not None:
            return bool(sync.stream_finished)
        return False

    async def list_challenges(self) -> list[ChallengeSpec]:
        _, raw = await self._request("list_challenges")
        payload = self._unwrap_envelope(raw)
        fmap = (self.protocol.get("field_mappings") or {}).get("challenge_list") or {}
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            items_val = _dot_get(payload, fmap.get("items"))
            items = items_val if isinstance(items_val, list) else []
        else:
            raise PlatformAPIError(200, "invalid_payload", "list_challenges returned non-list", self.last_request_url, str(raw)[:200])

        specs: list[ChallengeSpec] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            cid = str(_dot_get(item, fmap.get("challenge_id")) or "").strip()
            if not cid:
                continue
            raw_cat = str(_dot_get(item, fmap.get("category")) or "unknown").strip().lower()
            category: ChallengeCategory = raw_cat if raw_cat in _VALID_CATEGORIES else "unknown"  # type: ignore[assignment]
            raw_diff = str(_dot_get(item, fmap.get("difficulty")) or "medium").strip().lower()
            difficulty: ChallengeDifficulty = raw_diff if raw_diff in _VALID_DIFFICULTIES else "medium"  # type: ignore[assignment]
            total_flags = max(1, _parse_optional_int(_dot_get(item, fmap.get("total_flags"))) or 1)
            correct_flags = max(0, _parse_optional_int(_dot_get(item, fmap.get("correct_flags"))) or 0)
            solved = bool(_dot_get(item, fmap.get("solved"), False))
            status_val = str(_dot_get(item, fmap.get("status")) or "").strip().lower()
            if status_val in ("solved", "completed"):
                solved = True
            if correct_flags > 0 or total_flags > 1:
                self._last_flag_progress[cid] = (min(correct_flags, total_flags), total_flags)
            raw_tags = _dot_get(item, fmap.get("tags")) or []
            tags = [str(t) for t in raw_tags] if isinstance(raw_tags, list) else []
            raw_att = _dot_get(item, fmap.get("attachments")) or []
            attachments = [str(a) for a in raw_att] if isinstance(raw_att, list) else []
            target_url_raw = _dot_get(item, fmap.get("target_url"))
            specs.append(
                ChallengeSpec(
                    challenge_id=cid,
                    title=str(_dot_get(item, fmap.get("title")) or cid),
                    description=str(_dot_get(item, fmap.get("description")) or ""),
                    category=category,
                    tags=tags,
                    difficulty=difficulty,
                    points=max(1, _parse_optional_int(_dot_get(item, fmap.get("points"))) or 100),
                    total_flags=total_flags,
                    correct_flags=correct_flags,
                    target_url=str(target_url_raw).strip() if target_url_raw else None,
                    attachments=attachments,
                    solved=solved,
                    metadata={"raw": item, "status": status_val},
                )
            )
        return specs

    def _parse_instance(self, challenge_id: str, payload: dict[str, Any]) -> ChallengeInstance:
        fmap = (self.protocol.get("field_mappings") or {}).get("instance") or {}
        inst_id_raw = _dot_get(payload, fmap.get("instance_id"))
        target_raw = _dot_get(payload, fmap.get("target_url"))
        conn_raw = _dot_get(payload, fmap.get("connection_info"))
        conn_info = dict(conn_raw) if isinstance(conn_raw, dict) else {}
        rem_sec = _parse_optional_float(_dot_get(payload, fmap.get("remaining_sec")))
        meta = dict(payload)
        if rem_sec is not None:
            meta["remaining_sec"] = rem_sec
        return ChallengeInstance(
            challenge_id=challenge_id,
            instance_id=str(inst_id_raw).strip() if inst_id_raw else None,
            target_url=str(target_raw).strip() if target_raw else None,
            connection_info=conn_info,
            metadata=meta,
        )

    async def start_challenge(self, challenge_id: str) -> ChallengeInstance:
        _, raw = await self._request("start_challenge", path_params={"challenge_id": challenge_id})
        payload = self._unwrap_envelope(raw)
        return self._parse_instance(challenge_id, payload if isinstance(payload, dict) else {})

    def supports_reset(self) -> bool:
        return self._supports_reset

    async def reset_challenge(self, challenge_id: str, *, reason: str = "") -> ChallengeInstance:
        if not self._supports_reset:
            raise PlatformAPIError(403, "reset_unsupported", "Reset disabled on adapter.", "reset_challenge", "")
        if challenge_id in self._reset_used_ids:
            raise PlatformAPIError(
                409,
                "reset_already_used",
                f"Challenge '{challenge_id}' already consumed its 1 allowed reset.",
                "reset_challenge",
                "",
            )
        req_cfg = self.protocol.get("request_fields") or {}
        reason_key = str(req_cfg.get("reset_reason_key") or "reason")
        status, raw = await self._request(
            "reset_challenge",
            path_params={"challenge_id": challenge_id},
            json_body={reason_key: reason or "target_unreachable"},
            return_error_statuses={409},
        )
        if status == 409:
            self._reset_used_ids.add(challenge_id)
            raise PlatformAPIError(
                409,
                "reset_already_used",
                f"Platform rejected second reset for '{challenge_id}'.",
                self.last_request_url,
                str(raw)[:300],
            )
        self._reset_used_ids.add(challenge_id)
        payload = self._unwrap_envelope(raw)
        return self._parse_instance(challenge_id, payload if isinstance(payload, dict) else {})

    def compute_wrong_submit_backoff(self, challenge_id: str) -> float:
        """Return bounded exponential backoff + jitter for repeated wrong flag submissions."""
        streak = int(self._wrong_submit_streak.get(challenge_id, 0) or 0)
        if streak <= 0 or self._backoff_max_sec <= 0.0:
            return 0.0
        base = min(self._backoff_max_sec, self._backoff_base_sec * (2 ** (streak - 1)))
        jitter = random.uniform(0.0, min(1.0, base * 0.25))
        return round(min(self._backoff_max_sec, base + jitter), 4)

    async def submit_answer(self, challenge_id: str, answer: str) -> SubmitResult:
        if self._wrong_submit_streak.get(challenge_id, 0) > 0:
            delay = self.compute_wrong_submit_backoff(challenge_id)
            if delay > 0.0:
                await self._backoff_sleep_fn(delay)
        req_cfg = self.protocol.get("request_fields") or {}
        flag_key = str(req_cfg.get("submit_flag_key") or "flag")
        cid_key = str(req_cfg.get("submit_challenge_id_key") or "challenge_id")
        status, raw = await self._request(
            "submit_answer",
            path_params={"challenge_id": challenge_id},
            json_body={cid_key: challenge_id, flag_key: answer},
            return_error_statuses={409, 422},
        )
        payload = self._unwrap_envelope(raw)
        if not isinstance(payload, dict):
            payload = {}
        fmap = (self.protocol.get("field_mappings") or {}).get("submit") or {}

        correct_cnt = _parse_optional_int(_dot_get(payload, fmap.get("correct_flag_count")))
        total_cnt = _parse_optional_int(_dot_get(payload, fmap.get("total_flag_count")))
        flag_idx = _parse_optional_int(_dot_get(payload, fmap.get("flag_index")))
        msg = str(_dot_get(payload, fmap.get("message")) or "")
        code = str(_dot_get(payload, fmap.get("code")) or "").lower()

        if status == 409 and (code == "duplicate" or "duplicate" in msg.lower() or "already" in msg.lower()):
            self._wrong_submit_streak.pop(challenge_id, None)
            if correct_cnt is None or total_cnt is None:
                cached = self._last_flag_progress.get(challenge_id)
                if cached is not None:
                    if correct_cnt is None:
                        correct_cnt = cached[0]
                    if total_cnt is None:
                        total_cnt = cached[1]
            completed = (
                bool(correct_cnt >= total_cnt)
                if (correct_cnt is not None and total_cnt is not None and total_cnt > 0)
                else False
            )
            return SubmitResult(
                accepted=True,
                challenge_completed=completed,
                score_delta=0.0,
                is_duplicate=True,
                correct_flag_count=correct_cnt,
                total_flag_count=total_cnt,
                flag_index=flag_idx,
                message=f"Duplicate flag (already accepted): {msg}" if msg else "Duplicate flag (already accepted)",
            )
        if status == 422:
            self._wrong_submit_streak[challenge_id] = self._wrong_submit_streak.get(challenge_id, 0) + 1
            return SubmitResult(
                accepted=False,
                challenge_completed=False,
                score_delta=0.0,
                message=msg or "Validation error (422)",
            )
        if status == 409:
            raise PlatformAPIError(409, code or "conflict", msg, self.last_request_url, str(raw)[:300])

        accepted = bool(_dot_get(payload, fmap.get("accepted"), False))
        is_dup = bool(_dot_get(payload, fmap.get("is_duplicate"), False))
        score_delta = _parse_optional_float(_dot_get(payload, fmap.get("score_delta"))) or 0.0
        completed_raw = _dot_get(payload, fmap.get("completed"))
        if completed_raw is not None:
            completed = bool(completed_raw)
        elif correct_cnt is not None and total_cnt is not None and total_cnt > 0:
            completed = correct_cnt >= total_cnt
        else:
            completed = accepted and not is_dup

        if correct_cnt is not None and total_cnt is not None and total_cnt > 0:
            self._last_flag_progress[challenge_id] = (min(correct_cnt, total_cnt), total_cnt)

        if accepted or is_dup:
            self._wrong_submit_streak.pop(challenge_id, None)
        else:
            self._wrong_submit_streak[challenge_id] = self._wrong_submit_streak.get(challenge_id, 0) + 1

        return SubmitResult(
            accepted=accepted,
            challenge_completed=completed,
            score_delta=score_delta,
            is_duplicate=is_dup,
            correct_flag_count=correct_cnt,
            total_flag_count=total_cnt,
            flag_index=flag_idx,
            message=msg,
        )

    async def get_hint_info(self, challenge_id: str) -> HintInfo | None:
        if self.hint_mode == "disabled":
            return None
        status, raw = await self._request(
            "hint_info",
            path_params={"challenge_id": challenge_id},
            return_error_statuses={404},
        )
        if status == 404:
            return None
        payload = self._unwrap_envelope(raw)
        if not isinstance(payload, dict) or not payload:
            return None
        fmap = (self.protocol.get("field_mappings") or {}).get("hint") or {}
        ded_raw = str(_dot_get(payload, fmap.get("deduction_mode")) or "score_penalty").strip().lower()
        ded_mode = "wallet" if ded_raw == "wallet" else "score_penalty"
        hint_id = str(_dot_get(payload, fmap.get("hint_id")) or f"aliyun-hint-{challenge_id}")
        content_raw = _dot_get(payload, fmap.get("content"))
        content = str(content_raw) if content_raw else self._unlocked_hints.get(challenge_id)
        unlocked = bool(_dot_get(payload, fmap.get("unlocked"), False)) or bool(content)
        available = bool(_dot_get(payload, fmap.get("available"), True))
        return HintInfo(
            hint_id=hint_id,
            cost_points=max(0, _parse_optional_int(_dot_get(payload, fmap.get("cost_points"))) or 0),
            unlocked=unlocked,
            content=content,
            available=available,
            tier=max(1, _parse_optional_int(_dot_get(payload, fmap.get("tier"))) or 1),
            deduction_mode=ded_mode,  # type: ignore[arg-type]
        )

    async def unlock_hint(self, challenge_id: str) -> str:
        if self.hint_mode == "disabled":
            raise RuntimeError("Hint unlocking is disabled when HINT_MODE=disabled.")
        if challenge_id in self._unlocked_hints:
            return self._unlocked_hints[challenge_id]
        status, raw = await self._request(
            "unlock_hint",
            path_params={"challenge_id": challenge_id},
            return_error_statuses={404, 409},
        )
        if status in (404, 409):
            return ""
        payload = self._unwrap_envelope(raw)
        fmap = (self.protocol.get("field_mappings") or {}).get("hint") or {}
        hint_txt = str(_dot_get(payload, fmap.get("content")) or "") if isinstance(payload, dict) else ""
        if hint_txt:
            self._unlocked_hints[challenge_id] = hint_txt
        return hint_txt

    async def close_challenge(self, challenge_id: str) -> None:
        await self._request(
            "close_challenge",
            path_params={"challenge_id": challenge_id},
            return_error_statuses={404, 409},
        )

    async def poll_injected_messages(self) -> list[str]:
        status, raw = await self._request(
            "injected_messages",
            return_error_statuses={204, 404},
        )
        if status not in (204, 404):
            payload = self._unwrap_envelope(raw)
            if isinstance(payload, dict):
                fmap = (self.protocol.get("field_mappings") or {}).get("injected") or {}
                candidates: list[str] = []
                single = _dot_get(payload, fmap.get("message"))
                if isinstance(single, str) and single.strip():
                    candidates.append(single.strip())
                msg_list = _dot_get(payload, fmap.get("messages_list"))
                if isinstance(msg_list, list):
                    for item in msg_list:
                        if isinstance(item, dict):
                            txt = str(
                                item.get("content")
                                or item.get("message")
                                or item.get("text")
                                or ""
                            ).strip()
                        else:
                            txt = str(item).strip()
                        if txt:
                            candidates.append(txt)
                for cand in candidates:
                    if cand not in self._injected_seen:
                        self._injected_seen.append(cand)
                        self._injected_queue.append(cand)
        drained: list[str] = []
        while self._injected_queue:
            drained.append(self._injected_queue.popleft())
        return drained

    async def poll_injected_message(self) -> str | None:
        msgs = await self.poll_injected_messages()
        if not msgs:
            return None
        if len(msgs) == 1:
            return msgs[0]
        return "\n---\n".join(msgs)

    async def get_balance_points(self) -> int | None:
        status, raw = await self._request("balance", return_error_statuses={404})
        if status == 404:
            return self._last_status.team_score if self._last_status is not None else None
        payload = self._unwrap_envelope(raw)
        fmap = (self.protocol.get("field_mappings") or {}).get("balance") or {}
        val = _parse_optional_int(_dot_get(payload, fmap.get("score")))
        if val is not None:
            return val
        return self._last_status.team_score if self._last_status is not None else None
