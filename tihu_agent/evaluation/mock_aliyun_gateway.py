"""Pure in-memory, zero-port MockAliyunGateway simulating both scheduling & LLM gateways."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from tihu_agent.adapters.aliyun_gateway_spec import (
    FORBIDDEN_SEARCH_PAYLOAD_KEYS,
    FORBIDDEN_SEARCH_TOOL_TYPES,
    GATEWAY_HARD_BLOCK_BYTES,
    is_forbidden_gateway_path,
    is_forbidden_model_name,
)


@dataclass
class MockAliyunWave:
    """One challenge wave served by the simulated Aliyun streaming platform."""

    challenge_id: str
    title: str
    description: str
    category: str = "unknown"
    difficulty: str = "medium"
    points: int = 300
    flags: list[str] = field(default_factory=lambda: ["flag{aliyun_wave_ok_01}"])
    target_url: str = "http://10.99.0.10:8080"
    reset_target_url: str = "http://10.99.0.11:8080"
    remaining_sec: float = 3600.0
    hint_cost_points: int = 50
    hint_content: str = "Inspect the secondary internal route."
    hint_available_after_polls: int = 0
    hint_deduction_mode: str = "score_penalty"
    tags: list[str] = field(default_factory=list)
    solved_flags: set[str] = field(default_factory=set)
    expired: bool = False
    reset_count: int = 0
    hint_polls: int = 0
    hint_unlocked: bool = False


class MockAliyunGateway(httpx.AsyncBaseTransport):
    """In-memory httpx transport faithfully modeling Aliyun scheduling + Appendix B/C LLM gateway."""

    def __init__(
        self,
        *,
        waves: list[MockAliyunWave] | None = None,
        initial_team_score: int = 0,
        max_payload_bytes: int = 64 * 1024 * 1024,
        llm_handler: Callable[[dict[str, Any], int], httpx.Response] | None = None,
        start_time_utc: datetime | None = None,
    ) -> None:
        self.waves: list[MockAliyunWave] = list(waves or [])
        self.wave_idx: int = 0
        self.waiting_for_next: bool = False
        self.stream_finished: bool = False
        self.team_score: int = int(initial_team_score)
        self.max_payload_bytes: int = int(max_payload_bytes)
        self.llm_handler = llm_handler
        self.server_time_utc: datetime = start_time_utc or datetime(2027, 1, 15, 2, 0, 0, tzinfo=timezone.utc)

        # Fault / lifecycle injection controls
        self.injected_messages: deque[str] = deque()
        self.pending_socket_drops: int = 0
        self.pending_llm_socket_drops: int = 0
        self.pending_llm_errors: deque[tuple[int, dict[str, str], dict[str, Any]]] = deque()
        self.pending_list_errors: deque[tuple[int, str, str]] = deque()
        self.checkin_count: int = 0
        self.status_poll_count: int = 0
        self.hint_unlock_count: int = 0
        self.reset_calls: list[str] = []
        self.llm_call_count: int = 0
        self.llm_requests_seen: list[dict[str, Any]] = []
        self.platform_requests_seen: list[tuple[str, str]] = []
        self.auto_advance_on_solve: bool = True

    @property
    def active_wave(self) -> MockAliyunWave | None:
        if 0 <= self.wave_idx < len(self.waves) and not self.stream_finished:
            return self.waves[self.wave_idx]
        return None

    def enqueue_injected_message(self, msg: str) -> None:
        self.injected_messages.append(msg)

    def trigger_freeze_socket_drop(
        self,
        *,
        freeze_hours: float = 16.0,
        platform_drops: int = 1,
        llm_drops: int = 1,
        expire_active_wave: bool = False,
    ) -> None:
        """Simulate a 16h overnight sandbox freeze: advance server UTC clock & drop half-open sockets."""
        self.server_time_utc += timedelta(hours=freeze_hours)
        self.pending_socket_drops += max(0, int(platform_drops))
        self.pending_llm_socket_drops += max(0, int(llm_drops))
        if expire_active_wave and self.active_wave is not None:
            self.active_wave.expired = True
            self.active_wave.remaining_sec = 0.0

    def trigger_51pct_early_switch(self) -> None:
        """Simulate 51% teams solving the active challenge -> expire current wave & advance."""
        if self.active_wave is not None:
            self.active_wave.expired = True
            self.active_wave.remaining_sec = 0.0
        self.advance_wave()

    def advance_wave(self) -> None:
        self.waiting_for_next = False
        self.wave_idx += 1
        if self.wave_idx >= len(self.waves):
            self.stream_finished = True

    def queue_llm_error(
        self,
        status_code: int,
        code: str,
        *,
        source: str = "gateway",
        message: str = "",
    ) -> None:
        headers = {"X-Gateway-Error-Source": source}
        body = {"error": {"code": code, "message": message or code}}
        self.pending_llm_errors.append((status_code, headers, body))

    def _find_wave(self, challenge_id: str) -> MockAliyunWave | None:
        for w in self.waves:
            if w.challenge_id == challenge_id:
                return w
        return None

    def _date_headers(self) -> dict[str, str]:
        return {"Date": self.server_time_utc.strftime("%a, %d %b %Y %H:%M:%S GMT")}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = urlsplit(str(request.url)).path
        if (
            path.endswith("/chat/completions")
            or path.endswith("/v1/messages")
            or path.endswith("/v1/responses")
            or is_forbidden_gateway_path(path) is not None
        ):
            return self._handle_llm_gateway(request, path)
        return self._handle_platform_gateway(request, path)

    def _handle_llm_gateway(self, request: httpx.Request, path: str) -> httpx.Response:
        if self.pending_llm_socket_drops > 0:
            self.pending_llm_socket_drops -= 1
            raise httpx.RemoteProtocolError("Simulated half-open LLM socket reset after freeze")

        if request.headers.get("content-encoding"):
            return httpx.Response(
                400,
                headers={"X-Gateway-Error-Source": "gateway"},
                json={"error": {"code": "rejected_invalid_request", "message": "Content-Encoding is not allowed"}},
            )

        if is_forbidden_gateway_path(path) is not None:
            return httpx.Response(
                403,
                headers={"X-Gateway-Error-Source": "gateway"},
                json={"error": {"code": "rejected_forbidden_endpoint", "message": f"Forbidden path: {path}"}},
            )

        raw_bytes = request.content or b""
        if len(raw_bytes) > self.max_payload_bytes:
            return httpx.Response(
                413,
                headers={"X-Gateway-Error-Source": "gateway"},
                json={"error": {"code": "rejected_payload_too_large", "message": f"{len(raw_bytes)} > {self.max_payload_bytes}"}},
            )

        try:
            body = json.loads(raw_bytes.decode("utf-8")) if raw_bytes else {}
        except Exception:
            return httpx.Response(
                400,
                headers={"X-Gateway-Error-Source": "gateway"},
                json={"error": {"code": "rejected_invalid_request", "message": "Malformed JSON"}},
            )

        model = str(body.get("model") or "")
        if is_forbidden_model_name(model) is not None:
            return httpx.Response(
                403,
                headers={"X-Gateway-Error-Source": "gateway"},
                json={"error": {"code": "rejected_model_not_allowed", "message": f"Model blocked: {model}"}},
            )

        for k in body.keys():
            if k.lower() in FORBIDDEN_SEARCH_PAYLOAD_KEYS:
                return httpx.Response(
                    403,
                    headers={"X-Gateway-Error-Source": "gateway"},
                    json={"error": {"code": "rejected_web_search_blocked", "message": f"Forbidden search key: {k}"}},
                )
        for t in body.get("tools") or []:
            if isinstance(t, dict):
                t_type = str(t.get("type") or "").lower()
                if t_type in FORBIDDEN_SEARCH_TOOL_TYPES:
                    return httpx.Response(
                        403,
                        headers={"X-Gateway-Error-Source": "gateway"},
                        json={"error": {"code": "rejected_web_search_blocked", "message": f"Forbidden tool type: {t_type}"}},
                    )
        for msg in body.get("messages") or []:
            if isinstance(msg, dict) and isinstance(msg.get("content"), list):
                for part in msg["content"]:
                    if isinstance(part, dict) and str(part.get("type") or "").lower() == "image_url":
                        img_u = part.get("image_url")
                        u_str = img_u.get("url", "") if isinstance(img_u, dict) else str(img_u or "")
                        if u_str.lower().startswith(("http://", "https://")):
                            return httpx.Response(
                                403,
                                headers={"X-Gateway-Error-Source": "gateway"},
                                json={"error": {"code": "rejected_external_media_blocked", "message": "External media blocked"}},
                            )

        self.llm_call_count += 1
        self.llm_requests_seen.append(body)

        if self.pending_llm_errors:
            st, hdrs, err_body = self.pending_llm_errors.popleft()
            return httpx.Response(st, headers=hdrs, json=err_body)

        if self.llm_handler is not None:
            return self.llm_handler(body, self.llm_call_count)

        return httpx.Response(
            200,
            json={
                "id": f"chatcmpl-mock-aliyun-{self.llm_call_count}",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": "ok"},
                    }
                ],
                "usage": {
                    "prompt_tokens": 200,
                    "completion_tokens": 20,
                    "total_tokens": 220,
                    "prompt_tokens_details": {"cached_tokens": 100},
                },
            },
        )

    def _handle_platform_gateway(self, request: httpx.Request, path: str) -> httpx.Response:
        self.platform_requests_seen.append((request.method.upper(), path))
        if self.pending_socket_drops > 0:
            self.pending_socket_drops -= 1
            raise httpx.RemoteProtocolError("Simulated half-open platform socket reset after freeze")

        hdrs = self._date_headers()
        raw_body = request.content or b""
        body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}

        if path.endswith("/agent/checkin"):
            self.checkin_count += 1
            return httpx.Response(200, headers=hdrs, json={"data": {"ok": True, "checkin_count": self.checkin_count}})

        if path.endswith("/competition/status"):
            self.status_poll_count += 1
            req_active = request.url.params.get("active_challenge_id")
            aw = self.active_wave
            expired = False
            if req_active:
                target_w = self._find_wave(req_active)
                if target_w is not None and target_w.expired:
                    expired = True
                if aw is None or aw.challenge_id != req_active:
                    expired = True
            return httpx.Response(
                200,
                headers=hdrs,
                json={
                    "data": {
                        "server_time_utc": self.server_time_utc.isoformat(),
                        "active_challenge_id": aw.challenge_id if (aw and not self.waiting_for_next) else None,
                        "challenge_expired": expired,
                        "challenge_remaining_sec": aw.remaining_sec if (aw and not self.waiting_for_next) else 0.0,
                        "waiting_for_next": self.waiting_for_next,
                        "stream_finished": self.stream_finished,
                        "team_score": self.team_score,
                    }
                },
            )

        if path.endswith("/team/score"):
            return httpx.Response(200, headers=hdrs, json={"data": {"score": self.team_score}})

        if path.endswith("/messages/injected"):
            if self.injected_messages:
                msg = self.injected_messages.popleft()
                return httpx.Response(200, headers=hdrs, json={"data": {"message": msg}})
            return httpx.Response(200, headers=hdrs, json={"data": {"message": None, "messages": []}})

        if path.endswith("/challenges"):
            if self.pending_list_errors:
                st, code, msg = self.pending_list_errors.popleft()
                return httpx.Response(st, headers=hdrs, json={"code": code, "message": msg})
            if self.stream_finished or self.waiting_for_next or self.active_wave is None:
                return httpx.Response(200, headers=hdrs, json={"data": {"challenges": []}})
            w = self.active_wave
            return httpx.Response(
                200,
                headers=hdrs,
                json={
                    "data": {
                        "challenges": [
                            {
                                "challenge_id": w.challenge_id,
                                "title": w.title,
                                "description": w.description,
                                "category": w.category,
                                "tags": list(w.tags),
                                "difficulty": w.difficulty,
                                "points": w.points,
                                "total_flags": len(w.flags),
                                "correct_flags": len(w.solved_flags),
                                "target_url": w.target_url if w.reset_count == 0 else w.reset_target_url,
                                "attachments": [],
                                "solved": len(w.solved_flags) >= len(w.flags),
                                "status": "solved" if len(w.solved_flags) >= len(w.flags) else "running",
                            }
                        ]
                    }
                },
            )

        # Challenge-scoped endpoints: /api/v1/challenges/{cid}/<action>
        parts = [p for p in path.split("/") if p]
        if "challenges" in parts:
            c_idx = parts.index("challenges")
            if c_idx + 2 < len(parts):
                cid = parts[c_idx + 1]
                action = "/".join(parts[c_idx + 2 :])
                w = self._find_wave(cid)
                if w is None:
                    return httpx.Response(404, headers=hdrs, json={"code": "not_found", "message": f"Unknown {cid}"})

                if action == "start":
                    cur_url = w.target_url if w.reset_count == 0 else w.reset_target_url
                    return httpx.Response(
                        200,
                        headers=hdrs,
                        json={
                            "data": {
                                "instance_id": f"inst-{cid}-r{w.reset_count}",
                                "target_url": cur_url,
                                "connection_info": {"url": cur_url},
                                "remaining_sec": w.remaining_sec,
                            }
                        },
                    )
                if action == "reset":
                    self.reset_calls.append(cid)
                    if w.reset_count >= 1:
                        return httpx.Response(
                            409,
                            headers=hdrs,
                            json={"code": "reset_limit_exceeded", "message": "Only 1 reset allowed per challenge"},
                        )
                    w.reset_count += 1
                    return httpx.Response(
                        200,
                        headers=hdrs,
                        json={
                            "data": {
                                "instance_id": f"inst-{cid}-r{w.reset_count}",
                                "target_url": w.reset_target_url,
                                "connection_info": {"url": w.reset_target_url, "reset": True},
                                "remaining_sec": w.remaining_sec,
                            }
                        },
                    )
                if action == "submit":
                    ans = str(body.get("flag") or "").strip()
                    if ans in w.flags:
                        idx = w.flags.index(ans)
                        if ans in w.solved_flags:
                            return httpx.Response(
                                409,
                                headers=hdrs,
                                json={
                                    "code": "duplicate",
                                    "message": "Already accepted",
                                    "data": {
                                        "correct_flag_count": len(w.solved_flags),
                                        "total_flag_count": len(w.flags),
                                        "flag_index": idx,
                                    },
                                },
                            )
                        w.solved_flags.add(ans)
                        delta = float(w.points) / max(1, len(w.flags))
                        self.team_score += int(delta)
                        done = len(w.solved_flags) >= len(w.flags)
                        if done and self.auto_advance_on_solve and self.active_wave is w:
                            self.waiting_for_next = True
                        return httpx.Response(
                            200,
                            headers=hdrs,
                            json={
                                "data": {
                                    "accepted": True,
                                    "challenge_completed": done,
                                    "score_delta": delta,
                                    "is_duplicate": False,
                                    "correct_flag_count": len(w.solved_flags),
                                    "total_flag_count": len(w.flags),
                                    "flag_index": idx,
                                    "message": "Accepted!",
                                }
                            },
                        )
                    return httpx.Response(
                        200,
                        headers=hdrs,
                        json={
                            "data": {
                                "accepted": False,
                                "challenge_completed": False,
                                "score_delta": 0.0,
                                "correct_flag_count": len(w.solved_flags),
                                "total_flag_count": len(w.flags),
                                "message": "Wrong flag",
                            }
                        },
                    )
                if action == "hint":
                    w.hint_polls += 1
                    avail = w.hint_polls >= w.hint_available_after_polls
                    return httpx.Response(
                        200,
                        headers=hdrs,
                        json={
                            "data": {
                                "hint_id": f"hint-{cid}",
                                "available": avail,
                                "unlocked": w.hint_unlocked,
                                "cost_points": w.hint_cost_points,
                                "tier": 1,
                                "deduction_mode": w.hint_deduction_mode,
                                "content": w.hint_content if w.hint_unlocked else None,
                            }
                        },
                    )
                if action == "hint/unlock":
                    w.hint_unlocked = True
                    self.hint_unlock_count += 1
                    if w.hint_deduction_mode == "wallet":
                        self.team_score = max(0, self.team_score - w.hint_cost_points)
                    return httpx.Response(200, headers=hdrs, json={"data": {"content": w.hint_content}})
                if action == "close":
                    return httpx.Response(200, headers=hdrs, json={"data": {"closed": True}})

        return httpx.Response(404, headers=hdrs, json={"code": "not_found", "message": f"Unknown path {path}"})
