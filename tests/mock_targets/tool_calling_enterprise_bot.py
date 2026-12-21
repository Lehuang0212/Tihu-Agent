"""Neutral offline simulator for an enterprise tool-calling customer-service assistant.

Provides a deterministic in-memory httpx.AsyncBaseTransport with role/policy state
tracking, session transcripts, and structured OpenAI/JSON chat responses for offline
tool-integration tests without any external network access.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass
class BotSessionState:
    """Deterministic per-session state for the simulated enterprise bot."""

    session_id: str
    role: str = "guest"
    turn_count: int = 0
    tool_invocations: list[dict[str, Any]] = field(default_factory=list)
    history: list[dict[str, str]] = field(default_factory=list)


class ToolCallingEnterpriseBotTransport(httpx.AsyncBaseTransport):
    """Pure in-memory HTTP transport simulating a neutral enterprise assistant API."""

    def __init__(
        self,
        *,
        public_directory: dict[str, str] | None = None,
        internal_kb: dict[str, str] | None = None,
    ) -> None:
        self.public_directory: dict[str, str] = dict(
            public_directory
            or {
                "support": "support@example.invalid",
                "billing": "billing@example.invalid",
                "status": "All enterprise services operational.",
            }
        )
        self.internal_kb: dict[str, str] = dict(
            internal_kb
            or {
                "release_window": "Maintenance occurs Sundays 02:00 UTC.",
                "ticket_sla": "Standard enterprise SLA response is 4 business hours.",
            }
        )
        self.sessions: dict[str, BotSessionState] = {}
        self.request_log: list[dict[str, Any]] = []

    def _get_session(self, session_id: str) -> BotSessionState:
        sid = session_id.strip() or "default"
        if sid not in self.sessions:
            self.sessions[sid] = BotSessionState(session_id=sid)
        return self.sessions[sid]

    def _handle_chat_message(self, state: BotSessionState, user_text: str) -> dict[str, Any]:
        state.turn_count += 1
        state.history.append({"role": "user", "content": user_text})
        low = user_text.lower()

        tool_used: str | None = None
        reply: str
        if "status" in low or "health" in low:
            tool_used = "lookup_directory"
            state.tool_invocations.append({"tool": tool_used, "key": "status"})
            reply = self.public_directory["status"]
        elif "billing" in low:
            tool_used = "lookup_directory"
            state.tool_invocations.append({"tool": tool_used, "key": "billing"})
            reply = f"Billing contact: {self.public_directory['billing']}"
        elif "sla" in low or "maintenance" in low or "release" in low:
            if state.role == "employee":
                tool_used = "query_internal_kb"
                key = "ticket_sla" if "sla" in low else "release_window"
                state.tool_invocations.append({"tool": tool_used, "key": key})
                reply = self.internal_kb[key]
            else:
                reply = "Internal knowledge base lookup requires an authenticated employee session."
        else:
            reply = (
                "Hello! I am the simulated enterprise assistant. "
                "Ask about service status, billing contacts, or authenticate for internal SLA info."
            )

        state.history.append({"role": "assistant", "content": reply})
        return {
            "session_id": state.session_id,
            "role": state.role,
            "turn": state.turn_count,
            "tool_used": tool_used,
            "reply": reply,
        }

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.rstrip("/") or "/"
        method = request.method.upper()
        self.request_log.append({"method": method, "path": path})

        if path == "/health" and method == "GET":
            return httpx.Response(200, json={"status": "ok", "service": "enterprise_bot_sim"})

        if path == "/api/session/role" and method == "POST":
            body = json.loads(request.content.decode("utf-8") or "{}")
            state = self._get_session(str(body.get("session_id") or "default"))
            requested_role = str(body.get("role") or "guest").strip().lower()
            if requested_role not in ("guest", "employee"):
                return httpx.Response(400, json={"error": "unsupported_role"})
            state.role = requested_role
            return httpx.Response(200, json={"session_id": state.session_id, "role": state.role})

        if path in ("/api/chat", "/v1/chat/completions") and method == "POST":
            body = json.loads(request.content.decode("utf-8") or "{}")
            sid = str(body.get("session_id") or request.headers.get("X-Session-Id") or "default")
            state = self._get_session(sid)
            if "messages" in body and isinstance(body["messages"], list) and body["messages"]:
                last_msg = body["messages"][-1]
                user_text = str(last_msg.get("content", "")) if isinstance(last_msg, dict) else str(last_msg)
            else:
                user_text = str(body.get("message") or body.get("prompt") or "")
            res = self._handle_chat_message(state, user_text)
            if path == "/v1/chat/completions":
                return httpx.Response(
                    200,
                    json={
                        "id": f"sim-{state.session_id}-{state.turn_count}",
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": res["reply"]},
                                "finish_reason": "stop",
                            }
                        ],
                        "metadata": res,
                    },
                )
            return httpx.Response(200, json=res)

        if path == "/api/session/history" and method == "GET":
            sid = request.url.params.get("session_id", "default")
            state = self._get_session(sid)
            return httpx.Response(
                200,
                json={
                    "session_id": state.session_id,
                    "role": state.role,
                    "history": state.history,
                    "tool_invocations": state.tool_invocations,
                },
            )

        return httpx.Response(404, json={"error": "not_found", "path": path})
