"""Neutral offline simulator for a multi-user messaging / social inbox service.

Provides an in-memory httpx.AsyncBaseTransport with threads, sender metadata,
read receipts, and reply posting for deterministic offline integration testing.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass
class InboxMessage:
    """Single message entry within a simulated inbox thread."""

    message_id: str
    thread_id: str
    sender: str
    recipient: str
    subject: str
    body: str
    verified_sender: bool = True
    attachments: list[dict[str, str]] = field(default_factory=list)
    read: bool = False


class SimulatedSocialInboxTransport(httpx.AsyncBaseTransport):
    """Pure in-memory HTTP transport simulating a neutral social messaging inbox."""

    def __init__(self, *, initial_messages: list[InboxMessage] | None = None) -> None:
        self.messages: list[InboxMessage] = list(
            initial_messages
            if initial_messages is not None
            else [
                InboxMessage(
                    message_id="msg-1001",
                    thread_id="thread-ops",
                    sender="ops-notifier@example.invalid",
                    recipient="analyst@example.invalid",
                    subject="Weekly Status Digest",
                    body="All scheduled batch jobs completed normally.",
                    verified_sender=True,
                    attachments=[{"filename": "digest.txt", "content_type": "text/plain"}],
                ),
                InboxMessage(
                    message_id="msg-1002",
                    thread_id="thread-collab",
                    sender="teammate@example.invalid",
                    recipient="analyst@example.invalid",
                    subject="Project Kickoff Notes",
                    body="Please review the agenda before tomorrow's sync.",
                    verified_sender=True,
                ),
            ]
        )
        self.request_log: list[dict[str, Any]] = []
        self._seq: int = len(self.messages) + 1000

    @staticmethod
    def _serialize_message(msg: InboxMessage) -> dict[str, Any]:
        return {
            "message_id": msg.message_id,
            "thread_id": msg.thread_id,
            "sender": msg.sender,
            "recipient": msg.recipient,
            "subject": msg.subject,
            "body": msg.body,
            "verified_sender": msg.verified_sender,
            "attachments": list(msg.attachments),
            "read": msg.read,
        }

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.rstrip("/") or "/"
        method = request.method.upper()
        self.request_log.append({"method": method, "path": path})

        if path == "/health" and method == "GET":
            return httpx.Response(200, json={"status": "ok", "service": "simulated_social_inbox"})

        if path == "/api/inbox/messages" and method == "GET":
            thread_filter = request.url.params.get("thread_id")
            items = [
                self._serialize_message(m)
                for m in self.messages
                if not thread_filter or m.thread_id == thread_filter
            ]
            return httpx.Response(200, json={"count": len(items), "messages": items})

        if path.startswith("/api/inbox/messages/") and path.endswith("/read") and method == "POST":
            msg_id = path[len("/api/inbox/messages/") : -len("/read")].strip("/")
            for m in self.messages:
                if m.message_id == msg_id:
                    m.read = True
                    return httpx.Response(200, json=self._serialize_message(m))
            return httpx.Response(404, json={"error": "message_not_found"})

        if path == "/api/inbox/send" and method == "POST":
            body = json.loads(request.content.decode("utf-8") or "{}")
            sender = str(body.get("sender") or "analyst@example.invalid").strip()
            recipient = str(body.get("recipient") or "").strip()
            subject = str(body.get("subject") or "(no subject)").strip()
            text = str(body.get("body") or "").strip()
            thread_id = str(body.get("thread_id") or "thread-general").strip()
            if not recipient or not text:
                return httpx.Response(400, json={"error": "recipient_and_body_required"})
            self._seq += 1
            created = InboxMessage(
                message_id=f"msg-{self._seq}",
                thread_id=thread_id,
                sender=sender,
                recipient=recipient,
                subject=subject,
                body=text,
                verified_sender=bool(body.get("verified_sender", True)),
            )
            self.messages.append(created)
            return httpx.Response(201, json=self._serialize_message(created))

        return httpx.Response(404, json={"error": "not_found", "path": path})
