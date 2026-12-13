"""Lightweight scoped async HTTP callback listener for out-of-band verification."""

from __future__ import annotations

import asyncio
import socket
import subprocess
import sys
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tihu_agent.tools.base import (
    MAX_TOOL_SUMMARY_CHARS,
    BaseTool,
    ToolResult,
    get_active_tool_scope,
    set_active_tool_scope,
    truncate_output,
)


def detect_reachable_ips() -> list[str]:
    """Detect local/VPN interface IPv4 addresses without transmitting network packets."""
    candidates: list[str] = []

    # Probe OS routing table for benchmark VPN subnet (10.0.100.58) and general default route
    for probe_target in ("10.0.100.58", "10.254.1.1", "8.8.8.8"):
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((probe_target, 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127.") and ip not in candidates:
                candidates.append(ip)
        except OSError:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    # Inspect tun0/eth0 on Linux if available
    if sys.platform != "win32":
        for iface in ("tun0", "eth0"):
            try:
                out = subprocess.check_output(
                    ["ip", "-4", "-o", "addr", "show", "dev", iface],
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=1.0,
                )
                for part in out.split():
                    if "/" in part and part.count(".") == 3:
                        ip = part.split("/")[0]
                        if ip and ip not in candidates:
                            candidates.append(ip)
            except Exception:
                pass

    try:
        host_ip = socket.gethostbyname(socket.gethostname())
        if host_ip and host_ip not in candidates:
            candidates.append(host_ip)
    except OSError:
        pass

    if "127.0.0.1" not in candidates:
        candidates.append("127.0.0.1")
    return candidates


@dataclass
class _CapturedRequest:
    index: int
    timestamp: str
    remote_addr: str
    method: str
    path: str
    headers: dict[str, str]
    body_preview: str


@dataclass
class _ScopedListener:
    listener_id: str
    server: asyncio.AbstractServer
    host: str
    port: int
    response_status: int = 200
    response_body: str = "ok"
    requests: deque[_CapturedRequest] = field(default_factory=lambda: deque(maxlen=50))
    total_captured: int = 0


class CallbackListenerTool(BaseTool):
    """Manage scoped ephemeral HTTP callback listeners with automatic port reclamation."""

    name = "callback_listener"
    description = (
        "Start, poll, or stop a lightweight local HTTP callback receiver bound to a random high port "
        "to verify out-of-band HTTP requests or webhook callbacks. Actions: 'start', 'poll', 'stop', 'status'."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["start", "poll", "stop", "status"],
                "description": "Listener lifecycle action.",
            },
            "listener_id": {
                "type": "string",
                "description": "Optional listener identifier (default 'default').",
            },
            "bind_host": {
                "type": "string",
                "description": "Host interface to bind (default '0.0.0.0'; use '127.0.0.1' for local-only).",
            },
            "port": {
                "type": "integer",
                "description": "Optional TCP port (default 0 for OS-assigned ephemeral high port).",
            },
            "response_status": {
                "type": "integer",
                "description": "HTTP status code returned to incoming requests (default 200).",
            },
            "response_body": {
                "type": "string",
                "description": "Optional HTTP response body returned to incoming requests (default 'ok').",
            },
            "clear_after_poll": {
                "type": "boolean",
                "description": "If true on action='poll', clear buffered requests after reading.",
            },
            "timeout_sec": {
                "type": "number",
                "description": "Optional timeout in seconds.",
            },
        },
        "required": ["action"],
        "additionalProperties": False,
    }

    _MAX_SCOPES = 16
    _MAX_BODY_CAPTURE = 8192

    def __init__(self) -> None:
        self._scoped_listeners: dict[str, dict[str, _ScopedListener]] = {"__default__": {}}

    @staticmethod
    def _current_scope() -> str:
        return get_active_tool_scope()

    @property
    def _listeners(self) -> dict[str, _ScopedListener]:
        return self._scoped_listeners.setdefault(self._current_scope(), {})

    @staticmethod
    def _close_listener_entry(entry: _ScopedListener) -> None:
        try:
            entry.server.close()
        except Exception:
            pass

    def bind_challenge_scope(self, challenge_id: str, generation: int = 0) -> None:
        """Scope callback listeners to (challenge_id, instance_generation) in ContextVar."""
        scope = f"{challenge_id}::gen={generation}"
        set_active_tool_scope(scope)
        self._scoped_listeners.setdefault(scope, {})
        while len(self._scoped_listeners) > self._MAX_SCOPES:
            oldest = next((k for k in self._scoped_listeners if k != scope), None)
            if oldest is None:
                break
            removed = self._scoped_listeners.pop(oldest, {})
            for entry in removed.values():
                self._close_listener_entry(entry)

    def clear_scope(self, challenge_id: str | None = None) -> None:
        """Stop and remove all callback listeners for a challenge or active ContextVar scope."""
        if challenge_id is None:
            curr = self._current_scope()
            removed = self._scoped_listeners.pop(curr, {})
            for entry in removed.values():
                self._close_listener_entry(entry)
            self._scoped_listeners[curr] = {}
            return
        prefix = f"{challenge_id}::"
        for key in [k for k in self._scoped_listeners if k.startswith(prefix)]:
            removed = self._scoped_listeners.pop(key, {})
            for entry in removed.values():
                self._close_listener_entry(entry)

    def close_all(self) -> None:
        """Synchronously close every open listener socket across all scopes."""
        curr = self._current_scope()
        for scope_map in self._scoped_listeners.values():
            for entry in scope_map.values():
                self._close_listener_entry(entry)
        self._scoped_listeners.clear()
        self._scoped_listeners[curr] = {}

    async def _handle_connection(
        self,
        entry: _ScopedListener,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        remote_addr = f"{peer[0]}:{peer[1]}" if isinstance(peer, tuple) and len(peer) >= 2 else str(peer or "unknown")
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
        except Exception:
            try:
                raw_head = await asyncio.wait_for(reader.read(4096), timeout=0.5)
            except Exception:
                raw_head = b""

        head_text = raw_head.decode("utf-8", errors="replace")
        head_part, _, leftover = head_text.partition("\r\n\r\n")
        lines = head_part.splitlines()
        req_line = lines[0] if lines else ""
        parts = req_line.split()
        method = parts[0].upper() if len(parts) >= 1 else "UNKNOWN"
        path = parts[1] if len(parts) >= 2 else "/"

        headers: dict[str, str] = {}
        content_length = 0
        for line in lines[1:40]:
            if ":" in line:
                k, v = line.split(":", 1)
                k_clean = k.strip()
                v_clean = v.strip()
                headers[k_clean] = v_clean[:400]
                if k_clean.lower() == "content-length":
                    try:
                        content_length = max(0, min(int(v_clean), self._MAX_BODY_CAPTURE))
                    except ValueError:
                        content_length = 0

        body_bytes = leftover.encode("utf-8", errors="replace")
        if content_length > len(body_bytes):
            remaining = content_length - len(body_bytes)
            try:
                extra = await asyncio.wait_for(reader.readexactly(remaining), timeout=1.5)
                body_bytes += extra
            except Exception:
                try:
                    extra = await asyncio.wait_for(reader.read(remaining), timeout=0.3)
                    body_bytes += extra
                except Exception:
                    pass

        body_preview = body_bytes[: self._MAX_BODY_CAPTURE].decode("utf-8", errors="replace")
        entry.total_captured += 1
        entry.requests.append(
            _CapturedRequest(
                index=entry.total_captured,
                timestamp=datetime.now(timezone.utc).isoformat(),
                remote_addr=remote_addr,
                method=method,
                path=path[:500],
                headers=headers,
                body_preview=body_preview[:1500],
            )
        )

        resp_bytes = entry.response_body.encode("utf-8", errors="replace")
        reason = "OK" if entry.response_status == 200 else "Handled"
        http_resp = (
            f"HTTP/1.1 {entry.response_status} {reason}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(resp_bytes)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + resp_bytes
        try:
            writer.write(http_resp)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        action = str(kwargs.get("action", "")).strip()
        listener_id = str(kwargs.get("listener_id") or "default").strip() or "default"

        if action == "start":
            existing = self._listeners.pop(listener_id, None)
            if existing is not None:
                self._close_listener_entry(existing)

            bind_host = str(kwargs.get("bind_host") or "0.0.0.0").strip()
            requested_port = int(kwargs.get("port") or 0)
            resp_status = int(kwargs.get("response_status") or 200)
            resp_body = str(kwargs.get("response_body") if kwargs.get("response_body") is not None else "ok")

            holder: dict[str, _ScopedListener] = {}

            async def _cb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                ent = holder.get("entry")
                if ent is not None:
                    await self._handle_connection(ent, reader, writer)

            try:
                server = await asyncio.start_server(_cb, host=bind_host, port=requested_port)
            except OSError as exc:
                return ToolResult(
                    ok=False,
                    summary=f"Failed to start callback listener '{listener_id}' on {bind_host}:{requested_port}: {exc}",
                    error="bind_failed",
                )

            sockname = server.sockets[0].getsockname() if server.sockets else (bind_host, requested_port)
            actual_port = int(sockname[1])
            entry = _ScopedListener(
                listener_id=listener_id,
                server=server,
                host=bind_host,
                port=actual_port,
                response_status=resp_status,
                response_body=resp_body,
            )
            holder["entry"] = entry
            self._listeners[listener_id] = entry

            ips = detect_reachable_ips()
            primary_ip = ips[0] if ips else "127.0.0.1"
            urls = [f"http://{ip}:{actual_port}" for ip in ips[:4]]
            return ToolResult(
                ok=True,
                summary=(
                    f"Callback listener '{listener_id}' started on {bind_host}:{actual_port}.\n"
                    f"Primary callback URL: http://{primary_ip}:{actual_port}\n"
                    f"Candidate URLs: {', '.join(urls)}"
                ),
            )

        if action == "status":
            if not self._listeners:
                return ToolResult(ok=True, summary="No active callback listeners in current challenge scope.")
            lines = ["Active callback listeners:"]
            for lid, ent in self._listeners.items():
                lines.append(
                    f"- {lid}: {ent.host}:{ent.port} (buffered={len(ent.requests)}, total={ent.total_captured})"
                )
            return ToolResult(ok=True, summary="\n".join(lines))

        entry = self._listeners.get(listener_id)
        if entry is None:
            return ToolResult(
                ok=False,
                summary=f"Callback listener '{listener_id}' is not running in current scope.",
                error="listener_not_found",
            )

        if action == "stop":
            self._listeners.pop(listener_id, None)
            self._close_listener_entry(entry)
            try:
                await asyncio.wait_for(entry.server.wait_closed(), timeout=1.5)
            except Exception:
                pass
            return ToolResult(
                ok=True,
                summary=(
                    f"Stopped callback listener '{listener_id}' on port {entry.port} "
                    f"(total captured={entry.total_captured})."
                ),
            )

        if action == "poll":
            if not entry.requests:
                return ToolResult(
                    ok=True,
                    summary=(
                        f"Listener '{listener_id}' (port {entry.port}): 0 buffered requests "
                        f"(total={entry.total_captured})."
                    ),
                )
            blocks: list[str] = [
                f"Listener '{listener_id}' (port {entry.port}) captured {len(entry.requests)} request(s) (total={entry.total_captured}):"
            ]
            for req in list(entry.requests):
                hdr_str = ", ".join(f"{k}: {v}" for k, v in list(req.headers.items())[:12])
                blocks.append(
                    f"[#{req.index} {req.timestamp} from {req.remote_addr}] {req.method} {req.path}\n"
                    f"  Headers: {hdr_str}\n"
                    + (f"  Body: {req.body_preview}" if req.body_preview else "  Body: (empty)")
                )
            if kwargs.get("clear_after_poll"):
                entry.requests.clear()

            summary, truncated, full_log = truncate_output(
                "\n".join(blocks),
                max_chars=MAX_TOOL_SUMMARY_CHARS,
                log_dir=log_dir,
                tool_name=self.name,
            )
            return ToolResult(
                ok=True,
                summary=summary,
                full_log_path=full_log,
                truncated=truncated,
            )

        return ToolResult(ok=False, summary=f"Unsupported action: {action}", error="invalid_action")
