"""Minimal local MockTool for Milestone 1 end-to-end kernel verification."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tihu_agent.tools.base import MAX_TOOL_SUMMARY_CHARS, BaseTool, ToolResult, truncate_output


class MockTool(BaseTool):
    """Deterministic local mock tool simulating target probing, huge logs, and errors."""

    name = "mock_probe"
    description = (
        "Local mock probe tool for Milestone 1 verification. Supports actions: "
        "'inspect', 'probe', 'huge_output', 'simulate_error', 'exploit'."
    )
    parameters_schema = {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["inspect", "probe", "huge_output", "simulate_error", "exploit"],
                "description": "Action to perform against the mock target.",
            },
            "target": {
                "type": "string",
                "description": "Target identifier or endpoint path.",
            },
            "payload": {
                "type": "string",
                "description": "Optional probe or exploit payload.",
            },
        },
        "required": ["action"],
        "additionalProperties": False,
    }

    def __init__(self, target_responses: dict[str, str] | None = None) -> None:
        self.target_responses = target_responses or {}
        self.call_history: list[dict[str, Any]] = []

    async def execute(self, *, log_dir: Path | None = None, **kwargs: Any) -> ToolResult:
        action = str(kwargs.get("action", "inspect"))
        target = str(kwargs.get("target", "default"))
        payload = str(kwargs.get("payload", ""))
        self.call_history.append({"action": action, "target": target, "payload": payload})

        if action == "simulate_error":
            return ToolResult(
                ok=False,
                summary=f"Simulated probe error on target '{target}': connection reset.",
                error="simulated_connection_reset",
            )

        if action == "huge_output":
            line = f"[MOCK_LOG] target={target} payload={payload} status=200 data=ABCDEF123456\n"
            raw = line * 180  # > 10,000 chars
            summary, truncated, full_log = truncate_output(
                raw,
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

        key = f"{action}:{target}"
        if key in self.target_responses:
            raw_resp = self.target_responses[key]
        elif target in self.target_responses:
            raw_resp = self.target_responses[target]
        else:
            raw_resp = (
                f"[mock_probe] action={action} target={target} payload={payload!r} -> "
                "endpoint_alive=True"
            )

        summary, truncated, full_log = truncate_output(
            raw_resp,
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
