"""Structured JSONL full-chain audit logger with token/cache metrics."""

from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4


class TraceLogger:
    """Append-only JSONL audit logger for LLM calls, tool runs, CHAP handoffs, and checkpoints."""

    def __init__(self, log_dir: Path, run_id: str | None = None, echo_stdout: bool = False) -> None:
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + "_" + uuid4().hex[:6]
        self.trace_file = self.log_dir / f"trace_{self.run_id}.jsonl"
        self.echo_stdout = echo_stdout
        self._lock = threading.Lock()
        self.last_seq: int = 0

    def log_event(
        self,
        event_type: str,
        *,
        challenge_id: str | None = None,
        model: str | None = None,
        tier: str | None = None,
        usage: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Write a single structured JSONL event atomically under a thread lock."""
        with self._lock:
            self.last_seq += 1
            seq = self.last_seq
            record: dict[str, Any] = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_seq": seq,
                "run_id": self.run_id,
                "event_type": event_type,
                "challenge_id": challenge_id,
                "model": model,
                "tier": tier,
                "usage": usage or {},
                "data": data or {},
            }
            line = json.dumps(record, ensure_ascii=False, default=str)
            with self.trace_file.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
        if self.echo_stdout:
            summary_bits = [f"[{event_type}]"]
            if challenge_id:
                summary_bits.append(f"chal={challenge_id}")
            if tier:
                summary_bits.append(f"tier={tier}")
            if usage and any(
                k in usage for k in ("prompt_tokens", "cached_tokens", "completion_tokens")
            ):
                def _fmt_tok(key: str) -> str:
                    if key not in usage or usage[key] is None:
                        return "?"
                    return str(usage[key])

                summary_bits.append(
                    f"tokens(in={_fmt_tok('prompt_tokens')},cache={_fmt_tok('cached_tokens')},out={_fmt_tok('completion_tokens')})"
                )
            if data and event_type in (
                "startup",
                "challenges_loaded",
                "challenge_switch",
                "flag_submit",
                "challenge_solved",
                "chap_handoff",
                "tier_escalate",
                "pro_fallback_to_fast",
                "challenge_error",
                "orchestrator_stop",
                "run_finalized",
                "concurrency_backoff",
                "fatal_error",
                "error",
            ):
                compact = " ".join(f"{k}={v}" for k, v in data.items() if v is not None)
                if compact:
                    summary_bits.append(compact[:240])
            stream = (
                sys.stderr
                if event_type in ("fatal_error", "error", "challenge_error")
                else sys.stdout
            )
            print(" ".join(summary_bits), file=stream, flush=True)
        return record

    def read_events(self) -> list[dict[str, Any]]:
        """Read all valid recorded JSONL events, skipping any truncated/corrupted lines."""
        if not self.trace_file.exists():
            return []
        events: list[dict[str, Any]] = []
        with self.trace_file.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, dict):
                        events.append(parsed)
                except json.JSONDecodeError:
                    continue
        return events
