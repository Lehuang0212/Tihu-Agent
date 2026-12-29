"""Unified monotonic/checkpoint RunClock and deduplicated physical-request UsageReceipt ledger (v0.3)."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, PrivateAttr, model_validator

UsageRole = Literal["solver", "subagent", "chap", "post_mortem", "advisor", "bootstrap", "reasoner", "intent_worker", "pro_takeover", "hot_boost"]
ReceiptStatus = Literal["ok", "http_4xx", "http_5xx", "rate_limit", "timeout", "network_error", "parse_error", "cancelled"]
CostEstimateBasis = Literal["observed", "upper_bound", "partial", "unknown"]


class RunClock(BaseModel):
    """Unified run wall clock using monotonic in-process deltas and UTC checkpoint reconciliation."""

    run_id: str
    deadline_utc: datetime | None = None
    elapsed_at_checkpoint_ms: int = 0
    checkpoint_utc: datetime | None = None
    _mono_start: float | None = PrivateAttr(default=None)
    _last_freeze_mono: float | None = PrivateAttr(default=None)
    _last_freeze_utc: datetime | None = PrivateAttr(default=None)

    def start_process(
        self,
        *,
        now_mono: float | None = None,
        now_utc: datetime | None = None,
    ) -> None:
        if self._mono_start is None:
            self._mono_start = time.monotonic() if now_mono is None else float(now_mono)
        if self.checkpoint_utc is None:
            self.checkpoint_utc = now_utc or datetime.now(timezone.utc)

    def elapsed_ms(self, *, now_mono: float | None = None) -> int:
        if self._mono_start is None:
            return max(0, int(self.elapsed_at_checkpoint_ms))
        curr = time.monotonic() if now_mono is None else float(now_mono)
        delta_ms = max(0, int(round((curr - self._mono_start) * 1000.0)))
        return max(0, int(self.elapsed_at_checkpoint_ms)) + delta_ms

    def elapsed_sec(self, *, now_mono: float | None = None) -> float:
        return self.elapsed_ms(now_mono=now_mono) / 1000.0

    def remaining_ms(
        self,
        *,
        session_hours: float,
        now_mono: float | None = None,
        now_utc: datetime | None = None,
    ) -> int:
        budget_ms = max(1000, int(session_hours * 3600.0 * 1000.0))
        by_budget = budget_ms - self.elapsed_ms(now_mono=now_mono)
        if self.deadline_utc is not None:
            utc_curr = now_utc or datetime.now(timezone.utc)
            by_deadline = int(round((self.deadline_utc - utc_curr).total_seconds() * 1000.0))
            return min(by_budget, by_deadline)
        return by_budget

    def checkpoint(
        self,
        *,
        now_mono: float | None = None,
        now_utc: datetime | None = None,
    ) -> None:
        curr_mono = time.monotonic() if now_mono is None else float(now_mono)
        self.elapsed_at_checkpoint_ms = self.elapsed_ms(now_mono=curr_mono)
        self._mono_start = curr_mono
        self.checkpoint_utc = now_utc or datetime.now(timezone.utc)

    def detect_freeze_jump(
        self,
        *,
        threshold_sec: float = 30.0,
        now_mono: float | None = None,
        now_utc: datetime | None = None,
    ) -> tuple[bool, float]:
        """Read-only detector for host/sandbox freeze-thaw jumps (wall_delta - mono_delta >= threshold).

        Never mutates monotonic elapsed_sec() state.
        """
        curr_mono = time.monotonic() if now_mono is None else float(now_mono)
        curr_utc = now_utc or datetime.now(timezone.utc)
        if self._last_freeze_mono is None or self._last_freeze_utc is None:
            self._last_freeze_mono = curr_mono
            self._last_freeze_utc = curr_utc
            return False, 0.0
        mono_delta = max(0.0, curr_mono - self._last_freeze_mono)
        wall_delta = (curr_utc - self._last_freeze_utc).total_seconds()
        gap_sec = wall_delta - mono_delta
        self._last_freeze_mono = curr_mono
        self._last_freeze_utc = curr_utc
        if gap_sec >= float(threshold_sec):
            return True, round(gap_sec, 3)
        return False, round(max(0.0, gap_sec), 3)


class UsageReceipt(BaseModel):
    """Per-physical-HTTP-attempt usage & latency receipt with explicit unknown/partial semantics."""

    scope_key: str
    logical_call_id: str
    attempt_id: str
    role: UsageRole = "solver"
    model: str
    rate_version: str = "2026-12"
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None
    elapsed_ms: float = 0.0
    input_tokens: int | None = None
    cached_tokens: int | None = None
    input_cache_hit_tokens: int | None = None
    input_cache_miss_tokens: int | None = None
    output_tokens: int | None = None
    reasoning_tokens: int = 0
    reasoning_effort_sent: str | None = None
    tool_calls_count: int = 0
    tool_wait_ms: float = 0.0
    input_known: bool = False
    output_known: bool = False
    usage_known: bool = False
    cache_known: bool = False
    cost_estimate_basis: CostEstimateBasis = "unknown"
    cost_usd: float | None = None
    status: ReceiptStatus = "ok"

    @model_validator(mode="after")
    def _reconcile_usage_basis(self) -> "UsageReceipt":
        if self.input_tokens is not None and not self.input_known:
            self.input_known = True
        if self.output_tokens is not None and not self.output_known:
            self.output_known = True
        if self.cached_tokens is None and self.input_cache_hit_tokens is not None:
            self.cached_tokens = int(self.input_cache_hit_tokens)
        if self.cached_tokens is not None and not self.cache_known:
            self.cache_known = True
        if self.input_known and self.cache_known and self.input_tokens is not None and self.cached_tokens is not None:
            if self.input_cache_hit_tokens is None:
                self.input_cache_hit_tokens = int(self.cached_tokens)
            if self.input_cache_miss_tokens is None:
                self.input_cache_miss_tokens = max(0, int(self.input_tokens) - int(self.cached_tokens))

        # usage_known is True ONLY when both input and output tokens were actually returned
        if self.input_known and self.output_known:
            self.usage_known = True
            self.cost_estimate_basis = "observed" if self.cache_known else "upper_bound"
        elif self.input_known or self.output_known:
            self.usage_known = False
            self.cost_estimate_basis = "partial"
            self.cost_usd = None
        else:
            self.usage_known = False
            self.cost_estimate_basis = "unknown"
            self.cost_usd = None
        return self


class ReceiptLedger(BaseModel):
    """Idempotent attempt_id-deduplicated physical usage ledger with cache hit reporting."""

    receipts: dict[str, UsageReceipt] = Field(default_factory=dict)
    unknown_usage_count: int = 0
    partial_usage_count: int = 0
    upper_bound_count: int = 0
    unknown_cache_count: int = 0
    duplicate_ignored_count: int = 0

    def record(self, receipt: UsageReceipt) -> bool:
        """Record a receipt exactly once per attempt_id. Returns False if duplicate."""
        accepted, _ = self.record_or_upgrade(receipt)
        return accepted

    @staticmethod
    def _is_more_complete(prev: UsageReceipt, incoming: UsageReceipt) -> bool:
        if not prev.usage_known and incoming.usage_known:
            return True
        if prev.usage_known and not prev.cache_known and incoming.usage_known and incoming.cache_known:
            return True
        if prev.cost_usd is None and incoming.cost_usd is not None:
            return True
        if prev.cost_estimate_basis == "unknown" and incoming.cost_estimate_basis == "partial":
            return True
        return False

    def _increment_basis_counts(self, receipt: UsageReceipt, delta: int) -> None:
        if receipt.cost_estimate_basis == "unknown":
            self.unknown_usage_count = max(0, self.unknown_usage_count + delta)
        elif receipt.cost_estimate_basis == "partial":
            self.partial_usage_count = max(0, self.partial_usage_count + delta)
        elif receipt.cost_estimate_basis == "upper_bound":
            self.upper_bound_count = max(0, self.upper_bound_count + delta)
            self.unknown_cache_count = max(0, self.unknown_cache_count + delta)
        elif not receipt.cache_known:
            self.unknown_cache_count = max(0, self.unknown_cache_count + delta)

    def record_or_upgrade(self, receipt: UsageReceipt) -> tuple[bool, UsageReceipt | None]:
        """Record a new attempt_id receipt or upgrade a previously incomplete receipt.

        Returns (accepted_or_upgraded, previous_receipt_or_none).
        Exact duplicates or downgrades return (False, None).
        """
        prev = self.receipts.get(receipt.attempt_id)
        if prev is None:
            self.receipts[receipt.attempt_id] = receipt
            self._increment_basis_counts(receipt, +1)
            return True, None
        if not self._is_more_complete(prev, receipt):
            self.duplicate_ignored_count += 1
            return False, None
        self._increment_basis_counts(prev, -1)
        merged = receipt
        if prev.started_at < receipt.started_at:
            merged = receipt.model_copy(update={"started_at": prev.started_at})
        self.receipts[receipt.attempt_id] = merged
        self._increment_basis_counts(merged, +1)
        return True, prev

    def summary_by_model_and_role(self) -> dict[str, dict[str, Any]]:
        """Aggregate cache hit rate ΣH/ΣI (cache-complete requests only) and unknown/partial rates."""
        buckets: dict[str, dict[str, Any]] = {}
        for rec in self.receipts.values():
            key = f"{rec.model}::{rec.role}"
            b = buckets.setdefault(
                key,
                {
                    "model": rec.model,
                    "role": rec.role,
                    "attempts": 0,
                    "known_usage_attempts": 0,
                    "observed_attempts": 0,
                    "upper_bound_attempts": 0,
                    "partial_usage_attempts": 0,
                    "unknown_usage_attempts": 0,
                    "cache_complete_attempts": 0,
                    "sum_input_tokens": 0,
                    "sum_cached_tokens": 0,
                    "sum_output_tokens": 0,
                    "known_cost_usd": 0.0,
                    "observed_cost_usd": 0.0,
                    "upper_bound_cost_usd": 0.0,
                },
            )
            b["attempts"] += 1
            if rec.cost_estimate_basis == "unknown":
                b["unknown_usage_attempts"] += 1
                continue
            if rec.cost_estimate_basis == "partial":
                b["partial_usage_attempts"] += 1
                b["unknown_usage_attempts"] += 1
                continue
            b["known_usage_attempts"] += 1
            if rec.cost_estimate_basis == "observed":
                b["observed_attempts"] += 1
            elif rec.cost_estimate_basis == "upper_bound":
                b["upper_bound_attempts"] += 1
            if rec.output_tokens is not None:
                b["sum_output_tokens"] += int(rec.output_tokens)
            if rec.cost_usd is not None:
                val = float(rec.cost_usd)
                b["known_cost_usd"] = round(b["known_cost_usd"] + val, 8)
                if rec.cost_estimate_basis == "observed":
                    b["observed_cost_usd"] = round(b["observed_cost_usd"] + val, 8)
                elif rec.cost_estimate_basis == "upper_bound":
                    b["upper_bound_cost_usd"] = round(b["upper_bound_cost_usd"] + val, 8)
            if rec.cache_known and rec.input_tokens is not None and rec.cached_tokens is not None:
                b["cache_complete_attempts"] += 1
                b["sum_input_tokens"] += int(rec.input_tokens)
                b["sum_cached_tokens"] += int(rec.cached_tokens)

        for b in buckets.values():
            attempts = max(1, int(b["attempts"]))
            b["unknown_usage_rate"] = round(b["unknown_usage_attempts"] / attempts, 6)
            sum_in = int(b["sum_input_tokens"])
            b["cache_hit_rate"] = round(int(b["sum_cached_tokens"]) / sum_in, 6) if sum_in > 0 else None
        return buckets


OutboxState = Literal["pending", "sent", "acked", "failed"]


class OutboxEntry(BaseModel):
    """Idempotent durable outbox entry for crash-safe external side effects (M13)."""

    idempotency_key: str
    event_type: str
    challenge_id: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)
    state: OutboxState = "pending"
    attempts: int = 0
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    ack_ref: str = ""


class RuntimeOutbox:
    """Atomically persisted idempotent outbox backed by save_json_atomic (temp + fsync + os.replace)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._entries: dict[str, OutboxEntry] = {}
        self._load()

    def _load(self) -> None:
        from tihu_agent.utils.checkpoint import load_json_safe

        raw = load_json_safe(self.path, default=None)
        if not isinstance(raw, dict):
            return
        entries_raw = raw.get("entries")
        if not isinstance(entries_raw, dict):
            return
        for key, item in entries_raw.items():
            try:
                entry = OutboxEntry.model_validate(item)
                self._entries[str(key)] = entry
            except Exception:
                continue

    def _persist(self) -> None:
        from tihu_agent.utils.checkpoint import save_json_atomic

        data = {"entries": {k: v.model_dump(mode="json") for k, v in self._entries.items()}}
        save_json_atomic(self.path, data)

    def enqueue(
        self,
        idempotency_key: str,
        event_type: str,
        challenge_id: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[OutboxEntry, bool]:
        """Enqueue a new entry if idempotency_key does not exist; return (entry, created)."""
        existing = self._entries.get(idempotency_key)
        if existing is not None:
            return existing, False
        now_iso = datetime.now(timezone.utc).isoformat()
        entry = OutboxEntry(
            idempotency_key=idempotency_key,
            event_type=event_type,
            challenge_id=challenge_id,
            payload=dict(payload or {}),
            state="pending",
            attempts=0,
            created_at=now_iso,
            updated_at=now_iso,
            ack_ref="",
        )
        self._entries[idempotency_key] = entry
        self._persist()
        return entry, True

    def mark_sent(self, idempotency_key: str) -> bool:
        entry = self._entries.get(idempotency_key)
        if entry is None:
            return False
        entry.state = "sent"
        entry.attempts += 1
        entry.updated_at = datetime.now(timezone.utc).isoformat()
        self._persist()
        return True

    def mark_acked(self, idempotency_key: str, ack_ref: str = "") -> bool:
        entry = self._entries.get(idempotency_key)
        if entry is None:
            return False
        entry.state = "acked"
        entry.ack_ref = str(ack_ref or "")
        entry.updated_at = datetime.now(timezone.utc).isoformat()
        self._persist()
        return True

    def pending_entries(self) -> list[OutboxEntry]:
        return [e for e in self._entries.values() if e.state == "pending"]

    def get(self, idempotency_key: str) -> OutboxEntry | None:
        return self._entries.get(idempotency_key)
