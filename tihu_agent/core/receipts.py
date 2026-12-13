"""Unified monotonic/checkpoint RunClock and deduplicated physical-request UsageReceipt ledger (v0.3)."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, PrivateAttr

UsageRole = Literal["solver", "subagent", "chap", "post_mortem", "advisor", "bootstrap", "reasoner", "intent_worker"]
ReceiptStatus = Literal["ok", "http_4xx", "http_5xx", "rate_limit", "timeout", "network_error", "parse_error"]


class RunClock(BaseModel):
    """Unified run wall clock using monotonic in-process deltas and UTC checkpoint reconciliation."""

    run_id: str
    deadline_utc: datetime | None = None
    elapsed_at_checkpoint_ms: int = 0
    checkpoint_utc: datetime | None = None
    _mono_start: float | None = PrivateAttr(default=None)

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


class UsageReceipt(BaseModel):
    """Per-physical-HTTP-attempt usage & latency receipt with explicit unknown-usage semantics."""

    scope_key: str
    logical_call_id: str
    attempt_id: str
    role: UsageRole = "solver"
    model: str
    rate_version: str = "2026-12"
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    elapsed_ms: float = 0.0
    input_tokens: int | None = None
    cached_tokens: int | None = None
    output_tokens: int | None = None
    usage_known: bool = False
    cache_known: bool = False
    cost_usd: float | None = None
    status: ReceiptStatus = "ok"


class ReceiptLedger(BaseModel):
    """Idempotent attempt_id-deduplicated physical usage ledger with cache hit reporting."""

    receipts: dict[str, UsageReceipt] = Field(default_factory=dict)
    unknown_usage_count: int = 0
    unknown_cache_count: int = 0
    duplicate_ignored_count: int = 0

    def record(self, receipt: UsageReceipt) -> bool:
        """Record a receipt exactly once per attempt_id. Returns False if duplicate."""
        if receipt.attempt_id in self.receipts:
            self.duplicate_ignored_count += 1
            return False
        self.receipts[receipt.attempt_id] = receipt
        if not receipt.usage_known:
            self.unknown_usage_count += 1
        elif not receipt.cache_known:
            self.unknown_cache_count += 1
        return True

    def summary_by_model_and_role(self) -> dict[str, dict[str, Any]]:
        """Aggregate cache hit rate ΣH/ΣI (cache-complete requests only) and unknown rate."""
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
                    "unknown_usage_attempts": 0,
                    "cache_complete_attempts": 0,
                    "sum_input_tokens": 0,
                    "sum_cached_tokens": 0,
                    "sum_output_tokens": 0,
                    "known_cost_usd": 0.0,
                },
            )
            b["attempts"] += 1
            if not rec.usage_known:
                b["unknown_usage_attempts"] += 1
                continue
            b["known_usage_attempts"] += 1
            if rec.output_tokens is not None:
                b["sum_output_tokens"] += int(rec.output_tokens)
            if rec.cost_usd is not None:
                b["known_cost_usd"] = round(b["known_cost_usd"] + float(rec.cost_usd), 8)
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
