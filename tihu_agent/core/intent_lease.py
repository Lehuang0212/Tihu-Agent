"""Intent lease manager and bounded race coordinator for concurrent worker scheduling (M4)."""

from __future__ import annotations

import asyncio
import re
import threading
import time
import uuid
from typing import Any, Awaitable, Callable, Literal, Sequence, TypeVar

from pydantic import BaseModel

LeaseState = Literal["active", "completed", "parked", "expired", "released"]

T = TypeVar("T")


class IntentLease(BaseModel):
    """Atomic lease record preventing duplicate concurrent exploration of the same direction."""

    lease_id: str
    target_id: str
    direction_key: str
    owner_worker_id: str
    wave_id: str = ""
    acquired_at: float
    heartbeat_at: float
    ttl_sec: float = 180.0
    state: LeaseState = "active"
    outcome_ref: str = ""


class IntentLeaseManager:
    """Thread-safe in-memory lease table enforcing mutexes on (target_id, norm_direction_key)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._leases: dict[str, IntentLease] = {}

    @staticmethod
    def _normalize_target(target_id: str) -> str:
        return str(target_id or "").strip()

    @staticmethod
    def _normalize_direction(direction_key: str) -> str:
        return " ".join(str(direction_key or "").strip().lower().split())

    def _reclaim_expired_locked(self, ts: float) -> list[IntentLease]:
        expired: list[IntentLease] = []
        for lease in self._leases.values():
            if lease.state == "active" and (ts - lease.heartbeat_at) >= lease.ttl_sec:
                lease.state = "expired"
                expired.append(lease.model_copy())
        return expired

    def acquire(
        self,
        target_id: str,
        direction_key: str,
        owner_worker_id: str,
        *,
        wave_id: str = "",
        ttl_sec: float = 180.0,
        now: float | None = None,
    ) -> IntentLease | None:
        """Acquire an active lease for (target_id, direction_key), or return None if held by another worker."""
        norm_target = self._normalize_target(target_id)
        norm_dir = self._normalize_direction(direction_key)
        owner = str(owner_worker_id or "").strip()
        if not norm_target or not norm_dir or not owner:
            return None

        ts = time.monotonic() if now is None else float(now)
        eff_ttl = max(1.0, float(ttl_sec))

        with self._lock:
            self._reclaim_expired_locked(ts)
            for existing in self._leases.values():
                if (
                    existing.state == "active"
                    and existing.target_id == norm_target
                    and existing.direction_key == norm_dir
                ):
                    if existing.owner_worker_id == owner:
                        existing.heartbeat_at = ts
                        if wave_id:
                            existing.wave_id = str(wave_id)
                        return existing.model_copy()
                    return None

            lease = IntentLease(
                lease_id=f"lease-{uuid.uuid4().hex[:12]}",
                target_id=norm_target,
                direction_key=norm_dir,
                owner_worker_id=owner,
                wave_id=str(wave_id or ""),
                acquired_at=ts,
                heartbeat_at=ts,
                ttl_sec=eff_ttl,
                state="active",
                outcome_ref="",
            )
            self._leases[lease.lease_id] = lease
            return lease.model_copy()

    def heartbeat(self, lease_id: str, *, now: float | None = None) -> bool:
        """Refresh lease heartbeat timestamp if active and not yet expired."""
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            lease = self._leases.get(str(lease_id or ""))
            if lease is None or lease.state != "active":
                return False
            if (ts - lease.heartbeat_at) >= lease.ttl_sec:
                lease.state = "expired"
                return False
            lease.heartbeat_at = ts
            return True

    def release(
        self,
        lease_id: str,
        *,
        state: LeaseState = "completed",
        outcome_ref: str = "",
    ) -> bool:
        """Transition an active lease to a terminal state."""
        with self._lock:
            lease = self._leases.get(str(lease_id or ""))
            if lease is None or lease.state != "active":
                return False
            lease.state = state
            lease.outcome_ref = str(outcome_ref or "")
            return True

    def reclaim_expired(self, *, now: float | None = None) -> list[IntentLease]:
        """Mark all active leases past their TTL as expired and return copies."""
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            return self._reclaim_expired_locked(ts)

    def active_leases(self, target_id: str | None = None) -> list[IntentLease]:
        """Return copies of currently active leases, optionally filtered by target_id."""
        norm_target = self._normalize_target(target_id) if target_id is not None else None
        with self._lock:
            self._reclaim_expired_locked(time.monotonic())
            return [
                lease.model_copy()
                for lease in self._leases.values()
                if lease.state == "active" and (norm_target is None or lease.target_id == norm_target)
            ]

    def active_direction_keys(self, target_id: str | None = None) -> set[str]:
        """Return active direction keys, lease IDs, and outcome refs for Frontier exclusion."""
        keys: set[str] = set()
        for lease in self.active_leases(target_id):
            if lease.direction_key:
                keys.add(lease.direction_key)
                if lease.direction_key.startswith("foothold:"):
                    keys.add(lease.direction_key[len("foothold:") :])
                if lease.direction_key.startswith("frontier:"):
                    keys.add(lease.direction_key[len("frontier:") :])
            if lease.lease_id:
                keys.add(lease.lease_id)
            if lease.outcome_ref:
                keys.add(lease.outcome_ref)
        return keys


class RaceCoordinator:
    """Bounded 2-way orthogonal/cross-model race helper respecting global inflight limits."""

    def __init__(
        self,
        *,
        max_racers: int = 2,
        max_inflight: int = 5,
    ) -> None:
        self.max_racers = max(1, min(int(max_racers), 2))
        self.max_inflight = max(1, int(max_inflight))
        self._semaphore = asyncio.Semaphore(self.max_inflight)

    async def race(
        self,
        coros: Sequence[Awaitable[T]],
        *,
        is_breakthrough: Callable[[T], bool] | None = None,
    ) -> tuple[int, T] | None:
        """Run up to ``max_racers`` awaitables concurrently and cancel loser on first breakthrough."""
        selected = list(coros[: self.max_racers])
        if not selected:
            return None

        checker = is_breakthrough or (lambda r: bool(r))

        async def _guarded(idx: int, awaitable: Awaitable[T]) -> tuple[int, T]:
            async with self._semaphore:
                return idx, await awaitable

        tasks: list[asyncio.Task[tuple[int, T]]] = [
            asyncio.create_task(_guarded(i, coro)) for i, coro in enumerate(selected)
        ]
        pending: set[asyncio.Task[tuple[int, T]]] = set(tasks)
        fallback_winner: tuple[int, T] | None = None

        try:
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    if task.cancelled():
                        continue
                    exc = task.exception()
                    if exc is not None:
                        continue
                    idx, result = task.result()
                    if fallback_winner is None:
                        fallback_winner = (idx, result)
                    if checker(result):
                        for p in pending:
                            p.cancel()
                        if pending:
                            await asyncio.gather(*pending, return_exceptions=True)
                        return idx, result
            return fallback_winner
        except asyncio.CancelledError:
            for p in pending:
                p.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            raise


_TOKEN_SPLIT_RE = re.compile(r"[a-z0-9_./:\-]+")


def jaccard_similarity(a: str, b: str) -> float:
    """Compute token-set Jaccard similarity in [0.0, 1.0]."""
    ta = set(_TOKEN_SPLIT_RE.findall(str(a or "").lower()))
    tb = set(_TOKEN_SPLIT_RE.findall(str(b or "").lower()))
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / float(len(ta | tb))


_STATE_GROWTH_KEYS: tuple[str, ...] = (
    "credentials",
    "capabilities",
    "host_roles",
    "subnets",
    "verified_vulns",
    "vulnerabilities",
    "flags",
    "accepted_flags",
)


class RedAmonController:
    """Lightweight hypothesis-competition, novelty, and axis-lock controller."""

    def __init__(
        self,
        *,
        recent_window: int = 24,
        axis_lock_threshold: int = 4,
    ) -> None:
        self._hypotheses: dict[str, dict[str, Any]] = {}
        self._recent_probes: list[str] = []
        self._recent_window = max(4, int(recent_window))
        self._axis_zero_growth: dict[str, int] = {}
        self._axis_lock_threshold = max(2, int(axis_lock_threshold))

    def register_hypothesis(
        self,
        hyp_id: str,
        statement: str,
        *,
        score: float = 0.5,
        axis_key: str = "",
    ) -> dict[str, Any]:
        hid = str(hyp_id or "").strip()
        rec = {
            "hyp_id": hid,
            "statement": str(statement or "").strip()[:240],
            "score": float(score),
            "axis_key": str(axis_key or "").strip()[:120],
        }
        self._hypotheses[hid] = rec
        return dict(rec)

    def score_hypothesis(self, hyp_id: str, delta: float) -> float:
        hid = str(hyp_id or "").strip()
        rec = self._hypotheses.get(hid)
        if rec is None:
            return 0.0
        rec["score"] = max(0.0, float(rec["score"]) + float(delta))
        return float(rec["score"])

    def top_hypotheses(self, limit: int = 5) -> list[dict[str, Any]]:
        ranked = sorted(
            self._hypotheses.values(),
            key=lambda h: (-float(h.get("score", 0.0)), str(h.get("hyp_id", ""))),
        )
        return [dict(h) for h in ranked[: max(0, int(limit))]]

    def check_probe_novelty(
        self,
        probe_sig: str,
        *,
        threshold: float = 0.78,
    ) -> tuple[bool, float]:
        """Return (is_novel, max_similarity) against the recent probe window."""
        sig = str(probe_sig or "").strip()
        if not sig:
            return False, 1.0
        max_sim = 0.0
        for prev in self._recent_probes:
            sim = jaccard_similarity(sig, prev)
            if sim > max_sim:
                max_sim = sim
        self._recent_probes.append(sig)
        if len(self._recent_probes) > self._recent_window:
            self._recent_probes = self._recent_probes[-self._recent_window :]
        return (max_sim < float(threshold)), max_sim

    def record_axis_step(
        self,
        axis_key: str,
        *,
        state_growth: int = 0,
    ) -> tuple[bool, str]:
        """Track zero-growth steps per (service, port, param) axis; lock at >= threshold."""
        key = str(axis_key or "").strip().lower()
        if not key:
            return False, "empty_axis"
        if int(state_growth) > 0:
            self._axis_zero_growth[key] = 0
            return False, "growth_reset"
        count = int(self._axis_zero_growth.get(key, 0)) + 1
        self._axis_zero_growth[key] = count
        if count >= self._axis_lock_threshold:
            return True, f"axis_locked:{key}:zero_growth={count}"
        return False, "ok"

    @staticmethod
    def compute_state_growth(
        prev_snapshot: dict[str, int],
        curr_snapshot: dict[str, int],
    ) -> int:
        """Compute program-owned State-Growth score strictly from high-value state deltas."""
        growth = 0
        for key in _STATE_GROWTH_KEYS:
            prev_val = int(prev_snapshot.get(key, 0) or 0)
            curr_val = int(curr_snapshot.get(key, 0) or 0)
            if curr_val > prev_val:
                growth += curr_val - prev_val
        return growth

    @staticmethod
    def should_refresh_branch_budget(state_growth: int) -> bool:
        """Refresh branch budget iff true state growth occurred."""
        return int(state_growth) > 0
