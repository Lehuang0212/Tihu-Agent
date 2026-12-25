"""Intent lease manager and bounded race coordinator for concurrent worker scheduling (M4)."""

from __future__ import annotations

import asyncio
import threading
import time
import uuid
from typing import Awaitable, Callable, Literal, Sequence, TypeVar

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
            return [
                lease.model_copy()
                for lease in self._leases.values()
                if lease.state == "active" and (norm_target is None or lease.target_id == norm_target)
            ]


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
