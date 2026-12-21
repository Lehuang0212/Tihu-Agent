"""Sliding-window target health monitor with automatic degradation & recovery (v0.9.0 P1-3)."""

from __future__ import annotations

from collections import deque
import threading
from typing import Any, Literal

HealthStatus = Literal["healthy", "degraded"]

_DEGRADED_HTTP_STATUSES: frozenset[int] = frozenset({429, 502, 503, 504})
_DEGRADED_ERROR_MARKERS: tuple[str, ...] = (
    "502",
    "503",
    "504",
    "429",
    "connecterror",
    "connecttimeout",
    "readtimeout",
    "timeout",
    "timed out",
    "connection refused",
    "connectionreset",
    "remoteprotocolerror",
    "network_error",
    "connect_error",
)


class TargetHealthMonitor:
    """Tracks recent target probe outcomes over a sliding window to prevent cascading overload."""

    def __init__(
        self,
        *,
        window_size: int = 10,
        degrade_consecutive_failures: int = 3,
        degrade_failure_rate: float = 0.40,
        min_window_for_rate: int = 5,
        recover_consecutive_successes: int = 3,
    ) -> None:
        self.window_size = max(3, int(window_size))
        self.degrade_consecutive_failures = max(1, int(degrade_consecutive_failures))
        self.degrade_failure_rate = max(0.05, min(1.0, float(degrade_failure_rate)))
        self.min_window_for_rate = max(1, int(min_window_for_rate))
        self.recover_consecutive_successes = max(1, int(recover_consecutive_successes))

        self._window: deque[bool] = deque(maxlen=self.window_size)
        self._consecutive_failures: int = 0
        self._consecutive_successes: int = 0
        self._status: HealthStatus = "healthy"
        self._degraded_transitions: int = 0
        self._lock = threading.Lock()

    @staticmethod
    def is_transient_target_failure(
        *,
        ok: bool,
        status_code: int | None = None,
        error: str | None = None,
    ) -> bool:
        if status_code is not None and int(status_code) in _DEGRADED_HTTP_STATUSES:
            return True
        err_low = str(error or "").strip().lower()
        if err_low and any(m in err_low for m in _DEGRADED_ERROR_MARKERS):
            return True
        if not ok and status_code is None and err_low in ("", "unknown"):
            return False
        return False

    def record_outcome(
        self,
        *,
        ok: bool,
        status_code: int | None = None,
        error: str | None = None,
    ) -> HealthStatus:
        """Record a single target interaction and return updated health status."""
        failed = self.is_transient_target_failure(ok=ok, status_code=status_code, error=error)
        with self._lock:
            self._window.append(not failed)
            if failed:
                self._consecutive_failures += 1
                self._consecutive_successes = 0
                rate = self._failure_rate_unlocked()
                should_degrade = (
                    self._consecutive_failures >= self.degrade_consecutive_failures
                    or (len(self._window) >= self.min_window_for_rate and rate >= self.degrade_failure_rate)
                )
                if should_degrade and self._status != "degraded":
                    self._status = "degraded"
                    self._degraded_transitions += 1
            else:
                self._consecutive_successes += 1
                self._consecutive_failures = 0
                if self._status == "degraded" and self._consecutive_successes >= self.recover_consecutive_successes:
                    self._status = "healthy"
            return self._status

    def _failure_rate_unlocked(self) -> float:
        if not self._window:
            return 0.0
        fails = sum(1 for good in self._window if not good)
        return fails / float(len(self._window))

    def failure_rate(self) -> float:
        with self._lock:
            return round(self._failure_rate_unlocked(), 4)

    def is_degraded(self) -> bool:
        with self._lock:
            return self._status == "degraded"

    def backoff_sec(self) -> float:
        """Suggested pacing delay before next probe when target is degraded."""
        with self._lock:
            if self._status != "degraded":
                return 0.0
            streak = max(1, self._consecutive_failures)
            return min(4.0, 0.5 * (2 ** min(streak - 1, 3)))

    def allowed_subagent_concurrency(self, default_max: int = 1) -> int:
        """Throttle concurrent probe/subagent fan-out to 1 while degraded."""
        with self._lock:
            if self._status == "degraded":
                return 1
            return max(1, int(default_max))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "status": self._status,
                "window_len": len(self._window),
                "failure_rate": round(self._failure_rate_unlocked(), 4),
                "consecutive_failures": self._consecutive_failures,
                "consecutive_successes": self._consecutive_successes,
                "degraded_transitions": self._degraded_transitions,
            }


_MONITOR_REGISTRY_LOCK = threading.Lock()
_MONITORS_BY_SCOPE: dict[str, TargetHealthMonitor] = {}


def get_target_health_monitor(scope: str) -> TargetHealthMonitor:
    """Return a shared TargetHealthMonitor keyed by challenge/scope for solver & tool coordination."""
    key = str(scope or "__default__").strip() or "__default__"
    with _MONITOR_REGISTRY_LOCK:
        mon = _MONITORS_BY_SCOPE.get(key)
        if mon is None:
            if len(_MONITORS_BY_SCOPE) >= 256:
                _MONITORS_BY_SCOPE.clear()
            mon = TargetHealthMonitor()
            _MONITORS_BY_SCOPE[key] = mon
        return mon


def clear_target_health_monitor(scope: str) -> None:
    key = str(scope or "").strip()
    if not key:
        return
    with _MONITOR_REGISTRY_LOCK:
        _MONITORS_BY_SCOPE.pop(key, None)
