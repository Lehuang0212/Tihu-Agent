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

    _MAX_ENDPOINTS = 128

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
        self._primary_host_port: str | None = None
        self._endpoints: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _normalize_host_port(host_port: str | None) -> str | None:
        norm = str(host_port or "").strip().lower()
        return norm or None

    def _new_endpoint_state(self) -> dict[str, Any]:
        return {
            "window": deque(maxlen=self.window_size),
            "consecutive_failures": 0,
            "consecutive_successes": 0,
            "status": "healthy",
            "degraded_transitions": 0,
        }

    def _apply_outcome_to_state(self, state: dict[str, Any], failed: bool) -> HealthStatus:
        window: deque[bool] = state["window"]
        window.append(not failed)
        if failed:
            state["consecutive_failures"] += 1
            state["consecutive_successes"] = 0
            fails = sum(1 for good in window if not good)
            rate = (fails / float(len(window))) if window else 0.0
            should_degrade = (
                state["consecutive_failures"] >= self.degrade_consecutive_failures
                or (len(window) >= self.min_window_for_rate and rate >= self.degrade_failure_rate)
            )
            if should_degrade and state["status"] != "degraded":
                state["status"] = "degraded"
                state["degraded_transitions"] += 1
        else:
            state["consecutive_successes"] += 1
            state["consecutive_failures"] = 0
            if state["status"] == "degraded" and state["consecutive_successes"] >= self.recover_consecutive_successes:
                state["status"] = "healthy"
        return state["status"]

    def set_primary_host_port(self, host_port: str | None) -> None:
        """Register the primary challenge host:port (normalized lower-case)."""
        norm = self._normalize_host_port(host_port)
        with self._lock:
            self._primary_host_port = norm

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
        host_port: str | None = None,
        is_primary: bool | None = None,
    ) -> HealthStatus:
        """Record a single target interaction and return updated health status."""
        failed = self.is_transient_target_failure(ok=ok, status_code=status_code, error=error)
        norm_hp = self._normalize_host_port(host_port)
        with self._lock:
            ep_status: HealthStatus | None = None
            if norm_hp is not None:
                ep_state = self._endpoints.get(norm_hp)
                if ep_state is None:
                    if len(self._endpoints) >= self._MAX_ENDPOINTS:
                        oldest = next(iter(self._endpoints))
                        self._endpoints.pop(oldest, None)
                    ep_state = self._new_endpoint_state()
                    self._endpoints[norm_hp] = ep_state
                ep_status = self._apply_outcome_to_state(ep_state, failed)

            update_global = (
                norm_hp is None
                or is_primary is True
                or self._primary_host_port is None
                or norm_hp == self._primary_host_port
            )
            if update_global:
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
            return ep_status if ep_status is not None else self._status

    def _failure_rate_unlocked(self) -> float:
        if not self._window:
            return 0.0
        fails = sum(1 for good in self._window if not good)
        return fails / float(len(self._window))

    def failure_rate(self, host_port: str | None = None) -> float:
        norm_hp = self._normalize_host_port(host_port)
        with self._lock:
            if norm_hp is not None:
                ep = self._endpoints.get(norm_hp)
                if ep is None or not ep["window"]:
                    return 0.0
                fails = sum(1 for good in ep["window"] if not good)
                return round(fails / float(len(ep["window"])), 4)
            return round(self._failure_rate_unlocked(), 4)

    def is_degraded(self, host_port: str | None = None) -> bool:
        norm_hp = self._normalize_host_port(host_port)
        with self._lock:
            if norm_hp is not None:
                ep = self._endpoints.get(norm_hp)
                return bool(ep is not None and ep["status"] == "degraded")
            return self._status == "degraded"

    def backoff_sec(self, host_port: str | None = None) -> float:
        """Suggested pacing delay before next probe when target is degraded."""
        norm_hp = self._normalize_host_port(host_port)
        with self._lock:
            if norm_hp is not None:
                ep = self._endpoints.get(norm_hp)
                if ep is None or ep["status"] != "degraded":
                    return 0.0
                streak = max(1, ep["consecutive_failures"])
                return min(4.0, 0.5 * (2 ** min(streak - 1, 3)))
            if self._status != "degraded":
                return 0.0
            streak = max(1, self._consecutive_failures)
            return min(4.0, 0.5 * (2 ** min(streak - 1, 3)))

    def allowed_subagent_concurrency(self, default_max: int = 1, host_port: str | None = None) -> int:
        """Throttle concurrent probe/subagent fan-out to 1 while degraded."""
        norm_hp = self._normalize_host_port(host_port)
        with self._lock:
            if norm_hp is not None:
                ep = self._endpoints.get(norm_hp)
                if ep is not None and ep["status"] == "degraded":
                    return 1
                return max(1, int(default_max))
            if self._status == "degraded":
                return 1
            return max(1, int(default_max))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            endpoints_summary: dict[str, dict[str, Any]] = {}
            for hp, ep in self._endpoints.items():
                win = ep["window"]
                fails = sum(1 for good in win if not good)
                rate = round(fails / float(len(win)), 4) if win else 0.0
                endpoints_summary[hp] = {
                    "status": ep["status"],
                    "window_len": len(win),
                    "failure_rate": rate,
                    "consecutive_failures": ep["consecutive_failures"],
                    "consecutive_successes": ep["consecutive_successes"],
                    "degraded_transitions": ep["degraded_transitions"],
                }
            return {
                "status": self._status,
                "window_len": len(self._window),
                "failure_rate": round(self._failure_rate_unlocked(), 4),
                "consecutive_failures": self._consecutive_failures,
                "consecutive_successes": self._consecutive_successes,
                "degraded_transitions": self._degraded_transitions,
                "primary_host_port": self._primary_host_port,
                "endpoints": endpoints_summary,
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
