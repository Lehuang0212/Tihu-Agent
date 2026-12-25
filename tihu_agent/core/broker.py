"""Internal typed broker encapsulating adapter access, dedup, leases, and verification gate (M8)."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Awaitable, Callable

from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.intent_lease import IntentLease, IntentLeaseManager, LeaseState

_SECRET_LEAK_RE = re.compile(
    r"(?i)(?:bearer\s+[A-Za-z0-9._\-]{8,}|(?:benchmark_token|auth_token|api_key|secret)\s*[:=]\s*[^\s,;\"']+)"
)


def _sanitize_message(text: str) -> str:
    clean = str(text or "").strip()
    if not clean:
        return ""
    return _SECRET_LEAK_RE.sub("[REDACTED]", clean)[:400]


class InternalTypedBroker:
    """Typed boundary isolating raw adapters and tokens from workers and tool layers."""

    def __init__(
        self,
        adapter: Any,
        *,
        lease_manager: IntentLeaseManager | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
        clock_fn: Callable[[], float] | None = None,
        backoff_base_sec: float = 0.5,
        backoff_cap_sec: float = 8.0,
    ) -> None:
        self._adapter = adapter
        self._blackboards: dict[str, Blackboard] = {}
        self._role_endpoints: dict[str, dict[str, dict[str, Any]]] = {}
        self._lease_manager = lease_manager or IntentLeaseManager()
        self._wrong_submit_counts: dict[str, int] = {}
        self._last_wrong_submit_ts: dict[str, float] = {}
        self._sleep_fn = sleep_fn or asyncio.sleep
        self._clock_fn = clock_fn or time.monotonic
        self._backoff_base_sec = max(0.0, float(backoff_base_sec))
        self._backoff_cap_sec = max(0.0, float(backoff_cap_sec))

    def bind_blackboard(self, challenge_id: str, blackboard: Blackboard) -> None:
        cid = str(challenge_id or "").strip()
        if cid:
            self._blackboards[cid] = blackboard

    def register_role_endpoint(
        self,
        challenge_id: str,
        role: str,
        endpoint: str,
        *,
        gen: int = 1,
    ) -> None:
        cid = str(challenge_id or "").strip()
        norm_role = str(role or "").strip().lower()
        ep = str(endpoint or "").strip()
        if not cid or not norm_role or not ep:
            return
        eff_gen = max(0, int(gen))
        role_map = self._role_endpoints.setdefault(cid, {})
        role_map[norm_role] = {"endpoint": ep, "gen": eff_gen}
        bb = self._blackboards.get(cid)
        if bb is not None:
            if eff_gen > bb.instance_generation:
                bb.instance_generation = eff_gen
            bb.host_roles[norm_role] = {
                "endpoint": ep,
                "gen": eff_gen,
                "stale": False,
            }

    def resolve_role_endpoint(self, challenge_id: str, role: str = "entry") -> str | None:
        """Resolve an endpoint for role strictly from current-generation bindings."""
        cid = str(challenge_id or "").strip()
        norm_role = str(role or "entry").strip().lower()
        if not cid or not norm_role:
            return None

        bb = self._blackboards.get(cid)
        curr_gen = int(bb.instance_generation) if bb is not None else 0

        role_map = self._role_endpoints.get(cid) or {}
        rec = role_map.get(norm_role)
        if rec is not None:
            rec_gen = int(rec.get("gen", 0) or 0)
            if curr_gen <= 0 or rec_gen >= curr_gen:
                ep = str(rec.get("endpoint") or "").strip()
                if ep:
                    return ep

        if bb is not None:
            info = bb.host_roles.get(norm_role)
            if isinstance(info, dict) and not bool(info.get("stale", False)):
                info_gen = int(info.get("gen", 0) or 0)
                if curr_gen <= 0 or info_gen <= 0 or info_gen >= curr_gen:
                    ep = str(info.get("endpoint") or info.get("url") or "").strip()
                    if ep:
                        return ep
        return None

    def register_fact(
        self,
        challenge_id: str,
        statement: str,
        *,
        evidence: str = "",
        evidence_refs: list[str] | None = None,
        step: int = 0,
    ) -> bool:
        bb = self._blackboards.get(str(challenge_id or "").strip())
        if bb is None:
            return False
        return bb.add_fact(
            statement,
            evidence=evidence,
            evidence_refs=evidence_refs,
            step=step,
        )

    def register_cred(
        self,
        challenge_id: str,
        *,
        username: str = "",
        secret_ref: str = "",
        service: str = "",
        host_role: str = "entry",
        evidence_ref: str = "",
    ) -> bool:
        bb = self._blackboards.get(str(challenge_id or "").strip())
        if bb is None:
            return False
        notes_parts = [p for p in (f"role={host_role}" if host_role else "", f"ref={evidence_ref}" if evidence_ref else "") if p]
        return bb.record_credential(
            kind=service or "credential",
            principal=username,
            secret_ref=secret_ref,
            notes=", ".join(notes_parts),
        )

    def claim_lease(
        self,
        target_id: str,
        direction_key: str,
        owner_worker_id: str,
        *,
        wave_id: str = "",
        ttl_sec: float = 180.0,
    ) -> IntentLease | None:
        return self._lease_manager.acquire(
            target_id,
            direction_key,
            owner_worker_id,
            wave_id=wave_id,
            ttl_sec=ttl_sec,
        )

    def release_lease(
        self,
        lease_id: str,
        *,
        state: LeaseState = "completed",
        outcome_ref: str = "",
    ) -> bool:
        return self._lease_manager.release(lease_id, state=state, outcome_ref=outcome_ref)

    async def submit_candidate(
        self,
        challenge_id: str,
        candidate: str,
        *,
        evidence_ref: str = "",
        source: str = "broker",
        require_evidence: bool = True,
    ) -> dict[str, Any]:
        """Submit a candidate answer through the mechanical verification gate, dedup, and backoff."""
        cid = str(challenge_id or "").strip()
        cand = str(candidate or "").strip()
        ev_ref = str(evidence_ref or "").strip()

        if require_evidence and not ev_ref:
            return {
                "ok": False,
                "accepted": False,
                "is_new_flag_accepted": False,
                "is_duplicate": False,
                "error": "mechanical_gate_missing_evidence",
                "source": source,
            }

        if not cid or not cand:
            return {
                "ok": False,
                "accepted": False,
                "is_new_flag_accepted": False,
                "is_duplicate": False,
                "error": "empty_challenge_or_candidate",
                "source": source,
            }

        bb = self._blackboards.get(cid)
        if bb is not None:
            if cand in bb.discovered_flags or cand in bb.duplicate_flags:
                return {
                    "ok": True,
                    "accepted": True,
                    "is_new_flag_accepted": False,
                    "is_duplicate": True,
                    "message": "already_submitted_duplicate",
                    "source": source,
                }
            if cand in bb.rejected_flags:
                return {
                    "ok": False,
                    "accepted": False,
                    "is_new_flag_accepted": False,
                    "is_duplicate": True,
                    "error": "already_rejected",
                    "source": source,
                }

        wrong_count = int(self._wrong_submit_counts.get(cid, 0) or 0)
        backoff_sec = 0.0
        if wrong_count > 0 and self._backoff_base_sec > 0.0:
            backoff_sec = min(self._backoff_cap_sec, self._backoff_base_sec * (2 ** (wrong_count - 1)))
            if backoff_sec > 0.0:
                await self._sleep_fn(backoff_sec)

        res = await self._adapter.submit_answer(cid, cand)
        accepted = bool(getattr(res, "accepted", False))
        is_new = bool(getattr(res, "is_new_flag_accepted", accepted))
        is_dup = bool(getattr(res, "is_duplicate", False))
        flag_index = getattr(res, "flag_index", None)
        correct_count = getattr(res, "correct_flag_count", None)
        total_count = getattr(res, "total_flag_count", None)
        raw_msg = str(getattr(res, "message", "") or "")

        if bb is not None:
            if accepted or is_dup:
                bb.record_flag_submission_result(
                    cand,
                    res,
                    evidence_ref=ev_ref,
                )
            else:
                bb.add_rejected_flag(cand)

        if accepted or is_dup:
            self._wrong_submit_counts[cid] = 0
        else:
            self._wrong_submit_counts[cid] = wrong_count + 1
            self._last_wrong_submit_ts[cid] = float(self._clock_fn())

        return {
            "ok": accepted,
            "accepted": accepted,
            "is_new_flag_accepted": is_new,
            "is_duplicate": is_dup,
            "flag_index": int(flag_index) if flag_index is not None else None,
            "correct_flag_count": int(correct_count) if correct_count is not None else None,
            "total_flag_count": int(total_count) if total_count is not None else None,
            "message": _sanitize_message(raw_msg),
            "source": source,
            "backoff_applied_sec": round(backoff_sec, 4),
        }
