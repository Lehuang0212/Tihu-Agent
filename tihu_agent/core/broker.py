"""Internal typed broker encapsulating adapter access, dedup, leases, and verification gate (M8)."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Awaitable, Callable, Sequence

from tihu_agent.core.blackboard import Blackboard
from tihu_agent.core.intent_lease import IntentLease, IntentLeaseManager, LeaseState

_SECRET_LEAK_RE = re.compile(
    r"(?i)(?:bearer\s+[A-Za-z0-9._\-]{8,}|(?:benchmark_token|auth_token|api_key|secret)\s*[:=]\s*[^\s,;\"']+)"
)

_FORBIDDEN_EVIDENCE_SCHEMES: frozenset[str] = frozenset(
    {
        "search_docs",
        "update_blackboard",
        "submit_flag",
        "step",
        "read_context",
        "query_ledger",
        "advisor",
        "supervisor",
        "chap",
        "handoff",
        "llm",
        "prompt",
        "guess",
        "manual",
    }
)
_ALLOWED_EVIDENCE_SCHEMES: frozenset[str] = frozenset(
    {
        "log",
        "resp",
        "response",
        "http",
        "https",
        "tool",
        "tool_output",
        "cmd",
        "file",
        "artifact",
        "bash",
        "bash_exec",
        "python",
        "python_exec",
        "http_client",
        "batch_probe",
        "binary_inspect",
        "agent_prober",
        "platform_submit",
        "stdout",
        "stderr",
        "proc",
    }
)
_REF_GEN_RE = re.compile(r"(?:^|[:/;\s|,])gen=(\d+)\b", re.IGNORECASE)
_SELF_ECHO_PREFIX_RE = re.compile(
    r"(?i)(?:^|\s|[$>#;`|&])(?:echo|printf|print\s*\(|cat\s*<<|python[23]?\s+-c|bash\s+-c|sh\s+-c|"
    r"(?:curl|wget)\b[^\n]*[?&][^=\s]+=)[^\n]*$"
)
_SELF_ECHO_LINE_START_RE = re.compile(
    r"(?i)^\s*(?:\$\s+|\+\s+|>\s+|(?:cmd|command|input|user|prompt|args?|payload|request|query|stdin)\s*[:=])"
)
_SELF_ECHO_EXAMPLE_RE = re.compile(
    r"(?i)(?:example|placeholder|template|dummy|sample|format|e\.g\.|示例|占位|格式)\s*[:=]?\s*$"
)
_NOISE_TOOL_OUTPUT_RE = re.compile(
    r"(?i)(?:^|\b)(?:search_docs|update_blackboard|submit_flag)\b"
)


def parse_evidence_ref_generation(ref: str) -> int | None:
    """Extract an explicit `gen=<N>` marker from an evidence reference if present."""
    m = _REF_GEN_RE.search(str(ref or ""))
    if not m:
        return None
    try:
        val = int(m.group(1))
        return val if val > 0 else None
    except ValueError:
        return None


def is_valid_structured_evidence_ref(
    ref: str,
    *,
    current_gen: int | None = None,
    evidence_gen: int | None = None,
) -> bool:
    """Validate that an evidence reference has a real structured target/tool/log provenance."""
    raw = str(ref or "").strip()
    if len(raw) < 4 or ":" not in raw:
        return False
    low = raw.lower()
    scheme, _, rest = low.partition(":")
    scheme = scheme.strip()
    if not scheme or scheme in _FORBIDDEN_EVIDENCE_SCHEMES:
        return False
    if scheme not in _ALLOWED_EVIDENCE_SCHEMES:
        return False
    payload = rest[2:].strip() if rest.startswith("//") else rest.strip()
    if not payload:
        return False
    # Reject inner references pointing at forbidden pseudo-tools (e.g. tool_output:search_docs)
    payload_head = re.split(r"[:/\s#?]", payload, maxsplit=1)[0]
    if payload_head in _FORBIDDEN_EVIDENCE_SCHEMES:
        return False

    eff_curr_gen = int(current_gen) if (current_gen is not None and int(current_gen) > 0) else None
    eff_ev_gen = int(evidence_gen) if (evidence_gen is not None and int(evidence_gen) > 0) else None
    ref_gen = parse_evidence_ref_generation(raw)
    if eff_curr_gen is not None:
        if ref_gen is not None:
            if ref_gen != eff_curr_gen:
                return False
        elif eff_ev_gen is not None:
            if eff_ev_gen != eff_curr_gen:
                return False
        else:
            # Explicit current_gen check requires explicit generation provenance
            return False
    return True


def _has_genuine_target_observation(text: str, candidate: str) -> bool:
    """Return True iff `candidate` appears in `text` outside self-echo/command/input/docs noise."""
    raw = str(text or "")
    cand = str(candidate or "").strip()
    if not raw or not cand or cand not in raw:
        return False
    for match in re.finditer(re.escape(cand), raw):
        start = match.start()
        line_start = raw.rfind("\n", 0, start) + 1
        line_end = raw.find("\n", match.end())
        if line_end == -1:
            line_end = len(raw)
        line_before = raw[line_start:start]
        full_line = raw[line_start:line_end]
        if _SELF_ECHO_LINE_START_RE.search(line_before):
            continue
        if _SELF_ECHO_PREFIX_RE.search(line_before):
            continue
        if _SELF_ECHO_EXAMPLE_RE.search(line_before[-64:]):
            continue
        if _NOISE_TOOL_OUTPUT_RE.search(full_line[:48]):
            continue
        return True
    return False


def verify_exploit_claim_gate(
    candidate: str,
    *,
    evidence_refs: Sequence[str] | None = None,
    observed_outputs: Sequence[str] | None = None,
    current_gen: int | None = None,
    evidence_gen: int | None = None,
) -> tuple[bool, str]:
    """Mechanical 'No exploit, no report' verification gate (M6 / H-05).

    Requires:
    1. At least one structured, non-forbidden `evidence_ref` (rejecting arbitrary strings like
       "ok", `search_docs`, `update_blackboard`, `submit_flag`, or placeholder `step:*`),
       matching `current_gen` when provided.
    2. When `observed_outputs` are provided, `candidate` must appear as a genuine target
       observation (not solely inside echo/command/input/example self-echo lines).
    """
    cand = str(candidate or "").strip()
    if not cand:
        return False, "mechanical_gate_missing_evidence"

    refs = [str(r or "").strip() for r in (evidence_refs or ()) if str(r or "").strip()]
    if not refs:
        return False, "mechanical_gate_missing_evidence"

    eff_curr_gen = int(current_gen) if (current_gen is not None and int(current_gen) > 0) else None
    eff_ev_gen = int(evidence_gen) if (evidence_gen is not None and int(evidence_gen) > 0) else None
    if eff_curr_gen is not None and eff_ev_gen is not None and eff_ev_gen != eff_curr_gen:
        return False, "mechanical_gate_missing_evidence"

    valid_ref_found = any(
        is_valid_structured_evidence_ref(
            ref,
            current_gen=eff_curr_gen,
            evidence_gen=eff_ev_gen,
        )
        for ref in refs
    )
    if not valid_ref_found:
        return False, "mechanical_gate_missing_evidence"

    non_empty_outputs = [str(o) for o in (observed_outputs or ()) if str(o or "").strip()]
    if non_empty_outputs:
        if not any(_has_genuine_target_observation(out, cand) for out in non_empty_outputs):
            return False, "mechanical_gate_missing_evidence"

    return True, "ok"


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
        evidence_refs: Sequence[str] | None = None,
        observed_outputs: Sequence[str] | None = None,
        current_gen: int | None = None,
        evidence_gen: int | None = None,
        source: str = "broker",
        require_evidence: bool = True,
    ) -> dict[str, Any]:
        """Submit a candidate answer through the mechanical verification gate, dedup, and backoff."""
        cid = str(challenge_id or "").strip()
        cand = str(candidate or "").strip()
        ev_ref = str(evidence_ref or "").strip()
        all_refs = [
            str(r).strip()
            for r in ([ev_ref] if ev_ref else []) + list(evidence_refs or ())
            if str(r or "").strip()
        ]
        bb = self._blackboards.get(cid)

        if require_evidence:
            eff_curr_gen: int | None = (
                int(current_gen) if (current_gen is not None and int(current_gen) > 0) else None
            )
            if eff_curr_gen is None and bb is not None and int(bb.instance_generation or 0) > 0:
                if evidence_gen is not None or any(
                    parse_evidence_ref_generation(r) is not None for r in all_refs
                ):
                    eff_curr_gen = int(bb.instance_generation)
            gate_ok, gate_reason = verify_exploit_claim_gate(
                cand,
                evidence_refs=all_refs,
                observed_outputs=observed_outputs,
                current_gen=eff_curr_gen,
                evidence_gen=evidence_gen,
            )
            if not gate_ok:
                return {
                    "ok": False,
                    "accepted": False,
                    "is_new_flag_accepted": False,
                    "is_duplicate": False,
                    "error": gate_reason,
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
        challenge_completed = bool(getattr(res, "challenge_completed", False))
        score_delta = float(getattr(res, "score_delta", 0.0) or 0.0)
        flag_index = getattr(res, "flag_index", None)
        correct_count = getattr(res, "correct_flag_count", None)
        total_count = getattr(res, "total_flag_count", None)
        raw_msg = str(getattr(res, "message", "") or "")
        primary_ev_ref = all_refs[0] if all_refs else ev_ref

        if bb is not None:
            if accepted or is_dup:
                bb.record_flag_submission_result(
                    cand,
                    res,
                    evidence_ref=primary_ev_ref,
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
            "challenge_completed": challenge_completed,
            "score_delta": score_delta,
            "flag_index": int(flag_index) if flag_index is not None else None,
            "correct_flag_count": int(correct_count) if correct_count is not None else None,
            "total_flag_count": int(total_count) if total_count is not None else None,
            "message": _sanitize_message(raw_msg),
            "source": source,
            "backoff_applied_sec": round(backoff_sec, 4),
        }
