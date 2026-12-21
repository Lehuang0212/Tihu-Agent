"""Resource ownership state machine, RunManifest, and TaskCoverage models (v0.3)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

ResourceState = Literal[
    "unallocated",
    "active_owned",
    "release_requested",
    "released",
    "pending_reconcile",
]

TaskResultState = Literal[
    "not_started",
    "running",
    "paused",
    "solved",
    "transient_error",
    "budget_paused",
    "circuit_broken",
    "terminal_failed",
    "pending_reconcile",
]


class Scope(BaseModel):
    """Execution scope isolating run, task, instance generation, and branch."""

    run_id: str
    task_id: str
    generation: int = 0
    branch_id: str = "main"

    @property
    def key(self) -> str:
        return f"{self.run_id}:{self.task_id}:g{self.generation}:{self.branch_id}"


class ResourceRecord(BaseModel):
    """Authoritative ownership & lifecycle record for an external challenge container/slot."""

    scope: Scope
    external_ref: str
    owner_proof_ref: str = ""
    revision: int = 1
    state: ResourceState = "unallocated"
    detail: str = ""
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class TaskCoverage(BaseModel):
    """Per-challenge coverage & execution ledger anchored to full catalog denominator."""

    run_id: str
    task_id: str
    first_start: str | None = None
    start_count: int = 0
    dispatch_count: int = 0
    confirmed_start_count: int = 0
    close_requested_count: int = 0
    close_confirmed_count: int = 0
    close_confirmed: bool | None = None
    last_close: str | None = None
    result_state: TaskResultState = "not_started"
    absence_reason: str | None = None
    evidence_ref: str | None = None


class RunManifest(BaseModel):
    """Complete run-level metadata, task coverage denominator, and pending reconciliations."""

    run_id: str
    git_commit: str = ""
    revision: str = ""
    image_digest: str = ""
    config_digest: str = ""
    corpus_version: str = ""
    dataset_version: str = ""
    timezone: str = "UTC"
    assigned_count: int = 0
    observed_until: str | None = None
    stop_reason: str | None = None
    record_complete: bool = False
    last_event_seq: int = 0
    config_summary: dict[str, Any] = Field(default_factory=dict)
    solver_mode: str = ""
    total_sessions: int = 0
    total_llm_calls: int = 0
    total_container_starts: int = 0
    total_hints_unlocked: int = 0
    wait_window_evolution_cost_usd: float = 0.0
    rag_metrics: dict[str, Any] = Field(default_factory=dict)
    per_challenge_summary: dict[str, dict[str, Any]] = Field(default_factory=dict)
    task_coverage: dict[str, TaskCoverage] = Field(default_factory=dict)
    pending_reconcile: list[ResourceRecord] = Field(default_factory=list)


class ResourceRegistry(BaseModel):
    """Enforces strict run/owner proof checks before reclaiming or closing external resources."""

    records: dict[str, ResourceRecord] = Field(default_factory=dict)
    pending_reconcile: list[ResourceRecord] = Field(default_factory=list)

    def register_owned(
        self,
        scope: Scope,
        external_ref: str,
        owner_proof_ref: str,
        *,
        detail: str = "",
    ) -> ResourceRecord:
        existing = self.records.get(scope.key)
        rev = (existing.revision + 1) if existing else 1
        rec = ResourceRecord(
            scope=scope,
            external_ref=external_ref,
            owner_proof_ref=owner_proof_ref,
            revision=rev,
            state="active_owned",
            detail=detail,
        )
        self.records[scope.key] = rec
        return rec

    def get_active_for_task(self, run_id: str, task_id: str) -> ResourceRecord | None:
        matches = [
            rec
            for rec in self.records.values()
            if rec.scope.run_id == run_id
            and rec.scope.task_id == task_id
            and rec.state in ("active_owned", "release_requested")
        ]
        if not matches:
            return None
        matches.sort(key=lambda r: (r.scope.generation, r.revision), reverse=True)
        return matches[0]

    def request_release(
        self,
        run_id: str,
        task_id: str,
        *,
        scope_key: str | None = None,
    ) -> ResourceRecord | None:
        if scope_key is not None:
            rec = self.records.get(scope_key)
            if (
                rec is None
                or rec.scope.run_id != run_id
                or rec.scope.task_id != task_id
                or rec.state not in ("active_owned", "release_requested")
            ):
                return None
        else:
            matches = [
                r
                for r in self.records.values()
                if r.scope.run_id == run_id
                and r.scope.task_id == task_id
                and r.state == "active_owned"
            ]
            if not matches:
                matches = [
                    r
                    for r in self.records.values()
                    if r.scope.run_id == run_id
                    and r.scope.task_id == task_id
                    and r.state == "release_requested"
                ]
            if not matches:
                return None
            matches.sort(key=lambda r: (r.scope.generation, r.revision), reverse=True)
            rec = matches[0]
        rec.state = "release_requested"
        rec.revision += 1
        rec.updated_at = datetime.now(timezone.utc)
        return rec

    def confirm_released(
        self,
        run_id: str,
        task_id: str,
        *,
        scope_key: str | None = None,
        detail: str = "",
    ) -> ResourceRecord | None:
        if scope_key is not None:
            rec = self.records.get(scope_key)
            if (
                rec is None
                or rec.scope.run_id != run_id
                or rec.scope.task_id != task_id
                or rec.state not in ("release_requested", "active_owned")
            ):
                return None
        else:
            # Strict generation safety: when scope_key is omitted, ONLY confirm records
            # that were explicitly placed in `release_requested` (oldest first), never an active new generation.
            matches = [
                r
                for r in self.records.values()
                if r.scope.run_id == run_id
                and r.scope.task_id == task_id
                and r.state == "release_requested"
            ]
            if not matches:
                return None
            matches.sort(key=lambda r: (r.scope.generation, r.revision))
            rec = matches[0]
        rec.state = "released"
        rec.revision += 1
        if detail:
            rec.detail = detail
        rec.updated_at = datetime.now(timezone.utc)
        return rec

    def mark_pending_reconcile(
        self,
        scope: Scope,
        external_ref: str,
        *,
        owner_proof_ref: str = "",
        reason: str = "",
    ) -> ResourceRecord:
        existing = self.records.get(scope.key)
        if existing is not None:
            existing.state = "pending_reconcile"
            existing.revision += 1
            existing.detail = reason[:300]
            existing.updated_at = datetime.now(timezone.utc)
            rec = existing
        else:
            rec = ResourceRecord(
                scope=scope,
                external_ref=external_ref,
                owner_proof_ref=owner_proof_ref,
                revision=1,
                state="pending_reconcile",
                detail=reason[:300],
            )
            self.records[scope.key] = rec
        if not any(
            p.scope.key == rec.scope.key and p.external_ref == rec.external_ref
            for p in self.pending_reconcile
        ):
            self.pending_reconcile.append(rec)
        return rec

    def find_reclaimable_owned(
        self, run_id: str, *, exclude_task_id: str | None = None
    ) -> list[ResourceRecord]:
        """Return ONLY resources verifiably owned by this run_id with non-empty proof."""
        owned: list[ResourceRecord] = []
        for rec in self.records.values():
            if (
                rec.scope.run_id == run_id
                and (exclude_task_id is None or rec.scope.task_id != exclude_task_id)
                and rec.state in ("active_owned", "release_requested")
                and bool(rec.owner_proof_ref)
            ):
                owned.append(rec)
        owned.sort(key=lambda r: (r.scope.generation, r.revision))
        return owned
