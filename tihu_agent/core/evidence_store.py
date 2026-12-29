"""Single-DB SQLite WAL transactional store for events, Claims, Handoffs, Receipts, and Resources (v0.3)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tihu_agent.core.receipts import UsageReceipt
from tihu_agent.core.resource_state import ResourceRecord


def text_digest(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:24]


class EvidenceStore:
    """SQLite WAL backing store providing single-transaction commits with JSON-export compatibility."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scope_key TEXT NOT NULL,
                        event_seq INTEGER NOT NULL,
                        event_type TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        UNIQUE(scope_key, event_seq)
                    );

                    CREATE TABLE IF NOT EXISTS claims (
                        claim_id TEXT NOT NULL,
                        scope_key TEXT NOT NULL,
                        text_digest TEXT NOT NULL,
                        statement TEXT NOT NULL,
                        evidence_refs_json TEXT NOT NULL,
                        evidence_text TEXT NOT NULL,
                        state TEXT NOT NULL,
                        source_step INTEGER NOT NULL,
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY(scope_key, text_digest)
                    );

                    CREATE TABLE IF NOT EXISTS handoffs (
                        handoff_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scope_key TEXT NOT NULL,
                        epoch INTEGER NOT NULL,
                        from_seq INTEGER NOT NULL,
                        through_seq INTEGER NOT NULL,
                        schema_version TEXT NOT NULL,
                        source_digest TEXT NOT NULL,
                        confirmed_ids_json TEXT NOT NULL,
                        disputed_ids_json TEXT NOT NULL,
                        missing_refs_json TEXT NOT NULL,
                        summary_text TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        UNIQUE(scope_key, from_seq, through_seq, schema_version, source_digest)
                    );

                    CREATE TABLE IF NOT EXISTS usage_receipts (
                        attempt_id TEXT PRIMARY KEY,
                        scope_key TEXT NOT NULL,
                        logical_call_id TEXT NOT NULL,
                        role TEXT NOT NULL,
                        model TEXT NOT NULL,
                        rate_version TEXT NOT NULL DEFAULT '2026-12',
                        input_known INTEGER NOT NULL DEFAULT 0,
                        output_known INTEGER NOT NULL DEFAULT 0,
                        usage_known INTEGER NOT NULL,
                        cache_known INTEGER NOT NULL,
                        cost_estimate_basis TEXT NOT NULL DEFAULT 'unknown',
                        input_tokens INTEGER,
                        cached_tokens INTEGER,
                        output_tokens INTEGER,
                        reasoning_tokens INTEGER NOT NULL DEFAULT 0,
                        cost_usd REAL,
                        status TEXT NOT NULL,
                        finished_at TEXT,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS resources (
                        resource_key TEXT PRIMARY KEY,
                        scope_key TEXT NOT NULL,
                        external_ref TEXT NOT NULL,
                        owner_proof_ref TEXT NOT NULL,
                        revision INTEGER NOT NULL,
                        state TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS strategy_patterns (
                        card_id TEXT PRIMARY KEY,
                        challenge_id TEXT NOT NULL,
                        domain TEXT NOT NULL,
                        corpus_version TEXT NOT NULL,
                        solved INTEGER NOT NULL,
                        signal_pattern TEXT NOT NULL,
                        verification_method TEXT NOT NULL,
                        boundary_pattern TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS evidence_items (
                        scope_key TEXT NOT NULL,
                        evidence_ref TEXT NOT NULL,
                        observed_gen INTEGER NOT NULL,
                        validity_scope TEXT NOT NULL,
                        verified_gen INTEGER,
                        source_tool TEXT NOT NULL DEFAULT '',
                        summary TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY(scope_key, evidence_ref)
                    );

                    CREATE TABLE IF NOT EXISTS flag_slots (
                        scope_key TEXT NOT NULL,
                        slot_key TEXT NOT NULL,
                        flag_index INTEGER,
                        origin_role TEXT NOT NULL DEFAULT '',
                        origin_artifact TEXT NOT NULL DEFAULT '',
                        stable_locator TEXT NOT NULL DEFAULT '',
                        accepted INTEGER NOT NULL DEFAULT 0,
                        evidence_ref TEXT NOT NULL DEFAULT '',
                        observed_gen INTEGER NOT NULL DEFAULT 1,
                        accepted_gen INTEGER NOT NULL DEFAULT 0,
                        last_candidate_sha8 TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY(scope_key, slot_key)
                    );

                    CREATE TABLE IF NOT EXISTS cred_metadata (
                        scope_key TEXT NOT NULL,
                        cred_id TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        principal TEXT NOT NULL DEFAULT '',
                        secret_ref TEXT NOT NULL,
                        source_evidence TEXT NOT NULL DEFAULT '',
                        scope_state TEXT NOT NULL DEFAULT 'untested',
                        observed_gen INTEGER NOT NULL DEFAULT 1,
                        validity_scope TEXT NOT NULL DEFAULT 'cross_gen_static',
                        priority_role INTEGER NOT NULL DEFAULT 0,
                        notes TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY(scope_key, cred_id)
                    );

                    CREATE TABLE IF NOT EXISTS pivot_edges (
                        scope_key TEXT NOT NULL,
                        edge_id TEXT NOT NULL,
                        from_role TEXT NOT NULL,
                        to_role TEXT NOT NULL,
                        service TEXT NOT NULL,
                        cred_id TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'untested',
                        oracle TEXT NOT NULL DEFAULT '',
                        last_error TEXT NOT NULL DEFAULT '',
                        priority INTEGER NOT NULL DEFAULT 5,
                        observed_gen INTEGER NOT NULL DEFAULT 1,
                        verified_gen INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY(scope_key, edge_id)
                    );

                    CREATE TABLE IF NOT EXISTS capabilities (
                        scope_key TEXT NOT NULL,
                        cap_id TEXT NOT NULL,
                        role TEXT NOT NULL,
                        access_level TEXT NOT NULL,
                        replay_ref TEXT NOT NULL DEFAULT '',
                        verified INTEGER NOT NULL DEFAULT 0,
                        consumed INTEGER NOT NULL DEFAULT 0,
                        observed_gen INTEGER NOT NULL DEFAULT 1,
                        verified_gen INTEGER NOT NULL DEFAULT 0,
                        evidence_ref TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY(scope_key, cap_id)
                    );

                    CREATE TABLE IF NOT EXISTS credential_attempts (
                        scope_key TEXT NOT NULL,
                        attempt_key TEXT NOT NULL,
                        cred_id TEXT NOT NULL,
                        principal TEXT NOT NULL DEFAULT '',
                        service TEXT NOT NULL DEFAULT '',
                        host_role TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'failed',
                        reason TEXT NOT NULL DEFAULT '',
                        observed_gen INTEGER NOT NULL DEFAULT 1,
                        evidence_ref TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY(scope_key, attempt_key)
                    );
                    """
                )
                existing_cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(usage_receipts)").fetchall()
                }
                migrations = (
                    ("rate_version", "TEXT NOT NULL DEFAULT '2026-12'"),
                    ("input_known", "INTEGER NOT NULL DEFAULT 0"),
                    ("output_known", "INTEGER NOT NULL DEFAULT 0"),
                    ("cost_estimate_basis", "TEXT NOT NULL DEFAULT 'unknown'"),
                    ("finished_at", "TEXT"),
                    ("reasoning_tokens", "INTEGER NOT NULL DEFAULT 0"),
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
            finally:
                conn.close()

    @staticmethod
    def _upsert_claim_in_conn(
        conn: sqlite3.Connection,
        *,
        scope_key: str,
        claim_id: str,
        statement: str,
        evidence_refs: list[str],
        evidence_text: str,
        state: str,
        source_step: int,
    ) -> None:
        digest = text_digest(statement)
        now = datetime.now(timezone.utc).isoformat()
        row = conn.execute(
            "SELECT claim_id, evidence_refs_json, evidence_text, state, source_step "
            "FROM claims WHERE scope_key = ? AND text_digest = ?",
            (scope_key, digest),
        ).fetchone()
        if row is None:
            conn.execute(
                """
                INSERT INTO claims (
                    claim_id, scope_key, text_digest, statement, evidence_refs_json,
                    evidence_text, state, source_step, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    claim_id,
                    scope_key,
                    digest,
                    statement.strip(),
                    json.dumps(list(dict.fromkeys(evidence_refs)), ensure_ascii=False),
                    evidence_text[:500],
                    state,
                    int(source_step),
                    now,
                ),
            )
            return

        existing_refs: list[str] = json.loads(row["evidence_refs_json"])
        merged_refs = list(dict.fromkeys([*existing_refs, *evidence_refs]))
        prev_state = str(row["state"])
        next_state = prev_state
        if state == "disputed":
            next_state = "disputed"
        elif prev_state == "candidate" and (state == "verified" or bool(evidence_refs)):
            next_state = "verified"
        elif prev_state == "verified":
            next_state = "verified"

        prev_ev = str(row["evidence_text"] or "")
        merged_ev = prev_ev
        if evidence_text and evidence_text not in prev_ev:
            merged_ev = f"{prev_ev}; {evidence_text}".strip("; ")[:500]

        conn.execute(
            """
            UPDATE claims
            SET evidence_refs_json = ?, evidence_text = ?, state = ?, source_step = ?, updated_at = ?
            WHERE scope_key = ? AND text_digest = ?
            """,
            (
                json.dumps(merged_refs, ensure_ascii=False),
                merged_ev,
                next_state,
                max(int(row["source_step"]), int(source_step)),
                now,
                scope_key,
                digest,
            ),
        )

    @staticmethod
    def _insert_receipt_in_conn(conn: sqlite3.Connection, receipt: UsageReceipt) -> bool:
        payload_s = receipt.model_dump_json()
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO usage_receipts (
                attempt_id, scope_key, logical_call_id, role, model, rate_version,
                input_known, output_known, usage_known, cache_known, cost_estimate_basis,
                input_tokens, cached_tokens, output_tokens, reasoning_tokens, cost_usd, status,
                finished_at, payload_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                receipt.attempt_id,
                receipt.scope_key,
                receipt.logical_call_id,
                receipt.role,
                receipt.model,
                receipt.rate_version,
                1 if receipt.input_known else 0,
                1 if receipt.output_known else 0,
                1 if receipt.usage_known else 0,
                1 if receipt.cache_known else 0,
                receipt.cost_estimate_basis,
                receipt.input_tokens,
                receipt.cached_tokens,
                receipt.output_tokens,
                int(getattr(receipt, "reasoning_tokens", 0) or 0),
                receipt.cost_usd,
                receipt.status,
                receipt.finished_at.isoformat() if receipt.finished_at else None,
                payload_s,
                receipt.started_at.isoformat(),
            ),
        )
        if cur.rowcount > 0:
            return True
        row = conn.execute(
            """
            SELECT input_known, output_known, usage_known, cache_known,
                   cost_estimate_basis, cost_usd, created_at, finished_at
            FROM usage_receipts WHERE attempt_id = ?
            """,
            (receipt.attempt_id,),
        ).fetchone()
        if row is None:
            return False
        prev_usage_known = bool(row["usage_known"])
        prev_cache_known = bool(row["cache_known"])
        prev_cost = row["cost_usd"]
        prev_basis = str(row["cost_estimate_basis"] or "unknown")
        is_upgrade = (
            (not prev_usage_known and receipt.usage_known)
            or (prev_usage_known and not prev_cache_known and receipt.usage_known and receipt.cache_known)
            or (prev_cost is None and receipt.cost_usd is not None)
            or (prev_basis == "unknown" and receipt.cost_estimate_basis in ("partial", "upper_bound", "observed"))
            or (prev_basis in ("partial", "upper_bound") and receipt.cost_estimate_basis == "observed")
        )
        if not is_upgrade:
            return False

        # Preserve earliest started_at (stored in created_at) when backfilling late complete receipt
        merged_payload = payload_s
        if row["created_at"]:
            try:
                prev_dt = datetime.fromisoformat(str(row["created_at"]))
                if prev_dt < receipt.started_at:
                    merged_payload = receipt.model_copy(update={"started_at": prev_dt}).model_dump_json()
            except ValueError:
                pass
        conn.execute(
            """
            UPDATE usage_receipts
            SET rate_version = ?, input_known = ?, output_known = ?, usage_known = ?,
                cache_known = ?, cost_estimate_basis = ?, input_tokens = ?,
                cached_tokens = ?, output_tokens = ?, reasoning_tokens = ?, cost_usd = ?, status = ?,
                finished_at = COALESCE(?, finished_at), payload_json = ?
            WHERE attempt_id = ?
            """,
            (
                receipt.rate_version,
                1 if receipt.input_known else 0,
                1 if receipt.output_known else 0,
                1 if receipt.usage_known else 0,
                1 if receipt.cache_known else 0,
                receipt.cost_estimate_basis,
                receipt.input_tokens,
                receipt.cached_tokens,
                receipt.output_tokens,
                int(getattr(receipt, "reasoning_tokens", 0) or 0),
                receipt.cost_usd,
                receipt.status,
                receipt.finished_at.isoformat() if receipt.finished_at else None,
                merged_payload,
                receipt.attempt_id,
            ),
        )
        return True

    def append_event(
        self,
        *,
        scope_key: str,
        event_seq: int,
        event_type: str,
        payload: dict[str, Any],
    ) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO events (scope_key, event_seq, event_type, payload_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (scope_key, int(event_seq), event_type, json.dumps(payload, ensure_ascii=False, default=str), now),
                )
                conn.execute("COMMIT;")
                return cur.rowcount > 0
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def record_receipt(self, receipt: UsageReceipt) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                inserted = self._insert_receipt_in_conn(conn, receipt)
                conn.execute("COMMIT;")
                return inserted
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def upsert_resource(self, record: ResourceRecord) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO resources (
                        resource_key, scope_key, external_ref, owner_proof_ref,
                        revision, state, payload_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(resource_key) DO UPDATE SET
                        external_ref=excluded.external_ref,
                        owner_proof_ref=excluded.owner_proof_ref,
                        revision=excluded.revision,
                        state=excluded.state,
                        payload_json=excluded.payload_json,
                        updated_at=excluded.updated_at
                    """,
                    (
                        record.scope.key,
                        record.scope.key,
                        record.external_ref,
                        record.owner_proof_ref,
                        record.revision,
                        record.state,
                        record.model_dump_json(),
                        now,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def has_handoff_window(
        self,
        *,
        scope_key: str,
        from_seq: int,
        through_seq: int,
        schema_version: str,
        source_digest: str,
    ) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT 1 FROM handoffs
                    WHERE scope_key = ? AND from_seq = ? AND through_seq = ?
                      AND schema_version = ? AND source_digest = ?
                    """,
                    (scope_key, int(from_seq), int(through_seq), schema_version, source_digest),
                ).fetchone()
                return row is not None
            finally:
                conn.close()

    def commit_handoff_transaction(
        self,
        *,
        scope_key: str,
        epoch: int,
        from_seq: int,
        through_seq: int,
        schema_version: str,
        source_digest: str,
        confirmed_ids: list[str],
        disputed_ids: list[str],
        missing_refs: list[str],
        summary_text: str,
        claims: list[dict[str, Any]] | None = None,
        receipts: list[UsageReceipt] | None = None,
    ) -> bool:
        """Atomically persist handoff boundary, claims, and receipts in one SQLite WAL transaction."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO handoffs (
                        scope_key, epoch, from_seq, through_seq, schema_version,
                        source_digest, confirmed_ids_json, disputed_ids_json,
                        missing_refs_json, summary_text, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scope_key,
                        int(epoch),
                        int(from_seq),
                        int(through_seq),
                        schema_version,
                        source_digest,
                        json.dumps(confirmed_ids, ensure_ascii=False),
                        json.dumps(disputed_ids, ensure_ascii=False),
                        json.dumps(missing_refs, ensure_ascii=False),
                        summary_text,
                        now,
                    ),
                )
                if cur.rowcount == 0:
                    conn.execute("COMMIT;")
                    return False

                for claim in claims or []:
                    self._upsert_claim_in_conn(
                        conn,
                        scope_key=scope_key,
                        claim_id=str(claim.get("claim_id") or ""),
                        statement=str(claim.get("statement") or ""),
                        evidence_refs=list(claim.get("evidence_refs") or []),
                        evidence_text=str(claim.get("evidence_text") or ""),
                        state=str(claim.get("state") or "candidate"),
                        source_step=int(claim.get("source_step") or 0),
                    )
                for rec in receipts or []:
                    self._insert_receipt_in_conn(conn, rec)

                conn.execute("COMMIT;")
                return True
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def load_claims(self, scope_key: str) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM claims WHERE scope_key = ? ORDER BY source_step ASC, claim_id ASC",
                    (scope_key,),
                ).fetchall()
                return [
                    {
                        "claim_id": r["claim_id"],
                        "scope_key": r["scope_key"],
                        "text_digest": r["text_digest"],
                        "statement": r["statement"],
                        "evidence_refs": json.loads(r["evidence_refs_json"]),
                        "evidence_text": r["evidence_text"],
                        "state": r["state"],
                        "source_step": r["source_step"],
                        "updated_at": r["updated_at"],
                    }
                    for r in rows
                ]
            finally:
                conn.close()

    def load_handoffs(self, scope_key: str) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM handoffs WHERE scope_key = ? ORDER BY epoch ASC, handoff_id ASC",
                    (scope_key,),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def load_receipts(self, scope_key: str | None = None) -> list[UsageReceipt]:
        with self._lock:
            conn = self._connect()
            try:
                if scope_key is None:
                    rows = conn.execute("SELECT payload_json FROM usage_receipts").fetchall()
                else:
                    rows = conn.execute(
                        "SELECT payload_json FROM usage_receipts WHERE scope_key = ?",
                        (scope_key,),
                    ).fetchall()
                return [UsageReceipt.model_validate_json(r["payload_json"]) for r in rows]
            finally:
                conn.close()

    def save_strategy_pattern(
        self,
        *,
        card_id: str,
        challenge_id: str,
        domain: str,
        corpus_version: str,
        solved: bool,
        signal_pattern: str,
        verification_method: str,
        boundary_pattern: str,
        outcome: str,
        payload_json: str,
        created_at: str | None = None,
    ) -> None:
        now = created_at or datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO strategy_patterns (
                        card_id, challenge_id, domain, corpus_version, solved,
                        signal_pattern, verification_method, boundary_pattern,
                        outcome, payload_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(card_id) DO UPDATE SET
                        corpus_version=excluded.corpus_version,
                        solved=excluded.solved,
                        signal_pattern=excluded.signal_pattern,
                        verification_method=excluded.verification_method,
                        boundary_pattern=excluded.boundary_pattern,
                        outcome=excluded.outcome,
                        payload_json=excluded.payload_json,
                        created_at=excluded.created_at
                    """,
                    (
                        card_id,
                        challenge_id,
                        domain,
                        corpus_version,
                        1 if solved else 0,
                        signal_pattern[:300],
                        verification_method[:300],
                        boundary_pattern[:300],
                        outcome[:60],
                        payload_json,
                        now,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def load_strategy_patterns(self, *, domain: str | None = None) -> list[str]:
        with self._lock:
            conn = self._connect()
            try:
                if domain is None:
                    rows = conn.execute(
                        "SELECT payload_json FROM strategy_patterns ORDER BY created_at DESC"
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT payload_json FROM strategy_patterns WHERE domain = ? ORDER BY created_at DESC",
                        (domain,),
                    ).fetchall()
                return [str(r["payload_json"]) for r in rows]
            finally:
                conn.close()

    def upsert_evidence_item(
        self,
        scope_key: str,
        evidence_ref: str,
        *,
        observed_gen: int = 1,
        validity_scope: str = "current_gen",
        verified_gen: int | None = None,
        source_tool: str = "",
        summary: str = "",
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO evidence_items (
                        scope_key, evidence_ref, observed_gen, validity_scope,
                        verified_gen, source_tool, summary, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope_key, evidence_ref) DO UPDATE SET
                        observed_gen=excluded.observed_gen,
                        validity_scope=excluded.validity_scope,
                        verified_gen=excluded.verified_gen,
                        source_tool=excluded.source_tool,
                        summary=excluded.summary,
                        updated_at=excluded.updated_at
                    """,
                    (
                        str(scope_key),
                        str(evidence_ref),
                        int(observed_gen),
                        str(validity_scope),
                        int(verified_gen) if verified_gen is not None else None,
                        str(source_tool)[:64],
                        str(summary)[:240],
                        now,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def load_evidence_items(self, scope_key: str) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM evidence_items WHERE scope_key = ? ORDER BY updated_at ASC",
                    (str(scope_key),),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def upsert_flag_slot(
        self,
        scope_key: str,
        slot_key: str,
        *,
        flag_index: int | None = None,
        origin_role: str = "",
        origin_artifact: str = "",
        stable_locator: str = "",
        accepted: bool = False,
        evidence_ref: str = "",
        observed_gen: int = 1,
        accepted_gen: int = 0,
        last_candidate_sha8: str = "",
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO flag_slots (
                        scope_key, slot_key, flag_index, origin_role, origin_artifact,
                        stable_locator, accepted, evidence_ref, observed_gen,
                        accepted_gen, last_candidate_sha8, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope_key, slot_key) DO UPDATE SET
                        flag_index=COALESCE(excluded.flag_index, flag_slots.flag_index),
                        origin_role=excluded.origin_role,
                        origin_artifact=excluded.origin_artifact,
                        stable_locator=excluded.stable_locator,
                        accepted=MAX(flag_slots.accepted, excluded.accepted),
                        evidence_ref=CASE WHEN excluded.evidence_ref != '' THEN excluded.evidence_ref ELSE flag_slots.evidence_ref END,
                        observed_gen=MAX(flag_slots.observed_gen, excluded.observed_gen),
                        accepted_gen=MAX(flag_slots.accepted_gen, excluded.accepted_gen),
                        last_candidate_sha8=CASE WHEN excluded.last_candidate_sha8 != '' THEN excluded.last_candidate_sha8 ELSE flag_slots.last_candidate_sha8 END,
                        updated_at=excluded.updated_at
                    """,
                    (
                        str(scope_key),
                        str(slot_key),
                        int(flag_index) if flag_index is not None else None,
                        str(origin_role)[:64],
                        str(origin_artifact)[:160],
                        str(stable_locator)[:160],
                        1 if accepted else 0,
                        str(evidence_ref)[:160],
                        int(observed_gen),
                        int(accepted_gen),
                        str(last_candidate_sha8)[:16],
                        now,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def load_flag_slots(self, scope_key: str) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM flag_slots WHERE scope_key = ? ORDER BY updated_at ASC",
                    (str(scope_key),),
                ).fetchall()
                return [
                    {**dict(r), "accepted": bool(r["accepted"])}
                    for r in rows
                ]
            finally:
                conn.close()

    def upsert_credential_attempt(
        self,
        scope_key: str,
        attempt_key: str,
        *,
        cred_id: str,
        principal: str = "",
        service: str = "",
        host_role: str = "",
        status: str = "failed",
        reason: str = "",
        observed_gen: int = 1,
        evidence_ref: str = "",
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO credential_attempts (
                        scope_key, attempt_key, cred_id, principal, service, host_role,
                        status, reason, observed_gen, evidence_ref, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope_key, attempt_key) DO UPDATE SET
                        status=excluded.status,
                        reason=excluded.reason,
                        observed_gen=MAX(credential_attempts.observed_gen, excluded.observed_gen),
                        evidence_ref=CASE WHEN excluded.evidence_ref != '' THEN excluded.evidence_ref ELSE credential_attempts.evidence_ref END,
                        updated_at=excluded.updated_at
                    """,
                    (
                        str(scope_key),
                        str(attempt_key)[:200],
                        str(cred_id)[:64],
                        str(principal)[:120],
                        str(service)[:64],
                        str(host_role)[:64],
                        str(status)[:32],
                        str(reason)[:200],
                        int(observed_gen),
                        str(evidence_ref)[:160],
                        now,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def load_credential_attempts(self, scope_key: str) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM credential_attempts WHERE scope_key = ? ORDER BY updated_at ASC",
                    (str(scope_key),),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def upsert_cred_metadata(
        self,
        scope_key: str,
        cred_id: str,
        *,
        kind: str = "password",
        principal: str = "",
        secret_ref: str = "",
        source_evidence: str = "",
        scope_state: str = "untested",
        observed_gen: int = 1,
        validity_scope: str = "cross_gen_static",
        priority_role: bool = False,
        notes: str = "",
    ) -> None:
        """Persist metadata-only credential entry (NEVER stores plaintext secrets)."""
        safe_ref = str(secret_ref or "").strip()
        if not safe_ref.startswith("cred://"):
            safe_ref = f"cred://{cred_id}"
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO cred_metadata (
                        scope_key, cred_id, kind, principal, secret_ref, source_evidence,
                        scope_state, observed_gen, validity_scope, priority_role, notes, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope_key, cred_id) DO UPDATE SET
                        kind=excluded.kind,
                        principal=excluded.principal,
                        secret_ref=excluded.secret_ref,
                        source_evidence=excluded.source_evidence,
                        scope_state=excluded.scope_state,
                        observed_gen=MAX(cred_metadata.observed_gen, excluded.observed_gen),
                        validity_scope=excluded.validity_scope,
                        priority_role=MAX(cred_metadata.priority_role, excluded.priority_role),
                        notes=excluded.notes,
                        updated_at=excluded.updated_at
                    """,
                    (
                        str(scope_key),
                        str(cred_id),
                        str(kind)[:48],
                        str(principal)[:120],
                        safe_ref[:120],
                        str(source_evidence)[:160],
                        str(scope_state)[:32],
                        int(observed_gen),
                        str(validity_scope)[:32],
                        1 if priority_role else 0,
                        str(notes)[:200],
                        now,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def upsert_pivot_edge(
        self,
        scope_key: str,
        edge_id: str,
        *,
        from_role: str,
        to_role: str,
        service: str,
        cred_id: str = "",
        status: str = "untested",
        oracle: str = "",
        last_error: str = "",
        priority: int = 5,
        observed_gen: int = 1,
        verified_gen: int = 0,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO pivot_edges (
                        scope_key, edge_id, from_role, to_role, service, cred_id,
                        status, oracle, last_error, priority, observed_gen, verified_gen, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope_key, edge_id) DO UPDATE SET
                        from_role=excluded.from_role,
                        to_role=excluded.to_role,
                        service=excluded.service,
                        cred_id=excluded.cred_id,
                        status=excluded.status,
                        oracle=excluded.oracle,
                        last_error=excluded.last_error,
                        priority=MIN(pivot_edges.priority, excluded.priority),
                        observed_gen=MAX(pivot_edges.observed_gen, excluded.observed_gen),
                        verified_gen=MAX(pivot_edges.verified_gen, excluded.verified_gen),
                        updated_at=excluded.updated_at
                    """,
                    (
                        str(scope_key),
                        str(edge_id),
                        str(from_role)[:64],
                        str(to_role)[:64],
                        str(service)[:64],
                        str(cred_id)[:120],
                        str(status)[:32],
                        str(oracle)[:200],
                        str(last_error)[:200],
                        int(priority),
                        int(observed_gen),
                        int(verified_gen),
                        now,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def upsert_capability(
        self,
        scope_key: str,
        cap_id: str,
        *,
        role: str,
        access_level: str,
        replay_ref: str = "",
        verified: bool = False,
        consumed: bool = False,
        observed_gen: int = 1,
        verified_gen: int = 0,
        evidence_ref: str = "",
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO capabilities (
                        scope_key, cap_id, role, access_level, replay_ref,
                        verified, consumed, observed_gen, verified_gen, evidence_ref, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope_key, cap_id) DO UPDATE SET
                        role=excluded.role,
                        access_level=excluded.access_level,
                        replay_ref=excluded.replay_ref,
                        verified=MAX(capabilities.verified, excluded.verified),
                        consumed=MAX(capabilities.consumed, excluded.consumed),
                        observed_gen=MAX(capabilities.observed_gen, excluded.observed_gen),
                        verified_gen=MAX(capabilities.verified_gen, excluded.verified_gen),
                        evidence_ref=excluded.evidence_ref,
                        updated_at=excluded.updated_at
                    """,
                    (
                        str(scope_key),
                        str(cap_id),
                        str(role)[:64],
                        str(access_level)[:64],
                        str(replay_ref)[:160],
                        1 if verified else 0,
                        1 if consumed else 0,
                        int(observed_gen),
                        int(verified_gen),
                        str(evidence_ref)[:160],
                        now,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()
