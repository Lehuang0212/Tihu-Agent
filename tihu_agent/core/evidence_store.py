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
                input_tokens, cached_tokens, output_tokens, cost_usd, status,
                finished_at, payload_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                receipt.cost_usd,
                receipt.status,
                receipt.finished_at.isoformat() if receipt.finished_at else None,
                payload_s,
                receipt.started_at.isoformat(),
            ),
        )
        if cur.rowcount > 0:
            return True
        if receipt.cost_usd is not None:
            # Backfill cost cleanly once if earlier write lacked pricing, keeping replay idempotent (returns False)
            conn.execute(
                """
                UPDATE usage_receipts
                SET cost_usd = ?, rate_version = ?, cost_estimate_basis = ?, payload_json = ?
                WHERE attempt_id = ? AND cost_usd IS NULL
                """,
                (
                    receipt.cost_usd,
                    receipt.rate_version,
                    receipt.cost_estimate_basis,
                    payload_s,
                    receipt.attempt_id,
                ),
            )
        return False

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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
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
                        signal_pattern=excluded.signal_pattern,
                        verification_method=excluded.verification_method,
                        boundary_pattern=excluded.boundary_pattern,
                        outcome=excluded.outcome,
                        payload_json=excluded.payload_json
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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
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
                )
                for col_name, col_def in migrations:
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE usage_receipts ADD COLUMN {col_name} {col_def};")
            finally:
                conn.close()
